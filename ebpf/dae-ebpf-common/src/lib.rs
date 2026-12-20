// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Shared `#![no_std]` packet dissection (Ethernet, 802.1Q/802.1AD QinQ, IPv4, bounded IPv6
//! extension headers, TCP/UDP) and 64-byte cacheline [`CompactRule`] short-circuit evaluator.

#![no_std]
#![cfg_attr(target_arch = "bpf", feature(asm_experimental_arch))]
#![forbid(unsafe_op_in_unsafe_fn)]

pub mod arena;
pub use arena::*;

use dae_abi::{
    CompactRule, IPVER_MASK_V4, IPVER_MASK_V6, Ip6AddrBytes, L4_MASK_TCP, L4_MASK_UDP,
    RULE_FLAG_FALLBACK, RULE_PRED_DADDR_SET, RULE_PRED_DOMAIN_SET, RULE_PRED_DPORT,
    RULE_PRED_DSCP, RULE_PRED_MAC_SET, RULE_PRED_PNAME, RULE_PRED_SADDR_SET, RULE_PRED_SPORT,
    RuleBitmap, TASK_COMM_LEN, TuplesKey,
};

pub const ETH_HLEN: usize = 14;
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86DD;
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_8021AD: u16 = 0x88A8;

pub const IPPROTO_HOPOPTS: u8 = 0;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ROUTING: u8 = 43;
pub const IPPROTO_FRAGMENT: u8 = 44;
pub const IPPROTO_AH: u8 = 51;
pub const IPPROTO_NONE: u8 = 59;
pub const IPPROTO_DSTOPTS: u8 = 60;
pub const IPPROTO_MH: u8 = 135;

pub const MAX_VLAN_TAGS: usize = 4;
pub const MAX_IPV6_EXT_HEADERS: usize = 6;

/// Parsed packet tuple & L2/L3 metadata ready for BPF map lookup and rule evaluation.
#[derive(Clone, Copy)]
pub struct ParsedPacket {
    pub key: TuplesKey,
    pub smac: [u8; 6],
    pub dmac: [u8; 6],
    pub dscp: u8,
    pub l4_mask: u8,
    pub ipver_mask: u8,
    pub tcp_flags: u8,
    pub is_first_frag: u8,
    pub frag_id: u32,
}

/// Minimal L3 + fragment metadata parsed even for non-initial IPv4/IPv6 fragments.
#[derive(Clone, Copy)]
pub struct IpFragInfo {
    pub sip: Ip6AddrBytes,
    pub dip: Ip6AddrBytes,
    pub smac: [u8; 6],
    pub dmac: [u8; 6],
    pub frag_id: u32,
    pub l4proto: u8,
    pub is_non_initial: bool,
}

#[inline(always)]
fn read_bytes<const N: usize>(data: usize, data_end: usize, off: usize) -> Option<[u8; N]> {
    if off > 2047 {
        return None;
    }
    let mut ptr = data;
    #[cfg(target_arch = "bpf")]
    {
        // SAFETY: Performs bounded offset masking (`<= 2047`) and pointer addition in BPF assembly
        // so LLVM cannot reassociate `(data + off) + N` into `(data + N) + off`, while advancing PC
        // by 2 instructions to keep `.BTF.ext` `line_info` strictly monotonic.
        unsafe {
            core::arch::asm!(
                "{off} &= 2047",
                "{ptr} += {off}",
                ptr = inout(reg) ptr,
                off = inout(reg) off => _,
                options(nomem, nostack),
            );
        }
    }
    #[cfg(not(target_arch = "bpf"))]
    {
        ptr = ptr.wrapping_add(off & 0x07ff);
    }
    if ptr.wrapping_add(N) > data_end {
        return None;
    }
    let src = ptr as *const [u8; N];
    // SAFETY: `ptr + N <= data_end` was verified directly on the anchored `pkt(id=K)` register.
    Some(unsafe { core::ptr::read_unaligned(src) })
}

#[inline(always)]
const fn is_ipv6_ext(nexthdr: u8) -> bool {
    matches!(
        nexthdr,
        IPPROTO_HOPOPTS
            | IPPROTO_ROUTING
            | IPPROTO_FRAGMENT
            | IPPROTO_DSTOPTS
            | IPPROTO_AH
            | IPPROTO_MH
    )
}

/// Parses L2 MACs, L3 source/destination IPs, and IPv4/IPv6 fragment identity for any fragment.
#[inline(always)]
pub fn parse_ip_frag_info(data: usize, data_end: usize, mut off: usize) -> Option<IpFragInfo> {
    let mut smac = [0u8; 6];
    let mut dmac = [0u8; 6];

    if off == ETH_HLEN {
        let eth = read_bytes::<14>(data, data_end, 0)?;
        dmac.copy_from_slice(&eth[0..6]);
        smac.copy_from_slice(&eth[6..12]);
        let mut proto = u16::from_be_bytes([eth[12], eth[13]]);

        let mut vlan_idx = 0;
        while vlan_idx < MAX_VLAN_TAGS {
            if proto != ETH_P_8021Q && proto != ETH_P_8021AD {
                break;
            }
            let vhdr = read_bytes::<4>(data, data_end, off)?;
            proto = u16::from_be_bytes([vhdr[2], vhdr[3]]);
            off += 4;
            vlan_idx += 1;
        }
    }

    let first_byte = read_bytes::<1>(data, data_end, off)?[0];
    let version = first_byte >> 4;

    if version == 4 {
        let ip4 = read_bytes::<20>(data, data_end, off)?;
        let ihl = usize::from(ip4[0] & 0x0f) * 4;
        if ihl < 20 {
            return None;
        }
        let frag_id = u32::from(u16::from_be_bytes([ip4[4], ip4[5]]));
        let frag_word = u16::from_be_bytes([ip4[6], ip4[7]]);
        let is_non_initial = (frag_word & 0x1fff) != 0;
        let l4proto = ip4[9];
        let saddr_be = u32::from_ne_bytes([ip4[12], ip4[13], ip4[14], ip4[15]]);
        let daddr_be = u32::from_ne_bytes([ip4[16], ip4[17], ip4[18], ip4[19]]);
        Some(IpFragInfo {
            sip: Ip6AddrBytes::from_ipv4_be(saddr_be),
            dip: Ip6AddrBytes::from_ipv4_be(daddr_be),
            smac,
            dmac,
            frag_id,
            l4proto,
            is_non_initial,
        })
    } else if version == 6 {
        let ip6 = read_bytes::<40>(data, data_end, off)?;
        let mut nexthdr = ip6[6];
        let mut s_oct = [0u8; 16];
        let mut d_oct = [0u8; 16];
        s_oct.copy_from_slice(&ip6[8..24]);
        d_oct.copy_from_slice(&ip6[24..40]);

        let mut ext_off = off + 40;
        let mut frag_id = 0u32;
        let mut is_non_initial = false;
        let mut step = 0;
        while step < MAX_IPV6_EXT_HEADERS {
            if nexthdr == IPPROTO_NONE {
                return None;
            }
            if !is_ipv6_ext(nexthdr) {
                break;
            }
            if nexthdr == IPPROTO_FRAGMENT {
                let frag = read_bytes::<8>(data, data_end, ext_off)?;
                let frag_word = u16::from_be_bytes([frag[2], frag[3]]);
                is_non_initial = (frag_word & 0xfff8) != 0;
                frag_id = u32::from_be_bytes([frag[4], frag[5], frag[6], frag[7]]);
                nexthdr = frag[0];
                ext_off += 8;
                if is_non_initial {
                    break;
                }
            } else {
                let hdr2 = read_bytes::<2>(data, data_end, ext_off)?;
                let cur = nexthdr;
                nexthdr = hdr2[0];
                let ext_len = if cur == IPPROTO_AH {
                    (usize::from(hdr2[1]) + 2) * 4
                } else {
                    (usize::from(hdr2[1]) + 1) * 8
                };
                ext_off += ext_len;
            }
            step += 1;
        }
        Some(IpFragInfo {
            sip: Ip6AddrBytes::from_ipv6_octets(s_oct),
            dip: Ip6AddrBytes::from_ipv6_octets(d_oct),
            smac,
            dmac,
            frag_id,
            l4proto: nexthdr,
            is_non_initial,
        })
    } else {
        None
    }
}

/// Dissects a raw packet (`data..data_end`) starting at `l3_base` (`14` for Ethernet L2, `0` for raw L3).
#[inline(always)]
pub fn parse_packet_direct(data: usize, data_end: usize, mut off: usize) -> Option<ParsedPacket> {
    let mut smac = [0u8; 6];
    let mut dmac = [0u8; 6];

    if off == ETH_HLEN {
        let eth = read_bytes::<14>(data, data_end, 0)?;
        dmac.copy_from_slice(&eth[0..6]);
        smac.copy_from_slice(&eth[6..12]);
        let mut proto = u16::from_be_bytes([eth[12], eth[13]]);

        let mut vlan_idx = 0;
        while vlan_idx < MAX_VLAN_TAGS {
            if proto != ETH_P_8021Q && proto != ETH_P_8021AD {
                break;
            }
            let vhdr = read_bytes::<4>(data, data_end, off)?;
            proto = u16::from_be_bytes([vhdr[2], vhdr[3]]);
            off += 4;
            vlan_idx += 1;
        }
    }

    let first_byte = read_bytes::<1>(data, data_end, off)?[0];
    let version = first_byte >> 4;

    let (sip, dip, dscp, ipver_mask, l4proto, l4_off, is_first_frag, frag_id) = if version == 4 {
        let ip4 = read_bytes::<20>(data, data_end, off)?;
        let ihl = usize::from(ip4[0] & 0x0f) * 4;
        if ihl < 20 {
            return None;
        }
        let frag_off = u16::from_be_bytes([ip4[6], ip4[7]]);
        // Non-initial IPv4 fragments carry no transport ports.
        if (frag_off & 0x1fff) != 0 {
            return None;
        }
        let is_first_frag = u8::from((frag_off & 0x2000) != 0);
        let frag_id = if is_first_frag != 0 {
            u32::from(u16::from_be_bytes([ip4[4], ip4[5]]))
        } else {
            0
        };
        let dscp = ip4[1] >> 2;
        let proto = ip4[9];
        let saddr_be = u32::from_ne_bytes([ip4[12], ip4[13], ip4[14], ip4[15]]);
        let daddr_be = u32::from_ne_bytes([ip4[16], ip4[17], ip4[18], ip4[19]]);
        (
            Ip6AddrBytes::from_ipv4_be(saddr_be),
            Ip6AddrBytes::from_ipv4_be(daddr_be),
            dscp,
            IPVER_MASK_V4,
            proto,
            off + ihl,
            is_first_frag,
            frag_id,
        )
    } else if version == 6 {
        let ip6 = read_bytes::<40>(data, data_end, off)?;
        let dscp = ((ip6[0] & 0x0f) << 2) | (ip6[1] >> 6);
        let mut nexthdr = ip6[6];
        let mut s_oct = [0u8; 16];
        let mut d_oct = [0u8; 16];
        s_oct.copy_from_slice(&ip6[8..24]);
        d_oct.copy_from_slice(&ip6[24..40]);

        let mut ext_off = off + 40;
        let mut is_first_frag = 0u8;
        let mut frag_id = 0u32;
        let mut step = 0;
        while step < MAX_IPV6_EXT_HEADERS {
            if nexthdr == IPPROTO_NONE {
                return None;
            }
            if !is_ipv6_ext(nexthdr) {
                break;
            }
            if nexthdr == IPPROTO_FRAGMENT {
                let frag = read_bytes::<8>(data, data_end, ext_off)?;
                let frag_off = u16::from_be_bytes([frag[2], frag[3]]);
                if (frag_off & 0xfff8) != 0 {
                    return None;
                }
                if (frag_off & 0x0001) != 0 {
                    is_first_frag = 1;
                    frag_id = u32::from_be_bytes([frag[4], frag[5], frag[6], frag[7]]);
                }
                nexthdr = frag[0];
                ext_off += 8;
            } else {
                let hdr2 = read_bytes::<2>(data, data_end, ext_off)?;
                let cur = nexthdr;
                nexthdr = hdr2[0];
                let ext_len = if cur == IPPROTO_AH {
                    (usize::from(hdr2[1]) + 2) * 4
                } else {
                    (usize::from(hdr2[1]) + 1) * 8
                };
                ext_off += ext_len;
            }
            step += 1;
        }
        if is_ipv6_ext(nexthdr) {
            return None;
        }
        (
            Ip6AddrBytes::from_ipv6_octets(s_oct),
            Ip6AddrBytes::from_ipv6_octets(d_oct),
            dscp,
            IPVER_MASK_V6,
            nexthdr,
            ext_off,
            is_first_frag,
            frag_id,
        )
    } else {
        return None;
    };

    let (sport_be, dport_be, l4_mask, tcp_flags) = if l4proto == IPPROTO_TCP {
        let tcp = read_bytes::<14>(data, data_end, l4_off)?;
        (
            u16::from_ne_bytes([tcp[0], tcp[1]]),
            u16::from_ne_bytes([tcp[2], tcp[3]]),
            L4_MASK_TCP,
            tcp[13],
        )
    } else if l4proto == IPPROTO_UDP {
        let udp = read_bytes::<8>(data, data_end, l4_off)?;
        (
            u16::from_ne_bytes([udp[0], udp[1]]),
            u16::from_ne_bytes([udp[2], udp[3]]),
            L4_MASK_UDP,
            0,
        )
    } else {
        return None;
    };

    Some(ParsedPacket {
        key: TuplesKey {
            sip,
            dip,
            sport_be,
            dport_be,
            l4proto,
            pad: [0; 3],
        },
        smac,
        dmac,
        dscp,
        l4_mask,
        ipver_mask,
        tcp_flags,
        is_first_frag,
        frag_id,
    })
}

/// Pre-fetched bitmaps & scalar fields used to evaluate a [`CompactRule`] in $O(1)$ bitwise ops.
pub struct RuleEvalInput<'a> {
    pub pkt: &'a ParsedPacket,
    pub pname: &'a [u8; TASK_COMM_LEN],
    pub is_wan: bool,
    pub daddr_bits: Option<&'a RuleBitmap>,
    pub saddr_bits: Option<&'a RuleBitmap>,
    pub mac_bits: Option<&'a RuleBitmap>,
    pub domain_bits: Option<&'a RuleBitmap>,
}

#[inline(always)]
fn check_pred(hit: bool, invert_mask: u16, bit: u16) -> bool {
    let inverted = (invert_mask & bit) != 0;
    hit ^ inverted
}

/// Evaluates one 64-byte cacheline [`CompactRule`] with zero inner map lookups.
#[inline(always)]
pub fn eval_compact_rule(rule: &CompactRule, input: &RuleEvalInput<'_>) -> bool {
    let present = rule.present_mask;
    if (present & RULE_FLAG_FALLBACK) != 0 {
        return true;
    }
    if (rule.l4_proto_mask & input.pkt.l4_mask) == 0 {
        return false;
    }
    if (rule.ip_version_mask & input.pkt.ipver_mask) == 0 {
        return false;
    }

    let inv = rule.invert_mask;
    let idx = usize::from(rule.rule_idx);

    if (present & RULE_PRED_DPORT) != 0 {
        let dport = u16::from_be(input.pkt.key.dport_be);
        let hit = dport >= rule.dport_start && dport <= rule.dport_end;
        if !check_pred(hit, inv, RULE_PRED_DPORT) {
            return false;
        }
    }
    if (present & RULE_PRED_SPORT) != 0 {
        let sport = u16::from_be(input.pkt.key.sport_be);
        let hit = sport >= rule.sport_start && sport <= rule.sport_end;
        if !check_pred(hit, inv, RULE_PRED_SPORT) {
            return false;
        }
    }
    if (present & RULE_PRED_DSCP) != 0 && !check_pred(input.pkt.dscp == rule.dscp, inv, RULE_PRED_DSCP) {
        return false;
    }
    if (present & RULE_PRED_PNAME) != 0 {
        let hit = input.is_wan && (&rule.pname == input.pname);
        if !check_pred(hit, inv, RULE_PRED_PNAME) {
            return false;
        }
    }
    if (present & RULE_PRED_DADDR_SET) != 0 {
        let hit = input.daddr_bits.is_some_and(|b| b.test(idx));
        if !check_pred(hit, inv, RULE_PRED_DADDR_SET) {
            return false;
        }
    }
    if (present & RULE_PRED_SADDR_SET) != 0 {
        let hit = input.saddr_bits.is_some_and(|b| b.test(idx));
        if !check_pred(hit, inv, RULE_PRED_SADDR_SET) {
            return false;
        }
    }
    if (present & RULE_PRED_MAC_SET) != 0 {
        let hit = input.mac_bits.is_some_and(|b| b.test(idx));
        if !check_pred(hit, inv, RULE_PRED_MAC_SET) {
            return false;
        }
    }
    if (present & RULE_PRED_DOMAIN_SET) != 0 {
        let hit = input.domain_bits.is_some_and(|b| b.test(idx));
        if !check_pred(hit, inv, RULE_PRED_DOMAIN_SET) {
            return false;
        }
    }

    true
}
