// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Linux >= 6.12 LTS+ `xdp.frags` Multi-Buffer LAN fastpath backed by shared `BPF_MAP_TYPE_ARENA`
//! `O(1)`-state `bpf_loop(8, ...)` Krapivin (2025) `ArenaConnFunnel` and optional `bpf_fib_lookup`.

#![no_std]
#![no_main]
#![forbid(unsafe_op_in_unsafe_fn)]

use aya_ebpf::{
    EbpfContext as _,
    bindings::{
        BPF_FIB_LKUP_RET_SUCCESS, bpf_fib_lookup as BpfFibLookup,
        xdp_action::{XDP_DROP, XDP_PASS},
    },
    btf_maps::PerCpuArray,
    helpers::{bpf_fib_lookup, bpf_redirect, bpf_xdp_load_bytes},
    macros::{btf_map, xdp},
    programs::XdpContext,
};
use dae_abi::{
    ARENA_STAT_FIB_REDIRECTS, ARENA_STAT_XDP_DROP, ARENA_SUPERBLOCK_OFFSET, BPF_F_MMAPABLE_FLAG,
    BPF_MAP_TYPE_ARENA_ID, DAE_ARENA_PAGES, OUTBOUND_BLOCK, OUTBOUND_DIRECT,
};
use dae_ebpf_common::{
    ArenaFunnelScratch, ETH_HLEN, ParsedPacket, anchor_arena_map, bpf_arena_atomic_add_u64,
    bpf_arena_load_u8, bpf_arena_lookup_conn_sc, parse_packet_direct, superblock_stat_offset,
};

#[repr(C)]
struct LegacyArenaMapDef {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    id: u32,
    pinning: u32,
}

#[unsafe(link_section = "maps")]
#[unsafe(no_mangle)]
static DAE_ARENA: LegacyArenaMapDef = LegacyArenaMapDef {
    map_type: BPF_MAP_TYPE_ARENA_ID,
    key_size: 0,
    value_size: 0,
    max_entries: DAE_ARENA_PAGES as u32,
    map_flags: BPF_F_MMAPABLE_FLAG,
    id: 0,
    pinning: 0,
};

#[btf_map]
static ARENA_SCRATCH: PerCpuArray<ArenaFunnelScratch, 1> = PerCpuArray::new();

#[btf_map]
static XDP_HDR_BUF: PerCpuArray<[u8; 128], 1> = PerCpuArray::new();

#[inline(always)]
fn parse_xdp_linear_buf(ctx: &XdpContext, buf: &[u8; 128], out: &mut ParsedPacket) -> bool {
    let mut off: usize = ETH_HLEN;
    let mut ethertype = u16::from_be_bytes([buf[12], buf[13]]);
    if ethertype == 0x8100 || ethertype == 0x88a8 {
        ethertype = u16::from_be_bytes([buf[16], buf[17]]);
        off = ETH_HLEN + 4;
    }
    let (l4_off, l4proto, is_v4) = if ethertype == 0x0800 {
        let ver_ihl = if off == ETH_HLEN { buf[14] } else { buf[18] };
        if (ver_ihl >> 4) != 4 {
            return false;
        }
        let ihl = ((ver_ihl & 0x0f) as usize) * 4;
        if ihl < 20 {
            return false;
        }
        let (proto, sip_bytes, dip_bytes) = if off == ETH_HLEN {
            (
                buf[23],
                [buf[26], buf[27], buf[28], buf[29]],
                [buf[30], buf[31], buf[32], buf[33]],
            )
        } else {
            (
                buf[27],
                [buf[30], buf[31], buf[32], buf[33]],
                [buf[34], buf[35], buf[36], buf[37]],
            )
        };
        if proto != dae_ebpf_common::IPPROTO_TCP && proto != dae_ebpf_common::IPPROTO_UDP {
            return false;
        }
        out.key.sip = dae_abi::Ip6AddrBytes::from_ipv4_be(u32::from_ne_bytes(sip_bytes));
        out.key.dip = dae_abi::Ip6AddrBytes::from_ipv4_be(u32::from_ne_bytes(dip_bytes));
        out.ipver_mask = dae_abi::IPVER_MASK_V4;
        (off + ihl, proto, true)
    } else if ethertype == dae_ebpf_common::ETH_P_IPV6 {
        let proto = if off == ETH_HLEN { buf[20] } else { buf[24] };
        if proto != dae_ebpf_common::IPPROTO_TCP && proto != dae_ebpf_common::IPPROTO_UDP {
            return false;
        }
        let mut s = [0u8; 16];
        let mut d = [0u8; 16];
        if off == ETH_HLEN {
            s.copy_from_slice(&buf[22..38]);
            d.copy_from_slice(&buf[38..54]);
        } else {
            s.copy_from_slice(&buf[26..42]);
            d.copy_from_slice(&buf[42..58]);
        }
        out.key.sip = dae_abi::Ip6AddrBytes::from_ipv6_octets(s);
        out.key.dip = dae_abi::Ip6AddrBytes::from_ipv6_octets(d);
        out.ipver_mask = dae_abi::IPVER_MASK_V6;
        (off + 40, proto, false)
    } else {
        return false;
    };
    let _ = is_v4;
    let mut ports = [0u8; 4];
    if unsafe { bpf_xdp_load_bytes(ctx.as_ptr().cast(), l4_off as u32, ports.as_mut_ptr().cast(), 4) } != 0 {
        return false;
    }
    out.key.sport_be = u16::from_ne_bytes([ports[0], ports[1]]);
    out.key.dport_be = u16::from_ne_bytes([ports[2], ports[3]]);
    out.key.l4proto = l4proto;
    true
}

#[inline(always)]
fn parse_xdp_packet_frags(ctx: &XdpContext, out: &mut ParsedPacket) -> bool {
    if let Some(pkt) = parse_packet_direct(ctx.data(), ctx.data_end(), ETH_HLEN) {
        *out = pkt;
        return true;
    }
    let Some(buf_ptr) = XDP_HDR_BUF.get_ptr_mut(0) else {
        return false;
    };
    let rc = unsafe { bpf_xdp_load_bytes(ctx.as_ptr().cast(), 0, buf_ptr.cast(), 128) };
    if rc != 0 {
        return false;
    }
    let buf = unsafe { &*buf_ptr };
    parse_xdp_linear_buf(ctx, buf, out)
}

#[xdp(frags)]
pub fn xdp_lan_fastpath(ctx: XdpContext) -> u32 {
    anchor_arena_map(core::ptr::from_ref(&DAE_ARENA));
    let Some(sc_ptr) = ARENA_SCRATCH.get_ptr_mut(0) else {
        return XDP_PASS;
    };
    let sc = unsafe { &mut *sc_ptr };
    let mut pkt: ParsedPacket = unsafe { core::mem::zeroed() };
    if !parse_xdp_packet_frags(&ctx, &mut pkt) {
        return XDP_PASS;
    }

    if unsafe { bpf_arena_lookup_conn_sc(sc, &pkt.key) } {
        let meta = sc.conn_state.meta;
        if meta.has_routing != 0 && meta.outbound == OUTBOUND_BLOCK {
            unsafe { bpf_arena_atomic_add_u64(superblock_stat_offset(ARENA_STAT_XDP_DROP), 1) };
            return XDP_DROP;
        }
        let fib_flag = unsafe { bpf_arena_load_u8(ARENA_SUPERBLOCK_OFFSET + 20) };
        if fib_flag != 0 && meta.has_routing != 0 && meta.outbound == OUTBOUND_DIRECT {
            let mut fib: BpfFibLookup = unsafe { core::mem::zeroed() };
            fib.family = if pkt.ipver_mask == dae_abi::IPVER_MASK_V4 {
                2
            } else {
                10
            };
            fib.l4_protocol = pkt.key.l4proto;
            fib.sport = pkt.key.sport_be;
            fib.dport = pkt.key.dport_be;
            fib.ifindex = unsafe { (*ctx.ctx).ingress_ifindex };
            if fib.family == 2 {
                fib.__bindgen_anon_3.ipv4_src = pkt.key.sip.words[3];
                fib.__bindgen_anon_4.ipv4_dst = pkt.key.dip.words[3];
            } else {
                fib.__bindgen_anon_3.ipv6_src = pkt.key.sip.words;
                fib.__bindgen_anon_4.ipv6_dst = pkt.key.dip.words;
            }
            let rc = unsafe {
                bpf_fib_lookup(
                    ctx.as_ptr().cast(),
                    core::ptr::from_mut(&mut fib),
                    core::mem::size_of::<BpfFibLookup>() as i32,
                    0,
                )
            };
            if rc == BPF_FIB_LKUP_RET_SUCCESS as i64 && ctx.data() + ETH_HLEN <= ctx.data_end() {
                let eth = ctx.data() as *mut u8;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        fib.__bindgen_anon_6.__bindgen_anon_2.dmac.as_ptr(),
                        eth,
                        6,
                    );
                    core::ptr::copy_nonoverlapping(
                        fib.__bindgen_anon_6.__bindgen_anon_2.smac.as_ptr(),
                        eth.add(6),
                        6,
                    );
                    bpf_arena_atomic_add_u64(superblock_stat_offset(ARENA_STAT_FIB_REDIRECTS), 1);
                    return bpf_redirect(fib.ifindex, 0) as u32;
                }
            }
        }
    }
    XDP_PASS
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
