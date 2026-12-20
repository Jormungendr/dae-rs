// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Single-source `#![no_std]` kernel/userspace ABI contract for `dae-rs`.
//!
//! Every map key, map value, `.rodata` parameter block, and ring-buffer event shared between
//! `dae-ebpf-*` and `dae-control` lives here with `#[repr(C)]`, explicit zeroed padding, and
//! compile-time `bytemuck::{Pod, Zeroable}` + `size_of` assertions—eliminating C/Go codegen drift
//! and uninitialized struct-tail BPF hash misses.

#![cfg_attr(not(test), no_std)]

pub mod arena;
pub use arena::*;

use bytemuck::{Pod, Zeroable};

/// Double-buffered routing epoch slots (`0` and `1`) for lock-free atomic hot reload.
pub const ROUTING_EPOCH_SLOT_NUM: usize = 2;
/// Encoded "unknown" epoch slot stored in `ConnState` / `RoutingResult` (`1` = slot 0, `2` = slot 1).
pub const ROUTING_EPOCH_SLOT_UNKNOWN: u8 = 0;

/// Maximum compiled routing rules per epoch (1,024 bits = 32 × `u32` words).
pub const MAX_RULES_PER_EPOCH: usize = 1024;
/// Number of `u32` words in a 1,024-rule hit bitmap.
pub const RULE_BITMAP_WORDS: usize = MAX_RULES_PER_EPOCH / 32;
/// Maximum deduplicated IP/MAC prefix-group bitmaps per epoch.
pub const MAX_LPM_BITMAP_GROUPS: usize = 16384;
/// Maximum entries per merged LPM trie (`daddr`, `saddr`, `mac`).
pub const MAX_MERGED_LPM_ENTRIES: usize = 524_288;
/// Maximum tracked concurrent TCP/UDP flows in `CONN_STATE`.
pub const DEFAULT_MAX_CONN_STATE_ENTRIES: usize = 262_144;
/// Maximum tracked L2 reply bindings in `REDIRECT_TRACK`.
pub const MAX_REDIRECT_TRACK_ENTRIES: usize = 65_536;
/// Maximum first-packet routing handoff entries between kernel and userspace TPROXY listeners.
pub const MAX_ROUTING_HANDOFF_ENTRIES: usize = 65_536;
/// Maximum `socket_cookie -> (pid, pname)` entries populated by cgroup v2 hooks.
pub const MAX_COOKIE_PID_ENTRIES: usize = 65_536;
/// Maximum `(epoch_slot, ip) -> RuleBitmap` entries populated by `dae-dns`.
pub const MAX_DOMAIN_ROUTING_ENTRIES: usize = ROUTING_EPOCH_SLOT_NUM * 65_536;
/// Maximum concurrent `SOCKHASH` kernel-offloaded TCP relay pairs (`2` sockets per session).
pub const MAX_TCP_OFFLOAD_SESSIONS: usize = 16_384;
/// Ring buffer byte capacity for advisory dataplane events (`256 KiB`).
pub const EVENT_RINGBUF_BYTES: usize = 256 * 1024;

/// Kernel `task_struct->comm` / extracted binary basename length.
pub const TASK_COMM_LEN: usize = 16;
/// `skb->mark` and `skb->cb[0]` sentinel used across `dae0 <-> dae0peer` (`table 2023`).
pub const TPROXY_MARK: u32 = 0x0800_0000;

/// Built-in outbound IDs (`0..=251` are user-defined dialer groups; `0` and `1` reserved).
pub const OUTBOUND_DIRECT: u8 = 0x00;
pub const OUTBOUND_BLOCK: u8 = 0x01;
pub const OUTBOUND_MUST_RULES: u8 = 0xFC;
pub const OUTBOUND_CONTROL_PLANE_ROUTING: u8 = 0xFD;

/// L4 protocol bitmask values used in [`CompactRule::l4_proto_mask`].
pub const L4_MASK_TCP: u8 = 1 << 0;
pub const L4_MASK_UDP: u8 = 1 << 1;
pub const L4_MASK_ANY: u8 = L4_MASK_TCP | L4_MASK_UDP;

/// IP family bitmask values used in [`CompactRule::ip_version_mask`].
pub const IPVER_MASK_V4: u8 = 1 << 0;
pub const IPVER_MASK_V6: u8 = 1 << 1;
pub const IPVER_MASK_ANY: u8 = IPVER_MASK_V4 | IPVER_MASK_V6;

/// Bit flags controlling active set/scalar predicates and inversion (`!`) in [`CompactRule`].
pub const RULE_PRED_DADDR_SET: u16 = 1 << 0;
pub const RULE_PRED_SADDR_SET: u16 = 1 << 1;
pub const RULE_PRED_MAC_SET: u16 = 1 << 2;
pub const RULE_PRED_DOMAIN_SET: u16 = 1 << 3;
pub const RULE_PRED_DPORT: u16 = 1 << 4;
pub const RULE_PRED_SPORT: u16 = 1 << 5;
pub const RULE_PRED_PNAME: u16 = 1 << 6;
pub const RULE_PRED_DSCP: u16 = 1 << 7;
pub const RULE_FLAG_MUST: u16 = 1 << 8;
pub const RULE_FLAG_FALLBACK: u16 = 1 << 9;

/// TCP flow lifecycle states recorded in [`ConnState::tcp_state`].
pub const TCP_STATE_ACTIVE: u8 = 0;
pub const TCP_STATE_CLOSING: u8 = 1;

/// Dataplane per-CPU counter indices in `BPF_STATS`.
pub const BPF_STAT_UDP_CONN_OVERFLOW: u32 = 0;
pub const BPF_STAT_TCP_CONN_OVERFLOW: u32 = 1;
pub const BPF_STAT_REDIRECT_OVERFLOW: u32 = 2;
pub const BPF_STAT_REDIRECT_UPDATE_FAILED: u32 = 3;
pub const BPF_STAT_REDIRECT_REBIND_REJECTED: u32 = 4;
pub const BPF_STAT_SYN_REBIND_REJECTED: u32 = 5;
pub const BPF_STAT_STATELESS_TCP_PASSTHROUGH: u32 = 6;
pub const BPF_STAT_FRAG_TAIL_PASSED: u32 = 7;
pub const BPF_STAT_PARSE_UNSUPPORTED_L4: u32 = 8;
pub const BPF_STAT_UNSOLICITED_UDP_SEEN: u32 = 9;
pub const BPF_STAT_EVENT_DROP: u32 = 10;
pub const BPF_STAT_XDP_BLOCK_DROPPED: u32 = 11;
pub const BPF_STAT_MAX: usize = 12;

/// Direct pass-through accounting indices in `DIRECT_STATS`.
pub const DIRECT_STATS_UPLOAD: u32 = 0;
pub const DIRECT_STATS_DOWNLOAD: u32 = 1;
pub const DIRECT_STATS_KEY_NUM: usize = 2;

/// Ring-buffer event kind emitted to userspace.
pub const DAE_EVENT_BLOCKED: u32 = 0;
pub const DAE_EVENT_UDP_CONN_OVERFLOW: u32 = 1;
pub const DAE_EVENT_TCP_CONN_OVERFLOW: u32 = 2;
pub const DAE_EVENT_BLOCKED_NOT_ALIVE: u32 = 3;
pub const DAE_EVENT_REDIRECT_REBIND_REJECTED: u32 = 4;
pub const DAE_EVENT_SYN_REBIND_REJECTED: u32 = 5;

/// Canonical 16-byte network-order IPv6 or IPv4-mapped IPv6 (`::ffff:a.b.c.d`) address.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Pod, Zeroable)]
pub struct Ip6AddrBytes {
    pub words: [u32; 4],
}

impl Ip6AddrBytes {
    /// Wraps a network-endian IPv4 address as `::ffff:0:0/96`.
    #[inline]
    pub const fn from_ipv4_be(ipv4_be: u32) -> Self {
        Self {
            words: [0, 0, u32::from_be(0x0000_ffff), ipv4_be],
        }
    }

    /// Wraps raw 16-byte network-order IPv6 octets.
    #[inline]
    pub const fn from_ipv6_octets(octets: [u8; 16]) -> Self {
        Self {
            words: [
                u32::from_ne_bytes([octets[0], octets[1], octets[2], octets[3]]),
                u32::from_ne_bytes([octets[4], octets[5], octets[6], octets[7]]),
                u32::from_ne_bytes([octets[8], octets[9], octets[10], octets[11]]),
                u32::from_ne_bytes([octets[12], octets[13], octets[14], octets[15]]),
            ],
        }
    }

    #[inline]
    pub const fn as_octets(&self) -> [u8; 16] {
        let w0 = self.words[0].to_ne_bytes();
        let w1 = self.words[1].to_ne_bytes();
        let w2 = self.words[2].to_ne_bytes();
        let w3 = self.words[3].to_ne_bytes();
        [
            w0[0], w0[1], w0[2], w0[3], w1[0], w1[1], w1[2], w1[3], w2[0], w2[1], w2[2], w2[3],
            w3[0], w3[1], w3[2], w3[3],
        ]
    }

    #[inline]
    pub const fn is_ipv4_mapped(&self) -> bool {
        self.words[0] == 0 && self.words[1] == 0 && self.words[2] == u32::from_be(0x0000_ffff)
    }
}

/// 40-byte five-tuple key with explicit zeroed tail padding (`0` implicit padding holes).
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Pod, Zeroable)]
pub struct TuplesKey {
    pub sip: Ip6AddrBytes,
    pub dip: Ip6AddrBytes,
    /// Network-endian (`__be16`) source port.
    pub sport_be: u16,
    /// Network-endian (`__be16`) destination port.
    pub dport_be: u16,
    pub l4proto: u8,
    pub pad: [u8; 3],
}

impl TuplesKey {
    #[inline]
    pub const fn reverse(&self) -> Self {
        Self {
            sip: self.dip,
            dip: self.sip,
            sport_be: self.dport_be,
            dport_be: self.sport_be,
            l4proto: self.l4proto,
            pad: [0; 3],
        }
    }
}

/// 1,024-bit rule hit bitmap (`128` bytes, `align(4)`) shared by `DOMAIN_ROUTING` and merged LPM pools.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Pod, Zeroable)]
pub struct RuleBitmap {
    pub words: [u32; RULE_BITMAP_WORDS],
}

impl Default for RuleBitmap {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl RuleBitmap {
    #[inline]
    pub const fn empty() -> Self {
        Self {
            words: [0; RULE_BITMAP_WORDS],
        }
    }

    #[inline]
    pub fn set(&mut self, rule_idx: usize) {
        if rule_idx < MAX_RULES_PER_EPOCH {
            self.words[rule_idx >> 5] |= 1u32 << (rule_idx & 31);
        }
    }

    #[inline]
    pub const fn test(&self, rule_idx: usize) -> bool {
        if rule_idx >= MAX_RULES_PER_EPOCH {
            return false;
        }
        ((self.words[rule_idx >> 5] >> (rule_idx & 31)) & 1) != 0
    }

    #[inline]
    pub fn or_assign(&mut self, rhs: &Self) {
        let mut i = 0;
        while i < RULE_BITMAP_WORDS {
            self.words[i] |= rhs.words[i];
            i += 1;
        }
    }
}

/// `(epoch_slot, ip)` key for `DOMAIN_ROUTING` (`20` bytes, `0` implicit padding).
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Pod, Zeroable)]
pub struct RoutingEpochIp {
    pub slot: u32,
    pub addr: Ip6AddrBytes,
}

/// 8-byte MAC payload used inside `aya` LPM trie keys (`prefix_len = 48`).
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Pod, Zeroable)]
pub struct MacLpmData {
    pub mac: [u8; 6],
    pub pad: [u8; 2],
}

/// 64-byte (exact single CPU cacheline, `align(8)` for BPF map compatibility) compiled rule
/// evaluated by the kernel short-circuit vector machine after 1-shot LPM + domain bitmap fetches.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct CompactRule {
    /// Rule index (`0..1024`) into the pre-fetched `daddr`/`saddr`/`mac`/`domain` [`RuleBitmap`]s.
    pub rule_idx: u16,
    /// Active predicates (`RULE_PRED_*`) and control flags (`RULE_FLAG_*`).
    pub present_mask: u16,
    /// Bitwise inversion flags (`!`) matching the lower 8 `RULE_PRED_*` bits.
    pub invert_mask: u16,
    /// Host-order destination port range `[dport_start, dport_end]` (inclusive).
    pub dport_start: u16,
    pub dport_end: u16,
    /// Host-order source port range `[sport_start, sport_end]` (inclusive).
    pub sport_start: u16,
    pub sport_end: u16,
    /// Allowed `L4_MASK_*` bits.
    pub l4_proto_mask: u8,
    /// Allowed `IPVER_MASK_*` bits.
    pub ip_version_mask: u8,
    /// Expected 6-bit DSCP value when `RULE_PRED_DSCP` is set.
    pub dscp: u8,
    /// Target outbound ID (`OUTBOUND_*` or dialer group index).
    pub outbound: u8,
    pub pad0: [u8; 2],
    /// `SO_MARK` / `skb->mark` applied on `OUTBOUND_DIRECT` or control-plane dial.
    pub mark: u32,
    /// Null-padded 16-byte process name (`pname`), compared as two `u64` words in BPF.
    pub pname: [u8; TASK_COMM_LEN],
    /// Reserved zeroed tail so `size_of::<CompactRule>() == 64` (1 cacheline).
    pub reserved: [u8; 24],
}

impl Default for CompactRule {
    fn default() -> Self {
        Self::zeroed()
    }
}

/// Atomic 8-byte routing decision word embedded inside [`ConnState`].
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct RoutingMeta {
    pub mark: u32,
    pub outbound: u8,
    pub must: u8,
    pub dscp: u8,
    pub has_routing: u8,
}

impl RoutingMeta {
    #[inline]
    pub const fn published(outbound: u8, mark: u32, must: u8, dscp: u8) -> Self {
        Self {
            mark,
            outbound,
            must,
            dscp,
            has_routing: 1,
        }
    }
}

/// 56-byte (`align(8)`) shared TCP/UDP connection-state value in `CONN_STATE`.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct ConnState {
    pub last_seen_ns: u64,
    pub meta: RoutingMeta,
    pub pid: u32,
    pub datapath_generation: u16,
    pub is_wan_ingress_direction: u8,
    pub tcp_state: u8,
    pub mac: [u8; 6],
    pub routing_epoch_slot: u8,
    pub direct_passthrough: u8,
    pub pname: [u8; TASK_COMM_LEN],
    pub pad: [u8; 8],
}

/// First-packet routing metadata handed off to userspace TPROXY listeners (`48` bytes).
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct RoutingHandoffEntry {
    pub last_seen_ns: u64,
    pub meta: RoutingMeta,
    pub pid: u32,
    pub datapath_generation: u16,
    pub routing_epoch_slot: u8,
    pub pad0: u8,
    pub mac: [u8; 6],
    pub pad1: [u8; 2],
    pub pname: [u8; TASK_COMM_LEN],
}

/// L3 source/destination pair for `REDIRECT_TRACK` (`32` bytes).
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Pod, Zeroable)]
pub struct RedirectTuple {
    pub sip: Ip6AddrBytes,
    pub dip: Ip6AddrBytes,
}

/// L2 return-path restoration entry in `REDIRECT_TRACK` (`24` bytes).
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct RedirectEntry {
    pub last_seen_ns: u64,
    pub ifindex: u32,
    pub smac: [u8; 6],
    pub dmac: [u8; 6],
}

/// Extended `REDIRECT_TRACK` entry carrying direction flag (`32` bytes).
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct TrackedRedirectEntry {
    pub base: RedirectEntry,
    pub from_wan: u8,
    pub pad: [u8; 7],
}

/// `socket_cookie -> (pid, pname)` mapping written by cgroup v2 hooks (`32` bytes).
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct PidPname {
    pub last_seen_ns: u64,
    pub pid: u32,
    pub pad: u32,
    pub pname: [u8; TASK_COMM_LEN],
}

/// `.rodata` parameter block (`PARAM`, `32` bytes) injected via `EbpfLoader::override_global`.
#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct DaeParam {
    pub tproxy_port: u32,
    pub control_plane_pid: u32,
    pub dae0_ifindex: u32,
    pub dae_netns_id: u32,
    pub dae_socket_mark: u32,
    pub dae0peer_mac: [u8; 6],
    pub use_redirect_peer: u8,
    pub has_bpf_get_current_task: u8,
    pub datapath_generation: u16,
    pub pad: [u8; 2],
}

/// `.rodata` rate-limit configuration (`EVENT_RATE`, `32` bytes).
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct DaeEventRate {
    pub window_ns: u64,
    pub redirect_rebind_stale_ns: u64,
    pub blocked_key: u32,
    pub redirect_rebind_key: u32,
    pub overflow_key: u32,
    pub syn_rebind_key: u32,
}

impl Default for DaeEventRate {
    fn default() -> Self {
        Self {
            window_ns: 1_000_000_000,
            redirect_rebind_stale_ns: 2_000_000_000,
            blocked_key: 256,
            redirect_rebind_key: 257,
            overflow_key: 258,
            syn_rebind_key: 259,
        }
    }
}

/// Per-CPU direct pass-through byte/packet counters (`16` bytes).
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct DirectStatsValue {
    pub bytes: u64,
    pub packets: u64,
}

/// Advisory dataplane event delivered via `EVENT_RINGBUF` (`72` bytes).
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct DaeEvent {
    pub timestamp_ns: u64,
    pub event_type: u32,
    pub pid: u32,
    pub pname: [u8; TASK_COMM_LEN],
    pub sip: Ip6AddrBytes,
    pub dip: Ip6AddrBytes,
    pub sport_be: u16,
    pub dport_be: u16,
    pub outbound: u8,
    pub l4proto: u8,
    pub pad: [u8; 2],
}

// Compile-time layout & alignment invariants across all architectures (x86_64, aarch64, riscv64, bpfel, bpfeb).
const _: () = {
    assert!(core::mem::size_of::<Ip6AddrBytes>() == 16);
    assert!(core::mem::size_of::<TuplesKey>() == 40);
    assert!(core::mem::size_of::<RuleBitmap>() == 128);
    assert!(core::mem::size_of::<RoutingEpochIp>() == 20);
    assert!(core::mem::size_of::<MacLpmData>() == 8);
    assert!(core::mem::size_of::<CompactRule>() == 64);
    assert!(core::mem::align_of::<CompactRule>() <= 8);
    assert!(core::mem::size_of::<RoutingMeta>() == 8);
    assert!(core::mem::size_of::<ConnState>() == 56);
    assert!(core::mem::align_of::<ConnState>() <= 8);
    assert!(core::mem::size_of::<RoutingHandoffEntry>() == 48);
    assert!(core::mem::size_of::<RedirectTuple>() == 32);
    assert!(core::mem::size_of::<TrackedRedirectEntry>() == 32);
    assert!(core::mem::size_of::<PidPname>() == 32);
    assert!(core::mem::size_of::<DaeParam>() == 32);
    assert!(core::mem::size_of::<DaeEventRate>() == 32);
    assert!(core::mem::size_of::<DirectStatsValue>() == 16);
    assert!(core::mem::size_of::<DaeEvent>() == 72);
};

#[cfg(feature = "aya-pod")]
#[expect(
    unsafe_code,
    reason = "aya::Pod is an unsafe marker trait; every type below is already verified padding-free by bytemuck::Pod"
)]
mod aya_pod_impls {
    use super::{
        CompactRule, ConnState, DaeEvent, DaeEventRate, DaeParam, DirectStatsValue, Ip6AddrBytes,
        MacLpmData, PidPname, RedirectEntry, RedirectTuple, RoutingEpochIp, RoutingHandoffEntry,
        RoutingMeta, RuleBitmap, TrackedRedirectEntry, TuplesKey,
    };

    macro_rules! impl_aya_pod {
        ($($ty:ty),+ $(,)?) => {
            $(
                // SAFETY: `$ty` derives `bytemuck::Pod + bytemuck::Zeroable`, proving at compile
                // time that it is `Copy + 'static`, has zero uninitialized padding bytes, and accepts
                // arbitrary byte patterns.
                unsafe impl aya::Pod for $ty {}
            )+
        };
    }

    impl_aya_pod!(
        Ip6AddrBytes,
        TuplesKey,
        RuleBitmap,
        RoutingEpochIp,
        MacLpmData,
        CompactRule,
        RoutingMeta,
        ConnState,
        RoutingHandoffEntry,
        RedirectTuple,
        RedirectEntry,
        TrackedRedirectEntry,
        PidPname,
        DaeParam,
        DaeEventRate,
        DirectStatsValue,
        DaeEvent,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_mapped_and_tuple_reverse_preserve_zero_padding() {
        let sip = Ip6AddrBytes::from_ipv4_be(u32::from_be_bytes([192, 168, 1, 10]));
        let dip = Ip6AddrBytes::from_ipv4_be(u32::from_be_bytes([1, 1, 1, 1]));
        assert!(sip.is_ipv4_mapped());
        assert!(dip.is_ipv4_mapped());

        let key = TuplesKey {
            sip,
            dip,
            sport_be: 54321u16.to_be(),
            dport_be: 443u16.to_be(),
            l4proto: 6,
            pad: [0; 3],
        };
        let rev = key.reverse();
        assert_eq!(rev.sip, dip);
        assert_eq!(rev.dip, sip);
        assert_eq!(rev.sport_be, 443u16.to_be());
        assert_eq!(rev.dport_be, 54321u16.to_be());
        assert_eq!(rev.pad, [0; 3]);
        assert_eq!(rev.reverse(), key);
    }

    #[test]
    fn rule_bitmap_set_test_and_or() {
        let mut a = RuleBitmap::empty();
        let mut b = RuleBitmap::empty();
        a.set(0);
        a.set(31);
        a.set(512);
        b.set(31);
        b.set(1023);
        a.or_assign(&b);

        assert!(a.test(0));
        assert!(a.test(31));
        assert!(a.test(512));
        assert!(a.test(1023));
        assert!(!a.test(1));
        assert!(!a.test(1024));
    }
}
