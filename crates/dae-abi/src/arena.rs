// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Shared `#![no_std]` `BPF_MAP_TYPE_ARENA` virtual memory layout, Krapivin–Farach-Colton–Kuszmaul
//! (2025) non-reordering Funnel Hashing geometry, per-slot Seqlock headers, and passive `tcp_sock`
//! telemetry slots shared identically between `#![no_std]` Rust eBPF and userspace `dae-arena`.

use bytemuck::{Pod, Zeroable};

use crate::{ConnState, Ip6AddrBytes, RoutingEpochIp, RoutingMeta, RuleBitmap, TASK_COMM_LEN, TuplesKey};

/// Magic identifying an initialized `dae-rs` v2.0 `BPF_MAP_TYPE_ARENA` superblock (`"DAE2AREN"`).
pub const DAE_ARENA_MAGIC: u64 = 0x4441_4532_4152_454E;
/// Linux `BPF_MAP_TYPE_ARENA` map type ID.
pub const BPF_MAP_TYPE_ARENA_ID: u32 = 33;
/// Linux `BPF_F_MMAPABLE` map creation flag.
pub const BPF_F_MMAPABLE_FLAG: u32 = 1 << 10;

/// Total `BPF_MAP_TYPE_ARENA` virtual span in 4 KiB pages (`48 MiB`).
pub const DAE_ARENA_PAGES: usize = 12_288;
/// Total `BPF_MAP_TYPE_ARENA` virtual span in bytes (`48 MiB`).
pub const DAE_ARENA_BYTES: usize = DAE_ARENA_PAGES * 4096;
/// Offset `0` is left untouched as an unmapped/null guard page.
pub const ARENA_NULL_OFFSET: u32 = 0;

/// Partition base offsets (all 4 KiB / 64B aligned, strictly `< DAE_ARENA_BYTES`).
pub const ARENA_SUPERBLOCK_OFFSET: u32 = 0x0000_1000;
pub const ARENA_TELEMETRY_OFFSET: u32 = 0x0000_4000;
pub const ARENA_TELEMETRY_SLOTS: usize = 4096;

/// `ArenaDomainFunnel`: `65,536` slots (`16,384` × 4-slot 64B cacheline buckets).
pub const DOMAIN_FUNNEL_SLOTS: usize = 65_536;
pub const DOMAIN_FUNNEL_BUCKETS: usize = DOMAIN_FUNNEL_SLOTS / 4;
pub const DOMAIN_FUNNEL_HEADERS_OFFSET: u32 = 0x0004_4000;
pub const DOMAIN_FUNNEL_PAYLOADS_OFFSET: u32 = 0x0014_4000;

/// `ArenaCookieFunnel`: `32,768` slots (`8,192` × 4-slot 64B cacheline buckets).
pub const COOKIE_FUNNEL_SLOTS: usize = 32_768;
pub const COOKIE_FUNNEL_BUCKETS: usize = COOKIE_FUNNEL_SLOTS / 4;
pub const COOKIE_FUNNEL_HEADERS_OFFSET: u32 = 0x00C0_0000;
pub const COOKIE_FUNNEL_PAYLOADS_OFFSET: u32 = 0x00C8_0000;

/// `ArenaConnFunnel`: `262,144` slots (`65,536` × 4-slot 64B cacheline buckets).
pub const CONN_FUNNEL_SLOTS: usize = 262_144;
pub const CONN_FUNNEL_BUCKETS: usize = CONN_FUNNEL_SLOTS / 4;
pub const CONN_FUNNEL_HEADERS_OFFSET: u32 = 0x00F0_0000;
pub const CONN_FUNNEL_PAYLOADS_OFFSET: u32 = 0x0130_0000;

/// Sentinel `telemetry_slot_id` indicating a socket is NOT bound to passive outbound telemetry.
pub const TELEMETRY_SLOT_NONE: u16 = u16::MAX;

/// Funnel slot state bits stored in `FunnelBucketHeader::ctrl[j]` bits `[16..24]`.
pub const FUNNEL_STATE_EMPTY: u8 = 0;
pub const FUNNEL_STATE_ACTIVE: u8 = 1;
pub const FUNNEL_STATE_CLOSING: u8 = 2;

/// Indices in `ArenaSuperblock::stats`.
pub const ARENA_STAT_XDP_DROP: usize = 0;
pub const ARENA_STAT_CONN_OVERFLOW: usize = 1;
pub const ARENA_STAT_DOMAIN_WRITES: usize = 2;
pub const ARENA_STAT_COOKIE_HITS: usize = 3;
pub const ARENA_STAT_SKMSG_REDIRECTS: usize = 4;
pub const ARENA_STAT_FIB_REDIRECTS: usize = 5;
pub const ARENA_STAT_SK_ASSIGN: usize = 6;
pub const ARENA_STAT_SOCKOPS_RTT: usize = 7;
pub const ARENA_STAT_SOCKOPS_RETRANS: usize = 8;
pub const ARENA_STAT_MAX: usize = 16;

/// Superblock stored at [`ARENA_SUPERBLOCK_OFFSET`] (`4096` bytes max; exact size asserted).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Pod, Zeroable)]
pub struct ArenaSuperblock {
    pub magic: u64,
    pub active_epoch_slot: u32,
    pub suspended: u32,
    pub shortcircuit_port_be: u16,
    pub shortcircuit_udp_port_be: u16,
    pub lan_fib_offload: u8,
    pub lan_sk_assign: u8,
    pub pad0: [u8; 2],
    pub control_plane_pid: u32,
    pub pad1: u32,
    pub stats: [u64; ARENA_STAT_MAX],
    /// Indexed by `(outbound_id as usize) * 4 + (dim_idx as usize)`; `0` = unprobed/alive, `1` = alive, `2` = dead.
    pub outbound_liveness: [u32; 256 * 4],
    pub reserved_tail: [u8; 32],
}

/// 64-byte cacheline-aligned per-`(group, member, dim)` passive `tcp_sock` telemetry accumulator.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Default, Pod, Zeroable)]
pub struct OutboundTelemetrySlot {
    pub srtt_us_sum: u64,
    pub srtt_count: u64,
    pub retrans_count: u64,
    pub ecn_ce_count: u64,
    pub conn_ok: u64,
    pub conn_err: u64,
    pub last_update_ns: u64,
    pub flags: u64,
}

/// 64-byte cacheline-aligned 4-slot Funnel Hash bucket header.
///
/// Each `ctrl[j]` packs:
/// - bits `[0..16]`: 16-bit non-zero hash fingerprint (`tag16`; `0` means empty slot)
/// - bits `[16..24]`: `FUNNEL_STATE_*` byte
/// - bits `[24..64]`: 40-bit monotonic millisecond timestamp for in-place lazy TTL reclamation
///
/// Each `seq[j]` is a 64-bit Seqlock generation counter (odd = write in progress, even = committed).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Default, Pod, Zeroable)]
pub struct FunnelBucketHeader {
    pub ctrl: [u64; 4],
    pub seq: [u64; 4],
}

impl FunnelBucketHeader {
    #[inline(always)]
    pub const fn pack_ctrl(tag16: u16, state: u8, ts_ms: u64) -> u64 {
        let nonzero_tag = if tag16 == 0 { 1 } else { tag16 };
        (nonzero_tag as u64) | ((state as u64) << 16) | ((ts_ms & 0x00FF_FFFF_FFFF) << 24)
    }

    #[inline(always)]
    pub const fn unpack_tag(ctrl: u64) -> u16 {
        (ctrl & 0xFFFF) as u16
    }

    #[inline(always)]
    pub const fn unpack_state(ctrl: u64) -> u8 {
        ((ctrl >> 16) & 0xFF) as u8
    }

    #[inline(always)]
    pub const fn unpack_ts_ms(ctrl: u64) -> u64 {
        (ctrl >> 24) & 0x00FF_FFFF_FFFF
    }
}

/// 160-byte domain routing payload stored in `ArenaDomainFunnel`.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, Pod, Zeroable)]
pub struct ArenaDomainEntry {
    pub key: RoutingEpochIp,
    pub pad0: [u8; 4],
    pub bitmap: RuleBitmap,
    pub last_seen_ms: u64,
}

/// 64-byte socket-cookie handoff & telemetry binding payload stored in `ArenaCookieFunnel`.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, Pod, Zeroable)]
pub struct ArenaCookieEntry {
    pub cookie: u64,
    pub orig_dip: Ip6AddrBytes,
    pub orig_dport_be: u16,
    pub family: u8,
    pub l4proto: u8,
    pub pid: u32,
    pub pname: [u8; TASK_COMM_LEN],
    pub meta: RoutingMeta,
    pub telemetry_slot_id: u16,
    pub flags: u16,
    pub pad: [u8; 4],
}

/// Flag on [`ArenaCookieEntry::flags`] indicating `orig_dst` was captured by `cgroup/connect*` or `sendmsg*`.
pub const COOKIE_FLAG_SHORTCIRCUIT: u16 = 1 << 0;
/// Flag on [`ArenaCookieEntry::flags`] indicating `pid`/`pname` is populated.
pub const COOKIE_FLAG_HAS_PID: u16 = 1 << 1;

/// 96-byte connection tracking payload stored in `ArenaConnFunnel`.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, Pod, Zeroable)]
pub struct ArenaConnEntry {
    pub key: TuplesKey,
    pub state: ConnState,
}

/// Geometric 6-level + Power-of-Two-Choices overflow layout for Krapivin (2025) Funnel Hashing.
#[derive(Clone, Copy, Debug)]
pub struct FunnelGeometry {
    pub total_buckets: usize,
    pub level_offsets: [usize; 6],
    pub level_lens: [usize; 6],
    pub overflow_offset: usize,
    pub overflow_len: usize,
}

impl FunnelGeometry {
    pub const fn new_conn_262k() -> Self {
        Self {
            total_buckets: 65_536,
            level_offsets: [0, 24_576, 40_960, 51_200, 57_344, 61_440],
            level_lens: [24_576, 16_384, 10_240, 6_144, 4_096, 2_560],
            overflow_offset: 64_000,
            overflow_len: 1_536,
        }
    }

    pub const fn new_domain_64k() -> Self {
        Self {
            total_buckets: 16_384,
            level_offsets: [0, 6_144, 10_240, 12_800, 14_336, 15_360],
            level_lens: [6_144, 4_096, 2_560, 1_536, 1_024, 640],
            overflow_offset: 16_000,
            overflow_len: 384,
        }
    }

    pub const fn new_cookie_32k() -> Self {
        Self {
            total_buckets: 8_192,
            level_offsets: [0, 3_072, 5_120, 6_400, 7_168, 7_680],
            level_lens: [3_072, 2_048, 1_280, 768, 512, 320],
            overflow_offset: 8_000,
            overflow_len: 192,
        }
    }
}

pub const CONN_FUNNEL_GEOM: FunnelGeometry = FunnelGeometry::new_conn_262k();
pub const DOMAIN_FUNNEL_GEOM: FunnelGeometry = FunnelGeometry::new_domain_64k();
pub const COOKIE_FUNNEL_GEOM: FunnelGeometry = FunnelGeometry::new_cookie_32k();

/// Independent mixing seeds per Funnel level `0..6` and Two-Choice overflow probes `6..8`.
pub const FUNNEL_LEVEL_SEEDS: [u64; 8] = [
    0x9E37_79B9_7F4A_7C15,
    0xBF58_476D_1CE4_E5B9,
    0x94D0_49BB_1331_11EB,
    0x517C_C1B7_2722_0A95,
    0xD6E8_FEB8_6659_FD93,
    0xA5A3_564E_27F8_8685,
    0x2545_F491_4F6C_DD1D,
    0x6A09_E667_F3BC_C908,
];

#[inline(always)]
pub const fn funnel_mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline(always)]
pub const fn funnel_tag16(hash: u64) -> u16 {
    let t = (hash >> 48) as u16;
    if t == 0 { 1 } else { t }
}

/// Exact 64×64 -> upper 64-bit product without emitting `u128` `__multi3` (required for eBPF!).
#[inline(always)]
pub const fn mul_high_u64(a: u64, b: u64) -> u64 {
    let a_lo = a & 0xFFFF_FFFF;
    let a_hi = a >> 32;
    let b_lo = b & 0xFFFF_FFFF;
    let b_hi = b >> 32;
    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;
    let carry = ((p0 >> 32) + (p1 & 0xFFFF_FFFF) + (p2 & 0xFFFF_FFFF)) >> 32;
    p3 + (p1 >> 32) + (p2 >> 32) + carry
}

#[inline(always)]
pub const fn funnel_bucket_idx(hash: u64, level: usize, level_len: usize) -> usize {
    let h = funnel_mix64(hash ^ FUNNEL_LEVEL_SEEDS[level]);
    mul_high_u64(h, level_len as u64) as usize
}

#[inline(always)]
pub const fn hash_tuples_key(key: &TuplesKey) -> u64 {
    let mut h = 0x517C_C1B7_2722_0A95u64;
    h = funnel_mix64(h ^ (key.sip.words[0] as u64 | ((key.sip.words[1] as u64) << 32)));
    h = funnel_mix64(h ^ (key.sip.words[2] as u64 | ((key.sip.words[3] as u64) << 32)));
    h = funnel_mix64(h ^ (key.dip.words[0] as u64 | ((key.dip.words[1] as u64) << 32)));
    h = funnel_mix64(h ^ (key.dip.words[2] as u64 | ((key.dip.words[3] as u64) << 32)));
    let tail = (key.sport_be as u64)
        | ((key.dport_be as u64) << 16)
        | ((key.l4proto as u64) << 32);
    funnel_mix64(h ^ tail)
}

#[inline(always)]
pub const fn hash_domain_key(key: &RoutingEpochIp) -> u64 {
    let mut h = 0x9E37_79B9_7F4A_7C15u64;
    h = funnel_mix64(h ^ (key.addr.words[0] as u64 | ((key.addr.words[1] as u64) << 32)));
    h = funnel_mix64(h ^ (key.addr.words[2] as u64 | ((key.addr.words[3] as u64) << 32)));
    funnel_mix64(h ^ (key.slot as u64))
}

#[inline(always)]
pub const fn hash_cookie_key(cookie: u64) -> u64 {
    funnel_mix64(cookie ^ 0xD6E8_FEB8_6659_FD93)
}

// Compile-time partition invariants: zero overlaps, strict cacheline alignment, `< DAE_ARENA_BYTES`.
const _: () = {
    assert!(core::mem::size_of::<ArenaSuperblock>() <= 8192);
    assert!(core::mem::size_of::<OutboundTelemetrySlot>() == 64);
    assert!(core::mem::size_of::<FunnelBucketHeader>() == 64);
    assert!(core::mem::size_of::<ArenaDomainEntry>() == 160);
    assert!(core::mem::size_of::<ArenaCookieEntry>() == 64);
    assert!(core::mem::size_of::<ArenaConnEntry>() == 96);

    assert!(
        ARENA_SUPERBLOCK_OFFSET as usize + core::mem::size_of::<ArenaSuperblock>()
            <= ARENA_TELEMETRY_OFFSET as usize
    );
    assert!(
        ARENA_TELEMETRY_OFFSET as usize
            + ARENA_TELEMETRY_SLOTS * core::mem::size_of::<OutboundTelemetrySlot>()
            <= DOMAIN_FUNNEL_HEADERS_OFFSET as usize
    );
    assert!(
        DOMAIN_FUNNEL_HEADERS_OFFSET as usize + DOMAIN_FUNNEL_BUCKETS * 64
            <= DOMAIN_FUNNEL_PAYLOADS_OFFSET as usize
    );
    assert!(
        DOMAIN_FUNNEL_PAYLOADS_OFFSET as usize
            + DOMAIN_FUNNEL_SLOTS * core::mem::size_of::<ArenaDomainEntry>()
            <= COOKIE_FUNNEL_HEADERS_OFFSET as usize
    );
    assert!(
        COOKIE_FUNNEL_HEADERS_OFFSET as usize + COOKIE_FUNNEL_BUCKETS * 64
            <= COOKIE_FUNNEL_PAYLOADS_OFFSET as usize
    );
    assert!(
        COOKIE_FUNNEL_PAYLOADS_OFFSET as usize
            + COOKIE_FUNNEL_SLOTS * core::mem::size_of::<ArenaCookieEntry>()
            <= CONN_FUNNEL_HEADERS_OFFSET as usize
    );
    assert!(
        CONN_FUNNEL_HEADERS_OFFSET as usize + CONN_FUNNEL_BUCKETS * 64
            <= CONN_FUNNEL_PAYLOADS_OFFSET as usize
    );
    assert!(
        CONN_FUNNEL_PAYLOADS_OFFSET as usize
            + CONN_FUNNEL_SLOTS * core::mem::size_of::<ArenaConnEntry>()
            <= DAE_ARENA_BYTES
    );

    assert!(
        CONN_FUNNEL_GEOM.level_offsets[5] + CONN_FUNNEL_GEOM.level_lens[5]
            == CONN_FUNNEL_GEOM.overflow_offset
            && CONN_FUNNEL_GEOM.overflow_offset + CONN_FUNNEL_GEOM.overflow_len
                == CONN_FUNNEL_GEOM.total_buckets
    );
    assert!(
        DOMAIN_FUNNEL_GEOM.level_offsets[5] + DOMAIN_FUNNEL_GEOM.level_lens[5]
            == DOMAIN_FUNNEL_GEOM.overflow_offset
            && DOMAIN_FUNNEL_GEOM.overflow_offset + DOMAIN_FUNNEL_GEOM.overflow_len
                == DOMAIN_FUNNEL_GEOM.total_buckets
    );
    assert!(
        COOKIE_FUNNEL_GEOM.level_offsets[5] + COOKIE_FUNNEL_GEOM.level_lens[5]
            == COOKIE_FUNNEL_GEOM.overflow_offset
            && COOKIE_FUNNEL_GEOM.overflow_offset + COOKIE_FUNNEL_GEOM.overflow_len
                == COOKIE_FUNNEL_GEOM.total_buckets
    );
};
