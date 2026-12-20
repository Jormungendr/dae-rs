// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! `#![no_std]` `BPF_MAP_TYPE_ARENA` v4 `addr_space_cast` pointer primitives and `O(1)`-state
//! `bpf_loop(8, ...)` Krapivin (2025) lock-free non-reordering Funnel Hashing operations.

use dae_abi::{
    ARENA_SUPERBLOCK_OFFSET, ARENA_TELEMETRY_OFFSET, ARENA_TELEMETRY_SLOTS, ArenaConnEntry,
    ArenaCookieEntry, ArenaDomainEntry, CONN_FUNNEL_GEOM, CONN_FUNNEL_HEADERS_OFFSET,
    CONN_FUNNEL_PAYLOADS_OFFSET, COOKIE_FUNNEL_GEOM, COOKIE_FUNNEL_HEADERS_OFFSET,
    COOKIE_FUNNEL_PAYLOADS_OFFSET, ConnState, DAE_ARENA_BYTES, DOMAIN_FUNNEL_GEOM,
    DOMAIN_FUNNEL_HEADERS_OFFSET, DOMAIN_FUNNEL_PAYLOADS_OFFSET, FUNNEL_STATE_ACTIVE,
    FUNNEL_STATE_CLOSING, FUNNEL_STATE_EMPTY, FunnelBucketHeader, FunnelGeometry,
    OutboundTelemetrySlot, RoutingEpochIp, RuleBitmap, TuplesKey, funnel_bucket_idx,
    funnel_tag16, hash_cookie_key, hash_domain_key, hash_tuples_key,
};

/// Upper bound mask keeping all relative arena offsets strictly `< DAE_ARENA_BYTES` (48 MiB).
pub const ARENA_MAX_OFFSET: u32 = DAE_ARENA_BYTES as u32;

/// Per-CPU scratch structure eliminating BPF stack bloat during `bpf_loop(8, ...)` Funnel probes.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ArenaFunnelScratch {
    pub buckets: [u32; 8],
    pub cand_ctrl: u64,
    pub now_ms: u64,
    pub ttl_ms: u64,
    pub cookie: u64,
    pub cand_b: u32,
    pub cand_lane: u32,
    pub tag: u16,
    pub found: u8,
    pub has_cand: u8,
    pub pad0: u32,
    pub dom_key: RoutingEpochIp,
    pub tuple_key: TuplesKey,
    pub conn_state: ConnState,
    pub cookie_entry: ArenaCookieEntry,
    pub domain_bitmap: RuleBitmap,
}

/// Anchors a `BPF_MAP_TYPE_ARENA` map FD inside an eBPF entry function so Linux 6.12 attaches
/// `prog->aux->arena` during verification without LLVM dead-code-eliminating the relocation.
#[cfg(target_arch = "bpf")]
#[inline(always)]
pub fn anchor_arena_map<T>(map_ptr: *const T) {
    unsafe {
        core::arch::asm!(
            "/* {0} */",
            in(reg) map_ptr,
            options(nomem, nostack),
        );
    }
}

#[cfg(not(target_arch = "bpf"))]
#[inline(always)]
pub fn anchor_arena_map<T>(map_ptr: *const T) {
    core::hint::black_box(map_ptr);
}

#[cfg(target_arch = "bpf")]
#[inline(always)]
pub unsafe fn bpf_arena_ptr<T>(rel_off: u32) -> *mut T {
    let mut ptr = rel_off as usize;
    unsafe {
        core::arch::asm!(
            "{ptr} = addr_space_cast({ptr}, 0, 1)",
            ptr = inout(reg) ptr,
            options(nomem, nostack, pure),
        );
    }
    ptr as *mut T
}

#[cfg(target_arch = "bpf")]
#[inline(always)]
pub unsafe fn bpf_arena_atomic_add_u64(rel_off: u32, delta: u64) {
    #[cfg(not(bpf_no_arena_atomics))]
    {
        let ptr = rel_off as usize;
        unsafe {
            core::arch::asm!(
                "{ptr} = addr_space_cast({ptr}, 0, 1)",
                "lock *(u64 *)({ptr} + 0) += {delta}",
                ptr = inout(reg) ptr => _,
                delta = in(reg) delta,
                options(nostack),
            );
        }
    }
    #[cfg(bpf_no_arena_atomics)]
    {
        // Kernels rejecting `BPF_ATOMIC` on `PTR_TO_ARENA` (e.g. arm64 Linux 6.12.103):
        // callers only use this helper for approximate telemetry/stat counters.
        let prev = unsafe { bpf_arena_load_u64(rel_off) };
        unsafe { bpf_arena_store_u64(rel_off, prev.wrapping_add(delta)) };
    }
}

#[cfg(target_arch = "bpf")]
#[inline(always)]
pub unsafe fn bpf_arena_load_u64(rel_off: u32) -> u64 {
    let ptr = unsafe { bpf_arena_ptr::<u64>(rel_off) };
    unsafe { core::ptr::read_volatile(ptr) }
}

#[cfg(target_arch = "bpf")]
#[inline(always)]
pub unsafe fn bpf_arena_load_u32(rel_off: u32) -> u32 {
    let ptr = unsafe { bpf_arena_ptr::<u32>(rel_off) };
    unsafe { core::ptr::read_volatile(ptr) }
}

#[cfg(target_arch = "bpf")]
#[inline(always)]
pub unsafe fn bpf_arena_load_u16(rel_off: u32) -> u16 {
    let ptr = unsafe { bpf_arena_ptr::<u16>(rel_off) };
    unsafe { core::ptr::read_volatile(ptr) }
}

#[cfg(target_arch = "bpf")]
#[inline(always)]
pub unsafe fn bpf_arena_load_u8(rel_off: u32) -> u8 {
    let ptr = unsafe { bpf_arena_ptr::<u8>(rel_off) };
    unsafe { core::ptr::read_volatile(ptr) }
}

#[cfg(target_arch = "bpf")]
#[inline(always)]
pub unsafe fn bpf_arena_store_u64(rel_off: u32, val: u64) {
    let ptr = unsafe { bpf_arena_ptr::<u64>(rel_off) };
    unsafe { core::ptr::write_volatile(ptr, val) };
}

#[cfg(all(target_arch = "bpf", not(bpf_no_arena_atomics)))]
#[inline(always)]
pub unsafe fn bpf_arena_cas_u64(rel_off: u32, expected: u64, desired: u64) -> u64 {
    let ptr = rel_off as usize;
    let prev: u64;
    unsafe {
        core::arch::asm!(
            "{ptr} = addr_space_cast({ptr}, 0, 1)",
            "r0 = cmpxchg_64({ptr} + 0, r0, {desired})",
            ptr = inout(reg) ptr => _,
            inlateout("r0") expected => prev,
            desired = in(reg) desired,
            options(nostack),
        );
    }
    prev
}

#[inline(always)]
pub const fn superblock_stat_offset(idx: usize) -> u32 {
    ARENA_SUPERBLOCK_OFFSET + 32 + (idx as u32) * 8
}

#[inline(always)]
pub const fn superblock_liveness_offset(outbound: u8, dim: usize) -> u32 {
    ARENA_SUPERBLOCK_OFFSET + 32 + 128 + ((outbound as u32) * 4 + (dim as u32)) * 4
}

#[inline(always)]
pub const fn telemetry_slot_offset(slot_id: u16) -> u32 {
    ARENA_TELEMETRY_OFFSET
        + ((slot_id as u32) & ((ARENA_TELEMETRY_SLOTS as u32) - 1))
            * (core::mem::size_of::<OutboundTelemetrySlot>() as u32)
}

#[inline(always)]
const fn bucket_ctrl_offset(headers_base: u32, bucket_idx: u32, lane: u32) -> u32 {
    headers_base + bucket_idx * 64 + lane * 8
}

#[inline(always)]
const fn bucket_seq_offset(headers_base: u32, bucket_idx: u32, lane: u32) -> u32 {
    headers_base + bucket_idx * 64 + 32 + lane * 8
}

#[inline(always)]
const fn slot_payload_offset<T>(payloads_base: u32, slot_idx: u32) -> u32 {
    payloads_base + slot_idx * (core::mem::size_of::<T>() as u32)
}

#[inline(always)]
pub fn fill_probe_buckets(dst: &mut [u32; 8], geom: &FunnelGeometry, hash: u64) {
    dst[0] = (geom.level_offsets[0] + funnel_bucket_idx(hash, 0, geom.level_lens[0])) as u32;
    dst[1] = (geom.level_offsets[1] + funnel_bucket_idx(hash, 1, geom.level_lens[1])) as u32;
    dst[2] = (geom.level_offsets[2] + funnel_bucket_idx(hash, 2, geom.level_lens[2])) as u32;
    dst[3] = (geom.level_offsets[3] + funnel_bucket_idx(hash, 3, geom.level_lens[3])) as u32;
    dst[4] = (geom.level_offsets[4] + funnel_bucket_idx(hash, 4, geom.level_lens[4])) as u32;
    dst[5] = (geom.level_offsets[5] + funnel_bucket_idx(hash, 5, geom.level_lens[5])) as u32;
    dst[6] = (geom.overflow_offset + funnel_bucket_idx(hash, 6, geom.overflow_len)) as u32;
    dst[7] = (geom.overflow_offset + funnel_bucket_idx(hash, 7, geom.overflow_len)) as u32;
}

// --- O(1)-state `bpf_loop(8, ...)` Funnel callbacks (constant verifier states!) ---

#[cfg(target_arch = "bpf")]
#[repr(C)]
struct ScPtrCtx {
    ptr: *mut ArenaFunnelScratch,
}

#[cfg(target_arch = "bpf")]
#[inline(always)]
fn bucket_at(buckets: &[u32; 8], idx: u32) -> u32 {
    match idx {
        0 => buckets[0],
        1 => buckets[1],
        2 => buckets[2],
        3 => buckets[3],
        4 => buckets[4],
        5 => buckets[5],
        6 => buckets[6],
        _ => buckets[7],
    }
}

#[cfg(target_arch = "bpf")]
extern "C" fn cb_lookup_domain(index: u32, raw: *mut core::ffi::c_void) -> i64 {
    if index >= 8 || raw.is_null() {
        return 1;
    }
    let sc = unsafe { &mut *(*raw.cast::<ScPtrCtx>()).ptr };
    let b_idx = bucket_at(&sc.buckets, index) & (dae_abi::DOMAIN_FUNNEL_BUCKETS as u32 - 1);
    let mut lane = 0u32;
    while lane < 4 {
        let ctrl = unsafe { bpf_arena_load_u64(bucket_ctrl_offset(DOMAIN_FUNNEL_HEADERS_OFFSET, b_idx, lane)) };
        if FunnelBucketHeader::unpack_tag(ctrl) == sc.tag
            && FunnelBucketHeader::unpack_state(ctrl) == FUNNEL_STATE_ACTIVE
        {
            let slot_idx = b_idx * 4 + lane;
            let seq_off = bucket_seq_offset(DOMAIN_FUNNEL_HEADERS_OFFSET, b_idx, lane);
            let s1 = unsafe { bpf_arena_load_u64(seq_off) };
            if (s1 & 1) == 0 {
                let pay_off = slot_payload_offset::<ArenaDomainEntry>(DOMAIN_FUNNEL_PAYLOADS_OFFSET, slot_idx);
                let ep = unsafe { bpf_arena_ptr::<ArenaDomainEntry>(pay_off) };
                let ok = unsafe {
                    core::ptr::read_volatile(&raw const (*ep).key.slot) == sc.dom_key.slot
                        && core::ptr::read_volatile(&raw const (*ep).key.addr.words[0]) == sc.dom_key.addr.words[0]
                        && core::ptr::read_volatile(&raw const (*ep).key.addr.words[1]) == sc.dom_key.addr.words[1]
                        && core::ptr::read_volatile(&raw const (*ep).key.addr.words[2]) == sc.dom_key.addr.words[2]
                        && core::ptr::read_volatile(&raw const (*ep).key.addr.words[3]) == sc.dom_key.addr.words[3]
                };
                if ok {
                    let mut wi = 0usize;
                    while wi < dae_abi::RULE_BITMAP_WORDS {
                        sc.domain_bitmap.words[wi] =
                            unsafe { core::ptr::read_volatile(&raw const (*ep).bitmap.words[wi]) };
                        wi += 1;
                    }
                    let s2 = unsafe { bpf_arena_load_u64(seq_off) };
                    if s1 == s2 {
                        sc.found = 1;
                        return 1;
                    }
                }
            }
        }
        lane += 1;
    }
    0
}

#[cfg(target_arch = "bpf")]
extern "C" fn cb_lookup_cookie(index: u32, raw: *mut core::ffi::c_void) -> i64 {
    if index >= 8 || raw.is_null() {
        return 1;
    }
    let sc = unsafe { &mut *(*raw.cast::<ScPtrCtx>()).ptr };
    let b_idx = bucket_at(&sc.buckets, index) & (dae_abi::COOKIE_FUNNEL_BUCKETS as u32 - 1);
    let mut lane = 0u32;
    while lane < 4 {
        let ctrl = unsafe { bpf_arena_load_u64(bucket_ctrl_offset(COOKIE_FUNNEL_HEADERS_OFFSET, b_idx, lane)) };
        if FunnelBucketHeader::unpack_tag(ctrl) == sc.tag
            && FunnelBucketHeader::unpack_state(ctrl) == FUNNEL_STATE_ACTIVE
        {
            let slot_idx = b_idx * 4 + lane;
            let seq_off = bucket_seq_offset(COOKIE_FUNNEL_HEADERS_OFFSET, b_idx, lane);
            let s1 = unsafe { bpf_arena_load_u64(seq_off) };
            if (s1 & 1) == 0 {
                let pay_off = slot_payload_offset::<ArenaCookieEntry>(COOKIE_FUNNEL_PAYLOADS_OFFSET, slot_idx);
                let ep = unsafe { bpf_arena_ptr::<ArenaCookieEntry>(pay_off) };
                if unsafe { core::ptr::read_volatile(&raw const (*ep).cookie) } == sc.cookie {
                    sc.cookie_entry = unsafe { core::ptr::read_volatile(ep) };
                    let s2 = unsafe { bpf_arena_load_u64(seq_off) };
                    if s1 == s2 {
                        sc.found = 1;
                        return 1;
                    }
                }
            }
        }
        lane += 1;
    }
    0
}

#[cfg(target_arch = "bpf")]
extern "C" fn cb_upsert_cookie(index: u32, raw: *mut core::ffi::c_void) -> i64 {
    if index >= 8 || raw.is_null() {
        return 1;
    }
    let sc = unsafe { &mut *(*raw.cast::<ScPtrCtx>()).ptr };
    let b_idx = bucket_at(&sc.buckets, index) & (dae_abi::COOKIE_FUNNEL_BUCKETS as u32 - 1);
    let new_ctrl = FunnelBucketHeader::pack_ctrl(sc.tag, FUNNEL_STATE_ACTIVE, sc.now_ms);
    let mut lane = 0u32;
    while lane < 4 {
        let ctrl_off = bucket_ctrl_offset(COOKIE_FUNNEL_HEADERS_OFFSET, b_idx, lane);
        let ctrl = unsafe { bpf_arena_load_u64(ctrl_off) };
        let st = FunnelBucketHeader::unpack_state(ctrl);
        if st == FUNNEL_STATE_ACTIVE && FunnelBucketHeader::unpack_tag(ctrl) == sc.tag {
            let slot_idx = b_idx * 4 + lane;
            let pay_off = slot_payload_offset::<ArenaCookieEntry>(COOKIE_FUNNEL_PAYLOADS_OFFSET, slot_idx);
            let ep = unsafe { bpf_arena_ptr::<ArenaCookieEntry>(pay_off) };
            if unsafe { core::ptr::read_volatile(&raw const (*ep).cookie) } == sc.cookie_entry.cookie {
                let seq_off = bucket_seq_offset(COOKIE_FUNNEL_HEADERS_OFFSET, b_idx, lane);
                let seq = unsafe { bpf_arena_load_u64(seq_off) };
                let odd = seq.wrapping_add(1) | 1;
                unsafe {
                    bpf_arena_store_u64(seq_off, odd);
                    core::ptr::write_volatile(ep, sc.cookie_entry);
                    bpf_arena_store_u64(seq_off, odd.wrapping_add(1));
                    bpf_arena_store_u64(ctrl_off, new_ctrl);
                }
                sc.found = 1;
                return 1;
            }
        } else if sc.has_cand == 0
            && (st == FUNNEL_STATE_EMPTY
                || sc.now_ms.saturating_sub(FunnelBucketHeader::unpack_ts_ms(ctrl)) > 120_000)
        {
            sc.has_cand = 1;
            sc.cand_b = b_idx;
            sc.cand_lane = lane;
            sc.cand_ctrl = ctrl;
        }
        lane += 1;
    }
    0
}

#[cfg(target_arch = "bpf")]
extern "C" fn cb_lookup_conn(index: u32, raw: *mut core::ffi::c_void) -> i64 {
    if index >= 8 || raw.is_null() {
        return 1;
    }
    let sc = unsafe { &mut *(*raw.cast::<ScPtrCtx>()).ptr };
    let b_idx = bucket_at(&sc.buckets, index) & (dae_abi::CONN_FUNNEL_BUCKETS as u32 - 1);
    let mut lane = 0u32;
    while lane < 4 {
        let ctrl = unsafe { bpf_arena_load_u64(bucket_ctrl_offset(CONN_FUNNEL_HEADERS_OFFSET, b_idx, lane)) };
        let st = FunnelBucketHeader::unpack_state(ctrl);
        if st != FUNNEL_STATE_EMPTY && FunnelBucketHeader::unpack_tag(ctrl) == sc.tag {
            let slot_idx = b_idx * 4 + lane;
            let seq_off = bucket_seq_offset(CONN_FUNNEL_HEADERS_OFFSET, b_idx, lane);
            let s1 = unsafe { bpf_arena_load_u64(seq_off) };
            if (s1 & 1) == 0 {
                let pay_off = slot_payload_offset::<ArenaConnEntry>(CONN_FUNNEL_PAYLOADS_OFFSET, slot_idx);
                let ep = unsafe { bpf_arena_ptr::<ArenaConnEntry>(pay_off) };
                if unsafe { keys_equal_ptr(&raw const (*ep).key, &sc.tuple_key) } {
                    sc.conn_state = unsafe { core::ptr::read_volatile(&raw const (*ep).state) };
                    let s2 = unsafe { bpf_arena_load_u64(seq_off) };
                    if s1 == s2 {
                        sc.found = 1;
                        return 1;
                    }
                }
            }
        }
        lane += 1;
    }
    0
}

#[cfg(target_arch = "bpf")]
extern "C" fn cb_upsert_conn(index: u32, raw: *mut core::ffi::c_void) -> i64 {
    if index >= 8 || raw.is_null() {
        return 1;
    }
    let sc = unsafe { &mut *(*raw.cast::<ScPtrCtx>()).ptr };
    let b_idx = bucket_at(&sc.buckets, index) & (dae_abi::CONN_FUNNEL_BUCKETS as u32 - 1);
    let entry_state = if sc.conn_state.tcp_state == 1 {
        FUNNEL_STATE_CLOSING
    } else {
        FUNNEL_STATE_ACTIVE
    };
    let new_ctrl = FunnelBucketHeader::pack_ctrl(sc.tag, entry_state, sc.now_ms);
    let mut lane = 0u32;
    while lane < 4 {
        let ctrl_off = bucket_ctrl_offset(CONN_FUNNEL_HEADERS_OFFSET, b_idx, lane);
        let ctrl = unsafe { bpf_arena_load_u64(ctrl_off) };
        let st = FunnelBucketHeader::unpack_state(ctrl);
        if st != FUNNEL_STATE_EMPTY && FunnelBucketHeader::unpack_tag(ctrl) == sc.tag {
            let slot_idx = b_idx * 4 + lane;
            let pay_off = slot_payload_offset::<ArenaConnEntry>(CONN_FUNNEL_PAYLOADS_OFFSET, slot_idx);
            let ep = unsafe { bpf_arena_ptr::<ArenaConnEntry>(pay_off) };
            if unsafe { keys_equal_ptr(&raw const (*ep).key, &sc.tuple_key) } {
                let seq_off = bucket_seq_offset(CONN_FUNNEL_HEADERS_OFFSET, b_idx, lane);
                let seq = unsafe { bpf_arena_load_u64(seq_off) };
                let odd = seq.wrapping_add(1) | 1;
                unsafe {
                    bpf_arena_store_u64(seq_off, odd);
                    core::ptr::write_volatile(&raw mut (*ep).state, sc.conn_state);
                    bpf_arena_store_u64(seq_off, odd.wrapping_add(1));
                    bpf_arena_store_u64(ctrl_off, new_ctrl);
                }
                sc.found = 1;
                return 1;
            }
        } else if sc.has_cand == 0 {
            let age = sc.now_ms.saturating_sub(FunnelBucketHeader::unpack_ts_ms(ctrl));
            if st == FUNNEL_STATE_EMPTY
                || (st == FUNNEL_STATE_CLOSING && age > 10_000)
                || age > sc.ttl_ms
            {
                sc.has_cand = 1;
                sc.cand_b = b_idx;
                sc.cand_lane = lane;
                sc.cand_ctrl = ctrl;
            }
        }
        lane += 1;
    }
    0
}

// --- Public BPF entry wrappers backed by caller's `PerCpuArray<ArenaFunnelScratch, 1>` ---

#[cfg(target_arch = "bpf")]
#[inline(always)]
pub unsafe fn bpf_arena_lookup_domain_sc(sc: &mut ArenaFunnelScratch, key: &RoutingEpochIp) -> bool {
    let hash = hash_domain_key(key);
    sc.tag = funnel_tag16(hash);
    sc.dom_key = *key;
    sc.found = 0;
    fill_probe_buckets(&mut sc.buckets, &DOMAIN_FUNNEL_GEOM, hash);
    let mut ctx = ScPtrCtx {
        ptr: core::ptr::from_mut(sc),
    };
    let _ = unsafe {
        aya_ebpf::helpers::bpf_loop(
            8,
            cb_lookup_domain as *const () as *mut core::ffi::c_void,
            core::ptr::from_mut(&mut ctx).cast(),
            0,
        )
    };
    sc.found != 0
}

#[cfg(target_arch = "bpf")]
#[inline(always)]
pub unsafe fn bpf_arena_lookup_cookie_sc(sc: &mut ArenaFunnelScratch, cookie: u64) -> bool {
    let hash = hash_cookie_key(cookie);
    sc.tag = funnel_tag16(hash);
    sc.cookie = cookie;
    sc.found = 0;
    fill_probe_buckets(&mut sc.buckets, &COOKIE_FUNNEL_GEOM, hash);
    let mut ctx = ScPtrCtx {
        ptr: core::ptr::from_mut(sc),
    };
    let _ = unsafe {
        aya_ebpf::helpers::bpf_loop(
            8,
            cb_lookup_cookie as *const () as *mut core::ffi::c_void,
            core::ptr::from_mut(&mut ctx).cast(),
            0,
        )
    };
    sc.found != 0
}

#[cfg(target_arch = "bpf")]
#[inline(always)]
#[allow(unused_variables)]
pub unsafe fn bpf_arena_upsert_cookie_sc(sc: &mut ArenaFunnelScratch, now_ms: u64) -> bool {
    let hash = hash_cookie_key(sc.cookie_entry.cookie);
    sc.tag = funnel_tag16(hash);
    sc.now_ms = now_ms;
    sc.found = 0;
    sc.has_cand = 0;
    fill_probe_buckets(&mut sc.buckets, &COOKIE_FUNNEL_GEOM, hash);
    let mut ctx = ScPtrCtx {
        ptr: core::ptr::from_mut(sc),
    };
    let _ = unsafe {
        aya_ebpf::helpers::bpf_loop(
            8,
            cb_upsert_cookie as *const () as *mut core::ffi::c_void,
            core::ptr::from_mut(&mut ctx).cast(),
            0,
        )
    };
    if sc.found != 0 {
        return true;
    }
    #[cfg(not(bpf_no_arena_atomics))]
    if sc.has_cand != 0 {
        let new_ctrl = FunnelBucketHeader::pack_ctrl(sc.tag, FUNNEL_STATE_ACTIVE, now_ms);
        let ctrl_off = bucket_ctrl_offset(COOKIE_FUNNEL_HEADERS_OFFSET, sc.cand_b, sc.cand_lane);
        if unsafe { bpf_arena_cas_u64(ctrl_off, sc.cand_ctrl, new_ctrl) } == sc.cand_ctrl {
            let slot_idx = sc.cand_b * 4 + sc.cand_lane;
            let seq_off = bucket_seq_offset(COOKIE_FUNNEL_HEADERS_OFFSET, sc.cand_b, sc.cand_lane);
            let pay_off = slot_payload_offset::<ArenaCookieEntry>(COOKIE_FUNNEL_PAYLOADS_OFFSET, slot_idx);
            let seq = unsafe { bpf_arena_load_u64(seq_off) };
            let odd = seq.wrapping_add(1) | 1;
            unsafe {
                bpf_arena_store_u64(seq_off, odd);
                core::ptr::write_volatile(bpf_arena_ptr::<ArenaCookieEntry>(pay_off), sc.cookie_entry);
                bpf_arena_store_u64(seq_off, odd.wrapping_add(1));
            }
            return true;
        }
    }
    false
}

#[cfg(target_arch = "bpf")]
#[inline(always)]
pub unsafe fn bpf_arena_lookup_conn_sc(sc: &mut ArenaFunnelScratch, key: &TuplesKey) -> bool {
    let hash = hash_tuples_key(key);
    sc.tag = funnel_tag16(hash);
    sc.tuple_key = *key;
    sc.found = 0;
    fill_probe_buckets(&mut sc.buckets, &CONN_FUNNEL_GEOM, hash);
    let mut ctx = ScPtrCtx {
        ptr: core::ptr::from_mut(sc),
    };
    let _ = unsafe {
        aya_ebpf::helpers::bpf_loop(
            8,
            cb_lookup_conn as *const () as *mut core::ffi::c_void,
            core::ptr::from_mut(&mut ctx).cast(),
            0,
        )
    };
    sc.found != 0
}

#[cfg(target_arch = "bpf")]
#[inline(always)]
#[allow(unused_variables)]
pub unsafe fn bpf_arena_upsert_conn_sc(
    sc: &mut ArenaFunnelScratch,
    now_ms: u64,
    udp_ttl_ms: u64,
) -> bool {
    let hash = hash_tuples_key(&sc.tuple_key);
    sc.tag = funnel_tag16(hash);
    sc.now_ms = now_ms;
    sc.ttl_ms = udp_ttl_ms;
    sc.found = 0;
    sc.has_cand = 0;
    fill_probe_buckets(&mut sc.buckets, &CONN_FUNNEL_GEOM, hash);
    let mut ctx = ScPtrCtx {
        ptr: core::ptr::from_mut(sc),
    };
    let _ = unsafe {
        aya_ebpf::helpers::bpf_loop(
            8,
            cb_upsert_conn as *const () as *mut core::ffi::c_void,
            core::ptr::from_mut(&mut ctx).cast(),
            0,
        )
    };
    if sc.found != 0 {
        return true;
    }
    #[cfg(not(bpf_no_arena_atomics))]
    if sc.has_cand != 0 {
        let entry_state = if sc.conn_state.tcp_state == 1 {
            FUNNEL_STATE_CLOSING
        } else {
            FUNNEL_STATE_ACTIVE
        };
        let new_ctrl = FunnelBucketHeader::pack_ctrl(sc.tag, entry_state, now_ms);
        let ctrl_off = bucket_ctrl_offset(CONN_FUNNEL_HEADERS_OFFSET, sc.cand_b, sc.cand_lane);
        if unsafe { bpf_arena_cas_u64(ctrl_off, sc.cand_ctrl, new_ctrl) } == sc.cand_ctrl {
            let slot_idx = sc.cand_b * 4 + sc.cand_lane;
            let seq_off = bucket_seq_offset(CONN_FUNNEL_HEADERS_OFFSET, sc.cand_b, sc.cand_lane);
            let pay_off = slot_payload_offset::<ArenaConnEntry>(CONN_FUNNEL_PAYLOADS_OFFSET, slot_idx);
            let ep = unsafe { bpf_arena_ptr::<ArenaConnEntry>(pay_off) };
            let seq = unsafe { bpf_arena_load_u64(seq_off) };
            let odd = seq.wrapping_add(1) | 1;
            unsafe {
                bpf_arena_store_u64(seq_off, odd);
                core::ptr::write_volatile(&raw mut (*ep).key, sc.tuple_key);
                core::ptr::write_volatile(&raw mut (*ep).state, sc.conn_state);
                bpf_arena_store_u64(seq_off, odd.wrapping_add(1));
            }
            return true;
        }
    }
    false
}

#[cfg(target_arch = "bpf")]
#[inline(always)]
unsafe fn keys_equal_ptr(a_ptr: *const TuplesKey, b: &TuplesKey) -> bool {
    unsafe {
        core::ptr::read_volatile(&raw const (*a_ptr).sip.words[0]) == b.sip.words[0]
            && core::ptr::read_volatile(&raw const (*a_ptr).sip.words[1]) == b.sip.words[1]
            && core::ptr::read_volatile(&raw const (*a_ptr).sip.words[2]) == b.sip.words[2]
            && core::ptr::read_volatile(&raw const (*a_ptr).sip.words[3]) == b.sip.words[3]
            && core::ptr::read_volatile(&raw const (*a_ptr).dip.words[0]) == b.dip.words[0]
            && core::ptr::read_volatile(&raw const (*a_ptr).dip.words[1]) == b.dip.words[1]
            && core::ptr::read_volatile(&raw const (*a_ptr).dip.words[2]) == b.dip.words[2]
            && core::ptr::read_volatile(&raw const (*a_ptr).dip.words[3]) == b.dip.words[3]
            && core::ptr::read_volatile(&raw const (*a_ptr).sport_be) == b.sport_be
            && core::ptr::read_volatile(&raw const (*a_ptr).dport_be) == b.dport_be
            && core::ptr::read_volatile(&raw const (*a_ptr).l4proto) == b.l4proto
    }
}
