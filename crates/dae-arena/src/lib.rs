// SPDX-License-Identifier: AGPL-3.0-only
//! Userspace `BPF_MAP_TYPE_ARENA` 4 GiB-aligned `mmap` manager, Seqlock zero-syscall shared-memory
//! accessors, Krapivin–Farach-Colton–Kuszmaul (2025) Funnel Hashing tables, and passive `tcp_sock`
//! telemetry snapshots.

use std::ffi::c_void;
use std::os::fd::BorrowedFd;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use dae_abi::{
    ARENA_STAT_DOMAIN_WRITES, ARENA_STAT_MAX, ARENA_SUPERBLOCK_OFFSET, ARENA_TELEMETRY_OFFSET,
    ARENA_TELEMETRY_SLOTS, ArenaConnEntry, ArenaCookieEntry, ArenaDomainEntry, CONN_FUNNEL_GEOM,
    CONN_FUNNEL_HEADERS_OFFSET, CONN_FUNNEL_PAYLOADS_OFFSET, COOKIE_FUNNEL_GEOM,
    COOKIE_FUNNEL_HEADERS_OFFSET, COOKIE_FUNNEL_PAYLOADS_OFFSET, ConnState, DAE_ARENA_BYTES,
    DAE_ARENA_MAGIC, DOMAIN_FUNNEL_BUCKETS, DOMAIN_FUNNEL_GEOM, DOMAIN_FUNNEL_HEADERS_OFFSET,
    DOMAIN_FUNNEL_PAYLOADS_OFFSET, FUNNEL_STATE_ACTIVE, FUNNEL_STATE_CLOSING, FUNNEL_STATE_EMPTY,
    FunnelBucketHeader, FunnelGeometry, Ip6AddrBytes, OutboundTelemetrySlot, RoutingEpochIp,
    RuleBitmap, TuplesKey, funnel_bucket_idx, funnel_tag16, hash_cookie_key, hash_domain_key,
    hash_tuples_key,
};
use rustix::mm::{MapFlags, ProtFlags, mmap, mmap_anonymous, munmap};
use thiserror::Error;

const FOUR_GIB: usize = 1 << 32;
const PAGE_SIZE: usize = 4096;

#[derive(Debug, Error)]
pub enum ArenaError {
    #[error("failed to reserve 4 GiB-aligned virtual address window: {0}")]
    Reserve(#[source] rustix::io::Errno),
    #[error("failed to mmap BPF_MAP_TYPE_ARENA at 4 GiB-aligned base: {0}")]
    Mmap(#[source] rustix::io::Errno),
    #[error("invalid arena superblock magic: expected {expected:#x}, found {found:#x}")]
    BadMagic { expected: u64, found: u64 },
}

/// Snapshot of delta counters harvested from one [`OutboundTelemetrySlot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TelemetryDelta {
    pub avg_rtt_us: Option<u64>,
    pub srtt_samples: u64,
    pub retrans_delta: u64,
    pub ecn_ce_delta: u64,
    pub conn_ok_delta: u64,
    pub conn_err_delta: u64,
}

/// Owns a 4 GiB-aligned `48 MiB` `BPF_MAP_TYPE_ARENA` (or anonymous test buffer) shared identically
/// with `#![no_std]` Rust eBPF programs via relative 32-bit offsets.
///
/// Leaving Page 0 untouched as a guard page and zero-initializing Pages `1..DAE_ARENA_PAGES`
/// ensures Linux 6.12 `arena_vm_fault` commits physical backing pages up front so non-sleepable
/// `TCX` / `XDP` / `sock_ops` / `cgroup` hooks never hit unallocated pages.
pub struct DaeArena {
    base: NonNull<u8>,
    len: usize,
    is_kernel_arena: bool,
    last_telem: parking_lot_lite::SpinLock<Box<[OutboundTelemetrySlot]>>,
}

/// Minimal dependency-free spinlock wrapper around `std::sync::Mutex` so we stay 100% pure std.
mod parking_lot_lite {
    use std::sync::Mutex;

    pub(super) struct SpinLock<T>(Mutex<T>);

    impl<T> SpinLock<T> {
        pub(super) fn new(val: T) -> Self {
            Self(Mutex::new(val))
        }

        pub(super) fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
            let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
            f(&mut guard)
        }
    }
}

// SAFETY: All interior accesses to the mapped `BPF_MAP_TYPE_ARENA` region go through atomic
// operations, Seqlock loops, or disjoint slot CAS; `base` remains valid until `Drop`.
#[expect(unsafe_code, reason = "mmap-backed shared kernel/user memory region")]
unsafe impl Send for DaeArena {}
// SAFETY: Same as `Send`.
#[expect(unsafe_code, reason = "mmap-backed shared kernel/user memory region")]
unsafe impl Sync for DaeArena {}

impl Drop for DaeArena {
    #[expect(unsafe_code, reason = "unmaps arena VA region owned by DaeArena")]
    fn drop(&mut self) {
        let _ = unsafe { munmap(self.base.as_ptr().cast::<c_void>(), self.len) };
    }
}

impl DaeArena {
    /// Maps an existing `BPF_MAP_TYPE_ARENA` file descriptor into a 4 GiB-aligned VA region,
    /// pre-faults Pages `1..DAE_ARENA_PAGES`, and initializes the `ArenaSuperblock`.
    #[expect(
        unsafe_code,
        reason = "4GiB-aligned MAP_NORESERVE reservation + MAP_FIXED mmap of kernel BPF_MAP_TYPE_ARENA fd"
    )]
    pub fn from_map_fd(arena_fd: BorrowedFd<'_>) -> Result<Self, ArenaError> {
        let reserve_len = FOUR_GIB + DAE_ARENA_BYTES;
        let raw_ptr = unsafe {
            mmap_anonymous(
                std::ptr::null_mut(),
                reserve_len,
                ProtFlags::empty(),
                MapFlags::PRIVATE | MapFlags::NORESERVE,
            )
            .map_err(ArenaError::Reserve)?
        };
        let raw_addr = raw_ptr as usize;
        let aligned_addr = (raw_addr + FOUR_GIB - 1) & !(FOUR_GIB - 1);
        let head_len = aligned_addr - raw_addr;
        let tail_addr = aligned_addr + DAE_ARENA_BYTES;
        let tail_len = (raw_addr + reserve_len) - tail_addr;

        if head_len > 0 {
            let _ = unsafe { munmap(raw_ptr, head_len) };
        }
        if tail_len > 0 {
            let _ = unsafe { munmap(tail_addr as *mut c_void, tail_len) };
        }

        let mapped = unsafe {
            mmap(
                aligned_addr as *mut c_void,
                DAE_ARENA_BYTES,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED | MapFlags::FIXED,
                arena_fd,
                0,
            )
        };
        let mapped_ptr = match mapped {
            Ok(p) => p,
            Err(err) => {
                let _ = unsafe { munmap(aligned_addr as *mut c_void, DAE_ARENA_BYTES) };
                return Err(ArenaError::Mmap(err));
            }
        };

        let Some(base) = NonNull::new(mapped_ptr.cast::<u8>()) else {
            return Err(ArenaError::Mmap(rustix::io::Errno::NOMEM));
        };

        let arena = Self {
            base,
            len: DAE_ARENA_BYTES,
            is_kernel_arena: true,
            last_telem: parking_lot_lite::SpinLock::new(
                vec![OutboundTelemetrySlot::default(); ARENA_TELEMETRY_SLOTS].into_boxed_slice(),
            ),
        };
        arena.prefault_and_init_superblock();
        Ok(arena)
    }

    /// Allocates a private anonymous `48 MiB` backing buffer with identical layout for unit tests
    /// and user-space microbenchmarks (requires zero elevated privileges).
    #[expect(unsafe_code, reason = "anonymous mmap allocation for test arena")]
    pub fn new_anonymous_for_test() -> Result<Self, ArenaError> {
        let ptr = unsafe {
            mmap_anonymous(
                std::ptr::null_mut(),
                DAE_ARENA_BYTES,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )
            .map_err(ArenaError::Reserve)?
        };
        let Some(base) = NonNull::new(ptr.cast::<u8>()) else {
            return Err(ArenaError::Reserve(rustix::io::Errno::NOMEM));
        };
        let arena = Self {
            base,
            len: DAE_ARENA_BYTES,
            is_kernel_arena: false,
            last_telem: parking_lot_lite::SpinLock::new(
                vec![OutboundTelemetrySlot::default(); ARENA_TELEMETRY_SLOTS].into_boxed_slice(),
            ),
        };
        arena.prefault_and_init_superblock();
        Ok(arena)
    }

    #[inline]
    pub fn is_kernel_arena(&self) -> bool {
        self.is_kernel_arena
    }

    #[inline]
    pub fn base_addr(&self) -> usize {
        self.base.as_ptr() as usize
    }

    /// Pre-touches every physical page in `PAGE_SIZE..DAE_ARENA_BYTES` (keeping Page 0 as guard)
    /// so Linux `arena_vm_fault` populates kernel page tables before any non-sleepable BPF hook runs.
    #[expect(unsafe_code, reason = "zero-initializes owned pre-faulted arena pages 1..N")]
    fn prefault_and_init_superblock(&self) {
        if self.is_kernel_arena {
            let mut off = PAGE_SIZE;
            while off < self.len {
                // Touching one word per 4 KiB page triggers `arena_vm_fault` and zero-fills the page.
                unsafe {
                    std::ptr::write_volatile(self.base.as_ptr().add(off).cast::<u64>(), 0);
                }
                off += PAGE_SIZE;
            }
        }
        unsafe {
            std::ptr::write_volatile(
                self.base
                    .as_ptr()
                    .add(ARENA_SUPERBLOCK_OFFSET as usize)
                    .cast::<u64>(),
                DAE_ARENA_MAGIC,
            );
        }
    }

    #[expect(unsafe_code, reason = "atomic u64 access within verified arena offset")]
    #[inline]
    fn atomic_u64(&self, rel_off: usize) -> &AtomicU64 {
        debug_assert!(rel_off >= PAGE_SIZE && rel_off + 8 <= self.len && rel_off.is_multiple_of(8));
        unsafe { &*self.base.as_ptr().add(rel_off).cast::<AtomicU64>() }
    }

    #[expect(unsafe_code, reason = "atomic u32 access within verified arena offset")]
    #[inline]
    fn atomic_u32(&self, rel_off: usize) -> &AtomicU32 {
        debug_assert!(rel_off >= PAGE_SIZE && rel_off + 4 <= self.len && rel_off.is_multiple_of(4));
        unsafe { &*self.base.as_ptr().add(rel_off).cast::<AtomicU32>() }
    }

    // --- Superblock controls (zero syscalls) ---

    #[inline]
    pub fn magic(&self) -> u64 {
        self.atomic_u64(ARENA_SUPERBLOCK_OFFSET as usize)
            .load(Ordering::Acquire)
    }

    #[inline]
    pub fn active_epoch_slot(&self) -> u32 {
        self.atomic_u32(ARENA_SUPERBLOCK_OFFSET as usize + 8)
            .load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_active_epoch_slot(&self, slot: u32) {
        self.atomic_u32(ARENA_SUPERBLOCK_OFFSET as usize + 8)
            .store(slot, Ordering::Release);
    }

    #[inline]
    pub fn set_suspended(&self, suspended: bool) {
        self.atomic_u32(ARENA_SUPERBLOCK_OFFSET as usize + 12)
            .store(u32::from(suspended), Ordering::Release);
    }

    #[inline]
    pub fn is_suspended(&self) -> bool {
        self.atomic_u32(ARENA_SUPERBLOCK_OFFSET as usize + 12)
            .load(Ordering::Acquire)
            != 0
    }

    #[inline]
    pub fn set_shortcircuit_ports(&self, tcp_port: u16, udp_port: u16) {
        let packed = u32::from(tcp_port.to_be()) | (u32::from(udp_port.to_be()) << 16);
        self.atomic_u32(ARENA_SUPERBLOCK_OFFSET as usize + 16)
            .store(packed, Ordering::Release);
    }

    #[inline]
    pub fn set_lan_offload(&self, fib_offload: bool, sk_assign: bool) {
        let packed = u32::from(fib_offload) | (u32::from(sk_assign) << 8);
        self.atomic_u32(ARENA_SUPERBLOCK_OFFSET as usize + 20)
            .store(packed, Ordering::Release);
    }

    #[inline]
    pub fn set_control_plane_pid(&self, pid: u32) {
        self.atomic_u32(ARENA_SUPERBLOCK_OFFSET as usize + 24)
            .store(pid, Ordering::Release);
    }

    #[inline]
    pub fn set_outbound_liveness(&self, outbound: u8, dim: usize, status: u32) {
        if dim >= 4 {
            return;
        }
        let off = ARENA_SUPERBLOCK_OFFSET as usize + 32 + 128 + (usize::from(outbound) * 4 + dim) * 4;
        self.atomic_u32(off).store(status, Ordering::Release);
    }

    #[inline]
    pub fn read_stats(&self) -> [u64; ARENA_STAT_MAX] {
        let mut out = [0u64; ARENA_STAT_MAX];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self
                .atomic_u64(ARENA_SUPERBLOCK_OFFSET as usize + 32 + i * 8)
                .load(Ordering::Relaxed);
        }
        out
    }

    #[inline]
    fn inc_stat(&self, idx: usize) {
        self.atomic_u64(ARENA_SUPERBLOCK_OFFSET as usize + 32 + idx * 8)
            .fetch_add(1, Ordering::Relaxed);
    }

    // --- Passive tcp_sock telemetry table (zero syscalls) ---

    #[inline]
    fn telemetry_base(&self, slot_id: u16) -> usize {
        ARENA_TELEMETRY_OFFSET as usize
            + (usize::from(slot_id) & (ARENA_TELEMETRY_SLOTS - 1))
                * core::mem::size_of::<OutboundTelemetrySlot>()
    }

    #[inline]
    pub fn record_telemetry_sample(
        &self,
        slot_id: u16,
        rtt_us: Option<u64>,
        retrans: u64,
        ecn_ce: u64,
        ok: u64,
        err: u64,
    ) {
        let base = self.telemetry_base(slot_id);
        if let Some(us) = rtt_us {
            self.atomic_u64(base).fetch_add(us, Ordering::Relaxed);
            self.atomic_u64(base + 8).fetch_add(1, Ordering::Relaxed);
        }
        if retrans > 0 {
            self.atomic_u64(base + 16)
                .fetch_add(retrans, Ordering::Relaxed);
        }
        if ecn_ce > 0 {
            self.atomic_u64(base + 24)
                .fetch_add(ecn_ce, Ordering::Relaxed);
        }
        if ok > 0 {
            self.atomic_u64(base + 32).fetch_add(ok, Ordering::Relaxed);
        }
        if err > 0 {
            self.atomic_u64(base + 40).fetch_add(err, Ordering::Relaxed);
        }
    }

    /// Reads and computes monotonic delta counters since the previous call for `slot_id`.
    pub fn drain_telemetry_delta(&self, slot_id: u16) -> Option<TelemetryDelta> {
        let idx = usize::from(slot_id) & (ARENA_TELEMETRY_SLOTS - 1);
        let base = self.telemetry_base(slot_id);
        let cur = OutboundTelemetrySlot {
            srtt_us_sum: self.atomic_u64(base).load(Ordering::Relaxed),
            srtt_count: self.atomic_u64(base + 8).load(Ordering::Relaxed),
            retrans_count: self.atomic_u64(base + 16).load(Ordering::Relaxed),
            ecn_ce_count: self.atomic_u64(base + 24).load(Ordering::Relaxed),
            conn_ok: self.atomic_u64(base + 32).load(Ordering::Relaxed),
            conn_err: self.atomic_u64(base + 40).load(Ordering::Relaxed),
            last_update_ns: 0,
            flags: 0,
        };

        self.last_telem.with(|prev_all| {
            let prev = &mut prev_all[idx];
            let cnt_d = cur.srtt_count.saturating_sub(prev.srtt_count);
            let sum_d = cur.srtt_us_sum.saturating_sub(prev.srtt_us_sum);
            let retrans_d = cur.retrans_count.saturating_sub(prev.retrans_count);
            let ecn_d = cur.ecn_ce_count.saturating_sub(prev.ecn_ce_count);
            let ok_d = cur.conn_ok.saturating_sub(prev.conn_ok);
            let err_d = cur.conn_err.saturating_sub(prev.conn_err);
            *prev = cur;

            if cnt_d == 0 && retrans_d == 0 && ecn_d == 0 && ok_d == 0 && err_d == 0 {
                return None;
            }
            Some(TelemetryDelta {
                avg_rtt_us: (cnt_d > 0).then(|| sum_d / cnt_d),
                srtt_samples: cnt_d,
                retrans_delta: retrans_d,
                ecn_ce_delta: ecn_d,
                conn_ok_delta: ok_d,
                conn_err_delta: err_d,
            })
        })
    }

    // --- Krapivin (2025) Funnel Hash Table Helpers ---

    #[inline]
    fn bucket_ctrl(&self, headers_base: u32, bucket_idx: usize, lane: usize) -> &AtomicU64 {
        self.atomic_u64(headers_base as usize + bucket_idx * 64 + lane * 8)
    }

    #[inline]
    fn bucket_seq(&self, headers_base: u32, bucket_idx: usize, lane: usize) -> &AtomicU64 {
        self.atomic_u64(headers_base as usize + bucket_idx * 64 + 32 + lane * 8)
    }

    #[expect(unsafe_code, reason = "Seqlock-guarded unaligned/aligned POD read from arena payload")]
    #[inline]
    unsafe fn read_payload<T: bytemuck::Pod>(&self, payloads_base: u32, slot_idx: usize) -> T {
        let off = payloads_base as usize + slot_idx * core::mem::size_of::<T>();
        debug_assert!(off >= PAGE_SIZE && off + core::mem::size_of::<T>() <= self.len);
        unsafe { core::ptr::read_volatile(self.base.as_ptr().add(off).cast::<T>()) }
    }

    #[expect(unsafe_code, reason = "Seqlock-guarded POD write into arena payload")]
    #[inline]
    unsafe fn write_payload<T: bytemuck::Pod>(&self, payloads_base: u32, slot_idx: usize, val: &T) {
        let off = payloads_base as usize + slot_idx * core::mem::size_of::<T>();
        debug_assert!(off >= PAGE_SIZE && off + core::mem::size_of::<T>() <= self.len);
        unsafe { core::ptr::write_volatile(self.base.as_ptr().add(off).cast::<T>(), *val) };
    }

    #[inline]
    fn probe_buckets(geom: &FunnelGeometry, hash: u64) -> [usize; 8] {
        [
            geom.level_offsets[0] + funnel_bucket_idx(hash, 0, geom.level_lens[0]),
            geom.level_offsets[1] + funnel_bucket_idx(hash, 1, geom.level_lens[1]),
            geom.level_offsets[2] + funnel_bucket_idx(hash, 2, geom.level_lens[2]),
            geom.level_offsets[3] + funnel_bucket_idx(hash, 3, geom.level_lens[3]),
            geom.level_offsets[4] + funnel_bucket_idx(hash, 4, geom.level_lens[4]),
            geom.level_offsets[5] + funnel_bucket_idx(hash, 5, geom.level_lens[5]),
            geom.overflow_offset + funnel_bucket_idx(hash, 6, geom.overflow_len),
            geom.overflow_offset + funnel_bucket_idx(hash, 7, geom.overflow_len),
        ]
    }

    // --- Domain Routing Funnel (zero-syscall DNS -> eBPF write path) ---

    /// Atomically publishes `(slot, ip) -> RuleBitmap` directly into shared kernel `BPF_MAP_TYPE_ARENA`.
    #[expect(unsafe_code, reason = "Seqlock write to ArenaDomainFunnel slot")]
    pub fn write_domain_mapping(
        &self,
        slot: u8,
        ip: Ip6AddrBytes,
        bitmap: &RuleBitmap,
        now_ms: u64,
    ) -> bool {
        let key = RoutingEpochIp {
            slot: u32::from(slot),
            addr: ip,
        };
        let hash = hash_domain_key(&key);
        let tag = funnel_tag16(hash);
        let buckets = Self::probe_buckets(&DOMAIN_FUNNEL_GEOM, hash);
        let new_ctrl = FunnelBucketHeader::pack_ctrl(tag, FUNNEL_STATE_ACTIVE, now_ms);
        let entry = ArenaDomainEntry {
            key,
            pad0: [0; 4],
            bitmap: *bitmap,
            last_seen_ms: now_ms,
        };

        let mut candidate: Option<(usize, usize, u64)> = None;
        for &b_idx in &buckets {
            for lane in 0..4 {
                let ctrl_ref = self.bucket_ctrl(DOMAIN_FUNNEL_HEADERS_OFFSET, b_idx, lane);
                let ctrl = ctrl_ref.load(Ordering::Acquire);
                let st = FunnelBucketHeader::unpack_state(ctrl);
                if st == FUNNEL_STATE_ACTIVE && FunnelBucketHeader::unpack_tag(ctrl) == tag {
                    let slot_idx = b_idx * 4 + lane;
                    let existing: ArenaDomainEntry =
                        unsafe { self.read_payload(DOMAIN_FUNNEL_PAYLOADS_OFFSET, slot_idx) };
                    if existing.key == key {
                        let seq_ref = self.bucket_seq(DOMAIN_FUNNEL_HEADERS_OFFSET, b_idx, lane);
                        let s = seq_ref.load(Ordering::Relaxed);
                        let odd = s.wrapping_add(1) | 1;
                        seq_ref.store(odd, Ordering::Release);
                        unsafe {
                            self.write_payload(DOMAIN_FUNNEL_PAYLOADS_OFFSET, slot_idx, &entry)
                        };
                        seq_ref.store(odd.wrapping_add(1), Ordering::Release);
                        ctrl_ref.store(new_ctrl, Ordering::Release);
                        self.inc_stat(ARENA_STAT_DOMAIN_WRITES);
                        return true;
                    }
                } else if candidate.is_none()
                    && (st == FUNNEL_STATE_EMPTY
                        || now_ms.saturating_sub(FunnelBucketHeader::unpack_ts_ms(ctrl)) > 600_000)
                {
                    candidate = Some((b_idx, lane, ctrl));
                }
            }
        }

        if let Some((b_idx, lane, old_ctrl)) = candidate {
            let ctrl_ref = self.bucket_ctrl(DOMAIN_FUNNEL_HEADERS_OFFSET, b_idx, lane);
            if ctrl_ref
                .compare_exchange(old_ctrl, new_ctrl, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                let slot_idx = b_idx * 4 + lane;
                let seq_ref = self.bucket_seq(DOMAIN_FUNNEL_HEADERS_OFFSET, b_idx, lane);
                let s = seq_ref.load(Ordering::Relaxed);
                let odd = s.wrapping_add(1) | 1;
                seq_ref.store(odd, Ordering::Release);
                unsafe { self.write_payload(DOMAIN_FUNNEL_PAYLOADS_OFFSET, slot_idx, &entry) };
                seq_ref.store(odd.wrapping_add(1), Ordering::Release);
                self.inc_stat(ARENA_STAT_DOMAIN_WRITES);
                return true;
            }
        }
        false
    }

    #[expect(unsafe_code, reason = "Seqlock optimistic read from ArenaDomainFunnel slot")]
    pub fn lookup_domain_mapping(&self, slot: u8, ip: Ip6AddrBytes) -> Option<RuleBitmap> {
        let key = RoutingEpochIp {
            slot: u32::from(slot),
            addr: ip,
        };
        let hash = hash_domain_key(&key);
        let tag = funnel_tag16(hash);
        let buckets = Self::probe_buckets(&DOMAIN_FUNNEL_GEOM, hash);

        for &b_idx in &buckets {
            for lane in 0..4 {
                let ctrl = self
                    .bucket_ctrl(DOMAIN_FUNNEL_HEADERS_OFFSET, b_idx, lane)
                    .load(Ordering::Acquire);
                if FunnelBucketHeader::unpack_state(ctrl) == FUNNEL_STATE_ACTIVE
                    && FunnelBucketHeader::unpack_tag(ctrl) == tag
                {
                    let slot_idx = b_idx * 4 + lane;
                    let seq_ref = self.bucket_seq(DOMAIN_FUNNEL_HEADERS_OFFSET, b_idx, lane);
                    for _ in 0..4 {
                        let s1 = seq_ref.load(Ordering::Acquire);
                        if (s1 & 1) != 0 {
                            continue;
                        }
                        let entry: ArenaDomainEntry =
                            unsafe { self.read_payload(DOMAIN_FUNNEL_PAYLOADS_OFFSET, slot_idx) };
                        let s2 = seq_ref.load(Ordering::Acquire);
                        if s1 == s2 {
                            if entry.key == key {
                                return Some(entry.bitmap);
                            }
                            break;
                        }
                    }
                }
            }
        }
        None
    }

    /// Invalidates all entries belonging to inactive routing epoch `slot`.
    #[expect(unsafe_code, reason = "clears inactive slot entries in ArenaDomainFunnel")]
    pub fn clear_domain_slot(&self, slot: u8) {
        for b_idx in 0..DOMAIN_FUNNEL_BUCKETS {
            for lane in 0..4 {
                let ctrl_ref = self.bucket_ctrl(DOMAIN_FUNNEL_HEADERS_OFFSET, b_idx, lane);
                let ctrl = ctrl_ref.load(Ordering::Acquire);
                if FunnelBucketHeader::unpack_state(ctrl) == FUNNEL_STATE_ACTIVE {
                    let slot_idx = b_idx * 4 + lane;
                    let entry: ArenaDomainEntry =
                        unsafe { self.read_payload(DOMAIN_FUNNEL_PAYLOADS_OFFSET, slot_idx) };
                    if entry.key.slot == u32::from(slot) {
                        ctrl_ref.store(0, Ordering::Release);
                    }
                }
            }
        }
    }

    // --- Socket Cookie Funnel (`SO_COOKIE` handoff + passive telemetry binding) ---

    #[expect(unsafe_code, reason = "Seqlock read from ArenaCookieFunnel")]
    pub fn lookup_cookie(&self, cookie: u64) -> Option<ArenaCookieEntry> {
        let hash = hash_cookie_key(cookie);
        let tag = funnel_tag16(hash);
        let buckets = Self::probe_buckets(&COOKIE_FUNNEL_GEOM, hash);

        for &b_idx in &buckets {
            for lane in 0..4 {
                let ctrl = self
                    .bucket_ctrl(COOKIE_FUNNEL_HEADERS_OFFSET, b_idx, lane)
                    .load(Ordering::Acquire);
                if FunnelBucketHeader::unpack_state(ctrl) == FUNNEL_STATE_ACTIVE
                    && FunnelBucketHeader::unpack_tag(ctrl) == tag
                {
                    let slot_idx = b_idx * 4 + lane;
                    let seq_ref = self.bucket_seq(COOKIE_FUNNEL_HEADERS_OFFSET, b_idx, lane);
                    for _ in 0..4 {
                        let s1 = seq_ref.load(Ordering::Acquire);
                        if (s1 & 1) != 0 {
                            continue;
                        }
                        let entry: ArenaCookieEntry =
                            unsafe { self.read_payload(COOKIE_FUNNEL_PAYLOADS_OFFSET, slot_idx) };
                        let s2 = seq_ref.load(Ordering::Acquire);
                        if s1 == s2 {
                            if entry.cookie == cookie {
                                return Some(entry);
                            }
                            break;
                        }
                    }
                }
            }
        }
        None
    }

    #[expect(unsafe_code, reason = "Seqlock write to ArenaCookieFunnel")]
    pub fn upsert_cookie(&self, entry: &ArenaCookieEntry, now_ms: u64) -> bool {
        let hash = hash_cookie_key(entry.cookie);
        let tag = funnel_tag16(hash);
        let buckets = Self::probe_buckets(&COOKIE_FUNNEL_GEOM, hash);
        let new_ctrl = FunnelBucketHeader::pack_ctrl(tag, FUNNEL_STATE_ACTIVE, now_ms);

        let mut candidate: Option<(usize, usize, u64)> = None;
        for &b_idx in &buckets {
            for lane in 0..4 {
                let ctrl_ref = self.bucket_ctrl(COOKIE_FUNNEL_HEADERS_OFFSET, b_idx, lane);
                let ctrl = ctrl_ref.load(Ordering::Acquire);
                let st = FunnelBucketHeader::unpack_state(ctrl);
                if st == FUNNEL_STATE_ACTIVE && FunnelBucketHeader::unpack_tag(ctrl) == tag {
                    let slot_idx = b_idx * 4 + lane;
                    let existing: ArenaCookieEntry =
                        unsafe { self.read_payload(COOKIE_FUNNEL_PAYLOADS_OFFSET, slot_idx) };
                    if existing.cookie == entry.cookie {
                        let seq_ref = self.bucket_seq(COOKIE_FUNNEL_HEADERS_OFFSET, b_idx, lane);
                        let s = seq_ref.load(Ordering::Relaxed);
                        let odd = s.wrapping_add(1) | 1;
                        seq_ref.store(odd, Ordering::Release);
                        unsafe {
                            self.write_payload(COOKIE_FUNNEL_PAYLOADS_OFFSET, slot_idx, entry)
                        };
                        seq_ref.store(odd.wrapping_add(1), Ordering::Release);
                        ctrl_ref.store(new_ctrl, Ordering::Release);
                        return true;
                    }
                } else if candidate.is_none()
                    && (st == FUNNEL_STATE_EMPTY
                        || now_ms.saturating_sub(FunnelBucketHeader::unpack_ts_ms(ctrl)) > 120_000)
                {
                    candidate = Some((b_idx, lane, ctrl));
                }
            }
        }
        if let Some((b_idx, lane, old_ctrl)) = candidate {
            let ctrl_ref = self.bucket_ctrl(COOKIE_FUNNEL_HEADERS_OFFSET, b_idx, lane);
            if ctrl_ref
                .compare_exchange(old_ctrl, new_ctrl, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                let slot_idx = b_idx * 4 + lane;
                let seq_ref = self.bucket_seq(COOKIE_FUNNEL_HEADERS_OFFSET, b_idx, lane);
                let s = seq_ref.load(Ordering::Relaxed);
                let odd = s.wrapping_add(1) | 1;
                seq_ref.store(odd, Ordering::Release);
                unsafe { self.write_payload(COOKIE_FUNNEL_PAYLOADS_OFFSET, slot_idx, entry) };
                seq_ref.store(odd.wrapping_add(1), Ordering::Release);
                return true;
            }
        }
        false
    }

    /// Associates an outbound socket's kernel `SO_COOKIE` with a passive telemetry slot ID so
    /// `dae_sock_ops` streams `srtt_us` / `retrans` straight into `ArenaTelemetryTable`.
    #[inline]
    pub fn bind_cookie_telemetry(&self, cookie: u64, telemetry_slot_id: u16, now_ms: u64) -> bool {
        let mut entry = self.lookup_cookie(cookie).unwrap_or_default();
        entry.cookie = cookie;
        entry.telemetry_slot_id = telemetry_slot_id;
        self.upsert_cookie(&entry, now_ms)
    }

    // --- Krapivin (2025) Connection Tracking Funnel (262,144 slots, 98% load capable) ---

    /// Inserts or updates `key -> state` in `ArenaConnFunnel`, returning `(ok, buckets_probed)`.
    #[expect(unsafe_code, reason = "Seqlock CAS write to ArenaConnFunnel")]
    pub fn upsert_conn_with_probes(
        &self,
        key: &TuplesKey,
        state: &ConnState,
        now_ms: u64,
        udp_ttl_ms: u64,
    ) -> (bool, u8) {
        let hash = hash_tuples_key(key);
        let tag = funnel_tag16(hash);
        let buckets = Self::probe_buckets(&CONN_FUNNEL_GEOM, hash);
        let entry_state = if state.tcp_state == 1 {
            FUNNEL_STATE_CLOSING
        } else {
            FUNNEL_STATE_ACTIVE
        };
        let new_ctrl = FunnelBucketHeader::pack_ctrl(tag, entry_state, now_ms);
        let entry = ArenaConnEntry {
            key: *key,
            state: *state,
        };

        let mut candidate: Option<(usize, usize, u64)> = None;
        let mut cand_probe = 8u8;
        for (probe_i, &b_idx) in buckets.iter().enumerate() {
            for lane in 0..4 {
                let ctrl_ref = self.bucket_ctrl(CONN_FUNNEL_HEADERS_OFFSET, b_idx, lane);
                let ctrl = ctrl_ref.load(Ordering::Acquire);
                let st = FunnelBucketHeader::unpack_state(ctrl);
                if st != FUNNEL_STATE_EMPTY && FunnelBucketHeader::unpack_tag(ctrl) == tag {
                    let slot_idx = b_idx * 4 + lane;
                    let existing: ArenaConnEntry =
                        unsafe { self.read_payload(CONN_FUNNEL_PAYLOADS_OFFSET, slot_idx) };
                    if existing.key == *key {
                        let seq_ref = self.bucket_seq(CONN_FUNNEL_HEADERS_OFFSET, b_idx, lane);
                        let s = seq_ref.load(Ordering::Relaxed);
                        let odd = s.wrapping_add(1) | 1;
                        seq_ref.store(odd, Ordering::Release);
                        unsafe {
                            self.write_payload(CONN_FUNNEL_PAYLOADS_OFFSET, slot_idx, &entry)
                        };
                        seq_ref.store(odd.wrapping_add(1), Ordering::Release);
                        ctrl_ref.store(new_ctrl, Ordering::Release);
                        return (true, (probe_i + 1) as u8);
                    }
                } else if candidate.is_none() {
                    let age = now_ms.saturating_sub(FunnelBucketHeader::unpack_ts_ms(ctrl));
                    let expired = st == FUNNEL_STATE_EMPTY
                        || (st == FUNNEL_STATE_CLOSING && age > 10_000)
                        || age > udp_ttl_ms;
                    if expired {
                        // Record candidate during Pass 1; NEVER insert before verifying all 8 buckets
                        // do not already hold `key` (prevents duplicate keys in deeper Funnel layers).
                        candidate = Some((b_idx, lane, ctrl));
                        cand_probe = (probe_i + 1) as u8;
                    }
                }
            }
        }

        if let Some((b_idx, lane, old_ctrl)) = candidate {
            let ctrl_ref = self.bucket_ctrl(CONN_FUNNEL_HEADERS_OFFSET, b_idx, lane);
            if ctrl_ref
                .compare_exchange(old_ctrl, new_ctrl, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                let slot_idx = b_idx * 4 + lane;
                let seq_ref = self.bucket_seq(CONN_FUNNEL_HEADERS_OFFSET, b_idx, lane);
                let s = seq_ref.load(Ordering::Relaxed);
                let odd = s.wrapping_add(1) | 1;
                seq_ref.store(odd, Ordering::Release);
                unsafe { self.write_payload(CONN_FUNNEL_PAYLOADS_OFFSET, slot_idx, &entry) };
                seq_ref.store(odd.wrapping_add(1), Ordering::Release);
                return (true, cand_probe);
            }
            // Retry Pass 2 across all 8 buckets if a concurrent writer raced on the candidate lane.
            for (rprobe_i, &rb_idx) in buckets.iter().enumerate() {
                for rlane in 0..4 {
                    let rc_ref = self.bucket_ctrl(CONN_FUNNEL_HEADERS_OFFSET, rb_idx, rlane);
                    let rctrl = rc_ref.load(Ordering::Acquire);
                    let rst = FunnelBucketHeader::unpack_state(rctrl);
                    let rage = now_ms.saturating_sub(FunnelBucketHeader::unpack_ts_ms(rctrl));
                    if (rst == FUNNEL_STATE_EMPTY
                        || (rst == FUNNEL_STATE_CLOSING && rage > 10_000)
                        || rage > udp_ttl_ms)
                        && rc_ref
                            .compare_exchange(rctrl, new_ctrl, Ordering::AcqRel, Ordering::Relaxed)
                            .is_ok()
                    {
                        let slot_idx = rb_idx * 4 + rlane;
                        let seq_ref = self.bucket_seq(CONN_FUNNEL_HEADERS_OFFSET, rb_idx, rlane);
                        let s = seq_ref.load(Ordering::Relaxed);
                        let odd = s.wrapping_add(1) | 1;
                        seq_ref.store(odd, Ordering::Release);
                        unsafe {
                            self.write_payload(CONN_FUNNEL_PAYLOADS_OFFSET, slot_idx, &entry)
                        };
                        seq_ref.store(odd.wrapping_add(1), Ordering::Release);
                        return (true, (rprobe_i + 1) as u8);
                    }
                }
            }
        }
        (false, 8)
    }

    #[inline]
    pub fn upsert_conn(
        &self,
        key: &TuplesKey,
        state: &ConnState,
        now_ms: u64,
        udp_ttl_ms: u64,
    ) -> bool {
        self.upsert_conn_with_probes(key, state, now_ms, udp_ttl_ms)
            .0
    }

    /// Looks up `key` in `ArenaConnFunnel`, returning `(slot_idx, ConnState, buckets_probed)`.
    #[expect(unsafe_code, reason = "Seqlock optimistic read from ArenaConnFunnel")]
    pub fn lookup_conn_with_probes(&self, key: &TuplesKey) -> (Option<(u32, ConnState)>, u8) {
        let hash = hash_tuples_key(key);
        let tag = funnel_tag16(hash);
        let buckets = Self::probe_buckets(&CONN_FUNNEL_GEOM, hash);

        for (probe_i, &b_idx) in buckets.iter().enumerate() {
            for lane in 0..4 {
                let ctrl = self
                    .bucket_ctrl(CONN_FUNNEL_HEADERS_OFFSET, b_idx, lane)
                    .load(Ordering::Acquire);
                if FunnelBucketHeader::unpack_state(ctrl) != FUNNEL_STATE_EMPTY
                    && FunnelBucketHeader::unpack_tag(ctrl) == tag
                {
                    let slot_idx = b_idx * 4 + lane;
                    let seq_ref = self.bucket_seq(CONN_FUNNEL_HEADERS_OFFSET, b_idx, lane);
                    for _ in 0..4 {
                        let s1 = seq_ref.load(Ordering::Acquire);
                        if (s1 & 1) != 0 {
                            continue;
                        }
                        let entry: ArenaConnEntry =
                            unsafe { self.read_payload(CONN_FUNNEL_PAYLOADS_OFFSET, slot_idx) };
                        let s2 = seq_ref.load(Ordering::Acquire);
                        if s1 == s2 {
                            if entry.key == *key {
                                return (Some((slot_idx as u32, entry.state)), (probe_i + 1) as u8);
                            }
                            break;
                        }
                    }
                }
            }
        }
        (None, 8)
    }

    #[inline]
    pub fn lookup_conn(&self, key: &TuplesKey) -> Option<(u32, ConnState)> {
        self.lookup_conn_with_probes(key).0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dae_abi::{CONN_FUNNEL_SLOTS, OUTBOUND_BLOCK, RoutingMeta};

    fn make_key(i: u32) -> TuplesKey {
        TuplesKey {
            sip: Ip6AddrBytes::from_ipv4_be(u32::from_be_bytes([10, 0, (i >> 8) as u8, i as u8])),
            dip: Ip6AddrBytes::from_ipv4_be(u32::from_be_bytes([
                198,
                18,
                (i >> 16) as u8,
                (i ^ 0x5A) as u8,
            ])),
            sport_be: ((1024 + (i % 60_000)) as u16).to_be(),
            dport_be: 443u16.to_be(),
            l4proto: if (i & 1) == 0 { 6 } else { 17 },
            pad: [0; 3],
        }
    }

    #[test]
    fn funnel_conn_handles_high_load_and_lazy_ttl_reclamation() {
        let arena = DaeArena::new_anonymous_for_test().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(arena.magic(), DAE_ARENA_MAGIC);

        let target = (CONN_FUNNEL_SLOTS * 9) / 10; // 90% load factor = 235,929 flows
        let mut inserted = 0usize;
        let mut total_probes = 0u64;
        for i in 0..target {
            let key = make_key(i as u32);
            let st = ConnState {
                last_seen_ns: 1_000_000,
                meta: RoutingMeta::published(OUTBOUND_BLOCK, 0, 0, 0),
                ..ConnState::default()
            };
            let (ok, probes) = arena.upsert_conn_with_probes(&key, &st, 1_000, 300_000);
            if ok {
                inserted += 1;
                total_probes += u64::from(probes);
            }
        }
        assert!(
            inserted as f64 / (target as f64) > 0.90,
            "expected >90% insertion success under Funnel Hashing, got {inserted}/{target}"
        );
        let avg_probes = total_probes as f64 / (inserted as f64);
        assert!(avg_probes <= 4.0, "avg probes too high: {avg_probes}");

        // Verify lazy TTL reclamation when clock advances past UDP TTL.
        let fresh_key = make_key(999_999);
        let fresh_st = ConnState {
            meta: RoutingMeta::published(7, 0x1234, 0, 0),
            ..ConnState::default()
        };
        assert!(arena.upsert_conn(&fresh_key, &fresh_st, 500_000, 300_000));
        let got = arena.lookup_conn(&fresh_key).unwrap_or_else(|| panic!("missing fresh flow"));
        assert_eq!(got.1.meta.outbound, 7);
    }

    #[test]
    fn domain_cookie_and_telemetry_roundtrip() {
        let arena = DaeArena::new_anonymous_for_test().unwrap_or_else(|e| panic!("{e}"));
        let ip = Ip6AddrBytes::from_ipv4_be(u32::from_be_bytes([1, 1, 1, 1]));
        let mut bm = RuleBitmap::empty();
        bm.set(42);
        bm.set(511);

        assert!(arena.write_domain_mapping(0, ip, &bm, 100));
        let got = arena.lookup_domain_mapping(0, ip).unwrap_or_else(|| panic!("domain miss"));
        assert!(got.test(42) && got.test(511) && !got.test(43));
        assert!(arena.lookup_domain_mapping(1, ip).is_none());
        arena.clear_domain_slot(0);
        assert!(arena.lookup_domain_mapping(0, ip).is_none());

        assert!(arena.bind_cookie_telemetry(0xDEAD_BEEF_1234, 17, 200));
        let ce = arena.lookup_cookie(0xDEAD_BEEF_1234).unwrap_or_else(|| panic!("cookie miss"));
        assert_eq!(ce.telemetry_slot_id, 17);

        arena.record_telemetry_sample(17, Some(25_000), 2, 1, 3, 0);
        let d = arena.drain_telemetry_delta(17).unwrap_or_else(|| panic!("missing delta"));
        assert_eq!(d.avg_rtt_us, Some(25_000));
        assert_eq!(d.retrans_delta, 2);
        assert_eq!(d.ecn_ce_delta, 1);
        assert_eq!(d.conn_ok_delta, 3);
        assert!(arena.drain_telemetry_delta(17).is_none());
    }
}
