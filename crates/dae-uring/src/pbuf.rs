// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust `IORING_REGISTER_PBUF_RING` provided buffer ring backing `IORING_RECV_MULTISHOT`.

use std::ffi::c_void;
use std::os::fd::BorrowedFd;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU16, Ordering};

use rustix::io_uring::{
    IoringRegisterOp, io_uring_buf, io_uring_buf_reg, io_uring_register,
};
use rustix::mm::{MapFlags, ProtFlags, mmap_anonymous, munmap};

/// Buffer group ID for `4 KiB` small sniffing / control-frame buffers.
pub const BGID_SNIFF_SMALL: u16 = 0;
/// Buffer group ID for `32 KiB` bulk relay buffers (exact AnyTLS max frame payload!).
pub const BGID_RELAY_BULK: u16 = 1;

/// Kernel-shared provided buffer ring backed by anonymous page-aligned memory.
pub struct ProvidedBufRing {
    ring_ptr: NonNull<u8>,
    ring_bytes: usize,
    slab_ptr: NonNull<u8>,
    slab_bytes: usize,
    bgid: u16,
    buf_len: usize,
    entries: u16,
    mask: u16,
    tail: u16,
}

#[expect(unsafe_code, reason = "raw mmap-backed io_uring_buf_ring owned exclusively by one worker")]
unsafe impl Send for ProvidedBufRing {}

impl Drop for ProvidedBufRing {
    #[expect(unsafe_code, reason = "unmaps kernel-shared pbuf ring and data slab")]
    fn drop(&mut self) {
        let _ = unsafe { munmap(self.ring_ptr.as_ptr().cast::<c_void>(), self.ring_bytes) };
        let _ = unsafe { munmap(self.slab_ptr.as_ptr().cast::<c_void>(), self.slab_bytes) };
    }
}

impl ProvidedBufRing {
    /// Allocates and registers a power-of-two `entries` provided buffer ring with `ring_fd`.
    #[expect(unsafe_code, reason = "mmap + IORING_REGISTER_PBUF_RING setup")]
    pub fn register(
        ring_fd: BorrowedFd<'_>,
        bgid: u16,
        entries: u16,
        buf_len: usize,
    ) -> std::io::Result<Self> {
        assert!(entries.is_power_of_two() && entries > 0 && entries <= 32_768);
        let entry_sz = core::mem::size_of::<io_uring_buf>();
        let ring_bytes = (usize::from(entries) * entry_sz).next_multiple_of(4096);
        let slab_bytes = (usize::from(entries) * buf_len).next_multiple_of(4096);

        let ring_raw = unsafe {
            mmap_anonymous(
                core::ptr::null_mut(),
                ring_bytes,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )?
        };
        let slab_raw = unsafe {
            mmap_anonymous(
                core::ptr::null_mut(),
                slab_bytes,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )
            .inspect_err(|_| {
                let _ = munmap(ring_raw, ring_bytes);
            })?
        };

        let Some(ring_ptr) = NonNull::new(ring_raw.cast::<u8>()) else {
            return Err(std::io::Error::from_raw_os_error(libc::ENOMEM));
        };
        let Some(slab_ptr) = NonNull::new(slab_raw.cast::<u8>()) else {
            let _ = unsafe { munmap(ring_raw, ring_bytes) };
            return Err(std::io::Error::from_raw_os_error(libc::ENOMEM));
        };

        let mut reg = io_uring_buf_reg::default();
        reg.ring_addr = ring_ptr.as_ptr().cast::<c_void>().into();
        reg.ring_entries = u32::from(entries);
        reg.bgid = bgid;

        if let Err(err) = unsafe {
            io_uring_register(
                ring_fd,
                IoringRegisterOp::RegisterPbufRing,
                core::ptr::from_ref(&reg).cast(),
                1,
            )
        } {
            let _ = unsafe { munmap(ring_raw, ring_bytes) };
            let _ = unsafe { munmap(slab_raw, slab_bytes) };
            return Err(err.into());
        }

        let mut this = Self {
            ring_ptr,
            ring_bytes,
            slab_ptr,
            slab_bytes,
            bgid,
            buf_len,
            entries,
            mask: entries - 1,
            tail: 0,
        };
        for bid in 0..entries {
            this.push_buffer(bid);
        }
        this.commit_tail();
        Ok(this)
    }

    #[inline]
    pub fn bgid(&self) -> u16 {
        self.bgid
    }

    #[inline]
    pub fn entries(&self) -> u16 {
        self.entries
    }

    #[inline]
    pub fn buf_len(&self) -> usize {
        self.buf_len
    }

    /// Borrows the filled prefix `[..len]` for buffer ID `bid` received from a CQE.
    #[expect(unsafe_code, reason = "borrows owned slab buffer slot returned by kernel CQE")]
    #[inline]
    pub fn buffer_slice(&self, bid: u16, len: usize) -> &[u8] {
        debug_assert!(bid < self.entries && len <= self.buf_len);
        let off = usize::from(bid) * self.buf_len;
        unsafe { core::slice::from_raw_parts(self.slab_ptr.as_ptr().add(off), len) }
    }

    /// Returns buffer `bid` back into the kernel-visible ring tail (call `commit_tail()` after a batch).
    #[expect(unsafe_code, reason = "writes io_uring_buf descriptor slot prior to Release tail store")]
    #[inline]
    pub fn push_buffer(&mut self, bid: u16) {
        let slot = usize::from(self.tail & self.mask);
        let addr = self.slab_ptr.as_ptr() as usize + usize::from(bid) * self.buf_len;
        let bufs_ptr = self.ring_ptr.as_ptr().cast::<io_uring_buf>();
        unsafe {
            let entry = bufs_ptr.add(slot);
            (&raw mut (*entry).addr).write((addr as *mut c_void).into());
            (&raw mut (*entry).len).write(self.buf_len as u32);
            (&raw mut (*entry).bid).write(bid);
        }
        self.tail = self.tail.wrapping_add(1);
    }

    /// Publishes queued buffers to the kernel using `Ordering::Release` on `io_uring_buf_ring.tail`.
    #[expect(unsafe_code, reason = "atomic Release store to shared io_uring_buf_ring tail at offset 14")]
    #[inline]
    pub fn commit_tail(&self) {
        // In Linux UAPI `struct io_uring_buf_ring`, `tail` (`__u16`) resides at byte offset `14`.
        let tail_ptr = unsafe { self.ring_ptr.as_ptr().add(14).cast::<AtomicU16>() };
        unsafe { (*tail_ptr).store(self.tail, Ordering::Release) };
    }
}
