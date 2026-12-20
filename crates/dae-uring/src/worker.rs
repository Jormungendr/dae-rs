// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust Thread-per-Core `io_uring` engine (`SINGLE_ISSUER | COOP_TASKRUN | DEFER_TASKRUN`,
//! `PBUF_RING`, `IORING_RECV_MULTISHOT`, and `IORING_OP_SEND_ZC` with graceful fallback).

use std::ffi::c_void;
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, Ordering, fence};

use rustix::io_uring::{
    IoringCqeFlags, IoringEnterFlags, IoringOp, IoringRecvFlags, IoringSqeFlags, io_uring_cqe,
    io_uring_enter, io_uring_params, io_uring_setup, io_uring_sqe,
};
use rustix::mm::{MapFlags, ProtFlags, mmap, munmap};

use crate::pbuf::{BGID_RELAY_BULK, BGID_SNIFF_SMALL, ProvidedBufRing};
use crate::probe::UringCapabilities;
use crate::zc::SendZcLeaseTable;

const IORING_OFF_SQ_RING: u64 = 0;
const IORING_OFF_CQ_RING: u64 = 0x0800_0000;
const IORING_OFF_SQES: u64 = 0x1000_0000;

/// Single-threaded Thread-per-Core `io_uring` ring backed 100% by `rustix::io_uring` + `rustix::mm`.
pub struct UringWorker {
    ring_fd: OwnedFd,
    sq_ring_ptr: NonNull<u8>,
    sq_ring_bytes: usize,
    cq_ring_ptr: NonNull<u8>,
    cq_ring_bytes: usize,
    sqes_ptr: NonNull<io_uring_sqe>,
    sqes_bytes: usize,
    sq_head_off: usize,
    sq_tail_off: usize,
    sq_mask: u32,
    sq_array_off: usize,
    cq_head_off: usize,
    cq_tail_off: usize,
    cq_mask: u32,
    cq_cqes_off: usize,
    sq_tail_local: u32,
    pub caps: UringCapabilities,
    pub small_pbuf: ProvidedBufRing,
    pub bulk_pbuf: ProvidedBufRing,
    pub zc_leases: SendZcLeaseTable,
}

#[expect(unsafe_code, reason = "single-issuer io_uring mmap state owned by one worker thread")]
unsafe impl Send for UringWorker {}

impl Drop for UringWorker {
    #[expect(unsafe_code, reason = "unmaps SQ/CQ/SQE rings owned by UringWorker")]
    fn drop(&mut self) {
        let _ = unsafe { munmap(self.sqes_ptr.as_ptr().cast::<c_void>(), self.sqes_bytes) };
        let _ = unsafe { munmap(self.cq_ring_ptr.as_ptr().cast::<c_void>(), self.cq_ring_bytes) };
        let _ = unsafe { munmap(self.sq_ring_ptr.as_ptr().cast::<c_void>(), self.sq_ring_bytes) };
    }
}

impl UringWorker {
    /// Initializes a single-issuer `io_uring` instance with `4 KiB` sniff and `32 KiB` bulk `PBUF_RING`s.
    #[expect(unsafe_code, reason = "io_uring_setup + mmap SQ/CQ/SQEs")]
    pub fn new(entries: u32, pbuf_small_count: u16, pbuf_bulk_count: u16) -> io::Result<Self> {
        assert!(entries.is_power_of_two() && entries >= 16);
        let caps = UringCapabilities::probe()?;
        let mut params = io_uring_params::default();
        params.flags = caps.setup_flags;
        let ring_fd = unsafe { io_uring_setup(entries, &mut params)? };

        let sq_entry_sz = core::mem::size_of::<u32>();
        let sq_ring_bytes = (params.sq_off.array as usize) + (params.sq_entries as usize) * sq_entry_sz;
        let cq_entry_sz = core::mem::size_of::<io_uring_cqe>();
        let cq_ring_bytes = (params.cq_off.cqes as usize) + (params.cq_entries as usize) * cq_entry_sz;
        let sqes_bytes = (params.sq_entries as usize) * core::mem::size_of::<io_uring_sqe>();

        let sq_raw = unsafe {
            mmap(
                core::ptr::null_mut(),
                sq_ring_bytes,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED | MapFlags::POPULATE,
                ring_fd.as_fd(),
                IORING_OFF_SQ_RING,
            )?
        };
        let cq_raw = unsafe {
            mmap(
                core::ptr::null_mut(),
                cq_ring_bytes,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED | MapFlags::POPULATE,
                ring_fd.as_fd(),
                IORING_OFF_CQ_RING,
            )
            .inspect_err(|_| {
                let _ = munmap(sq_raw, sq_ring_bytes);
            })?
        };
        let sqes_raw = unsafe {
            mmap(
                core::ptr::null_mut(),
                sqes_bytes,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED | MapFlags::POPULATE,
                ring_fd.as_fd(),
                IORING_OFF_SQES,
            )
            .inspect_err(|_| {
                let _ = munmap(cq_raw, cq_ring_bytes);
                let _ = munmap(sq_raw, sq_ring_bytes);
            })?
        };

        let sq_ring_ptr = NonNull::new(sq_raw.cast::<u8>())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOMEM))?;
        let cq_ring_ptr = NonNull::new(cq_raw.cast::<u8>())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOMEM))?;
        let sqes_ptr = NonNull::new(sqes_raw.cast::<io_uring_sqe>())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOMEM))?;

        let sq_mask = unsafe {
            *sq_ring_ptr
                .as_ptr()
                .add(params.sq_off.ring_mask as usize)
                .cast::<u32>()
        };
        let cq_mask = unsafe {
            *cq_ring_ptr
                .as_ptr()
                .add(params.cq_off.ring_mask as usize)
                .cast::<u32>()
        };
        let sq_tail_local = unsafe {
            *sq_ring_ptr
                .as_ptr()
                .add(params.sq_off.tail as usize)
                .cast::<u32>()
        };

        let small_pbuf = ProvidedBufRing::register(
            ring_fd.as_fd(),
            BGID_SNIFF_SMALL,
            pbuf_small_count,
            4 * 1024,
        )?;
        let bulk_pbuf = ProvidedBufRing::register(
            ring_fd.as_fd(),
            BGID_RELAY_BULK,
            pbuf_bulk_count,
            32 * 1024,
        )?;

        Ok(Self {
            ring_fd,
            sq_ring_ptr,
            sq_ring_bytes,
            cq_ring_ptr,
            cq_ring_bytes,
            sqes_ptr,
            sqes_bytes,
            sq_head_off: params.sq_off.head as usize,
            sq_tail_off: params.sq_off.tail as usize,
            sq_mask,
            sq_array_off: params.sq_off.array as usize,
            cq_head_off: params.cq_off.head as usize,
            cq_tail_off: params.cq_off.tail as usize,
            cq_mask,
            cq_cqes_off: params.cq_off.cqes as usize,
            sq_tail_local,
            caps,
            small_pbuf,
            bulk_pbuf,
            zc_leases: SendZcLeaseTable::new(),
        })
    }

    #[expect(unsafe_code, reason = "allocates next free SQE slot in single-issuer SQ ring")]
    fn next_sqe(&mut self) -> Option<&mut io_uring_sqe> {
        let head = unsafe {
            (*self
                .sq_ring_ptr
                .as_ptr()
                .add(self.sq_head_off)
                .cast::<AtomicU32>())
            .load(Ordering::Acquire)
        };
        if self.sq_tail_local.wrapping_sub(head) > self.sq_mask {
            return None;
        }
        let idx = self.sq_tail_local & self.sq_mask;
        unsafe {
            let arr = self
                .sq_ring_ptr
                .as_ptr()
                .add(self.sq_array_off)
                .cast::<u32>();
            arr.add(idx as usize).write(idx);
            let sqe = self.sqes_ptr.as_ptr().add(idx as usize);
            *sqe = io_uring_sqe::default();
            self.sq_tail_local = self.sq_tail_local.wrapping_add(1);
            Some(&mut *sqe)
        }
    }

    #[expect(unsafe_code, reason = "publishes SQ tail with Release ordering and calls io_uring_enter")]
    pub fn submit_and_wait(&mut self, min_complete: u32) -> io::Result<u32> {
        let published = unsafe {
            let tail_ptr = self
                .sq_ring_ptr
                .as_ptr()
                .add(self.sq_tail_off)
                .cast::<AtomicU32>();
            let prev = tail_ptr.as_ref().map_or(0, |a| a.load(Ordering::Relaxed));
            let to_submit = self.sq_tail_local.wrapping_sub(prev);
            (*tail_ptr).store(self.sq_tail_local, Ordering::Release);
            to_submit
        };
        let flags = if min_complete > 0 {
            IoringEnterFlags::GETEVENTS
        } else {
            IoringEnterFlags::empty()
        };
        unsafe { io_uring_enter(self.ring_fd.as_fd(), published, min_complete, flags) }
            .map_err(Into::into)
    }

    /// Submits a `IORING_OP_RECV` with `IORING_RECV_MULTISHOT` + `BUFFER_SELECT` on `bgid`.
    pub fn prep_recv_multishot(&mut self, fd: i32, bgid: u16, user_data: u64) -> bool {
        let Some(sqe) = self.next_sqe() else {
            return false;
        };
        sqe.opcode = IoringOp::Recv;
        sqe.flags = IoringSqeFlags::BUFFER_SELECT;
        sqe.ioprio.recv_flags = IoringRecvFlags::MULTISHOT;
        sqe.fd = fd;
        sqe.buf.buf_group = bgid;
        sqe.user_data = user_data.into();
        true
    }

    /// Submits a `IORING_OP_SEND` or `IORING_OP_SEND_ZC` (based on `ZC_MIN_PAYLOAD_BYTES`).
    pub fn prep_send_buf(&mut self, fd: i32, ptr: *const u8, len: usize, use_zc: bool, user_data: u64) -> bool {
        let Some(sqe) = self.next_sqe() else {
            return false;
        };
        sqe.opcode = if use_zc {
            IoringOp::SendZc
        } else {
            IoringOp::Send
        };
        sqe.fd = fd;
        sqe.addr_or_splice_off_in.addr = ptr.cast_mut().cast::<c_void>().into();
        sqe.len.len = len as u32;
        sqe.user_data = user_data.into();
        true
    }

    /// Drains all currently ready CQEs into `out`, advancing `cq_head` with `Ordering::Release`.
    #[expect(unsafe_code, reason = "reads completed CQEs from shared CQ ring with Acquire/Release")]
    pub fn drain_cqes(&mut self, out: &mut Vec<io_uring_cqe>) {
        let cq_head_ptr = unsafe {
            self.cq_ring_ptr
                .as_ptr()
                .add(self.cq_head_off)
                .cast::<AtomicU32>()
        };
        let cq_tail_ptr = unsafe {
            self.cq_ring_ptr
                .as_ptr()
                .add(self.cq_tail_off)
                .cast::<AtomicU32>()
        };
        let mut head = unsafe { (*cq_head_ptr).load(Ordering::Relaxed) };
        let tail = unsafe { (*cq_tail_ptr).load(Ordering::Acquire) };
        let cqes = unsafe { self.cq_ring_ptr.as_ptr().add(self.cq_cqes_off).cast::<io_uring_cqe>() };

        while head != tail {
            let idx = head & self.cq_mask;
            out.push(unsafe { cqes.add(idx as usize).read() });
            head = head.wrapping_add(1);
        }
        fence(Ordering::Release);
        unsafe { (*cq_head_ptr).store(head, Ordering::Release) };
    }

    /// Relays `total_bytes` from `src` to `dst` using `IORING_RECV_MULTISHOT` + `PBUF_RING`
    /// (`32 KiB` bulk buffers) + `IORING_OP_SEND_ZC` (with automatic `SEND` for `< 8 KiB`).
    pub fn relay_exact_bytes_multishot(
        &mut self,
        src: &std::net::TcpStream,
        dst: &std::net::TcpStream,
        total_bytes: usize,
    ) -> io::Result<usize> {
        const UD_RECV: u64 = 1;
        const UD_SEND_COPY: u64 = 2;

        let src_fd = src.as_raw_fd();
        let dst_fd = dst.as_raw_fd();
        let mut recv_armed = self.prep_recv_multishot(src_fd, BGID_RELAY_BULK, UD_RECV);
        let mut eof = false;
        let mut relayed = 0usize;
        let mut pending_copy_bufs: Vec<Vec<u8>> = Vec::new();
        let mut cqes = Vec::with_capacity(64);
        let mut returned_bids: Vec<u16> = Vec::with_capacity(64);

        while (!eof && relayed < total_bytes) || self.zc_leases.in_flight() > 0 || !pending_copy_bufs.is_empty() {
            if !eof && !recv_armed && relayed < total_bytes {
                recv_armed = self.prep_recv_multishot(src_fd, BGID_RELAY_BULK, UD_RECV);
            }
            self.submit_and_wait(1)?;
            cqes.clear();
            self.drain_cqes(&mut cqes);

            for cqe in &cqes {
                let ud = cqe.user_data.u64_();
                if ud == UD_RECV {
                    if cqe.res < 0 {
                        if cqe.res == -libc::ENOBUFS {
                            recv_armed = false;
                            continue;
                        }
                        return Err(io::Error::from_raw_os_error(-cqe.res));
                    }
                    let n = cqe.res as usize;
                    if n == 0 {
                        eof = true;
                        recv_armed = false;
                        continue;
                    }
                    let has_more = cqe.flags.contains(IoringCqeFlags::MORE);
                    if !has_more {
                        recv_armed = false;
                    }
                    let has_buf = cqe.flags.contains(IoringCqeFlags::BUFFER);
                    if has_buf {
                        let bid = (cqe.flags.bits() >> 16) as u16;
                        let data = self.bulk_pbuf.buffer_slice(bid, n).to_vec();
                        returned_bids.push(bid);
                        let use_zc = SendZcLeaseTable::should_use_zc(data.len(), self.caps.has_send_zc);
                        if use_zc {
                            let (tok, ptr, len) = self.zc_leases.insert(data, true);
                            let _ = self.prep_send_buf(dst_fd, ptr, len, true, tok);
                        } else {
                            let ptr = data.as_ptr();
                            let len = data.len();
                            pending_copy_bufs.push(data);
                            let _ = self.prep_send_buf(dst_fd, ptr, len, false, UD_SEND_COPY);
                        }
                        relayed += n;
                    }
                } else if ud == UD_SEND_COPY {
                    if cqe.res < 0 {
                        return Err(io::Error::from_raw_os_error(-cqe.res));
                    }
                    if !pending_copy_bufs.is_empty() {
                        pending_copy_bufs.remove(0);
                    }
                } else {
                    let is_notif = cqe.flags.contains(IoringCqeFlags::NOTIF);
                    let has_more = cqe.flags.contains(IoringCqeFlags::MORE);
                    if !is_notif
                        && (cqe.res == -libc::EOPNOTSUPP || cqe.res == -libc::EINVAL)
                    {
                        self.caps.has_send_zc = false;
                        if let Some(buf) = self.zc_leases.take(ud) {
                            let ptr = buf.as_ptr();
                            let len = buf.len();
                            pending_copy_bufs.push(buf);
                            let _ = self.prep_send_buf(dst_fd, ptr, len, false, UD_SEND_COPY);
                        }
                        continue;
                    }
                    if !is_notif && cqe.res < 0 {
                        return Err(io::Error::from_raw_os_error(-cqe.res));
                    }
                    let _ = self.zc_leases.on_cqe(ud, is_notif, has_more);
                }
            }

            if !returned_bids.is_empty() {
                for bid in returned_bids.drain(..) {
                    self.bulk_pbuf.push_buffer(bid);
                }
                self.bulk_pbuf.commit_tail();
            }
        }
        Ok(relayed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn uring_multishot_pbuf_send_zc_and_probes_work_on_live_kernel() {
        let caps = UringCapabilities::probe().unwrap_or_else(|e| panic!("probe failed: {e}"));
        assert!(caps.has_pbuf_ring);
        assert!(caps.has_send_zc);

        let mut worker = UringWorker::new(256, 32, 32)
            .unwrap_or_else(|e| panic!("UringWorker init failed: {e}"));

        let rx_listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
        let rx_addr = rx_listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
        let tx_listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
        let tx_addr = tx_listener.local_addr().unwrap_or_else(|e| panic!("{e}"));

        const PAYLOAD_LEN: usize = 64 * 1024;
        let expected: Vec<u8> = (0..PAYLOAD_LEN).map(|i| (i * 31 + 7) as u8).collect();
        let send_copy = expected.clone();

        let sender = std::thread::spawn(move || {
            let mut s = TcpStream::connect(rx_addr).unwrap_or_else(|e| panic!("{e}"));
            s.write_all(&send_copy).unwrap_or_else(|e| panic!("{e}"));
        });
        let receiver = std::thread::spawn(move || {
            let (mut s, _) = tx_listener.accept().unwrap_or_else(|e| panic!("{e}"));
            let mut got = vec![0u8; PAYLOAD_LEN];
            s.read_exact(&mut got).unwrap_or_else(|e| panic!("{e}"));
            got
        });

        let (src_srv, _) = rx_listener.accept().unwrap_or_else(|e| panic!("{e}"));
        let dst_cli = TcpStream::connect(tx_addr).unwrap_or_else(|e| panic!("{e}"));

        let n = worker
            .relay_exact_bytes_multishot(&src_srv, &dst_cli, PAYLOAD_LEN)
            .unwrap_or_else(|e| panic!("relay_exact_bytes_multishot failed: {e}"));
        assert_eq!(n, PAYLOAD_LEN);
        sender.join().unwrap_or_else(|_| panic!("sender panicked"));
        let received = receiver.join().unwrap_or_else(|_| panic!("receiver panicked"));
        assert_eq!(received, expected);
    }
}
