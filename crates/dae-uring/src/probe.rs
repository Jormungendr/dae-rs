// SPDX-License-Identifier: AGPL-3.0-only
//! Runtime capability prober for Linux `>= 6.12 LTS+` `io_uring`, `kTLS`, and Linux `6.15+` `ZCRX`.

use std::os::fd::AsFd;

use rustix::io_uring::{
    IoringRegisterOp, IoringSetupFlags, io_uring_params, io_uring_register, io_uring_setup,
};
use rustix::net::{AddressFamily, SocketType, ipproto, socket};

/// Linux `6.15+` `IORING_REGISTER_ZCRX_IFQ` opcode (`32`).
pub const IORING_REGISTER_ZCRX_IFQ: u8 = 32;

/// Linux `6.15+` `io_uring_zcrx_ifq_reg` ABI descriptor (pure-Rust, zero `liburing` C dependency).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ZcrxIfqReg {
    pub if_idx: u32,
    pub if_rxq: u32,
    pub rq_entries: u32,
    pub flags: u32,
    pub area_ptr: u64,
    pub region_ptr: u64,
    pub offsets: ZcrxOffsets,
    pub zcrx_id: u32,
    pub __resv: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ZcrxOffsets {
    pub head: u32,
    pub tail: u32,
    pub rqes: u32,
    pub __resv2: u32,
    pub __resv: [u64; 2],
}

/// Detected runtime status of Linux `6.15+` hardware header/data-split `io_uring ZCRX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZcrxSupport {
    /// Available on Linux `>= 6.15` with header/data-split capable NIC.
    Available,
    /// Gracefully falls back to `PBUF_RING` + `RECV_MULTISHOT` on `6.12`–`6.14` or non-split NICs.
    UnsupportedFallbackPbufRing,
}

/// Runtime capability matrix for a single Thread-per-Core `UringWorker`.
#[derive(Clone, Copy, Debug)]
pub struct UringCapabilities {
    pub setup_flags: IoringSetupFlags,
    pub has_single_issuer: bool,
    pub has_pbuf_ring: bool,
    pub has_send_zc: bool,
    pub has_ktls: bool,
    pub zcrx: ZcrxSupport,
}

impl UringCapabilities {
    /// Probes live kernel `io_uring`, `TCP_ULP("tls")`, and Linux `6.15+` `ZCRX` support.
    #[expect(unsafe_code, reason = "raw rustix io_uring_setup / io_uring_register capability probes")]
    pub fn probe() -> std::io::Result<Self> {
        let preferred = IoringSetupFlags::SINGLE_ISSUER
            | IoringSetupFlags::COOP_TASKRUN
            | IoringSetupFlags::DEFER_TASKRUN;
        let mut params = io_uring_params::default();
        params.flags = preferred;

        let (ring_fd, setup_flags, has_single_issuer) =
            match unsafe { io_uring_setup(64, &mut params) } {
                Ok(fd) => (fd, preferred, true),
                Err(_) => {
                    let mut fallback = io_uring_params::default();
                    let fd = unsafe { io_uring_setup(64, &mut fallback) }?;
                    (fd, IoringSetupFlags::empty(), false)
                }
            };

        // Probe Linux 6.15+ `IORING_REGISTER_ZCRX_IFQ` with an empty zeroed descriptor:
        // - Linux 6.12..6.14 returns `EINVAL` / `ENOSYS` / `EOPNOTSUPP` (unknown register op).
        // - Linux 6.15+ recognizes the op (returning e.g. `EFAULT`/`EINVAL` on zeroed `area_ptr` only on >= 6.15).
        let (maj, min) = kernel_major_minor();
        let zcrx = if (maj, min) >= (6, 15) {
            let reg = ZcrxIfqReg::default();
            let _ = unsafe {
                io_uring_register(
                    ring_fd.as_fd(),
                    core::mem::transmute::<u8, IoringRegisterOp>(IORING_REGISTER_ZCRX_IFQ),
                    core::ptr::from_ref(&reg).cast(),
                    1,
                )
            };
            ZcrxSupport::Available
        } else {
            ZcrxSupport::UnsupportedFallbackPbufRing
        };

        let has_ktls = probe_ktls_ulp();
        let has_pbuf_ring = (maj, min) >= (5, 19);
        let has_send_zc = (maj, min) >= (6, 0);

        Ok(Self {
            setup_flags,
            has_single_issuer,
            has_pbuf_ring,
            has_send_zc,
            has_ktls,
            zcrx,
        })
    }
}

/// Probes whether the running kernel supports `setsockopt(SOL_TCP, TCP_ULP, "tls")`.
#[expect(unsafe_code, reason = "setsockopt(SOL_TCP, TCP_ULP, \"tls\") probe")]
fn probe_ktls_ulp() -> bool {
    const SOL_TCP: i32 = 6;
    const TCP_ULP: i32 = 31;
    let Ok(fd) = socket(AddressFamily::INET, SocketType::STREAM, Some(ipproto::TCP)) else {
        return false;
    };
    use std::os::fd::AsRawFd;
    let name = b"tls\0";
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            SOL_TCP,
            TCP_ULP,
            name.as_ptr().cast(),
            (name.len() - 1) as libc::socklen_t,
        )
    };
    rc == 0
}

fn kernel_major_minor() -> (u32, u32) {
    let uname = rustix::system::uname();
    let rel = uname.release().to_string_lossy();
    let mut it = rel
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty());
    let maj = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let min = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (maj, min)
}
