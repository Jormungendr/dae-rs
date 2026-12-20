// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust Thread-per-Core `io_uring` engine (`PBUF_RING`, `MULTISHOT`, `SEND_ZC`, `kTLS`,
//! Linux `6.15+` `ZCRX` prober, and sans-IO `quinn-proto` driver). Zero `liburing` C dependency.

pub mod ktls;
pub mod pbuf;
pub mod probe;
pub mod quic_driver;
pub mod worker;
pub mod zc;

pub use ktls::install_client_ktls;
pub use pbuf::{BGID_RELAY_BULK, BGID_SNIFF_SMALL, ProvidedBufRing};
pub use probe::{IORING_REGISTER_ZCRX_IFQ, UringCapabilities, ZcrxIfqReg, ZcrxSupport};
pub use quic_driver::SansIoQuicDriver;
pub use worker::UringWorker;
pub use zc::{SendZcLeaseTable, ZC_MIN_PAYLOAD_BYTES};
