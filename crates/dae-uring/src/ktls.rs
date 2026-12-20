// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust Linux `kTLS` (`SOL_TLS`) key installer using `rustls::dangerous_into_kernel_connection()`.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

use rustls::{
    ConnectionTrafficSecrets, ExtractedSecrets,
    client::UnbufferedClientConnection,
};

const SOL_TCP: libc::c_int = 6;
const TCP_ULP: libc::c_int = 31;
const SOL_TLS: libc::c_int = 282;
const TLS_TX: libc::c_int = 1;
const TLS_RX: libc::c_int = 2;
const TLS_1_3_VERSION: u16 = 0x0304;
const TLS_CIPHER_AES_GCM_128: u16 = 51;
const TLS_CIPHER_AES_GCM_256: u16 = 52;
const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

#[repr(C)]
struct TlsCryptoInfoAesGcm128 {
    version: u16,
    cipher_type: u16,
    iv: [u8; 8],
    key: [u8; 16],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

#[repr(C)]
struct TlsCryptoInfoAesGcm256 {
    version: u16,
    cipher_type: u16,
    iv: [u8; 8],
    key: [u8; 32],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

#[repr(C)]
struct TlsCryptoInfoChacha20Poly1305 {
    version: u16,
    cipher_type: u16,
    iv: [u8; 12],
    key: [u8; 32],
    salt: [u8; 0],
    rec_seq: [u8; 8],
}

/// Attempts to offload an established TLS 1.3 `UnbufferedClientConnection` onto kernel `kTLS` (`SOL_TLS`).
///
/// Returns `Ok(())` when both `TLS_TX` and `TLS_RX` are programmed into the kernel (enabling
/// zero-copy `SEND_ZC` and ConnectX hardware inline TLS offload). Gracefully returns `Err` when
/// the `tls` ULP kernel module is unavailable or the cipher suite is unsupported.
#[expect(unsafe_code, reason = "setsockopt(SOL_TCP, TCP_ULP) and setsockopt(SOL_TLS, TLS_TX/RX)")]
pub fn install_client_ktls(fd: BorrowedFd<'_>, conn: UnbufferedClientConnection) -> io::Result<()> {
    let (secrets, _kernel_conn) = conn
        .dangerous_into_kernel_connection()
        .map_err(|e| io::Error::new(io::ErrorKind::Unsupported, e.to_string()))?;

    let raw_fd = fd.as_raw_fd();
    let ulp = b"tls";
    let rc = unsafe {
        libc::setsockopt(
            raw_fd,
            SOL_TCP,
            TCP_ULP,
            ulp.as_ptr().cast(),
            ulp.len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    let ExtractedSecrets { tx, rx } = secrets;
    set_dir_secrets(raw_fd, TLS_TX, tx.0, tx.1)?;
    set_dir_secrets(raw_fd, TLS_RX, rx.0, rx.1)?;
    Ok(())
}

#[expect(unsafe_code, reason = "setsockopt(SOL_TLS, TLS_TX/TLS_RX) with typed crypto_info")]
fn set_dir_secrets(
    raw_fd: i32,
    dir: libc::c_int,
    seq: u64,
    secrets: ConnectionTrafficSecrets,
) -> io::Result<()> {
    let rec_seq = seq.to_be_bytes();
    let rc = match secrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
            let iv_bytes = iv.as_ref();
            let key_bytes = key.as_ref();
            if key_bytes.len() != 16 || iv_bytes.len() != 12 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected AES-128-GCM key/iv length",
                ));
            }
            let mut info = TlsCryptoInfoAesGcm128 {
                version: TLS_1_3_VERSION,
                cipher_type: TLS_CIPHER_AES_GCM_128,
                iv: [0; 8],
                key: [0; 16],
                salt: [0; 4],
                rec_seq,
            };
            info.salt.copy_from_slice(&iv_bytes[..4]);
            info.iv.copy_from_slice(&iv_bytes[4..12]);
            info.key.copy_from_slice(key_bytes);
            unsafe {
                libc::setsockopt(
                    raw_fd,
                    SOL_TLS,
                    dir,
                    core::ptr::from_ref(&info).cast(),
                    core::mem::size_of::<TlsCryptoInfoAesGcm128>() as libc::socklen_t,
                )
            }
        }
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
            let iv_bytes = iv.as_ref();
            let key_bytes = key.as_ref();
            if key_bytes.len() != 32 || iv_bytes.len() != 12 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected AES-256-GCM key/iv length",
                ));
            }
            let mut info = TlsCryptoInfoAesGcm256 {
                version: TLS_1_3_VERSION,
                cipher_type: TLS_CIPHER_AES_GCM_256,
                iv: [0; 8],
                key: [0; 32],
                salt: [0; 4],
                rec_seq,
            };
            info.salt.copy_from_slice(&iv_bytes[..4]);
            info.iv.copy_from_slice(&iv_bytes[4..12]);
            info.key.copy_from_slice(key_bytes);
            unsafe {
                libc::setsockopt(
                    raw_fd,
                    SOL_TLS,
                    dir,
                    core::ptr::from_ref(&info).cast(),
                    core::mem::size_of::<TlsCryptoInfoAesGcm256>() as libc::socklen_t,
                )
            }
        }
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
            let iv_bytes = iv.as_ref();
            let key_bytes = key.as_ref();
            if key_bytes.len() != 32 || iv_bytes.len() != 12 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected ChaCha20-Poly1305 key/iv length",
                ));
            }
            let mut info = TlsCryptoInfoChacha20Poly1305 {
                version: TLS_1_3_VERSION,
                cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                iv: [0; 12],
                key: [0; 32],
                salt: [],
                rec_seq,
            };
            info.iv.copy_from_slice(iv_bytes);
            info.key.copy_from_slice(key_bytes);
            unsafe {
                libc::setsockopt(
                    raw_fd,
                    SOL_TLS,
                    dir,
                    core::ptr::from_ref(&info).cast(),
                    core::mem::size_of::<TlsCryptoInfoChacha20Poly1305>() as libc::socklen_t,
                )
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported TLS cipher suite for Linux kTLS",
            ));
        }
    };

    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
