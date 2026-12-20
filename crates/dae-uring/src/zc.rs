// SPDX-License-Identifier: AGPL-3.0-only
//! Dual-phase `IORING_OP_SEND_ZC` buffer lease tracker avoiding small-packet pin overhead.

#![forbid(unsafe_code)]

use rustc_hash::FxHashMap;

/// Minimum payload size (`8 KiB`) where zero-copy TX (`IORING_OP_SEND_ZC`) beats copied `SEND`.
pub const ZC_MIN_PAYLOAD_BYTES: usize = 8 * 1024;
/// High-bit tag reserving `SEND_ZC` lease tokens away from caller-defined sentinel `user_data` IDs.
pub const ZC_TOKEN_BASE: u64 = 1 << 32;

/// Tracks owned TX buffers pinned by `IORING_OP_SEND_ZC` until `IORING_CQE_F_NOTIF` completes.
#[derive(Default)]
pub struct SendZcLeaseTable {
    next_id: u64,
    leases: FxHashMap<u64, PendingZcLease>,
}

struct PendingZcLease {
    buf: Vec<u8>,
    primary_done: bool,
    notif_done: bool,
}

impl SendZcLeaseTable {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub const fn should_use_zc(payload_len: usize, zc_capable: bool) -> bool {
        zc_capable && payload_len >= ZC_MIN_PAYLOAD_BYTES
    }

    /// Registers a buffer for `IORING_OP_SEND_ZC`, returning `(token, raw_ptr, len)`.
    pub fn insert(&mut self, buf: Vec<u8>, expect_notif: bool) -> (u64, *const u8, usize) {
        self.next_id = self.next_id.wrapping_add(1);
        let id = ZC_TOKEN_BASE | (self.next_id & 0xFFFF_FFFF).max(1);
        let ptr = buf.as_ptr();
        let len = buf.len();
        self.leases.insert(
            id,
            PendingZcLease {
                buf,
                primary_done: false,
                notif_done: !expect_notif,
            },
        );
        (id, ptr, len)
    }

    /// Handles a CQE completion (`is_notif = cqe.flags.contains(NOTIF)`, `has_more = cqe.flags.contains(MORE)`).
    /// Returns the reclaimed `Vec<u8>` buffer once both kernel stages have completed.
    pub fn on_cqe(&mut self, token: u64, is_notif: bool, has_more: bool) -> Option<Vec<u8>> {
        let entry = self.leases.get_mut(&token)?;
        if is_notif {
            entry.notif_done = true;
        } else {
            entry.primary_done = true;
            if !has_more {
                entry.notif_done = true;
            }
        }
        if entry.primary_done && entry.notif_done {
            return self.leases.remove(&token).map(|l| l.buf);
        }
        None
    }

    /// Reclaims the owned buffer immediately for fallback retry (e.g., `SEND_ZC` returning `EOPNOTSUPP`).
    pub fn take(&mut self, token: u64) -> Option<Vec<u8>> {
        self.leases.remove(&token).map(|l| l.buf)
    }

    #[inline]
    pub fn in_flight(&self) -> usize {
        self.leases.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_zc_waits_for_notif_before_reclaiming_buffer() {
        let mut tbl = SendZcLeaseTable::new();
        assert!(!SendZcLeaseTable::should_use_zc(4096, true));
        assert!(SendZcLeaseTable::should_use_zc(16384, true));
        assert!(!SendZcLeaseTable::should_use_zc(16384, false));

        let (tok, _, len) = tbl.insert(vec![0xAA; 16384], true);
        assert_eq!(len, 16384);
        assert_eq!(tbl.in_flight(), 1);
        assert!(tbl.on_cqe(tok, false, true).is_none());
        assert_eq!(tbl.in_flight(), 1);
        let reclaimed = tbl.on_cqe(tok, true, false);
        assert!(reclaimed.is_some());
        assert_eq!(tbl.in_flight(), 0);
    }
}
