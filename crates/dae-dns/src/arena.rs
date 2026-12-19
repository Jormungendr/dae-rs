// SPDX-License-Identifier: AGPL-3.0-only
//! Reusable zero-unsafe contiguous `BumpArena` modeled on `zephrys`'s per-flow scratch arena.

/// Default initial capacity (`16 KiB`), large enough for coalesced QUIC Initial datagrams and fragmented TLS ClientHellos.
pub const INITIAL_ARENA_CAPACITY: usize = 16 * 1024;
/// Maximum retained capacity (`1 MiB`) across `reset()` calls so transient bursts do not pin heap memory forever.
pub const MAX_RETAINED_ARENA_CAPACITY: usize = 1024 * 1024;

/// Contiguous `(offset, len)` slice handle inside a [`BumpArena`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArenaSpan {
    pub offset: usize,
    pub len: usize,
}

/// Fast per-task / per-sniffer bump allocator backed by a single reusable `Vec<u8>`.
#[derive(Debug)]
pub struct BumpArena {
    buf: Vec<u8>,
}

impl Default for BumpArena {
    fn default() -> Self {
        Self::new()
    }
}

impl BumpArena {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(INITIAL_ARENA_CAPACITY),
        }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap.max(INITIAL_ARENA_CAPACITY)),
        }
    }

    /// Copies `src` into the arena and returns its [`ArenaSpan`].
    #[inline]
    pub fn alloc_copy(&mut self, src: &[u8]) -> ArenaSpan {
        let offset = self.buf.len();
        self.buf.extend_from_slice(src);
        ArenaSpan {
            offset,
            len: src.len(),
        }
    }

    /// Allocates `len` zeroed bytes inside the arena and returns its [`ArenaSpan`].
    #[inline]
    pub fn alloc_zeroed(&mut self, len: usize) -> ArenaSpan {
        let offset = self.buf.len();
        self.buf.resize(offset + len, 0);
        ArenaSpan { offset, len }
    }

    #[inline]
    pub fn slice(&self, span: ArenaSpan) -> &[u8] {
        &self.buf[span.offset..span.offset + span.len]
    }

    #[inline]
    pub fn slice_mut(&mut self, span: ArenaSpan) -> &mut [u8] {
        &mut self.buf[span.offset..span.offset + span.len]
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Rewinds the bump cursor in $O(1)$ time, shrinking backing memory only if it grew past `1 MiB`.
    #[inline]
    pub fn reset(&mut self) {
        self.buf.clear();
        if self.buf.capacity() > MAX_RETAINED_ARENA_CAPACITY {
            self.buf.shrink_to(INITIAL_ARENA_CAPACITY);
        }
    }
}
