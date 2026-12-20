// SPDX-License-Identifier: AGPL-3.0-only
//! 3-wise segmented-window peelable hypergraph static filter (`Binary Fuse` / `ZOR` 16-bit style).
//!
//! Uses `~1.125 * N` 16-bit fingerprints (false-positive rate `~2^-16 = 0.0015%`) with strictly
//! branchless 3-XOR queries over aligned adjacent segments (`F[h0] ^ F[h1] ^ F[h2] == fp16`).

#![forbid(unsafe_code)]

const MIX_A: u64 = 0x517C_C1B7_2722_0A95;
const MIX_B: u64 = 0x9E37_79B9_7F4A_7C15;
const MIX_C: u64 = 0xBF58_476D_1CE4_E5B9;
const MAX_SEED_TRIES: usize = 64;

#[inline]
pub fn fuse_mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(MIX_C);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
const fn fingerprint16(h: u64) -> u16 {
    (h ^ (h >> 32)) as u16
}

/// Compact immutable 16-bit 3-wise Binary Fuse / ZOR hypergraph filter.
#[derive(Clone, Debug, Default)]
pub struct ZorFuseFilter16 {
    seed: u64,
    segment_length: u32,
    segment_length_mask: u32,
    segment_count_length: u32,
    fingerprints: Box<[u16]>,
}

impl ZorFuseFilter16 {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Builds a 16-bit Binary Fuse / ZOR filter over deduplicated 64-bit hashes `keys`.
    pub fn build(keys: &[u64]) -> Self {
        if keys.is_empty() {
            return Self::empty();
        }
        let n = keys.len();
        let seg_len = compute_segment_length(n);
        let base_cap = if n < 128 {
            (n * 2).max(16)
        } else {
            let factor = (1.125 + 2.0 / (n as f64).ln().max(2.0)).min(1.55);
            ((n as f64) * factor).ceil() as usize
        };
        if let Some(f) = Self::try_peel_with_capacity(keys, seg_len, base_cap, MAX_SEED_TRIES, MIX_B)
        {
            return f;
        }
        // Ultra-rare fallback: widen capacity cleanly so peeling succeeds.
        Self::try_peel_with_capacity(keys, seg_len.max(8), (n * 4).max(32), 256, MIX_A)
            .unwrap_or_else(Self::empty)
    }

    fn try_peel_with_capacity(
        keys: &[u64],
        seg_len: usize,
        min_capacity: usize,
        max_tries: usize,
        seed_mul: u64,
    ) -> Option<Self> {
        let n = keys.len();
        let arity = 3usize;
        let seg_mask = seg_len - 1;
        let seg_count = min_capacity.div_ceil(seg_len).max(arity);
        let capacity = seg_count * seg_len;
        let seg_count_len = ((seg_count - (arity - 1)) * seg_len) as u32;

        let mut t2_count = vec![0u32; capacity];
        let mut t2_hash = vec![0u64; capacity];
        let mut stack_hashes = Vec::with_capacity(n);
        let mut stack_slots = Vec::with_capacity(n);
        let mut alone = Vec::with_capacity(capacity);

        for attempt in 0..max_tries {
            let seed = fuse_mix64((attempt as u64).wrapping_add(1).wrapping_mul(seed_mul));
            t2_count.fill(0);
            t2_hash.fill(0);
            stack_hashes.clear();
            stack_slots.clear();
            alone.clear();

            for &k in keys {
                let h = fuse_mix64(k ^ seed);
                let [i0, i1, i2] = hash_indices(h, seg_len, seg_mask, seg_count_len);
                t2_count[i0] += 1;
                t2_hash[i0] ^= h;
                t2_count[i1] += 1;
                t2_hash[i1] ^= h;
                t2_count[i2] += 1;
                t2_hash[i2] ^= h;
            }
            for (idx, &c) in t2_count.iter().enumerate() {
                if c == 1 {
                    alone.push(idx as u32);
                }
            }
            while let Some(slot) = alone.pop() {
                let s = slot as usize;
                if t2_count[s] != 1 {
                    continue;
                }
                let h = t2_hash[s];
                stack_hashes.push(h);
                stack_slots.push(s as u32);
                let [i0, i1, i2] = hash_indices(h, seg_len, seg_mask, seg_count_len);
                for &idx in &[i0, i1, i2] {
                    t2_count[idx] -= 1;
                    t2_hash[idx] ^= h;
                    if t2_count[idx] == 1 {
                        alone.push(idx as u32);
                    }
                }
            }

            if stack_hashes.len() == n {
                let mut fingerprints = vec![0u16; capacity];
                for (&h, &slot) in stack_hashes.iter().rev().zip(stack_slots.iter().rev()) {
                    let s = slot as usize;
                    let [i0, i1, i2] = hash_indices(h, seg_len, seg_mask, seg_count_len);
                    fingerprints[s] =
                        fingerprint16(h) ^ fingerprints[i0] ^ fingerprints[i1] ^ fingerprints[i2];
                }
                return Some(Self {
                    seed,
                    segment_length: seg_len as u32,
                    segment_length_mask: seg_mask as u32,
                    segment_count_length: seg_count_len,
                    fingerprints: fingerprints.into_boxed_slice(),
                });
            }
        }
        None
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.fingerprints.is_empty()
    }

    #[inline]
    pub fn byte_size(&self) -> usize {
        self.fingerprints.len() * 2 + 20
    }

    /// Branchless 3-XOR membership probe (`false` = definitely absent, `true` = candidate).
    #[inline(always)]
    pub fn contains_key(&self, key: u64) -> bool {
        if self.fingerprints.is_empty() {
            return false;
        }
        let h = fuse_mix64(key ^ self.seed);
        let [i0, i1, i2] = hash_indices(
            h,
            self.segment_length as usize,
            self.segment_length_mask as usize,
            self.segment_count_length,
        );
        let fp = fingerprint16(h);
        (self.fingerprints[i0] ^ self.fingerprints[i1] ^ self.fingerprints[i2]) == fp
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.seed.to_le_bytes());
        out.extend_from_slice(&self.segment_length.to_le_bytes());
        out.extend_from_slice(&self.segment_length_mask.to_le_bytes());
        out.extend_from_slice(&self.segment_count_length.to_le_bytes());
        out.extend_from_slice(&(self.fingerprints.len() as u32).to_le_bytes());
        for &fp in &self.fingerprints {
            out.extend_from_slice(&fp.to_le_bytes());
        }
    }

    pub fn read_from(data: &[u8], pos: &mut usize) -> Option<Self> {
        let take = |n: usize, pos: &mut usize| -> Option<&[u8]> {
            let end = (*pos).checked_add(n)?;
            let slice = data.get(*pos..end)?;
            *pos = end;
            Some(slice)
        };
        let seed = u64::from_le_bytes(take(8, pos)?.try_into().ok()?);
        let segment_length = u32::from_le_bytes(take(4, pos)?.try_into().ok()?);
        let segment_length_mask = u32::from_le_bytes(take(4, pos)?.try_into().ok()?);
        let segment_count_length = u32::from_le_bytes(take(4, pos)?.try_into().ok()?);
        let len = u32::from_le_bytes(take(4, pos)?.try_into().ok()?) as usize;
        let raw = take(len.checked_mul(2)?, pos)?;
        let mut fingerprints = Vec::with_capacity(len);
        for chunk in raw.as_chunks::<2>().0 {
            fingerprints.push(u16::from_le_bytes(*chunk));
        }
        Some(Self {
            seed,
            segment_length,
            segment_length_mask,
            segment_count_length,
            fingerprints: fingerprints.into_boxed_slice(),
        })
    }
}

#[inline(always)]
fn hash_indices(h: u64, seg_len: usize, seg_mask: usize, seg_count_len: u32) -> [usize; 3] {
    let start = (((h as u128) * (seg_count_len as u128)) >> 64) as usize;
    let seg_base = start & !seg_mask;
    let h1 = h.rotate_left(21);
    let h2 = h.rotate_left(42);
    let i0 = start;
    let i1 = seg_base + seg_len + ((h1 as usize) & seg_mask);
    let i2 = seg_base + 2 * seg_len + ((h2 as usize) & seg_mask);
    [i0, i1, i2]
}

#[inline]
fn compute_segment_length(n: usize) -> usize {
    let lg = (n.max(2) as f64).log2();
    let pow = (lg / 2.2).floor().clamp(2.0, 14.0) as u32;
    (1usize << pow).min(n.next_power_of_two()).max(4)
}
