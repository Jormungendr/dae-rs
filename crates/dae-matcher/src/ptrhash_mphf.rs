// SPDX-License-Identifier: AGPL-3.0-only
//! Groot Koerkamp (2025) `PtrHash` Minimal Perfect Hash Function (`MPHF`) with fixed 8-bit
//! Cuckoo-searched pilots and single-cacheline `CacheLineEf` Elias–Fano rank remapping.

#![forbid(unsafe_code)]

use std::collections::BinaryHeap;

const PTR_MIX_C: u64 = 0x517C_C1B7_2722_0A95;
const MAX_SEED_TRIES: usize = 64;
const EF_BLOCK_KEYS: usize = 44;
const EF_LOW_BITS: u32 = 8;

#[inline(always)]
fn mul_high(a: u64, b: u64) -> u64 {
    ((a as u128 * b as u128) >> 64) as u64
}

#[inline(always)]
pub fn ptr_hash_u64(key: u64, seed: u64) -> u64 {
    let r = (key ^ seed) as u128 * (PTR_MIX_C as u128);
    (r as u64) ^ ((r >> 64) as u64)
}

#[inline(always)]
fn ptr_bucket(hx_hi: u64, num_buckets: u32) -> usize {
    // Mild cubic-eps skew pushes larger buckets earlier so Cuckoo pilot search converges quickly.
    let x = mul_high(mul_high(hx_hi, hx_hi), (hx_hi >> 1) | (1u64 << 63)) / 256 * 255 + hx_hi / 256;
    mul_high(x, u64::from(num_buckets)) as usize
}

#[inline(always)]
fn ptr_pilot_hash(pilot: u8, seed: u64) -> u64 {
    PTR_MIX_C.wrapping_mul(u64::from(pilot) ^ seed)
}

#[inline(always)]
fn ptr_slot(hx_lo: u64, hp: u64, rem_slots_m: u64, num_slots: u32) -> usize {
    let lowbits = rem_slots_m.wrapping_mul(hx_lo ^ hp);
    mul_high(lowbits, u64::from(num_slots)) as usize
}

/// 64-byte-sized cache-line-local Elias–Fano block storing up to `44` remapped slot targets
/// for overflow positions in `[num_keys, num_slots)`.
#[derive(Clone, Copy, Debug)]
struct CacheLineEfBlock {
    offset: u32,
    high_bits: [u64; 2], // unary high-part bitmap (up to 128 bits covers 44 monotone values easily)
    low_bytes: [u8; EF_BLOCK_KEYS],
}

impl Default for CacheLineEfBlock {
    fn default() -> Self {
        Self {
            offset: 0,
            high_bits: [0; 2],
            low_bytes: [0; EF_BLOCK_KEYS],
        }
    }
}

impl CacheLineEfBlock {
    fn from_values(vals: &[u32]) -> Self {
        let mut blk = Self::default();
        if vals.is_empty() {
            return blk;
        }
        let base = vals[0];
        blk.offset = base;
        for (i, &v) in vals.iter().enumerate() {
            let delta = v.saturating_sub(base);
            let hi = (delta >> EF_LOW_BITS) as usize;
            let lo = (delta & ((1u32 << EF_LOW_BITS) - 1)) as u8;
            let pos = hi + i;
            if pos < 128 {
                blk.high_bits[pos >> 6] |= 1u64 << (pos & 63);
            }
            blk.low_bytes[i] = lo;
        }
        blk
    }

    #[inline(always)]
    fn get(&self, local_idx: usize) -> u32 {
        let mut rem = local_idx;
        let w0 = self.high_bits[0];
        let c0 = w0.count_ones() as usize;
        let pos = if rem < c0 {
            select_bit_u64(w0, rem)
        } else {
            rem -= c0;
            64 + select_bit_u64(self.high_bits[1], rem)
        };
        let hi = pos.saturating_sub(local_idx) as u32;
        self.offset + (hi << EF_LOW_BITS) + u32::from(self.low_bytes[local_idx])
    }
}

#[inline(always)]
fn select_bit_u64(mut w: u64, mut k: usize) -> usize {
    while k > 0 {
        w &= w.wrapping_sub(1);
        k -= 1;
    }
    w.trailing_zeros() as usize
}

/// Minimal Perfect Hash Function mapping `N` distinct `u64` keys bijectively onto `0..N`.
#[derive(Clone, Debug, Default)]
pub struct PtrHashMphf {
    seed: u64,
    rem_slots_m: u64,
    num_keys: u32,
    num_buckets: u32,
    num_slots: u32,
    pilots: Box<[u8]>,
    /// Compact `CacheLineEF` blocks mapping overflow slots `[num_keys, num_slots)` -> free holes `< num_keys`.
    remap_ef: Box<[CacheLineEfBlock]>,
    /// Direct fallback table when any block span exceeds 128 unary bits.
    remap_raw: Box<[u32]>,
    use_ef: bool,
}

impl PtrHashMphf {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn build(keys: &[u64]) -> Option<Self> {
        let n = keys.len();
        if n == 0 {
            return Some(Self::empty());
        }
        if n == 1 {
            return Some(Self {
                num_keys: 1,
                num_buckets: 1,
                num_slots: 1,
                pilots: vec![0].into_boxed_slice(),
                ..Self::default()
            });
        }

        let num_buckets = (n as f64 / 3.0).ceil().max(1.0) as u32;
        let alpha = if n < 128 { 0.85 } else { 0.96 };
        let num_slots = ((n as f64) / alpha).ceil().max(n as f64) as u32;
        let rem_slots_m = u64::MAX / u64::from(num_slots);

        for attempt in 0..MAX_SEED_TRIES {
            let seed = ptr_hash_u64(attempt as u64 + 1, 0xA5A3_564E_27F8_8685);
            if let Some(pilots) = try_place_cuckoo(keys, seed, num_buckets, num_slots, rem_slots_m)
            {
                let mut occupied = vec![false; num_slots as usize];
                for &k in keys {
                    let hx = ptr_hash_u64(k, seed);
                    let b = ptr_bucket(hx.rotate_right(32), num_buckets);
                    let hp = ptr_pilot_hash(pilots[b], seed);
                    let s = ptr_slot(hx, hp, rem_slots_m, num_slots);
                    occupied[s] = true;
                }

                // Collect empty slots in `[0, n)` to remap every occupied slot in `[n, num_slots)`.
                let free_low: Vec<u32> = (0..n)
                    .filter(|&i| !occupied[i])
                    .map(|i| i as u32)
                    .collect();
                let extra_len = (num_slots as usize).saturating_sub(n);
                let mut remap_raw = vec![0u32; extra_len];
                let mut free_iter = free_low.into_iter();
                for (i, dst) in remap_raw.iter_mut().enumerate() {
                    if occupied[n + i] {
                        *dst = free_iter.next()?;
                    }
                }

                // Build `CacheLineEf` blocks when chunks are strictly non-decreasing within 128 unary bits.
                let mut use_ef = extra_len > 0;
                let mut ef_blocks = Vec::with_capacity(extra_len.div_ceil(EF_BLOCK_KEYS));
                // Fill unused slots with previous value so monotonicity holds inside each block.
                let mut prev_val = 0u32;
                let mut mono = remap_raw.clone();
                for v in &mut mono {
                    if *v == 0 && prev_val > 0 {
                        *v = prev_val;
                    } else if *v >= prev_val {
                        prev_val = *v;
                    } else {
                        use_ef = false;
                        break;
                    }
                }
                if use_ef {
                    for chunk in mono.chunks(EF_BLOCK_KEYS) {
                        if let (Some(&first), Some(&last)) = (chunk.first(), chunk.last()) {
                            let max_hi = (last.saturating_sub(first)) >> EF_LOW_BITS;
                            if (max_hi as usize) + chunk.len() >= 128 {
                                use_ef = false;
                                break;
                            }
                            ef_blocks.push(CacheLineEfBlock::from_values(chunk));
                        }
                    }
                }

                return Some(Self {
                    seed,
                    rem_slots_m,
                    num_keys: n as u32,
                    num_buckets,
                    num_slots,
                    pilots: pilots.into_boxed_slice(),
                    remap_ef: if use_ef {
                        ef_blocks.into_boxed_slice()
                    } else {
                        Box::new([])
                    },
                    remap_raw: if use_ef {
                        Box::new([])
                    } else {
                        remap_raw.into_boxed_slice()
                    },
                    use_ef,
                });
            }
        }
        None
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.num_keys as usize
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.num_keys == 0
    }

    #[inline]
    pub fn byte_size(&self) -> usize {
        self.pilots.len()
            + self.remap_ef.len() * core::mem::size_of::<CacheLineEfBlock>()
            + self.remap_raw.len() * 4
            + 28
    }

    /// Evaluates the minimal perfect hash index in `0..self.len()` for any member key.
    #[inline(always)]
    pub fn index(&self, key: u64) -> usize {
        if self.num_keys <= 1 {
            return 0;
        }
        let hx = ptr_hash_u64(key, self.seed);
        let b = ptr_bucket(hx.rotate_right(32), self.num_buckets);
        let hp = ptr_pilot_hash(self.pilots[b], self.seed);
        let slot = ptr_slot(hx, hp, self.rem_slots_m, self.num_slots);
        if slot < self.num_keys as usize {
            return slot;
        }
        let extra_idx = slot - self.num_keys as usize;
        if self.use_ef {
            let blk = extra_idx / EF_BLOCK_KEYS;
            let local = extra_idx % EF_BLOCK_KEYS;
            self.remap_ef[blk].get(local) as usize
        } else {
            self.remap_raw[extra_idx] as usize
        }
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.seed.to_le_bytes());
        out.extend_from_slice(&self.rem_slots_m.to_le_bytes());
        out.extend_from_slice(&self.num_keys.to_le_bytes());
        out.extend_from_slice(&self.num_buckets.to_le_bytes());
        out.extend_from_slice(&self.num_slots.to_le_bytes());
        out.push(u8::from(self.use_ef));
        out.extend_from_slice(&(self.pilots.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.pilots);
        if self.use_ef {
            out.extend_from_slice(&(self.remap_ef.len() as u32).to_le_bytes());
            for blk in &self.remap_ef {
                out.extend_from_slice(&blk.offset.to_le_bytes());
                out.extend_from_slice(&blk.high_bits[0].to_le_bytes());
                out.extend_from_slice(&blk.high_bits[1].to_le_bytes());
                out.extend_from_slice(&blk.low_bytes);
            }
        } else {
            out.extend_from_slice(&(self.remap_raw.len() as u32).to_le_bytes());
            for &r in &self.remap_raw {
                out.extend_from_slice(&r.to_le_bytes());
            }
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
        let rem_slots_m = u64::from_le_bytes(take(8, pos)?.try_into().ok()?);
        let num_keys = u32::from_le_bytes(take(4, pos)?.try_into().ok()?);
        let num_buckets = u32::from_le_bytes(take(4, pos)?.try_into().ok()?);
        let num_slots = u32::from_le_bytes(take(4, pos)?.try_into().ok()?);
        let use_ef = take(1, pos)?[0] != 0;
        let pilots_len = u32::from_le_bytes(take(4, pos)?.try_into().ok()?) as usize;
        let pilots = take(pilots_len, pos)?.to_vec().into_boxed_slice();
        let r_len = u32::from_le_bytes(take(4, pos)?.try_into().ok()?) as usize;

        let (remap_ef, remap_raw) = if use_ef {
            let mut blks = Vec::with_capacity(r_len);
            for _ in 0..r_len {
                let offset = u32::from_le_bytes(take(4, pos)?.try_into().ok()?);
                let h0 = u64::from_le_bytes(take(8, pos)?.try_into().ok()?);
                let h1 = u64::from_le_bytes(take(8, pos)?.try_into().ok()?);
                let mut low_bytes = [0u8; EF_BLOCK_KEYS];
                low_bytes.copy_from_slice(take(EF_BLOCK_KEYS, pos)?);
                blks.push(CacheLineEfBlock {
                    offset,
                    high_bits: [h0, h1],
                    low_bytes,
                });
            }
            (blks.into_boxed_slice(), Box::new([]) as Box<[u32]>)
        } else {
            let mut raw = Vec::with_capacity(r_len);
            for _ in 0..r_len {
                raw.push(u32::from_le_bytes(take(4, pos)?.try_into().ok()?));
            }
            (Box::new([]) as Box<[CacheLineEfBlock]>, raw.into_boxed_slice())
        };

        Some(Self {
            seed,
            rem_slots_m,
            num_keys,
            num_buckets,
            num_slots,
            pilots,
            remap_ef,
            remap_raw,
            use_ef,
        })
    }
}

const NONE_BUCKET: u32 = u32::MAX;

fn try_place_cuckoo(
    keys: &[u64],
    seed: u64,
    num_buckets: u32,
    num_slots: u32,
    rem_slots_m: u64,
) -> Option<Vec<u8>> {
    let nb = num_buckets as usize;
    let ns = num_slots as usize;

    let mut buckets: Vec<Vec<u64>> = vec![Vec::new(); nb];
    for &k in keys {
        let hx = ptr_hash_u64(k, seed);
        let b = ptr_bucket(hx.rotate_right(32), num_buckets);
        buckets[b].push(hx);
    }

    // Order buckets largest-first (deterministic tie-break).
    let mut order: Vec<usize> = (0..nb).filter(|&b| !buckets[b].is_empty()).collect();
    order.sort_unstable_by(|&a, &b| buckets[b].len().cmp(&buckets[a].len()).then(a.cmp(&b)));

    let mut pilots = vec![0u8; nb];
    let mut slot_owner = vec![NONE_BUCKET; ns];
    let mut recent = Vec::new();
    let max_evicts = 16 * keys.len().max(16);
    let mut evicts = 0usize;

    let mut stack_b: Vec<usize> = Vec::new();
    let mut queue = BinaryHeap::<(usize, usize)>::new();

    for start_b in order {
        if try_assign_bucket_clean(
            start_b,
            &buckets[start_b],
            seed,
            num_slots,
            rem_slots_m,
            &mut pilots,
            &mut slot_owner,
        ) {
            continue;
        }
        queue.clear();
        queue.push((buckets[start_b].len(), start_b));
        recent.clear();

        while let Some((_, cur_b)) = queue.pop() {
            if try_assign_bucket_clean(
                cur_b,
                &buckets[cur_b],
                seed,
                num_slots,
                rem_slots_m,
                &mut pilots,
                &mut slot_owner,
            ) {
                continue;
            }
            evicts += 1;
            if evicts > max_evicts {
                return None;
            }
            // Pick pilot minimizing displaced buckets (avoiding recently displaced).
            let mut best_pilot = 0u8;
            let mut best_cost = usize::MAX;
            let mut chosen_slots: Vec<usize> = Vec::with_capacity(buckets[cur_b].len());
            let mut cand_slots: Vec<usize> = Vec::with_capacity(buckets[cur_b].len());

            for p in 0u8..=255 {
                let hp = ptr_pilot_hash(p, seed);
                cand_slots.clear();
                let mut dup = false;
                let mut cost = 0usize;
                for &hx in &buckets[cur_b] {
                    let s = ptr_slot(hx, hp, rem_slots_m, num_slots);
                    if cand_slots.contains(&s) {
                        dup = true;
                        break;
                    }
                    cand_slots.push(s);
                    let owner = slot_owner[s];
                    if owner != NONE_BUCKET {
                        if recent.contains(&owner) {
                            cost = cost.saturating_add(1_000_000);
                        }
                        let sz = buckets[owner as usize].len();
                        cost = cost.saturating_add(sz * sz);
                    }
                }
                if !dup && cost < best_cost {
                    best_cost = cost;
                    best_pilot = p;
                    chosen_slots.clone_from(&cand_slots);
                    if cost == 0 {
                        break;
                    }
                }
            }
            if best_cost == usize::MAX {
                return None;
            }

            stack_b.clear();
            for &s in &chosen_slots {
                let owner = slot_owner[s];
                if owner != NONE_BUCKET && owner != cur_b as u32 && !stack_b.contains(&(owner as usize))
                {
                    let ob = owner as usize;
                    stack_b.push(ob);
                    // Clear evicted bucket's current slots.
                    let ohp = ptr_pilot_hash(pilots[ob], seed);
                    for &ohx in &buckets[ob] {
                        let os = ptr_slot(ohx, ohp, rem_slots_m, num_slots);
                        if slot_owner[os] == owner {
                            slot_owner[os] = NONE_BUCKET;
                        }
                    }
                }
            }

            pilots[cur_b] = best_pilot;
            for &s in &chosen_slots {
                slot_owner[s] = cur_b as u32;
            }
            recent.push(cur_b as u32);
            if recent.len() > 16 {
                recent.remove(0);
            }
            for &ob in &stack_b {
                queue.push((buckets[ob].len(), ob));
            }
        }
    }
    Some(pilots)
}

#[inline]
fn try_assign_bucket_clean(
    b: usize,
    hashes: &[u64],
    seed: u64,
    num_slots: u32,
    rem_slots_m: u64,
    pilots: &mut [u8],
    slot_owner: &mut [u32],
) -> bool {
    let mut tmp = [0usize; 16];
    let len = hashes.len();
    if len > tmp.len() {
        return try_assign_bucket_clean_vec(b, hashes, seed, num_slots, rem_slots_m, pilots, slot_owner);
    }
    'pilot_loop: for p in 0u8..=255 {
        let hp = ptr_pilot_hash(p, seed);
        for (i, &hx) in hashes.iter().enumerate() {
            let s = ptr_slot(hx, hp, rem_slots_m, num_slots);
            if slot_owner[s] != NONE_BUCKET || tmp[..i].contains(&s) {
                continue 'pilot_loop;
            }
            tmp[i] = s;
        }
        pilots[b] = p;
        for &s in &tmp[..len] {
            slot_owner[s] = b as u32;
        }
        return true;
    }
    false
}

fn try_assign_bucket_clean_vec(
    b: usize,
    hashes: &[u64],
    seed: u64,
    num_slots: u32,
    rem_slots_m: u64,
    pilots: &mut [u8],
    slot_owner: &mut [u32],
) -> bool {
    let mut tmp = Vec::with_capacity(hashes.len());
    'pilot_loop: for p in 0u8..=255 {
        let hp = ptr_pilot_hash(p, seed);
        tmp.clear();
        for &hx in hashes {
            let s = ptr_slot(hx, hp, rem_slots_m, num_slots);
            if slot_owner[s] != NONE_BUCKET || tmp.contains(&s) {
                continue 'pilot_loop;
            }
            tmp.push(s);
        }
        pilots[b] = p;
        for &s in &tmp {
            slot_owner[s] = b as u32;
        }
        return true;
    }
    false
}
