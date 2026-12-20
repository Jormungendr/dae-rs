// SPDX-License-Identifier: AGPL-3.0-only
//! HyperPtr (`ZorFuseFilter16` + `PtrHashMphf` `CacheLineEF`) + `SymbolicDerivDfa` (`vpshufb`)
//! domain matcher with `dredge`/`dredge-chimera` overflow fallback and `DAEDOM02` CRC32 snapshot.

use dae_abi::{MAX_RULES_PER_EPOCH, RuleBitmap};
use dae_syntax::DomainMatchKind;
use dredge::{Block, Compiler, Database, Pattern, PatternFlags, ScanControl, Scratch};
use dredge_chimera::{CaptureMode, ChimeraCompiler, ChimeraDatabase, ChimeraPattern, ChimeraScratch};
use rustc_hash::FxHashMap;
use thiserror::Error;

use crate::deriv_dfa::SymbolicDerivDfa;
use crate::ptrhash_mphf::PtrHashMphf;
use crate::zor_fuse::ZorFuseFilter16;

const SNAPSHOT_MAGIC: &[u8; 8] = b"DAEDOM02";
const NO_GROUP: u16 = u16::MAX;
const DOMAIN_HASH_SEED_A: u64 = 0x9E37_79B9_7F4A_7C15;
const DOMAIN_HASH_SEED_B: u64 = 0x517C_C1B7_2722_0A95;

#[derive(Debug, Error)]
pub enum MatcherError {
    #[error("rule index {0} exceeds MAX_RULES_PER_EPOCH ({MAX_RULES_PER_EPOCH})")]
    RuleIndexOutOfBounds(usize),
    #[error("dredge SIMD database compilation failed: {0}")]
    DredgeCompile(String),
    #[error("domain matcher snapshot corrupted or incompatible: {0}")]
    SnapshotCorrupt(String),
}

/// Thread-local scratch state paired with [`FusedDomainMatcher`].
#[derive(Default)]
pub struct DomainScratch {
    pub dredge: Option<Scratch>,
    pub chimera: Option<ChimeraScratch>,
}

/// 8-byte compact slot stored behind `PtrHashMphf` fusing both `full:` and `suffix:` semantics.
#[derive(Clone, Copy, Debug, Default)]
struct HyperDomainEntry {
    /// Independent upper 32-bit hash tag eliminating hypergraph/hash false positives.
    verify_tag32: u32,
    /// Index into `bitmap_pool` for exact `full:` matches (`NO_GROUP` if none).
    full_group: u16,
    /// Index into `bitmap_pool` for `domain:` suffix matches (`NO_GROUP` if none).
    suffix_group: u16,
}

/// Exact fallback entry used only in the astronomically rare case of a 64-bit hash collision.
#[derive(Clone, Debug)]
struct CollisionEntry {
    key: Box<[u8]>,
    full_group: u16,
    suffix_group: u16,
}

/// Flat zero-heap-pointer `ZOR/BinaryFuse` + `PtrHash-CacheLineEF` static domain dictionary.
#[derive(Clone, Debug, Default)]
struct HyperPtrDomainDict {
    filter: ZorFuseFilter16,
    mphf: PtrHashMphf,
    entries: Box<[HyperDomainEntry]>,
    bitmap_pool: Box<[RuleBitmap]>,
    /// Rare 64-bit hash collision fallback table (empty on virtually all real-world datasets).
    collisions: Box<[CollisionEntry]>,
    /// Optional sorted exact table fallback if `PtrHashMphf::build` exhausts retries.
    fallback_full: FxHashMap<Box<[u8]>, u16>,
    fallback_suffix: FxHashMap<Box<[u8]>, u16>,
}

#[inline(always)]
fn domain_hash_pair(bytes: &[u8]) -> (u64, u32) {
    let mut h1 = DOMAIN_HASH_SEED_A;
    let mut h2 = DOMAIN_HASH_SEED_B;
    for &b in bytes {
        h1 = (h1 ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01B3);
        h2 = (h2.rotate_left(7) ^ u64::from(b)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    }
    h1 ^= h1 >> 30;
    h1 = h1.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h1 ^= h1 >> 27;
    h1 = h1.wrapping_mul(0x94D0_49BB_1331_11EB);
    h1 ^= h1 >> 31;

    h2 ^= h2 >> 33;
    h2 = h2.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h2 ^= h2 >> 33;
    (h1, (h2 >> 32) as u32)
}

impl HyperPtrDomainDict {
    fn compile(
        full_map: FxHashMap<Box<[u8]>, RuleBitmap>,
        suffix_map: FxHashMap<Box<[u8]>, RuleBitmap>,
    ) -> Self {
        let mut bitmap_dedup: FxHashMap<RuleBitmap, u16> = FxHashMap::default();
        let mut bitmap_pool: Vec<RuleBitmap> = Vec::new();
        let mut intern = |bm: RuleBitmap| -> u16 {
            if let Some(&id) = bitmap_dedup.get(&bm) {
                return id;
            }
            let id = bitmap_pool.len();
            if id >= usize::from(NO_GROUP) {
                return NO_GROUP;
            }
            bitmap_dedup.insert(bm, id as u16);
            bitmap_pool.push(bm);
            id as u16
        };

        // Merge exact & suffix maps by canonical domain bytes.
        let mut merged: FxHashMap<Box<[u8]>, (u16, u16)> = FxHashMap::default();
        for (k, bm) in full_map {
            let gid = intern(bm);
            merged.entry(k).or_insert((NO_GROUP, NO_GROUP)).0 = gid;
        }
        for (k, bm) in suffix_map {
            let gid = intern(bm);
            merged.entry(k).or_insert((NO_GROUP, NO_GROUP)).1 = gid;
        }

        if merged.is_empty() {
            return Self::default();
        }

        // Partition unique 64-bit hashes from rare collisions.
        type SeenDomainEntry = (Box<[u8]>, u32, u16, u16);
        let mut seen_h: FxHashMap<u64, SeenDomainEntry> =
            FxHashMap::with_capacity_and_hasher(merged.len(), Default::default());
        let mut collisions: Vec<CollisionEntry> = Vec::new();
        let mut collided_keys: Vec<u64> = Vec::new();

        for (k, (fg, sg)) in merged {
            let (h, tag32) = domain_hash_pair(&k);
            if let Some(prev) = seen_h.get(&h) {
                if prev.0 != k {
                    collided_keys.push(h);
                    collisions.push(CollisionEntry {
                        key: k,
                        full_group: fg,
                        suffix_group: sg,
                    });
                }
            } else {
                seen_h.insert(h, (k, tag32, fg, sg));
            }
        }
        for ch in collided_keys {
            if let Some((k, _, fg, sg)) = seen_h.remove(&ch) {
                collisions.push(CollisionEntry {
                    key: k,
                    full_group: fg,
                    suffix_group: sg,
                });
            }
        }

        let keys: Vec<u64> = seen_h.keys().copied().collect();
        let filter = ZorFuseFilter16::build(&keys);
        if let Some(mphf) = PtrHashMphf::build(&keys) {
            let mut entries = vec![HyperDomainEntry::default(); keys.len()];
            for (&h, &(_, tag32, fg, sg)) in &seen_h {
                let idx = mphf.index(h);
                entries[idx] = HyperDomainEntry {
                    verify_tag32: tag32,
                    full_group: fg,
                    suffix_group: sg,
                };
            }
            Self {
                filter,
                mphf,
                entries: entries.into_boxed_slice(),
                bitmap_pool: bitmap_pool.into_boxed_slice(),
                collisions: collisions.into_boxed_slice(),
                fallback_full: FxHashMap::default(),
                fallback_suffix: FxHashMap::default(),
            }
        } else {
            let mut fallback_full = FxHashMap::default();
            let mut fallback_suffix = FxHashMap::default();
            for (_, (k, _, fg, sg)) in seen_h {
                if fg != NO_GROUP {
                    fallback_full.insert(k.clone(), fg);
                }
                if sg != NO_GROUP {
                    fallback_suffix.insert(k, sg);
                }
            }
            Self {
                filter: ZorFuseFilter16::empty(),
                mphf: PtrHashMphf::empty(),
                entries: Box::new([]),
                bitmap_pool: bitmap_pool.into_boxed_slice(),
                collisions: collisions.into_boxed_slice(),
                fallback_full,
                fallback_suffix,
            }
        }
    }

    #[inline(always)]
    fn lookup_into(&self, domain: &[u8], is_full: bool, out: &mut RuleBitmap) {
        if !self.entries.is_empty() {
            let (h, tag32) = domain_hash_pair(domain);
            if self.filter.contains_key(h) {
                let entry = &self.entries[self.mphf.index(h)];
                if entry.verify_tag32 == tag32 {
                    let gid = if is_full {
                        entry.full_group
                    } else {
                        entry.suffix_group
                    };
                    if gid != NO_GROUP
                        && let Some(bm) = self.bitmap_pool.get(usize::from(gid))
                    {
                        out.or_assign(bm);
                    }
                    return;
                }
            }
        } else if is_full {
            if let Some(&gid) = self.fallback_full.get(domain)
                && let Some(bm) = self.bitmap_pool.get(usize::from(gid))
            {
                out.or_assign(bm);
            }
        } else if let Some(&gid) = self.fallback_suffix.get(domain)
            && let Some(bm) = self.bitmap_pool.get(usize::from(gid))
        {
            out.or_assign(bm);
        }

        if !self.collisions.is_empty() {
            for col in &self.collisions {
                if col.key.as_ref() == domain {
                    let gid = if is_full {
                        col.full_group
                    } else {
                        col.suffix_group
                    };
                    if gid != NO_GROUP
                        && let Some(bm) = self.bitmap_pool.get(usize::from(gid))
                    {
                        out.or_assign(bm);
                    }
                    break;
                }
            }
        }
    }

    fn byte_size(&self) -> usize {
        self.filter.byte_size()
            + self.mphf.byte_size()
            + self.entries.len() * 8
            + self.bitmap_pool.len() * core::mem::size_of::<RuleBitmap>()
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        self.filter.write_to(out);
        self.mphf.write_to(out);
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for e in &self.entries {
            out.extend_from_slice(&e.verify_tag32.to_le_bytes());
            out.extend_from_slice(&e.full_group.to_le_bytes());
            out.extend_from_slice(&e.suffix_group.to_le_bytes());
        }
        out.extend_from_slice(&(self.bitmap_pool.len() as u32).to_le_bytes());
        for bm in &self.bitmap_pool {
            out.extend_from_slice(bytemuck::bytes_of(bm));
        }
        out.extend_from_slice(&(self.collisions.len() as u32).to_le_bytes());
        for col in &self.collisions {
            out.extend_from_slice(&(col.key.len() as u32).to_le_bytes());
            out.extend_from_slice(&col.key);
            out.extend_from_slice(&col.full_group.to_le_bytes());
            out.extend_from_slice(&col.suffix_group.to_le_bytes());
        }
        write_u16_map(out, &self.fallback_full);
        write_u16_map(out, &self.fallback_suffix);
    }

    fn read_from(data: &[u8], pos: &mut usize) -> Option<Self> {
        let filter = ZorFuseFilter16::read_from(data, pos)?;
        let mphf = PtrHashMphf::read_from(data, pos)?;
        let e_len = read_u32(data, pos)? as usize;
        let mut entries = Vec::with_capacity(e_len);
        for _ in 0..e_len {
            let verify_tag32 = read_u32(data, pos)?;
            let full_group = read_u16(data, pos)?;
            let suffix_group = read_u16(data, pos)?;
            entries.push(HyperDomainEntry {
                verify_tag32,
                full_group,
                suffix_group,
            });
        }
        let b_len = read_u32(data, pos)? as usize;
        let bm_bytes = core::mem::size_of::<RuleBitmap>();
        let end = (*pos).checked_add(b_len.checked_mul(bm_bytes)?)?;
        let raw_bms = data.get(*pos..end)?;
        *pos = end;
        let mut bitmap_pool = Vec::with_capacity(b_len);
        for chunk in raw_bms.chunks_exact(bm_bytes) {
            bitmap_pool.push(bytemuck::pod_read_unaligned::<RuleBitmap>(chunk));
        }

        let c_len = read_u32(data, pos)? as usize;
        let mut collisions = Vec::with_capacity(c_len);
        for _ in 0..c_len {
            let klen = read_u32(data, pos)? as usize;
            let kend = (*pos).checked_add(klen)?;
            let key = data.get(*pos..kend)?.to_vec().into_boxed_slice();
            *pos = kend;
            let full_group = read_u16(data, pos)?;
            let suffix_group = read_u16(data, pos)?;
            collisions.push(CollisionEntry {
                key,
                full_group,
                suffix_group,
            });
        }

        let fallback_full = read_u16_map(data, pos)?;
        let fallback_suffix = read_u16_map(data, pos)?;

        Some(Self {
            filter,
            mphf,
            entries: entries.into_boxed_slice(),
            bitmap_pool: bitmap_pool.into_boxed_slice(),
            collisions: collisions.into_boxed_slice(),
            fallback_full,
            fallback_suffix,
        })
    }
}

/// Fused domain matcher (`ZOR/BinaryFuse` + `PtrHash-CacheLineEF` + `SymbolicDerivDfa` `vpshufb` +
/// `dredge`/`dredge-chimera` overflow fallback) producing a 1,024-bit [`RuleBitmap`] in one pass.
pub struct FusedDomainMatcher {
    hyper_dict: HyperPtrDomainDict,
    deriv_dfa: Option<SymbolicDerivDfa>,
    dredge_db: Option<Database<Block>>,
    dredge_to_rule: Vec<u16>,
    chimera_db: Option<ChimeraDatabase>,
    chimera_specs: Vec<(u16, String)>,
}

impl FusedDomainMatcher {
    /// Compiles `(rule_idx, kind, pattern)` tuples into the v2.0 HyperPtr + SymbolicDerivDfa matcher.
    pub fn compile<'a, I>(entries: I) -> Result<Self, MatcherError>
    where
        I: IntoIterator<Item = (usize, DomainMatchKind, &'a str)>,
    {
        let mut full_map: FxHashMap<Box<[u8]>, RuleBitmap> = FxHashMap::default();
        let mut suffix_map: FxHashMap<Box<[u8]>, RuleBitmap> = FxHashMap::default();
        let mut deriv_specs: Vec<(u16, bool, String)> = Vec::new();
        let mut chimera_specs: Vec<(u16, String)> = Vec::new();

        for (rule_idx, kind, raw_pat) in entries {
            if rule_idx >= MAX_RULES_PER_EPOCH {
                return Err(MatcherError::RuleIndexOutOfBounds(rule_idx));
            }
            let cleaned = raw_pat.trim().trim_end_matches('.');
            if cleaned.is_empty() {
                continue;
            }
            match kind {
                DomainMatchKind::Full => {
                    let key = cleaned.as_bytes().to_ascii_lowercase().into_boxed_slice();
                    full_map.entry(key).or_default().set(rule_idx);
                }
                DomainMatchKind::Suffix => {
                    let stripped = cleaned.strip_prefix('.').unwrap_or(cleaned);
                    let key = stripped.as_bytes().to_ascii_lowercase().into_boxed_slice();
                    if !cleaned.starts_with('.') {
                        full_map.entry(key.clone()).or_default().set(rule_idx);
                    }
                    suffix_map.entry(key).or_default().set(rule_idx);
                }
                DomainMatchKind::Keyword => {
                    deriv_specs.push((rule_idx as u16, true, cleaned.to_owned()));
                }
                DomainMatchKind::Regex => {
                    if has_pcre_backreference(cleaned) {
                        chimera_specs.push((rule_idx as u16, cleaned.to_owned()));
                    } else {
                        deriv_specs.push((rule_idx as u16, false, cleaned.to_owned()));
                    }
                }
                DomainMatchKind::Geosite => {}
            }
        }

        let hyper_dict = HyperPtrDomainDict::compile(full_map, suffix_map);

        let (deriv_dfa, overflow) =
            SymbolicDerivDfa::compile(deriv_specs.iter().map(|(r, kw, s)| (*r, *kw, s.as_str())));

        let fallback_specs: Vec<(u16, bool, String)> = if deriv_dfa.is_some() {
            overflow
        } else {
            deriv_specs
        };

        let mut dredge_patterns = Vec::with_capacity(fallback_specs.len());
        let mut dredge_to_rule = Vec::with_capacity(fallback_specs.len());
        for (rule_idx, is_kw, pat) in &fallback_specs {
            let pid = u32::try_from(dredge_to_rule.len()).unwrap_or(u32::MAX);
            dredge_to_rule.push(*rule_idx);
            if *is_kw {
                dredge_patterns.push(Pattern::literal(
                    pid,
                    pat.as_bytes(),
                    PatternFlags::CASELESS | PatternFlags::SINGLEMATCH,
                ));
            } else {
                dredge_patterns.push(Pattern::regex(pid, pat.as_str(), PatternFlags::SINGLEMATCH));
            }
        }

        let dredge_db = if dredge_patterns.is_empty() {
            None
        } else {
            Some(
                Compiler::new()
                    .compile_block(&dredge_patterns)
                    .map_err(|e| MatcherError::DredgeCompile(e.to_string()))?,
            )
        };

        let chimera_db = compile_chimera_specs(&chimera_specs)?;

        Ok(Self {
            hyper_dict,
            deriv_dfa,
            dredge_db,
            dredge_to_rule,
            chimera_db,
            chimera_specs,
        })
    }

    /// Approximate in-memory footprint (bytes) of the HyperPtr dictionary and Minterm DFA.
    pub fn compact_byte_size(&self) -> usize {
        self.hyper_dict.byte_size()
            + self.deriv_dfa.as_ref().map_or(0, SymbolicDerivDfa::byte_size)
            + self
                .dredge_db
                .as_ref()
                .map_or(0, |db| db.to_bytes().len())
    }

    pub fn alloc_scratch(&self) -> DomainScratch {
        DomainScratch {
            dredge: self.dredge_db.as_ref().map(Database::alloc_scratch),
            chimera: self.chimera_db.as_ref().map(ChimeraDatabase::alloc_scratch),
        }
    }

    /// Evaluates a raw domain slice `&[u8]` against all 1,024 rules without heap allocation.
    pub fn match_domain(&self, raw_domain: &[u8], scratch: &mut DomainScratch) -> RuleBitmap {
        let trimmed = raw_domain.strip_suffix(b".").unwrap_or(raw_domain);
        let mut stack_lower = [0u8; 256];
        let domain: &[u8] = if trimmed.len() <= stack_lower.len() {
            for (dst, &src) in stack_lower.iter_mut().zip(trimmed.iter()) {
                *dst = src.to_ascii_lowercase();
            }
            &stack_lower[..trimmed.len()]
        } else {
            trimmed
        };

        let mut out = RuleBitmap::empty();
        self.hyper_dict.lookup_into(domain, true, &mut out);
        for (idx, &byte) in domain.iter().enumerate() {
            if byte == b'.' && idx + 1 < domain.len() {
                self.hyper_dict
                    .lookup_into(&domain[idx + 1..], false, &mut out);
            }
        }

        if let Some(dfa) = &self.deriv_dfa {
            dfa.scan_into(domain, &mut out);
        }

        if let (Some(db), Some(sc)) = (&self.dredge_db, scratch.dredge.as_mut()) {
            let _ = db.scan(domain, sc, |ev| {
                if let Some(&rule_idx) = self.dredge_to_rule.get(ev.id.0 as usize) {
                    out.set(usize::from(rule_idx));
                }
                ScanControl::Continue
            });
        }

        if let (Some(cdb), Some(csc)) = (&self.chimera_db, scratch.chimera.as_mut()) {
            let _ = cdb.scan(domain, csc, |ev| {
                if let Some((rule_idx, _)) = self.chimera_specs.get(ev.id.0 as usize) {
                    out.set(usize::from(*rule_idx));
                }
                ScanControl::Continue
            });
        }
        out
    }

    /// Serializes the compiled matcher (`DAEDOM02`) with CRC32 checksum.
    pub fn to_snapshot_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.compact_byte_size() + 256);
        buf.extend_from_slice(SNAPSHOT_MAGIC);
        self.hyper_dict.write_to(&mut buf);

        if let Some(dfa) = &self.deriv_dfa {
            buf.push(1);
            dfa.write_to(&mut buf);
        } else {
            buf.push(0);
        }

        buf.extend_from_slice(&(self.dredge_to_rule.len() as u32).to_le_bytes());
        for &r in &self.dredge_to_rule {
            buf.extend_from_slice(&r.to_le_bytes());
        }

        if let Some(db) = &self.dredge_db {
            let slab = db.to_bytes();
            buf.extend_from_slice(&(slab.len() as u32).to_le_bytes());
            buf.extend_from_slice(slab);
        } else {
            buf.extend_from_slice(&0u32.to_le_bytes());
        }

        buf.extend_from_slice(&(self.chimera_specs.len() as u32).to_le_bytes());
        for (rule_idx, pat) in &self.chimera_specs {
            buf.extend_from_slice(&rule_idx.to_le_bytes());
            let pb = pat.as_bytes();
            buf.extend_from_slice(&(pb.len() as u32).to_le_bytes());
            buf.extend_from_slice(pb);
        }

        let crc = crc32fast::hash(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());
        buf
    }

    /// Restores a [`FusedDomainMatcher`] from a CRC32-verified `DAEDOM02` snapshot.
    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, MatcherError> {
        let corrupt = |m: &str| MatcherError::SnapshotCorrupt(m.to_owned());
        if bytes.len() < 12 {
            return Err(corrupt("snapshot shorter than header + CRC32"));
        }
        let (payload, crc_tail) = bytes.split_at(bytes.len() - 4);
        let expected_crc = u32::from_le_bytes([crc_tail[0], crc_tail[1], crc_tail[2], crc_tail[3]]);
        if crc32fast::hash(payload) != expected_crc {
            return Err(corrupt("CRC32 checksum mismatch"));
        }
        if &payload[..8] != SNAPSHOT_MAGIC {
            return Err(corrupt("bad snapshot magic (expected DAEDOM02)"));
        }

        let mut pos = 8usize;
        let hyper_dict =
            HyperPtrDomainDict::read_from(payload, &mut pos).ok_or_else(|| corrupt("hyper_dict"))?;
        let has_dfa = *payload.get(pos).ok_or_else(|| corrupt("dfa flag"))?;
        pos += 1;
        let deriv_dfa = if has_dfa != 0 {
            Some(SymbolicDerivDfa::read_from(payload, &mut pos).ok_or_else(|| corrupt("deriv_dfa"))?)
        } else {
            None
        };

        let map_len = read_u32(payload, &mut pos).ok_or_else(|| corrupt("dredge_to_rule len"))? as usize;
        let mut dredge_to_rule = Vec::with_capacity(map_len);
        for _ in 0..map_len {
            dredge_to_rule.push(read_u16(payload, &mut pos).ok_or_else(|| corrupt("rule_idx"))?);
        }

        let slab_len = read_u32(payload, &mut pos).ok_or_else(|| corrupt("slab_len"))? as usize;
        let dredge_db = if slab_len == 0 {
            None
        } else {
            let end = pos
                .checked_add(slab_len)
                .ok_or_else(|| corrupt("slab overflow"))?;
            let slab = payload
                .get(pos..end)
                .ok_or_else(|| corrupt("truncated slab"))?;
            pos = end;
            Some(
                Database::<Block>::from_bytes(slab)
                    .map_err(|e| MatcherError::SnapshotCorrupt(e.to_string()))?,
            )
        };

        let c_len = read_u32(payload, &mut pos).ok_or_else(|| corrupt("chimera len"))? as usize;
        let mut chimera_specs = Vec::with_capacity(c_len);
        for _ in 0..c_len {
            let ridx = read_u16(payload, &mut pos).ok_or_else(|| corrupt("chimera rule_idx"))?;
            let plen = read_u32(payload, &mut pos).ok_or_else(|| corrupt("chimera pat len"))? as usize;
            let end = pos
                .checked_add(plen)
                .ok_or_else(|| corrupt("chimera overflow"))?;
            let pbytes = payload
                .get(pos..end)
                .ok_or_else(|| corrupt("chimera pat"))?;
            pos = end;
            let pat = String::from_utf8(pbytes.to_vec())
                .map_err(|_| corrupt("chimera pat not UTF-8"))?;
            chimera_specs.push((ridx, pat));
        }

        let chimera_db = compile_chimera_specs(&chimera_specs)?;

        Ok(Self {
            hyper_dict,
            deriv_dfa,
            dredge_db,
            dredge_to_rule,
            chimera_db,
            chimera_specs,
        })
    }
}

fn has_pcre_backreference(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\\' {
            let next = bytes[i + 1];
            if (b'1'..=b'9').contains(&next) {
                return true;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    false
}

fn compile_chimera_specs(specs: &[(u16, String)]) -> Result<Option<ChimeraDatabase>, MatcherError> {
    if specs.is_empty() {
        return Ok(None);
    }
    let pats: Vec<ChimeraPattern<'_>> = specs
        .iter()
        .enumerate()
        .map(|(i, (_, s))| ChimeraPattern::new(i as u32, s.as_str(), PatternFlags::SINGLEMATCH))
        .collect();
    ChimeraCompiler::new(CaptureMode::NoGroups)
        .compile(&pats)
        .map(Some)
        .map_err(|e| MatcherError::DredgeCompile(format!("chimera: {e}")))
}

fn write_u16_map(out: &mut Vec<u8>, map: &FxHashMap<Box<[u8]>, u16>) {
    out.extend_from_slice(&(map.len() as u32).to_le_bytes());
    for (k, &v) in map {
        out.extend_from_slice(&(k.len() as u32).to_le_bytes());
        out.extend_from_slice(k);
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn read_u16_map(data: &[u8], pos: &mut usize) -> Option<FxHashMap<Box<[u8]>, u16>> {
    let count = read_u32(data, pos)? as usize;
    let mut map = FxHashMap::with_capacity_and_hasher(count, Default::default());
    for _ in 0..count {
        let klen = read_u32(data, pos)? as usize;
        let end = (*pos).checked_add(klen)?;
        let key = data.get(*pos..end)?.to_vec().into_boxed_slice();
        *pos = end;
        let val = read_u16(data, pos)?;
        map.insert(key, val);
    }
    Some(map)
}

fn read_u32(data: &[u8], pos: &mut usize) -> Option<u32> {
    let end = (*pos).checked_add(4)?;
    let b = data.get(*pos..end)?;
    *pos = end;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u16(data: &[u8], pos: &mut usize) -> Option<u16> {
    let end = (*pos).checked_add(2)?;
    let b = data.get(*pos..end)?;
    *pos = end;
    Some(u16::from_le_bytes([b[0], b[1]]))
}
