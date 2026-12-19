// SPDX-License-Identifier: AGPL-3.0-only
//! SIMD-fused domain matcher (`dredge` + `dredge-chimera` + reverse-label suffix index) with
//! CRC32-verified binary slab snapshot serialization (`to_snapshot_bytes` / `from_snapshot_bytes`).

use dae_abi::{MAX_RULES_PER_EPOCH, RuleBitmap};
use dae_syntax::DomainMatchKind;
use dredge::{Block, Compiler, Database, Pattern, PatternFlags, ScanControl, Scratch};
use dredge_chimera::{CaptureMode, ChimeraCompiler, ChimeraDatabase, ChimeraPattern, ChimeraScratch};
use rustc_hash::FxHashMap;
use thiserror::Error;

const SNAPSHOT_MAGIC: &[u8; 8] = b"DAEDOM01";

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

/// Fused domain matcher producing a 1,024-bit [`RuleBitmap`] in a single byte-clean pass.
pub struct FusedDomainMatcher {
    full_map: FxHashMap<Box<[u8]>, RuleBitmap>,
    suffix_map: FxHashMap<Box<[u8]>, RuleBitmap>,
    dredge_db: Option<Database<Block>>,
    dredge_to_rule: Vec<u16>,
    chimera_db: Option<ChimeraDatabase>,
    chimera_specs: Vec<(u16, String)>,
}

impl FusedDomainMatcher {
    /// Compiles `(rule_idx, kind, pattern)` tuples into a fused SIMD + label matcher.
    pub fn compile<'a, I>(entries: I) -> Result<Self, MatcherError>
    where
        I: IntoIterator<Item = (usize, DomainMatchKind, &'a str)>,
    {
        let mut full_map: FxHashMap<Box<[u8]>, RuleBitmap> = FxHashMap::default();
        let mut suffix_map: FxHashMap<Box<[u8]>, RuleBitmap> = FxHashMap::default();
        let mut dredge_patterns = Vec::new();
        let mut dredge_to_rule = Vec::new();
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
                    let pid = u32::try_from(dredge_to_rule.len()).unwrap_or(u32::MAX);
                    dredge_to_rule.push(rule_idx as u16);
                    dredge_patterns.push(Pattern::literal(
                        pid,
                        cleaned.as_bytes(),
                        PatternFlags::CASELESS | PatternFlags::SINGLEMATCH,
                    ));
                }
                DomainMatchKind::Regex => {
                    if has_pcre_backreference(cleaned) {
                        chimera_specs.push((rule_idx as u16, cleaned.to_owned()));
                    } else {
                        let pid = u32::try_from(dredge_to_rule.len()).unwrap_or(u32::MAX);
                        dredge_to_rule.push(rule_idx as u16);
                        dredge_patterns.push(Pattern::regex(
                            pid,
                            cleaned,
                            PatternFlags::SINGLEMATCH,
                        ));
                    }
                }
                DomainMatchKind::Geosite => {}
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
            full_map,
            suffix_map,
            dredge_db,
            dredge_to_rule,
            chimera_db,
            chimera_specs,
        })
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
        if let Some(bits) = self.full_map.get(domain) {
            out.or_assign(bits);
        }
        for (idx, &byte) in domain.iter().enumerate() {
            if byte == b'.'
                && idx + 1 < domain.len()
                && let Some(bits) = self.suffix_map.get(&domain[idx + 1..])
            {
                out.or_assign(bits);
            }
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

    /// Serializes the compiled matcher—including the 64-byte-aligned `dredge` SIMD binary slab—into
    /// a CRC32-verified snapshot for `<10 ms` cold starts on routers.
    pub fn to_snapshot_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4096);
        buf.extend_from_slice(SNAPSHOT_MAGIC);
        write_bitmap_map(&mut buf, &self.full_map);
        write_bitmap_map(&mut buf, &self.suffix_map);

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

    /// Restores a [`FusedDomainMatcher`] from [`Self::to_snapshot_bytes`] without re-running `dredge::Compiler`.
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
            return Err(corrupt("bad snapshot magic"));
        }

        let mut pos = 8usize;
        let full_map = read_bitmap_map(payload, &mut pos).ok_or_else(|| corrupt("full_map"))?;
        let suffix_map = read_bitmap_map(payload, &mut pos).ok_or_else(|| corrupt("suffix_map"))?;

        let map_len = read_u32(payload, &mut pos).ok_or_else(|| corrupt("dredge_to_rule len"))? as usize;
        let mut dredge_to_rule = Vec::with_capacity(map_len);
        for _ in 0..map_len {
            dredge_to_rule.push(read_u16(payload, &mut pos).ok_or_else(|| corrupt("rule_idx"))?);
        }

        let slab_len = read_u32(payload, &mut pos).ok_or_else(|| corrupt("slab_len"))? as usize;
        let dredge_db = if slab_len == 0 {
            None
        } else {
            let end = pos.checked_add(slab_len).ok_or_else(|| corrupt("slab overflow"))?;
            let slab = payload.get(pos..end).ok_or_else(|| corrupt("truncated slab"))?;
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
            let slen = read_u32(payload, &mut pos).ok_or_else(|| corrupt("chimera pat len"))? as usize;
            let end = pos.checked_add(slen).ok_or_else(|| corrupt("chimera pat overflow"))?;
            let sbytes = payload.get(pos..end).ok_or_else(|| corrupt("chimera pat bytes"))?;
            pos = end;
            let pat = std::str::from_utf8(sbytes)
                .map_err(|_| corrupt("chimera pattern UTF-8"))?
                .to_owned();
            chimera_specs.push((ridx, pat));
        }

        let chimera_db = compile_chimera_specs(&chimera_specs)?;
        Ok(Self {
            full_map,
            suffix_map,
            dredge_db,
            dredge_to_rule,
            chimera_db,
            chimera_specs,
        })
    }
}

fn has_pcre_backreference(pat: &str) -> bool {
    let b = pat.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'\\' {
            if b[i + 1].is_ascii_digit() && b[i + 1] != b'0' {
                return true;
            }
            i += 2;
        } else {
            i += 1;
        }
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
        .map(|(idx, (_, pat))| {
            ChimeraPattern::new(idx as u32, pat.as_str(), PatternFlags::SINGLEMATCH)
        })
        .collect();
    let db = ChimeraCompiler::new(CaptureMode::NoGroups)
        .compile(&pats)
        .map_err(|e| MatcherError::DredgeCompile(e.to_string()))?;
    Ok(Some(db))
}

fn write_bitmap_map(out: &mut Vec<u8>, map: &FxHashMap<Box<[u8]>, RuleBitmap>) {
    out.extend_from_slice(&(map.len() as u32).to_le_bytes());
    for (k, v) in map {
        out.extend_from_slice(&(k.len() as u32).to_le_bytes());
        out.extend_from_slice(k);
        out.extend_from_slice(bytemuck::bytes_of(v));
    }
}

fn read_bitmap_map(buf: &[u8], pos: &mut usize) -> Option<FxHashMap<Box<[u8]>, RuleBitmap>> {
    let count = read_u32(buf, pos)? as usize;
    let mut map = FxHashMap::default();
    for _ in 0..count {
        let klen = read_u32(buf, pos)? as usize;
        let kend = pos.checked_add(klen)?;
        let key = buf.get(*pos..kend)?.to_vec().into_boxed_slice();
        *pos = kend;
        let bsize = core::mem::size_of::<RuleBitmap>();
        let bend = pos.checked_add(bsize)?;
        let bslice = buf.get(*pos..bend)?;
        *pos = bend;
        let bitmap: RuleBitmap = bytemuck::pod_read_unaligned(bslice);
        map.insert(key, bitmap);
    }
    Some(map)
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let s = buf.get(*pos..end)?;
    *pos = end;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Option<u16> {
    let end = pos.checked_add(2)?;
    let s = buf.get(*pos..end)?;
    *pos = end;
    Some(u16::from_le_bytes([s[0], s[1]]))
}
