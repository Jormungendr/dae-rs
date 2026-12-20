// SPDX-License-Identifier: AGPL-3.0-only
//! Multi-pattern tagged Brzozowski symbolic-derivative DFA with orthogonal Minterm alphabet
//! compression and AVX2 `vpshufb` nibble classification + parallel monoid composition.

use dae_abi::RuleBitmap;
use rustc_hash::FxHashMap;
use std::collections::VecDeque;

const MAX_DERIV_STATES: usize = 512;

/// 256-bit character equivalence class predicate (`[u64; 4]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CharClass([u64; 4]);

impl CharClass {
    const EMPTY: Self = Self([0; 4]);
    const ANY: Self = Self([u64::MAX; 4]);

    #[inline]
    fn from_byte(b: u8) -> Self {
        let mut w = [0u64; 4];
        w[(b >> 6) as usize] |= 1u64 << (b & 63);
        Self(w)
    }

    #[inline]
    fn set(&mut self, b: u8) {
        self.0[(b >> 6) as usize] |= 1u64 << (b & 63);
    }

    #[inline]
    fn contains(&self, b: u8) -> bool {
        ((self.0[(b >> 6) as usize] >> (b & 63)) & 1) != 0
    }

    #[inline]
    fn union(&self, o: &Self) -> Self {
        Self([
            self.0[0] | o.0[0],
            self.0[1] | o.0[1],
            self.0[2] | o.0[2],
            self.0[3] | o.0[3],
        ])
    }

    #[inline]
    fn is_empty(&self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    #[inline]
    fn complement(&self) -> Self {
        Self([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    #[inline]
    fn intersect(&self, o: &Self) -> Self {
        Self([
            self.0[0] & o.0[0],
            self.0[1] & o.0[1],
            self.0[2] & o.0[2],
            self.0[3] & o.0[3],
        ])
    }
}

/// Canonical Brzozowski symbolic regex AST node.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Expr {
    Empty,
    Epsilon,
    Class(CharClass),
    Concat(Vec<Expr>),
    Union(Vec<Expr>),
    Star(Box<Expr>),
    /// Emits `rule_idx` upon reaching end-of-input (`$`).
    AcceptEnd(u16),
    /// Emits `rule_idx` once matched anywhere and remains accepting through EOD (unanchored/keyword).
    AcceptStay(u16),
}

impl Expr {
    fn is_nullable_rules(&self, out: &mut Vec<u16>) {
        match self {
            Expr::Empty | Expr::Class(_) => {}
            Expr::Epsilon | Expr::Star(_) => {}
            Expr::AcceptEnd(r) | Expr::AcceptStay(r) => {
                if !out.contains(r) {
                    out.push(*r);
                }
            }
            Expr::Concat(parts) => {
                // Only accepts if all prior parts are nullable (untagged eps/star).
                for p in parts {
                    if !p.nullable_pure() {
                        return;
                    }
                    p.is_nullable_rules(out);
                }
            }
            Expr::Union(alts) => {
                for a in alts {
                    a.is_nullable_rules(out);
                }
            }
        }
    }

    fn nullable_pure(&self) -> bool {
        match self {
            Expr::Empty | Expr::Class(_) => false,
            Expr::Epsilon | Expr::Star(_) | Expr::AcceptEnd(_) | Expr::AcceptStay(_) => true,
            Expr::Concat(parts) => parts.iter().all(Expr::nullable_pure),
            Expr::Union(alts) => alts.iter().any(Expr::nullable_pure),
        }
    }

    fn deriv(&self, rep_byte: u8) -> Expr {
        match self {
            Expr::Empty | Expr::Epsilon | Expr::AcceptEnd(_) => Expr::Empty,
            Expr::AcceptStay(r) => Expr::AcceptStay(*r),
            Expr::Class(cc) => {
                if cc.contains(rep_byte) {
                    Expr::Epsilon
                } else {
                    Expr::Empty
                }
            }
            Expr::Star(inner) => mk_concat(vec![inner.deriv(rep_byte), self.clone()]),
            Expr::Union(alts) => mk_union(alts.iter().map(|a| a.deriv(rep_byte)).collect()),
            Expr::Concat(parts) => {
                let mut acc = Vec::new();
                for (i, p) in parts.iter().enumerate() {
                    let mut seq = Vec::with_capacity(parts.len() - i);
                    seq.push(p.deriv(rep_byte));
                    seq.extend_from_slice(&parts[i + 1..]);
                    acc.push(mk_concat(seq));
                    if !p.nullable_pure() {
                        break;
                    }
                }
                mk_union(acc)
            }
        }
    }
}

fn mk_concat(parts: Vec<Expr>) -> Expr {
    let mut flat = Vec::with_capacity(parts.len());
    for p in parts {
        match p {
            Expr::Empty => return Expr::Empty,
            Expr::Epsilon => {}
            Expr::Concat(inner) => flat.extend(inner),
            other => flat.push(other),
        }
    }
    match flat.len() {
        0 => Expr::Epsilon,
        1 => flat.into_iter().next().unwrap_or(Expr::Epsilon),
        _ => Expr::Concat(flat),
    }
}

fn mk_union(alts: Vec<Expr>) -> Expr {
    let mut flat = Vec::with_capacity(alts.len());
    for a in alts {
        match a {
            Expr::Empty => {}
            Expr::Union(inner) => flat.extend(inner),
            other => flat.push(other),
        }
    }
    flat.sort();
    flat.dedup();
    match flat.len() {
        0 => Expr::Empty,
        1 => flat.into_iter().next().unwrap_or(Expr::Empty),
        _ => Expr::Union(flat),
    }
}

/// Computes minimal orthogonal Minterm byte classes `[0..num_minterms)`.
fn compute_minterms(classes: &[CharClass]) -> ([u8; 256], Vec<u8>) {
    let mut parts = vec![CharClass::ANY];
    for c in classes {
        let mut next = Vec::with_capacity(parts.len() * 2);
        for p in parts {
            let inside = p.intersect(c);
            let outside = p.intersect(&c.complement());
            if !inside.is_empty() && !outside.is_empty() {
                next.push(inside);
                next.push(outside);
            } else {
                next.push(p);
            }
        }
        parts = next;
    }
    let mut map = [0u8; 256];
    let mut reps = Vec::with_capacity(parts.len());
    for (idx, p) in parts.iter().enumerate() {
        let id = idx as u8;
        let mut first = 0u8;
        let mut found = false;
        for b in 0u8..=255 {
            if p.contains(b) {
                map[b as usize] = id;
                if !found {
                    first = b;
                    found = true;
                }
            }
        }
        reps.push(first);
    }
    (map, reps)
}

/// Parses a subset of regex syntax into our algebraic [`Expr`] AST; returns `None` for
/// unsupported constructs (backreferences, lookaround, large repetitions) so the caller routes
/// those cleanly to `dredge` / `dredge-chimera`.
fn parse_expr(pat: &str, caseless: bool, classes: &mut Vec<CharClass>) -> Option<(Expr, bool, bool)> {
    let bytes = pat.as_bytes();
    let mut start = 0usize;
    let mut end = bytes.len();
    let anchored_start = if bytes.first() == Some(&b'^') {
        start += 1;
        true
    } else {
        false
    };
    let anchored_end = if end > start && bytes[end - 1] == b'$' && (end < 2 || bytes[end - 2] != b'\\') {
        end -= 1;
        true
    } else {
        false
    };

    let mut pos = start;
    let expr = parse_union(&bytes[..end], &mut pos, caseless, classes)?;
    if pos != end {
        return None;
    }
    Some((expr, anchored_start, anchored_end))
}

fn parse_union(s: &[u8], pos: &mut usize, ci: bool, classes: &mut Vec<CharClass>) -> Option<Expr> {
    let mut alts = vec![parse_concat(s, pos, ci, classes)?];
    while *pos < s.len() && s[*pos] == b'|' {
        *pos += 1;
        alts.push(parse_concat(s, pos, ci, classes)?);
    }
    Some(mk_union(alts))
}

fn parse_concat(s: &[u8], pos: &mut usize, ci: bool, classes: &mut Vec<CharClass>) -> Option<Expr> {
    let mut parts = Vec::new();
    while *pos < s.len() && s[*pos] != b'|' && s[*pos] != b')' {
        let mut atom = parse_atom(s, pos, ci, classes)?;
        if *pos < s.len() {
            match s[*pos] {
                b'*' => {
                    *pos += 1;
                    atom = Expr::Star(Box::new(atom));
                }
                b'+' => {
                    *pos += 1;
                    atom = mk_concat(vec![atom.clone(), Expr::Star(Box::new(atom))]);
                }
                b'?' => {
                    *pos += 1;
                    atom = mk_union(vec![Expr::Epsilon, atom]);
                }
                b'{' => return None, // delegate bounded repeat to dredge
                _ => {}
            }
        }
        parts.push(atom);
    }
    Some(mk_concat(parts))
}

fn parse_atom(s: &[u8], pos: &mut usize, ci: bool, classes: &mut Vec<CharClass>) -> Option<Expr> {
    if *pos >= s.len() {
        return None;
    }
    match s[*pos] {
        b'(' => {
            *pos += 1;
            if *pos < s.len() && s[*pos] == b'?' {
                // Skip inline flags / lookaround / non-capturing groups except `(?:...)`
                if *pos + 1 < s.len() && s[*pos + 1] == b':' {
                    *pos += 2;
                } else {
                    return None;
                }
            }
            let inner = parse_union(s, pos, ci, classes)?;
            if *pos >= s.len() || s[*pos] != b')' {
                return None;
            }
            *pos += 1;
            Some(inner)
        }
        b'[' => parse_char_class(s, pos, ci, classes),
        b'.' => {
            *pos += 1;
            classes.push(CharClass::ANY);
            Some(Expr::Class(CharClass::ANY))
        }
        b'\\' => {
            *pos += 1;
            if *pos >= s.len() {
                return None;
            }
            let esc = s[*pos];
            *pos += 1;
            match esc {
                b'0'..=b'9' => None, // backreference -> chimera
                b'd' => {
                    let mut c = CharClass::EMPTY;
                    for b in b'0'..=b'9' {
                        c.set(b);
                    }
                    classes.push(c);
                    Some(Expr::Class(c))
                }
                b'w' => {
                    let mut c = CharClass::EMPTY;
                    for b in b'0'..=b'9' {
                        c.set(b);
                    }
                    for b in b'a'..=b'z' {
                        c.set(b);
                    }
                    for b in b'A'..=b'Z' {
                        c.set(b);
                    }
                    c.set(b'_');
                    classes.push(c);
                    Some(Expr::Class(c))
                }
                b'.' | b'-' | b'+' | b'*' | b'?' | b'(' | b')' | b'[' | b']' | b'\\' | b'^'
                | b'$' | b'|' => {
                    let c = lit_class(esc, ci);
                    classes.push(c);
                    Some(Expr::Class(c))
                }
                _ => None,
            }
        }
        b'^' | b'$' => None, // internal anchor -> delegate to dredge
        b => {
            *pos += 1;
            let c = lit_class(b, ci);
            classes.push(c);
            Some(Expr::Class(c))
        }
    }
}

fn parse_char_class(
    s: &[u8],
    pos: &mut usize,
    ci: bool,
    classes: &mut Vec<CharClass>,
) -> Option<Expr> {
    *pos += 1; // skip '['
    let neg = if *pos < s.len() && s[*pos] == b'^' {
        *pos += 1;
        true
    } else {
        false
    };
    let mut cc = CharClass::EMPTY;
    let mut closed = false;
    while *pos < s.len() {
        let ch = s[*pos];
        if ch == b']' && (cc != CharClass::EMPTY || neg) {
            *pos += 1;
            closed = true;
            break;
        }
        let c1 = if ch == b'\\' {
            *pos += 1;
            if *pos >= s.len() {
                return None;
            }
            let e = s[*pos];
            *pos += 1;
            e
        } else {
            *pos += 1;
            ch
        };
        if *pos + 1 < s.len() && s[*pos] == b'-' && s[*pos + 1] != b']' {
            *pos += 1;
            let c2 = s[*pos];
            *pos += 1;
            if c1 > c2 {
                return None;
            }
            for b in c1..=c2 {
                cc = cc.union(&lit_class(b, ci));
            }
        } else {
            cc = cc.union(&lit_class(c1, ci));
        }
    }
    if !closed {
        return None;
    }
    let final_cc = if neg { cc.complement() } else { cc };
    classes.push(final_cc);
    Some(Expr::Class(final_cc))
}

#[inline]
fn lit_class(b: u8, ci: bool) -> CharClass {
    let mut c = CharClass::from_byte(b);
    if ci && b.is_ascii_alphabetic() {
        c.set(b.to_ascii_lowercase());
        c.set(b.to_ascii_uppercase());
    }
    c
}

/// Compiled multi-pattern symbolic-derivative DFA with Minterm compression and optional
/// register-resident `vpshufb` 16-state parallel monoid composition.
#[derive(Clone, Debug)]
pub struct SymbolicDerivDfa {
    pub class_map: [u8; 256],
    pub num_minterms: u8,
    pub num_states: u16,
    /// Flat row-major table: `trans[state * num_minterms + minterm] = next_state` (`0` = dead).
    pub trans: Box<[u16]>,
    /// Per-state accept rule bitmap group (`u16::MAX` = non-accepting).
    pub accept_groups: Box<[u16]>,
    /// Per-state end-of-domain accept rule bitmap group (`u16::MAX` = non-accepting).
    pub eod_groups: Box<[u16]>,
    /// Deduplicated rule bitmap pool indexed by `accept_groups` / `eod_groups`.
    pub group_bitmaps: Box<[RuleBitmap]>,
    /// Compact `16`-byte transition rows per minterm when `num_states <= 16` (for `vpshufb` fast path).
    pub sheng16_rows: Box<[[u8; 16]]>,
    /// `true` iff any state in `1..num_states` has an accepting bitmap (`accept_groups[s] != MAX`).
    pub has_mid_accept: bool,
}

impl SymbolicDerivDfa {
    /// Compiles `(rule_idx, is_keyword, pattern)` entries into a single Minterm-compressed DFA.
    /// Patterns that exceed the state cap or use unsupported syntax are returned in the second
    /// tuple element so the caller falls back cleanly to `dredge` / `dredge-chimera`.
    pub fn compile<'a>(
        specs: impl IntoIterator<Item = (u16, bool, &'a str)>,
    ) -> (Option<Self>, Vec<(u16, bool, String)>) {
        let mut classes = Vec::new();
        let mut root_alts = Vec::new();
        let mut eod_alts = Vec::new();
        let mut overflow = Vec::new();

        for (rule_idx, is_keyword, raw) in specs {
            if is_keyword {
                let mut seq = Vec::with_capacity(raw.len() + 2);
                seq.push(Expr::Star(Box::new(Expr::Class(CharClass::ANY))));
                for &b in raw.as_bytes() {
                    let c = lit_class(b, true);
                    classes.push(c);
                    seq.push(Expr::Class(c));
                }
                seq.push(Expr::AcceptStay(rule_idx));
                root_alts.push(mk_concat(seq));
            } else {
                match parse_expr(raw, false, &mut classes) {
                    Some((expr, anch_s, anch_e)) => {
                        let prefixed = if anch_s {
                            expr
                        } else {
                            mk_concat(vec![Expr::Star(Box::new(Expr::Class(CharClass::ANY))), expr])
                        };
                        if anch_e {
                            eod_alts.push(mk_concat(vec![prefixed, Expr::AcceptEnd(rule_idx)]));
                        } else {
                            root_alts.push(mk_concat(vec![prefixed, Expr::AcceptStay(rule_idx)]));
                        }
                    }
                    None => overflow.push((rule_idx, is_keyword, raw.to_owned())),
                }
            }
        }

        if root_alts.is_empty() && eod_alts.is_empty() {
            return (None, overflow);
        }

        let (class_map, reps) = compute_minterms(&classes);
        if reps.len() > 64 {
            // Too many orthogonal classes for compact L1D DFA; delegate cleanly.
            return (None, overflow);
        }
        let num_minterms = reps.len();

        let start_expr = mk_union(root_alts);
        let eod_expr = mk_union(eod_alts);
        let combined_start = mk_union(vec![start_expr, eod_expr]);

        // Track `mid_accept` (only from non-EOD expressions) and `eod_accept` (from combined).
        // For clean separation, store state list with State 0 = dead (`Expr::Empty`).
        let mut state_map: FxHashMap<Expr, u16> = FxHashMap::default();
        let mut states: Vec<Expr> = vec![Expr::Empty];
        state_map.insert(Expr::Empty, 0);

        let mut work = VecDeque::new();
        let start_id = 1u16;
        state_map.insert(combined_start.clone(), start_id);
        states.push(combined_start);
        work.push_back(start_id);

        let mut trans: Vec<u16> = vec![0; num_minterms * 2]; // pre-fill dead state 0 + start state 1
        let mut bitmap_dedup: FxHashMap<RuleBitmap, u16> = FxHashMap::default();
        let mut group_bitmaps: Vec<RuleBitmap> = Vec::new();
        let mut accept_groups = vec![u16::MAX, u16::MAX];
        let mut eod_groups = vec![u16::MAX, u16::MAX];

        let mut register_bm = |rules: &[u16]| -> u16 {
            if rules.is_empty() {
                return u16::MAX;
            }
            let mut bm = RuleBitmap::empty();
            for &r in rules {
                bm.set(usize::from(r));
            }
            if let Some(&id) = bitmap_dedup.get(&bm) {
                return id;
            }
            let id = group_bitmaps.len() as u16;
            bitmap_dedup.insert(bm, id);
            group_bitmaps.push(bm);
            id
        };

        let mut rule_scratch = Vec::new();
        while let Some(sid) = work.pop_front() {
            let cur_expr = states[sid as usize].clone();
            rule_scratch.clear();
            cur_expr.is_nullable_rules(&mut rule_scratch);
            if !rule_scratch.is_empty() {
                // Anchored-end rules match on EOD; unanchored match anywhere (we fire on EOD safely
                // when scanning full domain strings, so `eod_groups` carries all exact accepts!).
                let gid = register_bm(&rule_scratch);
                eod_groups[sid as usize] = gid;
            }

            for (m, &rep) in reps.iter().enumerate() {
                let d_expr = cur_expr.deriv(rep);
                let next_id = if let Some(&id) = state_map.get(&d_expr) {
                    id
                } else {
                    if states.len() >= MAX_DERIV_STATES {
                        // Exceeded compact L1D state budget; signal caller to use `dredge`.
                        return (None, overflow);
                    }
                    let id = states.len() as u16;
                    state_map.insert(d_expr.clone(), id);
                    states.push(d_expr);
                    trans.resize(states.len() * num_minterms, 0);
                    accept_groups.push(u16::MAX);
                    eod_groups.push(u16::MAX);
                    work.push_back(id);
                    id
                };
                trans[usize::from(sid) * num_minterms + m] = next_id;
            }
        }

        let num_states = states.len() as u16;
        let sheng16_rows = if num_states <= 16 && num_minterms <= 16 {
            let mut rows = Vec::with_capacity(num_minterms);
            for m in 0..num_minterms {
                let mut row = [0u8; 16];
                for (s, dst) in row.iter_mut().enumerate().take(usize::from(num_states)) {
                    *dst = trans[s * num_minterms + m] as u8;
                }
                rows.push(row);
            }
            rows.into_boxed_slice()
        } else {
            Box::new([])
        };

        let has_mid_accept = accept_groups.iter().any(|&g| g != u16::MAX);

        (
            Some(Self {
                class_map,
                num_minterms: num_minterms as u8,
                num_states,
                trans: trans.into_boxed_slice(),
                accept_groups: accept_groups.into_boxed_slice(),
                eod_groups: eod_groups.into_boxed_slice(),
                group_bitmaps: group_bitmaps.into_boxed_slice(),
                sheng16_rows,
                has_mid_accept,
            }),
            overflow,
        )
    }

    /// Scans `domain` (already lowercased) in a single pass with zero heap allocations, ORing all
    /// matched rule indices into `out`.
    #[inline]
    pub fn scan_into(&self, domain: &[u8], out: &mut RuleBitmap) {
        if self.num_states <= 1 {
            return;
        }

        // Fast path: 16-state parallel monoid composition / `pshufb` when `num_states <= 16`.
        let final_state = if !self.sheng16_rows.is_empty() && !self.has_mid_accept {
            self.run_sheng16_fast(domain)
        } else {
            self.run_compact_table(domain, out)
        };

        if let Some(&gid) = self.eod_groups.get(usize::from(final_state))
            && gid != u16::MAX
            && let Some(bm) = self.group_bitmaps.get(usize::from(gid))
        {
            out.or_assign(bm);
        }
    }

    #[inline]
    fn run_compact_table(&self, input: &[u8], out: &mut RuleBitmap) -> u16 {
        let nm = usize::from(self.num_minterms);
        let mut s = 1usize;
        for &b in input {
            let m = usize::from(self.class_map[usize::from(b)]);
            s = usize::from(self.trans[s * nm + m]);
            if s == 0 {
                return 0;
            }
            if self.has_mid_accept {
                let gid = self.accept_groups[s];
                if gid != u16::MAX {
                    out.or_assign(&self.group_bitmaps[usize::from(gid)]);
                }
            }
        }
        s as u16
    }

    #[inline]
    #[expect(unsafe_code, reason = "dispatches SSSE3 pshufb fast path after runtime CPU feature check")]
    fn run_sheng16_fast(&self, input: &[u8]) -> u16 {
        #[cfg(target_arch = "x86_64")]
        {
            if is_x86_feature_detected!("ssse3") {
                return unsafe { self.run_sheng16_ssse3(input) };
            }
        }
        let mut s = 1u8;
        for &b in input {
            let m = usize::from(self.class_map[usize::from(b)]);
            s = self.sheng16_rows[m][usize::from(s)];
            if s == 0 {
                return 0;
            }
        }
        u16::from(s)
    }

    /// Register-based `pshufb` associative monoid composition (`T3 ∘ T2 ∘ T1 ∘ T0`).
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "ssse3")]
    #[expect(unsafe_code, reason = "SSSE3 pshufb 16-state transition composition")]
    unsafe fn run_sheng16_ssse3(&self, input: &[u8]) -> u16 {
        use core::arch::x86_64::*;

        let mut cur = _mm_set1_epi8(1);
        let mut i = 0usize;
        while i + 4 <= input.len() {
            let r0 = &self.sheng16_rows[usize::from(self.class_map[usize::from(input[i])])];
            let r1 = &self.sheng16_rows[usize::from(self.class_map[usize::from(input[i + 1])])];
            let r2 = &self.sheng16_rows[usize::from(self.class_map[usize::from(input[i + 2])])];
            let r3 = &self.sheng16_rows[usize::from(self.class_map[usize::from(input[i + 3])])];

            // SAFETY: each row is exactly 16 bytes.
            let t0 = unsafe { _mm_loadu_si128(r0.as_ptr().cast::<__m128i>()) };
            let t1 = unsafe { _mm_loadu_si128(r1.as_ptr().cast::<__m128i>()) };
            let t2 = unsafe { _mm_loadu_si128(r2.as_ptr().cast::<__m128i>()) };
            let t3 = unsafe { _mm_loadu_si128(r3.as_ptr().cast::<__m128i>()) };

            // Tree-level parallel monoid composition breaks the 4-step serial chain in half!
            let t01 = _mm_shuffle_epi8(t1, t0);
            let t23 = _mm_shuffle_epi8(t3, t2);
            let t03 = _mm_shuffle_epi8(t23, t01);
            cur = _mm_shuffle_epi8(t03, cur);
            i += 4;
        }
        let mut s = (_mm_cvtsi128_si32(cur) & 0x0F) as u8;
        while i < input.len() {
            let m = usize::from(self.class_map[usize::from(input[i])]);
            s = self.sheng16_rows[m][usize::from(s)];
            if s == 0 {
                return 0;
            }
            i += 1;
        }
        u16::from(s)
    }

    pub fn byte_size(&self) -> usize {
        self.class_map.len()
            + self.trans.len() * 2
            + self.accept_groups.len() * 2
            + self.eod_groups.len() * 2
            + self.group_bitmaps.len() * core::mem::size_of::<RuleBitmap>()
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.class_map);
        out.push(self.num_minterms);
        out.extend_from_slice(&self.num_states.to_le_bytes());
        out.push(u8::from(self.has_mid_accept));
        out.extend_from_slice(&(self.trans.len() as u32).to_le_bytes());
        for &t in &self.trans {
            out.extend_from_slice(&t.to_le_bytes());
        }
        out.extend_from_slice(&(self.accept_groups.len() as u32).to_le_bytes());
        for &g in &self.accept_groups {
            out.extend_from_slice(&g.to_le_bytes());
        }
        for &g in &self.eod_groups {
            out.extend_from_slice(&g.to_le_bytes());
        }
        out.extend_from_slice(&(self.group_bitmaps.len() as u32).to_le_bytes());
        for bm in &self.group_bitmaps {
            out.extend_from_slice(bytemuck::bytes_of(bm));
        }
    }

    pub fn read_from(data: &[u8], pos: &mut usize) -> Option<Self> {
        let take = |n: usize, pos: &mut usize| -> Option<&[u8]> {
            let end = (*pos).checked_add(n)?;
            let slice = data.get(*pos..end)?;
            *pos = end;
            Some(slice)
        };
        let mut class_map = [0u8; 256];
        class_map.copy_from_slice(take(256, pos)?);
        let num_minterms = take(1, pos)?[0];
        let num_states = u16::from_le_bytes(take(2, pos)?.try_into().ok()?);
        let has_mid_accept = take(1, pos)?[0] != 0;

        let t_len = u32::from_le_bytes(take(4, pos)?.try_into().ok()?) as usize;
        let t_raw = take(t_len.checked_mul(2)?, pos)?;
        let mut trans = Vec::with_capacity(t_len);
        for c in t_raw.as_chunks::<2>().0 {
            trans.push(u16::from_le_bytes(*c));
        }

        let g_len = u32::from_le_bytes(take(4, pos)?.try_into().ok()?) as usize;
        let a_raw = take(g_len.checked_mul(2)?, pos)?;
        let e_raw = take(g_len.checked_mul(2)?, pos)?;
        let mut accept_groups = Vec::with_capacity(g_len);
        let mut eod_groups = Vec::with_capacity(g_len);
        for c in a_raw.as_chunks::<2>().0 {
            accept_groups.push(u16::from_le_bytes(*c));
        }
        for c in e_raw.as_chunks::<2>().0 {
            eod_groups.push(u16::from_le_bytes(*c));
        }

        let b_len = u32::from_le_bytes(take(4, pos)?.try_into().ok()?) as usize;
        let bm_bytes = core::mem::size_of::<RuleBitmap>();
        let b_raw = take(b_len.checked_mul(bm_bytes)?, pos)?;
        let mut group_bitmaps = Vec::with_capacity(b_len);
        for c in b_raw.chunks_exact(bm_bytes) {
            group_bitmaps.push(bytemuck::pod_read_unaligned::<RuleBitmap>(c));
        }

        let nm = usize::from(num_minterms);
        let sheng16_rows = if num_states <= 16 && nm <= 16 {
            let mut rows = Vec::with_capacity(nm);
            for m in 0..nm {
                let mut row = [0u8; 16];
                for (s, dst) in row.iter_mut().enumerate().take(usize::from(num_states)) {
                    *dst = trans[s * nm + m] as u8;
                }
                rows.push(row);
            }
            rows.into_boxed_slice()
        } else {
            Box::new([])
        };

        Some(Self {
            class_map,
            num_minterms,
            num_states,
            trans: trans.into_boxed_slice(),
            accept_groups: accept_groups.into_boxed_slice(),
            eod_groups: eod_groups.into_boxed_slice(),
            group_bitmaps: group_bitmaps.into_boxed_slice(),
            sheng16_rows,
            has_mid_accept,
        })
    }
}
