// SPDX-License-Identifier: AGPL-3.0-only
//! End-to-end Epoch Routing Compiler lowering [`DaeConfig`] into kernel `CompactRule` + Merged LPM
//! bitmaps + userspace `FusedDomainMatcher` and `evaluate_userspace` re-router.

use std::collections::BTreeMap;
use std::net::IpAddr;

use dae_abi::{
    CompactRule, IPVER_MASK_ANY, IPVER_MASK_V4, IPVER_MASK_V6, L4_MASK_ANY, L4_MASK_TCP,
    L4_MASK_UDP, MAX_RULES_PER_EPOCH, OUTBOUND_BLOCK, OUTBOUND_CONTROL_PLANE_ROUTING,
    OUTBOUND_DIRECT, RULE_FLAG_FALLBACK, RULE_FLAG_MUST, RULE_PRED_DADDR_SET,
    RULE_PRED_DOMAIN_SET, RULE_PRED_DPORT, RULE_PRED_DSCP, RULE_PRED_MAC_SET, RULE_PRED_PNAME,
    RULE_PRED_SADDR_SET, RULE_PRED_SPORT, RuleBitmap, TASK_COMM_LEN,
};
use dae_syntax::{DaeConfig, DomainMatchKind, Function, RoutingRule, domain_param_to_atom};
use thiserror::Error;

use crate::domain::{DomainScratch, FusedDomainMatcher, MatcherError};
use crate::geodata::{GeoDataError, GeoDataLoader, IpCidr};
use crate::lpm::{
    BitmapPoolBuilder, CompiledIpLpm, CompiledMacLpm, LpmCompileError, MergedIpLpmBuilder,
};

#[derive(Debug, Error)]
pub enum EpochCompileError {
    #[error("compiled kernel rule count ({0}) exceeds MAX_RULES_PER_EPOCH ({MAX_RULES_PER_EPOCH})")]
    TooManyRules(usize),
    #[error(transparent)]
    GeoData(#[from] GeoDataError),
    #[error(transparent)]
    Matcher(#[from] MatcherError),
    #[error(transparent)]
    Lpm(#[from] LpmCompileError),
    #[error("routing rule compile error: {0}")]
    Rule(String),
}

/// Flow attributes queried during userspace post-sniffing routing or `/api/v1/routing/trace`.
#[derive(Clone, Debug)]
pub struct FlowQuery<'a> {
    pub sip: IpAddr,
    pub dip: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub is_udp: bool,
    pub dscp: u8,
    pub mac: Option<[u8; 6]>,
    pub pname: &'a str,
    pub domain: Option<&'a [u8]>,
}

/// Resolved routing decision returned by [`CompiledRoutingEpoch::evaluate_userspace`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteDecision {
    pub outbound_id: u8,
    pub outbound_name: String,
    pub mark: u32,
    pub must: bool,
    pub matched_rule_index: Option<usize>,
}

/// Immutable compiled routing generation shared via `ArcSwap` in userspace and mirrored to BPF Epoch slot `0` or `1`.
pub struct CompiledRoutingEpoch {
    pub compact_rules: Vec<CompactRule>,
    pub daddr_lpm: CompiledIpLpm,
    pub saddr_lpm: CompiledIpLpm,
    pub mac_lpm: CompiledMacLpm,
    pub bitmap_pool: Vec<RuleBitmap>,
    pub domain_matcher: FusedDomainMatcher,
    pub outbound_names: BTreeMap<u8, String>,
    pub group_name_to_id: BTreeMap<String, u8>,
}

impl CompiledRoutingEpoch {
    pub fn compile(cfg: &DaeConfig, geo: &mut GeoDataLoader) -> Result<Self, EpochCompileError> {
        let mut outbound_names = BTreeMap::new();
        let mut group_name_to_id = BTreeMap::new();
        outbound_names.insert(OUTBOUND_DIRECT, "direct".to_owned());
        outbound_names.insert(OUTBOUND_BLOCK, "block".to_owned());
        outbound_names.insert(
            OUTBOUND_CONTROL_PLANE_ROUTING,
            "__control_plane__".to_owned(),
        );

        for (idx, g) in cfg.groups.iter().enumerate() {
            let id = u8::try_from(idx + 2)
                .map_err(|_| EpochCompileError::Rule("more than 250 outbound groups".to_owned()))?;
            if id >= OUTBOUND_CONTROL_PLANE_ROUTING {
                return Err(EpochCompileError::Rule(
                    "more than 250 outbound groups".to_owned(),
                ));
            }
            outbound_names.insert(id, g.name.clone());
            group_name_to_id.insert(g.name.clone(), id);
        }

        let mut daddr_builder = MergedIpLpmBuilder::default();
        let mut saddr_builder = MergedIpLpmBuilder::default();
        let mut mac_items: Vec<(usize, String)> = Vec::new();
        let mut domain_entries: Vec<(usize, DomainMatchKind, String)> = Vec::new();
        let mut compact_rules: Vec<CompactRule> = Vec::new();

        for (logical_idx, rule) in cfg.routing.rules.iter().enumerate() {
            if logical_idx >= MAX_RULES_PER_EPOCH {
                return Err(EpochCompileError::TooManyRules(logical_idx + 1));
            }
            lower_one_rule(
                logical_idx,
                rule,
                &group_name_to_id,
                geo,
                &mut daddr_builder,
                &mut saddr_builder,
                &mut mac_items,
                &mut domain_entries,
                &mut compact_rules,
            )?;
        }

        // Append terminal fallback rule.
        let (fb_outbound, fb_mark, fb_must) =
            resolve_outbound(&cfg.routing.fallback, false, &group_name_to_id)?;
        let mut fb_rule = CompactRule {
            rule_idx: cfg.routing.rules.len().min(MAX_RULES_PER_EPOCH - 1) as u16,
            present_mask: RULE_FLAG_FALLBACK | if fb_must { RULE_FLAG_MUST } else { 0 },
            l4_proto_mask: L4_MASK_ANY,
            ip_version_mask: IPVER_MASK_ANY,
            outbound: fb_outbound,
            mark: fb_mark,
            ..CompactRule::default()
        };
        fb_rule.dport_end = u16::MAX;
        fb_rule.sport_end = u16::MAX;
        compact_rules.push(fb_rule);

        if compact_rules.len() > MAX_RULES_PER_EPOCH {
            return Err(EpochCompileError::TooManyRules(compact_rules.len()));
        }

        let mut pool = BitmapPoolBuilder::default();
        let daddr_lpm = daddr_builder.compile(&mut pool)?;
        let saddr_lpm = saddr_builder.compile(&mut pool)?;
        let mac_refs: Vec<(usize, &str)> =
            mac_items.iter().map(|(idx, s)| (*idx, s.as_str())).collect();
        let mac_lpm = CompiledMacLpm::compile(mac_refs, &mut pool)?;
        let bitmap_pool = pool.finish();

        let dom_refs = domain_entries
            .iter()
            .map(|(idx, k, s)| (*idx, *k, s.as_str()));
        let domain_matcher = FusedDomainMatcher::compile(dom_refs)?;

        Ok(Self {
            compact_rules,
            daddr_lpm,
            saddr_lpm,
            mac_lpm,
            bitmap_pool,
            domain_matcher,
            outbound_names,
            group_name_to_id,
        })
    }

    /// Evaluates `query` in userspace with 100% semantic parity against the kernel `CompactRule` evaluator.
    pub fn evaluate_userspace(
        &self,
        query: &FlowQuery<'_>,
        scratch: &mut DomainScratch,
    ) -> RouteDecision {
        let daddr_bits = self.daddr_lpm.lookup(query.dip, &self.bitmap_pool);
        let saddr_bits = self.saddr_lpm.lookup(query.sip, &self.bitmap_pool);
        let mac_bits = query
            .mac
            .as_ref()
            .map(|m| self.mac_lpm.lookup(m, &self.bitmap_pool))
            .unwrap_or_else(RuleBitmap::empty);
        let domain_bits = query
            .domain
            .map(|d| self.domain_matcher.match_domain(d, scratch))
            .unwrap_or_else(RuleBitmap::empty);

        let l4_mask = if query.is_udp {
            L4_MASK_UDP
        } else {
            L4_MASK_TCP
        };
        let ipver_mask = match query.dip {
            IpAddr::V4(_) => IPVER_MASK_V4,
            IpAddr::V6(_) => IPVER_MASK_V6,
        };
        let pname_fixed = encode_pname(query.pname);

        for rule in &self.compact_rules {
            let p = rule.present_mask;
            if (p & RULE_FLAG_FALLBACK) != 0 {
                return self.make_decision(rule, None);
            }
            if (rule.l4_proto_mask & l4_mask) == 0 || (rule.ip_version_mask & ipver_mask) == 0 {
                continue;
            }
            let inv = rule.invert_mask;
            let idx = usize::from(rule.rule_idx);

            if (p & RULE_PRED_DPORT) != 0
                && !pred_ok(
                    query.dport >= rule.dport_start && query.dport <= rule.dport_end,
                    inv,
                    RULE_PRED_DPORT,
                )
            {
                continue;
            }
            if (p & RULE_PRED_SPORT) != 0
                && !pred_ok(
                    query.sport >= rule.sport_start && query.sport <= rule.sport_end,
                    inv,
                    RULE_PRED_SPORT,
                )
            {
                continue;
            }
            if (p & RULE_PRED_DSCP) != 0 && !pred_ok(query.dscp == rule.dscp, inv, RULE_PRED_DSCP) {
                continue;
            }
            if (p & RULE_PRED_PNAME) != 0
                && !pred_ok(pname_fixed == rule.pname, inv, RULE_PRED_PNAME)
            {
                continue;
            }
            if (p & RULE_PRED_DADDR_SET) != 0
                && !pred_ok(daddr_bits.test(idx), inv, RULE_PRED_DADDR_SET)
            {
                continue;
            }
            if (p & RULE_PRED_SADDR_SET) != 0
                && !pred_ok(saddr_bits.test(idx), inv, RULE_PRED_SADDR_SET)
            {
                continue;
            }
            if (p & RULE_PRED_MAC_SET) != 0 && !pred_ok(mac_bits.test(idx), inv, RULE_PRED_MAC_SET)
            {
                continue;
            }
            if (p & RULE_PRED_DOMAIN_SET) != 0
                && !pred_ok(domain_bits.test(idx), inv, RULE_PRED_DOMAIN_SET)
            {
                continue;
            }

            return self.make_decision(rule, Some(idx));
        }

        RouteDecision {
            outbound_id: OUTBOUND_DIRECT,
            outbound_name: "direct".to_owned(),
            mark: 0,
            must: false,
            matched_rule_index: None,
        }
    }

    fn make_decision(&self, rule: &CompactRule, idx: Option<usize>) -> RouteDecision {
        let name = self
            .outbound_names
            .get(&rule.outbound)
            .cloned()
            .unwrap_or_else(|| "direct".to_owned());
        RouteDecision {
            outbound_id: rule.outbound,
            outbound_name: name,
            mark: rule.mark,
            must: (rule.present_mask & RULE_FLAG_MUST) != 0,
            matched_rule_index: idx,
        }
    }
}

const fn pred_ok(hit: bool, invert_mask: u16, bit: u16) -> bool {
    hit ^ ((invert_mask & bit) != 0)
}

#[expect(clippy::too_many_arguments)]
fn lower_one_rule(
    rule_idx: usize,
    rule: &RoutingRule,
    groups: &BTreeMap<String, u8>,
    geo: &mut GeoDataLoader,
    daddr_builder: &mut MergedIpLpmBuilder,
    saddr_builder: &mut MergedIpLpmBuilder,
    mac_items: &mut Vec<(usize, String)>,
    domain_entries: &mut Vec<(usize, DomainMatchKind, String)>,
    compact_out: &mut Vec<CompactRule>,
) -> Result<(), EpochCompileError> {
    let (outbound_id, mark, must) = resolve_outbound(&rule.outbound, rule.must, groups)?;
    let mut base = CompactRule {
        rule_idx: rule_idx as u16,
        present_mask: if must { RULE_FLAG_MUST } else { 0 },
        invert_mask: 0,
        dport_start: 0,
        dport_end: u16::MAX,
        sport_start: 0,
        sport_end: u16::MAX,
        l4_proto_mask: L4_MASK_ANY,
        ip_version_mask: IPVER_MASK_ANY,
        dscp: 0,
        outbound: outbound_id,
        pad0: [0; 2],
        mark,
        pname: [0; TASK_COMM_LEN],
        reserved: [0; 24],
    };

    let mut dport_ranges: Vec<(u16, u16)> = Vec::new();
    let mut sport_ranges: Vec<(u16, u16)> = Vec::new();
    let mut pnames: Vec<[u8; TASK_COMM_LEN]> = Vec::new();

    for f in &rule.and_functions {
        match f.name.as_str() {
            "ip" | "dip" => {
                base.present_mask |= RULE_PRED_DADDR_SET;
                if f.not {
                    base.invert_mask |= RULE_PRED_DADDR_SET;
                }
                populate_ip_params(rule_idx, f, geo, daddr_builder)?;
            }
            "sip" => {
                base.present_mask |= RULE_PRED_SADDR_SET;
                if f.not {
                    base.invert_mask |= RULE_PRED_SADDR_SET;
                }
                populate_ip_params(rule_idx, f, geo, saddr_builder)?;
            }
            "mac" => {
                base.present_mask |= RULE_PRED_MAC_SET;
                if f.not {
                    base.invert_mask |= RULE_PRED_MAC_SET;
                }
                for p in &f.params {
                    mac_items.push((rule_idx, p.val.clone()));
                }
            }
            "domain" => {
                base.present_mask |= RULE_PRED_DOMAIN_SET;
                if f.not {
                    base.invert_mask |= RULE_PRED_DOMAIN_SET;
                }
                for p in &f.params {
                    let (kind, val) = domain_param_to_atom(p);
                    if kind == DomainMatchKind::Geosite {
                        for (gk, gv) in geo.load_geosite(val)? {
                            domain_entries.push((rule_idx, gk, gv));
                        }
                    } else {
                        domain_entries.push((rule_idx, kind, val.to_owned()));
                    }
                }
            }
            "port" | "dport" => {
                base.present_mask |= RULE_PRED_DPORT;
                if f.not {
                    base.invert_mask |= RULE_PRED_DPORT;
                }
                for p in &f.params {
                    dport_ranges.push(parse_port_range(&p.val)?);
                }
            }
            "sport" => {
                base.present_mask |= RULE_PRED_SPORT;
                if f.not {
                    base.invert_mask |= RULE_PRED_SPORT;
                }
                for p in &f.params {
                    sport_ranges.push(parse_port_range(&p.val)?);
                }
            }
            "l4proto" => {
                let mut m = 0u8;
                for p in &f.params {
                    match p.val.trim().to_ascii_lowercase().as_str() {
                        "tcp" => m |= L4_MASK_TCP,
                        "udp" => m |= L4_MASK_UDP,
                        other => {
                            return Err(EpochCompileError::Rule(format!(
                                "unknown l4proto `{other}`"
                            )));
                        }
                    }
                }
                if f.not {
                    m = (!m) & L4_MASK_ANY;
                }
                base.l4_proto_mask &= m;
            }
            "ipversion" => {
                let mut m = 0u8;
                for p in &f.params {
                    match p.val.trim() {
                        "4" => m |= IPVER_MASK_V4,
                        "6" => m |= IPVER_MASK_V6,
                        other => {
                            return Err(EpochCompileError::Rule(format!(
                                "unknown ipversion `{other}`"
                            )));
                        }
                    }
                }
                if f.not {
                    m = (!m) & IPVER_MASK_ANY;
                }
                base.ip_version_mask &= m;
            }
            "pname" => {
                base.present_mask |= RULE_PRED_PNAME;
                if f.not {
                    base.invert_mask |= RULE_PRED_PNAME;
                }
                for p in &f.params {
                    pnames.push(encode_pname(&p.val));
                }
            }
            "dscp" => {
                base.present_mask |= RULE_PRED_DSCP;
                if f.not {
                    base.invert_mask |= RULE_PRED_DSCP;
                }
                if let Some(first) = f.params.first() {
                    base.dscp = parse_u8_num("dscp", &first.val)?;
                }
            }
            other => {
                return Err(EpochCompileError::Rule(format!(
                    "unsupported routing predicate `{other}`"
                )));
            }
        }
    }

    if dport_ranges.is_empty() {
        dport_ranges.push((0, u16::MAX));
    }
    if sport_ranges.is_empty() {
        sport_ranges.push((0, u16::MAX));
    }
    if pnames.is_empty() {
        pnames.push([0; TASK_COMM_LEN]);
    }

    for &(dp_lo, dp_hi) in &dport_ranges {
        for &(sp_lo, sp_hi) in &sport_ranges {
            for pn in &pnames {
                let mut cr = base;
                cr.dport_start = dp_lo;
                cr.dport_end = dp_hi;
                cr.sport_start = sp_lo;
                cr.sport_end = sp_hi;
                cr.pname = *pn;
                compact_out.push(cr);
            }
        }
    }
    Ok(())
}

fn populate_ip_params(
    rule_idx: usize,
    f: &Function,
    geo: &mut GeoDataLoader,
    builder: &mut MergedIpLpmBuilder,
) -> Result<(), EpochCompileError> {
    for p in &f.params {
        if p.key.eq_ignore_ascii_case("geoip") {
            for cidr in geo.load_geoip(&p.val)? {
                builder.add_cidr(rule_idx, cidr);
            }
        } else if let Some(spec) = p.val.trim().strip_prefix("geoip:") {
            for cidr in geo.load_geoip(spec)? {
                builder.add_cidr(rule_idx, cidr);
            }
        } else {
            let cidr = IpCidr::parse(&p.val).map_err(EpochCompileError::Rule)?;
            builder.add_cidr(rule_idx, cidr);
        }
    }
    Ok(())
}

fn resolve_outbound(
    out: &Function,
    rule_must: bool,
    groups: &BTreeMap<String, u8>,
) -> Result<(u8, u32, bool), EpochCompileError> {
    let mut must = rule_must;
    let mut mark = 0u32;
    for p in &out.params {
        if p.key == "mark" || p.key.is_empty() {
            let s = p.val.trim();
            if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                if let Ok(v) = u32::from_str_radix(hex, 16) {
                    mark = v;
                }
            } else if let Ok(v) = s.parse::<u32>() {
                mark = v;
            }
        }
    }

    let name = out.name.as_str();
    match name {
        "direct" => Ok((OUTBOUND_DIRECT, mark, must)),
        "must_direct" => Ok((OUTBOUND_DIRECT, mark, true)),
        "block" => Ok((OUTBOUND_BLOCK, 0, must)),
        "__control_plane__" => Ok((OUTBOUND_CONTROL_PLANE_ROUTING, 0, false)),
        "must_group" => {
            must = true;
            let target = out
                .params
                .first()
                .map(|p| p.val.trim())
                .ok_or_else(|| EpochCompileError::Rule("`must_group()` requires group name".to_owned()))?;
            let &id = groups.get(target).ok_or_else(|| {
                EpochCompileError::Rule(format!("unknown outbound group `{target}`"))
            })?;
            Ok((id, mark, must))
        }
        other => {
            let target = if let Some(stripped) = other.strip_prefix("must_") {
                must = true;
                stripped
            } else {
                other
            };
            let &id = groups.get(target).ok_or_else(|| {
                EpochCompileError::Rule(format!("unknown outbound group `{target}`"))
            })?;
            Ok((id, mark, must))
        }
    }
}

fn parse_port_range(raw: &str) -> Result<(u16, u16), EpochCompileError> {
    let s = raw.trim();
    if let Some((a, b)) = s.split_once('-') {
        let lo: u16 = a
            .trim()
            .parse()
            .map_err(|_| EpochCompileError::Rule(format!("invalid port `{a}` in `{s}`")))?;
        let hi: u16 = b
            .trim()
            .parse()
            .map_err(|_| EpochCompileError::Rule(format!("invalid port `{b}` in `{s}`")))?;
        if lo > hi {
            return Err(EpochCompileError::Rule(format!(
                "port range `{s}` has start > end"
            )));
        }
        Ok((lo, hi))
    } else {
        let p: u16 = s
            .parse()
            .map_err(|_| EpochCompileError::Rule(format!("invalid port `{s}`")))?;
        Ok((p, p))
    }
}

fn parse_u8_num(field: &str, raw: &str) -> Result<u8, EpochCompileError> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u8::from_str_radix(hex, 16)
    } else {
        s.parse::<u8>()
    }
    .map_err(|_| EpochCompileError::Rule(format!("invalid `{field}` value `{raw}`")))
}

pub fn encode_pname(name: &str) -> [u8; TASK_COMM_LEN] {
    let mut out = [0u8; TASK_COMM_LEN];
    let bytes = name.trim().as_bytes();
    let copy_len = bytes.len().min(TASK_COMM_LEN);
    out[..copy_len].copy_from_slice(&bytes[..copy_len]);
    out
}
