// SPDX-License-Identifier: AGPL-3.0-only
//! Two-phase (`request` -> upstream -> `response`) DNS Router with `FusedDomainMatcher`,
//! `MergedIpLpmBuilder` response IP verification, RFC 8767 Optimistic Cache, `Singleflight`,
//! local `dns.bind` UDP/TCP server, and synchronous BPF `DOMAIN_ROUTING` callback hook.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dae_abi::RuleBitmap;
use dae_matcher::{
    BitmapPoolBuilder, CompiledIpLpm, FusedDomainMatcher, GeoDataLoader, IpCidr,
    MergedIpLpmBuilder, builtin_private_cidrs,
};
use dae_syntax::{DnsConfig, DomainMatchKind, RoutingRule, domain_param_to_atom};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use crate::DnsError;
use crate::cache::{DnsCacheConfig, DnsCacheHit, DnsCacheKey, DnsCacheSnapshotEntry, OptimisticDnsCache};
use crate::transport::{DnsUpstreamClient, DnsUpstreamEndpoint, DnsUpstreamTransportHook};
use crate::wire::{
    DnsParsedMessage, QTYPE_A, QTYPE_AAAA, RCODE_NOERROR, RCODE_REFUSED, RCODE_SERVFAIL,
    parse_dns_message, parse_qtype_token, rewrite_response_wire, synthesize_dns_reply,
};

/// Callback invoked synchronously BEFORE returning an accepted `A`/`AAAA` DNS reply to the client,
/// guaranteeing BPF `DOMAIN_ROUTING` already holds `(slot, ip) -> RuleBitmap` before the client's SYN arrives.
pub type DnsResolutionHook = Arc<dyn Fn(&[u8], &[IpAddr]) + Send + Sync>;

#[derive(Clone, Debug, PartialEq, Eq)]
enum RequestAction {
    Upstream(String),
    AsIs,
    Reject,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ResponseAction {
    Accept,
    Reject,
    RequeryUpstream(String),
}

struct CompiledRequestRule {
    rule_idx: usize,
    has_qname: bool,
    invert_qname: bool,
    qtypes: Vec<u16>,
    invert_qtype: bool,
    action: RequestAction,
}

struct CompiledResponseRule {
    rule_idx: usize,
    has_qname: bool,
    invert_qname: bool,
    qtypes: Vec<u16>,
    invert_qtype: bool,
    upstreams: Vec<String>,
    invert_upstream: bool,
    has_ip: bool,
    invert_ip: bool,
    action: ResponseAction,
}

struct FixedTtlMatcher {
    matcher: FusedDomainMatcher,
    ttls_by_idx: Vec<u32>,
}

/// High-throughput async DNS Router implementing `dae`'s full `dns { ... }` specification.
pub struct DnsRouter {
    upstreams: BTreeMap<String, Arc<DnsUpstreamClient>>,
    default_upstream_tag: Option<String>,
    ipversion_prefer: Option<u8>,
    fixed_ttl: Option<FixedTtlMatcher>,
    req_qname_matcher: FusedDomainMatcher,
    req_rules: Vec<CompiledRequestRule>,
    req_fallback: RequestAction,
    resp_qname_matcher: FusedDomainMatcher,
    resp_ip_lpm: CompiledIpLpm,
    resp_ip_pool: Vec<RuleBitmap>,
    resp_rules: Vec<CompiledResponseRule>,
    resp_fallback: ResponseAction,
    cache: Arc<OptimisticDnsCache>,
    resolution_hook: Option<DnsResolutionHook>,
}

impl DnsRouter {
    /// Compiles a `DnsConfig` (expanding `geosite:*` and `geoip:*` via `geo`) into a live [`DnsRouter`].
    pub fn compile(
        cfg: &DnsConfig,
        geo: &mut GeoDataLoader,
        resolution_hook: Option<DnsResolutionHook>,
    ) -> Result<Arc<Self>, DnsError> {
        Self::compile_with_transport_hook(cfg, geo, resolution_hook, None)
    }

    pub fn compile_with_transport_hook(
        cfg: &DnsConfig,
        geo: &mut GeoDataLoader,
        resolution_hook: Option<DnsResolutionHook>,
        transport_hook: Option<DnsUpstreamTransportHook>,
    ) -> Result<Arc<Self>, DnsError> {
        let mut upstreams = BTreeMap::new();
        let mut first_tag: Option<String> = None;
        for (tag, raw_url) in &cfg.upstreams {
            if first_tag.is_none() {
                first_tag = Some(tag.clone());
            }
            let ep = DnsUpstreamEndpoint::parse(tag, raw_url)?;
            let client = DnsUpstreamClient::new(ep)?.with_transport_hook(transport_hook.clone());
            upstreams.insert(tag.clone(), Arc::new(client));
        }

        let fixed_ttl = compile_fixed_ttl_matcher(&cfg.fixed_domain_ttl, geo)?;
        let (req_qname_matcher, req_rules) =
            compile_request_rules(&cfg.request_rules, &upstreams, geo)?;
        let req_fallback = if cfg.request_fallback.is_empty() {
            match first_tag.clone() {
                Some(t) => RequestAction::Upstream(t),
                None => RequestAction::AsIs,
            }
        } else {
            parse_request_action(&cfg.request_fallback, &upstreams)?
        };

        let (resp_qname_matcher, resp_ip_lpm, resp_ip_pool, resp_rules) =
            compile_response_rules(&cfg.response_rules, &upstreams, geo)?;
        let resp_fallback = parse_response_action(
            if cfg.response_fallback.is_empty() {
                "accept"
            } else {
                &cfg.response_fallback
            },
            &upstreams,
        )?;

        let cache_cfg = DnsCacheConfig {
            max_entries: cfg.max_cache_size.max(64),
            optimistic_window: if cfg.optimistic_cache {
                Duration::from_secs(cfg.optimistic_cache_ttl_secs.max(1))
            } else {
                Duration::ZERO
            },
            optimistic_stale_reply_ttl: cfg.optimistic_stale_reply_ttl_secs.max(1),
        };

        Ok(Arc::new(Self {
            upstreams,
            default_upstream_tag: first_tag,
            ipversion_prefer: cfg.ipversion_prefer,
            fixed_ttl,
            req_qname_matcher,
            req_rules,
            req_fallback,
            resp_qname_matcher,
            resp_ip_lpm,
            resp_ip_pool,
            resp_rules,
            resp_fallback,
            cache: Arc::new(OptimisticDnsCache::new(cache_cfg)),
            resolution_hook,
        }))
    }

    /// Exports live DNS cache entries for `/api/v1/dns/cache`.
    pub fn cache_snapshot(&self) -> Vec<DnsCacheSnapshotEntry> {
        self.cache.snapshot(Instant::now())
    }

    /// Handles a raw DNS query packet (from `dns.bind` or `daens` TPROXY port-53 interception),
    /// returning the raw DNS reply wire bytes.
    pub async fn handle_query_wire(
        self: &Arc<Self>,
        query_wire: &[u8],
        orig_dst_upstream: Option<SocketAddr>,
    ) -> Result<Vec<u8>, DnsError> {
        let parsed_q = match parse_dns_message(query_wire) {
            Ok(p) => p,
            Err(_) => return synthesize_dns_reply(query_wire, RCODE_SERVFAIL),
        };

        // 1. Evaluate `ipversion_prefer` (`4` -> return instant empty `NOERROR` for `AAAA`; `6` -> empty `NOERROR` for `A`).
        if (self.ipversion_prefer == Some(4) && parsed_q.question.qtype == QTYPE_AAAA)
            || (self.ipversion_prefer == Some(6) && parsed_q.question.qtype == QTYPE_A)
        {
            return synthesize_dns_reply(query_wire, RCODE_NOERROR);
        }

        // 2. Evaluate Request phase rules (`qname`, `qtype` -> `<upstream> | as_is | reject`).
        let req_action = self.eval_request_phase(&parsed_q.question.qname, parsed_q.question.qtype);
        if req_action == RequestAction::Reject {
            return synthesize_dns_reply(query_wire, RCODE_REFUSED);
        }

        let cache_key = DnsCacheKey {
            qname: parsed_q.question.qname.clone(),
            qtype: parsed_q.question.qtype,
            qclass: parsed_q.question.qclass,
        };
        let now = Instant::now();

        // 3. Check Optimistic DNS Cache.
        if let Some(hit) = self.cache.get(&cache_key, parsed_q.id, now) {
            match hit {
                DnsCacheHit::Fresh { wire, answer_ips } => {
                    self.notify_resolution(&parsed_q.question.qname, &answer_ips);
                    return Ok(wire);
                }
                DnsCacheHit::StaleRefreshNeeded { wire, answer_ips } => {
                    self.notify_resolution(&parsed_q.question.qname, &answer_ips);
                    let router_bg = Arc::clone(self);
                    let q_bg = query_wire.to_vec();
                    let key_bg = cache_key;
                    let act_bg = req_action;
                    tokio::spawn(async move {
                        let _ = router_bg
                            .resolve_miss_and_cache(&q_bg, key_bg, act_bg, orig_dst_upstream)
                            .await;
                    });
                    return Ok(wire);
                }
            }
        }

        // 4. Cache miss: coalesce identical concurrent queries via `Singleflight`.
        let shared = match self
            .resolve_miss_and_cache(query_wire, cache_key, req_action, orig_dst_upstream)
            .await
        {
            Ok(bytes) => bytes,
            Err(_) => return synthesize_dns_reply(query_wire, RCODE_SERVFAIL),
        };

        let fixed = self.lookup_fixed_ttl(&parsed_q.question.qname);
        Ok(rewrite_response_wire(&shared, parsed_q.id, fixed, 0))
    }

    async fn resolve_miss_and_cache(
        self: &Arc<Self>,
        query_wire: &[u8],
        cache_key: DnsCacheKey,
        req_action: RequestAction,
        orig_dst_upstream: Option<SocketAddr>,
    ) -> Result<Arc<[u8]>, DnsError> {
        let router = Arc::clone(self);
        let q_copy = query_wire.to_vec();
        let key_for_insert = cache_key.clone();

        self.cache
            .singleflight(cache_key, move || async move {
                let (resp_wire, parsed_resp) = router
                    .execute_two_phase_upstream(&q_copy, req_action, orig_dst_upstream)
                    .await?;

                router.notify_resolution(&key_for_insert.qname, &parsed_resp.answer_ips);

                if parsed_resp.rcode == RCODE_NOERROR {
                    let ttl = parsed_resp.min_ttl.unwrap_or(60);
                    let fixed = router.lookup_fixed_ttl(&key_for_insert.qname);
                    router.cache.insert(
                        key_for_insert,
                        &resp_wire,
                        parsed_resp.answer_ips,
                        ttl,
                        fixed,
                        Instant::now(),
                    );
                }
                Ok(resp_wire)
            })
            .await
    }

    async fn execute_two_phase_upstream(
        &self,
        query_wire: &[u8],
        initial_action: RequestAction,
        orig_dst_upstream: Option<SocketAddr>,
    ) -> Result<(Vec<u8>, DnsParsedMessage), DnsError> {
        let mut current_tag: Option<String> = match initial_action {
            RequestAction::Upstream(tag) => Some(tag),
            RequestAction::AsIs => self.default_upstream_tag.clone(),
            RequestAction::Reject => {
                let rej = synthesize_dns_reply(query_wire, RCODE_REFUSED)?;
                let parsed = parse_dns_message(&rej)?;
                return Ok((rej, parsed));
            }
        };

        // Bound response-phase `RequeryUpstream` hops (`<= 4`) so cyclic configs never loop forever.
        for _hop in 0..4 {
            let raw_resp = if let Some(ref tag) = current_tag {
                let client = self.upstreams.get(tag).ok_or_else(|| {
                    DnsError::Router(format!("unknown DNS upstream tag `{tag}`"))
                })?;
                client.exchange(query_wire).await?
            } else if let Some(dst) = orig_dst_upstream {
                let adhoc = DnsUpstreamClient::new(DnsUpstreamEndpoint {
                    tag: "as_is".to_owned(),
                    scheme: crate::DnsTransportScheme::TcpUdp,
                    host: dst.ip().to_string(),
                    port: dst.port(),
                    path: "/dns-query".to_owned(),
                    insecure_skip_verify: false,
                    timeout: Duration::from_secs(5),
                })?;
                adhoc.exchange(query_wire).await?
            } else {
                return Err(DnsError::Router(
                    "no DNS upstream configured and no `as_is` original destination".to_owned(),
                ));
            };

            let parsed_resp = parse_dns_message(&raw_resp)?;
            let used_tag = current_tag.as_deref().unwrap_or("as_is");
            match self.eval_response_phase(used_tag, &parsed_resp) {
                ResponseAction::Accept => return Ok((raw_resp, parsed_resp)),
                ResponseAction::Reject => {
                    let rej = synthesize_dns_reply(query_wire, RCODE_REFUSED)?;
                    let parsed = parse_dns_message(&rej)?;
                    return Ok((rej, parsed));
                }
                ResponseAction::RequeryUpstream(next_tag) => {
                    if Some(next_tag.as_str()) == current_tag.as_deref() {
                        return Ok((raw_resp, parsed_resp));
                    }
                    current_tag = Some(next_tag);
                }
            }
        }

        Err(DnsError::Router(
            "exceeded maximum DNS response re-query hops (4)".to_owned(),
        ))
    }

    fn eval_request_phase(&self, qname: &str, qtype: u16) -> RequestAction {
        let mut sc = self.req_qname_matcher.alloc_scratch();
        let qname_bits = self.req_qname_matcher.match_domain(qname.as_bytes(), &mut sc);

        for rule in &self.req_rules {
            if rule.has_qname && !(qname_bits.test(rule.rule_idx) ^ rule.invert_qname) {
                continue;
            }
            if !rule.qtypes.is_empty() && !(rule.qtypes.contains(&qtype) ^ rule.invert_qtype) {
                continue;
            }
            return rule.action.clone();
        }
        self.req_fallback.clone()
    }

    fn eval_response_phase(&self, upstream_tag: &str, resp: &DnsParsedMessage) -> ResponseAction {
        let mut sc = self.resp_qname_matcher.alloc_scratch();
        let qname_bits = self
            .resp_qname_matcher
            .match_domain(resp.question.qname.as_bytes(), &mut sc);

        let mut ip_bits = RuleBitmap::empty();
        for &ip in &resp.answer_ips {
            let b = self.resp_ip_lpm.lookup(ip, &self.resp_ip_pool);
            ip_bits.or_assign(&b);
        }

        for rule in &self.resp_rules {
            if rule.has_qname && !(qname_bits.test(rule.rule_idx) ^ rule.invert_qname) {
                continue;
            }
            if !rule.qtypes.is_empty()
                && !(rule.qtypes.contains(&resp.question.qtype) ^ rule.invert_qtype)
            {
                continue;
            }
            if !rule.upstreams.is_empty() {
                let hit = rule
                    .upstreams
                    .iter()
                    .any(|u| u.eq_ignore_ascii_case(upstream_tag));
                if !(hit ^ rule.invert_upstream) {
                    continue;
                }
            }
            if rule.has_ip {
                // Match `ip(...)` only when the response actually carries at least one answer IP hitting the set.
                let hit = !resp.answer_ips.is_empty() && ip_bits.test(rule.rule_idx);
                if !(hit ^ rule.invert_ip) {
                    continue;
                }
            }
            return rule.action.clone();
        }
        self.resp_fallback.clone()
    }

    fn lookup_fixed_ttl(&self, qname: &str) -> Option<u32> {
        let ft = self.fixed_ttl.as_ref()?;
        let mut sc = ft.matcher.alloc_scratch();
        let bits = ft.matcher.match_domain(qname.as_bytes(), &mut sc);
        for (idx, &ttl) in ft.ttls_by_idx.iter().enumerate() {
            if bits.test(idx) {
                return Some(ttl);
            }
        }
        None
    }

    fn notify_resolution(&self, qname: &str, ips: &[IpAddr]) {
        if !ips.is_empty()
            && let Some(ref hook) = self.resolution_hook
        {
            hook(qname.as_bytes(), ips);
        }
    }

    /// Spawns local UDP and TCP DNS listeners on `bind_addr` (`dns { bind: '127.0.0.1:5353' }`).
    pub async fn serve_local_bind(
        self: Arc<Self>,
        bind_addr: SocketAddr,
    ) -> Result<(), DnsError> {
        let udp = Arc::new(
            UdpSocket::bind(bind_addr)
                .await
                .map_err(|e| DnsError::Transport(format!("bind DNS UDP {bind_addr}: {e}")))?,
        );
        let tcp = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| DnsError::Transport(format!("bind DNS TCP {bind_addr}: {e}")))?;

        let router_udp = Arc::clone(&self);
        let udp_rx = Arc::clone(&udp);
        let udp_loop = async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = udp_rx.recv_from(&mut buf).await else {
                    break;
                };
                let pkt = buf[..n].to_vec();
                let r = Arc::clone(&router_udp);
                let tx = Arc::clone(&udp_rx);
                tokio::spawn(async move {
                    if let Ok(reply) = r.handle_query_wire(&pkt, None).await {
                        let _ = tx.send_to(&reply, peer).await;
                    }
                });
            }
        };

        let router_tcp = Arc::clone(&self);
        let tcp_loop = async move {
            loop {
                let Ok((mut stream, _)) = tcp.accept().await else {
                    break;
                };
                let r = Arc::clone(&router_tcp);
                tokio::spawn(async move {
                    let mut len_b = [0u8; 2];
                    while stream.read_exact(&mut len_b).await.is_ok() {
                        let qlen = u16::from_be_bytes(len_b) as usize;
                        let mut qbuf = vec![0u8; qlen];
                        if stream.read_exact(&mut qbuf).await.is_err() {
                            break;
                        }
                        if let Ok(reply) = r.handle_query_wire(&qbuf, None).await
                            && let Ok(rlen) = u16::try_from(reply.len())
                        {
                            if stream.write_all(&rlen.to_be_bytes()).await.is_err() {
                                break;
                            }
                            if stream.write_all(&reply).await.is_err() {
                                break;
                            }
                        }
                    }
                });
            }
        };

        tokio::select! {
            () = udp_loop => {}
            () = tcp_loop => {}
        }
        Ok(())
    }
}

fn compile_fixed_ttl_matcher(
    map: &BTreeMap<String, u32>,
    geo: &mut GeoDataLoader,
) -> Result<Option<FixedTtlMatcher>, DnsError> {
    if map.is_empty() {
        return Ok(None);
    }
    let mut entries = Vec::new();
    let mut ttls_by_idx = Vec::new();
    for (idx, (spec, &ttl)) in map.iter().enumerate() {
        ttls_by_idx.push(ttl);
        append_domain_spec(idx, spec, geo, &mut entries)?;
    }
    let matcher = FusedDomainMatcher::compile(
        entries
            .iter()
            .map(|(i, k, p)| (*i, *k, p.as_str())),
    )
    .map_err(|e| DnsError::Router(format!("fixed_domain_ttl compile failed: {e}")))?;
    Ok(Some(FixedTtlMatcher {
        matcher,
        ttls_by_idx,
    }))
}

fn compile_request_rules(
    rules: &[RoutingRule],
    upstreams: &BTreeMap<String, Arc<DnsUpstreamClient>>,
    geo: &mut GeoDataLoader,
) -> Result<(FusedDomainMatcher, Vec<CompiledRequestRule>), DnsError> {
    let mut dom_entries = Vec::new();
    let mut compiled = Vec::with_capacity(rules.len());

    for (idx, rule) in rules.iter().enumerate() {
        let mut has_qname = false;
        let mut invert_qname = false;
        let mut qtypes = Vec::new();
        let mut invert_qtype = false;

        for f in &rule.and_functions {
            match f.name.as_str() {
                "qname" | "domain" => {
                    has_qname = true;
                    invert_qname = f.not;
                    for p in &f.params {
                        let raw = if p.key.is_empty() {
                            p.val.clone()
                        } else {
                            format!("{}:{}", p.key, p.val)
                        };
                        append_domain_spec(idx, &raw, geo, &mut dom_entries)?;
                    }
                }
                "qtype" => {
                    invert_qtype = f.not;
                    for p in &f.params {
                        if let Some(qt) = parse_qtype_token(&p.val) {
                            qtypes.push(qt);
                        }
                    }
                }
                _ => {}
            }
        }

        let action = parse_request_action(&rule.outbound.name, upstreams)?;
        compiled.push(CompiledRequestRule {
            rule_idx: idx,
            has_qname,
            invert_qname,
            qtypes,
            invert_qtype,
            action,
        });
    }

    let matcher = FusedDomainMatcher::compile(
        dom_entries
            .iter()
            .map(|(i, k, p)| (*i, *k, p.as_str())),
    )
    .map_err(|e| DnsError::Router(format!("DNS request qname compile failed: {e}")))?;
    Ok((matcher, compiled))
}

fn compile_response_rules(
    rules: &[RoutingRule],
    upstreams: &BTreeMap<String, Arc<DnsUpstreamClient>>,
    geo: &mut GeoDataLoader,
) -> Result<
    (
        FusedDomainMatcher,
        CompiledIpLpm,
        Vec<RuleBitmap>,
        Vec<CompiledResponseRule>,
    ),
    DnsError,
> {
    let mut dom_entries = Vec::new();
    let mut ip_builder = MergedIpLpmBuilder::default();
    let mut compiled = Vec::with_capacity(rules.len());

    for (idx, rule) in rules.iter().enumerate() {
        let mut has_qname = false;
        let mut invert_qname = false;
        let mut qtypes = Vec::new();
        let mut invert_qtype = false;
        let mut ups = Vec::new();
        let mut invert_upstream = false;
        let mut has_ip = false;
        let mut invert_ip = false;

        for f in &rule.and_functions {
            match f.name.as_str() {
                "qname" | "domain" => {
                    has_qname = true;
                    invert_qname = f.not;
                    for p in &f.params {
                        let raw = if p.key.is_empty() {
                            p.val.clone()
                        } else {
                            format!("{}:{}", p.key, p.val)
                        };
                        append_domain_spec(idx, &raw, geo, &mut dom_entries)?;
                    }
                }
                "qtype" => {
                    invert_qtype = f.not;
                    for p in &f.params {
                        if let Some(qt) = parse_qtype_token(&p.val) {
                            qtypes.push(qt);
                        }
                    }
                }
                "upstream" => {
                    invert_upstream = f.not;
                    for p in &f.params {
                        ups.push(p.val.clone());
                    }
                }
                "ip" | "dip" => {
                    has_ip = true;
                    invert_ip = f.not;
                    for p in &f.params {
                        if p.key.eq_ignore_ascii_case("geoip") {
                            if p.val.eq_ignore_ascii_case("private") {
                                for c in builtin_private_cidrs() {
                                    ip_builder.add_cidr(idx, c);
                                }
                            } else {
                                let cidrs = geo
                                    .load_geoip(&p.val)
                                    .map_err(|e| DnsError::Router(format!("DNS geoip:{}: {e}", p.val)))?;
                                for c in cidrs {
                                    ip_builder.add_cidr(idx, c);
                                }
                            }
                        } else {
                            let cidr = IpCidr::parse(&p.val)
                                .map_err(|e| DnsError::Router(format!("DNS ip({}): {e}", p.val)))?;
                            ip_builder.add_cidr(idx, cidr);
                        }
                    }
                }
                _ => {}
            }
        }

        let action = parse_response_action(&rule.outbound.name, upstreams)?;
        compiled.push(CompiledResponseRule {
            rule_idx: idx,
            has_qname,
            invert_qname,
            qtypes,
            invert_qtype,
            upstreams: ups,
            invert_upstream,
            has_ip,
            invert_ip,
            action,
        });
    }

    let matcher = FusedDomainMatcher::compile(
        dom_entries
            .iter()
            .map(|(i, k, p)| (*i, *k, p.as_str())),
    )
    .map_err(|e| DnsError::Router(format!("DNS response qname compile failed: {e}")))?;
    let mut pool_builder = BitmapPoolBuilder::default();
    let ip_lpm = ip_builder
        .compile(&mut pool_builder)
        .map_err(|e| DnsError::Router(format!("DNS response IP LPM compile failed: {e}")))?;
    Ok((matcher, ip_lpm, pool_builder.finish(), compiled))
}

fn append_domain_spec(
    rule_idx: usize,
    raw: &str,
    geo: &mut GeoDataLoader,
    out: &mut Vec<(usize, DomainMatchKind, String)>,
) -> Result<(), DnsError> {
    let (key, val) = match raw.split_once(':') {
        Some((k, v)) => (k.trim(), v.trim()),
        None => ("", raw.trim()),
    };
    if key.eq_ignore_ascii_case("geosite") {
        let rules = geo
            .load_geosite(val)
            .map_err(|e| DnsError::Router(format!("geosite:{val}: {e}")))?;
        for (kind, pattern) in rules {
            out.push((rule_idx, kind, pattern));
        }
        return Ok(());
    }
    let param = dae_syntax::Param {
        key: key.to_owned(),
        val: val.to_owned(),
        and_functions: Vec::new(),
        annotation: Vec::new(),
    };
    let (kind, pat) = domain_param_to_atom(&param);
    if !pat.is_empty() {
        out.push((rule_idx, kind, pat.to_owned()));
    }
    Ok(())
}

fn parse_request_action(
    name: &str,
    upstreams: &BTreeMap<String, Arc<DnsUpstreamClient>>,
) -> Result<RequestAction, DnsError> {
    match name.trim() {
        "as_is" => Ok(RequestAction::AsIs),
        "reject" | "block" => Ok(RequestAction::Reject),
        tag if upstreams.contains_key(tag) => Ok(RequestAction::Upstream(tag.to_owned())),
        other => Err(DnsError::Router(format!(
            "unknown DNS request action or upstream `{other}`"
        ))),
    }
}

fn parse_response_action(
    name: &str,
    upstreams: &BTreeMap<String, Arc<DnsUpstreamClient>>,
) -> Result<ResponseAction, DnsError> {
    match name.trim() {
        "accept" => Ok(ResponseAction::Accept),
        "reject" | "block" => Ok(ResponseAction::Reject),
        tag if upstreams.contains_key(tag) => Ok(ResponseAction::RequeryUpstream(tag.to_owned())),
        other => Err(DnsError::Router(format!(
            "unknown DNS response action or upstream `{other}`"
        ))),
    }
}
