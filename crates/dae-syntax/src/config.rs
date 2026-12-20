// SPDX-License-Identifier: Apache-2.0
//! Strongly-typed `.dae` configuration decoder, validator, rule optimizers, and `auto_sniff_punt`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use crate::ast::{Function, Item, Param, RoutingRule, Section};
use crate::merger::{MergeOptions, merge_config_file};
use crate::parser::{SyntaxError, parse_str};

/// Dialing mode controlling how sniffed domains are sent to proxy outbounds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DialMode {
    Ip,
    #[default]
    Domain,
    DomainPlus,
    DomainPlusPlus,
}

impl DialMode {
    pub fn parse(raw: &str) -> Result<Self, SyntaxError> {
        match raw.trim() {
            "ip" => Ok(Self::Ip),
            "domain" => Ok(Self::Domain),
            "domain+" => Ok(Self::DomainPlus),
            "domain++" => Ok(Self::DomainPlusPlus),
            other => Err(SyntaxError::Validation(format!(
                "unsupported `dial_mode`: `{other}` (expected ip, domain, domain+, or domain++)"
            ))),
        }
    }

    pub const fn sniffing_enabled(self, timeout: Duration) -> bool {
        !matches!(self, Self::Ip) && !timeout.is_zero()
    }
}

/// Top-level `global { ... }` configuration with exact `dae` defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalConfig {
    pub tproxy_port: u16,
    pub tproxy_port_protect: bool,
    pub so_mark_from_dae: u32,
    pub log_level: String,
    pub tcp_check_url: Vec<String>,
    pub tcp_check_http_method: String,
    pub udp_check_dns: Vec<String>,
    pub check_dns_tcp: bool,
    pub check_interval: Duration,
    pub check_tolerance: Duration,
    pub lan_interface: Vec<String>,
    pub wan_interface: Vec<String>,
    /// Optional XDP physical LAN ingress fast-path toggle (`dae-rs` extension, off by default).
    pub lan_xdp_accel: bool,
    pub allow_insecure: bool,
    pub dial_mode: DialMode,
    pub disable_waiting_network: bool,
    pub auto_config_kernel_parameter: bool,
    pub sniffing_timeout: Duration,
    pub auto_sniff_punt: bool,
    pub tls_fragment: bool,
    pub tls_fragment_length: (usize, usize),
    pub tls_fragment_interval_ms: (u64, u64),
    pub mptcp: bool,
    pub bootstrap_resolver: Option<String>,
    pub fallback_resolver: String,
    /// Uplink max rate in bytes/sec (used by Hysteria2 Brutal congestion control).
    pub bandwidth_max_tx_bps: u64,
    /// Downlink max rate in bytes/sec.
    pub bandwidth_max_rx_bps: u64,
    pub bpf_conn_state_map_size: u32,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            tproxy_port: 12345,
            tproxy_port_protect: true,
            so_mark_from_dae: 0,
            log_level: "info".to_owned(),
            tcp_check_url: vec![
                "http://cp.cloudflare.com".to_owned(),
                "1.1.1.1".to_owned(),
                "2606:4700:4700::1111".to_owned(),
            ],
            tcp_check_http_method: "HEAD".to_owned(),
            udp_check_dns: vec![
                "dns.google:53".to_owned(),
                "8.8.8.8".to_owned(),
                "2001:4860:4860::8888".to_owned(),
            ],
            check_dns_tcp: true,
            check_interval: Duration::from_secs(30),
            check_tolerance: Duration::ZERO,
            lan_interface: Vec::new(),
            wan_interface: Vec::new(),
            lan_xdp_accel: false,
            allow_insecure: false,
            dial_mode: DialMode::Domain,
            disable_waiting_network: false,
            auto_config_kernel_parameter: false,
            sniffing_timeout: Duration::from_millis(30),
            auto_sniff_punt: true,
            tls_fragment: false,
            tls_fragment_length: (50, 100),
            tls_fragment_interval_ms: (10, 20),
            mptcp: false,
            bootstrap_resolver: None,
            fallback_resolver: "8.8.8.8:53".to_owned(),
            bandwidth_max_tx_bps: 0,
            bandwidth_max_rx_bps: 0,
            bpf_conn_state_map_size: 262_144,
        }
    }
}

/// Optional tag + value entry used in `subscription`, `node`, `dns.upstream`, and `fixed_domain_ttl`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedEntry {
    pub tag: Option<String>,
    pub value: String,
}

/// Group node-selection policy (defaults to passive telemetry-driven `Thompson`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum GroupPolicy {
    #[default]
    Thompson,
    Exp3Ix,
    Random,
    Fixed(usize),
    Min,
    MinMovingAvg,
    MinAvg10,
    Select,
}

impl GroupPolicy {
    pub fn parse_from_param(p: &Param) -> Result<Self, SyntaxError> {
        if !p.and_functions.is_empty() {
            let f = &p.and_functions[0];
            if f.name == "fixed" {
                let idx_str = f
                    .params
                    .first()
                    .map(|arg| arg.val.as_str())
                    .ok_or_else(|| SyntaxError::Validation("`fixed()` requires index".to_owned()))?;
                let idx = idx_str.parse::<usize>().map_err(|_| {
                    SyntaxError::Validation(format!("invalid `fixed({idx_str})` index"))
                })?;
                return Ok(Self::Fixed(idx));
            }
            return Self::parse_str(&f.name);
        }
        Self::parse_str(&p.val)
    }

    pub fn parse_str(raw: &str) -> Result<Self, SyntaxError> {
        match raw.trim() {
            "thompson" => Ok(Self::Thompson),
            "exp3_ix" => Ok(Self::Exp3Ix),
            "random" => Ok(Self::Random),
            "min" => Ok(Self::Min),
            "min_moving_avg" => Ok(Self::MinMovingAvg),
            "min_avg10" => Ok(Self::MinAvg10),
            "select" => Ok(Self::Select),
            other => Err(SyntaxError::Validation(format!(
                "unsupported group policy `{other}`"
            ))),
        }
    }
}

/// One `filter:` line inside a `group { <name> { ... } }` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupFilterRule {
    pub conjunction: Vec<Function>,
    /// Signed latency offset in milliseconds from `[add_latency: -500ms]`.
    pub add_latency_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupConfig {
    pub name: String,
    pub filters: Vec<GroupFilterRule>,
    pub policy: GroupPolicy,
    pub tcp_check_url: Option<Vec<String>>,
    pub tcp_check_http_method: Option<String>,
    pub udp_check_dns: Option<Vec<String>>,
    pub check_interval: Option<Duration>,
    pub check_tolerance: Option<Duration>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsConfig {
    pub ipversion_prefer: Option<u8>,
    pub fixed_domain_ttl: BTreeMap<String, u32>,
    pub upstreams: BTreeMap<String, String>,
    pub bind: Option<String>,
    pub optimistic_cache: bool,
    pub optimistic_cache_ttl_secs: u64,
    pub optimistic_stale_reply_ttl_secs: u32,
    pub max_cache_size: usize,
    pub request_rules: Vec<RoutingRule>,
    pub request_fallback: String,
    pub response_rules: Vec<RoutingRule>,
    pub response_fallback: String,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            ipversion_prefer: None,
            fixed_domain_ttl: BTreeMap::new(),
            upstreams: BTreeMap::new(),
            bind: None,
            optimistic_cache: true,
            optimistic_cache_ttl_secs: 60,
            optimistic_stale_reply_ttl_secs: 30,
            max_cache_size: 65_536,
            request_rules: Vec::new(),
            request_fallback: String::new(),
            response_rules: Vec::new(),
            response_fallback: "accept".to_owned(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutingConfig {
    pub rules: Vec<RoutingRule>,
    pub fallback: Function,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            fallback: Function::bare("direct"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApiConfig {
    pub enabled: bool,
    pub listen: String,
    pub secret: String,
    pub allow_anonymous_loopback: bool,
    pub allow_origins: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub ui: Option<String>,
    pub config_write: bool,
    pub disable_connection_bytes: bool,
    pub direct_stats: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaeConfig {
    pub global: GlobalConfig,
    pub subscriptions: Vec<NamedEntry>,
    pub nodes: Vec<NamedEntry>,
    pub groups: Vec<GroupConfig>,
    pub dns: DnsConfig,
    pub routing: RoutingConfig,
    pub api: ApiConfig,
}

impl DaeConfig {
    /// Parses, merges `include` blocks, normalizes rules, and decodes a `.dae` file from disk.
    pub fn load_file(path: &Path, opts: &MergeOptions) -> Result<Self, SyntaxError> {
        let merged = merge_config_file(path, opts)?;
        Self::from_sections(&merged.sections)
    }

    /// Parses and decodes a single in-memory `.dae` configuration string.
    pub fn parse_str(input: &str) -> Result<Self, SyntaxError> {
        let sections = parse_str(input)?;
        Self::from_sections(&sections)
    }

    /// Decodes top-level AST [`Section`]s into a validated [`DaeConfig`].
    pub fn from_sections(sections: &[Section]) -> Result<Self, SyntaxError> {
        let mut by_name: BTreeMap<&str, &Section> = BTreeMap::new();
        for sec in sections {
            by_name.insert(sec.name.as_str(), sec);
        }

        if !by_name.contains_key("global") {
            return Err(SyntaxError::Validation(
                "section `global` is required but not provided".to_owned(),
            ));
        }
        if !by_name.contains_key("routing") {
            return Err(SyntaxError::Validation(
                "section `routing` is required but not provided".to_owned(),
            ));
        }

        let global = decode_global(by_name["global"])?;
        let subscriptions = by_name
            .get("subscription")
            .map(|s| decode_named_entries(s))
            .transpose()?
            .unwrap_or_default();
        let nodes = by_name
            .get("node")
            .map(|s| decode_named_entries(s))
            .transpose()?
            .unwrap_or_default();
        let groups = by_name
            .get("group")
            .map(|s| decode_groups(s))
            .transpose()?
            .unwrap_or_default();
        let dns = by_name
            .get("dns")
            .map(|s| decode_dns(s))
            .transpose()?
            .unwrap_or_default();
        let mut routing = decode_routing(by_name["routing"])?;
        routing.rules = normalize_and_optimize_rules(&routing.rules);
        if global.auto_sniff_punt && global.dial_mode.sniffing_enabled(global.sniffing_timeout) {
            routing.rules = infer_sniff_punt(&routing.rules);
        }

        let api = by_name
            .get("api")
            .map(|s| decode_api(s))
            .transpose()?
            .unwrap_or_else(|| ApiConfig {
                listen: "127.0.0.1:9527".to_owned(),
                ..ApiConfig::default()
            });

        let cfg = Self {
            global,
            subscriptions,
            nodes,
            groups,
            dns,
            routing,
            api,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates cross-section references and security invariants.
    pub fn validate(&self) -> Result<(), SyntaxError> {
        let group_names: BTreeSet<&str> = self.groups.iter().map(|g| g.name.as_str()).collect();
        let check_outbound = |name: &str| -> Result<(), SyntaxError> {
            if matches!(
                name,
                "direct" | "block" | "must_direct" | "must_group" | "proxy" | "__control_plane__"
            ) || group_names.contains(name)
            {
                Ok(())
            } else if let Some(rest) = name.strip_prefix("must_")
                && group_names.contains(rest)
            {
                Ok(())
            } else {
                Err(SyntaxError::Validation(format!(
                    "routing references undefined outbound group `{name}`"
                )))
            }
        };

        for rule in &self.routing.rules {
            check_outbound(&rule.outbound.name)?;
        }
        check_outbound(&self.routing.fallback.name)?;

        if !self.dns.upstreams.is_empty() && !self.dns.request_fallback.is_empty() {
            let valid_dns_target = |t: &str| {
                matches!(t, "accept" | "reject") || self.dns.upstreams.contains_key(t)
            };
            if !valid_dns_target(&self.dns.request_fallback) {
                return Err(SyntaxError::Validation(format!(
                    "dns.routing.request fallback `{}` is not defined in dns.upstream",
                    self.dns.request_fallback
                )));
            }
            for r in &self.dns.request_rules {
                if !valid_dns_target(&r.outbound.name) {
                    return Err(SyntaxError::Validation(format!(
                        "dns.routing.request target `{}` is not defined in dns.upstream",
                        r.outbound.name
                    )));
                }
            }
        }

        if self.api.enabled {
            let (host, _port) = split_host_port(&self.api.listen).ok_or_else(|| {
                SyntaxError::Validation(format!(
                    "api.listen `{}` must be a numeric `IP:port`",
                    self.api.listen
                ))
            })?;
            let ip: IpAddr = host.parse().map_err(|_| {
                SyntaxError::Validation(format!(
                    "api.listen `{}` host must be a numeric IP literal",
                    self.api.listen
                ))
            })?;
            let is_loopback = ip.is_loopback();
            if self.api.secret.is_empty()
                && (!self.api.allow_anonymous_loopback || !is_loopback)
            {
                return Err(SyntaxError::Validation(
                    "enabled `api` requires either a non-empty `secret` or (`allow_anonymous_loopback: true` on a loopback address)".to_owned(),
                ));
            }
            if self.api.config_write && self.api.secret.is_empty() {
                return Err(SyntaxError::Validation(
                    "`api.config_write: true` requires a non-empty `api.secret`".to_owned(),
                ));
            }
        }

        Ok(())
    }

    /// Strict protocol check used by `dae-rs run` / `dae-rs validate --strict-protocols`
    /// to verify all configured static `node` links belong to the modern `AnyTLS` / `Hysteria2` stack.
    pub fn validate_supported_node_protocols(&self) -> Result<(), SyntaxError> {
        for entry in &self.nodes {
            for hop in entry.value.split("->") {
                let hop = hop.trim();
                let Some((scheme, _)) = hop.split_once("://") else {
                    return Err(SyntaxError::Validation(format!(
                        "invalid node URI `{hop}`: missing `scheme://`"
                    )));
                };
                let lower = scheme.to_ascii_lowercase();
                if !matches!(lower.as_str(), "anytls" | "hysteria2" | "hy2" | "rage") {
                    return Err(SyntaxError::Validation(format!(
                        "legacy protocol `{scheme}://` is retired in dae-rs; supported node protocols are `anytls://`, `hysteria2://` (`hy2://`), and `rage://`"
                    )));
                }
            }
        }
        Ok(())
    }
}

fn decode_global(sec: &Section) -> Result<GlobalConfig, SyntaxError> {
    let mut g = GlobalConfig::default();
    for item in &sec.items {
        let Item::Param(p) = item else {
            continue;
        };
        let val = p.val.trim();
        match p.key.as_str() {
            "tproxy_port" => g.tproxy_port = parse_num("tproxy_port", val)?,
            "tproxy_port_protect" => g.tproxy_port_protect = parse_bool("tproxy_port_protect", val)?,
            "so_mark_from_dae" => g.so_mark_from_dae = parse_u32_hex_or_dec("so_mark_from_dae", val)?,
            "log_level" => g.log_level = val.to_owned(),
            "tcp_check_url" => g.tcp_check_url = split_csv(val),
            "tcp_check_http_method" => g.tcp_check_http_method = val.to_owned(),
            "udp_check_dns" => g.udp_check_dns = split_csv(val),
            "check_dns_tcp" => g.check_dns_tcp = parse_bool("check_dns_tcp", val)?,
            "check_interval" => g.check_interval = parse_duration_unsigned("check_interval", val)?,
            "check_tolerance" => g.check_tolerance = parse_duration_unsigned("check_tolerance", val)?,
            "lan_interface" => g.lan_interface = split_csv(val),
            "wan_interface" => g.wan_interface = split_csv(val),
            "lan_xdp_accel" => g.lan_xdp_accel = parse_bool("lan_xdp_accel", val)?,
            "allow_insecure" => g.allow_insecure = parse_bool("allow_insecure", val)?,
            "dial_mode" => g.dial_mode = DialMode::parse(val)?,
            "disable_waiting_network" => {
                g.disable_waiting_network = parse_bool("disable_waiting_network", val)?;
            }
            "auto_config_kernel_parameter" => {
                g.auto_config_kernel_parameter = parse_bool("auto_config_kernel_parameter", val)?;
            }
            "sniffing_timeout" => {
                g.sniffing_timeout = parse_duration_unsigned("sniffing_timeout", val)?;
            }
            "auto_sniff_punt" => g.auto_sniff_punt = parse_bool("auto_sniff_punt", val)?,
            "tls_fragment" => g.tls_fragment = parse_bool("tls_fragment", val)?,
            "tls_fragment_length" => {
                g.tls_fragment_length = parse_range_usize("tls_fragment_length", val)?;
            }
            "tls_fragment_interval" => {
                g.tls_fragment_interval_ms = parse_range_u64("tls_fragment_interval", val)?;
            }
            "mptcp" => g.mptcp = parse_bool("mptcp", val)?,
            "bootstrap_resolver" => {
                g.bootstrap_resolver = (!val.is_empty()).then(|| val.to_owned());
            }
            "fallback_resolver" => g.fallback_resolver = val.to_owned(),
            "bandwidth_max_tx" => g.bandwidth_max_tx_bps = parse_bandwidth_bps(val)?,
            "bandwidth_max_rx" => g.bandwidth_max_rx_bps = parse_bandwidth_bps(val)?,
            "bpf_conn_state_map_size" => {
                g.bpf_conn_state_map_size = parse_num("bpf_conn_state_map_size", val)?;
            }
            // Accepted legacy/deprecated fields kept harmlessly compatible with existing `.dae` files.
            "pprof_port"
            | "disable_thp"
            | "tls_implementation"
            | "utls_imitate"
            | "enable_local_tcp_fast_redirect"
            | "auto_config_firewall_rule"
            | "udphop_interval" => {}
            other => {
                return Err(SyntaxError::Validation(format!(
                    "unknown parameter `{other}` in `global`"
                )));
            }
        }
    }
    Ok(g)
}

fn decode_named_entries(sec: &Section) -> Result<Vec<NamedEntry>, SyntaxError> {
    let mut out = Vec::with_capacity(sec.items.len());
    for item in &sec.items {
        let Item::Param(p) = item else {
            return Err(SyntaxError::Validation(format!(
                "unexpected non-parameter item inside `{}`",
                sec.name
            )));
        };
        out.push(NamedEntry {
            tag: (!p.key.is_empty()).then(|| p.key.clone()),
            value: p.val.clone(),
        });
    }
    Ok(out)
}

fn decode_groups(sec: &Section) -> Result<Vec<GroupConfig>, SyntaxError> {
    let mut groups = Vec::new();
    for item in &sec.items {
        let Item::Section(gsec) = item else {
            return Err(SyntaxError::Validation(
                "items inside `group` must be named group blocks".to_owned(),
            ));
        };
        let mut filters = Vec::new();
        let mut policy = None;
        let mut tcp_check_url = None;
        let mut tcp_check_http_method = None;
        let mut udp_check_dns = None;
        let mut check_interval = None;
        let mut check_tolerance = None;

        for gitem in &gsec.items {
            let Item::Param(p) = gitem else {
                continue;
            };
            match p.key.as_str() {
                "filter" => {
                    let mut add_latency_ms = 0i64;
                    for ann in &p.annotation {
                        if ann.key == "add_latency" {
                            add_latency_ms = parse_duration_signed_ms("add_latency", &ann.val)?;
                        }
                    }
                    filters.push(GroupFilterRule {
                        conjunction: p.and_functions.clone(),
                        add_latency_ms,
                    });
                }
                "policy" => policy = Some(GroupPolicy::parse_from_param(p)?),
                "tcp_check_url" => tcp_check_url = Some(split_csv(&p.val)),
                "tcp_check_http_method" => tcp_check_http_method = Some(p.val.trim().to_owned()),
                "udp_check_dns" => udp_check_dns = Some(split_csv(&p.val)),
                "check_interval" => {
                    check_interval = Some(parse_duration_unsigned("check_interval", &p.val)?);
                }
                "check_tolerance" => {
                    check_tolerance = Some(parse_duration_unsigned("check_tolerance", &p.val)?);
                }
                other => {
                    return Err(SyntaxError::Validation(format!(
                        "unknown parameter `{other}` in group `{}`",
                        gsec.name
                    )));
                }
            }
        }

        let policy = policy.unwrap_or_default();

        groups.push(GroupConfig {
            name: gsec.name.clone(),
            filters,
            policy,
            tcp_check_url,
            tcp_check_http_method,
            udp_check_dns,
            check_interval,
            check_tolerance,
        });
    }
    Ok(groups)
}

fn decode_dns(sec: &Section) -> Result<DnsConfig, SyntaxError> {
    let mut dns = DnsConfig::default();
    for item in &sec.items {
        match item {
            Item::Param(p) => match p.key.as_str() {
                "ipversion_prefer" => {
                    let v: u8 = parse_num("ipversion_prefer", &p.val)?;
                    if v != 4 && v != 6 {
                        return Err(SyntaxError::Validation(
                            "`dns.ipversion_prefer` must be 4 or 6".to_owned(),
                        ));
                    }
                    dns.ipversion_prefer = Some(v);
                }
                "bind" => dns.bind = Some(p.val.trim().to_owned()),
                "optimistic_cache" => {
                    dns.optimistic_cache = parse_bool("optimistic_cache", &p.val)?;
                }
                "optimistic_cache_ttl" => {
                    dns.optimistic_cache_ttl_secs = parse_num("optimistic_cache_ttl", &p.val)?;
                }
                "optimistic_stale_reply_ttl" => {
                    dns.optimistic_stale_reply_ttl_secs =
                        parse_num("optimistic_stale_reply_ttl", &p.val)?;
                }
                "max_cache_size" => dns.max_cache_size = parse_num("max_cache_size", &p.val)?,
                other => {
                    return Err(SyntaxError::Validation(format!(
                        "unknown parameter `{other}` in `dns`"
                    )));
                }
            },
            Item::Section(sub) => match sub.name.as_str() {
                "upstream" => {
                    for u in &sub.items {
                        if let Item::Param(p) = u {
                            if p.key.is_empty() {
                                return Err(SyntaxError::Validation(
                                    "`dns.upstream` entries require a name tag (`name: 'udp://...'`)".to_owned(),
                                ));
                            }
                            dns.upstreams.insert(p.key.clone(), p.val.trim().to_owned());
                        }
                    }
                }
                "fixed_domain_ttl" => {
                    for f in &sub.items {
                        if let Item::Param(p) = f {
                            let ttl: u32 = parse_num("fixed_domain_ttl", &p.val)?;
                            dns.fixed_domain_ttl
                                .insert(p.key.trim().to_ascii_lowercase(), ttl);
                        }
                    }
                }
                "routing" => {
                    for rsub in &sub.items {
                        let Item::Section(phase_sec) = rsub else {
                            continue;
                        };
                        match phase_sec.name.as_str() {
                            "request" => {
                                for ritem in &phase_sec.items {
                                    match ritem {
                                        Item::RoutingRule(r) => dns.request_rules.push(r.clone()),
                                        Item::Param(p)
                                            if matches!(p.key.as_str(), "fallback" | "default") =>
                                        {
                                            dns.request_fallback = p.val.trim().to_owned();
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            "response" => {
                                for ritem in &phase_sec.items {
                                    match ritem {
                                        Item::RoutingRule(r) => dns.response_rules.push(r.clone()),
                                        Item::Param(p)
                                            if matches!(p.key.as_str(), "fallback" | "default") =>
                                        {
                                            dns.response_fallback = p.val.trim().to_owned();
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            other => {
                                return Err(SyntaxError::Validation(format!(
                                    "unknown `dns.routing` block `{other}`"
                                )));
                            }
                        }
                    }
                }
                other => {
                    return Err(SyntaxError::Validation(format!(
                        "unknown sub-section `{other}` in `dns`"
                    )));
                }
            },
            Item::RoutingRule(_) => {}
        }
    }
    if dns.request_fallback.is_empty()
        && let Some((first_name, _)) = dns.upstreams.first_key_value()
    {
        dns.request_fallback = first_name.clone();
    }
    Ok(dns)
}

fn decode_routing(sec: &Section) -> Result<RoutingConfig, SyntaxError> {
    let mut cfg = RoutingConfig::default();
    for item in &sec.items {
        match item {
            Item::RoutingRule(r) => cfg.rules.push(r.clone()),
            Item::Param(p) if matches!(p.key.as_str(), "fallback" | "default") => {
                if let Some(f) = p.and_functions.first() {
                    cfg.fallback = f.clone();
                } else {
                    cfg.fallback = Function::bare(p.val.trim());
                }
            }
            other => {
                return Err(SyntaxError::Validation(format!(
                    "unexpected item in `routing`: {other:?}"
                )));
            }
        }
    }
    Ok(cfg)
}

fn decode_api(sec: &Section) -> Result<ApiConfig, SyntaxError> {
    let mut api = ApiConfig {
        listen: "127.0.0.1:9527".to_owned(),
        ..ApiConfig::default()
    };
    for item in &sec.items {
        let Item::Param(p) = item else {
            continue;
        };
        let val = p.val.trim();
        match p.key.as_str() {
            "enabled" => api.enabled = parse_bool("api.enabled", val)?,
            "listen" => api.listen = val.to_owned(),
            "secret" => api.secret = val.to_owned(),
            "allow_anonymous_loopback" => {
                api.allow_anonymous_loopback = parse_bool("api.allow_anonymous_loopback", val)?;
            }
            "allow_origins" => api.allow_origins = split_csv(val),
            "allowed_hosts" => api.allowed_hosts = split_csv(val),
            "ui" => api.ui = (!val.is_empty()).then(|| val.to_owned()),
            "config_write" => api.config_write = parse_bool("api.config_write", val)?,
            "disable_connection_bytes" => {
                api.disable_connection_bytes = parse_bool("api.disable_connection_bytes", val)?;
            }
            "direct_stats" => api.direct_stats = parse_bool("api.direct_stats", val)?,
            other => {
                return Err(SyntaxError::Validation(format!(
                    "unknown parameter `{other}` in `api`"
                )));
            }
        }
    }
    Ok(api)
}

/// Canonicalizes function/key aliases (`dport` -> `port`, `dip` -> `ip`, domain `contains` -> `keyword`),
/// deduplicates parameters, and merges adjacent positive singleton rules targeting the identical outbound.
pub fn normalize_and_optimize_rules(rules: &[RoutingRule]) -> Vec<RoutingRule> {
    let mut normalized: Vec<RoutingRule> = rules
        .iter()
        .map(|r| {
            let mut funcs: Vec<Function> = r
                .and_functions
                .iter()
                .map(|f| {
                    let mut nf = f.clone();
                    match nf.name.as_str() {
                        "dport" => nf.name = "port".to_owned(),
                        "dip" => nf.name = "ip".to_owned(),
                        _ => {}
                    }
                    if nf.name == "domain" || nf.name == "qname" {
                        for p in &mut nf.params {
                            match p.key.as_str() {
                                "domain" => p.key = "suffix".to_owned(),
                                "contains" => p.key = "keyword".to_owned(),
                                "regex" => p.key = "regexp".to_owned(),
                                _ => {}
                            }
                        }
                    }
                    // Deduplicate identical params while preserving order.
                    let mut seen = BTreeSet::new();
                    nf.params.retain(|p| seen.insert((p.key.clone(), p.val.clone())));
                    nf
                })
                .collect();
            funcs.sort_by(|a, b| a.name.cmp(&b.name));
            RoutingRule {
                and_functions: funcs,
                outbound: r.outbound.clone(),
                must: r.must,
            }
        })
        .collect();

    if normalized.len() <= 1 {
        return normalized;
    }

    let mut merged: Vec<RoutingRule> = Vec::with_capacity(normalized.len());
    for rule in normalized.drain(..) {
        if let Some(prev) = merged.last_mut()
            && prev.and_functions.len() == 1
            && rule.and_functions.len() == 1
            && !prev.and_functions[0].not
            && !rule.and_functions[0].not
            && prev.and_functions[0].name == rule.and_functions[0].name
            && prev.outbound == rule.outbound
            && prev.must == rule.must
        {
            for p in &rule.and_functions[0].params {
                if !prev.and_functions[0].params.contains(p) {
                    prev.and_functions[0].params.push(p.clone());
                }
            }
            continue;
        }
        merged.push(rule);
    }
    merged
}

/// Injects implicit `mac(...) -> __control_plane__` / `sip(...) -> __control_plane__` punt rules
/// before device-scoped `direct`/`block` fallbacks when an earlier `selector && domain(...) -> group`
/// whitelist exists (matching `dae`'s `InferSniffPunt`).
pub fn infer_sniff_punt(rules: &[RoutingRule]) -> Vec<RoutingRule> {
    let mut insertions: Vec<(usize, RoutingRule)> = Vec::new();
    let mut seen_keys = BTreeSet::new();

    for (i, rule) in rules.iter().enumerate() {
        if matches!(
            rule.outbound.name.as_str(),
            "direct" | "block" | "must_direct" | "__control_plane__"
        ) {
            continue;
        }
        let mut selector_fn: Option<&Function> = None;
        let mut has_positive_domain = false;
        let mut clean_shape = true;
        for f in &rule.and_functions {
            match f.name.as_str() {
                "mac" | "sip" if !f.not && !f.params.is_empty() && selector_fn.is_none() => {
                    if f.params.iter().all(|p| p.key.is_empty()) {
                        selector_fn = Some(f);
                    } else {
                        clean_shape = false;
                    }
                }
                "domain" if !f.not => has_positive_domain = true,
                _ => clean_shape = false,
            }
        }
        let Some(sel) = selector_fn.filter(|_| clean_shape && has_positive_domain) else {
            continue;
        };

        // Find closest subsequent selector-only direct/block fallback overlapping `sel`.
        for (j, later) in rules.iter().enumerate().skip(i + 1) {
            if !matches!(later.outbound.name.as_str(), "direct" | "block")
                || later.and_functions.len() != 1
            {
                continue;
            }
            let lf = &later.and_functions[0];
            if lf.not || lf.name != sel.name {
                continue;
            }
            let later_vals: BTreeSet<String> =
                lf.params.iter().map(|p| p.val.to_ascii_lowercase()).collect();
            let overlap: Vec<Param> = sel
                .params
                .iter()
                .filter(|p| later_vals.contains(&p.val.to_ascii_lowercase()))
                .cloned()
                .collect();
            if overlap.is_empty() {
                continue;
            }
            let dedup_key = format!(
                "{}:{}:{}",
                j,
                sel.name,
                overlap
                    .iter()
                    .map(|p| p.val.to_ascii_lowercase())
                    .collect::<Vec<_>>()
                    .join(",")
            );
            if seen_keys.insert(dedup_key) {
                insertions.push((
                    j,
                    RoutingRule {
                        and_functions: vec![Function {
                            name: sel.name.clone(),
                            not: false,
                            params: overlap,
                        }],
                        outbound: Function::bare("__control_plane__"),
                        must: false,
                    },
                ));
            }
            break;
        }
    }

    if insertions.is_empty() {
        return rules.to_vec();
    }

    let mut out = Vec::with_capacity(rules.len() + insertions.len());
    for (idx, rule) in rules.iter().enumerate() {
        for (_, punt) in insertions.iter().filter(|(pos, _)| *pos == idx) {
            out.push(punt.clone());
        }
        out.push(rule.clone());
    }
    out
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn parse_bool(field: &str, raw: &str) -> Result<bool, SyntaxError> {
    match raw.trim() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        other => Err(SyntaxError::Validation(format!(
            "invalid boolean `{other}` for `{field}`"
        ))),
    }
}

fn parse_num<T: std::str::FromStr>(field: &str, raw: &str) -> Result<T, SyntaxError> {
    raw.trim().parse::<T>().map_err(|_| {
        SyntaxError::Validation(format!("invalid numeric value `{raw}` for `{field}`"))
    })
}

fn parse_u32_hex_or_dec(field: &str, raw: &str) -> Result<u32, SyntaxError> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
    } else {
        s.parse::<u32>()
    }
    .map_err(|_| SyntaxError::Validation(format!("invalid u32 `{raw}` for `{field}`")))
}

pub fn parse_duration_unsigned(field: &str, raw: &str) -> Result<Duration, SyntaxError> {
    let ms = parse_duration_signed_ms(field, raw)?;
    if ms < 0 {
        return Err(SyntaxError::Validation(format!(
            "duration `{raw}` for `{field}` cannot be negative"
        )));
    }
    Ok(Duration::from_millis(ms as u64))
}

pub fn parse_duration_signed_ms(field: &str, raw: &str) -> Result<i64, SyntaxError> {
    let s = raw.trim();
    if s == "0" {
        return Ok(0);
    }
    let (sign, rest) = if let Some(r) = s.strip_prefix('-') {
        (-1i64, r.trim())
    } else if let Some(r) = s.strip_prefix('+') {
        (1i64, r.trim())
    } else {
        (1i64, s)
    };

    let split_idx = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let num: i64 = rest[..split_idx].parse().map_err(|_| {
        SyntaxError::Validation(format!("invalid duration `{raw}` for `{field}`"))
    })?;
    let unit = rest[split_idx..].trim();
    let mult = match unit {
        "ms" => 1,
        "" | "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => {
            return Err(SyntaxError::Validation(format!(
                "unsupported duration unit `{unit}` in `{raw}` for `{field}`"
            )));
        }
    };
    Ok(sign * num * mult)
}

pub fn parse_bandwidth_bps(raw: &str) -> Result<u64, SyntaxError> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s == "0" {
        return Ok(0);
    }
    let split_idx = s
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(s.len());
    let val: u64 = s[..split_idx]
        .parse()
        .map_err(|_| SyntaxError::Validation(format!("invalid bandwidth `{raw}`")))?;
    let unit = s[split_idx..].trim();
    // Returns bytes per second (`bps` / `mbps` / `m` = megabits -> /8; `mb` / `kb` / `b` = bytes; bare integer = bytes/sec).
    let bytes_per_sec = match unit {
        "" | "b" | "bps_bytes" => val,
        "bps" => val / 8,
        "k" | "kbps" => val * 1_000 / 8,
        "kb" => val * 1_000,
        "m" | "mbps" => val * 1_000_000 / 8,
        "mb" => val * 1_000_000,
        "g" | "gbps" => val * 1_000_000_000 / 8,
        "gb" => val * 1_000_000_000,
        "t" | "tbps" => val * 1_000_000_000_000 / 8,
        "tb" => val * 1_000_000_000_000,
        _ => {
            return Err(SyntaxError::Validation(format!(
                "unsupported bandwidth unit `{unit}` in `{raw}`"
            )));
        }
    };
    Ok(bytes_per_sec)
}

fn parse_range_usize(field: &str, raw: &str) -> Result<(usize, usize), SyntaxError> {
    let (lo, hi) = parse_range_u64(field, raw)?;
    Ok((lo as usize, hi as usize))
}

fn parse_range_u64(field: &str, raw: &str) -> Result<(u64, u64), SyntaxError> {
    let s = raw.trim();
    if let Some((a, b)) = s.split_once('-') {
        let lo: u64 = parse_num(field, a)?;
        let hi: u64 = parse_num(field, b)?;
        if lo > hi {
            return Err(SyntaxError::Validation(format!(
                "range `{raw}` in `{field}` has start > end"
            )));
        }
        Ok((lo, hi))
    } else {
        let v: u64 = parse_num(field, s)?;
        Ok((v, v))
    }
}

fn split_host_port(listen: &str) -> Option<(&str, u16)> {
    let s = listen.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once("]:")?;
        let port = after.parse().ok()?;
        Some((host, port))
    } else {
        let (host, port_str) = s.rsplit_once(':')?;
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = port_str.parse().ok()?;
        Some((host, port))
    }
}
