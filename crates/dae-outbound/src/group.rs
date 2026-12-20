// SPDX-License-Identifier: AGPL-3.0-only
//! Outbound Group filter evaluator, 4D (`TCP/UDP × IPv4/IPv6`) health & latency prober,
//! 6-policy hysteresis selector (`random`, `fixed`, `select`, `min`, `min_moving_avg`, `min_avg10`),
//! and `OutboundManager`.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dae_syntax::{Function, GlobalConfig, GroupConfig, GroupFilterRule, GroupPolicy};
use dredge::{Compiler as DredgeCompiler, Pattern, PatternFlags, ScanControl};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::OutboundError;
use crate::subscription::CatalogNode;
use crate::types::{DialTarget, OutboundDialer};

/// Callback fired when a group's liveness transitions for `(outbound_group_id, is_udp, is_ipv6, is_alive)`.
pub type GroupLivenessHook = Arc<dyn Fn(u8, bool, bool, bool) + Send + Sync>;

/// 4D probe dimension (`(is_udp, is_ipv6)` -> index `0..4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeDim {
    pub is_udp: bool,
    pub is_ipv6: bool,
}

impl ProbeDim {
    #[inline]
    pub const fn index(self) -> usize {
        ((self.is_udp as usize) << 1) | (self.is_ipv6 as usize)
    }

    pub const ALL: [Self; 4] = [
        Self {
            is_udp: false,
            is_ipv6: false,
        },
        Self {
            is_udp: false,
            is_ipv6: true,
        },
        Self {
            is_udp: true,
            is_ipv6: false,
        },
        Self {
            is_udp: true,
            is_ipv6: true,
        },
    ];
}

#[derive(Clone, Copy, Debug)]
struct DimLatencyStats {
    alive: bool,
    last_ms: f64,
    ewma_ms: f64,
    ring_10: [f64; 10],
    ring_count: usize,
    ring_cursor: usize,
}

impl Default for DimLatencyStats {
    fn default() -> Self {
        Self {
            alive: true,
            last_ms: 100.0,
            ewma_ms: 100.0,
            ring_10: [0.0; 10],
            ring_count: 0,
            ring_cursor: 0,
        }
    }
}

impl DimLatencyStats {
    fn record_success(&mut self, sample_ms: f64) {
        self.alive = true;
        self.last_ms = sample_ms;
        if self.ring_count == 0 {
            self.ewma_ms = sample_ms;
        } else {
            // Exponential moving average (`alpha = 0.3`).
            self.ewma_ms = self.ewma_ms * 0.7 + sample_ms * 0.3;
        }
        self.ring_10[self.ring_cursor] = sample_ms;
        self.ring_cursor = (self.ring_cursor + 1) % 10;
        if self.ring_count < 10 {
            self.ring_count += 1;
        }
    }

    fn record_failure(&mut self) {
        self.alive = false;
    }

    fn avg10_ms(&self) -> f64 {
        if self.ring_count == 0 {
            return self.last_ms;
        }
        let sum: f64 = self.ring_10[..self.ring_count].iter().sum();
        sum / (self.ring_count as f64)
    }
}

/// Runtime member inside a [`DialerGroup`].
pub struct GroupMember {
    pub name: String,
    pub subtag: Option<String>,
    pub add_latency_ms: i64,
    pub dialer: Arc<dyn OutboundDialer>,
    stats: Mutex<[DimLatencyStats; 4]>,
}

impl GroupMember {
    pub fn record_probe(&self, dim: ProbeDim, rtt: Option<Duration>) {
        let Ok(mut guard) = self.stats.lock() else {
            return;
        };
        let slot = &mut guard[dim.index()];
        match rtt {
            Some(d) => slot.record_success(d.as_secs_f64() * 1000.0),
            None => slot.record_failure(),
        }
    }

    pub fn effective_score_ms(&self, dim: ProbeDim, policy: &GroupPolicy) -> Option<f64> {
        let guard = self.stats.lock().ok()?;
        let s = &guard[dim.index()];
        if !s.alive {
            return None;
        }
        let raw = match policy {
            GroupPolicy::Min => s.last_ms,
            GroupPolicy::MinMovingAvg => s.ewma_ms,
            GroupPolicy::MinAvg10 => s.avg10_ms(),
            _ => s.ewma_ms,
        };
        Some((raw + (self.add_latency_ms as f64)).max(0.1))
    }

    pub fn is_alive(&self, dim: ProbeDim) -> bool {
        self.stats
            .lock()
            .map(|g| g[dim.index()].alive)
            .unwrap_or(true)
    }
}

/// Serializable member health summary exported to `/api/v1/groups` & `/api/v1/runtime/outbounds`.
#[derive(Clone, Debug, Serialize)]
pub struct MemberSummary {
    pub index: usize,
    pub name: String,
    pub subtag: Option<String>,
    pub protocol: String,
    pub add_latency_ms: i64,
    pub tcp4_alive: bool,
    pub tcp4_ewma_ms: f64,
    pub udp4_alive: bool,
    pub udp4_ewma_ms: f64,
}

/// Serializable group status exported to `/api/v1/groups`.
#[derive(Clone, Debug, Serialize)]
pub struct GroupSummary {
    pub id: u8,
    pub name: String,
    pub policy: String,
    pub selected_index: usize,
    pub members: Vec<MemberSummary>,
}

/// Runtime outbound group managing filtered nodes, 4D latency probes, and hysteresis node selection.
pub struct DialerGroup {
    pub id: u8,
    pub name: String,
    pub policy: GroupPolicy,
    pub members: Vec<Arc<GroupMember>>,
    pub check_interval: Duration,
    pub check_tolerance_ms: f64,
    pub tcp_check_url: String,
    pub tcp_check_method: String,
    pub udp_check_dns: String,
    selected_idx: AtomicUsize,
    pinned_per_dim: [AtomicUsize; 4],
    rr_counter: AtomicU64,
    liveness_hook: Option<GroupLivenessHook>,
}

impl DialerGroup {
    pub fn build(
        id: u8,
        cfg: &GroupConfig,
        global: &GlobalConfig,
        catalog: &[CatalogNode],
        liveness_hook: Option<GroupLivenessHook>,
    ) -> Result<Arc<Self>, OutboundError> {
        let mut members = Vec::new();
        if cfg.filters.is_empty() {
            for node in catalog {
                members.push(Arc::new(GroupMember {
                    name: node.name.clone(),
                    subtag: node.subtag.clone(),
                    add_latency_ms: 0,
                    dialer: Arc::clone(&node.dialer),
                    stats: Mutex::new([DimLatencyStats::default(); 4]),
                }));
            }
        } else {
            for node in catalog {
                if let Some(offset_ms) = eval_group_filters(&cfg.filters, node)? {
                    members.push(Arc::new(GroupMember {
                        name: node.name.clone(),
                        subtag: node.subtag.clone(),
                        add_latency_ms: offset_ms,
                        dialer: Arc::clone(&node.dialer),
                        stats: Mutex::new([DimLatencyStats::default(); 4]),
                    }));
                }
            }
        }

        if let GroupPolicy::Fixed(idx) = cfg.policy
            && !members.is_empty()
            && idx >= members.len()
        {
            return Err(OutboundError::Group(format!(
                "group `{}` policy `fixed({idx})` is out of range for {} members",
                cfg.name,
                members.len()
            )));
        }

        let check_interval = cfg.check_interval.unwrap_or(global.check_interval);
        let check_tolerance_ms = cfg
            .check_tolerance
            .unwrap_or(global.check_tolerance)
            .as_secs_f64()
            * 1000.0;
        let tcp_check_url = cfg
            .tcp_check_url
            .as_ref()
            .and_then(|v| v.first())
            .or_else(|| global.tcp_check_url.first())
            .cloned()
            .unwrap_or_else(|| "http://cp.cloudflare.com".to_owned());
        let tcp_check_method = cfg
            .tcp_check_http_method
            .clone()
            .unwrap_or_else(|| global.tcp_check_http_method.clone());
        let udp_check_dns = cfg
            .udp_check_dns
            .as_ref()
            .and_then(|v| v.first())
            .or_else(|| global.udp_check_dns.first())
            .cloned()
            .unwrap_or_else(|| "1.1.1.1:53".to_owned());

        let init_idx = match cfg.policy {
            GroupPolicy::Fixed(i) => i,
            _ => 0,
        };

        Ok(Arc::new(Self {
            id,
            name: cfg.name.clone(),
            policy: cfg.policy.clone(),
            members,
            check_interval,
            check_tolerance_ms,
            tcp_check_url,
            tcp_check_method,
            udp_check_dns,
            selected_idx: AtomicUsize::new(init_idx),
            pinned_per_dim: [
                AtomicUsize::new(init_idx),
                AtomicUsize::new(init_idx),
                AtomicUsize::new(init_idx),
                AtomicUsize::new(init_idx),
            ],
            rr_counter: AtomicU64::new(1),
            liveness_hook,
        }))
    }

    /// Runtime selector override used by `POST /api/v1/groups/:name/selected`.
    pub fn set_selected_index(&self, idx: usize) -> Result<(), OutboundError> {
        if idx >= self.members.len() {
            return Err(OutboundError::Group(format!(
                "selected index {idx} out of range ({} members) in group `{}`",
                self.members.len(),
                self.name
            )));
        }
        self.selected_idx.store(idx, Ordering::Release);
        Ok(())
    }

    /// Selects the optimal healthy [`OutboundDialer`] for `dim` according to `self.policy` and `check_tolerance`.
    pub fn select_dialer(&self, dim: ProbeDim) -> Result<Arc<dyn OutboundDialer>, OutboundError> {
        if self.members.is_empty() {
            return Err(OutboundError::Group(format!(
                "outbound group `{}` has 0 matched nodes",
                self.name
            )));
        }

        let chosen_idx = match self.policy {
            GroupPolicy::Fixed(idx) => idx.min(self.members.len() - 1),
            GroupPolicy::Select => self
                .selected_idx
                .load(Ordering::Acquire)
                .min(self.members.len() - 1),
            GroupPolicy::Random => {
                let live: Vec<usize> = self
                    .members
                    .iter()
                    .enumerate()
                    .filter(|(_, m)| m.is_alive(dim))
                    .map(|(i, _)| i)
                    .collect();
                let seq = self.rr_counter.fetch_add(1, Ordering::Relaxed) as usize;
                if live.is_empty() {
                    seq % self.members.len()
                } else {
                    live[seq % live.len()]
                }
            }
            GroupPolicy::Min | GroupPolicy::MinMovingAvg | GroupPolicy::MinAvg10 => {
                let mut best: Option<(usize, f64)> = None;
                for (i, m) in self.members.iter().enumerate() {
                    if let Some(score) = m.effective_score_ms(dim, &self.policy)
                        && best.is_none_or(|(_, bscore)| score < bscore)
                    {
                        best = Some((i, score));
                    }
                }
                match best {
                    None => 0,
                    Some((best_idx, best_score)) => {
                        let pin_slot = &self.pinned_per_dim[dim.index()];
                        let cur_idx = pin_slot.load(Ordering::Acquire);
                        if cur_idx < self.members.len()
                            && let Some(cur_score) =
                                self.members[cur_idx].effective_score_ms(dim, &self.policy)
                            && cur_score <= best_score + self.check_tolerance_ms
                        {
                            cur_idx
                        } else {
                            pin_slot.store(best_idx, Ordering::Release);
                            best_idx
                        }
                    }
                }
            }
        };

        Ok(Arc::clone(&self.members[chosen_idx].dialer))
    }

    /// Executes one 4D health-probe sweep across all members in this group and updates BPF liveness state.
    pub async fn run_probe_round(&self) {
        for member in &self.members {
            let tcp_dim = ProbeDim {
                is_udp: false,
                is_ipv6: false,
            };
            let prev_tcp = member.is_alive(tcp_dim);
            let tcp_rtt = probe_member_tcp(&member.dialer, &self.tcp_check_url, &self.tcp_check_method).await;
            member.record_probe(tcp_dim, tcp_rtt);
            member.record_probe(
                ProbeDim {
                    is_udp: false,
                    is_ipv6: true,
                },
                tcp_rtt,
            );
            let now_tcp = tcp_rtt.is_some();
            if now_tcp != prev_tcp {
                eprintln!(
                    "dae-rs: probe [{}] tcp4 -> {}",
                    member.name,
                    if now_tcp { "UP" } else { "DOWN" }
                );
            }

            let udp_dim = ProbeDim {
                is_udp: true,
                is_ipv6: false,
            };
            let prev_udp = member.is_alive(udp_dim);
            let udp_rtt = probe_member_udp(&member.dialer, &self.udp_check_dns).await;
            member.record_probe(udp_dim, udp_rtt);
            member.record_probe(
                ProbeDim {
                    is_udp: true,
                    is_ipv6: true,
                },
                udp_rtt,
            );
            let now_udp = udp_rtt.is_some();
            if now_udp != prev_udp {
                eprintln!(
                    "dae-rs: probe [{}] udp4 -> {}",
                    member.name,
                    if now_udp { "UP" } else { "DOWN" }
                );
            }
        }

        if let Some(ref hook) = self.liveness_hook {
            for dim in ProbeDim::ALL {
                let any_alive = self.members.is_empty() || self.members.iter().any(|m| m.is_alive(dim));
                hook(self.id, dim.is_udp, dim.is_ipv6, any_alive);
            }
        }
    }

    pub fn summary(&self) -> GroupSummary {
        let policy_str = match self.policy {
            GroupPolicy::Random => "random".to_owned(),
            GroupPolicy::Fixed(i) => format!("fixed({i})"),
            GroupPolicy::Min => "min".to_owned(),
            GroupPolicy::MinMovingAvg => "min_moving_avg".to_owned(),
            GroupPolicy::MinAvg10 => "min_avg10".to_owned(),
            GroupPolicy::Select => "select".to_owned(),
        };
        let mut members = Vec::with_capacity(self.members.len());
        for (idx, m) in self.members.iter().enumerate() {
            let (t_alive, t_ewma, u_alive, u_ewma) = m
                .stats
                .lock()
                .map(|g| (g[0].alive, g[0].ewma_ms, g[2].alive, g[2].ewma_ms))
                .unwrap_or((true, 0.0, true, 0.0));
            members.push(MemberSummary {
                index: idx,
                name: m.name.clone(),
                subtag: m.subtag.clone(),
                protocol: format!("{:?}", m.dialer.protocol()),
                add_latency_ms: m.add_latency_ms,
                tcp4_alive: t_alive,
                tcp4_ewma_ms: t_ewma,
                udp4_alive: u_alive,
                udp4_ewma_ms: u_ewma,
            });
        }
        GroupSummary {
            id: self.id,
            name: self.name.clone(),
            policy: policy_str,
            selected_index: self.selected_idx.load(Ordering::Acquire),
            members,
        }
    }
}

/// Collection of compiled outbound groups indexed by `outbound_id` (`2..=251`) and group name.
pub struct OutboundManager {
    pub catalog: Vec<CatalogNode>,
    pub groups_by_id: BTreeMap<u8, Arc<DialerGroup>>,
    pub groups_by_name: BTreeMap<String, Arc<DialerGroup>>,
}

impl OutboundManager {
    pub fn build(
        group_cfgs: &[GroupConfig],
        global: &GlobalConfig,
        catalog: Vec<CatalogNode>,
        liveness_hook: Option<GroupLivenessHook>,
    ) -> Result<Arc<Self>, OutboundError> {
        let mut groups_by_id = BTreeMap::new();
        let mut groups_by_name = BTreeMap::new();

        for (idx, gcfg) in group_cfgs.iter().enumerate() {
            let id = u8::try_from(idx + 2)
                .map_err(|_| OutboundError::Group("more than 250 outbound groups".to_owned()))?;
            let grp = DialerGroup::build(id, gcfg, global, &catalog, liveness_hook.clone())?;
            groups_by_id.insert(id, Arc::clone(&grp));
            groups_by_name.insert(gcfg.name.clone(), grp);
        }

        Ok(Arc::new(Self {
            catalog,
            groups_by_id,
            groups_by_name,
        }))
    }

    pub fn spawn_background_probers(self: &Arc<Self>) {
        for grp in self.groups_by_id.values() {
            if grp.members.is_empty() || grp.check_interval.is_zero() {
                continue;
            }
            let g = Arc::clone(grp);
            tokio::spawn(async move {
                loop {
                    g.run_probe_round().await;
                    tokio::time::sleep(g.check_interval).await;
                }
            });
        }
    }
}

fn eval_group_filters(
    filters: &[GroupFilterRule],
    node: &CatalogNode,
) -> Result<Option<i64>, OutboundError> {
    for rule in filters {
        if eval_filter_conjunction(&rule.conjunction, node)? {
            return Ok(Some(rule.add_latency_ms));
        }
    }
    Ok(None)
}

fn eval_filter_conjunction(
    conj: &[Function],
    node: &CatalogNode,
) -> Result<bool, OutboundError> {
    for f in conj {
        let hit = match f.name.as_str() {
            "subtag" => {
                let Some(ref st) = node.subtag else {
                    return Ok(false);
                };
                let mut any = false;
                for p in &f.params {
                    if p.key.eq_ignore_ascii_case("regex") {
                        if dredge_regex_matches(&p.val, st)? {
                            any = true;
                            break;
                        }
                    } else if st.eq_ignore_ascii_case(&p.val) {
                        any = true;
                        break;
                    }
                }
                any
            }
            "name" => {
                let mut any = false;
                for p in &f.params {
                    let matched = match p.key.to_ascii_lowercase().as_str() {
                        "keyword" | "kw" => node
                            .name
                            .to_ascii_lowercase()
                            .contains(&p.val.to_ascii_lowercase()),
                        "regex" | "regexp" => dredge_regex_matches(&p.val, &node.name)?,
                        _ => node.name.eq_ignore_ascii_case(&p.val),
                    };
                    if matched {
                        any = true;
                        break;
                    }
                }
                any
            }
            _ => true,
        };
        if !(hit ^ f.not) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn dredge_regex_matches(expr: &str, text: &str) -> Result<bool, OutboundError> {
    let pat = Pattern::regex(0, expr, PatternFlags::SINGLEMATCH);
    let db = DredgeCompiler::new()
        .compile_block(&[pat])
        .map_err(|e| OutboundError::Group(format!("invalid filter regex `{expr}`: {e}")))?;
    let mut scratch = db.alloc_scratch();
    let mut matched = false;
    let _ = db.scan(text.as_bytes(), &mut scratch, |_ev| {
        matched = true;
        ScanControl::Terminate
    });
    Ok(matched)
}

async fn probe_member_tcp(
    dialer: &Arc<dyn OutboundDialer>,
    check_url: &str,
    http_method: &str,
) -> Option<Duration> {
    let stripped = check_url
        .strip_prefix("http://")
        .or_else(|| check_url.strip_prefix("https://"))
        .unwrap_or(check_url);
    let (authority, path) = match stripped.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (stripped, "/".to_owned()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, p.parse::<u16>().ok()?),
        _ => (authority, 80),
    };
    let target = DialTarget::from_domain(host, port);

    let start = Instant::now();
    let mut stream = tokio::time::timeout(Duration::from_secs(4), dialer.dial_tcp(&target))
        .await
        .ok()?
        .ok()?;
    let method = if http_method.is_empty() { "HEAD" } else { http_method };
    let req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tokio::time::timeout(Duration::from_secs(3), stream.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let mut resp_head = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut resp_head))
        .await
        .ok()?
        .ok()?;
    if n >= 8 && resp_head.starts_with(b"HTTP/1.") {
        Some(start.elapsed())
    } else {
        None
    }
}

async fn probe_member_udp(dialer: &Arc<dyn OutboundDialer>, dns_spec: &str) -> Option<Duration> {
    let clean = dns_spec
        .split("://")
        .nth(1)
        .unwrap_or(dns_spec);
    let (host, port) = match clean.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, p.parse::<u16>().ok()?),
        _ => (clean, 53),
    };
    let target = DialTarget::from_domain(host, port);

    // Minimal 29-byte DNS query for `example.com A` (`ID = 0xdaea`).
    const PROBE_DNS_QUERY: &[u8] = &[
        0xda, 0xea, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        0x00, 0x01, 0x00, 0x01,
    ];

    let session = tokio::time::timeout(Duration::from_secs(3), dialer.open_udp_session())
        .await
        .ok()?
        .ok()?;
    let start = Instant::now();
    tokio::time::timeout(
        Duration::from_secs(3),
        session.send_to(PROBE_DNS_QUERY, &target),
    )
    .await
    .ok()?
    .ok()?;
    let (reply, _) = tokio::time::timeout(Duration::from_secs(3), session.recv_from())
        .await
        .ok()?
        .ok()?;
    if reply.len() >= 12 && reply[0] == 0xda && reply[1] == 0xea {
        Some(start.elapsed())
    } else {
        None
    }
}
