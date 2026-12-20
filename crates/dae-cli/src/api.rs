// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust Native HTTP/1.1 Control-Plane API Server (`/api` & `/api/v1/*`) compatible with `dae`.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use arc_swap::ArcSwap;
use aya::Ebpf;
use dae_control::{
    FormattedDaeEvent, RoutingEpochManager, read_direct_stats,
};
use dae_dns::DnsRouter;
use dae_matcher::{CompiledRoutingEpoch, FlowQuery, GeoDataLoader, parse_mac48};
use dae_outbound::{GroupSummary, OutboundManager};
use dae_syntax::{ApiConfig, DaeConfig};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const MAX_REQUEST_TARGET_BYTES: usize = 8192;
const MAX_HEADER_BYTES: usize = 8192;
const MAX_JSON_BODY_BYTES: usize = 65_536;

/// Control operations requested via REST API (`/api/v1/operations/*`) or Unix signals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ControlOp {
    Reload,
    Suspend,
    Resume,
}

/// Active generation components swapped atomically on hot reload.
pub(crate) struct ActiveRuntimeGeneration {
    pub(crate) config: Arc<DaeConfig>,
    pub(crate) raw_config_text: String,
    pub(crate) dns_router: Arc<DnsRouter>,
    pub(crate) outbound_mgr: Arc<OutboundManager>,
}

/// Shared daemon state inspected and controlled by the Native REST API.
pub(crate) struct DaemonSharedState {
    pub(crate) started_at: Instant,
    pub(crate) kernel_version: (u32, u32, u32),
    pub(crate) config_path: PathBuf,
    pub(crate) link_backend: String,
    pub(crate) wan_ifaces: Vec<String>,
    pub(crate) lan_ifaces: Vec<String>,
    pub(crate) suspended: AtomicBool,
    pub(crate) epoch_mgr: Arc<RoutingEpochManager>,
    pub(crate) generation: ArcSwap<ActiveRuntimeGeneration>,
    pub(crate) bpf: Option<Arc<Mutex<Ebpf>>>,
    pub(crate) arena: Option<Arc<dae_arena::DaeArena>>,
    pub(crate) recent_events: Mutex<VecDeque<FormattedDaeEvent>>,
    pub(crate) op_tx: mpsc::Sender<ControlOp>,
}

#[derive(Deserialize)]
struct RoutingTraceRequest {
    #[serde(default = "default_trace_sip")]
    sip: String,
    dip: String,
    #[serde(default = "default_trace_sport")]
    sport: u16,
    #[serde(default = "default_trace_dport")]
    dport: u16,
    #[serde(default = "default_trace_proto")]
    l4proto: String,
    #[serde(default)]
    pname: String,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    mac: Option<String>,
    #[serde(default)]
    dscp: u8,
}

fn default_trace_sip() -> String {
    "192.168.1.100".to_owned()
}
const fn default_trace_sport() -> u16 {
    50000
}
const fn default_trace_dport() -> u16 {
    443
}
fn default_trace_proto() -> String {
    "tcp".to_owned()
}

#[derive(Serialize)]
struct RoutingTraceResponse {
    outbound_id: u8,
    outbound: String,
    mark: u32,
    must: bool,
    matched_rule_index: Option<usize>,
    epoch_slot: u32,
}

#[derive(Deserialize)]
struct ConfigValidateRequest {
    content: String,
}

#[derive(Deserialize)]
struct SelectGroupMemberRequest {
    index: usize,
}

/// Spawns the pure-Rust Native Control-Plane HTTP/1.1 server on `api_cfg.listen`.
pub(crate) async fn spawn_native_api_server(
    api_cfg: ApiConfig,
    state: Arc<DaemonSharedState>,
) -> Result<SocketAddr, String> {
    let listen_str = if api_cfg.listen.is_empty() {
        "127.0.0.1:9527"
    } else {
        api_cfg.listen.as_str()
    };
    let listener = TcpListener::bind(listen_str)
        .await
        .map_err(|e| format!("failed to bind Native API listener `{listen_str}`: {e}"))?;
    let bound_addr = listener
        .local_addr()
        .map_err(|e| format!("Native API local_addr: {e}"))?;

    let cfg = Arc::new(api_cfg);
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                break;
            };
            let _ = stream.set_nodelay(true);
            let st = Arc::clone(&state);
            let c = Arc::clone(&cfg);
            tokio::spawn(async move {
                let _ = handle_api_conn(stream, peer, &c, &st).await;
            });
        }
    });

    Ok(bound_addr)
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn handle_api_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    api_cfg: &ApiConfig,
    state: &Arc<DaemonSharedState>,
) -> std::io::Result<()> {
    let req = match read_bounded_http_request(&mut stream).await {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err((code, err_code, msg)) => {
            return write_json_error(&mut stream, code, err_code, &msg, &[]).await;
        }
    };

    // Host header check when `allowed_hosts` is configured.
    if !api_cfg.allowed_hosts.is_empty() {
        let host = req.headers.get("host").map(String::as_str).unwrap_or("");
        if !api_cfg
            .allowed_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(host))
        {
            return write_json_error(
                &mut stream,
                403,
                "permission_denied",
                "host is not allowed",
                &[],
            )
            .await;
        }
    }

    // Origin / CORS preflight check.
    let mut extra_headers: Vec<(String, String)> = Vec::new();
    if let Some(origin) = req.headers.get("origin") {
        if !api_cfg.allow_origins.is_empty()
            && !api_cfg
                .allow_origins
                .iter()
                .any(|o| o == "*" || o.eq_ignore_ascii_case(origin))
        {
            return write_json_error(
                &mut stream,
                403,
                "permission_denied",
                "origin is not allowed",
                &[],
            )
            .await;
        }
        extra_headers.push(("Access-Control-Allow-Origin".to_owned(), origin.clone()));
        extra_headers.push((
            "Access-Control-Allow-Headers".to_owned(),
            "Authorization, Content-Type".to_owned(),
        ));
        extra_headers.push((
            "Access-Control-Allow-Methods".to_owned(),
            "GET, HEAD, POST, PUT, OPTIONS".to_owned(),
        ));
    }

    if req.method == "OPTIONS" {
        return write_raw_response(&mut stream, 204, "No Content", b"", &extra_headers).await;
    }

    if !(req.path == "/api" || req.path.starts_with("/api/")) {
        return write_json_error(
            &mut stream,
            404,
            "resource_not_found",
            "resource not found",
            &extra_headers,
        )
        .await;
    }

    let (admitted, full_discovery) = authenticate_request(&req, peer, api_cfg);
    if !admitted {
        extra_headers.push(("WWW-Authenticate".to_owned(), "Bearer".to_owned()));
        return write_json_error(
            &mut stream,
            401,
            "authentication_required",
            "authentication required",
            &extra_headers,
        )
        .await;
    }

    let is_get = req.method == "GET" || req.method == "HEAD";
    match req.path.as_str() {
        "/api" if is_get => {
            let anon_loopback = api_cfg.allow_anonymous_loopback && api_cfg.secret.is_empty();
            let payload = if full_discovery {
                serde_json::json!({
                    "name": "dae-native-api",
                    "status": "stable",
                    "api_major": 1,
                    "base_path": "/api/v1",
                    "links": {
                        "version": "/api/v1/version",
                        "capabilities": "/api/v1/capabilities",
                        "config": "/api/v1/config",
                        "config_validate": "/api/v1/config/validate",
                        "runtime": "/api/v1/runtime",
                        "runtime_outbounds": "/api/v1/runtime/outbounds",
                        "runtime_direct_stats": "/api/v1/runtime/direct-stats",
                        "datapath": "/api/v1/datapath",
                        "groups": "/api/v1/groups",
                        "nodes": "/api/v1/nodes",
                        "rules": "/api/v1/rules",
                        "routing_trace": "/api/v1/routing/trace",
                        "dns_cache": "/api/v1/dns/cache",
                        "events": "/api/v1/events",
                        "logs": "/api/v1/logs"
                    },
                    "auth": {
                        "mode": "token",
                        "setup_required": false,
                        "anonymous_loopback": anon_loopback
                    }
                })
            } else {
                serde_json::json!({
                    "name": "dae-native-api",
                    "api_major": 1,
                    "auth": { "mode": "token", "setup_required": false }
                })
            };
            write_json_ok(&mut stream, 200, &payload, &extra_headers).await
        }
        "/api/v1/version" if is_get => {
            let (maj, min, pat) = state.kernel_version;
            let payload = serde_json::json!({
                "api": { "name": "dae-native-api", "major": 1, "status": "stable" },
                "engine": {
                    "name": "dae-rs",
                    "version": env!("CARGO_PKG_VERSION"),
                    "allocator": "mimalloc-v3",
                    "crypto": "aws-lc-rs",
                    "kernel": format!("{maj}.{min}.{pat}")
                }
            });
            write_json_ok(&mut stream, 200, &payload, &extra_headers).await
        }
        "/api/v1/capabilities" if is_get => {
            let payload = serde_json::json!({
                "resources": {
                    "runtime": { "available": true },
                    "config": { "available": true, "writable": api_cfg.config_write },
                    "config_validate": { "available": true },
                    "routing_trace": { "available": true },
                    "groups": { "available": true },
                    "dns_cache": { "available": true },
                    "direct_stats": { "available": true }
                }
            });
            write_json_ok(&mut stream, 200, &payload, &extra_headers).await
        }
        "/api/v1/runtime" if is_get => {
            let epoch_info = state.epoch_mgr.load_active();
            let payload = serde_json::json!({
                "uptime_secs": state.started_at.elapsed().as_secs(),
                "suspended": state.suspended.load(Ordering::Acquire),
                "routing_epoch_slot": epoch_info.as_ref().map(|e| e.slot),
                "routing_generation": epoch_info.as_ref().map(|e| e.generation),
                "link_backend": state.link_backend
            });
            write_json_ok(&mut stream, 200, &payload, &extra_headers).await
        }
        "/api/v1/datapath" if is_get => {
            let payload = serde_json::json!({
                "link_backend": state.link_backend,
                "wan_interfaces": state.wan_ifaces,
                "lan_interfaces": state.lan_ifaces
            });
            write_json_ok(&mut stream, 200, &payload, &extra_headers).await
        }
        "/api/v1/groups" | "/api/v1/runtime/outbounds" if is_get => {
            let cur_gen = state.generation.load();
            let groups: Vec<GroupSummary> = cur_gen
                .outbound_mgr
                .groups_by_id
                .values()
                .map(|g| g.summary())
                .collect();
            write_json_ok(
                &mut stream,
                200,
                &serde_json::json!({ "groups": groups }),
                &extra_headers,
            )
            .await
        }
        "/api/v1/nodes" if is_get => {
            let cur_gen = state.generation.load();
            let nodes: Vec<serde_json::Value> = cur_gen
                .outbound_mgr
                .catalog
                .iter()
                .map(|n| {
                    serde_json::json!({
                        "name": n.name,
                        "subtag": n.subtag,
                        "protocol": format!("{:?}", n.dialer.protocol())
                    })
                })
                .collect();
            write_json_ok(
                &mut stream,
                200,
                &serde_json::json!({ "nodes": nodes }),
                &extra_headers,
            )
            .await
        }
        "/api/v1/runtime/direct-stats" if is_get => {
            let stats = state
                .bpf
                .as_ref()
                .and_then(|m| m.lock().ok().and_then(|g| read_direct_stats(&g).ok()))
                .unwrap_or_default();
            write_json_ok(&mut stream, 200, &stats, &extra_headers).await
        }
        "/api/v1/rules" if is_get => {
            let cur_gen = state.generation.load();
            let rule_cnt = state
                .epoch_mgr
                .load_active()
                .map_or(0, |e| e.compiled.compact_rules.len());
            let payload = serde_json::json!({
                "configured_rules": cur_gen.config.routing.rules.len(),
                "compiled_compact_rules": rule_cnt,
                "fallback": cur_gen.config.routing.fallback.name
            });
            write_json_ok(&mut stream, 200, &payload, &extra_headers).await
        }
        "/api/v1/dns/cache" if is_get => {
            let cur_gen = state.generation.load();
            let entries: Vec<serde_json::Value> = cur_gen
                .dns_router
                .cache_snapshot()
                .into_iter()
                .map(|e| {
                    serde_json::json!({
                        "qname": e.qname,
                        "qtype": e.qtype,
                        "ips": e.ips,
                        "remaining_ttl_secs": e.remaining_ttl_secs,
                        "is_stale_optimistic": e.is_stale_optimistic
                    })
                })
                .collect();
            write_json_ok(
                &mut stream,
                200,
                &serde_json::json!({ "entries": entries }),
                &extra_headers,
            )
            .await
        }
        "/api/v1/events" | "/api/v1/logs" if is_get => {
            let items: Vec<FormattedDaeEvent> = state
                .recent_events
                .lock()
                .map(|q| q.iter().cloned().collect())
                .unwrap_or_default();
            write_json_ok(
                &mut stream,
                200,
                &serde_json::json!({ "events": items }),
                &extra_headers,
            )
            .await
        }
        "/api/v1/config" if is_get => {
            let cur_gen = state.generation.load();
            write_json_ok(
                &mut stream,
                200,
                &serde_json::json!({
                    "path": state.config_path.display().to_string(),
                    "content": cur_gen.raw_config_text
                }),
                &extra_headers,
            )
            .await
        }
        "/api/v1/config" if req.method == "PUT" => {
            if !api_cfg.config_write {
                return write_json_error(
                    &mut stream,
                    403,
                    "permission_denied",
                    "`api.config_write` is disabled",
                    &extra_headers,
                )
                .await;
            }
            let Ok(parsed_body) = serde_json::from_slice::<ConfigValidateRequest>(&req.body) else {
                return write_json_error(
                    &mut stream,
                    400,
                    "invalid_request",
                    "invalid JSON body (expected `{\"content\": \"...\"}`)",
                    &extra_headers,
                )
                .await;
            };
            if let Err(err) = validate_candidate_config(&parsed_body.content) {
                return write_json_error(
                    &mut stream,
                    422,
                    "validation_failed",
                    &err,
                    &extra_headers,
                )
                .await;
            }
            if let Err(err) = tokio::fs::write(&state.config_path, parsed_body.content.as_bytes()).await {
                return write_json_error(
                    &mut stream,
                    500,
                    "internal_error",
                    &format!("failed to write config: {err}"),
                    &extra_headers,
                )
                .await;
            }
            let _ = state.op_tx.try_send(ControlOp::Reload);
            write_json_ok(
                &mut stream,
                200,
                &serde_json::json!({ "saved": true, "reloading": true }),
                &extra_headers,
            )
            .await
        }
        "/api/v1/config/validate" if req.method == "POST" => {
            let Ok(parsed_body) = serde_json::from_slice::<ConfigValidateRequest>(&req.body) else {
                return write_json_error(
                    &mut stream,
                    400,
                    "invalid_request",
                    "invalid JSON body",
                    &extra_headers,
                )
                .await;
            };
            match validate_candidate_config(&parsed_body.content) {
                Ok(rule_cnt) => {
                    write_json_ok(
                        &mut stream,
                        200,
                        &serde_json::json!({ "valid": true, "compiled_rules": rule_cnt }),
                        &extra_headers,
                    )
                    .await
                }
                Err(err) => {
                    write_json_ok(
                        &mut stream,
                        200,
                        &serde_json::json!({ "valid": false, "error": err }),
                        &extra_headers,
                    )
                    .await
                }
            }
        }
        "/api/v1/routing/trace" if req.method == "POST" => {
            let Ok(tr) = serde_json::from_slice::<RoutingTraceRequest>(&req.body) else {
                return write_json_error(
                    &mut stream,
                    400,
                    "invalid_request",
                    "invalid routing trace JSON payload",
                    &extra_headers,
                )
                .await;
            };
            let Ok(sip) = tr.sip.parse::<IpAddr>() else {
                return write_json_error(
                    &mut stream,
                    400,
                    "invalid_request",
                    "invalid `sip` IP literal",
                    &extra_headers,
                )
                .await;
            };
            let Ok(dip) = tr.dip.parse::<IpAddr>() else {
                return write_json_error(
                    &mut stream,
                    400,
                    "invalid_request",
                    "invalid `dip` IP literal",
                    &extra_headers,
                )
                .await;
            };
            let Some(active) = state.epoch_mgr.load_active() else {
                return write_json_error(
                    &mut stream,
                    503,
                    "unavailable",
                    "no active routing epoch committed",
                    &extra_headers,
                )
                .await;
            };
            let mac = tr.mac.as_deref().and_then(|m| parse_mac48(m).ok());
            let is_udp = tr.l4proto.eq_ignore_ascii_case("udp") || tr.l4proto == "17";
            let mut scratch = active.compiled.domain_matcher.alloc_scratch();
            let decision = active.compiled.evaluate_userspace(
                &FlowQuery {
                    sip,
                    dip,
                    sport: tr.sport,
                    dport: tr.dport,
                    is_udp,
                    dscp: tr.dscp,
                    mac,
                    pname: &tr.pname,
                    domain: tr.domain.as_deref().map(str::as_bytes),
                },
                &mut scratch,
            );
            let resp = RoutingTraceResponse {
                outbound_id: decision.outbound_id,
                outbound: decision.outbound_name,
                mark: decision.mark,
                must: decision.must,
                matched_rule_index: decision.matched_rule_index,
                epoch_slot: active.slot,
            };
            write_json_ok(&mut stream, 200, &resp, &extra_headers).await
        }
        "/api/v1/operations/reload" if req.method == "POST" => {
            let _ = state.op_tx.try_send(ControlOp::Reload);
            write_json_ok(
                &mut stream,
                202,
                &serde_json::json!({ "operation": "reload", "status": "accepted" }),
                &extra_headers,
            )
            .await
        }
        "/api/v1/operations/suspend" if req.method == "POST" => {
            let _ = state.op_tx.try_send(ControlOp::Suspend);
            write_json_ok(
                &mut stream,
                202,
                &serde_json::json!({ "operation": "suspend", "status": "accepted" }),
                &extra_headers,
            )
            .await
        }
        "/api/v1/operations/resume" if req.method == "POST" => {
            let _ = state.op_tx.try_send(ControlOp::Resume);
            write_json_ok(
                &mut stream,
                202,
                &serde_json::json!({ "operation": "resume", "status": "accepted" }),
                &extra_headers,
            )
            .await
        }
        other_path => {
            if let Some(rest) = other_path.strip_prefix("/api/v1/groups/")
                && let Some(group_name) = rest.strip_suffix("/selected")
                && req.method == "POST"
            {
                let Ok(sel) = serde_json::from_slice::<SelectGroupMemberRequest>(&req.body) else {
                    return write_json_error(
                        &mut stream,
                        400,
                        "invalid_request",
                        "expected `{\"index\": N}`",
                        &extra_headers,
                    )
                    .await;
                };
                let cur_gen = state.generation.load();
                let Some(grp) = cur_gen.outbound_mgr.groups_by_name.get(group_name) else {
                    return write_json_error(
                        &mut stream,
                        404,
                        "resource_not_found",
                        "unknown outbound group",
                        &extra_headers,
                    )
                    .await;
                };
                return match grp.set_selected_index(sel.index) {
                    Ok(()) => {
                        write_json_ok(&mut stream, 200, &grp.summary(), &extra_headers).await
                    }
                    Err(e) => {
                        write_json_error(
                            &mut stream,
                            400,
                            "invalid_request",
                            &e.to_string(),
                            &extra_headers,
                        )
                        .await
                    }
                };
            }
            write_json_error(
                &mut stream,
                404,
                "resource_not_found",
                "resource not found",
                &extra_headers,
            )
            .await
        }
    }
}

fn validate_candidate_config(content: &str) -> Result<usize, String> {
    let parsed = DaeConfig::parse_str(content).map_err(|e| e.to_string())?;
    let mut geo = GeoDataLoader::new();
    let compiled = CompiledRoutingEpoch::compile(&parsed, &mut geo).map_err(|e| e.to_string())?;
    Ok(compiled.compact_rules.len())
}

fn authenticate_request(
    req: &ParsedHttpRequest,
    peer: SocketAddr,
    api_cfg: &ApiConfig,
) -> (bool, bool) {
    if !api_cfg.secret.is_empty() {
        let Some(auth_hdr) = req.headers.get("authorization") else {
            // Allow unauthenticated public `/api` discovery probe with `full_discovery = false`.
            if req.path == "/api" && (req.method == "GET" || req.method == "HEAD") {
                return (true, false);
            }
            return (false, false);
        };
        let Some(token) = auth_hdr
            .strip_prefix("Bearer ")
            .or_else(|| auth_hdr.strip_prefix("bearer "))
        else {
            return (false, false);
        };
        let ok = constant_time_eq(token.trim().as_bytes(), api_cfg.secret.as_bytes());
        return (ok, ok);
    }

    let ok = api_cfg.allow_anonymous_loopback && peer.ip().is_loopback();
    (ok, ok)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn read_bounded_http_request(
    stream: &mut TcpStream,
) -> Result<Option<ParsedHttpRequest>, (u16, &'static str, String)> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];

    let hdr_end = loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| (400, "invalid_request", format!("read error: {e}")))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err((400, "invalid_request", "incomplete HTTP headers".to_owned()));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos > MAX_HEADER_BYTES {
                return Err((
                    413,
                    "request_too_large",
                    "request headers are too large".to_owned(),
                ));
            }
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES + 4 {
            return Err((
                413,
                "request_too_large",
                "request headers are too large".to_owned(),
            ));
        }
    };

    let head_str = std::str::from_utf8(&buf[..hdr_end])
        .map_err(|_| (400, "invalid_request", "non-UTF8 HTTP headers".to_owned()))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| (400, "invalid_request", "empty request line".to_owned()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| (400, "invalid_request", "missing HTTP method".to_owned()))?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .ok_or_else(|| (400, "invalid_request", "missing HTTP target".to_owned()))?;
    if raw_target.len() > MAX_REQUEST_TARGET_BYTES {
        return Err((
            400,
            "invalid_request",
            "request target is too large".to_owned(),
        ));
    }
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_owned();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if (method == "GET" || method == "HEAD") && content_len > 0 {
        return Err((
            400,
            "invalid_request",
            "GET and HEAD requests must not carry a body".to_owned(),
        ));
    }
    if content_len > MAX_JSON_BODY_BYTES {
        return Err((
            413,
            "request_too_large",
            "request body is too large".to_owned(),
        ));
    }

    let body_start = hdr_end + 4;
    let mut body = buf[body_start..].to_vec();
    if body.len() < content_len {
        let rem = content_len - body.len();
        let mut tail = vec![0u8; rem];
        stream
            .read_exact(&mut tail)
            .await
            .map_err(|e| (400, "invalid_request", format!("truncated request body: {e}")))?;
        body.extend_from_slice(&tail);
    } else {
        body.truncate(content_len);
    }

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    }))
}

async fn write_json_ok<T: Serialize>(
    stream: &mut TcpStream,
    status: u16,
    value: &T,
    extra_headers: &[(String, String)],
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        _ => "OK",
    };
    write_raw_response(stream, status, reason, &bytes, extra_headers).await
}

async fn write_json_error(
    stream: &mut TcpStream,
    status: u16,
    code: &str,
    message: &str,
    extra_headers: &[(String, String)],
) -> std::io::Result<()> {
    let body = serde_json::to_vec(&serde_json::json!({
        "error": {
            "code": code,
            "message": message
        }
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    write_raw_response(stream, status, reason, &body, extra_headers).await
}

async fn write_raw_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
    extra_headers: &[(String, String)],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}
