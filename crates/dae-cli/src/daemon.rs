// SPDX-License-Identifier: Apache-2.0
//! End-to-end `dae-rs run` transparent proxy daemon orchestrating `daens` TPROXY listeners,
//! `BumpArena` zero-alloc TLS/HTTP/QUIC sniffing, `DnsRouter` BPF `DOMAIN_ROUTING` sync,
//! 3-tier TCP relay, Full-Cone UDP NAT, Native API, systemd `sd_notify`, and atomic 2-slot hot reload.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use aya::{
    Ebpf,
    maps::{Array, RingBuf},
};
use dae_abi::{OUTBOUND_BLOCK, OUTBOUND_CONTROL_PLANE_ROUTING, OUTBOUND_DIRECT};
use dae_arena::DaeArena;
use dae_control::{
    AttachedDataplane, DaeNetns, DataplaneAttachConfig, DirectDialOptions, InterfaceInfo,
    RoutingEpochManager, SockHashSessionGuard, check_host_kernel_baseline,
    detect_default_wan_interfaces, dial_direct_tcp, drain_ringbuf_events, get_socket_cookie,
    inspect_interface, lookup_and_consume_handoff, make_tuples_key, monotonic_now_ns,
    normalize_socket_addr, prune_stale_bpf_maps, recv_transparent_udp, enable_tcp_keepalive, relay_bidirectional_64k,
    relay_tcp_splice_zerocopy, set_outbound_connectivity,
};
use dae_dns::{
    BumpArena, DnsError, DnsResolutionHook, DnsRouter, DnsUpstreamTransportHook, QuicInitialSniffer, ResolvedDialHost,
    SniffFailureCache, SniffOutcome, is_likely_quic_initial, resolve_dial_host, sniff_tcp_stream,
};
use dae_matcher::{CompiledRoutingEpoch, FlowQuery, GeoDataLoader};
use dae_outbound::{
    DialTarget, DirectDialer, GroupLivenessHook, OutboundDialer, OutboundManager, ProbeDim,
    TargetHost, UdpRelaySession, load_all_nodes,
};
use dae_syntax::{DaeConfig, MergeOptions};
use rustc_hash::FxHashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket, UnixDatagram};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{RwLock, mpsc};

use crate::api::{
    ActiveRuntimeGeneration, ControlOp, DaemonSharedState, spawn_native_api_server,
};

/// Options passed from `dae-rs run`.
pub(crate) struct RunDaemonOptions {
    pub(crate) config_path: PathBuf,
    pub(crate) bpf_dir: PathBuf,
    pub(crate) geodata_dirs: Vec<PathBuf>,
    pub(crate) persist_dir: PathBuf,
    pub(crate) pid_file: Option<PathBuf>,
    pub(crate) check_permissions: bool,
}

/// Validates a `.dae` file (including multi-file `include` resolution, strict protocol whitelist,
/// GeoSite/GeoIP `.dat` expansion, Dredge SIMD compilation, and 128-bit Merged LPM compilation).
pub(crate) fn validate_config_on_disk(
    config_path: &Path,
    geodata_dirs: &[PathBuf],
    check_permissions: bool,
) -> Result<(DaeConfig, CompiledRoutingEpoch), String> {
    let opts = MergeOptions {
        check_permissions,
        ..MergeOptions::default()
    };
    let cfg = DaeConfig::load_file(config_path, &opts).map_err(|e| e.to_string())?;
    let mut geo = build_geodata_loader(config_path, geodata_dirs);
    let epoch = CompiledRoutingEpoch::compile(&cfg, &mut geo).map_err(|e| e.to_string())?;
    Ok((cfg, epoch))
}

pub(crate) fn build_geodata_loader(config_path: &Path, extra_dirs: &[PathBuf]) -> GeoDataLoader {
    let mut loader = GeoDataLoader::new();
    if let Some(parent) = config_path.parent() {
        loader = loader.with_search_dir(parent.to_path_buf());
    }
    for dir in extra_dirs.iter().rev() {
        loader = loader.with_search_dir(dir.clone());
    }
    loader
}

/// Runs the full `dae-rs` transparent proxy daemon until `SIGINT` or `SIGTERM`.
pub(crate) async fn run_daemon(opts: RunDaemonOptions) -> Result<(), String> {
    let kernel_version = check_host_kernel_baseline().map_err(|e| e.to_string())?;

    let tc_obj_path = opts.bpf_dir.join("dae-ebpf-tc.bpf.o");
    let tc_obj_bytes = std::fs::read(&tc_obj_path).map_err(|e| {
        format!(
            "failed to read `{}` (run `cargo xtask build-ebpf` first): {e}",
            tc_obj_path.display()
        )
    })?;
    let xdp_obj_path = opts.bpf_dir.join("dae-ebpf-xdp.bpf.o");
    let xdp_obj_bytes = std::fs::read(&xdp_obj_path).ok();

    let (cfg, initial_epoch) =
        validate_config_on_disk(&opts.config_path, &opts.geodata_dirs, opts.check_permissions)?;
    let raw_cfg_text = std::fs::read_to_string(&opts.config_path).unwrap_or_default();

    let wan_infos = resolve_interfaces(&cfg.global.wan_interface, true)?;
    let lan_infos = resolve_interfaces(&cfg.global.lan_interface, false)?;

    let so_mark = if cfg.global.so_mark_from_dae != 0 {
        cfg.global.so_mark_from_dae
    } else {
        0x0400_0000
    };

    // 1. Bootstrap isolated `daens` + `dae0 <-> dae0peer` (`netkit` L2 preferred) + `IP_TRANSPARENT` sockets.
    let link_mtu = wan_infos
        .iter()
        .chain(lan_infos.iter())
        .map(|i| i.mtu)
        .filter(|&m| m >= 576)
        .min()
        .unwrap_or(1500);
    let (netns, std_listeners) =
        DaeNetns::bootstrap_with_mtu("dae0", "dae0peer", cfg.global.tproxy_port, link_mtu)
            .map_err(|e| format!("failed to bootstrap daens/netkit: {e}"))?;
    let netns = Arc::new(netns);
    let link_backend = format!("{:?}", netns.link_kind);

    let attach_cfg = DataplaneAttachConfig {
        wan_interfaces: wan_infos.clone(),
        lan_interfaces: lan_infos.clone(),
        enable_cgroup_v2: true,
        enable_tcp_offload: true,
        lan_xdp_accel: cfg.global.lan_xdp_accel,
        so_mark_from_dae: so_mark,
        datapath_generation: 1,
    };

    let mut attached = AttachedDataplane::load_and_attach(
        &tc_obj_bytes,
        xdp_obj_bytes.as_deref(),
        &netns,
        &std_listeners,
        &attach_cfg,
    )
    .map_err(|e| format!("failed to attach eBPF TCX dataplane: {e}"))?;

    // Extract `EVENT_RINGBUF` before wrapping `Ebpf` in `Arc<Mutex<Ebpf>>`.
    let ringbuf_opt = attached
        .bpf
        .take_map("EVENT_RINGBUF")
        .and_then(|m| RingBuf::try_from(m).ok());

    let bpf_shared = Arc::new(Mutex::new(attached.bpf));
    let arena_shared = Arc::clone(&attached.arena);
    let _keep_xdp = attached.xdp_bpf;

    // 2. Stage initial compiled routing epoch into BPF Slot 0.
    let epoch_mgr = Arc::new(RoutingEpochManager::new());
    {
        let mut bpf_guard = bpf_shared
            .lock()
            .map_err(|_| "BPF mutex poisoned".to_owned())?;
        let initial_slot = epoch_mgr
            .stage_and_commit(&mut bpf_guard, Arc::new(initial_epoch))
            .map_err(|e| format!("initial routing epoch commit failed: {e}"))?;
        arena_shared.set_active_epoch_slot(initial_slot);
    }

    // 3. Build `OutboundManager` (with BPF `OUTBOUND_CONNECTIVITY` liveness hook) & `DnsRouter`
    //    (with zero-syscall `DAE_ARENA` Seqlock DNS publishing + `DOMAIN_ROUTING` fallback).
    let generation = build_runtime_generation(
        Arc::new(cfg),
        raw_cfg_text,
        &opts,
        Arc::clone(&epoch_mgr),
        Arc::clone(&bpf_shared),
        Some(Arc::clone(&arena_shared)),
    )
    .await?;

    let (op_tx, mut op_rx) = mpsc::channel::<ControlOp>(16);
    let wan_names: Vec<String> = wan_infos.iter().map(|i| i.name.clone()).collect();
    let lan_names: Vec<String> = lan_infos.iter().map(|i| i.name.clone()).collect();

    let state = Arc::new(DaemonSharedState {
        started_at: Instant::now(),
        kernel_version,
        config_path: opts.config_path.clone(),
        link_backend,
        wan_ifaces: wan_names,
        lan_ifaces: lan_names,
        suspended: AtomicBool::new(false),
        epoch_mgr: Arc::clone(&epoch_mgr),
        generation: ArcSwap::from_pointee(generation),
        bpf: Some(Arc::clone(&bpf_shared)),
        arena: Some(Arc::clone(&arena_shared)),
        recent_events: Mutex::new(VecDeque::with_capacity(256)),
        op_tx,
    });

    // 4. Optional local `dns.bind` UDP/TCP server.
    if let Some(ref bind_str) = state.generation.load().config.dns.bind
        && let Ok(bind_addr) = bind_str.parse::<SocketAddr>()
    {
        let dns_r = Arc::clone(&state.generation.load().dns_router);
        tokio::spawn(async move {
            let _ = dns_r.serve_local_bind(bind_addr).await;
        });
    }

    // 5. Optional Native Control-Plane REST API server.
    let api_cfg = state.generation.load().config.api.clone();
    if api_cfg.enabled {
        let bound = spawn_native_api_server(api_cfg, Arc::clone(&state)).await?;
        println!("dae-rs: Native Control-Plane API listening on http://{bound}/api");
    }

    // 6. Spawn TPROXY TCPv4, TCPv6, and Dual-Stack UDP ingress loops + Janitor + RingBuf consumer.
    let sniff_failures = Arc::new(SniffFailureCache::new());
    let tcp4 = TcpListener::from_std(std_listeners.tcp4)
        .map_err(|e| format!("wrap TPROXY tcp4: {e}"))?;
    let tcp6 = TcpListener::from_std(std_listeners.tcp6)
        .map_err(|e| format!("wrap TPROXY tcp6: {e}"))?;
    let udp_async = Arc::new(
        UdpSocket::from_std(std_listeners.udp_dual).map_err(|e| format!("wrap TPROXY udp_dual: {e}"))?,
    );

    spawn_tproxy_tcp_accept_loop(tcp4, Arc::clone(&state), Arc::clone(&sniff_failures), so_mark);
    spawn_tproxy_tcp_accept_loop(tcp6, Arc::clone(&state), Arc::clone(&sniff_failures), so_mark);
    spawn_tproxy_udp_loop(
        udp_async,
        Arc::clone(&netns),
        Arc::clone(&state),
        Arc::clone(&sniff_failures),
    );
    spawn_bpf_janitor(Arc::clone(&bpf_shared));
    spawn_passive_telemetry_harvester(Arc::clone(&arena_shared), Arc::clone(&state));
    if let Some(rb) = ringbuf_opt {
        spawn_ringbuf_consumer(rb, Arc::clone(&state));
    }

    // 7. Write PID file & notify systemd (`READY=1`).
    if let Some(ref pf) = opts.pid_file {
        if let Some(parent) = pf.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(pf, format!("{}\n", std::process::id()));
    }
    sd_notify("READY=1").await;
    println!(
        "dae-rs: running (tproxy_port={}, link={}, wan={:?}, lan={:?})",
        std_listeners.port, state.link_backend, state.wan_ifaces, state.lan_ifaces
    );

    // 8. Signal & control-operation event loop (`SIGINT`, `SIGTERM`, `SIGHUP` hot reload, `SIGUSR1` suspend toggle).
    let mut sig_hup = signal(SignalKind::hangup()).map_err(|e| format!("SIGHUP handler: {e}"))?;
    let mut sig_term =
        signal(SignalKind::terminate()).map_err(|e| format!("SIGTERM handler: {e}"))?;
    let mut sig_usr1 =
        signal(SignalKind::user_defined1()).map_err(|e| format!("SIGUSR1 handler: {e}"))?;

    loop {
        let op = tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = sig_term.recv() => break,
            _ = sig_hup.recv() => Some(ControlOp::Reload),
            _ = sig_usr1.recv() => {
                if state.suspended.load(Ordering::Acquire) {
                    Some(ControlOp::Resume)
                } else {
                    Some(ControlOp::Suspend)
                }
            }
            maybe_op = op_rx.recv() => maybe_op,
        };

        if let Some(action) = op {
            match action {
                ControlOp::Reload => {
                    sd_notify("RELOADING=1").await;
                    match perform_atomic_hot_reload(&opts, &state, &sniff_failures).await {
                        Ok(new_slot) => {
                            println!("dae-rs: hot-reloaded configuration into BPF epoch slot {new_slot}");
                        }
                        Err(err) => {
                            eprintln!("dae-rs: hot-reload rejected (keeping active epoch): {err}");
                        }
                    }
                    sd_notify("READY=1").await;
                }
                ControlOp::Suspend => {
                    set_dataplane_suspended(&state, true);
                    println!("dae-rs: dataplane suspended (all new flows pass direct)");
                }
                ControlOp::Resume => {
                    set_dataplane_suspended(&state, false);
                    println!("dae-rs: dataplane resumed");
                }
            }
        }
    }

    sd_notify("STOPPING=1").await;
    if let Some(ref pf) = opts.pid_file {
        let _ = std::fs::remove_file(pf);
    }
    Ok(())
}

async fn build_runtime_generation(
    cfg: Arc<DaeConfig>,
    raw_config_text: String,
    opts: &RunDaemonOptions,
    epoch_mgr: Arc<RoutingEpochManager>,
    bpf_shared: Arc<Mutex<Ebpf>>,
    arena_opt: Option<Arc<DaeArena>>,
) -> Result<ActiveRuntimeGeneration, String> {
    let config_path = &opts.config_path;
    let geodata_dirs = &opts.geodata_dirs;
    let persist_dir = &opts.persist_dir;
    let catalog = load_all_nodes(
        &cfg.nodes,
        &cfg.subscriptions,
        Some(persist_dir),
        cfg.global.bandwidth_max_tx_bps,
        cfg.global.bandwidth_max_rx_bps,
        &[],
    )
    .await
    .map_err(|e| format!("failed to load outbound nodes/subscriptions: {e}"))?;

    let bpf_for_liveness = Arc::clone(&bpf_shared);
    let arena_for_liveness = arena_opt.clone();
    let liveness_hook: GroupLivenessHook = Arc::new(move |gid, is_udp, is_ipv6, alive| {
        if let Some(ref arena) = arena_for_liveness {
            arena.set_outbound_liveness(
                gid,
                usize::from(is_udp) * 2 + usize::from(is_ipv6),
                if alive {
                    dae_control::OUTBOUND_CONN_ALIVE
                } else {
                    dae_control::OUTBOUND_CONN_DEAD
                },
            );
        }
        if let Ok(mut g) = bpf_for_liveness.lock() {
            let _ = set_outbound_connectivity(&mut g, gid, is_udp, is_ipv6, alive);
        }
    });

    let outbound_mgr =
        OutboundManager::build(&cfg.groups, &cfg.global, catalog, Some(liveness_hook))
            .map_err(|e| format!("failed to build outbound groups: {e}"))?;
    outbound_mgr.spawn_background_probers();

    let bpf_for_dns = Arc::clone(&bpf_shared);
    let epoch_for_dns = Arc::clone(&epoch_mgr);
    let arena_for_dns = arena_opt;
    let dns_hook: DnsResolutionHook = Arc::new(move |dom_bytes, ips| {
        // Primary path: zero-syscall Seqlock write directly into shared `BPF_MAP_TYPE_ARENA`!
        if let Some(ref arena) = arena_for_dns {
            let _ = epoch_for_dns.record_dns_resolution_arena(
                arena,
                dom_bytes,
                ips,
                monotonic_now_ns() / 1_000_000,
            );
        }
        if let Ok(mut g) = bpf_for_dns.lock() {
            let _ = epoch_for_dns.record_dns_resolution(&mut g, dom_bytes, ips);
        }
    });

    let epoch_for_dns_tx = Arc::clone(&epoch_mgr);
    let outbound_for_dns_tx = Arc::clone(&outbound_mgr);
    let dns_tx_hook: DnsUpstreamTransportHook = Arc::new(move |dst, query, is_tcp| {
        let epoch_m = Arc::clone(&epoch_for_dns_tx);
        let ob_m = Arc::clone(&outbound_for_dns_tx);
        Box::pin(async move {
            let active = epoch_m.load_active()?;
            let mut sc = active.compiled.domain_matcher.alloc_scratch();
            let dummy_src = if dst.is_ipv4() {
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            };
            let decision = active.compiled.evaluate_userspace(
                &FlowQuery {
                    sip: dummy_src,
                    dip: dst.ip(),
                    sport: 53000,
                    dport: dst.port(),
                    is_udp: !is_tcp,
                    dscp: 0,
                    mac: None,
                    pname: "",
                    domain: None,
                },
                &mut sc,
            );
            let grp = ob_m.groups_by_id.get(&decision.outbound_id)?;
            let dialer = match grp.select_dialer(ProbeDim {
                is_udp: !is_tcp,
                is_ipv6: dst.is_ipv6(),
            }) {
                Ok(d) => d,
                Err(e) => return Some(Err(DnsError::Transport(format!("DNS proxy select: {e}")))),
            };
            let target = DialTarget {
                host: TargetHost::Ip(dst.ip()),
                port: dst.port(),
            };
            if is_tcp {
                let mut stream = match dialer.dial_tcp(&target).await {
                    Ok(s) => s,
                    Err(e) => return Some(Err(DnsError::Transport(format!("DNS proxy TCP dial: {e}")))),
                };
                let qlen = match u16::try_from(query.len()) {
                    Ok(l) => l,
                    Err(_) => return Some(Err(DnsError::Wire("DNS query too large".to_owned()))),
                };
                if let Err(e) = stream.write_all(&qlen.to_be_bytes()).await {
                    return Some(Err(DnsError::Transport(format!("DNS proxy TCP wlen: {e}"))));
                }
                if let Err(e) = stream.write_all(&query).await {
                    return Some(Err(DnsError::Transport(format!("DNS proxy TCP wbody: {e}"))));
                }
                if let Err(e) = stream.flush().await {
                    return Some(Err(DnsError::Transport(format!("DNS proxy TCP flush: {e}"))));
                }
                let mut rlen_buf = [0u8; 2];
                if let Err(e) = stream.read_exact(&mut rlen_buf).await {
                    return Some(Err(DnsError::Transport(format!("DNS proxy TCP rlen: {e}"))));
                }
                let rlen = u16::from_be_bytes(rlen_buf) as usize;
                let mut resp = vec![0u8; rlen];
                if let Err(e) = stream.read_exact(&mut resp).await {
                    return Some(Err(DnsError::Transport(format!("DNS proxy TCP rbody: {e}"))));
                }
                Some(Ok(resp))
            } else {
                let sess = match dialer.open_udp_session().await {
                    Ok(s) => s,
                    Err(e) => return Some(Err(DnsError::Transport(format!("DNS proxy UDP open: {e}")))),
                };
                if let Err(e) = sess.send_to(&query, &target).await {
                    return Some(Err(DnsError::Transport(format!("DNS proxy UDP send: {e}"))));
                }
                match tokio::time::timeout(Duration::from_secs(4), sess.recv_from()).await {
                    Ok(Ok((payload, _))) => Some(Ok(payload.to_vec())),
                    Ok(Err(e)) => Some(Err(DnsError::Transport(format!("DNS proxy UDP recv: {e}")))),
                    Err(_) => Some(Err(DnsError::Transport("DNS proxy UDP timeout".to_owned()))),
                }
            }
        })
    });

    let mut geo = build_geodata_loader(config_path, geodata_dirs);
    let dns_router = DnsRouter::compile_with_transport_hook(
        &cfg.dns,
        &mut geo,
        Some(dns_hook),
        Some(dns_tx_hook),
    )
    .map_err(|e| format!("failed to compile DNS router: {e}"))?;

    Ok(ActiveRuntimeGeneration {
        config: cfg,
        raw_config_text,
        dns_router,
        outbound_mgr,
    })
}

async fn perform_atomic_hot_reload(
    opts: &RunDaemonOptions,
    state: &Arc<DaemonSharedState>,
    sniff_failures: &Arc<SniffFailureCache>,
) -> Result<u32, String> {
    let (new_cfg, new_compiled) =
        validate_config_on_disk(&opts.config_path, &opts.geodata_dirs, opts.check_permissions)?;
    let raw_text = std::fs::read_to_string(&opts.config_path).unwrap_or_default();
    let Some(ref bpf_mutex) = state.bpf else {
        return Err("no BPF instance available".to_owned());
    };

    let new_gen = build_runtime_generation(
        Arc::new(new_cfg),
        raw_text,
        opts,
        Arc::clone(&state.epoch_mgr),
        Arc::clone(bpf_mutex),
        state.arena.clone(),
    )
    .await?;

    let new_slot = {
        let mut bpf_guard = bpf_mutex
            .lock()
            .map_err(|_| "BPF mutex poisoned".to_owned())?;
        state
            .epoch_mgr
            .stage_and_commit(&mut bpf_guard, Arc::new(new_compiled))
            .map_err(|e| e.to_string())?
    };

    if let Some(ref arena) = state.arena {
        arena.clear_domain_slot(new_slot as u8);
        arena.set_active_epoch_slot(new_slot);
        arena.set_suspended(false);
    }
    state.generation.store(Arc::new(new_gen));
    state.suspended.store(false, Ordering::Release);
    sniff_failures.clear_quic_dcids();
    Ok(new_slot)
}

fn set_dataplane_suspended(state: &Arc<DaemonSharedState>, suspend: bool) {
    if let Some(ref arena) = state.arena {
        arena.set_suspended(suspend);
    }
    let Some(ref bpf_mutex) = state.bpf else {
        return;
    };
    let Some(active) = state.epoch_mgr.load_active() else {
        return;
    };
    let desired_count: u32 = if suspend {
        0
    } else {
        active.compiled.compact_rules.len() as u32
    };
    if let Ok(mut guard) = bpf_mutex.lock()
        && let Some(map) = guard.map_mut("ROUTING_META")
        && let Ok(mut arr) = Array::<_, u32>::try_from(map)
    {
        let _ = arr.set(active.slot, &desired_count, 0);
        state.suspended.store(suspend, Ordering::Release);
    }
}

fn resolve_interfaces(configured: &[String], is_wan: bool) -> Result<Vec<InterfaceInfo>, String> {
    let mut names = Vec::new();
    for item in configured {
        if item == "auto" && is_wan {
            for detected in detect_default_wan_interfaces() {
                if !names.contains(&detected) {
                    names.push(detected);
                }
            }
        } else if !item.is_empty() && !names.contains(item) {
            names.push(item.clone());
        }
    }

    let mut infos = Vec::with_capacity(names.len());
    for name in names {
        let info = inspect_interface(&name)
            .map_err(|e| format!("failed to inspect interface `{name}`: {e}"))?;
        infos.push(info);
    }
    Ok(infos)
}

fn spawn_tproxy_tcp_accept_loop(
    listener: TcpListener,
    state: Arc<DaemonSharedState>,
    sniff_failures: Arc<SniffFailureCache>,
    so_mark: u32,
) {
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, raw_peer)) => {
                    let _ = stream.set_nodelay(true);
                    enable_tcp_keepalive(&stream);
                    let st = Arc::clone(&state);
                    let sf = Arc::clone(&sniff_failures);
                    tokio::spawn(async move {
                        let _ = handle_tproxy_tcp_conn(stream, raw_peer, st, sf, so_mark).await;
                    });
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    });
}

async fn handle_tproxy_tcp_conn(
    mut client: TcpStream,
    raw_peer: SocketAddr,
    state: Arc<DaemonSharedState>,
    sniff_failures: Arc<SniffFailureCache>,
    so_mark: u32,
) -> Result<(), String> {
    let client_src = normalize_socket_addr(raw_peer);
    let orig_dst = normalize_socket_addr(client.local_addr().map_err(|e| e.to_string())?);
    let key = make_tuples_key(client_src, orig_dst, 6);

    let handoff = state
        .bpf
        .as_ref()
        .and_then(|m| m.lock().ok().and_then(|mut g| lookup_and_consume_handoff(&mut g, &key)));

    let mut outbound_id = handoff
        .as_ref()
        .map_or(OUTBOUND_DIRECT, |h| h.meta.outbound);
    let mut mark = handoff.as_ref().map_or(0, |h| h.meta.mark);
    let must = handoff.as_ref().is_some_and(|h| h.meta.must != 0);
    let pname = handoff
        .as_ref()
        .map(|h| h.pname.clone())
        .unwrap_or_default();
    let mac_opt = handoff
        .as_ref()
        .filter(|h| h.mac != [0; 6])
        .map(|h| h.mac);
    let dscp = handoff.as_ref().map_or(0, |h| h.meta.dscp);

    let cur_gen = state.generation.load_full();

    // 1. Intercepted TCP Port-53 DNS query -> handle via `DnsRouter` directly!
    if orig_dst.port() == 53 && outbound_id == OUTBOUND_CONTROL_PLANE_ROUTING && !must {
        let mut lb = [0u8; 2];
        while client.read_exact(&mut lb).await.is_ok() {
            let qlen = u16::from_be_bytes(lb) as usize;
            let mut q = vec![0u8; qlen];
            if client.read_exact(&mut q).await.is_err() {
                break;
            }
            if let Ok(reply) = cur_gen.dns_router.handle_query_wire(&q, Some(orig_dst)).await
                && let Ok(rlen) = u16::try_from(reply.len())
            {
                if client.write_all(&rlen.to_be_bytes()).await.is_err() {
                    break;
                }
                if client.write_all(&reply).await.is_err() {
                    break;
                }
            }
        }
        return Ok(());
    }

    // 2. Protocol sniffing (`BumpArena` TLS/HTTP) when `sniffing_timeout > 0` and not excluded/backed-off.
    let mut prefix_buf = Vec::new();
    let mut sniffed_domain: Option<String> = None;
    let sniff_timeout = cur_gen.config.global.sniffing_timeout;
    let now = Instant::now();

    if !sniff_timeout.is_zero() && !must && !sniff_failures.should_skip_tcp(orig_dst, now) {
        let mut arena = BumpArena::new();
        prefix_buf.reserve(2048);
        let deadline = tokio::time::Instant::now() + sniff_timeout;
        let mut tmp = [0u8; 2048];

        while prefix_buf.len() < 16_384 {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                sniff_failures.record_tcp_result(orig_dst, false, Instant::now());
                break;
            }
            match tokio::time::timeout(rem, client.read(&mut tmp)).await {
                Ok(Ok(0)) => return Ok(()),
                Ok(Ok(n)) => {
                    prefix_buf.extend_from_slice(&tmp[..n]);
                    match sniff_tcp_stream(&prefix_buf, &mut arena) {
                        SniffOutcome::Domain(dom) => {
                            sniff_failures.record_tcp_result(orig_dst, true, Instant::now());
                            sniffed_domain = Some(dom);
                            break;
                        }
                        SniffOutcome::NeedMore => continue,
                        SniffOutcome::NotApplicable => {
                            sniff_failures.record_tcp_result(orig_dst, false, Instant::now());
                            break;
                        }
                    }
                }
                _ => {
                    sniff_failures.record_tcp_result(orig_dst, false, Instant::now());
                    break;
                }
            }
        }
    }

    // 3. Re-route in userspace when punted (`OUTBOUND_CONTROL_PLANE_ROUTING`) or when domain sniffing succeeded!
    if (outbound_id == OUTBOUND_CONTROL_PLANE_ROUTING || sniffed_domain.is_some())
        && !must
        && let Some(active_epoch) = state.epoch_mgr.load_active()
    {
        let mut sc = active_epoch.compiled.domain_matcher.alloc_scratch();
        let decision = active_epoch.compiled.evaluate_userspace(
            &FlowQuery {
                sip: client_src.ip(),
                dip: orig_dst.ip(),
                sport: client_src.port(),
                dport: orig_dst.port(),
                is_udp: false,
                dscp,
                mac: mac_opt,
                pname: &pname,
                domain: sniffed_domain.as_deref().map(str::as_bytes),
            },
            &mut sc,
        );
        outbound_id = decision.outbound_id;
        mark = decision.mark;
    }

    if outbound_id == OUTBOUND_BLOCK {
        return Ok(());
    }

    let resolved_host = resolve_dial_host(
        cur_gen.config.global.dial_mode,
        orig_dst,
        sniffed_domain.as_deref(),
        false,
    );

    // 4. `Direct` outbound -> Tier-1 `SOCKHASH` kernel offload + Tier-2 `splice(2)` / Tier-3 `64 KiB` fallback.
    if outbound_id == OUTBOUND_DIRECT || outbound_id == OUTBOUND_CONTROL_PLANE_ROUTING {
        let target_sa = match resolved_host {
            ResolvedDialHost::Ip(ip) => SocketAddr::new(ip, orig_dst.port()),
            ResolvedDialHost::Domain(ref d) => tokio::net::lookup_host((d.as_str(), orig_dst.port()))
                .await
                .ok()
                .and_then(|mut it| it.next())
                .unwrap_or(orig_dst),
        };
        let eff_mark = if mark != 0 { mark } else { so_mark };
        let mut outbound = dial_direct_tcp(
            target_sa,
            DirectDialOptions {
                so_mark: eff_mark,
                mptcp: cur_gen.config.global.mptcp,
                bind_local: None,
            },
        )
        .await
        .map_err(|e| e.to_string())?;

        if !prefix_buf.is_empty() {
            outbound
                .write_all(&prefix_buf)
                .await
                .map_err(|e| e.to_string())?;
        }

        // Avoid registering `FAST_SOCK` SOCKHASH offload until `tcp_offload_redirect`
        // properly propagates `redirect_skb` return value and FIN/EOF wakeups (prevents CLOSE_WAIT FD leak).
        let _sockhash_guard: Option<SockHashSessionGuard> = None;

        if _sockhash_guard.is_none() && prefix_buf.is_empty() {
            let _ = relay_tcp_splice_zerocopy(&client, &outbound).await;
        } else {
            let _ = relay_bidirectional_64k(&mut client, &mut outbound).await;
        }
        return Ok(());
    }

    // 5. User `DialerGroup` (`AnyTLS` / `Hysteria2` / `ProxyChain`) with Sub-RTT Exploration Fallback.
    let dial_target = match resolved_host {
        ResolvedDialHost::Ip(ip) => DialTarget {
            host: TargetHost::Ip(ip),
            port: orig_dst.port(),
        },
        ResolvedDialHost::Domain(d) => DialTarget::from_domain(d, orig_dst.port()),
    };
    let dim = ProbeDim {
        is_udp: false,
        is_ipv6: orig_dst.is_ipv6(),
    };

    let (mut proxy_stream, chosen_member_idx) =
        match cur_gen.outbound_mgr.groups_by_id.get(&outbound_id) {
            Some(grp) => {
                let (idx, stream) = grp
                    .dial_tcp_resilient(dim, &dial_target)
                    .await
                    .map_err(|e| e.to_string())?;
                (stream, Some((grp.id, idx)))
            }
            None => (
                Arc::new(DirectDialer::default())
                    .dial_tcp(&dial_target)
                    .await
                    .map_err(|e| e.to_string())?,
                None,
            ),
        };
    if let Some(ref arena) = state.arena
        && let Some((gid, midx)) = chosen_member_idx
        && let Ok(cookie) = {
            use std::os::fd::AsFd as _;
            get_socket_cookie(client.as_fd())
        }
    {
        let telem_slot = u16::from(gid) * 16 + ((midx & 15) as u16);
        let entry = dae_abi::ArenaCookieEntry {
            cookie,
            orig_dip: dae_control::ip_to_abi(orig_dst.ip()),
            orig_dport_be: orig_dst.port().to_be(),
            family: if orig_dst.is_ipv4() { 2 } else { 10 },
            l4proto: 6,
            pid: 0,
            pname: [0u8; 16],
            meta: dae_abi::RoutingMeta::published(gid, mark, u8::from(must), dscp),
            telemetry_slot_id: telem_slot,
            flags: dae_abi::COOKIE_FLAG_SHORTCIRCUIT,
            pad: [0; 4],
        };
        let _ = arena.upsert_cookie(&entry, monotonic_now_ns() / 1_000_000);
    }
    if !prefix_buf.is_empty() {
        proxy_stream
            .write_all(&prefix_buf)
            .await
            .map_err(|e| e.to_string())?;
    }
    let _ = relay_bidirectional_64k(&mut client, &mut proxy_stream).await;
    Ok(())
}

struct ActiveNatUdpEntry {
    session: Arc<dyn UdpRelaySession>,
    last_active: Instant,
}

fn spawn_tproxy_udp_loop(
    udp_fd: Arc<UdpSocket>,
    netns: Arc<DaeNetns>,
    state: Arc<DaemonSharedState>,
    sniff_failures: Arc<SniffFailureCache>,
) {
    tokio::spawn(async move {
        let nat_table: Arc<RwLock<FxHashMap<(SocketAddr, u8), ActiveNatUdpEntry>>> =
            Arc::new(RwLock::new(FxHashMap::default()));
        let mut rx_buf = vec![0u8; 65_536];
        let mut quic_sniffer = QuicInitialSniffer::new();

        loop {
            let Ok(meta) = recv_transparent_udp(&udp_fd, &mut rx_buf).await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            let pkt = rx_buf[..meta.len].to_vec();
            let client_src = meta.client_src;
            let orig_dst = meta.orig_dst;
            let key = make_tuples_key(client_src, orig_dst, 17);

            let handoff = state.bpf.as_ref().and_then(|m| {
                m.lock()
                    .ok()
                    .and_then(|mut g| lookup_and_consume_handoff(&mut g, &key))
            });
            let mut outbound_id = handoff
                .as_ref()
                .map_or(OUTBOUND_DIRECT, |h| h.meta.outbound);
            let must = handoff.as_ref().is_some_and(|h| h.meta.must != 0);
            let pname = handoff
                .as_ref()
                .map(|h| h.pname.clone())
                .unwrap_or_default();
            let mac_opt = handoff
                .as_ref()
                .filter(|h| h.mac != [0; 6])
                .map(|h| h.mac);
            let dscp = handoff.as_ref().map_or(0, |h| h.meta.dscp);

            let cur_gen = state.generation.load_full();

            // 1. Intercepted UDP Port-53 DNS query -> handle via `DnsRouter` and spoof reply from `orig_dst`!
            if orig_dst.port() == 53 && outbound_id == OUTBOUND_CONTROL_PLANE_ROUTING && !must {
                let ns = Arc::clone(&netns);
                let dns_r = Arc::clone(&cur_gen.dns_router);
                tokio::spawn(async move {
                    match dns_r.handle_query_wire(&pkt, Some(orig_dst)).await {
                        Ok(reply) => match ns.bind_spoofed_udp_reply_socket(orig_dst) {
                            Ok(std_rep) => match tokio::net::UdpSocket::from_std(std_rep) {
                                Ok(tok_rep) => {
                                    if let Err(e) = tok_rep.send_to(&reply, client_src).await {
                                        eprintln!("dae-rs: dns reply send_to({client_src}) from {orig_dst}: {e}");
                                    }
                                }
                                Err(e) => eprintln!("dae-rs: dns reply from_std: {e}"),
                            },
                            Err(e) => eprintln!("dae-rs: dns reply bind({orig_dst}): {e}"),
                        },
                        Err(e) => eprintln!("dae-rs: dns handle_query_wire({orig_dst}): {e}"),
                    }
                });
                continue;
            }

            // 2. QUIC Initial SNI sniffing (`BumpArena`, zero wire mutation!).
            let mut sniffed_domain: Option<String> = None;
            if !must && is_likely_quic_initial(&pkt) {
                let dcid_len = pkt.get(5).copied().unwrap_or(0) as usize;
                let dcid = pkt.get(6..6 + dcid_len).unwrap_or(&[]);
                let now = Instant::now();
                if !sniff_failures.should_skip_quic_dcid(dcid, now) {
                    quic_sniffer.reset();
                    match quic_sniffer.feed_datagram(&pkt) {
                        SniffOutcome::Domain(dom) => sniffed_domain = Some(dom),
                        SniffOutcome::NotApplicable => {
                            sniff_failures.record_quic_dcid_failure(dcid, true, now);
                        }
                        SniffOutcome::NeedMore => {
                            sniff_failures.record_quic_dcid_failure(dcid, false, now);
                        }
                    }
                }
            }

            if (outbound_id == OUTBOUND_CONTROL_PLANE_ROUTING || sniffed_domain.is_some())
                && !must
                && let Some(active_epoch) = state.epoch_mgr.load_active()
            {
                let mut sc = active_epoch.compiled.domain_matcher.alloc_scratch();
                let decision = active_epoch.compiled.evaluate_userspace(
                    &FlowQuery {
                        sip: client_src.ip(),
                        dip: orig_dst.ip(),
                        sport: client_src.port(),
                        dport: orig_dst.port(),
                        is_udp: true,
                        dscp,
                        mac: mac_opt,
                        pname: &pname,
                        domain: sniffed_domain.as_deref().map(str::as_bytes),
                    },
                    &mut sc,
                );
                outbound_id = decision.outbound_id;
            }

            if outbound_id == OUTBOUND_BLOCK {
                continue;
            }

            let resolved_host = resolve_dial_host(
                cur_gen.config.global.dial_mode,
                orig_dst,
                sniffed_domain.as_deref(),
                false,
            );
            let target = match resolved_host {
                ResolvedDialHost::Ip(ip) => DialTarget {
                    host: TargetHost::Ip(ip),
                    port: orig_dst.port(),
                },
                ResolvedDialHost::Domain(d) => DialTarget::from_domain(d, orig_dst.port()),
            };

            // 3. Reuse or open Full-Cone `UdpRelaySession` for `(client_src, outbound_id)`.
            let existing = {
                let mut w = nat_table.write().await;
                if let Some(e) = w.get_mut(&(client_src, outbound_id)) {
                    e.last_active = Instant::now();
                    Some(Arc::clone(&e.session))
                } else {
                    None
                }
            };

            let nat_clone = Arc::clone(&nat_table);
            let ns_clone = Arc::clone(&netns);
            tokio::spawn(async move {
                let session = match existing {
                    Some(s) => s,
                    None => {
                        let sess = if outbound_id == OUTBOUND_DIRECT
                            || outbound_id == OUTBOUND_CONTROL_PLANE_ROUTING
                        {
                            let Ok(s) = Arc::new(DirectDialer::default()).open_udp_session().await
                            else {
                                return;
                            };
                            s
                        } else if let Some(grp) =
                            cur_gen.outbound_mgr.groups_by_id.get(&outbound_id)
                        {
                            let dim = ProbeDim {
                                is_udp: true,
                                is_ipv6: orig_dst.is_ipv6(),
                            };
                            let Ok((_, s)) = grp.open_udp_resilient(dim).await else {
                                return;
                            };
                            s
                        } else {
                            let Ok(s) = Arc::new(DirectDialer::default()).open_udp_session().await
                            else {
                                return;
                            };
                            s
                        };
                        {
                            let mut w = nat_clone.write().await;
                            if w.len() > 8192 {
                                let now = Instant::now();
                                w.retain(|_, v| {
                                    now.saturating_duration_since(v.last_active)
                                        < Duration::from_secs(120)
                                });
                            }
                            w.insert(
                                (client_src, outbound_id),
                                ActiveNatUdpEntry {
                                    session: Arc::clone(&sess),
                                    last_active: Instant::now(),
                                },
                            );
                        }
                        // Spawn return-path pump sending replies back to `client_src` from spoofed source inside `daens`.
                        let sess_rx = Arc::clone(&sess);
                        let nat_cleanup = Arc::clone(&nat_clone);
                        tokio::spawn(async move {
                            while let Ok(Ok((payload, remote_src))) = tokio::time::timeout(
                                Duration::from_secs(180),
                                sess_rx.recv_from(),
                            )
                            .await
                            {
                                let spoof_from = match remote_src.host {
                                    TargetHost::Ip(ip) => SocketAddr::new(ip, remote_src.port),
                                    TargetHost::Domain(ref d) => d
                                        .parse::<IpAddr>()
                                        .map_or(orig_dst, |ip| SocketAddr::new(ip, remote_src.port)),
                                };
                                if let Ok(std_s) = ns_clone.bind_spoofed_udp_reply_socket(spoof_from)
                                    && let Ok(tok_s) = tokio::net::UdpSocket::from_std(std_s)
                                {
                                    let _ = tok_s.send_to(&payload, client_src).await;
                                }
                            }
                            nat_cleanup.write().await.remove(&(client_src, outbound_id));
                        });
                        sess
                    }
                };
                let _ = session.send_to(&pkt, &target).await;
            });
        }
    });
}

fn spawn_bpf_janitor(bpf: Arc<Mutex<Ebpf>>) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        loop {
            ticker.tick().await;
            let now_ns = monotonic_now_ns();
            if now_ns > 0
                && let Ok(mut guard) = bpf.lock()
            {
                let _ = prune_stale_bpf_maps(
                    &mut guard,
                    now_ns,
                    300_000_000_000,   // 300s UDP idle TTL
                    7_200_000_000_000, // 2h TCP idle TTL
                );
            }
        }
    });
}

fn spawn_passive_telemetry_harvester(arena: Arc<DaeArena>, state: Arc<DaemonSharedState>) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(500));
        loop {
            ticker.tick().await;
            let cur = state.generation.load_full();
            let tcp4 = ProbeDim {
                is_udp: false,
                is_ipv6: false,
            };
            for (&gid, grp) in &cur.outbound_mgr.groups_by_id {
                let slots = grp.members.len().min(16);
                for midx in 0..slots {
                    let slot_id = u16::from(gid) * 16 + (midx as u16);
                    if let Some(delta) = arena.drain_telemetry_delta(slot_id) {
                        let rtt_ms = delta.avg_rtt_us.map(|us| (us as f64) * 0.001);
                        grp.record_passive_feedback(
                            midx,
                            tcp4,
                            rtt_ms,
                            delta.retrans_delta,
                            delta.conn_ok_delta,
                            delta.conn_err_delta,
                        );
                    }
                }
            }
        }
    });
}

fn spawn_ringbuf_consumer(
    mut ring: RingBuf<aya::maps::MapData>,
    state: Arc<DaemonSharedState>,
) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(200));
        loop {
            ticker.tick().await;
            let events = drain_ringbuf_events(&mut ring);
            if !events.is_empty()
                && let Ok(mut q) = state.recent_events.lock()
            {
                for ev in events {
                    if q.len() >= 256 {
                        q.pop_front();
                    }
                    q.push_back(ev);
                }
            }
        }
    });
}

/// Pure-Rust systemd `sd_notify` (`$NOTIFY_SOCKET`, supporting both filesystem paths and `@` abstract sockets).
async fn sd_notify(state_msg: &str) {
    let Ok(raw_sock) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    if raw_sock.is_empty() || raw_sock.starts_with('@') {
        return;
    }
    if let Ok(sock) = UnixDatagram::unbound() {
        let _ = sock.send_to(state_msg.as_bytes(), raw_sock).await;
    }
}
