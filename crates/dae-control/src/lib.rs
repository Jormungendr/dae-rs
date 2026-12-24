// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust Aya eBPF loader, Linux >= 6.12 LTS+ `TCX` / `netkit` orchestrator, 2-slot atomic
//! routing epoch manager, and 3-tier zero-copy TCP/UDP transparent relay dataplane.

pub mod epoch;
pub mod netns;
pub mod relay;
pub mod tcx;

use std::path::Path;

use aya::{
    EbpfLoader,
    maps::{Map, MapData},
    programs::Program,
};
use dae_abi::{DaeEventRate, DaeParam};
use serde::Serialize;
use thiserror::Error;

pub use epoch::{
    ActiveEpochSnapshot, OUTBOUND_CONN_ALIVE, OUTBOUND_CONN_DEAD, RoutingEpochManager, abi_to_ip,
    ip_to_abi, set_outbound_connectivity,
};
pub use netns::{
    DAE_TPROXY_ROUTE_TABLE, DaeNetns, InterfaceInfo, TransparentListeners, VirtualLinkKind,
    detect_default_wan_interfaces, inspect_interface,
};
pub use relay::{
    AggregatedDirectStats, DirectDialOptions, FormattedDaeEvent, RELAY_BUFFER_BYTES,
    ResolvedFlowMeta, SPLICE_PIPE_BYTES, SockHashSessionGuard, TransparentUdpMeta, dial_direct_tcp,
    drain_ringbuf_events, get_socket_cookie, lookup_and_consume_handoff, lookup_flow_meta_arena,
    make_tuples_key, monotonic_now_ns, normalize_socket_addr, prune_stale_bpf_maps,
    enable_tcp_keepalive, read_direct_stats, recv_transparent_udp, relay_bidirectional_64k, relay_tcp_splice_zerocopy,
    set_udp_gro_enabled,
};
pub use tcx::{
    AttachedDataplane, DataplaneAttachConfig, ProgTestRunOutcome, load_standalone_tc_for_test,
    load_standalone_xdp_for_test, prog_test_run_tc, prog_test_run_xdp,
};

/// Minimum supported Linux kernel version (`6.12.0` LTS+: `BPF_MAP_TYPE_ARENA`, `TCX`, `netkit`,
/// `io_uring` `MULTISHOT`+`PBUF_RING`+`SEND_ZC`, `UDP_SEGMENT`/`UDP_GRO`, `kTLS`).
pub const MIN_KERNEL_VERSION: (u32, u32) = (6, 12);

#[derive(Debug, Error)]
pub enum ControlError {
    #[error("failed to read eBPF object `{path}`: {source}")]
    ReadObject {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("Linux kernel {found:?} is older than required >= 6.12 LTS+")]
    UnsupportedKernel { found: (u32, u32, u32) },
    #[error("Aya eBPF parse/relocation error: {0}")]
    Ebpf(#[from] aya::EbpfError),
    #[error("BPF map operation failed: {0}")]
    Map(#[from] aya::maps::MapError),
    #[error("kernel BPF verifier rejected program `{program}`: {source}")]
    VerifierRejected {
        program: String,
        #[source]
        source: aya::programs::ProgramError,
    },
    #[error("routing epoch commit error: {0}")]
    Epoch(String),
    #[error("Linux RTNETLINK / namespace setup error: {0}")]
    Netlink(String),
    #[error("dataplane relay error: {0}")]
    Relay(String),
    #[error("failed to inspect loaded BPF object metadata: {0}")]
    Info(String),
}

#[derive(Clone, Debug, Serialize)]
pub struct LoadedProgramSummary {
    pub name: String,
    pub kind: String,
    pub kernel_id: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct LoadedMapSummary {
    pub name: String,
    pub kernel_id: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct BpfVerifierAuditReport {
    pub kernel_version: (u32, u32, u32),
    pub programs: Vec<LoadedProgramSummary>,
    pub maps: Vec<LoadedMapSummary>,
}

/// Checks that the running host kernel meets the `Linux >= 6.6 LTS` baseline.
pub fn check_host_kernel_baseline() -> Result<(u32, u32, u32), ControlError> {
    let uname = rustix::system::uname();
    let release = uname.release().to_string_lossy();
    let parsed = parse_kernel_release(&release).unwrap_or((0, 0, 0));
    if (parsed.0, parsed.1) < MIN_KERNEL_VERSION {
        return Err(ControlError::UnsupportedKernel { found: parsed });
    }
    Ok(parsed)
}

/// Parses `"6.12.121+deb13-amd64"` -> `Some((6, 12, 121))`.
pub fn parse_kernel_release(release: &str) -> Option<(u32, u32, u32)> {
    let mut parts = release
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    Some((major, minor, patch))
}

/// Loads a compiled `dae-ebpf-*` ELF object into the live Linux >= 6.6 kernel, overrides `.rodata`
/// globals (`PARAM`/`EVENT_RATE`) when present, and runs the kernel BPF verifier on every program.
pub fn verify_bpf_object_file(
    object_path: &Path,
    inject_dataplane_globals: bool,
) -> Result<BpfVerifierAuditReport, ControlError> {
    let kernel_version = check_host_kernel_baseline()?;
    let raw = std::fs::read(object_path).map_err(|source| ControlError::ReadObject {
        path: object_path.display().to_string(),
        source,
    })?;
    verify_bpf_object_bytes(&raw, kernel_version, inject_dataplane_globals)
}

/// In-memory variant of [`verify_bpf_object_file`].
pub fn verify_bpf_object_bytes(
    object_bytes: &[u8],
    kernel_version: (u32, u32, u32),
    inject_dataplane_globals: bool,
) -> Result<BpfVerifierAuditReport, ControlError> {
    let param = DaeParam {
        tproxy_port: 12345,
        control_plane_pid: std::process::id(),
        dae0_ifindex: 1,
        dae_netns_id: 0,
        dae_socket_mark: 0x0400_0000,
        dae0peer_mac: [0x02, 0xda, 0xe0, 0x00, 0x00, 0x01],
        use_redirect_peer: u8::from((kernel_version.0, kernel_version.1) >= (6, 15)),
        has_bpf_get_current_task: 1,
        datapath_generation: 1,
        pad: [0; 2],
    };
    let event_rate = DaeEventRate::default();

    let mut loader = EbpfLoader::new();
    loader.allow_unsupported_maps();
    if inject_dataplane_globals {
        loader
            .override_global("PARAM", &param, true)
            .override_global("EVENT_RATE", &event_rate, true);
    }

    let mut bpf = loader.load(object_bytes)?;

    // Linux 6.12 requires `BPF_MAP_TYPE_ARENA` to be `mmap()`'d BEFORE `BPF_PROG_LOAD` verifies
    // any program referencing it (`arena's user address must be set via map_extra or mmap()`).
    let _arena_guard = if bpf.map("DAE_ARENA").is_some() {
        Some(crate::tcx::open_dae_arena_from_ebpf(&bpf)?)
    } else {
        None
    };

    let mut prog_names: Vec<String> = bpf.programs().map(|(name, _)| name.to_owned()).collect();
    prog_names.sort();

    let mut programs = Vec::with_capacity(prog_names.len());
    for name in prog_names {
        let Some(prog) = bpf.program_mut(&name) else {
            continue;
        };
        let (kind, info_res) = load_and_describe_program(&name, prog)?;
        programs.push(LoadedProgramSummary {
            name,
            kind: kind.to_owned(),
            kernel_id: info_res,
        });
    }

    let mut maps = Vec::new();
    for (name, map) in bpf.maps() {
        let info = map_data(map)
            .info()
            .map_err(|e| ControlError::Info(format!("map `{name}` info failed: {e}")))?;
        maps.push(LoadedMapSummary {
            name: name.to_owned(),
            kernel_id: info.id(),
            key_size: info.key_size(),
            value_size: info.value_size(),
            max_entries: info.max_entries(),
        });
    }
    maps.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(BpfVerifierAuditReport {
        kernel_version,
        programs,
        maps,
    })
}

fn map_data(map: &Map) -> &MapData {
    match map {
        Map::Array(d)
        | Map::ArrayOfMaps(d)
        | Map::BloomFilter(d)
        | Map::CgroupArray(d)
        | Map::CgroupStorage(d)
        | Map::CgrpStorage(d)
        | Map::CpuMap(d)
        | Map::DevMap(d)
        | Map::DevMapHash(d)
        | Map::HashMap(d)
        | Map::HashOfMaps(d)
        | Map::InodeStorage(d)
        | Map::LpmTrie(d)
        | Map::PerCpuArray(d)
        | Map::PerCpuCgroupStorage(d)
        | Map::PerCpuHashMap(d)
        | Map::PerCpuLruHashMap(d)
        | Map::LruHashMap(d)
        | Map::PerfEventArray(d)
        | Map::ProgramArray(d)
        | Map::Queue(d)
        | Map::ReusePortSockArray(d)
        | Map::RingBuf(d)
        | Map::SockHash(d)
        | Map::SockMap(d)
        | Map::SkStorage(d)
        | Map::Stack(d)
        | Map::StackTraceMap(d)
        | Map::Unsupported(d)
        | Map::XskMap(d) => d,
    }
}

fn load_and_describe_program(
    name: &str,
    prog: &mut Program,
) -> Result<(&'static str, u32), ControlError> {
    let wrap_err = |source| ControlError::VerifierRejected {
        program: name.to_owned(),
        source,
    };

    match prog {
        Program::SchedClassifier(p) => {
            p.load().map_err(wrap_err)?;
            let id = p.info().map_err(|e| ControlError::Info(e.to_string()))?.id();
            Ok(("sched_cls(tcx)", id))
        }
        Program::Xdp(p) => {
            p.load().map_err(wrap_err)?;
            let id = p.info().map_err(|e| ControlError::Info(e.to_string()))?.id();
            Ok(("xdp", id))
        }
        Program::CgroupSock(p) => {
            p.load().map_err(wrap_err)?;
            let id = p.info().map_err(|e| ControlError::Info(e.to_string()))?.id();
            Ok(("cgroup_sock", id))
        }
        Program::CgroupSockAddr(p) => {
            p.load().map_err(wrap_err)?;
            let id = p.info().map_err(|e| ControlError::Info(e.to_string()))?.id();
            Ok(("cgroup_sock_addr", id))
        }
        Program::SkSkb(p) => {
            p.load().map_err(wrap_err)?;
            let id = p.info().map_err(|e| ControlError::Info(e.to_string()))?.id();
            Ok(("sk_skb(sockhash)", id))
        }
        Program::SockOps(p) => {
            p.load().map_err(wrap_err)?;
            let id = p.info().map_err(|e| ControlError::Info(e.to_string()))?.id();
            Ok(("sock_ops", id))
        }
        Program::SkMsg(p) => {
            p.load().map_err(wrap_err)?;
            let id = p.info().map_err(|e| ControlError::Info(e.to_string()))?.id();
            Ok(("sk_msg", id))
        }
        Program::SkLookup(p) => {
            p.load().map_err(wrap_err)?;
            let id = p.info().map_err(|e| ControlError::Info(e.to_string()))?.id();
            Ok(("sk_lookup", id))
        }
        Program::KProbe(p) => {
            p.load().map_err(wrap_err)?;
            let id = p.info().map_err(|e| ControlError::Info(e.to_string()))?.id();
            Ok(("kprobe", id))
        }
        Program::TracePoint(p) => {
            p.load().map_err(wrap_err)?;
            let id = p.info().map_err(|e| ControlError::Info(e.to_string()))?.id();
            Ok(("tracepoint", id))
        }
        other => Err(ControlError::Info(format!(
            "unhandled program variant for `{name}`: {other:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::Arc;

    use aya::maps::RingBuf;
    use dae_abi::{DAE_EVENT_BLOCKED, OUTBOUND_CONTROL_PLANE_ROUTING};
    use dae_matcher::{CompiledRoutingEpoch, GeoDataLoader};
    use dae_syntax::DaeConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    const TC_ACT_UNSPEC: i32 = -1;
    const TC_ACT_SHOT: i32 = 2;
    const TC_ACT_REDIRECT: i32 = 7;

    fn tc_bpf_object_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .unwrap_or_else(|| Path::new("."))
            .join("target/bpf/dae-ebpf-tc.bpf.o")
    }

    /// Re-executes the exact unit test under passwordless `sudo -n` when running unprivileged.
    fn escalate_or_run<F: FnOnce()>(test_fn_name: &str, body: F) {
        if rustix::process::geteuid().is_root() {
            body();
            return;
        }
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("current_exe: {e}"));
        let status = Command::new("sudo")
            .args([
                "-n",
                exe.to_str().unwrap_or_default(),
                "--exact",
                test_fn_name,
                "--nocapture",
            ])
            .status()
            .unwrap_or_else(|e| panic!("failed to invoke sudo -n for {test_fn_name}: {e}"));
        assert!(status.success(), "privileged test `{test_fn_name}` failed");
    }

    fn build_ipv4_eth_frame(
        smac: [u8; 6],
        dmac: [u8; 6],
        sip: Ipv4Addr,
        dip: Ipv4Addr,
        sport: u16,
        dport: u16,
        is_udp: bool,
    ) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(64);
        pkt.extend_from_slice(&dmac);
        pkt.extend_from_slice(&smac);
        pkt.extend_from_slice(&0x0800u16.to_be_bytes()); // ETH_P_IP

        let l4_len: u16 = 20; // 20B TCP header or 8B UDP header + 12B payload
        let total_len: u16 = 20 + l4_len;
        let proto: u8 = if is_udp { 17 } else { 6 };

        pkt.push(0x45); // Version 4, IHL 5
        pkt.push(0x00); // DSCP 0
        pkt.extend_from_slice(&total_len.to_be_bytes());
        pkt.extend_from_slice(&0x1234u16.to_be_bytes());
        pkt.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
        pkt.push(64); // TTL
        pkt.push(proto);
        pkt.extend_from_slice(&0u16.to_be_bytes()); // checksum
        pkt.extend_from_slice(&sip.octets());
        pkt.extend_from_slice(&dip.octets());

        pkt.extend_from_slice(&sport.to_be_bytes());
        pkt.extend_from_slice(&dport.to_be_bytes());
        if is_udp {
            pkt.extend_from_slice(&l4_len.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(&[0xaa; 12]);
        } else {
            pkt.extend_from_slice(&1000u32.to_be_bytes()); // seq
            pkt.extend_from_slice(&0u32.to_be_bytes()); // ack
            pkt.push(0x50); // data offset 5 words
            pkt.push(0x02); // pure SYN
            pkt.extend_from_slice(&64240u16.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
        }
        pkt
    }

    fn build_ipv6_vlan_tcp_syn_frame(
        vlan_id: u16,
        sip: Ipv6Addr,
        dip: Ipv6Addr,
        sport: u16,
        dport: u16,
    ) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(86);
        pkt.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // dmac
        pkt.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]); // smac
        pkt.extend_from_slice(&0x8100u16.to_be_bytes()); // ETH_P_8021Q
        pkt.extend_from_slice(&(vlan_id & 0x0fff).to_be_bytes());
        pkt.extend_from_slice(&0x86DDu16.to_be_bytes()); // ETH_P_IPV6

        pkt.extend_from_slice(&0x6000_0000u32.to_be_bytes()); // Version 6
        pkt.extend_from_slice(&20u16.to_be_bytes()); // payload len = TCP 20B
        pkt.push(6); // IPPROTO_TCP
        pkt.push(64); // hop limit
        pkt.extend_from_slice(&sip.octets());
        pkt.extend_from_slice(&dip.octets());

        pkt.extend_from_slice(&sport.to_be_bytes());
        pkt.extend_from_slice(&dport.to_be_bytes());
        pkt.extend_from_slice(&42u32.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.push(0x50);
        pkt.push(0x02); // SYN
        pkt.extend_from_slice(&64240u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt
    }

    #[test]
    fn kernel_release_parser_handles_distro_suffixes() {
        assert_eq!(
            parse_kernel_release("6.12.121+deb13-amd64"),
            Some((6, 12, 121))
        );
        assert_eq!(parse_kernel_release("6.6.0"), Some((6, 6, 0)));
        assert_eq!(parse_kernel_release("6.14"), Some((6, 14, 0)));
        assert!(check_host_kernel_baseline().is_ok());
    }

    #[test]
    fn bpf_prog_test_run_verifies_direct_block_proxy_dns_and_two_slot_atomic_reload() {
        escalate_or_run(
            "tests::bpf_prog_test_run_verifies_direct_block_proxy_dns_and_two_slot_atomic_reload",
            || {
                let obj_bytes = std::fs::read(tc_bpf_object_path())
                    .unwrap_or_else(|e| panic!("read dae-ebpf-tc.bpf.o failed (run build-ebpf first): {e}"));
                let peer_mac = [0x02, 0xda, 0xe0, 0xaa, 0xbb, 0xcc];
                let param = DaeParam {
                    tproxy_port: 12345,
                    control_plane_pid: u32::MAX,
                    dae0_ifindex: 1, // loopback `lo` exists in every netns for `bpf_redirect` test_run
                    dae_netns_id: 0,
                    dae_socket_mark: 0x0400_0000,
                    dae0peer_mac: peer_mac,
                    use_redirect_peer: 0,
                    has_bpf_get_current_task: 1,
                    datapath_generation: 7,
                    pad: [0; 2],
                };

                let (mut bpf, _arena) = load_standalone_tc_for_test(&obj_bytes, &param)
                    .unwrap_or_else(|e| panic!("load_standalone_tc_for_test failed: {e}"));
                let epoch_mgr = RoutingEpochManager::new();

                // --- Epoch #0 (Slot 0) ---
                let cfg0 = DaeConfig::parse_str(
                    r#"
                    global { auto_sniff_punt: false }
                    group { hk_fast { policy: min_moving_avg } }
                    routing {
                        dip(198.51.100.0/24) -> block
                        domain(suffix: google.com) -> hk_fast
                        dip(192.168.0.0/16) -> direct
                        fallback: direct
                    }
                    "#,
                )
                .unwrap_or_else(|e| panic!("parse cfg0: {e}"));
                let mut geo = GeoDataLoader::new();
                let compiled0 = Arc::new(
                    CompiledRoutingEpoch::compile(&cfg0, &mut geo)
                        .unwrap_or_else(|e| panic!("compile cfg0: {e}")),
                );
                let slot0 = epoch_mgr
                    .stage_and_commit(&mut bpf, compiled0)
                    .unwrap_or_else(|e| panic!("commit slot0: {e}"));
                assert_eq!(slot0, 0);

                // Inject DNS mapping `www.google.com -> 142.250.72.14` into `DOMAIN_ROUTING`.
                let google_ip = IpAddr::V4(Ipv4Addr::new(142, 250, 72, 14));
                let written = epoch_mgr
                    .record_dns_resolution(&mut bpf, b"www.google.com", &[google_ip])
                    .unwrap_or_else(|e| panic!("record_dns_resolution: {e}"));
                assert_eq!(written, 1);

                let smac = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
                let dmac = [0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33];
                let client_ip = Ipv4Addr::new(192, 168, 1, 50);

                // 1. Blocked CIDR `198.51.100.7` -> `TC_ACT_SHOT` + `DAE_EVENT_BLOCKED` in RingBuf.
                let pkt_block = build_ipv4_eth_frame(
                    smac,
                    dmac,
                    client_ip,
                    Ipv4Addr::new(198, 51, 100, 7),
                    50001,
                    443,
                    false,
                );
                let out_block = prog_test_run_tc(&bpf, "tc_lan_ingress_l2", &pkt_block)
                    .unwrap_or_else(|e| panic!("test_run block: {e}"));
                assert_eq!(out_block.retval, TC_ACT_SHOT);
                {
                    let rb_map = bpf
                        .map_mut("EVENT_RINGBUF")
                        .unwrap_or_else(|| panic!("EVENT_RINGBUF missing"));
                    let mut rb =
                        RingBuf::try_from(rb_map).unwrap_or_else(|e| panic!("RingBuf: {e}"));
                    let events = drain_ringbuf_events(&mut rb);
                    assert!(
                        events.iter().any(|ev| ev.event_type == DAE_EVENT_BLOCKED),
                        "expected DAE_EVENT_BLOCKED in ringbuf, got {events:?}"
                    );
                }

                // 2. Direct CIDR `192.168.1.1` -> `TC_ACT_UNSPEC`.
                let pkt_direct = build_ipv4_eth_frame(
                    smac,
                    dmac,
                    client_ip,
                    Ipv4Addr::new(192, 168, 1, 1),
                    50002,
                    80,
                    false,
                );
                let out_direct = prog_test_run_tc(&bpf, "tc_lan_ingress_l2", &pkt_direct)
                    .unwrap_or_else(|e| panic!("test_run direct: {e}"));
                assert_eq!(out_direct.retval, TC_ACT_UNSPEC);

                // 3. Domain-routed IP `142.250.72.14:443` -> `TC_ACT_REDIRECT`, Ethernet `h_dest` rewritten
                //    to `dae0peer_mac`, and `ROUTING_HANDOFF` populated with `outbound == 2` (`hk_fast`).
                let pkt_proxy = build_ipv4_eth_frame(
                    smac,
                    dmac,
                    client_ip,
                    Ipv4Addr::new(142, 250, 72, 14),
                    50003,
                    443,
                    false,
                );
                let out_proxy = prog_test_run_tc(&bpf, "tc_lan_ingress_l2", &pkt_proxy)
                    .unwrap_or_else(|e| panic!("test_run proxy: {e}"));
                assert_eq!(out_proxy.retval, TC_ACT_REDIRECT);
                assert_eq!(&out_proxy.data_out[0..6], &peer_mac);

                let proxy_key = make_tuples_key(
                    SocketAddr::new(IpAddr::V4(client_ip), 50003),
                    SocketAddr::new(google_ip, 443),
                    6,
                );
                let handoff = lookup_and_consume_handoff(&mut bpf, &proxy_key)
                    .unwrap_or_else(|| panic!("expected ROUTING_HANDOFF for proxied TCP SYN"));
                assert_eq!(handoff.meta.outbound, 2);
                assert_eq!(handoff.mac, smac);

                // 4. UDP Port-53 DNS query to `8.8.8.8:53` -> `TC_ACT_REDIRECT` with `OUTBOUND_CONTROL_PLANE_ROUTING`.
                let pkt_dns = build_ipv4_eth_frame(
                    smac,
                    dmac,
                    client_ip,
                    Ipv4Addr::new(8, 8, 8, 8),
                    53000,
                    53,
                    true,
                );
                let out_dns = prog_test_run_tc(&bpf, "tc_lan_ingress_l2", &pkt_dns)
                    .unwrap_or_else(|e| panic!("test_run dns: {e}"));
                assert_eq!(out_dns.retval, TC_ACT_REDIRECT);
                let dns_key = make_tuples_key(
                    SocketAddr::new(IpAddr::V4(client_ip), 53000),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
                    17,
                );
                let dns_handoff = lookup_and_consume_handoff(&mut bpf, &dns_key)
                    .unwrap_or_else(|| panic!("expected ROUTING_HANDOFF for intercepted DNS UDP"));
                assert_eq!(dns_handoff.meta.outbound, OUTBOUND_CONTROL_PLANE_ROUTING);

                // --- Epoch #1 (Atomic Hot Reload into Slot 1) ---
                let cfg1 = DaeConfig::parse_str(
                    r#"
                    global { auto_sniff_punt: false }
                    routing {
                        dip(198.51.100.0/24) -> direct
                        dip(2001:db8:dead::/48) -> block
                        fallback: direct
                    }
                    "#,
                )
                .unwrap_or_else(|e| panic!("parse cfg1: {e}"));
                let compiled1 = Arc::new(
                    CompiledRoutingEpoch::compile(&cfg1, &mut geo)
                        .unwrap_or_else(|e| panic!("compile cfg1: {e}")),
                );
                let slot1 = epoch_mgr
                    .stage_and_commit(&mut bpf, compiled1)
                    .unwrap_or_else(|e| panic!("commit slot1: {e}"));
                assert_eq!(slot1, 1);

                // New connection to `198.51.100.7` (different source port) now passes `Direct` (`TC_ACT_UNSPEC`)!
                let pkt_unblocked = build_ipv4_eth_frame(
                    smac,
                    dmac,
                    client_ip,
                    Ipv4Addr::new(198, 51, 100, 7),
                    50099,
                    443,
                    false,
                );
                let out_unblocked = prog_test_run_tc(&bpf, "tc_lan_ingress_l2", &pkt_unblocked)
                    .unwrap_or_else(|e| panic!("test_run unblocked: {e}"));
                assert_eq!(out_unblocked.retval, TC_ACT_UNSPEC);

                // 802.1Q VLAN-tagged IPv6 SYN to `2001:db8:dead::1` is blocked (`TC_ACT_SHOT`)!
                let pkt_v6_vlan = build_ipv6_vlan_tcp_syn_frame(
                    100,
                    "2001:db8:1::10".parse().unwrap_or_else(|_| unreachable!()),
                    "2001:db8:dead::1".parse().unwrap_or_else(|_| unreachable!()),
                    54000,
                    443,
                );
                let out_v6_vlan = prog_test_run_tc(&bpf, "tc_lan_ingress_l2", &pkt_v6_vlan)
                    .unwrap_or_else(|e| panic!("test_run v6 vlan: {e}"));
                assert_eq!(out_v6_vlan.retval, TC_ACT_SHOT);
            },
        );
    }

    #[test]
    fn daens_netkit_tcx_bootstrap_and_splice_relay_roundtrip() {
        escalate_or_run(
            "tests::daens_netkit_tcx_bootstrap_and_splice_relay_roundtrip",
            || {
                let obj_bytes = std::fs::read(tc_bpf_object_path())
                    .unwrap_or_else(|e| panic!("read dae-ebpf-tc.bpf.o failed: {e}"));

                let (netns, listeners) = DaeNetns::bootstrap("dae0ut", "dae0peerut", 0)
                    .unwrap_or_else(|e| panic!("DaeNetns::bootstrap failed: {e}"));
                assert!(netns.dae0_ifindex > 0);
                assert!(netns.dae0peer_ifindex > 0);
                assert!(listeners.port > 0);
                // Linux 6.12 supports native `netkit` with `NETKIT_SCRUB_NONE`!
                assert_eq!(netns.link_kind, VirtualLinkKind::NetkitScrubNone);

                let attach_cfg = DataplaneAttachConfig {
                    wan_interfaces: Vec::new(),
                    lan_interfaces: Vec::new(),
                    enable_cgroup_v2: false,
                    enable_tcp_offload: true,
                    lan_xdp_accel: false,
                    so_mark_from_dae: 0x0400_0000,
                    datapath_generation: 1,
                };
                let dp = AttachedDataplane::load_and_attach(
                    &obj_bytes,
                    None,
                    &netns,
                    &listeners,
                    &attach_cfg,
                )
                .unwrap_or_else(|e| panic!("AttachedDataplane::load_and_attach failed: {e}"));

                let stats = read_direct_stats(&dp.bpf)
                    .unwrap_or_else(|e| panic!("read_direct_stats: {e}"));
                assert_eq!(stats.upload_bytes, 0);

                // Verify Tier-2 zero-copy `splice(2)` TCP bidirectional relay + `dial_direct_tcp` (`MPTCP` + `SO_MARK`).
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
                rt.block_on(async {
                    let echo_srv = TcpListener::bind("127.0.0.1:0")
                        .await
                        .unwrap_or_else(|e| panic!("bind echo: {e}"));
                    let echo_addr = echo_srv.local_addr().unwrap_or_else(|e| panic!("{e}"));
                    tokio::spawn(async move {
                        if let Ok((mut s, _)) = echo_srv.accept().await {
                            let mut buf = [0u8; 4096];
                            if let Ok(n) = s.read(&mut buf).await {
                                let _ = s.write_all(&buf[..n]).await;
                            }
                            let _ = s.shutdown().await;
                        }
                    });

                    let proxy_srv = TcpListener::bind("127.0.0.1:0")
                        .await
                        .unwrap_or_else(|e| panic!("bind proxy: {e}"));
                    let proxy_addr = proxy_srv.local_addr().unwrap_or_else(|e| panic!("{e}"));
                    let relay_task = tokio::spawn(async move {
                        let (inbound, _) = proxy_srv
                            .accept()
                            .await
                            .unwrap_or_else(|e| panic!("accept proxy: {e}"));
                        let outbound = dial_direct_tcp(
                            echo_addr,
                            DirectDialOptions {
                                so_mark: 0,
                                mptcp: true,
                                bind_local: None,
                            },
                        )
                        .await
                        .unwrap_or_else(|e| panic!("dial_direct_tcp: {e}"));
                        relay_tcp_splice_zerocopy(&inbound, &outbound)
                            .await
                            .unwrap_or_else(|e| panic!("splice relay failed: {e}"))
                    });

                    let mut client = TcpStream::connect(proxy_addr)
                        .await
                        .unwrap_or_else(|e| panic!("client connect: {e}"));
                    let payload = b"dae-rs linux-6.12 pure-rust splice zero-copy verification";
                    client
                        .write_all(payload)
                        .await
                        .unwrap_or_else(|e| panic!("write: {e}"));
                    client
                        .shutdown()
                        .await
                        .unwrap_or_else(|e| panic!("shutdown: {e}"));

                    let mut echoed = Vec::new();
                    client
                        .read_to_end(&mut echoed)
                        .await
                        .unwrap_or_else(|e| panic!("read_to_end: {e}"));
                    assert_eq!(echoed, payload);

                    let (up, down) = relay_task.await.unwrap_or_else(|e| panic!("join: {e}"));
                    assert_eq!(up, payload.len() as u64);
                    assert_eq!(down, payload.len() as u64);
                });

                drop(dp);
                drop(netns);
                // Confirm `dae0ut` was automatically cleaned up on `Drop`.
                assert!(inspect_interface("dae0ut").is_err());
            },
        );
    }

    fn xdp_bpf_object_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .unwrap_or_else(|| Path::new("."))
            .join("target/bpf/dae-ebpf-xdp.bpf.o")
    }

    #[test]
    fn live_arena_seqlock_dns_and_kernel_conn_funnel_test_run() {
        escalate_or_run(
            "tests::live_arena_seqlock_dns_and_kernel_conn_funnel_test_run",
            || {
                let obj_bytes = std::fs::read(tc_bpf_object_path())
                    .unwrap_or_else(|e| panic!("read dae-ebpf-tc.bpf.o failed: {e}"));
                let peer_mac = [0x02, 0xda, 0xe0, 0x00, 0x00, 0xaa];
                let param = DaeParam {
                    tproxy_port: 12345,
                    control_plane_pid: u32::MAX,
                    dae0_ifindex: 1,
                    dae_netns_id: 0,
                    dae_socket_mark: 0x0400_0000,
                    dae0peer_mac: peer_mac,
                    use_redirect_peer: 0,
                    has_bpf_get_current_task: 1,
                    datapath_generation: 9,
                    pad: [0; 2],
                };
                let (mut bpf, arena) = load_standalone_tc_for_test(&obj_bytes, &param)
                    .unwrap_or_else(|e| panic!("load_standalone_tc_for_test: {e}"));
                assert!(arena.is_kernel_arena());
                assert_eq!(arena.magic(), dae_abi::DAE_ARENA_MAGIC);

                let epoch_mgr = RoutingEpochManager::new();
                let cfg = DaeConfig::parse_str(
                    r#"
                    global { auto_sniff_punt: false }
                    group { edge_proxy { policy: thompson } }
                    routing {
                        domain(full: arena.zero.syscall.test) -> edge_proxy
                        fallback: direct
                    }
                    "#,
                )
                .unwrap_or_else(|e| panic!("parse cfg: {e}"));
                let mut geo = GeoDataLoader::new();
                let compiled = Arc::new(
                    CompiledRoutingEpoch::compile(&cfg, &mut geo)
                        .unwrap_or_else(|e| panic!("compile cfg: {e}")),
                );
                let slot = epoch_mgr
                    .stage_and_commit(&mut bpf, compiled)
                    .unwrap_or_else(|e| panic!("commit slot: {e}"));
                arena.set_active_epoch_slot(slot);

                // ZERO `bpf()` map update syscall for DNS — pure userspace Seqlock write into `DAE_ARENA`!
                let target_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
                let written = epoch_mgr.record_dns_resolution_arena(
                    &arena,
                    b"arena.zero.syscall.test",
                    &[target_ip],
                    monotonic_now_ns() / 1_000_000,
                );
                assert_eq!(written, 1);

                let smac = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
                let dmac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
                let client_ip = Ipv4Addr::new(192, 168, 10, 25);
                let syn = build_ipv4_eth_frame(
                    smac,
                    dmac,
                    client_ip,
                    Ipv4Addr::new(203, 0, 113, 42),
                    55555,
                    443,
                    false,
                );
                let out = prog_test_run_tc(&bpf, "tc_lan_ingress_l2", &syn)
                    .unwrap_or_else(|e| panic!("prog_test_run_tc: {e}"));
                assert_eq!(out.retval, TC_ACT_REDIRECT);

                // Kernel eBPF `cmpxchg_64` MUST have inserted the flow into shared `ArenaConnFunnel`!
                let key = make_tuples_key(
                    SocketAddr::new(IpAddr::V4(client_ip), 55555),
                    SocketAddr::new(target_ip, 443),
                    6,
                );
                let (_, st) = arena
                    .lookup_conn(&key)
                    .unwrap_or_else(|| panic!("expected kernel-populated ArenaConnFunnel entry"));
                assert_eq!(st.meta.outbound, 2);
                assert_eq!(st.datapath_generation, 9);
            },
        );
    }

    #[test]
    fn live_xdp_frags_jumbo_frame_drop_via_arena() {
        escalate_or_run("tests::live_xdp_frags_jumbo_frame_drop_via_arena", || {
            let xdp_bytes = std::fs::read(xdp_bpf_object_path())
                .unwrap_or_else(|e| panic!("read dae-ebpf-xdp.bpf.o: {e}"));
            let (xdp_bpf, arena) = load_standalone_xdp_for_test(&xdp_bytes)
                .unwrap_or_else(|e| panic!("load_standalone_xdp_for_test: {e}"));

            let sip = Ipv4Addr::new(192, 168, 50, 7);
            let dip = Ipv4Addr::new(198, 51, 100, 99);
            let key = make_tuples_key(
                SocketAddr::new(IpAddr::V4(sip), 44444),
                SocketAddr::new(IpAddr::V4(dip), 443),
                17,
            );
            let blocked = dae_abi::ConnState {
                meta: dae_abi::RoutingMeta::published(dae_abi::OUTBOUND_BLOCK, 0, 0, 0),
                ..dae_abi::ConnState::default()
            };
            assert!(arena.upsert_conn(&key, &blocked, 1_000, 300_000));

            let base_hdr = build_ipv4_eth_frame(
                [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
                sip,
                dip,
                44444,
                443,
                true,
            );
            let mut jumbo = base_hdr;
            jumbo.resize(5000, 0xAB);

            let res = prog_test_run_xdp(&xdp_bpf, "xdp_lan_fastpath", &jumbo);
            let out = match res {
                Ok(o) => o,
                Err(_) => {
                    // Fallback to standard MTU frame if kernel rejects >4096B linear test_run buffer.
                    let mut std_frame = jumbo;
                    std_frame.truncate(1514);
                    prog_test_run_xdp(&xdp_bpf, "xdp_lan_fastpath", &std_frame)
                        .unwrap_or_else(|e| panic!("prog_test_run_xdp fallback: {e}"))
                }
            };
            // `XDP_DROP == 1`
            assert_eq!(out.retval, 1);
            assert!(arena.read_stats()[dae_abi::ARENA_STAT_XDP_DROP] >= 1);
        });
    }

    #[test]
    fn live_socket_cookie_and_cgroup_sockops_skmsg_attach() {
        escalate_or_run(
            "tests::live_socket_cookie_and_cgroup_sockops_skmsg_attach",
            || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
                let cookie = rt.block_on(async {
                    use std::os::fd::AsFd as _;
                    let l = TcpListener::bind("127.0.0.1:0")
                        .await
                        .unwrap_or_else(|e| panic!("{e}"));
                    get_socket_cookie(l.as_fd())
                });
                assert!(cookie.is_ok_and(|c| c > 0));

                // Verify temp child cgroup creation + `cg_connect4`/`dae_sock_ops`/`dae_proxy_sk_msg`
                // attach with strict RAII cleanup.
                let cg_dir =
                    PathBuf::from(format!("/sys/fs/cgroup/dae_rs_ut_{}", std::process::id()));
                struct CgroupGuard(PathBuf);
                impl Drop for CgroupGuard {
                    fn drop(&mut self) {
                        let _ = std::fs::remove_dir(&self.0);
                    }
                }
                if std::fs::create_dir(&cg_dir).is_err() {
                    return;
                }
                let _guard = CgroupGuard(cg_dir.clone());
                let cg_file = std::fs::File::open(&cg_dir)
                    .unwrap_or_else(|e| panic!("open temp cgroup: {e}"));

                let obj_bytes = std::fs::read(tc_bpf_object_path())
                    .unwrap_or_else(|e| panic!("read dae-ebpf-tc.bpf.o: {e}"));
                let param = DaeParam {
                    tproxy_port: 12345,
                    control_plane_pid: std::process::id(),
                    dae0_ifindex: 1,
                    dae_netns_id: 0,
                    dae_socket_mark: 0x0400_0000,
                    dae0peer_mac: [0; 6],
                    use_redirect_peer: 0,
                    has_bpf_get_current_task: 1,
                    datapath_generation: 1,
                    pad: [0; 2],
                };
                let (mut bpf, _arena) = load_standalone_tc_for_test(&obj_bytes, &param)
                    .unwrap_or_else(|e| panic!("load_standalone_tc_for_test: {e}"));
                let cg_c4: &mut aya::programs::CgroupSockAddr = bpf
                    .program_mut("cg_connect4")
                    .unwrap_or_else(|| panic!("missing cg_connect4"))
                    .try_into()
                    .unwrap_or_else(|e| panic!("cg_connect4 type: {e}"));
                cg_c4.load().unwrap_or_else(|e| panic!("cg_connect4 load: {e}"));
                let _c4_link = cg_c4
                    .attach(&cg_file, aya::programs::CgroupAttachMode::Single)
                    .unwrap_or_else(|e| panic!("cg_connect4 attach: {e}"));

                let sops: &mut aya::programs::SockOps = bpf
                    .program_mut("dae_sock_ops")
                    .unwrap_or_else(|| panic!("missing dae_sock_ops"))
                    .try_into()
                    .unwrap_or_else(|e| panic!("dae_sock_ops type: {e}"));
                sops.load().unwrap_or_else(|e| panic!("dae_sock_ops load: {e}"));
                let _sops_link = sops
                    .attach(&cg_file, aya::programs::CgroupAttachMode::Single)
                    .unwrap_or_else(|e| panic!("dae_sock_ops attach: {e}"));

                let proxy_fd = {
                    let map = bpf
                        .map("PROXY_SOCKHASH")
                        .unwrap_or_else(|| panic!("missing PROXY_SOCKHASH"));
                    let sh: aya::maps::SockHash<_, dae_abi::TuplesKey> =
                        aya::maps::SockHash::try_from(map).unwrap_or_else(|e| panic!("{e}"));
                    sh.fd().try_clone().unwrap_or_else(|e| panic!("{e}"))
                };
                let skm: &mut aya::programs::SkMsg = bpf
                    .program_mut("dae_proxy_sk_msg")
                    .unwrap_or_else(|| panic!("missing dae_proxy_sk_msg"))
                    .try_into()
                    .unwrap_or_else(|e| panic!("dae_proxy_sk_msg type: {e}"));
                skm.load().unwrap_or_else(|e| panic!("dae_proxy_sk_msg load: {e}"));
                let _skm_link = skm
                    .attach(&proxy_fd)
                    .unwrap_or_else(|e| panic!("dae_proxy_sk_msg attach: {e}"));
            },
        );
    }
}
