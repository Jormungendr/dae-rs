// SPDX-License-Identifier: Apache-2.0
//! Linux >= 6.6 LTS native `TCX` (`BPF_LINK_TYPE_TCX`), Cgroup v2, `SOCKHASH` `SkSkb`, optional
//! LAN `XDP`, and live `BPF_PROG_TEST_RUN` packet harness.

use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::path::Path;

use aya::{
    Ebpf, EbpfLoader,
    maps::{Array, Map, SockHash, SockMap},
    programs::{
        CgroupAttachMode, CgroupSock, CgroupSockAddr, LinkOrder, NetworkInterface,
        SchedClassifier, SkLookup, SkMsg, SkSkb, SockOps, TcAttach, TcAttachType, Xdp, XdpMode,
    },
};
use dae_abi::{DaeEventRate, DaeParam, TuplesKey};
use dae_arena::DaeArena;
use std::sync::Arc;

use crate::ControlError;
use crate::netns::{DaeNetns, InterfaceInfo, TransparentListeners, VirtualLinkKind};

/// Options controlling dataplane BPF loading and hook attachment.
#[derive(Clone, Debug)]
pub struct DataplaneAttachConfig {
    pub wan_interfaces: Vec<InterfaceInfo>,
    pub lan_interfaces: Vec<InterfaceInfo>,
    pub enable_cgroup_v2: bool,
    pub enable_tcp_offload: bool,
    pub lan_xdp_accel: bool,
    pub so_mark_from_dae: u32,
    pub datapath_generation: u16,
}

/// Active kernel eBPF dataplane instance owning `Ebpf` (and its RAII `TCX` / Cgroup / `SkSkb` links).
pub struct AttachedDataplane {
    pub bpf: Ebpf,
    pub xdp_bpf: Option<Ebpf>,
    pub arena: Arc<DaeArena>,
    pub param: DaeParam,
}

impl AttachedDataplane {
    /// Loads `tc_object_bytes` (`dae-ebpf-tc.bpf.o`), populates `PARAM`, `DAE_IFINDEX`, and
    /// `LISTEN_SOCKETS`, attaches `tc_dae0peer_ingress` inside `daens`, attaches `tc_dae0_ingress`
    /// on host `dae0`, and attaches all configured WAN/LAN `TCX`, Cgroup v2, `SOCKHASH`, and `XDP` hooks.
    pub fn load_and_attach(
        tc_object_bytes: &[u8],
        xdp_object_bytes: Option<&[u8]>,
        netns: &DaeNetns,
        listeners: &TransparentListeners,
        cfg: &DataplaneAttachConfig,
    ) -> Result<Self, ControlError> {
        let kernel = crate::check_host_kernel_baseline()?;
        // `bpf_redirect_peer` across `netkit` L2 pairs is enabled when `NETKIT_SCRUB_NONE` is active on >= 6.15.
        let use_redirect_peer = u8::from(
            netns.link_kind == VirtualLinkKind::NetkitScrubNone
                && (kernel.0 > 6 || (kernel.0 == 6 && kernel.1 >= 15)),
        );

        let param = DaeParam {
            tproxy_port: u32::from(listeners.port),
            control_plane_pid: std::process::id(),
            dae0_ifindex: netns.dae0_ifindex,
            dae_netns_id: 0,
            dae_socket_mark: cfg.so_mark_from_dae,
            dae0peer_mac: netns.dae0peer_mac,
            use_redirect_peer,
            has_bpf_get_current_task: 1,
            datapath_generation: cfg.datapath_generation,
            pad: [0; 2],
        };
        let event_rate = DaeEventRate::default();

        let mut bpf = EbpfLoader::new()
            .allow_unsupported_maps()
            .override_global("PARAM", &param, true)
            .override_global("EVENT_RATE", &event_rate, true)
            .load(tc_object_bytes)?;

        // 0. Open shared 4 GiB-aligned `BPF_MAP_TYPE_ARENA` mmap & pre-fault Pages `1..N`.
        let arena = open_dae_arena_from_ebpf(&bpf)?;
        arena.set_control_plane_pid(std::process::id());
        arena.set_lan_offload(cfg.lan_xdp_accel, false);

        // 1. Write `DAE_IFINDEX[0] = dae0_ifindex`.
        {
            let map = bpf
                .map_mut("DAE_IFINDEX")
                .ok_or_else(|| ControlError::Info("missing `DAE_IFINDEX` map".to_owned()))?;
            let mut arr: Array<_, u32> = Array::try_from(map)?;
            arr.set(0, &netns.dae0_ifindex, 0)?;
        }

        // 2. Register TPROXY sockets (`0 = tcp4`, `1 = udp_dual`, `2 = tcp6`) in `LISTEN_SOCKETS`.
        {
            let map = bpf
                .map_mut("LISTEN_SOCKETS")
                .ok_or_else(|| ControlError::Info("missing `LISTEN_SOCKETS` map".to_owned()))?;
            let mut sock_map: SockMap<_> = SockMap::try_from(map)?;
            sock_map.set(0, &listeners.tcp4, 0)?;
            sock_map.set(1, &listeners.udp_dual, 0)?;
            sock_map.set(2, &listeners.tcp6, 0)?;
        }

        // 3. Load and attach `tc_dae0peer_ingress` + `daens_tproxy_lookup` inside `daens` via dedicated `setns` worker thread.
        let peer_ifindex = netns.dae0peer_ifindex;
        bpf = netns.run_in_netns(move || {
            attach_tcx_program(
                &mut bpf,
                "tc_dae0peer_ingress",
                peer_ifindex,
                TcAttachType::Ingress,
                LinkOrder::first(),
            )?;
            if let Some(prog_any) = bpf.program_mut("daens_tproxy_lookup") {
                let sk_prog: &mut SkLookup = prog_any
                    .try_into()
                    .map_err(|e| ControlError::Info(format!("`daens_tproxy_lookup` type mismatch: {e}")))?;
                sk_prog.load().map_err(|source| ControlError::VerifierRejected {
                    program: "daens_tproxy_lookup".to_owned(),
                    source,
                })?;
                let ns_file = File::open("/proc/thread-self/ns/net")
                    .or_else(|_| File::open("/proc/self/ns/net"))
                    .map_err(|e| ControlError::Info(format!("open daens netns fd for sk_lookup: {e}")))?;
                let _ = sk_prog
                    .attach(ns_file)
                    .map_err(|e| ControlError::Info(format!("attach `daens_tproxy_lookup`: {e}")))?;
            }
            Ok(bpf)
        })?;

        // 4. Attach `tc_dae0_ingress` on host `dae0`.
        attach_tcx_program(
            &mut bpf,
            "tc_dae0_ingress",
            netns.dae0_ifindex,
            TcAttachType::Ingress,
            LinkOrder::first(),
        )?;

        // 5. Attach WAN `TCX` hooks (`egress`, `ingress`, and `direct_stats`).
        for wan in &cfg.wan_interfaces {
            let (eg_prog, in_prog) = if wan.is_l2 {
                ("tc_wan_egress_l2", "tc_wan_ingress_l2")
            } else {
                ("tc_wan_egress_l3", "tc_wan_ingress_l3")
            };
            attach_tcx_program(
                &mut bpf,
                eg_prog,
                wan.ifindex,
                TcAttachType::Egress,
                LinkOrder::first(),
            )?;
            attach_tcx_program(
                &mut bpf,
                in_prog,
                wan.ifindex,
                TcAttachType::Ingress,
                LinkOrder::first(),
            )?;
            if wan.is_l2 {
                attach_tcx_program(
                    &mut bpf,
                    "tc_direct_stats_egress",
                    wan.ifindex,
                    TcAttachType::Egress,
                    LinkOrder::last(),
                )?;
                attach_tcx_program(
                    &mut bpf,
                    "tc_direct_stats_ingress",
                    wan.ifindex,
                    TcAttachType::Ingress,
                    LinkOrder::last(),
                )?;
            }
        }

        // 6. Attach LAN `TCX` hooks (`ingress` & `egress`).
        for lan in &cfg.lan_interfaces {
            let (in_prog, eg_prog) = if lan.is_l2 {
                ("tc_lan_ingress_l2", "tc_lan_egress_l2")
            } else {
                ("tc_lan_ingress_l3", "tc_lan_egress_l3")
            };
            attach_tcx_program(
                &mut bpf,
                in_prog,
                lan.ifindex,
                TcAttachType::Ingress,
                LinkOrder::first(),
            )?;
            attach_tcx_program(
                &mut bpf,
                eg_prog,
                lan.ifindex,
                TcAttachType::Egress,
                LinkOrder::first(),
            )?;
        }

        // 7. Attach Cgroup v2 socket-cookie, local short-circuit & `sock_ops` telemetry hooks.
        if cfg.enable_cgroup_v2 && Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
            attach_cgroup_trackers(&mut bpf, Path::new("/sys/fs/cgroup"))?;
        }

        // 8. Attach `SOCKHASH` `tcp_offload_redirect` + `PROXY_SOCKHASH` `dae_proxy_sk_msg`.
        if cfg.enable_tcp_offload {
            attach_sockhash_offload(&mut bpf)?;
            attach_proxy_sk_msg(&mut bpf)?;
        }

        // 9. Optionally attach `xdp_lan_fastpath` (`xdp.frags`) sharing `DAE_ARENA` via temp bpffs pin.
        let xdp_bpf = if cfg.lan_xdp_accel
            && !cfg.lan_interfaces.is_empty()
            && let Some(raw_xdp) = xdp_object_bytes
        {
            Some(attach_lan_xdp(&bpf, raw_xdp, &cfg.lan_interfaces)?)
        } else {
            None
        };

        Ok(Self {
            bpf,
            xdp_bpf,
            arena,
            param,
        })
    }
}

/// Extracts `DAE_ARENA` FD from a loaded `Ebpf` object and maps it into a 4 GiB-aligned [`DaeArena`].
pub fn open_dae_arena_from_ebpf(bpf: &Ebpf) -> Result<Arc<DaeArena>, ControlError> {
    let Some(Map::Unsupported(map_data)) = bpf.map("DAE_ARENA") else {
        return Err(ControlError::Info(
            "missing or unexpected `DAE_ARENA` map in eBPF object".to_owned(),
        ));
    };
    let arena = DaeArena::from_map_fd(map_data.fd().as_fd())
        .map_err(|e| ControlError::Info(format!("failed to mmap DAE_ARENA: {e}")))?;
    Ok(Arc::new(arena))
}

/// Loads `dae-ebpf-tc.bpf.o` for standalone `BPF_PROG_TEST_RUN` unit testing without attaching to host NICs.
pub fn load_standalone_tc_for_test(
    tc_object_bytes: &[u8],
    param: &DaeParam,
) -> Result<(Ebpf, Arc<DaeArena>), ControlError> {
    let event_rate = DaeEventRate::default();
    let mut bpf = EbpfLoader::new()
        .allow_unsupported_maps()
        .override_global("PARAM", param, true)
        .override_global("EVENT_RATE", &event_rate, true)
        .load(tc_object_bytes)?;

    // Keep arena mmap alive while loading and running programs (must occur before `BPF_PROG_LOAD`).
    let arena = open_dae_arena_from_ebpf(&bpf)?;

    for prog_name in [
        "tc_wan_egress_l2",
        "tc_wan_egress_l3",
        "tc_lan_ingress_l2",
        "tc_lan_ingress_l3",
        "tc_dae0_ingress",
    ] {
        let prog: &mut SchedClassifier = bpf
            .program_mut(prog_name)
            .ok_or_else(|| ControlError::Info(format!("missing `{prog_name}`")))?
            .try_into()
            .map_err(|e| ControlError::Info(format!("program `{prog_name}` type mismatch: {e}")))?;
        prog.load().map_err(|source| ControlError::VerifierRejected {
            program: prog_name.to_owned(),
            source,
        })?;
    }
    Ok((bpf, arena))
}

/// Result of running a loaded `SchedClassifier` program through `SYS_bpf(BPF_PROG_TEST_RUN)`.
#[derive(Clone, Debug)]
pub struct ProgTestRunOutcome {
    pub retval: i32,
    pub duration_ns: u32,
    pub data_out: Vec<u8>,
}

/// Executes a loaded `SchedClassifier` program in the live Linux kernel via `BPF_PROG_TEST_RUN`
/// on `packet_in` (minimum 14 bytes Ethernet frame) and returns `(retval, modified_packet)`.
pub fn prog_test_run_tc(
    bpf: &Ebpf,
    prog_name: &str,
    packet_in: &[u8],
) -> Result<ProgTestRunOutcome, ControlError> {
    let prog: &SchedClassifier = bpf
        .program(prog_name)
        .ok_or_else(|| ControlError::Info(format!("missing program `{prog_name}`")))?
        .try_into()
        .map_err(|e| ControlError::Info(format!("program `{prog_name}` is not SchedClassifier: {e}")))?;
    let prog_fd = prog
        .fd()
        .map_err(|e| ControlError::Info(format!("program `{prog_name}` has no loaded fd: {e}")))?;
    raw_bpf_prog_test_run(prog_fd.as_fd(), packet_in)
}

#[repr(C)]
struct BpfAttrTestRun {
    prog_fd: u32,
    retval: u32,
    data_size_in: u32,
    data_size_out: u32,
    data_in: u64,
    data_out: u64,
    repeat: u32,
    duration: u32,
    ctx_size_in: u32,
    ctx_size_out: u32,
    ctx_in: u64,
    ctx_out: u64,
    flags: u32,
    cpu: u32,
    batch_size: u32,
    _pad: [u8; 68],
}

#[expect(unsafe_code, reason = "raw SYS_bpf(BPF_PROG_TEST_RUN) invocation")]
fn raw_bpf_prog_test_run(
    prog_fd: BorrowedFd<'_>,
    packet_in: &[u8],
) -> Result<ProgTestRunOutcome, ControlError> {
    const BPF_PROG_TEST_RUN_CMD: libc::c_long = 10;
    let mut out_buf = vec![0u8; (packet_in.len() + 64).max(256)];
    let mut attr = BpfAttrTestRun {
        prog_fd: prog_fd.as_raw_fd() as u32,
        retval: 0,
        data_size_in: packet_in.len() as u32,
        data_size_out: out_buf.len() as u32,
        data_in: packet_in.as_ptr() as usize as u64,
        data_out: out_buf.as_mut_ptr() as usize as u64,
        repeat: 1,
        duration: 0,
        ctx_size_in: 0,
        ctx_size_out: 0,
        ctx_in: 0,
        ctx_out: 0,
        flags: 0,
        cpu: 0,
        batch_size: 0,
        _pad: [0; 68],
    };

    // SAFETY: `attr` points to valid `packet_in` and `out_buf` slices outliving the syscall.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_TEST_RUN_CMD,
            core::ptr::from_mut(&mut attr),
            core::mem::size_of::<BpfAttrTestRun>(),
        )
    };
    if rc != 0 {
        return Err(ControlError::Info(format!(
            "BPF_PROG_TEST_RUN failed: {}",
            io::Error::last_os_error()
        )));
    }
    out_buf.truncate(attr.data_size_out as usize);
    Ok(ProgTestRunOutcome {
        retval: attr.retval as i32,
        duration_ns: attr.duration,
        data_out: out_buf,
    })
}

fn attach_tcx_program(
    bpf: &mut Ebpf,
    prog_name: &str,
    ifindex: u32,
    attach_type: TcAttachType,
    order: LinkOrder,
) -> Result<(), ControlError> {
    let prog: &mut SchedClassifier = bpf
        .program_mut(prog_name)
        .ok_or_else(|| ControlError::Info(format!("missing TCX program `{prog_name}`")))?
        .try_into()
        .map_err(|e| ControlError::Info(format!("`{prog_name}` type mismatch: {e}")))?;
    if prog.fd().is_err() {
        prog.load().map_err(|source| ControlError::VerifierRejected {
            program: prog_name.to_owned(),
            source,
        })?;
    }
    prog.attach(
        NetworkInterface::Index(ifindex),
        TcAttach::Tcx { attach_type, order },
    )
    .map_err(|e| ControlError::Info(format!("TCX attach `{prog_name}` on ifindex {ifindex}: {e}")))?;
    Ok(())
}

fn attach_cgroup_trackers(bpf: &mut Ebpf, cg_path: &Path) -> Result<(), ControlError> {
    let cg_file = File::open(cg_path)
        .map_err(|e| ControlError::Info(format!("open cgroup `{}`: {e}", cg_path.display())))?;

    for name in ["cg_sock_create", "cg_sock_release"] {
        let prog: &mut CgroupSock = bpf
            .program_mut(name)
            .ok_or_else(|| ControlError::Info(format!("missing `{name}`")))?
            .try_into()
            .map_err(|e| ControlError::Info(format!("`{name}` type mismatch: {e}")))?;
        prog.load().map_err(|source| ControlError::VerifierRejected {
            program: name.to_owned(),
            source,
        })?;
        prog.attach(&cg_file, CgroupAttachMode::Single)
            .map_err(|e| ControlError::Info(format!("attach `{name}`: {e}")))?;
    }

    for name in [
        "cg_connect4",
        "cg_connect6",
        "cg_sendmsg4",
        "cg_sendmsg6",
        "cg_recvmsg4",
        "cg_recvmsg6",
    ] {
        let prog: &mut CgroupSockAddr = bpf
            .program_mut(name)
            .ok_or_else(|| ControlError::Info(format!("missing `{name}`")))?
            .try_into()
            .map_err(|e| ControlError::Info(format!("`{name}` type mismatch: {e}")))?;
        prog.load().map_err(|source| ControlError::VerifierRejected {
            program: name.to_owned(),
            source,
        })?;
        prog.attach(&cg_file, CgroupAttachMode::Single)
            .map_err(|e| ControlError::Info(format!("attach `{name}`: {e}")))?;
    }

    if let Some(prog_any) = bpf.program_mut("dae_sock_ops") {
        let prog: &mut SockOps = prog_any
            .try_into()
            .map_err(|e| ControlError::Info(format!("`dae_sock_ops` type mismatch: {e}")))?;
        prog.load().map_err(|source| ControlError::VerifierRejected {
            program: "dae_sock_ops".to_owned(),
            source,
        })?;
        prog.attach(&cg_file, CgroupAttachMode::Single)
            .map_err(|e| ControlError::Info(format!("attach `dae_sock_ops`: {e}")))?;
    }
    Ok(())
}

fn attach_proxy_sk_msg(bpf: &mut Ebpf) -> Result<(), ControlError> {
    let proxy_fd = {
        let Some(map) = bpf.map("PROXY_SOCKHASH") else {
            return Ok(());
        };
        let sock_hash: SockHash<_, TuplesKey> = SockHash::try_from(map)?;
        sock_hash
            .fd()
            .try_clone()
            .map_err(|e| ControlError::Info(format!("clone PROXY_SOCKHASH fd: {e}")))?
    };
    let Some(prog_any) = bpf.program_mut("dae_proxy_sk_msg") else {
        return Ok(());
    };
    let prog: &mut SkMsg = prog_any
        .try_into()
        .map_err(|e| ControlError::Info(format!("`dae_proxy_sk_msg` type mismatch: {e}")))?;
    prog.load().map_err(|source| ControlError::VerifierRejected {
        program: "dae_proxy_sk_msg".to_owned(),
        source,
    })?;
    prog.attach(&proxy_fd)
        .map_err(|e| ControlError::Info(format!("attach `dae_proxy_sk_msg`: {e}")))?;
    Ok(())
}

/// Loads `dae-ebpf-xdp.bpf.o` (`xdp.frags`) for live `BPF_PROG_TEST_RUN` testing.
pub fn load_standalone_xdp_for_test(xdp_object_bytes: &[u8]) -> Result<(Ebpf, Arc<DaeArena>), ControlError> {
    let mut xdp_bpf = EbpfLoader::new()
        .allow_unsupported_maps()
        .load(xdp_object_bytes)?;
    let arena = open_dae_arena_from_ebpf(&xdp_bpf)?;
    let prog: &mut Xdp = xdp_bpf
        .program_mut("xdp_lan_fastpath")
        .ok_or_else(|| ControlError::Info("missing `xdp_lan_fastpath`".to_owned()))?
        .try_into()
        .map_err(|e| ControlError::Info(format!("`xdp_lan_fastpath` type mismatch: {e}")))?;
    prog.load().map_err(|source| ControlError::VerifierRejected {
        program: "xdp_lan_fastpath".to_owned(),
        source,
    })?;
    Ok((xdp_bpf, arena))
}

/// Executes `xdp_lan_fastpath` (`xdp.frags`) in the live Linux kernel via `BPF_PROG_TEST_RUN`.
pub fn prog_test_run_xdp(
    xdp_bpf: &Ebpf,
    prog_name: &str,
    packet_in: &[u8],
) -> Result<ProgTestRunOutcome, ControlError> {
    let prog: &Xdp = xdp_bpf
        .program(prog_name)
        .ok_or_else(|| ControlError::Info(format!("missing XDP program `{prog_name}`")))?
        .try_into()
        .map_err(|e| ControlError::Info(format!("program `{prog_name}` is not Xdp: {e}")))?;
    let prog_fd = prog
        .fd()
        .map_err(|e| ControlError::Info(format!("program `{prog_name}` has no loaded fd: {e}")))?;
    raw_bpf_prog_test_run(prog_fd.as_fd(), packet_in)
}

fn attach_sockhash_offload(bpf: &mut Ebpf) -> Result<(), ControlError> {
    let fast_sock_fd = {
        let map = bpf
            .map("FAST_SOCK")
            .ok_or_else(|| ControlError::Info("missing `FAST_SOCK` map".to_owned()))?;
        let sock_hash: SockHash<_, TuplesKey> = SockHash::try_from(map)?;
        sock_hash
            .fd()
            .try_clone()
            .map_err(|e| ControlError::Info(format!("clone FAST_SOCK fd: {e}")))?
    };

    let prog: &mut SkSkb = bpf
        .program_mut("tcp_offload_redirect")
        .ok_or_else(|| ControlError::Info("missing `tcp_offload_redirect`".to_owned()))?
        .try_into()
        .map_err(|e| ControlError::Info(format!("`tcp_offload_redirect` type mismatch: {e}")))?;
    prog.load().map_err(|source| ControlError::VerifierRejected {
        program: "tcp_offload_redirect".to_owned(),
        source,
    })?;
    prog.attach(&fast_sock_fd)
        .map_err(|e| ControlError::Info(format!("attach `tcp_offload_redirect`: {e}")))?;
    Ok(())
}

fn attach_lan_xdp(tc_bpf: &Ebpf, raw_xdp: &[u8], lans: &[InterfaceInfo]) -> Result<Ebpf, ControlError> {
    let pin_path = Path::new("/sys/fs/bpf").join(format!("dae_rs_arena_{}", std::process::id()));
    let mut loader = EbpfLoader::new();
    loader.allow_unsupported_maps();

    // Share the exact same `DAE_ARENA` instance between `dae-ebpf-tc` and `dae-ebpf-xdp` via bpffs pin.
    let pinned_arena = if let Some(Map::Unsupported(map_data)) = tc_bpf.map("DAE_ARENA") {
        let _ = std::fs::remove_file(&pin_path);
        if map_data.pin(&pin_path).is_ok() {
            loader.map_pin_path("DAE_ARENA", &pin_path);
            true
        } else {
            false
        }
    } else {
        false
    };

    let xdp_res = loader.load(raw_xdp);
    if pinned_arena {
        let _ = std::fs::remove_file(&pin_path);
    }
    let mut xdp_bpf = xdp_res?;
    let prog: &mut Xdp = xdp_bpf
        .program_mut("xdp_lan_fastpath")
        .ok_or_else(|| ControlError::Info("missing `xdp_lan_fastpath`".to_owned()))?
        .try_into()
        .map_err(|e| ControlError::Info(format!("`xdp_lan_fastpath` type mismatch: {e}")))?;
    prog.load().map_err(|source| ControlError::VerifierRejected {
        program: "xdp_lan_fastpath".to_owned(),
        source,
    })?;

    for lan in lans.iter().filter(|i| i.is_l2) {
        let iface = NetworkInterface::Index(lan.ifindex);
        if prog.attach(iface, XdpMode::Default).is_err() {
            let _ = prog.attach(iface, XdpMode::Skb);
        }
    }
    Ok(xdp_bpf)
}
