// SPDX-License-Identifier: AGPL-3.0-only
//! `dae-rs` command-line entrypoint wired with `mimalloc v3` global allocator.

#![forbid(unsafe_code)]

mod api;
mod daemon;
mod trace;

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use dae_arena::DaeArena;
use dae_matcher::{BitmapPoolBuilder, FusedDomainMatcher, IpCidr, MergedIpLpmBuilder};
use dae_outbound::{DiscountedThompsonArm, SplitMix64};
use dae_syntax::DomainMatchKind;
use rustix::process::{Pid, Signal, kill_process};

use crate::daemon::{RunDaemonOptions, validate_config_on_disk};
use crate::trace::run_skb_drop_trace;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "dae-rs",
    version,
    about = "100% Pure-Rust Linux >= 6.12 LTS+ eBPF/TCX/Arena/io_uring transparent proxy engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the `dae-rs` eBPF/TCX transparent proxy daemon.
    Run {
        /// Path to the entry `.dae` configuration file.
        #[arg(short = 'c', long = "config", default_value = "/etc/dae/config.dae")]
        config: PathBuf,
        /// Directory containing compiled `dae-ebpf-*.bpf.o` objects.
        #[arg(long, default_value = "target/bpf")]
        bpf_dir: PathBuf,
        /// Additional directories searched for `geosite.dat` and `geoip.dat`.
        #[arg(long = "geodata-dir")]
        geodata_dirs: Vec<PathBuf>,
        /// Directory storing cached `https-file://` subscription snapshots.
        #[arg(long, default_value = "/var/lib/dae-rs/persist.d")]
        persist_dir: PathBuf,
        /// Optional PID file written once `READY=1` is reached.
        #[arg(long, default_value = "/run/dae-rs.pid")]
        pid_file: Option<PathBuf>,
        /// Skip strict file-mode (`0600`/`0640`) permission check on `.dae` files.
        #[arg(long, default_value_t = false)]
        disable_permission_check: bool,
    },
    /// Parse, merge `include` files, validate strict protocol constraints, and compile routing rules offline.
    Validate {
        /// Path to the `.dae` configuration file to validate.
        #[arg(short = 'c', long = "config")]
        config: PathBuf,
        /// Additional directories searched for `geosite.dat` and `geoip.dat`.
        #[arg(long = "geodata-dir")]
        geodata_dirs: Vec<PathBuf>,
        /// Enforce `mode & 0o037 == 0` permission check.
        #[arg(long, default_value_t = false)]
        check_permissions: bool,
    },
    /// Trigger lock-free 2-slot atomic hot reload on a running `dae-rs` daemon via `SIGHUP`.
    Reload {
        #[arg(long, default_value = "/run/dae-rs.pid")]
        pid_file: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
    },
    /// Toggle zero-overhead dataplane suspend/resume on a running `dae-rs` daemon via `SIGUSR1`.
    Suspend {
        #[arg(long, default_value = "/run/dae-rs.pid")]
        pid_file: PathBuf,
        #[arg(long)]
        pid: Option<i32>,
    },
    /// Attach `dae-ebpf-trace` to kernel `kfree_skb` and symbolize live `sk_buff` drops via `/proc/kallsyms`.
    Trace {
        #[arg(long, default_value = "target/bpf/dae-ebpf-trace.bpf.o")]
        object: PathBuf,
        #[arg(short = 'd', long, default_value_t = 5)]
        duration_secs: u64,
    },
    /// Pre-compile Dredge SIMD domain matcher into a CRC32-verified binary snapshot for `<10ms` router cold starts.
    Export {
        #[arg(short = 'c', long = "config")]
        config: PathBuf,
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
        #[arg(long = "geodata-dir")]
        geodata_dirs: Vec<PathBuf>,
    },
    /// Run in-process Dredge SIMD domain matcher + 128-bit Merged LPM microbenchmarks.
    Bench {
        #[arg(long, default_value_t = 512)]
        rules: usize,
        #[arg(long, default_value_t = 200_000)]
        iterations: usize,
    },
    /// Print build, allocator, crypto backend, and host kernel baseline metadata.
    Version,
    /// Load compiled eBPF ELF objects through the live Linux kernel BPF verifier and dump manifest JSON.
    EbpfAudit {
        /// Path to the compiled eBPF ELF object (`dae-ebpf-tc`, `dae-ebpf-xdp`, or `dae-ebpf-trace`).
        #[arg(long)]
        object: PathBuf,
        /// Skip overriding `PARAM` / `EVENT_RATE` globals (for standalone `xdp` / `trace` objects).
        #[arg(long, default_value_t = false)]
        no_globals: bool,
    },
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_target(false)
        .compact()
        .init();
    dae_outbound::ensure_aws_lc_crypto_provider();

    let cli = Cli::parse();
    match cli.command {
        Command::Version => match dae_control::check_host_kernel_baseline() {
            Ok((maj, min, pat)) => {
                let uring_info = match dae_uring::UringCapabilities::probe() {
                    Ok(c) => format!(
                        "single_issuer={},pbuf_ring={},send_zc={},ktls={},zcrx={:?}",
                        c.has_single_issuer, c.has_pbuf_ring, c.has_send_zc, c.has_ktls, c.zcrx
                    ),
                    Err(e) => format!("unavailable({e})"),
                };
                println!(
                    "dae-rs {} (allocator=mimalloc-v3, crypto=aws-lc-rs, kernel={maj}.{min}.{pat}, uring=[{uring_info}])",
                    env!("CARGO_PKG_VERSION")
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Validate {
            config,
            geodata_dirs,
            check_permissions,
        } => match validate_config_on_disk(&config, &geodata_dirs, check_permissions) {
            Ok((cfg, epoch)) => {
                println!(
                    "validation OK: `{}` ({} groups, {} nodes, {} compact kernel rules, {} merged LPM bitmaps)",
                    config.display(),
                    cfg.groups.len(),
                    cfg.nodes.len(),
                    epoch.compact_rules.len(),
                    epoch.bitmap_pool.len()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("validation failed: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Export {
            config,
            output,
            geodata_dirs,
        } => match validate_config_on_disk(&config, &geodata_dirs, false) {
            Ok((_, epoch)) => {
                let bytes = epoch.domain_matcher.to_snapshot_bytes();
                if let Some(parent) = output.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = std::fs::create_dir_all(parent);
                }
                match std::fs::write(&output, &bytes) {
                    Ok(()) => {
                        println!(
                            "exported Dredge SIMD matcher snapshot ({} bytes) -> `{}`",
                            bytes.len(),
                            output.display()
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("failed to write snapshot `{}`: {e}", output.display());
                        ExitCode::FAILURE
                    }
                }
            }
            Err(err) => {
                eprintln!("export compile failed: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Reload { pid_file, pid } => send_daemon_signal(&pid_file, pid, Signal::HUP, "reload"),
        Command::Suspend { pid_file, pid } => {
            send_daemon_signal(&pid_file, pid, Signal::USR1, "suspend/resume")
        }
        Command::Trace {
            object,
            duration_secs,
        } => {
            let rt = match build_tokio_runtime() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("tokio runtime init failed: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match rt.block_on(run_skb_drop_trace(
                &object,
                Duration::from_secs(duration_secs.max(1)),
            )) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("trace failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Bench { rules, iterations } => match run_microbenchmarks(rules, iterations) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("bench failed: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Run {
            config,
            bpf_dir,
            geodata_dirs,
            persist_dir,
            pid_file,
            disable_permission_check,
        } => {
            let rt = match build_tokio_runtime() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("tokio runtime init failed: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let opts = RunDaemonOptions {
                config_path: config,
                bpf_dir,
                geodata_dirs,
                persist_dir,
                pid_file,
                check_permissions: !disable_permission_check,
            };
            match rt.block_on(daemon::run_daemon(opts)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("dae-rs fatal error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::EbpfAudit { object, no_globals } => {
            match dae_control::verify_bpf_object_file(&object, !no_globals) {
                Ok(report) => match serde_json::to_string_pretty(&report) {
                    Ok(json) => {
                        println!("{json}");
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!("json serialization failed: {err}");
                        ExitCode::FAILURE
                    }
                },
                Err(err) => {
                    eprintln!("ebpf-audit failed: {err}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn build_tokio_runtime() -> Result<tokio::runtime::Runtime, std::io::Error> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
}

fn send_daemon_signal(
    pid_file: &Path,
    explicit_pid: Option<i32>,
    sig: Signal,
    action_name: &str,
) -> ExitCode {
    let raw_pid = match explicit_pid {
        Some(p) => p,
        None => match std::fs::read_to_string(pid_file)
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
        {
            Some(p) => p,
            None => {
                eprintln!(
                    "failed to read daemon PID from `{}` (pass `--pid <PID>` or check if `dae-rs` is running)",
                    pid_file.display()
                );
                return ExitCode::FAILURE;
            }
        },
    };
    let Some(pid) = Pid::from_raw(raw_pid) else {
        eprintln!("invalid PID `{raw_pid}`");
        return ExitCode::FAILURE;
    };
    match kill_process(pid, sig) {
        Ok(()) => {
            println!("sent {sig:?} ({action_name}) to dae-rs PID {raw_pid}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("failed to signal PID {raw_pid}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_microbenchmarks(rule_count: usize, iterations: usize) -> Result<(), String> {
    let rules = rule_count.clamp(16, 1024);
    let iters = iterations.max(1000);

    // 1. Dredge SIMD + Reverse-Label Domain Matcher vs Naive Linear Matching
    let mut specs = Vec::with_capacity(rules);
    for i in 0..rules {
        let kind = match i % 4 {
            0 => DomainMatchKind::Suffix,
            1 => DomainMatchKind::Full,
            2 => DomainMatchKind::Keyword,
            _ => DomainMatchKind::Regex,
        };
        let pat = match kind {
            DomainMatchKind::Suffix => format!("svc-{i}.prod.cloud.net"),
            DomainMatchKind::Full => format!("edge-{i}.api.example.com"),
            DomainMatchKind::Keyword => format!("cdn-cluster-{i}"),
            DomainMatchKind::Regex => format!(r"^node-[0-9]+-shard-{i}\.edge\.io$"),
            DomainMatchKind::Geosite => unreachable!(),
        };
        specs.push((i, kind, pat));
    }

    let compile_t0 = Instant::now();
    let matcher = FusedDomainMatcher::compile(
        specs.iter().map(|(i, k, p)| (*i, *k, p.as_str())),
    )
    .map_err(|e| e.to_string())?;
    let compile_dur = compile_t0.elapsed();

    let snap = matcher.to_snapshot_bytes();
    let snap_t0 = Instant::now();
    let _restored =
        FusedDomainMatcher::from_snapshot_bytes(&snap).map_err(|e| e.to_string())?;
    let restore_dur = snap_t0.elapsed();

    let probes: [&[u8]; 4] = [
        b"sub.svc-128.prod.cloud.net",
        b"edge-257.api.example.com",
        b"us-west-cdn-cluster-330.akamaized.net",
        b"node-42-shard-511.edge.io",
    ];
    let mut scratch = matcher.alloc_scratch();
    let mut hit_acc = 0u64;
    let dom_t0 = Instant::now();
    for i in 0..iters {
        let bits = matcher.match_domain(probes[i & 3], &mut scratch);
        hit_acc = hit_acc.wrapping_add(u64::from(bits.words[0]) ^ u64::from(bits.words[4]));
    }
    let dom_dur = dom_t0.elapsed();

    // 2. 128-bit Merged Multi-Rule LPM Trie (1 lookup -> 1,024-rule bitmap) vs N linear CIDR checks
    let mut cidrs = Vec::with_capacity(rules);
    let mut lpm_builder = MergedIpLpmBuilder::default();
    for i in 0..rules {
        let b1 = ((i >> 2) & 0xff) as u8;
        let plen = 16 + ((i % 9) as u8);
        let cidr = IpCidr::parse(&format!("10.{b1}.0.0/{plen}")).map_err(|e| e.to_string())?;
        cidrs.push(cidr);
        lpm_builder.add_cidr(i, cidr);
    }
    let mut pool_builder = BitmapPoolBuilder::default();
    let lpm = lpm_builder
        .compile(&mut pool_builder)
        .map_err(|e| e.to_string())?;
    let pool = pool_builder.finish();

    let probe_ip = IpAddr::V4(Ipv4Addr::new(10, 42, 128, 7));
    let lpm_t0 = Instant::now();
    for _ in 0..iters {
        let b = lpm.lookup(probe_ip, &pool);
        hit_acc = hit_acc.wrapping_add(u64::from(b.words[0]));
    }
    let lpm_dur = lpm_t0.elapsed();

    let naive_t0 = Instant::now();
    for _ in 0..iters {
        let mut c = 0u64;
        for cidr in &cidrs {
            if cidr.contains(probe_ip) {
                c += 1;
            }
        }
        hit_acc = hit_acc.wrapping_add(c);
    }
    let naive_dur = naive_t0.elapsed();

    let dom_ns = (dom_dur.as_nanos() as f64) / (iters as f64);
    let lpm_ns = (lpm_dur.as_nanos() as f64) / (iters as f64);
    let naive_ns = (naive_dur.as_nanos() as f64) / (iters as f64);

    println!("=== dae-rs Microbenchmark ({rules} rules, {iters} lookups, checksum={hit_acc}) ===");
    println!(
        "  Dredge SIMD Domain Matcher : compile={compile_dur:?}, snapshot_cold_restore={restore_dur:?} ({} KiB)",
        snap.len() / 1024
    );
    println!(
        "  Domain Lookup Latency      : {dom_ns:.1} ns/op ({:.2} M ops/s across Suffix+Full+Keyword+Regex)",
        1000.0 / dom_ns
    );
    println!(
        "  Merged 128-bit LPM Lookup  : {lpm_ns:.1} ns/op ({:.2} M ops/s, {} merged trie prefixes, {} dedup bitmaps)",
        1000.0 / lpm_ns,
        lpm.entries.len(),
        pool.len()
    );
    println!(
        "  Naive Per-Rule CIDR Loop   : {naive_ns:.1} ns/op -> Merged LPM speedup = {:.1}x",
        naive_ns / lpm_ns.max(0.1)
    );

    // 3. v2.0 GeoSite-scale 50,000-domain DAEDOM02 (ZorFuseFilter16 + PtrHashMphf) benchmark
    const GEOSITE_N: usize = 50_000;
    let mut geo_domains = Vec::with_capacity(GEOSITE_N);
    for i in 0..GEOSITE_N {
        geo_domains.push(format!("edge-{i:05}.svc-{}.cloud.net", i & 127));
    }
    let geo_t0 = Instant::now();
    let geo_matcher = FusedDomainMatcher::compile(
        geo_domains
            .iter()
            .enumerate()
            .map(|(i, d)| (i % 256, DomainMatchKind::Full, d.as_str())),
    )
    .map_err(|e| e.to_string())?;
    let geo_compile_dur = geo_t0.elapsed();
    let geo_snap = geo_matcher.to_snapshot_bytes();
    let neg_probe = b"definitely-absent.example-miss.invalid";
    let pos_probe = geo_domains[12_345].as_bytes();
    let mut geo_sc = geo_matcher.alloc_scratch();
    let geo_q_t0 = Instant::now();
    for i in 0..iters {
        // 95% negative queries pruned by L1/L2 ZorFuseFilter16 + 5% positive PtrHashMphf hits.
        let q = if i % 20 == 0 { pos_probe } else { neg_probe };
        let bits = geo_matcher.match_domain(q, &mut geo_sc);
        hit_acc = hit_acc.wrapping_add(u64::from(bits.words[0]));
    }
    let geo_q_ns = (geo_q_t0.elapsed().as_nanos() as f64) / (iters as f64);
    println!(
        "  DAEDOM02 50k GeoSite       : compile={geo_compile_dur:?}, snap={} KiB ({:.1} B/key), 95%neg/5%pos={geo_q_ns:.1} ns/op ({:.2} M ops/s)",
        geo_snap.len() / 1024,
        (geo_snap.len() as f64) / (GEOSITE_N as f64),
        1000.0 / geo_q_ns.max(0.1)
    );

    // 4. v2.0 Krapivin (2025) ArenaConnFunnel 92% load-factor benchmark (241,172 / 262,144 slots)
    let arena = DaeArena::new_anonymous_for_test().map_err(|e| e.to_string())?;
    let target_flows: usize = (dae_abi::CONN_FUNNEL_SLOTS * 92) / 100;
    let mut total_ins_probes = 0u64;
    let mut max_ins_probes = 0u32;
    let mut sample_keys = Vec::with_capacity(4096);
    for i in 0..target_flows {
        let key = dae_abi::TuplesKey {
            sip: dae_abi::Ip6AddrBytes::from_ipv4_be(u32::to_be(0x0a00_0000 | (i as u32))),
            dip: dae_abi::Ip6AddrBytes::from_ipv4_be(u32::to_be(0xc633_6401)),
            sport_be: u16::to_be((10000 + (i % 50000)) as u16),
            dport_be: u16::to_be(443),
            l4proto: 6,
            pad: [0; 3],
        };
        let st = dae_abi::ConnState {
            meta: dae_abi::RoutingMeta::published(2, 0, 0, 0),
            ..dae_abi::ConnState::default()
        };
        let (ok, probes) = arena.upsert_conn_with_probes(&key, &st, 1_000, 300_000);
        if ok {
            total_ins_probes += u64::from(probes);
            max_ins_probes = max_ins_probes.max(u32::from(probes));
        }
        if (i & 63) == 0 && sample_keys.len() < 4096 {
            sample_keys.push(key);
        }
    }
    let funnel_t0 = Instant::now();
    let sample_len = sample_keys.len().max(1);
    for i in 0..iters {
        if let Some((_, st)) = arena.lookup_conn(&sample_keys[i % sample_len]) {
            hit_acc = hit_acc.wrapping_add(u64::from(st.meta.outbound));
        }
    }
    let funnel_ns = (funnel_t0.elapsed().as_nanos() as f64) / (iters as f64);
    println!(
        "  Krapivin Funnel (92% load) : {target_flows}/{} flows, avg_probes={:.2}, max_probes={max_ins_probes}, lookup={funnel_ns:.1} ns/op ({:.2} M ops/s)",
        dae_abi::CONN_FUNNEL_SLOTS,
        (total_ins_probes as f64) / (target_flows as f64),
        1000.0 / funnel_ns.max(0.1)
    );

    // 5. v2.0 Discounted Thompson Sampling step-degradation cutover simulation
    let mut arm_a = DiscountedThompsonArm::new(0);
    let mut arm_b = DiscountedThompsonArm::new(0);
    let mut rng = SplitMix64::new(0xdaea_2026);
    for t in 0..40u64 {
        arm_a.observe_passive(t * 1000, Some(25.0), 0, 1, 0);
        arm_b.observe_passive(t * 1000, Some(42.0), 0, 1, 0);
    }
    let mut picked_b_after = 0usize;
    let post_rounds = 120usize;
    for t in 40..(40 + post_rounds as u64) {
        let now_ms = t * 1000;
        let ca = arm_a.sample_cost_ms(now_ms, 0, &mut rng);
        let cb = arm_b.sample_cost_ms(now_ms, 0, &mut rng);
        if cb < ca {
            picked_b_after += 1;
            arm_b.observe_passive(now_ms, Some(42.0), 0, 1, 0);
        } else {
            // Node A degrades sharply: 260ms + retransmission loss!
            arm_a.observe_passive(now_ms, Some(260.0), 2, 0, 1);
        }
    }
    println!(
        "  Discounted Thompson Bandit : post-degradation healthy arm B share = {picked_b_after}/{post_rounds} ({:.1}%)",
        (picked_b_after as f64) * 100.0 / (post_rounds as f64)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use arc_swap::ArcSwap;
    use dae_control::RoutingEpochManager;
    use dae_dns::DnsRouter;
    use dae_matcher::{CompiledRoutingEpoch, GeoDataLoader};
    use dae_outbound::{OutboundManager, load_all_nodes};
    use dae_syntax::DaeConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::mpsc;

    use crate::api::{ActiveRuntimeGeneration, DaemonSharedState, spawn_native_api_server};
    use crate::trace::KallsymsTable;

    #[test]
    fn kallsyms_parser_resolves_symbol_and_hex_offset() {
        let sample = "\
ffffffff81000000 T _stext
ffffffff81a41000 T kfree_skb_reason
ffffffff81a41200 T consume_skb
";
        let table = KallsymsTable::parse(sample);
        assert_eq!(
            table.symbolize(0xffff_ffff_81a4_1000),
            "kfree_skb_reason+0x0"
        );
        assert_eq!(
            table.symbolize(0xffff_ffff_81a4_1048),
            "kfree_skb_reason+0x48"
        );
        assert_eq!(table.symbolize(0xffff_ffff_81a4_1210), "consume_skb+0x10");
    }

    #[tokio::test]
    async fn native_api_auth_validate_and_group_selection_e2e() {
        let cfg_str = r#"
        global { auto_sniff_punt: false }
        api {
            enabled: true
            listen: '127.0.0.1:0'
            secret: 'super-secret-token'
        }
        node {
            'anytls://pw@127.0.0.1:8443/#HK-0'
            'hy2://pw@127.0.0.1:9443/#JP-1'
        }
        group {
            manual_grp {
                policy: select
            }
        }
        routing {
            domain(suffix: google.com) -> manual_grp
            fallback: direct
        }
        "#;
        let cfg = Arc::new(
            DaeConfig::parse_str(cfg_str).unwrap_or_else(|e| panic!("parse cfg: {e}")),
        );
        let mut geo = GeoDataLoader::new();
        let _compiled = CompiledRoutingEpoch::compile(&cfg, &mut geo)
            .unwrap_or_else(|e| panic!("compile: {e}"));
        let catalog = load_all_nodes(&cfg.nodes, &[], None, 0, 0, &[])
            .await
            .unwrap_or_else(|e| panic!("nodes: {e}"));
        let outbound_mgr = OutboundManager::build(&cfg.groups, &cfg.global, catalog, None)
            .unwrap_or_else(|e| panic!("outbound_mgr: {e}"));
        let dns_router = DnsRouter::compile(&cfg.dns, &mut geo, None)
            .unwrap_or_else(|e| panic!("dns_router: {e}"));

        let (op_tx, _op_rx) = mpsc::channel(8);
        let state = Arc::new(DaemonSharedState {
            started_at: Instant::now(),
            kernel_version: (6, 12, 121),
            config_path: PathBuf::from("/tmp/test-dae-rs.dae"),
            link_backend: "NetkitScrubNone".to_owned(),
            wan_ifaces: vec!["eth0".to_owned()],
            lan_ifaces: Vec::new(),
            suspended: AtomicBool::new(false),
            epoch_mgr: Arc::new(RoutingEpochManager::new()),
            generation: ArcSwap::from_pointee(ActiveRuntimeGeneration {
                config: Arc::clone(&cfg),
                raw_config_text: cfg_str.to_owned(),
                dns_router,
                outbound_mgr,
            }),
            bpf: None,
            arena: None,
            recent_events: Mutex::new(VecDeque::new()),
            op_tx,
        });

        let addr = spawn_native_api_server(cfg.api.clone(), Arc::clone(&state))
            .await
            .unwrap_or_else(|e| panic!("spawn_native_api_server: {e}"));

        // 1. Unauthenticated request to `/api/v1/version` -> 401 Unauthorized.
        let mut s1 = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        s1.write_all(b"GET /api/v1/version HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let mut r1 = String::new();
        s1.read_to_string(&mut r1)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(r1.starts_with("HTTP/1.1 401"), "expected 401, got: {r1}");

        // 2. Authenticated `GET /api/v1/version` -> 200 OK with `mimalloc-v3` & `aws-lc-rs`.
        let mut s2 = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        s2.write_all(
            b"GET /api/v1/version HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer super-secret-token\r\n\r\n",
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
        let mut r2 = String::new();
        s2.read_to_string(&mut r2)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(r2.starts_with("HTTP/1.1 200"), "expected 200, got: {r2}");
        assert!(r2.contains("mimalloc-v3") && r2.contains("aws-lc-rs"));

        // 3. `POST /api/v1/groups/manual_grp/selected` switches active member from 0 (`HK-0`) to 1 (`JP-1`)!
        let body = b"{\"index\":1}";
        let req3 = format!(
            "POST /api/v1/groups/manual_grp/selected HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer super-secret-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut s3 = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        s3.write_all(req3.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        s3.write_all(body).await.unwrap_or_else(|e| panic!("{e}"));
        let mut r3 = String::new();
        s3.read_to_string(&mut r3)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(r3.starts_with("HTTP/1.1 200"), "expected 200, got: {r3}");
        assert!(r3.contains("\"selected_index\":1"));
    }
}
