// SPDX-License-Identifier: AGPL-3.0-only
//! Build, supply-chain `-sys` whitelist audit, and kernel eBPF compilation orchestrator for `dae-rs`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::{Parser, Subcommand};
use serde::Deserialize;

/// The ONLY native C/ASM `links` crates permitted in the active Linux dependency graph:
/// - `libmimalloc-sys`: mimalloc v3 global allocator
/// - `aws-lc-sys` (+ `aws-lc-rs` duplicate-link guard): AWS-LC cryptography backend
const ALLOWED_NATIVE_LINKS_PACKAGES: &[&str] = &["aws-lc-rs", "aws-lc-sys", "libmimalloc-sys"];

/// Pure-Rust crates whose crate name ends in `-sys` (`links == None`, zero C/ASM code):
/// - `linux-raw-sys`: auto-generated pure-Rust Linux UAPI constants used by `rustix`.
const ALLOWED_PURE_RUST_SYS_NAMED: &[&str] = &["linux-raw-sys"];

#[derive(Debug, Parser)]
#[command(name = "xtask", about = "dae-rs developer & CI automation")]
struct Cli {
    #[command(subcommand)]
    cmd: XtaskCmd,
}

#[derive(Debug, Subcommand)]
enum XtaskCmd {
    /// Enforce the strict native `-sys` / `links` dual-whitelist (`libmimalloc-sys` + `aws-lc-sys`).
    CheckDeps,
    /// Build all `#![no_std]` Rust eBPF binaries (`dae-ebpf-tc`, `dae-ebpf-xdp`, `dae-ebpf-trace`) into `target/bpf/`.
    BuildEbpf {
        /// Target BPF endianness (`bpfel-unknown-none` or `bpfeb-unknown-none`).
        #[arg(long, default_value = "bpfel-unknown-none")]
        target: String,
    },
    /// Build eBPF + `dae-rs` and verify all BPF programs/maps against the live host Linux >= 6.12 LTS+ kernel verifier.
    VerifyEbpf {
        #[arg(long, default_value = "bpfel-unknown-none")]
        target: String,
    },
}

#[derive(Debug, Deserialize)]
struct CargoMetadata {
    packages: Vec<MetadataPackage>,
}

#[derive(Debug, Deserialize)]
struct MetadataPackage {
    name: String,
    version: String,
    links: Option<String>,
}

fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "failed to locate workspace root from crates/xtask".to_owned())
}

fn detect_host_triple() -> Result<String, String> {
    let out = Command::new("rustc")
        .arg("-vV")
        .output()
        .map_err(|e| format!("failed to run `rustc -vV`: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(host) = line.strip_prefix("host: ") {
            return Ok(host.trim().to_owned());
        }
    }
    Err("could not parse `host:` from `rustc -vV`".to_owned())
}

fn check_deps(root: &Path) -> Result<(), String> {
    let host_triple = detect_host_triple()?;

    // 1. Query exact active packages for the Linux target (evaluates `cfg(...)` accurately so wasm/windows-only edges are excluded).
    let tree_out = Command::new("cargo")
        .args([
            "tree",
            "--workspace",
            "--prefix",
            "none",
            "--target",
            &host_triple,
        ])
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed to run `cargo tree`: {e}"))?;
    if !tree_out.status.success() {
        return Err(format!(
            "`cargo tree` failed: {}",
            String::from_utf8_lossy(&tree_out.stderr)
        ));
    }

    let mut active_name_ver = BTreeSet::new();
    for line in String::from_utf8_lossy(&tree_out.stdout).lines() {
        let mut parts = line.split_whitespace();
        if let (Some(name), Some(ver_raw)) = (parts.next(), parts.next())
            && let Some(ver) = ver_raw.strip_prefix('v')
        {
            active_name_ver.insert((name.to_owned(), ver.to_owned()));
        }
    }

    // 2. Cross-reference with `cargo metadata` to inspect `links` attributes on every active crate.
    let meta_out = Command::new("cargo")
        .args([
            "metadata",
            "--format-version=1",
            "--filter-platform",
            &host_triple,
        ])
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed to run `cargo metadata`: {e}"))?;
    if !meta_out.status.success() {
        return Err(format!(
            "`cargo metadata` failed: {}",
            String::from_utf8_lossy(&meta_out.stderr)
        ));
    }

    let meta: CargoMetadata = serde_json::from_slice(&meta_out.stdout)
        .map_err(|e| format!("failed to parse `cargo metadata` JSON: {e}"))?;
    let pkg_map: BTreeMap<(String, String), &MetadataPackage> = meta
        .packages
        .iter()
        .map(|p| ((p.name.clone(), p.version.clone()), p))
        .collect();

    let mut approved_native = BTreeSet::new();
    let mut violations = Vec::new();

    for key in &active_name_ver {
        let Some(pkg) = pkg_map.get(key) else {
            continue;
        };
        if pkg.links.is_some() {
            if ALLOWED_NATIVE_LINKS_PACKAGES.contains(&pkg.name.as_str()) {
                approved_native.insert(format!("{}@{}", pkg.name, pkg.version));
            } else {
                violations.push(format!(
                    "{}@{} (links={:?})",
                    pkg.name, pkg.version, pkg.links
                ));
            }
        } else if pkg.name.ends_with("-sys")
            && !ALLOWED_PURE_RUST_SYS_NAMED.contains(&pkg.name.as_str())
        {
            violations.push(format!("{}@{} (unapproved -sys crate)", pkg.name, pkg.version));
        }
    }

    if !violations.is_empty() {
        return Err(format!(
            "forbidden native `-sys` / `links` dependencies detected on {host_triple}: {violations:?}"
        ));
    }

    println!(
        "check-deps OK ({host_triple}): {} active packages audited; native `links` strictly limited to: {:?}",
        active_name_ver.len(),
        approved_native
    );
    Ok(())
}

fn build_ebpf(root: &Path, target: &str) -> Result<(), String> {
    let ebpf_dir = root.join("ebpf");
    let out_dir = root.join("target").join("bpf");
    std::fs::create_dir_all(&out_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;

    let host_triple = detect_host_triple()?;
    let raw_arch = host_triple.split('-').next().unwrap_or("x86_64");
    let bpf_arch = if raw_arch.starts_with("riscv64") {
        "riscv64"
    } else {
        raw_arch
    };
    let encoded_rustflags = format!(
        "--cfg=bpf_target_arch=\"{bpf_arch}\"\x1f-Cdebuginfo=2\x1f-Clink-arg=--btf"
    );

    let status = Command::new("cargo")
        .arg("+nightly")
        .args([
            "build",
            "--workspace",
            "--release",
            &format!("--target={target}"),
            "-Z",
            "build-std=core",
        ])
        .env("CARGO_ENCODED_RUSTFLAGS", encoded_rustflags)
        .env_remove("RUSTC")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .current_dir(&ebpf_dir)
        .status()
        .map_err(|e| format!("failed to invoke `cargo +nightly` for ebpf workspace: {e}"))?;

    if !status.success() {
        return Err(format!("eBPF build failed with status {status}"));
    }

    for bin in ["dae-ebpf-tc", "dae-ebpf-xdp", "dae-ebpf-trace"] {
        let src = ebpf_dir.join("target").join(target).join("release").join(bin);
        if src.exists() {
            let dst = out_dir.join(format!("{bin}.bpf.o"));
            std::fs::copy(&src, &dst)
                .map_err(|e| format!("failed to copy {} -> {}: {e}", src.display(), dst.display()))?;
            println!("built {}", dst.display());
        }
    }
    Ok(())
}

fn verify_ebpf(root: &Path, target: &str) -> Result<(), String> {
    build_ebpf(root, target)?;
    let status = Command::new("cargo")
        .args(["build", "--bin", "dae-rs"])
        .current_dir(root)
        .status()
        .map_err(|e| format!("failed to build `dae-rs`: {e}"))?;
    if !status.success() {
        return Err(format!("`cargo build --bin dae-rs` failed with {status}"));
    }

    let bin = root.join("target").join("debug").join("dae-rs");
    let bpf_dir = root.join("target").join("bpf");
    let cases = [
        ("dae-ebpf-tc.bpf.o", false),
        ("dae-ebpf-xdp.bpf.o", true),
        ("dae-ebpf-trace.bpf.o", true),
    ];
    for (obj_name, no_globals) in cases {
        let obj_path = bpf_dir.join(obj_name);
        let mut cmd = Command::new("sudo");
        cmd.arg(&bin).arg("ebpf-audit").arg("--object").arg(&obj_path);
        if no_globals {
            cmd.arg("--no-globals");
        }
        let st = cmd
            .status()
            .map_err(|e| format!("failed to invoke `sudo dae-rs ebpf-audit` for {obj_name}: {e}"))?;
        if !st.success() {
            return Err(format!("live kernel BPF verifier audit failed for {obj_name}"));
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = workspace_root().and_then(|root| match cli.cmd {
        XtaskCmd::CheckDeps => check_deps(&root),
        XtaskCmd::BuildEbpf { target } => build_ebpf(&root, &target),
        XtaskCmd::VerifyEbpf { target } => verify_ebpf(&root, &target),
    });

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask error: {err}");
            ExitCode::FAILURE
        }
    }
}
