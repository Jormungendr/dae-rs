# dae-rs

100% Pure-Rust Linux `>= 6.6 LTS` eBPF (`TCX` / `netkit` / `SOCKHASH`) transparent proxy engine, licensed under `AGPL-3.0-only` (userspace) and `MIT OR GPL-2.0-only` (`#![no_std]` kernel eBPF & `dae-abi`).

## Supply-Chain & Architecture Invariants

- **Zero C/C++ / Runtime Clang**: Kernel eBPF programs (`ebpf/dae-ebpf-{common,tc,xdp,trace}`) compile directly from `#![no_std]` Rust via `rustc +nightly -Z build-std=core --target bpfel-unknown-none` + `bpf-linker` and load via pure-Rust `aya 0.16`.
- **Strict Native Dual-Whitelist**: Enforced by `cargo xtask check-deps` and `deny.toml` — only `libmimalloc-sys` (`mimalloc v3` global allocator) and `aws-lc-sys` (`aws-lc-rs` exclusive cryptography provider for `rustls`, `quinn`, and QUIC Initial sniffing) are permitted native `links` crates.
- **Linux `>= 6.6 LTS` Kernel Dataplane**:
  - 100% fd-based `TCX` (`BPF_LINK_TYPE_TCX`) + `bpf_loop` over 64-byte cacheline `CompactRule`s + 1-shot 128-bit **Merged Multi-Rule LPM Trie** bitmaps + 2-slot atomic hot reload (`ACTIVE_ROUTING_EPOCH`).
  - Pure-Rust RTNETLINK isolated `daens` namespace + `netkit` L2 (`NETKIT_SCRUB_NONE`, `veth` fallback on 6.6) + 3-tier TCP relay (`SOCKHASH` `FAST_SOCK` kernel zero-copy offload -> `splice(2)` 256 KiB pipes -> `64 KiB` aligned userspace buffer).
- **Dredge SIMD + Zephrys `BumpArena`**:
  - Userspace domain matching (`full` / `suffix` / `keyword` / `regex` / `geosite`) compiles into `dredge` Teddy SIMD + `dredge-chimera` automatons with CRC32-verified binary `.snap` cold-start snapshots (`dae-rs export`).
  - Allocation-free TLS (multi-record fragmented ClientHello), HTTP `Host:`, and QUIC v1/v2/Draft-29 Initial SNI sniffer backed by `BumpArena`.
- **Focused Modern Outbound Protocols**:
  - `Direct` (`SO_MARK`, `MPTCP`), `Block`, `AnyTLS` (multiplexed TLS 1.3, `PaddingScheme`, `cmdUpdatePaddingScheme`, `tls_fragment`, `UoT`), `Hysteria2` (`hy2://` QUIC, zero-alloc Salamander XOR socket, HTTP/3 `/auth` status `233`, `BBRv1` / `BBRv3` / `Brutal` congestion controllers, RFC 9221 fragmented UDP), and `ProxyChain` (`hop1 -> hop2`).

## Quick Start

```bash
# 1. Audit native -sys / links dependency dual-whitelist
cargo xtask check-deps

# 2. Build #![no_std] Rust eBPF ELF objects and verify on live Linux >= 6.6 kernel BPF verifier
cargo xtask verify-ebpf

# 3. Validate a .dae configuration offline
cargo run --release --bin dae-rs -- validate -c example.dae

# 4. Run Dredge SIMD + 128-bit Merged LPM microbenchmarks
cargo run --release --bin dae-rs -- bench

# 5. Run full workspace test suite (including live kernel BPF_PROG_TEST_RUN, netkit/daens, AnyTLS & Hysteria2 E2E)
cargo test --workspace --release
```
