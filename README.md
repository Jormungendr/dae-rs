<div align="center">

# `dae-rs`

**Zero-Syscall · Pure-Rust · Linux `>= 6.12 LTS+` eBPF / Arena / `io_uring` Transparent Proxy Engine**

**零系统调用 · 纯 Rust · Linux `>= 6.12 LTS+` eBPF / Arena / `io_uring` 透明代理引擎**

<p>
  <a href="https://github.com/Jormungendr/dae-rs"><img src="https://img.shields.io/badge/version-2.0.0-0ea5e9?style=for-the-badge&logo=rust&logoColor=white" alt="Version 2.0.0"></a>
  <img src="https://img.shields.io/badge/Rust-1.98%2B%20(Edition%202024)-dea584?style=for-the-badge&logo=rust&logoColor=white" alt="Rust 1.98+">
  <img src="https://img.shields.io/badge/Linux-%E2%89%A5%206.12%20LTS%2B-fcc624?style=for-the-badge&logo=linux&logoColor=black" alt="Linux >= 6.12 LTS+">
  <img src="https://img.shields.io/badge/eBPF-%23!%5Bno__std%5D%20TCX%20%2B%20Arena-10b981?style=for-the-badge" alt="eBPF TCX + Arena">
  <img src="https://img.shields.io/badge/Crypto-aws--lc--rs-ff9900?style=for-the-badge&logo=amazonaws&logoColor=white" alt="aws-lc-rs">
  <img src="https://img.shields.io/badge/Allocator-mimalloc%20v3-6366f1?style=for-the-badge" alt="mimalloc v3">
  <img src="https://img.shields.io/badge/License-AGPL--3.0%20%7C%20MIT%20OR%20GPL--2.0-8b5cf6?style=for-the-badge" alt="Dual License">
</p>

<p>
  <b><a href="#english">English</a></b> &nbsp;·&nbsp; <b><a href="#简体中文">简体中文</a></b>
  <br>
  <sub>
    <a href="#architecture">Architecture</a> ·
    <a href="#benchmarks">Benchmarks</a> ·
    <a href="#kernel-compat">Kernel Compat (OpenWrt arm64)</a> ·
    <a href="#quick-start">Quick Start</a> ·
    <a href="#api">Native API</a>
  </sub>
</p>

</div>

---

<a id="architecture"></a>

```mermaid
flowchart TB
    subgraph Kernel["Kernel Space — #![no_std] Rust eBPF (MIT OR GPL-2.0-only)"]
        XDP["xdp.frags Multi-Buffer Fastpath\n(XDP_HDR_BUF + bpf_xdp_load_bytes)"]
        TCX["TCX (BPF_LINK_TYPE_TCX)\n128-bit Merged LPM + bpf_loop 64B CompactRule"]
        CG["cgroup/connect* · sendmsg* · recvmsg*\ndae_sock_ops · dae_proxy_sk_msg (PROXY_SOCKHASH)"]
        NETNS["daens + netkit (NETKIT_SCRUB_NONE)\nIFF_NOARP + Unicast Spoofed Reply Route"]
        TRACE["kfree_skb Drop Tracer\n(/proc/kallsyms Symbolized)"]
    end

    subgraph Arena["48 MiB · 4 GiB-Aligned Shared Memory (BPF_MAP_TYPE_ARENA)"]
        SB["Superblock & 2-Slot Atomic Epoch\n(Slot 0 / Slot 1 Hot Reload)"]
        DOM["ArenaDomainFunnel\n(Lock-Free Seqlock DNS -> Bitmap)"]
        CONN["ArenaConnFunnel (262,144 slots)\nKrapivin (2025) Funnel Hashing"]
        COOK["ArenaCookieFunnel (32,768 slots)\n& OutboundTelemetrySlot[4096]"]
    end

    subgraph User["Userspace — Pure Rust (AGPL-3.0-only · mimalloc v3 · aws-lc-rs)"]
        MATCH["DAEDOM02 Domain Engine\n(ZorFuseFilter16 + PtrHash CacheLineEF\n+ SymbolicDerivDfa + dredge SIMD)"]
        DNS["Two-Phase DNS Router\n(BumpArena SWAR Sniffer +\nDnsUpstreamTransportHook Proxy DNS)"]
        URING["dae-uring Engine (rustix)\n(SINGLE_ISSUER · PBUF_RING · RECV_MULTISHOT\n· SEND_ZC · kTLS · 6.15+ ZCRX Probe · quinn-proto)"]
        BANDIT["Passive Bandit Selector\n(Default: Discounted Thompson · EXP3-IX\n· Sub-RTT Exploration Fallback)"]
        OUT["Modern Outbound Stack\n(Direct · Block · AnyTLS · Hysteria2\nStride-Aware Salamander GSO/GRO · ProxyChain)"]
        API["Native HTTP/1.1 REST API\n(/api/v1/* · SIGHUP · SIGUSR1)"]
    end

    XDP <-->|"addr_space_cast"| CONN
    TCX <-->|"Zero-Syscall Read"| DOM
    TCX <-->|"cmpxchg_64 (or HashMap fallback)"| CONN
    CG <-->|"srtt_us / retrans / SO_COOKIE"| COOK
    TCX -->|"Direct / FIB / sk_assign"| NETNS
    NETNS -->|"TPROXY / Redirect"| URING
    DNS -->|"Seqlock Write (0 Syscalls)"| DOM
    MATCH --> DNS
    COOK -->|"500ms Passive Delta Harvest"| BANDIT
    BANDIT --> OUT
    URING --> OUT
    API --> SB
```

---

<a id="english"></a>

## English

**`dae-rs`** is a from-scratch, **100% pure-Rust** rewrite of [dae](https://github.com/daeuniverse/dae) targeting **Linux `>= 6.12 LTS+`**. Designed around zero-syscall shared kernel memory (`BPF_MAP_TYPE_ARENA`), 2025–2026 data-structure breakthroughs (Krapivin Funnel Hashing, `ZorFuseFilter16`, `PtrHash`, Brzozowski derivative DFAs), pure-Rust `io_uring`, and passive telemetry-driven **Discounted Thompson Sampling**, `dae-rs` eliminates GC pauses, runtime `clang` toolchains, legacy proxy bloat, and unnecessary active-probe traffic.

### Core Highlights & Supply-Chain Invariants

- **Zero C/C++ Runtime Toolchain & Zero Legacy BPF Libraries**: All kernel eBPF programs (`ebpf/dae-ebpf-{common,tc,xdp,trace}`) compile directly from `#![no_std]` Rust via `rustc +nightly -Z build-std=core` + `bpf-linker` and load via pure-Rust `aya 0.16`. No `libbpf-sys`, no `liburing`, no runtime `clang`.
- **Strict Native Dual-Whitelist**: Audited continuously by `cargo xtask check-deps` and `deny.toml` — across 130 active Linux packages, native `links` crates are strictly restricted to:
  - `libmimalloc-sys` (`mimalloc v3` global allocator)
  - `aws-lc-sys` / `aws-lc-rs` (exclusive crypto/TLS/QUIC provider for `rustls`, `quinn`, and QUIC Initial decryption)
- **Strict Safety Discipline**: Workspace-wide `unsafe_code = "deny"`, `unsafe_op_in_unsafe_fn = "forbid"`, and `clippy::{unwrap_used, expect_used, dbg_macro, todo} = "deny"`. Narrow `#[expect(unsafe_code, reason = "...")]` opt-ins are confined strictly to low-level `mmap`/`io_uring`/`SYS_bpf` boundaries.
- **2-Slot Atomic Hot Reload**: `SIGHUP` or `POST /api/v1/operations/reload` validates, compiles, and stages the new epoch into the inactive BPF slot (`ACTIVE_ROUTING_EPOCH` / `ArenaSuperblock`) with zero packet drops.

### 2025–2026 Kernel & Algorithmic Breakthroughs

| Pillar | What `dae-rs` v2.0 Implements |
| --- | --- |
| **`BPF_MAP_TYPE_ARENA` Shared VM** | `48 MiB` (`12,288` pages), 4 GiB-aligned `MAP_NORESERVE` + `MAP_FIXED` region pre-faulted on Pages `1..N` (Page `0` guard page) before `BPF_PROG_LOAD`. DNS resolutions publish straight into kernel-visible Seqlock pages with **zero `bpf()` syscalls**. |
| **Krapivin (2025) Funnel Hashing** | Non-greedy layered open-addressing conntrack (`ArenaConnFunnel`, `262,144` slots) & cookie table (`ArenaCookieFunnel`, `32,768` slots) driven by `O(1)`-state `bpf_loop(8, ...)`, compressing tail-latency spikes even above `90%` load (`avg_probes = 2.15`, `max_probes = 7`). |
| **`DAEDOM02` Domain Engine** | Combines a 16-bit 3-wise segmented **`ZorFuseFilter16`** for L1/L2 negative pruning, Groot Koerkamp (2025) **`PtrHash` MPHF** (`8-bit` Cuckoo pilots + `CacheLineEF`), Brzozowski tagged **`SymbolicDerivDfa`** (`SSSE3 pshufb` monoid acceleration), and **`dredge` Teddy SIMD** / `dredge-chimera` fallback. Exports CRC32-verified `.snap` binaries restoring in **`36.7 µs`**. |
| **Pure-Rust `io_uring` (`dae-uring`)** | Backed 100% by `rustix::io_uring` + `rustix::mm`: `SINGLE_ISSUER \| COOP_TASKRUN \| DEFER_TASKRUN`, `4 KiB` / `32 KiB` **`PBUF_RING`**, **`IORING_RECV_MULTISHOT`**, dual-phase **`IORING_OP_SEND_ZC`** (`>= 8 KiB` with `IORING_CQE_F_NOTIF` lease tracking & `EOPNOTSUPP` fallback), **`UnbufferedClientConnection` `kTLS`**, Linux `6.15+` **`ZCRX`** probe, and sans-IO **`quinn-proto`** driver. |
| **`TCX` / `xdp.frags` / Local Short-Circuit** | Replaces legacy `clsact` with fd-based `TCX` (`BPF_LINK_TYPE_TCX`). Adds `xdp.frags` multi-buffer LAN fastpath (`XDP_HDR_BUF` + `bpf_xdp_load_bytes`), `cgroup/connect*` + `sendmsg*` + `recvmsg*` (`CgroupAttachMode::Single`), `dae_sock_ops` + `dae_proxy_sk_msg` (`PROXY_SOCKHASH`), `bpf_fib_lookup`, `bpf_sk_assign`, and `daens` + `netkit` (`NETKIT_SCRUB_NONE`, `IFF_NOARP` unicast spoofed-reply routing). |
| **Passive Bandits (Default: `thompson`)** | Replaces noisy periodic ping loops with passive telemetry-driven **Non-Stationary Discounted Thompson Sampling** (`thompson`, default when `policy:` is omitted): Normal-Inverse-Gamma posterior on `ln(max(rtt_ms, 0.5))` + Beta reliability with `45s` exponential half-life decay, fed by kernel `dae_sock_ops` (`srtt_us`, `retrans`) and QUIC path stats. Also ships **`exp3_ix`** and **Sub-RTT Exploration Fallback** (`dial_tcp_resilient` / `open_udp_resilient`). |
| **Focused Modern Protocols & Interop** | Ships **only** `Direct` (`SO_MARK`, `MPTCP`), `Block`, **`AnyTLS`** (multiplexed TLS 1.3, `PaddingScheme`, `cmdUpdatePaddingScheme`, `tls_fragment`, `UoT`), **`Hysteria2`** (`hy2://`), and **`ProxyChain`** (`hop1 -> hop2`). Features **Stride-Aware Salamander `UDP_SEGMENT` (GSO) / `UDP_GRO`** (`1` `aws_lc_rs::rand::fill` call per batch, zero-alloc in-place GRO decode), persistent HTTP/3 control stream (avoids `H3_CLOSED_CRITICAL_STREAM`), full RFC 9204 QPACK/Huffman `/auth` (`233`), `BBRv1`/`BBRv3`/`Brutal` CC, and spec-exact `[session_id:u32][packet_id:u16][frag_id:u8][frag_count:u8]` UDP datagrams. |
| **DNS-via-Proxy & SWAR Sniffing** | Two-phase DNS router with **`DnsUpstreamTransportHook`** so DNS queries honor routing rules (e.g., `dip(8.8.8.8) && dport(53) -> must_proxy`) instead of blindly bypassing via `control_plane_pid`. Zero-alloc `BumpArena` SWAR HTTP/TLS/QUIC Initial SNI sniffer. |

> **Reliability Note (Recent Fixes):** `dae-rs` skips `FAST_SOCK` `SOCKHASH` registration on direct TCP until `tcp_offload_redirect` propagates `redirect_skb` return values and EOF wakeups (preventing `CLOSE_WAIT` FD leaks), attaches `cgroup` programs with `CgroupAttachMode::Single` (`flags=0` for Linux `>= 5.7`), and configures `IFF_NOARP` + unicast default routes inside `daens` so spoofed DNS/UDP replies never stall on ARP or fail with `ENETUNREACH`.

<a id="benchmarks"></a>

### Benchmarks (`dae-rs bench`)

Measured on live **Linux `6.12.121` (`x86_64`, `release`, `mimalloc v3`)** with `512` mixed rules and `200,000` lookups:

| Workload | Result | Notes |
| --- | --- | --- |
| **`DAEDOM02` 50,000-Domain GeoSite** | **`150.3 ns/op` (`6.65 M ops/s`)** | `832 KiB` snapshot (`17.1 B/key`), compile `246.9 ms`, 95% neg / 5% pos |
| **Krapivin Funnel (`92%` Load Factor)** | **`60.6 ns/op` (`16.51 M ops/s`)** | `241,172 / 262,144` flows, **`avg_probes = 2.15`**, **`max_probes = 7`** |
| **512 Mixed Domain Rules (`Suffix+Full+KW+Regex`)** | **`480.7 ns/op` (`2.08 M ops/s`)** | `185 KiB` `.snap`, cold restore **`36.71 µs`** |
| **128-bit Merged Multi-Rule LPM** | **`331.4 ns/op` (`3.02 M ops/s`)** | `512` merged prefixes / dedup bitmaps (`1.3x` vs naive loop) |
| **Discounted Thompson Step-Degradation** | **`95.0%` (`114 / 120`)** | Traffic automatically shifted to healthy arm after `25 → 260 ms` + loss |

### Workspace Architecture

| Crate | Layer / License | Responsibility |
| --- | --- | --- |
| `crates/dae-abi` | Shared ABI · `MIT OR GPL-2.0-only` | `#![no_std]` layouts: `CompactRule`, `RuleBitmap`, `TuplesKey`, `48 MiB` Arena superblock/Funnel ABI |
| `crates/dae-arena` | Userspace · `AGPL-3.0-only` | 4 GiB-aligned `BPF_MAP_TYPE_ARENA` mmap manager, Seqlock DNS writer, Funnel hash & telemetry deltas |
| `crates/dae-uring` | Userspace · `AGPL-3.0-only` | Pure-Rust `io_uring` (`PBUF_RING`, `MULTISHOT`, `SEND_ZC`, `kTLS`, `ZCRX` probe, sans-IO `quinn-proto`) |
| `crates/dae-syntax` | Userspace · `AGPL-3.0-only` | `.dae` parser (`winnow`), `include` merger, strict protocol validator, `GroupPolicy::Thompson` default |
| `crates/dae-matcher` | Userspace · `AGPL-3.0-only` | `DAEDOM02` (`ZorFuseFilter16` + `PtrHashMphf` + `SymbolicDerivDfa` + `dredge`), 128-bit Merged LPM, GeoData |
| `crates/dae-dns` | Userspace · `AGPL-3.0-only` | Two-phase DNS router, `DnsUpstreamTransportHook`, optimistic cache, `BumpArena` SWAR TLS/HTTP/QUIC sniffer |
| `crates/dae-outbound` | Userspace · `AGPL-3.0-only` | `AnyTLS`, `Hysteria2` (Salamander GSO/GRO, `BBRv1`/`BBRv3`/`Brutal`), `ProxyChain`, `thompson`/`exp3_ix` bandits |
| `crates/dae-control` | Userspace · `AGPL-3.0-only` | Pure-Rust `aya` loader, `TCX`/`cgroup`/`sock_ops`/`sk_msg`/`XDP`, `daens`/`netkit` RTNETLINK, `splice` relay |
| `crates/dae-cli` | Binary · `AGPL-3.0-only` | `dae-rs` CLI, daemon orchestrator, telemetry harvester, Native REST API (`/api/v1/*`), `kfree_skb` tracer |
| `crates/xtask` | Tooling · `AGPL-3.0-only` | `check-deps` native whitelist audit, `#![no_std]` eBPF build, live verifier audit |
| `ebpf/dae-ebpf-{common,tc,xdp,trace}` | Kernel · `MIT OR GPL-2.0-only` | Shared `arena.rs` / packet parser, unified `TCX`/`cgroup`/`sock_ops`/`sk_msg`, `xdp.frags`, `kfree_skb` tracepoint |

<a id="kernel-compat"></a>

### Kernel Compatibility & OpenWrt `arm64`

| Environment | Status | Details |
| --- | --- | --- |
| **Linux `>= 6.12 LTS+` (`x86_64`, Debian `6.12.121`)** | **Full Support** | All `TCX`, `xdp.frags`, `cgroup`, `sock_ops`, `sk_msg`, `BPF_MAP_TYPE_ARENA` atomics (`lock +=`, `cmpxchg_64`), `PBUF_RING`, `RECV_MULTISHOT`, `SEND_ZC` verified live. |
| **Linux `>= 6.15+`** | **Enhanced** | Automatically enables `bpf_redirect_peer` on `NETKIT_SCRUB_NONE` and probes hardware header/data-split `io_uring ZCRX` (`IORING_REGISTER_ZCRX_IFQ`). |
| **Optional `kTLS` (`CONFIG_TLS` / `tls` module)** | **Auto-Probed** | Enabled when `setsockopt(SOL_TCP, TCP_ULP, "tls")` succeeds; otherwise falls back cleanly to userspace `rustls`. |
| **OpenWrt `arm64` Linux `6.12.103` (no arena `BPF_ATOMIC`)** | **Supported via cfg** | Some embedded/arm64 6.12 kernels reject `BPF_ATOMIC` (`lock +=` / `cmpxchg_64`) on `PTR_TO_ARENA`. Compile the eBPF workspace with `--cfg=bpf_no_arena_atomics`! |

When building eBPF objects for kernels that reject `BPF_ATOMIC` on `PTR_TO_ARENA`, pass `--cfg=bpf_no_arena_atomics`:

```bash
cd ebpf
CARGO_ENCODED_RUSTFLAGS="--cfg=bpf_target_arch=\"aarch64\"$'\x1f'--cfg=bpf_no_arena_atomics$'\x1f'-Cdebuginfo=2$'\x1f'-Clink-arg=--btf" \
  cargo +nightly build --workspace --release --target=bpfel-unknown-none -Z build-std=core
```

With `--cfg=bpf_no_arena_atomics` enabled:
- Single-writer / eBPF-reader **Seqlock `DAE_ARENA` paths remain 100% active** (zero-syscall DNS routing, superblock controls, liveness flags).
- `bpf_arena_atomic_add_u64` falls back to volatile load/add/store for approximate stat/telemetry counters.
- `bpf_arena_upsert_cookie_sc` / `bpf_arena_upsert_conn_sc` skip lockless new-slot insertion and return `false`, delegating safely to kernel-locked `COOKIE_PID` / `CONN_STATE` HashMaps.
- Default builds (without the cfg) retain full hardware arena atomics.

<a id="quick-start"></a>

### Quick Start

```bash
# 1. Audit strict native dual-whitelist (libmimalloc-sys + aws-lc-sys only)
cargo xtask check-deps

# 2. Build #![no_std] Rust eBPF ELF objects and verify on the live kernel BPF verifier
cargo xtask verify-ebpf

# 3. Inspect host kernel, allocator, crypto backend, and io_uring capabilities
cargo run --release --bin dae-rs -- version

# 4. Validate a .dae configuration offline
cargo run --release --bin dae-rs -- validate -c example.dae

# 5. Export a CRC32-verified DAEDOM02 domain snapshot (< 40 µs cold restore)
cargo run --release --bin dae-rs -- export -c example.dae -o /var/lib/dae-rs/domains.snap

# 6. Run v2.0 microbenchmarks (DAEDOM02 50k GeoSite, 92%-load Funnel, Thompson cutover)
cargo run --release --bin dae-rs -- bench

# 7. Run the full workspace release test suite (includes live-kernel BPF/Arena/io_uring/Hy2/AnyTLS E2E)
cargo test --workspace --release
```

#### Minimal `config.dae` (Default `thompson` Policy)

```hcl
global {
    tproxy_port: 12345
    wan_interface: auto
    dial_mode: domain
    sniffing_timeout: 30ms
    auto_sniff_punt: true
}

node {
    hk_anytls: 'anytls://password@hk.example.com:443/?sni=hk.example.com&tls_fragment=true'
    jp_hy2: 'hysteria2://token@jp.example.com:443/?sni=jp.example.com&obfs=salamander&obfs-password=psk&upmbps=200&downmbps=1000&cc_override=bbr3'
}

group {
    # Omit `policy:` to default to passive Discounted Thompson Sampling (no periodic active pings)
    fast_edge {
        filter: name(keyword: 'hk') [add_latency: -15ms]
        filter: name(keyword: 'jp')
    }
}

routing {
    dip(geoip:private) -> direct
    dip(8.8.8.8) && dport(53) -> fast_edge
    domain(suffix: google.com, suffix: github.com) -> fast_edge
    fallback: direct
}
```

### CLI Commands

| Command | Description |
| --- | --- |
| `dae-rs run -c <config>` | Launch transparent proxy daemon (`--bpf-dir`, `--geodata-dir`, `--persist-dir`, `--pid-file`) |
| `dae-rs validate -c <config>` | Parse, merge `include`s, enforce protocol whitelist, and compile rules offline |
| `dae-rs export -c <config> -o <snap>` | Pre-compile `DAEDOM02` domain matcher into a CRC32-verified `.snap` binary |
| `dae-rs reload` / `dae-rs suspend` | Send `SIGHUP` (atomic 2-slot hot reload) or `SIGUSR1` (toggle suspend/resume) |
| `dae-rs trace` | Attach `dae-ebpf-trace` to `kfree_skb` and symbolize packet drops via `/proc/kallsyms` |
| `dae-rs ebpf-audit --object <file>` | Load an eBPF ELF through the live kernel BPF verifier and dump JSON metadata |
| `dae-rs bench` | Run `DAEDOM02`, 128-bit Merged LPM, Krapivin Funnel (`92%`), and Thompson bandit benchmarks |
| `dae-rs version` | Print version, allocator, crypto backend, kernel version, and live `io_uring` capability matrix |

<a id="api"></a>

### Native REST API (`/api/v1/*`)

| Method & Path | Purpose |
| --- | --- |
| `GET /api` | API discovery index |
| `GET /api/v1/version` · `/capabilities` | Version, allocator/crypto/kernel metadata, and capabilities |
| `GET /api/v1/runtime` · `/datapath` · `/runtime/direct-stats` | Runtime status, dataplane state, and direct traffic counters |
| `GET /api/v1/groups` · `/runtime/outbounds` · `/nodes` | Group summaries (Thompson/EWMA latencies & liveness) and node catalog |
| `POST /api/v1/groups/:name/selected` | Override active member index for `select` policy groups |
| `GET /api/v1/rules` · `/dns/cache` · `/events` · `/logs` | Compiled rules, DNS cache entries, and ringbuf event stream |
| `GET / PUT /api/v1/config` · `POST /api/v1/config/validate` | Read, validate, or update `.dae` configuration |
| `POST /api/v1/routing/trace` | Trace routing decision for a simulated 5-tuple / domain / MAC / process |
| `POST /api/v1/operations/{reload,suspend,resume}` | Trigger atomic hot reload or zero-overhead suspend/resume |

### License

Dual-licensed for strict kernel/userspace compliance:
- **Userspace crates** (`crates/*` except `crates/dae-abi`): [`AGPL-3.0-only`](https://www.gnu.org/licenses/agpl-3.0.html)
- **Kernel eBPF & ABI crates** (`crates/dae-abi`, `ebpf/*`): `MIT OR GPL-2.0-only`

---

<a id="简体中文"></a>

## 简体中文

**`dae-rs`** 是基于 **100% 纯 Rust** 对 [dae](https://github.com/daeuniverse/dae) 的彻底重构，目标内核基线抬升至 **Linux `>= 6.12 LTS+`**。项目围绕 **`BPF_MAP_TYPE_ARENA` 零系统调用共享虚拟内存**、**2025–2026 前沿算法突破**（Krapivin Funnel Hashing、`ZorFuseFilter16`、`PtrHash`、Brzozowski 符号导数 DFA）、**纯 Rust `io_uring`** 以及**被动遥测驱动的折扣汤普森采样（`thompson`）**构建，彻底消除 GC 抖动、运行时 `clang` 依赖、历史遗留协议包袱与高频主动 Ping 探测开销。

### 核心特性与供应链不变量

- **零 C/C++ 工具链与零传统 BPF 库**：内核态 eBPF 程序（`ebpf/dae-ebpf-{common,tc,xdp,trace}`）全部由 `#![no_std]` Rust 经 `rustc +nightly -Z build-std=core` + `bpf-linker` 直接编译，用户态通过纯 Rust `aya 0.16` 加载；无 `libbpf-sys`、无 `liburing`、无运行时 `clang`。
- **严格原生依赖双白名单**：由 `cargo xtask check-deps` 与 `deny.toml` 强约束——在 130 个活跃 Linux 依赖包中，原生 `links` crate 严格限定于：
  - `libmimalloc-sys`（`mimalloc v3` 全局内存分配器）
  - `aws-lc-sys` / `aws-lc-rs`（`rustls`、`quinn` 与 QUIC Initial 嗅探的唯一密码学后端）
- **严格安全与质量门禁**：全局启用 `unsafe_code = "deny"`、`unsafe_op_in_unsafe_fn = "forbid"`、`clippy::{unwrap_used, expect_used, dbg_macro, todo} = "deny"`；极少数底层 `mmap` / `io_uring` / `SYS_bpf` 调用均以 `#[expect(unsafe_code, reason = "...")]` 精确收敛。
- **双槽原子热重载**：通过 `SIGHUP` 或 `POST /api/v1/operations/reload` 离线校验、编译并写入非活跃槽位（`ACTIVE_ROUTING_EPOCH` / `ArenaSuperblock`），实现不断流原子切换。

### 2025–2026 内核与算法突破

| 模块 | `dae-rs` v2.0 落地实现 |
| --- | --- |
| **`BPF_MAP_TYPE_ARENA` 共享内存** | `48 MiB`（`12,288` 页）4 GiB 对齐稀疏映射（Page `0` 为保护页，Pages `1..N` 在 `BPF_PROG_LOAD` 前完成预分配）。DNS 解析结果通过无锁 Seqlock 直接写入共享内存页，内核 `addr_space_cast` 零开销直读，**彻底消除热路径 `bpf()` 系统调用**。 |
| **Krapivin (2025) Funnel Hashing** | 在 `BPF_MAP_TYPE_ARENA` 中实现非贪心分层开放寻址连接表（`ArenaConnFunnel`，`262,144` 槽）与 Cookie 表（`ArenaCookieFunnel`，`32,768` 槽），结合 `O(1)` 状态 `bpf_loop(8, ...)`，在 **92% 满载率**下仍保持极低探测深度（`avg_probes = 2.15`、`max_probes = 7`）。 |
| **`DAEDOM02` 域名分流引擎** | 采用 16-bit **`ZorFuseFilter16`**（L1/L2 极速负向剪枝）+ Groot Koerkamp (2025) **`PtrHash` MPHF**（8-bit Cuckoo pilots + `CacheLineEF`）+ Brzozowski 标签化 **`SymbolicDerivDfa`**（`SSSE3 pshufb` 半字节向量化加速）+ **`dredge` Teddy SIMD** / `dredge-chimera` 回退；CRC32 校验 `.snap` 快照冷启动仅需 **`36.7 µs`**。 |
| **纯 Rust `io_uring`（`dae-uring`）** | 完全基于 `rustix::io_uring` + `rustix::mm`：`SINGLE_ISSUER \| COOP_TASKRUN \| DEFER_TASKRUN`、`4 KiB` / `32 KiB` **`PBUF_RING`**、**`IORING_RECV_MULTISHOT`**、双阶段 **`IORING_OP_SEND_ZC`**（`>= 8 KiB` 配合 `NOTIF` 租约表及 `EOPNOTSUPP` 回退）、`UnbufferedClientConnection` **`kTLS`**、Linux `6.15+` **`ZCRX`** 运行时探测与 sans-IO **`quinn-proto`** 驱动。 |
| **`TCX` / `xdp.frags` / 本地短路** | 全面迁移至 fd 化 `TCX`（`BPF_LINK_TYPE_TCX`）；支持 `xdp.frags` 多缓冲 LAN 快路径（`XDP_HDR_BUF` + `bpf_xdp_load_bytes`）、`cgroup/connect*` + `sendmsg*` + `recvmsg*`（`CgroupAttachMode::Single`）、`dae_sock_ops` + `dae_proxy_sk_msg`（`PROXY_SOCKHASH`）、`bpf_fib_lookup`、`bpf_sk_assign`，以及 `daens` + `netkit`（`NETKIT_SCRUB_NONE`、`IFF_NOARP` 单播伪造源回包）。 |
| **被动多臂老虎机选路（默认 `thompson`）** | 省略 `policy:` 时默认启用被动遥测驱动的**非平稳折扣汤普森采样（`thompson`）**：在 `ln(max(rtt_ms, 0.5))` 上维护 Normal-Inverse-Gamma 共轭后验与 Beta 可靠性（`45s` 半衰期指数衰减），直接消费 `dae_sock_ops`（`srtt_us`、`retrans`）及 QUIC 路径统计，默认关闭周期性主动 Ping；同时支持 **`exp3_ix`** 与 **Sub-RTT 探索回退**（`dial_tcp_resilient` / `open_udp_resilient`）。 |
| **精简现代协议与互通性** | 仅保留 `Direct`（`SO_MARK`、`MPTCP`）、`Block`、**`AnyTLS`**（TLS 1.3 多路复用、`PaddingScheme`、`tls_fragment`、`UoT`）、**`Hysteria2`**（`hy2://`）与 **`ProxyChain`**（`hop1 -> hop2`）。内置 **Stride-Aware Salamander `UDP_SEGMENT` (GSO) / `UDP_GRO`**（整批仅调用 1 次 `aws_lc_rs::rand::fill`、原地零分配 GRO 解码），保持 HTTP/3 控制流常开（避免 `H3_CLOSED_CRITICAL_STREAM`），完整兼容 Go Hy2 v2 RFC 9204 QPACK/Huffman `/auth`（`233`）、`BBRv1`/`BBRv3`/`Brutal` 拥塞控制与标准 `[session_id:u32][packet_id:u16][frag_id:u8][frag_count:u8]` UDP 数据报头。 |
| **DNS 走代理与 SWAR 嗅探** | 两阶段 DNS 路由器新增 **`DnsUpstreamTransportHook`**，使 UDP/TCP 上游 DNS 查询正确命中路由规则（如 `dip(8.8.8.8) && dport(53) -> must_proxy`），而非盲目经 `control_plane_pid` 直连绕过；搭配 `BumpArena` 零分配 SWAR HTTP/TLS/QUIC Initial SNI 嗅探。 |

> **稳定性修复说明**：在 `tcp_offload_redirect` 完整传递 `redirect_skb` 返回值与 EOF 唤醒前，直连 TCP 暂不注册 `FAST_SOCK` `SOCKHASH`（根治 `CLOSE_WAIT` FD 泄漏）；`cgroup` hook 严格使用 `CgroupAttachMode::Single`（Linux `>= 5.7` 要求 `flags=0`）；`daens` 内配置 `IFF_NOARP` 与经 `dae0peer` 的单播默认路由，避免伪造源 DNS/UDP 回包卡在 ARP 解析或返回 `ENETUNREACH`。

### 实测性能基准（`dae-rs bench`）

测试环境：**Linux `6.12.121`（`x86_64`，`release`，`mimalloc v3`）**，`512` 条混合规则 / `200,000` 次查询：

| 基准项 | 实测结果 | 说明 |
| --- | --- | --- |
| **`DAEDOM02` 50,000 域名 GeoSite** | **`150.3 ns/op`（`6.65 M ops/s`）** | 快照 `832 KiB`（`17.1 B/key`），编译 `246.9 ms`，95% 负样本 / 5% 命中 |
| **Krapivin Funnel（`92%` 满载率）** | **`60.6 ns/op`（`16.51 M ops/s`）** | `241,172 / 262,144` 流，**平均探测 `2.15` 次**，**最大探测 `7` 次** |
| **512 条混合域名规则（`Suffix+Full+KW+Regex`）** | **`480.7 ns/op`（`2.08 M ops/s`）** | 快照 `185 KiB`，冷启动反序列化 **`36.71 µs`** |
| **128-bit 合并多规则 LPM** | **`331.4 ns/op`（`3.02 M ops/s`）** | `512` 条合并前缀与去重位图（较逐条循环 `1.3x`） |
| **Discounted Thompson 阶跃劣化切流** | **`95.0%`（`114 / 120`）** | 节点 A 劣化至 `260 ms` + 丢包后，流量自动切向健康节点 B |

### 工作区 Crate 架构

| Crate | 层级 / 协议 | 职责 |
| --- | --- | --- |
| `crates/dae-abi` | 共享 ABI · `MIT OR GPL-2.0-only` | `#![no_std]` 结构体：`CompactRule`、`RuleBitmap`、`TuplesKey`、`48 MiB` Arena Superblock / Funnel ABI |
| `crates/dae-arena` | 用户态 · `AGPL-3.0-only` | 4 GiB 对齐 `BPF_MAP_TYPE_ARENA` 映射管理、Seqlock DNS 写入、Funnel 表操作与遥测增量回收 |
| `crates/dae-uring` | 用户态 · `AGPL-3.0-only` | 纯 Rust `io_uring` 引擎（`PBUF_RING`、`MULTISHOT`、`SEND_ZC`、`kTLS`、`ZCRX` 探测、sans-IO `quinn-proto`） |
| `crates/dae-syntax` | 用户态 · `AGPL-3.0-only` | `.dae` 语法前端（`winnow`）、多文件 `include` 合并、协议白名单校验、默认 `GroupPolicy::Thompson` |
| `crates/dae-matcher` | 用户态 · `AGPL-3.0-only` | `DAEDOM02`（`ZorFuseFilter16` + `PtrHashMphf` + `SymbolicDerivDfa` + `dredge`）、128-bit 合并 LPM、GeoData |
| `crates/dae-dns` | 用户态 · `AGPL-3.0-only` | 两阶段 DNS 路由、`DnsUpstreamTransportHook`、乐观缓存、`BumpArena` SWAR TLS/HTTP/QUIC 嗅探 |
| `crates/dae-outbound` | 用户态 · `AGPL-3.0-only` | `AnyTLS`、`Hysteria2`（Salamander GSO/GRO、`BBRv1`/`BBRv3`/`Brutal`）、`ProxyChain`、`thompson`/`exp3_ix` |
| `crates/dae-control` | 用户态 · `AGPL-3.0-only` | 纯 Rust `aya` 加载器、`TCX`/`cgroup`/`sock_ops`/`sk_msg`/`XDP`、`daens`/`netkit` RTNETLINK、`splice` 转发 |
| `crates/dae-cli` | 二进制 · `AGPL-3.0-only` | `dae-rs` CLI、守护进程调度、被动遥测回收、原生 REST API（`/api/v1/*`）、`kfree_skb` 丢包追踪 |
| `crates/xtask` | 工具链 · `AGPL-3.0-only` | `check-deps` 白名单审计、`#![no_std]` eBPF 构建、实机 Verifier 校验 |
| `ebpf/dae-ebpf-{common,tc,xdp,trace}` | 内核态 · `MIT OR GPL-2.0-only` | 共享 `arena.rs` / 报文解析、统一 `TCX`/`cgroup`/`sock_ops`/`sk_msg`、`xdp.frags`、`kfree_skb` tracepoint |

### 内核兼容性与 OpenWrt `arm64` 适配

| 运行环境 | 状态 | 说明 |
| --- | --- | --- |
| **Linux `>= 6.12 LTS+`（`x86_64`，Debian `6.12.121`）** | **完整支持** | 实机通过全部 `TCX`、`xdp.frags`、`cgroup`、`sock_ops`、`sk_msg`、`BPF_MAP_TYPE_ARENA` 原子指令（`lock +=`、`cmpxchg_64`）、`PBUF_RING`、`RECV_MULTISHOT`、`SEND_ZC` 验证。 |
| **Linux `>= 6.15+`** | **增强支持** | 自动启用 `NETKIT_SCRUB_NONE` 上的 `bpf_redirect_peer` 与硬件 Header/Data Split `io_uring ZCRX` 探测。 |
| **可选 `kTLS`（`CONFIG_TLS` / `tls` 模块）** | **自动探测** | `setsockopt(SOL_TCP, TCP_ULP, "tls")` 成功时自动卸载至内核态，否则平滑回退至用户态 `rustls`。 |
| **OpenWrt `arm64` Linux `6.12.103`（拒绝 arena `BPF_ATOMIC`）** | **支持降级编译** | 部分嵌入式/arm64 6.12 内核拒绝在 `PTR_TO_ARENA` 上执行 `BPF_ATOMIC`（`lock +=` / `cmpxchg_64`），可通过 `--cfg=bpf_no_arena_atomics` 编译！ |

针对拒绝 arena `BPF_ATOMIC` 指令的内核，编译 eBPF 时追加 `--cfg=bpf_no_arena_atomics`：

```bash
cd ebpf
CARGO_ENCODED_RUSTFLAGS="--cfg=bpf_target_arch=\"aarch64\"$'\x1f'--cfg=bpf_no_arena_atomics$'\x1f'-Cdebuginfo=2$'\x1f'-Clink-arg=--btf" \
  cargo +nightly build --workspace --release --target=bpfel-unknown-none -Z build-std=core
```

开启 `--cfg=bpf_no_arena_atomics` 后的行为：
- **单写多读 Seqlock `DAE_ARENA` 路径完全保留**（零系统调用 DNS 映射发布、Superblock 控制、节点存活标志）。
- `bpf_arena_atomic_add_u64` 退化为 volatile load/add/store，用于近似统计/遥测计数。
- `bpf_arena_upsert_cookie_sc` / `bpf_arena_upsert_conn_sc` 跳过无锁新槽插入并返回 `false`，安全回落至内核加锁的 `COOKIE_PID` / `CONN_STATE` HashMap。
- 默认构建（不传该 cfg）保留完整的硬件级 arena 原子操作。

### 快速上手

```bash
# 1. 审计严格原生依赖双白名单（仅允许 libmimalloc-sys + aws-lc-sys）
cargo xtask check-deps

# 2. 编译 #![no_std] Rust eBPF ELF 并在宿主机 Linux 内核 Verifier 上实机验证
cargo xtask verify-ebpf

# 3. 查看版本、分配器、密码学后端、内核版本及 io_uring 能力探测矩阵
cargo run --release --bin dae-rs -- version

# 4. 离线校验 .dae 配置与路由编译
cargo run --release --bin dae-rs -- validate -c example.dae

# 5. 导出 CRC32 校验的 DAEDOM02 域名快照（< 40 µs 冷启动恢复）
cargo run --release --bin dae-rs -- export -c example.dae -o /var/lib/dae-rs/domains.snap

# 6. 运行 v2.0 性能基准（50k GeoSite、92% 满载 Funnel、Thompson 切流）
cargo run --release --bin dae-rs -- bench

# 7. 运行全工作区 release 测试（含实机内核 BPF/Arena/io_uring/Hy2/AnyTLS 端到端测试）
cargo test --workspace --release
```

#### CLI 命令一览

| 命令 | 说明 |
| --- | --- |
| `dae-rs run -c <config>` | 启动透明代理守护进程（支持 `--bpf-dir`、`--geodata-dir`、`--persist-dir`、`--pid-file`） |
| `dae-rs validate -c <config>` | 解析、合并 `include`、校验协议白名单并离线编译路由规则 |
| `dae-rs export -c <config> -o <snap>` | 预编译 `DAEDOM02` 域名匹配器并导出 CRC32 校验快照 |
| `dae-rs reload` / `dae-rs suspend` | 发送 `SIGHUP`（双槽原子热重载）或 `SIGUSR1`（切换挂起/恢复） |
| `dae-rs trace` | 挂载 `dae-ebpf-trace` 至 `kfree_skb` 并通过 `/proc/kallsyms` 符号化内核丢包 |
| `dae-rs ebpf-audit --object <file>` | 通过实机内核 BPF Verifier 加载指定 ELF 并输出 JSON 元数据 |
| `dae-rs bench` | 运行 `DAEDOM02`、128-bit 合并 LPM、Krapivin Funnel 与 Thompson 基准测试 |
| `dae-rs version` | 输出版本、分配器、密码学后端、内核版本及 `io_uring` 能力探测结果 |

#### 原生控制面 API（`/api/v1/*`）

- **状态与观测**：`GET /api`、`GET /api/v1/version`、`GET /api/v1/capabilities`、`GET /api/v1/runtime`、`GET /api/v1/datapath`、`GET /api/v1/runtime/direct-stats`、`GET /api/v1/events`、`GET /api/v1/logs`
- **节点与路由**：`GET /api/v1/groups`、`GET /api/v1/runtime/outbounds`、`GET /api/v1/nodes`、`POST /api/v1/groups/:name/selected`、`GET /api/v1/rules`、`GET /api/v1/dns/cache`、`POST /api/v1/routing/trace`
- **配置与运维**：`GET / PUT /api/v1/config`、`POST /api/v1/config/validate`、`POST /api/v1/operations/{reload,suspend,resume}`

### 开源协议

- **用户态 crates**（`crates/*`，`crates/dae-abi` 除外）：[`AGPL-3.0-only`](https://www.gnu.org/licenses/agpl-3.0.html)
- **内核态 eBPF 与共享 ABI crates**（`crates/dae-abi`、`ebpf/*`）：`MIT OR GPL-2.0-only`
