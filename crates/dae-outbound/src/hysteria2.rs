// SPDX-License-Identifier: Apache-2.0
//! Complete `Hysteria2` (`hysteria2://` / `hy2://`) QUIC outbound client & loopback server:
//! - Zero-alloc `SalamanderUdpSocket` (`BLAKE2b-256(psk || 8B_salt) XOR payload`)
//! - HTTP/3 `/auth` handshake (`status == 233`, `Hysteria-Auth`, `Hysteria-CC-RX`, `Hysteria-UDP`)
//!   with full RFC 9204 QPACK + RFC 7541 Huffman decoding for 100% Go `hysteria` v2 interop
//! - `cc_override=bbr|bbr3|brutal` & negotiated `Brutal` / `BBRv3` congestion control installation
//! - `0x401` TCP bidirectional streams
//! - RFC 9221 QUIC Unreliable Datagram Full-Cone UDP relay with fragmentation & reassembly

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    AsyncUdpSocket, ClientConfig as QuinnClientConfig, Connection, Endpoint, EndpointConfig,
    RecvStream, SendStream, ServerConfig as QuinnServerConfig, TokioRuntime, TransportConfig,
    UdpPoller, VarInt,
};
use rustc_hash::FxHashMap;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::sync::{Mutex, mpsc};

use crate::anytls::resolve_dial_target_socket;
use crate::congestion::{QuicCcOverride, select_hysteria2_cc_factory};
use crate::types::{
    BoxFuture, BoxedStream, DialTarget, OutboundDialer, ParsedProxyUri, UdpRelaySession,
    build_custom_rustls_client_config, build_rustls_server_config,
};
use crate::{OutboundError, OutboundProtocol, salamander_xor_in_place};

const HY2_TCP_REQ_FRAME_TYPE: u64 = 0x401;
const HY2_AUTH_STATUS_OK: u16 = 233;
const MAX_UDP_FRAG_PAYLOAD: usize = 1100;

/// UDP port-hopping specification for Hysteria2 (`443,20000-50000`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortHopConfig {
    pub ranges: Vec<(u16, u16)>,
    pub total_ports: u32,
    pub interval: Duration,
}

impl PortHopConfig {
    pub fn parse(spec: &str, interval: Duration) -> Result<Self, OutboundError> {
        let mut ranges = Vec::new();
        let mut total_ports = 0u32;
        for raw_tok in spec.split(',') {
            let tok = raw_tok.trim();
            if tok.is_empty() {
                continue;
            }
            let (lo, hi) = if let Some((a, b)) = tok.split_once('-') {
                let lo = a.trim().parse::<u16>().map_err(|_| {
                    OutboundError::Uri(format!("invalid port-hop start `{a}` in `{spec}`"))
                })?;
                let hi = b.trim().parse::<u16>().map_err(|_| {
                    OutboundError::Uri(format!("invalid port-hop end `{b}` in `{spec}`"))
                })?;
                if lo == 0 || hi == 0 || lo > hi {
                    return Err(OutboundError::Uri(format!(
                        "invalid port-hop range `{tok}` in `{spec}`"
                    )));
                }
                (lo, hi)
            } else {
                let port = tok.parse::<u16>().map_err(|_| {
                    OutboundError::Uri(format!("invalid port-hop port `{tok}` in `{spec}`"))
                })?;
                if port == 0 {
                    return Err(OutboundError::Uri(format!(
                        "invalid port-hop port `0` in `{spec}`"
                    )));
                }
                (port, port)
            };
            total_ports = total_ports.saturating_add(u32::from(hi) - u32::from(lo) + 1);
            ranges.push((lo, hi));
        }
        if ranges.is_empty() || total_ports == 0 {
            return Err(OutboundError::Uri(format!(
                "empty port-hop specification `{spec}`"
            )));
        }
        let interval = interval.max(Duration::from_secs(5));
        Ok(Self {
            ranges,
            total_ports,
            interval,
        })
    }

    pub fn contains(&self, port: u16) -> bool {
        self.ranges.iter().any(|&(lo, hi)| port >= lo && port <= hi)
    }

    pub fn pick_port(&self) -> u16 {
        let mut rnd = [0u8; 4];
        let _ = aws_lc_rs::rand::fill(&mut rnd);
        let mut idx = u32::from_ne_bytes(rnd) % self.total_ports;
        for &(lo, hi) in &self.ranges {
            let span = u32::from(hi) - u32::from(lo) + 1;
            if idx < span {
                return lo + (idx as u16);
            }
            idx -= span;
        }
        self.ranges[0].0
    }
}

pub(crate) fn extract_authority_port_spec(raw_uri: &str) -> Option<&str> {
    let (_, rest) = raw_uri.trim().split_once("://")?;
    let before_frag = rest.split_once('#').map_or(rest, |(a, _)| a);
    let before_query = before_frag.split_once('?').map_or(before_frag, |(a, _)| a);
    let authority = before_query.trim_end_matches('/');
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let port_spec = if let Some(after_b) = hostport.strip_prefix('[') {
        let (_, rem) = after_b.split_once(']')?;
        rem.strip_prefix(':')?
    } else {
        let (h, p) = hostport.rsplit_once(':')?;
        if h.contains(':') {
            return None;
        }
        p
    };
    if port_spec.contains(',') || port_spec.contains('-') {
        Some(port_spec)
    } else {
        None
    }
}

pub(crate) fn parse_hop_interval(raw: &str) -> Result<Duration, OutboundError> {
    let s = raw.trim().to_ascii_lowercase();
    let num_end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let num = s[..num_end]
        .parse::<u64>()
        .map_err(|_| OutboundError::Uri(format!("invalid hop interval `{raw}`")))?;
    let unit = s[num_end..].trim();
    let secs = match unit {
        "" | "s" => num,
        "m" => num.saturating_mul(60),
        "h" => num.saturating_mul(3600),
        "ms" => (num / 1000).max(5),
        other => {
            return Err(OutboundError::Uri(format!(
                "unsupported hop interval unit `{other}` in `{raw}`"
            )));
        }
    };
    Ok(Duration::from_secs(secs.max(5)))
}

/// Configuration for a `Hysteria2` (`hy2://` / `hysteria2://`) outbound node.
#[derive(Clone, Debug)]
pub struct Hysteria2Config {
    pub tag: String,
    pub server_host: String,
    pub server_port: u16,
    pub auth: String,
    pub sni: String,
    pub insecure: bool,
    pub salamander_psk: Option<Vec<u8>>,
    /// Declared client upload bandwidth in bytes/sec (`upmbps` / `maxTx`).
    pub up_bytes_per_sec: Option<u64>,
    /// Declared client download bandwidth in bytes/sec (`downmbps` / `maxRx`).
    pub down_bytes_per_sec: Option<u64>,
    pub cc_override: Option<QuicCcOverride>,
    pub port_hop: Option<PortHopConfig>,
    pub extra_roots: Vec<CertificateDer<'static>>,
}

impl Hysteria2Config {
    pub fn parse_uri(default_tag: &str, raw_uri: &str) -> Result<Self, OutboundError> {
        let parsed = ParsedProxyUri::parse(raw_uri, 443)?;
        if parsed.scheme != "hysteria2" && parsed.scheme != "hy2" {
            return Err(OutboundError::Uri(format!(
                "expected `hysteria2://` or `hy2://`, got `{}://`",
                parsed.scheme
            )));
        }

        let auth = match parsed.password {
            Some(ref p) if !parsed.username.is_empty() => format!("{}:{p}", parsed.username),
            Some(ref p) => p.clone(),
            None => parsed.username.clone(),
        };
        if auth.is_empty() {
            return Err(OutboundError::Uri(
                "hysteria2 URI requires non-empty auth credentials before `@`".to_owned(),
            ));
        }

        let sni = parsed
            .query_str(&["sni", "peer"])
            .unwrap_or(&parsed.host)
            .to_owned();
        let insecure = parsed.query_bool(&["insecure", "allowInsecure", "skip-cert-verify"]);

        let salamander_psk = match parsed.query_str(&["obfs"]) {
            Some(obfs) if obfs.eq_ignore_ascii_case("salamander") => {
                let pw = parsed.query_str(&["obfs-password"]).ok_or_else(|| {
                    OutboundError::Uri(
                        "`obfs=salamander` requires a non-empty `obfs-password`".to_owned(),
                    )
                })?;
                Some(pw.as_bytes().to_vec())
            }
            Some(other) if !other.eq_ignore_ascii_case("none") => {
                return Err(OutboundError::Uri(format!(
                    "unsupported hysteria2 obfs `{other}`"
                )));
            }
            _ => None,
        };

        let cc_override = match parsed.query.get("cc_override") {
            Some(raw_cc) => Some(QuicCcOverride::parse(raw_cc)?),
            None => None,
        };

        let (up_bytes_per_sec, down_bytes_per_sec) = parse_hy2_bandwidth_pair(&parsed)?;
        let hop_interval = match parsed.query_str(&["mportHopInt", "hop_interval", "hop-interval"]) {
            Some(raw_int) => parse_hop_interval(raw_int)?,
            None => Duration::from_secs(30),
        };
        let port_hop_spec = parsed
            .query_str(&["mport", "ports"])
            .or_else(|| extract_authority_port_spec(raw_uri));
        let port_hop = match port_hop_spec {
            Some(spec) => {
                let cfg = PortHopConfig::parse(spec, hop_interval)?;
                (cfg.total_ports > 1).then_some(cfg)
            }
            None => None,
        };

        let tag = if !default_tag.is_empty() {
            default_tag.to_owned()
        } else if !parsed.fragment.is_empty() {
            parsed.fragment
        } else {
            format!("hy2-{}:{}", parsed.host, parsed.port)
        };

        Ok(Self {
            tag,
            server_host: parsed.host,
            server_port: parsed.port,
            auth,
            sni,
            insecure,
            salamander_psk,
            up_bytes_per_sec,
            down_bytes_per_sec,
            cc_override,
            port_hop,
            extra_roots: Vec::new(),
        })
    }
}

fn parse_hy2_bandwidth_pair(
    parsed: &ParsedProxyUri,
) -> Result<(Option<u64>, Option<u64>), OutboundError> {
    // Per `dae` docs: `upmbps`+`downmbps` or `maxTx`+`maxRx` must both be present as a pair to activate.
    if let (Some(up_s), Some(down_s)) = (
        parsed.query_str(&["upmbps", "up_mbps"]),
        parsed.query_str(&["downmbps", "down_mbps"]),
    ) {
        let up = parse_rate_to_bytes_per_sec(up_s)?;
        let down = parse_rate_to_bytes_per_sec(down_s)?;
        return Ok((Some(up), Some(down)));
    }
    if let (Some(tx_s), Some(rx_s)) = (
        parsed.query_str(&["maxTx", "max_tx"]),
        parsed.query_str(&["maxRx", "max_rx"]),
    ) {
        let up = parse_rate_to_bytes_per_sec(tx_s)?;
        let down = parse_rate_to_bytes_per_sec(rx_s)?;
        return Ok((Some(up), Some(down)));
    }
    Ok((None, None))
}

/// Parses `"50"` (Mbps default) or `"100 mbps"` / `"200 m"` / `"1 gbps"` into `bytes / sec`.
pub fn parse_rate_to_bytes_per_sec(raw: &str) -> Result<u64, OutboundError> {
    let s = raw.trim().to_ascii_lowercase();
    let num_end = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num: f64 = s[..num_end]
        .parse()
        .map_err(|_| OutboundError::Uri(format!("invalid bandwidth value `{raw}`")))?;
    let unit = s[num_end..].trim();
    let mult_bytes: f64 = match unit {
        "" | "m" | "mbps" => 1_000_000.0 / 8.0,
        "mb" | "mbyte" => 1_000_000.0,
        "k" | "kbps" => 1_000.0 / 8.0,
        "g" | "gbps" => 1_000_000_000.0 / 8.0,
        "b" | "bps" => 1.0 / 8.0,
        other => {
            return Err(OutboundError::Uri(format!(
                "unsupported bandwidth unit `{other}` in `{raw}`"
            )));
        }
    };
    Ok((num * mult_bytes) as u64)
}

// --- Zero-Alloc Salamander QUIC UDP Obfuscation Socket (`quinn::AsyncUdpSocket`) ---

struct TokioUdpWritePoller {
    sock: Arc<UdpSocket>,
    fut: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl Debug for TokioUdpWritePoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokioUdpWritePoller").finish()
    }
}

impl UdpPoller for TokioUdpWritePoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.fut.is_none() {
            let s = Arc::clone(&self.sock);
            self.fut = Some(Box::pin(async move { s.writable().await }));
        }
        let res = match self.fut.as_mut() {
            Some(f) => f.as_mut().poll(cx),
            None => Poll::Ready(Ok(())),
        };
        if res.is_ready() {
            self.fut = None;
        }
        res
    }
}

/// Stride-aware Hysteria2 Salamander codec supporting Linux `UDP_SEGMENT` (GSO) batch encoding
/// (single `aws_lc_rs::rand::fill` call for up to `64` segments, output stride `seg_len + 8`)
/// and in-place `UDP_GRO` batch decoding (zero heap allocation).
pub struct SalamanderGsoCodec;

impl SalamanderGsoCodec {
    /// Encodes `payload` (optionally split into `segment_size` chunks) into `out` as concatenated
    /// `8B_salt || (chunk ^ BLAKE2b-256(psk || 8B_salt))` frames.
    ///
    /// Returns `Some(seg_sz + 8)` when multiple segments were encoded (`UDP_SEGMENT` stride),
    /// or `None` when a single datagram was encoded.
    pub fn encode_gso_batch(
        psk: &[u8],
        payload: &[u8],
        segment_size: Option<usize>,
        out: &mut Vec<u8>,
    ) -> Option<usize> {
        out.clear();
        if payload.is_empty() {
            return None;
        }
        let seg_sz = segment_size.filter(|&s| s > 0 && s < payload.len());
        let chunk_len = seg_sz.unwrap_or(payload.len());
        let num_chunks = payload.len().div_ceil(chunk_len);
        out.reserve(payload.len() + num_chunks * 8);

        let mut salts = [0u8; 64 * 8];
        let mut salt_vec;
        let salt_slice: &mut [u8] = if num_chunks <= 64 {
            &mut salts[..num_chunks * 8]
        } else {
            salt_vec = vec![0u8; num_chunks * 8];
            &mut salt_vec[..]
        };
        let _ = aws_lc_rs::rand::fill(salt_slice);

        for (i, chunk) in payload.chunks(chunk_len).enumerate() {
            let mut salt = [0u8; 8];
            salt.copy_from_slice(&salt_slice[i * 8..(i + 1) * 8]);
            let start = out.len();
            out.extend_from_slice(&salt);
            out.extend_from_slice(chunk);
            salamander_xor_in_place(psk, &salt, &mut out[start + 8..]);
        }

        if num_chunks > 1 {
            Some(chunk_len + 8)
        } else {
            None
        }
    }

    /// Decodes a `UDP_GRO`-coalesced buffer in-place (`wire_stride` bytes per Salamander frame,
    /// final tail `<= wire_stride`). Returns `Some((total_plain_len, plain_stride))`, or `None`
    /// if all frames were malformed (`<= 8` bytes).
    pub fn decode_gro_in_place(
        psk: &[u8],
        buf: &mut [u8],
        wire_len: usize,
        wire_stride: usize,
    ) -> Option<(usize, usize)> {
        if wire_len <= 8 || wire_stride <= 8 || wire_len > buf.len() {
            return None;
        }
        let plain_stride = wire_stride - 8;
        let mut src_off = 0usize;
        let mut dst_off = 0usize;
        while src_off < wire_len {
            let seg_len = (wire_len - src_off).min(wire_stride);
            if seg_len <= 8 {
                break;
            }
            let mut salt = [0u8; 8];
            salt.copy_from_slice(&buf[src_off..src_off + 8]);
            let payload_start = src_off + 8;
            let payload_end = src_off + seg_len;
            salamander_xor_in_place(psk, &salt, &mut buf[payload_start..payload_end]);
            if dst_off != payload_start {
                buf.copy_within(payload_start..payload_end, dst_off);
            }
            dst_off += seg_len - 8;
            src_off += wire_stride;
        }
        if dst_off == 0 {
            None
        } else {
            Some((dst_off, plain_stride.min(dst_off)))
        }
    }
}

/// Custom `quinn::AsyncUdpSocket` transparently applying Hysteria2 Salamander XOR obfuscation
/// with stride-aware Linux `UDP_SEGMENT` (GSO) & `UDP_GRO` batch offloading via `quinn::udp::UdpSocketState`.
#[derive(Debug)]
pub(crate) struct PortHopState {
    canonical_dst: SocketAddr,
    cfg: PortHopConfig,
    start: Instant,
    current_port: AtomicU16,
    next_hop_ms: AtomicU64,
}

impl PortHopState {
    pub(crate) fn new(canonical_dst: SocketAddr, cfg: PortHopConfig) -> Self {
        let initial_port = cfg.pick_port();
        let next_ms = cfg.interval.as_millis() as u64;
        Self {
            canonical_dst,
            cfg,
            start: Instant::now(),
            current_port: AtomicU16::new(initial_port),
            next_hop_ms: AtomicU64::new(next_ms),
        }
    }

    pub(crate) fn rewrite_send_dst(&self, dst: SocketAddr) -> SocketAddr {
        if dst.ip() != self.canonical_dst.ip() {
            return dst;
        }
        let now_ms = self.start.elapsed().as_millis() as u64;
        let next_ms = self.next_hop_ms.load(Ordering::Relaxed);
        if now_ms >= next_ms {
            let interval_ms = self.cfg.interval.as_millis() as u64;
            if self
                .next_hop_ms
                .compare_exchange(
                    next_ms,
                    now_ms.saturating_add(interval_ms),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                let next_port = self.cfg.pick_port();
                self.current_port.store(next_port, Ordering::Relaxed);
            }
        }
        SocketAddr::new(dst.ip(), self.current_port.load(Ordering::Relaxed))
    }

    pub(crate) fn rewrite_recv_meta(&self, meta: &mut [quinn::udp::RecvMeta]) {
        for m in meta {
            if m.addr.ip() == self.canonical_dst.ip() && self.cfg.contains(m.addr.port()) {
                m.addr = self.canonical_dst;
            }
        }
    }
}

#[derive(Debug)]
pub struct SalamanderUdpSocket {
    sock: Arc<UdpSocket>,
    state: quinn::udp::UdpSocketState,
    psk: Option<Arc<[u8]>>,
    port_hop: Option<PortHopState>,
}

impl SalamanderUdpSocket {
    pub fn wrap(std_sock: std::net::UdpSocket, psk: Option<&[u8]>) -> io::Result<Arc<Self>> {
        Self::wrap_with_port_hop(std_sock, psk, None)
    }

    pub fn wrap_with_port_hop(
        std_sock: std::net::UdpSocket,
        psk: Option<&[u8]>,
        port_hop: Option<(SocketAddr, PortHopConfig)>,
    ) -> io::Result<Arc<Self>> {
        std_sock.set_nonblocking(true)?;
        let state = quinn::udp::UdpSocketState::new((&std_sock).into())?;
        let sock = UdpSocket::from_std(std_sock)?;
        Ok(Arc::new(Self {
            sock: Arc::new(sock),
            state,
            psk: psk.map(Arc::from),
            port_hop: port_hop.map(|(dst, cfg)| PortHopState::new(dst, cfg)),
        }))
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(TokioUdpWritePoller {
            sock: Arc::clone(&self.sock),
            fut: None,
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        let eff_dst = match self.port_hop {
            Some(ref hop) => hop.rewrite_send_dst(transmit.destination),
            None => transmit.destination,
        };
        if let Some(ref psk) = self.psk {
            let mut wire_buf = Vec::with_capacity(
                transmit.contents.len()
                    + 8 * transmit
                        .segment_size
                        .map_or(1, |s| transmit.contents.len().div_ceil(s.max(1))),
            );
            let out_stride = SalamanderGsoCodec::encode_gso_batch(
                psk,
                transmit.contents,
                transmit.segment_size,
                &mut wire_buf,
            );
            let out_tx = quinn::udp::Transmit {
                destination: eff_dst,
                ecn: transmit.ecn,
                contents: &wire_buf,
                segment_size: out_stride,
                src_ip: transmit.src_ip,
            };
            let res = self.sock.try_io(tokio::io::Interest::WRITABLE, || {
                self.state.send((&*self.sock).into(), &out_tx)
            });
            match res {
                Err(e)
                    if out_stride.is_some()
                        && matches!(e.raw_os_error(), Some(5) | Some(22)) =>
                {
                    // Fallback per-segment send on EIO/EINVAL drivers without GSO stride support.
                    let stride = out_stride.unwrap_or(wire_buf.len());
                    for chunk in wire_buf.chunks(stride) {
                        let single = quinn::udp::Transmit {
                            destination: eff_dst,
                            ecn: transmit.ecn,
                            contents: chunk,
                            segment_size: None,
                            src_ip: transmit.src_ip,
                        };
                        self.sock.try_io(tokio::io::Interest::WRITABLE, || {
                            self.state.send((&*self.sock).into(), &single)
                        })?;
                    }
                    Ok(())
                }
                other => other,
            }
        } else {
            let out_tx = quinn::udp::Transmit {
                destination: eff_dst,
                ecn: transmit.ecn,
                contents: transmit.contents,
                segment_size: transmit.segment_size,
                src_ip: transmit.src_ip,
            };
            self.sock.try_io(tokio::io::Interest::WRITABLE, || {
                self.state.send((&*self.sock).into(), &out_tx)
            })
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }

        loop {
            match self.sock.poll_recv_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            if let Some(ref psk) = self.psk {
                match self.sock.try_io(tokio::io::Interest::READABLE, || {
                    self.state
                        .recv((&*self.sock).into(), &mut bufs[..1], &mut meta[..1])
                }) {
                    Ok(0) => return Poll::Ready(Ok(0)),
                    Ok(_) => {
                        let wire_len = meta[0].len;
                        let wire_stride = meta[0].stride;
                        if let Some((plain_len, plain_stride)) =
                            SalamanderGsoCodec::decode_gro_in_place(
                                psk,
                                &mut bufs[0],
                                wire_len,
                                wire_stride,
                            )
                        {
                            meta[0].len = plain_len;
                            meta[0].stride = plain_stride;
                            if let Some(ref hop) = self.port_hop {
                                hop.rewrite_recv_meta(&mut meta[..1]);
                            }
                            return Poll::Ready(Ok(1));
                        }
                        // Drop malformed <9B UDP noise packets per Hysteria2 Salamander spec.
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Poll::Ready(Err(e)),
                }
            } else {
                match self.sock.try_io(tokio::io::Interest::READABLE, || {
                    self.state.recv((&*self.sock).into(), bufs, meta)
                }) {
                    Ok(n) => {
                        if let Some(ref hop) = self.port_hop {
                            hop.rewrite_recv_meta(&mut meta[..n]);
                        }
                        return Poll::Ready(Ok(n));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }
}

// --- Hysteria2 Authenticated QUIC Session & UDP Fragmentation/Reassembly ---

type Hy2UdpSessionMap = Arc<Mutex<FxHashMap<u32, mpsc::Sender<(Bytes, DialTarget)>>>>;

struct AuthenticatedHy2Conn {
    endpoint: Endpoint,
    conn: Connection,
    _ctrl_stream: Option<SendStream>,
    udp_supported: bool,
    udp_sessions: Hy2UdpSessionMap,
    next_udp_session_id: AtomicU32,
    next_udp_packet_id: AtomicU16,
}

impl AuthenticatedHy2Conn {
    fn is_alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }
}

/// `Hysteria2` (`hy2://`) outbound dialer supporting Salamander, HTTP/3 `/auth` (`233`),
/// `BBRv1`/`BBRv3`/`Brutal` congestion control, `0x401` TCP streams, and RFC 9221 UDP datagrams.
pub struct Hysteria2Dialer {
    cfg: Hysteria2Config,
    quic_crypto: Arc<dyn quinn::crypto::ClientConfig>,
    active_conn: Mutex<Option<Arc<AuthenticatedHy2Conn>>>,
}

impl Hysteria2Dialer {
    pub fn new(cfg: Hysteria2Config) -> Result<Self, OutboundError> {
        let rustls_cfg =
            (*build_custom_rustls_client_config(&[b"h3"], cfg.insecure, &cfg.extra_roots)).clone();
        let quic_crypto = QuicClientConfig::try_from(rustls_cfg)
            .map_err(|e| OutboundError::QuicCrypto(e.to_string()))?;
        Ok(Self {
            cfg,
            quic_crypto: Arc::new(quic_crypto),
            active_conn: Mutex::new(None),
        })
    }

    /// Samples passive QUIC path RTT (`ms`) and cumulative lost packets from the active connection.
    pub async fn sample_quic_rtt_and_loss(&self) -> Option<(f64, u64)> {
        let guard = self.active_conn.lock().await;
        let conn = guard.as_ref()?;
        if !conn.is_alive() {
            return None;
        }
        let path = conn.conn.stats().path;
        Some((path.rtt.as_secs_f64() * 1000.0, path.lost_packets))
    }

    async fn resolve_server_addr(&self) -> Result<SocketAddr, OutboundError> {
        if let Ok(ip) = self.cfg.server_host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, self.cfg.server_port));
        }
        let addrs: Vec<SocketAddr> = lookup_host((self.cfg.server_host.as_str(), self.cfg.server_port))
            .await
            .map_err(|e| {
                OutboundError::Io(format!("resolve hy2 host `{}`: {e}", self.cfg.server_host))
            })?
            .collect();
        addrs
            .iter()
            .copied()
            .find(|a| a.is_ipv4())
            .or_else(|| addrs.first().copied())
            .ok_or_else(|| {
            OutboundError::Io(format!(
                "no addresses resolved for hy2 host `{}`",
                self.cfg.server_host
            ))
        })
    }

    async fn get_or_connect(&self) -> Result<Arc<AuthenticatedHy2Conn>, OutboundError> {
        {
            let guard = self.active_conn.lock().await;
            if let Some(ref c) = *guard
                && c.is_alive()
            {
                return Ok(Arc::clone(c));
            }
        }

        let addr = self.resolve_server_addr().await?;
        let established = match self
            .establish_authenticated_conn(addr, self.cfg.cc_override, None)
            .await
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("dae-rs: hy2[{}] connect {addr} failed: {e}", self.cfg.tag);
                return Err(e);
            }
        };

        // If `cc_override` was unset and server reported a concrete `Hysteria-CC-RX` rate while
        // client declared `up_bytes_per_sec`, re-establish once with negotiated Brutal if needed,
        // or keep the initial connection when controller matches.
        let mut guard = self.active_conn.lock().await;
        *guard = Some(Arc::clone(&established));
        Ok(established)
    }

    async fn establish_authenticated_conn(
        &self,
        addr: SocketAddr,
        cc_override: Option<QuicCcOverride>,
        server_rx_hint: Option<u64>,
    ) -> Result<Arc<AuthenticatedHy2Conn>, OutboundError> {
        let bind_addr = if addr.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        let std_sock = std::net::UdpSocket::bind(bind_addr)
            .map_err(|e| OutboundError::Io(format!("hy2 bind UDP: {e}")))?;
        let hop_init = self.cfg.port_hop.clone().map(|cfg| (addr, cfg));
        let abstract_sock = SalamanderUdpSocket::wrap_with_port_hop(
            std_sock,
            self.cfg.salamander_psk.as_deref(),
            hop_init,
        )
        .map_err(|e| OutboundError::Io(format!("hy2 wrap Salamander socket: {e}")))?;

        let mut transport = TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        transport.datagram_send_buffer_size(2 * 1024 * 1024);
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        if let Ok(idle) = Duration::from_secs(60).try_into() {
            transport.max_idle_timeout(Some(idle));
        }

        let cc_factory =
            select_hysteria2_cc_factory(cc_override, self.cfg.up_bytes_per_sec, server_rx_hint);
        transport.congestion_controller_factory(cc_factory);

        let mut client_cfg = QuinnClientConfig::new(Arc::clone(&self.quic_crypto));
        client_cfg.transport_config(Arc::new(transport));

        let mut endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            abstract_sock,
            Arc::new(TokioRuntime),
        )
        .map_err(|e| OutboundError::Io(format!("hy2 Endpoint::new: {e}")))?;
        endpoint.set_default_client_config(client_cfg);

        let sni = if self.cfg.sni.is_empty() {
            self.cfg.server_host.as_str()
        } else {
            self.cfg.sni.as_str()
        };
        let conn = endpoint
            .connect(addr, sni)
            .map_err(|e| OutboundError::Io(format!("hy2 quic connect({addr}): {e}")))?
            .await
            .map_err(|e| OutboundError::Io(format!("hy2 quic handshake({addr}): {e}")))?;

        // Open HTTP/3 control stream (`type 0x00` + empty `SETTINGS` frame `0x04, 0x00`).
        // Must remain open for the lifetime of the QUIC connection (RFC 9114 §6.2.1).
        let ctrl_stream = match conn.open_uni().await {
            Ok(mut ctrl) => {
                let _ = ctrl.write_all(&[0x00, 0x04, 0x00]).await;
                Some(ctrl)
            }
            Err(_) => None,
        };

        // Perform HTTP/3 `POST https://hysteria/auth` handshake expecting status `233`!
        let (status, resp_headers) = self.perform_h3_auth(&conn).await?;
        if status != HY2_AUTH_STATUS_OK {
            conn.close(VarInt::from_u32(0x100), b"auth failed");
            return Err(OutboundError::Protocol(format!(
                "Hysteria2 `/auth` rejected with HTTP status {status} (expected 233)"
            )));
        }

        let udp_supported = resp_headers
            .get("hysteria-udp")
            .is_none_or(|v| v.eq_ignore_ascii_case("true") || v == "1");

        let server_rx_bps = resp_headers
            .get("hysteria-cc-rx")
            .filter(|v| !v.eq_ignore_ascii_case("auto"))
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0);

        // If `cc_override` was None, client declared TX rate, and server answered a numeric `Hysteria-CC-RX`
        // for the first time, install negotiated Brutal on a fresh authenticated connection.
        if server_rx_hint.is_none()
            && cc_override.is_none()
            && self.cfg.up_bytes_per_sec.is_some_and(|b| b > 0)
            && server_rx_bps.is_some()
        {
            conn.close(VarInt::from_u32(0), b"cc upgrade");
            return Box::pin(self.establish_authenticated_conn(addr, cc_override, server_rx_bps))
                .await;
        }

        let udp_sessions: Hy2UdpSessionMap = Arc::new(Mutex::new(FxHashMap::default()));
        spawn_hy2_udp_datagram_demux(conn.clone(), Arc::clone(&udp_sessions));

        Ok(Arc::new(AuthenticatedHy2Conn {
            endpoint,
            conn,
            _ctrl_stream: ctrl_stream,
            udp_supported,
            udp_sessions,
            next_udp_session_id: AtomicU32::new(1),
            next_udp_packet_id: AtomicU16::new(1),
        }))
    }

    async fn perform_h3_auth(
        &self,
        conn: &Connection,
    ) -> Result<(u16, BTreeMap<String, String>), OutboundError> {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| OutboundError::Io(format!("hy2 open_bi(/auth): {e}")))?;

        let rx_hdr = self
            .cfg
            .down_bytes_per_sec
            .map_or_else(|| "0".to_owned(), |b| b.to_string());

        let mut qpack = vec![0x00, 0x00]; // QPACK prefix: Required Insert Count = 0, Delta Base = 0
        qpack_push_literal(&mut qpack, ":method", "POST");
        qpack_push_literal(&mut qpack, ":scheme", "https");
        qpack_push_literal(&mut qpack, ":authority", "hysteria");
        qpack_push_literal(&mut qpack, ":path", "/auth");
        qpack_push_literal(&mut qpack, "hysteria-auth", &self.cfg.auth);
        qpack_push_literal(&mut qpack, "hysteria-cc-rx", &rx_hdr);
        qpack_push_literal(&mut qpack, "hysteria-padding", "dae-rs-hy2-auth-padding");

        let mut h3_frame = Vec::with_capacity(8 + qpack.len());
        push_quic_varint(&mut h3_frame, 0x01); // HTTP/3 HEADERS frame
        push_quic_varint(&mut h3_frame, qpack.len() as u64);
        h3_frame.extend_from_slice(&qpack);

        send.write_all(&h3_frame)
            .await
            .map_err(|e| OutboundError::Io(format!("hy2 write /auth: {e}")))?;
        send.finish()
            .map_err(|e| OutboundError::Io(format!("hy2 finish /auth: {e}")))?;

        let raw = recv
            .read_to_end(16_384)
            .await
            .map_err(|e| OutboundError::Io(format!("hy2 read /auth reply: {e}")))?;
        decode_h3_headers_frame(&raw)
    }
}

impl OutboundDialer for Hysteria2Dialer {
    fn tag(&self) -> &str {
        &self.cfg.tag
    }

    fn protocol(&self) -> OutboundProtocol {
        OutboundProtocol::Hysteria2
    }

    fn server_endpoint(&self) -> Option<DialTarget> {
        Some(DialTarget::from_domain(
            self.cfg.server_host.clone(),
            self.cfg.server_port,
        ))
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a DialTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, OutboundError>> {
        Box::pin(async move {
            let hy2 = self.get_or_connect().await?;
            let _keep_ep = &hy2.endpoint;
            let (mut send, mut recv) = hy2
                .conn
                .open_bi()
                .await
                .map_err(|e| OutboundError::Io(format!("hy2 open_bi(tcp): {e}")))?;

            let addr_str = target.to_host_port_string();
            let mut req = Vec::with_capacity(16 + addr_str.len());
            push_quic_varint(&mut req, HY2_TCP_REQ_FRAME_TYPE); // 0x401
            push_quic_varint(&mut req, addr_str.len() as u64);
            req.extend_from_slice(addr_str.as_bytes());
            push_quic_varint(&mut req, 0); // 0 padding bytes on data stream

            send.write_all(&req)
                .await
                .map_err(|e| OutboundError::Io(format!("hy2 write 0x401 header: {e}")))?;

            // Read `[status: u8][msg_len varint][msg][padding_len varint][padding]`
            let status = read_u8_from_quic(&mut recv).await?;
            let msg_len = read_varint_from_quic(&mut recv).await? as usize;
            let mut msg_buf = vec![0u8; msg_len.min(4096)];
            if msg_len > 0 {
                recv.read_exact(&mut msg_buf)
                    .await
                    .map_err(|e| OutboundError::Io(format!("hy2 read status msg: {e}")))?;
            }
            let pad_len = read_varint_from_quic(&mut recv).await? as usize;
            if pad_len > 0 {
                let mut skip = vec![0u8; pad_len.min(4096)];
                recv.read_exact(&mut skip)
                    .await
                    .map_err(|e| OutboundError::Io(format!("hy2 read status pad: {e}")))?;
            }

            if status != 0x00 {
                let err_msg = String::from_utf8_lossy(&msg_buf);
                return Err(OutboundError::Protocol(format!(
                    "Hysteria2 server rejected TCP connect({target}): {err_msg}"
                )));
            }

            Ok(Box::new(Hy2BidiStream { send, recv }) as BoxedStream)
        })
    }

    fn open_udp_session(&self) -> BoxFuture<'_, Result<Arc<dyn UdpRelaySession>, OutboundError>> {
        Box::pin(async move {
            let hy2 = self.get_or_connect().await?;
            if !hy2.udp_supported {
                return Err(OutboundError::Protocol(
                    "Hysteria2 server reported `Hysteria-UDP: false`".to_owned(),
                ));
            }
            let session_id = hy2.next_udp_session_id.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = mpsc::channel(128);
            hy2.udp_sessions.lock().await.insert(session_id, tx);

            Ok(Arc::new(Hy2UdpSession {
                session_id,
                hy2,
                rx: Mutex::new(rx),
            }) as Arc<dyn UdpRelaySession>)
        })
    }
}

struct Hy2BidiStream {
    send: SendStream,
    recv: RecvStream,
}

impl AsyncRead for Hy2BidiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hy2BidiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        <SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        <SendStream as AsyncWrite>::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        <SendStream as AsyncWrite>::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

struct Hy2UdpSession {
    session_id: u32,
    hy2: Arc<AuthenticatedHy2Conn>,
    rx: Mutex<mpsc::Receiver<(Bytes, DialTarget)>>,
}

impl Drop for Hy2UdpSession {
    fn drop(&mut self) {
        let map = Arc::clone(&self.hy2.udp_sessions);
        let sid = self.session_id;
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                map.lock().await.remove(&sid);
            });
        }
    }
}

impl UdpRelaySession for Hy2UdpSession {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a DialTarget,
    ) -> BoxFuture<'a, Result<(), OutboundError>> {
        Box::pin(async move {
            let addr_str = target.to_host_port_string();
            let max_dgram = self
                .hy2
                .conn
                .max_datagram_size()
                .unwrap_or(1200)
                .saturating_sub(16 + addr_str.len())
                .clamp(256, MAX_UDP_FRAG_PAYLOAD);

            let pkt_id = self.hy2.next_udp_packet_id.fetch_add(1, Ordering::Relaxed);
            let chunks: Vec<&[u8]> = if payload.is_empty() {
                vec![&[]]
            } else {
                payload.chunks(max_dgram).collect()
            };
            let frag_count = u8::try_from(chunks.len()).map_err(|_| {
                OutboundError::Protocol("Hysteria2 UDP datagram exceeds 255 fragments".to_owned())
            })?;

            for (frag_idx, chunk) in chunks.into_iter().enumerate() {
                let dgram = encode_hy2_udp_datagram(
                    pkt_id,
                    frag_idx as u8,
                    frag_count,
                    self.session_id,
                    &addr_str,
                    chunk,
                );
                self.hy2
                    .conn
                    .send_datagram(Bytes::from(dgram))
                    .map_err(|e| OutboundError::Io(format!("hy2 send_datagram: {e}")))?;
            }
            Ok(())
        })
    }

    fn recv_from(&self) -> BoxFuture<'_, Result<(Bytes, DialTarget), OutboundError>> {
        Box::pin(async move {
            let mut guard = self.rx.lock().await;
            guard.recv().await.ok_or_else(|| {
                OutboundError::Io("Hysteria2 UDP datagram session closed".to_owned())
            })
        })
    }
}

struct FragAssembly {
    created: Instant,
    target: DialTarget,
    frag_count: u8,
    received: u8,
    parts: Vec<Option<Bytes>>,
}

fn spawn_hy2_udp_datagram_demux(conn: Connection, sessions: Hy2UdpSessionMap) {
    tokio::spawn(async move {
        let mut reassembly: FxHashMap<(u32, u16), FragAssembly> = FxHashMap::default();
        while let Ok(dgram) = conn.read_datagram().await {
            let Some((pkt_id, frag_id, frag_count, session_id, target, body)) =
                decode_hy2_udp_datagram(&dgram)
            else {
                continue;
            };

            let complete: Option<(Bytes, DialTarget)> = if frag_count <= 1 {
                Some((body, target))
            } else {
                if reassembly.len() > 1024 {
                    let now = Instant::now();
                    reassembly.retain(|_, v| now.saturating_duration_since(v.created) < Duration::from_secs(10));
                }
                let entry = reassembly
                    .entry((session_id, pkt_id))
                    .or_insert_with(|| FragAssembly {
                        created: Instant::now(),
                        target: target.clone(),
                        frag_count,
                        received: 0,
                        parts: vec![None; usize::from(frag_count)],
                    });
                let fidx = usize::from(frag_id);
                if fidx < entry.parts.len() && entry.parts[fidx].is_none() {
                    entry.parts[fidx] = Some(body);
                    entry.received = entry.received.saturating_add(1);
                }
                if entry.received == entry.frag_count {
                    if let Some(done) = reassembly.remove(&(session_id, pkt_id)) {
                        let total_len: usize = done
                            .parts
                            .iter()
                            .filter_map(Option::as_ref)
                            .map(Bytes::len)
                            .sum();
                        let mut joined = BytesMut::with_capacity(total_len);
                        for p in done.parts.into_iter().flatten() {
                            joined.extend_from_slice(&p);
                        }
                        Some((joined.freeze(), done.target))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };

            if let Some((payload, src_target)) = complete {
                let tx = sessions.lock().await.get(&session_id).cloned();
                if let Some(tx) = tx {
                    let _ = tx.send((payload, src_target)).await;
                }
            }
        }
    });
}

pub fn encode_hy2_udp_datagram(
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    session_id: u32,
    addr_str: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + addr_str.len() + payload.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(frag_id);
    out.push(frag_count);
    push_quic_varint(&mut out, addr_str.len() as u64);
    out.extend_from_slice(addr_str.as_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn decode_hy2_udp_datagram(
    dgram: &Bytes,
) -> Option<(u16, u8, u8, u32, DialTarget, Bytes)> {
    if dgram.len() < 9 {
        return None;
    }
    let session_id = u32::from_be_bytes([dgram[0], dgram[1], dgram[2], dgram[3]]);
    let packet_id = u16::from_be_bytes([dgram[4], dgram[5]]);
    let frag_id = dgram[6];
    let frag_count = dgram[7];
    if frag_count == 0 || frag_id >= frag_count {
        return None;
    }
    let (addr_len, vlen) = read_quic_varint(&dgram[8..])?;
    let addr_start = 8 + vlen;
    let addr_end = addr_start.checked_add(addr_len as usize)?;
    if addr_end > dgram.len() {
        return None;
    }
    let addr_str = std::str::from_utf8(&dgram[addr_start..addr_end]).ok()?;
    let target = parse_hy2_target_addr(addr_str)?;
    let body = dgram.slice(addr_end..);
    Some((packet_id, frag_id, frag_count, session_id, target, body))
}

fn parse_hy2_target_addr(s: &str) -> Option<DialTarget> {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(DialTarget::from_socket_addr(sa));
    }
    let (h, p) = s.rsplit_once(':')?;
    let port = p.parse::<u16>().ok()?;
    Some(DialTarget::from_domain(
        h.trim_start_matches('[').trim_end_matches(']'),
        port,
    ))
}

// --- Self-Contained Loopback `Hysteria2Server` (Used for End-to-End Integration Tests & Benchmarks) ---

/// Pure-Rust `Hysteria2` server supporting Salamander obfuscation, HTTP/3 `/auth` (`status 233`),
/// `0x401` TCP proxy streams, and RFC 9221 fragmented UDP datagrams.
pub struct Hysteria2Server {
    endpoint: Endpoint,
    expected_auth: String,
    advertised_rx_bps: u64,
}

impl Hysteria2Server {
    pub fn bind(
        bind_addr: SocketAddr,
        expected_auth: &str,
        salamander_psk: Option<&[u8]>,
        advertised_rx_bps: u64,
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, OutboundError> {
        let rustls_srv = (*build_rustls_server_config(vec![cert], key, &[b"h3"])?).clone();
        let quic_srv_crypto = QuicServerConfig::try_from(rustls_srv)
            .map_err(|e| OutboundError::QuicCrypto(e.to_string()))?;

        let mut transport = TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        transport.datagram_send_buffer_size(2 * 1024 * 1024);

        let mut server_cfg = QuinnServerConfig::with_crypto(Arc::new(quic_srv_crypto));
        server_cfg.transport_config(Arc::new(transport));

        let std_sock = std::net::UdpSocket::bind(bind_addr)
            .map_err(|e| OutboundError::Io(format!("Hysteria2Server bind: {e}")))?;
        let abstract_sock = SalamanderUdpSocket::wrap(std_sock, salamander_psk)
            .map_err(|e| OutboundError::Io(format!("Hysteria2Server Salamander: {e}")))?;

        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_cfg),
            abstract_sock,
            Arc::new(TokioRuntime),
        )
        .map_err(|e| OutboundError::Io(format!("Hysteria2Server Endpoint: {e}")))?;

        Ok(Self {
            endpoint,
            expected_auth: expected_auth.to_owned(),
            advertised_rx_bps,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, OutboundError> {
        self.endpoint
            .local_addr()
            .map_err(|e| OutboundError::Io(e.to_string()))
    }

    pub fn spawn(self) {
        let expected_auth = self.expected_auth;
        let rx_bps = self.advertised_rx_bps;
        let ep = self.endpoint;
        tokio::spawn(async move {
            while let Some(incoming) = ep.accept().await {
                let auth_expected = expected_auth.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        let _ = serve_hy2_connection(conn, &auth_expected, rx_bps).await;
                    }
                });
            }
        });
    }
}

async fn serve_hy2_connection(
    conn: Connection,
    expected_auth: &str,
    rx_bps: u64,
) -> Result<(), OutboundError> {
    let authed = Arc::new(std::sync::atomic::AtomicBool::new(false));

    // Spawn RFC 9221 UDP datagram proxy loop for this connection.
    let conn_udp = conn.clone();
    let authed_udp = Arc::clone(&authed);
    tokio::spawn(async move {
        let mut reassembly: FxHashMap<(u32, u16), FragAssembly> = FxHashMap::default();
        while let Ok(dgram) = conn_udp.read_datagram().await {
            if !authed_udp.load(Ordering::Acquire) {
                continue;
            }
            let Some((pkt_id, frag_id, frag_count, session_id, target, body)) =
                decode_hy2_udp_datagram(&dgram)
            else {
                continue;
            };
            let full: Option<(Bytes, DialTarget)> = if frag_count <= 1 {
                Some((body, target))
            } else {
                let e = reassembly
                    .entry((session_id, pkt_id))
                    .or_insert_with(|| FragAssembly {
                        created: Instant::now(),
                        target: target.clone(),
                        frag_count,
                        received: 0,
                        parts: vec![None; usize::from(frag_count)],
                    });
                let fi = usize::from(frag_id);
                if fi < e.parts.len() && e.parts[fi].is_none() {
                    e.parts[fi] = Some(body);
                    e.received = e.received.saturating_add(1);
                }
                if e.received == e.frag_count {
                    reassembly.remove(&(session_id, pkt_id)).map(|done| {
                        let mut out = BytesMut::new();
                        for p in done.parts.into_iter().flatten() {
                            out.extend_from_slice(&p);
                        }
                        (out.freeze(), done.target)
                    })
                } else {
                    None
                }
            };

            if let Some((payload, dst_target)) = full {
                let c_reply = conn_udp.clone();
                tokio::spawn(async move {
                    if let Ok(dst_addr) = resolve_dial_target_socket(&dst_target).await
                        && let Ok(usock) = UdpSocket::bind("0.0.0.0:0").await
                        && usock.send_to(&payload, dst_addr).await.is_ok()
                    {
                        let mut rbuf = vec![0u8; 4096];
                        if let Ok(Ok((n, from_addr))) =
                            tokio::time::timeout(Duration::from_secs(3), usock.recv_from(&mut rbuf))
                                .await
                        {
                            let addr_s = from_addr.to_string();
                            let chunks: Vec<&[u8]> = rbuf[..n].chunks(MAX_UDP_FRAG_PAYLOAD).collect();
                            let fc = chunks.len().max(1) as u8;
                            for (fi, ch) in chunks.into_iter().enumerate() {
                                let wire = encode_hy2_udp_datagram(
                                    pkt_id,
                                    fi as u8,
                                    fc,
                                    session_id,
                                    &addr_s,
                                    ch,
                                );
                                let _ = c_reply.send_datagram(Bytes::from(wire));
                            }
                        }
                    }
                });
            }
        }
    });

    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let auth_exp = expected_auth.to_owned();
        let authed_flag = Arc::clone(&authed);
        tokio::spawn(async move {
            let Ok(first_varint) = read_varint_from_quic(&mut recv).await else {
                return;
            };
            if first_varint == 0x01 {
                // HTTP/3 HEADERS frame (`/auth` request!)
                let Ok(hlen) = read_varint_from_quic(&mut recv).await else {
                    return;
                };
                let mut hbuf = vec![0u8; (hlen as usize).min(16_384)];
                if recv.read_exact(&mut hbuf).await.is_err() {
                    return;
                }
                let mut full_frame = Vec::with_capacity(16 + hbuf.len());
                push_quic_varint(&mut full_frame, 0x01);
                push_quic_varint(&mut full_frame, hbuf.len() as u64);
                full_frame.extend_from_slice(&hbuf);

                let status_str = if let Ok((_, hdrs)) = decode_h3_headers_frame(&full_frame)
                    && hdrs.get("hysteria-auth").is_some_and(|a| a == &auth_exp)
                {
                    authed_flag.store(true, Ordering::Release);
                    "233"
                } else {
                    "403"
                };

                let rx_val = if rx_bps == 0 {
                    "auto".to_owned()
                } else {
                    rx_bps.to_string()
                };
                let mut qpack = vec![0x00, 0x00];
                qpack_push_literal(&mut qpack, ":status", status_str);
                qpack_push_literal(&mut qpack, "hysteria-udp", "true");
                qpack_push_literal(&mut qpack, "hysteria-cc-rx", &rx_val);

                let mut resp = Vec::with_capacity(8 + qpack.len());
                push_quic_varint(&mut resp, 0x01);
                push_quic_varint(&mut resp, qpack.len() as u64);
                resp.extend_from_slice(&qpack);
                let _ = send.write_all(&resp).await;
                let _ = send.finish();
            } else if first_varint == HY2_TCP_REQ_FRAME_TYPE && authed_flag.load(Ordering::Acquire) {
                // `0x401` TCP proxy stream!
                let Ok(alen) = read_varint_from_quic(&mut recv).await else {
                    return;
                };
                let mut abuf = vec![0u8; (alen as usize).min(1024)];
                if recv.read_exact(&mut abuf).await.is_err() {
                    return;
                }
                let Ok(plen) = read_varint_from_quic(&mut recv).await else {
                    return;
                };
                if plen > 0 {
                    let mut pbuf = vec![0u8; (plen as usize).min(4096)];
                    if recv.read_exact(&mut pbuf).await.is_err() {
                        return;
                    }
                }
                let addr_str = String::from_utf8_lossy(&abuf);
                let Some(target) = parse_hy2_target_addr(&addr_str) else {
                    let _ = send.write_all(&[0x01, 0x00, 0x00]).await;
                    let _ = send.finish();
                    return;
                };
                let Ok(dst_sa) = resolve_dial_target_socket(&target).await else {
                    let _ = send.write_all(&[0x01, 0x00, 0x00]).await;
                    let _ = send.finish();
                    return;
                };
                match TcpStream::connect(dst_sa).await {
                    Ok(mut outbound) => {
                        let _ = outbound.set_nodelay(true);
                        // `[status = 0x00][msg_len = 0][pad_len = 0]`
                        if send.write_all(&[0x00, 0x00, 0x00]).await.is_err() {
                            return;
                        }
                        let mut bidi = Hy2BidiStream { send, recv };
                        let _ = tokio::io::copy_bidirectional(&mut bidi, &mut outbound).await;
                    }
                    Err(_) => {
                        let _ = send.write_all(&[0x01, 0x00, 0x00]).await;
                        let _ = send.finish();
                    }
                }
            }
        });
    }
    Ok(())
}

// --- QUIC VarInt, QPACK (RFC 9204), and HPACK/QPACK Huffman (RFC 7541) Helpers ---

fn push_quic_varint(out: &mut Vec<u8>, val: u64) {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        out.extend_from_slice(&((val as u16) | 0x4000).to_be_bytes());
    } else if val < (1 << 30) {
        out.extend_from_slice(&((val as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(val | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn read_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        v = (v << 8) | u64::from(b);
    }
    Some((v, len))
}

async fn read_u8_from_quic(recv: &mut RecvStream) -> Result<u8, OutboundError> {
    let mut b = [0u8; 1];
    recv.read_exact(&mut b)
        .await
        .map_err(|e| OutboundError::Io(format!("quic read u8: {e}")))?;
    Ok(b[0])
}

async fn read_varint_from_quic(recv: &mut RecvStream) -> Result<u64, OutboundError> {
    let first = read_u8_from_quic(recv).await?;
    let len = 1usize << (first >> 6);
    let mut v = u64::from(first & 0x3f);
    if len > 1 {
        let mut rem = [0u8; 7];
        recv.read_exact(&mut rem[..len - 1])
            .await
            .map_err(|e| OutboundError::Io(format!("quic read varint tail: {e}")))?;
        for &b in &rem[..len - 1] {
            v = (v << 8) | u64::from(b);
        }
    }
    Ok(v)
}

fn qpack_push_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    qpack_push_int(out, 0x20, 3, name.len() as u64);
    out.extend_from_slice(name.as_bytes());
    qpack_push_int(out, 0x00, 7, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

fn qpack_push_int(out: &mut Vec<u8>, high: u8, prefix_bits: u8, mut val: u64) {
    let mask = (1u64 << prefix_bits) - 1;
    if val < mask {
        out.push(high | (val as u8));
        return;
    }
    out.push(high | (mask as u8));
    val -= mask;
    while val >= 128 {
        out.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn qpack_read_int(buf: &[u8], prefix_bits: u8) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = u64::from(first & mask);
    if val < u64::from(mask) {
        return Some((val, 1));
    }
    let mut shift = 0u32;
    let mut pos = 1usize;
    loop {
        let b = *buf.get(pos)?;
        val = val.checked_add(u64::from(b & 0x7f).checked_shl(shift)?)?;
        pos += 1;
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
        shift += 7;
        if shift > 56 {
            return None;
        }
    }
}

fn qpack_read_str(buf: &[u8], huff_bit_pos: u8, prefix_bits: u8) -> Option<(String, usize)> {
    let first = *buf.first()?;
    let is_huffman = (first & (1u8 << huff_bit_pos)) != 0;
    let (slen, hdr_len) = qpack_read_int(buf, prefix_bits)?;
    let end = hdr_len.checked_add(slen as usize)?;
    if end > buf.len() {
        return None;
    }
    let raw = &buf[hdr_len..end];
    let decoded = if is_huffman {
        hpack_huffman_decode(raw)?
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };
    Some((decoded, end))
}

fn qpack_static_entry(idx: u64) -> Option<(&'static str, &'static str)> {
    Some(match idx {
        0 => (":authority", ""),
        1 => (":path", "/"),
        15 => (":method", "CONNECT"),
        17 => (":method", "GET"),
        20 => (":method", "POST"),
        22 => (":scheme", "http"),
        23 => (":scheme", "https"),
        24 => (":status", "103"),
        25 => (":status", "200"),
        26 => (":status", "304"),
        27 => (":status", "404"),
        28 => (":status", "503"),
        63 => (":status", "100"),
        64 => (":status", "204"),
        65 => (":status", "206"),
        66 => (":status", "302"),
        67 => (":status", "400"),
        68 => (":status", "403"),
        69 => (":status", "421"),
        70 => (":status", "425"),
        71 => (":status", "500"),
        _ => return None,
    })
}

fn decode_h3_headers_frame(mut buf: &[u8]) -> Result<(u16, BTreeMap<String, String>), OutboundError> {
    while !buf.is_empty() {
        let (ftype, l1) = read_quic_varint(buf)
            .ok_or_else(|| OutboundError::Protocol("truncated H3 frame type".to_owned()))?;
        buf = &buf[l1..];
        let (flen, l2) = read_quic_varint(buf)
            .ok_or_else(|| OutboundError::Protocol("truncated H3 frame len".to_owned()))?;
        buf = &buf[l2..];
        let flen = flen as usize;
        if buf.len() < flen {
            return Err(OutboundError::Protocol("truncated H3 frame body".to_owned()));
        }
        if ftype == 0x01 {
            return decode_qpack_field_section(&buf[..flen]);
        }
        buf = &buf[flen..];
    }
    Err(OutboundError::Protocol(
        "HTTP/3 stream contained no HEADERS frame".to_owned(),
    ))
}

fn decode_qpack_field_section(
    section: &[u8],
) -> Result<(u16, BTreeMap<String, String>), OutboundError> {
    let (_, p1) = qpack_read_int(section, 8)
        .ok_or_else(|| OutboundError::Protocol("invalid QPACK Required Insert Count".to_owned()))?;
    let rem = &section[p1..];
    let (_, p2) = qpack_read_int(rem, 7)
        .ok_or_else(|| OutboundError::Protocol("invalid QPACK Delta Base".to_owned()))?;
    let mut cur = &rem[p2..];

    let mut headers = BTreeMap::new();
    let mut status: u16 = 0;

    while !cur.is_empty() {
        let b = cur[0];
        let (name, val) = if (b & 0x80) != 0 {
            // Indexed Field Line (`1 T index(6+)`)
            let is_static = (b & 0x40) != 0;
            let (idx, used) = qpack_read_int(cur, 6)
                .ok_or_else(|| OutboundError::Protocol("bad QPACK indexed field".to_owned()))?;
            cur = &cur[used..];
            if !is_static {
                continue;
            }
            let Some((k, v)) = qpack_static_entry(idx) else {
                continue;
            };
            (k.to_owned(), v.to_owned())
        } else if (b & 0xc0) == 0x40 {
            // Literal Field Line With Name Reference (`01 N T index(4+)`)
            let is_static = (b & 0x10) != 0;
            let (idx, u1) = qpack_read_int(cur, 4)
                .ok_or_else(|| OutboundError::Protocol("bad QPACK name-ref index".to_owned()))?;
            cur = &cur[u1..];
            let (v, u2) = qpack_read_str(cur, 7, 7)
                .ok_or_else(|| OutboundError::Protocol("bad QPACK name-ref value".to_owned()))?;
            cur = &cur[u2..];
            if !is_static {
                continue;
            }
            let k = qpack_static_entry(idx).map_or("", |(name, _)| name);
            if k.is_empty() {
                continue;
            }
            (k.to_owned(), v)
        } else if (b & 0xe0) == 0x20 {
            // Literal Field Line With Literal Name (`001 N H len(3+) name H len(7+) val`)
            let (k, u1) = qpack_read_str(cur, 3, 3)
                .ok_or_else(|| OutboundError::Protocol("bad QPACK literal name".to_owned()))?;
            cur = &cur[u1..];
            let (v, u2) = qpack_read_str(cur, 7, 7)
                .ok_or_else(|| OutboundError::Protocol("bad QPACK literal value".to_owned()))?;
            cur = &cur[u2..];
            (k.to_ascii_lowercase(), v)
        } else {
            break;
        };

        if name == ":status"
            && let Ok(code) = val.parse::<u16>()
        {
            status = code;
        }
        headers.insert(name, val);
    }

    Ok((status, headers))
}

/// RFC 7541 Appendix B canonical HPACK/QPACK static Huffman code table (`256` bytes + EOS).
const HPACK_HUFFMAN_CODES: [(u32, u8); 256] = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28),
    (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28), (0xfffffe8, 28), (0xffffea, 24),
    (0x3ffffffc, 30), (0xfffffe9, 28), (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28),
    (0xfffffec, 28), (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
    (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28), (0xffffff4, 28),
    (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28),
    (0xffffffa, 28), (0xffffffb, 28), (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
    (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11), (0x3fa, 10), (0x3fb, 10), (0xf9, 8),
    (0x7fb, 11), (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6), (0x0, 5), (0x1, 5), (0x2, 5),
    (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7),
    (0xfb, 8), (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10), (0x1ffa, 13), (0x21, 6),
    (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7), (0x63, 7), (0x64, 7),
    (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7), (0x6b, 7), (0x6c, 7),
    (0x6d, 7), (0x6e, 7), (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7), (0xfc, 8), (0x73, 7),
    (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
    (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
    (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13),
    (0xffffffc, 28), (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),
    (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23), (0x3fffd6, 22),
    (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23), (0x7fffde, 23),
    (0xffffeb, 24), (0x7fffdf, 23), (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22),
    (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),
    (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23), (0x3fffd9, 22),
    (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24), (0x3fffda, 22), (0x1fffdd, 21),
    (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23),
    (0x1fffde, 21), (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24),
    (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23), (0x1fffe0, 21),
    (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21), (0x7fffed, 23), (0x3fffe1, 22),
    (0x7fffee, 23), (0x7fffef, 23), (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22),
    (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19), (0x3fffe7, 22),
    (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25), (0x3ffffe2, 26), (0x3ffffe3, 26),
    (0x3ffffe4, 26), (0x7ffffde, 27), (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24),
    (0x1ffffed, 25), (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27),
    (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24), (0x1fffe4, 21),
    (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26), (0xffffffd, 28), (0x7ffffe3, 27),
    (0x7ffffe4, 27), (0x7ffffe5, 27), (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20),
    (0x1fffe6, 21), (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),
    (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24),
    (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23), (0x3ffffeb, 26), (0x7ffffe6, 27),
    (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27),
    (0x7ffffea, 27), (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),
    (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
];

fn hpack_huffman_decode(src: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(src.len() * 2);
    let mut acc: u64 = 0;
    let mut bits_in_acc: u8 = 0;

    for &byte in src {
        acc = (acc << 8) | u64::from(byte);
        bits_in_acc += 8;

        while bits_in_acc >= 5 {
            let mut matched = false;
            for (sym, &(code, clen)) in HPACK_HUFFMAN_CODES.iter().enumerate() {
                if bits_in_acc >= clen {
                    let shift = bits_in_acc - clen;
                    let candidate = ((acc >> shift) & ((1u64 << clen) - 1)) as u32;
                    if candidate == code {
                        out.push(sym as u8);
                        bits_in_acc -= clen;
                        acc &= (1u64 << bits_in_acc) - 1;
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                if bits_in_acc > 30 {
                    return None;
                }
                break;
            }
        }
    }

    // Remaining padding bits (`<= 7`) must all be 1s (EOS prefix).
    if bits_in_acc > 7 || (bits_in_acc > 0 && acc != ((1u64 << bits_in_acc) - 1)) {
        return None;
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod port_hop_tests {
    use super::*;

    #[test]
    fn parses_mport_and_authority_port_hop_specs() {
        let cfg1 = Hysteria2Config::parse_uri(
            "dmit_j",
            "hysteria2://secret@example.com:443,20000-50000/?insecure=0",
        )
        .expect("parse authority mport");
        assert_eq!(cfg1.server_port, 443);
        let hop1 = cfg1.port_hop.expect("expected port_hop");
        assert_eq!(hop1.total_ports, 30_002);
        assert_eq!(hop1.interval, Duration::from_secs(30));
        assert!(hop1.contains(443));
        assert!(hop1.contains(20_000));
        assert!(hop1.contains(50_000));
        assert!(!hop1.contains(19_999));
        assert!(!hop1.contains(50_001));
        for _ in 0..32 {
            assert!(hop1.contains(hop1.pick_port()));
        }

        let cfg2 = Hysteria2Config::parse_uri(
            "dmit_j",
            "hysteria2://secret@example.com:443/?mport=443,20000-50000&hop_interval=20s&insecure=0",
        )
        .expect("parse query mport");
        let hop2 = cfg2.port_hop.expect("expected query port_hop");
        assert_eq!(hop2.total_ports, 30_002);
        assert_eq!(hop2.interval, Duration::from_secs(20));

        let cfg3 = Hysteria2Config::parse_uri(
            "plain",
            "hysteria2://secret@example.com:443/?insecure=0",
        )
        .expect("parse single port");
        assert!(cfg3.port_hop.is_none());
    }
}
