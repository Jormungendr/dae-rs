// SPDX-License-Identifier: Apache-2.0
//! `Rage v1` (`rage://`) outbound client dialer for `dae-rs`:
//! - L0: Hardware-accelerated `AEGIS-128X2` (`rage-simd`) + `X-Wing` PQ hybrid / `PSK-Elligator2` + authenticated mimic header (`webrtc`/`dtls`/`stun`/`raw`)
//! - L1: `1-RTT` pipelined TCP streams + interned-address dynamic Cauchy `GF(2^8)` Micro-FEC UDP datagrams
//! - L2: Tuning-free `SSCP-PROB` `RageCcController` (with `cc=legacy` rollback) & lock-free `RageCcTelemetry` driving adaptive FEC parity
//! - L3: Dynamic port hopping (`ports=20000-50000`) + automatic TCP `:443` TLS 1.3 stealth fallback & QUIC failback
//! - L4: Early-handshake `MorphingStream` shaping (first 6 writes only)

use std::fmt::Debug;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    AsyncUdpSocket, ClientConfig as QuinnClientConfig, Connection, Endpoint, EndpointConfig,
    MtuDiscoveryConfig, RecvStream, SendStream, TokioRuntime, TransportConfig, UdpPoller, VarInt,
};
use rage_proto::cc::RageCcConfig;
pub use rage_proto::cc::{RageCcMode, RageCcRegime, RageCcTelemetry};
use rage_proto::frame::{
    MorphingStream, RageAddr, RageUdpDefragger, SessionAuthClaims,
    encode_rage_udp_datagrams_with_parity, encode_tcp_open_header, open_ack_token,
    seal_auth_token,
};
use rage_proto::mux_tcp::{RageMuxHandle, client_handshake_tcp_mux};
use rage_proto::wire_l0::{MimicProfile, RageAuthCredential, RageClientWire};
use rage_proto::{
    RAGE_ALPN, RAGE_CONTROL_STREAM_MAGIC, RAGE_EKM_CTX, RAGE_EKM_LABEL, RAGE_FLAG_FEC_ENABLED,
    RAGE_FLAG_MORPH_ENABLED, RAGE_FLAG_UDP_ENABLED, RAGE_MAX_QUIC_MTU,
};
use rage_simd::RageXWingPublicKey;
use rustc_hash::FxHashMap;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::sync::{Mutex, mpsc};
use tokio_rustls::TlsConnector;

use crate::hysteria2::{
    PortHopConfig, PortHopState, extract_authority_port_spec, parse_hop_interval,
    parse_rate_to_bytes_per_sec,
};
use crate::types::{
    BoxFuture, BoxedStream, DialTarget, OutboundDialer, ParsedProxyUri, TargetHost,
    UdpRelaySession, build_custom_rustls_client_config,
};
use crate::{OutboundError, OutboundProtocol};

/// Active transport carrier currently backing [`RageDialer`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RageCarrierKind {
    Disconnected = 0,
    QuicPrimary = 1,
    TcpFallback = 2,
}

impl RageCarrierKind {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::QuicPrimary,
            2 => Self::TcpFallback,
            _ => Self::Disconnected,
        }
    }
}

/// Configuration parsed from a `rage://` node URI.
#[derive(Clone, Debug)]
pub struct RageClientConfig {
    pub tag: String,
    pub server_host: String,
    pub server_port: u16,
    pub auth: String,
    pub sni: String,
    pub insecure: bool,
    /// Preferred post-quantum `X-Wing` (`Elligator2-X25519 + ML-KEM-768`) server public key (`pub=`).
    /// Falls back to `PSK-Elligator2` derived from `wire_key` / `auth` when omitted.
    pub cred: RageAuthCredential,
    pub mimic_profile: MimicProfile,
    pub port_hop: Option<PortHopConfig>,
    pub tcp_fallback: bool,
    pub tcp_port: u16,
    pub quic_timeout: Duration,
    pub probe_interval: Duration,
    pub fec: bool,
    pub fec_parity: u8,
    pub morph: bool,
    pub cc_mode: RageCcMode,
    pub up_bytes_per_sec: Option<u64>,
    pub down_bytes_per_sec: Option<u64>,
    pub extra_roots: Vec<CertificateDer<'static>>,
}

impl RageClientConfig {
    pub fn parse_uri(default_tag: &str, raw_uri: &str) -> Result<Self, OutboundError> {
        let parsed = ParsedProxyUri::parse(raw_uri, 443)?;
        if parsed.scheme != "rage" {
            return Err(OutboundError::Uri(format!(
                "expected `rage://`, got `{}://`",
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
                "rage URI requires non-empty auth credentials before `@`".to_owned(),
            ));
        }

        let sni = parsed
            .query_str(&["sni", "peer"])
            .unwrap_or(&parsed.host)
            .to_owned();
        let insecure = parsed.query_bool(&["insecure", "allowInsecure", "skip-cert-verify"]);

        let cred = if let Some(pk_b64) = parsed.query_str(&["pub", "public_key", "publicKey"]) {
            let pk = RageXWingPublicKey::from_b64url(pk_b64)
                .map_err(|e| OutboundError::Uri(format!("invalid Rage X-Wing pubkey: {e}")))?;
            RageAuthCredential::XWingPub(Box::new(pk))
        } else {
            let wk = parsed
                .query_str(&["wire_key", "wireKey", "obfs-password"])
                .unwrap_or(&auth)
                .as_bytes()
                .to_vec();
            RageAuthCredential::PskSeed(wk)
        };

        let mimic_profile = match parsed.query_str(&["mimic", "mimic_header"]) {
            Some(m) => MimicProfile::parse(m).map_err(|e| OutboundError::Uri(e.to_string()))?,
            None => MimicProfile::WebRtcSrtp,
        };

        let hop_interval = match parsed.query_str(&["mportHopInt", "hop_interval", "hop-interval"]) {
            Some(raw_int) => parse_hop_interval(raw_int)?,
            None => Duration::from_secs(15),
        };
        let auth_port_spec = extract_authority_port_spec(raw_uri);
        let port_hop_spec = parsed.query_str(&["mport", "ports"]).or(auth_port_spec);
        let port_hop = match port_hop_spec {
            Some(spec) => {
                let cfg = PortHopConfig::parse(spec, hop_interval)?;
                (cfg.total_ports > 1).then_some(cfg)
            }
            None => None,
        };

        let tcp_fallback = match parsed.query_str(&["tcp_fallback", "tcpFallback"]) {
            Some(_) => parsed.query_bool(&["tcp_fallback", "tcpFallback"]),
            None => true,
        };
        let default_tcp_port = if auth_port_spec.is_some() {
            443
        } else {
            parsed.port
        };
        let tcp_port = parsed
            .query_str(&["tcp_port", "tcpPort"])
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(default_tcp_port);

        let quic_timeout_ms = parsed
            .query_str(&["quic_timeout_ms", "quicTimeoutMs"])
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(1500)
            .clamp(150, 10_000);
        let probe_interval_ms = parsed
            .query_str(&["probe_interval_ms", "probeIntervalMs"])
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(15_000)
            .clamp(100, 300_000);

        let fec = match parsed.query_str(&["fec"]) {
            Some(_) => parsed.query_bool(&["fec"]),
            None => true,
        };
        let fec_parity = parsed
            .query_str(&["fec_parity", "fecParity"])
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(2)
            .min(4);
        let morph = match parsed.query_str(&["morph"]) {
            Some(_) => parsed.query_bool(&["morph"]),
            None => true,
        };
        let cc_mode = match parsed.query_str(&["cc", "cc_mode", "cc_override"]) {
            Some(raw) => RageCcMode::parse(raw).ok_or_else(|| {
                OutboundError::Uri(format!(
                    "unsupported rage cc `{raw}` (expected `prob` or `legacy`)"
                ))
            })?,
            None => RageCcMode::Prob,
        };

        let (up_bytes_per_sec, down_bytes_per_sec) = parse_rage_bw_pair(&parsed)?;

        let tag = if !default_tag.is_empty() {
            default_tag.to_owned()
        } else if !parsed.fragment.is_empty() {
            parsed.fragment
        } else {
            format!("rage-{}:{}", parsed.host, parsed.port)
        };

        Ok(Self {
            tag,
            server_host: parsed.host,
            server_port: parsed.port,
            auth,
            sni,
            insecure,
            cred,
            mimic_profile,
            port_hop,
            tcp_fallback,
            tcp_port,
            quic_timeout: Duration::from_millis(quic_timeout_ms),
            probe_interval: Duration::from_millis(probe_interval_ms),
            fec,
            fec_parity,
            morph,
            cc_mode,
            up_bytes_per_sec,
            down_bytes_per_sec,
            extra_roots: Vec::new(),
        })
    }

    fn pick_udp_port(&self, _attempt: usize) -> u16 {
        self.port_hop
            .as_ref()
            .map_or(self.server_port, PortHopConfig::pick_port)
    }
}

fn parse_rage_bw_pair(
    parsed: &ParsedProxyUri,
) -> Result<(Option<u64>, Option<u64>), OutboundError> {
    let up = match parsed.query_str(&["upmbps", "up_mbps", "maxTx", "max_tx"]) {
        Some(up_s) => Some(parse_rate_to_bytes_per_sec(up_s)?),
        None => None,
    };
    let down = match parsed.query_str(&["downmbps", "down_mbps", "maxRx", "max_rx"]) {
        Some(down_s) => Some(parse_rate_to_bytes_per_sec(down_s)?),
        None => None,
    };
    Ok((up, down))
}

struct WritePoller {
    sock: Arc<UdpSocket>,
    fut: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl Debug for WritePoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WritePoller").finish()
    }
}

impl UdpPoller for WritePoller {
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

struct RageClientUdpSocket {
    sock: Arc<UdpSocket>,
    wire: RageClientWire,
    port_hop: Option<PortHopState>,
}

impl Debug for RageClientUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RageClientUdpSocket")
            .field("local_addr", &self.sock.local_addr().ok())
            .field("profile", &self.wire.profile())
            .field("port_hop", &self.port_hop.is_some())
            .finish()
    }
}

impl AsyncUdpSocket for RageClientUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(WritePoller {
            sock: Arc::clone(&self.sock),
            fut: None,
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        let eff_dst = match self.port_hop {
            Some(ref hop) => hop.rewrite_send_dst(transmit.destination),
            None => transmit.destination,
        };
        // Prepend the RFC 5389 STUN X-Wing/Elligator2 Binding Request until confirmed (max 4x).
        if let Some(stun_req) = self.wire.maybe_take_stun_prelude() {
            let _ = self.sock.try_send_to(stun_req, eff_dst);
        }
        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len().max(1));
        for seg in transmit.contents.chunks(seg_size) {
            let sealed = self.wire.seal_outgoing(seg);
            self.sock.try_send_to(&sealed, eff_dst)?;
        }
        Ok(())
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
        let mut raw = [0u8; 2048];
        loop {
            let mut rbuf = ReadBuf::new(&mut raw);
            match self.sock.poll_recv_from(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(peer)) => {
                    let n = rbuf.filled().len();
                    if let Some(plain) = self.wire.open_incoming(&raw[..n]) {
                        let copy_len = plain.len().min(bufs[0].len());
                        bufs[0][..copy_len].copy_from_slice(&plain[..copy_len]);
                        meta[0] = quinn::udp::RecvMeta {
                            addr: peer,
                            len: copy_len,
                            stride: copy_len,
                            ecn: None,
                            dst_ip: None,
                        };
                        if let Some(ref hop) = self.port_hop {
                            hop.rewrite_recv_meta(&mut meta[..1]);
                        }
                        return Poll::Ready(Ok(1));
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    fn may_fragment(&self) -> bool {
        false
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

type RageUdpTxMap = Arc<Mutex<FxHashMap<u32, mpsc::Sender<(Option<RageAddr>, Bytes)>>>>;

struct RageQuicSession {
    _endpoint: Endpoint,
    conn: Connection,
    udp_enabled: bool,
    fec_parity: u8,
    morph: bool,
    cc_telemetry: Arc<RageCcTelemetry>,
    udp_sessions: RageUdpTxMap,
    next_udp_sid: AtomicU32,
    next_udp_pid: AtomicU16,
}

struct RageTcpSession {
    mux: RageMuxHandle,
    udp_enabled: bool,
    fec_parity: u8,
    morph: bool,
    udp_sessions: RageUdpTxMap,
    next_udp_sid: AtomicU32,
    next_udp_pid: AtomicU16,
}

enum ActiveSession {
    Quic(Arc<RageQuicSession>),
    Tcp(Arc<RageTcpSession>),
}

struct DialerState {
    quic: Option<Arc<RageQuicSession>>,
    tcp: Option<Arc<RageTcpSession>>,
    next_quic_probe: Instant,
}

/// Full-featured `Rage v1` (`rage://`) outbound dialer with dual-carrier QUIC <-> TCP `:443`
/// auto-failover and background QUIC recovery probing.
pub struct RageDialer {
    cfg: RageClientConfig,
    quic_crypto: Arc<dyn quinn::crypto::ClientConfig>,
    tcp_tls_cfg: Arc<rustls::ClientConfig>,
    state: Arc<Mutex<DialerState>>,
    active_carrier: Arc<AtomicU8>,
    probe_inflight: Arc<AtomicBool>,
    port_cursor: AtomicUsize,
}

impl RageDialer {
    pub fn new(cfg: RageClientConfig) -> Result<Self, OutboundError> {
        let _ = RageClientWire::new(&cfg.cred, cfg.mimic_profile)
            .map_err(|e| OutboundError::Uri(e.to_string()))?;

        let quic_tls = build_custom_rustls_client_config(
            &[RAGE_ALPN],
            cfg.insecure,
            &cfg.extra_roots,
        );
        let quic_crypto: Arc<dyn quinn::crypto::ClientConfig> = Arc::new(
            QuicClientConfig::try_from((*quic_tls).clone())
                .map_err(|e| OutboundError::QuicCrypto(e.to_string()))?,
        );
        let tcp_tls_cfg = build_custom_rustls_client_config(
            &[b"http/1.1"],
            cfg.insecure,
            &cfg.extra_roots,
        );

        Ok(Self {
            cfg,
            quic_crypto,
            tcp_tls_cfg,
            state: Arc::new(Mutex::new(DialerState {
                quic: None,
                tcp: None,
                next_quic_probe: Instant::now(),
            })),
            active_carrier: Arc::new(AtomicU8::new(RageCarrierKind::Disconnected as u8)),
            probe_inflight: Arc::new(AtomicBool::new(false)),
            port_cursor: AtomicUsize::new(0),
        })
    }

    pub fn active_carrier(&self) -> RageCarrierKind {
        RageCarrierKind::from_u8(self.active_carrier.load(Ordering::Acquire))
    }

    pub fn cc_mode(&self) -> RageCcMode {
        self.cfg.cc_mode
    }

    pub async fn active_cc_telemetry(&self) -> Option<Arc<RageCcTelemetry>> {
        self.state
            .lock()
            .await
            .quic
            .as_ref()
            .map(|q| Arc::clone(&q.cc_telemetry))
    }

    /// Explicitly drops the current QUIC session (useful for fault-injection testing and reconnect).
    pub async fn force_quic_reset(&self) {
        let mut st = self.state.lock().await;
        if let Some(q) = st.quic.take() {
            q.conn.close(quinn::VarInt::from_u32(0), b"reset");
        }
        st.next_quic_probe = Instant::now();
        if st.tcp.is_some() {
            self.active_carrier
                .store(RageCarrierKind::TcpFallback as u8, Ordering::Release);
        } else {
            self.active_carrier
                .store(RageCarrierKind::Disconnected as u8, Ordering::Release);
        }
    }

    async fn resolve_server_ip(&self) -> Result<IpAddr, OutboundError> {
        if let Ok(ip) = self.cfg.server_host.parse::<IpAddr>() {
            return Ok(ip);
        }
        let addrs: Vec<SocketAddr> =
            lookup_host((self.cfg.server_host.as_str(), self.cfg.server_port))
                .await
                .map_err(|e| {
                    OutboundError::Io(format!("resolve rage host `{}`: {e}", self.cfg.server_host))
                })?
                .collect();
        addrs
            .iter()
            .copied()
            .find(SocketAddr::is_ipv4)
            .or_else(|| addrs.first().copied())
            .map(|a| a.ip())
            .ok_or_else(|| {
                OutboundError::Io(format!(
                    "no addresses resolved for rage host `{}`",
                    self.cfg.server_host
                ))
            })
    }

    async fn connect_quic(&self) -> Result<Arc<RageQuicSession>, OutboundError> {
        let ip = self.resolve_server_ip().await?;
        let attempt = self.port_cursor.fetch_add(1, Ordering::Relaxed);
        let port = self.cfg.pick_udp_port(attempt);
        let addr = SocketAddr::new(ip, port);

        let bind_addr = if addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let std_sock = std::net::UdpSocket::bind(bind_addr)
            .map_err(|e| OutboundError::Io(format!("rage bind UDP: {e}")))?;
        std_sock
            .set_nonblocking(true)
            .map_err(|e| OutboundError::Io(format!("rage set_nonblocking: {e}")))?;
        let wire = RageClientWire::new(&self.cfg.cred, self.cfg.mimic_profile)
            .map_err(|e| OutboundError::Protocol(e.to_string()))?;
        let abstract_sock = Arc::new(RageClientUdpSocket {
            sock: Arc::new(
                UdpSocket::from_std(std_sock)
                    .map_err(|e| OutboundError::Io(format!("rage tokio UdpSocket: {e}")))?,
            ),
            wire,
            port_hop: self
                .cfg
                .port_hop
                .clone()
                .map(|cfg| PortHopState::new(addr, cfg)),
        });

        let mut transport = TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        transport.datagram_send_buffer_size(2 * 1024 * 1024);
        transport.stream_receive_window(VarInt::from_u32(8 * 1024 * 1024));
        transport.receive_window(VarInt::from_u32(16 * 1024 * 1024));
        transport.send_window(16 * 1024 * 1024);
        if self.cfg.tcp_fallback {
            let idle_dur = (self.cfg.quic_timeout * 4)
                .clamp(Duration::from_millis(1200), Duration::from_secs(6));
            let ka_dur = (idle_dur / 4).max(Duration::from_millis(300));
            transport.keep_alive_interval(Some(ka_dur));
            if let Ok(idle) = idle_dur.try_into() {
                transport.max_idle_timeout(Some(idle));
            }
        } else {
            transport.keep_alive_interval(Some(Duration::from_secs(10)));
            if let Ok(idle) = Duration::from_secs(30).try_into() {
                transport.max_idle_timeout(Some(idle));
            }
        }
        let mut mtu_cfg = MtuDiscoveryConfig::default();
        mtu_cfg.upper_bound(RAGE_MAX_QUIC_MTU);
        transport.mtu_discovery_config(Some(mtu_cfg));
        let cc_telemetry = Arc::new(RageCcTelemetry::new());
        let max_fec_parity = if self.cfg.fec { self.cfg.fec_parity } else { 0 };
        transport.congestion_controller_factory(Arc::new(
            RageCcConfig::new(self.cfg.up_bytes_per_sec.unwrap_or(0), true)
                .with_mode(self.cfg.cc_mode)
                .with_telemetry(Arc::clone(&cc_telemetry), max_fec_parity),
        ));

        let mut client_cfg = QuinnClientConfig::new(Arc::clone(&self.quic_crypto));
        client_cfg.transport_config(Arc::new(transport));

        let mut endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            abstract_sock,
            Arc::new(TokioRuntime),
        )
        .map_err(|e| OutboundError::Io(format!("rage Endpoint::new: {e}")))?;
        endpoint.set_default_client_config(client_cfg);

        let sni = if self.cfg.sni.is_empty() {
            self.cfg.server_host.as_str()
        } else {
            self.cfg.sni.as_str()
        };

        let conn = tokio::time::timeout(
            self.cfg.quic_timeout,
            async {
                endpoint
                    .connect(addr, sni)
                    .map_err(|e| OutboundError::Io(format!("rage quic connect({addr}): {e}")))?
                    .await
                    .map_err(|e| OutboundError::Io(format!("rage quic handshake({addr}): {e}")))
            },
        )
        .await
        .map_err(|_| OutboundError::Io(format!("rage QUIC connect({addr}) timed out")))??;

        let mut ekm = [0u8; 32];
        conn.export_keying_material(&mut ekm, RAGE_EKM_LABEL, RAGE_EKM_CTX)
            .map_err(|_| OutboundError::Protocol("rage EKM export failed".to_owned()))?;

        let mut req_flags = RAGE_FLAG_UDP_ENABLED;
        if self.cfg.fec {
            req_flags |= RAGE_FLAG_FEC_ENABLED;
        }
        if self.cfg.morph {
            req_flags |= RAGE_FLAG_MORPH_ENABLED;
        }
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let claims = SessionAuthClaims {
            auth: self.cfg.auth.clone(),
            client_rx_bps: self.cfg.down_bytes_per_sec.unwrap_or(0),
            client_tx_bps: self.cfg.up_bytes_per_sec.unwrap_or(0),
            flags: req_flags,
            sent_unix_ms: now_ms,
        };
        let auth_ikm = self.cfg.cred.auth_ikm();
        let auth_tok = seal_auth_token(&ekm, &auth_ikm, &claims)
            .map_err(|e| OutboundError::Protocol(e.to_string()))?;

        let mut ctrl_uni = conn
            .open_uni()
            .await
            .map_err(|e| OutboundError::Io(format!("rage open_uni(ctrl): {e}")))?;
        let mut ctrl_buf = Vec::with_capacity(6 + auth_tok.len());
        ctrl_buf.extend_from_slice(&RAGE_CONTROL_STREAM_MAGIC.to_be_bytes());
        ctrl_buf.extend_from_slice(&(auth_tok.len() as u16).to_be_bytes());
        ctrl_buf.extend_from_slice(&auth_tok);
        ctrl_uni
            .write_all(&ctrl_buf)
            .await
            .map_err(|e| OutboundError::Io(format!("rage write ctrl: {e}")))?;
        let _ = ctrl_uni.finish();

        // Read sealed server ack (wait bounded by `quic_timeout`).
        let (udp_enabled, fec, morph) = tokio::time::timeout(self.cfg.quic_timeout, async {
            let mut s_uni = conn
                .accept_uni()
                .await
                .map_err(|e| OutboundError::Protocol(format!("rage wait ack stream: {e}")))?;
            let mut magic_b = [0u8; 4];
            s_uni
                .read_exact(&mut magic_b)
                .await
                .map_err(|e| OutboundError::Protocol(format!("rage ack magic: {e}")))?;
            if u32::from_be_bytes(magic_b) != RAGE_CONTROL_STREAM_MAGIC {
                return Err(OutboundError::Protocol("bad Rage ack magic".to_owned()));
            }
            let mut len_b = [0u8; 2];
            s_uni
                .read_exact(&mut len_b)
                .await
                .map_err(|e| OutboundError::Protocol(format!("rage ack len: {e}")))?;
            let alen = usize::from(u16::from_be_bytes(len_b));
            let mut abuf = vec![0u8; alen.min(4096)];
            s_uni
                .read_exact(&mut abuf)
                .await
                .map_err(|e| OutboundError::Protocol(format!("rage ack body: {e}")))?;
            let ack = open_ack_token(&ekm, &auth_ikm, &abuf)
                .map_err(|e| OutboundError::Protocol(e.to_string()))?;
            if !ack.ok {
                return Err(OutboundError::Protocol(format!(
                    "rage auth rejected: {}",
                    ack.message
                )));
            }
            Ok((
                (ack.flags & RAGE_FLAG_UDP_ENABLED) != 0,
                (ack.flags & RAGE_FLAG_FEC_ENABLED) != 0,
                (ack.flags & RAGE_FLAG_MORPH_ENABLED) != 0,
            ))
        })
        .await
        .map_err(|_| OutboundError::Protocol("rage auth ack timed out".to_owned()))??;

        let udp_sessions: RageUdpTxMap = Arc::new(Mutex::new(FxHashMap::default()));
        spawn_rage_client_udp_demux(conn.clone(), Arc::clone(&udp_sessions));

        Ok(Arc::new(RageQuicSession {
            _endpoint: endpoint,
            conn,
            udp_enabled,
            fec_parity: if fec { self.cfg.fec_parity } else { 0 },
            morph,
            cc_telemetry,
            udp_sessions,
            next_udp_sid: AtomicU32::new(1),
            next_udp_pid: AtomicU16::new(1),
        }))
    }

    async fn connect_tcp_fallback(&self) -> Result<Arc<RageTcpSession>, OutboundError> {
        let ip = self.resolve_server_ip().await?;
        let addr = SocketAddr::new(ip, self.cfg.tcp_port);
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| OutboundError::Io(format!("rage TCP fallback connect({addr}): {e}")))?;
        let _ = tcp.set_nodelay(true);

        let sni_str = if self.cfg.sni.is_empty() {
            self.cfg.server_host.clone()
        } else {
            self.cfg.sni.clone()
        };
        let server_name = ServerName::try_from(sni_str.clone())
            .map_err(|_| OutboundError::InvalidServerName(sni_str.clone()))?;
        let connector = TlsConnector::from(Arc::clone(&self.tcp_tls_cfg));
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| OutboundError::Io(format!("rage TCP TLS handshake: {e}")))?;

        let mut ekm = [0u8; 32];
        tls.get_ref()
            .1
            .export_keying_material(&mut ekm, RAGE_EKM_LABEL, Some(RAGE_EKM_CTX))
            .map_err(|_| OutboundError::Protocol("rage TCP EKM export failed".to_owned()))?;

        let mut req_flags = RAGE_FLAG_UDP_ENABLED;
        if self.cfg.fec {
            req_flags |= RAGE_FLAG_FEC_ENABLED;
        }
        if self.cfg.morph {
            req_flags |= RAGE_FLAG_MORPH_ENABLED;
        }
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let claims = SessionAuthClaims {
            auth: self.cfg.auth.clone(),
            client_rx_bps: self.cfg.down_bytes_per_sec.unwrap_or(0),
            client_tx_bps: self.cfg.up_bytes_per_sec.unwrap_or(0),
            flags: req_flags,
            sent_unix_ms: now_ms,
        };
        let auth_ikm = self.cfg.cred.auth_ikm();
        let (mux, ack) = client_handshake_tcp_mux(
            tls,
            &ekm,
            &auth_ikm,
            &sni_str,
            &claims,
        )
        .await
        .map_err(|e| OutboundError::Protocol(format!("rage TCP fallback upgrade: {e}")))?;

        let udp_sessions: RageUdpTxMap = Arc::new(Mutex::new(FxHashMap::default()));
        spawn_rage_tcp_udp_demux(mux.clone(), Arc::clone(&udp_sessions));

        Ok(Arc::new(RageTcpSession {
            mux,
            udp_enabled: (ack.flags & RAGE_FLAG_UDP_ENABLED) != 0,
            fec_parity: if (ack.flags & RAGE_FLAG_FEC_ENABLED) != 0 {
                self.cfg.fec_parity
            } else {
                0
            },
            morph: (ack.flags & RAGE_FLAG_MORPH_ENABLED) != 0,
            udp_sessions,
            next_udp_sid: AtomicU32::new(1),
            next_udp_pid: AtomicU16::new(1),
        }))
    }

    fn maybe_spawn_quic_recovery_probe(&self) {
        if self
            .probe_inflight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let probe_inflight = Arc::clone(&self.probe_inflight);
        let state = Arc::clone(&self.state);
        let active_carrier = Arc::clone(&self.active_carrier);
        let dialer = self.clone_for_probe();
        tokio::spawn(async move {
            let res = dialer.connect_quic().await;
            let mut st = state.lock().await;
            match res {
                Ok(q) => {
                    st.quic = Some(q);
                    active_carrier.store(RageCarrierKind::QuicPrimary as u8, Ordering::Release);
                }
                Err(_) => {
                    st.next_quic_probe = Instant::now() + dialer.cfg.probe_interval;
                }
            }
            probe_inflight.store(false, Ordering::Release);
        });
    }

    fn clone_for_probe(&self) -> Self {
        Self {
            cfg: self.cfg.clone(),
            quic_crypto: Arc::clone(&self.quic_crypto),
            tcp_tls_cfg: Arc::clone(&self.tcp_tls_cfg),
            state: Arc::clone(&self.state),
            active_carrier: Arc::clone(&self.active_carrier),
            probe_inflight: Arc::clone(&self.probe_inflight),
            port_cursor: AtomicUsize::new(self.port_cursor.load(Ordering::Relaxed)),
        }
    }

    async fn failover_from_quic(
        &self,
        dead_conn: &Connection,
    ) -> Result<Arc<RageTcpSession>, OutboundError> {
        dead_conn.close(quinn::VarInt::from_u32(1), b"udp-blackhole");
        {
            let mut st = self.state.lock().await;
            if let Some(ref q) = st.quic
                && q.conn.close_reason().is_some()
            {
                st.quic = None;
            }
            if let Some(ref t) = st.tcp
                && !t.mux.is_closed()
            {
                self.active_carrier
                    .store(RageCarrierKind::TcpFallback as u8, Ordering::Release);
                return Ok(Arc::clone(t));
            }
        }
        let t = self.connect_tcp_fallback().await?;
        let mut st = self.state.lock().await;
        if let Some(ref q) = st.quic
            && q.conn.close_reason().is_some()
        {
            st.quic = None;
        }
        st.tcp = Some(Arc::clone(&t));
        st.next_quic_probe = Instant::now() + self.cfg.probe_interval;
        self.active_carrier
            .store(RageCarrierKind::TcpFallback as u8, Ordering::Release);
        Ok(t)
    }

    async fn get_active_session(&self) -> Result<ActiveSession, OutboundError> {
        {
            let mut st = self.state.lock().await;
            if let Some(ref q) = st.quic {
                if q.conn.close_reason().is_none() {
                    self.active_carrier
                        .store(RageCarrierKind::QuicPrimary as u8, Ordering::Release);
                    return Ok(ActiveSession::Quic(Arc::clone(q)));
                }
                st.quic = None;
            }
            if let Some(t) = st.tcp.clone() {
                if !t.mux.is_closed() {
                    if Instant::now() >= st.next_quic_probe {
                        st.next_quic_probe = Instant::now() + self.cfg.probe_interval;
                        self.maybe_spawn_quic_recovery_probe();
                    }
                    self.active_carrier
                        .store(RageCarrierKind::TcpFallback as u8, Ordering::Release);
                    return Ok(ActiveSession::Tcp(t));
                }
                st.tcp = None;
            }
        }

        // Try primary QUIC carrier first.
        match self.connect_quic().await {
            Ok(q) => {
                let mut st = self.state.lock().await;
                st.quic = Some(Arc::clone(&q));
                self.active_carrier
                    .store(RageCarrierKind::QuicPrimary as u8, Ordering::Release);
                Ok(ActiveSession::Quic(q))
            }
            Err(quic_err) => {
                if !self.cfg.tcp_fallback {
                    self.active_carrier
                        .store(RageCarrierKind::Disconnected as u8, Ordering::Release);
                    return Err(quic_err);
                }
                let t = self.connect_tcp_fallback().await.map_err(|tcp_err| {
                    OutboundError::Io(format!(
                        "rage QUIC failed ({quic_err}) and TCP fallback failed ({tcp_err})"
                    ))
                })?;
                let mut st = self.state.lock().await;
                st.tcp = Some(Arc::clone(&t));
                st.next_quic_probe = Instant::now() + self.cfg.probe_interval;
                self.active_carrier
                    .store(RageCarrierKind::TcpFallback as u8, Ordering::Release);
                Ok(ActiveSession::Tcp(t))
            }
        }
    }
}

fn target_to_rage_addr(target: &DialTarget) -> Result<RageAddr, OutboundError> {
    match &target.host {
        TargetHost::Ip(IpAddr::V4(ip)) => Ok(RageAddr::Ipv4(*ip, target.port)),
        TargetHost::Ip(IpAddr::V6(ip)) => Ok(RageAddr::Ipv6(*ip, target.port)),
        TargetHost::Domain(s) => RageAddr::parse_host_port(s, target.port)
            .map_err(|e| OutboundError::Protocol(e.to_string())),
    }
}

fn rage_addr_to_target(addr: &RageAddr) -> DialTarget {
    match addr {
        RageAddr::Ipv4(ip, port) => DialTarget::from_socket_addr(SocketAddr::new(IpAddr::V4(*ip), *port)),
        RageAddr::Ipv6(ip, port) => DialTarget::from_socket_addr(SocketAddr::new(IpAddr::V6(*ip), *port)),
        RageAddr::Domain(d, port) => DialTarget::from_domain(d, *port),
    }
}

impl OutboundDialer for RageDialer {
    fn tag(&self) -> &str {
        &self.cfg.tag
    }

    fn protocol(&self) -> OutboundProtocol {
        OutboundProtocol::Rage
    }

    fn server_endpoint(&self) -> Option<DialTarget> {
        Some(DialTarget::from_domain(&self.cfg.server_host, self.cfg.server_port))
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a DialTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, OutboundError>> {
        Box::pin(async move {
            let raddr = target_to_rage_addr(target)?;
            match self.get_active_session().await? {
                ActiveSession::Quic(q) => {
                    let (send, recv) = q
                        .conn
                        .open_bi()
                        .await
                        .map_err(|e| OutboundError::Io(format!("rage open_bi(tcp): {e}")))?;
                    let hdr = encode_tcp_open_header(&raddr, q.morph);
                    let stream = PipelinedQuicStream {
                        send,
                        recv,
                        pending_hdr: Some(hdr),
                    };
                    let primary = MorphingStream::new(stream, q.morph);
                    if self.cfg.tcp_fallback {
                        let rx_baseline = q.conn.stats().udp_rx.datagrams;
                        let timeout = (self.cfg.quic_timeout * 2).max(Duration::from_millis(500));
                        Ok(Box::new(RageFailoverTcpStream::new(
                            self.clone_for_probe(),
                            q.conn.clone(),
                            raddr,
                            Box::new(primary) as BoxedStream,
                            rx_baseline,
                            timeout,
                        )) as BoxedStream)
                    } else {
                        Ok(Box::new(primary) as BoxedStream)
                    }
                }
                ActiveSession::Tcp(t) => {
                    let stream = t
                        .mux
                        .open_tcp_stream(&raddr, t.morph, &[])
                        .await
                        .map_err(|e| OutboundError::Io(format!("rage tcp mux open: {e}")))?;
                    Ok(Box::new(stream) as BoxedStream)
                }
            }
        })
    }

    fn open_udp_session(&self) -> BoxFuture<'_, Result<Arc<dyn UdpRelaySession>, OutboundError>> {
        Box::pin(async move {
            let initial = self.get_active_session().await?;
            if self.cfg.tcp_fallback {
                let sess = RageResilientUdpSession::new(self.clone_for_probe(), initial).await?;
                return Ok(Arc::new(sess) as Arc<dyn UdpRelaySession>);
            }
            match initial {
                ActiveSession::Quic(q) => {
                    if !q.udp_enabled {
                        return Err(OutboundError::Protocol("Rage server disabled UDP".to_owned()));
                    }
                    let sid = q.next_udp_sid.fetch_add(1, Ordering::Relaxed);
                    let (tx, rx) = mpsc::channel(128);
                    q.udp_sessions.lock().await.insert(sid, tx);
                    Ok(Arc::new(RageQuicUdpSession {
                        session_id: sid,
                        session: q,
                        rx: Mutex::new(rx),
                        sent_first_addr: AtomicBool::new(false),
                        cached_target: Mutex::new(None),
                    }) as Arc<dyn UdpRelaySession>)
                }
                ActiveSession::Tcp(t) => {
                    if !t.udp_enabled {
                        return Err(OutboundError::Protocol("Rage server disabled UDP".to_owned()));
                    }
                    let sid = t.next_udp_sid.fetch_add(1, Ordering::Relaxed);
                    let (tx, rx) = mpsc::channel(128);
                    t.udp_sessions.lock().await.insert(sid, tx);
                    Ok(Arc::new(RageTcpUdpSession {
                        session_id: sid,
                        session: t,
                        rx: Mutex::new(rx),
                        sent_first_addr: AtomicBool::new(false),
                        cached_target: Mutex::new(None),
                    }) as Arc<dyn UdpRelaySession>)
                }
            }
        })
    }
}

/// `1-RTT` pipelined QUIC stream: coalesces `RageTcpOpenHeader` with the caller's very first
/// `poll_write` payload into a single QUIC STREAM frame (zero extra roundtrip wait!).
struct PipelinedQuicStream {
    send: SendStream,
    recv: RecvStream,
    pending_hdr: Option<Vec<u8>>,
}

impl AsyncRead for PipelinedQuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for PipelinedQuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(hdr) = self.pending_hdr.take() {
            let mut combined = Vec::with_capacity(hdr.len() + buf.len());
            combined.extend_from_slice(&hdr);
            combined.extend_from_slice(buf);
            match <SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, &combined) {
                Poll::Ready(Ok(written)) => {
                    if written >= hdr.len() {
                        return Poll::Ready(Ok((written - hdr.len()).min(buf.len())));
                    }
                    self.pending_hdr = Some(combined[written..hdr.len()].to_vec());
                    return Poll::Pending;
                }
                Poll::Pending => {
                    self.pending_hdr = Some(hdr);
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        <SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(hdr) = self.pending_hdr.take() {
            match <SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, &hdr) {
                Poll::Ready(Ok(written)) if written >= hdr.len() => {}
                Poll::Ready(Ok(written)) => {
                    self.pending_hdr = Some(hdr[written..].to_vec());
                    return Poll::Pending;
                }
                Poll::Pending => {
                    self.pending_hdr = Some(hdr);
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        <SendStream as AsyncWrite>::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(hdr) = self.pending_hdr.take() {
            match <SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, &hdr) {
                Poll::Ready(Ok(written)) if written >= hdr.len() => {}
                Poll::Ready(Ok(written)) => {
                    self.pending_hdr = Some(hdr[written..].to_vec());
                    return Poll::Pending;
                }
                Poll::Pending => {
                    self.pending_hdr = Some(hdr);
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        <SendStream as AsyncWrite>::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

fn spawn_rage_tcp_udp_demux(mux: RageMuxHandle, sessions: RageUdpTxMap) {
    tokio::spawn(async move {
        let mut defrag = RageUdpDefragger::default();
        while let Some(raw) = mux.recv_udp().await {
            if let Some(msg) = defrag.feed(&raw)
                && let Some(tx) = sessions.lock().await.get(&msg.session_id).cloned()
            {
                let _ = tx.try_send((msg.target, msg.data));
            }
        }
    });
}

fn spawn_rage_client_udp_demux(conn: Connection, sessions: RageUdpTxMap) {
    tokio::spawn(async move {
        let mut defrag = RageUdpDefragger::default();
        while let Ok(dgram) = conn.read_datagram().await {
            if let Some(msg) = defrag.feed(&dgram)
                && let Some(tx) = sessions.lock().await.get(&msg.session_id).cloned()
            {
                let _ = tx.try_send((msg.target, msg.data));
            }
        }
    });
}

struct RageQuicUdpSession {
    session_id: u32,
    session: Arc<RageQuicSession>,
    rx: Mutex<mpsc::Receiver<(Option<RageAddr>, Bytes)>>,
    sent_first_addr: AtomicBool,
    cached_target: Mutex<Option<RageAddr>>,
}

impl Drop for RageQuicUdpSession {
    fn drop(&mut self) {
        let map = Arc::clone(&self.session.udp_sessions);
        let sid = self.session_id;
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                map.lock().await.remove(&sid);
            });
        }
    }
}

#[inline]
fn effective_quic_fec_parity(max_fec_parity: u8, telemetry: &RageCcTelemetry) -> u8 {
    if max_fec_parity == 0 || telemetry.regime() != RageCcRegime::ExogenousLoss {
        0
    } else {
        telemetry.recommended_fec(max_fec_parity)
    }
}

impl UdpRelaySession for RageQuicUdpSession {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a DialTarget,
    ) -> BoxFuture<'a, Result<(), OutboundError>> {
        Box::pin(async move {
            let raddr = target_to_rage_addr(target)?;
            let send_addr = if !self.sent_first_addr.swap(true, Ordering::AcqRel) {
                Some(raddr.clone())
            } else {
                None
            };
            *self.cached_target.lock().await = Some(raddr);
            let pid = self.session.next_udp_pid.fetch_add(1, Ordering::Relaxed);
            let max_frag = self
                .session
                .conn
                .max_datagram_size()
                .unwrap_or(1100)
                .saturating_sub(64)
                .max(256);
            let eff_parity =
                effective_quic_fec_parity(self.session.fec_parity, &self.session.cc_telemetry);
            let pkts = encode_rage_udp_datagrams_with_parity(
                self.session_id,
                pid,
                send_addr.as_ref(),
                payload,
                max_frag,
                eff_parity,
            );
            for pkt in pkts {
                self.session
                    .conn
                    .send_datagram(pkt)
                    .map_err(|e| OutboundError::Io(format!("rage send_datagram: {e}")))?;
            }
            Ok(())
        })
    }

    fn recv_from(&self) -> BoxFuture<'_, Result<(Bytes, DialTarget), OutboundError>> {
        Box::pin(async move {
            let (opt_addr, data) = self
                .rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| OutboundError::Io("rage UDP session closed".to_owned()))?;
            let addr = if let Some(a) = opt_addr {
                *self.cached_target.lock().await = Some(a.clone());
                a
            } else {
                self.cached_target
                    .lock()
                    .await
                    .clone()
                    .unwrap_or(RageAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0))
            };
            Ok((data, rage_addr_to_target(&addr)))
        })
    }
}

struct RageTcpUdpSession {
    session_id: u32,
    session: Arc<RageTcpSession>,
    rx: Mutex<mpsc::Receiver<(Option<RageAddr>, Bytes)>>,
    sent_first_addr: AtomicBool,
    cached_target: Mutex<Option<RageAddr>>,
}

impl Drop for RageTcpUdpSession {
    fn drop(&mut self) {
        let map = Arc::clone(&self.session.udp_sessions);
        let sid = self.session_id;
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                map.lock().await.remove(&sid);
            });
        }
    }
}

impl UdpRelaySession for RageTcpUdpSession {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a DialTarget,
    ) -> BoxFuture<'a, Result<(), OutboundError>> {
        Box::pin(async move {
            let raddr = target_to_rage_addr(target)?;
            let send_addr = if !self.sent_first_addr.swap(true, Ordering::AcqRel) {
                Some(raddr.clone())
            } else {
                None
            };
            *self.cached_target.lock().await = Some(raddr);
            let pid = self.session.next_udp_pid.fetch_add(1, Ordering::Relaxed);
            let pkts = encode_rage_udp_datagrams_with_parity(
                self.session_id,
                pid,
                send_addr.as_ref(),
                payload,
                1000,
                self.session.fec_parity,
            );
            for pkt in pkts {
                self.session
                    .mux
                    .send_udp(&pkt)
                    .await
                    .map_err(|e| OutboundError::Io(format!("rage tcp udp send: {e}")))?;
            }
            Ok(())
        })
    }

    fn recv_from(&self) -> BoxFuture<'_, Result<(Bytes, DialTarget), OutboundError>> {
        Box::pin(async move {
            let (opt_addr, data) = self
                .rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| OutboundError::Io("rage tcp fallback UDP closed".to_owned()))?;
            let addr = if let Some(a) = opt_addr {
                *self.cached_target.lock().await = Some(a.clone());
                a
            } else {
                self.cached_target
                    .lock()
                    .await
                    .clone()
                    .unwrap_or(RageAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0))
            };
            Ok((data, rage_addr_to_target(&addr)))
        })
    }
}

const MAX_FAILOVER_REPLAY_BYTES: usize = 16_384;

/// Wraps a `QuicPrimary` TCP stream and transparently fails over to `TCP :443` stealth mux if
/// zero UDP datagrams/ACKs arrive from the peer before the watchdog deadline (mid-session blackhole).
struct RageFailoverTcpStream {
    dialer: RageDialer,
    quic_conn: Connection,
    target: RageAddr,
    primary: Option<BoxedStream>,
    fallback: Option<BoxedStream>,
    failing_over: Option<Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send>>>,
    init_tx_buf: Vec<u8>,
    can_replay: bool,
    received_any: bool,
    rx_baseline: u64,
    watchdog_dur: Duration,
    watchdog: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl RageFailoverTcpStream {
    fn new(
        dialer: RageDialer,
        quic_conn: Connection,
        target: RageAddr,
        primary: BoxedStream,
        rx_baseline: u64,
        watchdog_dur: Duration,
    ) -> Self {
        Self {
            dialer,
            quic_conn,
            target,
            primary: Some(primary),
            fallback: None,
            failing_over: None,
            init_tx_buf: Vec::new(),
            can_replay: true,
            received_any: false,
            rx_baseline,
            watchdog_dur,
            watchdog: None,
        }
    }

    fn start_failover(&mut self) {
        self.primary = None;
        self.watchdog = None;
        self.can_replay = false;
        let replay = std::mem::take(&mut self.init_tx_buf);
        let dialer = self.dialer.clone_for_probe();
        let dead_conn = self.quic_conn.clone();
        let target = self.target.clone();
        self.failing_over = Some(Box::pin(async move {
            let t = dialer
                .failover_from_quic(&dead_conn)
                .await
                .map_err(|e| io::Error::other(format!("rage mid-session failover: {e}")))?;
            let s = t
                .mux
                .open_tcp_stream(&target, t.morph, &replay)
                .await
                .map_err(|e| io::Error::other(format!("rage fallback open_tcp_stream: {e}")))?;
            Ok(Box::new(s) as BoxedStream)
        }));
    }

    fn should_failover_now(&self) -> bool {
        self.quic_conn.close_reason().is_some()
            || self.quic_conn.stats().udp_rx.datagrams == self.rx_baseline
    }
}

impl AsyncRead for RageFailoverTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some(ref mut fb) = self.fallback {
                return Pin::new(fb.as_mut()).poll_read(cx, buf);
            }
            if let Some(ref mut fut) = self.failing_over {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(s)) => {
                        self.failing_over = None;
                        self.fallback = Some(s);
                        continue;
                    }
                    Poll::Ready(Err(e)) => {
                        self.failing_over = None;
                        return Poll::Ready(Err(e));
                    }
                }
            }
            let Some(ref mut prim) = self.primary else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "rage stream closed",
                )));
            };
            let before = buf.filled().len();
            match Pin::new(prim.as_mut()).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    if !self.received_any && buf.filled().len() > before {
                        self.received_any = true;
                        self.can_replay = false;
                        self.init_tx_buf.clear();
                        self.watchdog = None;
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => {
                    if !self.received_any && self.can_replay {
                        self.start_failover();
                        continue;
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    if !self.received_any && self.can_replay {
                        if self.watchdog.is_none() {
                            self.watchdog = Some(Box::pin(tokio::time::sleep(self.watchdog_dur)));
                        }
                        if let Some(ref mut wd) = self.watchdog
                            && wd.as_mut().poll(cx).is_ready()
                        {
                            if self.should_failover_now() {
                                self.start_failover();
                                continue;
                            }
                            // Peer QUIC stack DID receive/ACK packets; upstream server is just slow.
                            self.can_replay = false;
                            self.init_tx_buf.clear();
                            self.watchdog = None;
                        }
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl AsyncWrite for RageFailoverTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(ref mut fb) = self.fallback {
            return Pin::new(fb.as_mut()).poll_write(cx, buf);
        }
        if let Some(ref mut fut) = self.failing_over {
            return match fut.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(s)) => {
                    self.failing_over = None;
                    self.fallback = Some(s);
                    match self.fallback.as_mut() {
                        Some(fb) => Pin::new(fb.as_mut()).poll_write(cx, buf),
                        None => Poll::Pending,
                    }
                }
                Poll::Ready(Err(e)) => {
                    self.failing_over = None;
                    Poll::Ready(Err(e))
                }
            };
        }
        let Some(ref mut prim) = self.primary else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "rage stream closed",
            )));
        };
        match Pin::new(prim.as_mut()).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if !self.received_any && self.can_replay {
                    if self.init_tx_buf.len().saturating_add(n) <= MAX_FAILOVER_REPLAY_BYTES {
                        self.init_tx_buf.extend_from_slice(&buf[..n]);
                        if self.watchdog.is_none() {
                            self.watchdog = Some(Box::pin(tokio::time::sleep(self.watchdog_dur)));
                        }
                    } else {
                        self.can_replay = false;
                        self.init_tx_buf.clear();
                    }
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => {
                if !self.received_any && self.can_replay {
                    self.start_failover();
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(Err(e))
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(ref mut fb) = self.fallback {
            return Pin::new(fb.as_mut()).poll_flush(cx);
        }
        if let Some(ref mut fut) = self.failing_over {
            return match fut.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(s)) => {
                    self.failing_over = None;
                    self.fallback = Some(s);
                    match self.fallback.as_mut() {
                        Some(fb) => Pin::new(fb.as_mut()).poll_flush(cx),
                        None => Poll::Pending,
                    }
                }
                Poll::Ready(Err(e)) => {
                    self.failing_over = None;
                    Poll::Ready(Err(e))
                }
            };
        }
        match self.primary.as_mut() {
            Some(prim) => Pin::new(prim.as_mut()).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(ref mut fb) = self.fallback {
            return Pin::new(fb.as_mut()).poll_shutdown(cx);
        }
        if let Some(ref mut fut) = self.failing_over {
            return match fut.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(s)) => {
                    self.failing_over = None;
                    self.fallback = Some(s);
                    match self.fallback.as_mut() {
                        Some(fb) => Pin::new(fb.as_mut()).poll_shutdown(cx),
                        None => Poll::Pending,
                    }
                }
                Poll::Ready(Err(e)) => {
                    self.failing_over = None;
                    Poll::Ready(Err(e))
                }
            };
        }
        match self.primary.as_mut() {
            Some(prim) => Pin::new(prim.as_mut()).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

enum BoundCarrierKind {
    Quic(Connection),
    Tcp(RageMuxHandle),
}

struct BoundCarrierUdp {
    kind: BoundCarrierKind,
    inner: Arc<dyn UdpRelaySession>,
    pump: tokio::task::JoinHandle<()>,
}

impl Drop for BoundCarrierUdp {
    fn drop(&mut self) {
        self.pump.abort();
    }
}

impl BoundCarrierUdp {
    fn matches(&self, active: &ActiveSession) -> bool {
        match (&self.kind, active) {
            (BoundCarrierKind::Quic(c), ActiveSession::Quic(q)) => {
                c.close_reason().is_none() && c.stable_id() == q.conn.stable_id()
            }
            (BoundCarrierKind::Tcp(m), ActiveSession::Tcp(t)) => {
                !m.is_closed() && m.is_closed() == t.mux.is_closed()
            }
            _ => false,
        }
    }
}

/// Carrier-following UDP relay session: automatically rebinds between `QuicPrimary` and
/// `TcpFallback` across mid-session blackholes and automatic QUIC recoveries.
struct RageResilientUdpSession {
    dialer: RageDialer,
    merged_tx: mpsc::Sender<(Bytes, DialTarget)>,
    merged_rx: Mutex<mpsc::Receiver<(Bytes, DialTarget)>>,
    binding: Mutex<Option<BoundCarrierUdp>>,
}

impl RageResilientUdpSession {
    async fn new(dialer: RageDialer, initial: ActiveSession) -> Result<Self, OutboundError> {
        let (merged_tx, merged_rx) = mpsc::channel(128);
        let bound = Self::bind_session(initial, &merged_tx).await?;
        Ok(Self {
            dialer,
            merged_tx,
            merged_rx: Mutex::new(merged_rx),
            binding: Mutex::new(Some(bound)),
        })
    }

    async fn bind_session(
        active: ActiveSession,
        merged_tx: &mpsc::Sender<(Bytes, DialTarget)>,
    ) -> Result<BoundCarrierUdp, OutboundError> {
        let (kind, inner): (BoundCarrierKind, Arc<dyn UdpRelaySession>) = match active {
            ActiveSession::Quic(q) => {
                if !q.udp_enabled {
                    return Err(OutboundError::Protocol("Rage server disabled UDP".to_owned()));
                }
                let sid = q.next_udp_sid.fetch_add(1, Ordering::Relaxed);
                let (tx, rx) = mpsc::channel(128);
                q.udp_sessions.lock().await.insert(sid, tx);
                let conn = q.conn.clone();
                let inner = Arc::new(RageQuicUdpSession {
                    session_id: sid,
                    session: q,
                    rx: Mutex::new(rx),
                    sent_first_addr: AtomicBool::new(false),
                    cached_target: Mutex::new(None),
                }) as Arc<dyn UdpRelaySession>;
                (BoundCarrierKind::Quic(conn), inner)
            }
            ActiveSession::Tcp(t) => {
                if !t.udp_enabled {
                    return Err(OutboundError::Protocol("Rage server disabled UDP".to_owned()));
                }
                let sid = t.next_udp_sid.fetch_add(1, Ordering::Relaxed);
                let (tx, rx) = mpsc::channel(128);
                t.udp_sessions.lock().await.insert(sid, tx);
                let mux = t.mux.clone();
                let inner = Arc::new(RageTcpUdpSession {
                    session_id: sid,
                    session: t,
                    rx: Mutex::new(rx),
                    sent_first_addr: AtomicBool::new(false),
                    cached_target: Mutex::new(None),
                }) as Arc<dyn UdpRelaySession>;
                (BoundCarrierKind::Tcp(mux), inner)
            }
        };
        let pump_inner = Arc::clone(&inner);
        let pump_tx = merged_tx.clone();
        let pump = tokio::spawn(async move {
            while let Ok(pkt) = pump_inner.recv_from().await {
                if pump_tx.send(pkt).await.is_err() {
                    break;
                }
            }
        });
        Ok(BoundCarrierUdp { kind, inner, pump })
    }

    async fn current_inner(&self) -> Result<Arc<dyn UdpRelaySession>, OutboundError> {
        let active = self.dialer.get_active_session().await?;
        let mut guard = self.binding.lock().await;
        if let Some(ref b) = *guard
            && b.matches(&active)
        {
            return Ok(Arc::clone(&b.inner));
        }
        let rebound = Self::bind_session(active, &self.merged_tx).await?;
        let inner = Arc::clone(&rebound.inner);
        *guard = Some(rebound);
        Ok(inner)
    }
}

impl UdpRelaySession for RageResilientUdpSession {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a DialTarget,
    ) -> BoxFuture<'a, Result<(), OutboundError>> {
        Box::pin(async move {
            let inner = self.current_inner().await?;
            match inner.send_to(payload, target).await {
                Ok(()) => Ok(()),
                Err(_) => {
                    let active = self.dialer.get_active_session().await?;
                    let rebound = Self::bind_session(active, &self.merged_tx).await?;
                    let retry = Arc::clone(&rebound.inner);
                    *self.binding.lock().await = Some(rebound);
                    retry.send_to(payload, target).await
                }
            }
        })
    }

    fn recv_from(&self) -> BoxFuture<'_, Result<(Bytes, DialTarget), OutboundError>> {
        Box::pin(async move {
            self.merged_rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| OutboundError::Io("rage resilient UDP session closed".to_owned()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn must_parse(uri: &str) -> RageClientConfig {
        RageClientConfig::parse_uri("test", uri)
            .unwrap_or_else(|e| panic!("unexpected URI parse error for `{uri}`: {e}"))
    }

    #[test]
    fn parse_uri_cc_mode_defaults_aliases_and_rejects_invalid() {
        let def = must_parse("rage://secret@127.0.0.1:443/");
        assert_eq!(def.cc_mode, RageCcMode::Prob);
        assert!(def.fec);
        assert_eq!(def.fec_parity, 2);

        assert_eq!(
            must_parse("rage://secret@127.0.0.1:443/?cc=prob").cc_mode,
            RageCcMode::Prob
        );
        assert_eq!(
            must_parse("rage://secret@127.0.0.1:443/?cc=sscp-prob").cc_mode,
            RageCcMode::Prob
        );
        assert_eq!(
            must_parse("rage://secret@127.0.0.1:443/?cc=legacy").cc_mode,
            RageCcMode::Legacy
        );
        assert_eq!(
            must_parse("rage://secret@127.0.0.1:443/?cc_mode=legacy").cc_mode,
            RageCcMode::Legacy
        );
        assert_eq!(
            must_parse("rage://secret@127.0.0.1:443/?cc_override=legacy").cc_mode,
            RageCcMode::Legacy
        );

        assert!(matches!(
            RageClientConfig::parse_uri("bad", "rage://secret@127.0.0.1:443/?cc=brutal"),
            Err(OutboundError::Uri(_))
        ));
        assert!(matches!(
            RageClientConfig::parse_uri("bad", "rage://secret@127.0.0.1:443/?cc=unknown"),
            Err(OutboundError::Uri(_))
        ));
    }

    #[test]
    fn parse_uri_bandwidth_and_fec_parity_clamping() {
        let up_only = must_parse("rage://secret@127.0.0.1:443/?upmbps=100");
        assert_eq!(up_only.up_bytes_per_sec, Some(12_500_000));
        assert_eq!(up_only.down_bytes_per_sec, None);

        let pair = must_parse("rage://secret@127.0.0.1:443/?upmbps=100&downmbps=500&fec_parity=9");
        assert_eq!(pair.up_bytes_per_sec, Some(12_500_000));
        assert_eq!(pair.down_bytes_per_sec, Some(62_500_000));
        assert_eq!(pair.fec_parity, 4);

        let fec_off = must_parse("rage://secret@127.0.0.1:443/?fec=false&fec_parity=3");
        assert!(!fec_off.fec);
        assert_eq!(fec_off.fec_parity, 3);
    }

    #[test]
    fn effective_quic_fec_parity_respects_regime_and_cap() {
        let tel = RageCcTelemetry::new();

        tel.publish(RageCcRegime::ExogenousLoss, 3, 50_000, 100_000);
        assert_eq!(effective_quic_fec_parity(0, &tel), 0);
        assert_eq!(effective_quic_fec_parity(2, &tel), 2);
        assert_eq!(effective_quic_fec_parity(4, &tel), 3);

        for regime in [
            RageCcRegime::Clean,
            RageCcRegime::SelfQueue,
            RageCcRegime::Policer,
            RageCcRegime::Blackout,
        ] {
            tel.publish(regime, 3, 50_000, 800_000);
            assert_eq!(effective_quic_fec_parity(4, &tel), 0);
        }
    }
}
