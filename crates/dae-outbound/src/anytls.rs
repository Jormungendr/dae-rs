// SPDX-License-Identifier: Apache-2.0
//! Complete `AnyTLS` (`anytls://`) multiplexed TLS 1.3 outbound client, configurable `PaddingScheme`
//! engine (including live `cmdUpdatePaddingScheme` server push), `tls_fragment` ClientHello splitter,
//! `UoT` (UDP-over-TLS Full-Cone session), session pool, and self-contained loopback `AnyTlsServer`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rustc_hash::FxHashMap;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket, lookup_host};
use tokio::sync::{Mutex, Notify, mpsc};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::types::{
    BoxFuture, BoxedStream, DialTarget, OutboundDialer, ParsedProxyUri, TargetHost,
    UdpRelaySession, build_custom_rustls_client_config, build_rustls_server_config,
};
use crate::{ANYTLS_MAX_FRAME_PAYLOAD_BYTES, OutboundError, OutboundProtocol, anytls_password_sha256};

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;

const UOT_MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";

/// Default AnyTLS v2 padding scheme (`stop=8`, `0=30-30`, `1=100-400`, ...).
pub const DEFAULT_ANYTLS_PADDING_SCHEME: &str = "\
stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000";

/// Parsed `AnyTLS` packet-index padding schedule.
#[derive(Clone, Debug)]
pub struct PaddingScheme {
    pub stop: u32,
    pub ranges: FxHashMap<u32, (u16, u16)>,
}

impl Default for PaddingScheme {
    fn default() -> Self {
        Self::parse(DEFAULT_ANYTLS_PADDING_SCHEME)
    }
}

impl PaddingScheme {
    pub fn parse(spec: &str) -> Self {
        let mut stop = 8u32;
        let mut ranges = FxHashMap::default();
        for raw_line in spec.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("stop") {
                if let Ok(s) = v.parse::<u32>() {
                    stop = s.min(64);
                }
                continue;
            }
            if let Ok(pkt_idx) = k.parse::<u32>() {
                // Parse first `min-max` token in `v` (e.g. `400-500,c,500-1000`).
                let first_seg = v.split(',').next().unwrap_or(v).trim();
                if let Some((lo_s, hi_s)) = first_seg.split_once('-')
                    && let (Ok(lo), Ok(hi)) = (lo_s.trim().parse::<u16>(), hi_s.trim().parse::<u16>())
                {
                    ranges.insert(pkt_idx, (lo.min(hi), hi.max(lo)));
                }
            }
        }
        Self { stop, ranges }
    }

    /// Computes deterministic pseudo-random padding size for outgoing packet `pkt_idx`.
    pub fn target_size_for_packet(&self, pkt_idx: u32, seed: u32) -> Option<usize> {
        if pkt_idx >= self.stop {
            return None;
        }
        let &(lo, hi) = self.ranges.get(&pkt_idx)?;
        if hi == 0 {
            return None;
        }
        let span = u32::from(hi.saturating_sub(lo)) + 1;
        let jitter = (seed.wrapping_mul(1_664_525).wrapping_add(pkt_idx * 1_013_904_223)) % span;
        Some(usize::from(lo) + (jitter as usize))
    }
}

/// Configuration for an `AnyTLS` outbound node.
#[derive(Clone, Debug)]
pub struct AnyTlsConfig {
    pub tag: String,
    pub server_host: String,
    pub server_port: u16,
    pub password: String,
    pub sni: String,
    pub alpn: Vec<Vec<u8>>,
    pub insecure: bool,
    pub tls_fragment_len: Option<usize>,
    pub min_idle_sessions: usize,
    pub extra_roots: Vec<CertificateDer<'static>>,
}

impl AnyTlsConfig {
    pub fn parse_uri(default_tag: &str, raw_uri: &str) -> Result<Self, OutboundError> {
        let parsed = ParsedProxyUri::parse(raw_uri, 443)?;
        if parsed.scheme != "anytls" {
            return Err(OutboundError::Uri(format!(
                "expected `anytls://`, got `{}://`",
                parsed.scheme
            )));
        }
        let password = match parsed.password {
            Some(ref p) if !parsed.username.is_empty() => format!("{}:{p}", parsed.username),
            Some(ref p) => p.clone(),
            None => parsed.username.clone(),
        };
        if password.is_empty() {
            return Err(OutboundError::Uri(
                "anytls URI requires a non-empty password before `@`".to_owned(),
            ));
        }

        let sni = parsed
            .query_str(&["sni", "peer"])
            .unwrap_or(&parsed.host)
            .to_owned();
        let insecure = parsed.query_bool(&["insecure", "allowInsecure", "skip-cert-verify"]);
        let alpn = parsed
            .query_str(&["alpn"])
            .map(|s| {
                s.split(',')
                    .filter(|x| !x.is_empty())
                    .map(|x| x.trim().as_bytes().to_vec())
                    .collect()
            })
            .unwrap_or_default();

        let tls_fragment_len = if parsed.query_bool(&["tls_fragment", "fragment"]) {
            let len = parsed
                .query_str(&["tls_fragment_length"])
                .and_then(|s| s.split('-').next())
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(64);
            Some(len.clamp(8, 512))
        } else {
            None
        };

        let min_idle_sessions = parsed
            .query_str(&["min_idle_session"])
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0)
            .min(8);

        let tag = if !default_tag.is_empty() {
            default_tag.to_owned()
        } else if !parsed.fragment.is_empty() {
            parsed.fragment
        } else {
            format!("anytls-{}:{}", parsed.host, parsed.port)
        };

        Ok(Self {
            tag,
            server_host: parsed.host,
            server_port: parsed.port,
            password,
            sni,
            alpn,
            insecure,
            tls_fragment_len,
            min_idle_sessions,
            extra_roots: Vec::new(),
        })
    }
}

/// Optional DPI-evading wrapper splitting initial TLS ClientHello writes into smaller TCP segments.
struct TlsFragmentIo<S> {
    inner: S,
    frag_cap: Option<usize>,
    bytes_written: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for TlsFragmentIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsFragmentIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let slice = if let Some(cap) = self.frag_cap
            && self.bytes_written < 512
            && buf.len() > cap
        {
            &buf[..cap]
        } else {
            buf
        };
        match Pin::new(&mut self.inner).poll_write(cx, slice) {
            Poll::Ready(Ok(n)) => {
                self.bytes_written = self.bytes_written.saturating_add(n);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

enum OutFrame {
    Raw {
        cmd: u8,
        stream_id: u32,
        payload: Bytes,
    },
}

struct MultiplexedSession {
    tx: mpsc::Sender<OutFrame>,
    streams: Arc<Mutex<FxHashMap<u32, mpsc::Sender<io::Result<Bytes>>>>>,
    next_stream_id: AtomicU32,
    closed: Arc<AtomicBool>,
}

impl MultiplexedSession {
    fn is_alive(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && !self.tx.is_closed()
    }

    async fn open_stream(
        self: &Arc<Self>,
        target: &DialTarget,
    ) -> Result<AnyTlsMuxStream, OutboundError> {
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let (in_tx, in_rx) = mpsc::channel(64);
        {
            let mut map = self.streams.lock().await;
            map.insert(stream_id, in_tx);
        }

        // Send `cmdSYN` followed immediately by target SOCKS5 address header in initial `cmdPSH`.
        self.tx
            .send(OutFrame::Raw {
                cmd: CMD_SYN,
                stream_id,
                payload: Bytes::new(),
            })
            .await
            .map_err(|_| OutboundError::Protocol("AnyTLS session closed before SYN".to_owned()))?;

        let addr_hdr = encode_socks_target(target);
        self.tx
            .send(OutFrame::Raw {
                cmd: CMD_PSH,
                stream_id,
                payload: Bytes::from(addr_hdr),
            })
            .await
            .map_err(|_| OutboundError::Protocol("AnyTLS session closed before target header".to_owned()))?;

        Ok(AnyTlsMuxStream {
            stream_id,
            out_tx: self.tx.clone(),
            in_rx,
            read_chunk: Bytes::new(),
            streams_map: Arc::clone(&self.streams),
            sent_fin: false,
        })
    }
}

/// Multiplexed stream implementing `AsyncRead + AsyncWrite` with automatic `32 KiB` frame chunking.
pub struct AnyTlsMuxStream {
    stream_id: u32,
    out_tx: mpsc::Sender<OutFrame>,
    in_rx: mpsc::Receiver<io::Result<Bytes>>,
    read_chunk: Bytes,
    streams_map: Arc<Mutex<FxHashMap<u32, mpsc::Sender<io::Result<Bytes>>>>>,
    sent_fin: bool,
}

impl Drop for AnyTlsMuxStream {
    fn drop(&mut self) {
        if !self.sent_fin {
            let _ = self.out_tx.try_send(OutFrame::Raw {
                cmd: CMD_FIN,
                stream_id: self.stream_id,
                payload: Bytes::new(),
            });
        }
        if let Ok(mut guard) = self.streams_map.try_lock() {
            guard.remove(&self.stream_id);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let map = Arc::clone(&self.streams_map);
            let sid = self.stream_id;
            handle.spawn(async move {
                map.lock().await.remove(&sid);
            });
        }
    }
}

impl AsyncRead for AnyTlsMuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_chunk.is_empty() {
            let n = buf.remaining().min(self.read_chunk.len());
            buf.put_slice(&self.read_chunk.split_to(n));
            return Poll::Ready(Ok(()));
        }

        match self.in_rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())), // EOF (`cmdFIN` received)
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(e)),
            Poll::Ready(Some(Ok(mut chunk))) => {
                if chunk.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let n = buf.remaining().min(chunk.len());
                buf.put_slice(&chunk.split_to(n));
                self.read_chunk = chunk;
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for AnyTlsMuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Cap each AnyTLS frame at `ANYTLS_MAX_FRAME_PAYLOAD_BYTES` (`32 KiB`).
        // A `64 KiB` relay buffer cleanly splits into two full `32 KiB` frames with zero tiny tail frames!
        let chunk_len = buf.len().min(ANYTLS_MAX_FRAME_PAYLOAD_BYTES);
        match self.out_tx.try_send(OutFrame::Raw {
            cmd: CMD_PSH,
            stream_id: self.stream_id,
            payload: Bytes::copy_from_slice(&buf[..chunk_len]),
        }) {
            Ok(()) => Poll::Ready(Ok(chunk_len)),
            Err(mpsc::error::TrySendError::Full(_)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS multiplexed session closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.sent_fin {
            self.sent_fin = true;
            let fin = OutFrame::Raw {
                cmd: CMD_FIN,
                stream_id: self.stream_id,
                payload: Bytes::new(),
            };
            if let Err(mpsc::error::TrySendError::Full(frame)) = self.out_tx.try_send(fin)
                && let Ok(handle) = tokio::runtime::Handle::try_current()
            {
                let tx = self.out_tx.clone();
                handle.spawn(async move {
                    let _ = tx.send(frame).await;
                });
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// `AnyTLS` outbound dialer with multiplexed session pool, `PaddingScheme`, and `UoT` Full-Cone UDP.
pub struct AnyTlsDialer {
    cfg: AnyTlsConfig,
    connector: TlsConnector,
    auth_hash: [u8; 32],
    padding_scheme: Arc<RwLock<PaddingScheme>>,
    session_pool: Mutex<Vec<Arc<MultiplexedSession>>>,
}

impl AnyTlsDialer {
    pub fn new(cfg: AnyTlsConfig) -> Result<Self, OutboundError> {
        let alpn_refs: Vec<&[u8]> = cfg.alpn.iter().map(Vec::as_slice).collect();
        let tls_cfg = build_custom_rustls_client_config(&alpn_refs, cfg.insecure, &cfg.extra_roots);
        let auth_hash = anytls_password_sha256(cfg.password.as_bytes());
        Ok(Self {
            cfg,
            connector: TlsConnector::from(tls_cfg),
            auth_hash,
            padding_scheme: Arc::new(RwLock::new(PaddingScheme::default())),
            session_pool: Mutex::new(Vec::new()),
        })
    }

    async fn resolve_server_addr(&self) -> Result<SocketAddr, OutboundError> {
        if let Ok(ip) = self.cfg.server_host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, self.cfg.server_port));
        }
        let mut addrs = lookup_host((self.cfg.server_host.as_str(), self.cfg.server_port))
            .await
            .map_err(|e| {
                OutboundError::Io(format!(
                    "resolve AnyTLS host `{}`: {e}",
                    self.cfg.server_host
                ))
            })?;
        addrs.next().ok_or_else(|| {
            OutboundError::Io(format!(
                "no addresses resolved for AnyTLS host `{}`",
                self.cfg.server_host
            ))
        })
    }

    async fn get_or_establish_session(&self) -> Result<Arc<MultiplexedSession>, OutboundError> {
        {
            let mut pool = self.session_pool.lock().await;
            pool.retain(|s| s.is_alive());
            if let Some(existing) = pool.first() {
                return Ok(Arc::clone(existing));
            }
        }

        let addr = self.resolve_server_addr().await?;
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| OutboundError::Io(format!("AnyTLS connect({addr}): {e}")))?;
        let _ = tcp.set_nodelay(true);
        let session = self.handshake_session_over_io(Box::new(tcp)).await?;

        {
            let mut pool = self.session_pool.lock().await;
            pool.push(Arc::clone(&session));
        }
        Ok(session)
    }

    async fn handshake_session_over_io(
        &self,
        raw_io: BoxedStream,
    ) -> Result<Arc<MultiplexedSession>, OutboundError> {
        let sni_host = if self.cfg.sni.is_empty() {
            self.cfg.server_host.clone()
        } else {
            self.cfg.sni.clone()
        };
        let sni = ServerName::try_from(sni_host.clone())
            .map_err(|_| OutboundError::InvalidServerName(sni_host))?;

        let frag_io = TlsFragmentIo {
            inner: raw_io,
            frag_cap: self.cfg.tls_fragment_len,
            bytes_written: 0,
        };
        let mut tls = self
            .connector
            .connect(sni, frag_io)
            .await
            .map_err(|e| OutboundError::Io(format!("AnyTLS TLS handshake failed: {e}")))?;

        // 1. Send `[32B SHA-256(password)][2B pad0_len BE][pad0]` + initial `cmdSettings` frame.
        let pad0_len = self
            .padding_scheme
            .read()
            .ok()
            .and_then(|ps| ps.target_size_for_packet(0, 0xdaea_0001))
            .unwrap_or(30)
            .min(1024);

        let settings_payload = b"v=2\nclient=dae-rs/0.1\n";
        let mut greeting = Vec::with_capacity(34 + pad0_len + 7 + settings_payload.len());
        greeting.extend_from_slice(&self.auth_hash);
        greeting.extend_from_slice(&(pad0_len as u16).to_be_bytes());
        greeting.resize(34 + pad0_len, 0);
        push_anytls_frame(&mut greeting, CMD_SETTINGS, 0, settings_payload);

        tls.write_all(&greeting)
            .await
            .map_err(|e| OutboundError::Io(format!("AnyTLS write greeting: {e}")))?;
        tls.flush()
            .await
            .map_err(|e| OutboundError::Io(format!("AnyTLS flush greeting: {e}")))?;

        let (mut rd, mut wr) = tokio::io::split(tls);
        let (tx, mut rx) = mpsc::channel::<OutFrame>(256);
        let streams: Arc<Mutex<FxHashMap<u32, mpsc::Sender<io::Result<Bytes>>>>> =
            Arc::new(Mutex::new(FxHashMap::default()));
        let closed = Arc::new(AtomicBool::new(false));
        let close_notify = Arc::new(Notify::new());
        let weak_ctrl_tx = tx.downgrade();
        let session = Arc::new(MultiplexedSession {
            tx,
            streams: Arc::clone(&streams),
            next_stream_id: AtomicU32::new(1),
            closed: Arc::clone(&closed),
        });

        // Writer task: must NOT hold `Arc<MultiplexedSession>` or a strong `mpsc::Sender`,
        // otherwise `rx.recv()` hangs forever after peer FIN and leaks the TCP socket in CLOSE_WAIT.
        let scheme_wr = Arc::clone(&self.padding_scheme);
        let closed_wr = Arc::clone(&closed);
        let notify_wr = Arc::clone(&close_notify);
        let streams_wr = Arc::clone(&streams);
        tokio::spawn(async move {
            let mut pkt_idx = 1u32;
            let mut out_buf = Vec::with_capacity(ANYTLS_MAX_FRAME_PAYLOAD_BYTES + 1024);
            loop {
                if closed_wr.load(Ordering::Acquire) {
                    break;
                }
                let frame = tokio::select! {
                    biased;
                    _ = notify_wr.notified() => break,
                    msg = rx.recv() => match msg {
                        Some(f) => f,
                        None => break,
                    },
                };
                let OutFrame::Raw {
                    cmd,
                    stream_id,
                    payload,
                } = frame;
                out_buf.clear();
                push_anytls_frame(&mut out_buf, cmd, stream_id, &payload);

                // Opportunistically batch any immediately queued frames into the same TLS record.
                while out_buf.len() < ANYTLS_MAX_FRAME_PAYLOAD_BYTES
                    && let Ok(OutFrame::Raw {
                        cmd: c2,
                        stream_id: s2,
                        payload: p2,
                    }) = rx.try_recv()
                {
                    push_anytls_frame(&mut out_buf, c2, s2, &p2);
                }

                // Apply `PaddingScheme` for early handshake packets (`pkt 1..stop`).
                let target_sz = scheme_wr
                    .read()
                    .ok()
                    .and_then(|ps| ps.target_size_for_packet(pkt_idx, stream_id));
                pkt_idx = pkt_idx.saturating_add(1);
                if let Some(tsz) = target_sz
                    && out_buf.len() + 7 < tsz
                {
                    let waste_len = (tsz - out_buf.len() - 7).min(2048);
                    out_buf.push(CMD_WASTE);
                    out_buf.extend_from_slice(&0u32.to_be_bytes());
                    out_buf.extend_from_slice(&(waste_len as u16).to_be_bytes());
                    out_buf.resize(out_buf.len() + waste_len, 0);
                }

                if wr.write_all(&out_buf).await.is_err() || wr.flush().await.is_err() {
                    break;
                }
            }
            closed_wr.store(true, Ordering::Release);
            notify_wr.notify_waiters();
            streams_wr.lock().await.clear();
            let _ = wr.shutdown().await;
        });

        // Reader task demultiplexing incoming AnyTLS frames (holds only `WeakSender`).
        let scheme_rd = Arc::clone(&self.padding_scheme);
        let closed_rd = Arc::clone(&closed);
        let notify_rd = Arc::clone(&close_notify);
        tokio::spawn(async move {
            let mut hdr = [0u8; 7];
            loop {
                if closed_rd.load(Ordering::Acquire) {
                    break;
                }
                let read_hdr = tokio::select! {
                    biased;
                    _ = notify_rd.notified() => break,
                    res = rd.read_exact(&mut hdr) => res,
                };
                if read_hdr.is_err() {
                    break;
                }
                let cmd = hdr[0];
                let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let dlen = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut data = BytesMut::zeroed(dlen);
                if dlen > 0 {
                    let read_body = tokio::select! {
                        biased;
                        _ = notify_rd.notified() => break,
                        res = rd.read_exact(&mut data) => res,
                    };
                    if read_body.is_err() {
                        break;
                    }
                }
                let payload = data.freeze();

                match cmd {
                    CMD_WASTE | CMD_SYNACK | CMD_HEART_RESPONSE => {}
                    CMD_HEART_REQUEST => {
                        if let Some(tx_up) = weak_ctrl_tx.upgrade() {
                            let _ = tx_up
                                .send(OutFrame::Raw {
                                    cmd: CMD_HEART_RESPONSE,
                                    stream_id: sid,
                                    payload,
                                })
                                .await;
                        }
                    }
                    CMD_UPDATE_PADDING_SCHEME => {
                        if let Ok(text) = std::str::from_utf8(&payload)
                            && let Ok(mut w) = scheme_rd.write()
                        {
                            *w = PaddingScheme::parse(text);
                        }
                    }
                    CMD_ALERT => {
                        break;
                    }
                    CMD_PSH => {
                        let sender = streams.lock().await.get(&sid).cloned();
                        if let Some(s) = sender {
                            let _ = s.send(Ok(payload)).await;
                        }
                    }
                    CMD_FIN => {
                        let _ = streams.lock().await.remove(&sid);
                    }
                    _ => {}
                }
            }
            closed_rd.store(true, Ordering::Release);
            notify_rd.notify_waiters();
            streams.lock().await.clear();
        });

        Ok(session)
    }
}

impl OutboundDialer for AnyTlsDialer {
    fn tag(&self) -> &str {
        &self.cfg.tag
    }

    fn protocol(&self) -> OutboundProtocol {
        OutboundProtocol::AnyTls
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
            let sess = self.get_or_establish_session().await?;
            let stream = sess.open_stream(target).await?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }

    fn dial_tcp_over_stream<'a>(
        &'a self,
        transport: BoxedStream,
        target: &'a DialTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, OutboundError>> {
        Box::pin(async move {
            let sess = self.handshake_session_over_io(transport).await?;
            let stream = sess.open_stream(target).await?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }

    fn open_udp_session(&self) -> BoxFuture<'_, Result<Arc<dyn UdpRelaySession>, OutboundError>> {
        Box::pin(async move {
            let sess = self.get_or_establish_session().await?;
            let uot_target = DialTarget::from_domain(UOT_MAGIC_HOST, 0);
            let mut stream = sess.open_stream(&uot_target).await?;
            // UoT v2 request header: `[is_connect = 0x00]` (Full-Cone non-connected UDP session).
            stream
                .write_all(&[0x00])
                .await
                .map_err(|e| OutboundError::Io(format!("AnyTLS UoT init write: {e}")))?;
            let (rd, wr) = tokio::io::split(stream);
            Ok(Arc::new(AnyTlsUotSession {
                rd: Mutex::new(rd),
                wr: Mutex::new(wr),
            }) as Arc<dyn UdpRelaySession>)
        })
    }
}

struct AnyTlsUotSession {
    rd: Mutex<tokio::io::ReadHalf<AnyTlsMuxStream>>,
    wr: Mutex<tokio::io::WriteHalf<AnyTlsMuxStream>>,
}

impl UdpRelaySession for AnyTlsUotSession {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a DialTarget,
    ) -> BoxFuture<'a, Result<(), OutboundError>> {
        Box::pin(async move {
            let plen = u16::try_from(payload.len())
                .map_err(|_| OutboundError::Protocol("UoT UDP datagram exceeds 65535B".to_owned()))?;
            let mut pkt = encode_socks_target(target);
            pkt.extend_from_slice(&plen.to_be_bytes());
            pkt.extend_from_slice(payload);

            let mut w = self.wr.lock().await;
            w.write_all(&pkt)
                .await
                .map_err(|e| OutboundError::Io(format!("UoT write: {e}")))?;
            w.flush()
                .await
                .map_err(|e| OutboundError::Io(format!("UoT flush: {e}")))
        })
    }

    fn recv_from(&self) -> BoxFuture<'_, Result<(Bytes, DialTarget), OutboundError>> {
        Box::pin(async move {
            let mut r = self.rd.lock().await;
            let src = read_socks_target(&mut *r).await?;
            let mut lb = [0u8; 2];
            r.read_exact(&mut lb)
                .await
                .map_err(|e| OutboundError::Io(format!("UoT read len: {e}")))?;
            let plen = u16::from_be_bytes(lb) as usize;
            let mut data = BytesMut::zeroed(plen);
            r.read_exact(&mut data)
                .await
                .map_err(|e| OutboundError::Io(format!("UoT read payload: {e}")))?;
            Ok((data.freeze(), src))
        })
    }
}

fn push_anytls_frame(out: &mut Vec<u8>, cmd: u8, stream_id: u32, payload: &[u8]) {
    out.push(cmd);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

pub fn encode_socks_target(target: &DialTarget) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    match &target.host {
        TargetHost::Ip(IpAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        TargetHost::Ip(IpAddr::V6(v6)) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
        TargetHost::Domain(d) => {
            let bytes = d.as_bytes();
            let dlen = bytes.len().min(255);
            out.push(0x03);
            out.push(dlen as u8);
            out.extend_from_slice(&bytes[..dlen]);
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    out
}

pub async fn read_socks_target<R: AsyncRead + Unpin>(r: &mut R) -> Result<DialTarget, OutboundError> {
    let mut atyp = [0u8; 1];
    r.read_exact(&mut atyp)
        .await
        .map_err(|e| OutboundError::Io(format!("read SOCKS ATYP: {e}")))?;
    let host = match atyp[0] {
        0x01 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b)
                .await
                .map_err(|e| OutboundError::Io(format!("read IPv4 target: {e}")))?;
            TargetHost::Ip(IpAddr::V4(Ipv4Addr::from(b)))
        }
        0x04 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b)
                .await
                .map_err(|e| OutboundError::Io(format!("read IPv6 target: {e}")))?;
            TargetHost::Ip(IpAddr::V6(Ipv6Addr::from(b)))
        }
        0x03 => {
            let mut lb = [0u8; 1];
            r.read_exact(&mut lb)
                .await
                .map_err(|e| OutboundError::Io(format!("read domain len: {e}")))?;
            let mut dom = vec![0u8; usize::from(lb[0])];
            r.read_exact(&mut dom)
                .await
                .map_err(|e| OutboundError::Io(format!("read domain target: {e}")))?;
            TargetHost::Domain(String::from_utf8_lossy(&dom).into_owned())
        }
        other => {
            return Err(OutboundError::Protocol(format!(
                "invalid SOCKS ATYP `0x{other:02x}`"
            )));
        }
    };
    let mut pb = [0u8; 2];
    r.read_exact(&mut pb)
        .await
        .map_err(|e| OutboundError::Io(format!("read target port: {e}")))?;
    Ok(DialTarget {
        host,
        port: u16::from_be_bytes(pb),
    })
}

// --- Self-Contained Loopback `AnyTlsServer` (Used for End-to-End Integration Tests & Benchmarks) ---

/// Pure-Rust `AnyTLS` server supporting TCP proxying, `UoT` UDP relay, and `cmdUpdatePaddingScheme`.
pub struct AnyTlsServer {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    expected_hash: [u8; 32],
}

impl AnyTlsServer {
    pub async fn bind(
        bind_addr: SocketAddr,
        password: &str,
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, OutboundError> {
        let server_cfg = build_rustls_server_config(vec![cert], key, &[])?;
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| OutboundError::Io(format!("AnyTlsServer bind: {e}")))?;
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(server_cfg),
            expected_hash: anytls_password_sha256(password.as_bytes()),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, OutboundError> {
        self.listener
            .local_addr()
            .map_err(|e| OutboundError::Io(e.to_string()))
    }

    pub fn spawn(self) {
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = self.listener.accept().await else {
                    break;
                };
                let _ = tcp.set_nodelay(true);
                let acceptor = self.acceptor.clone();
                let expected = self.expected_hash;
                tokio::spawn(async move {
                    let _ = handle_anytls_server_conn(tcp, acceptor, expected).await;
                });
            }
        });
    }
}

async fn handle_anytls_server_conn(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    expected_hash: [u8; 32],
) -> io::Result<()> {
    let mut tls = acceptor.accept(tcp).await?;
    let mut auth = [0u8; 34];
    tls.read_exact(&mut auth).await?;
    if auth[..32] != expected_hash {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "AnyTLS password hash mismatch",
        ));
    }
    let pad_len = u16::from_be_bytes([auth[32], auth[33]]) as usize;
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        tls.read_exact(&mut pad).await?;
    }

    let (mut rd, mut wr) = tokio::io::split(tls);
    let (out_tx, mut out_rx) = mpsc::channel::<(u8, u32, Bytes)>(256);

    // Push a `cmdUpdatePaddingScheme` confirmation to exercise dynamic client scheme updates!
    let _ = out_tx
        .send((
            CMD_UPDATE_PADDING_SCHEME,
            0,
            Bytes::from_static(b"stop=4\n0=20-20\n1=64-128\n2=128-256\n3=128-256\n"),
        ))
        .await;

    tokio::spawn(async move {
        let mut frame = Vec::with_capacity(ANYTLS_MAX_FRAME_PAYLOAD_BYTES + 16);
        while let Some((cmd, sid, payload)) = out_rx.recv().await {
            frame.clear();
            push_anytls_frame(&mut frame, cmd, sid, &payload);
            if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                break;
            }
        }
    });

    let mut streams: FxHashMap<u32, mpsc::Sender<Bytes>> = FxHashMap::default();
    let mut hdr = [0u8; 7];
    while rd.read_exact(&mut hdr).await.is_ok() {
        let cmd = hdr[0];
        let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        let dlen = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
        let mut data = BytesMut::zeroed(dlen);
        if dlen > 0 && rd.read_exact(&mut data).await.is_err() {
            break;
        }
        let payload = data.freeze();

        match cmd {
            CMD_SYN => {
                let (stx, srx) = mpsc::channel::<Bytes>(64);
                streams.insert(sid, stx);
                let reply_tx = out_tx.clone();
                let _ = reply_tx.send((CMD_SYNACK, sid, Bytes::new())).await;
                tokio::spawn(async move {
                    let _ = serve_anytls_server_stream(sid, srx, reply_tx).await;
                });
            }
            CMD_PSH => {
                if let Some(stx) = streams.get(&sid) {
                    let _ = stx.send(payload).await;
                }
            }
            CMD_FIN => {
                streams.remove(&sid);
            }
            CMD_HEART_REQUEST => {
                let _ = out_tx.send((CMD_HEART_RESPONSE, sid, payload)).await;
            }
            _ => {}
        }
    }
    Ok(())
}

async fn serve_anytls_server_stream(
    sid: u32,
    srx: mpsc::Receiver<Bytes>,
    reply_tx: mpsc::Sender<(u8, u32, Bytes)>,
) -> Result<(), OutboundError> {
    struct ChannelReader {
        rx: mpsc::Receiver<Bytes>,
        cur: Bytes,
    }
    impl AsyncRead for ChannelReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if !self.cur.is_empty() {
                let n = buf.remaining().min(self.cur.len());
                buf.put_slice(&self.cur.split_to(n));
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(None) => Poll::Ready(Ok(())),
                Poll::Ready(Some(mut b)) => {
                    let n = buf.remaining().min(b.len());
                    buf.put_slice(&b.split_to(n));
                    self.cur = b;
                    Poll::Ready(Ok(()))
                }
            }
        }
    }

    let mut reader = ChannelReader {
        rx: srx,
        cur: Bytes::new(),
    };
    let target = read_socks_target(&mut reader).await?;

    // Check UoT magic destination (`sp.v2.udp-over-tcp.arpa`).
    if matches!(&target.host, TargetHost::Domain(d) if d == UOT_MAGIC_HOST) {
        let mut flag = [0u8; 1];
        reader
            .read_exact(&mut flag)
            .await
            .map_err(|e| OutboundError::Io(e.to_string()))?;
        let udp = Arc::new(
            UdpSocket::bind("0.0.0.0:0")
                .await
                .map_err(|e| OutboundError::Io(e.to_string()))?,
        );
        let udp_rx = Arc::clone(&udp);
        let tx_back = reply_tx.clone();
        tokio::spawn(async move {
            let mut rbuf = [0u8; 4096];
            while let Ok((n, src_addr)) = udp_rx.recv_from(&mut rbuf).await {
                let mut pkt = encode_socks_target(&DialTarget::from_socket_addr(src_addr));
                pkt.extend_from_slice(&(n as u16).to_be_bytes());
                pkt.extend_from_slice(&rbuf[..n]);
                if tx_back.send((CMD_PSH, sid, Bytes::from(pkt))).await.is_err() {
                    break;
                }
            }
        });

        loop {
            let Ok(dst) = read_socks_target(&mut reader).await else {
                break;
            };
            let mut lb = [0u8; 2];
            if reader.read_exact(&mut lb).await.is_err() {
                break;
            }
            let plen = u16::from_be_bytes(lb) as usize;
            let mut data = vec![0u8; plen];
            if reader.read_exact(&mut data).await.is_err() {
                break;
            }
            if let Ok(dst_addr) = resolve_dial_target_socket(&dst).await {
                let _ = udp.send_to(&data, dst_addr).await;
            }
        }
        let _ = reply_tx.send((CMD_FIN, sid, Bytes::new())).await;
        return Ok(());
    }

    let dst_addr = resolve_dial_target_socket(&target).await?;
    let outbound = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(dst_addr))
        .await
        .map_err(|_| OutboundError::Io(format!("connect({dst_addr}) timeout")))?
        .map_err(|e| OutboundError::Io(e.to_string()))?;
    let _ = outbound.set_nodelay(true);
    let (mut ord, mut owr) = outbound.into_split();

    let up = tokio::spawn(async move {
        let mut b = vec![0u8; ANYTLS_MAX_FRAME_PAYLOAD_BYTES];
        loop {
            match reader.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if owr.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = owr.shutdown().await;
    });

    let mut down_buf = vec![0u8; ANYTLS_MAX_FRAME_PAYLOAD_BYTES];
    loop {
        match ord.read(&mut down_buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if reply_tx
                    .send((CMD_PSH, sid, Bytes::copy_from_slice(&down_buf[..n])))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
    let _ = reply_tx.send((CMD_FIN, sid, Bytes::new())).await;
    let _ = up.await;
    Ok(())
}

pub async fn resolve_dial_target_socket(target: &DialTarget) -> Result<SocketAddr, OutboundError> {
    match &target.host {
        TargetHost::Ip(ip) => Ok(SocketAddr::new(*ip, target.port)),
        TargetHost::Domain(dom) => {
            let mut addrs = lookup_host((dom.as_str(), target.port))
                .await
                .map_err(|e| OutboundError::Io(format!("resolve `{dom}`: {e}")))?;
            addrs
                .next()
                .ok_or_else(|| OutboundError::Io(format!("no IPs resolved for `{dom}`")))
        }
    }
}

#[cfg(test)]
mod leak_tests {
    use super::*;

    #[tokio::test]
    async fn peer_fin_drops_session_and_exits_tasks_without_arc_cycle() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind: {e}"));
        let addr = listener.local_addr().unwrap_or_else(|e| panic!("local_addr: {e}"));

        // Minimal loopback pair using raw TcpStream to verify `handshake_session_over_io`
        // releases all strong Arc references once the peer closes.
        let (cert, key) = crate::generate_self_signed_p256_cert("leak.anytls.local")
            .unwrap_or_else(|e| panic!("cert: {e}"));
        let server_cfg = build_rustls_server_config(vec![cert.clone()], key, &[])
            .unwrap_or_else(|e| panic!("server_cfg: {e}"));
        let acceptor = TlsAcceptor::from(server_cfg);
        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap_or_else(|e| panic!("accept: {e}"));
            let mut tls = acceptor.accept(tcp).await.unwrap_or_else(|e| panic!("tls accept: {e}"));
            let mut buf = [0u8; 256];
            let _ = tls.read(&mut buf).await;
            let _ = tls.shutdown().await;
            drop(tls);
        });

        let mut cfg = AnyTlsConfig::parse_uri(
            "leak-test",
            &format!("anytls://pw@{addr}/?sni=leak.anytls.local"),
        )
        .unwrap_or_else(|e| panic!("parse: {e}"));
        cfg.extra_roots = vec![cert];
        let dialer = AnyTlsDialer::new(cfg).unwrap_or_else(|e| panic!("dialer: {e}"));
        let sess = dialer
            .get_or_establish_session()
            .await
            .unwrap_or_else(|e| panic!("establish: {e}"));
        let weak = Arc::downgrade(&sess);
        drop(sess);
        dialer.session_pool.lock().await.clear();

        let _ = srv_task.await;
        for _ in 0..50 {
            if weak.upgrade().is_none() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("AnyTLS MultiplexedSession stayed alive after peer FIN (Arc/mpsc cycle leak!)");
    }
}
