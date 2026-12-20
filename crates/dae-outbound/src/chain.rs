// SPDX-License-Identifier: Apache-2.0
//! `DirectDialer`, multi-hop `ProxyChainDialer` (`a -> b`), and URI node dialer factory.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use rustls::pki_types::CertificateDer;
use tokio::net::{TcpStream, UdpSocket};

use crate::anytls::{AnyTlsConfig, AnyTlsDialer, resolve_dial_target_socket};
use crate::hysteria2::{Hysteria2Config, Hysteria2Dialer};
use crate::rage::{RageClientConfig, RageDialer};
use crate::types::{BoxFuture, BoxedStream, DialTarget, OutboundDialer, UdpRelaySession};
use crate::{OutboundError, OutboundProtocol};

/// Direct host-network outbound dialer.
pub struct DirectDialer {
    tag: String,
}

impl Default for DirectDialer {
    fn default() -> Self {
        Self::new("direct")
    }
}

impl DirectDialer {
    pub fn new(tag: impl Into<String>) -> Self {
        Self { tag: tag.into() }
    }
}

impl OutboundDialer for DirectDialer {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> OutboundProtocol {
        OutboundProtocol::Direct
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a DialTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, OutboundError>> {
        Box::pin(async move {
            let addr = resolve_dial_target_socket(target).await?;
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|e| OutboundError::Io(format!("direct connect({addr}): {e}")))?;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream) as BoxedStream)
        })
    }

    fn open_udp_session(&self) -> BoxFuture<'_, Result<Arc<dyn UdpRelaySession>, OutboundError>> {
        Box::pin(async move {
            let v4 = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
                .await
                .map_err(|e| OutboundError::Io(format!("direct bind udp4: {e}")))?;
            let v6 = UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)).await.ok();
            Ok(Arc::new(DirectUdpSession { v4, v6 }) as Arc<dyn UdpRelaySession>)
        })
    }
}

struct DirectUdpSession {
    v4: UdpSocket,
    v6: Option<UdpSocket>,
}

impl UdpRelaySession for DirectUdpSession {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a DialTarget,
    ) -> BoxFuture<'a, Result<(), OutboundError>> {
        Box::pin(async move {
            let addr = resolve_dial_target_socket(target).await?;
            if addr.is_ipv6()
                && let Some(ref s6) = self.v6
            {
                s6.send_to(payload, addr)
                    .await
                    .map_err(|e| OutboundError::Io(format!("direct udp6 send: {e}")))?;
                return Ok(());
            }
            self.v4
                .send_to(payload, addr)
                .await
                .map_err(|e| OutboundError::Io(format!("direct udp4 send: {e}")))?;
            Ok(())
        })
    }

    fn recv_from(&self) -> BoxFuture<'_, Result<(Bytes, DialTarget), OutboundError>> {
        Box::pin(async move {
            let mut buf4 = vec![0u8; 4096];
            if let Some(ref s6) = self.v6 {
                let mut buf6 = vec![0u8; 4096];
                tokio::select! {
                    res = self.v4.recv_from(&mut buf4) => {
                        let (n, src) = res.map_err(|e| OutboundError::Io(e.to_string()))?;
                        buf4.truncate(n);
                        Ok((Bytes::from(buf4), DialTarget::from_socket_addr(src)))
                    }
                    res = s6.recv_from(&mut buf6) => {
                        let (n, src) = res.map_err(|e| OutboundError::Io(e.to_string()))?;
                        buf6.truncate(n);
                        Ok((Bytes::from(buf6), DialTarget::from_socket_addr(src)))
                    }
                }
            } else {
                let (n, src) = self
                    .v4
                    .recv_from(&mut buf4)
                    .await
                    .map_err(|e| OutboundError::Io(e.to_string()))?;
                buf4.truncate(n);
                Ok((Bytes::from(buf4), DialTarget::from_socket_addr(src)))
            }
        })
    }
}

/// Multi-hop ProxyChain dialer (`hop_0 -> hop_1 -> ... -> target`).
///
/// The entry hop (`hop_0`) may be either `Hysteria2` (QUIC) or `AnyTLS` (TCP+TLS); every downstream
/// hop (`hop_1..`) layers its TLS 1.3 `AnyTLS` session cleanly over the preceding hop's tunneled TCP stream!
pub struct ProxyChainDialer {
    tag: String,
    hops: Vec<Arc<dyn OutboundDialer>>,
}

impl ProxyChainDialer {
    pub fn new(
        tag: impl Into<String>,
        hops: Vec<Arc<dyn OutboundDialer>>,
    ) -> Result<Self, OutboundError> {
        if hops.len() < 2 {
            return Err(OutboundError::Uri(
                "ProxyChain requires at least 2 hops (`hop1 -> hop2`)".to_owned(),
            ));
        }
        for hop in &hops[1..] {
            if hop.protocol() != OutboundProtocol::AnyTls {
                return Err(OutboundError::Uri(format!(
                    "downstream ProxyChain hop `{}` must use stream-layerable `anytls://` (got {:?})",
                    hop.tag(),
                    hop.protocol()
                )));
            }
            if hop.server_endpoint().is_none() {
                return Err(OutboundError::Uri(format!(
                    "downstream ProxyChain hop `{}` has no server endpoint",
                    hop.tag()
                )));
            }
        }
        Ok(Self {
            tag: tag.into(),
            hops,
        })
    }
}

impl OutboundDialer for ProxyChainDialer {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn protocol(&self) -> OutboundProtocol {
        self.hops[0].protocol()
    }

    fn server_endpoint(&self) -> Option<DialTarget> {
        self.hops[0].server_endpoint()
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a DialTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, OutboundError>> {
        Box::pin(async move {
            // 1. Dial `hop[0]` to `hop[1]`'s server endpoint.
            let first_next = self.hops[1]
                .server_endpoint()
                .ok_or_else(|| OutboundError::Protocol("missing hop[1] endpoint".to_owned()))?;
            let mut stream = self.hops[0].dial_tcp(&first_next).await?;

            // 2. Tunnel through any intermediate hops `1..len-1`.
            for idx in 1..self.hops.len() - 1 {
                let next_ep = self.hops[idx + 1]
                    .server_endpoint()
                    .ok_or_else(|| OutboundError::Protocol("missing next hop endpoint".to_owned()))?;
                stream = self.hops[idx].dial_tcp_over_stream(stream, &next_ep).await?;
            }

            // 3. Final hop opens the end-to-end stream to `target`.
            let last = &self.hops[self.hops.len() - 1];
            last.dial_tcp_over_stream(stream, target).await
        })
    }

    fn open_udp_session(&self) -> BoxFuture<'_, Result<Arc<dyn UdpRelaySession>, OutboundError>> {
        // Tunnel UoT (`sp.v2.udp-over-tcp.arpa:0`) over the full chain!
        Box::pin(async move {
            let uot_target = DialTarget::from_domain("sp.v2.udp-over-tcp.arpa", 0);
            let mut stream = self.dial_tcp(&uot_target).await?;
            tokio::io::AsyncWriteExt::write_all(&mut stream, &[0x00])
                .await
                .map_err(|e| OutboundError::Io(format!("chain UoT init: {e}")))?;
            let (rd, wr) = tokio::io::split(stream);
            Ok(Arc::new(ChainUotSession {
                rd: tokio::sync::Mutex::new(rd),
                wr: tokio::sync::Mutex::new(wr),
            }) as Arc<dyn UdpRelaySession>)
        })
    }
}

struct ChainUotSession {
    rd: tokio::sync::Mutex<tokio::io::ReadHalf<BoxedStream>>,
    wr: tokio::sync::Mutex<tokio::io::WriteHalf<BoxedStream>>,
}

impl UdpRelaySession for ChainUotSession {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a DialTarget,
    ) -> BoxFuture<'a, Result<(), OutboundError>> {
        Box::pin(async move {
            let plen = u16::try_from(payload.len())
                .map_err(|_| OutboundError::Protocol("UDP payload > 65535B".to_owned()))?;
            let mut pkt = crate::anytls::encode_socks_target(target);
            pkt.extend_from_slice(&plen.to_be_bytes());
            pkt.extend_from_slice(payload);
            let mut w = self.wr.lock().await;
            tokio::io::AsyncWriteExt::write_all(&mut *w, &pkt)
                .await
                .map_err(|e| OutboundError::Io(e.to_string()))?;
            tokio::io::AsyncWriteExt::flush(&mut *w)
                .await
                .map_err(|e| OutboundError::Io(e.to_string()))
        })
    }

    fn recv_from(&self) -> BoxFuture<'_, Result<(Bytes, DialTarget), OutboundError>> {
        Box::pin(async move {
            let mut r = self.rd.lock().await;
            let src = crate::anytls::read_socks_target(&mut *r).await?;
            let mut lb = [0u8; 2];
            tokio::io::AsyncReadExt::read_exact(&mut *r, &mut lb)
                .await
                .map_err(|e| OutboundError::Io(e.to_string()))?;
            let plen = u16::from_be_bytes(lb) as usize;
            let mut data = vec![0u8; plen];
            tokio::io::AsyncReadExt::read_exact(&mut *r, &mut data)
                .await
                .map_err(|e| OutboundError::Io(e.to_string()))?;
            Ok((Bytes::from(data), src))
        })
    }
}

/// Parses a single node URI (`anytls://...`, `hysteria2://...`, `hy2://...`) or chain expression
/// (`hop1 -> hop2`) into a boxed [`OutboundDialer`].
pub fn build_dialer_from_spec(
    tag: &str,
    spec: &str,
    global_bandwidth_tx_bps: u64,
    global_bandwidth_rx_bps: u64,
    extra_roots: &[CertificateDer<'static>],
) -> Result<Arc<dyn OutboundDialer>, OutboundError> {
    if spec.contains("->") {
        let parts: Vec<&str> = spec.split("->").map(str::trim).filter(|s| !s.is_empty()).collect();
        let mut hops = Vec::with_capacity(parts.len());
        for (idx, part) in parts.iter().enumerate() {
            let hop_tag = format!("{tag}#hop{idx}");
            hops.push(build_single_uri_dialer(
                &hop_tag,
                part,
                global_bandwidth_tx_bps,
                global_bandwidth_rx_bps,
                extra_roots,
            )?);
        }
        let chain_tag = if tag.is_empty() {
            format!("chain({})", hops.iter().map(|h| h.tag()).collect::<Vec<_>>().join("->"))
        } else {
            tag.to_owned()
        };
        return Ok(Arc::new(ProxyChainDialer::new(chain_tag, hops)?));
    }

    build_single_uri_dialer(
        tag,
        spec,
        global_bandwidth_tx_bps,
        global_bandwidth_rx_bps,
        extra_roots,
    )
}

fn build_single_uri_dialer(
    tag: &str,
    uri: &str,
    global_bandwidth_tx_bps: u64,
    global_bandwidth_rx_bps: u64,
    extra_roots: &[CertificateDer<'static>],
) -> Result<Arc<dyn OutboundDialer>, OutboundError> {
    let trimmed = uri.trim();
    let (scheme, _) = trimmed
        .split_once("://")
        .ok_or_else(|| OutboundError::Uri(format!("invalid outbound URI `{trimmed}`")))?;
    match scheme.to_ascii_lowercase().as_str() {
        "anytls" => {
            let mut cfg = AnyTlsConfig::parse_uri(tag, trimmed)?;
            cfg.extra_roots = extra_roots.to_vec();
            Ok(Arc::new(AnyTlsDialer::new(cfg)?))
        }
        "hysteria2" | "hy2" => {
            let mut cfg = Hysteria2Config::parse_uri(tag, trimmed)?;
            if cfg.up_bytes_per_sec.is_none()
                && global_bandwidth_tx_bps > 0
                && global_bandwidth_rx_bps > 0
            {
                cfg.up_bytes_per_sec = Some(global_bandwidth_tx_bps);
                cfg.down_bytes_per_sec = Some(global_bandwidth_rx_bps);
            }
            cfg.extra_roots = extra_roots.to_vec();
            Ok(Arc::new(Hysteria2Dialer::new(cfg)?))
        }
        "rage" => {
            let mut cfg = RageClientConfig::parse_uri(tag, trimmed)?;
            if cfg.up_bytes_per_sec.is_none()
                && global_bandwidth_tx_bps > 0
                && global_bandwidth_rx_bps > 0
            {
                cfg.up_bytes_per_sec = Some(global_bandwidth_tx_bps);
                cfg.down_bytes_per_sec = Some(global_bandwidth_rx_bps);
            }
            cfg.extra_roots = extra_roots.to_vec();
            Ok(Arc::new(RageDialer::new(cfg)?))
        }
        other => Err(OutboundError::Uri(format!(
            "unsupported outbound scheme `{other}://` (only `anytls://`, `hysteria2://`/`hy2://`, and `rage://` are supported)"
        ))),
    }
}
