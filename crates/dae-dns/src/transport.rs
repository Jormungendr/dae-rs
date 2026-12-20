// SPDX-License-Identifier: AGPL-3.0-only
//! Multi-protocol async DNS upstream transports (`udp`, `tcp`, `tcp+udp`, `tls`/DoT, `https`/DoH,
//! `quic`/DoQ RFC 9250, and `h3`/DoH3 RFC 9114) powered exclusively by `tokio-rustls` + `quinn` + `aws-lc-rs`.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::sync::Mutex;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::wire::{parse_dns_message, rewrite_response_wire};
use crate::{DnsError, DnsTransportScheme};

/// Parsed upstream endpoint specification (`udp://1.1.1.1:53`, `https://cloudflare-dns.com/dns-query`, `quic://dns.adguard-dns.com:853`, etc.).
#[derive(Clone, Debug)]
pub struct DnsUpstreamEndpoint {
    pub tag: String,
    pub scheme: DnsTransportScheme,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub insecure_skip_verify: bool,
    pub timeout: Duration,
}

impl DnsUpstreamEndpoint {
    pub fn parse(tag: &str, raw_url: &str) -> Result<Self, DnsError> {
        let trimmed = raw_url.trim();
        let (scheme_str, rest) = trimmed.split_once("://").unwrap_or(("udp", trimmed));
        let scheme = DnsTransportScheme::parse(scheme_str)?;

        let (authority_and_path, query_part) = match rest.split_once('?') {
            Some((a, q)) => (a, q),
            None => (rest, ""),
        };
        let insecure_skip_verify = query_part.split('&').any(|kv| {
            matches!(
                kv.trim(),
                "insecure=1" | "insecure=true" | "allowInsecure=1" | "allowInsecure=true"
            )
        });

        let (authority, raw_path) = match authority_and_path.split_once('/') {
            Some((a, p)) => (a, format!("/{p}")),
            None => (authority_and_path, "/dns-query".to_owned()),
        };

        let default_port = match scheme {
            DnsTransportScheme::Udp | DnsTransportScheme::Tcp | DnsTransportScheme::TcpUdp => 53,
            DnsTransportScheme::Dot | DnsTransportScheme::Doq => 853,
            DnsTransportScheme::Doh | DnsTransportScheme::Doh3 => 443,
        };

        let (host, port) = split_host_port_with_default(authority, default_port)?;
        Ok(Self {
            tag: tag.to_owned(),
            scheme,
            host,
            port,
            path: raw_path,
            insecure_skip_verify,
            timeout: Duration::from_secs(5),
        })
    }
}

fn split_host_port_with_default(authority: &str, default_port: u16) -> Result<(String, u16), DnsError> {
    if authority.is_empty() {
        return Err(DnsError::UpstreamUrl("empty upstream host".to_owned()));
    }
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let (v6_host, rem) = after_bracket.split_once(']').ok_or_else(|| {
            DnsError::UpstreamUrl(format!("unclosed IPv6 literal in `{authority}`"))
        })?;
        if rem.is_empty() {
            return Ok((v6_host.to_owned(), default_port));
        }
        let port_str = rem.strip_prefix(':').ok_or_else(|| {
            DnsError::UpstreamUrl(format!("invalid port suffix `{rem}` in `{authority}`"))
        })?;
        let port = port_str
            .parse::<u16>()
            .map_err(|_| DnsError::UpstreamUrl(format!("invalid port `{port_str}`")))?;
        return Ok((v6_host.to_owned(), port));
    }

    if let Some((h, p)) = authority.rsplit_once(':')
        && !h.contains(':')
    {
        let port = p
            .parse::<u16>()
            .map_err(|_| DnsError::UpstreamUrl(format!("invalid port `{p}` in `{authority}`")))?;
        return Ok((h.to_owned(), port));
    }

    Ok((authority.to_owned(), default_port))
}

/// Async client capable of exchanging DNS wire queries over all 7 `dae` upstream protocols.
/// Optional hook letting the daemon route DNS upstream exchanges through outbound proxy groups
/// (e.g. honoring `dip(8.8.8.8) && dport(53) -> must_proxy`). Return `None` to dial directly.
pub type DnsUpstreamTransportHook = Arc<
    dyn Fn(
            SocketAddr,
            Vec<u8>,
            bool,
        ) -> Pin<Box<dyn Future<Output = Option<Result<Vec<u8>, DnsError>>> + Send>>
        + Send
        + Sync,
>;

pub struct DnsUpstreamClient {
    pub endpoint: DnsUpstreamEndpoint,
    tls_connector: TlsConnector,
    quic_client_cfg: quinn::ClientConfig,
    cached_quic_conn: Mutex<Option<quinn::Connection>>,
    transport_hook: Option<DnsUpstreamTransportHook>,
}

impl DnsUpstreamClient {
    pub fn new(endpoint: DnsUpstreamEndpoint) -> Result<Self, DnsError> {
        ensure_rustls_aws_lc_installed();
        let alpn_for_tls: Vec<Vec<u8>> = match endpoint.scheme {
            DnsTransportScheme::Doh => vec![b"http/1.1".to_vec()],
            _ => Vec::new(),
        };
        let tls_cfg = build_rustls_client_config(alpn_for_tls, endpoint.insecure_skip_verify)?;
        let tls_connector = TlsConnector::from(Arc::new(tls_cfg));

        let quic_alpn = match endpoint.scheme {
            DnsTransportScheme::Doq => vec![b"doq".to_vec()],
            DnsTransportScheme::Doh3 => vec![b"h3".to_vec()],
            _ => vec![b"doq".to_vec(), b"h3".to_vec()],
        };
        let quic_rustls = build_rustls_client_config(quic_alpn, endpoint.insecure_skip_verify)?;
        let quic_crypto = QuicClientConfig::try_from(quic_rustls)
            .map_err(|e| DnsError::Transport(format!("quinn rustls config failed: {e}")))?;
        let quic_client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

        Ok(Self {
            endpoint,
            tls_connector,
            quic_client_cfg,
            cached_quic_conn: Mutex::new(None),
            transport_hook: None,
        })
    }

    /// Attaches a routing hook for UDP/TCP DNS upstream exchanges.
    pub fn with_transport_hook(mut self, hook: Option<DnsUpstreamTransportHook>) -> Self {
        self.transport_hook = hook;
        self
    }


    /// Exchanges one DNS wire query against this upstream with bounded timeout.
    pub async fn exchange(&self, query_wire: &[u8]) -> Result<Vec<u8>, DnsError> {
        timeout(self.endpoint.timeout, self.exchange_inner(query_wire))
            .await
            .map_err(|_| {
                DnsError::Transport(format!(
                    "DNS upstream `{}` ({:?}://{}:{}) timed out",
                    self.endpoint.tag, self.endpoint.scheme, self.endpoint.host, self.endpoint.port
                ))
            })?
    }

    async fn exchange_inner(&self, query_wire: &[u8]) -> Result<Vec<u8>, DnsError> {
        let addr = self.resolve_upstream_addr().await?;
        match self.endpoint.scheme {
            DnsTransportScheme::Udp => {
                if let Some(ref hook) = self.transport_hook
                    && let Some(res) = hook(addr, query_wire.to_vec(), false).await
                {
                    return res;
                }
                exchange_udp(addr, query_wire).await
            }
            DnsTransportScheme::Tcp => {
                if let Some(ref hook) = self.transport_hook
                    && let Some(res) = hook(addr, query_wire.to_vec(), true).await
                {
                    return res;
                }
                exchange_tcp(addr, query_wire).await
            }
            DnsTransportScheme::TcpUdp => {
                let udp_resp = if let Some(ref hook) = self.transport_hook
                    && let Some(res) = hook(addr, query_wire.to_vec(), false).await
                {
                    res?
                } else {
                    exchange_udp(addr, query_wire).await?
                };
                if let Ok(parsed) = parse_dns_message(&udp_resp)
                    && parsed.is_truncated
                {
                    if let Some(ref hook) = self.transport_hook
                        && let Some(res) = hook(addr, query_wire.to_vec(), true).await
                    {
                        return res;
                    }
                    return exchange_tcp(addr, query_wire).await;
                }
                Ok(udp_resp)
            }
            DnsTransportScheme::Dot => self.exchange_dot(addr, query_wire).await,
            DnsTransportScheme::Doh => self.exchange_doh(addr, query_wire).await,
            DnsTransportScheme::Doq => self.exchange_doq(addr, query_wire).await,
            DnsTransportScheme::Doh3 => self.exchange_doh3(addr, query_wire).await,
        }
    }

    async fn resolve_upstream_addr(&self) -> Result<SocketAddr, DnsError> {
        if let Ok(ip) = self.endpoint.host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, self.endpoint.port));
        }
        let mut addrs = lookup_host((self.endpoint.host.as_str(), self.endpoint.port))
            .await
            .map_err(|e| {
                DnsError::Transport(format!(
                    "failed to resolve DNS upstream host `{}`: {e}",
                    self.endpoint.host
                ))
            })?;
        addrs.next().ok_or_else(|| {
            DnsError::Transport(format!(
                "no addresses resolved for DNS upstream `{}`",
                self.endpoint.host
            ))
        })
    }

    fn server_name(&self) -> Result<ServerName<'static>, DnsError> {
        ServerName::try_from(self.endpoint.host.clone())
            .map_err(|e| DnsError::Transport(format!("invalid TLS ServerName `{}`: {e}", self.endpoint.host)))
    }

    async fn exchange_dot(&self, addr: SocketAddr, query_wire: &[u8]) -> Result<Vec<u8>, DnsError> {
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| DnsError::Transport(format!("DoT TCP connect({addr}): {e}")))?;
        let _ = tcp.set_nodelay(true);
        let sni = self.server_name()?;
        let mut tls = self
            .tls_connector
            .connect(sni, tcp)
            .await
            .map_err(|e| DnsError::Transport(format!("DoT TLS handshake({addr}): {e}")))?;
        write_len_prefixed_dns(&mut tls, query_wire).await?;
        read_len_prefixed_dns(&mut tls).await
    }

    async fn exchange_doh(&self, addr: SocketAddr, query_wire: &[u8]) -> Result<Vec<u8>, DnsError> {
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| DnsError::Transport(format!("DoH TCP connect({addr}): {e}")))?;
        let _ = tcp.set_nodelay(true);
        let sni = self.server_name()?;
        let mut tls = self
            .tls_connector
            .connect(sni, tcp)
            .await
            .map_err(|e| DnsError::Transport(format!("DoH TLS handshake({addr}): {e}")))?;

        let host_hdr = if self.endpoint.port == 443 {
            self.endpoint.host.clone()
        } else {
            format!("{}:{}", self.endpoint.host, self.endpoint.port)
        };
        let req_head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.endpoint.path,
            host_hdr,
            query_wire.len()
        );
        tls.write_all(req_head.as_bytes())
            .await
            .map_err(|e| DnsError::Transport(format!("DoH write headers: {e}")))?;
        tls.write_all(query_wire)
            .await
            .map_err(|e| DnsError::Transport(format!("DoH write body: {e}")))?;
        tls.flush()
            .await
            .map_err(|e| DnsError::Transport(format!("DoH flush: {e}")))?;

        let mut raw_resp = Vec::with_capacity(1024);
        tls.read_to_end(&mut raw_resp)
            .await
            .map_err(|e| DnsError::Transport(format!("DoH read response: {e}")))?;
        parse_http1_dns_body(&raw_resp)
    }

    async fn get_or_connect_quic(&self, addr: SocketAddr) -> Result<quinn::Connection, DnsError> {
        {
            let guard = self.cached_quic_conn.lock().await;
            if let Some(conn) = guard.as_ref()
                && conn.close_reason().is_none()
            {
                return Ok(conn.clone());
            }
        }

        let bind_addr = if addr.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        let mut endpoint = quinn::Endpoint::client(bind_addr)
            .map_err(|e| DnsError::Transport(format!("quinn endpoint bind: {e}")))?;
        endpoint.set_default_client_config(self.quic_client_cfg.clone());

        let connecting = endpoint
            .connect(addr, &self.endpoint.host)
            .map_err(|e| DnsError::Transport(format!("quinn connect({addr}): {e}")))?;
        let conn = connecting
            .await
            .map_err(|e| DnsError::Transport(format!("quinn handshake({addr}): {e}")))?;

        if self.endpoint.scheme == DnsTransportScheme::Doh3 {
            // RFC 9114 §6.2.1: open client HTTP/3 control stream (type 0x00) + empty SETTINGS frame (0x04, len 0x00).
            if let Ok(mut ctrl) = conn.open_uni().await {
                let _ = ctrl.write_all(&[0x00, 0x04, 0x00]).await;
            }
        }

        let mut guard = self.cached_quic_conn.lock().await;
        *guard = Some(conn.clone());
        Ok(conn)
    }

    async fn exchange_doq(&self, addr: SocketAddr, query_wire: &[u8]) -> Result<Vec<u8>, DnsError> {
        if query_wire.len() < 12 {
            return Err(DnsError::Wire("DoQ query shorter than 12B".to_owned()));
        }
        let orig_id = u16::from_be_bytes([query_wire[0], query_wire[1]]);
        // RFC 9250 §4.2.1: DNS Message ID MUST be set to 0 over DoQ streams.
        let mut doq_query = query_wire.to_vec();
        doq_query[0] = 0;
        doq_query[1] = 0;

        let conn = self.get_or_connect_quic(addr).await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| DnsError::Transport(format!("DoQ open_bi: {e}")))?;

        let len_be = (doq_query.len() as u16).to_be_bytes();
        send.write_all(&len_be)
            .await
            .map_err(|e| DnsError::Transport(format!("DoQ write len: {e}")))?;
        send.write_all(&doq_query)
            .await
            .map_err(|e| DnsError::Transport(format!("DoQ write payload: {e}")))?;
        send.finish()
            .map_err(|e| DnsError::Transport(format!("DoQ finish stream: {e}")))?;

        let raw = recv
            .read_to_end(65_538)
            .await
            .map_err(|e| DnsError::Transport(format!("DoQ read stream: {e}")))?;
        if raw.len() < 2 {
            return Err(DnsError::Transport("DoQ response missing 2B length".to_owned()));
        }
        let msg_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
        if raw.len() < 2 + msg_len {
            return Err(DnsError::Transport("DoQ truncated DNS payload".to_owned()));
        }
        Ok(rewrite_response_wire(&raw[2..2 + msg_len], orig_id, None, 0))
    }

    async fn exchange_doh3(&self, addr: SocketAddr, query_wire: &[u8]) -> Result<Vec<u8>, DnsError> {
        let conn = self.get_or_connect_quic(addr).await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| DnsError::Transport(format!("DoH3 open_bi: {e}")))?;

        // Build RFC 9204 QPACK static-free literal header block (`Required Insert Count = 0, Delta Base = 0`).
        let mut qpack = vec![0x00, 0x00];
        let len_str = query_wire.len().to_string();
        encode_qpack_literal_header(&mut qpack, ":method", "POST");
        encode_qpack_literal_header(&mut qpack, ":scheme", "https");
        encode_qpack_literal_header(&mut qpack, ":authority", &self.endpoint.host);
        encode_qpack_literal_header(&mut qpack, ":path", &self.endpoint.path);
        encode_qpack_literal_header(&mut qpack, "content-type", "application/dns-message");
        encode_qpack_literal_header(&mut qpack, "accept", "application/dns-message");
        encode_qpack_literal_header(&mut qpack, "content-length", &len_str);

        let mut h3_req = Vec::with_capacity(16 + qpack.len() + query_wire.len());
        // HEADERS frame (`0x01`)
        push_h3_varint(&mut h3_req, 0x01);
        push_h3_varint(&mut h3_req, qpack.len() as u64);
        h3_req.extend_from_slice(&qpack);
        // DATA frame (`0x00`)
        push_h3_varint(&mut h3_req, 0x00);
        push_h3_varint(&mut h3_req, query_wire.len() as u64);
        h3_req.extend_from_slice(query_wire);

        send.write_all(&h3_req)
            .await
            .map_err(|e| DnsError::Transport(format!("DoH3 write frames: {e}")))?;
        send.finish()
            .map_err(|e| DnsError::Transport(format!("DoH3 finish stream: {e}")))?;

        let raw = recv
            .read_to_end(65_536)
            .await
            .map_err(|e| DnsError::Transport(format!("DoH3 read frames: {e}")))?;
        extract_h3_data_payload(&raw)
    }
}

async fn exchange_udp(addr: SocketAddr, query_wire: &[u8]) -> Result<Vec<u8>, DnsError> {
    let bind_addr = if addr.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| DnsError::Transport(format!("UDP bind: {e}")))?;
    sock.send_to(query_wire, addr)
        .await
        .map_err(|e| DnsError::Transport(format!("UDP send_to({addr}): {e}")))?;
    let mut rx = vec![0u8; 4096];
    let (n, _) = sock
        .recv_from(&mut rx)
        .await
        .map_err(|e| DnsError::Transport(format!("UDP recv_from({addr}): {e}")))?;
    rx.truncate(n);
    Ok(rx)
}

async fn exchange_tcp(addr: SocketAddr, query_wire: &[u8]) -> Result<Vec<u8>, DnsError> {
    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|e| DnsError::Transport(format!("TCP connect({addr}): {e}")))?;
    let _ = stream.set_nodelay(true);
    write_len_prefixed_dns(&mut stream, query_wire).await?;
    read_len_prefixed_dns(&mut stream).await
}

async fn write_len_prefixed_dns<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    wire: &[u8],
) -> Result<(), DnsError> {
    let len = u16::try_from(wire.len())
        .map_err(|_| DnsError::Wire("DNS message exceeds 65535 bytes".to_owned()))?;
    w.write_all(&len.to_be_bytes())
        .await
        .map_err(|e| DnsError::Transport(format!("write DNS length prefix: {e}")))?;
    w.write_all(wire)
        .await
        .map_err(|e| DnsError::Transport(format!("write DNS payload: {e}")))?;
    w.flush()
        .await
        .map_err(|e| DnsError::Transport(format!("flush DNS stream: {e}")))
}

async fn read_len_prefixed_dns<R: AsyncReadExt + Unpin>(r: &mut R) -> Result<Vec<u8>, DnsError> {
    let mut len_buf = [0u8; 2];
    r.read_exact(&mut len_buf)
        .await
        .map_err(|e| DnsError::Transport(format!("read DNS length prefix: {e}")))?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)
        .await
        .map_err(|e| DnsError::Transport(format!("read DNS payload ({len}B): {e}")))?;
    Ok(body)
}

fn parse_http1_dns_body(raw: &[u8]) -> Result<Vec<u8>, DnsError> {
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(DnsError::Transport("DoH HTTP/1.1 response missing header terminator".to_owned()));
    };
    let head = std::str::from_utf8(&raw[..hdr_end])
        .map_err(|_| DnsError::Transport("DoH non-UTF8 HTTP headers".to_owned()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    if !status_line.contains(" 200") {
        return Err(DnsError::Transport(format!(
            "DoH non-200 HTTP status: `{status_line}`"
        )));
    }
    let mut is_chunked = false;
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok();
            }
        }
    }

    let body = &raw[hdr_end + 4..];
    if is_chunked {
        decode_http1_chunked(body)
    } else if let Some(cl) = content_len {
        if body.len() < cl {
            return Err(DnsError::Transport("DoH truncated Content-Length body".to_owned()));
        }
        Ok(body[..cl].to_vec())
    } else {
        Ok(body.to_vec())
    }
}

fn decode_http1_chunked(mut src: &[u8]) -> Result<Vec<u8>, DnsError> {
    let mut out = Vec::new();
    loop {
        let Some(eol) = src.windows(2).position(|w| w == b"\r\n") else {
            return Err(DnsError::Transport("malformed DoH chunk header".to_owned()));
        };
        let hex_str = std::str::from_utf8(&src[..eol])
            .map_err(|_| DnsError::Transport("invalid chunk size hex".to_owned()))?
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        let chunk_len = usize::from_str_radix(hex_str, 16)
            .map_err(|_| DnsError::Transport(format!("invalid chunk size `{hex_str}`")))?;
        src = &src[eol + 2..];
        if chunk_len == 0 {
            return Ok(out);
        }
        if src.len() < chunk_len + 2 {
            return Err(DnsError::Transport("truncated DoH chunk payload".to_owned()));
        }
        out.extend_from_slice(&src[..chunk_len]);
        src = &src[chunk_len + 2..];
    }
}

/// RFC 9204 §4.5.6: QPACK Literal Field Line with Literal Name (`0010_0xxx` uncompressed name + `0xxxxxxx` uncompressed value).
fn encode_qpack_literal_header(out: &mut Vec<u8>, name: &str, value: &str) {
    encode_qpack_prefixed_int(out, 0x20, 3, name.len() as u64);
    out.extend_from_slice(name.as_bytes());
    encode_qpack_prefixed_int(out, 0x00, 7, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

fn encode_qpack_prefixed_int(out: &mut Vec<u8>, high_bits: u8, prefix_bits: u8, mut val: u64) {
    let max_prefix = (1u64 << prefix_bits) - 1;
    if val < max_prefix {
        out.push(high_bits | (val as u8));
        return;
    }
    out.push(high_bits | (max_prefix as u8));
    val -= max_prefix;
    while val >= 128 {
        out.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn push_h3_varint(out: &mut Vec<u8>, val: u64) {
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

fn read_h3_varint(buf: &[u8]) -> Option<(u64, usize)> {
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

fn extract_h3_data_payload(mut buf: &[u8]) -> Result<Vec<u8>, DnsError> {
    let mut data = Vec::new();
    while !buf.is_empty() {
        let Some((ftype, l1)) = read_h3_varint(buf) else {
            return Err(DnsError::Transport("truncated HTTP/3 frame type".to_owned()));
        };
        buf = &buf[l1..];
        let Some((flen, l2)) = read_h3_varint(buf) else {
            return Err(DnsError::Transport("truncated HTTP/3 frame length".to_owned()));
        };
        buf = &buf[l2..];
        let flen = flen as usize;
        if buf.len() < flen {
            return Err(DnsError::Transport("truncated HTTP/3 frame body".to_owned()));
        }
        if ftype == 0x00 {
            data.extend_from_slice(&buf[..flen]);
        }
        buf = &buf[flen..];
    }
    if data.is_empty() {
        return Err(DnsError::Transport("DoH3 response contained no DATA payload".to_owned()));
    }
    Ok(data)
}

fn ensure_rustls_aws_lc_installed() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

fn build_rustls_client_config(
    alpn_protocols: Vec<Vec<u8>>,
    insecure_skip_verify: bool,
) -> Result<ClientConfig, DnsError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = if insecure_skip_verify {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| DnsError::Transport(format!("rustls versions: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureNoopCertVerifier))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| DnsError::Transport(format!("rustls versions: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn_protocols;
    Ok(cfg)
}

#[derive(Debug)]
struct InsecureNoopCertVerifier;

impl rustls::client::danger::ServerCertVerifier for InsecureNoopCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
