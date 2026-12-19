// SPDX-License-Identifier: AGPL-3.0-only
//! Core traits (`AsyncStream`, `UdpRelaySession`, `OutboundDialer`), `DialTarget`, URI helpers,
//! and `aws-lc-rs` TLS / X.509 certificate utilities.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use bytes::Bytes;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{OutboundError, OutboundProtocol, ensure_aws_lc_crypto_provider};

/// Destination host (numeric IP or unresolved domain name).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TargetHost {
    Ip(IpAddr),
    Domain(String),
}

impl fmt::Display for TargetHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]"),
            Self::Ip(IpAddr::V4(v4)) => write!(f, "{v4}"),
            Self::Domain(d) => write!(f, "{d}"),
        }
    }
}

/// Destination `(host, port)` passed to outbound dialers.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DialTarget {
    pub host: TargetHost,
    pub port: u16,
}

impl DialTarget {
    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        Self {
            host: TargetHost::Ip(addr.ip()),
            port: addr.port(),
        }
    }

    pub fn from_domain(domain: impl Into<String>, port: u16) -> Self {
        let d = domain.into();
        if let Ok(ip) = d.parse::<IpAddr>() {
            Self {
                host: TargetHost::Ip(ip),
                port,
            }
        } else {
            Self {
                host: TargetHost::Domain(d),
                port,
            }
        }
    }

    pub fn to_host_port_string(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

impl fmt::Display for DialTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

/// Object-safe bidirectional async byte stream returned by outbound TCP dialers.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type BoxedStream = Box<dyn AsyncStream>;
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Full-Cone NAT UDP session over an outbound proxy (`Direct`, `AnyTLS UoT`, or `Hysteria2` RFC 9221 Datagram).
pub trait UdpRelaySession: Send + Sync {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a DialTarget,
    ) -> BoxFuture<'a, Result<(), OutboundError>>;

    fn recv_from(&self) -> BoxFuture<'_, Result<(Bytes, DialTarget), OutboundError>>;
}

/// Unified outbound node dialer interface (`Direct`, `AnyTLS`, `Hysteria2`, and `ProxyChain`).
pub trait OutboundDialer: Send + Sync {
    fn tag(&self) -> &str;
    fn protocol(&self) -> OutboundProtocol;
    fn server_endpoint(&self) -> Option<DialTarget> {
        None
    }

    fn dial_tcp<'a>(
        &'a self,
        target: &'a DialTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, OutboundError>>;

    fn dial_tcp_over_stream<'a>(
        &'a self,
        _transport: BoxedStream,
        _target: &'a DialTarget,
    ) -> BoxFuture<'a, Result<BoxedStream, OutboundError>> {
        Box::pin(async {
            Err(OutboundError::Protocol(
                "this protocol cannot be layered as a downstream hop over a TCP stream".to_owned(),
            ))
        })
    }

    fn open_udp_session(&self) -> BoxFuture<'_, Result<Arc<dyn UdpRelaySession>, OutboundError>>;
}

/// Parsed proxy URI components (`scheme://[userinfo@]host:port/?k=v#fragment`).
#[derive(Clone, Debug)]
pub struct ParsedProxyUri {
    pub scheme: String,
    pub username: String,
    pub password: Option<String>,
    pub host: String,
    pub port: u16,
    pub query: BTreeMap<String, String>,
    pub fragment: String,
}

impl ParsedProxyUri {
    pub fn parse(raw: &str, default_port: u16) -> Result<Self, OutboundError> {
        let trimmed = raw.trim();
        let (scheme_raw, rest) = trimmed
            .split_once("://")
            .ok_or_else(|| OutboundError::Uri(format!("missing `://` in `{trimmed}`")))?;
        let scheme = scheme_raw.to_ascii_lowercase();

        let (before_frag, frag_raw) = match rest.split_once('#') {
            Some((a, b)) => (a, percent_decode(b)),
            None => (rest, String::new()),
        };
        let (before_query, query_raw) = match before_frag.split_once('?') {
            Some((a, b)) => (a, b),
            None => (before_frag, ""),
        };
        let authority = before_query.trim_end_matches('/');

        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, hp)) => (Some(u), hp),
            None => (None, authority),
        };

        let (username, password) = match userinfo {
            None => (String::new(), None),
            Some(u) => match u.split_once(':') {
                Some((user, pass)) => (percent_decode(user), Some(percent_decode(pass))),
                None => (percent_decode(u), None),
            },
        };

        let (host, port) = parse_host_port(hostport, default_port)?;
        let mut query = BTreeMap::new();
        for pair in query_raw.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (percent_decode(k), percent_decode(v)),
                None => (percent_decode(pair), String::new()),
            };
            query.insert(k, v);
        }

        Ok(Self {
            scheme,
            username,
            password,
            host,
            port,
            query,
            fragment: frag_raw,
        })
    }

    pub fn query_bool(&self, keys: &[&str]) -> bool {
        for &k in keys {
            if let Some(v) = self.query.get(k) {
                return matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                );
            }
        }
        false
    }

    pub fn query_str(&self, keys: &[&str]) -> Option<&str> {
        for &k in keys {
            if let Some(v) = self.query.get(k)
                && !v.is_empty()
            {
                return Some(v.as_str());
            }
        }
        None
    }
}

fn parse_host_port(hp: &str, default_port: u16) -> Result<(String, u16), OutboundError> {
    if hp.is_empty() {
        return Err(OutboundError::Uri("empty host in URI".to_owned()));
    }
    if let Some(after_b) = hp.strip_prefix('[') {
        let (v6, rem) = after_b
            .split_once(']')
            .ok_or_else(|| OutboundError::Uri(format!("unclosed IPv6 literal in `{hp}`")))?;
        if rem.is_empty() {
            return Ok((v6.to_owned(), default_port));
        }
        let port_part = rem
            .strip_prefix(':')
            .ok_or_else(|| OutboundError::Uri(format!("invalid port `{rem}` in `{hp}`")))?;
        let first_port = port_part.split(',').next().unwrap_or(port_part);
        let first_port = first_port.split('-').next().unwrap_or(first_port);
        let port = first_port
            .parse::<u16>()
            .map_err(|_| OutboundError::Uri(format!("invalid port `{port_part}`")))?;
        return Ok((v6.to_owned(), port));
    }

    if let Some((h, p)) = hp.rsplit_once(':')
        && !h.contains(':')
    {
        let first_port = p.split(',').next().unwrap_or(p);
        let first_port = first_port.split('-').next().unwrap_or(first_port);
        let port = first_port
            .parse::<u16>()
            .map_err(|_| OutboundError::Uri(format!("invalid port `{p}` in `{hp}`")))?;
        return Ok((h.to_owned(), port));
    }
    Ok((hp.to_owned(), default_port))
}

pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Builds a `rustls::ClientConfig` (`aws-lc-rs` exclusive provider) supporting optional insecure mode
/// and optional custom root certificate DERs.
pub fn build_custom_rustls_client_config(
    alpn_protocols: &[&[u8]],
    insecure_skip_verify: bool,
    extra_roots: &[CertificateDer<'static>],
) -> Arc<ClientConfig> {
    ensure_aws_lc_crypto_provider();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = if insecure_skip_verify {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap_or_else(|_| unreachable!("aws-lc-rs supports TLS 1.2 & TLS 1.3"))
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyServerCert))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for cert in extra_roots {
            let _ = roots.add(cert.clone());
        }
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap_or_else(|_| unreachable!("aws-lc-rs supports TLS 1.2 & TLS 1.3"))
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

/// Builds a `rustls::ServerConfig` (`aws-lc-rs` exclusive provider) from a certificate chain & key.
pub fn build_rustls_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn_protocols: &[&[u8]],
) -> Result<Arc<ServerConfig>, OutboundError> {
    ensure_aws_lc_crypto_provider();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| OutboundError::QuicCrypto(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| OutboundError::QuicCrypto(e.to_string()))?;
    cfg.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct NoVerifyServerCert;

impl rustls::client::danger::ServerCertVerifier for NoVerifyServerCert {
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

/// Generates a valid self-signed X.509 v3 ECDSA P-256 certificate (`SAN = DNS:<common_name>, IP:127.0.0.1`)
/// and PKCS#8 private key in pure Rust using `aws-lc-rs` (zero external certificate crates!).
pub fn generate_self_signed_p256_cert(
    common_name: &str,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), OutboundError> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|e| OutboundError::QuicCrypto(format!("ECDSA P-256 keygen failed: {e}")))?;
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
        .map_err(|e| OutboundError::QuicCrypto(format!("ECDSA P-256 parse pkcs8: {e}")))?;

    // OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
    let alg_ecdsa_sha256 = der_seq(&[&der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    // Subject / Issuer: RDN CN=<common_name> (OID 2.5.4.3 = 55 04 03)
    let cn_atv = der_seq(&[&der_oid(&[0x55, 0x04, 0x03]), &der_utf8_str(common_name)]);
    let name_dn = der_seq(&[&der_set(&[&cn_atv])]);

    // Validity: 2024-01-01 .. 2036-01-01 UTC
    let validity = der_seq(&[
        &der_tag(0x17, b"240101000000Z"),
        &der_tag(0x17, b"360101000000Z"),
    ]);

    // SubjectPublicKeyInfo for P-256 (id-ecPublicKey 1.2.840.10045.2.1 + prime256v1 1.2.840.10045.3.1.7)
    let spki_alg = der_seq(&[
        &der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        &der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ]);
    let spki = der_seq(&[&spki_alg, &der_bit_string(kp.public_key().as_ref())]);

    // X.509 v3 SubjectAltName extension (OID 2.5.29.17 = 55 1d 11): dNSName [2] + iPAddress [7] 127.0.0.1
    let san_value = der_seq(&[
        &der_tag(0x82, common_name.as_bytes()),
        &der_tag(0x87, &[127, 0, 0, 1]),
    ]);
    let san_ext = der_seq(&[
        &der_oid(&[0x55, 0x1d, 0x11]),
        &der_tag(0x04, &san_value),
    ]);
    let exts = der_tag(0xa3, &der_seq(&[&san_ext]));

    let version_v3 = der_tag(0xa0, &der_tag(0x02, &[0x02]));
    let serial = der_tag(0x02, &[0x01, 0x42]);
    let tbs = der_seq(&[
        &version_v3,
        &serial,
        &alg_ecdsa_sha256,
        &name_dn,
        &validity,
        &name_dn,
        &spki,
        &exts,
    ]);

    let sig = kp
        .sign(&rng, &tbs)
        .map_err(|e| OutboundError::QuicCrypto(format!("ECDSA sign TBS failed: {e}")))?;
    let cert_der = der_seq(&[&tbs, &alg_ecdsa_sha256, &der_bit_string(sig.as_ref())]);

    Ok((
        CertificateDer::from(cert_der),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec())),
    ))
}

fn der_tag(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tag(0x30, &body)
}

fn der_set(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tag(0x31, &body)
}

fn der_oid(raw: &[u8]) -> Vec<u8> {
    der_tag(0x06, raw)
}

fn der_utf8_str(s: &str) -> Vec<u8> {
    der_tag(0x0c, s.as_bytes())
}

fn der_bit_string(raw: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + raw.len());
    body.push(0x00); // 0 unused bits
    body.extend_from_slice(raw);
    der_tag(0x03, &body)
}
