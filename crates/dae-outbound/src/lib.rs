// SPDX-License-Identifier: AGPL-3.0-only
//! Focused modern outbound stack: `Direct`, `Block`, `AnyTLS`, `Hysteria2`, and `ProxyChain`.
//!
//! Powered exclusively by `aws-lc-rs` (`rustls` + `quinn`) and pure-Rust `blake2` (Hysteria2 Salamander).

#![forbid(unsafe_code)]

pub mod anytls;
pub mod chain;
pub mod congestion;
pub mod group;
pub mod hysteria2;
pub mod subscription;
pub mod types;

use std::sync::Arc;

use aws_lc_rs::digest::{SHA256, digest};
use blake2::{Blake2b, Digest as _, digest::consts::U32};
use bytes::Bytes;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use thiserror::Error;
use tokio_rustls::TlsConnector;

pub use anytls::{AnyTlsConfig, AnyTlsDialer, AnyTlsMuxStream, AnyTlsServer, PaddingScheme};
pub use chain::{DirectDialer, ProxyChainDialer, build_dialer_from_spec};
pub use congestion::{
    Bbr3Config, Bbr3Controller, BrutalConfig, BrutalController, QuicCcOverride,
    select_hysteria2_cc_factory,
};
pub use group::{
    DialerGroup, GroupLivenessHook, GroupMember, GroupSummary, MemberSummary, OutboundManager,
    ProbeDim,
};
pub use hysteria2::{
    Hysteria2Config, Hysteria2Dialer, Hysteria2Server, SalamanderUdpSocket,
    parse_rate_to_bytes_per_sec,
};
pub use subscription::{
    CatalogNode, decode_base64_flexible, decode_subscription_text, load_all_nodes,
};
pub use types::{
    AsyncStream, BoxFuture, BoxedStream, DialTarget, OutboundDialer, ParsedProxyUri, TargetHost,
    UdpRelaySession, build_custom_rustls_client_config, build_rustls_server_config,
    generate_self_signed_p256_cert,
};

/// Maximum `AnyTLS` frame payload size (`32 KiB`).
/// Relay copy buffers MUST be an integer multiple of this value to prevent tail-frame splits.
pub const ANYTLS_MAX_FRAME_PAYLOAD_BYTES: usize = 32_768;
/// Default user-space relay copy buffer (`64 KiB` = `2 * ANYTLS_MAX_FRAME_PAYLOAD_BYTES`).
pub const RELAY_COPY_BUFFER_BYTES: usize = 2 * ANYTLS_MAX_FRAME_PAYLOAD_BYTES;

const _: () = assert!(RELAY_COPY_BUFFER_BYTES.is_multiple_of(ANYTLS_MAX_FRAME_PAYLOAD_BYTES));

type Blake2b256 = Blake2b<U32>;

/// Supported outbound protocol schemes in `dae-rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboundProtocol {
    Direct,
    Block,
    AnyTls,
    Hysteria2,
}

#[derive(Debug, Error)]
pub enum OutboundError {
    #[error("invalid TLS server name `{0}`")]
    InvalidServerName(String),
    #[error("QUIC TLS 1.3 cipher suite setup failed: {0}")]
    QuicCrypto(String),
    #[error("outbound URI parse error: {0}")]
    Uri(String),
    #[error("outbound wire protocol error: {0}")]
    Protocol(String),
    #[error("outbound network I/O error: {0}")]
    Io(String),
    #[error("outbound group selection error: {0}")]
    Group(String),
}

/// Computes the 32-byte `SHA-256(password)` authentication digest required by the `AnyTLS` handshake.
#[inline]
pub fn anytls_password_sha256(password: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, password);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Pure-Rust `Hysteria2` Salamander UDP payload XOR obfuscator (`BLAKE2b-256(psk || 8B_salt)`).
#[inline]
pub fn salamander_xor_in_place(psk: &[u8], salt: &[u8; 8], payload: &mut [u8]) {
    let mut hasher = Blake2b256::new();
    hasher.update(psk);
    hasher.update(salt);
    let key: [u8; 32] = hasher.finalize().into();
    for (idx, byte) in payload.iter_mut().enumerate() {
        *byte ^= key[idx & 31];
    }
}

/// Installs the process-wide `aws-lc-rs` `rustls` crypto provider idempotently.
pub fn ensure_aws_lc_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Builds a Mozilla-root-backed `rustls::ClientConfig` (`aws-lc-rs` provider) with given ALPNs.
pub fn build_rustls_client_config(alpn_protocols: &[&[u8]]) -> Arc<ClientConfig> {
    ensure_aws_lc_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap_or_else(|_| unreachable!("aws-lc-rs supports TLS 1.2 & TLS 1.3"))
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

/// Builds a `tokio-rustls` [`TlsConnector`] for `AnyTLS` over TCP.
pub fn build_anytls_connector() -> TlsConnector {
    TlsConnector::from(build_rustls_client_config(&[]))
}

/// Builds a `quinn` [`QuicClientConfig`] (`ALPN = h3`) for `Hysteria2` over QUIC.
pub fn build_hysteria2_quic_crypto() -> Result<QuicClientConfig, OutboundError> {
    let tls_cfg = (*build_rustls_client_config(&[b"h3"])).clone();
    QuicClientConfig::try_from(tls_cfg).map_err(|e| OutboundError::QuicCrypto(e.to_string()))
}

/// Parses a target host string into a validated `ServerName<'static>` and keeps a zero-copy [`Bytes`] tag.
pub fn parse_server_name(host: &str) -> Result<(ServerName<'static>, Bytes), OutboundError> {
    let sni = ServerName::try_from(host.to_owned())
        .map_err(|_| OutboundError::InvalidServerName(host.to_owned()))?;
    Ok((sni, Bytes::copy_from_slice(host.as_bytes())))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use dae_syntax::DaeConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    use super::*;

    async fn spawn_tcp_echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("bind tcp echo: {e}"));
        let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65_536];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = s.shutdown().await;
                });
            }
        });
        addr
    }

    async fn spawn_udp_echo_server() -> SocketAddr {
        let sock = Arc::new(
            UdpSocket::bind("127.0.0.1:0")
                .await
                .unwrap_or_else(|e| panic!("bind udp echo: {e}")),
        );
        let addr = sock.local_addr().unwrap_or_else(|e| panic!("{e}"));
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn aws_lc_anytls_and_hysteria2_quic_configs_initialize() {
        let _anytls = build_anytls_connector();
        let _hy2_quic = build_hysteria2_quic_crypto()
            .unwrap_or_else(|e| panic!("hysteria2 quic crypto failed: {e}"));
        let (_sni, tag) =
            parse_server_name("edge.example.com").unwrap_or_else(|e| panic!("sni failed: {e}"));
        assert_eq!(&tag[..], b"edge.example.com");

        let hash = anytls_password_sha256(b"dae-anytls-secret");
        assert_ne!(hash, [0u8; 32]);

        let psk = b"hy2-salamander-psk";
        let salt = [1, 2, 3, 4, 5, 6, 7, 8];
        let original = *b"QUIC-INITIAL-DATAGRAM-PAYLOAD-TEST-1234567890";
        let mut buf = original;
        salamander_xor_in_place(psk, &salt, &mut buf);
        assert_ne!(buf, original);
        salamander_xor_in_place(psk, &salt, &mut buf);
        assert_eq!(buf, original);
    }

    #[tokio::test]
    async fn anytls_e2e_64k_tcp_tls_fragment_uot_and_two_hop_proxychain() {
        ensure_aws_lc_crypto_provider();
        let tcp_echo = spawn_tcp_echo_server().await;
        let udp_echo = spawn_udp_echo_server().await;

        let (cert1, key1) = generate_self_signed_p256_cert("hop1.anytls.local")
            .unwrap_or_else(|e| panic!("cert1: {e}"));
        let srv1 = AnyTlsServer::bind(
            "127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()),
            "pass-hop-1",
            cert1.clone(),
            key1,
        )
        .await
        .unwrap_or_else(|e| panic!("srv1: {e}"));
        let srv1_addr = srv1.local_addr().unwrap_or_else(|e| panic!("{e}"));
        srv1.spawn();

        let (cert2, key2) = generate_self_signed_p256_cert("hop2.anytls.local")
            .unwrap_or_else(|e| panic!("cert2: {e}"));
        let srv2 = AnyTlsServer::bind(
            "127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()),
            "pass-hop-2",
            cert2.clone(),
            key2,
        )
        .await
        .unwrap_or_else(|e| panic!("srv2: {e}"));
        let srv2_addr = srv2.local_addr().unwrap_or_else(|e| panic!("{e}"));
        srv2.spawn();

        let uri1 = format!(
            "anytls://pass-hop-1@{srv1_addr}/?sni=hop1.anytls.local&tls_fragment=true&tls_fragment_length=48"
        );
        let dialer1 = build_dialer_from_spec("hop1", &uri1, 0, 0, std::slice::from_ref(&cert1))
            .unwrap_or_else(|e| panic!("dialer1: {e}"));

        // 1. Transfer full `64 KiB` (`2 * 32 KiB` frames) over AnyTLS TCP stream!
        let mut stream = dialer1
            .dial_tcp(&DialTarget::from_socket_addr(tcp_echo))
            .await
            .unwrap_or_else(|e| panic!("anytls dial_tcp: {e}"));
        let big_payload: Vec<u8> = (0..RELAY_COPY_BUFFER_BYTES)
            .map(|i| (i % 251) as u8)
            .collect();
        stream
            .write_all(&big_payload)
            .await
            .unwrap_or_else(|e| panic!("anytls write 64k: {e}"));
        stream
            .shutdown()
            .await
            .unwrap_or_else(|e| panic!("anytls shutdown: {e}"));
        let mut got = Vec::with_capacity(RELAY_COPY_BUFFER_BYTES);
        stream
            .read_to_end(&mut got)
            .await
            .unwrap_or_else(|e| panic!("anytls read 64k: {e}"));
        assert_eq!(got, big_payload);

        // 2. AnyTLS `UoT` (UDP-over-TLS Full-Cone) roundtrip!
        let udp_sess = dialer1
            .open_udp_session()
            .await
            .unwrap_or_else(|e| panic!("anytls open_udp_session: {e}"));
        let udp_msg = b"anytls-uot-udp-over-tls-roundtrip";
        udp_sess
            .send_to(udp_msg, &DialTarget::from_socket_addr(udp_echo))
            .await
            .unwrap_or_else(|e| panic!("uot send_to: {e}"));
        let (udp_reply, _) = udp_sess
            .recv_from()
            .await
            .unwrap_or_else(|e| panic!("uot recv_from: {e}"));
        assert_eq!(&udp_reply[..], udp_msg);

        // 3. Two-hop `ProxyChain` (`hop1 -> hop2 -> tcp_echo`) nested TLS 1.3 tunnel!
        let chain_spec = format!(
            "anytls://pass-hop-1@{srv1_addr}/?sni=hop1.anytls.local -> anytls://pass-hop-2@{srv2_addr}/?sni=hop2.anytls.local"
        );
        let chain_dialer = build_dialer_from_spec(
            "two-hop",
            &chain_spec,
            0,
            0,
            &[cert1.clone(), cert2.clone()],
        )
        .unwrap_or_else(|e| panic!("chain build: {e}"));
        let mut cstream = chain_dialer
            .dial_tcp(&DialTarget::from_socket_addr(tcp_echo))
            .await
            .unwrap_or_else(|e| panic!("chain dial_tcp: {e}"));
        cstream
            .write_all(b"nested-anytls-chain-ok")
            .await
            .unwrap_or_else(|e| panic!("chain write: {e}"));
        cstream
            .shutdown()
            .await
            .unwrap_or_else(|e| panic!("chain shutdown: {e}"));
        let mut creply = Vec::new();
        cstream
            .read_to_end(&mut creply)
            .await
            .unwrap_or_else(|e| panic!("chain read: {e}"));
        assert_eq!(creply, b"nested-anytls-chain-ok");
    }

    #[tokio::test]
    async fn hysteria2_e2e_salamander_brutal_bbr3_tcp_and_fragmented_udp() {
        ensure_aws_lc_crypto_provider();
        let tcp_echo = spawn_tcp_echo_server().await;
        let udp_echo = spawn_udp_echo_server().await;

        let (cert, key) = generate_self_signed_p256_cert("hy2.edge.local")
            .unwrap_or_else(|e| panic!("hy2 cert: {e}"));
        let psk = b"nozdormu-salamander-key";
        let hy2_srv = Hysteria2Server::bind(
            "127.0.0.1:0".parse().unwrap_or_else(|_| unreachable!()),
            "hy2-user:secret-token",
            Some(psk),
            25_000_000, // 200 Mbps advertised server RX -> negotiates Brutal when client sets upmbps/downmbps!
            cert.clone(),
            key,
        )
        .unwrap_or_else(|e| panic!("Hysteria2Server::bind: {e}"));
        let hy2_addr = hy2_srv.local_addr().unwrap_or_else(|e| panic!("{e}"));
        hy2_srv.spawn();

        // Reject unknown `cc_override` values strictly at dialer build time.
        assert!(
            Hysteria2Config::parse_uri(
                "bad",
                &format!("hy2://a@{hy2_addr}/?cc_override=reno_unknown")
            )
            .is_err()
        );

        let hy2_uri = format!(
            "hysteria2://hy2-user:secret-token@{hy2_addr}/?sni=hy2.edge.local&obfs=salamander&obfs-password=nozdormu-salamander-key&upmbps=100&downmbps=200&cc_override=bbr3"
        );
        let hy2_dialer =
            build_dialer_from_spec("hy2-hk", &hy2_uri, 0, 0, std::slice::from_ref(&cert))
                .unwrap_or_else(|e| panic!("hy2 build_dialer: {e}"));

        // 1. `0x401` QUIC TCP stream over Salamander + HTTP/3 `/auth` status `233`!
        let mut tstream = hy2_dialer
            .dial_tcp(&DialTarget::from_socket_addr(tcp_echo))
            .await
            .unwrap_or_else(|e| panic!("hy2 dial_tcp: {e}"));
        let msg = b"hysteria2-salamander-bbr3-tcp-stream-ok";
        tstream
            .write_all(msg)
            .await
            .unwrap_or_else(|e| panic!("hy2 tcp write: {e}"));
        tstream
            .shutdown()
            .await
            .unwrap_or_else(|e| panic!("hy2 tcp shutdown: {e}"));
        let mut treply = Vec::new();
        tstream
            .read_to_end(&mut treply)
            .await
            .unwrap_or_else(|e| panic!("hy2 tcp read: {e}"));
        assert_eq!(treply, msg);

        // 2. RFC 9221 QUIC Unreliable Datagram UDP with multi-fragment (`3,200` bytes -> 3 fragments!) reassembly!
        let usess = hy2_dialer
            .open_udp_session()
            .await
            .unwrap_or_else(|e| panic!("hy2 open_udp_session: {e}"));
        let large_dgram: Vec<u8> = (0..3200).map(|i| ((i * 7) & 0xff) as u8).collect();
        usess
            .send_to(&large_dgram, &DialTarget::from_socket_addr(udp_echo))
            .await
            .unwrap_or_else(|e| panic!("hy2 udp send_to: {e}"));
        let (ureply, _) = usess
            .recv_from()
            .await
            .unwrap_or_else(|e| panic!("hy2 udp recv_from: {e}"));
        assert_eq!(&ureply[..], &large_dgram[..]);
    }

    #[tokio::test]
    async fn base64_subscription_and_group_hysteresis_selection() {
        // Base64 encoding of two modern URIs + one legacy `vmess://` line (which subscription loader skips cleanly):
        // "anytls://pw@127.0.0.1:8443/#HK-01\nhy2://pw@127.0.0.1:9443/#JP-01\nvmess://legacy\n"
        let b64 = "YW55dGxzOi8vcHdAMTI3LjAuMC4xOjg0NDMvI0hLLTAxCmh5MjovL3B3QDEyNy4wLjAuMTo5NDQzLyNKUC0wMQp2bWVzczovL2xlZ2FjeQo=";
        let decoded = decode_subscription_text(b64);
        assert_eq!(decoded.len(), 3);

        let cfg = DaeConfig::parse_str(
            r#"
            global { check_tolerance: 20ms }
            node {
                'anytls://pw@127.0.0.1:8443/#HK-Fast'
                'hy2://pw@127.0.0.1:9443/#JP-Backup'
            }
            group {
                auto_grp {
                    filter: name(keyword: 'HK') [add_latency: -10ms]
                    filter: name(regex: '^JP-')
                    policy: min_moving_avg
                }
            }
            routing { fallback: auto_grp }
            "#,
        )
        .unwrap_or_else(|e| panic!("parse cfg: {e}"));

        let catalog = load_all_nodes(&cfg.nodes, &[], None, 0, 0, &[])
            .await
            .unwrap_or_else(|e| panic!("load_all_nodes: {e}"));
        assert_eq!(catalog.len(), 2);

        let mgr = OutboundManager::build(&cfg.groups, &cfg.global, catalog, None)
            .unwrap_or_else(|e| panic!("OutboundManager::build: {e}"));
        let grp = mgr
            .groups_by_name
            .get("auto_grp")
            .unwrap_or_else(|| panic!("missing auto_grp"));
        assert_eq!(grp.members.len(), 2);

        let dim = ProbeDim {
            is_udp: false,
            is_ipv6: false,
        };
        // Seed HK = 45ms (-10ms offset => 35ms) and JP = 60ms => HK wins!
        grp.members[0].record_probe(dim, Some(Duration::from_millis(45)));
        grp.members[1].record_probe(dim, Some(Duration::from_millis(60)));
        let d1 = grp.select_dialer(dim).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(d1.tag(), "HK-Fast");

        // JP improves slightly to 28ms (within 20ms `check_tolerance` of HK's 35ms) -> hysteresis keeps HK pinned!
        grp.members[1].record_probe(dim, Some(Duration::from_millis(4))); // EWMA: 60*0.7 + 4*0.3 = 43.2ms -> still > 35ms
        grp.members[1].record_probe(dim, Some(Duration::from_millis(4))); // EWMA: 31.4ms (within 20ms of 35ms!)
        let d_hyst = grp.select_dialer(dim).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(d_hyst.tag(), "HK-Fast");

        // HK goes dead -> immediately fails over to JP-Backup!
        grp.members[0].record_probe(dim, None);
        let d_failover = grp.select_dialer(dim).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(d_failover.tag(), "JP-Backup");
    }
}
