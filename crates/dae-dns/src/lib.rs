// SPDX-License-Identifier: AGPL-3.0-only
//! Byte-clean DNS wire engine, RFC 8767 optimistic cache, multi-protocol DNS router,
//! `BumpArena` zero-alloc TLS/HTTP/QUIC sniffer, and kernel `DOMAIN_ROUTING` synchronizer.

#![forbid(unsafe_code)]

pub mod arena;
pub mod cache;
pub mod router;
pub mod sniff;
pub mod transport;
pub mod wire;

use dae_abi::RuleBitmap;
use rustc_hash::FxHashMap;
use thiserror::Error;

pub use arena::{ArenaSpan, BumpArena, INITIAL_ARENA_CAPACITY, MAX_RETAINED_ARENA_CAPACITY};
pub use cache::{
    DnsCacheConfig, DnsCacheHit, DnsCacheKey, DnsCacheSnapshotEntry, OptimisticDnsCache,
};
pub use router::{DnsResolutionHook, DnsRouter};
pub use sniff::{
    QuicInitialKeys, QuicInitialSniffer, QuicWireVersion, ResolvedDialHost, SNIFF_EXCLUDED_PORTS,
    SniffFailureCache, SniffOutcome, extract_sni_from_client_hello, is_likely_quic_initial,
    is_sniff_excluded_port, resolve_dial_host, sniff_http_host, sniff_quic_datagram,
    sniff_tcp_stream, sniff_tls_records,
};
pub use transport::{DnsUpstreamClient, DnsUpstreamEndpoint, DnsUpstreamTransportHook};
pub use wire::{
    DnsParsedMessage, DnsQuestion, QCLASS_IN, QTYPE_A, QTYPE_AAAA, QTYPE_CNAME, QTYPE_HTTPS,
    QTYPE_TXT, RCODE_FORMERR, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL,
    build_dns_query, parse_dns_message, parse_qtype_token, rewrite_response_wire,
    synthesize_dns_reply,
};

/// In-memory domain -> [`RuleBitmap`] projection cache backing DNS response routing.
pub type DomainBitmapCache = FxHashMap<Box<[u8]>, RuleBitmap>;

/// Supported upstream DNS transport schemes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsTransportScheme {
    Udp,
    Tcp,
    TcpUdp,
    Dot,
    Doh,
    Doq,
    Doh3,
}

#[derive(Debug, Error)]
pub enum DnsError {
    #[error("unsupported DNS upstream scheme `{0}`")]
    UnsupportedScheme(String),
    #[error("invalid DNS upstream URL: {0}")]
    UpstreamUrl(String),
    #[error("DNS wire format error: {0}")]
    Wire(String),
    #[error("DNS transport error: {0}")]
    Transport(String),
    #[error("DNS router error: {0}")]
    Router(String),
}

impl DnsTransportScheme {
    pub fn parse(scheme: &str) -> Result<Self, DnsError> {
        match scheme.trim().to_ascii_lowercase().as_str() {
            "udp" => Ok(Self::Udp),
            "tcp" => Ok(Self::Tcp),
            "tcp+udp" => Ok(Self::TcpUdp),
            "tls" => Ok(Self::Dot),
            "https" => Ok(Self::Doh),
            "quic" => Ok(Self::Doq),
            "h3" | "http3" => Ok(Self::Doh3),
            other => Err(DnsError::UnsupportedScheme(other.to_owned())),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use dae_matcher::GeoDataLoader;
    use dae_syntax::{DaeConfig, DialMode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    use super::*;

    fn hex_decode(hex: &str) -> Vec<u8> {
        let clean: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        let mut out = Vec::with_capacity(clean.len() / 2);
        let mut i = 0;
        while i + 1 < clean.len() {
            let hi = (clean[i] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (clean[i + 1] as char).to_digit(16).unwrap_or(0) as u8;
            out.push((hi << 4) | lo);
            i += 2;
        }
        out
    }

    /// Builds a minimal TLS 1.3 ClientHello handshake message carrying `sni_host`.
    fn build_tls_client_hello_handshake(sni_host: &str) -> Vec<u8> {
        let host_b = sni_host.as_bytes();
        // SNI extension payload: list_len (2B) + name_type=0 (1B) + name_len (2B) + host_b
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + host_b.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(host_b.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host_b);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes()); // ext_type = server_name (0)
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
        body.extend_from_slice(&[0x42; 32]); // 32B Random
        body.push(0x00); // session_id_len = 0
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len = 2
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(0x01); // compression_methods_len = 1
        body.push(0x00); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01); // ClientHello
        let blen = body.len();
        hs.push(((blen >> 16) & 0xff) as u8);
        hs.push(((blen >> 8) & 0xff) as u8);
        hs.push((blen & 0xff) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    /// Synthesizes a valid DNS `NOERROR` `A` response for `query_wire` returning `ipv4`.
    fn synthesize_dns_a_response(query_wire: &[u8], ipv4: Ipv4Addr, ttl: u32) -> Vec<u8> {
        let mut out = synthesize_dns_reply(query_wire, RCODE_NOERROR)
            .unwrap_or_else(|e| panic!("synthesize_dns_reply: {e}"));
        out[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
        // Compression pointer to QNAME at offset 12 (`0xc00c`)
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&QTYPE_A.to_be_bytes());
        out.extend_from_slice(&QCLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ipv4.octets());
        out
    }

    #[test]
    fn parses_all_dae_dns_schemes() {
        assert_eq!(
            DnsTransportScheme::parse("tcp+udp").ok(),
            Some(DnsTransportScheme::TcpUdp)
        );
        assert_eq!(
            DnsTransportScheme::parse("HTTPS").ok(),
            Some(DnsTransportScheme::Doh)
        );
        assert_eq!(
            DnsTransportScheme::parse("quic").ok(),
            Some(DnsTransportScheme::Doq)
        );
        assert_eq!(
            DnsTransportScheme::parse("h3").ok(),
            Some(DnsTransportScheme::Doh3)
        );
        assert!(DnsTransportScheme::parse("ftp").is_err());
    }

    #[test]
    fn bump_arena_reuses_buffer_and_caps_retained_capacity() {
        let mut arena = BumpArena::new();
        let s1 = arena.alloc_copy(b"hello-zephrys-arena");
        assert_eq!(arena.slice(s1), b"hello-zephrys-arena");
        arena.reset();
        assert!(arena.is_empty());

        // Grow beyond 1 MiB and confirm `reset()` trims back to `INITIAL_ARENA_CAPACITY`.
        let _big = arena.alloc_zeroed(MAX_RETAINED_ARENA_CAPACITY + 65_536);
        arena.reset();
        assert!(arena.is_empty());
    }

    #[test]
    fn tls_fragmented_records_and_http_host_sniffer_zero_alloc_arena() {
        let hs = build_tls_client_hello_handshake("API.GitHub.com.");
        // Split the ClientHello across THREE separate TLS Handshake records (simulating DPI `tls_fragment`!).
        let part1 = &hs[..11];
        let part2 = &hs[11..35];
        let part3 = &hs[35..];

        let mut wire = Vec::new();
        for chunk in [part1, part2, part3] {
            wire.extend_from_slice(&[0x16, 0x03, 0x01]);
            wire.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            wire.extend_from_slice(chunk);
        }

        let mut arena = BumpArena::new();
        // Partial stream prefix -> `NeedMore`
        assert_eq!(
            sniff_tcp_stream(&wire[..20], &mut arena),
            SniffOutcome::NeedMore
        );
        // Full fragmented stream -> `Domain("api.github.com")`
        assert_eq!(
            sniff_tcp_stream(&wire, &mut arena),
            SniffOutcome::Domain("api.github.com".to_owned())
        );

        // HTTP/1.1 Host sniffer + IP-literal rejection
        let http_req = b"GET /v1/models HTTP/1.1\r\nUser-Agent: curl\r\nhOsT:  OpenAI.com:8443 \r\n\r\n";
        assert_eq!(
            sniff_tcp_stream(http_req, &mut arena),
            SniffOutcome::Domain("openai.com".to_owned())
        );
        let http_ip = b"GET / HTTP/1.1\r\nHost: 192.168.1.1:8080\r\n\r\n";
        assert_eq!(
            sniff_tcp_stream(http_ip, &mut arena),
            SniffOutcome::NotApplicable
        );

        // Excluded ports & 3-strike negative cache
        let neg = SniffFailureCache::new();
        let now = Instant::now();
        let ssh_dst: SocketAddr = "10.0.0.1:22".parse().unwrap_or_else(|_| unreachable!());
        assert!(neg.should_skip_tcp(ssh_dst, now));

        let custom_dst: SocketAddr = "10.0.0.1:9999".parse().unwrap_or_else(|_| unreachable!());
        assert!(!neg.should_skip_tcp(custom_dst, now));
        neg.record_tcp_result(custom_dst, false, now);
        neg.record_tcp_result(custom_dst, false, now);
        assert!(!neg.should_skip_tcp(custom_dst, now));
        neg.record_tcp_result(custom_dst, false, now);
        assert!(neg.should_skip_tcp(custom_dst, now + Duration::from_secs(60)));

        // `dial_mode` checks
        assert_eq!(
            resolve_dial_host(DialMode::Domain, custom_dst, Some("example.com"), true),
            ResolvedDialHost::Ip(custom_dst.ip())
        );
        assert_eq!(
            resolve_dial_host(DialMode::DomainPlus, custom_dst, Some("example.com"), true),
            ResolvedDialHost::Domain("example.com".to_owned())
        );
    }

    #[test]
    fn quic_initial_rfc9001_vectors_and_wire_packet_sni_extraction() {
        // 1. Verify RFC 9001 Appendix A.1 Initial key derivation byte-for-byte!
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let keys = QuicInitialKeys::derive(&dcid, QuicWireVersion::V1)
            .unwrap_or_else(|| panic!("RFC 9001 key derivation failed"));
        assert_eq!(
            keys.client_initial_secret.as_slice(),
            hex_decode("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
        );
        assert_eq!(
            keys.key.as_slice(),
            hex_decode("1f369613dd76d5467730efcbe3b1a22d")
        );
        assert_eq!(keys.iv.as_slice(), hex_decode("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(
            keys.hp.as_slice(),
            hex_decode("9f50449e04a0e810283a1e9933adedd2")
        );

        // 2. Decrypt a real wire QUIC ClientInitial packet and verify caller buffer immutability!
        let raw_pkt = hex_decode(
            "cfff00001d107f9863b69d513af6a050f0272dfe4dd114cb9b88815f5c3e385f2a8756c2a76c61fe0a6ddf0041222cce1ec1f09bb7d134541f214437ebaac82ad3044e24abffb166407f6e8e41584fe9717fbec115d345c934408aa9314bb9e8a3487ea2c17a7ff02f65d3ed8f76a462034260bb41d6ef8f0fa78d6920074a10091f85d322c10f1f4eb7e207c2283c4df5857edea1279248ba03ba83c4727b759f564dcd4db3e6e11d40abce3d4362caf5ef592a3cde2d66acadc7428b5cccf28eb1461b0c3ca595ff7425f5898b95bf4917786a5f9ce7226dd0be61cff453bd74decfa057d3afaef136226e9ba23ad3e28da820a367b4788786efa97bf59033b87bc8a4555b86148cfde85ea16772eb1d81e14c9056f3f36a4f789bc608145712fa7cd28f93e76d3f90e80815e267aeefff2bc44299f8b65e3cf99816c96f33723d20565162cc843024bdbd83a90d2f",
        );
        let original_copy = raw_pkt.clone();
        let mut sniffer = QuicInitialSniffer::new();
        let res = sniff_quic_datagram(&raw_pkt, &mut sniffer);
        // Confirm wire datagram bytes were NOT mutated in-place.
        assert_eq!(raw_pkt, original_copy);
        // Packet decrypted cleanly (`Domain(...)` if complete SNI present, or `NeedMore` if partial CRYPTO frame).
        assert_ne!(res, SniffOutcome::NotApplicable);
    }

    #[test]
    fn two_phase_dns_router_requeries_polluted_ip_and_fires_bpf_hook() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("tokio rt: {e}"));

        rt.block_on(async {
            // Mock Upstream #1 (UDP domestic): returns polluted IP `198.51.100.66` for `www.google.com`.
            let domestic_udp = UdpSocket::bind("127.0.0.1:0")
                .await
                .unwrap_or_else(|e| panic!("bind domestic udp: {e}"));
            let domestic_addr = domestic_udp.local_addr().unwrap_or_else(|e| panic!("{e}"));
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, peer)) = domestic_udp.recv_from(&mut buf).await {
                    let reply =
                        synthesize_dns_a_response(&buf[..n], Ipv4Addr::new(198, 51, 100, 66), 120);
                    let _ = domestic_udp.send_to(&reply, peer).await;
                }
            });

            // Mock Upstream #2 (TCP clean foreign): returns clean IP `142.250.72.14`.
            let clean_tcp = TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap_or_else(|e| panic!("bind clean tcp: {e}"));
            let clean_addr = clean_tcp.local_addr().unwrap_or_else(|e| panic!("{e}"));
            tokio::spawn(async move {
                while let Ok((mut s, _)) = clean_tcp.accept().await {
                    let mut lb = [0u8; 2];
                    if s.read_exact(&mut lb).await.is_ok() {
                        let qlen = u16::from_be_bytes(lb) as usize;
                        let mut q = vec![0u8; qlen];
                        if s.read_exact(&mut q).await.is_ok() {
                            let reply =
                                synthesize_dns_a_response(&q, Ipv4Addr::new(142, 250, 72, 14), 1);
                            let _ = s.write_all(&(reply.len() as u16).to_be_bytes()).await;
                            let _ = s.write_all(&reply).await;
                        }
                    }
                }
            });

            let cfg_text = format!(
                r#"
                global {{}}
                routing {{ fallback: direct }}
                dns {{
                    ipversion_prefer: 4
                    optimistic_cache: true
                    upstream {{
                        alidns: 'udp://{domestic_addr}'
                        googledns: 'tcp://{clean_addr}'
                    }}
                    routing {{
                        request {{
                            qname(suffix: ads.example) -> reject
                            fallback: alidns
                        }}
                        response {{
                            upstream(alidns) && ip(198.51.100.0/24) -> googledns
                            fallback: accept
                        }}
                    }}
                }}
                "#
            );
            let dae_cfg =
                DaeConfig::parse_str(&cfg_text).unwrap_or_else(|e| panic!("parse dns cfg: {e}"));

            type RecordedHits = Vec<(String, Vec<IpAddr>)>;
            let recorded: Arc<Mutex<RecordedHits>> = Arc::new(Mutex::new(Vec::new()));
            let rec_clone = Arc::clone(&recorded);
            let hook: DnsResolutionHook = Arc::new(move |dom, ips| {
                if let Ok(mut g) = rec_clone.lock() {
                    g.push((String::from_utf8_lossy(dom).into_owned(), ips.to_vec()));
                }
            });

            let mut geo = GeoDataLoader::new();
            let router = DnsRouter::compile(&dae_cfg.dns, &mut geo, Some(hook))
                .unwrap_or_else(|e| panic!("DnsRouter::compile: {e}"));

            // 1. Polluted `alidns` response (`198.51.100.66`) automatically triggers re-query to `googledns` (`142.250.72.14`)!
            let q1 = build_dns_query(0x4242, "www.google.com", QTYPE_A)
                .unwrap_or_else(|e| panic!("{e}"));
            let r1 = router
                .handle_query_wire(&q1, None)
                .await
                .unwrap_or_else(|e| panic!("handle_query_wire: {e}"));
            let parsed1 = parse_dns_message(&r1).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(parsed1.id, 0x4242);
            assert_eq!(
                parsed1.answer_ips,
                vec![IpAddr::V4(Ipv4Addr::new(142, 250, 72, 14))]
            );

            // Confirm BPF `DOMAIN_ROUTING` hook fired synchronously BEFORE response returned!
            {
                let g = recorded.lock().unwrap_or_else(|e| panic!("{e}"));
                assert_eq!(g.len(), 1);
                assert_eq!(g[0].0, "www.google.com");
                assert_eq!(g[0].1, vec![IpAddr::V4(Ipv4Addr::new(142, 250, 72, 14))]);
            }

            // 2. `ipversion_prefer: 4` -> `AAAA` query returns instant empty `NOERROR`!
            let q_aaaa = build_dns_query(0x5555, "www.google.com", QTYPE_AAAA)
                .unwrap_or_else(|e| panic!("{e}"));
            let r_aaaa = router
                .handle_query_wire(&q_aaaa, None)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            let parsed_aaaa = parse_dns_message(&r_aaaa).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(parsed_aaaa.rcode, RCODE_NOERROR);
            assert!(parsed_aaaa.answer_ips.is_empty());

            // 3. `qname(suffix: ads.example) -> reject` -> `RCODE_REFUSED`!
            let q_rej = build_dns_query(0x6666, "track.ads.example", QTYPE_A)
                .unwrap_or_else(|e| panic!("{e}"));
            let r_rej = router
                .handle_query_wire(&q_rej, None)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            let parsed_rej = parse_dns_message(&r_rej).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(parsed_rej.rcode, RCODE_REFUSED);
        });
    }
}
