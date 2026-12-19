// SPDX-License-Identifier: AGPL-3.0-only
//! SIMD-fused domain matcher, pure-Rust GeoSite/GeoIP `.dat` wire decoder, and Merged LPM Epoch compiler.

#![forbid(unsafe_code)]

pub mod compiler;
pub mod domain;
pub mod geodata;
pub mod lpm;

pub use compiler::{
    CompiledRoutingEpoch, EpochCompileError, FlowQuery, RouteDecision, encode_pname,
};
pub use domain::{DomainScratch, FusedDomainMatcher, MatcherError};
pub use geodata::{
    GeoDataError, GeoDataLoader, GeoDomainRule, IpCidr, builtin_private_cidrs,
    decode_geoip_from_bytes, decode_geosite_from_bytes,
};
pub use lpm::{
    BitmapPoolBuilder, CompiledIpLpm, CompiledIpLpmEntry, CompiledMacLpm, CompiledMacLpmEntry,
    LpmCompileError, MergedIpLpmBuilder, parse_mac48,
};

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use dae_abi::{OUTBOUND_BLOCK, OUTBOUND_DIRECT};
    use dae_syntax::{DaeConfig, DomainMatchKind};

    use super::*;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn pb_len_field(field_num: u32, payload: &[u8], out: &mut Vec<u8>) {
        encode_varint(u64::from(field_num << 3) | 2, out);
        encode_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    fn pb_varint_field(field_num: u32, val: u64, out: &mut Vec<u8>) {
        encode_varint(u64::from(field_num << 3), out);
        encode_varint(val, out);
    }

    #[test]
    fn merged_lpm_matches_bruteforce_across_overlapping_v4_and_v6_cidrs() {
        let specs = [
            (0usize, "10.0.0.0/8"),
            (1, "10.1.0.0/16"),
            (2, "10.1.2.0/24"),
            (3, "192.168.0.0/16"),
            (4, "::/0"),
            (5, "2001:db8::/32"),
            (6, "2001:db8:abcd::/48"),
        ];
        let parsed: Vec<(usize, IpCidr)> = specs
            .iter()
            .map(|(idx, s)| (*idx, IpCidr::parse(s).unwrap_or_else(|e| panic!("{e}"))))
            .collect();

        let mut builder = MergedIpLpmBuilder::default();
        for &(idx, cidr) in &parsed {
            builder.add_cidr(idx, cidr);
        }
        let mut pool_builder = BitmapPoolBuilder::default();
        let lpm = builder
            .compile(&mut pool_builder)
            .unwrap_or_else(|e| panic!("lpm compile failed: {e}"));
        let pool = pool_builder.finish();

        let probes = [
            "10.1.2.99",
            "10.1.99.1",
            "10.99.1.1",
            "192.168.1.1",
            "8.8.8.8",
            "2001:db8:abcd::1",
            "2001:db8:9999::1",
            "2606:4700:4700::1111",
        ];

        for p_str in probes {
            let ip: IpAddr = p_str.parse().unwrap_or_else(|e| panic!("{e}"));
            let got = lpm.lookup(ip, &pool);
            for &(rule_idx, cidr) in &parsed {
                assert_eq!(
                    got.test(rule_idx),
                    cidr.contains(ip),
                    "mismatch for probe {ip} on rule {rule_idx} ({cidr:?})"
                );
            }
        }
    }

    #[test]
    fn domain_matcher_snapshot_roundtrip_and_chimera_backrefs() {
        let matcher = FusedDomainMatcher::compile([
            (0, DomainMatchKind::Suffix, "google.com"),
            (1, DomainMatchKind::Full, "api.github.com"),
            (4, DomainMatchKind::Keyword, "akamai"),
            (9, DomainMatchKind::Regex, r"^cdn-[0-9]+\.example\.org$"),
            (12, DomainMatchKind::Regex, r"^([a-z0-9]+)\.\1\.mirror\.net$"),
        ])
        .unwrap_or_else(|e| panic!("compile failed: {e}"));

        let snap = matcher.to_snapshot_bytes();
        let restored = FusedDomainMatcher::from_snapshot_bytes(&snap)
            .unwrap_or_else(|e| panic!("restore failed: {e}"));
        let mut sc = restored.alloc_scratch();

        assert!(restored.match_domain(b"www.Google.com.", &mut sc).test(0));
        assert!(restored.match_domain(b"api.github.com", &mut sc).test(1));
        assert!(restored.match_domain(b"edge-AKAMAI.net", &mut sc).test(4));
        assert!(restored.match_domain(b"cdn-77.example.org", &mut sc).test(9));
        assert!(restored.match_domain(b"hk01.hk01.mirror.net", &mut sc).test(12));
        assert!(!restored.match_domain(b"hk01.us02.mirror.net", &mut sc).test(12));
    }

    #[test]
    fn geodata_wire_decoder_parses_geosite_attrs_and_geoip_cidrs() {
        // Synthesize a valid `GeoSiteList` with `GOOGLE` containing `ads` attribute.
        let mut attr = Vec::new();
        pb_len_field(1, b"ads", &mut attr);
        let mut dom1 = Vec::new();
        pb_varint_field(1, 2, &mut dom1); // RootDomain -> Suffix
        pb_len_field(2, b"google.com", &mut dom1);
        let mut dom2 = Vec::new();
        pb_varint_field(1, 3, &mut dom2); // Full
        pb_len_field(2, b"pagead2.googlesyndication.com", &mut dom2);
        pb_len_field(3, &attr, &mut dom2);

        let mut geosite = Vec::new();
        pb_len_field(1, b"GOOGLE", &mut geosite);
        pb_len_field(2, &dom1, &mut geosite);
        pb_len_field(2, &dom2, &mut geosite);
        let mut site_list = Vec::new();
        pb_len_field(1, &geosite, &mut site_list);

        let decoded = decode_geosite_from_bytes(&site_list, "google", "test-geosite.dat")
            .unwrap_or_else(|e| panic!("geosite decode failed: {e}"));
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].kind, DomainMatchKind::Suffix);
        assert_eq!(decoded[1].attrs, vec!["ads".to_owned()]);

        // Synthesize a valid `GeoIPList` with `CN` containing `1.0.1.0/24`.
        let mut cidr = Vec::new();
        pb_len_field(1, &[1, 0, 1, 0], &mut cidr);
        pb_varint_field(2, 24, &mut cidr);
        let mut geoip = Vec::new();
        pb_len_field(1, b"CN", &mut geoip);
        pb_len_field(2, &cidr, &mut geoip);
        let mut ip_list = Vec::new();
        pb_len_field(1, &geoip, &mut ip_list);

        let cidrs = decode_geoip_from_bytes(&ip_list, "cn", "test-geoip.dat")
            .unwrap_or_else(|e| panic!("geoip decode failed: {e}"));
        assert_eq!(cidrs.len(), 1);
        assert!(cidrs[0].contains("1.0.1.88".parse().unwrap_or_else(|_| unreachable!())));
    }

    #[test]
    fn epoch_compiler_lowers_full_routing_table_end_to_end() {
        let cfg = DaeConfig::parse_str(
            r#"
            global { auto_sniff_punt: false }
            group {
                hk_fast { policy: min_moving_avg }
            }
            routing {
                pname(NetworkManager) -> direct
                dip(geoip:private) -> direct
                l4proto(udp) && dport(443) -> block
                domain(suffix: google.com, keyword: github) -> hk_fast
                fallback: direct
            }
            "#,
        )
        .unwrap_or_else(|e| panic!("config parse failed: {e}"));

        let mut geo = GeoDataLoader::new();
        let epoch = CompiledRoutingEpoch::compile(&cfg, &mut geo)
            .unwrap_or_else(|e| panic!("epoch compile failed: {e}"));
        let mut scratch = epoch.domain_matcher.alloc_scratch();

        // 1. Private IP -> direct
        let d_priv = epoch.evaluate_userspace(
            &FlowQuery {
                sip: "192.168.1.10".parse().unwrap_or_else(|_| unreachable!()),
                dip: "192.168.1.1".parse().unwrap_or_else(|_| unreachable!()),
                sport: 50000,
                dport: 80,
                is_udp: false,
                dscp: 0,
                mac: None,
                pname: "curl",
                domain: None,
            },
            &mut scratch,
        );
        assert_eq!(d_priv.outbound_id, OUTBOUND_DIRECT);

        // 2. UDP 443 -> block
        let d_quic = epoch.evaluate_userspace(
            &FlowQuery {
                sip: "192.168.1.10".parse().unwrap_or_else(|_| unreachable!()),
                dip: "8.8.8.8".parse().unwrap_or_else(|_| unreachable!()),
                sport: 50000,
                dport: 443,
                is_udp: true,
                dscp: 0,
                mac: None,
                pname: "chrome",
                domain: Some(b"www.google.com"),
            },
            &mut scratch,
        );
        assert_eq!(d_quic.outbound_id, OUTBOUND_BLOCK);

        // 3. TCP 443 google.com -> hk_fast (outbound_id == 2)
        let d_proxy = epoch.evaluate_userspace(
            &FlowQuery {
                sip: "192.168.1.10".parse().unwrap_or_else(|_| unreachable!()),
                dip: "142.250.1.1".parse().unwrap_or_else(|_| unreachable!()),
                sport: 50001,
                dport: 443,
                is_udp: false,
                dscp: 0,
                mac: None,
                pname: "chrome",
                domain: Some(b"mail.google.com"),
            },
            &mut scratch,
        );
        assert_eq!(d_proxy.outbound_name, "hk_fast");
        assert_eq!(d_proxy.outbound_id, 2);
    }
}
