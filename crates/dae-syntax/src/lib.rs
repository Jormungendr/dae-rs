// SPDX-License-Identifier: Apache-2.0
//! `.dae` configuration syntax frontend, multi-file `include` merger, typed config decoder, and rule optimizer.

#![forbid(unsafe_code)]

pub mod ast;
pub mod config;
pub mod merger;
pub mod parser;

pub use ast::{
    DomainMatchKind, Function, Item, Param, RoutingRule, Section, SectionOrigin,
    domain_param_to_atom, parse_domain_atom,
};
pub use config::{
    ApiConfig, DaeConfig, DialMode, DnsConfig, GlobalConfig, GroupConfig, GroupFilterRule,
    GroupPolicy, NamedEntry, RoutingConfig, infer_sniff_punt, normalize_and_optimize_rules,
    parse_bandwidth_bps, parse_duration_signed_ms, parse_duration_unsigned,
};
pub use merger::{MergeOptions, MergedConfigAst, merge_config_file};
pub use parser::{SyntaxError, parse_str, parse_str_named};

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn parses_upstream_example_dae_and_separated_layout() {
        let example_path = Path::new("/home/ric/dev/daeuniverse/dae/example.dae");
        if example_path.exists() {
            let cfg = DaeConfig::load_file(example_path, &MergeOptions::default())
                .unwrap_or_else(|e| panic!("failed to load upstream example.dae: {e}"));
            assert_eq!(cfg.global.tproxy_port, 12345);
            assert_eq!(cfg.global.bandwidth_max_tx_bps, 25_000_000);
            assert_eq!(cfg.global.bandwidth_max_rx_bps, 125_000_000);
            assert_eq!(cfg.groups.len(), 3);
            assert_eq!(cfg.groups[1].filters[1].add_latency_ms, -500);
            assert_eq!(cfg.dns.upstreams.len(), 2);
            assert!(!cfg.routing.rules.is_empty());
        }

        let sep_path = Path::new("/home/ric/dev/daeuniverse/dae/example-separated/config.dae");
        if sep_path.exists() {
            let cfg = DaeConfig::load_file(sep_path, &MergeOptions::default())
                .unwrap_or_else(|e| panic!("failed to load upstream example-separated: {e}"));
            assert!(cfg.api.enabled);
            assert!(cfg.api.config_write);
            assert_eq!(cfg.groups.len(), 3);
            assert_eq!(cfg.dns.request_rules.len(), 2);
            assert_eq!(cfg.dns.response_rules.len(), 2);
        }
    }

    #[test]
    fn strict_protocol_validator_accepts_anytls_hysteria2_and_rejects_legacy() {
        let modern = r#"
            global { tproxy_port: 12345 }
            node {
                a: 'anytls://secret@edge1.example.com:443?sni=edge1.example.com'
                h: 'hysteria2://auth@edge2.example.com:443?upmbps=100&downmbps=500&cc_override=bbr3'
                r: 'rage://token@edge3.example.com:443?mimic=webrtc&ports=20000-50000'
                chain: 'anytls://p@1.1.1.1:443 -> hy2://p@2.2.2.2:443'
                rchain: 'rage://p@3.3.3.3:443 -> anytls://p@4.4.4.4:443'
            }
            group {
                g { policy: min_moving_avg }
            }
            routing { fallback: g }
        "#;
        let cfg = DaeConfig::parse_str(modern).unwrap_or_else(|e| panic!("parse failed: {e}"));
        assert!(cfg.validate_supported_node_protocols().is_ok());

        let legacy = r#"
            global {}
            node { old: 'ssr://legacy' }
            routing { fallback: direct }
        "#;
        let legacy_cfg =
            DaeConfig::parse_str(legacy).unwrap_or_else(|e| panic!("parse failed: {e}"));
        assert!(legacy_cfg.validate_supported_node_protocols().is_err());
    }

    #[test]
    fn sniff_punt_injects_device_whitelist_punt_rule() {
        let src = r#"
            global {
                dial_mode: domain
                sniffing_timeout: 30ms
                auto_sniff_punt: true
            }
            group { proxy { policy: random } }
            routing {
                mac('AA:BB:CC:DD:EE:FF') && domain(google.com) -> proxy
                mac('aa:bb:cc:dd:ee:ff') -> direct
                fallback: proxy
            }
        "#;
        let cfg = DaeConfig::parse_str(src).unwrap_or_else(|e| panic!("parse failed: {e}"));
        assert_eq!(cfg.routing.rules.len(), 3);
        assert_eq!(cfg.routing.rules[1].outbound.name, "__control_plane__");
    }
}
