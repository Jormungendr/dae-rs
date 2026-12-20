// SPDX-License-Identifier: Apache-2.0
//! Node & Subscription loader (`file://`, `https://`, `https-file://` with `persist.d` disk cache,
//! and pure-Rust standard / URL-safe Base64 subscription payload decoding).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use dae_syntax::NamedEntry;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::OutboundError;
use crate::chain::build_dialer_from_spec;
use crate::types::{OutboundDialer, build_custom_rustls_client_config};

/// Materialized node record carrying its optional subscription tag and display name for group filtering.
#[derive(Clone)]
pub struct CatalogNode {
    pub name: String,
    pub subtag: Option<String>,
    pub raw_uri: String,
    pub dialer: Arc<dyn OutboundDialer>,
}

/// Resolves inline `node { ... }` and remote/local `subscription { ... }` declarations into [`CatalogNode`]s.
pub async fn load_all_nodes(
    inline_nodes: &[NamedEntry],
    subscriptions: &[NamedEntry],
    persist_dir: Option<&Path>,
    global_bandwidth_tx_bps: u64,
    global_bandwidth_rx_bps: u64,
    extra_roots: &[CertificateDer<'static>],
) -> Result<Vec<CatalogNode>, OutboundError> {
    let mut catalog = Vec::new();

    // 1. Inline `node { ... }` entries.
    for entry in inline_nodes {
        let fallback_tag = entry.tag.as_deref().unwrap_or("");
        let dialer = build_dialer_from_spec(
            fallback_tag,
            &entry.value,
            global_bandwidth_tx_bps,
            global_bandwidth_rx_bps,
            extra_roots,
        )?;
        let name = dialer.tag().to_owned();
        catalog.push(CatalogNode {
            name,
            subtag: None,
            raw_uri: entry.value.clone(),
            dialer,
        });
    }

    // 2. `subscription { ... }` sources.
    for (idx, sub) in subscriptions.iter().enumerate() {
        let subtag = sub
            .tag
            .clone()
            .unwrap_or_else(|| format!("sub_{idx}"));
        let raw_body = fetch_subscription_payload(&subtag, &sub.value, persist_dir, extra_roots).await?;
        let uris = decode_subscription_text(&raw_body);
        for uri in uris {
            // Subscriptions in the wild often mix legacy protocols (vmess/ss/trojan) alongside modern
            // `anytls://` and `hysteria2://`/`hy2://`; skip unsupported schemes cleanly during subscription import.
            let Some((scheme, _)) = uri.split_once("://") else {
                continue;
            };
            if !matches!(
                scheme.trim().to_ascii_lowercase().as_str(),
                "anytls" | "hysteria2" | "hy2" | "rage"
            ) {
                continue;
            }
            if let Ok(dialer) = build_dialer_from_spec(
                "",
                &uri,
                global_bandwidth_tx_bps,
                global_bandwidth_rx_bps,
                extra_roots,
            ) {
                catalog.push(CatalogNode {
                    name: dialer.tag().to_owned(),
                    subtag: Some(subtag.clone()),
                    raw_uri: uri,
                    dialer,
                });
            }
        }
    }

    Ok(catalog)
}

/// Decodes a subscription payload (either plain newline-separated URIs or Base64 / URL-safe Base64) into URI lines.
pub fn decode_subscription_text(body: &str) -> Vec<String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let decoded_cow = if trimmed.contains("://") {
        trimmed.to_owned()
    } else if let Some(bytes) = decode_base64_flexible(trimmed)
        && let Ok(s) = String::from_utf8(bytes)
    {
        s
    } else {
        trimmed.to_owned()
    };

    decoded_cow
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && l.contains("://"))
        .map(str::to_owned)
        .collect()
}

/// Pure-Rust RFC 4648 standard & URL-safe Base64 decoder (ignores ASCII whitespace and optional `=` padding).
pub fn decode_base64_flexible(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut acc = 0u32;
    let mut bits = 0u8;

    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let val: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

async fn fetch_subscription_payload(
    subtag: &str,
    url: &str,
    persist_dir: Option<&Path>,
    extra_roots: &[CertificateDer<'static>],
) -> Result<String, OutboundError> {
    let trimmed = url.trim();
    if let Some(file_path) = trimmed.strip_prefix("file://") {
        return tokio::fs::read_to_string(file_path)
            .await
            .map_err(|e| OutboundError::Io(format!("read subscription file `{file_path}`: {e}")));
    }

    let (use_persist_fallback, https_url) = if let Some(rest) = trimmed.strip_prefix("https-file://") {
        (true, format!("https://{rest}"))
    } else if trimmed.starts_with("https://") {
        (false, trimmed.to_owned())
    } else {
        return Err(OutboundError::Uri(format!(
            "unsupported subscription URL scheme `{trimmed}` (expected `https://`, `https-file://`, or `file://`)"
        )));
    };

    let persist_file: Option<PathBuf> = persist_dir.map(|d| d.join(format!("{subtag}.sub")));
    match fetch_https_text(&https_url, extra_roots).await {
        Ok(text) => {
            if let Some(ref pf) = persist_file {
                if let Some(parent) = pf.parent() {
                    let _ = tokio::fs::create_dir_all(parent).await;
                }
                let _ = tokio::fs::write(pf, text.as_bytes()).await;
            }
            Ok(text)
        }
        Err(net_err) => {
            if use_persist_fallback
                && let Some(ref pf) = persist_file
                && let Ok(cached) = tokio::fs::read_to_string(pf).await
            {
                return Ok(cached);
            }
            Err(net_err)
        }
    }
}

async fn fetch_https_text(
    https_url: &str,
    extra_roots: &[CertificateDer<'static>],
) -> Result<String, OutboundError> {
    let rest = https_url
        .strip_prefix("https://")
        .ok_or_else(|| OutboundError::Uri(format!("expected https:// in `{https_url}`")))?;
    let (authority, raw_path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_owned()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (
            h.to_owned(),
            p.parse::<u16>()
                .map_err(|_| OutboundError::Uri(format!("bad port in `{https_url}`")))?,
        ),
        _ => (authority.to_owned(), 443),
    };

    let tls_cfg = build_custom_rustls_client_config(&[b"http/1.1"], false, extra_roots);
    let connector = TlsConnector::from(tls_cfg);
    let sni = ServerName::try_from(host.clone())
        .map_err(|_| OutboundError::InvalidServerName(host.clone()))?;

    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    .map_err(|_| OutboundError::Io(format!("subscription connect({host}:{port}) timeout")))?
    .map_err(|e| OutboundError::Io(format!("subscription connect({host}:{port}): {e}")))?;

    let mut tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| OutboundError::Io(format!("subscription TLS handshake({host}): {e}")))?;

    let req = format!(
        "GET {raw_path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: dae-rs/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| OutboundError::Io(format!("subscription write GET: {e}")))?;

    let mut resp = Vec::with_capacity(8192);
    tls.read_to_end(&mut resp)
        .await
        .map_err(|e| OutboundError::Io(format!("subscription read body: {e}")))?;
    let Some(hdr_end) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(OutboundError::Protocol(
            "subscription HTTP response missing header terminator".to_owned(),
        ));
    };
    Ok(String::from_utf8_lossy(&resp[hdr_end + 4..]).into_owned())
}
