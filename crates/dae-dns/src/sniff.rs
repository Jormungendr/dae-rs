// SPDX-License-Identifier: AGPL-3.0-only
//! Allocation-free TLS 1.2/1.3 SNI, HTTP/1.x `Host:`, and QUIC v1/v2/Draft-29 Initial sniffer
//! backed by [`BumpArena`] and `aws-lc-rs`, plus excluded-port bypass, negative failure backoff,
//! and `dial_mode` (`ip` / `domain` / `domain+` / `domain++`) target resolution.

use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aws_lc_rs::aead::quic::{AES_128 as QUIC_HP_AES_128, HeaderProtectionKey};
use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};
use dae_syntax::DialMode;
use rustc_hash::FxHashMap;

use crate::arena::{ArenaSpan, BumpArena};

const TLS_CONTENT_HANDSHAKE: u8 = 22;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 1;
const TLS_EXT_SERVER_NAME: u16 = 0;
const TLS_SNI_HOST_NAME: u8 = 0;
const MAX_SNIFF_CLIENT_HELLO_BYTES: usize = 16 * 1024;
const MAX_QUIC_CRYPTO_REASSEMBLY_BYTES: usize = 16 * 1024;

/// Server-speaks-first & binary database ports bypassed immediately without paying `sniffing_timeout`.
pub const SNIFF_EXCLUDED_PORTS: &[u16] = &[
    20, 21, 22, 25, 53, 119, 123, 161, 3306, 5432, 6379, 9200, 11211, 27017,
];

/// Returns `true` if `dport` is excluded from protocol sniffing by default.
#[inline]
pub fn is_sniff_excluded_port(dport: u16) -> bool {
    SNIFF_EXCLUDED_PORTS.contains(&dport)
}

/// Outcome of inspecting an initial stream prefix or datagram(s).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SniffOutcome {
    /// Successfully extracted normalized lowercase DNS hostname (guaranteed non-IP-literal).
    Domain(String),
    /// Valid prefix seen so far, but additional segments/datagrams are required to reach SNI/Host.
    NeedMore,
    /// Payload is definitively not TLS ClientHello, HTTP/1.x request, or QUIC Initial.
    NotApplicable,
}

/// Final outbound dial target produced after applying `dial_mode` (`ip`, `domain`, `domain+`, `domain++`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedDialHost {
    Ip(IpAddr),
    Domain(String),
}

/// Applies `dae`'s `dial_mode` semantics given the transparent destination `orig_dst`, optional
/// `sniffed_domain`, and whether `orig_dst.ip()` is known to be a valid real destination IP
/// (`ip_matches_domain_cache`).
pub fn resolve_dial_host(
    mode: DialMode,
    orig_dst: SocketAddr,
    sniffed_domain: Option<&str>,
    ip_is_verified_for_domain: bool,
) -> ResolvedDialHost {
    match mode {
        DialMode::Ip => ResolvedDialHost::Ip(orig_dst.ip()),
        DialMode::Domain => match sniffed_domain {
            Some(dom) if !dom.is_empty() => {
                if ip_is_verified_for_domain {
                    ResolvedDialHost::Ip(orig_dst.ip())
                } else {
                    ResolvedDialHost::Domain(dom.to_owned())
                }
            }
            _ => ResolvedDialHost::Ip(orig_dst.ip()),
        },
        DialMode::DomainPlus | DialMode::DomainPlusPlus => match sniffed_domain {
            Some(dom) if !dom.is_empty() => ResolvedDialHost::Domain(dom.to_owned()),
            _ => ResolvedDialHost::Ip(orig_dst.ip()),
        },
    }
}

/// Inspects a TCP initial byte stream for either TLS 1.2/1.3 `ClientHello` SNI (including
/// multi-record fragmented handshakes reassembled in `arena`) or HTTP/1.x `Host:`.
pub fn sniff_tcp_stream(buf: &[u8], arena: &mut BumpArena) -> SniffOutcome {
    if buf.is_empty() {
        return SniffOutcome::NeedMore;
    }
    if buf[0] == TLS_CONTENT_HANDSHAKE {
        sniff_tls_records(buf, arena)
    } else if buf[0].is_ascii_uppercase() {
        sniff_http_host(buf)
    } else {
        SniffOutcome::NotApplicable
    }
}

/// Parses one or more TLS Handshake records (`ContentType == 22`) and extracts the SNI hostname.
pub fn sniff_tls_records(buf: &[u8], arena: &mut BumpArena) -> SniffOutcome {
    if buf.len() < 5 {
        if buf[0] == TLS_CONTENT_HANDSHAKE && (buf.len() < 2 || buf[1] == 0x03) {
            return SniffOutcome::NeedMore;
        }
        return SniffOutcome::NotApplicable;
    }
    if buf[0] != TLS_CONTENT_HANDSHAKE || buf[1] != 0x03 {
        return SniffOutcome::NotApplicable;
    }

    let first_rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if first_rec_len == 0 || first_rec_len > MAX_SNIFF_CLIENT_HELLO_BYTES {
        return SniffOutcome::NotApplicable;
    }

    // Fast path: single contiguous TLS record contains the full ClientHello handshake message.
    if buf.len() >= 5 + first_rec_len {
        let first_payload = &buf[5..5 + first_rec_len];
        if first_payload.len() >= 4 && first_payload[0] == TLS_HANDSHAKE_CLIENT_HELLO {
            let hs_len = ((usize::from(first_payload[1])) << 16)
                | ((usize::from(first_payload[2])) << 8)
                | usize::from(first_payload[3]);
            if 4 + hs_len <= first_payload.len() {
                return extract_sni_from_client_hello(&first_payload[..4 + hs_len]);
            }
        }
    }

    // Multi-record TLS fragmentation path (e.g. DPI-evading `tls_fragment` split across 2+ TLS records):
    // reassemble handshake payload bytes inside `arena` with zero heap allocations.
    arena.reset();
    let span = arena.alloc_zeroed(buf.len());
    let mut assembled_len = 0usize;
    let mut pos = 0usize;
    let mut expected_hs_total: Option<usize> = None;

    while pos < buf.len() {
        if buf.len() - pos < 5 {
            return SniffOutcome::NeedMore;
        }
        if buf[pos] != TLS_CONTENT_HANDSHAKE || buf[pos + 1] != 0x03 {
            return SniffOutcome::NotApplicable;
        }
        let rec_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if rec_len == 0 || assembled_len + rec_len > MAX_SNIFF_CLIENT_HELLO_BYTES {
            return SniffOutcome::NotApplicable;
        }
        let avail = (buf.len() - (pos + 5)).min(rec_len);
        arena.slice_mut(span)[assembled_len..assembled_len + avail]
            .copy_from_slice(&buf[pos + 5..pos + 5 + avail]);
        assembled_len += avail;

        if expected_hs_total.is_none() && assembled_len >= 4 {
            let hdr = &arena.slice(span)[..4];
            if hdr[0] != TLS_HANDSHAKE_CLIENT_HELLO {
                return SniffOutcome::NotApplicable;
            }
            let hs_body_len =
                ((usize::from(hdr[1])) << 16) | ((usize::from(hdr[2])) << 8) | usize::from(hdr[3]);
            if hs_body_len > MAX_SNIFF_CLIENT_HELLO_BYTES {
                return SniffOutcome::NotApplicable;
            }
            expected_hs_total = Some(4 + hs_body_len);
        }

        if let Some(need) = expected_hs_total
            && assembled_len >= need
        {
            return extract_sni_from_client_hello(&arena.slice(span)[..need]);
        }

        if avail < rec_len {
            return SniffOutcome::NeedMore;
        }
        pos += 5 + rec_len;
    }

    SniffOutcome::NeedMore
}

/// Extracts `server_name` from a complete TLS Handshake `ClientHello` (`handshake_type == 1` at byte `0`).
pub fn extract_sni_from_client_hello(hs: &[u8]) -> SniffOutcome {
    if hs.len() < 4 {
        return SniffOutcome::NeedMore;
    }
    if hs[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return SniffOutcome::NotApplicable;
    }
    let declared_len =
        ((usize::from(hs[1])) << 16) | ((usize::from(hs[2])) << 8) | usize::from(hs[3]);
    if hs.len() < 4 + declared_len {
        return SniffOutcome::NeedMore;
    }
    if hs.len() < 39 {
        return SniffOutcome::NotApplicable;
    }
    // Legacy client_version: 0x0301..=0x0303
    if hs[4] != 0x03 || !(0x01..=0x03).contains(&hs[5]) {
        return SniffOutcome::NotApplicable;
    }

    // Offset 6..38 = 32-byte Random; byte 38 = session_id_len.
    let mut pos = 38usize;
    let sid_len = usize::from(*hs.get(pos).unwrap_or(&255));
    pos += 1 + sid_len;
    if pos + 2 > 4 + declared_len {
        return SniffOutcome::NotApplicable;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > 4 + declared_len {
        return SniffOutcome::NotApplicable;
    }
    let comp_len = usize::from(hs[pos]);
    pos += 1 + comp_len;
    if pos + 2 > 4 + declared_len {
        return SniffOutcome::NotApplicable;
    }
    let ext_total_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos + ext_total_len;
    if ext_end > 4 + declared_len {
        return SniffOutcome::NotApplicable;
    }

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            return SniffOutcome::NotApplicable;
        }
        if ext_type == TLS_EXT_SERVER_NAME {
            let sni_block = &hs[pos..pos + ext_len];
            if sni_block.len() < 2 {
                return SniffOutcome::NotApplicable;
            }
            let list_len = u16::from_be_bytes([sni_block[0], sni_block[1]]) as usize;
            if 2 + list_len > sni_block.len() {
                return SniffOutcome::NotApplicable;
            }
            let mut lpos = 2usize;
            while lpos + 3 <= 2 + list_len {
                let name_type = sni_block[lpos];
                let name_len = u16::from_be_bytes([sni_block[lpos + 1], sni_block[lpos + 2]]) as usize;
                lpos += 3;
                if lpos + name_len > 2 + list_len {
                    return SniffOutcome::NotApplicable;
                }
                if name_type == TLS_SNI_HOST_NAME
                    && let Some(dom) = sanitize_sniffed_hostname(&sni_block[lpos..lpos + name_len])
                {
                    return SniffOutcome::Domain(dom);
                }
                lpos += name_len;
            }
            return SniffOutcome::NotApplicable;
        }
        pos += ext_len;
    }

    SniffOutcome::NotApplicable
}

/// Allocation-free HTTP/1.x `Host:` header & `CONNECT` authority sniffer.
pub fn sniff_http_host(buf: &[u8]) -> SniffOutcome {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];

    let mut matched_method: Option<&[u8]> = None;
    let mut could_be_prefix = false;
    for &m in METHODS {
        if buf.starts_with(m) {
            matched_method = Some(m);
            break;
        }
        if m.starts_with(buf) {
            could_be_prefix = true;
        }
    }
    let Some(method) = matched_method else {
        return if could_be_prefix {
            SniffOutcome::NeedMore
        } else {
            SniffOutcome::NotApplicable
        };
    };

    // Scan line by line up to `\r\n\r\n` (cap 8 KiB).
    let cap = buf.len().min(8192);
    let view = &buf[..cap];

    let Some(first_eol) = find_crlf(view) else {
        return if cap >= 8192 {
            SniffOutcome::NotApplicable
        } else {
            SniffOutcome::NeedMore
        };
    };

    // Keep fallback authority from `CONNECT host:port HTTP/1.1` if no `Host:` header follows.
    let mut connect_fallback: Option<&[u8]> = None;
    if method == b"CONNECT " {
        let rest = &view[method.len()..first_eol];
        if let Some(sp) = rest.iter().position(|&b| b == b' ') {
            connect_fallback = Some(&rest[..sp]);
        }
    }

    let mut line_start = first_eol + 2;
    while line_start < view.len() {
        let rem = &view[line_start..];
        let Some(rel_eol) = find_crlf(rem) else {
            return if cap >= 8192 {
                SniffOutcome::NotApplicable
            } else {
                SniffOutcome::NeedMore
            };
        };
        if rel_eol == 0 {
            // End of HTTP header block (`\r\n\r\n`).
            if let Some(auth) = connect_fallback
                && let Some(dom) = parse_host_header_value(auth)
            {
                return SniffOutcome::Domain(dom);
            }
            return SniffOutcome::NotApplicable;
        }
        let line = &rem[..rel_eol];
        if line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let val = trim_ascii_ws(&line[5..]);
            return match parse_host_header_value(val) {
                Some(dom) => SniffOutcome::Domain(dom),
                None => SniffOutcome::NotApplicable,
            };
        }
        line_start += rel_eol + 2;
    }

    SniffOutcome::NeedMore
}

/// Allocation-free SWAR 8-byte-at-a-time `\r\n` scanner (pure safe Rust, zero branches per chunk).
#[inline]
fn find_crlf(slice: &[u8]) -> Option<usize> {
    if slice.len() < 2 {
        return None;
    }
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const CR_MASK: u64 = 0x0D0D_0D0D_0D0D_0D0D;

    let mut i = 0usize;
    while i + 8 < slice.len() {
        let word = u64::from_le_bytes([
            slice[i],
            slice[i + 1],
            slice[i + 2],
            slice[i + 3],
            slice[i + 4],
            slice[i + 5],
            slice[i + 6],
            slice[i + 7],
        ]);
        let eq_cr = word ^ CR_MASK;
        let mut hits = eq_cr.wrapping_sub(LO) & !eq_cr & HI;
        while hits != 0 {
            let lane = (hits.trailing_zeros() >> 3) as usize;
            if slice[i + lane + 1] == b'\n' {
                return Some(i + lane);
            }
            hits &= hits - 1;
        }
        i += 8;
    }
    slice[i..].windows(2).position(|w| w == b"\r\n").map(|p| i + p)
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if b == b' ' || b == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if b == b' ' || b == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn parse_host_header_value(val: &[u8]) -> Option<String> {
    if val.is_empty() || val.starts_with(b"[") {
        // Bracketed IPv6 literal `[2001:db8::1]:8080` is an IP literal, not a domain name.
        return None;
    }
    let host_part = match val.iter().rposition(|&b| b == b':') {
        Some(colon) => &val[..colon],
        None => val,
    };
    sanitize_sniffed_hostname(host_part)
}

fn sanitize_sniffed_hostname(raw: &[u8]) -> Option<String> {
    let mut trimmed = trim_ascii_ws(raw);
    while trimmed.ends_with(b".") {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len());
    for &b in trimmed {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_' {
            out.push(b.to_ascii_lowercase() as char);
        } else {
            return None;
        }
    }
    // Reject numeric IPv4 / IPv6 literals (`isIPLikeDomain`).
    if out.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(out)
}

// --- QUIC v1 / v2 / Draft-29 Initial Packet Decryption & Multi-Datagram CRYPTO Reassembler ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicWireVersion {
    Draft,
    V1,
    V2,
}

impl QuicWireVersion {
    pub fn parse(raw: u32) -> Option<Self> {
        match raw {
            0x6b33_43cf => Some(Self::V2),
            0x0000_0001 | 0x5130_3530 => Some(Self::V1),
            v if (v & 0x0f0f_0f0f) == 0x0a0a_0a0a => Some(Self::V1),
            v if (v & 0xff00_0000) == 0xff00_0000 => Some(Self::Draft),
            _ => None,
        }
    }

    pub const fn initial_salt(self) -> &'static [u8; 20] {
        match self {
            Self::Draft => &[
                0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61,
                0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99,
            ],
            Self::V1 => &[
                0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
                0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
            ],
            Self::V2 => &[
                0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
                0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
            ],
        }
    }

    const fn client_in_label(self) -> &'static [u8] {
        match self {
            Self::V2 => b"tls13 quicv2 client in",
            Self::Draft | Self::V1 => b"tls13 client in",
        }
    }

    const fn key_label(self) -> &'static [u8] {
        match self {
            Self::V2 => b"tls13 quicv2 key",
            Self::Draft | Self::V1 => b"tls13 quic key",
        }
    }

    const fn iv_label(self) -> &'static [u8] {
        match self {
            Self::V2 => b"tls13 quicv2 iv",
            Self::Draft | Self::V1 => b"tls13 quic iv",
        }
    }

    const fn hp_label(self) -> &'static [u8] {
        match self {
            Self::V2 => b"tls13 quicv2 hp",
            Self::Draft | Self::V1 => b"tls13 quic hp",
        }
    }

    /// Note: RFC 9369 (QUIC v2) names the Long Header Initial packet type `0b01` instead of v1's `0b00`!
    const fn initial_long_packet_type(self) -> u8 {
        match self {
            Self::V2 => 0b01,
            Self::Draft | Self::V1 => 0b00,
        }
    }
}

#[derive(Clone, Copy)]
struct FixedHkdfLen(usize);

impl KeyType for FixedHkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_tls13_label<const N: usize>(prk: &Prk, full_label: &[u8]) -> Option<[u8; N]> {
    let len_be = (N as u16).to_be_bytes();
    let label_len = u8::try_from(full_label.len()).ok()?;
    let label_len_slice = [label_len];
    let ctx_len_slice = [0u8];
    let info: [&[u8]; 4] = [&len_be, &label_len_slice, full_label, &ctx_len_slice];
    let okm = prk.expand(&info, FixedHkdfLen(N)).ok()?;
    let mut out = [0u8; N];
    okm.fill(&mut out).ok()?;
    Some(out)
}

/// Derived RFC 9001 / RFC 9369 client Initial keys for a given DCID and QUIC version.
pub struct QuicInitialKeys {
    pub client_initial_secret: [u8; 32],
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
    aead: LessSafeKey,
    hp_key: HeaderProtectionKey,
}

impl QuicInitialKeys {
    pub fn derive(dcid: &[u8], version: QuicWireVersion) -> Option<Self> {
        let initial_prk = Salt::new(HKDF_SHA256, version.initial_salt()).extract(dcid);
        let client_initial_secret =
            hkdf_expand_tls13_label::<32>(&initial_prk, version.client_in_label())?;
        let client_prk = Prk::new_less_safe(HKDF_SHA256, &client_initial_secret);

        let key = hkdf_expand_tls13_label::<16>(&client_prk, version.key_label())?;
        let iv = hkdf_expand_tls13_label::<12>(&client_prk, version.iv_label())?;
        let hp = hkdf_expand_tls13_label::<16>(&client_prk, version.hp_label())?;

        let unbound = UnboundKey::new(&AES_128_GCM, &key).ok()?;
        let aead = LessSafeKey::new(unbound);
        let hp_key = HeaderProtectionKey::new(&QUIC_HP_AES_128, &hp).ok()?;

        Some(Self {
            client_initial_secret,
            key,
            iv,
            hp,
            aead,
            hp_key,
        })
    }
}

/// Fast header check reporting whether `buf` looks like a QUIC Long Header Initial datagram.
#[inline]
pub fn is_likely_quic_initial(buf: &[u8]) -> bool {
    if buf.len() < 7 || (buf[0] & 0x80) == 0 {
        return false;
    }
    let raw_ver = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let Some(ver) = QuicWireVersion::parse(raw_ver) else {
        return false;
    };
    let pkt_type = (buf[0] >> 4) & 0b11;
    pkt_type == ver.initial_long_packet_type()
}

/// Stateful per-flow QUIC Initial `CRYPTO` frame reassembler backed by [`BumpArena`].
///
/// Never mutates caller datagram slices (copying encrypted Initial blocks into `arena` before
/// unmasking header protection and running AES-128-GCM `open_in_place`).
pub struct QuicInitialSniffer {
    arena: BumpArena,
    crypto_buf_span: ArenaSpan,
    present_bitmap: [u64; MAX_QUIC_CRYPTO_REASSEMBLY_BYTES / 64],
    highest_contiguous: usize,
}

impl Default for QuicInitialSniffer {
    fn default() -> Self {
        Self::new()
    }
}

impl QuicInitialSniffer {
    pub fn new() -> Self {
        let mut arena = BumpArena::with_capacity(32 * 1024);
        let crypto_buf_span = arena.alloc_zeroed(MAX_QUIC_CRYPTO_REASSEMBLY_BYTES);
        Self {
            arena,
            crypto_buf_span,
            present_bitmap: [0; MAX_QUIC_CRYPTO_REASSEMBLY_BYTES / 64],
            highest_contiguous: 0,
        }
    }

    pub fn reset(&mut self) {
        self.arena.reset();
        self.crypto_buf_span = self.arena.alloc_zeroed(MAX_QUIC_CRYPTO_REASSEMBLY_BYTES);
        self.present_bitmap = [0; MAX_QUIC_CRYPTO_REASSEMBLY_BYTES / 64];
        self.highest_contiguous = 0;
    }

    /// Feeds one UDP datagram (which may contain coalesced QUIC packets) without modifying `datagram`.
    pub fn feed_datagram(&mut self, datagram: &[u8]) -> SniffOutcome {
        if !is_likely_quic_initial(datagram) {
            return SniffOutcome::NotApplicable;
        }

        let mut cursor = 0usize;
        let mut decrypted_any = false;

        while cursor + 7 <= datagram.len() {
            let pkt = &datagram[cursor..];
            if (pkt[0] & 0x80) == 0 {
                break;
            }
            let raw_ver = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
            let Some(ver) = QuicWireVersion::parse(raw_ver) else {
                break;
            };
            let pkt_type = (pkt[0] >> 4) & 0b11;
            if pkt_type != ver.initial_long_packet_type() {
                break;
            }

            let dcid_len = usize::from(pkt[5]);
            let mut pos = 6 + dcid_len;
            if pos >= pkt.len() {
                return SniffOutcome::NotApplicable;
            }
            let dcid = &pkt[6..pos];
            let scid_len = usize::from(pkt[pos]);
            pos += 1 + scid_len;
            if pos >= pkt.len() {
                return SniffOutcome::NotApplicable;
            }

            // Token Length + Token
            let Some((token_len, vlen1)) = read_quic_varint(&pkt[pos..]) else {
                return SniffOutcome::NotApplicable;
            };
            pos += vlen1 + (token_len as usize);
            if pos >= pkt.len() {
                return SniffOutcome::NotApplicable;
            }

            // Remainder Length (Packet Number + AEAD Ciphertext)
            let Some((rem_len, vlen2)) = read_quic_varint(&pkt[pos..]) else {
                return SniffOutcome::NotApplicable;
            };
            let pn_offset = pos + vlen2;
            let block_end = pn_offset.saturating_add(rem_len as usize);
            if block_end > pkt.len() || pn_offset + 4 + 16 > block_end {
                return SniffOutcome::NotApplicable;
            }

            // Copy only this Initial packet into `arena` so `datagram` stays untouched for forwarding!
            let work_span = self.arena.alloc_copy(&pkt[..block_end]);
            let Some(keys) = QuicInitialKeys::derive(dcid, ver) else {
                return SniffOutcome::NotApplicable;
            };

            let dec_res = self.decrypt_and_ingest_frames(work_span, pn_offset, &keys);
            match dec_res {
                Ok(()) => decrypted_any = true,
                Err(()) => {
                    if !decrypted_any {
                        return SniffOutcome::NotApplicable;
                    }
                    break;
                }
            }
            cursor += block_end;
        }

        if !decrypted_any {
            return SniffOutcome::NotApplicable;
        }

        let contig = self.highest_contiguous;
        if contig < 4 {
            return SniffOutcome::NeedMore;
        }
        let crypto_stream = &self.arena.slice(self.crypto_buf_span)[..contig];
        extract_sni_from_client_hello(crypto_stream)
    }

    fn decrypt_and_ingest_frames(
        &mut self,
        work_span: ArenaSpan,
        pn_offset: usize,
        keys: &QuicInitialKeys,
    ) -> Result<(), ()> {
        let mut pn_val = 0u64;
        let pn_len: usize;
        let plaintext_range: (usize, usize);

        {
            let work = self.arena.slice_mut(work_span);
            let sample = &work[pn_offset + 4..pn_offset + 4 + 16];
            let mask = keys.hp_key.new_mask(sample).map_err(|_| ())?;

            work[0] ^= mask[0] & 0x0f;
            pn_len = usize::from((work[0] & 0x03) + 1);
            for i in 0..pn_len {
                work[pn_offset + i] ^= mask[1 + i];
                pn_val = (pn_val << 8) | u64::from(work[pn_offset + i]);
            }

            let mut nonce_bytes = keys.iv;
            let tail = u64::from_be_bytes([
                nonce_bytes[4],
                nonce_bytes[5],
                nonce_bytes[6],
                nonce_bytes[7],
                nonce_bytes[8],
                nonce_bytes[9],
                nonce_bytes[10],
                nonce_bytes[11],
            ]) ^ pn_val;
            nonce_bytes[4..12].copy_from_slice(&tail.to_be_bytes());

            let (aad_bytes, payload_and_tag) = work.split_at_mut(pn_offset + pn_len);
            let plain = keys
                .aead
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(&*aad_bytes),
                    payload_and_tag,
                )
                .map_err(|_| ())?;
            let plain_len = plain.len();
            plaintext_range = (work_span.offset + pn_offset + pn_len, plain_len);
        }

        // Walk QUIC frames inside decrypted plaintext (`PADDING = 0x00`, `PING = 0x01`, `ACK = 0x02..0x03`, `CRYPTO = 0x06`, `CONNECTION_CLOSE = 0x1c`).
        let mut fpos = 0usize;
        let plen = plaintext_range.1;
        while fpos < plen {
            let plain_byte = self.arena.slice(ArenaSpan {
                offset: plaintext_range.0 + fpos,
                len: plen - fpos,
            });
            let Some((frame_type, ft_len)) = read_quic_varint(plain_byte) else {
                break;
            };
            fpos += ft_len;

            match frame_type {
                0x00 | 0x01 => {
                    // PADDING or PING (1 byte total)
                }
                0x02 | 0x03 => {
                    // ACK frame: Largest Acked, Ack Delay, Ack Range Count, First Ack Range, [Gap + Ack Range]*, [ECN Counts]
                    let rem = self.arena.slice(ArenaSpan {
                        offset: plaintext_range.0 + fpos,
                        len: plen - fpos,
                    });
                    let Some(consumed) = skip_quic_ack_frame(rem, frame_type == 0x03) else {
                        break;
                    };
                    fpos += consumed;
                }
                0x06 => {
                    // CRYPTO frame: Offset (varint), Length (varint), Crypto Data
                    let rem = self.arena.slice(ArenaSpan {
                        offset: plaintext_range.0 + fpos,
                        len: plen - fpos,
                    });
                    let Some((c_off, l1)) = read_quic_varint(rem) else {
                        break;
                    };
                    let Some((c_len, l2)) = read_quic_varint(&rem[l1..]) else {
                        break;
                    };
                    let data_rel = l1 + l2;
                    let c_off = c_off as usize;
                    let c_len = c_len as usize;
                    if data_rel + c_len > rem.len() {
                        break;
                    }
                    self.write_crypto_segment(
                        c_off,
                        ArenaSpan {
                            offset: plaintext_range.0 + fpos + data_rel,
                            len: c_len,
                        },
                    );
                    fpos += data_rel + c_len;
                }
                0x1c => {
                    // CONNECTION_CLOSE
                    break;
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn write_crypto_segment(&mut self, offset: usize, data_span: ArenaSpan) {
        if offset >= MAX_QUIC_CRYPTO_REASSEMBLY_BYTES || data_span.len == 0 {
            return;
        }
        let end = (offset + data_span.len).min(MAX_QUIC_CRYPTO_REASSEMBLY_BYTES);
        let copy_len = end - offset;

        // Copy byte-by-byte inside `self.arena` from `data_span` to `self.crypto_buf_span`.
        for i in 0..copy_len {
            let b = self.arena.slice(data_span)[i];
            self.arena.slice_mut(self.crypto_buf_span)[offset + i] = b;
            let pos = offset + i;
            self.present_bitmap[pos >> 6] |= 1u64 << (pos & 63);
        }
        while self.highest_contiguous < MAX_QUIC_CRYPTO_REASSEMBLY_BYTES {
            let p = self.highest_contiguous;
            if ((self.present_bitmap[p >> 6] >> (p & 63)) & 1) != 0 {
                self.highest_contiguous += 1;
            } else {
                break;
            }
        }
    }
}

/// One-shot convenience wrapper around [`QuicInitialSniffer`] for a single UDP datagram.
pub fn sniff_quic_datagram(datagram: &[u8], sniffer: &mut QuicInitialSniffer) -> SniffOutcome {
    sniffer.reset();
    sniffer.feed_datagram(datagram)
}

fn read_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

fn skip_quic_ack_frame(buf: &[u8], has_ecn: bool) -> Option<usize> {
    let mut p = 0usize;
    let (_, l1) = read_quic_varint(buf.get(p..)?)?;
    p += l1;
    let (_, l2) = read_quic_varint(buf.get(p..)?)?;
    p += l2;
    let (range_cnt, l3) = read_quic_varint(buf.get(p..)?)?;
    p += l3;
    let (_, l4) = read_quic_varint(buf.get(p..)?)?;
    p += l4;
    for _ in 0..range_cnt.min(64) {
        let (_, g) = read_quic_varint(buf.get(p..)?)?;
        p += g;
        let (_, r) = read_quic_varint(buf.get(p..)?)?;
        p += r;
    }
    if has_ecn {
        for _ in 0..3 {
            let (_, e) = read_quic_varint(buf.get(p..)?)?;
            p += e;
        }
    }
    Some(p)
}

// --- Negative Sniffing Failure Backoff Cache (TCP 3-Strike 10m + UDP QUIC DCID Backoff) ---

struct StrikeRecord {
    failures: u32,
    skip_until: Option<Instant>,
}

/// Negative cache avoiding repeated `sniffing_timeout` stalls on non-TLS/HTTP TCP services and non-QUIC UDP DCIDs.
pub struct SniffFailureCache {
    tcp_targets: Mutex<FxHashMap<SocketAddr, StrikeRecord>>,
    quic_dcids: Mutex<FxHashMap<Box<[u8]>, StrikeRecord>>,
}

impl Default for SniffFailureCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SniffFailureCache {
    pub fn new() -> Self {
        Self {
            tcp_targets: Mutex::new(FxHashMap::default()),
            quic_dcids: Mutex::new(FxHashMap::default()),
        }
    }

    pub fn should_skip_tcp(&self, dst: SocketAddr, now: Instant) -> bool {
        if is_sniff_excluded_port(dst.port()) {
            return true;
        }
        let Ok(guard) = self.tcp_targets.lock() else {
            return false;
        };
        guard
            .get(&dst)
            .and_then(|r| r.skip_until)
            .is_some_and(|until| now < until)
    }

    pub fn record_tcp_result(&self, dst: SocketAddr, succeeded: bool, now: Instant) {
        let Ok(mut guard) = self.tcp_targets.lock() else {
            return;
        };
        if succeeded {
            guard.remove(&dst);
            return;
        }
        if guard.len() > 16_384 {
            guard.clear();
        }
        let rec = guard.entry(dst).or_insert(StrikeRecord {
            failures: 0,
            skip_until: None,
        });
        rec.failures = rec.failures.saturating_add(1);
        if rec.failures >= 3 {
            rec.skip_until = Some(now + Duration::from_secs(600));
        }
    }

    pub fn should_skip_quic_dcid(&self, dcid: &[u8], now: Instant) -> bool {
        let Ok(guard) = self.quic_dcids.lock() else {
            return false;
        };
        guard
            .get(dcid)
            .and_then(|r| r.skip_until)
            .is_some_and(|until| now < until)
    }

    pub fn record_quic_dcid_failure(&self, dcid: &[u8], decrypt_failed: bool, now: Instant) {
        let Ok(mut guard) = self.quic_dcids.lock() else {
            return;
        };
        if guard.len() > 16_384 {
            guard.clear();
        }
        let weight = if decrypt_failed { 2 } else { 1 };
        let rec = guard
            .entry(dcid.to_vec().into_boxed_slice())
            .or_insert(StrikeRecord {
                failures: 0,
                skip_until: None,
            });
        rec.failures = rec.failures.saturating_add(weight);
        if rec.failures >= 4 {
            let shift = (rec.failures / 4).min(6);
            rec.skip_until = Some(now + Duration::from_secs(10u64 << shift));
        }
    }

    pub fn clear_quic_dcids(&self) {
        if let Ok(mut guard) = self.quic_dcids.lock() {
            guard.clear();
        }
    }
}
