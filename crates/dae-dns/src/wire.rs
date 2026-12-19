// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust byte-clean DNS wire parser, TTL/ID rewriter, and response synthesizer (RFC 1035 + EDNS0).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::DnsError;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_HTTPS: u16 = 65;
pub const RR_TYPE_OPT: u16 = 41;
pub const QCLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_REFUSED: u8 = 5;

/// Parsed primary DNS question (`QDCOUNT >= 1`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DnsQuestion {
    /// Lowercase ASCII domain name without trailing dot (e.g. `"www.google.com"`).
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
}

/// Decoded DNS wire message summary.
#[derive(Clone, Debug)]
pub struct DnsParsedMessage {
    pub id: u16,
    pub flags: u16,
    pub is_response: bool,
    pub is_truncated: bool,
    pub rcode: u8,
    pub question: DnsQuestion,
    pub answer_ips: Vec<IpAddr>,
    pub min_ttl: Option<u32>,
}

/// Parses a raw DNS query or response packet (`>= 12` bytes), extracting the primary question,
/// `TC`/`RCODE` flags, all `A` & `AAAA` answer IPs, and minimum resource-record TTL.
pub fn parse_dns_message(wire: &[u8]) -> Result<DnsParsedMessage, DnsError> {
    if wire.len() < 12 {
        return Err(DnsError::Wire("DNS message shorter than 12-byte header".to_owned()));
    }
    let id = u16::from_be_bytes([wire[0], wire[1]]);
    let flags = u16::from_be_bytes([wire[2], wire[3]]);
    let qd_count = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    let an_count = u16::from_be_bytes([wire[6], wire[7]]) as usize;
    let ns_count = u16::from_be_bytes([wire[8], wire[9]]) as usize;
    let ar_count = u16::from_be_bytes([wire[10], wire[11]]) as usize;

    if qd_count == 0 {
        return Err(DnsError::Wire("DNS message has QDCOUNT == 0".to_owned()));
    }

    let is_response = (flags & 0x8000) != 0;
    let is_truncated = (flags & 0x0200) != 0;
    let rcode = (flags & 0x000f) as u8;

    let mut pos = 12usize;
    let mut primary_q: Option<DnsQuestion> = None;

    for qi in 0..qd_count {
        let (qname, next_pos) = decode_domain_name(wire, pos)?;
        if next_pos + 4 > wire.len() {
            return Err(DnsError::Wire("truncated question QTYPE/QCLASS".to_owned()));
        }
        let qtype = u16::from_be_bytes([wire[next_pos], wire[next_pos + 1]]);
        let qclass = u16::from_be_bytes([wire[next_pos + 2], wire[next_pos + 3]]);
        pos = next_pos + 4;
        if qi == 0 {
            primary_q = Some(DnsQuestion {
                qname,
                qtype,
                qclass,
            });
        }
    }

    let question = primary_q.ok_or_else(|| DnsError::Wire("missing primary question".to_owned()))?;
    let mut answer_ips = Vec::new();
    let mut min_ttl: Option<u32> = None;

    let total_rrs = an_count.saturating_add(ns_count).saturating_add(ar_count);
    for rri in 0..total_rrs {
        if pos >= wire.len() {
            if is_truncated {
                break;
            }
            return Err(DnsError::Wire("truncated RR section".to_owned()));
        }
        let next_name = skip_domain_name(wire, pos)?;
        if next_name + 10 > wire.len() {
            if is_truncated {
                break;
            }
            return Err(DnsError::Wire("truncated RR fixed header".to_owned()));
        }
        let rtype = u16::from_be_bytes([wire[next_name], wire[next_name + 1]]);
        let ttl = u32::from_be_bytes([
            wire[next_name + 4],
            wire[next_name + 5],
            wire[next_name + 6],
            wire[next_name + 7],
        ]);
        let rdlen = u16::from_be_bytes([wire[next_name + 8], wire[next_name + 9]]) as usize;
        let rdata_start = next_name + 10;
        let rdata_end = rdata_start.saturating_add(rdlen);
        if rdata_end > wire.len() {
            if is_truncated {
                break;
            }
            return Err(DnsError::Wire("truncated RR RDATA".to_owned()));
        }

        if rtype != RR_TYPE_OPT && rri < an_count + ns_count {
            min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
        }

        if rri < an_count {
            if rtype == QTYPE_A && rdlen == 4 {
                answer_ips.push(IpAddr::V4(Ipv4Addr::new(
                    wire[rdata_start],
                    wire[rdata_start + 1],
                    wire[rdata_start + 2],
                    wire[rdata_start + 3],
                )));
            } else if rtype == QTYPE_AAAA && rdlen == 16 {
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&wire[rdata_start..rdata_end]);
                answer_ips.push(IpAddr::V6(Ipv6Addr::from(oct)));
            }
        }
        pos = rdata_end;
    }

    Ok(DnsParsedMessage {
        id,
        flags,
        is_response,
        is_truncated,
        rcode,
        question,
        answer_ips,
        min_ttl,
    })
}

/// Builds a standard recursive DNS query (`RD = 1`, `AD = 1`) with an EDNS0 `4096`-byte payload OPT RR.
pub fn build_dns_query(id: u16, qname: &str, qtype: u16) -> Result<Vec<u8>, DnsError> {
    let mut out = Vec::with_capacity(64 + qname.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0120u16.to_be_bytes()); // RD=1, AD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1 (EDNS0 OPT)

    encode_domain_name(qname, &mut out)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());

    // EDNS0 OPT pseudo-RR: NAME = root (0x00), TYPE = 41, CLASS = 4096 UDP size, TTL = 0, RDLEN = 0
    out.push(0x00);
    out.extend_from_slice(&RR_TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&4096u16.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    Ok(out)
}

/// Clones `wire`, sets transaction ID to `new_id`, and (when `override_ttl` is `Some` or `decrement_by`
/// is non-zero) updates all non-OPT RR TTL fields in-place.
pub fn rewrite_response_wire(
    wire: &[u8],
    new_id: u16,
    override_ttl: Option<u32>,
    decrement_by_secs: u32,
) -> Vec<u8> {
    let mut out = wire.to_vec();
    if out.len() < 12 {
        return out;
    }
    out[0..2].copy_from_slice(&new_id.to_be_bytes());

    if override_ttl.is_none() && decrement_by_secs == 0 {
        return out;
    }

    let qd_count = u16::from_be_bytes([out[4], out[5]]) as usize;
    let an_count = u16::from_be_bytes([out[6], out[7]]) as usize;
    let ns_count = u16::from_be_bytes([out[8], out[9]]) as usize;
    let ar_count = u16::from_be_bytes([out[10], out[11]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qd_count {
        let Ok(next) = skip_domain_name(&out, pos) else {
            return out;
        };
        if next + 4 > out.len() {
            return out;
        }
        pos = next + 4;
    }

    let total_rrs = an_count.saturating_add(ns_count).saturating_add(ar_count);
    for _ in 0..total_rrs {
        let Ok(next) = skip_domain_name(&out, pos) else {
            break;
        };
        if next + 10 > out.len() {
            break;
        }
        let rtype = u16::from_be_bytes([out[next], out[next + 1]]);
        let rdlen = u16::from_be_bytes([out[next + 8], out[next + 9]]) as usize;
        if rtype != RR_TYPE_OPT {
            let cur_ttl = u32::from_be_bytes([
                out[next + 4],
                out[next + 5],
                out[next + 6],
                out[next + 7],
            ]);
            let new_ttl = match override_ttl {
                Some(fixed) => fixed,
                None => cur_ttl.saturating_sub(decrement_by_secs),
            };
            out[next + 4..next + 8].copy_from_slice(&new_ttl.to_be_bytes());
        }
        let rdata_end = (next + 10).saturating_add(rdlen);
        if rdata_end > out.len() {
            break;
        }
        pos = rdata_end;
    }
    out
}

/// Synthesizes a valid minimal DNS reply (`QR = 1`, `RA = 1`, `ANCOUNT = 0`) echoing the client's
/// primary question with `rcode` (e.g. `RCODE_NOERROR` for `ipversion_prefer` empty-answer filter,
/// `RCODE_REFUSED` / `RCODE_NXDOMAIN` for `reject`, or `RCODE_SERVFAIL` on upstream failure).
pub fn synthesize_dns_reply(query_wire: &[u8], rcode: u8) -> Result<Vec<u8>, DnsError> {
    if query_wire.len() < 12 {
        return Err(DnsError::Wire("cannot synthesize reply for <12B query".to_owned()));
    }
    let q_end = {
        let next = skip_domain_name(query_wire, 12)?;
        if next + 4 > query_wire.len() {
            return Err(DnsError::Wire("truncated question in query".to_owned()));
        }
        next + 4
    };

    let req_flags = u16::from_be_bytes([query_wire[2], query_wire[3]]);
    let rd = req_flags & 0x0100;
    let opcode = req_flags & 0x7800;
    let resp_flags = 0x8000 | opcode | rd | 0x0080 | u16::from(rcode & 0x0f);

    let mut out = Vec::with_capacity(q_end);
    out.extend_from_slice(&query_wire[0..2]); // Transaction ID
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    out.extend_from_slice(&query_wire[12..q_end]);
    Ok(out)
}

/// Parses human-readable QTYPE names (`A`, `AAAA`, `HTTPS`, `TXT`, `CNAME`, or numeric) for DNS routing rules.
pub fn parse_qtype_token(tok: &str) -> Option<u16> {
    match tok.trim().to_ascii_uppercase().as_str() {
        "A" => Some(QTYPE_A),
        "AAAA" => Some(QTYPE_AAAA),
        "CNAME" => Some(QTYPE_CNAME),
        "TXT" => Some(QTYPE_TXT),
        "HTTPS" | "SVCB" => Some(QTYPE_HTTPS),
        other => other.parse::<u16>().ok(),
    }
}

fn encode_domain_name(name: &str, out: &mut Vec<u8>) -> Result<(), DnsError> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return Ok(());
    }
    if trimmed.len() > 253 {
        return Err(DnsError::Wire(format!("domain `{trimmed}` exceeds 253 bytes")));
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DnsError::Wire(format!(
                "invalid DNS label `{label}` in `{trimmed}`"
            )));
        }
        out.push(label.len() as u8);
        for b in label.bytes() {
            out.push(b.to_ascii_lowercase());
        }
    }
    out.push(0);
    Ok(())
}

fn skip_domain_name(wire: &[u8], mut pos: usize) -> Result<usize, DnsError> {
    let mut steps = 0usize;
    loop {
        if steps > 128 || pos >= wire.len() {
            return Err(DnsError::Wire("malformed or cyclic DNS name".to_owned()));
        }
        let b = wire[pos];
        if b == 0 {
            return Ok(pos + 1);
        }
        if (b & 0xc0) == 0xc0 {
            if pos + 1 >= wire.len() {
                return Err(DnsError::Wire("truncated DNS compression pointer".to_owned()));
            }
            return Ok(pos + 2);
        }
        if (b & 0xc0) != 0 {
            return Err(DnsError::Wire("unsupported DNS label bits".to_owned()));
        }
        let label_len = usize::from(b);
        pos += 1 + label_len;
        steps += 1;
    }
}

fn decode_domain_name(wire: &[u8], start: usize) -> Result<(String, usize), DnsError> {
    let mut out = String::new();
    let mut pos = start;
    let mut end_after_first_jump: Option<usize> = None;
    let mut hops = 0usize;

    loop {
        if hops > 128 || pos >= wire.len() {
            return Err(DnsError::Wire("DNS name pointer loop or out-of-bounds".to_owned()));
        }
        let b = wire[pos];
        if b == 0 {
            let final_pos = end_after_first_jump.unwrap_or(pos + 1);
            return Ok((out, final_pos));
        }
        if (b & 0xc0) == 0xc0 {
            if pos + 1 >= wire.len() {
                return Err(DnsError::Wire("truncated DNS pointer".to_owned()));
            }
            if end_after_first_jump.is_none() {
                end_after_first_jump = Some(pos + 2);
            }
            let target = ((usize::from(b & 0x3f)) << 8) | usize::from(wire[pos + 1]);
            if target >= wire.len() {
                return Err(DnsError::Wire("DNS pointer target out of bounds".to_owned()));
            }
            pos = target;
            hops += 1;
            continue;
        }
        if (b & 0xc0) != 0 {
            return Err(DnsError::Wire("invalid DNS label header".to_owned()));
        }
        let label_len = usize::from(b);
        if pos + 1 + label_len > wire.len() {
            return Err(DnsError::Wire("DNS label exceeds packet end".to_owned()));
        }
        if !out.is_empty() {
            out.push('.');
        }
        for &ch in &wire[pos + 1..pos + 1 + label_len] {
            out.push(ch.to_ascii_lowercase() as char);
        }
        pos += 1 + label_len;
        hops += 1;
    }
}
