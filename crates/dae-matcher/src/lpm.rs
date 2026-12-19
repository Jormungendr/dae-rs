// SPDX-License-Identifier: AGPL-3.0-only
//! Merged Multi-Rule LPM Trie Compiler for IPv4/IPv6 (`128`-bit unified) and MAC (`48`-bit).
//!
//! Replaces Go `dae`'s `2,056` per-rule LPM maps (`ARRAY_OF_MAPS`) with a single unified LPM trie
//! per field (`daddr`, `saddr`, `mac`) whose longest-prefix match returns a deduplicated `u32`
//! index into `IP_BITMAP_POOL` carrying the **exact union of all overlapping CIDR rules**.

use std::collections::BTreeMap;
use std::net::IpAddr;

use dae_abi::{Ip6AddrBytes, MAX_LPM_BITMAP_GROUPS, MacLpmData, RuleBitmap};
use rustc_hash::FxHashMap;
use thiserror::Error;

use crate::geodata::IpCidr;

#[derive(Debug, Error)]
pub enum LpmCompileError {
    #[error("deduplicated LPM bitmap groups ({0}) exceeded MAX_LPM_BITMAP_GROUPS ({MAX_LPM_BITMAP_GROUPS})")]
    BitmapPoolOverflow(usize),
    #[error("invalid MAC address `{0}`")]
    InvalidMac(String),
}

/// Shared deduplicator mapping distinct [`RuleBitmap`] combinations to compact `u32` IDs in `IP_BITMAP_POOL`.
#[derive(Debug, Default)]
pub struct BitmapPoolBuilder {
    bitmaps: Vec<RuleBitmap>,
    dedup: FxHashMap<[u32; 32], u32>,
}

impl BitmapPoolBuilder {
    pub fn intern(&mut self, bitmap: RuleBitmap) -> Result<u32, LpmCompileError> {
        if let Some(&id) = self.dedup.get(&bitmap.words) {
            return Ok(id);
        }
        if self.bitmaps.len() >= MAX_LPM_BITMAP_GROUPS {
            return Err(LpmCompileError::BitmapPoolOverflow(self.bitmaps.len() + 1));
        }
        let id = self.bitmaps.len() as u32;
        self.bitmaps.push(bitmap);
        self.dedup.insert(bitmap.words, id);
        Ok(id)
    }

    pub fn finish(self) -> Vec<RuleBitmap> {
        self.bitmaps
    }
}

/// One ready-to-insert entry for `DADDR_LPM_SLOT*` or `SADDR_LPM_SLOT*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompiledIpLpmEntry {
    pub prefix_len: u32,
    pub key: Ip6AddrBytes,
    pub bitmap_group_id: u32,
}

/// Compiled single-table IP LPM trie with userspace reference lookup for parity tests & tracing.
#[derive(Clone, Debug, Default)]
pub struct CompiledIpLpm {
    pub entries: Vec<CompiledIpLpmEntry>,
    radix: Vec<RadixNode>,
}

#[derive(Clone, Debug, Default)]
struct RadixNode {
    children: [Option<usize>; 2],
    explicit: bool,
    own_bitmap: RuleBitmap,
    effective_group_id: Option<u32>,
}

/// Accumulates `(rule_idx, IpCidr)` rules and compiles them into one [`CompiledIpLpm`].
#[derive(Debug, Default)]
pub struct MergedIpLpmBuilder {
    v4_rules: Vec<(usize, u128, u8)>,
    v6_rules: Vec<(usize, u128, u8)>,
    has_v6_zero_default: bool,
}

impl MergedIpLpmBuilder {
    pub fn add_cidr(&mut self, rule_idx: usize, cidr: IpCidr) {
        match cidr.addr {
            IpAddr::V4(v4) => {
                // Map `a.b.c.d/p` -> `::ffff:a.b.c.d/(96 + p)` masked to prefix bits.
                let plen = 96 + cidr.prefix_len;
                let raw = (0x0000_ffff_u128 << 32) | u128::from(u32::from(v4));
                let masked = mask_u128(raw, plen);
                self.v4_rules.push((rule_idx, masked, plen));
            }
            IpAddr::V6(v6) => {
                let plen = cidr.prefix_len;
                if plen == 0 {
                    self.has_v6_zero_default = true;
                }
                let masked = mask_u128(u128::from(v6), plen);
                self.v6_rules.push((rule_idx, masked, plen));
            }
        }
    }

    pub fn compile(self, pool: &mut BitmapPoolBuilder) -> Result<CompiledIpLpm, LpmCompileError> {
        let mut nodes = vec![RadixNode::default()];

        for (rule_idx, bits, plen) in &self.v6_rules {
            let nid = ensure_path(&mut nodes, *bits, *plen);
            nodes[nid].explicit = true;
            nodes[nid].own_bitmap.set(*rule_idx);
        }

        // Isolate `::ffff:0.0.0.0/96` IPv4 subtree from IPv6 `::/0` catch-all rules so `dip(::/0)`
        // never leaks onto IPv4-mapped packets!
        let v4_root_bits = 0x0000_ffff_u128 << 32;
        if self.has_v6_zero_default || !self.v4_rules.is_empty() {
            let v4_root = ensure_path(&mut nodes, v4_root_bits, 96);
            if self.has_v6_zero_default {
                nodes[v4_root].explicit = true;
            }
        }

        for (rule_idx, bits, plen) in &self.v4_rules {
            let nid = ensure_path(&mut nodes, *bits, *plen);
            nodes[nid].explicit = true;
            nodes[nid].own_bitmap.set(*rule_idx);
        }

        let mut entries = Vec::new();
        propagate_radix(
            &mut nodes,
            0,
            0,
            0,
            RuleBitmap::empty(),
            pool,
            &mut entries,
        )?;

        Ok(CompiledIpLpm {
            entries,
            radix: nodes,
        })
    }
}

impl CompiledIpLpm {
    /// Userspace longest-prefix match mirroring the Linux kernel `BPF_MAP_TYPE_LPM_TRIE` semantics.
    pub fn lookup(&self, ip: IpAddr, bitmap_pool: &[RuleBitmap]) -> RuleBitmap {
        if self.radix.is_empty() {
            return RuleBitmap::empty();
        }
        let bits = match ip {
            IpAddr::V4(v4) => (0x0000_ffff_u128 << 32) | u128::from(u32::from(v4)),
            IpAddr::V6(v6) => u128::from(v6),
        };
        let mut cur = 0usize;
        let mut best_gid = self.radix[0].effective_group_id;
        for depth in 0..128u8 {
            let bit = ((bits >> (127 - depth)) & 1) as usize;
            let Some(next) = self.radix[cur].children[bit] else {
                break;
            };
            cur = next;
            if self.radix[cur].explicit {
                best_gid = self.radix[cur].effective_group_id;
            }
        }
        best_gid
            .and_then(|gid| bitmap_pool.get(gid as usize).copied())
            .unwrap_or_else(RuleBitmap::empty)
    }
}

const IPV4_MAPPED_SUBTREE_PREFIX: u128 = 0x0000_ffff_u128 << 32;

fn propagate_radix(
    nodes: &mut [RadixNode],
    nid: usize,
    depth: u8,
    prefix_acc: u128,
    inherited: RuleBitmap,
    pool: &mut BitmapPoolBuilder,
    out: &mut Vec<CompiledIpLpmEntry>,
) -> Result<(), LpmCompileError> {
    // At the `/96` IPv4-mapped root (`::ffff:0.0.0.0/96`), reset IPv6-inherited bits so IPv6
    // prefixes (`::/0`) never bleed into the IPv4 address space.
    let base_inherited = if depth == 96 && prefix_acc == IPV4_MAPPED_SUBTREE_PREFIX {
        RuleBitmap::empty()
    } else {
        inherited
    };

    let mut effective = base_inherited;
    effective.or_assign(&nodes[nid].own_bitmap);

    if nodes[nid].explicit {
        let gid = pool.intern(effective)?;
        nodes[nid].effective_group_id = Some(gid);
        out.push(CompiledIpLpmEntry {
            prefix_len: u32::from(depth),
            key: Ip6AddrBytes::from_ipv6_octets(prefix_acc.to_be_bytes()),
            bitmap_group_id: gid,
        });
    }

    let left = nodes[nid].children[0];
    let right = nodes[nid].children[1];
    if let Some(l) = left {
        propagate_radix(nodes, l, depth + 1, prefix_acc, effective, pool, out)?;
    }
    if let Some(r) = right {
        let bit = 1u128 << (127 - depth);
        propagate_radix(
            nodes,
            r,
            depth + 1,
            prefix_acc | bit,
            effective,
            pool,
            out,
        )?;
    }
    Ok(())
}

fn ensure_path(nodes: &mut Vec<RadixNode>, bits: u128, plen: u8) -> usize {
    let mut cur = 0usize;
    for depth in 0..plen {
        let bit = ((bits >> (127 - depth)) & 1) as usize;
        if let Some(next) = nodes[cur].children[bit] {
            cur = next;
        } else {
            let next = nodes.len();
            nodes.push(RadixNode::default());
            nodes[cur].children[bit] = Some(next);
            cur = next;
        }
    }
    cur
}

const fn mask_u128(val: u128, plen: u8) -> u128 {
    if plen == 0 {
        0
    } else if plen >= 128 {
        val
    } else {
        val & (!0u128 << (128 - plen))
    }
}

/// Exact 48-bit MAC map compiled for `MAC_LPM_SLOT*` (`prefix_len = 48`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompiledMacLpmEntry {
    pub mac: MacLpmData,
    pub bitmap_group_id: u32,
}

#[derive(Clone, Debug, Default)]
pub struct CompiledMacLpm {
    pub entries: Vec<CompiledMacLpmEntry>,
    by_mac: BTreeMap<[u8; 6], u32>,
}

impl CompiledMacLpm {
    pub fn compile<'a, I>(
        items: I,
        pool: &mut BitmapPoolBuilder,
    ) -> Result<Self, LpmCompileError>
    where
        I: IntoIterator<Item = (usize, &'a str)>,
    {
        let mut raw_map: BTreeMap<[u8; 6], RuleBitmap> = BTreeMap::new();
        for (rule_idx, mac_str) in items {
            let mac = parse_mac48(mac_str)?;
            raw_map.entry(mac).or_default().set(rule_idx);
        }
        let mut entries = Vec::with_capacity(raw_map.len());
        let mut by_mac = BTreeMap::new();
        for (mac, bitmap) in raw_map {
            let gid = pool.intern(bitmap)?;
            by_mac.insert(mac, gid);
            entries.push(CompiledMacLpmEntry {
                mac: MacLpmData { mac, pad: [0; 2] },
                bitmap_group_id: gid,
            });
        }
        Ok(Self { entries, by_mac })
    }

    pub fn lookup(&self, mac: &[u8; 6], bitmap_pool: &[RuleBitmap]) -> RuleBitmap {
        self.by_mac
            .get(mac)
            .and_then(|&gid| bitmap_pool.get(gid as usize).copied())
            .unwrap_or_else(RuleBitmap::empty)
    }
}

pub fn parse_mac48(raw: &str) -> Result<[u8; 6], LpmCompileError> {
    let parts: Vec<&str> = raw.trim().split([':', '-']).collect();
    if parts.len() != 6 {
        return Err(LpmCompileError::InvalidMac(raw.to_owned()));
    }
    let mut out = [0u8; 6];
    for (dst, hex) in out.iter_mut().zip(parts) {
        if hex.len() != 2 {
            return Err(LpmCompileError::InvalidMac(raw.to_owned()));
        }
        *dst = u8::from_str_radix(hex, 16)
            .map_err(|_| LpmCompileError::InvalidMac(raw.to_owned()))?;
    }
    Ok(out)
}
