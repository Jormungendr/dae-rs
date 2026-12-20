// SPDX-License-Identifier: AGPL-3.0-only
//! Lock-free 2-slot atomic Routing Epoch Manager bridging `dae-matcher` and `dae-ebpf-tc`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use aya::{
    Ebpf,
    maps::{
        Array, HashMap as BpfHashMap,
        lpm_trie::{Key as LpmKey, LpmTrie as BpfLpmTrie},
    },
};
use dae_abi::{
    CompactRule, Ip6AddrBytes, MAX_LPM_BITMAP_GROUPS, MAX_RULES_PER_EPOCH, MacLpmData,
    ROUTING_EPOCH_SLOT_NUM, RoutingEpochIp, RuleBitmap,
};
use dae_matcher::CompiledRoutingEpoch;

use crate::ControlError;

/// `OUTBOUND_CONNECTIVITY` status value meaning alive (`1`) or dead (`2`; `0` = unprobed/default alive).
pub const OUTBOUND_CONN_ALIVE: u32 = 1;
pub const OUTBOUND_CONN_DEAD: u32 = 2;

/// Immutable userspace snapshot of the active routing epoch paired with its kernel BPF slot (`0` or `1`).
pub struct ActiveEpochSnapshot {
    pub slot: u32,
    pub generation: u64,
    pub compiled: Arc<CompiledRoutingEpoch>,
}

/// Manages lock-free double-buffered (`slot 0` / `slot 1`) routing table updates across kernel BPF
/// maps and userspace `ArcSwap` readers with zero packet-drop windows during hot reload.
pub struct RoutingEpochManager {
    active: ArcSwap<Option<ActiveEpochSnapshot>>,
    next_generation: AtomicU64,
}

impl Default for RoutingEpochManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RoutingEpochManager {
    pub fn new() -> Self {
        Self {
            active: ArcSwap::from_pointee(None),
            next_generation: AtomicU64::new(1),
        }
    }

    /// Returns the currently active compiled routing snapshot, if one has been committed.
    pub fn load_active(&self) -> Option<Arc<ActiveEpochSnapshot>> {
        let guard = self.active.load();
        guard.as_ref().as_ref().map(|s| {
            Arc::new(ActiveEpochSnapshot {
                slot: s.slot,
                generation: s.generation,
                compiled: Arc::clone(&s.compiled),
            })
        })
    }

    /// Stages `compiled` into the inactive BPF slot (`0` on first commit, `1 - active_slot` on reload),
    /// flips `ACTIVE_ROUTING_EPOCH[0]` atomically, and publishes the new userspace snapshot.
    pub fn stage_and_commit(
        &self,
        bpf: &mut Ebpf,
        compiled: Arc<CompiledRoutingEpoch>,
    ) -> Result<u32, ControlError> {
        if compiled.compact_rules.len() > MAX_RULES_PER_EPOCH {
            return Err(ControlError::Epoch(format!(
                "compiled rule count {} exceeds MAX_RULES_PER_EPOCH ({MAX_RULES_PER_EPOCH})",
                compiled.compact_rules.len()
            )));
        }
        if compiled.bitmap_pool.len() > MAX_LPM_BITMAP_GROUPS {
            return Err(ControlError::Epoch(format!(
                "bitmap pool size {} exceeds MAX_LPM_BITMAP_GROUPS ({MAX_LPM_BITMAP_GROUPS})",
                compiled.bitmap_pool.len()
            )));
        }

        let target_slot: u32 = match self.active.load().as_ref() {
            None => 0,
            Some(cur) => (cur.slot + 1) % (ROUTING_EPOCH_SLOT_NUM as u32),
        };

        // 1. Purge stale entries in the inactive slot before staging new data.
        clear_domain_routing_slot(bpf, target_slot)?;
        stage_ip_lpm_slot(
            bpf,
            if target_slot == 0 {
                "DADDR_LPM_SLOT0"
            } else {
                "DADDR_LPM_SLOT1"
            },
            &compiled.daddr_lpm.entries,
        )?;
        stage_ip_lpm_slot(
            bpf,
            if target_slot == 0 {
                "SADDR_LPM_SLOT0"
            } else {
                "SADDR_LPM_SLOT1"
            },
            &compiled.saddr_lpm.entries,
        )?;
        stage_mac_lpm_slot(
            bpf,
            if target_slot == 0 {
                "MAC_LPM_SLOT0"
            } else {
                "MAC_LPM_SLOT1"
            },
            &compiled.mac_lpm.entries,
        )?;

        // 2. Stage deduplicated `RuleBitmap` groups into `IP_BITMAP_POOL[slot * MAX_LPM_BITMAP_GROUPS ..]`.
        {
            let map = bpf
                .map_mut("IP_BITMAP_POOL")
                .ok_or_else(|| ControlError::Epoch("missing BPF map `IP_BITMAP_POOL`".to_owned()))?;
            let mut pool: Array<_, RuleBitmap> = Array::try_from(map)?;
            let base = target_slot * (MAX_LPM_BITMAP_GROUPS as u32);
            for (gid, bitmap) in compiled.bitmap_pool.iter().enumerate() {
                pool.set(base + (gid as u32), bitmap, 0)?;
            }
        }

        // 3. Stage 64-byte cacheline `CompactRule` vector into `COMPACT_RULES[slot * MAX_RULES_PER_EPOCH ..]`.
        {
            let map = bpf
                .map_mut("COMPACT_RULES")
                .ok_or_else(|| ControlError::Epoch("missing BPF map `COMPACT_RULES`".to_owned()))?;
            let mut rules_arr: Array<_, CompactRule> = Array::try_from(map)?;
            let base = target_slot * (MAX_RULES_PER_EPOCH as u32);
            for (idx, rule) in compiled.compact_rules.iter().enumerate() {
                rules_arr.set(base + (idx as u32), rule, 0)?;
            }
        }

        // 4. Write rule count for `target_slot` into `ROUTING_META[target_slot]`.
        {
            let map = bpf
                .map_mut("ROUTING_META")
                .ok_or_else(|| ControlError::Epoch("missing BPF map `ROUTING_META`".to_owned()))?;
            let mut meta_arr: Array<_, u32> = Array::try_from(map)?;
            let rule_count = compiled.compact_rules.len() as u32;
            meta_arr.set(target_slot, &rule_count, 0)?;
        }

        // 5. Atomic single-u32 cutover in kernel space (`ACTIVE_ROUTING_EPOCH[0] = target_slot`).
        {
            let map = bpf.map_mut("ACTIVE_ROUTING_EPOCH").ok_or_else(|| {
                ControlError::Epoch("missing BPF map `ACTIVE_ROUTING_EPOCH`".to_owned())
            })?;
            let mut active_arr: Array<_, u32> = Array::try_from(map)?;
            active_arr.set(0, &target_slot, 0)?;
        }

        // 6. Publish userspace snapshot.
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        self.active.store(Arc::new(Some(ActiveEpochSnapshot {
            slot: target_slot,
            generation,
            compiled,
        })));

        Ok(target_slot)
    }

    /// Evaluates `domain` against the active epoch's HyperPtr + `SymbolicDerivDfa` matcher and
    /// writes matching `(active_slot, ip) -> RuleBitmap` entries directly into shared kernel
    /// `BPF_MAP_TYPE_ARENA` (`0` syscalls!).
    pub fn record_dns_resolution_arena(
        &self,
        arena: &dae_arena::DaeArena,
        domain: &[u8],
        ips: &[IpAddr],
        now_ms: u64,
    ) -> usize {
        if ips.is_empty() {
            return 0;
        }
        let guard = self.active.load();
        let Some(snapshot) = guard.as_ref() else {
            return 0;
        };
        let mut scratch = snapshot.compiled.domain_matcher.alloc_scratch();
        let bitmap = snapshot
            .compiled
            .domain_matcher
            .match_domain(domain, &mut scratch);
        if bitmap == RuleBitmap::empty() {
            return 0;
        }
        let mut written = 0usize;
        for &ip in ips {
            if arena.write_domain_mapping(snapshot.slot as u8, ip_to_abi(ip), &bitmap, now_ms) {
                written += 1;
            }
        }
        written
    }

    /// Evaluates `domain` against the active epoch's `FusedDomainMatcher` and writes matching
    /// `(active_slot, ip) -> RuleBitmap` entries into BPF `DOMAIN_ROUTING`.
    pub fn record_dns_resolution(
        &self,
        bpf: &mut Ebpf,
        domain: &[u8],
        ips: &[IpAddr],
    ) -> Result<usize, ControlError> {
        if ips.is_empty() {
            return Ok(0);
        }
        let guard = self.active.load();
        let Some(snapshot) = guard.as_ref() else {
            return Ok(0);
        };
        let mut scratch = snapshot.compiled.domain_matcher.alloc_scratch();
        let bitmap = snapshot
            .compiled
            .domain_matcher
            .match_domain(domain, &mut scratch);
        if bitmap == RuleBitmap::empty() {
            return Ok(0);
        }

        let map = bpf
            .map_mut("DOMAIN_ROUTING")
            .ok_or_else(|| ControlError::Epoch("missing BPF map `DOMAIN_ROUTING`".to_owned()))?;
        let mut dom_map: BpfHashMap<_, RoutingEpochIp, RuleBitmap> = BpfHashMap::try_from(map)?;

        let mut written = 0usize;
        for &ip in ips {
            let key = RoutingEpochIp {
                slot: snapshot.slot,
                addr: ip_to_abi(ip),
            };
            let mut merged = bitmap;
            if let Ok(existing) = dom_map.get(&key, 0) {
                merged.or_assign(&existing);
            }
            dom_map.insert(&key, &merged, 0)?;
            written += 1;
        }
        Ok(written)
    }
}

/// Updates `OUTBOUND_CONNECTIVITY` for `(outbound_id, protocol, address_family)`.
pub fn set_outbound_connectivity(
    bpf: &mut Ebpf,
    outbound_id: u8,
    is_udp: bool,
    is_ipv6: bool,
    alive: bool,
) -> Result<(), ControlError> {
    let map = bpf.map_mut("OUTBOUND_CONNECTIVITY").ok_or_else(|| {
        ControlError::Epoch("missing BPF map `OUTBOUND_CONNECTIVITY`".to_owned())
    })?;
    let mut arr: Array<_, u32> = Array::try_from(map)?;
    let domain_idx: u32 = if is_udp { 2 } else { 0 };
    let ip_idx: u32 = u32::from(is_ipv6);
    let idx = u32::from(outbound_id) * 6 + domain_idx * 2 + ip_idx;
    let val = if alive {
        OUTBOUND_CONN_ALIVE
    } else {
        OUTBOUND_CONN_DEAD
    };
    arr.set(idx, &val, 0)?;
    if is_udp {
        // Mirror DNS-UDP slot (`domain_idx == 1`) alongside data-UDP (`domain_idx == 2`).
        let dns_idx = u32::from(outbound_id) * 6 + 2 + ip_idx;
        arr.set(dns_idx, &val, 0)?;
    }
    Ok(())
}

/// Converts a `std::net::IpAddr` to canonical `dae_abi::Ip6AddrBytes` (`::ffff:a.b.c.d` for IPv4).
pub fn ip_to_abi(ip: IpAddr) -> Ip6AddrBytes {
    match ip {
        IpAddr::V4(v4) => Ip6AddrBytes::from_ipv4_be(u32::from_ne_bytes(v4.octets())),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                Ip6AddrBytes::from_ipv4_be(u32::from_ne_bytes(v4.octets()))
            } else {
                Ip6AddrBytes::from_ipv6_octets(v6.octets())
            }
        }
    }
}

/// Converts `dae_abi::Ip6AddrBytes` back to `std::net::IpAddr` (unwrapping IPv4-mapped addresses).
pub fn abi_to_ip(addr: Ip6AddrBytes) -> IpAddr {
    if addr.is_ipv4_mapped() {
        IpAddr::V4(Ipv4Addr::from(addr.words[3].to_ne_bytes()))
    } else {
        IpAddr::V6(Ipv6Addr::from(addr.as_octets()))
    }
}

fn clear_domain_routing_slot(bpf: &mut Ebpf, slot: u32) -> Result<(), ControlError> {
    let map = bpf
        .map_mut("DOMAIN_ROUTING")
        .ok_or_else(|| ControlError::Epoch("missing BPF map `DOMAIN_ROUTING`".to_owned()))?;
    let mut dom_map: BpfHashMap<_, RoutingEpochIp, RuleBitmap> = BpfHashMap::try_from(map)?;
    let stale_keys: Vec<RoutingEpochIp> = dom_map
        .keys()
        .filter_map(Result::ok)
        .filter(|k| k.slot == slot)
        .collect();
    for key in stale_keys {
        let _ = dom_map.remove(&key);
    }
    Ok(())
}

fn stage_ip_lpm_slot(
    bpf: &mut Ebpf,
    map_name: &str,
    entries: &[dae_matcher::CompiledIpLpmEntry],
) -> Result<(), ControlError> {
    let map = bpf
        .map_mut(map_name)
        .ok_or_else(|| ControlError::Epoch(format!("missing BPF map `{map_name}`")))?;
    let mut trie: BpfLpmTrie<_, Ip6AddrBytes, u32> = BpfLpmTrie::try_from(map)?;
    let existing: Vec<LpmKey<Ip6AddrBytes>> = trie.keys().filter_map(Result::ok).collect();
    for k in existing {
        let _ = trie.remove(&k);
    }
    for entry in entries {
        let key = LpmKey::new(entry.prefix_len, entry.key);
        trie.insert(&key, &entry.bitmap_group_id, 0)?;
    }
    Ok(())
}

fn stage_mac_lpm_slot(
    bpf: &mut Ebpf,
    map_name: &str,
    entries: &[dae_matcher::CompiledMacLpmEntry],
) -> Result<(), ControlError> {
    let map = bpf
        .map_mut(map_name)
        .ok_or_else(|| ControlError::Epoch(format!("missing BPF map `{map_name}`")))?;
    let mut trie: BpfLpmTrie<_, MacLpmData, u32> = BpfLpmTrie::try_from(map)?;
    let existing: Vec<LpmKey<MacLpmData>> = trie.keys().filter_map(Result::ok).collect();
    for k in existing {
        let _ = trie.remove(&k);
    }
    for entry in entries {
        let key = LpmKey::new(48, entry.mac);
        trie.insert(&key, &entry.bitmap_group_id, 0)?;
    }
    Ok(())
}
