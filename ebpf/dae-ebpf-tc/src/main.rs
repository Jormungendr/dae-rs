// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Linux >= 6.12 LTS+ unified `TCX` dataplane backed by `BPF_MAP_TYPE_ARENA` + Krapivin (2025)
//! Funnel Hashing, cgroup v2 `connect`/`sendmsg`/`recvmsg` + `sock_ops` + `sk_msg` local proxy
//! short-circuit, passive `tcp_sock` telemetry, `bpf_fib_lookup` + `bpf_sk_assign` LAN fastpath,
//! and direct pass-through accounting.

#![no_std]
#![no_main]
#![forbid(unsafe_op_in_unsafe_fn)]

use aya_ebpf::{
    EbpfContext as _, Global,
    bindings::{
        BPF_ANY, BPF_F_INGRESS, BPF_F_NO_PREALLOC, BPF_FIB_LKUP_RET_SUCCESS,
        BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB, BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB,
        BPF_SOCK_OPS_RETRANS_CB, BPF_SOCK_OPS_RETRANS_CB_FLAG, BPF_SOCK_OPS_RTT_CB,
        BPF_SOCK_OPS_RTT_CB_FLAG, BPF_SOCK_OPS_STATE_CB, BPF_SOCK_OPS_STATE_CB_FLAG,
        TC_ACT_OK, TC_ACT_SHOT, TC_ACT_UNSPEC, bpf_fib_lookup as BpfFibLookup,
        sk_action::SK_PASS,
    },
    btf_maps::{
        Array, HashMap, LpmTrie, LruHashMap, PerCpuArray, PerCpuHashMap, RingBuf, SockHash,
        SockMap, lpm_trie::Key as LpmKey,
    },
    helpers::{
        bpf_fib_lookup, bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_socket_cookie,
        bpf_ktime_get_ns, bpf_loop, bpf_map_lookup_elem, bpf_redirect, bpf_redirect_peer,
        bpf_sk_assign, bpf_sk_release, bpf_skb_change_head, bpf_skb_change_type,
        bpf_skb_pull_data, bpf_skb_store_bytes, bpf_sock_hash_update,
    },
    macros::{
        btf_map, cgroup_sock, cgroup_sock_addr, classifier, kprobe, sk_lookup, sk_msg, sock_ops,
        stream_verdict,
    },
    programs::{
        ProbeContext, SkBuffContext, SkLookupContext, SkMsgContext, SockAddrContext, SockContext,
        SockOpsContext, TcContext,
    },
};
use dae_abi::{
    ARENA_STAT_COOKIE_HITS, ARENA_STAT_FIB_REDIRECTS, ARENA_STAT_SK_ASSIGN,
    ARENA_STAT_SKMSG_REDIRECTS, ARENA_STAT_SOCKOPS_RETRANS, ARENA_STAT_SOCKOPS_RTT,
    ARENA_SUPERBLOCK_OFFSET, ArenaCookieEntry, BPF_F_MMAPABLE_FLAG, BPF_MAP_TYPE_ARENA_ID,
    BPF_STAT_EVENT_DROP, BPF_STAT_FRAG_TAIL_PASSED, BPF_STAT_MAX, BPF_STAT_PARSE_UNSUPPORTED_L4,
    BPF_STAT_REDIRECT_REBIND_REJECTED, BPF_STAT_STATELESS_TCP_PASSTHROUGH,
    BPF_STAT_TCP_CONN_OVERFLOW, BPF_STAT_UDP_CONN_OVERFLOW, BPF_STAT_UNSOLICITED_UDP_SEEN,
    COOKIE_FLAG_HAS_PID, COOKIE_FLAG_SHORTCIRCUIT, CompactRule, ConnState, DAE_ARENA_PAGES,
    DAE_EVENT_BLOCKED, DAE_EVENT_BLOCKED_NOT_ALIVE, DIRECT_STATS_DOWNLOAD, DIRECT_STATS_KEY_NUM,
    DIRECT_STATS_UPLOAD, DaeEvent, DaeEventRate, DaeParam, DEFAULT_MAX_CONN_STATE_ENTRIES,
    DirectStatsValue, EVENT_RINGBUF_BYTES, IPVER_MASK_V4, Ip6AddrBytes, MAX_COOKIE_PID_ENTRIES,
    MAX_DOMAIN_ROUTING_ENTRIES, MAX_LPM_BITMAP_GROUPS, MAX_MERGED_LPM_ENTRIES,
    MAX_REDIRECT_TRACK_ENTRIES, MAX_ROUTING_HANDOFF_ENTRIES, MAX_RULES_PER_EPOCH,
    MAX_TCP_OFFLOAD_SESSIONS, MacLpmData, OUTBOUND_BLOCK, OUTBOUND_CONTROL_PLANE_ROUTING,
    OUTBOUND_DIRECT, OUTBOUND_MUST_RULES, PidPname, ROUTING_EPOCH_SLOT_NUM, RULE_FLAG_MUST,
    RedirectTuple, RoutingEpochIp, RoutingHandoffEntry, RoutingMeta, RuleBitmap,
    TCP_STATE_ACTIVE, TCP_STATE_CLOSING, TELEMETRY_SLOT_NONE, TPROXY_MARK, TrackedRedirectEntry,
    TuplesKey,
};
use dae_ebpf_common::{
    ArenaFunnelScratch, ETH_HLEN, ETH_P_IPV6, IPPROTO_TCP, IPPROTO_UDP, RuleEvalInput,
    anchor_arena_map, bpf_arena_atomic_add_u64, bpf_arena_load_u16, bpf_arena_load_u32,
    bpf_arena_load_u8, bpf_arena_lookup_conn_sc, bpf_arena_lookup_cookie_sc,
    bpf_arena_lookup_domain_sc, bpf_arena_upsert_conn_sc, bpf_arena_upsert_cookie_sc,
    eval_compact_rule, parse_ip_frag_info, parse_packet_direct, superblock_liveness_offset,
    superblock_stat_offset, telemetry_slot_offset,
};

#[repr(C)]
struct LegacyArenaMapDef {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    id: u32,
    pinning: u32,
}

#[unsafe(link_section = "maps")]
#[unsafe(no_mangle)]
static DAE_ARENA: LegacyArenaMapDef = LegacyArenaMapDef {
    map_type: BPF_MAP_TYPE_ARENA_ID,
    key_size: 0,
    value_size: 0,
    max_entries: DAE_ARENA_PAGES as u32,
    map_flags: BPF_F_MMAPABLE_FLAG,
    id: 0,
    pinning: 0,
};

const NO_PREALLOC: usize = BPF_F_NO_PREALLOC as usize;
const TOTAL_RULE_SLOTS: usize = ROUTING_EPOCH_SLOT_NUM * MAX_RULES_PER_EPOCH;
const TOTAL_BITMAP_GROUPS: usize = ROUTING_EPOCH_SLOT_NUM * MAX_LPM_BITMAP_GROUPS;
const TOTAL_OFFLOAD_SOCKS: usize = MAX_TCP_OFFLOAD_SESSIONS * 2;
const OUTBOUND_CONNECTIVITY_SLOTS: usize = 256 * 3 * 2;

/// `OUTBOUND_CONNECTIVITY` encoding: `0` = unprobed (assume alive), `1` = alive, `2` = dead.
pub const OUTBOUND_STATUS_DEAD: u32 = 2;

const PACKET_HOST: u32 = 0;
const PACKET_OTHERHOST: u32 = 3;
const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_ACK: u8 = 0x10;
const UDP_CONN_TIMEOUT_NS: u64 = 300_000_000_000;
const TCP_CLOSING_TIMEOUT_NS: u64 = 10_000_000_000;
const LAZY_TS_REFRESH_NS: u64 = 1_000_000_000;

#[unsafe(no_mangle)]
static PARAM: Global<DaeParam> = Global::new(DaeParam {
    tproxy_port: 12345,
    control_plane_pid: 0,
    dae0_ifindex: 0,
    dae_netns_id: 0,
    dae_socket_mark: 0,
    dae0peer_mac: [0; 6],
    use_redirect_peer: 0,
    has_bpf_get_current_task: 1,
    datapath_generation: 0,
    pad: [0; 2],
});

#[unsafe(no_mangle)]
static EVENT_RATE: Global<DaeEventRate> = Global::new(DaeEventRate {
    window_ns: 1_000_000_000,
    redirect_rebind_stale_ns: 2_000_000_000,
    blocked_key: 256,
    redirect_rebind_key: 257,
    overflow_key: 258,
    syn_rebind_key: 259,
});

// --- 2-Slot Atomic Epoch Routing Maps (Merged Multi-Rule LPM Bitmap Architecture) ---

#[btf_map]
static ACTIVE_ROUTING_EPOCH: Array<u32, 1> = Array::new();

#[btf_map]
static ROUTING_META: Array<u32, ROUTING_EPOCH_SLOT_NUM> = Array::new();

#[btf_map]
static COMPACT_RULES: Array<CompactRule, TOTAL_RULE_SLOTS> = Array::new();

#[btf_map]
static IP_BITMAP_POOL: Array<RuleBitmap, TOTAL_BITMAP_GROUPS> = Array::new();

#[btf_map]
static DADDR_LPM_SLOT0: LpmTrie<Ip6AddrBytes, u32, MAX_MERGED_LPM_ENTRIES> = LpmTrie::new();
#[btf_map]
static DADDR_LPM_SLOT1: LpmTrie<Ip6AddrBytes, u32, MAX_MERGED_LPM_ENTRIES> = LpmTrie::new();

#[btf_map]
static SADDR_LPM_SLOT0: LpmTrie<Ip6AddrBytes, u32, MAX_MERGED_LPM_ENTRIES> = LpmTrie::new();
#[btf_map]
static SADDR_LPM_SLOT1: LpmTrie<Ip6AddrBytes, u32, MAX_MERGED_LPM_ENTRIES> = LpmTrie::new();

#[btf_map]
static MAC_LPM_SLOT0: LpmTrie<MacLpmData, u32, 4096> = LpmTrie::new();
#[btf_map]
static MAC_LPM_SLOT1: LpmTrie<MacLpmData, u32, 4096> = LpmTrie::new();

#[btf_map]
static DOMAIN_ROUTING: HashMap<RoutingEpochIp, RuleBitmap, MAX_DOMAIN_ROUTING_ENTRIES, NO_PREALLOC> =
    HashMap::new();

// --- Stateful Conntrack, TPROXY Handoff, Process Cookie & SockHash Offload Maps ---

#[btf_map]
static CONN_STATE: HashMap<TuplesKey, ConnState, DEFAULT_MAX_CONN_STATE_ENTRIES, NO_PREALLOC> =
    HashMap::new();

#[btf_map]
static REDIRECT_TRACK: HashMap<
    RedirectTuple,
    TrackedRedirectEntry,
    MAX_REDIRECT_TRACK_ENTRIES,
    NO_PREALLOC,
> = HashMap::new();

#[btf_map]
static ROUTING_HANDOFF: HashMap<
    TuplesKey,
    RoutingHandoffEntry,
    MAX_ROUTING_HANDOFF_ENTRIES,
    NO_PREALLOC,
> = HashMap::new();

#[btf_map]
static COOKIE_PID: HashMap<u64, PidPname, MAX_COOKIE_PID_ENTRIES, NO_PREALLOC> = HashMap::new();

#[btf_map]
static OUTBOUND_CONNECTIVITY: Array<u32, OUTBOUND_CONNECTIVITY_SLOTS> = Array::new();

#[btf_map]
static DAE_IFINDEX: Array<u32, 1> = Array::new();

#[btf_map]
static LISTEN_SOCKETS: SockMap<3> = SockMap::new();

#[btf_map]
static FAST_SOCK: SockHash<TuplesKey, TOTAL_OFFLOAD_SOCKS> = SockHash::new();

#[btf_map]
static PROXY_SOCKHASH: SockHash<TuplesKey, TOTAL_OFFLOAD_SOCKS> = SockHash::new();

#[btf_map]
static TCP_OFFLOAD_PAUSE: LruHashMap<TuplesKey, u8, TOTAL_OFFLOAD_SOCKS> = LruHashMap::new();

#[btf_map]
static TCP_OFFLOAD_SENT: PerCpuHashMap<TuplesKey, u64, TOTAL_OFFLOAD_SOCKS> = PerCpuHashMap::new();

#[btf_map]
static BPF_STATS: PerCpuArray<u64, BPF_STAT_MAX> = PerCpuArray::new();

#[btf_map]
static DIRECT_STATS: PerCpuArray<DirectStatsValue, DIRECT_STATS_KEY_NUM> = PerCpuArray::new();

const FRAG_ACT_PASS: u8 = 0;
const FRAG_ACT_SHOT: u8 = 1;
const FRAG_ACT_REDIRECT_DAE0: u8 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct FragTrackKey {
    sip: Ip6AddrBytes,
    dip: Ip6AddrBytes,
    frag_id: u32,
    l4proto: u8,
    is_wan: u8,
    pad: [u8; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FragTrackVal {
    action: u8,
    pad: [u8; 3],
    mark: u32,
}

#[btf_map]
static FRAG_TRACK: LruHashMap<FragTrackKey, FragTrackVal, 4096> = LruHashMap::new();

#[inline(always)]
fn record_first_frag(pkt: &dae_ebpf_common::ParsedPacket, is_wan: bool, action: u8, mark: u32) {
    if pkt.is_first_frag == 0 {
        return;
    }
    let key = FragTrackKey {
        sip: pkt.key.sip,
        dip: pkt.key.dip,
        frag_id: pkt.frag_id,
        l4proto: pkt.key.l4proto,
        is_wan: u8::from(is_wan),
        pad: [0; 2],
    };
    let val = FragTrackVal {
        action,
        pad: [0; 3],
        mark,
    };
    let _ = FRAG_TRACK.insert(&key, &val, u64::from(BPF_ANY));
}

#[btf_map]
static EVENT_RINGBUF: RingBuf<DaeEvent, EVENT_RINGBUF_BYTES> = RingBuf::new();

#[inline(always)]
fn bump_stat(idx: u32) {
    if let Some(ptr) = BPF_STATS.get_ptr_mut(idx) {
        // SAFETY: `BPF_STATS` is a `PerCpuArray`; CPU-local execution is non-preemptible in BPF.
        unsafe { *ptr = (*ptr).wrapping_add(1) };
    }
}

#[inline(always)]
fn emit_event(
    now: u64,
    event_type: u32,
    pid: u32,
    pname: [u8; 16],
    key: &TuplesKey,
    outbound: u8,
) {
    if let Some(mut entry) = EVENT_RINGBUF.reserve(0) {
        entry.write(DaeEvent {
            timestamp_ns: now,
            event_type,
            pid,
            pname,
            sip: key.sip,
            dip: key.dip,
            sport_be: key.sport_be,
            dport_be: key.dport_be,
            outbound,
            l4proto: key.l4proto,
            pad: [0; 2],
        });
        entry.submit(0);
    } else {
        bump_stat(BPF_STAT_EVENT_DROP);
    }
}

#[inline(always)]
fn active_dae0_ifindex(param: &DaeParam) -> u32 {
    DAE_IFINDEX
        .get(0)
        .copied()
        .filter(|&v| v != 0)
        .unwrap_or(param.dae0_ifindex)
}

#[inline(always)]
fn lookup_bitmap_group(slot: u32, gid: u32) -> Option<&'static RuleBitmap> {
    if gid >= MAX_LPM_BITMAP_GROUPS as u32 {
        return None;
    }
    let idx = slot
        .saturating_mul(MAX_LPM_BITMAP_GROUPS as u32)
        .saturating_add(gid);
    IP_BITMAP_POOL.get(idx)
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RouteLoopCtx {
    pkt: dae_ebpf_common::ParsedPacket,
    handoff: RoutingHandoffEntry,
    pname: [u8; 16],
    domain_bits: RuleBitmap,
    slot: u32,
    pid: u32,
    d_gid: u32,
    s_gid: u32,
    m_gid: u32,
    mark: u32,
    outbound: u8,
    must: u8,
    is_wan: u8,
    matched: u8,
    has_domain_bits: u8,
    verdict_encoded_slot: u8,
    l4_listener: u8,
}

const STEP_NEED_SLOW_PATH: i32 = i32::MIN;
const STEP_DO_REDIRECT_DAE0: i32 = i32::MIN + 1;

const NO_GROUP_ID: u32 = u32::MAX;

#[btf_map]
static ROUTE_SCRATCH: PerCpuArray<RouteLoopCtx, 1> = PerCpuArray::new();

#[btf_map]
static ARENA_SCRATCH: PerCpuArray<ArenaFunnelScratch, 1> = PerCpuArray::new();

extern "C" fn eval_rule_loop_cb(index: u32, _raw_ctx: *mut core::ffi::c_void) -> i64 {
    if index >= MAX_RULES_PER_EPOCH as u32 {
        return 1;
    }
    let Some(lctx_ptr) = ROUTE_SCRATCH.get_ptr_mut(0) else {
        return 1;
    };
    // SAFETY: `ROUTE_SCRATCH` is a `PerCpuArray`; CPU-local execution is non-preemptible during `bpf_loop`.
    let lctx = unsafe { &mut *lctx_ptr };
    if lctx.slot >= ROUTING_EPOCH_SLOT_NUM as u32 {
        return 1;
    }

    let daddr_bits = lookup_bitmap_group(lctx.slot, lctx.d_gid);
    let saddr_bits = lookup_bitmap_group(lctx.slot, lctx.s_gid);
    let mac_bits = lookup_bitmap_group(lctx.slot, lctx.m_gid);
    let domain_bits = if lctx.has_domain_bits != 0 {
        Some(&lctx.domain_bits)
    } else {
        None
    };

    let eval_in = RuleEvalInput {
        pkt: &lctx.pkt,
        pname: &lctx.pname,
        is_wan: lctx.is_wan != 0,
        daddr_bits,
        saddr_bits,
        mac_bits,
        domain_bits,
    };

    let rule_slot_idx = lctx
        .slot
        .saturating_mul(MAX_RULES_PER_EPOCH as u32)
        .saturating_add(index);
    if let Some(rule) = COMPACT_RULES.get(rule_slot_idx)
        && eval_compact_rule(rule, &eval_in)
    {
        lctx.matched = 1;
        lctx.outbound = rule.outbound;
        lctx.mark = rule.mark;
        lctx.must = u8::from((rule.present_mask & RULE_FLAG_MUST) != 0);
        return 1;
    }
    0
}

#[derive(Clone, Copy)]
struct FirstPacketVerdict {
    outbound: u8,
    mark: u32,
    must: u8,
    encoded_slot: u8,
}

/// Evaluates up to `MAX_RULES_PER_EPOCH = 1024` cacheline-packed rules via Linux 6.6+ `bpf_loop`
/// in $O(1)$ verifier states after 1-shot merged LPM lookups.
#[inline(never)]
fn classify_first_packet(
    pkt: &dae_ebpf_common::ParsedPacket,
    pname: &[u8; 16],
    is_wan: bool,
) -> FirstPacketVerdict {
    let slot = ACTIVE_ROUTING_EPOCH
        .get(0)
        .copied()
        .filter(|&s| (s as usize) < ROUTING_EPOCH_SLOT_NUM)
        .unwrap_or_else(|| {
            let s = unsafe { bpf_arena_load_u32(ARENA_SUPERBLOCK_OFFSET + 8) };
            if (s as usize) < ROUTING_EPOCH_SLOT_NUM { s } else { 0 }
        });
    let encoded_slot = (slot as u8).saturating_add(1);
    let rule_count = ROUTING_META
        .get(slot)
        .copied()
        .unwrap_or(0)
        .min(MAX_RULES_PER_EPOCH as u32);

    let dkey = LpmKey::new(128, pkt.key.dip);
    let skey = LpmKey::new(128, pkt.key.sip);
    let mkey = LpmKey::new(
        48,
        MacLpmData {
            mac: pkt.smac,
            pad: [0; 2],
        },
    );

    let (d_gid, s_gid, m_gid) = if slot == 0 {
        (
            DADDR_LPM_SLOT0.get(&dkey).copied().unwrap_or(NO_GROUP_ID),
            SADDR_LPM_SLOT0.get(&skey).copied().unwrap_or(NO_GROUP_ID),
            MAC_LPM_SLOT0.get(&mkey).copied().unwrap_or(NO_GROUP_ID),
        )
    } else {
        (
            DADDR_LPM_SLOT1.get(&dkey).copied().unwrap_or(NO_GROUP_ID),
            SADDR_LPM_SLOT1.get(&skey).copied().unwrap_or(NO_GROUP_ID),
            MAC_LPM_SLOT1.get(&mkey).copied().unwrap_or(NO_GROUP_ID),
        )
    };

    let Some(lctx_ptr) = ROUTE_SCRATCH.get_ptr_mut(0) else {
        return FirstPacketVerdict {
            outbound: OUTBOUND_DIRECT,
            mark: 0,
            must: 0,
            encoded_slot,
        };
    };
    // SAFETY: `ROUTE_SCRATCH` is a per-CPU array; BPF execution on this CPU is non-preemptible.
    unsafe {
        (*lctx_ptr).pkt = *pkt;
        (*lctx_ptr).pname = *pname;
        (*lctx_ptr).slot = slot;
        (*lctx_ptr).d_gid = d_gid;
        (*lctx_ptr).s_gid = s_gid;
        (*lctx_ptr).m_gid = m_gid;
        (*lctx_ptr).mark = 0;
        (*lctx_ptr).outbound = OUTBOUND_DIRECT;
        (*lctx_ptr).must = 0;
        (*lctx_ptr).is_wan = u8::from(is_wan);
        (*lctx_ptr).matched = 0;
        (*lctx_ptr).has_domain_bits = 0;
    }

    // Lookup domain routing bitmap ONCE before `bpf_loop` (Arena Seqlock primary, HashMap fallback).
    let dom_key = RoutingEpochIp {
        slot,
        addr: pkt.key.dip,
    };
    let found_arena_dom = if let Some(sc_ptr) = ARENA_SCRATCH.get_ptr_mut(0) {
        let sc = unsafe { &mut *sc_ptr };
        if unsafe { bpf_arena_lookup_domain_sc(sc, &dom_key) } {
            unsafe {
                (*lctx_ptr).domain_bits = sc.domain_bitmap;
                (*lctx_ptr).has_domain_bits = 1;
            }
            true
        } else {
            false
        }
    } else {
        false
    };
    if !found_arena_dom
        && let Some(bm) = unsafe { DOMAIN_ROUTING.get(&dom_key) }
    {
        unsafe {
            (*lctx_ptr).domain_bits = *bm;
            (*lctx_ptr).has_domain_bits = 1;
        }
    }

    let _ = unsafe {
        bpf_loop(
            rule_count,
            eval_rule_loop_cb as *const () as *mut core::ffi::c_void,
            core::ptr::null_mut(),
            0,
        )
    };

    let (mut outbound, mark, must) =
        unsafe { ((*lctx_ptr).outbound, (*lctx_ptr).mark, (*lctx_ptr).must) };

    // Port-53 DNS traffic reaches `dae-dns` in userspace unless explicitly blocked or pinned by `must_rules`.
    if u16::from_be(pkt.key.dport_be) == 53 && must == 0 && outbound != OUTBOUND_BLOCK {
        outbound = OUTBOUND_CONTROL_PLANE_ROUTING;
    }

    FirstPacketVerdict {
        outbound,
        mark,
        must,
        encoded_slot,
    }
}

#[inline(always)]
fn outbound_is_alive(outbound: u8, pkt: &dae_ebpf_common::ParsedPacket) -> bool {
    if outbound == OUTBOUND_DIRECT
        || outbound == OUTBOUND_BLOCK
        || outbound >= OUTBOUND_MUST_RULES
        || u16::from_be(pkt.key.dport_be) == 53
    {
        return true;
    }
    let domain_idx: u32 = if pkt.key.l4proto == IPPROTO_UDP { 2 } else { 0 };
    let ip_idx: u32 = u32::from(pkt.ipver_mask != IPVER_MASK_V4);
    let arena_dim = usize::from(pkt.key.l4proto == IPPROTO_UDP) * 2
        + usize::from(pkt.ipver_mask != IPVER_MASK_V4);
    if unsafe { bpf_arena_load_u32(superblock_liveness_offset(outbound, arena_dim)) }
        == OUTBOUND_STATUS_DEAD
    {
        return false;
    }
    let idx = u32::from(outbound) * 6 + domain_idx * 2 + ip_idx;
    OUTBOUND_CONNECTIVITY.get(idx).copied().unwrap_or(0) != OUTBOUND_STATUS_DEAD
}

#[inline(always)]
const fn is_tcp_pure_syn(tcp_flags: u8) -> bool {
    (tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == TCP_FLAG_SYN
}

#[inline(always)]
const fn is_tcp_fin_or_rst(tcp_flags: u8) -> bool {
    (tcp_flags & (TCP_FLAG_FIN | TCP_FLAG_RST)) != 0
}

#[inline(always)]
fn listener_l4proto_for_packet(pkt: &dae_ebpf_common::ParsedPacket) -> u8 {
    if pkt.key.l4proto == IPPROTO_UDP {
        IPPROTO_UDP
    } else if pkt.key.l4proto == IPPROTO_TCP && is_tcp_pure_syn(pkt.tcp_flags) {
        IPPROTO_TCP
    } else {
        0
    }
}

#[inline(never)]
fn publish_redirect_track(
    skb_ptr: *mut aya_ebpf::bindings::__sk_buff,
    pkt: &dae_ebpf_common::ParsedPacket,
    is_wan: bool,
    now: u64,
    stale_ns: u64,
) {
    let rtuple = RedirectTuple {
        sip: pkt.key.sip,
        dip: pkt.key.dip,
    };
    let ifindex = unsafe { (*skb_ptr).ifindex };
    let from_wan = u8::from(is_wan);

    if let Some(existing_ptr) = REDIRECT_TRACK.get_ptr_mut(&rtuple) {
        // SAFETY: Short-lived non-aliasing inspect/refresh on `REDIRECT_TRACK` value.
        let can_keep = unsafe {
            let ex = &mut *existing_ptr;
            if ex.base.ifindex == ifindex && ex.from_wan == from_wan && ex.base.smac == pkt.smac {
                ex.base.last_seen_ns = now;
                true
            } else if ex.base.last_seen_ns <= now
                && now.saturating_sub(ex.base.last_seen_ns) < stale_ns
            {
                bump_stat(BPF_STAT_REDIRECT_REBIND_REJECTED);
                true
            } else {
                false
            }
        };
        if can_keep {
            return;
        }
    }

    let rentry = TrackedRedirectEntry {
        base: dae_abi::RedirectEntry {
            last_seen_ns: now,
            ifindex,
            smac: pkt.smac,
            dmac: pkt.dmac,
        },
        from_wan,
        pad: [0; 7],
    };
    let _ = REDIRECT_TRACK.insert(&rtuple, &rentry, u64::from(BPF_ANY));
}

#[inline(never)]
fn redirect_skb_to_dae0(
    mut ctx: TcContext,
    l3_off: usize,
    is_wan: bool,
    listener_l4: u8,
) -> i32 {
    let param = PARAM.load();
    let skb_ptr = ctx.as_ptr().cast::<aya_ebpf::bindings::__sk_buff>();
    let ifindex = active_dae0_ifindex(&param);
    if ifindex == 0 {
        return TC_ACT_UNSPEC;
    }

    let use_peer = param.use_redirect_peer != 0 && !is_wan && l3_off == ETH_HLEN;
    if !use_peer {
        if l3_off == 0 {
            let l3proto_be = unsafe { (*skb_ptr).protocol } as u16;
            let zero_mac = [0u8; 6];
            if unsafe { bpf_skb_change_head(skb_ptr, ETH_HLEN as u32, 0) } != 0 {
                return TC_ACT_SHOT;
            }
            let _ = unsafe {
                bpf_skb_store_bytes(
                    skb_ptr,
                    12,
                    core::ptr::from_ref(&l3proto_be).cast(),
                    2,
                    0,
                )
            };
            let _ = unsafe {
                bpf_skb_store_bytes(skb_ptr, 6, zero_mac.as_ptr().cast(), 6, 0)
            };
        }
        if unsafe {
            bpf_skb_store_bytes(skb_ptr, 0, param.dae0peer_mac.as_ptr().cast(), 6, 0)
        } != 0
        {
            return TC_ACT_SHOT;
        }
    }

    let cb = ctx.cb_mut();
    cb[0] = TPROXY_MARK;
    cb[1] = u32::from(listener_l4);

    if use_peer {
        unsafe { bpf_redirect_peer(ifindex, 0) as i32 }
    } else {
        unsafe { bpf_redirect(ifindex, 0) as i32 }
    }
}

#[inline(never)]
fn try_lan_fib_redirect(
    ctx: &TcContext,
    skb_ptr: *mut aya_ebpf::bindings::__sk_buff,
    pkt: &dae_ebpf_common::ParsedPacket,
) -> Option<i32> {
    let mut fib: BpfFibLookup = unsafe { core::mem::zeroed() };
    fib.family = if pkt.ipver_mask == IPVER_MASK_V4 { 2 } else { 10 };
    fib.l4_protocol = pkt.key.l4proto;
    fib.sport = pkt.key.sport_be;
    fib.dport = pkt.key.dport_be;
    fib.ifindex = unsafe { (*skb_ptr).ifindex };
    if fib.family == 2 {
        fib.__bindgen_anon_3.ipv4_src = pkt.key.sip.words[3];
        fib.__bindgen_anon_4.ipv4_dst = pkt.key.dip.words[3];
    } else {
        fib.__bindgen_anon_3.ipv6_src = pkt.key.sip.words;
        fib.__bindgen_anon_4.ipv6_dst = pkt.key.dip.words;
    }
    let rc = unsafe {
        bpf_fib_lookup(
            ctx.as_ptr().cast(),
            core::ptr::from_mut(&mut fib),
            core::mem::size_of::<BpfFibLookup>() as i32,
            0,
        )
    };
    if rc == BPF_FIB_LKUP_RET_SUCCESS as i64 {
        let _ = unsafe {
            bpf_skb_store_bytes(
                skb_ptr,
                0,
                fib.__bindgen_anon_6.__bindgen_anon_2.dmac.as_ptr().cast(),
                6,
                0,
            )
        };
        let _ = unsafe {
            bpf_skb_store_bytes(
                skb_ptr,
                6,
                fib.__bindgen_anon_6.__bindgen_anon_2.smac.as_ptr().cast(),
                6,
                0,
            )
        };
        unsafe { bpf_arena_atomic_add_u64(superblock_stat_offset(ARENA_STAT_FIB_REDIRECTS), 1) };
        return Some(unsafe { bpf_redirect(fib.ifindex, 0) as i32 });
    }
    None
}

#[inline(always)]
fn try_lan_sk_assign(
    skb_ptr: *mut aya_ebpf::bindings::__sk_buff,
    pkt: &dae_ebpf_common::ParsedPacket,
) -> bool {
    let key: u32 = if pkt.key.l4proto == IPPROTO_TCP {
        if pkt.ipver_mask == IPVER_MASK_V4 { 0 } else { 2 }
    } else if pkt.key.l4proto == IPPROTO_UDP {
        1
    } else {
        return false;
    };
    let map_ptr = core::ptr::from_ref(&LISTEN_SOCKETS).cast_mut().cast();
    let sk = unsafe {
        bpf_map_lookup_elem(map_ptr, core::ptr::from_ref(&key).cast())
            .cast::<aya_ebpf::bindings::bpf_sock>()
    };
    if sk.is_null() {
        return false;
    }
    let assigned = unsafe { bpf_sk_assign(skb_ptr.cast(), sk.cast(), 0) } == 0;
    let _ = unsafe { bpf_sk_release(sk.cast()) };
    if assigned {
        let _ = unsafe { bpf_skb_change_type(skb_ptr, PACKET_HOST) };
        unsafe { bpf_arena_atomic_add_u64(superblock_stat_offset(ARENA_STAT_SK_ASSIGN), 1) };
    }
    assigned
}

#[inline(never)]
fn lookup_cookie_pid_arena(cookie: u64, out_pid: *mut u32, out_pname: *mut [u8; 16]) -> bool {
    if let Some(sc_ptr) = ARENA_SCRATCH.get_ptr_mut(0) {
        let sc = unsafe { &mut *sc_ptr };
        if unsafe { bpf_arena_lookup_cookie_sc(sc, cookie) }
            && (sc.cookie_entry.flags & COOKIE_FLAG_HAS_PID) != 0
        {
            unsafe {
                *out_pid = sc.cookie_entry.pid;
                *out_pname = sc.cookie_entry.pname;
                bpf_arena_atomic_add_u64(superblock_stat_offset(ARENA_STAT_COOKIE_HITS), 1);
            }
            return true;
        }
    }
    if let Some(info) = unsafe { COOKIE_PID.get(&cookie) } {
        unsafe {
            *out_pid = info.pid;
            *out_pname = info.pname;
        }
        return true;
    }
    false
}

#[inline(never)]
fn persist_arena_sc_and_map(now_ms: u64) -> bool {
    let Some(sc_ptr) = ARENA_SCRATCH.get_ptr_mut(0) else {
        return false;
    };
    let sc = unsafe { &mut *sc_ptr };
    let arena_ok = unsafe { bpf_arena_upsert_conn_sc(sc, now_ms, 300_000) };
    let map_ok = CONN_STATE
        .insert(&sc.tuple_key, &sc.conn_state, u64::from(BPF_ANY))
        .is_ok();
    arena_ok || map_ok
}

#[inline(never)]
fn upsert_arena_sc_only(now_ms: u64) -> bool {
    let Some(sc_ptr) = ARENA_SCRATCH.get_ptr_mut(0) else {
        return false;
    };
    let sc = unsafe { &mut *sc_ptr };
    unsafe { bpf_arena_upsert_conn_sc(sc, now_ms, 300_000) }
}

#[inline(never)]
fn emit_scratch_event(now: u64, event_type: u32) {
    let Some(r_ptr) = ROUTE_SCRATCH.get_ptr_mut(0) else {
        return;
    };
    let Some(sc_ptr) = ARENA_SCRATCH.get_ptr_mut(0) else {
        return;
    };
    let r = unsafe { &*r_ptr };
    let sc = unsafe { &*sc_ptr };
    emit_event(now, event_type, r.pid, r.pname, &sc.tuple_key, r.outbound);
}

#[inline(never)]
fn tc_step1_parse_and_fastpath(
    ctx: &TcContext,
    l3_off: usize,
    is_wan: bool,
    now: u64,
    now_ms: u64,
) -> i32 {
    if unsafe { bpf_arena_load_u32(ARENA_SUPERBLOCK_OFFSET + 12) } != 0 {
        return TC_ACT_UNSPEC;
    }

    let param = PARAM.load();
    let skb_ptr = ctx.as_ptr().cast::<aya_ebpf::bindings::__sk_buff>();
    if is_wan && param.dae_socket_mark != 0 && unsafe { (*skb_ptr).mark } == param.dae_socket_mark {
        return TC_ACT_UNSPEC;
    }

    let len = ctx.len();
    let pull = if len < 128 { len } else { 128 };
    let _ = unsafe { bpf_skb_pull_data(skb_ptr, pull) };

    let Some(r_ptr) = ROUTE_SCRATCH.get_ptr_mut(0) else {
        return TC_ACT_UNSPEC;
    };
    let Some(parsed) = parse_packet_direct(ctx.data(), ctx.data_end(), l3_off) else {
        if let Some(finfo) = parse_ip_frag_info(ctx.data(), ctx.data_end(), l3_off)
            && finfo.is_non_initial
        {
            let fkey = FragTrackKey {
                sip: finfo.sip,
                dip: finfo.dip,
                frag_id: finfo.frag_id,
                l4proto: finfo.l4proto,
                is_wan: u8::from(is_wan),
                pad: [0; 2],
            };
            if let Some(fval) = unsafe { FRAG_TRACK.get(&fkey) } {
                bump_stat(BPF_STAT_FRAG_TAIL_PASSED);
                return match fval.action {
                    FRAG_ACT_SHOT => TC_ACT_SHOT,
                    FRAG_ACT_REDIRECT_DAE0 => {
                        unsafe { (*r_ptr).l4_listener = 0 };
                        STEP_DO_REDIRECT_DAE0
                    }
                    _ => {
                        ctx.skb.set_mark(fval.mark);
                        TC_ACT_UNSPEC
                    }
                };
            }
        }
        bump_stat(BPF_STAT_PARSE_UNSUPPORTED_L4);
        return TC_ACT_UNSPEC;
    };
    let l4_listener = if parsed.is_first_frag != 0 {
        0
    } else {
        listener_l4proto_for_packet(&parsed)
    };
    let is_tcp = parsed.key.l4proto == IPPROTO_TCP;
    let is_new_syn = is_tcp && is_tcp_pure_syn(parsed.tcp_flags);
    let is_fin_rst = is_tcp && is_tcp_fin_or_rst(parsed.tcp_flags);
    let r = unsafe { &mut *r_ptr };
    r.pkt = parsed;
    r.l4_listener = l4_listener;

    let Some(sc_ptr) = ARENA_SCRATCH.get_ptr_mut(0) else {
        return TC_ACT_UNSPEC;
    };
    let sc = unsafe { &mut *sc_ptr };
    sc.tuple_key = r.pkt.key;

    // 1. Check existing connection state fast path (Arena Krapivin Funnel Hash primary).
    if unsafe { bpf_arena_lookup_conn_sc(sc, &r.pkt.key) } {
        let expired = if is_tcp {
            sc.conn_state.tcp_state == TCP_STATE_CLOSING
                && now > sc.conn_state.last_seen_ns
                && now - sc.conn_state.last_seen_ns > TCP_CLOSING_TIMEOUT_NS
        } else {
            now > sc.conn_state.last_seen_ns
                && now - sc.conn_state.last_seen_ns > UDP_CONN_TIMEOUT_NS
        };
        let rebind_new_syn = is_new_syn
            && (sc.conn_state.tcp_state == TCP_STATE_CLOSING
                || sc.conn_state.datapath_generation != param.datapath_generation);
        if !expired && !rebind_new_syn {
            if is_fin_rst || now.saturating_sub(sc.conn_state.last_seen_ns) > LAZY_TS_REFRESH_NS {
                sc.conn_state.last_seen_ns = now;
                if is_fin_rst {
                    sc.conn_state.tcp_state = TCP_STATE_CLOSING;
                }
                let _ = upsert_arena_sc_only(now_ms);
            }
            let meta = sc.conn_state.meta;
            if meta.has_routing == 0 {
                return TC_ACT_UNSPEC;
            }
            if meta.outbound == OUTBOUND_BLOCK {
                record_first_frag(&r.pkt, is_wan, FRAG_ACT_SHOT, 0);
                return TC_ACT_SHOT;
            }
            if meta.outbound == OUTBOUND_DIRECT && (!is_wan || meta.mark == 0) {
                record_first_frag(&r.pkt, is_wan, FRAG_ACT_PASS, meta.mark);
                ctx.skb.set_mark(meta.mark);
                if !is_wan
                    && l3_off == ETH_HLEN
                    && unsafe { bpf_arena_load_u8(ARENA_SUPERBLOCK_OFFSET + 20) } != 0
                    && let Some(rc) = try_lan_fib_redirect(ctx, skb_ptr, &r.pkt)
                {
                    return rc;
                }
                return TC_ACT_UNSPEC;
            }
            if !is_wan
                && r.pkt.is_first_frag == 0
                && unsafe { bpf_arena_load_u8(ARENA_SUPERBLOCK_OFFSET + 21) } != 0
                && try_lan_sk_assign(skb_ptr, &r.pkt)
            {
                return TC_ACT_OK;
            }
            record_first_frag(&r.pkt, is_wan, FRAG_ACT_REDIRECT_DAE0, 0);
            let rate = EVENT_RATE.load();
            publish_redirect_track(skb_ptr, &r.pkt, is_wan, now, rate.redirect_rebind_stale_ns);
            return STEP_DO_REDIRECT_DAE0;
        }
    } else if let Some(st_ptr) = CONN_STATE.get_ptr_mut(&r.pkt.key) {
        let cached = unsafe {
            let st = &mut *st_ptr;
            let expired = if is_tcp {
                st.tcp_state == TCP_STATE_CLOSING
                    && now > st.last_seen_ns
                    && now - st.last_seen_ns > TCP_CLOSING_TIMEOUT_NS
            } else {
                now > st.last_seen_ns && now - st.last_seen_ns > UDP_CONN_TIMEOUT_NS
            };
            let rebind_new_syn = is_new_syn
                && (st.tcp_state == TCP_STATE_CLOSING
                    || st.datapath_generation != param.datapath_generation);
            if expired || rebind_new_syn {
                None
            } else {
                if now.saturating_sub(st.last_seen_ns) > LAZY_TS_REFRESH_NS {
                    st.last_seen_ns = now;
                }
                if is_fin_rst {
                    st.tcp_state = TCP_STATE_CLOSING;
                }
                Some(st.meta)
            }
        };
        if let Some(meta) = cached {
            if meta.has_routing == 0 {
                return TC_ACT_UNSPEC;
            }
            if meta.outbound == OUTBOUND_BLOCK {
                record_first_frag(&r.pkt, is_wan, FRAG_ACT_SHOT, 0);
                return TC_ACT_SHOT;
            }
            if meta.outbound == OUTBOUND_DIRECT && (!is_wan || meta.mark == 0) {
                record_first_frag(&r.pkt, is_wan, FRAG_ACT_PASS, meta.mark);
                ctx.skb.set_mark(meta.mark);
                return TC_ACT_UNSPEC;
            }
            record_first_frag(&r.pkt, is_wan, FRAG_ACT_REDIRECT_DAE0, 0);
            let rate = EVENT_RATE.load();
            publish_redirect_track(skb_ptr, &r.pkt, is_wan, now, rate.redirect_rebind_stale_ns);
            return STEP_DO_REDIRECT_DAE0;
        }
        let _ = CONN_STATE.remove(&r.pkt.key);
    } else if is_tcp && !is_new_syn {
        bump_stat(BPF_STAT_STATELESS_TCP_PASSTHROUGH);
        return TC_ACT_UNSPEC;
    }

    STEP_NEED_SLOW_PATH
}

#[inline(never)]
fn tc_step2_cookie_and_classify(ctx: &TcContext, is_wan: bool) -> i32 {
    let param = PARAM.load();
    let Some(r_ptr) = ROUTE_SCRATCH.get_ptr_mut(0) else {
        return TC_ACT_UNSPEC;
    };
    let r = unsafe { &mut *r_ptr };

    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    r.pid = 0;
    r.pname = [0u8; 16];
    if cookie != 0 {
        let _ = lookup_cookie_pid_arena(cookie, &raw mut r.pid, &raw mut r.pname);
    }
    let ctrl_pid = {
        let p = unsafe { bpf_arena_load_u32(ARENA_SUPERBLOCK_OFFSET + 24) };
        if p != 0 { p } else { param.control_plane_pid }
    };
    if is_wan && ctrl_pid != 0 && r.pid == ctrl_pid {
        return TC_ACT_UNSPEC;
    }

    let verdict = classify_first_packet(&r.pkt, &r.pname, is_wan);
    r.outbound = verdict.outbound;
    r.mark = verdict.mark;
    r.must = verdict.must;
    r.verdict_encoded_slot = verdict.encoded_slot;
    STEP_NEED_SLOW_PATH
}

#[inline(never)]
fn tc_step3_commit_and_act(
    ctx: &TcContext,
    l3_off: usize,
    is_wan: bool,
    now: u64,
    now_ms: u64,
) -> i32 {
    let param = PARAM.load();
    let rate = EVENT_RATE.load();
    let skb_ptr = ctx.as_ptr().cast::<aya_ebpf::bindings::__sk_buff>();
    let Some(sc_ptr) = ARENA_SCRATCH.get_ptr_mut(0) else {
        return TC_ACT_UNSPEC;
    };
    let Some(r_ptr) = ROUTE_SCRATCH.get_ptr_mut(0) else {
        return TC_ACT_UNSPEC;
    };
    let sc = unsafe { &mut *sc_ptr };
    let r = unsafe { &mut *r_ptr };

    let is_tcp = sc.tuple_key.l4proto == IPPROTO_TCP;
    let is_fin_rst = is_tcp && is_tcp_fin_or_rst(r.pkt.tcp_flags);

    if r.outbound == OUTBOUND_BLOCK {
        sc.conn_state.last_seen_ns = now;
        sc.conn_state.meta = RoutingMeta::published(OUTBOUND_BLOCK, 0, r.must, r.pkt.dscp);
        sc.conn_state.pid = r.pid;
        sc.conn_state.datapath_generation = param.datapath_generation;
        sc.conn_state.is_wan_ingress_direction = 0;
        sc.conn_state.tcp_state = TCP_STATE_ACTIVE;
        sc.conn_state.mac = r.pkt.smac;
        sc.conn_state.routing_epoch_slot = r.verdict_encoded_slot;
        sc.conn_state.direct_passthrough = 0;
        sc.conn_state.pname = r.pname;
        sc.conn_state.pad = [0; 8];
        let _ = upsert_arena_sc_only(now_ms);
        if rate.window_ns > 0 {
            emit_scratch_event(now, DAE_EVENT_BLOCKED);
        }
        record_first_frag(&r.pkt, is_wan, FRAG_ACT_SHOT, 0);
        return TC_ACT_SHOT;
    }
    if is_wan && !outbound_is_alive(r.outbound, &r.pkt) {
        if rate.window_ns > 0 {
            emit_scratch_event(now, DAE_EVENT_BLOCKED_NOT_ALIVE);
        }
        return TC_ACT_SHOT;
    }

    let direct_pass = r.outbound == OUTBOUND_DIRECT && (!is_wan || r.mark == 0);
    sc.conn_state.last_seen_ns = now;
    sc.conn_state.meta = RoutingMeta::published(r.outbound, r.mark, r.must, r.pkt.dscp);
    sc.conn_state.pid = r.pid;
    sc.conn_state.datapath_generation = param.datapath_generation;
    sc.conn_state.is_wan_ingress_direction = 0;
    sc.conn_state.tcp_state = if is_fin_rst {
        TCP_STATE_CLOSING
    } else {
        TCP_STATE_ACTIVE
    };
    sc.conn_state.mac = r.pkt.smac;
    sc.conn_state.routing_epoch_slot = r.verdict_encoded_slot;
    sc.conn_state.direct_passthrough = u8::from(direct_pass);
    sc.conn_state.pname = r.pname;
    sc.conn_state.pad = [0; 8];
    if !persist_arena_sc_and_map(now_ms) {
        bump_stat(if is_tcp {
            BPF_STAT_TCP_CONN_OVERFLOW
        } else {
            BPF_STAT_UDP_CONN_OVERFLOW
        });
        if direct_pass {
            ctx.skb.set_mark(r.mark);
            return TC_ACT_UNSPEC;
        }
        return TC_ACT_SHOT;
    }

    if direct_pass {
        record_first_frag(&r.pkt, is_wan, FRAG_ACT_PASS, r.mark);
        ctx.skb.set_mark(r.mark);
        if !is_wan
            && l3_off == ETH_HLEN
            && unsafe { bpf_arena_load_u8(ARENA_SUPERBLOCK_OFFSET + 20) } != 0
            && let Some(rc) = try_lan_fib_redirect(ctx, skb_ptr, &r.pkt)
        {
            return rc;
        }
        return TC_ACT_UNSPEC;
    }

    r.handoff.last_seen_ns = now;
    r.handoff.meta = sc.conn_state.meta;
    r.handoff.pid = r.pid;
    r.handoff.datapath_generation = param.datapath_generation;
    r.handoff.routing_epoch_slot = r.verdict_encoded_slot;
    r.handoff.pad0 = 0;
    r.handoff.mac = r.pkt.smac;
    r.handoff.pad1 = [0; 2];
    r.handoff.pname = r.pname;
    let _ = ROUTING_HANDOFF.insert(&sc.tuple_key, &r.handoff, u64::from(BPF_ANY));
    if !is_wan
        && r.pkt.is_first_frag == 0
        && unsafe { bpf_arena_load_u8(ARENA_SUPERBLOCK_OFFSET + 21) } != 0
        && try_lan_sk_assign(skb_ptr, &r.pkt)
    {
        return TC_ACT_OK;
    }
    record_first_frag(&r.pkt, is_wan, FRAG_ACT_REDIRECT_DAE0, 0);
    publish_redirect_track(skb_ptr, &r.pkt, is_wan, now, rate.redirect_rebind_stale_ns);
    STEP_DO_REDIRECT_DAE0
}

#[inline(always)]
fn handle_tc_forward(ctx: TcContext, l3_off: usize, is_wan: bool) -> i32 {
    anchor_arena_map(core::ptr::from_ref(&DAE_ARENA));
    let now = unsafe { bpf_ktime_get_ns() };
    let now_ms = now / 1_000_000;

    let rc1 = tc_step1_parse_and_fastpath(&ctx, l3_off, is_wan, now, now_ms);
    if rc1 == STEP_DO_REDIRECT_DAE0 {
        let l4 = ROUTE_SCRATCH
            .get_ptr_mut(0)
            .map_or(0, |p| unsafe { (*p).l4_listener });
        return redirect_skb_to_dae0(ctx, l3_off, is_wan, l4);
    }
    if rc1 != STEP_NEED_SLOW_PATH {
        return rc1;
    }

    let rc2 = tc_step2_cookie_and_classify(&ctx, is_wan);
    if rc2 != STEP_NEED_SLOW_PATH {
        return rc2;
    }

    let rc3 = tc_step3_commit_and_act(&ctx, l3_off, is_wan, now, now_ms);
    if rc3 == STEP_DO_REDIRECT_DAE0 {
        let l4 = ROUTE_SCRATCH
            .get_ptr_mut(0)
            .map_or(0, |p| unsafe { (*p).l4_listener });
        return redirect_skb_to_dae0(ctx, l3_off, is_wan, l4);
    }
    rc3
}

#[inline(always)]
fn handle_tc_reverse_refresh(ctx: TcContext, l3_off: usize, count_unsolicited_udp: bool) -> i32 {
    let len = ctx.len();
    let pull = if len < 128 { len } else { 128 };
    let skb_ptr = ctx.as_ptr().cast::<aya_ebpf::bindings::__sk_buff>();
    let _ = unsafe { bpf_skb_pull_data(skb_ptr, pull) };

    let Some(pkt) = parse_packet_direct(ctx.data(), ctx.data_end(), l3_off) else {
        return TC_ACT_UNSPEC;
    };

    let rev = pkt.key.reverse();
    let now = unsafe { bpf_ktime_get_ns() };
    if let Some(st_ptr) = CONN_STATE.get_ptr_mut(&rev) {
        // SAFETY: Short-lived non-aliasing refresh of reverse-flow `CONN_STATE`.
        unsafe {
            let st = &mut *st_ptr;
            if now.saturating_sub(st.last_seen_ns) > LAZY_TS_REFRESH_NS {
                st.last_seen_ns = now;
            }
            if pkt.key.l4proto == IPPROTO_TCP && is_tcp_fin_or_rst(pkt.tcp_flags) {
                st.tcp_state = TCP_STATE_CLOSING;
            }
        }
    } else if count_unsolicited_udp
        && pkt.key.l4proto == IPPROTO_UDP
        && u16::from_be(pkt.key.sport_be) != 53
        && u16::from_be(pkt.key.dport_be) != 53
    {
        bump_stat(BPF_STAT_UNSOLICITED_UDP_SEEN);
    }
    TC_ACT_UNSPEC
}

#[classifier]
pub fn tc_wan_egress_l2(ctx: TcContext) -> i32 {
    handle_tc_forward(ctx, ETH_HLEN, true)
}

#[classifier]
pub fn tc_wan_egress_l3(ctx: TcContext) -> i32 {
    handle_tc_forward(ctx, 0, true)
}

#[classifier]
pub fn tc_lan_ingress_l2(ctx: TcContext) -> i32 {
    handle_tc_forward(ctx, ETH_HLEN, false)
}

#[classifier]
pub fn tc_lan_ingress_l3(ctx: TcContext) -> i32 {
    handle_tc_forward(ctx, 0, false)
}

#[classifier]
pub fn tc_wan_ingress_l2(ctx: TcContext) -> i32 {
    handle_tc_reverse_refresh(ctx, ETH_HLEN, true)
}

#[classifier]
pub fn tc_wan_ingress_l3(ctx: TcContext) -> i32 {
    handle_tc_reverse_refresh(ctx, 0, true)
}

#[classifier]
pub fn tc_lan_egress_l2(ctx: TcContext) -> i32 {
    handle_tc_reverse_refresh(ctx, ETH_HLEN, false)
}

#[classifier]
pub fn tc_lan_egress_l3(ctx: TcContext) -> i32 {
    handle_tc_reverse_refresh(ctx, 0, false)
}

#[classifier]
pub fn tc_dae0peer_ingress(ctx: TcContext) -> i32 {
    if ctx.cb()[0] != TPROXY_MARK {
        return TC_ACT_SHOT;
    }
    ctx.skb.set_mark(TPROXY_MARK);
    let skb_ptr = ctx.as_ptr().cast::<aya_ebpf::bindings::__sk_buff>();
    let _ = unsafe { bpf_skb_change_type(skb_ptr, PACKET_HOST) };

    let l4proto = ctx.cb()[1] as u8;
    if l4proto != 0 {
        let proto_be = unsafe { (*skb_ptr).protocol } as u16;
        // 0 = tcp4, 1 = udp4/udp6 dual-stack, 2 = tcp6
        let key: u32 = if l4proto == IPPROTO_TCP {
            if u16::from_be(proto_be) == ETH_P_IPV6 {
                2
            } else {
                0
            }
        } else {
            1
        };
        let map_ptr = core::ptr::from_ref(&LISTEN_SOCKETS).cast_mut().cast();
        let sk = unsafe {
            bpf_map_lookup_elem(map_ptr, core::ptr::from_ref(&key).cast())
                .cast::<aya_ebpf::bindings::bpf_sock>()
        };
        if !sk.is_null() {
            let _ = unsafe { bpf_sk_assign(skb_ptr.cast(), sk.cast(), 0) };
            let _ = unsafe { bpf_sk_release(sk.cast()) };
        }
    }
    TC_ACT_OK
}

#[sk_lookup]
pub fn daens_tproxy_lookup(ctx: SkLookupContext) -> u32 {
    // SAFETY: kernel guarantees `ctx.lookup` points to a live `bpf_sk_lookup`.
    let proto = unsafe { (*ctx.lookup).protocol };
    if proto == u32::from(IPPROTO_UDP) {
        let _ = LISTEN_SOCKETS.redirect_sk_lookup(&ctx, 1, 0);
    }
    SK_PASS
}

#[classifier]
pub fn tc_dae0_ingress(ctx: TcContext) -> i32 {
    let len = ctx.len();
    let pull = if len < 128 { len } else { 128 };
    let skb_ptr = ctx.as_ptr().cast::<aya_ebpf::bindings::__sk_buff>();
    let _ = unsafe { bpf_skb_pull_data(skb_ptr, pull) };

    let Some(info) = parse_ip_frag_info(ctx.data(), ctx.data_end(), ETH_HLEN) else {
        return TC_ACT_OK;
    };
    let rtuple = RedirectTuple {
        sip: info.dip,
        dip: info.sip,
    };
    let Some(entry_ptr) = REDIRECT_TRACK.get_ptr_mut(&rtuple) else {
        return TC_ACT_OK;
    };
    // SAFETY: Copy out the 32-byte `TrackedRedirectEntry` and refresh timestamp if publisher MAC matches.
    let entry = unsafe {
        let e = &mut *entry_ptr;
        if info.smac == e.base.smac && info.dmac == e.base.dmac {
            e.base.last_seen_ns = bpf_ktime_get_ns();
        }
        *e
    };

    let _ = unsafe {
        bpf_skb_store_bytes(skb_ptr, 6, entry.base.dmac.as_ptr().cast(), 6, 0)
    };
    let _ = unsafe {
        bpf_skb_store_bytes(skb_ptr, 0, entry.base.smac.as_ptr().cast(), 6, 0)
    };
    let pkt_type = if entry.from_wan != 0 {
        PACKET_HOST
    } else {
        PACKET_OTHERHOST
    };
    let _ = unsafe { bpf_skb_change_type(skb_ptr, pkt_type) };
    let flags = if entry.from_wan != 0 {
        u64::from(BPF_F_INGRESS)
    } else {
        0
    };
    unsafe { bpf_redirect(entry.base.ifindex, flags) as i32 }
}

#[classifier]
pub fn tc_direct_stats_ingress(ctx: TcContext) -> i32 {
    let pkt_len = u64::from(ctx.len());
    if let Some(pkt) = parse_packet_direct(ctx.data(), ctx.data_end(), ETH_HLEN) {
        let rev = pkt.key.reverse();
        if let Some(st) = unsafe { CONN_STATE.get(&rev) }
            && st.direct_passthrough != 0
            && let Some(v) = DIRECT_STATS.get_ptr_mut(DIRECT_STATS_DOWNLOAD)
        {
            unsafe {
                (*v).bytes = (*v).bytes.wrapping_add(pkt_len);
                (*v).packets = (*v).packets.wrapping_add(1);
            }
        }
    }
    TC_ACT_UNSPEC
}

#[classifier]
pub fn tc_direct_stats_egress(ctx: TcContext) -> i32 {
    let pkt_len = u64::from(ctx.len());
    if let Some(pkt) = parse_packet_direct(ctx.data(), ctx.data_end(), ETH_HLEN)
        && let Some(st) = unsafe { CONN_STATE.get(&pkt.key) }
        && st.direct_passthrough != 0
        && let Some(v) = DIRECT_STATS.get_ptr_mut(DIRECT_STATS_UPLOAD)
    {
        unsafe {
            (*v).bytes = (*v).bytes.wrapping_add(pkt_len);
            (*v).packets = (*v).packets.wrapping_add(1);
        }
    }
    TC_ACT_UNSPEC
}

// --- Cgroup v2 Socket Cookie Trackers, Local Short-Circuit & Passive `tcp_sock` Telemetry ---

#[inline(always)]
fn is_loopback_v4(ip_be: u32) -> bool {
    (ip_be.to_ne_bytes()[0]) == 127
}

#[inline(always)]
fn is_loopback_v6(ip6: [u32; 4]) -> bool {
    ip6[0] == 0 && ip6[1] == 0 && ip6[2] == 0 && ip6[3] == u32::from_be(1)
}

#[inline(always)]
fn record_socket_cookie_arena(
    cookie: u64,
    orig_dip: Ip6AddrBytes,
    orig_dport_be: u16,
    family: u8,
    l4proto: u8,
    shortcircuit: bool,
) {
    if cookie == 0 {
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let pname = bpf_get_current_comm().unwrap_or([0u8; 16]);
    let entry = PidPname {
        last_seen_ns: now,
        pid,
        pad: 0,
        pname,
    };
    let _ = COOKIE_PID.insert(&cookie, &entry, u64::from(BPF_ANY));

    let mut flags = COOKIE_FLAG_HAS_PID;
    if shortcircuit {
        flags |= COOKIE_FLAG_SHORTCIRCUIT;
    }
    if let Some(sc_ptr) = ARENA_SCRATCH.get_ptr_mut(0) {
        let sc = unsafe { &mut *sc_ptr };
        sc.cookie_entry = ArenaCookieEntry {
            cookie,
            orig_dip,
            orig_dport_be,
            family,
            l4proto,
            pid,
            pname,
            meta: unsafe { core::mem::zeroed() },
            telemetry_slot_id: TELEMETRY_SLOT_NONE,
            flags,
            pad: [0; 4],
        };
        let _ = unsafe { bpf_arena_upsert_cookie_sc(sc, now / 1_000_000) };
    }
}

#[inline(always)]
fn record_socket_cookie(cookie: u64) {
    if cookie == 0 {
        return;
    }
    if let Some(ptr) = COOKIE_PID.get_ptr_mut(&cookie) {
        unsafe { (*ptr).last_seen_ns = bpf_ktime_get_ns() };
        return;
    }
    record_socket_cookie_arena(cookie, unsafe { core::mem::zeroed() }, 0, 0, 0, false);
}

#[cgroup_sock(sock_create)]
pub fn cg_sock_create(ctx: SockContext) -> i32 {
    anchor_arena_map(core::ptr::from_ref(&DAE_ARENA));
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    record_socket_cookie(cookie);
    1
}

#[cgroup_sock(sock_release)]
pub fn cg_sock_release(ctx: SockContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    if cookie != 0 {
        let _ = COOKIE_PID.remove(&cookie);
    }
    1
}

#[cgroup_sock_addr(connect4)]
pub fn cg_connect4(ctx: SockAddrContext) -> i32 {
    anchor_arena_map(core::ptr::from_ref(&DAE_ARENA));
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let sa = ctx.sock_addr;
    let orig_ip4 = unsafe { core::ptr::read_volatile(&raw const (*sa).user_ip4) };
    let orig_port_be = unsafe { core::ptr::read_volatile(&raw const (*sa).user_port) } as u16;
    let orig_dip = Ip6AddrBytes::from_ipv4_be(orig_ip4);

    let sc_port_be = unsafe { bpf_arena_load_u16(ARENA_SUPERBLOCK_OFFSET + 16) };
    let ctrl_pid = unsafe { bpf_arena_load_u32(ARENA_SUPERBLOCK_OFFSET + 24) };
    let cur_pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let should_sc = sc_port_be != 0
        && cur_pid != 0
        && (ctrl_pid == 0 || cur_pid != ctrl_pid)
        && !is_loopback_v4(orig_ip4)
        && orig_ip4 != 0;

    record_socket_cookie_arena(cookie, orig_dip, orig_port_be, 2, IPPROTO_TCP, should_sc);
    if should_sc {
        unsafe {
            core::ptr::write_volatile(&raw mut (*sa).user_ip4, u32::from_be_bytes([127, 0, 0, 1]));
            core::ptr::write_volatile(&raw mut (*sa).user_port, u32::from(sc_port_be));
        }
    }
    1
}

#[cgroup_sock_addr(connect6)]
pub fn cg_connect6(ctx: SockAddrContext) -> i32 {
    anchor_arena_map(core::ptr::from_ref(&DAE_ARENA));
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let sa = ctx.sock_addr;
    let orig_ip6 = unsafe { core::ptr::read_volatile(&raw const (*sa).user_ip6) };
    let orig_port_be = unsafe { core::ptr::read_volatile(&raw const (*sa).user_port) } as u16;
    let orig_dip = Ip6AddrBytes { words: orig_ip6 };

    let sc_port_be = unsafe { bpf_arena_load_u16(ARENA_SUPERBLOCK_OFFSET + 16) };
    let ctrl_pid = unsafe { bpf_arena_load_u32(ARENA_SUPERBLOCK_OFFSET + 24) };
    let cur_pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let should_sc = sc_port_be != 0
        && cur_pid != 0
        && (ctrl_pid == 0 || cur_pid != ctrl_pid)
        && !is_loopback_v6(orig_ip6);

    record_socket_cookie_arena(cookie, orig_dip, orig_port_be, 10, IPPROTO_TCP, should_sc);
    if should_sc {
        unsafe {
            (*sa).user_ip6[0] = 0;
            (*sa).user_ip6[1] = 0;
            (*sa).user_ip6[2] = 0;
            (*sa).user_ip6[3] = u32::from_be(1);
            (*sa).user_port = u32::from(sc_port_be);
        }
    }
    1
}

#[cgroup_sock_addr(sendmsg4)]
pub fn cg_sendmsg4(ctx: SockAddrContext) -> i32 {
    anchor_arena_map(core::ptr::from_ref(&DAE_ARENA));
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let sa = ctx.sock_addr;
    let orig_ip4 = unsafe { core::ptr::read_volatile(&raw const (*sa).user_ip4) };
    let orig_port_be = unsafe { core::ptr::read_volatile(&raw const (*sa).user_port) } as u16;
    let udp_sc_be = unsafe { bpf_arena_load_u16(ARENA_SUPERBLOCK_OFFSET + 18) };
    let ctrl_pid = unsafe { bpf_arena_load_u32(ARENA_SUPERBLOCK_OFFSET + 24) };
    let cur_pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let should_sc = udp_sc_be != 0
        && cur_pid != 0
        && (ctrl_pid == 0 || cur_pid != ctrl_pid)
        && !is_loopback_v4(orig_ip4)
        && orig_ip4 != 0;
    record_socket_cookie_arena(
        cookie,
        Ip6AddrBytes::from_ipv4_be(orig_ip4),
        orig_port_be,
        2,
        IPPROTO_UDP,
        should_sc,
    );
    if should_sc {
        unsafe {
            core::ptr::write_volatile(&raw mut (*sa).user_ip4, u32::from_be_bytes([127, 0, 0, 1]));
            core::ptr::write_volatile(&raw mut (*sa).user_port, u32::from(udp_sc_be));
        }
    }
    1
}

#[cgroup_sock_addr(sendmsg6)]
pub fn cg_sendmsg6(ctx: SockAddrContext) -> i32 {
    anchor_arena_map(core::ptr::from_ref(&DAE_ARENA));
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let sa = ctx.sock_addr;
    let orig_ip6 = unsafe { core::ptr::read_volatile(&raw const (*sa).user_ip6) };
    let orig_port_be = unsafe { core::ptr::read_volatile(&raw const (*sa).user_port) } as u16;
    let udp_sc_be = unsafe { bpf_arena_load_u16(ARENA_SUPERBLOCK_OFFSET + 18) };
    let ctrl_pid = unsafe { bpf_arena_load_u32(ARENA_SUPERBLOCK_OFFSET + 24) };
    let cur_pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let should_sc = udp_sc_be != 0
        && cur_pid != 0
        && (ctrl_pid == 0 || cur_pid != ctrl_pid)
        && !is_loopback_v6(orig_ip6);
    record_socket_cookie_arena(
        cookie,
        Ip6AddrBytes { words: orig_ip6 },
        orig_port_be,
        10,
        IPPROTO_UDP,
        should_sc,
    );
    if should_sc {
        unsafe {
            (*sa).user_ip6[0] = 0;
            (*sa).user_ip6[1] = 0;
            (*sa).user_ip6[2] = 0;
            (*sa).user_ip6[3] = u32::from_be(1);
            (*sa).user_port = u32::from(udp_sc_be);
        }
    }
    1
}

#[cgroup_sock_addr(recvmsg4)]
pub fn cg_recvmsg4(ctx: SockAddrContext) -> i32 {
    anchor_arena_map(core::ptr::from_ref(&DAE_ARENA));
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    if cookie != 0
        && let Some(sc_ptr) = ARENA_SCRATCH.get_ptr_mut(0)
    {
        let sc = unsafe { &mut *sc_ptr };
        if unsafe { bpf_arena_lookup_cookie_sc(sc, cookie) }
            && (sc.cookie_entry.flags & COOKIE_FLAG_SHORTCIRCUIT) != 0
            && sc.cookie_entry.l4proto == IPPROTO_UDP
            && sc.cookie_entry.family == 2
        {
            let sa = ctx.sock_addr;
            unsafe {
                core::ptr::write_volatile(&raw mut (*sa).user_ip4, sc.cookie_entry.orig_dip.words[3]);
                core::ptr::write_volatile(&raw mut (*sa).user_port, u32::from(sc.cookie_entry.orig_dport_be));
            }
        }
    }
    1
}

#[cgroup_sock_addr(recvmsg6)]
pub fn cg_recvmsg6(ctx: SockAddrContext) -> i32 {
    anchor_arena_map(core::ptr::from_ref(&DAE_ARENA));
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    if cookie != 0
        && let Some(sc_ptr) = ARENA_SCRATCH.get_ptr_mut(0)
    {
        let sc = unsafe { &mut *sc_ptr };
        if unsafe { bpf_arena_lookup_cookie_sc(sc, cookie) }
            && (sc.cookie_entry.flags & COOKIE_FLAG_SHORTCIRCUIT) != 0
            && sc.cookie_entry.l4proto == IPPROTO_UDP
            && sc.cookie_entry.family == 10
        {
            let sa = ctx.sock_addr;
            unsafe {
                (*sa).user_ip6[0] = sc.cookie_entry.orig_dip.words[0];
                (*sa).user_ip6[1] = sc.cookie_entry.orig_dip.words[1];
                (*sa).user_ip6[2] = sc.cookie_entry.orig_dip.words[2];
                (*sa).user_ip6[3] = sc.cookie_entry.orig_dip.words[3];
                (*sa).user_port = u32::from(sc.cookie_entry.orig_dport_be);
            }
        }
    }
    1
}

// --- `sock_ops` Passive `tcp_sock` Telemetry + Local `PROXY_SOCKHASH` `sk_msg` Short-Circuit ---

#[sock_ops]
pub fn dae_sock_ops(ctx: SockOpsContext) -> u32 {
    anchor_arena_map(core::ptr::from_ref(&DAE_ARENA));
    let op = ctx.op();
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };

    // 1. Passive `tcp_sock` telemetry -> `ArenaTelemetryTable` (zero syscalls).
    if cookie != 0
        && let Some(sc_ptr) = ARENA_SCRATCH.get_ptr_mut(0)
    {
        let sc = unsafe { &mut *sc_ptr };
        if unsafe { bpf_arena_lookup_cookie_sc(sc, cookie) }
            && sc.cookie_entry.telemetry_slot_id != TELEMETRY_SLOT_NONE
        {
            let tbase = telemetry_slot_offset(sc.cookie_entry.telemetry_slot_id);
            if op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB {
                let flags = (BPF_SOCK_OPS_RTT_CB_FLAG
                    | BPF_SOCK_OPS_RETRANS_CB_FLAG
                    | BPF_SOCK_OPS_STATE_CB_FLAG) as i32;
                let _ = ctx.set_cb_flags(flags);
                let srtt = u64::from(unsafe { core::ptr::read_volatile(&raw const (*ctx.ops).srtt_us) } >> 3);
                unsafe {
                    bpf_arena_atomic_add_u64(tbase + 32, 1); // conn_ok
                    if srtt > 0 {
                        bpf_arena_atomic_add_u64(tbase, srtt);
                        bpf_arena_atomic_add_u64(tbase + 8, 1);
                    }
                }
            } else if op == BPF_SOCK_OPS_RTT_CB {
                let srtt = u64::from(unsafe { core::ptr::read_volatile(&raw const (*ctx.ops).srtt_us) } >> 3);
                if srtt > 0 {
                    unsafe {
                        bpf_arena_atomic_add_u64(tbase, srtt);
                        bpf_arena_atomic_add_u64(tbase + 8, 1);
                        bpf_arena_atomic_add_u64(superblock_stat_offset(ARENA_STAT_SOCKOPS_RTT), 1);
                    }
                }
            } else if op == BPF_SOCK_OPS_RETRANS_CB {
                unsafe {
                    bpf_arena_atomic_add_u64(tbase + 16, 1); // retrans_count
                    bpf_arena_atomic_add_u64(superblock_stat_offset(ARENA_STAT_SOCKOPS_RETRANS), 1);
                }
            } else if op == BPF_SOCK_OPS_STATE_CB {
                // `args[1] == TCP_CLOSE (7)` before any RTT sample records a connection error.
                let new_state = ctx.arg(1);
                if new_state == 7 && unsafe { bpf_arena_load_u64_rel(tbase + 8) } == 0 {
                    unsafe { bpf_arena_atomic_add_u64(tbase + 40, 1) }; // conn_err
                }
            }
        }
    }

    // 2. Local loopback short-circuit splice registration into `PROXY_SOCKHASH`.
    if op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB || op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB {
        let sc_port_be = unsafe { bpf_arena_load_u16(ARENA_SUPERBLOCK_OFFSET + 16) };
        if sc_port_be != 0 {
            let family = ctx.family();
            let lport_be = (ctx.local_port() as u16).to_be();
            let rport_be = (ctx.remote_port() >> 16) as u16;
            if lport_be == sc_port_be || rport_be == sc_port_be {
                let mut key = if family == 2 {
                    let lip = ctx.local_ip4();
                    let rip = ctx.remote_ip4();
                    if !is_loopback_v4(lip) || !is_loopback_v4(rip) {
                        return 1;
                    }
                    TuplesKey {
                        sip: Ip6AddrBytes::from_ipv4_be(lip),
                        dip: Ip6AddrBytes::from_ipv4_be(rip),
                        sport_be: lport_be,
                        dport_be: rport_be,
                        l4proto: IPPROTO_TCP,
                        pad: [0; 3],
                    }
                } else if family == 10 {
                    let lip = ctx.local_ip6();
                    let rip = ctx.remote_ip6();
                    if !is_loopback_v6(lip) || !is_loopback_v6(rip) {
                        return 1;
                    }
                    TuplesKey {
                        sip: Ip6AddrBytes { words: lip },
                        dip: Ip6AddrBytes { words: rip },
                        sport_be: lport_be,
                        dport_be: rport_be,
                        l4proto: IPPROTO_TCP,
                        pad: [0; 3],
                    }
                } else {
                    return 1;
                };
                let map_ptr = core::ptr::from_ref(&PROXY_SOCKHASH).cast_mut().cast();
                let _ = unsafe {
                    bpf_sock_hash_update(
                        ctx.ops,
                        map_ptr,
                        core::ptr::from_mut(&mut key).cast(),
                        u64::from(BPF_ANY),
                    )
                };
            }
        }
    }
    1
}

#[inline(always)]
unsafe fn bpf_arena_load_u64_rel(rel_off: u32) -> u64 {
    unsafe { dae_ebpf_common::bpf_arena_load_u64(rel_off) }
}

#[sk_msg]
pub fn dae_proxy_sk_msg(ctx: SkMsgContext) -> u32 {
    anchor_arena_map(core::ptr::from_ref(&DAE_ARENA));
    let md = ctx.msg;
    let family = unsafe { core::ptr::read_volatile(&raw const (*md).family) };
    let lport_be = (unsafe { core::ptr::read_volatile(&raw const (*md).local_port) } as u16).to_be();
    let rport_be =
        (unsafe { core::ptr::read_volatile(&raw const (*md).remote_port) } >> 16) as u16;

    let mut peer_key = if family == 2 {
        let rip = unsafe { core::ptr::read_volatile(&raw const (*md).remote_ip4) };
        let lip = unsafe { core::ptr::read_volatile(&raw const (*md).local_ip4) };
        TuplesKey {
            sip: Ip6AddrBytes::from_ipv4_be(rip),
            dip: Ip6AddrBytes::from_ipv4_be(lip),
            sport_be: rport_be,
            dport_be: lport_be,
            l4proto: IPPROTO_TCP,
            pad: [0; 3],
        }
    } else if family == 10 {
        let rip = unsafe { core::ptr::read_volatile(&raw const (*md).remote_ip6) };
        let lip = unsafe { core::ptr::read_volatile(&raw const (*md).local_ip6) };
        TuplesKey {
            sip: Ip6AddrBytes { words: rip },
            dip: Ip6AddrBytes { words: lip },
            sport_be: rport_be,
            dport_be: lport_be,
            l4proto: IPPROTO_TCP,
            pad: [0; 3],
        }
    } else {
        return SK_PASS;
    };

    let rc = PROXY_SOCKHASH.redirect_msg(&ctx, &mut peer_key, u64::from(BPF_F_INGRESS));
    if rc == i64::from(SK_PASS) {
        unsafe { bpf_arena_atomic_add_u64(superblock_stat_offset(ARENA_STAT_SKMSG_REDIRECTS), 1) };
    }
    SK_PASS
}

// --- SOCKHASH Kernel TCP Zero-Copy Relay Offload & Backlog Pause Fuse ---

#[inline(never)]
fn redirect_by_peer_key(ctx: &SkBuffContext, mut peer_key: TuplesKey) -> u32 {
    if unsafe { TCP_OFFLOAD_PAUSE.get(&peer_key) }.is_some() {
        return SK_PASS;
    }
    let map_ptr = core::ptr::from_ref(&FAST_SOCK).cast_mut().cast();
    let peer_sk = unsafe {
        bpf_map_lookup_elem(map_ptr, core::ptr::from_ref(&peer_key).cast())
            .cast::<aya_ebpf::bindings::bpf_sock>()
    };
    if peer_sk.is_null() {
        return SK_PASS;
    }
    let _ = unsafe { bpf_sk_release(peer_sk.cast()) };
    let _ = FAST_SOCK.redirect_skb(ctx, &mut peer_key, 0);
    SK_PASS
}

#[stream_verdict]
pub fn tcp_offload_redirect(ctx: SkBuffContext) -> u32 {
    let skb = ctx.as_ptr().cast::<aya_ebpf::bindings::__sk_buff>();
    let family = unsafe { core::ptr::read_volatile(&raw const (*skb).family) };
    let remote_port =
        (unsafe { core::ptr::read_volatile(&raw const (*skb).remote_port) } >> 16) as u16;
    let local_port =
        (unsafe { core::ptr::read_volatile(&raw const (*skb).local_port) } as u16).to_be();

    if family == 2 {
        let rip4 = unsafe { core::ptr::read_volatile(&raw const (*skb).remote_ip4) };
        let lip4 = unsafe { core::ptr::read_volatile(&raw const (*skb).local_ip4) };
        return redirect_by_peer_key(
            &ctx,
            TuplesKey {
                sip: Ip6AddrBytes::from_ipv4_be(rip4),
                dip: Ip6AddrBytes::from_ipv4_be(lip4),
                sport_be: remote_port,
                dport_be: local_port,
                l4proto: IPPROTO_TCP,
                pad: [0; 3],
            },
        );
    }
    if family == 10 {
        let r0 = unsafe { core::ptr::read_volatile(&raw const (*skb).remote_ip6[0]) };
        let r1 = unsafe { core::ptr::read_volatile(&raw const (*skb).remote_ip6[1]) };
        let r2 = unsafe { core::ptr::read_volatile(&raw const (*skb).remote_ip6[2]) };
        let r3 = unsafe { core::ptr::read_volatile(&raw const (*skb).remote_ip6[3]) };
        let l0 = unsafe { core::ptr::read_volatile(&raw const (*skb).local_ip6[0]) };
        let l1 = unsafe { core::ptr::read_volatile(&raw const (*skb).local_ip6[1]) };
        let l2 = unsafe { core::ptr::read_volatile(&raw const (*skb).local_ip6[2]) };
        let l3 = unsafe { core::ptr::read_volatile(&raw const (*skb).local_ip6[3]) };
        return redirect_by_peer_key(
            &ctx,
            TuplesKey {
                sip: Ip6AddrBytes {
                    words: [r0, r1, r2, r3],
                },
                dip: Ip6AddrBytes {
                    words: [l0, l1, l2, l3],
                },
                sport_be: remote_port,
                dport_be: local_port,
                l4proto: IPPROTO_TCP,
                pad: [0; 3],
            },
        );
    }
    SK_PASS
}

#[kprobe]
pub fn tcp_offload_sent_account(ctx: ProbeContext) -> u32 {
    let sent_len = ctx.arg::<i32>(3).unwrap_or(0);
    if sent_len <= 0 {
        return 0;
    }
    let zero_key = TuplesKey {
        sip: Ip6AddrBytes { words: [0; 4] },
        dip: Ip6AddrBytes { words: [0; 4] },
        sport_be: 0,
        dport_be: 0,
        l4proto: IPPROTO_TCP,
        pad: [0; 3],
    };
    if let Some(cnt) = TCP_OFFLOAD_SENT.get_ptr_mut(&zero_key) {
        unsafe { *cnt = (*cnt).wrapping_add(sent_len as u64) };
    }
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
