// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Linux >= 6.6 LTS unified `TCX` dataplane, cgroup v2 process tracker, `SOCKHASH` TCP offload,
//! and direct pass-through observer for `dae-rs`.

#![no_std]
#![no_main]
#![forbid(unsafe_op_in_unsafe_fn)]

use aya_ebpf::{
    EbpfContext as _, Global,
    bindings::{
        BPF_ANY, BPF_F_INGRESS, BPF_F_NO_PREALLOC, TC_ACT_OK, TC_ACT_SHOT, TC_ACT_UNSPEC,
        sk_action::SK_PASS,
    },
    btf_maps::{
        Array, HashMap, LpmTrie, LruHashMap, PerCpuArray, PerCpuHashMap, RingBuf, SockHash,
        SockMap, lpm_trie::Key as LpmKey,
    },
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_socket_cookie, bpf_ktime_get_ns,
        bpf_loop, bpf_map_lookup_elem, bpf_redirect, bpf_redirect_peer, bpf_sk_assign,
        bpf_sk_release, bpf_skb_change_head, bpf_skb_change_type, bpf_skb_pull_data,
        bpf_skb_store_bytes,
    },
    macros::{btf_map, cgroup_sock, cgroup_sock_addr, classifier, kprobe, stream_verdict},
    programs::{ProbeContext, SkBuffContext, SockAddrContext, SockContext, TcContext},
};
use dae_abi::{
    BPF_STAT_EVENT_DROP, BPF_STAT_MAX, BPF_STAT_PARSE_UNSUPPORTED_L4,
    BPF_STAT_REDIRECT_REBIND_REJECTED, BPF_STAT_STATELESS_TCP_PASSTHROUGH,
    BPF_STAT_TCP_CONN_OVERFLOW, BPF_STAT_UDP_CONN_OVERFLOW, BPF_STAT_UNSOLICITED_UDP_SEEN,
    CompactRule, ConnState, DAE_EVENT_BLOCKED, DAE_EVENT_BLOCKED_NOT_ALIVE,
    DIRECT_STATS_DOWNLOAD, DIRECT_STATS_KEY_NUM, DIRECT_STATS_UPLOAD, DaeEvent, DaeEventRate,
    DaeParam, DEFAULT_MAX_CONN_STATE_ENTRIES, DirectStatsValue, EVENT_RINGBUF_BYTES, IPVER_MASK_V4,
    Ip6AddrBytes, MAX_COOKIE_PID_ENTRIES, MAX_DOMAIN_ROUTING_ENTRIES, MAX_LPM_BITMAP_GROUPS,
    MAX_MERGED_LPM_ENTRIES, MAX_REDIRECT_TRACK_ENTRIES, MAX_ROUTING_HANDOFF_ENTRIES,
    MAX_RULES_PER_EPOCH, MAX_TCP_OFFLOAD_SESSIONS, MacLpmData, OUTBOUND_BLOCK,
    OUTBOUND_CONTROL_PLANE_ROUTING, OUTBOUND_DIRECT, OUTBOUND_MUST_RULES, PidPname,
    ROUTING_EPOCH_SLOT_NUM, RULE_FLAG_MUST, RedirectTuple, RoutingEpochIp, RoutingHandoffEntry,
    RoutingMeta, RuleBitmap, TCP_STATE_ACTIVE, TCP_STATE_CLOSING, TPROXY_MARK,
    TrackedRedirectEntry, TuplesKey,
};
use dae_ebpf_common::{
    ETH_HLEN, ETH_P_IPV6, IPPROTO_TCP, IPPROTO_UDP, RuleEvalInput, eval_compact_rule,
    parse_packet_direct,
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
static TCP_OFFLOAD_PAUSE: LruHashMap<TuplesKey, u8, TOTAL_OFFLOAD_SOCKS> = LruHashMap::new();

#[btf_map]
static TCP_OFFLOAD_SENT: PerCpuHashMap<TuplesKey, u64, TOTAL_OFFLOAD_SOCKS> = PerCpuHashMap::new();

#[btf_map]
static BPF_STATS: PerCpuArray<u64, BPF_STAT_MAX> = PerCpuArray::new();

#[btf_map]
static DIRECT_STATS: PerCpuArray<DirectStatsValue, DIRECT_STATS_KEY_NUM> = PerCpuArray::new();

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
    pname: [u8; 16],
    slot: u32,
    d_gid: u32,
    s_gid: u32,
    m_gid: u32,
    mark: u32,
    outbound: u8,
    must: u8,
    is_wan: u8,
    matched: u8,
}

const NO_GROUP_ID: u32 = u32::MAX;

#[btf_map]
static ROUTE_SCRATCH: PerCpuArray<RouteLoopCtx, 1> = PerCpuArray::new();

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
    let dom_key = RoutingEpochIp {
        slot: lctx.slot,
        addr: lctx.pkt.key.dip,
    };
    let domain_bits = unsafe { DOMAIN_ROUTING.get(&dom_key) };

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
#[inline(always)]
fn classify_first_packet(
    pkt: &dae_ebpf_common::ParsedPacket,
    pname: &[u8; 16],
    is_wan: bool,
) -> FirstPacketVerdict {
    let slot = ACTIVE_ROUTING_EPOCH
        .get(0)
        .copied()
        .filter(|&s| (s as usize) < ROUTING_EPOCH_SLOT_NUM)
        .unwrap_or(0);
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
        *lctx_ptr = RouteLoopCtx {
            pkt: *pkt,
            pname: *pname,
            slot,
            d_gid,
            s_gid,
            m_gid,
            mark: 0,
            outbound: OUTBOUND_DIRECT,
            must: 0,
            is_wan: u8::from(is_wan),
            matched: 0,
        };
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

#[inline(always)]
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

#[inline(always)]
fn redirect_skb_to_dae0(
    mut ctx: TcContext,
    skb_ptr: *mut aya_ebpf::bindings::__sk_buff,
    pkt: &dae_ebpf_common::ParsedPacket,
    l3_off: usize,
    is_wan: bool,
    param: &DaeParam,
) -> i32 {
    let ifindex = active_dae0_ifindex(param);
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
    cb[1] = u32::from(listener_l4proto_for_packet(pkt));

    if use_peer {
        unsafe { bpf_redirect_peer(ifindex, 0) as i32 }
    } else {
        unsafe { bpf_redirect(ifindex, 0) as i32 }
    }
}

#[inline(always)]
fn handle_tc_forward(ctx: TcContext, l3_off: usize, is_wan: bool) -> i32 {
    let param = PARAM.load();
    let rate = EVENT_RATE.load();

    let skb_ptr = ctx.as_ptr().cast::<aya_ebpf::bindings::__sk_buff>();
    // Prevent loop: packets explicitly marked by `dae-rs` userspace outbound sockets bypass interception.
    if is_wan && param.dae_socket_mark != 0 && unsafe { (*skb_ptr).mark } == param.dae_socket_mark {
        return TC_ACT_UNSPEC;
    }

    let len = ctx.len();
    let pull = if len < 128 { len } else { 128 };
    let _ = unsafe { bpf_skb_pull_data(skb_ptr, pull) };

    let Some(pkt) = parse_packet_direct(ctx.data(), ctx.data_end(), l3_off) else {
        bump_stat(BPF_STAT_PARSE_UNSUPPORTED_L4);
        return TC_ACT_UNSPEC;
    };

    let now = unsafe { bpf_ktime_get_ns() };
    let is_tcp = pkt.key.l4proto == IPPROTO_TCP;
    let is_new_syn = is_tcp && is_tcp_pure_syn(pkt.tcp_flags);
    let is_fin_rst = is_tcp && is_tcp_fin_or_rst(pkt.tcp_flags);

    // 1. Check existing connection state fast path.
    if let Some(st_ptr) = CONN_STATE.get_ptr_mut(&pkt.key) {
        // SAFETY: Short-lived non-aliasing read/update on `CONN_STATE` entry.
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
                return TC_ACT_SHOT;
            }
            if meta.outbound == OUTBOUND_DIRECT && (!is_wan || meta.mark == 0) {
                ctx.skb.set_mark(meta.mark);
                return TC_ACT_UNSPEC;
            }
            publish_redirect_track(skb_ptr, &pkt, is_wan, now, rate.redirect_rebind_stale_ns);
            return redirect_skb_to_dae0(ctx, skb_ptr, &pkt, l3_off, is_wan, &param);
        }
        let _ = CONN_STATE.remove(&pkt.key);
    } else if is_tcp && !is_new_syn {
        // Pre-existing established TCP connection without cached state passes through cleanly.
        bump_stat(BPF_STAT_STATELESS_TCP_PASSTHROUGH);
        return TC_ACT_UNSPEC;
    }

    // 2. First packet (TCP SYN or new UDP flow): resolve process identity on WAN egress.
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let mut pname = [0u8; 16];
    let mut pid = 0u32;
    if cookie != 0
        && let Some(info) = unsafe { COOKIE_PID.get(&cookie) }
    {
        pid = info.pid;
        pname = info.pname;
    }
    if is_wan && param.control_plane_pid != 0 && pid == param.control_plane_pid {
        return TC_ACT_UNSPEC;
    }

    // 3. Classify via Merged LPM Bitmaps + 64B Cacheline `bpf_loop`.
    let verdict = classify_first_packet(&pkt, &pname, is_wan);
    if verdict.outbound == OUTBOUND_BLOCK {
        if rate.window_ns > 0 {
            emit_event(now, DAE_EVENT_BLOCKED, pid, pname, &pkt.key, verdict.outbound);
        }
        return TC_ACT_SHOT;
    }
    if is_wan && !outbound_is_alive(verdict.outbound, &pkt) {
        if rate.window_ns > 0 {
            emit_event(
                now,
                DAE_EVENT_BLOCKED_NOT_ALIVE,
                pid,
                pname,
                &pkt.key,
                verdict.outbound,
            );
        }
        return TC_ACT_SHOT;
    }

    let direct_pass = verdict.outbound == OUTBOUND_DIRECT && (!is_wan || verdict.mark == 0);
    let st = ConnState {
        last_seen_ns: now,
        meta: RoutingMeta::published(verdict.outbound, verdict.mark, verdict.must, pkt.dscp),
        pid,
        datapath_generation: param.datapath_generation,
        is_wan_ingress_direction: 0,
        tcp_state: if is_fin_rst {
            TCP_STATE_CLOSING
        } else {
            TCP_STATE_ACTIVE
        },
        mac: pkt.smac,
        routing_epoch_slot: verdict.encoded_slot,
        direct_passthrough: u8::from(direct_pass),
        pname,
        pad: [0; 8],
    };
    if CONN_STATE.insert(&pkt.key, &st, u64::from(BPF_ANY)).is_err() {
        bump_stat(if is_tcp {
            BPF_STAT_TCP_CONN_OVERFLOW
        } else {
            BPF_STAT_UDP_CONN_OVERFLOW
        });
        if direct_pass {
            ctx.skb.set_mark(verdict.mark);
            return TC_ACT_UNSPEC;
        }
        return TC_ACT_SHOT;
    }

    if direct_pass {
        ctx.skb.set_mark(verdict.mark);
        return TC_ACT_UNSPEC;
    }

    let handoff = RoutingHandoffEntry {
        last_seen_ns: now,
        meta: st.meta,
        pid,
        datapath_generation: param.datapath_generation,
        routing_epoch_slot: verdict.encoded_slot,
        pad0: 0,
        mac: pkt.smac,
        pad1: [0; 2],
        pname,
    };
    let _ = ROUTING_HANDOFF.insert(&pkt.key, &handoff, u64::from(BPF_ANY));
    publish_redirect_track(skb_ptr, &pkt, is_wan, now, rate.redirect_rebind_stale_ns);
    redirect_skb_to_dae0(ctx, skb_ptr, &pkt, l3_off, is_wan, &param)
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

#[classifier]
pub fn tc_dae0_ingress(ctx: TcContext) -> i32 {
    let len = ctx.len();
    let pull = if len < 128 { len } else { 128 };
    let skb_ptr = ctx.as_ptr().cast::<aya_ebpf::bindings::__sk_buff>();
    let _ = unsafe { bpf_skb_pull_data(skb_ptr, pull) };

    let Some(pkt) = parse_packet_direct(ctx.data(), ctx.data_end(), ETH_HLEN) else {
        return TC_ACT_OK;
    };
    let rtuple = RedirectTuple {
        sip: pkt.key.dip,
        dip: pkt.key.sip,
    };
    let Some(entry_ptr) = REDIRECT_TRACK.get_ptr_mut(&rtuple) else {
        return TC_ACT_OK;
    };
    // SAFETY: Copy out the 32-byte `TrackedRedirectEntry` and refresh timestamp if publisher MAC matches.
    let entry = unsafe {
        let e = &mut *entry_ptr;
        if pkt.smac == e.base.smac && pkt.dmac == e.base.dmac {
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

// --- Cgroup v2 Socket Cookie -> Process Name Trackers ---

#[inline(always)]
fn record_socket_cookie(cookie: u64) {
    if cookie == 0 {
        return;
    }
    if let Some(ptr) = COOKIE_PID.get_ptr_mut(&cookie) {
        unsafe { (*ptr).last_seen_ns = bpf_ktime_get_ns() };
        return;
    }
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let pname = bpf_get_current_comm().unwrap_or([0u8; 16]);
    let entry = PidPname {
        last_seen_ns: unsafe { bpf_ktime_get_ns() },
        pid,
        pad: 0,
        pname,
    };
    let _ = COOKIE_PID.insert(&cookie, &entry, u64::from(BPF_ANY));
}

#[cgroup_sock(sock_create)]
pub fn cg_sock_create(ctx: SockContext) -> i32 {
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
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    record_socket_cookie(cookie);
    1
}

#[cgroup_sock_addr(connect6)]
pub fn cg_connect6(ctx: SockAddrContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    record_socket_cookie(cookie);
    1
}

#[cgroup_sock_addr(sendmsg4)]
pub fn cg_sendmsg4(ctx: SockAddrContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    record_socket_cookie(cookie);
    1
}

#[cgroup_sock_addr(sendmsg6)]
pub fn cg_sendmsg6(ctx: SockAddrContext) -> i32 {
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    record_socket_cookie(cookie);
    1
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
