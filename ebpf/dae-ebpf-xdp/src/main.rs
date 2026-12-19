// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Optional LAN physical NIC RX `XDP` line-rate block & metadata pre-parser for `dae-rs`.

#![no_std]
#![no_main]
#![forbid(unsafe_op_in_unsafe_fn)]

use aya_ebpf::{
    bindings::{BPF_F_NO_PREALLOC, xdp_action::{XDP_DROP, XDP_PASS}},
    btf_maps::HashMap,
    macros::{btf_map, xdp},
    programs::XdpContext,
};
use dae_abi::{ConnState, DEFAULT_MAX_CONN_STATE_ENTRIES, OUTBOUND_BLOCK, TuplesKey};
use dae_ebpf_common::{ETH_HLEN, parse_packet_direct};

const NO_PREALLOC: usize = BPF_F_NO_PREALLOC as usize;

#[btf_map]
static CONN_STATE: HashMap<TuplesKey, ConnState, DEFAULT_MAX_CONN_STATE_ENTRIES, NO_PREALLOC> =
    HashMap::new();

#[xdp]
pub fn xdp_lan_fastpath(ctx: XdpContext) -> u32 {
    let Some(pkt) = parse_packet_direct(ctx.data(), ctx.data_end(), ETH_HLEN) else {
        return XDP_PASS;
    };
    if let Some(st) = unsafe { CONN_STATE.get(&pkt.key) } {
        if st.meta.has_routing != 0 && st.meta.outbound == OUTBOUND_BLOCK {
            return XDP_DROP;
        }
    }
    XDP_PASS
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
