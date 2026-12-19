// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! `dae-rs trace` kernel `skb:kfree_skb` tracepoint diagnostic capturing exact drop callsite
//! `location` PC (for `/proc/kallsyms` symbolization) and `enum skb_drop_reason`.

#![no_std]
#![no_main]
#![forbid(unsafe_op_in_unsafe_fn)]

use aya_ebpf::{
    btf_maps::{Array, RingBuf},
    helpers::bpf_ktime_get_ns,
    macros::{btf_map, tracepoint},
    programs::TracePointContext,
};

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct TraceDropEvent {
    pub timestamp_ns: u64,
    pub skb_addr: u64,
    pub location_pc: u64,
    pub reason: u32,
    pub protocol: u16,
    pub pad: u16,
}

#[btf_map]
static TRACE_EVENTS: RingBuf<TraceDropEvent, { 1 << 20 }> = RingBuf::new();

#[btf_map]
static TRACE_STATS: Array<u64, 4> = Array::new();

#[tracepoint]
pub fn skb_drop_trace(ctx: TracePointContext) -> u32 {
    // Linux >= 6.6 `skb:kfree_skb` tracepoint layout:
    // offset 8: void *skbaddr, offset 16: void *location, offset 32: u16 protocol, offset 36: u32 reason
    let skb_addr = unsafe { ctx.read_at::<u64>(8) }.unwrap_or(0);
    let location_pc = unsafe { ctx.read_at::<u64>(16) }.unwrap_or(0);
    let protocol = unsafe { ctx.read_at::<u16>(32) }.unwrap_or(0);
    let reason = unsafe { ctx.read_at::<u32>(36) }.unwrap_or(0);

    if let Some(cnt) = TRACE_STATS.get_ptr_mut(0) {
        // SAFETY: Incrementing summary counter in `TRACE_STATS`.
        unsafe { *cnt = (*cnt).wrapping_add(1) };
    }
    if skb_addr != 0
        && let Some(mut slot) = TRACE_EVENTS.reserve(0)
    {
        slot.write(TraceDropEvent {
            timestamp_ns: unsafe { bpf_ktime_get_ns() },
            skb_addr,
            location_pc,
            reason,
            protocol,
            pad: 0,
        });
        slot.submit(0);
    }
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
