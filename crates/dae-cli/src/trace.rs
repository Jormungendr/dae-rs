// SPDX-License-Identifier: AGPL-3.0-only
//! `dae-rs trace` kernel `skb:kfree_skb` tracepoint drop diagnostic & `/proc/kallsyms` symbolizer.

use std::path::Path;
use std::time::Duration;

use aya::{
    EbpfLoader,
    maps::{Array, RingBuf},
    programs::TracePoint,
};

/// Sorted `/proc/kallsyms` table resolving kernel instruction addresses to `symbol+0xoffset`.
#[derive(Clone, Debug, Default)]
pub(crate) struct KallsymsTable {
    entries: Vec<(u64, String)>,
}

impl KallsymsTable {
    pub(crate) fn load_from_proc() -> Self {
        match std::fs::read_to_string("/proc/kallsyms") {
            Ok(text) => Self::parse(&text),
            Err(_) => Self::default(),
        }
    }

    pub(crate) fn parse(content: &str) -> Self {
        let mut entries = Vec::new();
        for line in content.lines() {
            let mut cols = line.split_whitespace();
            let Some(addr_hex) = cols.next() else { continue };
            let Some(_ty) = cols.next() else { continue };
            let Some(sym) = cols.next() else { continue };
            let Ok(addr) = u64::from_str_radix(addr_hex, 16) else {
                continue;
            };
            if addr != 0 {
                entries.push((addr, sym.to_owned()));
            }
        }
        entries.sort_by_key(|(a, _)| *a);
        entries.dedup_by_key(|(a, _)| *a);
        Self { entries }
    }

    pub(crate) fn symbolize(&self, addr: u64) -> String {
        if self.entries.is_empty() || addr == 0 {
            return format!("0x{addr:016x}");
        }
        match self.entries.binary_search_by_key(&addr, |(a, _)| *a) {
            Ok(idx) => format!("{}+0x0", self.entries[idx].1),
            Err(0) => format!("0x{addr:016x}"),
            Err(ins) => {
                let (base, ref name) = self.entries[ins - 1];
                let off = addr.saturating_sub(base);
                if off > 0x10_0000 {
                    format!("0x{addr:016x}")
                } else {
                    format!("{name}+0x{off:x}")
                }
            }
        }
    }
}

/// Loads `dae-ebpf-trace.bpf.o`, attaches `skb_drop_trace` to tracepoint `skb:kfree_skb`,
/// and streams live symbolized kernel drop callsites + `skb_drop_reason` codes.
pub(crate) async fn run_skb_drop_trace(trace_obj_path: &Path, duration: Duration) -> Result<(), String> {
    let raw = std::fs::read(trace_obj_path)
        .map_err(|e| format!("failed to read `{}`: {e}", trace_obj_path.display()))?;
    let mut bpf = EbpfLoader::new()
        .load(&raw)
        .map_err(|e| format!("Aya load `{}` failed: {e}", trace_obj_path.display()))?;

    {
        let prog: &mut TracePoint = bpf
            .program_mut("skb_drop_trace")
            .ok_or_else(|| "missing `skb_drop_trace` tracepoint in trace object".to_owned())?
            .try_into()
            .map_err(|e| format!("tracepoint type mismatch: {e}"))?;
        prog.load()
            .map_err(|e| format!("kernel BPF verifier rejected `skb_drop_trace`: {e}"))?;
        prog.attach("skb", "kfree_skb")
            .map_err(|e| format!("failed to attach tracepoint `skb:kfree_skb`: {e}"))?;
    }

    let kallsyms = KallsymsTable::load_from_proc();
    println!(
        "dae-rs trace: attached `skb_drop_trace` to `skb:kfree_skb` ({} kernel symbols loaded); tracing for {:?}...",
        kallsyms.entries.len(),
        duration
    );

    let rb_map = bpf
        .take_map("TRACE_EVENTS")
        .ok_or_else(|| "missing `TRACE_EVENTS` ringbuf".to_owned())?;
    let mut ring = RingBuf::try_from(rb_map).map_err(|e| format!("RingBuf init: {e}"))?;

    let deadline = tokio::time::Instant::now() + duration;
    let mut printed = 0u64;

    loop {
        while let Some(item) = ring.next() {
            if item.len() >= 32 {
                let ts_ns = u64::from_ne_bytes([
                    item[0], item[1], item[2], item[3], item[4], item[5], item[6], item[7],
                ]);
                let skb_addr = u64::from_ne_bytes([
                    item[8], item[9], item[10], item[11], item[12], item[13], item[14], item[15],
                ]);
                let loc_pc = u64::from_ne_bytes([
                    item[16], item[17], item[18], item[19], item[20], item[21], item[22], item[23],
                ]);
                let reason = u32::from_ne_bytes([item[24], item[25], item[26], item[27]]);
                let proto = u16::from_ne_bytes([item[28], item[29]]);

                printed += 1;
                if printed <= 64 {
                    let sym = kallsyms.symbolize(loc_pc);
                    println!(
                        "[{:.6}s] skb:kfree_skb #{printed}: callsite={sym} reason={reason} proto=0x{proto:04x} skb=0x{skb_addr:016x}",
                        (ts_ns as f64) / 1e9
                    );
                }
            }
        }

        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }

    let total_drops = bpf
        .map("TRACE_STATS")
        .and_then(|m| Array::<_, u64>::try_from(m).ok())
        .and_then(|arr| arr.get(&0, 0).ok())
        .unwrap_or(printed);
    println!(
        "dae-rs trace summary: {total_drops} total kernel sk_buff drops observed ({printed} sampled via RingBuf)"
    );
    Ok(())
}
