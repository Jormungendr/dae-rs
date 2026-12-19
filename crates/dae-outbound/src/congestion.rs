// SPDX-License-Identifier: AGPL-3.0-only
//! Custom `quinn::congestion::Controller` implementations for `Hysteria2` (`cc_override`):
//! - `Bbr` (BBRv1 via `quinn::congestion::BbrConfig`)
//! - `Bbr3Controller` (BBRv3 4-phase state machine with `inflight_hi` / `inflight_lo` loss headroom)
//! - `BrutalController` (Hysteria2 deterministic rate-driven Brutal congestion control)

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{BbrConfig, Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;

use crate::OutboundError;

/// Client-side congestion control override (`cc_override=bbr|bbr3|brutal`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicCcOverride {
    BbrV1,
    BbrV3,
    Brutal,
}

impl QuicCcOverride {
    /// Parses `cc_override` strictly per `dae` specification (unknown values fail dialer construction).
    pub fn parse(raw: &str) -> Result<Self, OutboundError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bbr" => Ok(Self::BbrV1),
            "bbr3" => Ok(Self::BbrV3),
            "brutal" => Ok(Self::Brutal),
            other => Err(OutboundError::Uri(format!(
                "unsupported hysteria2 `cc_override={other}` (expected `bbr`, `bbr3`, or `brutal`)"
            ))),
        }
    }
}

/// Resolves the active QUIC congestion controller factory for a `Hysteria2` connection given
/// `cc_override`, optional client-declared TX bandwidth (`bytes/sec`), and optional server-reported
/// RX bandwidth (`None` when server answered `Hysteria-CC-RX: auto` or `0`).
pub fn select_hysteria2_cc_factory(
    cc_override: Option<QuicCcOverride>,
    client_tx_bps: Option<u64>,
    server_rx_bps: Option<u64>,
) -> Arc<dyn ControllerFactory + Send + Sync> {
    let negotiated_brutal_bps = match (client_tx_bps.filter(|&b| b > 0), server_rx_bps.filter(|&b| b > 0)) {
        (Some(tx), Some(rx)) => Some(tx.min(rx)),
        (Some(tx), None) => Some(tx),
        _ => None,
    };

    match cc_override {
        Some(QuicCcOverride::BbrV1) => Arc::new(BbrConfig::default()),
        Some(QuicCcOverride::BbrV3) => Arc::new(Bbr3Config),
        Some(QuicCcOverride::Brutal) => {
            // Per `dae` spec: `cc_override=brutal` installs Brutal when positive TX rate is declared,
            // and falls back silently to BBRv1 (not BBRv3) when no TX rate is available.
            if let Some(bps) = client_tx_bps.filter(|&b| b > 0) {
                let effective = server_rx_bps
                    .filter(|&r| r > 0)
                    .map_or(bps, |rx| bps.min(rx));
                Arc::new(BrutalConfig::new(effective))
            } else {
                Arc::new(BbrConfig::default())
            }
        }
        None => {
            // Default when `cc_override` is unset: if server did NOT reply `auto` and client declared TX rate,
            // install Brutal at `min(client_tx, server_rx)`; otherwise install `BBRv3`!
            if let (Some(tx), Some(rx)) = (
                client_tx_bps.filter(|&b| b > 0),
                server_rx_bps.filter(|&b| b > 0),
            ) {
                let _ = negotiated_brutal_bps;
                Arc::new(BrutalConfig::new(tx.min(rx)))
            } else {
                Arc::new(Bbr3Config)
            }
        }
    }
}

// --- Hysteria2 Brutal Congestion Controller ---

const BRUTAL_SLOTS: usize = 5;
const BRUTAL_MIN_SAMPLE_PKTS: u64 = 50;
const BRUTAL_MAX_LOSS_RATE: f64 = 0.80;

#[derive(Clone, Copy, Debug, Default)]
struct LossSlot {
    sec_epoch: u64,
    acked_bytes: u64,
    lost_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct BrutalConfig {
    pub target_bytes_per_sec: u64,
}

impl BrutalConfig {
    pub const fn new(target_bytes_per_sec: u64) -> Self {
        Self {
            target_bytes_per_sec,
        }
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BrutalController::new(
            self.target_bytes_per_sec,
            now,
            current_mtu,
        ))
    }
}

#[derive(Clone, Debug)]
pub struct BrutalController {
    target_bps: u64,
    start_instant: Instant,
    mtu: u64,
    smoothed_rtt: Duration,
    slots: [LossSlot; BRUTAL_SLOTS],
    cwnd: u64,
}

impl BrutalController {
    pub fn new(target_bps: u64, now: Instant, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu).max(1200);
        let init_cwnd = ((target_bps / 10).max(10 * mtu)).min(64 * 1024 * 1024);
        Self {
            target_bps: target_bps.max(mtu * 8),
            start_instant: now,
            mtu,
            smoothed_rtt: Duration::from_millis(50),
            slots: [LossSlot::default(); BRUTAL_SLOTS],
            cwnd: init_cwnd,
        }
    }

    fn slot_mut(&mut self, now: Instant) -> &mut LossSlot {
        let sec = now.saturating_duration_since(self.start_instant).as_secs();
        let idx = (sec as usize) % BRUTAL_SLOTS;
        if self.slots[idx].sec_epoch != sec {
            self.slots[idx] = LossSlot {
                sec_epoch: sec,
                acked_bytes: 0,
                lost_bytes: 0,
            };
        }
        &mut self.slots[idx]
    }

    fn recompute_cwnd(&mut self, now: Instant) {
        let cur_sec = now.saturating_duration_since(self.start_instant).as_secs();
        let mut acked = 0u64;
        let mut lost = 0u64;
        for s in &self.slots {
            if cur_sec.saturating_sub(s.sec_epoch) < (BRUTAL_SLOTS as u64) {
                acked = acked.saturating_add(s.acked_bytes);
                lost = lost.saturating_add(s.lost_bytes);
            }
        }
        let total = acked.saturating_add(lost);
        let loss_rate = if total < BRUTAL_MIN_SAMPLE_PKTS * self.mtu {
            0.0
        } else {
            ((lost as f64) / (total as f64)).clamp(0.0, BRUTAL_MAX_LOSS_RATE)
        };

        let rtt_secs = self.smoothed_rtt.as_secs_f64().clamp(0.002, 2.0);
        // Hysteria2 Brutal window: `bps * rtt * 1.5 / (1 - loss_rate)`
        let raw_cwnd = ((self.target_bps as f64) * rtt_secs * 1.5 / (1.0 - loss_rate)) as u64;
        let min_cwnd = 4 * self.mtu;
        let max_cwnd = 128 * 1024 * 1024;
        self.cwnd = raw_cwnd.clamp(min_cwnd, max_cwnd);
    }
}

impl Controller for BrutalController {
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.smoothed_rtt = rtt.get();
        self.slot_mut(now).acked_bytes = self.slot_mut(now).acked_bytes.saturating_add(bytes);
        self.recompute_cwnd(now);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.slot_mut(now).lost_bytes = self.slot_mut(now).lost_bytes.saturating_add(lost_bytes);
        self.recompute_cwnd(now);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu).max(1200);
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.cwnd;
        m.pacing_rate = Some(self.target_bps.saturating_mul(8));
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.cwnd
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

// --- BBRv3 Congestion Controller ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bbr3Phase {
    Startup,
    Drain,
    ProbeBwDown,
    ProbeBwCruise,
    ProbeBwRefill,
    ProbeBwUp,
    ProbeRtt,
}

#[derive(Clone, Debug, Default)]
pub struct Bbr3Config;

impl ControllerFactory for Bbr3Config {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Bbr3Controller::new(now, current_mtu))
    }
}

#[derive(Clone, Debug)]
pub struct Bbr3Controller {
    mtu: u64,
    phase: Bbr3Phase,
    phase_entered: Instant,
    max_bw_bps: f64,
    full_bw_baseline: f64,
    full_bw_rounds: u8,
    min_rtt: Duration,
    min_rtt_stamp: Instant,
    inflight_hi: u64,
    inflight_lo: u64,
    acked_in_window: u64,
    lost_in_window: u64,
    cwnd: u64,
}

impl Bbr3Controller {
    pub fn new(now: Instant, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu).max(1200);
        let init_cwnd = 32 * mtu;
        Self {
            mtu,
            phase: Bbr3Phase::Startup,
            phase_entered: now,
            max_bw_bps: 0.0,
            full_bw_baseline: 0.0,
            full_bw_rounds: 0,
            min_rtt: Duration::from_millis(200),
            min_rtt_stamp: now,
            inflight_hi: u64::MAX / 2,
            inflight_lo: u64::MAX / 2,
            acked_in_window: 0,
            lost_in_window: 0,
            cwnd: init_cwnd,
        }
    }

    fn cwnd_gain(&self) -> f64 {
        match self.phase {
            Bbr3Phase::Startup => 2.77,
            Bbr3Phase::Drain => 0.5,
            Bbr3Phase::ProbeBwDown => 0.9,
            Bbr3Phase::ProbeBwCruise | Bbr3Phase::ProbeBwRefill => 1.0,
            Bbr3Phase::ProbeBwUp => 2.25,
            Bbr3Phase::ProbeRtt => 0.5,
        }
    }

    fn bdp_bytes(&self) -> u64 {
        if self.max_bw_bps <= 0.0 {
            return 32 * self.mtu;
        }
        ((self.max_bw_bps * self.min_rtt.as_secs_f64()) as u64).max(4 * self.mtu)
    }

    fn update_target_cwnd(&mut self) {
        if self.phase == Bbr3Phase::ProbeRtt {
            self.cwnd = 4 * self.mtu;
            return;
        }
        let bdp = self.bdp_bytes();
        let gained = ((bdp as f64) * self.cwnd_gain()) as u64 + 4 * self.mtu;
        // BBRv3 bounds target inflight by 0.85 * inflight_hi headroom and inflight_lo.
        let hi_cap = ((self.inflight_hi as f64) * 0.85) as u64;
        let bound = hi_cap.min(self.inflight_lo).max(4 * self.mtu);
        self.cwnd = gained.min(bound).clamp(4 * self.mtu, 128 * 1024 * 1024);
    }
}

impl Controller for Bbr3Controller {
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        let sample_rtt = rtt.get().max(Duration::from_micros(200));
        if sample_rtt <= self.min_rtt || now.saturating_duration_since(self.min_rtt_stamp) > Duration::from_secs(5) {
            self.min_rtt = sample_rtt;
            self.min_rtt_stamp = now;
        }

        let delivery_dur = now.saturating_duration_since(sent).max(sample_rtt);
        let delivery_rate = (bytes as f64) / delivery_dur.as_secs_f64().max(1e-4);
        if !app_limited || delivery_rate > self.max_bw_bps {
            self.max_bw_bps = self.max_bw_bps.max(delivery_rate);
        } else {
            // Gentle 1% window decay so stale peaks adapt downward on path change.
            self.max_bw_bps *= 0.999;
        }

        self.acked_in_window = self.acked_in_window.saturating_add(bytes);
        self.update_target_cwnd();
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        let phase_age = now.saturating_duration_since(self.phase_entered);

        // Periodic ProbeRtt after 5s without min_rtt refresh.
        if self.phase != Bbr3Phase::ProbeRtt
            && now.saturating_duration_since(self.min_rtt_stamp) > Duration::from_secs(10)
        {
            self.phase = Bbr3Phase::ProbeRtt;
            self.phase_entered = now;
        }

        match self.phase {
            Bbr3Phase::Startup => {
                if phase_age >= self.min_rtt {
                    if self.max_bw_bps >= self.full_bw_baseline * 1.25 {
                        self.full_bw_baseline = self.max_bw_bps;
                        self.full_bw_rounds = 0;
                    } else {
                        self.full_bw_rounds = self.full_bw_rounds.saturating_add(1);
                    }
                    self.phase_entered = now;
                    if self.full_bw_rounds >= 3 {
                        self.phase = Bbr3Phase::Drain;
                    }
                }
            }
            Bbr3Phase::Drain => {
                if in_flight <= self.bdp_bytes() || phase_age >= self.min_rtt * 2 {
                    self.phase = Bbr3Phase::ProbeBwCruise;
                    self.phase_entered = now;
                }
            }
            Bbr3Phase::ProbeBwDown => {
                if in_flight <= self.bdp_bytes() || phase_age >= self.min_rtt {
                    self.phase = Bbr3Phase::ProbeBwCruise;
                    self.phase_entered = now;
                }
            }
            Bbr3Phase::ProbeBwCruise => {
                if phase_age >= (self.min_rtt * 4).max(Duration::from_millis(60)) {
                    self.phase = Bbr3Phase::ProbeBwRefill;
                    self.phase_entered = now;
                }
            }
            Bbr3Phase::ProbeBwRefill => {
                if phase_age >= self.min_rtt {
                    self.inflight_lo = u64::MAX / 2;
                    self.phase = Bbr3Phase::ProbeBwUp;
                    self.phase_entered = now;
                }
            }
            Bbr3Phase::ProbeBwUp => {
                if phase_age >= self.min_rtt * 2 {
                    self.inflight_hi = self.inflight_hi.max(in_flight.max(self.bdp_bytes()));
                    self.phase = Bbr3Phase::ProbeBwDown;
                    self.phase_entered = now;
                }
            }
            Bbr3Phase::ProbeRtt => {
                if phase_age >= Duration::from_millis(200).max(self.min_rtt) {
                    self.min_rtt_stamp = now;
                    self.phase = Bbr3Phase::ProbeBwCruise;
                    self.phase_entered = now;
                }
            }
        }
        self.update_target_cwnd();
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.lost_in_window = self.lost_in_window.saturating_add(lost_bytes);
        let total = self.acked_in_window.saturating_add(self.lost_in_window);

        if is_persistent_congestion {
            self.inflight_lo = (4 * self.mtu).max(self.bdp_bytes() / 2);
            self.cwnd = 4 * self.mtu;
            self.phase = Bbr3Phase::ProbeBwCruise;
            self.phase_entered = now;
            return;
        }

        // BBRv3 2% loss threshold triggers `beta = 0.7` `inflight_lo` / `inflight_hi` ceiling cut.
        if total >= 16 * self.mtu && (self.lost_in_window * 50) > total {
            let cut = ((self.cwnd as f64) * 0.70) as u64;
            self.inflight_lo = cut.max(4 * self.mtu);
            self.inflight_hi = cut.max(self.bdp_bytes());
            if self.phase == Bbr3Phase::Startup || self.phase == Bbr3Phase::ProbeBwUp {
                self.phase = Bbr3Phase::ProbeBwDown;
                self.phase_entered = now;
            }
            self.acked_in_window = 0;
            self.lost_in_window = 0;
        }
        self.update_target_cwnd();
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu).max(1200);
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.cwnd;
        m.pacing_rate = Some((self.max_bw_bps * 8.0) as u64);
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        32 * self.mtu
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
