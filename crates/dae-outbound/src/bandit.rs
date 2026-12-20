// SPDX-License-Identifier: AGPL-3.0-only
//! Passive telemetry-driven Multi-Armed Bandit selectors for `dae-rs` v2.0:
//! - [`DiscountedThompsonArm`]: Non-stationary Normal-Inverse-Gamma conjugate posterior on
//!   log-latency `ln(max(rtt_ms, 0.5))` + Beta-Bernoulli reliability (`45s` half-life decay).
//! - [`Exp3IxState`]: Adversarial online mirror descent (`EXP3-IX`, `gamma_ix = 0.02`,
//!   `eta = 0.15`, discount `0.995`) with implicit exploration.

#![forbid(unsafe_code)]

use std::f64::consts::TAU;

/// Exponential decay half-life for non-stationary Thompson posteriors (`45 s`).
pub const THOMPSON_HALF_LIFE_SECS: f64 = 45.0;
const LOG_RTT_PRIOR_MU0: f64 = 4.382_026_634_673_881; // ln(80.0 ms)
const NIG_KAPPA0: f64 = 1.0;
const NIG_ALPHA0: f64 = 2.0;
const NIG_BETA0: f64 = 0.25;
const REL_ALPHA0: f64 = 2.0;
const REL_BETA0: f64 = 0.2;
const FAILURE_COST_PENALTY_MS: f64 = 1200.0;

/// Fast, deterministic `SplitMix64` PRNG requiring zero external RNG crates or syscalls.
#[derive(Clone, Debug)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    #[inline]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Returns a uniform float strictly inside `(0.0, 1.0)`.
    #[inline]
    pub fn next_f64_open01(&mut self) -> f64 {
        let bits = self.next_u64() >> 11;
        ((bits as f64) + 0.5) * (1.0 / ((1u64 << 53) as f64))
    }

    /// Box–Muller standard normal sample `N(0, 1)`.
    #[inline]
    pub fn sample_standard_normal(&mut self) -> f64 {
        let u1 = self.next_f64_open01();
        let u2 = self.next_f64_open01();
        (-2.0 * u1.ln()).sqrt() * (TAU * u2).cos()
    }

    /// Marsaglia–Tsang Gamma sampler `Gamma(alpha, scale = 1.0)` valid for all `alpha > 0`.
    pub fn sample_gamma(&mut self, alpha: f64) -> f64 {
        let a = alpha.max(1e-3);
        if a < 1.0 {
            let u = self.next_f64_open01();
            return self.sample_gamma(a + 1.0) * u.powf(1.0 / a);
        }
        let d = a - (1.0 / 3.0);
        let c = 1.0 / (9.0 * d).sqrt();
        for _ in 0..64 {
            let z = self.sample_standard_normal();
            let v_root = 1.0 + c * z;
            if v_root <= 0.0 {
                continue;
            }
            let v = v_root * v_root * v_root;
            let u = self.next_f64_open01();
            let z2 = z * z;
            if u < 1.0 - 0.0331 * z2 * z2 {
                return d * v;
            }
            if u.ln() < 0.5 * z2 + d * (1.0 - v + v.ln()) {
                return d * v;
            }
        }
        d.max(1e-3)
    }

    /// Samples `Beta(alpha, beta)` via two independent Gamma draws.
    #[inline]
    pub fn sample_beta(&mut self, alpha: f64, beta: f64) -> f64 {
        let x = self.sample_gamma(alpha.max(1e-3));
        let y = self.sample_gamma(beta.max(1e-3));
        let s = x + y;
        if s <= 0.0 { 0.5 } else { (x / s).clamp(0.0, 1.0) }
    }
}

/// Non-stationary Discounted Thompson Sampling arm combining:
/// - Normal-Inverse-Gamma (NIG) conjugate posterior over log-latency `ln(max(rtt_ms, 0.5))`
/// - Beta-Bernoulli reliability posterior over connection successes vs failures/retransmits
#[derive(Clone, Copy, Debug)]
pub struct DiscountedThompsonArm {
    mu: f64,
    kappa: f64,
    alpha: f64,
    beta: f64,
    rel_alpha: f64,
    rel_beta: f64,
    last_update_ms: u64,
    raw_obs_count: u64,
}

impl Default for DiscountedThompsonArm {
    fn default() -> Self {
        Self::new(0)
    }
}

impl DiscountedThompsonArm {
    pub const fn new(now_ms: u64) -> Self {
        Self {
            mu: LOG_RTT_PRIOR_MU0,
            kappa: NIG_KAPPA0,
            alpha: NIG_ALPHA0,
            beta: NIG_BETA0,
            rel_alpha: REL_ALPHA0,
            rel_beta: REL_BETA0,
            last_update_ms: now_ms,
            raw_obs_count: 0,
        }
    }

    /// Exponentially decays accumulated sufficient statistics back toward the weak prior.
    pub fn decay_to(&mut self, now_ms: u64) {
        if self.last_update_ms == 0 || now_ms <= self.last_update_ms {
            self.last_update_ms = now_ms.max(self.last_update_ms);
            return;
        }
        let dt_secs = ((now_ms - self.last_update_ms) as f64) * 0.001;
        let gamma = 2.0_f64.powf(-dt_secs / THOMPSON_HALF_LIFE_SECS).clamp(0.0, 1.0);
        self.kappa = NIG_KAPPA0 + (self.kappa - NIG_KAPPA0) * gamma;
        self.alpha = NIG_ALPHA0 + (self.alpha - NIG_ALPHA0) * gamma;
        self.beta = NIG_BETA0 + (self.beta - NIG_BETA0) * gamma;
        self.rel_alpha = REL_ALPHA0 + (self.rel_alpha - REL_ALPHA0) * gamma;
        self.rel_beta = REL_BETA0 + (self.rel_beta - REL_BETA0) * gamma;
        self.last_update_ms = now_ms;
    }

    /// Updates posterior statistics from passive TCP/QUIC socket telemetry or a dial outcome.
    pub fn observe_passive(
        &mut self,
        now_ms: u64,
        rtt_ms: Option<f64>,
        retrans_delta: u64,
        ok_delta: u64,
        err_delta: u64,
    ) {
        self.decay_to(now_ms);

        if let Some(raw_rtt) = rtt_ms
            && raw_rtt.is_finite()
            && raw_rtt >= 0.0
        {
            let retrans_pen = 1.0 + 0.15 * (retrans_delta.min(8) as f64);
            let y = (raw_rtt.max(0.5) * retrans_pen).ln();
            let k_old = self.kappa;
            let k_new = (k_old + 1.0).min(256.0);
            let mu_old = self.mu;
            let diff = y - mu_old;
            self.mu = (k_old * mu_old + y) / k_new;
            self.kappa = k_new;
            self.alpha = (self.alpha + 0.5).min(128.0);
            self.beta = (self.beta + 0.5 * (k_old * diff * diff) / k_new).min(64.0);
            self.raw_obs_count = self.raw_obs_count.saturating_add(1);
        }

        if ok_delta > 0 {
            self.rel_alpha = (self.rel_alpha + (ok_delta.min(16) as f64)).min(128.0);
            self.raw_obs_count = self.raw_obs_count.saturating_add(ok_delta);
        }
        let bad = err_delta.saturating_add(retrans_delta);
        if bad > 0 {
            let weight = if err_delta > 0 {
                (err_delta.min(16) as f64) * 1.5 + (retrans_delta.min(8) as f64) * 0.35
            } else {
                (retrans_delta.min(8) as f64) * 0.35
            };
            self.rel_beta = (self.rel_beta + weight).min(128.0);
            self.raw_obs_count = self.raw_obs_count.saturating_add(err_delta);
        }
    }

    /// Draws one Thompson sample of effective expected cost (`ms`), lower is better.
    pub fn sample_cost_ms(
        &mut self,
        now_ms: u64,
        add_latency_ms: i64,
        rng: &mut SplitMix64,
    ) -> f64 {
        self.decay_to(now_ms);
        let rate = self.beta.max(1e-4);
        let precision = (rng.sample_gamma(self.alpha.max(0.5)) / rate).max(1e-3);
        let stddev = 1.0 / (self.kappa.max(0.5) * precision).sqrt();
        let sampled_mu = (self.mu + stddev * rng.sample_standard_normal()).clamp(-1.0, 9.0);
        let sampled_rtt_ms = (sampled_mu.exp() + (add_latency_ms as f64)).max(0.5);
        let p_ok = rng.sample_beta(self.rel_alpha, self.rel_beta);
        let unreliability = 1.0 - p_ok;
        sampled_rtt_ms + FAILURE_COST_PENALTY_MS * unreliability * unreliability
    }

    #[inline]
    pub fn posterior_mean_ms(&self) -> f64 {
        self.mu.exp()
    }

    #[inline]
    pub fn posterior_reliability(&self) -> f64 {
        let s = self.rel_alpha + self.rel_beta;
        if s <= 0.0 { 1.0 } else { self.rel_alpha / s }
    }

    #[inline]
    pub fn is_likely_alive(&self) -> bool {
        self.posterior_reliability() > 0.25
    }

    #[inline]
    pub fn effective_observations(&self) -> f64 {
        (self.kappa - NIG_KAPPA0).max(0.0)
    }

    #[inline]
    pub fn has_any_observation(&self) -> bool {
        self.raw_obs_count > 0
    }
}

/// Adversarial `EXP3-IX` online mirror descent arm state.
#[derive(Clone, Debug)]
pub struct Exp3IxState {
    pub cumulative_loss: Vec<f64>,
    pub last_probs: Vec<f64>,
    pub gamma_ix: f64,
    pub eta: f64,
    pub discount: f64,
}

impl Exp3IxState {
    pub fn new(num_arms: usize) -> Self {
        let n = num_arms.max(1);
        Self {
            cumulative_loss: vec![0.0; n],
            last_probs: vec![1.0 / (n as f64); n],
            gamma_ix: 0.02,
            eta: 0.15,
            discount: 0.995,
        }
    }

    /// Samples an arm index proportional to `exp(-eta * (L_i - min L))`.
    pub fn sample_arm(&mut self, rng: &mut SplitMix64) -> usize {
        let n = self.cumulative_loss.len();
        if n <= 1 {
            return 0;
        }
        let min_loss = self
            .cumulative_loss
            .iter()
            .copied()
            .fold(f64::INFINITY, f64::min);
        let mut weights = Vec::with_capacity(n);
        let mut total = 0.0;
        for &l in &self.cumulative_loss {
            let w = (-self.eta * (l - min_loss)).exp();
            weights.push(w);
            total += w;
        }
        if total <= 0.0 || !total.is_finite() {
            let p = 1.0 / (n as f64);
            self.last_probs.fill(p);
            return (rng.next_u64() as usize) % n;
        }
        for (slot, &w) in self.last_probs.iter_mut().zip(weights.iter()) {
            *slot = w / total;
        }
        let u = rng.next_f64_open01();
        let mut acc = 0.0;
        for (idx, &p) in self.last_probs.iter().enumerate() {
            acc += p;
            if u <= acc {
                return idx;
            }
        }
        n - 1
    }

    /// Applies one discounted importance-weighted `EXP3-IX` loss update (`loss` in `[0, 1]`).
    pub fn update(&mut self, arm_idx: usize, loss: f64) {
        if arm_idx >= self.cumulative_loss.len() {
            return;
        }
        let bounded = loss.clamp(0.0, 1.0);
        for l in &mut self.cumulative_loss {
            *l *= self.discount;
        }
        let p = self.last_probs.get(arm_idx).copied().unwrap_or(1.0);
        let est_loss = bounded / (p + self.gamma_ix);
        self.cumulative_loss[arm_idx] += est_loss;
    }

    /// Converts `(rtt_ms, add_latency_ms, failed, retrans_delta)` into a bounded `[0, 1]` loss.
    #[inline]
    pub fn loss_from_feedback(
        rtt_ms: Option<f64>,
        add_latency_ms: i64,
        failed: bool,
        retrans_delta: u64,
    ) -> f64 {
        if failed {
            return 1.0;
        }
        let rtt_term = rtt_ms.map_or(0.25, |r| ((r + add_latency_ms as f64).max(0.0) / 1000.0).min(0.85));
        let retrans_term = (retrans_delta.min(8) as f64) * 0.05;
        (rtt_term + retrans_term).clamp(0.0, 1.0)
    }
}
