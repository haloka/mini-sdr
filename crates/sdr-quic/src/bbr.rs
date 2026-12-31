use std::any::Any;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;

/// Hard upper bound for relay-capped congestion window (`896 KiB`, preserving >= 128 KiB headroom
/// inside the 1 MiB directional burst bucket).
pub const RELAY_CWND_HARD_CAP_BYTES: u64 = 896 * 1024;
const DIRECT_CWND_CAP_BYTES: u64 = 16 * 1024 * 1024;
const DIRECT_LAN_MIN_CWND_BYTES: u64 = 64 * 1024;
const DEFAULT_MIN_CWND_BYTES: u64 = 24 * 1024;
const BBR_WINDOW_ROUNDS: usize = 10;
const PROBE_BW_CYCLE_LEN: u8 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BbrPhase {
    Startup = 0,
    Drain = 1,
    ProbeBwProbeUp = 2,
    ProbeBwProbeDown = 3,
    ProbeBwCruise = 4,
}

impl BbrPhase {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Startup,
            1 => Self::Drain,
            2 => Self::ProbeBwProbeUp,
            3 => Self::ProbeBwProbeDown,
            _ => Self::ProbeBwCruise,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SdrBbrSnapshot {
    pub b_max_bps: u64,
    pub min_rtt_us: u64,
    pub srtt_us: u64,
    pub cwnd_bytes: u64,
    pub in_flight_bytes: u64,
    pub loss_rate_ppm: u64,
    pub phase: BbrPhase,
    pub has_rtt_sample: bool,
}

/// Lock-free telemetry bridge shared between `SdrBbrController` and `sdr-media-rc` video pacer.
#[derive(Debug)]
pub struct SdrBbrSharedState {
    b_max_bps: AtomicU64,
    min_rtt_us: AtomicU64,
    srtt_us: AtomicU64,
    cwnd_bytes: AtomicU64,
    in_flight_bytes: AtomicU64,
    loss_rate_ppm: AtomicU64,
    phase: AtomicU8,
    has_rtt_sample: AtomicBool,
    /// Set by `sdr-media-rc` video/probe pacer: `true` only when the application pacer queue is
    /// genuinely empty (static desktop / no pending frames). Combined with `quinn_app_limited`
    /// via logical conjunction (`app_pacer_queue_empty && quinn_app_limited`).
    app_pacer_queue_empty: AtomicBool,
}

impl SdrBbrSharedState {
    #[must_use]
    pub fn new(initial_bw_bps: u64, initial_rtt: Duration, initial_cwnd: u64) -> Self {
        Self {
            b_max_bps: AtomicU64::new(initial_bw_bps),
            min_rtt_us: AtomicU64::new(initial_rtt.as_micros().max(1_000) as u64),
            srtt_us: AtomicU64::new(initial_rtt.as_micros().max(1_000) as u64),
            cwnd_bytes: AtomicU64::new(initial_cwnd),
            in_flight_bytes: AtomicU64::new(0),
            loss_rate_ppm: AtomicU64::new(0),
            phase: AtomicU8::new(BbrPhase::Startup as u8),
            has_rtt_sample: AtomicBool::new(false),
            app_pacer_queue_empty: AtomicBool::new(true),
        }
    }

    pub fn set_app_pacer_queue_empty(&self, empty: bool) {
        self.app_pacer_queue_empty.store(empty, Ordering::Relaxed);
    }

    #[must_use]
    pub fn app_pacer_queue_empty(&self) -> bool {
        self.app_pacer_queue_empty.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn snapshot(&self) -> SdrBbrSnapshot {
        SdrBbrSnapshot {
            b_max_bps: self.b_max_bps.load(Ordering::Relaxed),
            min_rtt_us: self.min_rtt_us.load(Ordering::Relaxed),
            srtt_us: self.srtt_us.load(Ordering::Relaxed),
            cwnd_bytes: self.cwnd_bytes.load(Ordering::Relaxed),
            in_flight_bytes: self.in_flight_bytes.load(Ordering::Relaxed),
            loss_rate_ppm: self.loss_rate_ppm.load(Ordering::Relaxed),
            phase: BbrPhase::from_u8(self.phase.load(Ordering::Relaxed)),
            has_rtt_sample: self.has_rtt_sample.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone, Debug)]
pub struct SdrBbrConfig {
    pub is_direct_lan: bool,
    pub is_relay_capped: bool,
    pub initial_bw_bps: u64,
    pub initial_rtt: Duration,
    pub max_ack_delay: Duration,
    pub leg_rate_cap_bps: Option<u64>,
    pub leg_burst_bytes: Option<u64>,
    pub shared: Arc<SdrBbrSharedState>,
}

impl SdrBbrConfig {
    #[must_use]
    pub fn direct_lan() -> Self {
        let init_bw = 25_000_000 / 8; // 25 Mbps seed
        let init_rtt = Duration::from_millis(2);
        let init_cwnd = 128 * 1024;
        Self {
            is_direct_lan: true,
            is_relay_capped: false,
            initial_bw_bps: init_bw,
            initial_rtt: init_rtt,
            max_ack_delay: Duration::from_millis(2),
            leg_rate_cap_bps: None,
            leg_burst_bytes: None,
            shared: Arc::new(SdrBbrSharedState::new(init_bw, init_rtt, init_cwnd)),
        }
    }

    #[must_use]
    pub fn direct_wan_or_overlay() -> Self {
        let init_bw = 8_000_000 / 8; // 8 Mbps seed
        let init_rtt = Duration::from_millis(25);
        let init_cwnd = 64 * 1024;
        Self {
            is_direct_lan: false,
            is_relay_capped: false,
            initial_bw_bps: init_bw,
            initial_rtt: init_rtt,
            max_ack_delay: Duration::from_millis(5),
            leg_rate_cap_bps: None,
            leg_burst_bytes: None,
            shared: Arc::new(SdrBbrSharedState::new(init_bw, init_rtt, init_cwnd)),
        }
    }

    #[must_use]
    pub fn relay_capped(leg_rate_cap_bps: u64, leg_burst_bytes: u64) -> Self {
        let init_bw = (leg_rate_cap_bps * 90 / 100).max(1_000_000);
        let init_rtt = Duration::from_millis(40);
        let init_cwnd = 256 * 1024;
        Self {
            is_direct_lan: false,
            is_relay_capped: true,
            initial_bw_bps: init_bw,
            initial_rtt: init_rtt,
            max_ack_delay: Duration::from_millis(8),
            leg_rate_cap_bps: Some(leg_rate_cap_bps),
            leg_burst_bytes: Some(leg_burst_bytes),
            shared: Arc::new(SdrBbrSharedState::new(init_bw, init_rtt, init_cwnd)),
        }
    }

    #[must_use]
    pub fn control_low_power() -> Self {
        let init_bw = 512 * 1024;
        let init_rtt = Duration::from_millis(30);
        let init_cwnd = 32 * 1024;
        Self {
            is_direct_lan: false,
            is_relay_capped: true,
            initial_bw_bps: init_bw,
            initial_rtt: init_rtt,
            max_ack_delay: Duration::from_millis(15),
            leg_rate_cap_bps: Some(2 * 1024 * 1024),
            leg_burst_bytes: Some(512 * 1024),
            shared: Arc::new(SdrBbrSharedState::new(init_bw, init_rtt, init_cwnd)),
        }
    }
}

impl ControllerFactory for SdrBbrConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(SdrBbrController::new((*self).clone(), now, current_mtu))
    }
}

/// Custom Little's-Law-compliant BBR congestion controller for `mini-sdr`:
/// - Standard window `clamp(ceil(g_cwnd * B_max * max(min_rtt, 1ms)) + W_ack_aggr, W_min, W_cap)`
/// - Relay hard cap `W_relay_cap <= 896 KiB`
/// - Dual-queue conjunction `is_round_app_limited = app_pacer_queue_empty && quinn_app_limited`
/// - Zero `200 ms ProbeRtt` stall; no multiplicative cwnd collapse on non-persistent random loss.
#[derive(Clone, Debug)]
pub struct SdrBbrController {
    cfg: SdrBbrConfig,
    mtu: u64,
    phase: BbrPhase,
    cycle_idx: u8,
    round_count: u64,
    startup_full_rounds: u8,
    startup_last_bw: f64,
    bw_samples: VecDeque<(u64, f64)>, // (round_id, bytes_per_sec)
    b_max_bps: f64,
    min_rtt: Duration,
    srtt: Duration,
    has_rtt_sample: bool,
    min_rtt_stamp: Instant,
    // Per-round delivery tracking
    last_sent_pkt: u64,
    round_start: Instant,
    round_next_pkt: u64,
    round_acked_bytes: u64,
    round_lost_bytes: u64,
    ewma_loss_rate: f64,
    round_any_non_app_limited: bool,
    low_bw_non_app_rounds: u8,
    cwnd: u64,
}

impl SdrBbrController {
    #[must_use]
    pub fn new(cfg: SdrBbrConfig, now: Instant, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu).max(1200);
        let init_bw = cfg.initial_bw_bps.max(64 * 1024) as f64;
        let mut ctrl = Self {
            mtu,
            phase: BbrPhase::Startup,
            cycle_idx: 0,
            round_count: 0,
            startup_full_rounds: 0,
            startup_last_bw: init_bw,
            bw_samples: VecDeque::with_capacity(BBR_WINDOW_ROUNDS + 2),
            b_max_bps: init_bw,
            min_rtt: cfg.initial_rtt.max(Duration::from_millis(1)),
            srtt: cfg.initial_rtt.max(Duration::from_millis(1)),
            has_rtt_sample: false,
            min_rtt_stamp: now,
            last_sent_pkt: 0,
            round_start: now,
            round_next_pkt: 0,
            round_acked_bytes: 0,
            round_lost_bytes: 0,
            ewma_loss_rate: 0.0,
            round_any_non_app_limited: false,
            low_bw_non_app_rounds: 0,
            cwnd: 64 * 1024,
            cfg,
        };
        ctrl.bw_samples.push_back((0, init_bw));
        ctrl.recompute_window();
        ctrl
    }

    fn cwnd_gain(&self) -> f64 {
        match self.phase {
            BbrPhase::Startup => {
                if self.cfg.is_relay_capped {
                    2.0
                } else {
                    2.89
                }
            }
            BbrPhase::Drain => 1.0,
            BbrPhase::ProbeBwProbeUp => {
                if self.cfg.is_relay_capped {
                    2.0
                } else {
                    2.25
                }
            }
            BbrPhase::ProbeBwProbeDown | BbrPhase::ProbeBwCruise => {
                if self.cfg.is_relay_capped {
                    1.75
                } else {
                    2.0
                }
            }
        }
    }

    fn w_min(&self) -> u64 {
        if self.cfg.is_direct_lan {
            DIRECT_LAN_MIN_CWND_BYTES
        } else {
            (16 * self.mtu).max(DEFAULT_MIN_CWND_BYTES)
        }
    }

    fn w_cap(&self) -> u64 {
        if self.cfg.is_relay_capped {
            let leg_cap = self.cfg.leg_rate_cap_bps.unwrap_or(4 * 1024 * 1024) as f64;
            let burst = self.cfg.leg_burst_bytes.unwrap_or(1024 * 1024);
            let rtt_floor = self.min_rtt.as_secs_f64().max(0.040);
            let by_bdp = (2.0 * leg_cap * rtt_floor).ceil() as u64 + 64 * 1024;
            let by_burst = burst.saturating_sub(128 * 1024).max(self.w_min());
            by_bdp.min(by_burst).min(RELAY_CWND_HARD_CAP_BYTES)
        } else {
            DIRECT_CWND_CAP_BYTES
        }
    }

    fn recompute_window(&mut self) {
        let min_rtt_s = self.min_rtt.as_secs_f64().max(0.001);
        let max_ack_delay_s = self.cfg.max_ack_delay.as_secs_f64();
        let bdp_min = self.b_max_bps * min_rtt_s;
        let w_ack_aggr = ((2.0 * self.b_max_bps * max_ack_delay_s).ceil() as u64).min(12 * self.mtu);
        let w_raw = ((self.cwnd_gain() * bdp_min).ceil() as u64).saturating_add(w_ack_aggr);
        let w_min = self.w_min();
        let w_cap = self.w_cap().max(w_min);
        self.cwnd = w_raw.clamp(w_min, w_cap);
        self.publish_shared();
    }

    fn publish_shared(&self) {
        self.cfg
            .shared
            .b_max_bps
            .store(self.b_max_bps.max(1.0) as u64, Ordering::Relaxed);
        self.cfg
            .shared
            .min_rtt_us
            .store(self.min_rtt.as_micros().max(100) as u64, Ordering::Relaxed);
        self.cfg
            .shared
            .srtt_us
            .store(self.srtt.as_micros().max(100) as u64, Ordering::Relaxed);
        self.cfg.shared.cwnd_bytes.store(self.cwnd, Ordering::Relaxed);
        self.cfg
            .shared
            .loss_rate_ppm
            .store((self.ewma_loss_rate.clamp(0.0, 0.5) * 1_000_000.0) as u64, Ordering::Relaxed);
        self.cfg
            .shared
            .phase
            .store(self.phase as u8, Ordering::Relaxed);
        self.cfg
            .shared
            .has_rtt_sample
            .store(self.has_rtt_sample, Ordering::Relaxed);
    }

    fn record_bw_sample(&mut self, sample_bps: f64, is_round_app_limited: bool) {
        if !sample_bps.is_finite() || sample_bps <= 0.0 {
            return;
        }
        // Cap absurd single-tick clock jitter spikes on loopback.
        let max_sane = if self.cfg.is_relay_capped {
            self.cfg.leg_rate_cap_bps.unwrap_or(4 * 1024 * 1024) as f64 * 1.15
        } else {
            1_250_000_000.0 // 10 Gbps ceiling
        };
        let sample = sample_bps.min(max_sane);

        if is_round_app_limited {
            // App-limited round: ONLY ratchet upward; freeze 10-RTT window aging!
            if sample > self.b_max_bps {
                self.b_max_bps = sample;
                self.bw_samples.push_back((self.round_count, sample));
                if self.bw_samples.len() > BBR_WINDOW_ROUNDS {
                    self.bw_samples.pop_front();
                }
            }
            self.low_bw_non_app_rounds = 0;
            return;
        }

        // Non-app-limited round: advance round counter & 10-RTT max filter.
        self.round_count = self.round_count.saturating_add(1);

        // Fast shallow-queue step-down detector (e.g., 100 -> 10 Mbps shallow 32 KiB buffer):
        // Trigger ONLY after Startup (never during TLS handshake / Startup ramp!) and require
        // >= 4 consecutive severely depressed non-app-limited rounds (< 0.40 * B_max) so a short
        // 25 ms CTMC G-E burst (2-3 rounds on LAN) NEVER collapses B_max/cwnd, while a real
        // bandwidth cliff converges in <= 100 ms!
        let had_severe_cliff = self.phase != BbrPhase::Startup && sample < self.b_max_bps * 0.40;
        if had_severe_cliff {
            self.low_bw_non_app_rounds = self.low_bw_non_app_rounds.saturating_add(1);
            if self.low_bw_non_app_rounds >= 4 {
                self.bw_samples.clear();
                self.low_bw_non_app_rounds = 0;
            }
        } else {
            self.low_bw_non_app_rounds = 0;
        }

        let prev_b_max = self.b_max_bps;
        self.bw_samples.push_back((self.round_count, sample));
        while let Some(&(r, _)) = self.bw_samples.front() {
            if self.round_count.saturating_sub(r) >= BBR_WINDOW_ROUNDS as u64 {
                self.bw_samples.pop_front();
            } else {
                break;
            }
        }
        self.b_max_bps = self
            .bw_samples
            .iter()
            .map(|&(_, bw)| bw)
            .fold(sample, f64::max);

        // Shallow-buffer queue-overflow guard: enter Drain ONLY when BOTH standing queue is
        // elevated (srtt > 1.45 * min_rtt) AND queue-induced drops occurred (distinguishing real
        // shallow-buffer overflow from both zero-loss ProbeUp bursts and zero-queue random loss).
        let standing_queue = self.has_rtt_sample
            && self.min_rtt >= Duration::from_millis(5)
            && self.srtt > self.min_rtt.mul_f64(1.45)
            && (self.round_lost_bytes > 0 || self.ewma_loss_rate > 0.005);

        // BBRv3 ProbeBW_UP continuation: when a ProbeUp round observes genuine >= 1.15x delivery
        // rate growth with zero loss and no RTT queue inflation, keep probing upward immediately
        // instead of stalling 6 Cruise rounds so step-ups (e.g. 10 -> 50 Mbps) converge in < 1 s.
        let probe_up_grew = self.phase == BbrPhase::ProbeBwProbeUp
            && self.round_lost_bytes == 0
            && !standing_queue
            && self.srtt <= self.min_rtt.mul_f64(1.30)
            && self.b_max_bps >= prev_b_max * 1.15;

        // Phase state machine
        match self.phase {
            BbrPhase::Startup => {
                if standing_queue {
                    self.phase = BbrPhase::Drain;
                } else if self.b_max_bps >= self.startup_last_bw * 1.25 {
                    self.startup_last_bw = self.b_max_bps;
                    self.startup_full_rounds = 0;
                } else {
                    self.startup_full_rounds = self.startup_full_rounds.saturating_add(1);
                    if self.startup_full_rounds >= 3 {
                        self.phase = BbrPhase::Drain;
                    }
                }
            }
            BbrPhase::Drain => {
                if !standing_queue {
                    self.phase = BbrPhase::ProbeBwCruise;
                    self.cycle_idx = 2;
                }
            }
            BbrPhase::ProbeBwProbeUp | BbrPhase::ProbeBwProbeDown | BbrPhase::ProbeBwCruise => {
                if standing_queue {
                    self.phase = BbrPhase::Drain;
                    self.cycle_idx = 1;
                } else if probe_up_grew {
                    self.cycle_idx = 0;
                    self.phase = BbrPhase::ProbeBwProbeUp;
                } else {
                    self.cycle_idx = (self.cycle_idx + 1) % PROBE_BW_CYCLE_LEN;
                    self.phase = match self.cycle_idx {
                        0 => BbrPhase::ProbeBwProbeUp,
                        1 => BbrPhase::ProbeBwProbeDown,
                        _ => BbrPhase::ProbeBwCruise,
                    };
                }
            }
        }
    }
}

impl Controller for SdrBbrController {
    fn on_sent(&mut self, _now: Instant, _bytes: u64, last_packet_number: u64) {
        self.last_sent_pkt = self.last_sent_pkt.max(last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        let sample_rtt = now
            .saturating_duration_since(sent)
            .max(Duration::from_micros(200));
        let cur_rtt = rtt.get().max(Duration::from_micros(200));
        self.srtt = cur_rtt;
        if !self.has_rtt_sample || sample_rtt <= self.min_rtt {
            self.min_rtt = sample_rtt;
            self.min_rtt_stamp = now;
            self.has_rtt_sample = true;
        } else if now.saturating_duration_since(self.min_rtt_stamp) > Duration::from_secs(30) {
            // Passive gentle min_rtt drift tracking without any 200ms ProbeRtt stall!
            self.min_rtt = sample_rtt;
            self.min_rtt_stamp = now;
        }

        self.round_acked_bytes = self.round_acked_bytes.saturating_add(bytes);
        let app_empty = self.cfg.shared.app_pacer_queue_empty();
        if !(app_empty && app_limited) {
            self.round_any_non_app_limited = true;
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.cfg
            .shared
            .in_flight_bytes
            .store(in_flight, Ordering::Relaxed);
        let app_empty = self.cfg.shared.app_pacer_queue_empty();
        if !(app_empty && app_limited) {
            self.round_any_non_app_limited = true;
        }

        let elapsed = now.saturating_duration_since(self.round_start);
        let min_round_dur = self.srtt.max(Duration::from_millis(8));
        let pkt_boundary = largest_packet_num_acked
            .is_some_and(|p| p >= self.round_next_pkt && self.round_next_pkt > 0);

        if (pkt_boundary && elapsed >= Duration::from_millis(2)) || elapsed >= min_round_dur {
            if self.round_acked_bytes > 0 {
                let total_b = (self.round_acked_bytes + self.round_lost_bytes) as f64;
                let sample_loss = (self.round_lost_bytes as f64) / total_b.max(1.0);
                // On fixed-cap relay legs, decay EWMA loss faster once a transient 25 ms burst ends
                // so encoder RC recovers within ~160 ms instead of staying throttled for 2-3 s.
                let alpha = if self.cfg.is_relay_capped && sample_loss < self.ewma_loss_rate {
                    0.30
                } else {
                    0.15
                };
                self.ewma_loss_rate =
                    self.ewma_loss_rate * (1.0 - alpha) + sample_loss * alpha;
                let eff_elapsed_s = elapsed.max(Duration::from_micros(500)).as_secs_f64();
                let delivery_rate = (self.round_acked_bytes as f64) / eff_elapsed_s;
                let is_round_app_limited = !self.round_any_non_app_limited;
                self.record_bw_sample(delivery_rate, is_round_app_limited);
            }
            self.round_start = now;
            self.round_next_pkt = self.last_sent_pkt.saturating_add(1);
            self.round_acked_bytes = 0;
            self.round_lost_bytes = 0;
            self.round_any_non_app_limited = false;
        } else if self.cfg.is_direct_lan
            && self.phase == BbrPhase::Startup
            && self.round_acked_bytes >= 32 * 1024
            && elapsed >= Duration::from_millis(1)
        {
            // Fast LAN startup ramp before full round completes (strictly DirectLan only so
            // compressed relay ACK bursts can never spike relay B_max / pacing_rate above leg cap).
            let rate = (self.round_acked_bytes as f64) / elapsed.as_secs_f64();
            if rate > self.b_max_bps {
                self.b_max_bps = rate.min(1_250_000_000.0);
            }
        }
        self.recompute_window();
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.round_lost_bytes = self.round_lost_bytes.saturating_add(lost_bytes);
        let queue_induced = self.has_rtt_sample
            && self.min_rtt >= Duration::from_millis(5)
            && self.srtt > self.min_rtt.mul_f64(1.45);
        if is_persistent_congestion {
            self.b_max_bps = (self.b_max_bps * 0.5).max(128.0 * 1024.0);
            self.bw_samples.clear();
            self.bw_samples.push_back((self.round_count, self.b_max_bps));
            self.round_start = now;
            self.round_acked_bytes = 0;
            self.round_lost_bytes = 0;
            self.recompute_window();
        } else if queue_induced && self.phase != BbrPhase::Startup {
            // Queue-overflow drop (srtt elevated >30% over min_rtt): drain standing queue
            // cleanly without collapsing random-loss links (where srtt ~= min_rtt).
            self.phase = BbrPhase::Drain;
            self.recompute_window();
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu).max(1200);
        self.recompute_window();
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.cwnd;
        let pacing_bps = if let Some(cap) = self.cfg.leg_rate_cap_bps {
            self.b_max_bps.min(cap as f64)
        } else {
            self.b_max_bps
        };
        m.pacing_rate = Some((pacing_bps * 8.0) as u64);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdr_bbr_probe_up_accelerates_on_lossless_step_up_and_exits_on_plateau_or_loss() {
        let t0 = Instant::now();
        let cfg = SdrBbrConfig::direct_wan_or_overlay();
        let mut bbr = SdrBbrController::new(cfg, t0, 1200);
        bbr.has_rtt_sample = true;
        bbr.min_rtt = Duration::from_millis(20);
        bbr.srtt = Duration::from_millis(20);

        // Stabilize at 10 Mbps (1.25 MB/s) until ProbeBwProbeUp is entered
        for _ in 0..16 {
            bbr.round_lost_bytes = 0;
            bbr.record_bw_sample(1_250_000.0, false);
            bbr.recompute_window();
            if bbr.phase == BbrPhase::ProbeBwProbeUp {
                break;
            }
        }
        assert_eq!(bbr.phase, BbrPhase::ProbeBwProbeUp);

        // Step-up: lossless >= 1.15x growth with flat RTT MUST stay in ProbeBwProbeUp!
        bbr.round_lost_bytes = 0;
        bbr.record_bw_sample(1_800_000.0, false);
        assert_eq!(bbr.phase, BbrPhase::ProbeBwProbeUp);

        bbr.round_lost_bytes = 0;
        bbr.record_bw_sample(2_600_000.0, false);
        assert_eq!(bbr.phase, BbrPhase::ProbeBwProbeUp);

        // Plateau (< 1.15x growth) MUST exit ProbeBwProbeUp into ProbeBwProbeDown
        bbr.round_lost_bytes = 0;
        bbr.record_bw_sample(2_700_000.0, false);
        assert_eq!(bbr.phase, BbrPhase::ProbeBwProbeDown);

        // Re-enter ProbeBwProbeUp, then verify any packet loss immediately exits ProbeUp
        for _ in 0..10 {
            bbr.round_lost_bytes = 0;
            bbr.record_bw_sample(2_700_000.0, false);
            if bbr.phase == BbrPhase::ProbeBwProbeUp {
                break;
            }
        }
        assert_eq!(bbr.phase, BbrPhase::ProbeBwProbeUp);
        bbr.round_lost_bytes = 1200;
        bbr.record_bw_sample(3_500_000.0, false);
        assert_eq!(bbr.phase, BbrPhase::ProbeBwProbeDown);
    }

    #[test]
    fn sdr_bbr_relay_capped_startup_never_overshoots_leg_cap_on_ack_burst() {
        let t0 = Instant::now();
        let leg_cap = 4 * 1024 * 1024_u64;
        let cfg = SdrBbrConfig::relay_capped(leg_cap, 1024 * 1024);
        let mut bbr = SdrBbrController::new(cfg, t0, 1200);
        bbr.has_rtt_sample = true;
        bbr.min_rtt = Duration::from_millis(40);
        bbr.srtt = Duration::from_millis(40);
        bbr.round_acked_bytes = 64 * 1024;

        // Simulate compressed 2 ms ACK burst during Startup (32 MiB/s instantaneous rate):
        // relay-capped Startup MUST ignore the LAN-only fast ramp and cap pacing_rate at leg_cap.
        bbr.on_end_acks(t0 + Duration::from_millis(2), 120 * 1024, false, Some(10));
        assert!(
            bbr.b_max_bps <= (leg_cap as f64) * 1.15,
            "relay startup b_max_bps={} must stay bounded near leg_cap={leg_cap}",
            bbr.b_max_bps
        );
        let pacing_bits_per_sec = bbr.metrics().pacing_rate.expect("pacing_rate present");
        assert!(
            pacing_bits_per_sec <= leg_cap * 8,
            "relay pacing_rate={pacing_bits_per_sec} must not exceed leg_cap*8={}",
            leg_cap * 8
        );
    }
}
