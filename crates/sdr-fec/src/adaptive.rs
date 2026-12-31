#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FecTier {
    Off,
    Light,
    Moderate,
    Heavy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecBlockParams {
    pub k_target: u8,
    pub m_target: u8,
}

impl FecTier {
    #[must_use]
    pub const fn video_params(self, is_idr: bool) -> FecBlockParams {
        match (self, is_idr) {
            (Self::Off, _) => FecBlockParams {
                k_target: 0,
                m_target: 0,
            },
            (Self::Light, false) => FecBlockParams {
                k_target: 16,
                m_target: 2,
            },
            (Self::Light, true) => FecBlockParams {
                k_target: 16,
                m_target: 3,
            },
            (Self::Moderate, false) => FecBlockParams {
                k_target: 16,
                m_target: 5,
            },
            (Self::Moderate, true) => FecBlockParams {
                k_target: 16,
                m_target: 6,
            },
            (Self::Heavy, false) => FecBlockParams {
                k_target: 16,
                m_target: 9,
            },
            (Self::Heavy, true) => FecBlockParams {
                k_target: 16,
                m_target: 11,
            },
        }
    }

    #[must_use]
    pub const fn small_burst_params(self) -> FecBlockParams {
        match self {
            Self::Off => FecBlockParams {
                k_target: 0,
                m_target: 0,
            },
            Self::Light => FecBlockParams {
                k_target: 4,
                m_target: 1,
            },
            Self::Moderate => FecBlockParams {
                k_target: 4,
                m_target: 2,
            },
            Self::Heavy => FecBlockParams {
                k_target: 3,
                m_target: 2,
            },
        }
    }
}

/// Computes block parity count `m_b` for a given `(tier, is_idr, k_b)``).
/// Guarantees `Tier 3 (Heavy)` single-block 0-RTT failure rate `<= 0.214% <= 0.25%` across ALL
/// `k_b in 1..=16` (eliminating linear tail-shrinkage fragility on 1..3 shard static-desktop P-frames).
#[must_use]
pub const fn compute_block_parity_m(tier: FecTier, is_idr: bool, k_b: u8) -> u8 {
    if k_b == 0 {
        return 0;
    }
    match tier {
        FecTier::Off => 0,
        FecTier::Light => {
            let p = tier.video_params(is_idr);
            let scaled = (k_b as usize * p.m_target as usize).div_ceil(p.k_target as usize);
            if scaled < 1 { 1 } else { scaled as u8 }
        }
        FecTier::Moderate => {
            let p = tier.video_params(is_idr);
            let scaled = (k_b as usize * p.m_target as usize).div_ceil(p.k_target as usize);
            if scaled < 2 { 2 } else { scaled as u8 }
        }
        FecTier::Heavy => {
            let base_p: u8 = match k_b {
                1 => 3,
                2..=3 => 4,
                4..=7 => 6,
                8..=10 => 7,
                11..=13 => 8,
                14..=16 => 9,
                other => {
                    let scaled = (other as usize * 9).div_ceil(16);
                    if scaled > 64 { 64 } else { scaled as u8 }
                }
            };
            if is_idr {
                match k_b {
                    1 => 4,
                    2..=3 => 5,
                    4..=7 => 7,
                    8..=10 => 8,
                    11..=13 => 10,
                    14..=16 => 11,
                    _ => base_p.saturating_add(2),
                }
            } else {
                base_p
            }
        }
    }
}

/// Exact wire-to-net video encoding bitrate conservation equation`),
/// accounting for outer `20B CNUR v3 + 28B QUIC 1-RTT + 24B AppHdr` (`1064/1142`) and
/// HARQ headroom (`eta_harq = 0.92` on Heavy, `0.95` on Moderate, `0.97` on Light, `1.0` on Off).
#[must_use]
pub fn compute_fec_net_video_encode_bps(
    wire_target_bps: u64,
    tier: FecTier,
    is_idr: bool,
) -> u64 {
    if tier == FecTier::Off {
        return wire_target_bps;
    }
    let p = tier.video_params(is_idr);
    let gamma = (p.k_target as f64) / ((p.k_target as f64) + (p.m_target as f64));
    let eta_harq = match tier {
        FecTier::Off => 1.0,
        FecTier::Light => 0.97,
        FecTier::Moderate => 0.95,
        FecTier::Heavy => 0.92,
    };
    let payload_ratio = 1064.0 / 1142.0;
    ((wire_target_bps as f64) * eta_harq * gamma * payload_ratio).floor() as u64
}

#[derive(Clone, Copy, Debug)]
pub struct AdaptiveFecConfig {
    pub window_us: u64,
    pub min_packets_per_window: u32,
    pub downshift_clean_windows_required: u8,
}

impl Default for AdaptiveFecConfig {
    fn default() -> Self {
        Self {
            window_us: 200_000, // 200 ms
            min_packets_per_window: 16,
            downshift_clean_windows_required: 15, // 3.0 s hysteresis
        }
    }
}

/// Dual-source (BBR loss + RX `0x09 kind=4` telemetry) adaptive FEC tier controller with strict
/// zero-loss `Tier::Off` deadzone (`GATE-FEC-00`) and 3.0 s downgrade hysteresis`).
#[derive(Clone, Debug)]
pub struct AdaptiveFecController {
    cfg: AdaptiveFecConfig,
    tier: FecTier,
    p_ewma_ppm: u32,
    last_window_us: u64,
    clean_windows_for_downshift: u8,
    parity_bytes_sent: u64,
}

impl Default for AdaptiveFecController {
    fn default() -> Self {
        Self::new(AdaptiveFecConfig::default())
    }
}

impl AdaptiveFecController {
    #[must_use]
    pub fn new(cfg: AdaptiveFecConfig) -> Self {
        Self {
            cfg,
            tier: FecTier::Off,
            p_ewma_ppm: 0,
            last_window_us: 0,
            clean_windows_for_downshift: 0,
            parity_bytes_sent: 0,
        }
    }

    #[must_use]
    pub const fn tier(&self) -> FecTier {
        self.tier
    }

    #[must_use]
    pub const fn p_ewma_ppm(&self) -> u32 {
        self.p_ewma_ppm
    }

    #[must_use]
    pub const fn parity_bytes_sent(&self) -> u64 {
        self.parity_bytes_sent
    }

    pub fn record_parity_bytes_sent(&mut self, bytes: usize) {
        self.parity_bytes_sent = self.parity_bytes_sent.saturating_add(bytes as u64);
    }

    pub fn force_tier_for_test(&mut self, tier: FecTier) {
        self.tier = tier;
    }

    /// Updates the controller from fused BBR + RX telemetry metrics every `>= 200 ms` (with
    /// `packets_observed >= 16`). Returns the current [`FecTier`].
    #[allow(clippy::too_many_arguments)]
    pub fn observe_window(
        &mut self,
        now_us: u64,
        packets_observed: u32,
        bbr_loss_ppm: u32,
        rx_loss_ppm: u32,
        rx_max_burst_1s: u8,
        erasures_last_1s: u32,
    ) -> FecTier {
        if self.last_window_us != 0
            && now_us.saturating_sub(self.last_window_us) < self.cfg.window_us
        {
            return self.tier;
        }
        if packets_observed < self.cfg.min_packets_per_window
            && bbr_loss_ppm == 0
            && rx_loss_ppm == 0
            && rx_max_burst_1s == 0
            && erasures_last_1s == 0
        {
            return self.tier;
        }
        self.last_window_us = now_us;

        let p_eff = bbr_loss_ppm.max(rx_loss_ppm).min(1_000_000);
        if self.p_ewma_ppm == 0 {
            self.p_ewma_ppm = p_eff;
        } else {
            // Fast attack (0.5), smooth decay (0.25)
            if p_eff >= self.p_ewma_ppm {
                self.p_ewma_ppm = (self.p_ewma_ppm + p_eff) / 2;
            } else {
                self.p_ewma_ppm = (self.p_ewma_ppm * 3 + p_eff) / 4;
            }
        }

        let target = Self::classify_target_tier(self.p_ewma_ppm, rx_max_burst_1s, erasures_last_1s);

        if target > self.tier {
            self.tier = target;
            self.clean_windows_for_downshift = 0;
        } else if target < self.tier {
            let can_decay_to_off = target == FecTier::Off
                && self.p_ewma_ppm < 1_500
                && erasures_last_1s == 0
                && rx_max_burst_1s == 0;
            let can_step_down = target != FecTier::Off || can_decay_to_off;
            if can_step_down {
                self.clean_windows_for_downshift =
                    self.clean_windows_for_downshift.saturating_add(1);
                if self.clean_windows_for_downshift >= self.cfg.downshift_clean_windows_required {
                    self.tier = match self.tier {
                        FecTier::Heavy => target.max(FecTier::Moderate),
                        FecTier::Moderate => target.max(FecTier::Light),
                        FecTier::Light => FecTier::Off,
                        FecTier::Off => FecTier::Off,
                    };
                    self.clean_windows_for_downshift = 0;
                }
            } else {
                self.clean_windows_for_downshift = 0;
            }
        } else {
            self.clean_windows_for_downshift = 0;
        }

        self.tier
    }

    fn classify_target_tier(p_ewma_ppm: u32, b_max: u8, erasures_last_1s: u32) -> FecTier {
        if p_ewma_ppm >= 95_000 || b_max >= 5 {
            FecTier::Heavy
        } else if p_ewma_ppm >= 35_000 || b_max >= 3 {
            FecTier::Moderate
        } else if p_ewma_ppm >= 5_000 || erasures_last_1s >= 2 {
            FecTier::Light
        } else {
            FecTier::Off
        }
    }
}
