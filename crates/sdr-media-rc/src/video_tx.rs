use std::sync::Arc;

use sdr_quic::{BbrPhase, SdrBbrSharedState};
use sdr_wire::{
    CNUR_V3_MAX_QUIC_PAYLOAD_BYTES, CNUR_V3_MAX_WIRE_BYTES, VideoCodecId, VideoFeedbackDatagramV1,
    VideoFeedbackKind,
};

pub const MIN_IDR_INTERVAL_MS: u64 = 250;
pub const VIDEO_PACE_SLICE_BYTES: usize = 16 * 1024;
pub const VIDEO_PACE_BURST_BYTES: usize = 64 * 1024;
pub const MAX_PROBE_PADDING_PER_ROUND_BYTES: usize = 256 * 1024;
const CNUR_V3_PAYLOAD_TO_WIRE_RATIO: f64 =
    (CNUR_V3_MAX_QUIC_PAYLOAD_BYTES as f64) / (CNUR_V3_MAX_WIRE_BYTES as f64);

#[derive(Clone, Copy, Debug)]
pub struct VideoPacerConfig {
    pub is_direct_lan: bool,
    pub relay_dir_cap_bps: Option<u64>,
}

impl VideoPacerConfig {
    #[must_use]
    pub const fn direct_lan() -> Self {
        Self {
            is_direct_lan: true,
            relay_dir_cap_bps: None,
        }
    }

    #[must_use]
    pub const fn direct_wan() -> Self {
        Self {
            is_direct_lan: false,
            relay_dir_cap_bps: None,
        }
    }

    #[must_use]
    pub const fn relay_capped(dir_cap_bps: u64) -> Self {
        Self {
            is_direct_lan: false,
            relay_dir_cap_bps: Some(dir_cap_bps),
        }
    }
}

/// Computes `R_video_target_Bps` (unified supply equation in bytes/sec).
#[must_use]
pub fn compute_video_target_bps(
    cfg: VideoPacerConfig,
    bbr: Option<&SdrBbrSharedState>,
) -> (u64, BbrPhase, u64) {
    let seed_bps = if cfg.is_direct_lan {
        3_125_000_u64 // 25 Mbps
    } else {
        1_000_000_u64 // 8 Mbps
    };
    let (b_est_bps, phase, srtt_us) = match bbr {
        Some(shared) => {
            let snap = shared.snapshot();
            let bw = if snap.has_rtt_sample {
                snap.b_max_bps.max(128 * 1024)
            } else {
                seed_bps
            };
            (bw, snap.phase, snap.srtt_us.max(1_000))
        }
        None => (seed_bps, BbrPhase::Startup, 20_000),
    };

    let (alpha_pace, beta_relay) = match phase {
        BbrPhase::Startup => (1.0_f64, 0.90_f64),
        BbrPhase::ProbeBwProbeUp => (1.25_f64, 0.95_f64),
        BbrPhase::Drain | BbrPhase::ProbeBwProbeDown | BbrPhase::ProbeBwCruise => (0.825_f64, 0.85_f64),
    };

    let left = (alpha_pace * (b_est_bps as f64)).floor() as u64;
    let target = match cfg.relay_dir_cap_bps {
        Some(r_dir) => {
            let right =
                (beta_relay * (r_dir as f64) * CNUR_V3_PAYLOAD_TO_WIRE_RATIO).floor() as u64;
            left.min(right)
        }
        None => left,
    };
    (target.max(64 * 1024), phase, srtt_us)
}

/// Computes dynamic P-frame deadline `D_eff_ms` (Principle 3):
/// `clamp(max(D_base_ms, ceil(payload_bytes * 1000 / R_video_target_Bps) + ceil(2.2 * srtt_ms)), 20, 260)`.
#[must_use]
pub fn compute_dynamic_p_deadline_ms(
    d_base_ms: u64,
    payload_bytes: usize,
    r_video_target_bps: u64,
    srtt_us: u64,
) -> u64 {
    let rate = r_video_target_bps.max(1);
    let ser_ms = ((payload_bytes as u64) * 1000).div_ceil(rate);
    let srtt_ms_2_2 = ((srtt_us as f64 / 1000.0) * 2.2).ceil() as u64;
    let dynamic = ser_ms.saturating_add(srtt_ms_2_2);
    d_base_ms.max(dynamic).clamp(20, 260)
}

#[derive(Clone, Copy, Debug)]
pub struct VideoSenderConfig {
    pub pacer: VideoPacerConfig,
    pub d_base_ms: u64,
}

#[derive(Clone, Copy, Debug)]
struct InFlightIdr {
    frame_id: u32,
    width: u16,
    height: u16,
    codec_id: VideoCodecId,
    remaining_bytes: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VideoTxStats {
    pub idr_sent: u64,
    pub p_sent: u64,
    pub p_reset_expired: u64,
    pub p_suppressed_while_idr_draining: u64,
    pub idr_self_preemptions: u64,
    pub idr_reconfig_preemptions: u64,
    pub pli_received: u64,
    pub pli_ignored_suppressed: u64,
    pub probe_padding_bytes_sent: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoTxDecision {
    SendIdr {
        priority: i32,
        preempt_old_idr_reconfig: bool,
    },
    SendPFrame {
        priority: i32,
        d_eff_ms: u64,
    },
    PausePFrameWhileIdrDrains,
}

/// Video transmission state machine enforcing Anti-Blackscreen Principles 1, 2, 3.
#[derive(Debug)]
pub struct VideoSenderState {
    cfg: VideoSenderConfig,
    bbr: Option<Arc<SdrBbrSharedState>>,
    idr_in_flight: Option<InFlightIdr>,
    last_sent_idr_frame_id: u32,
    last_idr_finish_mono_us: Option<u64>,
    last_idr_start_mono_us: Option<u64>,
    force_next_idr: bool,
    stats: VideoTxStats,
}

impl VideoSenderState {
    #[must_use]
    pub fn new(cfg: VideoSenderConfig, bbr: Option<Arc<SdrBbrSharedState>>) -> Self {
        Self {
            cfg,
            bbr,
            idr_in_flight: None,
            last_sent_idr_frame_id: 0,
            last_idr_finish_mono_us: None,
            last_idr_start_mono_us: None,
            force_next_idr: true,
            stats: VideoTxStats::default(),
        }
    }

    #[must_use]
    pub fn stats(&self) -> VideoTxStats {
        self.stats
    }

    #[must_use]
    pub fn last_sent_idr_frame_id(&self) -> u32 {
        self.last_sent_idr_frame_id
    }

    #[must_use]
    pub fn should_encode_idr(&self, now_mono_us: u64) -> bool {
        if !self.force_next_idr {
            return false;
        }
        // Never allow timer/PLI to preempt an in-flight IDR.
        if self.idr_in_flight.is_some() {
            return false;
        }
        if let Some(last_start) = self.last_idr_start_mono_us
            && now_mono_us.saturating_sub(last_start) < MIN_IDR_INTERVAL_MS * 1000
        {
            return false;
        }
        true
    }

    /// Processes a received `VideoFeedbackDatagramV1` (`0x09 PLI`).
    /// Enforces Principle 1:
    /// - Ignores PLI with `broken_frame_id <= idr_in_flight.frame_id`;
    /// - Ignores duplicate late PLIs within `max(1.2 * srtt, 50 ms)` after IDR `finish()`!
    pub fn on_video_feedback(&mut self, fb: &VideoFeedbackDatagramV1, now_mono_us: u64) {
        if fb.feedback_kind != VideoFeedbackKind::PliRequestIdr {
            return;
        }
        self.stats.pli_received += 1;

        if let Some(ref in_flight) = self.idr_in_flight
            && fb.broken_or_acked_frame_id <= in_flight.frame_id
        {
            self.stats.pli_ignored_suppressed += 1;
            return;
        }

        if let Some(finish_us) = self.last_idr_finish_mono_us {
            let (_, _, srtt_us) = compute_video_target_bps(self.cfg.pacer, self.bbr.as_deref());
            let suppress_us = ((srtt_us as f64) * 1.2).ceil().max(50_000.0) as u64;
            if fb.broken_or_acked_frame_id <= self.last_sent_idr_frame_id
                && now_mono_us.saturating_sub(finish_us) <= suppress_us
            {
                self.stats.pli_ignored_suppressed += 1;
                return;
            }
        }

        self.force_next_idr = true;
    }

    /// Decides how to schedule the next video frame (`IDR` vs `P-frame`).
    #[allow(clippy::too_many_arguments)]
    pub fn begin_frame(
        &mut self,
        frame_id: u32,
        is_keyframe: bool,
        width: u16,
        height: u16,
        codec_id: VideoCodecId,
        payload_bytes: usize,
        now_mono_us: u64,
    ) -> VideoTxDecision {
        let (target_bps, _, srtt_us) =
            compute_video_target_bps(self.cfg.pacer, self.bbr.as_deref());

        if is_keyframe {
            let mut preempt_reconfig = false;
            if let Some(ref cur) = self.idr_in_flight {
                // ONLY display resolution / codec hard reconfiguration may preempt an in-flight IDR!
                if cur.width != width || cur.height != height || cur.codec_id != codec_id {
                    preempt_reconfig = true;
                    self.stats.idr_reconfig_preemptions += 1;
                } else {
                    // Never self-preempt an in-flight IDR due to timer/GOP/PLI!
                    return VideoTxDecision::PausePFrameWhileIdrDrains;
                }
            }
            self.idr_in_flight = Some(InFlightIdr {
                frame_id,
                width,
                height,
                codec_id,
                remaining_bytes: payload_bytes,
            });
            self.last_idr_start_mono_us = Some(now_mono_us);
            self.force_next_idr = false;
            self.stats.idr_sent += 1;
            return VideoTxDecision::SendIdr {
                priority: crate::PRIORITY_VIDEO_IDR_UNI_STREAM,
                preempt_old_idr_reconfig: preempt_reconfig,
            };
        }

        // Pause competing P-frames while a large in-flight IDR still has > 2 * BDP remaining.
        if let Some(ref cur) = self.idr_in_flight {
            let bdp_bytes = ((target_bps as f64) * (srtt_us as f64 / 1_000_000.0)).max(12_000.0);
            if (cur.remaining_bytes as f64) > 2.0 * bdp_bytes {
                self.stats.p_suppressed_while_idr_draining += 1;
                return VideoTxDecision::PausePFrameWhileIdrDrains;
            }
        }

        let d_eff_ms = compute_dynamic_p_deadline_ms(
            self.cfg.d_base_ms,
            payload_bytes,
            target_bps,
            srtt_us,
        );
        self.stats.p_sent += 1;
        VideoTxDecision::SendPFrame {
            priority: crate::PRIORITY_VIDEO_P_UNI_STREAM,
            d_eff_ms,
        }
    }

    pub fn on_idr_bytes_written(&mut self, frame_id: u32, written: usize) {
        if let Some(ref mut cur) = self.idr_in_flight
            && cur.frame_id == frame_id
        {
            cur.remaining_bytes = cur.remaining_bytes.saturating_sub(written);
        }
    }

    pub fn on_idr_finished(&mut self, frame_id: u32, now_mono_us: u64) {
        if let Some(cur) = self.idr_in_flight
            && cur.frame_id == frame_id
        {
            self.idr_in_flight = None;
        }
        self.last_sent_idr_frame_id = self.last_sent_idr_frame_id.max(frame_id);
        self.last_idr_finish_mono_us = Some(now_mono_us);
    }

    /// Invoked when a P-frame exceeds `D_eff_ms` and is reset with `0x1001`.
    pub fn on_p_frame_reset_expired(&mut self) {
        self.stats.p_reset_expired += 1;
        self.force_next_idr = true;
    }

    /// Computes how many `0x08` low-priority (`-10`) probe padding bytes are needed during a
    /// `ProbeBwProbeUp` round when static screen video bytes fall short of `1.25 * B_max * max(srtt, 12ms)`.
    /// Respects relay directional cap (`0.95 * R_dir_cap * 1200/1220`) so active relay streams are
    /// NEVER over-stuffed with probe padding!
    #[must_use]
    pub fn compute_probe_up_padding_bytes(&self, video_bytes_sent_this_round: usize) -> usize {
        let Some(ref bbr) = self.bbr else {
            return 0;
        };
        self.compute_probe_up_padding_bytes_for_snapshot(bbr.snapshot(), video_bytes_sent_this_round)
    }

    fn compute_probe_up_padding_bytes_for_snapshot(
        &self,
        snap: sdr_quic::SdrBbrSnapshot,
        video_bytes_sent_this_round: usize,
    ) -> usize {
        if snap.phase != BbrPhase::ProbeBwProbeUp {
            return 0;
        }
        let dt_s = (snap.srtt_us as f64 / 1_000_000.0).max(0.012);
        let mut target_bps = 1.25 * (snap.b_max_bps as f64);
        if let Some(r_dir) = self.cfg.pacer.relay_dir_cap_bps {
            let relay_probe_cap = 0.95 * (r_dir as f64) * CNUR_V3_PAYLOAD_TO_WIRE_RATIO;
            target_bps = target_bps.min(relay_probe_cap);
        }
        let budget = (target_bps * dt_s).ceil() as usize;
        budget
            .saturating_sub(video_bytes_sent_this_round)
            .min(MAX_PROBE_PADDING_PER_ROUND_BYTES)
    }

    pub fn record_probe_padding_sent(&mut self, bytes: usize) {
        self.stats.probe_padding_bytes_sent = self
            .stats
            .probe_padding_bytes_sent
            .saturating_add(bytes as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sdr_quic::SdrBbrSnapshot;

    #[test]
    fn probe_up_padding_relay_cap_uses_cnur_v3_1200_over_1220_wire_ratio() {
        let sender = VideoSenderState::new(
            VideoSenderConfig {
                pacer: VideoPacerConfig::relay_capped(1_000_000),
                d_base_ms: 40,
            },
            None,
        );
        let probe_up_snap = SdrBbrSnapshot {
            b_max_bps: 2_000_000,
            min_rtt_us: 100_000,
            srtt_us: 100_000,
            cwnd_bytes: 256 * 1024,
            in_flight_bytes: 0,
            loss_rate_ppm: 0,
            phase: BbrPhase::ProbeBwProbeUp,
            has_rtt_sample: true,
        };
        // relay_probe_cap = 0.95 * 1_000_000 * (1200 / 1220) = 934_426.2295...
        // budget over 100ms = ceil(93_442.62295...) = 93_443 B; minus 10_000 B sent = 83_443 B
        // (retired CNUR v2 ratio 1200/1222 would have yielded 93_290 - 10_000 = 83_290 B).
        assert_eq!(
            sender.compute_probe_up_padding_bytes_for_snapshot(probe_up_snap, 10_000),
            83_443
        );

        let cruise_snap = SdrBbrSnapshot {
            phase: BbrPhase::ProbeBwCruise,
            ..probe_up_snap
        };
        assert_eq!(
            sender.compute_probe_up_padding_bytes_for_snapshot(cruise_snap, 0),
            0
        );
    }
}
