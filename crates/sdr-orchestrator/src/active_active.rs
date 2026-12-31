use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use sdr_wire::ChannelKind;

pub const AA_FAILSAFE_TIMEOUT_MS: u64 = 500;
pub const AA_MAX_TRANSIT_AGE_MS: u64 = 250;
pub const AA_LONG_HAUL_MAX_RTT_MS: u64 = 600;
pub const AA_LONG_HAUL_MAX_SPREAD_MS: u64 = 40;
pub const AA_PRIMARY_SILENCE_PROMOTE_MS: u64 = 80;
pub const AA_CONSECUTIVE_SECONDARY_WINS_REQUIRED: u32 = 3;
const MAX_RETIRED_EPOCHS: usize = 32;

/// Traffic duplication classification enforcing strict video single-leg isolation`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrafficClass {
    /// Mirrored on both active legs (`0 ms` failover): `0x02 HID`, `0x07 Pong`, `0x09 Feedback`, `0x03 Audio`, `0x0A IME`.
    LowLatencyDuplicated,
    /// Strictly single-leg on current video primary (`video_duplicated_packets == 0`): `0x01 Video`, `0x06 FEC`, `0x08 Probe`, `0x05 Clipboard`.
    BulkSingleLeg,
}

#[must_use]
pub const fn classify_channel_traffic(kind: ChannelKind) -> TrafficClass {
    match kind {
        ChannelKind::HidDatagram
        | ChannelKind::AudioDatagram
        | ChannelKind::ControlBiStream
        | ChannelKind::HostTelemetryPongDatagram
        | ChannelKind::VideoFeedbackDatagram
        | ChannelKind::ImeBurstDatagram => TrafficClass::LowLatencyDuplicated,
        ChannelKind::VideoUniStream
        | ChannelKind::ClipboardBiStream
        | ChannelKind::FecParity
        | ChannelKind::BandwidthProbePaddingUniStream => TrafficClass::BulkSingleLeg,
    }
}

/// Hardware emergency-stop callback triggered when the 500 ms Dead-Man's Switch trips(5)`).
pub trait FailsafeEstopCallback: Send + Sync + std::fmt::Debug {
    fn on_dead_mans_switch_tripped(&self, epoch: u32, max_hid_seq: u32);
}

/// Host-side per-`canonical_fp_sha384` monotonic `boot_epoch_id` allocator(1)`).
/// Guarantees a controller reinstall or switching between paired devices never collides or regresses.
#[derive(Clone, Debug, Default)]
pub struct HostPeerEpochAllocator {
    per_peer_epoch: HashMap<[u8; 48], u32>,
}

impl HostPeerEpochAllocator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allocate_next_epoch(&mut self, canonical_fp_sha384: &[u8; 48]) -> u32 {
        let entry = self.per_peer_epoch.entry(*canonical_fp_sha384).or_insert(0);
        *entry = entry.wrapping_add(1).max(1);
        *entry
    }

    #[must_use]
    pub fn current_epoch(&self, canonical_fp_sha384: &[u8; 48]) -> Option<u32> {
        self.per_peer_epoch.get(canonical_fp_sha384).copied()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveActiveOutcome {
    DeliverUnique,
    DeliverUniqueWhileLatchedNoRepress,
    EpochRotatedAndDeliverUnique,
    AcceptHeartbeatRefreshOnly,
    EpochRotatedAndHeartbeat,
    AcceptNonHidRefreshNoWatchdog,
    DropDuplicate,
    DropDuplicateHeartbeat,
    DropOutsideWindow,
    DropRetiredOrOlderEpoch,
    DropStaleTransitAge,
    DropFailsafeLatchedStale,
    DropStaleFailsafeGenerationDown,
    RejectInvalidEpoch,
    RejectInvalidSeqZero,
    RejectUnanchoredEpoch,
    EpochAnchorCalibrated,
    RejectCalibrationRttTooHigh,
    TickOk,
    TrippedFailsafeAndEstopHook,
}

impl ActiveActiveOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeliverUnique => "DeliverUnique",
            Self::DeliverUniqueWhileLatchedNoRepress => "DeliverUniqueWhileLatchedNoRepress",
            Self::EpochRotatedAndDeliverUnique => "EpochRotatedAndDeliverUnique",
            Self::AcceptHeartbeatRefreshOnly => "AcceptHeartbeatRefreshOnly",
            Self::EpochRotatedAndHeartbeat => "EpochRotatedAndHeartbeat",
            Self::AcceptNonHidRefreshNoWatchdog => "AcceptNonHidRefreshNoWatchdog",
            Self::DropDuplicate => "DropDuplicate",
            Self::DropDuplicateHeartbeat => "DropDuplicateHeartbeat",
            Self::DropOutsideWindow => "DropOutsideWindow",
            Self::DropRetiredOrOlderEpoch => "DropRetiredOrOlderEpoch",
            Self::DropStaleTransitAge => "DropStaleTransitAge",
            Self::DropFailsafeLatchedStale => "DropFailsafeLatchedStale",
            Self::DropStaleFailsafeGenerationDown => "DropStaleFailsafeGenerationDown",
            Self::RejectInvalidEpoch => "RejectInvalidEpoch",
            Self::RejectInvalidSeqZero => "RejectInvalidSeqZero",
            Self::RejectUnanchoredEpoch => "RejectUnanchoredEpoch",
            Self::EpochAnchorCalibrated => "EpochAnchorCalibrated",
            Self::RejectCalibrationRttTooHigh => "RejectCalibrationRttTooHigh",
            Self::TickOk => "TickOk",
            Self::TrippedFailsafeAndEstopHook => "TrippedFailsafeAndEstopHook",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ActiveActivePacket {
    pub now_ms: u64,
    pub sender_ms: Option<i64>,
    pub leg: u8,
    pub channel_kind: u8,
    pub stream_id: u16,
    pub boot_epoch_id: u32,
    pub seq: u32,
    pub is_heartbeat: bool,
    pub has_explicit_down: bool,
    pub batch_failsafe_gen: Option<u8>,
    pub require_explicit_anchor: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ActiveActiveSummary {
    pub delivered_unique: u64,
    pub duplicate_drops: u64,
    pub outside_window_drops: u64,
    pub retired_epoch_drops: u64,
    pub stale_transit_drops: u64,
    pub unanchored_drops: u64,
    pub pre_latch_down_drops: u64,
    pub final_primary_leg: u8,
    pub final_video_single_tx_leg: u8,
    pub video_duplicated_packets: u64,
    pub failsafe_latched: bool,
    pub host_failsafe_gen: u8,
    pub estop_fired_count: u64,
}

/// Active-Active 4-tuple `(channel_kind, stream_id, boot_epoch_id, seq)` deduplication &
/// safety-critical Dead-Man's Switch engine (Golden `08_active_active_dedup_v1.json`).
#[derive(Debug)]
pub struct ActiveActiveDedupEngine {
    current_epoch: u32,
    retired_epochs: VecDeque<u32>,
    /// Keyed by `(channel_kind, stream_id)` -> `(max_seq, bitmap64)` within `current_epoch`.
    channels: HashMap<(u8, u16), (u32, u64)>,
    max_valid_hid_sender_ms: Option<i64>,
    // Epoch-scoped cross-leg calibrated clock anchor (+200 ppm remainder-preserving drift)
    epoch_anchored: bool,
    anchor_ms: i128,
    anchor_ts_ms: u64,
    drift_rem_num: u64,
    long_haul_cal_samples: Vec<(u64, i64, u64)>, // (host_send_ms, ctrl_reply_ms, rtt_ms)
    // ONLY channel_kind == 0x02 (HID) feeds the 500 ms Dead-Man's Switch!
    last_valid_hid_watchdog_rx_ms: Option<u64>,
    leg_last_valid_rx_ms: [Option<u64>; 2],
    consecutive_secondary_wins: u32,
    primary_leg: u8,
    primary_srtt_ms: u64,
    // Cross-epoch sticky failsafe latch + monotonic host_failsafe_gen (1..=255 once tripped)
    failsafe_latched: Option<(u32, u32)>,
    host_failsafe_gen: u8,
    estop_callback: Option<Arc<dyn FailsafeEstopCallback>>,
    estop_fired_count: u64,
    delivered_unique: u64,
    duplicate_drops: u64,
    outside_window_drops: u64,
    retired_epoch_drops: u64,
    stale_transit_drops: u64,
    unanchored_drops: u64,
    pre_latch_down_drops: u64,
}

impl Default for ActiveActiveDedupEngine {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ActiveActiveDedupEngine {
    #[must_use]
    pub fn new(estop_callback: Option<Arc<dyn FailsafeEstopCallback>>) -> Self {
        Self {
            current_epoch: 0,
            retired_epochs: VecDeque::with_capacity(MAX_RETIRED_EPOCHS),
            channels: HashMap::new(),
            max_valid_hid_sender_ms: None,
            epoch_anchored: false,
            anchor_ms: 0,
            anchor_ts_ms: 0,
            drift_rem_num: 0,
            long_haul_cal_samples: Vec::new(),
            last_valid_hid_watchdog_rx_ms: None,
            leg_last_valid_rx_ms: [None, None],
            consecutive_secondary_wins: 0,
            primary_leg: 0,
            primary_srtt_ms: 0,
            failsafe_latched: None,
            host_failsafe_gen: 0,
            estop_callback,
            estop_fired_count: 0,
            delivered_unique: 0,
            duplicate_drops: 0,
            outside_window_drops: 0,
            retired_epoch_drops: 0,
            stale_transit_drops: 0,
            unanchored_drops: 0,
            pre_latch_down_drops: 0,
        }
    }

    pub fn set_primary_srtt_ms(&mut self, srtt_ms: u64) {
        self.primary_srtt_ms = srtt_ms;
    }

    #[must_use]
    pub fn primary_leg(&self) -> u8 {
        self.primary_leg
    }

    #[must_use]
    pub fn host_failsafe_gen(&self) -> u8 {
        self.host_failsafe_gen
    }

    #[must_use]
    pub fn is_failsafe_latched(&self) -> bool {
        self.failsafe_latched.is_some()
    }

    #[must_use]
    pub fn hid_state(&self, stream_id: u16) -> (u32, u64) {
        self.channels.get(&(2, stream_id)).copied().unwrap_or((0, 0))
    }

    #[must_use]
    pub fn summary(&self) -> ActiveActiveSummary {
        ActiveActiveSummary {
            delivered_unique: self.delivered_unique,
            duplicate_drops: self.duplicate_drops,
            outside_window_drops: self.outside_window_drops,
            retired_epoch_drops: self.retired_epoch_drops,
            stale_transit_drops: self.stale_transit_drops,
            unanchored_drops: self.unanchored_drops,
            pre_latch_down_drops: self.pre_latch_down_drops,
            final_primary_leg: self.primary_leg,
            final_video_single_tx_leg: self.primary_leg,
            video_duplicated_packets: 0,
            failsafe_latched: self.failsafe_latched.is_some(),
            host_failsafe_gen: self.host_failsafe_gen,
            estop_fired_count: self.estop_fired_count,
        }
    }

    /// Calibrates the epoch-scoped cross-leg clock anchor via `SEAC`/`SEAR` 1-RTT challenge-response.
    /// Anchors immediately when `rtt <= 250 ms`; for stable long-haul links
    /// (`250 < rtt <= 600 ms` with 5-sample spread `<= 40 ms`), safely anchors at the symmetric midpoint.
    pub fn calibrate_epoch_anchor(
        &mut self,
        epoch: u32,
        host_send_ms: u64,
        ctrl_reply_ms: i64,
        host_recv_ms: u64,
    ) -> ActiveActiveOutcome {
        if epoch == 0 || (self.current_epoch != 0 && epoch < self.current_epoch) {
            return ActiveActiveOutcome::RejectInvalidEpoch;
        }
        if host_recv_ms < host_send_ms {
            return ActiveActiveOutcome::RejectCalibrationRttTooHigh;
        }
        let rtt_ms = host_recv_ms - host_send_ms;
        let anchor_val = if rtt_ms <= AA_MAX_TRANSIT_AGE_MS {
            self.long_haul_cal_samples.clear();
            i128::from(host_send_ms) - i128::from(ctrl_reply_ms)
        } else if rtt_ms <= AA_LONG_HAUL_MAX_RTT_MS {
            self.long_haul_cal_samples
                .push((host_send_ms, ctrl_reply_ms, rtt_ms));
            if self.long_haul_cal_samples.len() < 5 {
                return ActiveActiveOutcome::RejectCalibrationRttTooHigh;
            }
            if self.long_haul_cal_samples.len() > 5 {
                self.long_haul_cal_samples.remove(0);
            }
            let min_rtt = self
                .long_haul_cal_samples
                .iter()
                .map(|s| s.2)
                .min()
                .unwrap();
            let max_rtt = self
                .long_haul_cal_samples
                .iter()
                .map(|s| s.2)
                .max()
                .unwrap();
            if max_rtt - min_rtt > AA_LONG_HAUL_MAX_SPREAD_MS {
                return ActiveActiveOutcome::RejectCalibrationRttTooHigh;
            }
            let (s_min, r_min, rtt_min) = self
                .long_haul_cal_samples
                .iter()
                .copied()
                .min_by_key(|s| s.2)
                .unwrap();
            self.long_haul_cal_samples.clear();
            i128::from(s_min) + i128::from(rtt_min / 2) - i128::from(r_min)
        } else {
            self.long_haul_cal_samples.clear();
            return ActiveActiveOutcome::RejectCalibrationRttTooHigh;
        };

        if self.current_epoch != 0 && epoch > self.current_epoch {
            if self.retired_epochs.len() >= MAX_RETIRED_EPOCHS {
                self.retired_epochs.pop_front();
            }
            self.retired_epochs.push_back(self.current_epoch);
            self.channels.clear();
            self.max_valid_hid_sender_ms = None;
            self.consecutive_secondary_wins = 0;
        }
        self.current_epoch = epoch;
        self.epoch_anchored = true;
        self.anchor_ms = anchor_val;
        self.anchor_ts_ms = host_recv_ms;
        self.drift_rem_num = 0;
        ActiveActiveOutcome::EpochAnchorCalibrated
    }

    /// Remainder-preserving `+200 ppm` bounded upward drift estimator(2)`).
    /// Only commits `(anchor_ms, anchor_ts_ms, drift_rem_num)` when `age_ms <= 250`!
    fn estimate_and_commit_transit_age_ms(&mut self, now_ms: u64, sender_ms: i64) -> Option<u64> {
        let raw_off = i128::from(now_ms) - i128::from(sender_ms);
        let dt_ms = now_ms.saturating_sub(self.anchor_ts_ms);
        let num: u128 = u128::from(dt_ms) * 200 + u128::from(self.drift_rem_num);
        let max_up = (num / 1_000_000) as i128;
        let next_rem = (num % 1_000_000) as u64;

        let (anchor_eff, age_ms, commit_rem) = if raw_off < self.anchor_ms {
            (raw_off, 0_u64, 0_u64)
        } else {
            let eff = raw_off.min(self.anchor_ms + max_up);
            let age = (raw_off - eff) as u64;
            let rem = if raw_off < self.anchor_ms + max_up {
                0
            } else {
                next_rem
            };
            (eff, age, rem)
        };

        if age_ms > AA_MAX_TRANSIT_AGE_MS {
            return None;
        }
        self.anchor_ms = anchor_eff;
        self.anchor_ts_ms = now_ms;
        self.drift_rem_num = commit_rem;
        Some(age_ms)
    }

    pub fn on_packet(&mut self, pkt: ActiveActivePacket) -> ActiveActiveOutcome {
        let leg = pkt.leg.min(1);
        let eff_sender_ms = pkt.sender_ms.unwrap_or((pkt.now_ms as i64) - 4);
        let eff_fs_gen = pkt.batch_failsafe_gen.unwrap_or(self.host_failsafe_gen);

        if pkt.boot_epoch_id == 0 {
            return ActiveActiveOutcome::RejectInvalidEpoch;
        }
        if (self.current_epoch != 0 && pkt.boot_epoch_id < self.current_epoch)
            || self.retired_epochs.contains(&pkt.boot_epoch_id)
        {
            self.retired_epoch_drops += 1;
            return ActiveActiveOutcome::DropRetiredOrOlderEpoch;
        }
        if !pkt.is_heartbeat && pkt.seq == 0 {
            return ActiveActiveOutcome::RejectInvalidSeqZero;
        }

        let mut epoch_rotated = false;
        if self.current_epoch == 0 {
            if pkt.require_explicit_anchor && !self.epoch_anchored {
                self.unanchored_drops += 1;
                return ActiveActiveOutcome::RejectUnanchoredEpoch;
            }
            self.current_epoch = pkt.boot_epoch_id;
            if !self.epoch_anchored {
                self.epoch_anchored = true;
                self.anchor_ms = i128::from(pkt.now_ms) - i128::from(eff_sender_ms);
                self.anchor_ts_ms = pkt.now_ms;
                self.drift_rem_num = 0;
            }
        } else if pkt.boot_epoch_id > self.current_epoch {
            if pkt.require_explicit_anchor {
                self.unanchored_drops += 1;
                return ActiveActiveOutcome::RejectUnanchoredEpoch;
            }
            if self.retired_epochs.len() >= MAX_RETIRED_EPOCHS {
                self.retired_epochs.pop_front();
            }
            self.retired_epochs.push_back(self.current_epoch);
            self.current_epoch = pkt.boot_epoch_id;
            self.channels.clear();
            self.max_valid_hid_sender_ms = None;
            self.anchor_ms = i128::from(pkt.now_ms) - i128::from(eff_sender_ms);
            self.anchor_ts_ms = pkt.now_ms;
            self.drift_rem_num = 0;
            self.consecutive_secondary_wins = 0;
            epoch_rotated = true;
        }

        // Pre-watchdog / pre-promotion 250ms bounded-upward transit-age gate!
        if self
            .estimate_and_commit_transit_age_ms(pkt.now_ms, eff_sender_ms)
            .is_none()
        {
            self.stale_transit_drops += 1;
            return ActiveActiveOutcome::DropStaleTransitAge;
        }

        let is_hid = pkt.channel_kind == 2;

        if pkt.is_heartbeat {
            if !is_hid {
                return ActiveActiveOutcome::AcceptNonHidRefreshNoWatchdog;
            }
            if self
                .max_valid_hid_sender_ms
                .is_some_and(|prev| eff_sender_ms <= prev)
            {
                self.duplicate_drops += 1;
                return ActiveActiveOutcome::DropDuplicateHeartbeat;
            }
            self.max_valid_hid_sender_ms = Some(eff_sender_ms);
            self.last_valid_hid_watchdog_rx_ms = Some(pkt.now_ms);
            self.record_frontier_leg_win(pkt.now_ms, leg);
            return if epoch_rotated {
                ActiveActiveOutcome::EpochRotatedAndHeartbeat
            } else {
                ActiveActiveOutcome::AcceptHeartbeatRefreshOnly
            };
        }

        let ch_key = (pkt.channel_kind, pkt.stream_id);
        let (mut max_seq, mut bitmap64) = self.channels.get(&ch_key).copied().unwrap_or((0, 0));

        if max_seq > 0 && pkt.seq <= max_seq {
            let delta = max_seq - pkt.seq;
            if delta >= 64 {
                self.outside_window_drops += 1;
                return ActiveActiveOutcome::DropOutsideWindow;
            }
            if ((bitmap64 >> delta) & 1) != 0 {
                self.duplicate_drops += 1;
                return ActiveActiveOutcome::DropDuplicate;
            }
        }

        if is_hid
            && let Some((l_ep, l_seq)) = self.failsafe_latched
            && l_ep == self.current_epoch
            && pkt.seq <= l_seq
        {
            return ActiveActiveOutcome::DropFailsafeLatchedStale;
        }

        let advances_frontier = pkt.seq > max_seq;
        if max_seq == 0 {
            max_seq = pkt.seq;
            bitmap64 = 1;
        } else if pkt.seq > max_seq {
            let shift = pkt.seq - max_seq;
            bitmap64 = if shift >= 64 {
                1
            } else {
                (bitmap64 << shift) | 1
            };
            max_seq = pkt.seq;
        } else {
            bitmap64 |= 1_u64 << (max_seq - pkt.seq);
        }
        self.channels.insert(ch_key, (max_seq, bitmap64));

        if advances_frontier {
            self.record_frontier_leg_win(pkt.now_ms, leg);
            // ONLY channel_kind == 0x02 (HID) refreshes the 500 ms Dead-Man's Switch!
            if is_hid {
                if self
                    .max_valid_hid_sender_ms
                    .is_none_or(|prev| eff_sender_ms > prev)
                {
                    self.max_valid_hid_sender_ms = Some(eff_sender_ms);
                }
                self.last_valid_hid_watchdog_rx_ms = Some(pkt.now_ms);
            }
        }

        // ALL-STATE failsafe_generation gate (both while latched AND after unlatching)!
        if is_hid && pkt.has_explicit_down && eff_fs_gen != self.host_failsafe_gen {
            self.pre_latch_down_drops += 1;
            return ActiveActiveOutcome::DropStaleFailsafeGenerationDown;
        }

        if is_hid && self.failsafe_latched.is_some() {
            if pkt.has_explicit_down {
                self.failsafe_latched = None;
            } else {
                self.delivered_unique += 1;
                return ActiveActiveOutcome::DeliverUniqueWhileLatchedNoRepress;
            }
        }

        self.delivered_unique += 1;
        if epoch_rotated {
            ActiveActiveOutcome::EpochRotatedAndDeliverUnique
        } else {
            ActiveActiveOutcome::DeliverUnique
        }
    }

    fn record_frontier_leg_win(&mut self, now_ms: u64, leg: u8) {
        let leg_idx = usize::from(leg.min(1));
        self.leg_last_valid_rx_ms[leg_idx] = Some(now_ms);
        if leg == self.primary_leg {
            self.consecutive_secondary_wins = 0;
        } else {
            self.consecutive_secondary_wins = self.consecutive_secondary_wins.saturating_add(1);
            let p_idx = usize::from(self.primary_leg.min(1));
            let p_last = self.leg_last_valid_rx_ms[p_idx];
            let silence_threshold =
                AA_PRIMARY_SILENCE_PROMOTE_MS.max(self.primary_srtt_ms.saturating_mul(3));
            let primary_silent =
                p_last.is_none_or(|last| now_ms.saturating_sub(last) >= silence_threshold);
            if self.consecutive_secondary_wins >= AA_CONSECUTIVE_SECONDARY_WINS_REQUIRED
                && primary_silent
            {
                self.primary_leg = leg;
                self.consecutive_secondary_wins = 0;
            }
        }
    }

    pub fn on_tick(&mut self, now_ms: u64) -> ActiveActiveOutcome {
        if let Some(last_hid_ms) = self.last_valid_hid_watchdog_rx_ms
            && self.failsafe_latched.is_none()
            && now_ms.saturating_sub(last_hid_ms) > AA_FAILSAFE_TIMEOUT_MS
        {
            let max_hid_seq = self
                .channels
                .iter()
                .filter(|&(&(ch, _), _)| ch == 2)
                .map(|(_, &(seq, _))| seq)
                .max()
                .unwrap_or(0);
            self.failsafe_latched = Some((self.current_epoch, max_hid_seq));
            self.host_failsafe_gen = if self.host_failsafe_gen == 255 {
                1
            } else {
                self.host_failsafe_gen + 1
            };
            self.estop_fired_count += 1;
            if let Some(ref cb) = self.estop_callback {
                cb.on_dead_mans_switch_tripped(self.current_epoch, max_hid_seq);
            }
            return ActiveActiveOutcome::TrippedFailsafeAndEstopHook;
        }
        ActiveActiveOutcome::TickOk
    }
}
