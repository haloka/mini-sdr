use std::collections::VecDeque;
use std::sync::Arc;

use sdr_orchestrator::FailsafeEstopCallback;
use sdr_wire::{
    EpochAnchorChallengeV1, EpochAnchorResponseV1, HOST_STATE_FLAG_FAILSAFE_LATCHED,
    HOST_STATE_FLAG_SENSITIVE_FIELD_ACTIVE, HidDatagramV1, HidEventKind, HidEventWireV1,
    HostTelemetryPongDatagramV1,
};

pub const HID_FAILSAFE_TIMEOUT_US: u64 = 500_000; // 500 ms
pub const HID_MAX_AGE_MS: u64 = 250;
pub const HID_SCANCODE_F24: u8 = 0x73;
const MAX_RETIRED_EPOCHS: usize = 32;
const QUARTZ_MAX_DRIFT_PPM_NUM: u64 = 200; // +200 ppm bounded upward crystal drift
const INITIAL_ANCHOR_MAX_RTT_US: u64 = 250_000;
const LONG_HAUL_MAX_RTT_US: u64 = 600_000;
const LONG_HAUL_MAX_SPREAD_US: u64 = 40_000;

/// Modifier scancodes for Alt & Meta/GUI (`0xE2` LAlt, `0xE3` LGUI, `0xE6` RAlt, `0xE7` RGUI).
const ALT_OR_META_SCANCODES: [u8; 4] = [0xE2, 0xE3, 0xE6, 0xE7];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailsafeState {
    Normal,
    Latched { epoch: u32, latched_at_seq: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InjectedHidAction {
    KeyDown(u8),
    KeyUp(u8),
    MouseMoveRel { dx: i16, dy: i16 },
    MouseMoveAbs { x: u16, y: u16 },
    MouseButtonDown(u8),
    MouseButtonUp(u8),
    MouseWheel { dx: i16, dy: i16 },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HidHostStats {
    pub datagrams_accepted: u64,
    pub retired_epoch_drops: u64,
    pub expired_age_drops: u64,
    pub outside_64_window_drops: u64,
    pub duplicate_batch_drops: u64,
    pub stale_failsafe_gen_drops: u64,
    pub unanchored_drops: u64,
    pub failsafe_releases: u64,
    pub f24_mask_pulses_injected: u64,
}

/// Per-`(peer_fp, stream_id)` host-side HID receiver FSM:
/// - Host-monotonic `boot_epoch_id` (`< current_epoch` rejected) + `retired_epochs(32)`.
/// - 64-bit SACK bitmap (`applied_batch_bitmap_64`) + `contiguous_applied_seq` (zero false ACK!).
/// - Clock-drift-immune (`+200 ppm` remainder-preserving bounded upward + downward ratchet) 250 ms
///   age guard + explicit `SEAC`/`SEAR` epoch anchor calibration + pre-watchdog zombie rejection.
/// - Same-`seq` heartbeat watchdog refresh (5 s held-key zero drop).
/// - Sticky cross-epoch `FailsafeLatched` + `host_failsafe_gen: u8` all-state press & snapshot
///   reconcile gating + hardware `FailsafeEstopCallback` hook + Alt/Meta `F24 (0x73)` mask pulse.
#[derive(Debug)]
pub struct HidHostReceiverFsm {
    stream_id: u16,
    current_epoch: u32,
    retired_epochs: VecDeque<u32>,
    highest_applied_hid_seq: u32,
    contiguous_applied_seq: u32,
    applied_batch_bitmap_64: u64,
    highest_snapshot_seq: u32,
    highest_snapshot_mono_us: u64,
    pressed_keys_bitmap: [u8; 32],
    mouse_buttons_mask: u8,
    last_rx_host_mono_us: Option<u64>,
    // Clock offset anchor (host_mono_us - controller_mono_us)
    offset_anchor_us: Option<i128>,
    offset_anchor_host_us: u64,
    drift_rem_num: u64,
    epoch_anchored: bool,
    require_explicit_anchor: bool,
    long_haul_cal_samples: Vec<(u64, u64, u64)>,
    failsafe: FailsafeState,
    host_failsafe_gen: u8,
    last_failsafe_latched_seq_in_epoch: u32,
    estop_callback: Option<Arc<dyn FailsafeEstopCallback>>,
    sensitive_field_active: bool,
    stats: HidHostStats,
}

impl HidHostReceiverFsm {
    #[must_use]
    pub fn new(stream_id: u16) -> Self {
        Self {
            stream_id,
            current_epoch: 0,
            retired_epochs: VecDeque::with_capacity(MAX_RETIRED_EPOCHS),
            highest_applied_hid_seq: 0,
            contiguous_applied_seq: 0,
            applied_batch_bitmap_64: 0,
            highest_snapshot_seq: 0,
            highest_snapshot_mono_us: 0,
            pressed_keys_bitmap: [0_u8; 32],
            mouse_buttons_mask: 0,
            last_rx_host_mono_us: None,
            offset_anchor_us: None,
            offset_anchor_host_us: 0,
            drift_rem_num: 0,
            epoch_anchored: false,
            require_explicit_anchor: false,
            long_haul_cal_samples: Vec::new(),
            failsafe: FailsafeState::Normal,
            host_failsafe_gen: 0,
            last_failsafe_latched_seq_in_epoch: 0,
            estop_callback: None,
            sensitive_field_active: false,
            stats: HidHostStats::default(),
        }
    }

    pub fn set_estop_callback(&mut self, cb: Arc<dyn FailsafeEstopCallback>) {
        self.estop_callback = Some(cb);
    }

    pub fn set_require_explicit_anchor(&mut self, require: bool) {
        self.require_explicit_anchor = require;
    }

    #[must_use]
    pub fn host_failsafe_gen(&self) -> u8 {
        self.host_failsafe_gen
    }

    #[must_use]
    pub fn is_epoch_anchored(&self) -> bool {
        self.epoch_anchored
    }

    #[must_use]
    pub fn stats(&self) -> HidHostStats {
        self.stats
    }

    #[must_use]
    pub fn failsafe_state(&self) -> FailsafeState {
        self.failsafe
    }

    #[must_use]
    pub fn pressed_keys_bitmap(&self) -> &[u8; 32] {
        &self.pressed_keys_bitmap
    }

    #[must_use]
    pub fn mouse_buttons_mask(&self) -> u8 {
        self.mouse_buttons_mask
    }

    #[must_use]
    pub fn is_any_input_held(&self) -> bool {
        self.mouse_buttons_mask != 0 || self.pressed_keys_bitmap.iter().any(|&b| b != 0)
    }

    pub fn set_sensitive_field_active(&mut self, active: bool) {
        self.sensitive_field_active = active;
    }

    /// Calibrates the host-to-controller clock anchor via an authenticated `SEAC`/`SEAR`
    /// `SessionEpochAnchorHandshakeV1` round-trip (1:1 isomorphic with
    /// `ActiveActiveDedupEngine::calibrate_epoch_anchor`):
    /// - `rtt_us <= 250 ms`: `anchor = t_host_send_us - t_ctrl_reply_us`;
    /// - `250..=600 ms`: 5 samples within `<= 40 ms` spread, `anchor = t_host_send_min + rtt_min/2 - t_ctrl_reply_min`.
    pub fn calibrate_epoch_anchor(
        &mut self,
        seac: &EpochAnchorChallengeV1,
        sear: &EpochAnchorResponseV1,
        host_recv_us: u64,
    ) -> bool {
        if seac.boot_epoch_id == 0
            || seac.boot_epoch_id != sear.boot_epoch_id
            || seac.challenge_nonce != sear.challenge_nonce
            || host_recv_us < seac.t_host_send_us
        {
            return false;
        }
        if self.current_epoch != 0 && seac.boot_epoch_id < self.current_epoch {
            return false;
        }

        let rtt_us = host_recv_us.saturating_sub(seac.t_host_send_us);
        let anchor_val = if rtt_us <= INITIAL_ANCHOR_MAX_RTT_US {
            self.long_haul_cal_samples.clear();
            i128::from(seac.t_host_send_us) - i128::from(sear.t_ctrl_reply_us)
        } else if rtt_us <= LONG_HAUL_MAX_RTT_US {
            self.long_haul_cal_samples
                .push((seac.t_host_send_us, sear.t_ctrl_reply_us, rtt_us));
            if self.long_haul_cal_samples.len() < 5 {
                return false;
            }
            if self.long_haul_cal_samples.len() > 5 {
                self.long_haul_cal_samples.remove(0);
            }
            let min_rtt = self
                .long_haul_cal_samples
                .iter()
                .map(|s| s.2)
                .min()
                .unwrap_or(u64::MAX);
            let max_rtt = self
                .long_haul_cal_samples
                .iter()
                .map(|s| s.2)
                .max()
                .unwrap_or(0);
            if max_rtt.saturating_sub(min_rtt) > LONG_HAUL_MAX_SPREAD_US {
                return false;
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
            return false;
        };

        if seac.boot_epoch_id > self.current_epoch {
            let _ = self.advance_session_epoch(seac.boot_epoch_id);
        }
        self.offset_anchor_us = Some(anchor_val);
        self.offset_anchor_host_us = host_recv_us;
        self.drift_rem_num = 0;
        self.epoch_anchored = true;
        true
    }

    /// Explicitly advances the logical session epoch (received over authenticated `ControlBiStream`
    /// `SessionEpochInit`), retiring the previous epoch into `retired_epochs(32)`.
    /// Preserves sticky `FailsafeState::Latched` across epoch rotations(4)`).
    pub fn advance_session_epoch(&mut self, new_epoch: u32) -> Vec<InjectedHidAction> {
        if new_epoch == 0 || new_epoch <= self.current_epoch {
            return Vec::new();
        }
        let actions = self.release_all_held_inputs();
        if self.current_epoch != 0 && !self.retired_epochs.contains(&self.current_epoch) {
            if self.retired_epochs.len() >= MAX_RETIRED_EPOCHS {
                self.retired_epochs.pop_front();
            }
            self.retired_epochs.push_back(self.current_epoch);
        }
        self.current_epoch = new_epoch;
        self.highest_applied_hid_seq = 0;
        self.contiguous_applied_seq = 0;
        self.applied_batch_bitmap_64 = 0;
        self.highest_snapshot_seq = 0;
        self.highest_snapshot_mono_us = 0;
        self.offset_anchor_us = None;
        self.offset_anchor_host_us = 0;
        self.drift_rem_num = 0;
        self.epoch_anchored = false;
        self.long_haul_cal_samples.clear();
        self.last_failsafe_latched_seq_in_epoch = 0;
        if matches!(self.failsafe, FailsafeState::Latched { .. }) {
            self.failsafe = FailsafeState::Latched {
                epoch: new_epoch,
                latched_at_seq: 0,
            };
        }
        actions
    }

    fn bump_failsafe_gen(&mut self) {
        let next = self.host_failsafe_gen.wrapping_add(1);
        self.host_failsafe_gen = if next == 0 { 1 } else { next };
    }

    /// Immediately releases all held keys & mouse buttons on `PeerRevoked``).
    pub fn force_release_all_on_revoke(&mut self) -> Vec<InjectedHidAction> {
        let actions = self.release_all_held_inputs();
        self.bump_failsafe_gen();
        self.last_failsafe_latched_seq_in_epoch = self.highest_applied_hid_seq;
        self.failsafe = FailsafeState::Latched {
            epoch: self.current_epoch,
            latched_at_seq: self.highest_applied_hid_seq,
        };
        if let Some(cb) = &self.estop_callback {
            cb.on_dead_mans_switch_tripped(self.current_epoch, self.highest_applied_hid_seq);
        }
        actions
    }

    /// Periodic 500 ms watchdog check.
    pub fn on_watchdog_tick(&mut self, host_mono_us: u64) -> Vec<InjectedHidAction> {
        let Some(last_rx) = self.last_rx_host_mono_us else {
            return Vec::new();
        };
        if matches!(self.failsafe, FailsafeState::Latched { .. }) {
            return Vec::new();
        }
        if host_mono_us.saturating_sub(last_rx) > HID_FAILSAFE_TIMEOUT_US {
            let actions = self.release_all_held_inputs();
            self.bump_failsafe_gen();
            self.last_failsafe_latched_seq_in_epoch = self.highest_applied_hid_seq;
            self.failsafe = FailsafeState::Latched {
                epoch: self.current_epoch,
                latched_at_seq: self.highest_applied_hid_seq,
            };
            self.stats.failsafe_releases += 1;
            if let Some(cb) = &self.estop_callback {
                cb.on_dead_mans_switch_tripped(self.current_epoch, self.highest_applied_hid_seq);
            }
            return actions;
        }
        Vec::new()
    }

    /// Processes an incoming `HidDatagramV1` and returns `(os_actions_to_inject, pong_to_reply)`.
    pub fn on_datagram(
        &mut self,
        pkt: &HidDatagramV1,
        host_mono_us: u64,
        last_sent_idr_frame_id: u32,
    ) -> (Vec<InjectedHidAction>, Option<HostTelemetryPongDatagramV1>) {
        // 1. Reject invalid / retired / older epochs unconditionally (host-monotonic `boot_epoch_id`).
        if pkt.boot_epoch_id == 0
            || self.retired_epochs.contains(&pkt.boot_epoch_id)
            || (self.current_epoch != 0 && pkt.boot_epoch_id < self.current_epoch)
        {
            self.stats.retired_epoch_drops += 1;
            return (Vec::new(), None);
        }
        let mut actions = Vec::new();
        if self.current_epoch == 0 {
            if self.require_explicit_anchor && !self.epoch_anchored {
                self.stats.unanchored_drops += 1;
                return (Vec::new(), None);
            }
            self.current_epoch = pkt.boot_epoch_id;
        } else if pkt.boot_epoch_id > self.current_epoch {
            // When explicit SEAC/SEAR anchor is required, NEVER advance or retire the valid
            // current epoch upon receiving an unanchored higher-epoch datagram`).
            if self.require_explicit_anchor {
                self.stats.unanchored_drops += 1;
                return (Vec::new(), None);
            }
            // Unannounced epoch switch (legacy non-anchored mode): retire old epoch safely AND
            // deliver all synthesized KeyUp/MouseButtonUp/F24 release actions so OS inputs never stick.
            actions.extend(self.advance_session_epoch(pkt.boot_epoch_id));
        }

        // 2. If explicit SEAC/SEAR anchor is required and epoch is not yet anchored, drop before
        //    feeding the watchdog.
        if self.require_explicit_anchor && !self.epoch_anchored {
            self.stats.unanchored_drops += 1;
            return (actions, None);
        }

        // 3. Pre-watchdog transit-age check: zombie heartbeats > 250 ms
        //    MUST NOT refresh `last_rx_host_mono_us` AND MUST NOT mutate the clock anchor or remainder!
        let Some(transit_delay_ms) = self.estimate_and_commit_transit_delay_ms(
            host_mono_us,
            pkt.controller_mono_us,
            pkt.echo_host_mono_us,
        ) else {
            self.stats.expired_age_drops += 1;
            return (actions, None);
        };

        self.stats.datagrams_accepted += 1;
        // Refresh watchdog even on same-seq held-key heartbeats (only after passing transit-age!).
        self.last_rx_host_mono_us = Some(host_mono_us);

        // 4. Process history batches (window > 63 dropped; deduped via 64-bit SACK bitmap; >250ms guarded;
        //    ALL-STATE failsafe_generation gating for KeyDown/MouseButtonDown!).
        let mut any_mismatched_gen_batch = false;
        for batch in &pkt.batches {
            if batch.batch_failsafe_generation != self.host_failsafe_gen {
                any_mismatched_gen_batch = true;
            }
            let bseq = batch.batch_seq;
            if self.highest_applied_hid_seq > 0
                && bseq.saturating_add(63) < self.highest_applied_hid_seq
            {
                self.stats.outside_64_window_drops += 1;
                continue;
            }
            if self.is_seq_marked_applied(bseq) {
                self.stats.duplicate_batch_drops += 1;
                continue;
            }

            let est_age_ms = u64::from(batch.batch_age_ms).saturating_add(transit_delay_ms);
            // Always mark SACK bitmap so sender stops retransmitting even if expired!
            self.mark_seq_applied(bseq);

            if est_age_ms > HID_MAX_AGE_MS {
                self.stats.expired_age_drops += 1;
                continue;
            }

            let gen_matches = batch.batch_failsafe_generation == self.host_failsafe_gen;

            // If in FailsafeLatched, only an explicit new Down event with matching failsafe_gen
            // and batch_seq > latched_at_seq unlatches!
            if let FailsafeState::Latched {
                epoch,
                latched_at_seq,
            } = self.failsafe
            {
                if epoch == self.current_epoch && bseq <= latched_at_seq {
                    continue;
                }
                if !gen_matches {
                    self.stats.stale_failsafe_gen_drops += 1;
                    continue;
                }
                let has_explicit_down = batch.events.iter().any(|ev| {
                    matches!(
                        ev.kind,
                        HidEventKind::KeyDown | HidEventKind::MouseButtonDown
                    )
                });
                if has_explicit_down {
                    self.failsafe = FailsafeState::Normal;
                }
            }

            for ev in &batch.events {
                if !gen_matches
                    && matches!(
                        ev.kind,
                        HidEventKind::KeyDown | HidEventKind::MouseButtonDown
                    )
                {
                    self.stats.stale_failsafe_gen_drops += 1;
                    continue;
                }
                self.apply_event(ev, &mut actions);
            }
        }

        // 5. Snapshot reconciliation ONLY when packet advances snapshot freshness.
        //    Phase 3 safety invariant: NEVER synthesize KeyDown/MouseButtonDown from a packet
        //    while FailsafeLatched, when any batch carries a stale `batch_failsafe_generation`,
        //    or when `pkt.seq <= last_failsafe_latched_seq_in_epoch` after a failsafe trip!
        let snapshot_newer = pkt.seq > self.highest_snapshot_seq
            || (pkt.seq == self.highest_snapshot_seq
                && pkt.controller_mono_us > self.highest_snapshot_mono_us);
        if snapshot_newer {
            self.highest_snapshot_seq = pkt.seq;
            self.highest_snapshot_mono_us = pkt.controller_mono_us;
            let latched = matches!(self.failsafe, FailsafeState::Latched { .. });
            let pre_latch_snapshot =
                self.host_failsafe_gen > 0 && pkt.seq <= self.last_failsafe_latched_seq_in_epoch;
            let allow_press = !latched && !any_mismatched_gen_batch && !pre_latch_snapshot;
            self.reconcile_snapshot(
                &pkt.pressed_keys_bitmap,
                pkt.mouse_buttons_mask,
                allow_press,
                &mut actions,
            );
        }

        let pong = self.build_pong(pkt.controller_mono_us, host_mono_us, last_sent_idr_frame_id);
        (actions, Some(pong))
    }

    /// Remainder-preserving `+200 ppm` bounded upward drift estimator(2)`).
    /// Returns `None` if `transit_delay_ms > HID_MAX_AGE_MS (250 ms)` WITHOUT mutating
    /// `offset_anchor_us`, `offset_anchor_host_us`, or `drift_rem_num`!
    fn estimate_and_commit_transit_delay_ms(
        &mut self,
        host_mono_us: u64,
        controller_mono_us: u64,
        echo_host_mono_us: u64,
    ) -> Option<u64> {
        let raw_offset: i128 = i128::from(host_mono_us) - i128::from(controller_mono_us);
        let rtt_ok = echo_host_mono_us == 0
            || host_mono_us.saturating_sub(echo_host_mono_us) <= INITIAL_ANCHOR_MAX_RTT_US;

        match self.offset_anchor_us {
            None => {
                if rtt_ok {
                    self.offset_anchor_us = Some(raw_offset);
                    self.offset_anchor_host_us = host_mono_us;
                    self.drift_rem_num = 0;
                    self.epoch_anchored = true;
                }
                Some(0)
            }
            Some(anchor) => {
                let dt_us = host_mono_us.saturating_sub(self.offset_anchor_host_us);
                let total_num = u128::from(dt_us) * u128::from(QUARTZ_MAX_DRIFT_PPM_NUM)
                    + u128::from(self.drift_rem_num);
                let max_up = (total_num / 1_000_000) as i128;
                let next_rem = (total_num % 1_000_000) as u64;

                let (anchor_eff, delay_ms, commit_rem) = if raw_offset < anchor {
                    (raw_offset, 0_u64, 0_u64)
                } else {
                    let eff = raw_offset.min(anchor + max_up);
                    let excess_us = (raw_offset - eff).max(0);
                    let age_ms = (excess_us / 1000) as u64;
                    let rem = if raw_offset < anchor + max_up {
                        0
                    } else {
                        next_rem
                    };
                    (eff, age_ms, rem)
                };

                if delay_ms > HID_MAX_AGE_MS {
                    return None;
                }
                self.offset_anchor_us = Some(anchor_eff);
                self.offset_anchor_host_us = host_mono_us;
                self.drift_rem_num = commit_rem;
                Some(delay_ms)
            }
        }
    }

    fn is_seq_marked_applied(&self, seq: u32) -> bool {
        if seq == 0 {
            return true;
        }
        if seq <= self.contiguous_applied_seq {
            return true;
        }
        if seq <= self.highest_applied_hid_seq {
            let delta = self.highest_applied_hid_seq - seq;
            if delta < 64 {
                return ((self.applied_batch_bitmap_64 >> delta) & 1) == 1;
            }
        }
        false
    }

    fn mark_seq_applied(&mut self, seq: u32) {
        if seq == 0 {
            return;
        }
        if self.highest_applied_hid_seq == 0 {
            self.highest_applied_hid_seq = seq;
            self.applied_batch_bitmap_64 = 1;
        } else if seq > self.highest_applied_hid_seq {
            let shift = seq - self.highest_applied_hid_seq;
            if shift >= 64 {
                self.applied_batch_bitmap_64 = 1;
            } else {
                self.applied_batch_bitmap_64 = (self.applied_batch_bitmap_64 << shift) | 1;
            }
            self.highest_applied_hid_seq = seq;
        } else {
            let delta = self.highest_applied_hid_seq - seq;
            if delta < 64 {
                self.applied_batch_bitmap_64 |= 1_u64 << delta;
            }
        }

        // Advance contiguous_applied_seq ONLY while there are zero gaps <= next!
        while self.contiguous_applied_seq < self.highest_applied_hid_seq {
            let next = self.contiguous_applied_seq + 1;
            let delta = self.highest_applied_hid_seq - next;
            if delta >= 64 {
                // Gap fell out of 64-bit tracking window (expired >63 behind) -> cannot certify
                // gapless delivery; leave contiguous_applied_seq strictly below the gap!
                break;
            }
            if ((self.applied_batch_bitmap_64 >> delta) & 1) == 1 {
                self.contiguous_applied_seq = next;
            } else {
                break;
            }
        }
    }

    fn apply_event(&mut self, ev: &HidEventWireV1, actions: &mut Vec<InjectedHidAction>) {
        match ev.kind {
            HidEventKind::KeyDown => {
                if !HidDatagramV1::is_scancode_pressed(&self.pressed_keys_bitmap, ev.code_or_btn) {
                    HidDatagramV1::set_pressed_scancode(
                        &mut self.pressed_keys_bitmap,
                        ev.code_or_btn,
                        true,
                    );
                    actions.push(InjectedHidAction::KeyDown(ev.code_or_btn));
                }
            }
            HidEventKind::KeyUp => {
                if HidDatagramV1::is_scancode_pressed(&self.pressed_keys_bitmap, ev.code_or_btn) {
                    HidDatagramV1::set_pressed_scancode(
                        &mut self.pressed_keys_bitmap,
                        ev.code_or_btn,
                        false,
                    );
                    actions.push(InjectedHidAction::KeyUp(ev.code_or_btn));
                }
            }
            HidEventKind::MouseMoveRel => {
                actions.push(InjectedHidAction::MouseMoveRel {
                    dx: ev.arg_x_i16(),
                    dy: ev.arg_y_i16(),
                });
            }
            HidEventKind::MouseMoveAbs => {
                actions.push(InjectedHidAction::MouseMoveAbs {
                    x: ev.arg_x_raw,
                    y: ev.arg_y_raw,
                });
            }
            HidEventKind::MouseButtonDown => {
                if ev.code_or_btn < 5 {
                    let bit = 1_u8 << ev.code_or_btn;
                    if (self.mouse_buttons_mask & bit) == 0 {
                        self.mouse_buttons_mask |= bit;
                        actions.push(InjectedHidAction::MouseButtonDown(ev.code_or_btn));
                    }
                }
            }
            HidEventKind::MouseButtonUp => {
                if ev.code_or_btn < 5 {
                    let bit = 1_u8 << ev.code_or_btn;
                    if (self.mouse_buttons_mask & bit) != 0 {
                        self.mouse_buttons_mask &= !bit;
                        actions.push(InjectedHidAction::MouseButtonUp(ev.code_or_btn));
                    }
                }
            }
            HidEventKind::MouseWheel => {
                actions.push(InjectedHidAction::MouseWheel {
                    dx: ev.arg_x_i16(),
                    dy: ev.arg_y_i16(),
                });
            }
        }
    }

    fn reconcile_snapshot(
        &mut self,
        target_keys: &[u8; 32],
        target_buttons: u8,
        allow_press: bool,
        actions: &mut Vec<InjectedHidAction>,
    ) {
        // Reconcile keys solely from pressed_keys_bitmap (single source of truth).
        for (byte_idx, &target_byte) in target_keys.iter().enumerate() {
            let diff = self.pressed_keys_bitmap[byte_idx] ^ target_byte;
            if diff == 0 {
                continue;
            }
            for bit in 0..8 {
                let mask = 1_u8 << bit;
                if (diff & mask) == 0 {
                    continue;
                }
                let scancode = ((byte_idx as u8) << 3) | bit;
                let want_down = (target_byte & mask) != 0;
                if want_down {
                    if allow_press {
                        self.pressed_keys_bitmap[byte_idx] |= mask;
                        actions.push(InjectedHidAction::KeyDown(scancode));
                    }
                } else {
                    self.pressed_keys_bitmap[byte_idx] &= !mask;
                    actions.push(InjectedHidAction::KeyUp(scancode));
                }
            }
        }

        // Reconcile mouse buttons
        for btn in 0..5_u8 {
            let mask = 1_u8 << btn;
            let cur = (self.mouse_buttons_mask & mask) != 0;
            let want = (target_buttons & mask) != 0;
            if cur && !want {
                self.mouse_buttons_mask &= !mask;
                actions.push(InjectedHidAction::MouseButtonUp(btn));
            } else if !cur && want && allow_press {
                self.mouse_buttons_mask |= mask;
                actions.push(InjectedHidAction::MouseButtonDown(btn));
            }
        }
    }

    fn release_all_held_inputs(&mut self) -> Vec<InjectedHidAction> {
        let mut actions = Vec::new();
        let mut had_non_modifier_key = false;
        let mut held_modifiers = Vec::new();

        // 1. Release all non-modifier keys first (`0x00..=0xDF` and `0xE8..=0xFF`, excluding `0xE0..=0xE7` in byte 28).
        for byte_idx in 0..32 {
            let b = self.pressed_keys_bitmap[byte_idx];
            if b == 0 {
                continue;
            }
            for bit in 0..8 {
                if (b & (1_u8 << bit)) == 0 {
                    continue;
                }
                let sc = ((byte_idx as u8) << 3) | bit;
                if byte_idx == 28 {
                    held_modifiers.push(sc);
                } else {
                    had_non_modifier_key = true;
                    actions.push(InjectedHidAction::KeyUp(sc));
                }
            }
            self.pressed_keys_bitmap[byte_idx] = 0;
        }

        // 2. Release all mouse buttons
        for btn in 0..5_u8 {
            if (self.mouse_buttons_mask & (1_u8 << btn)) != 0 {
                actions.push(InjectedHidAction::MouseButtonUp(btn));
            }
        }
        self.mouse_buttons_mask = 0;

        // 3. If an isolated Alt or Meta/GUI modifier was held without non-modifier keys, inject
        //    an F24 (0x73) mask pulse before releasing modifiers to prevent menu/Start popup!
        let has_alt_or_meta = held_modifiers
            .iter()
            .any(|sc| ALT_OR_META_SCANCODES.contains(sc));
        if has_alt_or_meta && !had_non_modifier_key {
            actions.push(InjectedHidAction::KeyDown(HID_SCANCODE_F24));
            actions.push(InjectedHidAction::KeyUp(HID_SCANCODE_F24));
            self.stats.f24_mask_pulses_injected += 1;
        }
        for mod_sc in held_modifiers {
            actions.push(InjectedHidAction::KeyUp(mod_sc));
        }
        actions
    }

    #[must_use]
    pub fn build_pong(
        &self,
        echo_controller_mono_us: u64,
        host_mono_us: u64,
        last_sent_idr_frame_id: u32,
    ) -> HostTelemetryPongDatagramV1 {
        let mut flags = 0_u8;
        if self.sensitive_field_active {
            flags |= HOST_STATE_FLAG_SENSITIVE_FIELD_ACTIVE;
        }
        if matches!(self.failsafe, FailsafeState::Latched { .. }) {
            flags |= HOST_STATE_FLAG_FAILSAFE_LATCHED;
        }
        HostTelemetryPongDatagramV1 {
            stream_id: self.stream_id,
            echoed_boot_epoch_id: self.current_epoch.max(1),
            highest_applied_hid_seq: self.highest_applied_hid_seq,
            echo_controller_mono_us,
            host_mono_us,
            applied_batch_bitmap_64: self.applied_batch_bitmap_64,
            contiguous_applied_seq: self.contiguous_applied_seq,
            last_sent_idr_frame_id,
            host_state_flags: flags,
            failsafe_generation: self.host_failsafe_gen,
        }
    }
}
