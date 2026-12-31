use std::collections::VecDeque;

use sdr_wire::{
    HID_DATAGRAM_FIXED_BYTES, HID_MAX_HISTORY_BATCHES, HID_MAX_WIRE_DATAGRAM_BYTES,
    HidDatagramV1, HidDeltaBatchV1, HidEventKind, HidEventWireV1, HostTelemetryPongDatagramV1,
};

pub const HID_HELD_HEARTBEAT_INTERVAL_MS: u64 = 40;
pub const HID_IDLE_HEARTBEAT_INTERVAL_MS: u64 = 150;
pub const HID_RETRANSMIT_LAN_US: u64 = 1_000; // 1.0 ms for ultra-low-RTT LAN (srtt <= 4 ms)
pub const HID_RETRANSMIT_MIN_US: u64 = 8_000; // 8 ms floor for WAN/relay)
pub const HID_RETRANSMIT_MAX_US: u64 = 25_000; // 25 ms ceiling)
/// Bounded 2-shot staggered proactive FEC offsets (3.5 ms, 27 ms) for newly enqueued discrete
/// key/click batches on WAN/relay (`srtt > 4 ms`) so a 25 ms CTMC Gilbert-Elliott burst never
/// pushes discrete P99 past 50 ms while keeping per-key overhead strictly <= 2 extra packets.
pub const HID_PROACTIVE_DISCRETE_FEC_OFFSETS_US: [u64; 2] = [3_500, 27_000];
pub const HID_MAX_UNACKED_DISCRETE_BATCHES: usize = 32;
const HID_EXPIRE_AGE_MS: u64 = 250;
const MAX_RECENT_REL_MOVES: usize = 3;
const EPOCH_WRAP_GUARD_SEQ: u32 = u32::MAX - 1024;

/// Computes the RTT-adaptive discrete HID retransmission interval in microseconds`):
/// - Direct LAN (`srtt_us <= 4_000`): `1.0 ms` (`1_000 us`) to survive 25 ms CTMC G-E bursts within
///   `<= 15 ms` P99 without flooding WAN/relay paths.
/// - WAN / Relay (`srtt_us > 4_000`): strictly `clamp(srtt_us / 2, 8_000, 25_000)` (`8..25 ms`).
#[must_use]
pub const fn compute_discrete_retransmit_interval_us(srtt_us: u64) -> u64 {
    if srtt_us <= 4_000 {
        HID_RETRANSMIT_LAN_US
    } else {
        let half = srtt_us / 2;
        if half < HID_RETRANSMIT_MIN_US {
            HID_RETRANSMIT_MIN_US
        } else if half > HID_RETRANSMIT_MAX_US {
            HID_RETRANSMIT_MAX_US
        } else {
            half
        }
    }
}

#[derive(Clone, Debug)]
struct TrackedDiscreteBatch {
    batch_seq: u32,
    captured_mono_us: u64,
    batch_failsafe_generation: u8,
    events: Vec<HidEventWireV1>,
}

#[derive(Clone, Debug)]
struct RecentMoveBatch {
    batch_seq: u32,
    captured_mono_us: u64,
    batch_failsafe_generation: u8,
    events: Vec<HidEventWireV1>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HidSenderStats {
    pub datagrams_built: u64,
    pub discrete_batches_enqueued: u64,
    pub discrete_batches_acked: u64,
    pub hid_expired_discrete_batches: u64,
    pub heartbeats_sent: u64,
}

/// 125 Hz HID controller-side sender:
/// - Logic-session-scoped `boot_epoch_id` (invariant across MBB promotion / 30m renewal!).
/// - Active eviction of `batch_age_ms > 250` unacked discrete batches (prevents 8-slot lockup).
/// - Guarantees >= 1 slot for the newest discrete batch + up to 7 oldest valid unacked discrete
///   batches + up to 3 recent relative moves (ascending `batch_seq <= app_hdr.seq`).
/// - 64-bit SACK retirement gated on matching `boot_epoch_id`.
/// - 40 ms held-key heartbeat / 150 ms idle heartbeat.
#[derive(Debug)]
pub struct HidControllerSender {
    stream_id: u16,
    boot_epoch_id: u32,
    next_seq: u32,
    last_host_mono_us: u64,
    pressed_keys_bitmap: [u8; 32],
    mouse_buttons_mask: u8,
    abs_pointer: Option<(u16, u16)>,
    unacked_discrete: VecDeque<TrackedDiscreteBatch>,
    recent_moves: VecDeque<RecentMoveBatch>,
    last_send_mono_us: Option<u64>,
    newest_discrete_enqueued_us: Option<u64>,
    proactive_fec_batch_seq: Option<u32>,
    proactive_fec_sent: u8,
    acked_failsafe_gen: u8,
    stats: HidSenderStats,
}

impl HidControllerSender {
    #[must_use]
    pub fn new(stream_id: u16, initial_boot_epoch_id: u32) -> Self {
        Self {
            stream_id,
            boot_epoch_id: initial_boot_epoch_id.max(1),
            next_seq: 0,
            last_host_mono_us: 0,
            pressed_keys_bitmap: [0_u8; 32],
            mouse_buttons_mask: 0,
            abs_pointer: None,
            unacked_discrete: VecDeque::new(),
            recent_moves: VecDeque::new(),
            last_send_mono_us: None,
            newest_discrete_enqueued_us: None,
            proactive_fec_batch_seq: None,
            proactive_fec_sent: 0,
            acked_failsafe_gen: 0,
            stats: HidSenderStats::default(),
        }
    }

    #[must_use]
    pub fn acked_failsafe_gen(&self) -> u8 {
        self.acked_failsafe_gen
    }

    #[must_use]
    pub fn boot_epoch_id(&self) -> u32 {
        self.boot_epoch_id
    }

    #[must_use]
    pub fn latest_seq(&self) -> u32 {
        self.next_seq
    }

    #[must_use]
    pub fn unacked_discrete_len(&self) -> usize {
        self.unacked_discrete.len()
    }

    #[must_use]
    pub fn stats(&self) -> HidSenderStats {
        self.stats
    }

    #[must_use]
    pub fn has_held_inputs(&self) -> bool {
        self.mouse_buttons_mask != 0 || self.pressed_keys_bitmap.iter().any(|&b| b != 0)
    }

    /// Explicitly rotates session epoch ONLY on new logical session / controller restart.
    /// NEVER called during MBB path promotion or 30m renewal!
    pub fn rotate_session_epoch(&mut self, new_epoch_id: u32) {
        self.boot_epoch_id = if new_epoch_id == 0 || new_epoch_id == self.boot_epoch_id {
            self.boot_epoch_id.wrapping_add(1).max(1)
        } else {
            new_epoch_id
        };
        self.next_seq = 0;
        self.unacked_discrete.clear();
        self.recent_moves.clear();
        self.newest_discrete_enqueued_us = None;
        self.proactive_fec_batch_seq = None;
        self.proactive_fec_sent = 0;
    }

    fn is_failsafe_gen_forward(current: u8, incoming: u8) -> bool {
        if incoming == 0 || incoming == current {
            return false;
        }
        if current == 0 {
            return true;
        }
        // Strict forward progression over the 255-element ring 1..=255 (skipping 0).
        let cur_idx = u16::from(current - 1);
        let inc_idx = u16::from(incoming - 1);
        let delta = (inc_idx + 255 - cur_idx) % 255;
        (1..=127).contains(&delta)
    }

    /// Processes a 60B `HostTelemetryPongDatagramV1` (`0x07`) SACK feedback packet.
    /// Ignores pongs from stale epochs! Synchronizes `acked_failsafe_gen` ONLY on strictly forward
    /// modulo-255 progression with monotonic `host_mono_us >= last_host_mono_us` so out-of-order
    /// dual-leg Pongs can NEVER roll back `acked_failsafe_gen` or wipe newly pressed keys(4)`).
    pub fn on_host_pong(&mut self, pong: &HostTelemetryPongDatagramV1) {
        if pong.echoed_boot_epoch_id != self.boot_epoch_id {
            return;
        }
        let monotonic_host_ts = pong.host_mono_us >= self.last_host_mono_us;
        if monotonic_host_ts {
            self.last_host_mono_us = pong.host_mono_us;
        }
        if pong.failsafe_generation != self.acked_failsafe_gen {
            if monotonic_host_ts
                && Self::is_failsafe_gen_forward(self.acked_failsafe_gen, pong.failsafe_generation)
            {
                self.acked_failsafe_gen = pong.failsafe_generation;
                self.unacked_discrete.clear();
                self.pressed_keys_bitmap = [0_u8; 32];
                self.mouse_buttons_mask = 0;
                self.newest_discrete_enqueued_us = None;
                self.proactive_fec_batch_seq = None;
                self.proactive_fec_sent = 0;
            }
            // Stale / rolled-back failsafe generation Pong from a slow leg MUST be ignored completely!
            return;
        }
        let before = self.unacked_discrete.len();
        self.unacked_discrete
            .retain(|b| !pong.is_batch_acked(b.batch_seq));
        if self
            .proactive_fec_batch_seq
            .is_some_and(|s| pong.is_batch_acked(s))
            || self.unacked_discrete.is_empty()
        {
            self.newest_discrete_enqueued_us = None;
            self.proactive_fec_batch_seq = None;
            self.proactive_fec_sent = 0;
        }
        let retired = before.saturating_sub(self.unacked_discrete.len());
        self.stats.discrete_batches_acked = self
            .stats
            .discrete_batches_acked
            .saturating_add(retired as u64);
    }

    /// Evicts any unacked discrete batches whose age exceeds 250 ms`).
    pub fn evict_expired_batches(&mut self, now_mono_us: u64) -> usize {
        let mut evicted = 0_usize;
        while let Some(front) = self.unacked_discrete.front() {
            let age_ms = now_mono_us.saturating_sub(front.captured_mono_us) / 1000;
            if age_ms > HID_EXPIRE_AGE_MS {
                self.unacked_discrete.pop_front();
                evicted += 1;
            } else {
                break;
            }
        }
        if self.unacked_discrete.is_empty() {
            self.newest_discrete_enqueued_us = None;
            self.proactive_fec_batch_seq = None;
            self.proactive_fec_sent = 0;
        }
        self.recent_moves.retain(|m| {
            now_mono_us.saturating_sub(m.captured_mono_us) / 1000 <= HID_EXPIRE_AGE_MS
        });
        self.stats.hid_expired_discrete_batches = self
            .stats
            .hid_expired_discrete_batches
            .saturating_add(evicted as u64);
        evicted
    }

    /// Records a new batch of local HID events, updates authoritative state snapshot, and builds
    /// the outgoing `HidDatagramV1`.
    pub fn push_events_and_build(
        &mut self,
        events: Vec<HidEventWireV1>,
        now_mono_us: u64,
    ) -> HidDatagramV1 {
        if self.next_seq >= EPOCH_WRAP_GUARD_SEQ {
            self.rotate_session_epoch(self.boot_epoch_id.wrapping_add(1));
        }

        // Update authoritative key/mouse/abs snapshot state
        let mut has_discrete = false;
        for ev in &events {
            match ev.kind {
                HidEventKind::KeyDown => {
                    has_discrete = true;
                    HidDatagramV1::set_pressed_scancode(
                        &mut self.pressed_keys_bitmap,
                        ev.code_or_btn,
                        true,
                    );
                }
                HidEventKind::KeyUp => {
                    has_discrete = true;
                    HidDatagramV1::set_pressed_scancode(
                        &mut self.pressed_keys_bitmap,
                        ev.code_or_btn,
                        false,
                    );
                }
                HidEventKind::MouseButtonDown => {
                    has_discrete = true;
                    if ev.code_or_btn < 5 {
                        self.mouse_buttons_mask |= 1_u8 << ev.code_or_btn;
                    }
                }
                HidEventKind::MouseButtonUp => {
                    has_discrete = true;
                    if ev.code_or_btn < 5 {
                        self.mouse_buttons_mask &= !(1_u8 << ev.code_or_btn);
                    }
                }
                HidEventKind::MouseWheel => {
                    has_discrete = true;
                }
                HidEventKind::MouseMoveAbs => {
                    self.abs_pointer = Some((ev.arg_x_raw, ev.arg_y_raw));
                }
                HidEventKind::MouseMoveRel => {
                    self.abs_pointer = None;
                }
            }
        }

        if !events.is_empty() {
            self.next_seq = self.next_seq.saturating_add(1);
            let seq = self.next_seq;
            if has_discrete {
                while self.unacked_discrete.len() >= HID_MAX_UNACKED_DISCRETE_BATCHES {
                    self.unacked_discrete.pop_front();
                    self.stats.hid_expired_discrete_batches += 1;
                }
                self.unacked_discrete.push_back(TrackedDiscreteBatch {
                    batch_seq: seq,
                    captured_mono_us: now_mono_us,
                    batch_failsafe_generation: self.acked_failsafe_gen,
                    events,
                });
                self.newest_discrete_enqueued_us = Some(now_mono_us);
                self.proactive_fec_batch_seq = Some(seq);
                self.proactive_fec_sent = 0;
                self.stats.discrete_batches_enqueued += 1;
            } else {
                if self.recent_moves.len() >= MAX_RECENT_REL_MOVES {
                    self.recent_moves.pop_front();
                }
                self.recent_moves.push_back(RecentMoveBatch {
                    batch_seq: seq,
                    captured_mono_us: now_mono_us,
                    batch_failsafe_generation: self.acked_failsafe_gen,
                    events,
                });
            }
        }

        self.build_datagram(now_mono_us)
    }

    /// Returns the monotonic timestamp (us) at which the next bounded 1-shot proactive FEC copy
    /// for the newest unacked discrete batch is due on WAN/relay (`srtt_us > 4_000`), or `None`
    /// once both staggered copies (`+3.5 ms`, `+27 ms`) have been emitted or the batch is ACKed.
    #[must_use]
    pub fn next_proactive_fec_due_us(&self, srtt_us: u64) -> Option<u64> {
        if srtt_us <= 4_000 || self.unacked_discrete.is_empty() {
            return None;
        }
        let enq_us = self.newest_discrete_enqueued_us?;
        let offset = *HID_PROACTIVE_DISCRETE_FEC_OFFSETS_US.get(self.proactive_fec_sent as usize)?;
        Some(enq_us.saturating_add(offset))
    }

    /// Periodic tick for RTT-adaptive discrete retransmission (`1.0 ms` on LAN `srtt <= 4 ms`;
    /// bounded 2-shot staggered FEC `+3.5 ms` / `+27 ms` plus `clamp(srtt/2, 8 ms, 25 ms)` periodic
    /// SACK retries on WAN/relay) or held-key (`40 ms`) / idle (`150 ms`)
    /// heartbeat.
    pub fn poll_periodic_datagram(
        &mut self,
        now_mono_us: u64,
        srtt_us: u64,
    ) -> Option<HidDatagramV1> {
        self.evict_expired_batches(now_mono_us);
        if let Some(due_us) = self.next_proactive_fec_due_us(srtt_us)
            && now_mono_us >= due_us
        {
            self.proactive_fec_sent = self.proactive_fec_sent.saturating_add(1);
            return Some(self.build_datagram(now_mono_us));
        }

        let elapsed_us = self
            .last_send_mono_us
            .map_or(u64::MAX, |last| now_mono_us.saturating_sub(last));

        if !self.unacked_discrete.is_empty() {
            let retx_us = compute_discrete_retransmit_interval_us(srtt_us);
            if elapsed_us >= retx_us {
                return Some(self.build_datagram(now_mono_us));
            }
            return None;
        }

        let hb_interval_us = if self.has_held_inputs() {
            HID_HELD_HEARTBEAT_INTERVAL_MS * 1_000
        } else {
            HID_IDLE_HEARTBEAT_INTERVAL_MS * 1_000
        };
        if elapsed_us >= hb_interval_us {
            self.stats.heartbeats_sent += 1;
            return Some(self.build_heartbeat_only(now_mono_us));
        }
        None
    }

    fn build_heartbeat_only(&mut self, now_mono_us: u64) -> HidDatagramV1 {
        self.last_send_mono_us = Some(now_mono_us);
        self.stats.datagrams_built += 1;
        let (has_abs, px, py) = match self.abs_pointer {
            Some((x, y)) => (true, x, y),
            None => (false, 0, 0),
        };
        HidDatagramV1 {
            stream_id: self.stream_id,
            boot_epoch_id: self.boot_epoch_id,
            seq: self.next_seq,
            is_heartbeat_only: true,
            has_abs_pointer: has_abs,
            controller_mono_us: now_mono_us,
            echo_host_mono_us: self.last_host_mono_us,
            modifier_mask: self.pressed_keys_bitmap[28],
            mouse_buttons_mask: self.mouse_buttons_mask,
            pointer_abs_x: px,
            pointer_abs_y: py,
            pressed_keys_bitmap: self.pressed_keys_bitmap,
            batches: Vec::new(),
        }
    }

    fn build_datagram(&mut self, now_mono_us: u64) -> HidDatagramV1 {
        // 1. Evict stale (> 250ms) unacked discrete batches BEFORE slot allocation!
        self.evict_expired_batches(now_mono_us);
        self.last_send_mono_us = Some(now_mono_us);
        self.stats.datagrams_built += 1;

        let mut selected: Vec<HidDeltaBatchV1> = Vec::with_capacity(HID_MAX_HISTORY_BATCHES);
        let mut wire_bytes = HID_DATAGRAM_FIXED_BYTES;

        // 2. Pack discrete batches: up to 7 oldest valid unacked + ALWAYS reserve >= 1 slot for
        //    the newest valid discrete batch (if > 8 unacked discrete batches exist).
        let n_disc = self.unacked_discrete.len();
        if n_disc > 0 {
            let newest = self.unacked_discrete.back().unwrap();
            let newest_batch = HidDeltaBatchV1 {
                batch_seq: newest.batch_seq,
                batch_age_ms: (now_mono_us.saturating_sub(newest.captured_mono_us) / 1000)
                    .min(u16::MAX as u64) as u16,
                batch_failsafe_generation: newest.batch_failsafe_generation,
                events: newest.events.clone(),
            };
            let newest_len = newest_batch.wire_len();

            // Reserve space for newest_batch first
            let budget_for_older = HID_MAX_WIRE_DATAGRAM_BYTES.saturating_sub(wire_bytes + newest_len);
            let mut older_used = 0_usize;
            for b in self.unacked_discrete.iter().take(n_disc.saturating_sub(1)) {
                if selected.len() >= HID_MAX_HISTORY_BATCHES - 1 {
                    break;
                }
                let candidate = HidDeltaBatchV1 {
                    batch_seq: b.batch_seq,
                    batch_age_ms: (now_mono_us.saturating_sub(b.captured_mono_us) / 1000)
                        .min(u16::MAX as u64) as u16,
                    batch_failsafe_generation: b.batch_failsafe_generation,
                    events: b.events.clone(),
                };
                let blen = candidate.wire_len();
                if older_used + blen <= budget_for_older {
                    older_used += blen;
                    selected.push(candidate);
                } else {
                    break;
                }
            }
            wire_bytes += older_used;
            if wire_bytes + newest_len <= HID_MAX_WIRE_DATAGRAM_BYTES
                && selected.len() < HID_MAX_HISTORY_BATCHES
            {
                wire_bytes += newest_len;
                selected.push(newest_batch);
            }
        }

        // 3. Fill remaining slots with recent relative move batches (most recent first, then sort ascending).
        let remaining_slots = HID_MAX_HISTORY_BATCHES.saturating_sub(selected.len());
        if remaining_slots > 0 && !self.recent_moves.is_empty() {
            let mut moves_to_add = Vec::new();
            for m in self.recent_moves.iter().rev() {
                if moves_to_add.len() >= remaining_slots {
                    break;
                }
                let candidate = HidDeltaBatchV1 {
                    batch_seq: m.batch_seq,
                    batch_age_ms: (now_mono_us.saturating_sub(m.captured_mono_us) / 1000)
                        .min(u16::MAX as u64) as u16,
                    batch_failsafe_generation: m.batch_failsafe_generation,
                    events: m.events.clone(),
                };
                let blen = candidate.wire_len();
                if wire_bytes + blen <= HID_MAX_WIRE_DATAGRAM_BYTES {
                    wire_bytes += blen;
                    moves_to_add.push(candidate);
                }
            }
            selected.extend(moves_to_add);
        }

        // Ensure strictly ascending batch_seq across all included batches.
        selected.sort_by_key(|b| b.batch_seq);
        selected.dedup_by_key(|b| b.batch_seq);

        let is_heartbeat_only = selected.is_empty();
        let (has_abs, px, py) = match self.abs_pointer {
            Some((x, y)) => (true, x, y),
            None => (false, 0, 0),
        };
        HidDatagramV1 {
            stream_id: self.stream_id,
            boot_epoch_id: self.boot_epoch_id,
            seq: self.next_seq,
            is_heartbeat_only,
            has_abs_pointer: has_abs,
            controller_mono_us: now_mono_us,
            echo_host_mono_us: self.last_host_mono_us,
            modifier_mask: self.pressed_keys_bitmap[28],
            mouse_buttons_mask: self.mouse_buttons_mask,
            pointer_abs_x: px,
            pointer_abs_y: py,
            pressed_keys_bitmap: self.pressed_keys_bitmap,
            batches: selected,
        }
    }
}
