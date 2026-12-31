use std::collections::{BTreeMap, HashMap};

use sdr_wire::{VideoFeedbackDatagramV1, VideoFeedbackKind, VideoUniStreamFrameV1};

pub const MAX_REORDER_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
pub const MAX_REORDER_FRAMES: usize = 32;
pub const MAX_IDR_ASSEMBLY_MS: u64 = 2_000;
pub const DEFAULT_REORDER_TIMEOUT_US: u64 = 30_000; // 30 ms for missing P predecessor

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VideoRxStats {
    pub decoded_frames: u64,
    pub decoded_idr_frames: u64,
    pub decoded_goodput_bytes: u64,
    pub undecodable_dropped_frames: u64,
    pub superseded_stopped_streams: u64,
    pub pli_emitted: u64,
    pub probe_padding_bytes_discarded: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VideoRecvOutcome {
    pub decoded_frames: Vec<VideoUniStreamFrameV1>,
    pub pli_to_send: Option<VideoFeedbackDatagramV1>,
}

#[derive(Clone, Debug)]
struct BufferedFrame {
    frame: VideoUniStreamFrameV1,
    arrived_mono_us: u64,
}

/// IDR-aware bounded byte+time video reorder buffer (Principle 4):
/// - Strictly verifies `ref_frame_id == last_decoded_frame_id` (or `is_keyframe`).
/// - Orphan P-frames are dropped with 0 goodput bytes and trigger PLI.
/// - While an opened predecessor IDR stream is actively receiving bytes (`< 2_000 ms`), suspends
///   reorder timeout & overflow PLI triggers for dependent frames!
#[derive(Debug)]
pub struct VideoReorderBuffer {
    stream_id: u16,
    last_decoded_frame_id: u32,
    latest_completed_idr_frame_id: u32,
    buffered: BTreeMap<u32, BufferedFrame>,
    buffered_bytes: usize,
    /// Open IDR streams currently receiving bytes: `frame_id -> (started_mono_us, last_progress_mono_us)`.
    in_flight_idrs: HashMap<u32, (u64, u64)>,
    pli_seq: u32,
    pending_pli_broken_frame: Option<u32>,
    last_pli_sent_mono_us: Option<u64>,
    /// Anti-drift monotonic capture-to-receive raw offset anchor:
    /// anchors directly on `raw_offset = now_mono_us - capture_mono_us` (never subtracting
    /// initial/volatile `srtt/2` into the persistent anchor!) so high initial handshake RTT or
    /// transient SRTT spikes can NEVER poison `est_age_us`.
    min_raw_offset_us: Option<i128>,
    min_raw_offset_anchor_mono_us: u64,
    min_rtt_us: Option<u64>,
    stats: VideoRxStats,
}

impl VideoReorderBuffer {
    #[must_use]
    pub fn new(stream_id: u16) -> Self {
        Self {
            stream_id,
            last_decoded_frame_id: 0,
            latest_completed_idr_frame_id: 0,
            buffered: BTreeMap::new(),
            buffered_bytes: 0,
            in_flight_idrs: HashMap::new(),
            pli_seq: 0,
            pending_pli_broken_frame: None,
            last_pli_sent_mono_us: None,
            min_raw_offset_us: None,
            min_raw_offset_anchor_mono_us: 0,
            min_rtt_us: None,
            stats: VideoRxStats::default(),
        }
    }

    fn update_clock_offset_and_estimate_age_us(
        &mut self,
        capture_mono_us: u64,
        now_mono_us: u64,
        srtt_us: u64,
    ) -> u64 {
        if srtt_us > 0 && srtt_us < 300_000 {
            self.min_rtt_us = Some(self.min_rtt_us.map_or(srtt_us, |prev| prev.min(srtt_us)));
        }
        let one_way_us = self.min_rtt_us.unwrap_or(srtt_us) / 2;
        let raw_offset = (now_mono_us as i128) - (capture_mono_us as i128);
        let expected_min_raw = match self.min_raw_offset_us {
            None => {
                if srtt_us < 300_000 {
                    self.min_raw_offset_us = Some(raw_offset);
                    self.min_raw_offset_anchor_mono_us = now_mono_us;
                    raw_offset
                } else {
                    return one_way_us;
                }
            }
            Some(prev) => {
                let elapsed_us =
                    now_mono_us.saturating_sub(self.min_raw_offset_anchor_mono_us) as i128;
                // Allow at most +200 ppm crystal drift upward, while ratcheting strictly downward
                // whenever a cleaner low-queue frame reveals a truer raw baseline.
                let max_drift = (elapsed_us * 200) / 1_000_000;
                let expected = prev + max_drift;
                if raw_offset < prev {
                    self.min_raw_offset_us = Some(raw_offset);
                    self.min_raw_offset_anchor_mono_us = now_mono_us;
                    raw_offset
                } else {
                    expected
                }
            }
        };
        let excess_delay_us = (raw_offset - expected_min_raw).max(0) as u64;
        excess_delay_us.saturating_add(one_way_us)
    }

    fn estimate_age_us(&self, capture_mono_us: u64, now_mono_us: u64, srtt_us: u64) -> Option<u64> {
        let prev = self.min_raw_offset_us?;
        let elapsed_us = now_mono_us.saturating_sub(self.min_raw_offset_anchor_mono_us) as i128;
        let expected = prev + (elapsed_us * 200) / 1_000_000;
        let raw_offset = (now_mono_us as i128) - (capture_mono_us as i128);
        let excess_delay_us = (raw_offset - expected).max(0) as u64;
        let one_way_us = self.min_rtt_us.unwrap_or(srtt_us) / 2;
        Some(excess_delay_us.saturating_add(one_way_us))
    }

    #[must_use]
    pub fn stats(&self) -> VideoRxStats {
        self.stats
    }

    #[must_use]
    pub fn last_decoded_frame_id(&self) -> u32 {
        self.last_decoded_frame_id
    }

    /// Returns `true` if a stream carrying `frame_id` is older than our latest completed IDR and
    /// should immediately be aborted with `recv_stream.stop(VIDEO_STOP_SUPERSEDED_BY_NEWER_IDR)`.
    #[must_use]
    pub fn should_stop_superseded_stream(&self, frame_id: u32) -> bool {
        self.latest_completed_idr_frame_id > 0 && frame_id < self.latest_completed_idr_frame_id
    }

    /// Records that an IDR UniStream header has been opened and is actively receiving bytes.
    pub fn mark_idr_stream_progress(&mut self, frame_id: u32, now_mono_us: u64) {
        self.in_flight_idrs
            .entry(frame_id)
            .and_modify(|(_, last)| *last = now_mono_us)
            .or_insert((now_mono_us, now_mono_us));
    }

    /// Records that an in-flight stream was reset/aborted by the sender or timed out.
    pub fn mark_stream_reset(&mut self, frame_id: u32, now_mono_us: u64) -> Option<VideoFeedbackDatagramV1> {
        self.in_flight_idrs.remove(&frame_id);
        if frame_id > self.last_decoded_frame_id {
            self.request_pli(frame_id, now_mono_us, 40_000)
        } else {
            None
        }
    }

    pub fn record_superseded_stop(&mut self) {
        self.stats.superseded_stopped_streams += 1;
    }

    pub fn record_probe_padding_discarded(&mut self, bytes: usize) {
        self.stats.probe_padding_bytes_discarded = self
            .stats
            .probe_padding_bytes_discarded
            .saturating_add(bytes as u64);
    }

    fn has_active_predecessor_idr(&self, target_frame_id: u32, now_mono_us: u64) -> bool {
        self.in_flight_idrs.iter().any(|(&idr_id, &(start_us, _))| {
            idr_id <= target_frame_id
                && now_mono_us.saturating_sub(start_us) < MAX_IDR_ASSEMBLY_MS * 1000
        })
    }

    /// Ingests a completely received `VideoUniStreamFrameV1` and returns any decodable frames plus
    /// an optional `PLI_REQUEST_IDR` feedback datagram.
    pub fn on_frame_received(
        &mut self,
        frame: VideoUniStreamFrameV1,
        now_mono_us: u64,
        srtt_us: u64,
    ) -> VideoRecvOutcome {
        let fid = frame.app_header.frame_id;
        let is_idr = frame.is_keyframe();
        self.in_flight_idrs.remove(&fid);

        let est_age_us = self.update_clock_offset_and_estimate_age_us(
            frame.meta.capture_mono_us,
            now_mono_us,
            srtt_us,
        );

        if fid <= self.last_decoded_frame_id
            || self.should_stop_superseded_stream(fid)
            || (!is_idr && self.pending_pli_broken_frame.is_some_and(|b| fid <= b))
        {
            self.stats.undecodable_dropped_frames += 1;
            return VideoRecvOutcome {
                decoded_frames: Vec::new(),
                pli_to_send: None,
            };
        }

        // Principle 3: enforce wire `meta.deadline_2ms` on non-IDR P-frames
        // (IDR frames and frames waiting on an in-flight IDR are strictly exempt).
        // RTT-stratified reject bound:
        // - Low-RTT LAN (`srtt_us < 15_000`): strictly enforce wire `deadline_2ms + 4 ms` so
        //   stale CTMC-burst P-frames (e.g. 59 ms) are never decoded past the 40 ms LAN budget.
        // - WAN / Relay (`srtt_us >= 15_000`): preserve 108 ms floor so queued 1-retx P-frames
        //   on 20 ms RTT shallow-buffer links are never falsely killed while stale >112 ms 2-retx
        //   P-frames on 40 ms relay are cleanly rejected with 0 goodput + PLI.
        let frame_deadline_us = u64::from(frame.meta.deadline_2ms).max(1) * 2_000;
        let rx_reject_limit_us = Self::rx_reject_limit_us(frame_deadline_us, srtt_us);
        if !is_idr
            && !self.has_active_predecessor_idr(fid, now_mono_us)
            && est_age_us > rx_reject_limit_us
        {
            self.stats.undecodable_dropped_frames += 1;
            let pli = self.request_pli(fid, now_mono_us, srtt_us);
            return VideoRecvOutcome {
                decoded_frames: Vec::new(),
                pli_to_send: pli,
            };
        }

        if is_idr {
            self.latest_completed_idr_frame_id = self.latest_completed_idr_frame_id.max(fid);
            // Drop any buffered frames older than this new IDR (orphan P-frames count 0 goodput).
            let stale_keys: Vec<u32> = self
                .buffered
                .keys()
                .copied()
                .filter(|&k| k < fid)
                .collect();
            for k in stale_keys {
                if let Some(old) = self.buffered.remove(&k) {
                    self.buffered_bytes = self.buffered_bytes.saturating_sub(old.frame.payload.len());
                    self.stats.undecodable_dropped_frames += 1;
                }
            }
            // Clear pending PLI if this IDR repairs it.
            if self
                .pending_pli_broken_frame
                .is_some_and(|broken| fid >= broken)
            {
                self.pending_pli_broken_frame = None;
            }
        }

        let payload_len = frame.payload.len();
        self.buffered.insert(
            fid,
            BufferedFrame {
                frame,
                arrived_mono_us: now_mono_us,
            },
        );
        self.buffered_bytes = self.buffered_bytes.saturating_add(payload_len);

        let decoded = self.drain_decodable();
        let pli = self.check_reorder_bounds_and_timeouts(now_mono_us, srtt_us);
        VideoRecvOutcome {
            decoded_frames: decoded,
            pli_to_send: pli,
        }
    }

    pub fn on_tick(&mut self, now_mono_us: u64, srtt_us: u64) -> Option<VideoFeedbackDatagramV1> {
        // Expire any hung IDR streams past MAX_IDR_ASSEMBLY_MS (2000ms)
        self.in_flight_idrs
            .retain(|_, &mut (start_us, _)| now_mono_us.saturating_sub(start_us) < MAX_IDR_ASSEMBLY_MS * 1000);
        self.check_reorder_bounds_and_timeouts(now_mono_us, srtt_us)
    }

    fn drain_decodable(&mut self) -> Vec<VideoUniStreamFrameV1> {
        let mut out = Vec::new();
        loop {
            let next_decodable = self
                .buffered
                .iter()
                .next()
                .and_then(|(&fid, bf)| {
                    if bf.frame.is_keyframe()
                        || (self.last_decoded_frame_id > 0
                            && bf.frame.meta.ref_frame_id == self.last_decoded_frame_id)
                    {
                        Some(fid)
                    } else {
                        None
                    }
                });
            let Some(fid) = next_decodable else {
                break;
            };
            let bf = self.buffered.remove(&fid).expect("present");
            self.buffered_bytes = self.buffered_bytes.saturating_sub(bf.frame.payload.len());
            self.last_decoded_frame_id = fid;
            self.stats.decoded_frames += 1;
            if bf.frame.is_keyframe() {
                self.stats.decoded_idr_frames += 1;
            }
            self.stats.decoded_goodput_bytes = self
                .stats
                .decoded_goodput_bytes
                .saturating_add(bf.frame.payload.len() as u64);
            out.push(bf.frame);
        }
        out
    }

    fn rx_reject_limit_us(frame_deadline_us: u64, srtt_us: u64) -> u64 {
        if srtt_us >= 15_000 {
            frame_deadline_us.saturating_add(7_000).max(108_000)
        } else {
            frame_deadline_us.saturating_add(4_000)
        }
    }

    fn check_reorder_bounds_and_timeouts(
        &mut self,
        now_mono_us: u64,
        srtt_us: u64,
    ) -> Option<VideoFeedbackDatagramV1> {
        // Enforce hard byte cap even if waiting, evicting oldest un-decodable orphans first.
        while self.buffered_bytes > MAX_REORDER_BYTES {
            let Some(&oldest_fid) = self.buffered.keys().next() else {
                break;
            };
            if let Some(old) = self.buffered.remove(&oldest_fid) {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(old.frame.payload.len());
                self.stats.undecodable_dropped_frames += 1;
            }
        }

        if let Some((&first_fid, first_bf)) = self.buffered.iter().next() {
            // If an IDR predecessor stream is open and actively receiving (< 2000ms), suspend timeout/overflow PLI!
            if self.has_active_predecessor_idr(first_fid, now_mono_us) {
                return None;
            }

            let frame_deadline_us = u64::from(first_bf.frame.meta.deadline_2ms).max(1) * 2_000;
            let rx_reject_limit_us = Self::rx_reject_limit_us(frame_deadline_us, srtt_us);
            let wait_limit_us = if srtt_us >= 15_000 {
                frame_deadline_us
                    .saturating_sub((srtt_us * 3) / 4)
                    .clamp(55_000, 260_000)
            } else {
                frame_deadline_us.clamp(24_000, 40_000)
            };
            let age_expired = !first_bf.frame.is_keyframe()
                && self
                    .estimate_age_us(first_bf.frame.meta.capture_mono_us, now_mono_us, srtt_us)
                    .is_some_and(|age| age > rx_reject_limit_us);
            let timed_out =
                now_mono_us.saturating_sub(first_bf.arrived_mono_us) >= wait_limit_us
                    || age_expired;
            let overflowed = self.buffered.len() > MAX_REORDER_FRAMES;
            if timed_out || overflowed {
                // Drop broken orphan frames (0 goodput bytes!) and trigger PLI.
                let broken_ref = first_bf.frame.meta.ref_frame_id.max(first_fid);
                while let Some((&fid, _)) = self.buffered.iter().next() {
                    if let Some(old) = self.buffered.remove(&fid) {
                        self.buffered_bytes =
                            self.buffered_bytes.saturating_sub(old.frame.payload.len());
                        self.stats.undecodable_dropped_frames += 1;
                    }
                    if self.buffered.len() <= MAX_REORDER_FRAMES / 2 && !timed_out {
                        break;
                    }
                }
                return self.request_pli(broken_ref, now_mono_us, srtt_us);
            }
        }

        // Retransmit active pending PLI every max(1 RTT, 40 ms) until repaired.
        if let Some(broken) = self.pending_pli_broken_frame {
            return self.request_pli(broken, now_mono_us, srtt_us);
        }
        None
    }

    fn request_pli(
        &mut self,
        broken_frame_id: u32,
        now_mono_us: u64,
        srtt_us: u64,
    ) -> Option<VideoFeedbackDatagramV1> {
        self.pending_pli_broken_frame = Some(
            self.pending_pli_broken_frame
                .map_or(broken_frame_id, |prev| prev.max(broken_frame_id)),
        );
        let interval_us = srtt_us.max(40_000);
        if let Some(last_us) = self.last_pli_sent_mono_us
            && now_mono_us.saturating_sub(last_us) < interval_us
        {
            return None;
        }
        self.last_pli_sent_mono_us = Some(now_mono_us);
        self.pli_seq = self.pli_seq.saturating_add(1);
        self.stats.pli_emitted += 1;
        Some(VideoFeedbackDatagramV1 {
            stream_id: self.stream_id,
            last_decoded_frame_id: self.last_decoded_frame_id,
            seq: self.pli_seq,
            controller_mono_us: now_mono_us,
            broken_or_acked_frame_id: self.pending_pli_broken_frame.unwrap_or(broken_frame_id),
            feedback_kind: VideoFeedbackKind::PliRequestIdr,
            aux_u8: 0,
        })
    }
}
