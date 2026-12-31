use std::collections::BTreeMap;

use bytes::Bytes;
use sdr_wire::{
    APP_HEADER_BYTES, APP_HEADER_VERSION_V1, APP_HEADER_WORDS_V1, ChannelKind, FLAG_END_OF_FRAME,
    FLAG_FEC_ENABLED, FecParityPacketV1, SdrAppFrameHeaderV1, VideoFeedbackDatagramV1,
    VideoFeedbackKind, WireError,
};

use crate::adaptive::FecTier;
use crate::codec::{CauchyRsCodec, FecError, MAX_PARITY_ROW_INDEX};

pub const FEC_TX_MAX_GROUPS: usize = 96;
pub const FEC_TX_MAX_BYTES: usize = 1_887_436; // ~1.8 MiB
pub const FEC_TX_TTL_P_US: u64 = 320_000; // 320 ms
pub const FEC_TX_TTL_IDR_US: u64 = 600_000; // 600 ms

pub const FEC_RX_MAX_GROUPS: usize = 96;
pub const FEC_RX_MAX_BYTES: usize = 2 * 1024 * 1024; // 2.0 MiB
pub const FEC_RX_TTL_P_US: u64 = 360_000; // 360 ms
pub const FEC_RX_TTL_IDR_US: u64 = 650_000; // 650 ms

const HARQ_GROUP_END_DELAY_US: u64 = 2_000;
const HARQ_WAVE0_MIN_AGE_US: u64 = 6_000;
const HARQ_WAVE0_SILENCE_US: u64 = 3_200;
const HARQ_WAVE2_ARRIVAL_WINDOW_US: u64 = 20_000;
const HARQ_STAGGER_S1_US: [u64; 6] = [0, 3_000, 8_000, 15_000, 24_000, 33_000];
const HARQ_STAGGER_S2_US: [u64; 8] = [0, 1_500, 4_000, 8_000, 13_000, 19_000, 26_000, 34_000];
const TAIL_WATCHDOG_OFFSETS_MS: [u64; 3] = [28, 68, 128];

#[derive(Clone, Debug)]
pub struct HarqGroupSeed {
    pub fec_group_id: u32,
    pub stream_id: u16,
    pub frame_id: u32,
    pub is_idr: bool,
    pub protected_kind: ChannelKind,
    pub k: u8,
    pub initial_n: u8,
    pub s_max: u16,
    pub next_parity_row_p: u8,
    pub virtual_rows: Vec<Vec<u8>>,
}

#[derive(Debug)]
struct CachedTxGroup {
    seed: HarqGroupSeed,
    inserted_us: u64,
    last_serviced_req_seq: Option<u32>,
    serviced_rounds: u8,
    approx_bytes: usize,
}

/// Sender-side bounded IR-HARQ group cache (`<= 96` groups / `<= 1.8 MiB`, P `320 ms` / IDR `600 ms` TTL).
/// Strictly idempotent on `(fec_group_id, req_seq)` so 3 staggered HARQ copies trigger AT MOST ONCE
/// (Golden `6I`).
#[derive(Debug, Default)]
pub struct FecHarqGroupCache {
    groups: BTreeMap<u32, CachedTxGroup>,
    total_bytes: usize,
    next_parity_seq: u32,
}

impl FecHarqGroupCache {
    #[must_use]
    pub fn new(initial_parity_seq: u32) -> Self {
        Self {
            groups: BTreeMap::new(),
            total_bytes: 0,
            next_parity_seq: initial_parity_seq,
        }
    }

    pub fn clear(&mut self) {
        self.groups.clear();
        self.total_bytes = 0;
    }

    /// Evicts a single cached group by `fec_group_id` (used when `FrameDecodedAck` reports
    /// block-level completion so pending lazy HARQ waves cancel immediately).
    pub fn evict_group(&mut self, gid: u32) {
        if let Some(old) = self.groups.remove(&gid) {
            self.total_bytes = self.total_bytes.saturating_sub(old.approx_bytes);
        }
    }

    /// Evicts only cached groups belonging to frames `<= max_frame_id` (used on PLI so stale
    /// pre-PLI frames stop generating repairs WITHOUT wiping out a newly transmitted recovery IDR!).
    pub fn evict_frames_up_to(&mut self, max_frame_id: u32) {
        let stale: Vec<u32> = self
            .groups
            .iter()
            .filter_map(|(&gid, g)| (g.seed.frame_id <= max_frame_id).then_some(gid))
            .collect();
        for gid in stale {
            if let Some(old) = self.groups.remove(&gid) {
                self.total_bytes = self.total_bytes.saturating_sub(old.approx_bytes);
            }
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.groups.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    pub fn evict_expired(&mut self, now_us: u64) {
        let expired: Vec<u32> = self
            .groups
            .iter()
            .filter_map(|(&gid, g)| {
                let ttl = if g.seed.is_idr {
                    FEC_TX_TTL_IDR_US
                } else {
                    FEC_TX_TTL_P_US
                };
                (now_us.saturating_sub(g.inserted_us) > ttl).then_some(gid)
            })
            .collect();
        for gid in expired {
            if let Some(old) = self.groups.remove(&gid) {
                self.total_bytes = self.total_bytes.saturating_sub(old.approx_bytes);
            }
        }
    }

    pub fn insert(&mut self, seed: HarqGroupSeed, now_us: u64) {
        self.evict_expired(now_us);
        let approx_bytes: usize = seed.virtual_rows.iter().map(Vec::len).sum();
        while self.groups.len() >= FEC_TX_MAX_GROUPS
            || (self.total_bytes + approx_bytes > FEC_TX_MAX_BYTES && !self.groups.is_empty())
        {
            let Some(&oldest_gid) = self.groups.keys().next() else {
                break;
            };
            if let Some(old) = self.groups.remove(&oldest_gid) {
                self.total_bytes = self.total_bytes.saturating_sub(old.approx_bytes);
            }
        }
        if let Some(prev) = self.groups.remove(&seed.fec_group_id) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.approx_bytes);
        }
        self.total_bytes += approx_bytes;
        self.groups.insert(
            seed.fec_group_id,
            CachedTxGroup {
                seed,
                inserted_us: now_us,
                last_serviced_req_seq: None,
                serviced_rounds: 0,
                approx_bytes,
            },
        );
    }

    /// Services a `0x09 kind=3 (FecExtraParityReq)` feedback datagram idempotently.
    /// Duplicate copies sharing the same `fb.seq` (`<= last_serviced_req_seq`) return `Ok(Vec::new())`!
    pub fn on_harq_request(
        &mut self,
        fb: &VideoFeedbackDatagramV1,
        now_us: u64,
    ) -> Result<Vec<Vec<u8>>, FecError> {
        self.on_harq_request_with_count(fb, None, now_us)
    }

    /// Services a `0x09 kind=3 (FecExtraParityReq)` feedback datagram idempotently, optionally
    /// overriding the immediate Wave-1 symbol count (when Host schedules binomial-survival waves).
    pub fn on_harq_request_with_count(
        &mut self,
        fb: &VideoFeedbackDatagramV1,
        count_override: Option<u8>,
        now_us: u64,
    ) -> Result<Vec<Vec<u8>>, FecError> {
        if fb.feedback_kind != VideoFeedbackKind::FecExtraParityReq {
            return Ok(Vec::new());
        }
        self.evict_expired(now_us);
        let gid = fb.broken_or_acked_frame_id;
        let Some(entry) = self.groups.get_mut(&gid) else {
            return Ok(Vec::new());
        };
        // Strict `(fec_group_id, req_seq)` idempotency!
        if entry
            .last_serviced_req_seq
            .is_some_and(|prev| fb.seq <= prev)
        {
            return Ok(Vec::new());
        }
        let max_rounds = if entry.seed.is_idr { 4 } else { 2 };
        if entry.serviced_rounds >= max_rounds {
            return Ok(Vec::new());
        }
        // Never emit zombie repairs for a non-IDR P-frame past the 145 ms service window
        // (strictly below `rx_reject_limit_us = 167 ms`).
        if !entry.seed.is_idr && now_us.saturating_sub(entry.inserted_us) > 145_000 {
            return Ok(Vec::new());
        }
        let max_p = (255_u8.saturating_sub(entry.seed.k)).min(MAX_PARITY_ROW_INDEX);
        if entry.seed.next_parity_row_p > max_p {
            return Ok(Vec::new());
        }
        let avail = (max_p - entry.seed.next_parity_row_p).saturating_add(1);
        let requested = count_override.unwrap_or_else(|| fb.needed_symbols());
        let count = requested.max(1).min(avail);
        let p_start = entry.seed.next_parity_row_p;
        let row_refs: Vec<&[u8]> = entry.seed.virtual_rows.iter().map(Vec::as_slice).collect();
        let seq_base = self.next_parity_seq;
        self.next_parity_seq = self.next_parity_seq.wrapping_add(u32::from(count));

        let pkts = CauchyRsCodec::encode_packets_from_virtual_rows(
            entry.seed.fec_group_id,
            entry.seed.stream_id,
            entry.seed.frame_id,
            entry.seed.protected_kind,
            seq_base,
            entry.seed.k,
            entry.seed.initial_n,
            entry.seed.s_max,
            p_start,
            count,
            &row_refs,
        )?;

        entry.seed.next_parity_row_p = p_start.saturating_add(count);
        entry.last_serviced_req_seq = Some(fb.seq);
        entry.serviced_rounds = entry.serviced_rounds.saturating_add(1);
        Ok(pkts)
    }

    #[must_use]
    pub fn serviced_rounds_for_group(&self, gid: u32) -> u8 {
        self.groups.get(&gid).map_or(0, |g| g.serviced_rounds)
    }

    /// Emits `count` fresh incremental Cauchy parity rows for a specific cached `fec_group_id`
    /// without advancing `last_serviced_req_seq` (used for time-staggered Wave-2 burst-escape
    /// repairs after an initial HARQ burst response).
    pub fn emit_extra_parity_rows_for_group(
        &mut self,
        gid: u32,
        count: u8,
        now_us: u64,
    ) -> Result<Vec<Vec<u8>>, FecError> {
        self.evict_expired(now_us);
        let Some(entry) = self.groups.get_mut(&gid) else {
            return Ok(Vec::new());
        };
        if !entry.seed.is_idr && now_us.saturating_sub(entry.inserted_us) > 145_000 {
            return Ok(Vec::new());
        }
        let max_p = (255_u8.saturating_sub(entry.seed.k)).min(MAX_PARITY_ROW_INDEX);
        if entry.seed.next_parity_row_p > max_p {
            return Ok(Vec::new());
        }
        let avail = (max_p - entry.seed.next_parity_row_p).saturating_add(1);
        let actual = count.max(1).min(avail);
        let p_start = entry.seed.next_parity_row_p;
        let row_refs: Vec<&[u8]> = entry.seed.virtual_rows.iter().map(Vec::as_slice).collect();
        let seq_base = self.next_parity_seq;
        self.next_parity_seq = self.next_parity_seq.wrapping_add(u32::from(actual));
        let pkts = CauchyRsCodec::encode_packets_from_virtual_rows(
            entry.seed.fec_group_id,
            entry.seed.stream_id,
            entry.seed.frame_id,
            entry.seed.protected_kind,
            seq_base,
            entry.seed.k,
            entry.seed.initial_n,
            entry.seed.s_max,
            p_start,
            actual,
            &row_refs,
        )?;
        entry.seed.next_parity_row_p = p_start.saturating_add(actual);
        Ok(pkts)
    }

    /// Emits `rows_per_block` fresh incremental Cauchy parity rows for every cached block
    /// belonging to `frame_id` (invoked by [`TailFrameWatchdog`]).
    pub fn emit_tail_watchdog_parities(
        &mut self,
        frame_id: u32,
        rows_per_block: u8,
        now_us: u64,
    ) -> Result<Vec<Vec<u8>>, FecError> {
        self.evict_expired(now_us);
        let gids: Vec<u32> = self
            .groups
            .iter()
            .filter_map(|(&gid, g)| (g.seed.frame_id == frame_id).then_some(gid))
            .collect();
        let mut out = Vec::new();
        for gid in gids {
            if let Some(entry) = self.groups.get_mut(&gid) {
                let max_p = (255_u8.saturating_sub(entry.seed.k)).min(MAX_PARITY_ROW_INDEX);
                if entry.seed.next_parity_row_p > max_p {
                    continue;
                }
                let avail = (max_p - entry.seed.next_parity_row_p).saturating_add(1);
                let count = rows_per_block.max(1).min(avail);
                let p_start = entry.seed.next_parity_row_p;
                let row_refs: Vec<&[u8]> =
                    entry.seed.virtual_rows.iter().map(Vec::as_slice).collect();
                let seq_base = self.next_parity_seq;
                self.next_parity_seq = self.next_parity_seq.wrapping_add(u32::from(count));
                let pkts = CauchyRsCodec::encode_packets_from_virtual_rows(
                    entry.seed.fec_group_id,
                    entry.seed.stream_id,
                    entry.seed.frame_id,
                    entry.seed.protected_kind,
                    seq_base,
                    entry.seed.k,
                    entry.seed.initial_n,
                    entry.seed.s_max,
                    p_start,
                    count,
                    &row_refs,
                )?;
                entry.seed.next_parity_row_p = p_start.saturating_add(count);
                out.extend(pkts);
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarqTriggerAction {
    pub fec_group_id: u32,
    pub frame_id: u32,
    pub feedback: VideoFeedbackDatagramV1,
}

#[derive(Debug)]
struct PendingStaggerCopy {
    due_us: u64,
    feedback: VideoFeedbackDatagramV1,
}

#[derive(Debug)]
struct RxFecGroup {
    stream_id: u16,
    frame_id: u32,
    is_idr: bool,
    protected_kind: ChannelKind,
    k: u8,
    group_initial_n: u8,
    s_max: Option<u16>,
    first_rx_us: u64,
    last_rx_us: u64,
    max_sent_est: u8,
    saw_tail_marker_at_us: Option<u64>,
    sources: BTreeMap<u8, Vec<u8>>,
    parities: BTreeMap<u8, Vec<u8>>,
    completed: bool,
    harq_rounds_sent: u8,
    last_harq_sent_us: Option<u64>,
    pending_stagger_copies: Vec<PendingStaggerCopy>,
    stored_bytes: usize,
}

/// Receiver-side bounded FEC group assembler + 3-trigger selective IR-HARQ requester`).
#[derive(Debug)]
pub struct FecGroupAssembler {
    stream_id: u16,
    groups: BTreeMap<u32, RxFecGroup>,
    total_bytes: usize,
    highest_seen_frame_id: u32,
    next_harq_seq: u32,
    max_consec_erasure_run: u8,
}

impl FecGroupAssembler {
    #[must_use]
    pub fn new(stream_id: u16) -> Self {
        Self {
            stream_id,
            groups: BTreeMap::new(),
            total_bytes: 0,
            highest_seen_frame_id: 0,
            next_harq_seq: 0,
            max_consec_erasure_run: 0,
        }
    }

    /// Returns and resets the maximum consecutive missing source-symbol run observed across
    /// completed FEC groups since the last telemetry window (`rx_max_burst_1s`).
    pub fn take_max_consec_erasure_run(&mut self) -> u8 {
        std::mem::replace(&mut self.max_consec_erasure_run, 0)
    }

    pub fn clear(&mut self) {
        self.groups.clear();
        self.total_bytes = 0;
    }

    #[must_use]
    pub fn active_groups(&self) -> usize {
        self.groups.len()
    }

    #[must_use]
    pub fn is_group_completed(&self, gid: u32) -> bool {
        self.groups.get(&gid).is_some_and(|g| g.completed)
    }

    pub fn evict_expired(&mut self, now_us: u64) {
        let expired: Vec<u32> = self
            .groups
            .iter()
            .filter_map(|(&gid, g)| {
                let ttl = if g.is_idr {
                    FEC_RX_TTL_IDR_US
                } else {
                    FEC_RX_TTL_P_US
                };
                (now_us.saturating_sub(g.first_rx_us) > ttl).then_some(gid)
            })
            .collect();
        for gid in expired {
            if let Some(old) = self.groups.remove(&gid) {
                self.total_bytes = self.total_bytes.saturating_sub(old.stored_bytes);
            }
        }
    }

    fn enforce_bounds(&mut self, incoming_bytes: usize, protected_gid: u32) {
        while self.groups.len() >= FEC_RX_MAX_GROUPS
            || (self.total_bytes + incoming_bytes > FEC_RX_MAX_BYTES && self.groups.len() > 1)
        {
            let victim = self
                .groups
                .keys()
                .copied()
                .find(|&gid| gid != protected_gid);
            let Some(gid) = victim else {
                break;
            };
            if let Some(old) = self.groups.remove(&gid) {
                self.total_bytes = self.total_bytes.saturating_sub(old.stored_bytes);
            }
        }
    }

    /// Ingests either a protected source wire packet (`FLAG_FEC_ENABLED`) or a `0x06 FecParity` packet.
    /// Returns any newly recovered source wire packets once `sources + parities >= k`, plus any
    /// immediate boundary-triggered HARQ feedback actions for older incomplete frames.
    pub fn on_packet(
        &mut self,
        wire: &[u8],
        now_us: u64,
        last_decoded_frame_id: u32,
    ) -> Result<(Vec<Vec<u8>>, Vec<HarqTriggerAction>), FecError> {
        self.evict_expired(now_us);
        if wire.len() < APP_HEADER_BYTES {
            return Err(FecError::Wire(WireError::TruncatedHeader));
        }
        let hdr = SdrAppFrameHeaderV1::decode(&wire[..APP_HEADER_BYTES])?;
        if (hdr.flags & FLAG_FEC_ENABLED) == 0 || hdr.fec_group_id == 0 {
            return Ok((Vec::new(), Vec::new()));
        }

        let mut immediate_harq = Vec::new();
        // Trigger 2: Next-frame boundary immediately triggers HARQ on earlier incomplete frames
        if hdr.frame_id > self.highest_seen_frame_id {
            let prev_high = self.highest_seen_frame_id;
            self.highest_seen_frame_id = hdr.frame_id;
            if prev_high > 0 {
                immediate_harq.extend(self.trigger_harq_for_older_frames(
                    hdr.frame_id,
                    now_us,
                    last_decoded_frame_id,
                ));
            }
        }

        let gid = hdr.fec_group_id;
        self.enforce_bounds(wire.len(), gid);

        if hdr.channel_kind == ChannelKind::FecParity {
            let pkt = FecParityPacketV1::decode(wire)?;
            let p_idx = pkt.parity_row_index();
            let m_init = pkt.app_header.fec_n.saturating_sub(pkt.app_header.fec_k);
            // Final proactive parity wave (`p_idx >= (m_init * 5) / 8`, e.g. `p_idx >= 5` on
            // `m_init = 8`) proves the +20 ms Wave-2b burst-escape wave is arriving.
            let final_wave_start = ((usize::from(m_init) * 5) / 8).max(1) as u8;
            let is_group_tail = m_init == 0 || p_idx >= final_wave_start;
            let entry = self.groups.entry(gid).or_insert_with(|| RxFecGroup {
                stream_id: pkt.app_header.stream_id,
                frame_id: pkt.app_header.frame_id,
                is_idr: false,
                protected_kind: pkt.subheader.protected_channel_kind,
                k: pkt.app_header.fec_k,
                group_initial_n: pkt.app_header.fec_n,
                s_max: Some(pkt.subheader.source_symbol_payload_len),
                first_rx_us: now_us,
                last_rx_us: now_us,
                max_sent_est: 0,
                saw_tail_marker_at_us: is_group_tail.then_some(now_us),
                sources: BTreeMap::new(),
                parities: BTreeMap::new(),
                completed: false,
                harq_rounds_sent: 0,
                last_harq_sent_us: None,
                pending_stagger_copies: Vec::new(),
                stored_bytes: 0,
            });
            entry.s_max = Some(pkt.subheader.source_symbol_payload_len);
            entry.last_rx_us = now_us;
            let entry_m_init = entry.group_initial_n.saturating_sub(entry.k);
            if p_idx < entry_m_init {
                entry.max_sent_est = entry
                    .max_sent_est
                    .max(entry.k.saturating_add(p_idx).saturating_add(1));
            }
            if is_group_tail {
                entry.saw_tail_marker_at_us.get_or_insert(now_us);
            }
            if entry.completed {
                return Ok((Vec::new(), immediate_harq));
            }
            if let std::collections::btree_map::Entry::Vacant(e) = entry.parities.entry(p_idx) {
                let len = pkt.parity_row.len();
                e.insert(pkt.parity_row);
                entry.stored_bytes += len;
                self.total_bytes += len;
            }
        } else {
            let sym_idx = hdr.fec_symbol_idx as u8;
            let is_idr = (hdr.flags & sdr_wire::FLAG_KEYFRAME_OR_SNAPSHOT) != 0;
            // Source packets arrive BEFORE proactive parities; only treat as group tail when no
            // proactive parities exist (`fec_n <= fec_k`). Otherwise wait for the final parity
            // row (`p_idx + 1 >= m_init`), next-frame arrival (Trigger 2), or 6ms silence (Trigger 3).
            let saw_tail = hdr.fec_n <= hdr.fec_k
                && (sym_idx + 1 >= hdr.fec_k || (hdr.flags & FLAG_END_OF_FRAME) != 0);
            let entry = self.groups.entry(gid).or_insert_with(|| RxFecGroup {
                stream_id: hdr.stream_id,
                frame_id: hdr.frame_id,
                is_idr,
                protected_kind: hdr.channel_kind,
                k: hdr.fec_k,
                group_initial_n: hdr.fec_n,
                s_max: None,
                first_rx_us: now_us,
                last_rx_us: now_us,
                max_sent_est: 0,
                saw_tail_marker_at_us: saw_tail.then_some(now_us),
                sources: BTreeMap::new(),
                parities: BTreeMap::new(),
                completed: false,
                harq_rounds_sent: 0,
                last_harq_sent_us: None,
                pending_stagger_copies: Vec::new(),
                stored_bytes: 0,
            });
            entry.is_idr |= is_idr;
            // Source packets carry authoritative group_initial_n
            entry.group_initial_n = hdr.fec_n;
            entry.last_rx_us = now_us;
            entry.max_sent_est = entry.max_sent_est.max(sym_idx.saturating_add(1));
            if saw_tail {
                entry.saw_tail_marker_at_us.get_or_insert(now_us);
            }
            if entry.completed {
                return Ok((Vec::new(), immediate_harq));
            }
            if let std::collections::btree_map::Entry::Vacant(e) = entry.sources.entry(sym_idx) {
                e.insert(wire.to_vec());
                entry.stored_bytes += wire.len();
                self.total_bytes += wire.len();
            }
        }

        let recovered = self.try_complete_group(gid)?;
        Ok((recovered, immediate_harq))
    }

    fn try_complete_group(&mut self, gid: u32) -> Result<Vec<Vec<u8>>, FecError> {
        let Some(entry) = self.groups.get_mut(&gid) else {
            return Ok(Vec::new());
        };
        if entry.completed {
            return Ok(Vec::new());
        }
        let k = usize::from(entry.k);
        if entry.sources.len() >= k {
            entry.completed = true;
            entry.pending_stagger_copies.clear();
            return Ok(Vec::new());
        }
        if entry.sources.len() + entry.parities.len() < k {
            return Ok(Vec::new());
        }
        let Some(s_max) = entry.s_max else {
            return Ok(Vec::new());
        };
        let src_refs: Vec<(u8, &[u8])> = entry
            .sources
            .iter()
            .map(|(&idx, b)| (idx, b.as_slice()))
            .collect();
        let par_refs: Vec<(u8, &[u8])> = entry
            .parities
            .iter()
            .map(|(&p, b)| (p, b.as_slice()))
            .collect();
        let recovered = CauchyRsCodec::recover_group_packets(
            entry.k,
            entry.group_initial_n,
            gid,
            entry.stream_id,
            entry.protected_kind,
            s_max,
            &src_refs,
            &par_refs,
        )?;
        let mut max_consec: u8 = 0;
        let mut cur_consec: u8 = 0;
        for idx in 0..entry.k {
            if !entry.sources.contains_key(&idx) {
                cur_consec = cur_consec.saturating_add(1);
                if cur_consec > max_consec {
                    max_consec = cur_consec;
                }
            } else {
                cur_consec = 0;
            }
        }
        entry.completed = true;
        entry.pending_stagger_copies.clear();
        if max_consec > self.max_consec_erasure_run {
            self.max_consec_erasure_run = max_consec;
        }
        Ok(recovered.into_iter().map(|(_, w)| w).collect())
    }

    fn trigger_harq_for_older_frames(
        &mut self,
        newer_frame_id: u32,
        now_us: u64,
        last_decoded_frame_id: u32,
    ) -> Vec<HarqTriggerAction> {
        let mut actions = Vec::new();
        let mut next_seq = self.next_harq_seq;
        for (&gid, g) in &mut self.groups {
            if g.completed || g.frame_id >= newer_frame_id {
                continue;
            }
            if g.frame_id <= last_decoded_frame_id {
                g.completed = true;
                g.pending_stagger_copies.clear();
                continue;
            }
            // Stop sending NEW HARQ requests past 94 ms so Stage-2 repairs land <= 120 ms,
            // while NEVER setting `completed = true` so in-flight repairs still decode the frame.
            if !g.is_idr && now_us.saturating_sub(g.first_rx_us) > 94_000 {
                g.pending_stagger_copies.clear();
                continue;
            }
            if now_us.saturating_sub(g.last_rx_us) < HARQ_GROUP_END_DELAY_US {
                continue;
            }
            let have = g.sources.len() + g.parities.len();
            let k = usize::from(g.k);
            if have == 0 || have >= k || g.harq_rounds_sent > 0 {
                continue;
            }
            let m_init = usize::from(g.group_initial_n.saturating_sub(g.k));
            let confirmed_erased = usize::from(g.max_sent_est).saturating_sub(have);
            let rem_proactive =
                m_init.saturating_sub(usize::from(g.max_sent_est.saturating_sub(g.k)));
            let frame_gap_due = newer_frame_id >= g.frame_id.saturating_add(2);
            let deficit_due = confirmed_erased.saturating_add(1) >= rem_proactive;
            if !frame_gap_due && !deficit_due {
                continue;
            }
            let missing = k - have;
            let needed = missing.clamp(1, 255) as u8;
            next_seq = next_seq.wrapping_add(1).max(1);
            let fb = VideoFeedbackDatagramV1::new_fec_extra_parity_req(
                self.stream_id,
                last_decoded_frame_id,
                next_seq,
                now_us,
                gid,
                needed,
            );
            g.harq_rounds_sent = 1;
            g.last_harq_sent_us = Some(now_us);
            g.pending_stagger_copies.clear();
            for &off in &HARQ_STAGGER_S1_US[1..] {
                g.pending_stagger_copies.push(PendingStaggerCopy {
                    due_us: now_us.saturating_add(off),
                    feedback: fb,
                });
            }
            actions.push(HarqTriggerAction {
                fec_group_id: gid,
                frame_id: g.frame_id,
                feedback: fb,
            });
        }
        self.next_harq_seq = next_seq;
        actions
    }

    /// Periodic poll emitting:
    /// 1. Pending byte-identical staggered HARQ copies (Stage-1 `[3, 8, 15, 24, 33] ms`,
    ///    Stage-2 `[1.5, 4, 8, 13, 19, 26, 34] ms`, cancelled immediately on group completion);
    /// 2. Causal Stage-1 triggers (`erased_so_far >= ceil(m_init/2).max(5)` with 0 ms wait,
    ///    Wave-0 completion heavy loss, or proactive tail / 20 ms window + 2 ms quiet);
    /// 3. Stage-2 retry (`srtt - 2 ms` clamped `[36, 39] ms`) reporting exact `missing` symbols.
    pub fn poll_harq_triggers(
        &mut self,
        now_us: u64,
        srtt_us: u64,
        last_decoded_frame_id: u32,
    ) -> Vec<HarqTriggerAction> {
        self.evict_expired(now_us);
        let mut actions = Vec::new();
        let mut next_seq = self.next_harq_seq;
        let stage2_retry_us = srtt_us.saturating_sub(2_000).clamp(36_000, 39_000);

        for (&gid, g) in &mut self.groups {
            if g.completed || g.frame_id <= last_decoded_frame_id {
                g.completed = true;
                g.pending_stagger_copies.clear();
                continue;
            }
            if !g.is_idr && now_us.saturating_sub(g.first_rx_us) > 94_000 {
                // Stop issuing new HARQ requests past 94 ms so Stage-2 repairs land <= 120 ms,
                // while keeping group open so already-in-flight repairs still decode the frame!
                g.pending_stagger_copies.clear();
                continue;
            }
            // Emit any due staggered copies (byte-identical, reusing same req_seq!)
            let mut remaining = Vec::new();
            for copy in g.pending_stagger_copies.drain(..) {
                if now_us >= copy.due_us {
                    actions.push(HarqTriggerAction {
                        fec_group_id: gid,
                        frame_id: g.frame_id,
                        feedback: copy.feedback,
                    });
                } else {
                    remaining.push(copy);
                }
            }
            g.pending_stagger_copies = remaining;

            let have = g.sources.len() + g.parities.len();
            let k = usize::from(g.k);
            if have == 0 || have >= k {
                continue;
            }
            let max_rounds = if g.is_idr { 4 } else { 2 };
            if g.harq_rounds_sent >= max_rounds {
                continue;
            }

            let missing = k - have;
            let m_init = usize::from(g.group_initial_n.saturating_sub(g.k));
            let erased_so_far = usize::from(g.max_sent_est).saturating_sub(have);
            let heavy_thresh = m_init.div_ceil(2).max(5);
            let should_trigger = if g.harq_rounds_sent == 0 {
                // 1. Confirmed heavy burst immediate trigger (0 ms wait; immune to sender pacing!)
                let confirmed_heavy = erased_so_far >= heavy_thresh;
                // 2. Wave-0 finished heavy-loss trigger
                let wave0_expected = k + (m_init / 4).max(2);
                let wave0_heavy = now_us.saturating_sub(g.first_rx_us) >= HARQ_WAVE0_MIN_AGE_US
                    && now_us.saturating_sub(g.last_rx_us) >= HARQ_WAVE0_SILENCE_US
                    && wave0_expected.saturating_sub(have) >= heavy_thresh;
                // 3. Proactive tail arrived or +20 ms proactive window elapsed + 2 ms quiet
                let tail_or_window = (g.saw_tail_marker_at_us.is_some()
                    && now_us.saturating_sub(g.last_rx_us) >= HARQ_GROUP_END_DELAY_US)
                    || (now_us.saturating_sub(g.first_rx_us) >= HARQ_WAVE2_ARRIVAL_WINDOW_US
                        && now_us.saturating_sub(g.last_rx_us) >= HARQ_GROUP_END_DELAY_US);
                confirmed_heavy || wave0_heavy || tail_or_window
            } else {
                g.last_harq_sent_us
                    .is_some_and(|last| now_us.saturating_sub(last) >= stage2_retry_us)
            };

            if should_trigger {
                let needed = missing.clamp(1, 255) as u8;
                next_seq = next_seq.wrapping_add(1).max(1);
                let fb = VideoFeedbackDatagramV1::new_fec_extra_parity_req(
                    self.stream_id,
                    last_decoded_frame_id,
                    next_seq,
                    now_us,
                    gid,
                    needed,
                );
                let stagger_offsets: &[u64] = if g.harq_rounds_sent == 0 {
                    &HARQ_STAGGER_S1_US[1..]
                } else {
                    &HARQ_STAGGER_S2_US[1..]
                };
                g.harq_rounds_sent = g.harq_rounds_sent.saturating_add(1);
                g.last_harq_sent_us = Some(now_us);
                g.pending_stagger_copies.clear();
                for &off in stagger_offsets {
                    g.pending_stagger_copies.push(PendingStaggerCopy {
                        due_us: now_us.saturating_add(off),
                        feedback: fb,
                    });
                }
                actions.push(HarqTriggerAction {
                    fec_group_id: gid,
                    frame_id: g.frame_id,
                    feedback: fb,
                });
            }
        }
        self.next_harq_seq = next_seq;
        actions
    }
}

/// Sender-side static-desktop tail frame watchdog (note:
/// base trigger threshold = `max(28 ms, frame_interval_ms + srtt_ms)` to prevent 30fps zero-loss
/// false triggers!).
#[derive(Clone, Debug, Default)]
pub struct TailFrameWatchdog {
    last_sent_frame_id: u32,
    last_sent_at_us: u64,
    max_acked_frame_id: u32,
    probes_emitted_for_tail: u8,
}

impl TailFrameWatchdog {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn on_frame_sent(&mut self, frame_id: u32, now_us: u64) {
        if frame_id > self.last_sent_frame_id {
            self.last_sent_frame_id = frame_id;
            self.last_sent_at_us = now_us;
            self.probes_emitted_for_tail = 0;
        }
    }

    pub fn on_decoded_ack(&mut self, last_decoded_frame_id: u32) {
        self.max_acked_frame_id = self.max_acked_frame_id.max(last_decoded_frame_id);
    }

    /// Returns `Some((tail_frame_id, rows_per_block = 2))` if the static tail frame is unacked
    /// past `max(28 ms, frame_interval_ms + srtt_ms)` (and subsequent +40ms / +100ms escalations).
    pub fn poll_due(
        &mut self,
        now_us: u64,
        tier: FecTier,
        frame_interval_ms: u64,
        srtt_ms: u64,
    ) -> Option<(u32, u8)> {
        if tier == FecTier::Off
            || self.last_sent_frame_id == 0
            || self.max_acked_frame_id >= self.last_sent_frame_id
            || usize::from(self.probes_emitted_for_tail) >= TAIL_WATCHDOG_OFFSETS_MS.len()
        {
            return None;
        }
        let base_first_ms = TAIL_WATCHDOG_OFFSETS_MS[0].max(frame_interval_ms.saturating_add(srtt_ms));
        let due_ms = match self.probes_emitted_for_tail {
            0 => base_first_ms,
            1 => base_first_ms.saturating_add(40),
            _ => base_first_ms.saturating_add(100),
        };
        if now_us.saturating_sub(self.last_sent_at_us) >= due_ms * 1_000 {
            self.probes_emitted_for_tail = self.probes_emitted_for_tail.saturating_add(1);
            return Some((self.last_sent_frame_id, 2));
        }
        None
    }
}

/// Zero-wait atomic small-burst FEC sender for `0x03 AudioDatagram` and `0x0A ImeBurstDatagram`.
/// For `0x0A ImeBurstDatagram` under `tier != Off && k_eff + m >= 2`, prefixes `u16_be(actual_len)`
/// and pads each symbol payload to `((max_datagram_size / 2) + 8).saturating_sub(24)` so two
/// symbols of the same group can NEVER coalesce into a single QUIC UDP packet (pigeonhole rule).
/// Under `Tier::Off`, emits strictly 0 padding and 0 parity bytes (`GATE-FEC-00`).
#[derive(Debug)]
pub struct SmallBurstFecSender {
    stream_id: u16,
    next_seq: u32,
    next_group_id: u32,
    next_parity_seq: u32,
    frame_seq: u32,
}

impl SmallBurstFecSender {
    #[must_use]
    pub fn new(stream_id: u16) -> Self {
        Self {
            stream_id,
            next_seq: 0,
            next_group_id: 0,
            next_parity_seq: 0,
            frame_seq: 0,
        }
    }

    /// Encodes an atomic burst (`1..=4` payloads) immediately without waiting for buffer watermarks.
    /// Returns `(wire_datagrams_to_send, parity_bytes_emitted)`.
    pub fn encode_burst(
        &mut self,
        channel_kind: ChannelKind,
        tier: FecTier,
        max_datagram_size: usize,
        burst: &[Bytes],
    ) -> Result<(Vec<Bytes>, usize), FecError> {
        if !matches!(
            channel_kind,
            ChannelKind::AudioDatagram | ChannelKind::ImeBurstDatagram
        ) {
            return Err(FecError::Wire(WireError::InvalidFecFields));
        }
        if burst.is_empty() || burst.len() > 4 {
            return Err(FecError::InvalidParams {
                k: burst.len().min(255) as u8,
                m: 0,
            });
        }
        self.frame_seq = self.frame_seq.wrapping_add(1).max(1);
        let frame_id = self.frame_seq;
        let small_params = tier.small_burst_params();
        let m = small_params.m_target;
        let k_eff = burst.len() as u8;

        let ime_pad_target = if channel_kind == ChannelKind::ImeBurstDatagram
            && m > 0
            && (usize::from(k_eff) + usize::from(m)) >= 2
        {
            ((max_datagram_size / 2) + 8).saturating_sub(APP_HEADER_BYTES)
        } else {
            0
        };

        let group_id = if m > 0 {
            self.next_group_id = self.next_group_id.wrapping_add(1).max(1);
            self.next_group_id
        } else {
            0
        };
        let n = if m > 0 { k_eff + m } else { 0 };

        let mut source_wires: Vec<Vec<u8>> = Vec::with_capacity(burst.len());
        for (idx, msg) in burst.iter().enumerate() {
            self.next_seq = self.next_seq.wrapping_add(1).max(1);
            let mut payload = if channel_kind == ChannelKind::ImeBurstDatagram {
                let mut v = Vec::with_capacity((2 + msg.len()).max(ime_pad_target));
                v.extend_from_slice(&(msg.len() as u16).to_be_bytes());
                v.extend_from_slice(msg);
                if v.len() < ime_pad_target {
                    v.resize(ime_pad_target, 0);
                }
                v
            } else {
                msg.to_vec()
            };
            if payload.is_empty() {
                payload.push(0);
            }
            let hdr = SdrAppFrameHeaderV1 {
                version: APP_HEADER_VERSION_V1,
                channel_kind,
                flags: if m > 0 { FLAG_FEC_ENABLED } else { 0 },
                hdr_words: APP_HEADER_WORDS_V1,
                stream_id: self.stream_id,
                frame_id,
                seq: self.next_seq,
                fec_group_id: group_id,
                fec_k: if m > 0 { k_eff } else { 0 },
                fec_n: n,
                fec_symbol_idx: if m > 0 { idx as u16 } else { 0 },
            };
            let hdr_bytes = hdr.encode()?;
            let mut wire = Vec::with_capacity(APP_HEADER_BYTES + payload.len());
            wire.extend_from_slice(&hdr_bytes);
            wire.extend_from_slice(&payload);
            source_wires.push(wire);
        }

        if m == 0 {
            return Ok((source_wires.into_iter().map(Bytes::from).collect(), 0));
        }

        let refs: Vec<&[u8]> = source_wires.iter().map(Vec::as_slice).collect();
        let seq_base = self.next_parity_seq;
        self.next_parity_seq = self.next_parity_seq.wrapping_add(u32::from(m));
        let parity_wires = CauchyRsCodec::encode_group_packets_from_row(
            group_id,
            self.stream_id,
            channel_kind,
            seq_base,
            n,
            0,
            m,
            &refs,
        )?;
        let parity_bytes: usize = parity_wires.iter().map(Vec::len).sum();
        let mut all: Vec<Bytes> = Vec::with_capacity(source_wires.len() + parity_wires.len());
        all.extend(source_wires.into_iter().map(Bytes::from));
        all.extend(parity_wires.into_iter().map(Bytes::from));
        Ok((all, parity_bytes))
    }

    /// Strips the 2-byte length prefix and any anti-coalescing zero padding from a `0x0A` payload.
    pub fn decode_ime_burst_payload(raw_payload: &[u8]) -> Result<&[u8], WireError> {
        if raw_payload.len() < 2 {
            return Err(WireError::TruncatedFrame);
        }
        let len = usize::from(u16::from_be_bytes([raw_payload[0], raw_payload[1]]));
        if raw_payload.len() < 2 + len {
            return Err(WireError::TruncatedFrame);
        }
        Ok(&raw_payload[2..2 + len])
    }
}
