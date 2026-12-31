use std::collections::BTreeMap;

use sdr_wire::{
    APP_HEADER_BYTES, APP_HEADER_VERSION_V1, APP_HEADER_WORDS_V1, ChannelKind, FLAG_END_OF_FRAME,
    FLAG_FEC_ENABLED, FLAG_KEYFRAME_OR_SNAPSHOT, SdrAppFrameHeaderV1, VideoUniStreamFrameV1,
    WireError,
};

use crate::adaptive::{FecTier, compute_block_parity_m};
use crate::codec::{CauchyRsCodec, FecError};
use crate::harq::HarqGroupSeed;

pub const VIDEO_SHARD_MAX_PAYLOAD_BYTES: usize = 1064;
/// Hard ceiling keeping `1800 * 1064 B = 1.83 MiB <= MAX_REORDER_BYTES (2 MiB)``).
pub const VIDEO_MAX_TOTAL_SHARDS: usize = 1800;
const ASSEMBLER_MAX_FRAMES: usize = 16;
const ASSEMBLER_MAX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct VideoShardedFrameOutput {
    /// Round-robin `D`-way interleaved ready-to-send source (`0x01`) & parity (`0x06`) datagrams.
    pub interleaved_packets: Vec<Vec<u8>>,
    /// Per-block seeds to register into [`crate::harq::FecHarqGroupCache`] for incremental IR-HARQ.
    pub harq_group_seeds: Vec<HarqGroupSeed>,
    pub total_shards: u16,
    pub total_parity_bytes: usize,
}

/// Encodes a canonical `VideoUniStreamFrameV1` into `1-Datagram = 1-Symbol` FEC shards with
/// `div_ceil` balanced tail blocks, small-`k_b` lookup-table parity protection, and round-robin
/// `D`-way inter-block interleaving (Golden `6B, 6H`).
pub struct VideoShardCodec;

impl VideoShardCodec {
    #[allow(clippy::too_many_arguments)]
    pub fn shard_and_interleave_frame(
        frame: &VideoUniStreamFrameV1,
        tier: FecTier,
        next_fec_group_id: &mut u32,
        next_parity_seq: &mut u32,
        shard_payload_cap: usize,
    ) -> Result<VideoShardedFrameOutput, FecError> {
        Self::shard_and_interleave_frame_with_options(
            frame,
            tier,
            0,
            0,
            next_fec_group_id,
            next_parity_seq,
            shard_payload_cap,
        )
    }

    /// Extended sharder supporting unified single-block Cauchy RS encoding (`max_block_k <= 64`,
    /// e.g. `32` so a whole P-frame encodes as 1 block, eliminating split-block `have == 0` blind
    /// spots) and adaptive parity ratio (`parity_boost_num / 16`, `0` = default tier lookup table).
    #[allow(clippy::too_many_arguments)]
    pub fn shard_and_interleave_frame_with_options(
        frame: &VideoUniStreamFrameV1,
        tier: FecTier,
        max_block_k: u8,
        parity_boost_num: u8,
        next_fec_group_id: &mut u32,
        next_parity_seq: &mut u32,
        shard_payload_cap: usize,
    ) -> Result<VideoShardedFrameOutput, FecError> {
        let cap = shard_payload_cap.clamp(1, VIDEO_SHARD_MAX_PAYLOAD_BYTES);
        let full_wire = frame.encode()?;
        let body = &full_wire[APP_HEADER_BYTES..];
        let total_shards = body.len().div_ceil(cap);
        if total_shards == 0 || total_shards > VIDEO_MAX_TOTAL_SHARDS {
            return Err(FecError::InvalidSymbolLen(body.len()));
        }

        let is_idr = frame.is_keyframe();
        let params = tier.video_params(is_idr);
        let k_target = if max_block_k > 0 {
            usize::from(max_block_k.min(64))
        } else if params.k_target == 0 {
            16_usize
        } else {
            usize::from(params.k_target)
        };
        let num_blocks = total_shards.div_ceil(k_target);
        let base_k = total_shards / num_blocks;
        let rem = total_shards % num_blocks;

        let mut block_packets: Vec<Vec<Vec<u8>>> = Vec::with_capacity(num_blocks);
        let mut harq_group_seeds = Vec::with_capacity(num_blocks);
        let mut total_parity_bytes = 0_usize;
        let mut shard_cursor = 0_usize;

        for b in 0..num_blocks {
            let k_b = (base_k + usize::from(b < rem)) as u8;
            let m_b = if tier == FecTier::Off {
                0
            } else if parity_boost_num > 0 {
                let raw = (usize::from(k_b) * usize::from(parity_boost_num))
                    .div_ceil(16)
                    .max(6);
                raw.min(127_usize.saturating_sub(usize::from(k_b))) as u8
            } else {
                compute_block_parity_m(tier, is_idr, k_b)
            };
            let n_b = k_b.saturating_add(m_b);
            let group_id = if m_b > 0 {
                *next_fec_group_id = next_fec_group_id.wrapping_add(1).max(1);
                *next_fec_group_id
            } else {
                0
            };

            let mut src_pkts: Vec<Vec<u8>> = Vec::with_capacity(usize::from(k_b));
            let mut s_max = 0_usize;
            for sym_idx in 0..k_b {
                let global_idx = shard_cursor;
                shard_cursor += 1;
                let start = global_idx * cap;
                let end = (start + cap).min(body.len());
                let slice = &body[start..end];
                s_max = s_max.max(slice.len());

                let mut flags = 0_u8;
                if is_idr {
                    flags |= FLAG_KEYFRAME_OR_SNAPSHOT;
                }
                if global_idx + 1 == total_shards {
                    flags |= FLAG_END_OF_FRAME;
                }
                if m_b > 0 {
                    flags |= FLAG_FEC_ENABLED;
                }
                let seq = ((total_shards as u32) << 16) | (global_idx as u32);
                let hdr = SdrAppFrameHeaderV1 {
                    version: APP_HEADER_VERSION_V1,
                    channel_kind: ChannelKind::VideoUniStream,
                    flags,
                    hdr_words: APP_HEADER_WORDS_V1,
                    stream_id: frame.app_header.stream_id,
                    frame_id: frame.app_header.frame_id,
                    seq,
                    fec_group_id: group_id,
                    fec_k: if m_b > 0 { k_b } else { 0 },
                    fec_n: if m_b > 0 { n_b } else { 0 },
                    fec_symbol_idx: if m_b > 0 { u16::from(sym_idx) } else { 0 },
                };
                let hdr_bytes = hdr.encode()?;
                let mut pkt = Vec::with_capacity(APP_HEADER_BYTES + slice.len());
                pkt.extend_from_slice(&hdr_bytes);
                pkt.extend_from_slice(slice);
                src_pkts.push(pkt);
            }

            let mut combined = Vec::with_capacity(usize::from(n_b));
            if m_b > 0 {
                let mut vrows = Vec::with_capacity(usize::from(k_b));
                for sp in &src_pkts {
                    vrows.push(CauchyRsCodec::build_virtual_row(sp, s_max)?);
                }
                let vrow_refs: Vec<&[u8]> = vrows.iter().map(Vec::as_slice).collect();
                let seq_base = *next_parity_seq;
                *next_parity_seq = next_parity_seq.wrapping_add(u32::from(m_b));
                let par_pkts = CauchyRsCodec::encode_packets_from_virtual_rows(
                    group_id,
                    frame.app_header.stream_id,
                    frame.app_header.frame_id,
                    ChannelKind::VideoUniStream,
                    seq_base,
                    k_b,
                    n_b,
                    s_max as u16,
                    0,
                    m_b,
                    &vrow_refs,
                )?;
                for pp in &par_pkts {
                    total_parity_bytes += pp.len();
                }
                harq_group_seeds.push(HarqGroupSeed {
                    fec_group_id: group_id,
                    stream_id: frame.app_header.stream_id,
                    frame_id: frame.app_header.frame_id,
                    is_idr,
                    protected_kind: ChannelKind::VideoUniStream,
                    k: k_b,
                    initial_n: n_b,
                    s_max: s_max as u16,
                    next_parity_row_p: m_b,
                    virtual_rows: vrows,
                });
                combined.extend(src_pkts);
                combined.extend(par_pkts);
            } else {
                combined.extend(src_pkts);
            }
            block_packets.push(combined);
        }

        // Round-robin D-way inter-block interleaving
        let max_len = block_packets.iter().map(Vec::len).max().unwrap_or(0);
        let total_pkts: usize = block_packets.iter().map(Vec::len).sum();
        let mut interleaved = Vec::with_capacity(total_pkts);
        let mut cursors: Vec<std::vec::IntoIter<Vec<u8>>> =
            block_packets.into_iter().map(Vec::into_iter).collect();
        for _ in 0..max_len {
            for iter in &mut cursors {
                if let Some(pkt) = iter.next() {
                    interleaved.push(pkt);
                }
            }
        }

        Ok(VideoShardedFrameOutput {
            interleaved_packets: interleaved,
            harq_group_seeds,
            total_shards: total_shards as u16,
            total_parity_bytes,
        })
    }
}

#[derive(Debug)]
struct PendingVideoFrame {
    stream_id: u16,
    is_keyframe: bool,
    total_shards: u16,
    shards: BTreeMap<u16, Vec<u8>>,
    stored_bytes: usize,
}

/// Out-of-order video shard reassembler (`<= 16` frames / `<= 2 MiB`, Golden `6H`).
/// Handles arbitrary arrival orders including erased/late `shard 0`, reconstructing the canonical
/// `24B` `SdrAppFrameHeaderV1` (`seq = 0, fec_* = 0`) and verifying `VideoUniStreamFrameV1::decode` CRC16.
#[derive(Debug, Default)]
pub struct VideoShardAssembler {
    frames: BTreeMap<u32, PendingVideoFrame>,
    total_bytes: usize,
}

impl VideoShardAssembler {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.frames.clear();
        self.total_bytes = 0;
    }

    #[must_use]
    pub fn buffered_frames(&self) -> usize {
        self.frames.len()
    }

    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Inserts a `0x01` video shard wire packet (`24B hdr + shard payload`).
    /// Returns `Ok(Some(VideoUniStreamFrameV1))` once all `0..total_shards` arrive and pass CRC-16.
    pub fn push_shard_wire(&mut self, shard_wire: &[u8]) -> Result<Option<VideoUniStreamFrameV1>, FecError> {
        if shard_wire.len() <= APP_HEADER_BYTES {
            return Err(FecError::Wire(WireError::TruncatedFrame));
        }
        let hdr = SdrAppFrameHeaderV1::decode(&shard_wire[..APP_HEADER_BYTES])?;
        if hdr.channel_kind != ChannelKind::VideoUniStream {
            return Err(FecError::Wire(WireError::UnknownChannelKind(
                hdr.channel_kind as u8,
            )));
        }
        let total_shards = (hdr.seq >> 16) as u16;
        let shard_idx = (hdr.seq & 0xFFFF) as u16;
        if total_shards == 0
            || usize::from(total_shards) > VIDEO_MAX_TOTAL_SHARDS
            || shard_idx >= total_shards
        {
            return Err(FecError::Wire(WireError::InvalidFecFields));
        }
        let payload = &shard_wire[APP_HEADER_BYTES..];
        let is_keyframe = (hdr.flags & FLAG_KEYFRAME_OR_SNAPSHOT) != 0;

        // Enforce frame & byte bounds before insertion
        if !self.frames.contains_key(&hdr.frame_id) {
            while self.frames.len() >= ASSEMBLER_MAX_FRAMES {
                let Some(&oldest_fid) = self.frames.keys().next() else {
                    break;
                };
                if let Some(old) = self.frames.remove(&oldest_fid) {
                    self.total_bytes = self.total_bytes.saturating_sub(old.stored_bytes);
                }
            }
        }
        while self.total_bytes + payload.len() > ASSEMBLER_MAX_BYTES {
            let Some(&oldest_fid) = self.frames.keys().next() else {
                break;
            };
            if oldest_fid == hdr.frame_id {
                break;
            }
            if let Some(old) = self.frames.remove(&oldest_fid) {
                self.total_bytes = self.total_bytes.saturating_sub(old.stored_bytes);
            }
        }

        let entry = self
            .frames
            .entry(hdr.frame_id)
            .or_insert_with(|| PendingVideoFrame {
                stream_id: hdr.stream_id,
                is_keyframe,
                total_shards,
                shards: BTreeMap::new(),
                stored_bytes: 0,
            });
        if entry.total_shards != total_shards {
            return Err(FecError::Wire(WireError::InvalidFecFields));
        }
        if let std::collections::btree_map::Entry::Vacant(e) = entry.shards.entry(shard_idx) {
            e.insert(payload.to_vec());
            entry.stored_bytes += payload.len();
            self.total_bytes += payload.len();
        }

        if entry.shards.len() < usize::from(total_shards) {
            return Ok(None);
        }

        let completed = self.frames.remove(&hdr.frame_id).expect("entry exists");
        self.total_bytes = self.total_bytes.saturating_sub(completed.stored_bytes);

        let canon_flags = if completed.is_keyframe {
            FLAG_KEYFRAME_OR_SNAPSHOT | FLAG_END_OF_FRAME
        } else {
            FLAG_END_OF_FRAME
        };
        let canon_hdr = SdrAppFrameHeaderV1 {
            version: APP_HEADER_VERSION_V1,
            channel_kind: ChannelKind::VideoUniStream,
            flags: canon_flags,
            hdr_words: APP_HEADER_WORDS_V1,
            stream_id: completed.stream_id,
            frame_id: hdr.frame_id,
            seq: 0,
            fec_group_id: 0,
            fec_k: 0,
            fec_n: 0,
            fec_symbol_idx: 0,
        };
        let hdr_bytes = canon_hdr.encode()?;
        let mut full_wire = Vec::with_capacity(APP_HEADER_BYTES + completed.stored_bytes);
        full_wire.extend_from_slice(&hdr_bytes);
        for idx in 0..completed.total_shards {
            if let Some(part) = completed.shards.get(&idx) {
                full_wire.extend_from_slice(part);
            }
        }
        let decoded = VideoUniStreamFrameV1::decode(&full_wire)?;
        Ok(Some(decoded))
    }
}
