use std::collections::BTreeMap;

use sdr_wire::{
    APP_HEADER_BYTES, APP_HEADER_VERSION_V1, APP_HEADER_WORDS_V1, ChannelKind, FEC_MAX_K,
    FEC_MAX_SYMBOL_PAYLOAD_BYTES, FEC_MIN_SYMBOL_PAYLOAD_BYTES, FEC_PARITY_SUBHEADER_BYTES,
    FEC_VIRTUAL_ROW_PREFIX_BYTES, FLAG_FEC_ENABLED, FecParityPacketV1, FecParitySubheaderV1,
    SdrAppFrameHeaderV1, WireError,
};
use thiserror::Error;

use crate::gf256::{cauchy_coeff, gf_invert_matrix, gf_mul_add_slice};

pub const MAX_PARITY_ROW_INDEX: u8 = 127;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FecError {
    #[error("wire error: {0}")]
    Wire(#[from] WireError),
    #[error("invalid RS parameters k={k}, m={m}")]
    InvalidParams { k: u8, m: u8 },
    #[error("source payload length {0} out of bounds 1..=1080")]
    InvalidSymbolLen(usize),
    #[error("insufficient symbols for recovery: have {have}, need {need}")]
    InsufficientSymbols { have: usize, need: usize },
    #[error("recovered virtual row failed algebraic padding/flag invariant")]
    CorruptedRecoveredRow,
}

/// Pure-safe systematic Cauchy Reed-Solomon codec over GF(2^8) (`0x11D`).
pub struct CauchyRsCodec;

impl CauchyRsCodec {
    /// Builds a `(12 + s_max)`-byte virtual FEC row from a validated source wire packet
    /// (`24B SdrAppFrameHeaderV1 + L_j payload`).
    pub fn build_virtual_row(source_wire: &[u8], s_max: usize) -> Result<Vec<u8>, FecError> {
        if !(FEC_MIN_SYMBOL_PAYLOAD_BYTES..=FEC_MAX_SYMBOL_PAYLOAD_BYTES).contains(&s_max) {
            return Err(FecError::InvalidSymbolLen(s_max));
        }
        if source_wire.len() <= APP_HEADER_BYTES {
            return Err(FecError::InvalidSymbolLen(0));
        }
        let hdr = SdrAppFrameHeaderV1::decode(&source_wire[..APP_HEADER_BYTES])?;
        let payload = &source_wire[APP_HEADER_BYTES..];
        if payload.is_empty() || payload.len() > s_max {
            return Err(FecError::InvalidSymbolLen(payload.len()));
        }
        let mut row = vec![0_u8; FEC_VIRTUAL_ROW_PREFIX_BYTES + s_max];
        row[0] = hdr.flags;
        row[1] = 0; // reserved_zero
        row[2..4].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        row[4..8].copy_from_slice(&hdr.frame_id.to_be_bytes());
        row[8..12].copy_from_slice(&hdr.seq.to_be_bytes());
        row[12..12 + payload.len()].copy_from_slice(payload);
        Ok(row)
    }

    /// Reconstructs an original source wire packet (`24B hdr + actual_payload`) from a recovered
    /// `(12 + s_max)`-byte virtual row, strictly verifying algebraic invariants (`reserved == 0`,
    /// `FLAG_FEC_ENABLED` set, `1 <= actual_len <= s_max`, trailing padding all `0x00`).
    #[allow(clippy::too_many_arguments)]
    pub fn reconstruct_source_wire(
        row: &[u8],
        s_max: u16,
        protected_kind: ChannelKind,
        stream_id: u16,
        fec_group_id: u32,
        fec_k: u8,
        group_initial_n: u8,
        fec_symbol_idx: u8,
    ) -> Result<Vec<u8>, FecError> {
        let s = usize::from(s_max);
        if row.len() != FEC_VIRTUAL_ROW_PREFIX_BYTES + s {
            return Err(FecError::CorruptedRecoveredRow);
        }
        let flags = row[0];
        let reserved = row[1];
        let actual_len = usize::from(u16::from_be_bytes([row[2], row[3]]));
        let frame_id = u32::from_be_bytes([row[4], row[5], row[6], row[7]]);
        let seq = u32::from_be_bytes([row[8], row[9], row[10], row[11]]);
        if reserved != 0
            || (flags & FLAG_FEC_ENABLED) == 0
            || actual_len == 0
            || actual_len > s
            || row[12 + actual_len..].iter().any(|&b| b != 0)
        {
            return Err(FecError::CorruptedRecoveredRow);
        }
        let hdr = SdrAppFrameHeaderV1 {
            version: APP_HEADER_VERSION_V1,
            channel_kind: protected_kind,
            flags,
            hdr_words: APP_HEADER_WORDS_V1,
            stream_id,
            frame_id,
            seq,
            fec_group_id,
            fec_k,
            fec_n: group_initial_n,
            fec_symbol_idx: u16::from(fec_symbol_idx),
        };
        let hdr_bytes = hdr.encode()?;
        let mut wire = Vec::with_capacity(APP_HEADER_BYTES + actual_len);
        wire.extend_from_slice(&hdr_bytes);
        wire.extend_from_slice(&row[12..12 + actual_len]);
        Ok(wire)
    }

    /// Generates parity row `p` (`0 <= p <= min(255 - k, 127)`) over `k` virtual `(12 + s_max)`-byte rows.
    pub fn encode_parity_row(
        k: u8,
        p: u8,
        virtual_rows: &[&[u8]],
        out_row: &mut [u8],
    ) -> Result<(), FecError> {
        let max_p = (255_u8.saturating_sub(k)).min(MAX_PARITY_ROW_INDEX);
        if k == 0 || k > FEC_MAX_K || p > max_p || virtual_rows.len() != usize::from(k) {
            return Err(FecError::InvalidParams { k, m: p.saturating_add(1) });
        }
        if out_row.len() <= FEC_VIRTUAL_ROW_PREFIX_BYTES {
            return Err(FecError::InvalidSymbolLen(0));
        }
        out_row.fill(0);
        for (j, src) in virtual_rows.iter().enumerate() {
            if src.len() != out_row.len() {
                return Err(FecError::InvalidSymbolLen(src.len()));
            }
            let coeff = cauchy_coeff(k, p, j as u8);
            gf_mul_add_slice(out_row, src, coeff);
        }
        Ok(())
    }

    /// Encodes `k` heterogeneous source wire packets (`24B hdr + L_j payload`) into `row_count`
    /// ready-to-send `0x06 FecParity` wire datagrams (`40 + s_max` bytes each) starting at Cauchy row `p_start`.
    #[allow(clippy::too_many_arguments)]
    pub fn encode_group_packets_from_row(
        fec_group_id: u32,
        stream_id: u16,
        protected_kind: ChannelKind,
        parity_seq_base: u32,
        initial_n: u8,
        p_start: u8,
        row_count: u8,
        source_wire_packets: &[&[u8]],
    ) -> Result<Vec<Vec<u8>>, FecError> {
        let k_usize = source_wire_packets.len();
        if k_usize == 0 || k_usize > usize::from(FEC_MAX_K) || row_count == 0 || fec_group_id == 0 {
            return Err(FecError::InvalidParams {
                k: k_usize.min(255) as u8,
                m: row_count,
            });
        }
        let k = k_usize as u8;
        let last_p = p_start.checked_add(row_count - 1).ok_or(FecError::InvalidParams {
            k,
            m: row_count,
        })?;
        let max_p = (255_u8.saturating_sub(k)).min(MAX_PARITY_ROW_INDEX);
        if last_p > max_p || k.checked_add(last_p + 1).is_none() {
            return Err(FecError::InvalidParams { k, m: row_count });
        }
        if !protected_kind.allows_block_fec() {
            return Err(FecError::Wire(WireError::InvalidFecFields));
        }

        let mut s_max = 0_usize;
        let mut frame_id = 0_u32;
        for (idx, pkt) in source_wire_packets.iter().enumerate() {
            if pkt.len() <= APP_HEADER_BYTES {
                return Err(FecError::InvalidSymbolLen(0));
            }
            let hdr = SdrAppFrameHeaderV1::decode(&pkt[..APP_HEADER_BYTES])?;
            if idx == 0 {
                frame_id = hdr.frame_id;
            }
            let pay_len = pkt.len() - APP_HEADER_BYTES;
            if pay_len > FEC_MAX_SYMBOL_PAYLOAD_BYTES {
                return Err(FecError::InvalidSymbolLen(pay_len));
            }
            s_max = s_max.max(pay_len);
        }
        if s_max == 0 {
            return Err(FecError::InvalidSymbolLen(0));
        }

        let mut owned_rows: Vec<Vec<u8>> = Vec::with_capacity(k_usize);
        for pkt in source_wire_packets {
            owned_rows.push(Self::build_virtual_row(pkt, s_max)?);
        }
        let row_refs: Vec<&[u8]> = owned_rows.iter().map(Vec::as_slice).collect();

        Self::encode_packets_from_virtual_rows(
            fec_group_id,
            stream_id,
            frame_id,
            protected_kind,
            parity_seq_base,
            k,
            initial_n,
            s_max as u16,
            p_start,
            row_count,
            &row_refs,
        )
    }

    /// Encodes `row_count` `0x06 FecParity` packets directly from pre-built `(12 + s_max)` virtual rows
    /// (used by both initial encoding and incremental IR-HARQ cache emissions).
    #[allow(clippy::too_many_arguments)]
    pub fn encode_packets_from_virtual_rows(
        fec_group_id: u32,
        stream_id: u16,
        frame_id: u32,
        protected_kind: ChannelKind,
        parity_seq_base: u32,
        k: u8,
        initial_n: u8,
        s_max: u16,
        p_start: u8,
        row_count: u8,
        virtual_rows: &[&[u8]],
    ) -> Result<Vec<Vec<u8>>, FecError> {
        if k == 0 || k > FEC_MAX_K || row_count == 0 || virtual_rows.len() != usize::from(k) {
            return Err(FecError::InvalidParams { k, m: row_count });
        }
        let row_len = FEC_VIRTUAL_ROW_PREFIX_BYTES + usize::from(s_max);
        let mut out_packets = Vec::with_capacity(usize::from(row_count));
        for offset in 0..row_count {
            let p = p_start
                .checked_add(offset)
                .ok_or(FecError::InvalidParams { k, m: row_count })?;
            let sym_idx = u16::from(k) + u16::from(p);
            let fec_n_hdr = initial_n.max((sym_idx + 1).min(255) as u8);
            let mut parity_row = vec![0_u8; row_len];
            Self::encode_parity_row(k, p, virtual_rows, &mut parity_row)?;
            let pkt = FecParityPacketV1 {
                app_header: SdrAppFrameHeaderV1 {
                    version: APP_HEADER_VERSION_V1,
                    channel_kind: ChannelKind::FecParity,
                    flags: FLAG_FEC_ENABLED,
                    hdr_words: APP_HEADER_WORDS_V1,
                    stream_id,
                    frame_id,
                    seq: parity_seq_base.wrapping_add(u32::from(offset)),
                    fec_group_id,
                    fec_k: k,
                    fec_n: fec_n_hdr,
                    fec_symbol_idx: sym_idx,
                },
                subheader: FecParitySubheaderV1 {
                    protected_channel_kind: protected_kind,
                    source_symbol_payload_len: s_max,
                },
                parity_row,
            };
            out_packets.push(pkt.encode()?);
        }
        Ok(out_packets)
    }

    /// Recovers all missing source wire packets (`0..k`) once `received_sources.len() + received_parities.len() >= k`.
    /// Note: Cauchy coefficients depend strictly on `(k, p = symbol_idx - k, j)` and never on per-packet `fec_n`.
    /// `received_parities` accepts either full `0x06 FecParity` wire packets OR raw `(12 + s_max)` parity rows
    /// keyed by Cauchy parity row index `p = fec_symbol_idx - k`.
    #[allow(clippy::too_many_arguments)]
    pub fn recover_group_packets(
        k: u8,
        group_initial_n: u8,
        fec_group_id: u32,
        stream_id: u16,
        protected_kind: ChannelKind,
        s_max: u16,
        received_sources: &[(u8, &[u8])],
        received_parities: &[(u8, &[u8])],
    ) -> Result<Vec<(u8, Vec<u8>)>, FecError> {
        let s = usize::from(s_max);
        if k == 0 || k > FEC_MAX_K || group_initial_n < k {
            return Err(FecError::InvalidParams {
                k,
                m: group_initial_n.saturating_sub(k),
            });
        }
        if !(FEC_MIN_SYMBOL_PAYLOAD_BYTES..=FEC_MAX_SYMBOL_PAYLOAD_BYTES).contains(&s) {
            return Err(FecError::InvalidSymbolLen(s));
        }
        let row_len = FEC_VIRTUAL_ROW_PREFIX_BYTES + s;

        let mut known_src: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
        for &(idx, wire) in received_sources {
            if idx < k && !known_src.contains_key(&idx) {
                let vrow = Self::build_virtual_row(wire, s)?;
                known_src.insert(idx, vrow);
            }
        }

        let missing: Vec<u8> = (0..k).filter(|j| !known_src.contains_key(j)).collect();
        let e = missing.len();
        if e == 0 {
            return Ok(Vec::new());
        }

        let full_parity_wire_len = APP_HEADER_BYTES + FEC_PARITY_SUBHEADER_BYTES + row_len;
        let mut known_par: BTreeMap<u8, &[u8]> = BTreeMap::new();
        for &(p, slice) in received_parities {
            let max_p = (255_u8.saturating_sub(k)).min(MAX_PARITY_ROW_INDEX);
            if p > max_p {
                continue;
            }
            let row_slice = if slice.len() == row_len {
                slice
            } else if slice.len() == full_parity_wire_len {
                let parsed = FecParityPacketV1::decode(slice)?;
                if parsed.app_header.fec_group_id != fec_group_id
                    || parsed.app_header.fec_k != k
                    || parsed.subheader.source_symbol_payload_len != s_max
                    || parsed.parity_row_index() != p
                {
                    return Err(FecError::Wire(WireError::InvalidFecFields));
                }
                &slice[APP_HEADER_BYTES + FEC_PARITY_SUBHEADER_BYTES..]
            } else {
                return Err(FecError::InvalidSymbolLen(slice.len()));
            };
            known_par.entry(p).or_insert(row_slice);
        }

        let have = known_src.len() + known_par.len();
        if known_par.len() < e {
            return Err(FecError::InsufficientSymbols {
                have,
                need: usize::from(k),
            });
        }

        let chosen_p: Vec<u8> = known_par.keys().copied().take(e).collect();
        let mut rhs: Vec<Vec<u8>> = Vec::with_capacity(e);
        let mut submat: Vec<Vec<u8>> = Vec::with_capacity(e);

        for &p in &chosen_p {
            let mut vec = known_par[&p].to_vec();
            for (&j_known, u_known) in &known_src {
                let c = cauchy_coeff(k, p, j_known);
                gf_mul_add_slice(&mut vec, u_known, c);
            }
            rhs.push(vec);
            let row: Vec<u8> = missing.iter().map(|&j_miss| cauchy_coeff(k, p, j_miss)).collect();
            submat.push(row);
        }

        let inv_sub = gf_invert_matrix(&submat).ok_or(FecError::CorruptedRecoveredRow)?;
        let mut recovered = Vec::with_capacity(e);
        for (r_idx, &j_miss) in missing.iter().enumerate() {
            let mut rec_row = vec![0_u8; row_len];
            for c_idx in 0..e {
                gf_mul_add_slice(&mut rec_row, &rhs[c_idx], inv_sub[r_idx][c_idx]);
            }
            let wire = Self::reconstruct_source_wire(
                &rec_row,
                s_max,
                protected_kind,
                stream_id,
                fec_group_id,
                k,
                group_initial_n,
                j_miss,
            )?;
            recovered.push((j_miss, wire));
        }

        Ok(recovered)
    }
}
