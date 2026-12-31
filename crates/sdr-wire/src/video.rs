use crate::app_header::{
    APP_HEADER_BYTES, APP_HEADER_VERSION_V1, APP_HEADER_WORDS_V1, ChannelKind, FLAG_END_OF_FRAME,
    FLAG_KEYFRAME_OR_SNAPSHOT, SdrAppFrameHeaderV1,
};
use crate::crc::crc16_ccitt_false;
use crate::error::WireError;

pub const VIDEO_FRAME_META_BYTES: usize = 24;
pub const VIDEO_STREAM_HEADER_BYTES: usize = APP_HEADER_BYTES + VIDEO_FRAME_META_BYTES; // 48 B
pub const VIDEO_MAX_PAYLOAD_BYTES: u32 = 4 * 1024 * 1024; // 4 MiB
pub const VIDEO_FEEDBACK_DATAGRAM_BYTES: usize = 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum VideoCodecId {
    H264AnnexB = 1,
    HevcAnnexB = 2,
    Av1Obu = 3,
    SyntheticBench = 0xFF,
}

impl VideoCodecId {
    pub fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::H264AnnexB),
            2 => Ok(Self::HevcAnnexB),
            3 => Ok(Self::Av1Obu),
            0xFF => Ok(Self::SyntheticBench),
            other => Err(WireError::InvalidCodecId(other)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoFrameMetaV1 {
    pub capture_mono_us: u64,
    pub payload_len: u32,
    pub ref_frame_id: u32,
    pub width: u16,
    pub height: u16,
    pub codec_id: VideoCodecId,
    /// Timeout budget in 2 ms units (`1..=255` => `2..=510 ms`).
    pub deadline_2ms: u8,
}

impl VideoFrameMetaV1 {
    #[must_use]
    pub const fn effective_deadline_ms(&self) -> u16 {
        (self.deadline_2ms as u16) * 2
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VideoUniStreamFrameV1 {
    pub app_header: SdrAppFrameHeaderV1,
    pub meta: VideoFrameMetaV1,
    pub payload: Vec<u8>,
}

impl VideoUniStreamFrameV1 {
    pub fn new(
        stream_id: u16,
        frame_id: u32,
        is_keyframe: bool,
        meta: VideoFrameMetaV1,
        payload: Vec<u8>,
    ) -> Result<Self, WireError> {
        let flags = if is_keyframe {
            FLAG_KEYFRAME_OR_SNAPSHOT | FLAG_END_OF_FRAME
        } else {
            FLAG_END_OF_FRAME
        };
        let app_header = SdrAppFrameHeaderV1 {
            version: APP_HEADER_VERSION_V1,
            channel_kind: ChannelKind::VideoUniStream,
            flags,
            hdr_words: APP_HEADER_WORDS_V1,
            stream_id,
            frame_id,
            seq: 0,
            fec_group_id: 0,
            fec_k: 0,
            fec_n: 0,
            fec_symbol_idx: 0,
        };
        let frame = Self {
            app_header,
            meta,
            payload,
        };
        frame.validate_header()?;
        if frame.payload.len() != frame.meta.payload_len as usize {
            return Err(WireError::InvalidPayloadLen(frame.payload.len() as u32));
        }
        Ok(frame)
    }

    #[must_use]
    pub const fn is_keyframe(&self) -> bool {
        (self.app_header.flags & FLAG_KEYFRAME_OR_SNAPSHOT) != 0
    }

    fn validate_header(&self) -> Result<(), WireError> {
        self.app_header.validate()?;
        if self.app_header.channel_kind != ChannelKind::VideoUniStream {
            return Err(WireError::UnknownChannelKind(
                self.app_header.channel_kind as u8,
            ));
        }
        if self.app_header.frame_id == 0 {
            return Err(WireError::InvalidFrameRef);
        }
        if self.meta.payload_len == 0 || self.meta.payload_len > VIDEO_MAX_PAYLOAD_BYTES {
            return Err(WireError::InvalidPayloadLen(self.meta.payload_len));
        }
        if self.meta.ref_frame_id == 0 || self.meta.ref_frame_id > self.app_header.frame_id {
            return Err(WireError::InvalidFrameRef);
        }
        if self.is_keyframe() && self.meta.ref_frame_id != self.app_header.frame_id {
            return Err(WireError::InvalidFrameRef);
        }
        if self.meta.width == 0 || self.meta.height == 0 {
            return Err(WireError::InvalidDimensions);
        }
        if self.meta.deadline_2ms == 0 {
            return Err(WireError::InvalidDeadline(0));
        }
        Ok(())
    }

    pub fn encode_header(&self) -> Result<[u8; VIDEO_STREAM_HEADER_BYTES], WireError> {
        self.validate_header()?;
        let app_bytes = self.app_header.encode()?;
        let mut hdr = [0_u8; VIDEO_STREAM_HEADER_BYTES];
        hdr[0..24].copy_from_slice(&app_bytes);
        hdr[24..32].copy_from_slice(&self.meta.capture_mono_us.to_be_bytes());
        hdr[32..36].copy_from_slice(&self.meta.payload_len.to_be_bytes());
        hdr[36..40].copy_from_slice(&self.meta.ref_frame_id.to_be_bytes());
        hdr[40..42].copy_from_slice(&self.meta.width.to_be_bytes());
        hdr[42..44].copy_from_slice(&self.meta.height.to_be_bytes());
        hdr[44] = self.meta.codec_id as u8;
        hdr[45] = self.meta.deadline_2ms;
        let crc = crc16_ccitt_false(&hdr[0..46]);
        hdr[46..48].copy_from_slice(&crc.to_be_bytes());
        Ok(hdr)
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.payload.len() != self.meta.payload_len as usize {
            return Err(WireError::InvalidPayloadLen(self.payload.len() as u32));
        }
        let hdr = self.encode_header()?;
        let mut out = Vec::with_capacity(VIDEO_STREAM_HEADER_BYTES + self.payload.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode_header(bytes: &[u8]) -> Result<(SdrAppFrameHeaderV1, VideoFrameMetaV1), WireError> {
        if bytes.len() < VIDEO_STREAM_HEADER_BYTES {
            return Err(WireError::TruncatedHeader);
        }
        let expected_crc = u16::from_be_bytes([bytes[46], bytes[47]]);
        let actual_crc = crc16_ccitt_false(&bytes[0..46]);
        if actual_crc != expected_crc {
            return Err(WireError::HeaderCrcMismatch);
        }
        let app_header = SdrAppFrameHeaderV1::decode(&bytes[0..24])?;
        if app_header.channel_kind != ChannelKind::VideoUniStream {
            return Err(WireError::UnknownChannelKind(app_header.channel_kind as u8));
        }
        let capture_mono_us = u64::from_be_bytes(bytes[24..32].try_into().unwrap());
        let payload_len = u32::from_be_bytes(bytes[32..36].try_into().unwrap());
        let ref_frame_id = u32::from_be_bytes(bytes[36..40].try_into().unwrap());
        let width = u16::from_be_bytes([bytes[40], bytes[41]]);
        let height = u16::from_be_bytes([bytes[42], bytes[43]]);
        let codec_id = VideoCodecId::from_u8(bytes[44])?;
        let deadline_2ms = bytes[45];
        let meta = VideoFrameMetaV1 {
            capture_mono_us,
            payload_len,
            ref_frame_id,
            width,
            height,
            codec_id,
            deadline_2ms,
        };
        let dummy = Self {
            app_header,
            meta,
            payload: Vec::new(),
        };
        dummy.validate_header()?;
        Ok((app_header, meta))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let (app_header, meta) = Self::decode_header(bytes)?;
        let expected_total = VIDEO_STREAM_HEADER_BYTES + meta.payload_len as usize;
        if bytes.len() < expected_total {
            return Err(WireError::TruncatedFrame);
        }
        if bytes.len() > expected_total {
            return Err(WireError::TrailingBytes(bytes.len() - expected_total));
        }
        Ok(Self {
            app_header,
            meta,
            payload: bytes[VIDEO_STREAM_HEADER_BYTES..expected_total].to_vec(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum VideoFeedbackKind {
    PliRequestIdr = 1,
    FrameDecodedAck = 2,
    FecExtraParityReq = 3,
    FecTelemetryReport = 4,
}

impl VideoFeedbackKind {
    pub fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            1 => Ok(Self::PliRequestIdr),
            2 => Ok(Self::FrameDecodedAck),
            3 => Ok(Self::FecExtraParityReq),
            4 => Ok(Self::FecTelemetryReport),
            other => Err(WireError::InvalidFeedbackKind(other)),
        }
    }
}

/// Fixed 40-byte Big-Endian video feedback datagram (`channel_kind = 0x09`).
/// - For `kind = 1 (PliRequestIdr)` & `kind = 2 (FrameDecodedAck)`: `bytes[37]` (`aux_u8`) MUST be `0`.
/// - For `kind = 3 (FecExtraParityReq)`: `broken_or_acked_frame_id` carries `fec_group_id`,
///   `aux_u8` (`bytes[37]`) carries `needed_symbols` (`>= 1`), and `seq` stays strictly monotonic.
/// - For `kind = 4 (FecTelemetryReport)`: `broken_or_acked_frame_id` carries `rx_loss_ppm`,
///   and `aux_u8` (`bytes[37]`) carries `rx_max_burst_1s`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoFeedbackDatagramV1 {
    pub stream_id: u16,
    pub last_decoded_frame_id: u32,
    pub seq: u32,
    pub controller_mono_us: u64,
    pub broken_or_acked_frame_id: u32,
    pub feedback_kind: VideoFeedbackKind,
    pub aux_u8: u8,
}

impl VideoFeedbackDatagramV1 {
    #[must_use]
    pub const fn new_pli(
        stream_id: u16,
        last_decoded_frame_id: u32,
        seq: u32,
        controller_mono_us: u64,
        broken_frame_id: u32,
    ) -> Self {
        Self {
            stream_id,
            last_decoded_frame_id,
            seq,
            controller_mono_us,
            broken_or_acked_frame_id: broken_frame_id,
            feedback_kind: VideoFeedbackKind::PliRequestIdr,
            aux_u8: 0,
        }
    }

    #[must_use]
    pub const fn new_frame_decoded_ack(
        stream_id: u16,
        last_decoded_frame_id: u32,
        seq: u32,
        controller_mono_us: u64,
    ) -> Self {
        Self {
            stream_id,
            last_decoded_frame_id,
            seq,
            controller_mono_us,
            broken_or_acked_frame_id: last_decoded_frame_id,
            feedback_kind: VideoFeedbackKind::FrameDecodedAck,
            aux_u8: 0,
        }
    }

    #[must_use]
    pub const fn new_fec_extra_parity_req(
        stream_id: u16,
        last_decoded_frame_id: u32,
        seq: u32,
        controller_mono_us: u64,
        fec_group_id: u32,
        needed_symbols: u8,
    ) -> Self {
        Self {
            stream_id,
            last_decoded_frame_id,
            seq,
            controller_mono_us,
            broken_or_acked_frame_id: fec_group_id,
            feedback_kind: VideoFeedbackKind::FecExtraParityReq,
            aux_u8: needed_symbols,
        }
    }

    #[must_use]
    pub const fn new_fec_telemetry_report(
        stream_id: u16,
        last_decoded_frame_id: u32,
        seq: u32,
        controller_mono_us: u64,
        rx_loss_ppm: u32,
        rx_max_burst_1s: u8,
    ) -> Self {
        Self {
            stream_id,
            last_decoded_frame_id,
            seq,
            controller_mono_us,
            broken_or_acked_frame_id: rx_loss_ppm,
            feedback_kind: VideoFeedbackKind::FecTelemetryReport,
            aux_u8: rx_max_burst_1s,
        }
    }

    #[must_use]
    pub const fn needed_symbols(&self) -> u8 {
        self.aux_u8
    }

    #[must_use]
    pub const fn rx_loss_ppm(&self) -> u32 {
        self.broken_or_acked_frame_id
    }

    #[must_use]
    pub const fn rx_max_burst_1s(&self) -> u8 {
        self.aux_u8
    }

    pub fn encode(&self) -> Result<[u8; VIDEO_FEEDBACK_DATAGRAM_BYTES], WireError> {
        match self.feedback_kind {
            VideoFeedbackKind::PliRequestIdr | VideoFeedbackKind::FrameDecodedAck => {
                if self.aux_u8 != 0 {
                    return Err(WireError::NonZeroReserved);
                }
            }
            VideoFeedbackKind::FecExtraParityReq => {
                if self.broken_or_acked_frame_id == 0 || self.aux_u8 == 0 {
                    return Err(WireError::InvalidFecFields);
                }
            }
            VideoFeedbackKind::FecTelemetryReport => {}
        }
        let app_header = SdrAppFrameHeaderV1 {
            version: APP_HEADER_VERSION_V1,
            channel_kind: ChannelKind::VideoFeedbackDatagram,
            flags: 0,
            hdr_words: APP_HEADER_WORDS_V1,
            stream_id: self.stream_id,
            frame_id: self.last_decoded_frame_id,
            seq: self.seq,
            fec_group_id: 0,
            fec_k: 0,
            fec_n: 0,
            fec_symbol_idx: 0,
        };
        let app_bytes = app_header.encode()?;
        let mut buf = [0_u8; VIDEO_FEEDBACK_DATAGRAM_BYTES];
        buf[0..24].copy_from_slice(&app_bytes);
        buf[24..32].copy_from_slice(&self.controller_mono_us.to_be_bytes());
        buf[32..36].copy_from_slice(&self.broken_or_acked_frame_id.to_be_bytes());
        buf[36] = self.feedback_kind as u8;
        buf[37] = self.aux_u8;
        let crc = crc16_ccitt_false(&buf[0..38]);
        buf[38..40].copy_from_slice(&crc.to_be_bytes());
        Ok(buf)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < VIDEO_FEEDBACK_DATAGRAM_BYTES {
            return Err(WireError::TruncatedFrame);
        }
        if bytes.len() > VIDEO_FEEDBACK_DATAGRAM_BYTES {
            return Err(WireError::TrailingBytes(
                bytes.len() - VIDEO_FEEDBACK_DATAGRAM_BYTES,
            ));
        }
        let expected_crc = u16::from_be_bytes([bytes[38], bytes[39]]);
        let actual_crc = crc16_ccitt_false(&bytes[0..38]);
        if actual_crc != expected_crc {
            return Err(WireError::HeaderCrcMismatch);
        }
        let app_header = SdrAppFrameHeaderV1::decode(&bytes[0..24])?;
        if app_header.channel_kind != ChannelKind::VideoFeedbackDatagram {
            return Err(WireError::UnknownChannelKind(app_header.channel_kind as u8));
        }
        if app_header.flags != 0 {
            return Err(WireError::UnknownFlags(app_header.flags));
        }
        let feedback_kind = VideoFeedbackKind::from_u8(bytes[36])?;
        let aux_u8 = bytes[37];
        let broken_or_acked_frame_id = u32::from_be_bytes(bytes[32..36].try_into().unwrap());
        match feedback_kind {
            VideoFeedbackKind::PliRequestIdr | VideoFeedbackKind::FrameDecodedAck => {
                if aux_u8 != 0 {
                    return Err(WireError::NonZeroReserved);
                }
            }
            VideoFeedbackKind::FecExtraParityReq => {
                if broken_or_acked_frame_id == 0 || aux_u8 == 0 {
                    return Err(WireError::InvalidFecFields);
                }
            }
            VideoFeedbackKind::FecTelemetryReport => {}
        }
        Ok(Self {
            stream_id: app_header.stream_id,
            last_decoded_frame_id: app_header.frame_id,
            seq: app_header.seq,
            controller_mono_us: u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
            broken_or_acked_frame_id,
            feedback_kind,
            aux_u8,
        })
    }
}
