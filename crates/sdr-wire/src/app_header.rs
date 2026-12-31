use crate::error::WireError;

pub const APP_HEADER_MAGIC: [u8; 2] = *b"SD";
pub const APP_HEADER_VERSION_V1: u8 = 1;
pub const APP_HEADER_WORDS_V1: u8 = 6;
pub const APP_HEADER_BYTES: usize = 24;
pub const FEC_PARITY_SUBHEADER_BYTES: usize = 4;
pub const FEC_VIRTUAL_ROW_PREFIX_BYTES: usize = 12;
pub const FEC_MIN_SYMBOL_PAYLOAD_BYTES: usize = 1;
pub const FEC_MAX_SYMBOL_PAYLOAD_BYTES: usize = 1080;
pub const FEC_MAX_K: u8 = 64;
pub const FEC_PARITY_MIN_WIRE_BYTES: usize =
    APP_HEADER_BYTES + FEC_PARITY_SUBHEADER_BYTES + FEC_VIRTUAL_ROW_PREFIX_BYTES + 1;

pub const FLAG_KEYFRAME_OR_SNAPSHOT: u8 = 0x01;
pub const FLAG_END_OF_FRAME: u8 = 0x02;
pub const FLAG_FEC_ENABLED: u8 = 0x04;
pub const FLAG_HEARTBEAT: u8 = 0x08;
pub const FLAG_HID_HAS_ABS_POINTER: u8 = 0x10;
const RESERVED_FLAGS_MASK: u8 = 0xE0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ChannelKind {
    VideoUniStream = 0x01,
    HidDatagram = 0x02,
    AudioDatagram = 0x03,
    ControlBiStream = 0x04,
    ClipboardBiStream = 0x05,
    FecParity = 0x06,
    HostTelemetryPongDatagram = 0x07,
    BandwidthProbePaddingUniStream = 0x08,
    VideoFeedbackDatagram = 0x09,
    ImeBurstDatagram = 0x0A,
}

impl ChannelKind {
    pub fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0x01 => Ok(Self::VideoUniStream),
            0x02 => Ok(Self::HidDatagram),
            0x03 => Ok(Self::AudioDatagram),
            0x04 => Ok(Self::ControlBiStream),
            0x05 => Ok(Self::ClipboardBiStream),
            0x06 => Ok(Self::FecParity),
            0x07 => Ok(Self::HostTelemetryPongDatagram),
            0x08 => Ok(Self::BandwidthProbePaddingUniStream),
            0x09 => Ok(Self::VideoFeedbackDatagram),
            0x0A => Ok(Self::ImeBurstDatagram),
            other => Err(WireError::UnknownChannelKind(other)),
        }
    }

    #[must_use]
    pub const fn allows_block_fec(self) -> bool {
        matches!(
            self,
            Self::VideoUniStream | Self::AudioDatagram | Self::ImeBurstDatagram
        )
    }
}

/// Fixed 24-byte Big-Endian application frame header (`SdrAppFrameHeaderV1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SdrAppFrameHeaderV1 {
    pub version: u8,
    pub channel_kind: ChannelKind,
    pub flags: u8,
    pub hdr_words: u8,
    pub stream_id: u16,
    pub frame_id: u32,
    pub seq: u32,
    pub fec_group_id: u32,
    pub fec_k: u8,
    pub fec_n: u8,
    pub fec_symbol_idx: u16,
}

impl SdrAppFrameHeaderV1 {
    pub fn validate(&self) -> Result<(), WireError> {
        if self.version != APP_HEADER_VERSION_V1 {
            return Err(WireError::UnsupportedVersion(self.version));
        }
        if (self.flags & RESERVED_FLAGS_MASK) != 0 {
            return Err(WireError::UnknownFlags(self.flags));
        }
        if (self.flags & FLAG_HID_HAS_ABS_POINTER) != 0
            && self.channel_kind != ChannelKind::HidDatagram
        {
            return Err(WireError::UnknownFlags(self.flags));
        }
        if self.hdr_words != APP_HEADER_WORDS_V1 {
            return Err(WireError::InvalidHeaderLen(self.hdr_words));
        }
        if (self.flags & FLAG_FEC_ENABLED) == 0 {
            if self.fec_group_id != 0
                || self.fec_k != 0
                || self.fec_n != 0
                || self.fec_symbol_idx != 0
            {
                return Err(WireError::InvalidFecFields);
            }
        } else if self.fec_k == 0
            || self.fec_n < self.fec_k
            || usize::from(self.fec_symbol_idx) >= usize::from(self.fec_n)
        {
            return Err(WireError::InvalidFecFields);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; APP_HEADER_BYTES], WireError> {
        self.validate()?;
        let mut buf = [0_u8; APP_HEADER_BYTES];
        buf[0..2].copy_from_slice(&APP_HEADER_MAGIC);
        buf[2] = self.version;
        buf[3] = self.channel_kind as u8;
        buf[4] = self.flags;
        buf[5] = self.hdr_words;
        buf[6..8].copy_from_slice(&self.stream_id.to_be_bytes());
        buf[8..12].copy_from_slice(&self.frame_id.to_be_bytes());
        buf[12..16].copy_from_slice(&self.seq.to_be_bytes());
        buf[16..20].copy_from_slice(&self.fec_group_id.to_be_bytes());
        buf[20] = self.fec_k;
        buf[21] = self.fec_n;
        buf[22..24].copy_from_slice(&self.fec_symbol_idx.to_be_bytes());
        Ok(buf)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < APP_HEADER_BYTES {
            return Err(WireError::TruncatedHeader);
        }
        if bytes[0..2] != APP_HEADER_MAGIC {
            return Err(WireError::BadMagic);
        }
        let version = bytes[2];
        if version != APP_HEADER_VERSION_V1 {
            return Err(WireError::UnsupportedVersion(version));
        }
        let channel_kind = ChannelKind::from_u8(bytes[3])?;
        let flags = bytes[4];
        let hdr_words = bytes[5];
        let stream_id = u16::from_be_bytes([bytes[6], bytes[7]]);
        let frame_id = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let seq = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let fec_group_id = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let fec_k = bytes[20];
        let fec_n = bytes[21];
        let fec_symbol_idx = u16::from_be_bytes([bytes[22], bytes[23]]);
        let hdr = Self {
            version,
            channel_kind,
            flags,
            hdr_words,
            stream_id,
            frame_id,
            seq,
            fec_group_id,
            fec_k,
            fec_n,
            fec_symbol_idx,
        };
        hdr.validate()?;
        Ok(hdr)
    }
}

/// Phase 3 reserved 4-byte protection subheader immediately following the 24B header
/// when `channel_kind == ChannelKind::FecParity` (`0x06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FecParitySubheaderV1 {
    pub protected_channel_kind: ChannelKind,
    pub source_symbol_payload_len: u16,
}

impl FecParitySubheaderV1 {
    #[must_use]
    pub fn encode(&self) -> [u8; FEC_PARITY_SUBHEADER_BYTES] {
        let len_be = self.source_symbol_payload_len.to_be_bytes();
        [self.protected_channel_kind as u8, 0, len_be[0], len_be[1]]
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < FEC_PARITY_SUBHEADER_BYTES {
            return Err(WireError::TruncatedFrame);
        }
        let protected_channel_kind = ChannelKind::from_u8(bytes[0])?;
        if bytes[1] != 0 {
            return Err(WireError::NonZeroReserved);
        }
        let source_symbol_payload_len = u16::from_be_bytes([bytes[2], bytes[3]]);
        Ok(Self {
            protected_channel_kind,
            source_symbol_payload_len,
        })
    }
}

/// Complete wire-level `0x06 FecParity` datagram (`24B header + 4B subheader + (12 + S)B parity row`).
/// Strictly enforces all Phase 3 invariants`) while keeping `SdrAppFrameHeaderV1::validate()`
/// 100% compatible with frozen Golden `02:2B`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FecParityPacketV1 {
    pub app_header: SdrAppFrameHeaderV1,
    pub subheader: FecParitySubheaderV1,
    pub parity_row: Vec<u8>,
}

impl FecParityPacketV1 {
    pub fn validate(&self) -> Result<(), WireError> {
        self.app_header.validate()?;
        if self.app_header.channel_kind != ChannelKind::FecParity {
            return Err(WireError::UnknownChannelKind(
                self.app_header.channel_kind as u8,
            ));
        }
        if (self.app_header.flags & !FLAG_FEC_ENABLED) != 0 {
            return Err(WireError::UnknownFlags(self.app_header.flags));
        }
        if (self.app_header.flags & FLAG_FEC_ENABLED) == 0 {
            return Err(WireError::InvalidFecFields);
        }
        if self.app_header.fec_group_id == 0
            || self.app_header.fec_k == 0
            || self.app_header.fec_k > FEC_MAX_K
            || self.app_header.fec_n <= self.app_header.fec_k
            || usize::from(self.app_header.fec_symbol_idx) < usize::from(self.app_header.fec_k)
            || usize::from(self.app_header.fec_symbol_idx) >= usize::from(self.app_header.fec_n)
        {
            return Err(WireError::InvalidFecFields);
        }
        if !self.subheader.protected_channel_kind.allows_block_fec() {
            return Err(WireError::InvalidFecFields);
        }
        let s = usize::from(self.subheader.source_symbol_payload_len);
        if !(FEC_MIN_SYMBOL_PAYLOAD_BYTES..=FEC_MAX_SYMBOL_PAYLOAD_BYTES).contains(&s) {
            return Err(WireError::InvalidPayloadLen(s as u32));
        }
        let expected_row_len = FEC_VIRTUAL_ROW_PREFIX_BYTES + s;
        if self.parity_row.len() != expected_row_len {
            return Err(WireError::InvalidPayloadLen(
                (APP_HEADER_BYTES + FEC_PARITY_SUBHEADER_BYTES + self.parity_row.len()) as u32,
            ));
        }
        Ok(())
    }

    #[must_use]
    pub const fn parity_row_index(&self) -> u8 {
        (self.app_header.fec_symbol_idx - self.app_header.fec_k as u16) as u8
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        let hdr = self.app_header.encode()?;
        let sub = self.subheader.encode();
        let mut out =
            Vec::with_capacity(APP_HEADER_BYTES + FEC_PARITY_SUBHEADER_BYTES + self.parity_row.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&sub);
        out.extend_from_slice(&self.parity_row);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < FEC_PARITY_MIN_WIRE_BYTES {
            return Err(WireError::TruncatedFrame);
        }
        let app_header = SdrAppFrameHeaderV1::decode(&bytes[0..APP_HEADER_BYTES])?;
        if app_header.channel_kind != ChannelKind::FecParity {
            return Err(WireError::UnknownChannelKind(app_header.channel_kind as u8));
        }
        if (app_header.flags & !FLAG_FEC_ENABLED) != 0 {
            return Err(WireError::UnknownFlags(app_header.flags));
        }
        if (app_header.flags & FLAG_FEC_ENABLED) == 0 {
            return Err(WireError::InvalidFecFields);
        }
        if app_header.fec_group_id == 0
            || app_header.fec_k == 0
            || app_header.fec_k > FEC_MAX_K
            || app_header.fec_n <= app_header.fec_k
            || usize::from(app_header.fec_symbol_idx) < usize::from(app_header.fec_k)
            || usize::from(app_header.fec_symbol_idx) >= usize::from(app_header.fec_n)
        {
            return Err(WireError::InvalidFecFields);
        }
        let subheader = FecParitySubheaderV1::decode(
            &bytes[APP_HEADER_BYTES..APP_HEADER_BYTES + FEC_PARITY_SUBHEADER_BYTES],
        )?;
        if !subheader.protected_channel_kind.allows_block_fec() {
            return Err(WireError::InvalidFecFields);
        }
        let s = usize::from(subheader.source_symbol_payload_len);
        if !(FEC_MIN_SYMBOL_PAYLOAD_BYTES..=FEC_MAX_SYMBOL_PAYLOAD_BYTES).contains(&s) {
            return Err(WireError::InvalidPayloadLen(s as u32));
        }
        let expected_wire_len = APP_HEADER_BYTES + FEC_PARITY_SUBHEADER_BYTES + FEC_VIRTUAL_ROW_PREFIX_BYTES + s;
        if bytes.len() != expected_wire_len {
            return Err(WireError::InvalidPayloadLen(bytes.len() as u32));
        }
        let parity_row = bytes[APP_HEADER_BYTES + FEC_PARITY_SUBHEADER_BYTES..].to_vec();
        Ok(Self {
            app_header,
            subheader,
            parity_row,
        })
    }
}
