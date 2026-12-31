use crate::app_header::{
    APP_HEADER_VERSION_V1, APP_HEADER_WORDS_V1, ChannelKind, FLAG_HEARTBEAT,
    FLAG_HID_HAS_ABS_POINTER, FLAG_KEYFRAME_OR_SNAPSHOT, SdrAppFrameHeaderV1,
};
use crate::crc::crc16_ccitt_false;
use crate::error::WireError;

pub const HID_DATAGRAM_FIXED_BYTES: usize = 80;
pub const HID_DELTA_BATCH_HEADER_BYTES: usize = 8;
pub const HID_EVENT_WIRE_BYTES: usize = 6;
pub const HID_MAX_HISTORY_BATCHES: usize = 8;
pub const HID_MAX_EVENTS_PER_BATCH: usize = 16;
/// Hard application-layer QUIC datagram ceiling (leaving >= 30..42 B ACK headroom inside 1200 B MTU).
pub const HID_MAX_WIRE_DATAGRAM_BYTES: usize = 1120;

pub const HOST_TELEMETRY_PONG_BYTES: usize = 60;
pub const HOST_STATE_FLAG_SENSITIVE_FIELD_ACTIVE: u8 = 0x01;
pub const HOST_STATE_FLAG_FAILSAFE_LATCHED: u8 = 0x02;
const HOST_STATE_RESERVED_MASK: u8 = 0xFC;
const MOUSE_BUTTONS_RESERVED_MASK: u8 = 0xE0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum HidEventKind {
    KeyDown = 0x01,
    KeyUp = 0x02,
    MouseMoveRel = 0x03,
    MouseMoveAbs = 0x04,
    MouseButtonDown = 0x05,
    MouseButtonUp = 0x06,
    MouseWheel = 0x07,
}

impl HidEventKind {
    pub fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0x01 => Ok(Self::KeyDown),
            0x02 => Ok(Self::KeyUp),
            0x03 => Ok(Self::MouseMoveRel),
            0x04 => Ok(Self::MouseMoveAbs),
            0x05 => Ok(Self::MouseButtonDown),
            0x06 => Ok(Self::MouseButtonUp),
            0x07 => Ok(Self::MouseWheel),
            _ => Err(WireError::InvalidHidEvent),
        }
    }

    #[must_use]
    pub const fn is_discrete(self) -> bool {
        matches!(
            self,
            Self::KeyDown
                | Self::KeyUp
                | Self::MouseButtonDown
                | Self::MouseButtonUp
                | Self::MouseWheel
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidEventWireV1 {
    pub kind: HidEventKind,
    pub code_or_btn: u8,
    /// Raw Big-Endian u16 wire value: signed `i16` for `MouseMoveRel`/`MouseWheel`,
    /// unsigned `u16` (`0..=65535`) for `MouseMoveAbs`, and `0` for key/button events.
    pub arg_x_raw: u16,
    pub arg_y_raw: u16,
}

impl HidEventWireV1 {
    #[must_use]
    pub const fn key_down(scancode: u8) -> Self {
        Self {
            kind: HidEventKind::KeyDown,
            code_or_btn: scancode,
            arg_x_raw: 0,
            arg_y_raw: 0,
        }
    }

    #[must_use]
    pub const fn key_up(scancode: u8) -> Self {
        Self {
            kind: HidEventKind::KeyUp,
            code_or_btn: scancode,
            arg_x_raw: 0,
            arg_y_raw: 0,
        }
    }

    #[must_use]
    pub const fn mouse_move_rel(dx: i16, dy: i16) -> Self {
        Self {
            kind: HidEventKind::MouseMoveRel,
            code_or_btn: 0,
            arg_x_raw: dx as u16,
            arg_y_raw: dy as u16,
        }
    }

    #[must_use]
    pub const fn mouse_move_abs(x: u16, y: u16) -> Self {
        Self {
            kind: HidEventKind::MouseMoveAbs,
            code_or_btn: 0,
            arg_x_raw: x,
            arg_y_raw: y,
        }
    }

    #[must_use]
    pub const fn mouse_button_down(btn: u8) -> Self {
        Self {
            kind: HidEventKind::MouseButtonDown,
            code_or_btn: btn,
            arg_x_raw: 0,
            arg_y_raw: 0,
        }
    }

    #[must_use]
    pub const fn mouse_button_up(btn: u8) -> Self {
        Self {
            kind: HidEventKind::MouseButtonUp,
            code_or_btn: btn,
            arg_x_raw: 0,
            arg_y_raw: 0,
        }
    }

    #[must_use]
    pub const fn mouse_wheel(dx: i16, dy: i16) -> Self {
        Self {
            kind: HidEventKind::MouseWheel,
            code_or_btn: 0,
            arg_x_raw: dx as u16,
            arg_y_raw: dy as u16,
        }
    }

    #[must_use]
    pub const fn arg_x_i16(&self) -> i16 {
        self.arg_x_raw as i16
    }

    #[must_use]
    pub const fn arg_y_i16(&self) -> i16 {
        self.arg_y_raw as i16
    }

    pub fn validate(&self) -> Result<(), WireError> {
        match self.kind {
            HidEventKind::KeyDown
            | HidEventKind::KeyUp
            | HidEventKind::MouseButtonDown
            | HidEventKind::MouseButtonUp => {
                if self.arg_x_raw != 0 || self.arg_y_raw != 0 {
                    return Err(WireError::InvalidHidEvent);
                }
            }
            HidEventKind::MouseMoveRel
            | HidEventKind::MouseMoveAbs
            | HidEventKind::MouseWheel => {
                if self.code_or_btn != 0 {
                    return Err(WireError::InvalidHidEvent);
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HidDeltaBatchV1 {
    pub batch_seq: u32,
    pub batch_age_ms: u16,
    /// Monotonic failsafe generation echoed from `HostTelemetryPongDatagramV1.failsafe_generation`
    /// (`0` in initial normal state, 100% byte-identical with frozen Golden `04`).
    pub batch_failsafe_generation: u8,
    pub events: Vec<HidEventWireV1>,
}

impl HidDeltaBatchV1 {
    #[must_use]
    pub fn has_discrete_events(&self) -> bool {
        self.events.iter().any(|e| e.kind.is_discrete())
    }

    #[must_use]
    pub fn wire_len(&self) -> usize {
        HID_DELTA_BATCH_HEADER_BYTES + self.events.len() * HID_EVENT_WIRE_BYTES
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HidDatagramV1 {
    pub stream_id: u16,
    pub boot_epoch_id: u32,
    pub seq: u32,
    pub is_heartbeat_only: bool,
    pub has_abs_pointer: bool,
    pub controller_mono_us: u64,
    pub echo_host_mono_us: u64,
    pub modifier_mask: u8,
    pub mouse_buttons_mask: u8,
    pub pointer_abs_x: u16,
    pub pointer_abs_y: u16,
    pub pressed_keys_bitmap: [u8; 32],
    pub batches: Vec<HidDeltaBatchV1>,
}

impl HidDatagramV1 {
    pub fn set_pressed_scancode(bitmap: &mut [u8; 32], scancode: u8, pressed: bool) {
        let byte_idx = (scancode >> 3) as usize;
        let bit_mask = 1_u8 << (scancode & 7);
        if pressed {
            bitmap[byte_idx] |= bit_mask;
        } else {
            bitmap[byte_idx] &= !bit_mask;
        }
    }

    #[must_use]
    pub const fn is_scancode_pressed(bitmap: &[u8; 32], scancode: u8) -> bool {
        let byte_idx = (scancode >> 3) as usize;
        let bit_mask = 1_u8 << (scancode & 7);
        (bitmap[byte_idx] & bit_mask) != 0
    }

    pub fn validate(&self) -> Result<(), WireError> {
        if self.boot_epoch_id == 0 {
            return Err(WireError::InvalidBootEpoch);
        }
        if self.modifier_mask != self.pressed_keys_bitmap[28] {
            return Err(WireError::ModifierBitmapMismatch);
        }
        if (self.mouse_buttons_mask & MOUSE_BUTTONS_RESERVED_MASK) != 0 {
            return Err(WireError::InvalidMouseButtons(self.mouse_buttons_mask));
        }
        if !self.has_abs_pointer && (self.pointer_abs_x != 0 || self.pointer_abs_y != 0) {
            return Err(WireError::UnexpectedAbsPointer);
        }
        if self.batches.len() > HID_MAX_HISTORY_BATCHES {
            return Err(WireError::InvalidHistoryBatchCount(
                self.batches.len().min(255) as u8,
            ));
        }
        if self.batches.is_empty() && !self.is_heartbeat_only {
            return Err(WireError::InvalidHistoryBatchCount(0));
        }
        let mut prev_seq: Option<u32> = None;
        for b in &self.batches {
            if b.batch_seq == 0 {
                return Err(WireError::InvalidBatchSeq);
            }
            if let Some(prev) = prev_seq
                && b.batch_seq <= prev
            {
                return Err(WireError::InvalidBatchSeq);
            }
            if b.batch_seq > self.seq {
                return Err(WireError::InvalidBatchSeq);
            }
            if b.events.is_empty() || b.events.len() > HID_MAX_EVENTS_PER_BATCH {
                return Err(WireError::InvalidEventCount(b.events.len().min(255) as u8));
            }
            for ev in &b.events {
                ev.validate()?;
            }
            prev_seq = Some(b.batch_seq);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        let mut flags = FLAG_KEYFRAME_OR_SNAPSHOT;
        if self.is_heartbeat_only {
            flags |= FLAG_HEARTBEAT;
        }
        if self.has_abs_pointer {
            flags |= FLAG_HID_HAS_ABS_POINTER;
        }
        let app_header = SdrAppFrameHeaderV1 {
            version: APP_HEADER_VERSION_V1,
            channel_kind: ChannelKind::HidDatagram,
            flags,
            hdr_words: APP_HEADER_WORDS_V1,
            stream_id: self.stream_id,
            frame_id: self.boot_epoch_id,
            seq: self.seq,
            fec_group_id: 0,
            fec_k: 0,
            fec_n: 0,
            fec_symbol_idx: 0,
        };
        let app_bytes = app_header.encode()?;
        let total_len = HID_DATAGRAM_FIXED_BYTES
            + self.batches.iter().map(HidDeltaBatchV1::wire_len).sum::<usize>();
        if total_len > HID_MAX_WIRE_DATAGRAM_BYTES {
            return Err(WireError::InvalidPayloadLen(total_len as u32));
        }

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&app_bytes);
        out.extend_from_slice(&self.controller_mono_us.to_be_bytes());
        out.extend_from_slice(&self.echo_host_mono_us.to_be_bytes());
        out.push(self.modifier_mask);
        out.push(self.mouse_buttons_mask);
        out.extend_from_slice(&self.pointer_abs_x.to_be_bytes());
        out.extend_from_slice(&self.pointer_abs_y.to_be_bytes());
        out.extend_from_slice(&self.pressed_keys_bitmap);
        out.push(self.batches.len() as u8);
        out.push(0); // reserved_zero
        debug_assert_eq!(out.len(), HID_DATAGRAM_FIXED_BYTES);

        for b in &self.batches {
            out.extend_from_slice(&b.batch_seq.to_be_bytes());
            out.extend_from_slice(&b.batch_age_ms.to_be_bytes());
            out.push(b.events.len() as u8);
            out.push(b.batch_failsafe_generation);
            for ev in &b.events {
                out.push(ev.kind as u8);
                out.push(ev.code_or_btn);
                out.extend_from_slice(&ev.arg_x_raw.to_be_bytes());
                out.extend_from_slice(&ev.arg_y_raw.to_be_bytes());
            }
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < HID_DATAGRAM_FIXED_BYTES {
            return Err(WireError::TruncatedFrame);
        }
        let app_header = SdrAppFrameHeaderV1::decode(&bytes[0..24])?;
        if app_header.channel_kind != ChannelKind::HidDatagram {
            return Err(WireError::UnknownChannelKind(app_header.channel_kind as u8));
        }
        if (app_header.flags & FLAG_KEYFRAME_OR_SNAPSHOT) == 0 {
            return Err(WireError::UnknownFlags(app_header.flags));
        }
        if (app_header.flags
            & !(FLAG_KEYFRAME_OR_SNAPSHOT | FLAG_HEARTBEAT | FLAG_HID_HAS_ABS_POINTER))
            != 0
        {
            return Err(WireError::UnknownFlags(app_header.flags));
        }
        let is_heartbeat_only = (app_header.flags & FLAG_HEARTBEAT) != 0;
        let has_abs_pointer = (app_header.flags & FLAG_HID_HAS_ABS_POINTER) != 0;

        let controller_mono_us = u64::from_be_bytes(bytes[24..32].try_into().unwrap());
        let echo_host_mono_us = u64::from_be_bytes(bytes[32..40].try_into().unwrap());
        let modifier_mask = bytes[40];
        let mouse_buttons_mask = bytes[41];
        let pointer_abs_x = u16::from_be_bytes([bytes[42], bytes[43]]);
        let pointer_abs_y = u16::from_be_bytes([bytes[44], bytes[45]]);
        let pressed_keys_bitmap: [u8; 32] = bytes[46..78].try_into().unwrap();
        let history_batch_count = bytes[78];
        if bytes[79] != 0 {
            return Err(WireError::NonZeroReserved);
        }
        if usize::from(history_batch_count) > HID_MAX_HISTORY_BATCHES {
            return Err(WireError::InvalidHistoryBatchCount(history_batch_count));
        }

        let mut offset = HID_DATAGRAM_FIXED_BYTES;
        let mut batches = Vec::with_capacity(usize::from(history_batch_count));
        for _ in 0..history_batch_count {
            if bytes.len() < offset + HID_DELTA_BATCH_HEADER_BYTES {
                return Err(WireError::TruncatedFrame);
            }
            let batch_seq = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap());
            let batch_age_ms = u16::from_be_bytes([bytes[offset + 4], bytes[offset + 5]]);
            let event_count = bytes[offset + 6];
            let batch_failsafe_generation = bytes[offset + 7];
            offset += HID_DELTA_BATCH_HEADER_BYTES;
            if event_count == 0 || usize::from(event_count) > HID_MAX_EVENTS_PER_BATCH {
                return Err(WireError::InvalidEventCount(event_count));
            }
            let events_bytes = usize::from(event_count) * HID_EVENT_WIRE_BYTES;
            if bytes.len() < offset + events_bytes {
                return Err(WireError::TruncatedFrame);
            }
            let mut events = Vec::with_capacity(usize::from(event_count));
            for _ in 0..event_count {
                let kind = HidEventKind::from_u8(bytes[offset])?;
                let code_or_btn = bytes[offset + 1];
                let arg_x_raw = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]);
                let arg_y_raw = u16::from_be_bytes([bytes[offset + 4], bytes[offset + 5]]);
                offset += HID_EVENT_WIRE_BYTES;
                let ev = HidEventWireV1 {
                    kind,
                    code_or_btn,
                    arg_x_raw,
                    arg_y_raw,
                };
                ev.validate()?;
                events.push(ev);
            }
            batches.push(HidDeltaBatchV1 {
                batch_seq,
                batch_age_ms,
                batch_failsafe_generation,
                events,
            });
        }

        if offset != bytes.len() {
            return Err(WireError::TrailingBytes(bytes.len() - offset));
        }

        let datagram = Self {
            stream_id: app_header.stream_id,
            boot_epoch_id: app_header.frame_id,
            seq: app_header.seq,
            is_heartbeat_only,
            has_abs_pointer,
            controller_mono_us,
            echo_host_mono_us,
            modifier_mask,
            mouse_buttons_mask,
            pointer_abs_x,
            pointer_abs_y,
            pressed_keys_bitmap,
            batches,
        };
        datagram.validate()?;
        Ok(datagram)
    }
}

/// Fixed 60-byte Big-Endian host telemetry pong with 64-bit SACK bitmap (`channel_kind = 0x07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostTelemetryPongDatagramV1 {
    pub stream_id: u16,
    pub echoed_boot_epoch_id: u32,
    pub highest_applied_hid_seq: u32,
    pub echo_controller_mono_us: u64,
    pub host_mono_us: u64,
    pub applied_batch_bitmap_64: u64,
    pub contiguous_applied_seq: u32,
    pub last_sent_idr_frame_id: u32,
    pub host_state_flags: u8,
    /// Monotonic failsafe generation (`0` initially, wraps `1..=255` once tripped; `bytes[57]`).
    pub failsafe_generation: u8,
}

impl HostTelemetryPongDatagramV1 {
    #[must_use]
    pub const fn sensitive_field_active(&self) -> bool {
        (self.host_state_flags & HOST_STATE_FLAG_SENSITIVE_FIELD_ACTIVE) != 0
    }

    #[must_use]
    pub const fn failsafe_latched(&self) -> bool {
        (self.host_state_flags & HOST_STATE_FLAG_FAILSAFE_LATCHED) != 0
    }

    /// Returns `true` when `batch_seq` is acknowledged by this SACK pong (assuming epoch matches).
    #[must_use]
    pub const fn is_batch_acked(&self, batch_seq: u32) -> bool {
        if batch_seq <= self.contiguous_applied_seq {
            return true;
        }
        if batch_seq <= self.highest_applied_hid_seq {
            let delta = self.highest_applied_hid_seq - batch_seq;
            if delta < 64 {
                return ((self.applied_batch_bitmap_64 >> delta) & 1) == 1;
            }
        }
        false
    }

    pub fn encode(&self) -> Result<[u8; HOST_TELEMETRY_PONG_BYTES], WireError> {
        if self.echoed_boot_epoch_id == 0 {
            return Err(WireError::InvalidBootEpoch);
        }
        if (self.host_state_flags & HOST_STATE_RESERVED_MASK) != 0 {
            return Err(WireError::InvalidHostStateFlags(self.host_state_flags));
        }
        let app_header = SdrAppFrameHeaderV1 {
            version: APP_HEADER_VERSION_V1,
            channel_kind: ChannelKind::HostTelemetryPongDatagram,
            flags: FLAG_HEARTBEAT,
            hdr_words: APP_HEADER_WORDS_V1,
            stream_id: self.stream_id,
            frame_id: self.echoed_boot_epoch_id,
            seq: self.highest_applied_hid_seq,
            fec_group_id: 0,
            fec_k: 0,
            fec_n: 0,
            fec_symbol_idx: 0,
        };
        let app_bytes = app_header.encode()?;
        let mut buf = [0_u8; HOST_TELEMETRY_PONG_BYTES];
        buf[0..24].copy_from_slice(&app_bytes);
        buf[24..32].copy_from_slice(&self.echo_controller_mono_us.to_be_bytes());
        buf[32..40].copy_from_slice(&self.host_mono_us.to_be_bytes());
        buf[40..48].copy_from_slice(&self.applied_batch_bitmap_64.to_be_bytes());
        buf[48..52].copy_from_slice(&self.contiguous_applied_seq.to_be_bytes());
        buf[52..56].copy_from_slice(&self.last_sent_idr_frame_id.to_be_bytes());
        buf[56] = self.host_state_flags;
        buf[57] = self.failsafe_generation;
        let crc = crc16_ccitt_false(&buf[0..58]);
        buf[58..60].copy_from_slice(&crc.to_be_bytes());
        Ok(buf)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < HOST_TELEMETRY_PONG_BYTES {
            return Err(WireError::TruncatedFrame);
        }
        if bytes.len() > HOST_TELEMETRY_PONG_BYTES {
            return Err(WireError::TrailingBytes(
                bytes.len() - HOST_TELEMETRY_PONG_BYTES,
            ));
        }
        let expected_crc = u16::from_be_bytes([bytes[58], bytes[59]]);
        let actual_crc = crc16_ccitt_false(&bytes[0..58]);
        if actual_crc != expected_crc {
            return Err(WireError::HeaderCrcMismatch);
        }
        let app_header = SdrAppFrameHeaderV1::decode(&bytes[0..24])?;
        if app_header.channel_kind != ChannelKind::HostTelemetryPongDatagram {
            return Err(WireError::UnknownChannelKind(app_header.channel_kind as u8));
        }
        if app_header.flags != FLAG_HEARTBEAT {
            return Err(WireError::UnknownFlags(app_header.flags));
        }
        if app_header.frame_id == 0 {
            return Err(WireError::InvalidBootEpoch);
        }
        let host_state_flags = bytes[56];
        if (host_state_flags & HOST_STATE_RESERVED_MASK) != 0 {
            return Err(WireError::InvalidHostStateFlags(host_state_flags));
        }
        let failsafe_generation = bytes[57];
        Ok(Self {
            stream_id: app_header.stream_id,
            echoed_boot_epoch_id: app_header.frame_id,
            highest_applied_hid_seq: app_header.seq,
            echo_controller_mono_us: u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
            host_mono_us: u64::from_be_bytes(bytes[32..40].try_into().unwrap()),
            applied_batch_bitmap_64: u64::from_be_bytes(bytes[40..48].try_into().unwrap()),
            contiguous_applied_seq: u32::from_be_bytes(bytes[48..52].try_into().unwrap()),
            last_sent_idr_frame_id: u32::from_be_bytes(bytes[52..56].try_into().unwrap()),
            host_state_flags,
            failsafe_generation,
        })
    }
}

pub const EPOCH_ANCHOR_HANDSHAKE_BYTES: usize = 28;
pub const EPOCH_ANCHOR_CHALLENGE_MAGIC: [u8; 4] = *b"SEAC";
pub const EPOCH_ANCHOR_RESPONSE_MAGIC: [u8; 4] = *b"SEAR";
pub const EPOCH_ANCHOR_VERSION_V1: u8 = 1;

/// Fixed 28-byte Big-Endian `ControlBiStream` epoch clock calibration challenge (Host -> Controller).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochAnchorChallengeV1 {
    pub boot_epoch_id: u32,
    pub challenge_nonce: u64,
    pub t_host_send_us: u64,
}

/// Fixed 28-byte Big-Endian `ControlBiStream` epoch clock calibration response (Controller -> Host).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochAnchorResponseV1 {
    pub boot_epoch_id: u32,
    pub challenge_nonce: u64,
    pub t_ctrl_reply_us: u64,
}

/// Unified 28-byte `SessionEpochAnchorHandshakeV1` wire enum (`SEAC` / `SEAR`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionEpochAnchorHandshakeV1 {
    Challenge(EpochAnchorChallengeV1),
    Response(EpochAnchorResponseV1),
}

impl SessionEpochAnchorHandshakeV1 {
    pub fn encode(&self) -> Result<[u8; EPOCH_ANCHOR_HANDSHAKE_BYTES], WireError> {
        let (magic, boot_epoch_id, challenge_nonce, ts_us) = match *self {
            Self::Challenge(c) => (
                EPOCH_ANCHOR_CHALLENGE_MAGIC,
                c.boot_epoch_id,
                c.challenge_nonce,
                c.t_host_send_us,
            ),
            Self::Response(r) => (
                EPOCH_ANCHOR_RESPONSE_MAGIC,
                r.boot_epoch_id,
                r.challenge_nonce,
                r.t_ctrl_reply_us,
            ),
        };
        if boot_epoch_id == 0 {
            return Err(WireError::InvalidBootEpoch);
        }
        let mut out = [0_u8; EPOCH_ANCHOR_HANDSHAKE_BYTES];
        out[0..4].copy_from_slice(&magic);
        out[4] = EPOCH_ANCHOR_VERSION_V1;
        out[5] = 0; // flags
        out[6..8].copy_from_slice(&0_u16.to_be_bytes());
        out[8..12].copy_from_slice(&boot_epoch_id.to_be_bytes());
        out[12..20].copy_from_slice(&challenge_nonce.to_be_bytes());
        out[20..28].copy_from_slice(&ts_us.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < EPOCH_ANCHOR_HANDSHAKE_BYTES {
            return Err(WireError::TruncatedFrame);
        }
        if bytes.len() > EPOCH_ANCHOR_HANDSHAKE_BYTES {
            return Err(WireError::TrailingBytes(
                bytes.len() - EPOCH_ANCHOR_HANDSHAKE_BYTES,
            ));
        }
        let is_challenge = if bytes[0..4] == EPOCH_ANCHOR_CHALLENGE_MAGIC {
            true
        } else if bytes[0..4] == EPOCH_ANCHOR_RESPONSE_MAGIC {
            false
        } else {
            return Err(WireError::BadMagic);
        };
        if bytes[4] != EPOCH_ANCHOR_VERSION_V1 {
            return Err(WireError::UnsupportedVersion(bytes[4]));
        }
        if bytes[5] != 0 {
            return Err(WireError::UnknownFlags(bytes[5]));
        }
        if bytes[6] != 0 || bytes[7] != 0 {
            return Err(WireError::NonZeroReserved);
        }
        let boot_epoch_id = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
        if boot_epoch_id == 0 {
            return Err(WireError::InvalidBootEpoch);
        }
        let challenge_nonce = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
        let ts_us = u64::from_be_bytes(bytes[20..28].try_into().unwrap());
        if is_challenge {
            Ok(Self::Challenge(EpochAnchorChallengeV1 {
                boot_epoch_id,
                challenge_nonce,
                t_host_send_us: ts_us,
            }))
        } else {
            Ok(Self::Response(EpochAnchorResponseV1 {
                boot_epoch_id,
                challenge_nonce,
                t_ctrl_reply_us: ts_us,
            }))
        }
    }
}
