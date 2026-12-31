use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum WireError {
    #[error("bad magic bytes")]
    BadMagic,
    #[error("unsupported wire version: {0}")]
    UnsupportedVersion(u8),
    #[error("unknown channel kind: {0:#04x}")]
    UnknownChannelKind(u8),
    #[error("unknown or disallowed flags: {0:#04x}")]
    UnknownFlags(u8),
    #[error("invalid header length words: {0}")]
    InvalidHeaderLen(u8),
    #[error("invalid FEC header fields")]
    InvalidFecFields,
    #[error("truncated header")]
    TruncatedHeader,
    #[error("truncated frame")]
    TruncatedFrame,
    #[error("unexpected trailing bytes: {0}")]
    TrailingBytes(usize),
    #[error("header CRC-16 mismatch")]
    HeaderCrcMismatch,
    #[error("invalid payload length: {0}")]
    InvalidPayloadLen(u32),
    #[error("invalid frame reference")]
    InvalidFrameRef,
    #[error("invalid video dimensions")]
    InvalidDimensions,
    #[error("invalid codec id: {0}")]
    InvalidCodecId(u8),
    #[error("invalid deadline_2ms: {0}")]
    InvalidDeadline(u8),
    #[error("invalid feedback kind: {0}")]
    InvalidFeedbackKind(u8),
    #[error("non-zero reserved field")]
    NonZeroReserved,
    #[error("invalid boot_epoch_id (cannot be 0)")]
    InvalidBootEpoch,
    #[error("modifier_mask disagrees with pressed_keys_bitmap[28]")]
    ModifierBitmapMismatch,
    #[error("invalid mouse_buttons_mask: {0:#04x}")]
    InvalidMouseButtons(u8),
    #[error("unexpected non-zero absolute pointer coordinates without FLAG_HID_HAS_ABS_POINTER")]
    UnexpectedAbsPointer,
    #[error("invalid history_batch_count: {0}")]
    InvalidHistoryBatchCount(u8),
    #[error("invalid batch sequence ordering or value")]
    InvalidBatchSeq,
    #[error("invalid event count: {0}")]
    InvalidEventCount(u8),
    #[error("invalid HID event kind or arguments")]
    InvalidHidEvent,
    #[error("invalid host_state_flags: {0:#04x}")]
    InvalidHostStateFlags(u8),
    #[error("CNUR protocol error: {0}")]
    Cnur(&'static str),
    #[error("CNUR v3 outbound sequence exhausted (u32::MAX)")]
    CnurV3SeqExhausted,
    #[error("CNUR v3 drop: {0:?}")]
    CnurV3Drop(crate::cnur_v3::CnurV3DropReason),
    #[error("control plane validation error: {0}")]
    ControlPlane(&'static str),
    #[error("invalid base64url encoding")]
    InvalidBase64Url,
}
