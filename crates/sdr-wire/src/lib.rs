#![forbid(unsafe_code)]

pub mod app_header;
pub mod cnur_v3;
pub mod control_plane;
pub mod crc;
pub mod error;
pub mod hid;
pub mod video;

pub use app_header::{
    APP_HEADER_BYTES, APP_HEADER_MAGIC, APP_HEADER_VERSION_V1, APP_HEADER_WORDS_V1, ChannelKind,
    FEC_MAX_K, FEC_MAX_SYMBOL_PAYLOAD_BYTES, FEC_MIN_SYMBOL_PAYLOAD_BYTES,
    FEC_PARITY_MIN_WIRE_BYTES, FEC_PARITY_SUBHEADER_BYTES, FEC_VIRTUAL_ROW_PREFIX_BYTES,
    FLAG_END_OF_FRAME, FLAG_FEC_ENABLED, FLAG_HEARTBEAT, FLAG_HID_HAS_ABS_POINTER,
    FLAG_KEYFRAME_OR_SNAPSHOT, FecParityPacketV1, FecParitySubheaderV1, SdrAppFrameHeaderV1,
};
pub use cnur_v3::{
    Blake2sState, CNUR_V3_BILLING_OVERHEAD_BYTES, CNUR_V3_BIND_ACK_MAX_BYTES,
    CNUR_V3_BIND_ACK_MIN_BYTES, CNUR_V3_BIND_CHALLENGE_MAX_BYTES, CNUR_V3_BIND_CHALLENGE_MIN_BYTES,
    CNUR_V3_BIND_CONFIRM_MAX_BYTES, CNUR_V3_BIND_CONFIRM_MIN_BYTES, CNUR_V3_BIND_REQ_MAX_BYTES,
    CNUR_V3_BIND_REQ_MIN_BYTES, CNUR_V3_DATA_HEADER_BYTES, CNUR_V3_FLAG_PEER_BOUND,
    CNUR_V3_KEY_BYTES, CNUR_V3_MAX_QUIC_PAYLOAD_BYTES, CNUR_V3_MAX_TAIL_PAD_BYTES,
    CNUR_V3_MAX_WIRE_BYTES, CNUR_V3_OBF_KEY_BYTES, CNUR_V3_REPLAY_WINDOW_BITS,
    CNUR_V3_TOKEN_BYTES, CNUR_V3_TYPE_BIND_ACK, CNUR_V3_TYPE_BIND_CHALLENGE,
    CNUR_V3_TYPE_BIND_CONFIRM, CNUR_V3_TYPE_BIND_REQ, CNUR_V3_VERSION, CnurV3BindAck,
    CnurV3BindChallenge, CnurV3BindConfirm, CnurV3BindReq, CnurV3C2rControlPacket,
    CnurV3Direction, CnurV3DropReason, CnurV3Key, CnurV3ObfKey, CnurV3R2cControlPacket,
    CnurV3R2cPacket, CnurV3ReplayWindow, CnurV3RoleSubkeys, CnurV3Token, blake2s_mac_64,
    blake2s_mac_96, blake2s_unkeyed_256, chacha20_block, chacha20_xor, chacha20_xor_in_place,
    cnur_v3_billed_bytes, cnur_v3_bind_tag8, cnur_v3_compute_cookie24, cnur_v3_obfuscate_btag8,
    decode_v3_c2r_control, decode_v3_data_frame, decode_v3_r2c_control,
    decode_v3_r2c_ctrl_or_data, encode_v3_bind_ack, encode_v3_bind_challenge,
    encode_v3_bind_confirm, encode_v3_bind_req, encode_v3_data_frame, encode_v3_data_in_place,
    normalize_udp_addr,
};
pub use control_plane::{
    FrozenImeFreeRelayOpenResponse, FrozenImeFreeSignalRelayInvite, MAX_RELAY_MAX_FRAME_BYTES,
    MIN_RELAY_MAX_FRAME_BYTES, PathLegDescriptor, PathLegKind, RELAY_SESSION_ID_LEN,
    RELAY_WS_PATH_PREFIX, RedactedSecretB64, SDR_RELAY_MAP_V3_SIGNING_DOMAIN, SdrRelayInvite,
    SdrRelayMapNodeV3, SdrRelayMapSignatureV3, SdrRelayMapV3, SdrRelayOpenResponse,
    decode_strict_b64url, encode_b64url, is_valid_relay_session_id, is_valid_relay_ws_path,
    validate_relay_open_response,
};
pub use crc::crc16_ccitt_false;
pub use error::WireError;
pub use hid::{
    EPOCH_ANCHOR_CHALLENGE_MAGIC, EPOCH_ANCHOR_HANDSHAKE_BYTES, EPOCH_ANCHOR_RESPONSE_MAGIC,
    EPOCH_ANCHOR_VERSION_V1, EpochAnchorChallengeV1, EpochAnchorResponseV1,
    HID_DATAGRAM_FIXED_BYTES, HID_DELTA_BATCH_HEADER_BYTES, HID_EVENT_WIRE_BYTES,
    HID_MAX_EVENTS_PER_BATCH, HID_MAX_HISTORY_BATCHES, HID_MAX_WIRE_DATAGRAM_BYTES,
    HOST_STATE_FLAG_FAILSAFE_LATCHED, HOST_STATE_FLAG_SENSITIVE_FIELD_ACTIVE,
    HOST_TELEMETRY_PONG_BYTES, HidDatagramV1, HidDeltaBatchV1, HidEventKind, HidEventWireV1,
    HostTelemetryPongDatagramV1, SessionEpochAnchorHandshakeV1,
};
pub use video::{
    VIDEO_FEEDBACK_DATAGRAM_BYTES, VIDEO_FRAME_META_BYTES, VIDEO_MAX_PAYLOAD_BYTES,
    VIDEO_STREAM_HEADER_BYTES, VideoCodecId, VideoFeedbackDatagramV1, VideoFeedbackKind,
    VideoFrameMetaV1, VideoUniStreamFrameV1,
};
