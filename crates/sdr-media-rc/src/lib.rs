#![forbid(unsafe_code)]

pub mod hid_rx;
pub mod hid_tx;
pub mod video_rx;
pub mod video_tx;

pub const PRIORITY_CONTROL_BI_STREAM: i32 = 100;
pub const PRIORITY_VIDEO_IDR_UNI_STREAM: i32 = 80;
pub const PRIORITY_VIDEO_P_UNI_STREAM: i32 = 40;
pub const PRIORITY_CLIPBOARD_BI_STREAM: i32 = 20;
pub const PRIORITY_BANDWIDTH_PROBE_UNI_STREAM: i32 = -10;

pub const VIDEO_RESET_P_EXPIRED: u32 = 0x1001;
pub const VIDEO_RESET_IDR_RECONFIG: u32 = 0x1002;
pub const VIDEO_STOP_SUPERSEDED_BY_NEWER_IDR: u32 = 0x1003;

pub use hid_rx::{
    FailsafeState, HID_FAILSAFE_TIMEOUT_US, HID_MAX_AGE_MS, HID_SCANCODE_F24, HidHostReceiverFsm,
    HidHostStats, InjectedHidAction,
};
pub use hid_tx::{
    HID_HELD_HEARTBEAT_INTERVAL_MS, HID_IDLE_HEARTBEAT_INTERVAL_MS,
    HID_MAX_UNACKED_DISCRETE_BATCHES, HID_RETRANSMIT_LAN_US, HID_RETRANSMIT_MAX_US,
    HID_RETRANSMIT_MIN_US, HidControllerSender, HidSenderStats,
    compute_discrete_retransmit_interval_us,
};
pub use video_rx::{
    MAX_IDR_ASSEMBLY_MS, MAX_REORDER_BYTES, MAX_REORDER_FRAMES, VideoRecvOutcome,
    VideoReorderBuffer, VideoRxStats,
};
pub use video_tx::{
    MIN_IDR_INTERVAL_MS, VideoPacerConfig, VideoSenderConfig, VideoSenderState, VideoTxDecision,
    VideoTxStats, compute_dynamic_p_deadline_ms, compute_video_target_bps,
};
