#![forbid(unsafe_code)]

pub mod adaptive;
pub mod codec;
pub mod gf256;
pub mod harq;
pub mod video_shard;

pub use adaptive::{
    AdaptiveFecConfig, AdaptiveFecController, FecBlockParams, FecTier,
    compute_block_parity_m, compute_fec_net_video_encode_bps,
};
pub use codec::{CauchyRsCodec, FecError};
pub use gf256::{GF256_PRIMITIVE_POLY, cauchy_coeff, gf_inv, gf_mul};
pub use harq::{
    FEC_RX_MAX_GROUPS, FEC_RX_TTL_IDR_US, FEC_RX_TTL_P_US, FEC_TX_MAX_GROUPS, FEC_TX_TTL_IDR_US,
    FEC_TX_TTL_P_US, FecGroupAssembler, FecHarqGroupCache, HarqGroupSeed, HarqTriggerAction,
    SmallBurstFecSender, TailFrameWatchdog,
};
pub use video_shard::{
    VIDEO_MAX_TOTAL_SHARDS, VIDEO_SHARD_MAX_PAYLOAD_BYTES, VideoShardAssembler, VideoShardCodec,
    VideoShardedFrameOutput,
};
