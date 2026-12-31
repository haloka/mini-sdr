#![forbid(unsafe_code)]

pub mod active_active;
pub mod orchestrator;
pub mod policy;

pub use active_active::{
    AA_CONSECUTIVE_SECONDARY_WINS_REQUIRED, AA_FAILSAFE_TIMEOUT_MS, AA_LONG_HAUL_MAX_RTT_MS,
    AA_LONG_HAUL_MAX_SPREAD_MS, AA_MAX_TRANSIT_AGE_MS, AA_PRIMARY_SILENCE_PROMOTE_MS,
    ActiveActiveDedupEngine, ActiveActiveOutcome, ActiveActivePacket, ActiveActiveSummary,
    FailsafeEstopCallback, HostPeerEpochAllocator, TrafficClass, classify_channel_traffic,
};
pub use orchestrator::{
    CNUR_BIND_RETRANSMIT_OFFSETS_MS, ConnId, DIRECT_REPROBE_INITIAL_MS, DIRECT_REPROBE_MAX_MS,
    DRAIN_MAX_MS, HYSTERESIS_CONSECUTIVE_WINS, HYSTERESIS_LEAD_MS, IDLE_BACKGROUND_CLOSE_MS,
    MAX_CONCURRENT_CANDIDATE_PROBES, MIN_RELAY_RENEW_INTERVAL_MS, MonoMs,
    PASSPORT_PRE_REFRESH_LEAD_MS, PROMOTE_ACK_TIMEOUT_MS, PathCandidate, PathInput, PathKind,
    PathOrchestrator, PathOutput, PathRedundancyMode, QUIC_HANDSHAKE_COLD_TIMEOUT_MS,
    QUIC_HANDSHAKE_RESUMED_TIMEOUT_MS, RENEW_FALLBACK_AT_REMAINING_MS, RENEW_LEAD_MS,
    RENEW_RETRY_AT_REMAINING_MS, RelayRenewTerminalError, SWITCH_COOLDOWN_MS,
    UDP_BLOCK_CACHE_TTL_MS, UDP_RELAY_BLOCK_FALLBACK_MS,
};
pub use policy::{
    ClipboardTombstoneGuard, HostLifecyclePolicy, LifecycleMode, RemoteControlLifecyclePolicy,
    SensitiveFieldBehavior, StrictDisconnectLifecyclePolicy,
};
