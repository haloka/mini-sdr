#![forbid(unsafe_code)]

pub mod booster;
pub mod client;
pub mod cnur_v3_client;
pub mod io;
pub mod mux;
pub mod pool;

pub use booster::{HandshakeBoosterRole, HandshakeBoosterStats, SdrHandshakeBooster};
pub use client::{
    CNUR_BIND_RETRANSMIT_OFFSETS_MS, CNUR_DEFAULT_HANDSHAKE_TIMEOUT, CNUR_DEFAULT_IDLE_TIMEOUT,
    CnurClientConfig, CnurRelayClientHandle, CnurRelayEvent, CnurSessionCredentials,
    CnurUdpRelayClient, RelayClientError,
};
pub use cnur_v3_client::{
    CNUR_V3_BIND_OFFSETS_LEGACY_MS, CNUR_V3_BIND_OFFSETS_LONG_HAUL_MS,
    CNUR_V3_BIND_OFFSETS_METRO_MS, CNUR_V3_CONFIRM_COMPANION_MS, CNUR_V3_REBIND_BACKOFF_MS,
    CNUR_V3_SEQ_RENEW_WARN_THRESHOLD, CalleeRelayInviteDedupCache, CnurV3BoundInfo,
    CnurV3ClientConfig, CnurV3RelayClientHandle, CnurV3RelayEvent, CnurV3SessionCredentials,
    CnurV3UdpRelayClient, compute_cnur_v3_initial_rtt,
};
pub use io::{OsQuinnUdpIo, UdpDatagramIo};
pub use mux::{
    MAX_RELAY_GLOBAL_RX_FRAMES, MAX_RELAY_SLOTS_PER_SOCKET, MAX_RELAY_SLOT_RX_FRAMES,
    MAX_RELAY_SLOT_TX_FRAMES, RelayMuxSlotRegistry, RelaySlotGuard, RelayStatsSnapshot,
    SdrRelayMuxHandle, SdrRelayMuxSocket, VIRTUAL_RELAY_PORT,
};
pub use pool::{
    CNUR_HEADROOM_BYTES, LeasedPacketBuf, MAX_IDLE_POOL_BLOCKS, MAX_IN_FLIGHT_POOL_BLOCKS,
    PACKET_BUF_BLOCK_BYTES, PacketBufPool, PacketBufPoolStats,
};
