#![forbid(unsafe_code)]

pub mod bbr;
pub mod endpoint;
pub mod profile;
pub mod scheduler;

pub use bbr::{
    BbrPhase, RELAY_CWND_HARD_CAP_BYTES, SdrBbrConfig, SdrBbrController, SdrBbrSharedState,
    SdrBbrSnapshot,
};
pub use endpoint::{
    AcceptedMultiProfilePeer, AcceptedSdrPeer, MAX_CONCURRENT_HANDSHAKES, MAX_CONNS_PER_PEER,
    SERVER_HANDSHAKE_TIMEOUT, SdrMultiProfileQuicServer, SdrPeerConnectionTracker, SdrQuicClient,
    SdrQuicError, SdrQuicServer,
};
pub use profile::{
    CNUR_QUIC_MTU_BYTES, DIRECT_DPLPMTUD_UPPER_BOUND, ENDPOINT_MAX_UDP_PAYLOAD_SIZE,
    HOST_DATAGRAM_SEND_BUFFER_BYTES, SdrEndpointRole, SdrTransportProfile, build_endpoint_config,
    build_transport_config, build_transport_config_with_options, classify_peer_profile,
    is_cgnat_100_64_ipv4, is_fake_ip_benchmark_198_18_ipv4, is_tailscale_ula_ipv6,
};
pub use scheduler::{HostDatagramScheduler, HostDatagramSchedulerStats};
