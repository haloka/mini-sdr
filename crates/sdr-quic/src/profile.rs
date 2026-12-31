use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use quinn::congestion::CubicConfig;
use quinn::{AckFrequencyConfig, EndpointConfig, IdleTimeout, MtuDiscoveryConfig, TransportConfig};
use sdr_udp_relay::RelayMuxSlotRegistry;

use crate::bbr::{SdrBbrConfig, SdrBbrSharedState};

pub const ENDPOINT_MAX_UDP_PAYLOAD_SIZE: u16 = 1472;
pub const DIRECT_DPLPMTUD_UPPER_BOUND: u16 = 1452;
pub const CNUR_QUIC_MTU_BYTES: u16 = 1200;
pub const CRYPTO_BUFFER_BYTES: usize = 64 * 1024;
pub const DATAGRAM_SEND_BUFFER_BYTES: usize = 16 * 1024;
/// Host-side hard datagram send buffer ceiling (`18 KiB` => `< 4.5 ms` queuing at 4 MiB/s),
/// acting directly as `quinn::SendDatagram`'s native Waker watermark with zero `if` guard deadlock`).
pub const HOST_DATAGRAM_SEND_BUFFER_BYTES: usize = 18 * 1024;
pub const DATAGRAM_RECV_BUFFER_BYTES: usize = 256 * 1024;
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdrEndpointRole {
    ControllerClient,
    HostServer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdrTransportProfile {
    ControlLowPower,
    DirectLan,
    DirectWanOrOverlay,
    RelayCapped {
        leg_rate_cap_bps: u64,
        leg_burst_bytes: u64,
    },
    /// Unoptimized baseline profile ONLY for Step 2.0B before/after benchmark comparison
    /// (Cubic + 1200B locked + ack_eliciting_threshold=0 + small windows).
    LegacyUnoptimizedBaseline,
}

impl SdrTransportProfile {
    #[must_use]
    pub const fn relay_remote_control_default() -> Self {
        Self::RelayCapped {
            leg_rate_cap_bps: 4 * 1024 * 1024,
            leg_burst_bytes: 1024 * 1024,
        }
    }
}

#[must_use]
pub const fn is_cgnat_100_64_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xC0) == 64
}

#[must_use]
pub const fn is_fake_ip_benchmark_198_18_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 198 && (o[1] == 18 || o[1] == 19)
}

#[must_use]
pub const fn is_tailscale_ula_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0
}

fn is_rfc1918_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

/// Classifies an incoming or outgoing peer address into the exact `SdrTransportProfile`:
/// 1. Exact `(ip, port)` lookup in `RelayMuxSlotRegistry` -> `RelayCapped` (NEVER matches `198.18.0.0/15` CIDR!).
/// 2. Loopback (`127/8`, `::1`), RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), IPv6 link-local (`fe80::/10`) -> `DirectLan`.
/// 3. Explicitly routes CGNAT (`100.64.0.0/10`), Tailscale ULA (`fd7a:115c:a1e0::/48`), `198.18.0.0/15`, and public IPs -> `DirectWanOrOverlay`.
#[must_use]
pub fn classify_peer_profile(
    remote_addr: SocketAddr,
    registry: &RelayMuxSlotRegistry,
    relay_leg_cap_bps: u64,
    relay_leg_burst_bytes: u64,
) -> SdrTransportProfile {
    if registry.is_registered_relay_slot(remote_addr) {
        return SdrTransportProfile::RelayCapped {
            leg_rate_cap_bps: relay_leg_cap_bps,
            leg_burst_bytes: relay_leg_burst_bytes,
        };
    }

    let ip = match remote_addr.ip() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    };

    match ip {
        IpAddr::V4(v4) => {
            if is_cgnat_100_64_ipv4(v4) || is_fake_ip_benchmark_198_18_ipv4(v4) {
                SdrTransportProfile::DirectWanOrOverlay
            } else if v4.is_loopback() || is_rfc1918_ipv4(v4) {
                SdrTransportProfile::DirectLan
            } else {
                SdrTransportProfile::DirectWanOrOverlay
            }
        }
        IpAddr::V6(v6) => {
            if is_tailscale_ula_ipv6(v6) {
                SdrTransportProfile::DirectWanOrOverlay
            } else if v6.is_loopback() || (v6.segments()[0] & 0xFFC0) == 0xFE80 {
                SdrTransportProfile::DirectLan
            } else {
                SdrTransportProfile::DirectWanOrOverlay
            }
        }
    }
}

#[must_use]
pub fn build_endpoint_config() -> EndpointConfig {
    let mut cfg = EndpointConfig::default();
    let _ = cfg.max_udp_payload_size(ENDPOINT_MAX_UDP_PAYLOAD_SIZE);
    cfg
}

/// Builds a frozen `TransportConfig` and returns the optional shared `SdrBbrSharedState` handle.
#[must_use]
pub fn build_transport_config(
    profile: SdrTransportProfile,
    keep_alive: Option<Duration>,
) -> (Arc<TransportConfig>, Option<Arc<SdrBbrSharedState>>) {
    build_transport_config_with_options(profile, keep_alive, SdrEndpointRole::ControllerClient, None)
}

/// Builds a frozen `TransportConfig` with explicit endpoint role (`HostServer` uses `18 KiB`
/// native-Waker datagram send buffer ceiling) and optional Karn-filtered `initial_rtt` override`).
#[must_use]
pub fn build_transport_config_with_options(
    profile: SdrTransportProfile,
    keep_alive: Option<Duration>,
    role: SdrEndpointRole,
    initial_rtt_override: Option<Duration>,
) -> (Arc<TransportConfig>, Option<Arc<SdrBbrSharedState>>) {
    let dgram_send_bytes = match role {
        SdrEndpointRole::ControllerClient => DATAGRAM_SEND_BUFFER_BYTES,
        SdrEndpointRole::HostServer => HOST_DATAGRAM_SEND_BUFFER_BYTES,
    };
    let mut cfg = TransportConfig::default();
    if let Ok(timeout) = IdleTimeout::try_from(DEFAULT_IDLE_TIMEOUT) {
        cfg.max_idle_timeout(Some(timeout));
    }
    cfg.keep_alive_interval(keep_alive);
    cfg.crypto_buffer_size(CRYPTO_BUFFER_BYTES);
    cfg.initial_mtu(CNUR_QUIC_MTU_BYTES);
    cfg.min_mtu(CNUR_QUIC_MTU_BYTES);

    let (mut cfg, shared) = match profile {
        SdrTransportProfile::ControlLowPower => {
            let bbr = SdrBbrConfig::control_low_power();
            let shared = Arc::clone(&bbr.shared);
            cfg.congestion_controller_factory(Arc::new(bbr));
            cfg.mtu_discovery_config(None);
            let mut ack = AckFrequencyConfig::default();
            ack.ack_eliciting_threshold(2_u32.into());
            ack.max_ack_delay(Some(Duration::from_millis(15)));
            cfg.ack_frequency_config(Some(ack));
            cfg.max_concurrent_uni_streams(32_u32.into());
            cfg.max_concurrent_bidi_streams(16_u32.into());
            cfg.stream_receive_window((512 * 1024_u32).into());
            cfg.receive_window((2 * 1024 * 1024_u32).into());
            cfg.send_window(2 * 1024 * 1024);
            cfg.datagram_send_buffer_size(dgram_send_bytes);
            cfg.datagram_receive_buffer_size(Some(64 * 1024));
            (cfg, Some(shared))
        }
        SdrTransportProfile::DirectLan => {
            let bbr = SdrBbrConfig::direct_lan();
            let shared = Arc::clone(&bbr.shared);
            cfg.congestion_controller_factory(Arc::new(bbr));
            let mut mtu_cfg = MtuDiscoveryConfig::default();
            mtu_cfg.upper_bound(DIRECT_DPLPMTUD_UPPER_BOUND);
            mtu_cfg.minimum_change(20);
            cfg.mtu_discovery_config(Some(mtu_cfg));
            cfg.initial_rtt(Duration::from_millis(2));
            cfg.packet_threshold(2);
            let mut ack = AckFrequencyConfig::default();
            ack.ack_eliciting_threshold(9_u32.into());
            ack.max_ack_delay(Some(Duration::from_millis(2)));
            ack.reordering_threshold(1_u32.into());
            cfg.ack_frequency_config(Some(ack));
            cfg.max_concurrent_uni_streams(512_u32.into());
            cfg.max_concurrent_bidi_streams(32_u32.into());
            cfg.stream_receive_window((4 * 1024 * 1024_u32).into());
            cfg.receive_window((16 * 1024 * 1024_u32).into());
            cfg.send_window(16 * 1024 * 1024);
            cfg.datagram_send_buffer_size(dgram_send_bytes);
            cfg.datagram_receive_buffer_size(Some(DATAGRAM_RECV_BUFFER_BYTES));
            (cfg, Some(shared))
        }
        SdrTransportProfile::DirectWanOrOverlay => {
            let bbr = SdrBbrConfig::direct_wan_or_overlay();
            let shared = Arc::clone(&bbr.shared);
            cfg.congestion_controller_factory(Arc::new(bbr));
            let mut mtu_cfg = MtuDiscoveryConfig::default();
            mtu_cfg.upper_bound(DIRECT_DPLPMTUD_UPPER_BOUND);
            mtu_cfg.minimum_change(20);
            cfg.mtu_discovery_config(Some(mtu_cfg));
            cfg.initial_rtt(Duration::from_millis(25));
            let mut ack = AckFrequencyConfig::default();
            ack.ack_eliciting_threshold(9_u32.into());
            ack.max_ack_delay(Some(Duration::from_millis(5)));
            ack.reordering_threshold(1_u32.into());
            cfg.ack_frequency_config(Some(ack));
            cfg.max_concurrent_uni_streams(512_u32.into());
            cfg.max_concurrent_bidi_streams(32_u32.into());
            cfg.stream_receive_window((4 * 1024 * 1024_u32).into());
            cfg.receive_window((16 * 1024 * 1024_u32).into());
            cfg.send_window(16 * 1024 * 1024);
            cfg.datagram_send_buffer_size(dgram_send_bytes);
            cfg.datagram_receive_buffer_size(Some(DATAGRAM_RECV_BUFFER_BYTES));
            (cfg, Some(shared))
        }
        SdrTransportProfile::RelayCapped {
            leg_rate_cap_bps,
            leg_burst_bytes,
        } => {
            let bbr = SdrBbrConfig::relay_capped(leg_rate_cap_bps, leg_burst_bytes);
            let shared = Arc::clone(&bbr.shared);
            cfg.congestion_controller_factory(Arc::new(bbr));
            cfg.mtu_discovery_config(None);
            cfg.initial_rtt(Duration::from_millis(40));
            cfg.packet_threshold(2);
            cfg.time_threshold(1.20);
            let mut ack = AckFrequencyConfig::default();
            ack.ack_eliciting_threshold(9_u32.into());
            ack.max_ack_delay(Some(Duration::from_millis(8)));
            ack.reordering_threshold(1_u32.into());
            cfg.ack_frequency_config(Some(ack));
            cfg.max_concurrent_uni_streams(256_u32.into());
            cfg.max_concurrent_bidi_streams(32_u32.into());
            cfg.stream_receive_window((2 * 1024 * 1024_u32).into());
            cfg.receive_window((8 * 1024 * 1024_u32).into());
            cfg.send_window(4 * 1024 * 1024);
            cfg.datagram_send_buffer_size(dgram_send_bytes);
            cfg.datagram_receive_buffer_size(Some(DATAGRAM_RECV_BUFFER_BYTES));
            (cfg, Some(shared))
        }
        SdrTransportProfile::LegacyUnoptimizedBaseline => {
            cfg.congestion_controller_factory(Arc::new(CubicConfig::default()));
            cfg.mtu_discovery_config(None);
            cfg.initial_rtt(Duration::from_millis(30));
            let mut ack = AckFrequencyConfig::default();
            ack.ack_eliciting_threshold(0_u32.into());
            ack.max_ack_delay(Some(Duration::from_millis(5)));
            cfg.ack_frequency_config(Some(ack));
            cfg.max_concurrent_uni_streams(8_u32.into());
            cfg.max_concurrent_bidi_streams(16_u32.into());
            cfg.stream_receive_window((256 * 1024_u32).into());
            cfg.receive_window((4 * 1024 * 1024_u32).into());
            cfg.send_window(2 * 1024 * 1024);
            cfg.datagram_send_buffer_size(64 * 1024);
            cfg.datagram_receive_buffer_size(Some(64 * 1024));
            (cfg, None)
        }
    };
    if let Some(rtt) = initial_rtt_override {
        cfg.initial_rtt(rtt);
    }
    (Arc::new(cfg), shared)
}
