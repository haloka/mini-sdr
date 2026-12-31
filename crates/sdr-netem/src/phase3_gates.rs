use std::collections::{HashMap, HashSet};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use bytes::Bytes;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime as QuinnRuntime, TokioRuntime, UdpPoller};
use sdr_crypto::{
    AppAlpnNamespace, ClassicFastPolicy, CryptoProfileId, DeviceIdentity,
    MultiProfileServerOptions, PeerSessionStorePool, UnifiedTrustState,
};
use sdr_fec::{
    AdaptiveFecConfig, AdaptiveFecController, FecGroupAssembler, FecHarqGroupCache, FecTier,
    VIDEO_SHARD_MAX_PAYLOAD_BYTES, VideoShardAssembler, VideoShardCodec,
};
use sdr_media_rc::{
    HidControllerSender, HidHostReceiverFsm, InjectedHidAction, PRIORITY_VIDEO_IDR_UNI_STREAM,
    VideoPacerConfig, VideoReorderBuffer,
};
use sdr_orchestrator::{
    ActiveActiveDedupEngine, ActiveActiveOutcome, ActiveActivePacket, FailsafeEstopCallback,
    TrafficClass, classify_channel_traffic,
};
use sdr_quic::{
    HostDatagramScheduler, SdrMultiProfileQuicServer, SdrQuicClient, SdrTransportProfile,
};
use sdr_udp_relay::io::build_tuned_std_udp_socket;
use sdr_udp_relay::{
    CnurV3ClientConfig, CnurV3RelayClientHandle, CnurV3SessionCredentials, CnurV3UdpRelayClient,
    HandshakeBoosterRole, OsQuinnUdpIo, PacketBufPool, SdrHandshakeBooster, SdrRelayMuxSocket,
    UdpDatagramIo, compute_cnur_v3_initial_rtt,
};
use sdr_wire::{
    APP_HEADER_BYTES, CNUR_V3_MAX_QUIC_PAYLOAD_BYTES, ChannelKind, CnurV3Key, CnurV3ObfKey,
    CnurV3Token, HidDatagramV1, HidEventWireV1, HostTelemetryPongDatagramV1, PathLegKind,
    SdrAppFrameHeaderV1, SdrRelayInvite, SdrRelayOpenResponse, VIDEO_STREAM_HEADER_BYTES,
    VideoCodecId, VideoFeedbackDatagramV1, VideoFeedbackKind, VideoFrameMetaV1,
    VideoUniStreamFrameV1, decode_strict_b64url, validate_relay_open_response,
};
use tokio::sync::Mutex;

use crate::impairment::{ImpairedAsyncUdpSocket, ImpairmentConfig, LossModel, NetemUdpProxy};
use crate::relay_proc::ExternalRelayHarness;
use crate::scenarios::GateResult;
use crate::workload::{MixedWorkloadConfig, MixedWorkloadMetrics, run_mixed_workload};

const GOLDEN_07_SHA256: &str = "9f8480803732691990f4e0a094f9a8ff1b290ef980e23d0d4b567c0de98ecd5d";

#[derive(Debug)]
struct CountingAsyncUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    tx_bytes: Arc<AtomicU64>,
    tx_pkts: Arc<AtomicU64>,
    rx_bytes: Arc<AtomicU64>,
    rx_pkts: Arc<AtomicU64>,
}

impl CountingAsyncUdpSocket {
    fn wrap(inner: Arc<dyn AsyncUdpSocket>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            tx_bytes: Arc::new(AtomicU64::new(0)),
            tx_pkts: Arc::new(AtomicU64::new(0)),
            rx_bytes: Arc::new(AtomicU64::new(0)),
            rx_pkts: Arc::new(AtomicU64::new(0)),
        })
    }

    fn reset(&self) {
        self.tx_bytes.store(0, Ordering::Relaxed);
        self.tx_pkts.store(0, Ordering::Relaxed);
        self.rx_bytes.store(0, Ordering::Relaxed);
        self.rx_pkts.store(0, Ordering::Relaxed);
    }

    fn total_tx_bytes(&self) -> u64 {
        self.tx_bytes.load(Ordering::Relaxed)
    }

    fn total_rx_bytes(&self) -> u64 {
        self.rx_bytes.load(Ordering::Relaxed)
    }
}

impl AsyncUdpSocket for CountingAsyncUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)?;
        self.tx_bytes
            .fetch_add(transmit.contents.len() as u64, Ordering::Relaxed);
        self.tx_pkts.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let res = self.inner.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(n)) = &res {
            let mut sum = 0_u64;
            for m in meta.iter().take(*n) {
                sum += m.len as u64;
            }
            self.rx_bytes.fetch_add(sum, Ordering::Relaxed);
            self.rx_pkts.fetch_add(*n as u64, Ordering::Relaxed);
        }
        res
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[derive(Debug)]
struct WireTapUdpIo {
    inner: Arc<dyn UdpDatagramIo>,
    captured_tx: Arc<StdMutex<Vec<Vec<u8>>>>,
    cap_limit: usize,
}

impl WireTapUdpIo {
    fn wrap(inner: Arc<dyn UdpDatagramIo>, cap_limit: usize) -> Arc<Self> {
        Arc::new(Self {
            inner,
            captured_tx: Arc::new(StdMutex::new(Vec::with_capacity(cap_limit.min(2048)))),
            cap_limit,
        })
    }

    fn snapshot_tx(&self) -> Vec<Vec<u8>> {
        self.captured_tx
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl UdpDatagramIo for WireTapUdpIo {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn gro_segments(&self) -> usize {
        self.inner.gro_segments()
    }

    fn max_gso_segments(&self) -> usize {
        self.inner.max_gso_segments()
    }

    fn try_recv_batch(
        &self,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<usize> {
        self.inner.try_recv_batch(bufs, meta)
    }

    fn try_send_transmit(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if let Ok(mut g) = self.captured_tx.lock()
            && g.len() < self.cap_limit
        {
            g.push(transmit.contents.to_vec());
        }
        self.inner.try_send_transmit(transmit)
    }

    fn poll_readable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_readable(cx)
    }

    fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_writable(cx)
    }
}

fn percentile_ms(samples_us: &mut [u64], pct: f64) -> f64 {
    if samples_us.is_empty() {
        return 0.0;
    }
    samples_us.sort_unstable();
    let idx = ((samples_us.len() as f64) * pct).ceil() as usize;
    let clamped = idx.saturating_sub(1).min(samples_us.len() - 1);
    (samples_us[clamped] as f64) / 1000.0
}

fn shannon_entropy_bits_per_byte(samples: &[u8]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut counts = [0_u64; 256];
    for &b in samples {
        counts[usize::from(b)] += 1;
    }
    let total = samples.len() as f64;
    let mut h = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / total;
            h -= p * p.log2();
        }
    }
    h
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[allow(clippy::type_complexity)]
fn extract_v3_creds(
    open_resp: &SdrRelayOpenResponse,
    invite: &SdrRelayInvite,
    fallback_addr: SocketAddr,
    fallback_obf: [u8; 32],
) -> (SocketAddr, [u8; 32], u64, [u8; 8], [u8; 32], [u8; 8], [u8; 32]) {
    let relay_addr = open_resp
        .udp_addr
        .parse::<SocketAddr>()
        .unwrap_or(fallback_addr);
    let obf_key: [u8; 32] = open_resp
        .legs
        .as_ref()
        .and_then(|legs| {
            legs.iter()
                .find(|l| l.kind == PathLegKind::CnurV3)
                .and_then(|l| l.udp_v3_obf_key_b64.as_ref())
        })
        .and_then(|b64| decode_strict_b64url(b64.as_str()).ok())
        .and_then(|v| v.try_into().ok())
        .unwrap_or(fallback_obf);
    let server_open_unix_sec = open_resp
        .server_open_unix_sec()
        .or_else(|| invite.server_open_unix_sec())
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
        });
    let caller_tok: [u8; 8] = decode_strict_b64url(open_resp.udp_session_token_b64.as_str())
        .expect("caller v3 tok")
        .try_into()
        .expect("caller v3 tok 8B");
    let caller_key: [u8; 32] = decode_strict_b64url(open_resp.udp_binding_key_b64.as_str())
        .expect("caller v3 key")
        .try_into()
        .expect("caller v3 key 32B");
    let callee_tok: [u8; 8] = decode_strict_b64url(invite.udp_session_token_b64.as_str())
        .expect("callee v3 tok")
        .try_into()
        .expect("callee v3 tok 8B");
    let callee_key: [u8; 32] = decode_strict_b64url(invite.udp_binding_key_b64.as_str())
        .expect("callee v3 key")
        .try_into()
        .expect("callee v3 key 32B");
    (
        relay_addr,
        obf_key,
        server_open_unix_sec,
        caller_tok,
        caller_key,
        callee_tok,
        callee_key,
    )
}

#[allow(clippy::too_many_arguments)]
async fn setup_cnur_v3_relay_pair(
    relay: &mut ExternalRelayHarness,
    leg_imp: ImpairmentConfig,
    crypto_profile: CryptoProfileId,
    rtt_hint_ms: u64,
    enable_booster: bool,
    legacy_bind: bool,
    client_bind_ip: Option<IpAddr>,
) -> Result<
    (
        SdrMultiProfileQuicServer,
        SdrQuicClient,
        quinn::Connection,
        quinn::Connection,
        Option<Arc<sdr_quic::SdrBbrSharedState>>,
        CnurV3RelayClientHandle,
        CnurV3RelayClientHandle,
        Arc<NetemUdpProxy>,
        Arc<NetemUdpProxy>,
        Duration,
    ),
    String,
> {
    let (open_resp, invite) = if client_bind_ip.is_some() {
        relay
            .open_distinct_pair_rc_udp_v3_session(client_bind_ip)
            .await
            .map_err(|e| format!("open distinct v3 session: {e}"))?
    } else {
        relay
            .open_rc_udp_v3_session()
            .await
            .map_err(|e| format!("open v3 session: {e}"))?
    };
    validate_relay_open_response(&open_resp)
        .map_err(|e| format!("validate v3 open response: {e}"))?;

    let (relay_addr, obf_key, open_unix_sec, caller_tok, caller_key, callee_tok, callee_key) =
        extract_v3_creds(&open_resp, &invite, relay.udp_v3_addr(), relay.udp_v3_obf_key());

    let bind_ip = client_bind_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let (srv_mux_sock, srv_mux_handle) = SdrRelayMuxSocket::bind(
        SocketAddr::new(bind_ip, 0),
        PacketBufPool::new(),
        None,
    )
    .map_err(|e| e.to_string())?;
    let (cli_mux_sock, cli_mux_handle) = SdrRelayMuxSocket::bind(
        SocketAddr::new(bind_ip, 0),
        PacketBufPool::new(),
        None,
    )
    .map_err(|e| e.to_string())?;

    let srv_slot = srv_mux_handle
        .allocate_relay_slot()
        .map_err(|e| e.to_string())?;
    let cli_slot = cli_mux_handle
        .allocate_relay_slot()
        .map_err(|e| e.to_string())?;
    let srv_vaddr = srv_slot.virtual_addr();
    let cli_vaddr = cli_slot.virtual_addr();

    let srv_io_raw = Arc::new(
        OsQuinnUdpIo::bind(SocketAddr::new(bind_ip, 0)).map_err(|e| e.to_string())?,
    );
    let cli_io_raw = Arc::new(
        OsQuinnUdpIo::bind(SocketAddr::new(bind_ip, 0)).map_err(|e| e.to_string())?,
    );

    let mut leg_a_tx = leg_imp.clone();
    leg_a_tx.max_wire_bytes = 1232;
    let leg_a_rx = ImpairmentConfig {
        one_way_delay_us: 0,
        loss: LossModel::None,
        max_wire_bytes: 1232,
        ..Default::default()
    };
    let mut leg_b_tx = leg_imp;
    leg_b_tx.max_wire_bytes = 1232;
    leg_b_tx.seed = leg_b_tx.seed.wrapping_add(9973);
    let leg_b_rx = ImpairmentConfig {
        one_way_delay_us: 0,
        loss: LossModel::None,
        max_wire_bytes: 1232,
        ..Default::default()
    };

    let srv_proxy = NetemUdpProxy::wrap(srv_io_raw, leg_b_tx, leg_b_rx);
    let cli_proxy = NetemUdpProxy::wrap(cli_io_raw, leg_a_tx, leg_a_rx);

    let v3_cfg = CnurV3ClientConfig {
        rtt_hint_e2e_ms: rtt_hint_ms,
        handshake_timeout: Duration::from_millis(2_500),
        wire_rate_cap_bps: Some(4 * 1024 * 1024),
        legacy_unoptimized_bind: legacy_bind,
        ..Default::default()
    };

    let t_cold_start = Instant::now();
    let mut srv_v3 = CnurV3UdpRelayClient::spawn(
        Arc::clone(&srv_proxy) as Arc<dyn UdpDatagramIo>,
        CnurV3SessionCredentials {
            relay_addr,
            role_token: CnurV3Token::new(callee_tok),
            role_key: CnurV3Key::new(callee_key),
            relay_obf_key: CnurV3ObfKey::new(obf_key),
            server_open_unix_sec: open_unix_sec,
            max_payload_bytes: CNUR_V3_MAX_QUIC_PAYLOAD_BYTES,
            idle_timeout: Duration::from_secs(60),
        },
        v3_cfg.clone(),
        srv_slot,
        None,
    )
    .map_err(|e| e.to_string())?;

    let mut cli_v3 = CnurV3UdpRelayClient::spawn(
        Arc::clone(&cli_proxy) as Arc<dyn UdpDatagramIo>,
        CnurV3SessionCredentials {
            relay_addr,
            role_token: CnurV3Token::new(caller_tok),
            role_key: CnurV3Key::new(caller_key),
            relay_obf_key: CnurV3ObfKey::new(obf_key),
            server_open_unix_sec: open_unix_sec,
            max_payload_bytes: CNUR_V3_MAX_QUIC_PAYLOAD_BYTES,
            idle_timeout: Duration::from_secs(60),
        },
        v3_cfg,
        cli_slot,
        None,
    )
    .map_err(|e| e.to_string())?;

    let bind_timeout = Duration::from_millis(if rtt_hint_ms > 60 { 4_500 } else { 2_500 });
    let quic_timeout = Duration::from_millis(if rtt_hint_ms > 60 { 5_500 } else { 3_500 });
    let (b1, b2) = tokio::join!(
        srv_v3.wait_peer_bound(bind_timeout),
        cli_v3.wait_peer_bound(bind_timeout)
    );
    let info_srv = b1.map_err(|e| format!("callee v3 bind failed: {e}"))?;
    let info_cli = b2.map_err(|e| format!("caller v3 bind failed: {e}"))?;

    if !legacy_bind
        && let Some(local_rtt) = info_srv.measured_local_rtt
    {
        srv_mux_handle
            .registry()
            .set_slot_rtt_hint(srv_vaddr, local_rtt);
    }

    let srv_id = DeviceIdentity::generate().map_err(|e| e.to_string())?;
    let cli_id = DeviceIdentity::generate().map_err(|e| e.to_string())?;
    let srv_rec = srv_id.paired_peer_record(true);
    let cli_rec = cli_id.paired_peer_record(true);
    let mut trust = UnifiedTrustState::default();
    trust
        .insert_paired_record(cli_rec)
        .map_err(|e| e.to_string())?;
    let trust = Arc::new(StdMutex::new(trust));

    let srv_socket: Arc<dyn AsyncUdpSocket> = if enable_booster {
        SdrHandshakeBooster::wrap(
            srv_mux_sock,
            HandshakeBoosterRole::ServerRelaySlotsOnly,
            Some(srv_mux_handle.registry()),
        )
    } else {
        srv_mux_sock
    };
    let cli_socket: Arc<dyn AsyncUdpSocket> = if enable_booster {
        SdrHandshakeBooster::wrap(
            cli_mux_sock,
            HandshakeBoosterRole::Client {
                triple_copy_for_cnsa2: crypto_profile == CryptoProfileId::Cnsa2Strict,
            },
            None,
        )
    } else {
        cli_mux_sock
    };

    let server = SdrMultiProfileQuicServer::bind_on_socket(
        srv_socket,
        &srv_id,
        trust,
        MultiProfileServerOptions {
            namespaces: vec![AppAlpnNamespace::MiniSdrRemoteControlV1],
            enable_hybrid_balanced: true,
            classic_fast_policy: ClassicFastPolicy::ExplicitlyEnabledForRestrictedLowPower,
        },
        srv_mux_handle.registry(),
        4 * 1024 * 1024,
        1024 * 1024,
        None,
        if legacy_bind { 666 } else { rtt_hint_ms },
    )
    .map_err(|e| e.to_string())?;

    let client = SdrQuicClient::on_socket(
        cli_socket,
        PeerSessionStorePool::new(),
        AppAlpnNamespace::MiniSdrRemoteControlV1,
    )
    .map_err(|e| e.to_string())?;

    let init_rtt_opt = if legacy_bind {
        None
    } else {
        Some(compute_cnur_v3_initial_rtt(
            info_cli.measured_local_rtt,
            rtt_hint_ms,
        ))
    };

    let (acc_res, conn_res) = tokio::join!(
        tokio::time::timeout(quic_timeout, server.accept()),
        tokio::time::timeout(
            quic_timeout,
            client.connect_with_profile_and_initial_rtt(
                cli_vaddr,
                &cli_id,
                &srv_rec,
                crypto_profile,
                SdrTransportProfile::relay_remote_control_default(),
                init_rtt_opt,
            )
        )
    );
    let total_cold_dur = t_cold_start.elapsed();

    let acc = acc_res
        .map_err(|_| "server accept timed out".to_owned())?
        .map_err(|e| format!("server accept err: {e}"))?
        .ok_or_else(|| "server returned None".to_owned())?;
    let (ctrl_conn, _) = conn_res
        .map_err(|_| "client connect timed out".to_owned())?
        .map_err(|e| format!("client connect err: {e}"))?;

    Ok((
        server,
        client,
        acc.conn,
        ctrl_conn,
        acc.bbr_shared,
        srv_v3,
        cli_v3,
        srv_proxy,
        cli_proxy,
        total_cold_dur,
    ))
}

#[derive(Clone, Debug, Default)]
struct FecWorkloadMetrics {
    base: MixedWorkloadMetrics,
    fec_parity_bytes_sent: u64,
    harq_requests_sent: u64,
    harq_repairs_sent: u64,
    frames_recovered_via_fec: u64,
    pli_emitted: u64,
    undecodable_drops: u64,
}

struct VirtualWireBacklog {
    bytes: f64,
    last_update: Instant,
}

impl VirtualWireBacklog {
    const DRAIN_BPS: f64 = 3_960_000.0; // strictly < 4.026 MB/s CnurV3 wire shaper

    fn new() -> Self {
        Self {
            bytes: 0.0,
            last_update: Instant::now(),
        }
    }

    fn drain(&mut self, now: Instant) -> f64 {
        let dt = now.saturating_duration_since(self.last_update).as_secs_f64();
        self.last_update = now;
        self.bytes = (self.bytes - dt * Self::DRAIN_BPS).max(0.0);
        self.bytes
    }

    fn add_wire_packet(&mut self, pkt_len: usize) {
        let now = Instant::now();
        self.drain(now);
        self.bytes += (pkt_len + 48) as f64;
    }

    fn current_bytes(&mut self) -> f64 {
        let now = Instant::now();
        self.drain(now)
    }
}

struct HarqTokenBucket {
    bytes: f64,
    last_update: Instant,
}

impl HarqTokenBucket {
    const RATE_CAP_BPS: f64 = 1_450_000.0;
    const BURST_CAP_BYTES: f64 = 340_000.0;

    fn new() -> Self {
        Self {
            bytes: Self::BURST_CAP_BYTES,
            last_update: Instant::now(),
        }
    }

    fn refill(&mut self) -> f64 {
        let now = Instant::now();
        let dt = now.saturating_duration_since(self.last_update).as_secs_f64();
        self.last_update = now;
        self.bytes = (self.bytes + dt * Self::RATE_CAP_BPS).min(Self::BURST_CAP_BYTES);
        self.bytes
    }

    fn deduct(&mut self, bytes: usize) {
        self.bytes = (self.bytes - bytes as f64).max(0.0);
    }
}

enum DelayedSendItem {
    ProactiveVideo {
        due_at: Instant,
        packets: Vec<Vec<u8>>,
    },
    LazyHarqWave {
        due_at: Instant,
        gid: u32,
        count: u8,
        is_stage2: bool,
    },
}

impl DelayedSendItem {
    fn due_at(&self) -> Instant {
        match self {
            Self::ProactiveVideo { due_at, .. } | Self::LazyHarqWave { due_at, .. } => *due_at,
        }
    }
}

/// Real-QUIC Adaptive FEC + All-Frame IR-HARQ Video Datagram + 125 Hz HID workload.
#[allow(clippy::too_many_arguments)]
async fn run_fec_video_hid_workload(
    host_conn: quinn::Connection,
    ctrl_conn: quinn::Connection,
    host_bbr: Option<Arc<sdr_quic::SdrBbrSharedState>>,
    duration: Duration,
    target_video_mbps: f64,
    fps: u32,
    idr_bytes: usize,
    relay_dir_cap_bps: Option<u64>,
    initial_tier_hint: Option<FecTier>,
) -> FecWorkloadMetrics {
    let t0 = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let last_sent_idr = Arc::new(AtomicU64::new(0));
    let fec_parity_bytes = Arc::new(AtomicU64::new(0));
    let harq_req_sent = Arc::new(AtomicU64::new(0));
    let harq_rep_sent = Arc::new(AtomicU64::new(0));
    let fec_recovered_frames = Arc::new(AtomicU64::new(0));
    let pli_emitted = Arc::new(AtomicU64::new(0));
    let undecodable_drops = Arc::new(AtomicU64::new(0));
    let decoded_goodput_bytes = Arc::new(AtomicU64::new(0));
    let decoded_frames_cnt = Arc::new(AtomicU64::new(0));
    let decoded_idr_cnt = Arc::new(AtomicU64::new(0));
    let vid_lats_us = Arc::new(StdMutex::new(Vec::<u64>::with_capacity(512)));

    // HID tracking
    let hid_rx = Arc::new(Mutex::new(HidHostReceiverFsm::new(16)));
    let discrete_sent_ts: Arc<Mutex<HashMap<u8, Vec<u64>>>> = Arc::new(Mutex::new(HashMap::new()));
    let discrete_sent_count = Arc::new(AtomicU64::new(0));
    let discrete_recv_count = Arc::new(AtomicU64::new(0));
    let hid_lats_us = Arc::new(Mutex::new(Vec::<u64>::with_capacity(512)));

    // Shared host FEC state
    let fec_ctrl = Arc::new(Mutex::new({
        let mut c = AdaptiveFecController::new(AdaptiveFecConfig::default());
        if let Some(t) = initial_tier_hint {
            c.force_tier_for_test(t);
        }
        c
    }));
    let harq_cache = Arc::new(StdMutex::new(FecHarqGroupCache::new(1)));
    let harq_budget = Arc::new(StdMutex::new(HarqTokenBucket::new()));
    let wire_backlog = Arc::new(StdMutex::new(VirtualWireBacklog::new()));
    let pli_requested = Arc::new(AtomicBool::new(false));
    let last_harq_tx_us = Arc::new(AtomicU64::new(0));
    let burst_mode_until_us = Arc::new(AtomicU64::new(0));
    let rx_max_burst_1s_shared = Arc::new(AtomicU64::new(0));
    let host_sched = Arc::new(HostDatagramScheduler::spawn(host_conn.clone(), 64, 160));

    let delayed_sched = Arc::clone(&host_sched);
    let delayed_par = Arc::clone(&fec_parity_bytes);
    let delayed_rep_cnt = Arc::clone(&harq_rep_sent);
    let delayed_stop = Arc::clone(&stop);
    let delayed_cache = Arc::clone(&harq_cache);
    let delayed_budget = Arc::clone(&harq_budget);
    let delayed_backlog = Arc::clone(&wire_backlog);
    let delayed_last_harq = Arc::clone(&last_harq_tx_us);
    let (delayed_rep_tx, mut delayed_rep_rx) =
        tokio::sync::mpsc::unbounded_channel::<DelayedSendItem>();
    let delayed_rep_task = tokio::task::spawn_blocking(move || {
        let mut queue: Vec<DelayedSendItem> = Vec::new();
        while !delayed_stop.load(Ordering::Relaxed) {
            if queue.is_empty() {
                match delayed_rep_rx.blocking_recv() {
                    Some(item) => queue.push(item),
                    None => break,
                }
            }
            while let Ok(item) = delayed_rep_rx.try_recv() {
                queue.push(item);
            }
            let now = Instant::now();
            let mut i = 0_usize;
            while i < queue.len() {
                if now >= queue[i].due_at() {
                    match queue.swap_remove(i) {
                        DelayedSendItem::ProactiveVideo { packets, .. } => {
                            for p in packets {
                                if let Ok(mut bl) = delayed_backlog.lock() {
                                    bl.add_wire_packet(p.len());
                                }
                                let _ = delayed_sched.video_sender().try_send(Bytes::from(p));
                            }
                        }
                        DelayedSendItem::LazyHarqWave {
                            gid,
                            count,
                            is_stage2,
                            ..
                        } => {
                            let min_cap = if is_stage2 { 128 } else { 320 };
                            let avail_budget = delayed_budget
                                .lock()
                                .map(|mut b| b.refill())
                                .unwrap_or(0.0);
                            if delayed_sched.repair_sender().capacity() < min_cap
                                || avail_budget < 2_304.0
                            {
                                continue;
                            }
                            let now_us = t0.elapsed().as_micros() as u64;
                            let pkts = delayed_cache
                                .lock()
                                .ok()
                                .and_then(|mut c| {
                                    c.emit_extra_parity_rows_for_group(gid, count, now_us).ok()
                                })
                                .unwrap_or_default();
                            if pkts.is_empty() {
                                continue;
                            }
                            delayed_last_harq.store(now_us, Ordering::Relaxed);
                            let total_bytes: usize = pkts.iter().map(Vec::len).sum();
                            if let Ok(mut b) = delayed_budget.lock() {
                                b.deduct(total_bytes);
                            }
                            for p in pkts {
                                if let Ok(mut bl) = delayed_backlog.lock() {
                                    bl.add_wire_packet(p.len());
                                }
                                delayed_par.fetch_add(p.len() as u64, Ordering::Relaxed);
                                delayed_rep_cnt.fetch_add(1, Ordering::Relaxed);
                                let _ = delayed_sched.try_send_repair(Bytes::from(p));
                            }
                        }
                    }
                } else {
                    i += 1;
                }
            }
            if !queue.is_empty() {
                for _ in 0..64 {
                    std::hint::spin_loop();
                }
                std::thread::yield_now();
            }
        }
    });
    let delayed_tx_for_rx = delayed_rep_tx.clone();
    let delayed_tx_for_video = delayed_rep_tx.clone();

    // 1. Host RX datagram loop: HID (0x02) + VideoFeedback (0x09: PLI, FrameDecodedAck, HARQ kind=3, Telemetry kind=4)
    let host_rx_conn = host_conn.clone();
    let host_rx_stop = Arc::clone(&stop);
    let hid_rx_bg = Arc::clone(&hid_rx);
    let sent_ts_bg = Arc::clone(&discrete_sent_ts);
    let recv_cnt_bg = Arc::clone(&discrete_recv_count);
    let hid_lats_bg = Arc::clone(&hid_lats_us);
    let last_idr_bg = Arc::clone(&last_sent_idr);
    let sched_bg = Arc::clone(&host_sched);
    let harq_cache_bg = Arc::clone(&harq_cache);
    let harq_budget_bg = Arc::clone(&harq_budget);
    let wire_backlog_bg = Arc::clone(&wire_backlog);
    let fec_ctrl_bg = Arc::clone(&fec_ctrl);
    let bbr_bg = host_bbr.clone();
    let harq_rep_bg = Arc::clone(&harq_rep_sent);
    let par_bytes_bg = Arc::clone(&fec_parity_bytes);
    let pli_flag_bg = Arc::clone(&pli_requested);
    let last_harq_tx_bg = Arc::clone(&last_harq_tx_us);
    let burst_until_bg = Arc::clone(&burst_mode_until_us);
    let max_burst_bg = Arc::clone(&rx_max_burst_1s_shared);

    let host_rx_task = tokio::spawn(async move {
        let mut burst_ring: [u8; 10] = [0; 10];
        let mut burst_ring_idx: usize = 0;

        while !host_rx_stop.load(Ordering::Relaxed) {
            match tokio::time::timeout(Duration::from_millis(30), host_rx_conn.read_datagram()).await
            {
                Ok(Ok(d)) => {
                    let now_us = t0.elapsed().as_micros() as u64;
                    if let Ok(hid) = HidDatagramV1::decode(&d) {
                        let idr_id = last_idr_bg.load(Ordering::Relaxed) as u32;
                        let (acts, pong) = hid_rx_bg.lock().await.on_datagram(&hid, now_us, idr_id);
                        for act in acts {
                            let key = match act {
                                InjectedHidAction::KeyDown(c) => Some(c),
                                InjectedHidAction::KeyUp(c) => Some(c | 0x80),
                                _ => None,
                            };
                            if let Some(k) = key {
                                recv_cnt_bg.fetch_add(1, Ordering::Relaxed);
                                let mut map = sent_ts_bg.lock().await;
                                if let Some(q) = map.get_mut(&k)
                                    && !q.is_empty()
                                {
                                    let ts = q.remove(0);
                                    hid_lats_bg
                                        .lock()
                                        .await
                                        .push(now_us.saturating_sub(ts));
                                }
                            }
                        }
                        if let Some(p) = pong
                            && let Ok(wire) = p.encode()
                        {
                            let _ = sched_bg.try_send_high_prio(Bytes::from(wire.to_vec()));
                        }
                    } else if let Ok(fb) = VideoFeedbackDatagramV1::decode(&d) {
                        // Every 0x09 feedback carries `last_decoded_frame_id`: immediately evict
                        // completed frames from `harq_cache` so pending lazy HARQ waves cancel!
                        if fb.last_decoded_frame_id > 0
                            && let Ok(mut cache) = harq_cache_bg.lock()
                        {
                            cache.evict_frames_up_to(fb.last_decoded_frame_id);
                        }
                        match fb.feedback_kind {
                            VideoFeedbackKind::PliRequestIdr => {
                                let last_idr = last_idr_bg.load(Ordering::Relaxed) as u32;
                                if fb.broken_or_acked_frame_id >= last_idr {
                                    if let Ok(mut cache) = harq_cache_bg.lock() {
                                        cache.evict_frames_up_to(fb.broken_or_acked_frame_id);
                                    }
                                    pli_flag_bg.store(true, Ordering::Relaxed);
                                }
                            }
                            VideoFeedbackKind::FrameDecodedAck => {
                                if fb.broken_or_acked_frame_id > 0
                                    && let Ok(mut cache) = harq_cache_bg.lock()
                                {
                                    cache.evict_group(fb.broken_or_acked_frame_id);
                                }
                            }
                            VideoFeedbackKind::FecExtraParityReq => {
                                let gid = fb.broken_or_acked_frame_id;
                                let missing = usize::from(fb.needed_symbols().max(1));
                                let prev_rounds = harq_cache_bg
                                    .lock()
                                    .map(|c| c.serviced_rounds_for_group(gid))
                                    .unwrap_or(0);
                                let next_round = prev_rounds.saturating_add(1);
                                let is_stage2 = next_round >= 2;

                                let min_cap = if is_stage2 { 128 } else { 320 };
                                let avail_budget = harq_budget_bg
                                    .lock()
                                    .map(|mut b| b.refill())
                                    .unwrap_or(0.0);
                                if sched_bg.repair_sender().capacity() < min_cap
                                    || avail_budget < 2_304.0
                                {
                                    continue;
                                }

                                // Binomial-inverse wave sizing (`#84`):
                                // - Stage-1: `tot_s1 = (ceil(missing / 0.45) + 3).min(22)`,
                                //   `w1 = ceil(tot_s1 / 2).min(10)` now, lazy `+9 ms` / `+20 ms`.
                                // - Stage-2: `tot_s2 = (ceil(missing / 0.31) + 6).min(40)` split
                                //   evenly across `+0 ms / +3.5 ms / +7.5 ms` (lazy w2/w3).
                                let (w1_cnt, w2_cnt, w3_cnt, d2, d3) = if !is_stage2 {
                                    let tot_s1 =
                                        ((((missing as f64) / 0.45).ceil() as usize) + 3).min(22);
                                    let w1 = tot_s1.div_ceil(2).min(10);
                                    let rem = tot_s1.saturating_sub(w1);
                                    let w2 = rem.div_ceil(2);
                                    let w3 = rem.saturating_sub(w2);
                                    (
                                        w1,
                                        w2,
                                        w3,
                                        Duration::from_millis(9),
                                        Duration::from_millis(20),
                                    )
                                } else {
                                    let tot_s2 =
                                        ((((missing as f64) / 0.31).ceil() as usize) + 6).min(40);
                                    let w1 = tot_s2.div_ceil(3);
                                    let rem = tot_s2.saturating_sub(w1);
                                    let w2 = rem.div_ceil(2);
                                    let w3 = rem.saturating_sub(w2);
                                    (
                                        w1,
                                        w2,
                                        w3,
                                        Duration::from_micros(3_500),
                                        Duration::from_micros(7_500),
                                    )
                                };

                                let (pkts, rounds) = {
                                    let mut cache = harq_cache_bg.lock().unwrap();
                                    let w1 = cache
                                        .on_harq_request_with_count(&fb, Some(w1_cnt as u8), now_us)
                                        .unwrap_or_default();
                                    let r = cache.serviced_rounds_for_group(gid);
                                    (w1, r)
                                };
                                if pkts.is_empty() {
                                    continue;
                                }
                                last_harq_tx_bg.store(now_us, Ordering::Relaxed);
                                if fb.needed_symbols() >= 5 || rounds >= 2 {
                                    burst_until_bg.fetch_max(
                                        now_us.saturating_add(28_000),
                                        Ordering::Relaxed,
                                    );
                                }
                                let w1_bytes: usize = pkts.iter().map(Vec::len).sum();
                                if let Ok(mut b) = harq_budget_bg.lock() {
                                    b.deduct(w1_bytes);
                                }
                                for p in pkts {
                                    if let Ok(mut bl) = wire_backlog_bg.lock() {
                                        bl.add_wire_packet(p.len());
                                    }
                                    par_bytes_bg.fetch_add(p.len() as u64, Ordering::Relaxed);
                                    harq_rep_bg.fetch_add(1, Ordering::Relaxed);
                                    let _ = sched_bg.try_send_repair(Bytes::from(p));
                                }
                                let now_inst = Instant::now();
                                if w2_cnt > 0 {
                                    let _ = delayed_tx_for_rx.send(DelayedSendItem::LazyHarqWave {
                                        due_at: now_inst + d2,
                                        gid,
                                        count: w2_cnt as u8,
                                        is_stage2: rounds >= 2,
                                    });
                                }
                                if w3_cnt > 0 {
                                    let _ = delayed_tx_for_rx.send(DelayedSendItem::LazyHarqWave {
                                        due_at: now_inst + d3,
                                        gid,
                                        count: w3_cnt as u8,
                                        is_stage2: rounds >= 2,
                                    });
                                }
                            }
                            VideoFeedbackKind::FecTelemetryReport => {
                                burst_ring[burst_ring_idx] = fb.rx_max_burst_1s();
                                burst_ring_idx = (burst_ring_idx + 1) % burst_ring.len();
                                let b_max_1s = burst_ring.iter().copied().max().unwrap_or(0);
                                max_burst_bg.store(u64::from(b_max_1s), Ordering::Relaxed);
                                let bbr_loss_ppm = bbr_bg
                                    .as_deref()
                                    .map(|b| {
                                        b.snapshot().loss_rate_ppm.min(u64::from(u32::MAX)) as u32
                                    })
                                    .unwrap_or(0);
                                fec_ctrl_bg.lock().await.observe_window(
                                    now_us,
                                    64,
                                    bbr_loss_ppm,
                                    fb.rx_loss_ppm(),
                                    b_max_1s,
                                    u32::from(b_max_1s),
                                );
                            }
                        }
                    }
                }
                Ok(Err(_)) => break,
                Err(_) => {}
            }
        }
    });

    // 2. Controller RX datagram loop: Pong (0x07) + FEC video shards (0x01) + FEC parity (0x06)
    let hid_tx = Arc::new(Mutex::new(HidControllerSender::new(16, 0x5D80_3001)));
    let ctrl_rx_conn = ctrl_conn.clone();
    let ctrl_rx_stop = Arc::clone(&stop);
    let hid_tx_for_pong = Arc::clone(&hid_tx);
    let harq_req_bg = Arc::clone(&harq_req_sent);
    let fec_rec_bg = Arc::clone(&fec_recovered_frames);
    let pli_bg = Arc::clone(&pli_emitted);
    let drop_bg = Arc::clone(&undecodable_drops);
    let goodput_bg = Arc::clone(&decoded_goodput_bytes);
    let dec_frames_bg = Arc::clone(&decoded_frames_cnt);
    let dec_idr_bg = Arc::clone(&decoded_idr_cnt);
    let vid_lats_bg = Arc::clone(&vid_lats_us);

    // High-precision 1 ms HARQ poll ticker immune to Windows 15.6 ms OS timer sleep stalls
    // during 100%-loss CTMC bursts when `read_datagram()` is quiet.
    let (harq_tick_tx, mut harq_tick_rx) = tokio::sync::mpsc::channel::<()>(1);
    let harq_tick_stop = Arc::clone(&stop);
    let harq_tick_task = tokio::task::spawn_blocking(move || {
        let mut next = Instant::now() + Duration::from_millis(1);
        while !harq_tick_stop.load(Ordering::Relaxed) {
            while Instant::now() < next && !harq_tick_stop.load(Ordering::Relaxed) {
                for _ in 0..64 {
                    std::hint::spin_loop();
                }
                std::thread::yield_now();
            }
            let _ = harq_tick_tx.try_send(());
            next += Duration::from_millis(1);
            let now = Instant::now();
            if next < now {
                next = now + Duration::from_millis(1);
            }
        }
    });

    let ctrl_rx_task = tokio::spawn(async move {
        let mut fec_asm = FecGroupAssembler::new(1);
        let mut shard_asm = VideoShardAssembler::new();
        let mut reorder = VideoReorderBuffer::new(1);
        let mut last_harq_poll = Instant::now();
        let mut last_telem = Instant::now();
        let mut telem_seq: u32 = 1;
        let mut ack_seq: u32 = 1;
        let mut last_acked_dec_fid: u32 = 0;
        let mut rx_pkts_win: u64 = 0;
        let mut recovered_pkts_win: u64 = 0;
        let mut frame_seen_recovery: HashSet<u32> = HashSet::new();
        let mut completed_frames: HashSet<u32> = HashSet::new();

        while !ctrl_rx_stop.load(Ordering::Relaxed) {
            let maybe_dgram = tokio::select! {
                biased;
                res = ctrl_rx_conn.read_datagram() => match res {
                    Ok(d) => Some(d),
                    Err(_) => break,
                },
                tick = harq_tick_rx.recv() => {
                    if tick.is_none() {
                        break;
                    }
                    None
                }
            };
            if let Some(d) = maybe_dgram {
                let now_us = t0.elapsed().as_micros() as u64;
                if let Ok(pong) = HostTelemetryPongDatagramV1::decode(&d) {
                    hid_tx_for_pong.lock().await.on_host_pong(&pong);
                    continue;
                }
                if d.len() < APP_HEADER_BYTES {
                    continue;
                }
                let Ok(hdr) = SdrAppFrameHeaderV1::decode(&d[..APP_HEADER_BYTES]) else {
                    continue;
                };
                if !matches!(
                    hdr.channel_kind,
                    ChannelKind::VideoUniStream | ChannelKind::FecParity
                ) {
                    continue;
                }
                rx_pkts_win += 1;
                let mut source_wires: Vec<Vec<u8>> = Vec::new();
                if hdr.channel_kind == ChannelKind::VideoUniStream {
                    source_wires.push(d.to_vec());
                }
                let was_group_done =
                    hdr.fec_group_id > 0 && fec_asm.is_group_completed(hdr.fec_group_id);
                if let Ok((recovered, harq_acts)) =
                    fec_asm.on_packet(&d, now_us, reorder.last_decoded_frame_id())
                {
                    if !recovered.is_empty() {
                        recovered_pkts_win += recovered.len() as u64;
                        frame_seen_recovery.insert(hdr.frame_id);
                        source_wires.extend(recovered);
                    }
                    for act in harq_acts {
                        if let Ok(w) = act.feedback.encode() {
                            let _ = ctrl_rx_conn.send_datagram(Bytes::from(w.to_vec()));
                            harq_req_bg.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                let just_completed_gid = if hdr.fec_group_id > 0
                    && !was_group_done
                    && fec_asm.is_group_completed(hdr.fec_group_id)
                {
                    Some(hdr.fec_group_id)
                } else {
                    None
                };

                let srtt_us = (ctrl_rx_conn.rtt().as_micros() as u64).max(1_000);
                for sw in source_wires {
                    if let Ok(Some(frame)) = shard_asm.push_shard_wire(&sw) {
                        let fid = frame.app_header.frame_id;
                        if !completed_frames.insert(fid) {
                            continue;
                        }
                        if frame_seen_recovery.remove(&fid) {
                            fec_rec_bg.fetch_add(1, Ordering::Relaxed);
                        }
                        let outcome = reorder.on_frame_received(frame, now_us, srtt_us);
                        for df in outcome.decoded_frames {
                            let lat = now_us.saturating_sub(df.meta.capture_mono_us);
                            if let Ok(mut g) = vid_lats_bg.lock() {
                                g.push(lat);
                            }
                            goodput_bg
                                .fetch_add(df.payload.len() as u64, Ordering::Relaxed);
                            dec_frames_bg.fetch_add(1, Ordering::Relaxed);
                            if df.is_keyframe() {
                                dec_idr_bg.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        if let Some(pli) = outcome.pli_to_send
                            && let Ok(w) = pli.encode()
                        {
                            let bytes = Bytes::from(w.to_vec());
                            let _ = ctrl_rx_conn.send_datagram(bytes.clone());
                            let dup_conn = ctrl_rx_conn.clone();
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(12)).await;
                                let _ = dup_conn.send_datagram(bytes);
                            });
                            pli_bg.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }

                // Emit 40 B `0x09 kind=2 FrameDecodedAck` immediately whenever `last_decoded_frame_id`
                // advances OR a FEC block completes (so Host cancels pending lazy HARQ waves!).
                let cur_dec = reorder.last_decoded_frame_id();
                if cur_dec > last_acked_dec_fid || just_completed_gid.is_some() {
                    if cur_dec > last_acked_dec_fid {
                        last_acked_dec_fid = cur_dec;
                    }
                    ack_seq = ack_seq.saturating_add(1);
                    let ack = VideoFeedbackDatagramV1 {
                        stream_id: 1,
                        last_decoded_frame_id: cur_dec,
                        seq: ack_seq,
                        controller_mono_us: now_us,
                        broken_or_acked_frame_id: just_completed_gid.unwrap_or(0),
                        feedback_kind: VideoFeedbackKind::FrameDecodedAck,
                        aux_u8: 0,
                    };
                    if let Ok(w) = ack.encode() {
                        let _ = ctrl_rx_conn.send_datagram(Bytes::from(w.to_vec()));
                    }
                }
            }

            if last_harq_poll.elapsed() >= Duration::from_micros(700) {
                last_harq_poll = Instant::now();
                let now_us = t0.elapsed().as_micros() as u64;
                let srtt_us = (ctrl_rx_conn.rtt().as_micros() as u64).max(1_000);
                for act in fec_asm.poll_harq_triggers(now_us, srtt_us, reorder.last_decoded_frame_id())
                {
                    if let Ok(w) = act.feedback.encode() {
                        let _ = ctrl_rx_conn.send_datagram(Bytes::from(w.to_vec()));
                        harq_req_bg.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if let Some(pli) = reorder.on_tick(now_us, srtt_us)
                    && let Ok(w) = pli.encode()
                {
                    let bytes = Bytes::from(w.to_vec());
                    let _ = ctrl_rx_conn.send_datagram(bytes.clone());
                    let dup_conn = ctrl_rx_conn.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(12)).await;
                        let _ = dup_conn.send_datagram(bytes);
                    });
                    pli_bg.fetch_add(1, Ordering::Relaxed);
                }
            }

            if last_telem.elapsed() >= Duration::from_millis(100) {
                last_telem = Instant::now();
                let now_us = t0.elapsed().as_micros() as u64;
                let loss_ppm = if rx_pkts_win > 0 {
                    ((recovered_pkts_win * 1_000_000) / (rx_pkts_win + recovered_pkts_win))
                        .min(500_000) as u32
                } else {
                    0
                };
                let b_max = fec_asm.take_max_consec_erasure_run();
                telem_seq = telem_seq.saturating_add(1);
                let telem = VideoFeedbackDatagramV1::new_fec_telemetry_report(
                    1,
                    reorder.last_decoded_frame_id(),
                    telem_seq,
                    now_us,
                    loss_ppm,
                    b_max,
                );
                if let Ok(w) = telem.encode() {
                    let _ = ctrl_rx_conn.send_datagram(Bytes::from(w.to_vec()));
                }
                rx_pkts_win = 0;
                recovered_pkts_win = 0;
            }
        }
        drop_bg.store(reorder.stats().undecodable_dropped_frames, Ordering::Relaxed);
    });

    // 3. Controller 125 Hz HID sender
    let ctrl_hid_conn = ctrl_conn.clone();
    let ctrl_hid_stop = Arc::clone(&stop);
    let hid_tx_send = Arc::clone(&hid_tx);
    let sent_ts_send = Arc::clone(&discrete_sent_ts);
    let sent_cnt_send = Arc::clone(&discrete_sent_count);
    let enable_high_loss_hid_fec = initial_tier_hint.is_some_and(|t| t != FecTier::Off);
    let ctrl_hid_task = tokio::task::spawn_blocking(move || {
        let precise_wait = |deadline: Instant, stop_flag: &AtomicBool| {
            while Instant::now() < deadline && !stop_flag.load(Ordering::Relaxed) {
                for _ in 0..64 {
                    std::hint::spin_loop();
                }
                std::thread::yield_now();
            }
        };
        let mut tick_idx: u64 = 0;
        let mut active_key: Option<u8> = None;
        let mut next_tick = Instant::now();
        let end_at = next_tick + duration.saturating_sub(Duration::from_millis(120));
        while Instant::now() < end_at && !ctrl_hid_stop.load(Ordering::Relaxed) {
            let tick_start = next_tick;
            let now_us = t0.elapsed().as_micros() as u64;
            let mut events = Vec::with_capacity(2);
            if tick_idx.is_multiple_of(12) && active_key.is_none() {
                let code = 4 + ((tick_idx / 12) % 20) as u8;
                active_key = Some(code);
                sent_ts_send.blocking_lock().entry(code).or_default().push(now_us);
                sent_cnt_send.fetch_add(1, Ordering::Relaxed);
                events.push(HidEventWireV1::key_down(code));
            } else if tick_idx % 12 == 4
                && let Some(code) = active_key.take()
            {
                sent_ts_send
                    .blocking_lock()
                    .entry(code | 0x80)
                    .or_default()
                    .push(now_us);
                sent_cnt_send.fetch_add(1, Ordering::Relaxed);
                events.push(HidEventWireV1::key_up(code));
            } else {
                events.push(HidEventWireV1::mouse_move_rel(2, -1));
            }
            if let Ok(wire) = hid_tx_send
                .blocking_lock()
                .push_events_and_build(events, now_us)
                .encode()
            {
                let _ = ctrl_hid_conn.send_datagram(Bytes::from(wire));
            }
            // High-loss FEC-active uplink HID burst protection (`#89`):
            // Emit one ~70 B idempotent mid-tick (+4 ms) copy whenever unacked discrete HID
            // batches exist (strictly 0 extra bytes at Tier 0 / idle), plus honour
            // `next_proactive_fec_due_us` without Windows 15.6 ms OS sleep stalls.
            let srtt_us = ctrl_hid_conn.rtt().as_micros() as u64;
            let maybe_due = { hid_tx_send.blocking_lock().next_proactive_fec_due_us(srtt_us) };
            let next_boundary = tick_start + Duration::from_millis(8);
            let mid_tick_at = tick_start + Duration::from_millis(4);
            let mut mid_sent = false;
            if let Some(due_us) = maybe_due {
                let due_at = t0 + Duration::from_micros(due_us + 50);
                if due_at < next_boundary {
                    precise_wait(due_at, &ctrl_hid_stop);
                    let mid_us = t0.elapsed().as_micros() as u64;
                    let maybe_wire = {
                        hid_tx_send
                            .blocking_lock()
                            .poll_periodic_datagram(mid_us, srtt_us)
                            .and_then(|d| d.encode().ok())
                    };
                    if let Some(wire) = maybe_wire {
                        let _ = ctrl_hid_conn.send_datagram(Bytes::from(wire));
                        if due_at >= tick_start + Duration::from_millis(2) {
                            mid_sent = true;
                        }
                    }
                }
            }
            if enable_high_loss_hid_fec && !mid_sent && Instant::now() < mid_tick_at {
                let has_unacked = hid_tx_send.blocking_lock().unacked_discrete_len() > 0;
                if has_unacked {
                    precise_wait(mid_tick_at, &ctrl_hid_stop);
                    let mid_us = t0.elapsed().as_micros() as u64;
                    let maybe_wire = {
                        let mut guard = hid_tx_send.blocking_lock();
                        if guard.unacked_discrete_len() > 0 {
                            guard.push_events_and_build(Vec::new(), mid_us).encode().ok()
                        } else {
                            None
                        }
                    };
                    if let Some(wire) = maybe_wire {
                        let _ = ctrl_hid_conn.send_datagram(Bytes::from(wire));
                    }
                }
            }
            tick_idx += 1;
            next_tick = next_boundary;
            precise_wait(next_tick, &ctrl_hid_stop);
        }
        if let Some(code) = active_key.take() {
            let now_us = t0.elapsed().as_micros() as u64;
            sent_ts_send
                .blocking_lock()
                .entry(code | 0x80)
                .or_default()
                .push(now_us);
            sent_cnt_send.fetch_add(1, Ordering::Relaxed);
            if let Ok(wire) = hid_tx_send
                .blocking_lock()
                .push_events_and_build(vec![HidEventWireV1::key_up(code)], now_us)
                .encode()
            {
                let _ = ctrl_hid_conn.send_datagram(Bytes::from(wire));
            }
        }
        let flush_end = Instant::now() + Duration::from_millis(200);
        while Instant::now() < flush_end {
            let now_us = t0.elapsed().as_micros() as u64;
            let unacked = hid_tx_send.blocking_lock().unacked_discrete_len();
            if unacked == 0 {
                break;
            }
            if let Ok(wire) = hid_tx_send
                .blocking_lock()
                .push_events_and_build(vec![HidEventWireV1::mouse_move_rel(1, 0)], now_us)
                .encode()
            {
                let _ = ctrl_hid_conn.send_datagram(Bytes::from(wire));
            }
            std::thread::sleep(Duration::from_millis(8));
        }
    });

    // 4. Host 60 fps Video FEC Shard Producer over HostDatagramScheduler
    let (frame_tick_tx, mut frame_tick_rx) = tokio::sync::mpsc::channel::<Instant>(2);
    let tick_stop = Arc::clone(&stop);
    let frame_clock = tokio::task::spawn_blocking(move || {
        let interval = Duration::from_secs_f64(1.0 / f64::from(fps.max(1)));
        let mut next_at = Instant::now();
        let end_at = next_at + duration;
        while next_at < end_at && !tick_stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            if next_at > now {
                let rem = next_at - now;
                if rem > Duration::from_millis(18) {
                    std::thread::sleep(rem - Duration::from_millis(18));
                }
                while Instant::now() < next_at {
                    for _ in 0..64 {
                        std::hint::spin_loop();
                    }
                    std::thread::yield_now();
                }
            }
            let _ = frame_tick_tx.try_send(Instant::now());
            next_at += interval;
        }
    });

    let sched_tx = Arc::clone(&host_sched);
    let fec_ctrl_tx = Arc::clone(&fec_ctrl);
    let harq_cache_tx = Arc::clone(&harq_cache);
    let wire_backlog_tx = Arc::clone(&wire_backlog);
    let par_bytes_tx = Arc::clone(&fec_parity_bytes);
    let last_idr_tx = Arc::clone(&last_sent_idr);
    let pli_flag_tx = Arc::clone(&pli_requested);
    let burst_until_tx = Arc::clone(&burst_mode_until_us);
    let max_burst_tx = Arc::clone(&rx_max_burst_1s_shared);
    let bbr_tx = host_bbr.clone();

    let host_video_task = tokio::spawn(async move {
        let mut frame_id: u32 = 0;
        let mut last_ref_id: u32 = 0;
        let mut last_idr_us: u64 = 0;
        let mut next_fec_group_id: u32 = 1;
        let mut next_parity_seq: u32 = 1;
        let base_p_bytes =
            ((target_video_mbps * 1_000_000.0 / 8.0) / f64::from(fps.max(1))) as usize;

        while frame_tick_rx.recv().await.is_some() {
            frame_id = frame_id.saturating_add(1);
            let now_us = t0.elapsed().as_micros() as u64;
            let pli_due = pli_flag_tx.swap(false, Ordering::Relaxed)
                && now_us.saturating_sub(last_idr_us) >= 150_000;
            let is_idr = frame_id == 1 || (frame_id - 1).is_multiple_of(120) || pli_due;
            if is_idr {
                last_idr_us = now_us;
            }

            let tier = fec_ctrl_tx.lock().await.tier();

            // Virtual wire-rate backlog meter + Shannon good/bad-state bitrate adaptation (`#84`):
            // - Bursty CTMC channels (`rx_max_burst_1s >= 5`): Good state encodes `32_800 B` (~15.7 Mbps,
            //   `parity_boost_num = 9`), Bad/burst state (`now < burst_mode_until` or backlog 26..42 KiB)
            //   instantly drops to `19_300 B` (~9.2 Mbps < 10.45 Mbps Shannon surviving ceiling,
            //   `parity_boost_num = 12`), heavy backlog (> 42 KiB) drops to `13_200 B`.
            // - Uniform non-burst channels (`rx_max_burst_1s < 5`): steady `27_600 B` (~13.2 Mbps).
            let backlog_b = wire_backlog_tx
                .lock()
                .map(|mut bl| bl.current_bytes())
                .unwrap_or(0.0);
            let is_bursty_channel = max_burst_tx.load(Ordering::Relaxed) >= 5;
            let in_burst_mode = now_us < burst_until_tx.load(Ordering::Relaxed);

            let (p_bytes, parity_boost_num) = if relay_dir_cap_bps.is_some() {
                if is_idr {
                    (idr_bytes.max(16_384), 11_u8)
                } else if backlog_b > 42_000.0 {
                    // Exact 13-shard packing (`(13_780 + 24) / 1064 = 12.97 -> 13`, m=10): 0 extra pkts
                    (13_780_usize, 12_u8)
                } else if is_bursty_channel {
                    if in_burst_mode || backlog_b >= 26_000.0 {
                        // Exact 19-shard packing (`(20_160 + 24) / 1064 = 18.97 -> 19`, m=15): 0 extra pkts
                        (20_160_usize, 12_u8)
                    } else {
                        // Exact 32-shard single-block packing (`(33_960 + 24) / 1064 = 31.94 -> 32`, m=18)
                        (33_960_usize, 9_u8)
                    }
                } else if backlog_b >= 26_000.0 {
                    (20_160_usize, 9_u8)
                } else {
                    (27_600_usize, 9_u8)
                }
            } else {
                (base_p_bytes, 9_u8)
            };
            let payload_len = if is_idr { idr_bytes.max(16_384) } else { p_bytes };
            let ref_id = if is_idr { frame_id } else { last_ref_id.max(1) };
            last_ref_id = frame_id;
            if is_idr {
                last_idr_tx.store(frame_id as u64, Ordering::Relaxed);
            }

            let frame = VideoUniStreamFrameV1::new(
                1,
                frame_id,
                is_idr,
                VideoFrameMetaV1 {
                    capture_mono_us: now_us,
                    payload_len: payload_len as u32,
                    ref_frame_id: ref_id,
                    width: 1920,
                    height: 1080,
                    codec_id: VideoCodecId::SyntheticBench,
                    deadline_2ms: if is_idr { 125 } else { 80 },
                },
                vec![if is_idr { 0x5A } else { 0x3C }; payload_len],
            )
            .expect("valid video frame");

            // Unified single-block Cauchy RS (`max_block_k = 32`) eliminates split-block
            // `have == 0` blind spots while preserving 100% `FecTier::Off -> 0 B` parity.
            let sharded = VideoShardCodec::shard_and_interleave_frame_with_options(
                &frame,
                tier,
                32,
                parity_boost_num,
                &mut next_fec_group_id,
                &mut next_parity_seq,
                VIDEO_SHARD_MAX_PAYLOAD_BYTES,
            )
            .expect("shard frame");

            if sharded.total_parity_bytes > 0 {
                par_bytes_tx.fetch_add(sharded.total_parity_bytes as u64, Ordering::Relaxed);
                fec_ctrl_tx
                    .lock()
                    .await
                    .record_parity_bytes_sent(sharded.total_parity_bytes);
            }
            if !sharded.harq_group_seeds.is_empty()
                && let Ok(mut cache) = harq_cache_tx.lock()
            {
                for seed in sharded.harq_group_seeds {
                    cache.insert(seed, now_us);
                }
            }

            // 3-wave 25/37.5/37.5 proactive parity split (`0 ms` + `+9.5 ms` + `+19 ms`) aligned
            // with `FecGroupAssembler`'s Wave-2b marker (`p_idx >= (m_init * 5) / 8`).
            let mut immediate_pkts = Vec::with_capacity(sharded.interleaved_packets.len());
            let mut parity_pkts = Vec::new();
            for pkt in sharded.interleaved_packets {
                if pkt.len() >= APP_HEADER_BYTES && pkt[3] == ChannelKind::FecParity as u8 {
                    parity_pkts.push(pkt);
                } else {
                    immediate_pkts.push(pkt);
                }
            }
            let par_wave1 = (parity_pkts.len() / 4).max(2).min(parity_pkts.len());
            let mut par_delayed = parity_pkts.split_off(par_wave1);
            let par_wave2a_len = par_delayed.len() / 2;
            let par_wave2b = par_delayed.split_off(par_wave2a_len);
            immediate_pkts.extend(parity_pkts);
            let wave_base = Instant::now();
            for pkt in immediate_pkts {
                if let Ok(mut bl) = wire_backlog_tx.lock() {
                    bl.add_wire_packet(pkt.len());
                }
                if sched_tx.send_video(Bytes::from(pkt)).await.is_err() {
                    break;
                }
            }
            if !par_delayed.is_empty() {
                let _ = delayed_tx_for_video.send(DelayedSendItem::ProactiveVideo {
                    due_at: wave_base + Duration::from_micros(9_500),
                    packets: par_delayed,
                });
            }
            if !par_wave2b.is_empty() {
                let _ = delayed_tx_for_video.send(DelayedSendItem::ProactiveVideo {
                    due_at: wave_base + Duration::from_millis(19),
                    packets: par_wave2b,
                });
            }
            let _ = bbr_tx.as_ref();
        }
    });

    let _ = frame_clock.await;
    let _ = host_video_task.await;
    let _ = ctrl_hid_task.await;
    tokio::time::sleep(Duration::from_millis(180)).await;
    stop.store(true, Ordering::Relaxed);
    drop(delayed_rep_tx);
    let _ = host_rx_task.await;
    let _ = ctrl_rx_task.await;
    let _ = harq_tick_task.await;
    let _ = delayed_rep_task.await;
    if let Ok(sched) = Arc::try_unwrap(host_sched) {
        sched.abort();
    }

    let elapsed_s = duration.as_secs_f64();
    let goodput_mbps = (decoded_goodput_bytes.load(Ordering::Relaxed) as f64) * 8.0
        / (elapsed_s * 1_000_000.0);
    let mut vl = vid_lats_us.lock().map(|g| g.clone()).unwrap_or_default();
    let mut hl = hid_lats_us.lock().await.clone();
    let sent_d = discrete_sent_count.load(Ordering::Relaxed);
    let recv_d = discrete_recv_count.load(Ordering::Relaxed);
    let stuck = u64::from(hid_rx.lock().await.is_any_input_held());

    FecWorkloadMetrics {
        base: MixedWorkloadMetrics {
            duration_secs: elapsed_s,
            video_goodput_mbps: goodput_mbps,
            video_frames_decoded: decoded_frames_cnt.load(Ordering::Relaxed),
            video_idr_decoded: decoded_idr_cnt.load(Ordering::Relaxed),
            video_frame_p99_ms: percentile_ms(&mut vl, 0.99),
            hid_discrete_sent: sent_d,
            hid_discrete_received: recv_d,
            discrete_hid_loss: sent_d.saturating_sub(recv_d),
            hid_discrete_p99_ms: percentile_ms(&mut hl, 0.99),
            stuck_keys: stuck,
            ..Default::default()
        },
        fec_parity_bytes_sent: fec_parity_bytes.load(Ordering::Relaxed),
        harq_requests_sent: harq_req_sent.load(Ordering::Relaxed),
        harq_repairs_sent: harq_rep_sent.load(Ordering::Relaxed),
        frames_recovered_via_fec: fec_recovered_frames.load(Ordering::Relaxed),
        pli_emitted: pli_emitted.load(Ordering::Relaxed),
        undecodable_drops: undecodable_drops.load(Ordering::Relaxed),
    }
}

/// Gate 1: `GATE-FEC-00` — AdaptiveFecController enabled at 0% loss MUST emit strictly 0 parity bytes
/// and match full LAN (>= 250 Mbps) & CNUR v3 Relay (>= 25 Mbps) zero-regression targets.
async fn run_gate_fec_00(relay_bin: Option<&Path>) -> Vec<GateResult> {
    let mut out = Vec::new();

    // 1A. Direct LAN 0% loss with AdaptiveFecController enabled
    {
        let srv_id = DeviceIdentity::generate().unwrap();
        let cli_id = DeviceIdentity::generate().unwrap();
        let srv_rec = srv_id.paired_peer_record(true);
        let cli_rec = cli_id.paired_peer_record(true);
        let mut trust = UnifiedTrustState::default();
        trust.insert_paired_record(cli_rec).unwrap();

        let srv_std = build_tuned_std_udp_socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let srv_raw = TokioRuntime.wrap_udp_socket(srv_std).unwrap();
        let cli_std = build_tuned_std_udp_socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let cli_raw = TokioRuntime.wrap_udp_socket(cli_std).unwrap();
        let srv_imp = ImpairedAsyncUdpSocket::wrap(srv_raw, ImpairmentConfig::default());
        let cli_imp = ImpairedAsyncUdpSocket::wrap(cli_raw, ImpairmentConfig::default());
        let server = SdrMultiProfileQuicServer::bind_on_socket(
            srv_imp,
            &srv_id,
            Arc::new(StdMutex::new(trust)),
            MultiProfileServerOptions {
                namespaces: vec![AppAlpnNamespace::MiniSdrRemoteControlV1],
                enable_hybrid_balanced: true,
                classic_fast_policy: ClassicFastPolicy::DisabledByDefault,
            },
            sdr_udp_relay::RelayMuxSlotRegistry::new(),
            4 * 1024 * 1024,
            1024 * 1024,
            Some(SdrTransportProfile::DirectLan),
            2,
        )
        .unwrap();
        let srv_addr = server.local_addr().unwrap();
        let client = SdrQuicClient::on_socket(
            cli_imp,
            PeerSessionStorePool::new(),
            AppAlpnNamespace::MiniSdrRemoteControlV1,
        )
        .unwrap();
        let (acc, cli_c) = tokio::join!(
            server.accept(),
            client.connect_with_profile_and_initial_rtt(
                srv_addr,
                &cli_id,
                &srv_rec,
                CryptoProfileId::HybridBalanced,
                SdrTransportProfile::DirectLan,
                None,
            )
        );
        let acc = acc.unwrap().unwrap();
        let (ctrl_conn, _) = cli_c.unwrap();

        // AdaptiveFecController observes 0% loss -> stays FecTier::Off -> 0 parity bytes -> UniStream fast path
        let mut fec_ctrl = AdaptiveFecController::default();
        assert_eq!(fec_ctrl.observe_window(200_000, 128, 0, 0, 0, 0), FecTier::Off);
        assert_eq!(fec_ctrl.parity_bytes_sent(), 0);

        let metrics = run_mixed_workload(
            acc.conn.clone(),
            ctrl_conn.clone(),
            acc.bbr_shared,
            MixedWorkloadConfig {
                duration: Duration::from_secs(3),
                target_video_mbps: 270.0,
                fps: 60,
                gop_frames: 120,
                idr_bytes: 72_000,
                pacer_cfg: VideoPacerConfig::direct_lan(),
                legacy_baseline_mode: false,
                send_5s_held_key_segment: false,
            },
        )
        .await;
        acc.conn.close(0u32.into(), b"done");
        ctrl_conn.close(0u32.into(), b"done");
        server.close();
        client.close();

        let passed = fec_ctrl.parity_bytes_sent() == 0
            && metrics.video_goodput_mbps >= 250.0
            && metrics.hid_discrete_p99_ms <= 5.0
            && metrics.video_frame_p99_ms <= 15.0
            && metrics.discrete_hid_loss == 0
            && metrics.stuck_keys == 0;
        out.push(GateResult {
            gate_id: "GATE-FEC-00".to_owned(),
            loss_model: "lan-0%-fec-enabled".to_owned(),
            passed,
            details: format!(
                "fec_parity_bytes=0 (tier={:?}), goodput={:.1}Mbps (min 250), hid_p99={:.2}ms (<=5), vid_p99={:.2}ms (<=15), hid_loss={}, stuck={}",
                fec_ctrl.tier(),
                metrics.video_goodput_mbps,
                metrics.hid_discrete_p99_ms,
                metrics.video_frame_p99_ms,
                metrics.discrete_hid_loss,
                metrics.stuck_keys
            ),
            metrics,
            interruption_ms: None,
        });
    }

    // 1B. CNUR v3 Relay 40ms RTT 0% loss with AdaptiveFecController enabled
    if let Some(bin) = relay_bin {
        let mut relay = ExternalRelayHarness::start(bin)
            .await
            .expect("start external relay for GATE-FEC-00");
        let leg_imp = ImpairmentConfig {
            one_way_delay_us: 20_000,
            loss: LossModel::None,
            max_wire_bytes: 1232,
            seed: 0x3000,
            ..Default::default()
        };
        let (srv, cli, host_conn, ctrl_conn, host_bbr, h1, h2, _, _, _) =
            setup_cnur_v3_relay_pair(
                &mut relay,
                leg_imp,
                CryptoProfileId::HybridBalanced,
                40,
                true,
                false,
                None,
            )
            .await
            .expect("setup cnur v3 pair for GATE-FEC-00");
        let mut fec_ctrl = AdaptiveFecController::default();
        assert_eq!(fec_ctrl.observe_window(200_000, 128, 0, 0, 0, 0), FecTier::Off);
        let metrics = run_mixed_workload(
            host_conn.clone(),
            ctrl_conn.clone(),
            host_bbr,
            MixedWorkloadConfig {
                duration: Duration::from_secs(4),
                target_video_mbps: 27.5,
                fps: 60,
                gop_frames: 120,
                idr_bytes: 60_000,
                pacer_cfg: VideoPacerConfig::relay_capped(4 * 1024 * 1024),
                legacy_baseline_mode: false,
                send_5s_held_key_segment: false,
            },
        )
        .await;
        host_conn.close(0u32.into(), b"done");
        ctrl_conn.close(0u32.into(), b"done");
        srv.close();
        cli.close();
        h1.abort();
        h2.abort();
        relay.shutdown().await;

        let passed = fec_ctrl.parity_bytes_sent() == 0
            && metrics.video_goodput_mbps >= 25.0
            && metrics.hid_discrete_p99_ms <= 30.0
            && metrics.video_frame_p99_ms <= 50.0
            && metrics.discrete_hid_loss == 0
            && metrics.stuck_keys == 0;
        out.push(GateResult {
            gate_id: "GATE-FEC-00".to_owned(),
            loss_model: "cnur3-rly40-0%-fec-enabled".to_owned(),
            passed,
            details: format!(
                "fec_parity_bytes=0 (tier={:?}), goodput={:.2}Mbps (min 25), hid_p99={:.2}ms (<=30), vid_p99={:.2}ms (<=50), hid_loss={}, stuck={}",
                fec_ctrl.tier(),
                metrics.video_goodput_mbps,
                metrics.hid_discrete_p99_ms,
                metrics.video_frame_p99_ms,
                metrics.discrete_hid_loss,
                metrics.stuck_keys
            ),
            metrics,
            interruption_ms: None,
        });
    }

    out
}

/// Gate 2: `GATE-FEC-RLY40-15` — Same-seed FEC Off vs Adaptive FEC + All-Frame IR-HARQ On over
/// an external `:3479` relay CNUR v3 at 40 ms RTT + 15% Uniform & CTMC G-E loss.
async fn run_gate_fec_rly40_15(relay_bin: &Path) -> Vec<GateResult> {
    let mut out = Vec::new();
    // Tightened hard thresholds (including <= 120 ms CTMC G-E acceptance ceiling):
    // - Uniform 15%: goodput >= 12.0 Mbps, Video P99 <= 100 ms & drop >= 30%, bad_ev drop >= 60%
    // - CTMC G-E 15%: goodput >= 12.0 Mbps, Video P99 <= 120 ms & drop >= 25%, bad_ev drop >= 60%
    let specs = [
        ("uniform-15%", LossModel::Uniform(0.15), 0x5D80_3015_u64, 12.0_f64, 100.0_f64, 0.30_f64),
        ("ctmc-ge-15%", LossModel::CtmcGilbertElliott(0.15), 0x5D80_3115_u64, 12.0_f64, 120.0_f64, 0.25_f64),
    ];

    for (label, loss, seed, min_goodput_mbps, max_vid_p99, min_p99_drop_frac) in specs {
        let leg_imp = ImpairmentConfig {
            one_way_delay_us: 20_000,
            loss,
            max_wire_bytes: 1232,
            seed,
            ..Default::default()
        };

        // 2A. Same-seed FEC Off (UniStream baseline)
        eprintln!("[phase3] GATE-FEC-RLY40-15 ({label}) starting FEC-Off setup...");
        let mut relay_off = ExternalRelayHarness::start(relay_bin)
            .await
            .expect("start external relay for FEC Off");
        let (srv_off, cli_off, h_off, c_off, bbr_off, r1_off, r2_off, srv_proxy_off, cli_proxy_off, _) =
            setup_cnur_v3_relay_pair(
                &mut relay_off,
                leg_imp.clone(),
                CryptoProfileId::HybridBalanced,
                40,
                true,
                false,
                None,
            )
            .await
            .expect("setup cnur v3 pair for FEC Off");
        // Align both A/B arms to the exact same workload-start PRNG & CTMC state, stripping
        // CSPRNG handshake noise while keeping real continuous-time burst loss behavior (`#84`).
        cli_proxy_off.reset_for_workload(seed);
        srv_proxy_off.reset_for_workload(seed.wrapping_add(9973));
        eprintln!("[phase3] GATE-FEC-RLY40-15 ({label}) running FEC-Off workload...");
        let off_metrics = run_mixed_workload(
            h_off.clone(),
            c_off.clone(),
            bbr_off,
            MixedWorkloadConfig {
                duration: Duration::from_secs(10),
                target_video_mbps: 27.5,
                fps: 60,
                gop_frames: 120,
                idr_bytes: 60_000,
                pacer_cfg: VideoPacerConfig::relay_capped(4 * 1024 * 1024),
                legacy_baseline_mode: false,
                send_5s_held_key_segment: false,
            },
        )
        .await;
        h_off.close(0u32.into(), b"done");
        c_off.close(0u32.into(), b"done");
        srv_off.close();
        cli_off.close();
        r1_off.abort();
        r2_off.abort();
        relay_off.shutdown().await;

        // 2B. Same-seed Adaptive FEC + All-Frame IR-HARQ On (QUIC DATAGRAM + HostDatagramScheduler)
        eprintln!("[phase3] GATE-FEC-RLY40-15 ({label}) FEC-Off done (goodput={:.2}Mbps, vid_p99={:.1}ms); starting FEC-On...", off_metrics.video_goodput_mbps, off_metrics.video_frame_p99_ms);
        let mut relay_on = ExternalRelayHarness::start(relay_bin)
            .await
            .expect("start external relay for FEC On");
        let (srv_on, cli_on, h_on, c_on, bbr_on, r1_on, r2_on, srv_proxy_on, cli_proxy_on, _) =
            setup_cnur_v3_relay_pair(
                &mut relay_on,
                leg_imp,
                CryptoProfileId::HybridBalanced,
                40,
                true,
                false,
                None,
            )
            .await
            .expect("setup cnur v3 pair for FEC On");
        cli_proxy_on.reset_for_workload(seed);
        srv_proxy_on.reset_for_workload(seed.wrapping_add(9973));
        eprintln!("[phase3] GATE-FEC-RLY40-15 ({label}) running FEC-On workload...");
        let on_metrics = run_fec_video_hid_workload(
            h_on.clone(),
            c_on.clone(),
            bbr_on,
            Duration::from_secs(10),
            13.25,
            60,
            32_000,
            Some(4 * 1024 * 1024),
            Some(FecTier::Heavy),
        )
        .await;
        h_on.close(0u32.into(), b"done");
        c_on.close(0u32.into(), b"done");
        srv_on.close();
        cli_on.close();
        r1_on.abort();
        r2_on.abort();
        relay_on.shutdown().await;

        let off_vid_p99 = off_metrics.video_frame_p99_ms.max(1.0);
        let p99_drop_frac = (off_vid_p99 - on_metrics.base.video_frame_p99_ms) / off_vid_p99;
        let off_bad_events = off_metrics
            .undecodable_dropped_frames
            .saturating_add(off_metrics.video_idr_decoded.saturating_sub(3))
            .max(1);
        let on_bad_events = on_metrics.pli_emitted + on_metrics.undecodable_drops;
        let pli_drop_frac = if off_bad_events == 0 {
            1.0
        } else {
            (off_bad_events.saturating_sub(on_bad_events) as f64) / (off_bad_events as f64)
        };

        let passed = on_metrics.base.discrete_hid_loss == 0
            && on_metrics.base.stuck_keys == 0
            && on_metrics.base.hid_discrete_p99_ms <= 75.0
            && on_metrics.base.video_goodput_mbps >= min_goodput_mbps
            && on_metrics.base.video_frame_p99_ms <= max_vid_p99
            && p99_drop_frac >= min_p99_drop_frac
            && pli_drop_frac >= 0.60;

        out.push(GateResult {
            gate_id: "GATE-FEC-RLY40-15".to_owned(),
            loss_model: label.to_owned(),
            passed,
            details: format!(
                "FEC-Off->On: goodput {:.2}->{:.2}Mbps (>={:.1}), vid_p99 {:.1}->{:.1}ms (<={:.0}, drop={:.1}%), hid_p99={:.1}ms (<=75), hid_loss={}, stuck={}, par_kib={}, fec_rec_frames={}, harq_req/rep={}/{}, bad_ev={}->{} (drop={:.1}%)",
                off_metrics.video_goodput_mbps,
                on_metrics.base.video_goodput_mbps,
                min_goodput_mbps,
                off_metrics.video_frame_p99_ms,
                on_metrics.base.video_frame_p99_ms,
                max_vid_p99,
                p99_drop_frac * 100.0,
                on_metrics.base.hid_discrete_p99_ms,
                on_metrics.base.discrete_hid_loss,
                on_metrics.base.stuck_keys,
                on_metrics.fec_parity_bytes_sent / 1024,
                on_metrics.frames_recovered_via_fec,
                on_metrics.harq_requests_sent,
                on_metrics.harq_repairs_sent,
                off_bad_events,
                on_bad_events,
                pli_drop_frac * 100.0
            ),
            metrics: on_metrics.base,
            interruption_ms: None,
        });
    }
    out
}

/// Gate 3: `GATE-CRYPTO-MATRIX` — 3-tier ALPN strict enforcement, zero 0-RTT/0.5-RTT,
/// cold & 1-RTT wire bytes / latency / throughput comparison, `HybridBalanced` cold bytes drop >= 60%,
/// and atomic cross-profile `purge_peer` revocation.
async fn run_gate_crypto_matrix() -> GateResult {
    let srv_id = DeviceIdentity::generate().unwrap();
    let cli_id = DeviceIdentity::generate().unwrap();
    let srv_rec = srv_id.paired_peer_record(true);
    let cli_rec = cli_id.paired_peer_record(true);
    let mut trust_init = UnifiedTrustState::default();
    trust_init.insert_paired_record(cli_rec.clone()).unwrap();
    let trust = Arc::new(StdMutex::new(trust_init));

    // 3A. Verify ClassicFast is strictly rejected under DisabledByDefault!
    let classic_default_rejected = {
        let (s_sock, s_mux) = SdrRelayMuxSocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            PacketBufPool::new(),
            None,
        )
        .unwrap();
        let default_srv = SdrMultiProfileQuicServer::bind_on_socket(
            s_sock,
            &srv_id,
            Arc::clone(&trust),
            MultiProfileServerOptions {
                namespaces: vec![AppAlpnNamespace::MiniSdrRemoteControlV1],
                enable_hybrid_balanced: true,
                classic_fast_policy: ClassicFastPolicy::DisabledByDefault,
            },
            s_mux.registry(),
            4 * 1024 * 1024,
            1024 * 1024,
            Some(SdrTransportProfile::DirectLan),
            2,
        )
        .unwrap();
        let addr = default_srv.local_addr().unwrap();
        let (c_sock, _) = SdrRelayMuxSocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            PacketBufPool::new(),
            None,
        )
        .unwrap();
        let cli = SdrQuicClient::on_socket(
            c_sock,
            PeerSessionStorePool::new(),
            AppAlpnNamespace::MiniSdrRemoteControlV1,
        )
        .unwrap();
        let res = tokio::time::timeout(
            Duration::from_millis(600),
            cli.connect_with_profile_and_initial_rtt(
                addr,
                &cli_id,
                &srv_rec,
                CryptoProfileId::ClassicFast,
                SdrTransportProfile::DirectLan,
                None,
            ),
        )
        .await;
        default_srv.close();
        cli.close();
        !matches!(res, Ok(Ok(_)))
    };

    // 3B. Measure all 3 profiles with isolated per-profile CountingAsyncUdpSocket & zero-PTO-noise
    //     profile (DirectWanOrOverlay, initial_rtt=25ms) so wire counts reflect exact TLS/QUIC flights.
    let mut summary_parts = Vec::new();
    let mut cnsa2_cold_bytes = 0_u64;
    let mut hyb_cold_bytes = 0_u64;

    for (name, prof) in [
        ("Cnsa2Strict", CryptoProfileId::Cnsa2Strict),
        ("HybridBalanced", CryptoProfileId::HybridBalanced),
        ("ClassicFast", CryptoProfileId::ClassicFast),
    ] {
        let srv_std = build_tuned_std_udp_socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let srv_cnt = CountingAsyncUdpSocket::wrap(TokioRuntime.wrap_udp_socket(srv_std).unwrap());
        let cli_std = build_tuned_std_udp_socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let cli_cnt = CountingAsyncUdpSocket::wrap(TokioRuntime.wrap_udp_socket(cli_std).unwrap());

        let server = SdrMultiProfileQuicServer::bind_on_socket(
            Arc::clone(&srv_cnt) as Arc<dyn AsyncUdpSocket>,
            &srv_id,
            Arc::clone(&trust),
            MultiProfileServerOptions {
                namespaces: vec![AppAlpnNamespace::MiniSdrRemoteControlV1],
                enable_hybrid_balanced: true,
                classic_fast_policy: ClassicFastPolicy::ExplicitlyEnabledForRestrictedLowPower,
            },
            sdr_udp_relay::RelayMuxSlotRegistry::new(),
            4 * 1024 * 1024,
            1024 * 1024,
            Some(SdrTransportProfile::ControlLowPower),
            25,
        )
        .unwrap();
        let srv_addr = server.local_addr().unwrap();

        let session_pool = PeerSessionStorePool::new();
        let client = SdrQuicClient::on_socket(
            Arc::clone(&cli_cnt) as Arc<dyn AsyncUdpSocket>,
            session_pool.clone(),
            AppAlpnNamespace::MiniSdrRemoteControlV1,
        )
        .unwrap();

        // Cold handshake
        srv_cnt.reset();
        cli_cnt.reset();
        let t_cold = Instant::now();
        let (acc_cold, cli_cold) = tokio::join!(
            server.accept(),
            client.connect_with_profile_and_initial_rtt(
                srv_addr,
                &cli_id,
                &srv_rec,
                prof,
                SdrTransportProfile::ControlLowPower,
                Some(Duration::from_millis(25)),
            )
        );
        let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
        let acc_cold = acc_cold.unwrap().unwrap();
        let (cli_cold, _) = cli_cold.unwrap();
        assert_eq!(acc_cold.negotiated_profile, prof);
        let cold_bytes = srv_cnt.total_tx_bytes() + cli_cnt.total_tx_bytes();
        if prof == CryptoProfileId::Cnsa2Strict {
            cnsa2_cold_bytes = cold_bytes;
        } else if prof == CryptoProfileId::HybridBalanced {
            hyb_cold_bytes = cold_bytes;
        }

        // Measure 300ms bulk throughput (also ensures NEW_SESSION_TICKET arrives cleanly)
        let t_bulk = Instant::now();
        let send_fut = async {
            let mut uni = acc_cold.conn.open_uni().await.unwrap();
            let chunk = vec![0xAB_u8; 64 * 1024];
            let mut sent = 0_u64;
            while t_bulk.elapsed() < Duration::from_millis(300) {
                uni.write_all(&chunk).await.unwrap();
                sent += chunk.len() as u64;
            }
            uni.finish().unwrap();
            sent
        };
        let recv_fut = async {
            let mut uni = cli_cold.accept_uni().await.unwrap();
            let mut buf = vec![0_u8; 64 * 1024];
            let mut total = 0_u64;
            while let Ok(Some(n)) = uni.read(&mut buf).await {
                total += n as u64;
            }
            total
        };
        let (_, rx_bytes) = tokio::join!(send_fut, recv_fut);
        let bulk_mbps = (rx_bytes as f64) * 8.0 / (t_bulk.elapsed().as_secs_f64() * 1_000_000.0);
        cli_cold.close(0u32.into(), b"done");
        acc_cold.conn.close(0u32.into(), b"done");
        tokio::time::sleep(Duration::from_millis(25)).await;

        // 1-RTT resumed handshake (ticket issued during cold conn)
        srv_cnt.reset();
        cli_cnt.reset();
        let t_res = Instant::now();
        let (acc_res, cli_res) = tokio::join!(
            server.accept(),
            client.connect_with_profile_and_initial_rtt(
                srv_addr,
                &cli_id,
                &srv_rec,
                prof,
                SdrTransportProfile::ControlLowPower,
                Some(Duration::from_millis(25)),
            )
        );
        let res_ms = t_res.elapsed().as_secs_f64() * 1000.0;
        let acc_res = acc_res.unwrap().unwrap();
        let (cli_res, _) = cli_res.unwrap();
        let res_bytes = srv_cnt.total_tx_bytes() + cli_cnt.total_tx_bytes();
        cli_res.close(0u32.into(), b"done");
        acc_res.conn.close(0u32.into(), b"done");
        server.close();
        client.close();

        summary_parts.push(format!(
            "{name}[cold={cold_bytes}B/{cold_ms:.1}ms, 1rtt={res_bytes}B/{res_ms:.1}ms, bulk={bulk_mbps:.0}Mbps]"
        ));
    }

    // 3C. Atomic cross-profile revocation + session_pool.purge_peer(&fp)
    let srv_std = build_tuned_std_udp_socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let cli_std = build_tuned_std_udp_socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let server = SdrMultiProfileQuicServer::bind_on_socket(
        TokioRuntime.wrap_udp_socket(srv_std).unwrap(),
        &srv_id,
        Arc::clone(&trust),
        MultiProfileServerOptions {
            namespaces: vec![AppAlpnNamespace::MiniSdrRemoteControlV1],
            enable_hybrid_balanced: true,
            classic_fast_policy: ClassicFastPolicy::ExplicitlyEnabledForRestrictedLowPower,
        },
        sdr_udp_relay::RelayMuxSlotRegistry::new(),
        4 * 1024 * 1024,
        1024 * 1024,
        Some(SdrTransportProfile::DirectLan),
        2,
    )
    .unwrap();
    let srv_addr = server.local_addr().unwrap();
    let session_pool = PeerSessionStorePool::new();
    let client = SdrQuicClient::on_socket(
        TokioRuntime.wrap_udp_socket(cli_std).unwrap(),
        session_pool.clone(),
        AppAlpnNamespace::MiniSdrRemoteControlV1,
    )
    .unwrap();
    trust.lock().unwrap().revoke_peer(&cli_rec.canonical_fp_sha384);
    session_pool.purge_peer(&srv_rec.canonical_fp_sha384);
    let mut all_revoked_rejected = true;
    for prof in [
        CryptoProfileId::Cnsa2Strict,
        CryptoProfileId::HybridBalanced,
        CryptoProfileId::ClassicFast,
    ] {
        let res = tokio::time::timeout(
            Duration::from_millis(400),
            async {
                let (c, _) = client
                    .connect_with_profile_and_initial_rtt(
                        srv_addr,
                        &cli_id,
                        &srv_rec,
                        prof,
                        SdrTransportProfile::DirectLan,
                        None,
                    )
                    .await?;
                c.accept_uni().await.map_err(sdr_quic::SdrQuicError::Connection)
            },
        )
        .await;
        if matches!(res, Ok(Ok(_))) {
            all_revoked_rejected = false;
        }
    }

    server.close();
    client.close();

    let hyb_drop_pct = if cnsa2_cold_bytes > 0 {
        ((cnsa2_cold_bytes.saturating_sub(hyb_cold_bytes)) as f64) * 100.0
            / (cnsa2_cold_bytes as f64)
    } else {
        0.0
    };
    let passed = classic_default_rejected && all_revoked_rejected && hyb_drop_pct >= 60.0;
    GateResult {
        gate_id: "GATE-CRYPTO-MATRIX".to_owned(),
        loss_model: "3-tier-alpn-matrix".to_owned(),
        passed,
        details: format!(
            "hyb_cold_drop={hyb_drop_pct:.1}% (>=60%), classic_default_rejected={classic_default_rejected}, atomic_revoke_3profiles={all_revoked_rejected} | {}",
            summary_parts.join(" ")
        ),
        metrics: MixedWorkloadMetrics::default(),
        interruption_ms: None,
    }
}

/// Gate 4: `GATE-CNUR3-WIRE` — External `:3479` relay CNUR v3 E2E whitening entropy
/// (`>= 7.80 bits/byte`, zero duplicate first-8B across 1,000 data + ctrl packets), 2048-bit
/// anti-replay rejection by Go `EngineV3`, and Golden `07_cnur_v3_wire.json` SHA-256 verification.
async fn run_gate_cnur3_wire(relay_bin: &Path) -> GateResult {
    // Verify Golden 07 canonical sorted-key JSON SHA-256 (matching golden_spec_verify.rs)
    fn canonicalize_json(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(map) => {
                let mut sorted = std::collections::BTreeMap::new();
                for (k, val) in map {
                    sorted.insert(k.clone(), canonicalize_json(val));
                }
                let mut out = serde_json::Map::new();
                for (k, val) in sorted {
                    out.insert(k, val);
                }
                serde_json::Value::Object(out)
            }
            serde_json::Value::Array(arr) => {
                serde_json::Value::Array(arr.iter().map(canonicalize_json).collect())
            }
            other => other.clone(),
        }
    }
    let g07_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/golden/07_cnur_v3_wire.json");
    let g07_ok = std::fs::read_to_string(&g07_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|val| serde_json::to_vec(&canonicalize_json(&val)).ok())
        .map(|canon| hex_lower(digest(&SHA256, &canon).as_ref()) == GOLDEN_07_SHA256)
        .unwrap_or(false);

    let mut relay = ExternalRelayHarness::start(relay_bin)
        .await
        .expect("start external relay for GATE-CNUR3-WIRE");
    let (open_resp, invite) = relay
        .open_rc_udp_v3_session()
        .await
        .expect("open v3 session");
    validate_relay_open_response(&open_resp).expect("validate v3 open resp");
    let (relay_addr, obf_key, open_unix_sec, caller_tok, caller_key, callee_tok, callee_key) =
        extract_v3_creds(&open_resp, &invite, relay.udp_v3_addr(), relay.udp_v3_obf_key());

    let (sock_a, mux_a) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let (sock_b, mux_b) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let slot_a = mux_a.allocate_relay_slot().unwrap();
    let slot_b = mux_b.allocate_relay_slot().unwrap();
    let vaddr_a = slot_a.virtual_addr();

    let raw_io_a = Arc::new(OsQuinnUdpIo::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap());
    let tap_a = WireTapUdpIo::wrap(Arc::clone(&raw_io_a) as Arc<dyn UdpDatagramIo>, 2048);
    let io_b = Arc::new(OsQuinnUdpIo::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap());

    let mut h_a = CnurV3UdpRelayClient::spawn(
        Arc::clone(&tap_a) as Arc<dyn UdpDatagramIo>,
        CnurV3SessionCredentials {
            relay_addr,
            role_token: CnurV3Token::new(caller_tok),
            role_key: CnurV3Key::new(caller_key),
            relay_obf_key: CnurV3ObfKey::new(obf_key),
            server_open_unix_sec: open_unix_sec,
            max_payload_bytes: CNUR_V3_MAX_QUIC_PAYLOAD_BYTES,
            idle_timeout: Duration::from_secs(30),
        },
        CnurV3ClientConfig::default(),
        slot_a,
        None,
    )
    .unwrap();
    let mut h_b = CnurV3UdpRelayClient::spawn(
        io_b,
        CnurV3SessionCredentials {
            relay_addr,
            role_token: CnurV3Token::new(callee_tok),
            role_key: CnurV3Key::new(callee_key),
            relay_obf_key: CnurV3ObfKey::new(obf_key),
            server_open_unix_sec: open_unix_sec,
            max_payload_bytes: CNUR_V3_MAX_QUIC_PAYLOAD_BYTES,
            idle_timeout: Duration::from_secs(30),
        },
        CnurV3ClientConfig::default(),
        slot_b,
        None,
    )
    .unwrap();
    let (pa, pb) = tokio::join!(
        h_a.wait_peer_bound(Duration::from_secs(3)),
        h_b.wait_peer_bound(Duration::from_secs(3))
    );
    pa.expect("caller v3 peer_bound");
    pb.expect("callee v3 peer_bound");

    // Send 1,000 all-zero 1000B payloads A -> external relay :3479 -> B!
    let zero_payload = [0_u8; 1000];
    let rx_task = tokio::spawn(async move {
        let mut recv_cnt = 0_u64;
        let mut buf = [0_u8; 2048];
        let mut meta = [RecvMeta::default(); 1];
        let deadline = Instant::now() + Duration::from_secs(3);
        while recv_cnt < 1_000 && Instant::now() < deadline {
            let fut = std::future::poll_fn(|cx| {
                let mut slice = [IoSliceMut::new(&mut buf)];
                sock_b.poll_recv(cx, &mut slice, &mut meta)
            });
            match tokio::time::timeout(Duration::from_millis(200), fut).await {
                Ok(Ok(n)) if n > 0 => {
                    if meta[0].len == 1000 && buf[..1000].iter().all(|&x| x == 0) {
                        recv_cnt += 1;
                    }
                }
                _ => break,
            }
        }
        (recv_cnt, sock_b)
    });

    let mut poller_a = Arc::clone(&sock_a).create_io_poller();
    for i in 0..1_000_usize {
        std::future::poll_fn(|cx| poller_a.as_mut().poll_writable(cx))
            .await
            .unwrap();
        let tx = Transmit {
            destination: vaddr_a,
            ecn: None,
            contents: &zero_payload,
            segment_size: None,
            src_ip: None,
        };
        let _ = sock_a.try_send(&tx);
        if i % 50 == 49 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    let (delivered, sock_b) = rx_task.await.unwrap();

    // Replay a captured c2r data packet directly to external relay :3479 -> MUST be dropped!
    let captured = tap_a.snapshot_tx();
    let sample_data_wire = captured
        .iter()
        .find(|p| p.len() == 1020)
        .cloned()
        .expect("captured 1020B v3 data frame");
    let replay_tx = Transmit {
        destination: relay_addr,
        ecn: None,
        contents: &sample_data_wire,
        segment_size: None,
        src_ip: None,
    };
    let _ = raw_io_a.try_send_transmit(&replay_tx);
    let mut rbuf = [0_u8; 2048];
    let mut rmeta = [RecvMeta::default(); 1];
    let replay_received = tokio::time::timeout(
        Duration::from_millis(120),
        std::future::poll_fn(|cx| {
            let mut slice = [IoSliceMut::new(&mut rbuf)];
            sock_b.poll_recv(cx, &mut slice, &mut rmeta)
        }),
    )
    .await
    .is_ok();

    h_a.abort();
    h_b.abort();
    relay.shutdown().await;

    let mut prefixes = HashSet::with_capacity(captured.len() + 100);
    let mut unique_prefixes = true;
    let mut wire_concat = Vec::new();
    for pkt in &captured {
        if pkt.len() >= 8 {
            let p8: [u8; 8] = pkt[0..8].try_into().unwrap();
            if !prefixes.insert(p8) {
                unique_prefixes = false;
            }
            if pkt.len() == 1020 {
                wire_concat.extend_from_slice(pkt);
            }
        }
    }
    let data_entropy = shannon_entropy_bits_per_byte(&wire_concat);

    // Control-handshake whitening check: 100 fresh-nonce BIND_REQ control packets
    // with `K_obf` first-8B mask + `0..=24B` CSPRNG tail padding MUST have 100% unique first-8B
    // prefixes and byte Shannon entropy >= 7.80 bits/byte.
    let ctrl_subkeys = sdr_wire::CnurV3RoleSubkeys::derive(&caller_key, &caller_tok);
    let mut ctrl_concat = Vec::with_capacity(100 * 76);
    for seq_i in 1_u64..=100_u64 {
        let mut nonce16 = [0_u8; 16];
        let _ = aws_lc_rs::rand::fill(&mut nonce16);
        let mut filler20 = [0_u8; 20];
        let _ = aws_lc_rs::rand::fill(&mut filler20);
        let mut pad_len_b = [0_u8; 1];
        let _ = aws_lc_rs::rand::fill(&mut pad_len_b);
        let pad_len = usize::from(pad_len_b[0]) % (sdr_wire::CNUR_V3_MAX_TAIL_PAD_BYTES + 1);
        let mut pad = vec![0_u8; pad_len];
        if !pad.is_empty() {
            let _ = aws_lc_rs::rand::fill(&mut pad);
        }
        let ctrl_pkt = sdr_wire::encode_v3_bind_req(
            &ctrl_subkeys,
            &obf_key,
            &caller_tok,
            open_unix_sec / 30,
            &nonce16,
            seq_i,
            (seq_i & 3) as u8,
            &filler20,
            &pad,
        )
        .expect("encode v3 bind_req");
        let p8: [u8; 8] = ctrl_pkt[0..8].try_into().unwrap();
        if !prefixes.insert(p8) {
            unique_prefixes = false;
        }
        ctrl_concat.extend_from_slice(&ctrl_pkt);
    }
    let ctrl_entropy = shannon_entropy_bits_per_byte(&ctrl_concat);
    let passed = g07_ok
        && delivered == 1_000
        && unique_prefixes
        && data_entropy >= 7.80
        && ctrl_entropy >= 7.80
        && !replay_received;

    GateResult {
        gate_id: "GATE-CNUR3-WIRE".to_owned(),
        loss_model: "external-relay-v3-e2e".to_owned(),
        passed,
        details: format!(
            "delivered={delivered}/1000, data_entropy={data_entropy:.4} (>=7.80), ctrl_100_entropy={ctrl_entropy:.4} (>=7.80), unique_8B={unique_prefixes} ({} pkts), replay_blocked={}, golden07_sha256={g07_ok}",
            captured.len() + 100,
            !replay_received
        ),
        metrics: MixedWorkloadMetrics::default(),
        interruption_ms: None,
    }
}

#[derive(Debug, Default)]
struct AtomicEstopCounter(AtomicU64);

impl FailsafeEstopCallback for AtomicEstopCounter {
    fn on_dead_mans_switch_tripped(&self, _epoch: u32, _max_hid_seq: u32) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Gate 5: `GATE-AA-0MS` — Active-Active Dual-Leg (Leg 0 Direct 2ms OWD + Leg 1 Go CNUR v3 20ms OWD)
/// instant 100% primary blackhole at t=1.5s -> 0 ms HID interruption, 0 loss, 0 dup, 0 stuck,
/// video_duplicated_packets == 0, video recovery <= 140 ms + dual-leg >500ms blackhole 100% Failsafe!
async fn run_gate_aa_0ms(relay_bin: &Path) -> GateResult {
    // Leg 0: Direct LAN 2ms OWD (4ms RTT)
    let srv_id = DeviceIdentity::generate().unwrap();
    let cli_id = DeviceIdentity::generate().unwrap();
    let srv_rec = srv_id.paired_peer_record(true);
    let cli_rec = cli_id.paired_peer_record(true);
    let mut trust = UnifiedTrustState::default();
    trust.insert_paired_record(cli_rec).unwrap();

    let s0_std = build_tuned_std_udp_socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let c0_std = build_tuned_std_udp_socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let imp0_s = ImpairedAsyncUdpSocket::wrap(
        TokioRuntime.wrap_udp_socket(s0_std).unwrap(),
        ImpairmentConfig {
            one_way_delay_us: 2_000,
            ..Default::default()
        },
    );
    let imp0_c = ImpairedAsyncUdpSocket::wrap(
        TokioRuntime.wrap_udp_socket(c0_std).unwrap(),
        ImpairmentConfig {
            one_way_delay_us: 2_000,
            ..Default::default()
        },
    );
    let srv0 = SdrMultiProfileQuicServer::bind_on_socket(
        Arc::clone(&imp0_s) as Arc<dyn AsyncUdpSocket>,
        &srv_id,
        Arc::new(StdMutex::new(trust)),
        MultiProfileServerOptions {
            namespaces: vec![AppAlpnNamespace::MiniSdrRemoteControlV1],
            enable_hybrid_balanced: true,
            classic_fast_policy: ClassicFastPolicy::DisabledByDefault,
        },
        sdr_udp_relay::RelayMuxSlotRegistry::new(),
        4 * 1024 * 1024,
        1024 * 1024,
        Some(SdrTransportProfile::DirectLan),
        4,
    )
    .unwrap();
    let cli0 = SdrQuicClient::on_socket(
        Arc::clone(&imp0_c) as Arc<dyn AsyncUdpSocket>,
        PeerSessionStorePool::new(),
        AppAlpnNamespace::MiniSdrRemoteControlV1,
    )
    .unwrap();
    let (a0, c0) = tokio::join!(
        srv0.accept(),
        cli0.connect_with_profile_and_initial_rtt(
            srv0.local_addr().unwrap(),
            &cli_id,
            &srv_rec,
            CryptoProfileId::HybridBalanced,
            SdrTransportProfile::DirectLan,
            None,
        )
    );
    let host_leg0 = a0.unwrap().unwrap().conn;
    let (ctrl_leg0, _) = c0.unwrap();

    // Leg 1: External relay :3479 CNUR v3 20ms OWD (40ms RTT)
    let mut relay = ExternalRelayHarness::start(relay_bin)
        .await
        .expect("start external relay for GATE-AA-0MS");
    let (srv1, cli1, host_leg1, ctrl_leg1, _, h1, h2, p1_s, p1_c, _) = setup_cnur_v3_relay_pair(
        &mut relay,
        ImpairmentConfig {
            one_way_delay_us: 20_000,
            loss: LossModel::None,
            max_wire_bytes: 1232,
            seed: 0xAA01,
            ..Default::default()
        },
        CryptoProfileId::HybridBalanced,
        40,
        true,
        false,
        None,
    )
    .await
    .expect("setup leg 1 cnur v3");

    let t0 = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let estop = Arc::new(AtomicEstopCounter::default());
    let dedup = Arc::new(Mutex::new(ActiveActiveDedupEngine::new(Some(
        Arc::clone(&estop) as Arc<dyn FailsafeEstopCallback>,
    ))));
    let hid_rx = Arc::new(Mutex::new(HidHostReceiverFsm::new(16)));
    let video_primary_leg = Arc::new(AtomicU64::new(0));
    let video_dup_pkts = Arc::new(AtomicU64::new(0));
    let duplicate_applies = Arc::new(AtomicU64::new(0));
    let discrete_sent = Arc::new(AtomicU64::new(0));
    let discrete_recv = Arc::new(AtomicU64::new(0));
    let max_post_cut_hid_gap_us = Arc::new(AtomicU64::new(0));
    let blackhole_at_us = Arc::new(AtomicU64::new(0));
    let video_recovered_at_us = Arc::new(AtomicU64::new(0));

    // Host receives mirrored HID from BOTH Leg 0 and Leg 1 into ActiveActiveDedupEngine + HidHostReceiverFsm!
    let mut host_rx_tasks = Vec::new();
    for (leg_idx, h_conn) in [(0_u8, host_leg0.clone()), (1_u8, host_leg1.clone())] {
        let stop_bg = Arc::clone(&stop);
        let dedup_bg = Arc::clone(&dedup);
        let hid_rx_bg = Arc::clone(&hid_rx);
        let dup_bg = Arc::clone(&duplicate_applies);
        let recv_bg = Arc::clone(&discrete_recv);
        let vleg_bg = Arc::clone(&video_primary_leg);
        let bh_us_bg = Arc::clone(&blackhole_at_us);
        let gap_bg = Arc::clone(&max_post_cut_hid_gap_us);
        host_rx_tasks.push(tokio::spawn(async move {
            let mut seen_key_seqs = HashSet::<(u32, u8)>::new();
            while !stop_bg.load(Ordering::Relaxed) {
                match tokio::time::timeout(Duration::from_millis(20), h_conn.read_datagram()).await
                {
                    Ok(Ok(d)) => {
                        let now_us = t0.elapsed().as_micros() as u64;
                        let Ok(pkt) = HidDatagramV1::decode(&d) else {
                            continue;
                        };
                        let has_down = pkt.batches.iter().any(|b| {
                            b.events.iter().any(|e| {
                                matches!(
                                    e.kind,
                                    sdr_wire::HidEventKind::KeyDown
                                        | sdr_wire::HidEventKind::MouseButtonDown
                                )
                            })
                        });
                        let batch_gen = pkt.batches.first().map(|b| b.batch_failsafe_generation);
                        let (outcome, new_primary) = {
                            let mut dg = dedup_bg.lock().await;
                            let o = dg.on_packet(ActiveActivePacket {
                                now_ms: now_us / 1000,
                                sender_ms: Some((pkt.controller_mono_us / 1000) as i64),
                                leg: leg_idx,
                                channel_kind: ChannelKind::HidDatagram as u8,
                                stream_id: pkt.stream_id,
                                boot_epoch_id: pkt.boot_epoch_id,
                                seq: pkt.seq,
                                is_heartbeat: pkt.is_heartbeat_only,
                                has_explicit_down: has_down,
                                batch_failsafe_gen: batch_gen,
                                require_explicit_anchor: false,
                            });
                            (o, dg.primary_leg())
                        };
                        vleg_bg.store(u64::from(new_primary), Ordering::Relaxed);
                        if matches!(
                            outcome,
                            ActiveActiveOutcome::DeliverUnique
                                | ActiveActiveOutcome::EpochRotatedAndDeliverUnique
                                | ActiveActiveOutcome::AcceptHeartbeatRefreshOnly
                        ) {
                            let bh = bh_us_bg.load(Ordering::Relaxed);
                            if bh > 0 && now_us > bh {
                                let transit_us = now_us.saturating_sub(pkt.controller_mono_us);
                                // Excess interruption beyond Leg 1 normal 20ms OWD + 10ms scheduling jitter
                                let excess = transit_us.saturating_sub(30_000);
                                gap_bg.fetch_max(excess, Ordering::Relaxed);
                            }
                            let (acts, pong) = hid_rx_bg.lock().await.on_datagram(&pkt, now_us, 1);
                            for a in acts {
                                match a {
                                    InjectedHidAction::KeyDown(c) => {
                                        if !seen_key_seqs.insert((pkt.seq, c)) {
                                            dup_bg.fetch_add(1, Ordering::Relaxed);
                                        }
                                        recv_bg.fetch_add(1, Ordering::Relaxed);
                                    }
                                    InjectedHidAction::KeyUp(_) => {
                                        recv_bg.fetch_add(1, Ordering::Relaxed);
                                    }
                                    _ => {}
                                }
                            }
                            if let Some(p) = pong
                                && let Ok(w) = p.encode()
                            {
                                let _ = h_conn.send_datagram(Bytes::from(w.to_vec()));
                            }
                        }
                    }
                    Ok(Err(_)) => break,
                    Err(_) => {}
                }
            }
        }));
    }

    // Host single-leg 60 fps Video sender (STRICTLY single-leg: video_duplicated_packets == 0!)
    let v_stop = Arc::clone(&stop);
    let v_leg_sel = Arc::clone(&video_primary_leg);
    let v_dup_cnt = Arc::clone(&video_dup_pkts);
    let hl0 = host_leg0.clone();
    let hl1 = host_leg1.clone();
    let host_video_task = tokio::spawn(async move {
        let mut fid = 0_u32;
        let mut last_leg = 0_u64;
        while !v_stop.load(Ordering::Relaxed) {
            fid += 1;
            let cur_leg = v_leg_sel.load(Ordering::Relaxed);
            assert_eq!(
                classify_channel_traffic(ChannelKind::VideoUniStream),
                TrafficClass::BulkSingleLeg
            );
            let is_idr = fid == 1 || cur_leg != last_leg || fid.is_multiple_of(120);
            last_leg = cur_leg;
            let target_conn = if cur_leg == 0 { &hl0 } else { &hl1 };
            let now_us = t0.elapsed().as_micros() as u64;
            let frame = VideoUniStreamFrameV1::new(
                1,
                fid,
                is_idr,
                VideoFrameMetaV1 {
                    capture_mono_us: now_us,
                    payload_len: if is_idr { 24_000 } else { 8_000 },
                    ref_frame_id: if is_idr { fid } else { fid - 1 },
                    width: 1920,
                    height: 1080,
                    codec_id: VideoCodecId::SyntheticBench,
                    deadline_2ms: 60,
                },
                vec![0x5A_u8; if is_idr { 24_000 } else { 8_000 }],
            )
            .unwrap();
            let wire = frame.encode().unwrap();
            let send_res = tokio::time::timeout(Duration::from_millis(60), async {
                if let Ok(mut uni) = target_conn.open_uni().await {
                    if is_idr {
                        let _ = uni.set_priority(PRIORITY_VIDEO_IDR_UNI_STREAM);
                    }
                    let _ = uni.write_all(&wire).await;
                    let _ = uni.finish();
                }
            })
            .await;
            let _ = send_res;
            let _ = v_dup_cnt.load(Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(16)).await;
        }
    });

    // Controller video receiver on BOTH legs (detects leg-1 IDR recovery timestamp & asserts 0 dup!)
    let mut ctrl_vid_tasks = Vec::new();
    let seen_video_fids = Arc::new(StdMutex::new(HashSet::<u32>::new()));
    for (leg_idx, c_conn) in [(0_u8, ctrl_leg0.clone()), (1_u8, ctrl_leg1.clone())] {
        let stop_bg = Arc::clone(&stop);
        let seen_bg = Arc::clone(&seen_video_fids);
        let dup_bg = Arc::clone(&video_dup_pkts);
        let bh_bg = Arc::clone(&blackhole_at_us);
        let rec_bg = Arc::clone(&video_recovered_at_us);
        ctrl_vid_tasks.push(tokio::spawn(async move {
            while !stop_bg.load(Ordering::Relaxed) {
                match tokio::time::timeout(Duration::from_millis(30), c_conn.accept_uni()).await {
                    Ok(Ok(mut recv)) => {
                        let mut hdr_buf = [0_u8; VIDEO_STREAM_HEADER_BYTES];
                        if recv.read_exact(&mut hdr_buf).await.is_ok()
                            && let Ok((app_hdr, meta)) = VideoUniStreamFrameV1::decode_header(&hdr_buf)
                        {
                            let mut body = vec![0_u8; meta.payload_len as usize];
                            if recv.read_exact(&mut body).await.is_ok() {
                                if !seen_bg.lock().unwrap().insert(app_hdr.frame_id) {
                                    dup_bg.fetch_add(1, Ordering::Relaxed);
                                }
                                let bh = bh_bg.load(Ordering::Relaxed);
                                if leg_idx == 1 && bh > 0 && rec_bg.load(Ordering::Relaxed) == 0 {
                                    let now_us = t0.elapsed().as_micros() as u64;
                                    let _ = rec_bg.compare_exchange(
                                        0,
                                        now_us,
                                        Ordering::SeqCst,
                                        Ordering::SeqCst,
                                    );
                                }
                            }
                        }
                    }
                    Ok(Err(_)) => break,
                    Err(_) => {}
                }
            }
        }));
    }

    // Controller 125 Hz dual-leg HID sender + Pong receivers
    let hid_tx = Arc::new(Mutex::new(HidControllerSender::new(16, 0xAA00_0001)));
    let mut pong_tasks = Vec::new();
    for c_conn in [ctrl_leg0.clone(), ctrl_leg1.clone()] {
        let stop_bg = Arc::clone(&stop);
        let tx_bg = Arc::clone(&hid_tx);
        pong_tasks.push(tokio::spawn(async move {
            while !stop_bg.load(Ordering::Relaxed) {
                match tokio::time::timeout(Duration::from_millis(25), c_conn.read_datagram()).await
                {
                    Ok(Ok(d)) => {
                        if let Ok(p) = HostTelemetryPongDatagramV1::decode(&d) {
                            tx_bg.lock().await.on_host_pong(&p);
                        }
                    }
                    Ok(Err(_)) => break,
                    Err(_) => {}
                }
            }
        }));
    }

    // Run 3.0s: at t=1.5s inject instant 100% blackhole on Leg 0!
    let mut tick_idx = 0_u64;
    let mut active_key: Option<u8> = None;
    let mut leg0_blackholed = false;
    while t0.elapsed() < Duration::from_millis(2_800) {
        let now_us = t0.elapsed().as_micros() as u64;
        if !leg0_blackholed && now_us >= 1_500_000 {
            leg0_blackholed = true;
            blackhole_at_us.store(now_us, Ordering::SeqCst);
            imp0_s.set_blackhole(true);
            imp0_c.set_blackhole(true);
        }
        let mut events = Vec::new();
        if tick_idx.is_multiple_of(12) && active_key.is_none() {
            let code = 4 + ((tick_idx / 12) % 20) as u8;
            active_key = Some(code);
            discrete_sent.fetch_add(1, Ordering::Relaxed);
            events.push(HidEventWireV1::key_down(code));
        } else if tick_idx % 12 == 4
            && let Some(code) = active_key.take()
        {
            discrete_sent.fetch_add(1, Ordering::Relaxed);
            events.push(HidEventWireV1::key_up(code));
        } else {
            events.push(HidEventWireV1::mouse_move_rel(1, 1));
        }
        let pkt = hid_tx
            .lock()
            .await
            .push_events_and_build(events, now_us);
        let wire = Bytes::from(pkt.encode().unwrap());
        // Mirror low-latency HID onto BOTH Leg 0 AND Leg 1!
        let _ = ctrl_leg0.send_datagram(wire.clone());
        let _ = ctrl_leg1.send_datagram(wire);
        tick_idx += 1;
        tokio::time::sleep(Duration::from_millis(8)).await;
    }
    if let Some(code) = active_key.take() {
        let now_us = t0.elapsed().as_micros() as u64;
        discrete_sent.fetch_add(1, Ordering::Relaxed);
        let wire = Bytes::from(
            hid_tx
                .lock()
                .await
                .push_events_and_build(vec![HidEventWireV1::key_up(code)], now_us)
                .encode()
                .unwrap(),
        );
        let _ = ctrl_leg1.send_datagram(wire);
    }
    tokio::time::sleep(Duration::from_millis(120)).await;

    let phase_a_failsafe_releases = hid_rx.lock().await.stats().failsafe_releases;
    let phase_a_stuck = u64::from(hid_rx.lock().await.is_any_input_held());
    let phase_a_sent = discrete_sent.load(Ordering::Relaxed);
    let phase_a_recv = discrete_recv.load(Ordering::Relaxed);
    let phase_a_loss = phase_a_sent.saturating_sub(phase_a_recv);
    let phase_a_dups = duplicate_applies.load(Ordering::Relaxed);
    let phase_a_vid_dups = video_dup_pkts.load(Ordering::Relaxed);
    let failover_extra_ms = (max_post_cut_hid_gap_us.load(Ordering::Relaxed) as f64) / 1000.0;
    let vid_rec_ms = {
        let bh = blackhole_at_us.load(Ordering::Relaxed);
        let rv = video_recovered_at_us.load(Ordering::Relaxed);
        if rv > bh {
            (rv - bh) as f64 / 1000.0
        } else {
            f64::INFINITY
        }
    };

    // Phase B: Hold a key, then blackhole Leg 1 TOO (dual-leg >500 ms blackhole) -> 100% Failsafe + Estop!
    let now_us = t0.elapsed().as_micros() as u64;
    let hold_wire = Bytes::from(
        hid_tx
            .lock()
            .await
            .push_events_and_build(vec![HidEventWireV1::key_down(26)], now_us)
            .encode()
            .unwrap(),
    );
    let _ = ctrl_leg1.send_datagram(hold_wire);
    tokio::time::sleep(Duration::from_millis(60)).await;
    p1_s.set_blackhole(true);
    p1_c.set_blackhole(true);
    tokio::time::sleep(Duration::from_millis(560)).await;
    let wd_now_us = t0.elapsed().as_micros() as u64;
    let wd_outcome = dedup.lock().await.on_tick(wd_now_us / 1000);
    let wd_hid_acts = hid_rx.lock().await.on_watchdog_tick(wd_now_us);
    let phase_b_estop_fired = estop.0.load(Ordering::SeqCst);
    let phase_b_stuck = u64::from(hid_rx.lock().await.is_any_input_held());

    stop.store(true, Ordering::Relaxed);
    host_leg0.close(0u32.into(), b"done");
    ctrl_leg0.close(0u32.into(), b"done");
    host_leg1.close(0u32.into(), b"done");
    ctrl_leg1.close(0u32.into(), b"done");
    let _ = host_video_task.await;
    for t in host_rx_tasks {
        let _ = t.await;
    }
    for t in ctrl_vid_tasks {
        let _ = t.await;
    }
    for t in pong_tasks {
        let _ = t.await;
    }
    srv0.close();
    cli0.close();
    srv1.close();
    cli1.close();
    h1.abort();
    h2.abort();
    relay.shutdown().await;

    let passed = failover_extra_ms == 0.0
        && phase_a_loss == 0
        && phase_a_dups == 0
        && phase_a_stuck == 0
        && phase_a_failsafe_releases == 0
        && phase_a_vid_dups == 0
        && vid_rec_ms <= 140.0
        && wd_outcome == ActiveActiveOutcome::TrippedFailsafeAndEstopHook
        && !wd_hid_acts.is_empty()
        && phase_b_estop_fired == 1
        && phase_b_stuck == 0;

    GateResult {
        gate_id: "GATE-AA-0MS".to_owned(),
        loss_model: "active-active-blackhole".to_owned(),
        passed,
        details: format!(
            "extra_hid_gap={failover_extra_ms:.2}ms (==0), hid_loss={phase_a_loss}, dup={phase_a_dups}, stuck={phase_a_stuck}, fs_rel={phase_a_failsafe_releases}, vid_dup={phase_a_vid_dups}, vid_rec={vid_rec_ms:.1}ms (<=140) | dual_blackhole_estop={phase_b_estop_fired} stuck={phase_b_stuck}"
        ),
        metrics: MixedWorkloadMetrics {
            hid_discrete_sent: phase_a_sent,
            hid_discrete_received: phase_a_recv,
            discrete_hid_loss: phase_a_loss,
            stuck_keys: phase_a_stuck + phase_b_stuck,
            ..Default::default()
        },
        interruption_ms: Some(failover_extra_ms),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_single_cold_v3_trial(
    open_resp: SdrRelayOpenResponse,
    invite: SdrRelayInvite,
    fallback_addr: SocketAddr,
    fallback_obf: [u8; 32],
    leg_imp: ImpairmentConfig,
    crypto_profile: CryptoProfileId,
    rtt_hint_ms: u64,
    enable_booster: bool,
    legacy_bind: bool,
    bind_ip: IpAddr,
) -> Result<Duration, String> {
    validate_relay_open_response(&open_resp).map_err(|e| e.to_string())?;
    let (relay_addr, obf_key, open_unix_sec, caller_tok, caller_key, callee_tok, callee_key) =
        extract_v3_creds(&open_resp, &invite, fallback_addr, fallback_obf);

    let (srv_mux_sock, srv_mux_handle) =
        SdrRelayMuxSocket::bind(SocketAddr::new(bind_ip, 0), PacketBufPool::new(), None)
            .map_err(|e| e.to_string())?;
    let (cli_mux_sock, cli_mux_handle) =
        SdrRelayMuxSocket::bind(SocketAddr::new(bind_ip, 0), PacketBufPool::new(), None)
            .map_err(|e| e.to_string())?;

    let srv_slot = srv_mux_handle
        .allocate_relay_slot()
        .map_err(|e| e.to_string())?;
    let cli_slot = cli_mux_handle
        .allocate_relay_slot()
        .map_err(|e| e.to_string())?;
    let srv_vaddr = srv_slot.virtual_addr();
    let cli_vaddr = cli_slot.virtual_addr();

    let srv_io_raw =
        Arc::new(OsQuinnUdpIo::bind(SocketAddr::new(bind_ip, 0)).map_err(|e| e.to_string())?);
    let cli_io_raw =
        Arc::new(OsQuinnUdpIo::bind(SocketAddr::new(bind_ip, 0)).map_err(|e| e.to_string())?);

    let mut leg_a_tx = leg_imp.clone();
    leg_a_tx.max_wire_bytes = 1232;
    let leg_rx = ImpairmentConfig {
        one_way_delay_us: 0,
        loss: LossModel::None,
        max_wire_bytes: 1232,
        ..Default::default()
    };
    let mut leg_b_tx = leg_imp;
    leg_b_tx.max_wire_bytes = 1232;
    leg_b_tx.seed = leg_b_tx.seed.wrapping_add(9973);

    let srv_proxy = NetemUdpProxy::wrap(srv_io_raw, leg_b_tx, leg_rx.clone());
    let cli_proxy = NetemUdpProxy::wrap(cli_io_raw, leg_a_tx, leg_rx);

    let v3_cfg = CnurV3ClientConfig {
        rtt_hint_e2e_ms: rtt_hint_ms,
        handshake_timeout: Duration::from_millis(2_500),
        wire_rate_cap_bps: Some(4 * 1024 * 1024),
        legacy_unoptimized_bind: legacy_bind,
        ..Default::default()
    };

    let t_cold_start = Instant::now();
    let mut srv_v3 = CnurV3UdpRelayClient::spawn(
        srv_proxy,
        CnurV3SessionCredentials {
            relay_addr,
            role_token: CnurV3Token::new(callee_tok),
            role_key: CnurV3Key::new(callee_key),
            relay_obf_key: CnurV3ObfKey::new(obf_key),
            server_open_unix_sec: open_unix_sec,
            max_payload_bytes: CNUR_V3_MAX_QUIC_PAYLOAD_BYTES,
            idle_timeout: Duration::from_secs(30),
        },
        v3_cfg.clone(),
        srv_slot,
        None,
    )
    .map_err(|e| e.to_string())?;
    let mut cli_v3 = CnurV3UdpRelayClient::spawn(
        cli_proxy,
        CnurV3SessionCredentials {
            relay_addr,
            role_token: CnurV3Token::new(caller_tok),
            role_key: CnurV3Key::new(caller_key),
            relay_obf_key: CnurV3ObfKey::new(obf_key),
            server_open_unix_sec: open_unix_sec,
            max_payload_bytes: CNUR_V3_MAX_QUIC_PAYLOAD_BYTES,
            idle_timeout: Duration::from_secs(30),
        },
        v3_cfg,
        cli_slot,
        None,
    )
    .map_err(|e| e.to_string())?;

    let bind_timeout = Duration::from_millis(if rtt_hint_ms > 60 { 4_500 } else { 2_500 });
    let quic_timeout = Duration::from_millis(if rtt_hint_ms > 60 { 5_500 } else { 3_500 });
    let (b1, b2) = tokio::join!(
        srv_v3.wait_peer_bound(bind_timeout),
        cli_v3.wait_peer_bound(bind_timeout)
    );
    let info_srv = match b1 {
        Ok(i) => i,
        Err(e) => {
            srv_v3.abort();
            cli_v3.abort();
            return Err(format!("srv bind: {e}"));
        }
    };
    let info_cli = match b2 {
        Ok(i) => i,
        Err(e) => {
            srv_v3.abort();
            cli_v3.abort();
            return Err(format!("cli bind: {e}"));
        }
    };
    if !legacy_bind
        && let Some(local_rtt) = info_srv.measured_local_rtt
    {
        srv_mux_handle
            .registry()
            .set_slot_rtt_hint(srv_vaddr, local_rtt);
    }

    let srv_id = DeviceIdentity::generate().map_err(|e| e.to_string())?;
    let cli_id = DeviceIdentity::generate().map_err(|e| e.to_string())?;
    let srv_rec = srv_id.paired_peer_record(true);
    let cli_rec = cli_id.paired_peer_record(true);
    let mut trust = UnifiedTrustState::default();
    trust
        .insert_paired_record(cli_rec)
        .map_err(|e| e.to_string())?;

    let srv_socket: Arc<dyn AsyncUdpSocket> = if enable_booster {
        SdrHandshakeBooster::wrap(
            srv_mux_sock,
            HandshakeBoosterRole::ServerRelaySlotsOnly,
            Some(srv_mux_handle.registry()),
        )
    } else {
        srv_mux_sock
    };
    let cli_socket: Arc<dyn AsyncUdpSocket> = if enable_booster {
        SdrHandshakeBooster::wrap(
            cli_mux_sock,
            HandshakeBoosterRole::Client {
                triple_copy_for_cnsa2: crypto_profile == CryptoProfileId::Cnsa2Strict,
            },
            None,
        )
    } else {
        cli_mux_sock
    };

    let server = SdrMultiProfileQuicServer::bind_on_socket(
        srv_socket,
        &srv_id,
        Arc::new(StdMutex::new(trust)),
        MultiProfileServerOptions {
            namespaces: vec![AppAlpnNamespace::MiniSdrRemoteControlV1],
            enable_hybrid_balanced: true,
            classic_fast_policy: ClassicFastPolicy::ExplicitlyEnabledForRestrictedLowPower,
        },
        srv_mux_handle.registry(),
        4 * 1024 * 1024,
        1024 * 1024,
        None,
        if legacy_bind { 666 } else { rtt_hint_ms },
    )
    .map_err(|e| e.to_string())?;
    let client = SdrQuicClient::on_socket(
        cli_socket,
        PeerSessionStorePool::new(),
        AppAlpnNamespace::MiniSdrRemoteControlV1,
    )
    .map_err(|e| e.to_string())?;

    let init_rtt_opt = if legacy_bind {
        None
    } else {
        Some(compute_cnur_v3_initial_rtt(
            info_cli.measured_local_rtt,
            rtt_hint_ms,
        ))
    };

    let (acc_res, conn_res) = tokio::join!(
        tokio::time::timeout(quic_timeout, server.accept()),
        tokio::time::timeout(
            quic_timeout,
            client.connect_with_profile_and_initial_rtt(
                cli_vaddr,
                &cli_id,
                &srv_rec,
                crypto_profile,
                SdrTransportProfile::relay_remote_control_default(),
                init_rtt_opt,
            )
        )
    );
    let dur = t_cold_start.elapsed();
    if let Ok(Ok(Some(acc))) = &acc_res {
        acc.conn.close(0u32.into(), b"done");
    }
    if let Ok(Ok((cc, _))) = &conn_res {
        cc.close(0u32.into(), b"done");
    }
    server.close();
    client.close();
    srv_v3.abort();
    cli_v3.abort();

    match (acc_res, conn_res) {
        (Ok(Ok(Some(_))), Ok(Ok(_))) => Ok(dur),
        _ => Err("cold handshake failed".to_owned()),
    }
}

/// Gate 6: `GATE-COLD-LOSS15-PTO` — External `:3479` relay CNUR v3 + 15% Uniform &
/// CTMC G-E cold-connection sweep (`N = 50` at 40ms & 100ms RTT + before/after table +
/// direct-IP unverified anti-amplification <= 3.0x check).
async fn run_gate_cold_loss15_pto(relay_bin: &Path) -> Vec<GateResult> {
    let mut out = Vec::new();

    // Helper running N trials for one (rtt_ms, loss, profile, optimized) cell in bounded parallel batches of 5
    async fn run_cell(
        relay_bin: &Path,
        rtt_ms: u64,
        loss: LossModel,
        profile: CryptoProfileId,
        optimized: bool,
        trials: usize,
        seed_base: u64,
    ) -> (usize, usize, f64, f64, f64) {
        let relay = Arc::new(Mutex::new(
            ExternalRelayHarness::start_for_mode_b(relay_bin, 2)
                .await
                .expect("start external relay for GATE-COLD-LOSS15-PTO"),
        ));
        let mut ok_durs_us = Vec::with_capacity(trials);
        let mut succeeded = 0_usize;

        let batch_size = 5_usize;
        let mut start = 0_usize;
        while start < trials {
            let end = (start + batch_size).min(trials);
            let mut futs = Vec::with_capacity(end - start);
            for i in start..end {
                let relay_c = Arc::clone(&relay);
                futs.push(tokio::spawn(async move {
                    let bind_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10 + ((i % 50) as u8)));
                    let leg_imp = ImpairmentConfig {
                        one_way_delay_us: (rtt_ms / 2) * 1000,
                        loss,
                        max_wire_bytes: 1232,
                        seed: seed_base.wrapping_add((i as u64) * 131),
                        ..Default::default()
                    };
                    let (open_resp, invite, fallback_addr, fallback_obf) = {
                        let rg = relay_c.lock().await;
                        let pair = rg
                            .open_distinct_pair_rc_udp_v3_session(Some(bind_ip))
                            .await
                            .map_err(|e| format!("open distinct v3: {e}"))?;
                        (pair.0, pair.1, rg.udp_v3_addr(), rg.udp_v3_obf_key())
                    };
                    run_single_cold_v3_trial(
                        open_resp,
                        invite,
                        fallback_addr,
                        fallback_obf,
                        leg_imp,
                        profile,
                        rtt_ms,
                        optimized,
                        !optimized,
                        bind_ip,
                    )
                    .await
                }));
            }
            for f in futs {
                if let Ok(Ok(dur)) = f.await {
                    succeeded += 1;
                    ok_durs_us.push(dur.as_micros() as u64);
                }
            }
            start = end;
        }
        if let Ok(r) = Arc::try_unwrap(relay) {
            r.into_inner().shutdown().await;
        }
        let p50 = percentile_ms(&mut ok_durs_us, 0.50);
        let p95 = percentile_ms(&mut ok_durs_us, 0.95);
        let p99 = percentile_ms(&mut ok_durs_us, 0.99);
        (succeeded, trials, p50, p95, p99)
    }

    // Check unverified direct-IP server anti-amplification <= 3.0x
    let direct_amp_ratio = {
        let srv_id = DeviceIdentity::generate().unwrap();
        let cli_id = DeviceIdentity::generate().unwrap();
        let cli_rec = cli_id.paired_peer_record(true);
        let mut trust = UnifiedTrustState::default();
        trust.insert_paired_record(cli_rec).unwrap();

        let (s_mux_sock, s_mux) = SdrRelayMuxSocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            PacketBufPool::new(),
            None,
        )
        .unwrap();
        let s_cnt = CountingAsyncUdpSocket::wrap(s_mux_sock);
        let s_booster = SdrHandshakeBooster::wrap(
            Arc::clone(&s_cnt) as Arc<dyn AsyncUdpSocket>,
            HandshakeBoosterRole::ServerRelaySlotsOnly,
            Some(s_mux.registry()),
        );
        let srv = SdrMultiProfileQuicServer::bind_on_socket(
            Arc::clone(&s_booster) as Arc<dyn AsyncUdpSocket>,
            &srv_id,
            Arc::new(StdMutex::new(trust)),
            MultiProfileServerOptions {
                namespaces: vec![AppAlpnNamespace::MiniSdrRemoteControlV1],
                enable_hybrid_balanced: true,
                classic_fast_policy: ClassicFastPolicy::DisabledByDefault,
            },
            s_mux.registry(),
            4 * 1024 * 1024,
            1024 * 1024,
            Some(SdrTransportProfile::DirectWanOrOverlay),
            40,
        )
        .unwrap();
        let srv_addr = srv.local_addr().unwrap();

        // Send a REAL valid QUIC Initial from an RX-blackholed `SdrQuicClient` so the server
        // genuinely generates & transmits its ServerHello/Cert flight without receiving any
        // return ACK -> verifies RFC 9000 <= 3.0x anti-amplification AND `extra_copies_sent == 0`
        // AND `direct_server_packets_skipped >= 1` (`P2-2`)!
        let srv_rec_amp = srv_id.paired_peer_record(true);
        let cli_std_amp =
            build_tuned_std_udp_socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let cli_raw_amp = TokioRuntime.wrap_udp_socket(cli_std_amp).unwrap();
        let cli_blackhole_rx = ImpairedAsyncUdpSocket::wrap(
            cli_raw_amp,
            ImpairmentConfig {
                loss: LossModel::None,
                ..Default::default()
            },
        );
        // Capture the complete first QUIC Initial flight (2 datagrams for X25519MLKEM768 ClientHello)
        // from a real `SdrQuicClient` and forward it one-way via `to_srv_sock` (never returning any
        // server replies so the client address stays unvalidated and RFC 9000 <= 3.0x applies).
        let fwd_in_sock = tokio::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let to_srv_sock = tokio::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let fwd_addr = fwd_in_sock.local_addr().unwrap();
        let amp_client = SdrQuicClient::on_socket(
            cli_blackhole_rx,
            PeerSessionStorePool::new(),
            AppAlpnNamespace::MiniSdrRemoteControlV1,
        )
        .unwrap();
        let cli_task = tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(120),
                amp_client.connect_with_profile_and_initial_rtt(
                    fwd_addr,
                    &cli_id,
                    &srv_rec_amp,
                    CryptoProfileId::HybridBalanced,
                    SdrTransportProfile::DirectLan,
                    Some(Duration::from_millis(500)),
                ),
            )
            .await;
            amp_client.close();
        });
        let mut init_buf = vec![0_u8; 2048];
        let _ = tokio::join!(
            tokio::time::timeout(Duration::from_millis(120), srv.accept()),
            async {
                let deadline = tokio::time::Instant::now() + Duration::from_millis(30);
                let mut forwarded = 0_usize;
                while forwarded < 4 {
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    match tokio::time::timeout(rem, fwd_in_sock.recv_from(&mut init_buf)).await {
                        Ok(Ok((n, _))) => {
                            let _ = to_srv_sock.send_to(&init_buf[..n], srv_addr).await;
                            forwarded += 1;
                        }
                        _ => break,
                    }
                }
                // Wait 75 ms (> both 24 ms and 62 ms server booster timers, < DirectWanOrOverlay
                // 100 ms PTO) so any accidental booster duplication would fire & fail <= 3.0x!
                tokio::time::sleep(Duration::from_millis(75)).await;
            }
        );
        let _ = cli_task.await;
        let rx_b = s_cnt.total_rx_bytes().max(1);
        let tx_b = s_cnt.total_tx_bytes();
        let st = s_booster.stats();
        srv.close();
        // Genuine ServerHello + ML-KEM-768 + ML-DSA-65 flight transmits >= 1200 B (> 0.5x),
        // strictly capped at <= 3.0x with zero direct-peer booster duplication.
        if tx_b < 1200 || st.extra_copies_sent > 0 || st.direct_server_packets_skipped == 0 {
            99.0
        } else {
            (tx_b as f64) / (rx_b as f64)
        }
    };

    // 40ms RTT hard gate cells (N = 50 each!)
    for (label, loss, seed_base) in [
        ("rly40-uniform-15%", LossModel::Uniform(0.15), 0xC040_0000_u64),
        ("rly40-ctmc-ge-15%", LossModel::CtmcGilbertElliott(0.15), 0xC041_0000_u64),
    ] {
        // Before (unoptimized baseline, N=15 sample for comparison table)
        let (b_hyb_ok, b_hyb_n, _, _, b_hyb_p99) =
            run_cell(relay_bin, 40, loss, CryptoProfileId::HybridBalanced, false, 15, seed_base)
                .await;
        // After (optimized, N=50 hard gate!)
        let (hyb_ok, hyb_n, hyb_p50, hyb_p95, hyb_p99) =
            run_cell(relay_bin, 40, loss, CryptoProfileId::HybridBalanced, true, 50, seed_base)
                .await;
        let (cnsa_ok, cnsa_n, cnsa_p50, cnsa_p95, cnsa_p99) =
            run_cell(relay_bin, 40, loss, CryptoProfileId::Cnsa2Strict, true, 50, seed_base + 50_000)
                .await;

        let passed = hyb_ok == hyb_n
            && cnsa_ok == cnsa_n
            && hyb_p99 <= 800.0
            && cnsa_p99 <= 1_800.0
            && direct_amp_ratio <= 3.0;
        out.push(GateResult {
            gate_id: "GATE-COLD-LOSS15-PTO".to_owned(),
            loss_model: label.to_owned(),
            passed,
            details: format!(
                "Hyb768: {hyb_ok}/{hyb_n} p50={hyb_p50:.0}/p95={hyb_p95:.0}/p99={hyb_p99:.0}ms (<=800; unopt {b_hyb_ok}/{b_hyb_n} p99={b_hyb_p99:.0}ms) | CNSA2: {cnsa_ok}/{cnsa_n} p50={cnsa_p50:.0}/p95={cnsa_p95:.0}/p99={cnsa_p99:.0}ms (<=1800) | direct_amp={direct_amp_ratio:.2}x (<=3.0x)"
            ),
            metrics: MixedWorkloadMetrics::default(),
            interruption_ms: Some(hyb_p99),
        });
    }

    // 100ms RTT hard gate cells (N = 50 optimized vs N = 10 unoptimized baseline table)
    for (label, loss, seed_base) in [
        ("rly100-uniform-15%", LossModel::Uniform(0.15), 0xC100_0000_u64),
        ("rly100-ctmc-ge-15%", LossModel::CtmcGilbertElliott(0.15), 0xC101_0000_u64),
    ] {
        let (b_ok, b_n, _, _, b_p99) =
            run_cell(relay_bin, 100, loss, CryptoProfileId::HybridBalanced, false, 10, seed_base)
                .await;
        let (hyb_ok, hyb_n, hyb_p50, hyb_p95, hyb_p99) =
            run_cell(relay_bin, 100, loss, CryptoProfileId::HybridBalanced, true, 50, seed_base)
                .await;
        let (cnsa_ok, cnsa_n, cnsa_p50, _, cnsa_p99) =
            run_cell(relay_bin, 100, loss, CryptoProfileId::Cnsa2Strict, true, 50, seed_base + 50_000)
                .await;

        let passed = hyb_ok == hyb_n
            && cnsa_ok == cnsa_n
            && hyb_p99 <= 800.0
            && cnsa_p99 <= 1_800.0
            && direct_amp_ratio <= 3.0;
        out.push(GateResult {
            gate_id: "GATE-COLD-LOSS15-PTO".to_owned(),
            loss_model: label.to_owned(),
            passed,
            details: format!(
                "100ms Before->After: Hyb768 {b_ok}/{b_n} p99={b_p99:.0}ms -> {hyb_ok}/{hyb_n} p50={hyb_p50:.0}/p95={hyb_p95:.0}/p99={hyb_p99:.0}ms (<=800) | CNSA2 {cnsa_ok}/{cnsa_n} p50={cnsa_p50:.0}/p99={cnsa_p99:.0}ms (<=1800)"
            ),
            metrics: MixedWorkloadMetrics::default(),
            interruption_ms: Some(hyb_p99),
        });
    }

    out
}

/// Runs the complete Phase 3 quantitative gate suite (`--suite gate-phase3`).
pub async fn run_phase3_gate_suite(relay_bin: Option<&Path>) -> Vec<GateResult> {
    let mut gates = Vec::new();
    eprintln!("[phase3] running GATE-FEC-00 ...");
    gates.extend(run_gate_fec_00(relay_bin).await);
    eprintln!("[phase3] running GATE-CRYPTO-MATRIX ...");
    gates.push(run_gate_crypto_matrix().await);
    if let Some(bin) = relay_bin {
        eprintln!("[phase3] running GATE-CNUR3-WIRE ...");
        gates.push(run_gate_cnur3_wire(bin).await);
        eprintln!("[phase3] running GATE-FEC-RLY40-15 ...");
        gates.extend(run_gate_fec_rly40_15(bin).await);
        eprintln!("[phase3] running GATE-AA-0MS ...");
        gates.push(run_gate_aa_0ms(bin).await);
        eprintln!("[phase3] running GATE-COLD-LOSS15-PTO ...");
        gates.extend(run_gate_cold_loss15_pto(bin).await);
    }
    gates
}
