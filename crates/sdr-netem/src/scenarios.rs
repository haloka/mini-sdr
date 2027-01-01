use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::{Runtime as QuinnRuntime, TokioRuntime};
use sdr_crypto::{
    AppAlpnNamespace, DeviceIdentity, PeerSessionStorePool, PinnedOnlySessionStorage, TrustPolicy,
};
use sdr_media_rc::{
    FailsafeState, HID_SCANCODE_F24, HidControllerSender, HidHostReceiverFsm, InjectedHidAction,
    PRIORITY_VIDEO_IDR_UNI_STREAM, VideoPacerConfig, VideoReorderBuffer,
};
use sdr_orchestrator::{
    PathCandidate, PathInput, PathKind, PathOrchestrator, PathOutput, RemoteControlLifecyclePolicy,
};
use sdr_quic::{SdrQuicClient, SdrQuicServer, SdrTransportProfile};
use sdr_udp_relay::io::build_tuned_std_udp_socket;
use sdr_udp_relay::{
    CnurV3ClientConfig, CnurV3RelayClientHandle, CnurV3SessionCredentials, CnurV3UdpRelayClient,
    OsQuinnUdpIo, PacketBufPool, RelayMuxSlotRegistry, SdrRelayMuxSocket,
};
use sdr_wire::{
    CNUR_V3_MAX_QUIC_PAYLOAD_BYTES, CNUR_V3_MAX_WIRE_BYTES, CnurV3Direction, CnurV3Key,
    CnurV3ObfKey, CnurV3R2cControlPacket, CnurV3RoleSubkeys, CnurV3Token, HidDatagramV1,
    HidEventWireV1, PathLegKind, VIDEO_STREAM_HEADER_BYTES, VideoCodecId, VideoFrameMetaV1,
    VideoUniStreamFrameV1, decode_strict_b64url, decode_v3_data_frame, decode_v3_r2c_control,
    encode_v3_bind_confirm, encode_v3_bind_req, encode_v3_data_frame,
};
use serde::{Deserialize, Serialize};

use crate::impairment::{
    ImpairedAsyncUdpSocket, ImpairmentConfig, LossModel, NetemUdpProxy, StepBandwidthPhase,
    measure_timer_jitter_p99_us,
};
use crate::relay_proc::ExternalRelayHarness;
use crate::workload::{MixedWorkloadConfig, MixedWorkloadMetrics, run_mixed_workload};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateSuite {
    AllModeA,
    BaselineLan,
    GateLan,
    GateRly,
    GatePhase3,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GateResult {
    pub gate_id: String,
    pub loss_model: String,
    pub passed: bool,
    pub details: String,
    pub metrics: MixedWorkloadMetrics,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interruption_ms: Option<f64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BenchReport {
    pub mode: String,
    pub baseline_legacy: bool,
    pub timer_jitter_p99_us: u64,
    pub all_passed: bool,
    pub gates: Vec<GateResult>,
}

async fn setup_direct_pair(
    imp_host_to_ctrl: ImpairmentConfig,
    imp_ctrl_to_host: ImpairmentConfig,
    legacy_baseline: bool,
    forced_profile: SdrTransportProfile,
) -> (
    SdrQuicServer,
    SdrQuicClient,
    quinn::Connection,
    quinn::Connection,
    Option<Arc<sdr_quic::SdrBbrSharedState>>,
    Arc<ImpairedAsyncUdpSocket>,
    Arc<ImpairedAsyncUdpSocket>,
) {
    let srv_id = DeviceIdentity::generate().unwrap();
    let cli_id = DeviceIdentity::generate().unwrap();
    let srv_pk = srv_id.public_key_array();
    let srv_fp = srv_id.fingerprint_sha384();
    let cli_pk = cli_id.public_key_array();

    let srv_std = build_tuned_std_udp_socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let srv_raw = TokioRuntime.wrap_udp_socket(srv_std).unwrap();
    let srv_imp = ImpairedAsyncUdpSocket::wrap(srv_raw, imp_host_to_ctrl);

    let cli_std = build_tuned_std_udp_socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let cli_raw = TokioRuntime.wrap_udp_socket(cli_std).unwrap();
    let cli_imp = ImpairedAsyncUdpSocket::wrap(cli_raw, imp_ctrl_to_host);

    let prof = if legacy_baseline {
        SdrTransportProfile::LegacyUnoptimizedBaseline
    } else {
        forced_profile
    };

    let server = SdrQuicServer::bind_on_socket(
        Arc::clone(&srv_imp) as Arc<dyn quinn::AsyncUdpSocket>,
        &srv_id,
        TrustPolicy::PinnedPubkeys(vec![cli_pk]),
        PinnedOnlySessionStorage::new(None),
        AppAlpnNamespace::MiniSdrRemoteControlV1,
        RelayMuxSlotRegistry::new(),
        4 * 1024 * 1024,
        1024 * 1024,
        Some(prof),
    )
    .unwrap();
    let srv_addr = server.local_addr().unwrap();

    let client = SdrQuicClient::on_socket(
        Arc::clone(&cli_imp) as Arc<dyn quinn::AsyncUdpSocket>,
        PeerSessionStorePool::new(),
        AppAlpnNamespace::MiniSdrRemoteControlV1,
    )
    .unwrap();

    let accept_fut = server.accept();
    let connect_fut = client.connect(srv_addr, &cli_id, &srv_pk, &srv_fp, prof);
    let (acc_res, conn_res) = tokio::join!(accept_fut, connect_fut);
    let accepted = acc_res.unwrap().unwrap();
    let (ctrl_conn, _) = conn_res.unwrap();

    (
        server,
        client,
        accepted.conn,
        ctrl_conn,
        accepted.bbr_shared,
        srv_imp,
        cli_imp,
    )
}

async fn setup_relay_pair(
    relay: &mut ExternalRelayHarness,
    leg_imp: ImpairmentConfig,
    legacy_baseline: bool,
) -> (
    SdrQuicServer,
    SdrQuicClient,
    quinn::Connection,
    quinn::Connection,
    Option<Arc<sdr_quic::SdrBbrSharedState>>,
    CnurV3RelayClientHandle,
    CnurV3RelayClientHandle,
) {
    let (open_resp, invite) = relay
        .open_rc_udp_v3_session()
        .await
        .expect("open external relay RC UDP v3 session");

    let relay_udp_addr: SocketAddr = open_resp.udp_addr.parse().unwrap();
    let caller_tok: [u8; 8] = decode_strict_b64url(open_resp.udp_session_token_b64.as_str())
        .unwrap()
        .try_into()
        .unwrap();
    let caller_key: [u8; 32] = decode_strict_b64url(open_resp.udp_binding_key_b64.as_str())
        .unwrap()
        .try_into()
        .unwrap();
    let callee_tok: [u8; 8] = decode_strict_b64url(invite.udp_session_token_b64.as_str())
        .unwrap()
        .try_into()
        .unwrap();
    let callee_key: [u8; 32] = decode_strict_b64url(invite.udp_binding_key_b64.as_str())
        .unwrap()
        .try_into()
        .unwrap();
    let obf_key: [u8; 32] = open_resp
        .legs
        .as_ref()
        .and_then(|ls| ls.iter().find(|l| l.kind == PathLegKind::CnurV3))
        .and_then(|l| l.udp_v3_obf_key_b64.as_ref())
        .and_then(|b64| decode_strict_b64url(b64.as_str()).ok())
        .and_then(|v| v.try_into().ok())
        .unwrap_or_else(|| relay.udp_v3_obf_key());
    let server_open_unix_sec = open_resp.server_open_unix_sec().unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    });

    let slot_depth = if legacy_baseline { Some(64) } else { None };
    let (srv_mux_sock, srv_mux_handle) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        slot_depth,
    )
    .unwrap();
    let (cli_mux_sock, cli_mux_handle) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        slot_depth,
    )
    .unwrap();

    let srv_slot = srv_mux_handle.allocate_relay_slot().unwrap();
    let cli_slot = cli_mux_handle.allocate_relay_slot().unwrap();
    let cli_vaddr = cli_slot.virtual_addr();

    let srv_io_raw = Arc::new(
        OsQuinnUdpIo::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap(),
    );
    let cli_io_raw = Arc::new(
        OsQuinnUdpIo::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap(),
    );

    // Dual-leg Mode A user-space NetemUdpProxy:
    // enforcing 1220 B CNUR v3 wire MTU hard cap!
    let mut leg_a_tx = leg_imp.clone();
    leg_a_tx.max_wire_bytes = CNUR_V3_MAX_WIRE_BYTES;
    let leg_a_rx = ImpairmentConfig {
        one_way_delay_us: 0,
        loss: LossModel::None,
        max_wire_bytes: CNUR_V3_MAX_WIRE_BYTES,
        ..Default::default()
    };
    let mut leg_b_tx = leg_imp.clone();
    leg_b_tx.max_wire_bytes = CNUR_V3_MAX_WIRE_BYTES;
    leg_b_tx.seed = leg_b_tx.seed.wrapping_add(777);
    let leg_b_rx = ImpairmentConfig {
        one_way_delay_us: 0,
        loss: LossModel::None,
        max_wire_bytes: CNUR_V3_MAX_WIRE_BYTES,
        ..Default::default()
    };

    let srv_proxy = NetemUdpProxy::wrap(srv_io_raw, leg_b_tx, leg_b_rx);
    let cli_proxy = NetemUdpProxy::wrap(cli_io_raw, leg_a_tx, leg_a_rx);

    let cnur_cfg = CnurV3ClientConfig {
        handshake_timeout: Duration::from_secs(3),
        legacy_unoptimized_bind: legacy_baseline,
        wire_rate_cap_bps: if legacy_baseline {
            None
        } else {
            Some(4 * 1024 * 1024)
        },
        ..Default::default()
    };

    let mut srv_relay_handle = CnurV3UdpRelayClient::spawn(
        srv_proxy,
        CnurV3SessionCredentials {
            relay_addr: relay_udp_addr,
            role_token: CnurV3Token::new(callee_tok),
            role_key: CnurV3Key::new(callee_key),
            relay_obf_key: CnurV3ObfKey::new(obf_key),
            server_open_unix_sec,
            max_payload_bytes: CNUR_V3_MAX_QUIC_PAYLOAD_BYTES,
            idle_timeout: Duration::from_secs(60),
        },
        cnur_cfg.clone(),
        srv_slot,
        None,
    )
    .unwrap();

    let mut cli_relay_handle = CnurV3UdpRelayClient::spawn(
        cli_proxy,
        CnurV3SessionCredentials {
            relay_addr: relay_udp_addr,
            role_token: CnurV3Token::new(caller_tok),
            role_key: CnurV3Key::new(caller_key),
            relay_obf_key: CnurV3ObfKey::new(obf_key),
            server_open_unix_sec,
            max_payload_bytes: CNUR_V3_MAX_QUIC_PAYLOAD_BYTES,
            idle_timeout: Duration::from_secs(60),
        },
        cnur_cfg,
        cli_slot,
        None,
    )
    .unwrap();

    let (b1, b2) = tokio::join!(
        srv_relay_handle.wait_bound(Duration::from_secs(4)),
        cli_relay_handle.wait_bound(Duration::from_secs(4))
    );
    b1.expect("callee CNUR v3 bound");
    b2.expect("caller CNUR v3 bound");

    let srv_id = DeviceIdentity::generate().unwrap();
    let cli_id = DeviceIdentity::generate().unwrap();
    let srv_pk = srv_id.public_key_array();
    let srv_fp = srv_id.fingerprint_sha384();
    let cli_pk = cli_id.public_key_array();

    let prof = if legacy_baseline {
        SdrTransportProfile::LegacyUnoptimizedBaseline
    } else {
        SdrTransportProfile::relay_remote_control_default()
    };

    let server = SdrQuicServer::bind_on_socket(
        srv_mux_sock,
        &srv_id,
        TrustPolicy::PinnedPubkeys(vec![cli_pk]),
        PinnedOnlySessionStorage::new(None),
        AppAlpnNamespace::MiniSdrRemoteControlV1,
        srv_mux_handle.registry(),
        4 * 1024 * 1024,
        1024 * 1024,
        if legacy_baseline { Some(prof) } else { None },
    )
    .unwrap();

    let client = SdrQuicClient::on_socket(
        cli_mux_sock,
        PeerSessionStorePool::new(),
        AppAlpnNamespace::MiniSdrRemoteControlV1,
    )
    .unwrap();

    let (acc_res, conn_res) = tokio::join!(
        server.accept(),
        client.connect(cli_vaddr, &cli_id, &srv_pk, &srv_fp, prof)
    );
    let accepted = acc_res.unwrap().unwrap();
    let (ctrl_conn, _) = conn_res.unwrap();

    (
        server,
        client,
        accepted.conn,
        ctrl_conn,
        accepted.bbr_shared,
        srv_relay_handle,
        cli_relay_handle,
    )
}

async fn run_lan_gate(
    gate_id: &str,
    loss: LossModel,
    loss_label: &str,
    min_mbps: f64,
    max_hid_p99_ms: f64,
    max_vid_p99_ms: f64,
    legacy_baseline: bool,
) -> GateResult {
    let imp_tx = ImpairmentConfig {
        one_way_delay_us: 0, // 0 ms zero-sleep synchronous fast path!
        loss,
        max_wire_bytes: 1500,
        seed: 0x1001,
        ..Default::default()
    };
    let imp_rx = ImpairmentConfig {
        one_way_delay_us: 0,
        loss,
        max_wire_bytes: 1500,
        seed: 0x2002,
        ..Default::default()
    };

    let (srv, cli, host_conn, ctrl_conn, host_bbr, _, _) =
        setup_direct_pair(imp_tx, imp_rx, legacy_baseline, SdrTransportProfile::DirectLan).await;

    let metrics = run_mixed_workload(
        host_conn.clone(),
        ctrl_conn.clone(),
        host_bbr,
        MixedWorkloadConfig {
            duration: Duration::from_secs(4),
            target_video_mbps: 270.0,
            fps: 60,
            gop_frames: 120,
            idr_bytes: 72_000,
            pacer_cfg: VideoPacerConfig::direct_lan(),
            legacy_baseline_mode: legacy_baseline,
            send_5s_held_key_segment: false,
        },
    )
    .await;

    host_conn.close(0u32.into(), b"done");
    ctrl_conn.close(0u32.into(), b"done");
    srv.close();
    cli.close();

    let passed = metrics.video_goodput_mbps >= min_mbps
        && metrics.discrete_hid_loss == 0
        && metrics.stuck_keys == 0
        && metrics.hid_discrete_p99_ms <= max_hid_p99_ms
        && metrics.video_frame_p99_ms <= max_vid_p99_ms;

    GateResult {
        gate_id: gate_id.to_owned(),
        loss_model: loss_label.to_owned(),
        passed,
        details: format!(
            "goodput={:.1}Mbps (min {:.1}), hid_p99={:.2}ms (max {:.1}), vid_p99={:.2}ms (max {:.1}), hid_loss={}, stuck={}",
            metrics.video_goodput_mbps,
            min_mbps,
            metrics.hid_discrete_p99_ms,
            max_hid_p99_ms,
            metrics.video_frame_p99_ms,
            max_vid_p99_ms,
            metrics.discrete_hid_loss,
            metrics.stuck_keys
        ),
        metrics,
        interruption_ms: None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_relay_gate(
    relay: &mut ExternalRelayHarness,
    gate_id: &str,
    rtt_ms: u64,
    loss: LossModel,
    loss_label: &str,
    min_mbps: Option<f64>,
    max_hid_p99_ms: Option<f64>,
    max_vid_p99_ms: Option<f64>,
    legacy_baseline: bool,
) -> GateResult {
    // Each direction traverses 2 legs (Caller->Relay + Relay->Callee), so half-RTT one-way delay
    // is applied once per direction via tx_state on the sender's proxy leg!
    let leg_imp = ImpairmentConfig {
        one_way_delay_us: (rtt_ms / 2) * 1000,
        loss,
        max_wire_bytes: CNUR_V3_MAX_WIRE_BYTES,
        seed: 0x3003,
        ..Default::default()
    };

    let (srv, cli, host_conn, ctrl_conn, host_bbr, h1, h2) =
        setup_relay_pair(relay, leg_imp, legacy_baseline).await;

    let enable_5s_hold = !legacy_baseline && gate_id == "GATE-RLY40-00";
    let metrics = run_mixed_workload(
        host_conn.clone(),
        ctrl_conn.clone(),
        host_bbr,
        MixedWorkloadConfig {
            duration: Duration::from_secs(6),
            target_video_mbps: 27.5,
            fps: 60,
            gop_frames: 120,
            idr_bytes: 60_000,
            pacer_cfg: VideoPacerConfig::relay_capped(4 * 1024 * 1024),
            legacy_baseline_mode: legacy_baseline,
            send_5s_held_key_segment: enable_5s_hold,
        },
    )
    .await;

    host_conn.close(0u32.into(), b"done");
    ctrl_conn.close(0u32.into(), b"done");
    srv.close();
    cli.close();
    h1.abort();
    h2.abort();

    let mut passed = metrics.discrete_hid_loss == 0 && metrics.stuck_keys == 0;
    if enable_5s_hold {
        passed &= metrics.held_key_5s_verified && metrics.hid_failsafe_releases == 0;
    }
    if let Some(m) = min_mbps {
        passed &= metrics.video_goodput_mbps >= m;
    }
    if let Some(h) = max_hid_p99_ms {
        passed &= metrics.hid_discrete_p99_ms <= h;
    }
    if let Some(v) = max_vid_p99_ms {
        passed &= metrics.video_frame_p99_ms <= v;
    }

    let hold_note = if enable_5s_hold {
        format!(", held_5s_ok={}", metrics.held_key_5s_verified)
    } else {
        String::new()
    };

    GateResult {
        gate_id: gate_id.to_owned(),
        loss_model: loss_label.to_owned(),
        passed,
        details: format!(
            "rtt={}ms goodput={:.2}Mbps, hid_p99={:.2}ms, vid_p99={:.2}ms, hid_loss={}, stuck={}{}",
            rtt_ms,
            metrics.video_goodput_mbps,
            metrics.hid_discrete_p99_ms,
            metrics.video_frame_p99_ms,
            metrics.discrete_hid_loss,
            metrics.stuck_keys,
            hold_note
        ),
        metrics,
        interruption_ms: None,
    }
}

async fn run_gate_idr_weak10(loss: LossModel, loss_label: &str) -> GateResult {
    let imp_tx = ImpairmentConfig {
        one_way_delay_us: 20_000, // 40 ms RTT
        loss,
        max_wire_bytes: 1452,
        rate_cap_bps: Some(1_250_000), // 10 Mbps
        queue_bytes_cap: Some(128 * 1024),
        seed: 0x4004,
        ..Default::default()
    };
    let imp_rx = ImpairmentConfig {
        one_way_delay_us: 20_000,
        loss,
        max_wire_bytes: 1452,
        seed: 0x4005,
        ..Default::default()
    };
    let (srv, cli, host_conn, ctrl_conn, host_bbr, _, _) = setup_direct_pair(
        imp_tx,
        imp_rx,
        false,
        SdrTransportProfile::DirectWanOrOverlay,
    )
    .await;

    let metrics = run_mixed_workload(
        host_conn.clone(),
        ctrl_conn.clone(),
        host_bbr,
        MixedWorkloadConfig {
            duration: Duration::from_secs(3),
            target_video_mbps: 9.0,
            fps: 60,
            gop_frames: 120,
            idr_bytes: 300 * 1024, // 300 KiB large IDR
            pacer_cfg: VideoPacerConfig::direct_wan(),
            legacy_baseline_mode: false,
            send_5s_held_key_segment: false,
        },
    )
    .await;

    host_conn.close(0u32.into(), b"done");
    ctrl_conn.close(0u32.into(), b"done");
    srv.close();
    cli.close();

    let passed = metrics.video_idr_decoded >= 1
        && metrics.first_idr_latency_ms <= 800.0
        && metrics.idr_self_preemptions == 0
        && metrics.discrete_hid_loss == 0
        && metrics.stuck_keys == 0;

    GateResult {
        gate_id: "GATE-IDR-WEAK10".to_owned(),
        loss_model: loss_label.to_owned(),
        passed,
        details: format!(
            "first_idr_ms={:.1} (max 800), idr_decoded={}, self_preemptions={}, hid_loss={}, stuck={}",
            metrics.first_idr_latency_ms,
            metrics.video_idr_decoded,
            metrics.idr_self_preemptions,
            metrics.discrete_hid_loss,
            metrics.stuck_keys
        ),
        metrics,
        interruption_ms: None,
    }
}

async fn run_gate_cc_recover() -> GateResult {
    // 60 fps frame-periodic video source, shallow-buffer step:
    // 100 Mbps (0..2s) -> 10 Mbps [32 KiB queue] (2..5s) -> 50 Mbps (5..10s), RTT 20 ms
    let steps = vec![
        StepBandwidthPhase {
            start_ms: 0,
            rate_bps: 12_500_000, // 100 Mbps
            queue_bytes_cap: 256 * 1024,
        },
        StepBandwidthPhase {
            start_ms: 2_000,
            rate_bps: 1_250_000, // 10 Mbps
            queue_bytes_cap: 32 * 1024, // 32 KiB shallow queue!
        },
        StepBandwidthPhase {
            start_ms: 5_000,
            rate_bps: 6_250_000, // 50 Mbps
            queue_bytes_cap: 256 * 1024,
        },
    ];
    let imp_tx = ImpairmentConfig {
        one_way_delay_us: 10_000, // 20 ms RTT
        loss: LossModel::None,
        max_wire_bytes: 1452,
        bandwidth_steps: steps,
        seed: 0x5005,
        ..Default::default()
    };
    let imp_rx = ImpairmentConfig {
        one_way_delay_us: 10_000,
        loss: LossModel::None,
        max_wire_bytes: 1452,
        seed: 0x5006,
        ..Default::default()
    };
    let (srv, cli, host_conn, ctrl_conn, host_bbr, srv_imp, _) = setup_direct_pair(
        imp_tx,
        imp_rx,
        false,
        SdrTransportProfile::DirectWanOrOverlay,
    )
    .await;

    // Sample exact shallow-buffer queue drops across the t=3..5s converged step-down window
    // (<= 1.0s after t=2s step-down, steady-state queue loss must be < 3.0%!).
    let imp_sampler = Arc::clone(&srv_imp);
    let loss_probe = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let (s3, dq3) = imp_sampler.snapshot_counts();
        tokio::time::sleep(Duration::from_secs(2)).await;
        let (s5, dq5) = imp_sampler.snapshot_counts();
        let sent_win = s5.saturating_sub(s3);
        let drop_win = dq5.saturating_sub(dq3);
        let total = sent_win.saturating_add(drop_win);
        if total == 0 {
            0.0_f64
        } else {
            (drop_win as f64) * 100.0 / (total as f64)
        }
    });

    let metrics = run_mixed_workload(
        host_conn.clone(),
        ctrl_conn.clone(),
        host_bbr,
        MixedWorkloadConfig {
            duration: Duration::from_secs(10),
            target_video_mbps: 90.0,
            fps: 60,
            gop_frames: 120,
            idr_bytes: 80_000,
            pacer_cfg: VideoPacerConfig::direct_wan(),
            legacy_baseline_mode: false,
            send_5s_held_key_segment: false,
        },
    )
    .await;
    let step_down_loss_pct = loss_probe.await.unwrap_or(100.0);

    host_conn.close(0u32.into(), b"done");
    ctrl_conn.close(0u32.into(), b"done");
    srv.close();
    cli.close();

    // Strictly check <= 2.0s post-step-up recovery window: t=6..7s (index 6, within 2.0s of t=5s!)
    let recover_within_2s_mbps = metrics
        .per_second_goodput_mbps
        .get(6)
        .copied()
        .unwrap_or(0.0);
    let step_down_mbps = metrics
        .per_second_goodput_mbps
        .get(3)
        .copied()
        .unwrap_or(0.0);
    let passed = recover_within_2s_mbps >= 42.5
        && step_down_loss_pct < 3.0
        && step_down_mbps > 2.0
        && metrics.discrete_hid_loss == 0
        && metrics.stuck_keys == 0;

    GateResult {
        gate_id: "GATE-CC-RECOVER".to_owned(),
        loss_model: "step-100-10-50".to_owned(),
        passed,
        details: format!(
            "step_down_s3={:.1}Mbps, step_down_loss_s3_5={:.2}% (<3%), recover_s6_within_2s={:.1}Mbps (>=42.5), per_sec={:?}, hid_loss={}",
            step_down_mbps,
            step_down_loss_pct,
            recover_within_2s_mbps,
            metrics.per_second_goodput_mbps,
            metrics.discrete_hid_loss
        ),
        metrics,
        interruption_ms: None,
    }
}

async fn run_gate_mbb_renew(relay: &mut ExternalRelayHarness) -> GateResult {
    // Open two external relay sessions and execute Make-Before-Break dual-send HID handoff
    // with invariant logic-session boot_epoch_id -> interruption <= 50ms, 0 duplicate clicks, 0 loss!
    let imp = ImpairmentConfig {
        one_way_delay_us: 10_000,
        loss: LossModel::None,
        max_wire_bytes: CNUR_V3_MAX_WIRE_BYTES,
        seed: 0x6006,
        ..Default::default()
    };
    let (s1, c1, host1, ctrl1, _, h1a, h1b) = setup_relay_pair(relay, imp.clone(), false).await;
    let (s2, c2, host2, ctrl2, _, h2a, h2b) = setup_relay_pair(relay, imp, false).await;

    let mut tx = HidControllerSender::new(16, 0x9988_7766);
    let mut rx = HidHostReceiverFsm::new(16);
    let t0 = Instant::now();

    // Send 10 events on conn1, then mirror 5 events on BOTH conn1 & conn2 (MBB window), then switch to conn2!
    let mut total_clicks_applied = 0_u64;
    let mut handoff_gap_ms = 0.0_f64;

    for i in 0..20_u8 {
        let now_us = t0.elapsed().as_micros() as u64;
        let ev = if i % 2 == 0 {
            vec![HidEventWireV1::key_down(4 + (i / 2))]
        } else {
            vec![HidEventWireV1::key_up(4 + (i / 2))]
        };
        let pkt = tx.push_events_and_build(ev, now_us);
        let wire = Bytes::from(pkt.encode().unwrap());
        let send_ts = Instant::now();

        if i < 8 {
            let _ = ctrl1.send_datagram(wire);
            let d = tokio::time::timeout(Duration::from_secs(1), host1.read_datagram())
                .await
                .unwrap()
                .unwrap();
            let decoded = HidDatagramV1::decode(&d).unwrap();
            let (acts, pong) = rx.on_datagram(&decoded, t0.elapsed().as_micros() as u64, 1);
            total_clicks_applied += acts.len() as u64;
            tx.on_host_pong(&pong.unwrap());
        } else if i < 12 {
            // MBB dual-send on conn1 + conn2 with SAME boot_epoch_id!
            let _ = ctrl1.send_datagram(wire.clone());
            let _ = ctrl2.send_datagram(wire);
            let d1 = tokio::time::timeout(Duration::from_secs(1), host1.read_datagram())
                .await
                .unwrap()
                .unwrap();
            let d2 = tokio::time::timeout(Duration::from_secs(1), host2.read_datagram())
                .await
                .unwrap()
                .unwrap();
            let (a1, p1) = rx.on_datagram(
                &HidDatagramV1::decode(&d1).unwrap(),
                t0.elapsed().as_micros() as u64,
                1,
            );
            let (a2, p2) = rx.on_datagram(
                &HidDatagramV1::decode(&d2).unwrap(),
                t0.elapsed().as_micros() as u64,
                1,
            );
            // Zero duplicate actions across conn1 + conn2!
            total_clicks_applied += (a1.len() + a2.len()) as u64;
            tx.on_host_pong(&p1.unwrap());
            tx.on_host_pong(&p2.unwrap());
            if i == 8 {
                handoff_gap_ms = send_ts.elapsed().as_secs_f64() * 1000.0;
            }
        } else {
            if i == 12 {
                // Drain/close old session 1 -> triggers Go SettleOnClose
                host1.close(0u32.into(), b"path-upgraded");
                ctrl1.close(0u32.into(), b"path-upgraded");
            }
            let _ = ctrl2.send_datagram(wire);
            let d = tokio::time::timeout(Duration::from_secs(1), host2.read_datagram())
                .await
                .unwrap()
                .unwrap();
            let (acts, pong) = rx.on_datagram(
                &HidDatagramV1::decode(&d).unwrap(),
                t0.elapsed().as_micros() as u64,
                1,
            );
            total_clicks_applied += acts.len() as u64;
            tx.on_host_pong(&pong.unwrap());
        }
    }

    host2.close(0u32.into(), b"done");
    ctrl2.close(0u32.into(), b"done");
    s1.close();
    c1.close();
    s2.close();
    c2.close();
    h1a.abort();
    h1b.abort();
    h2a.abort();
    h2b.abort();

    let passed = total_clicks_applied == 20 && handoff_gap_ms <= 50.0 && !rx.is_any_input_held();
    GateResult {
        gate_id: "GATE-MBB-RENEW".to_owned(),
        loss_model: "mbb-dual-session".to_owned(),
        passed,
        details: format!(
            "applied={}/20 (0 dup, 0 loss), handoff_ms={:.2} (max 50), stuck={}",
            total_clicks_applied,
            handoff_gap_ms,
            rx.is_any_input_held()
        ),
        metrics: MixedWorkloadMetrics {
            hid_discrete_sent: 20,
            hid_discrete_received: total_clicks_applied,
            discrete_hid_loss: 20_u64.saturating_sub(total_clicks_applied),
            stuck_keys: u64::from(rx.is_any_input_held()),
            ..Default::default()
        },
        interruption_ms: Some(handoff_gap_ms),
    }
}

async fn send_and_decode_real_idr(
    host_conn: &quinn::Connection,
    ctrl_conn: &quinn::Connection,
    frame_id: u32,
    payload_len: usize,
) -> (u64, usize) {
    let payload = vec![0x5A_u8; payload_len];
    let frame = VideoUniStreamFrameV1::new(
        1,
        frame_id,
        true,
        VideoFrameMetaV1 {
            capture_mono_us: 1_000_000,
            payload_len: payload_len as u32,
            ref_frame_id: frame_id,
            width: 1920,
            height: 1080,
            codec_id: VideoCodecId::SyntheticBench,
            deadline_2ms: 125,
        },
        payload,
    )
    .expect("valid IDR frame");
    let wire = frame.encode().expect("encode IDR");

    let mut send = host_conn.open_uni().await.expect("open_uni IDR");
    let _ = send.set_priority(PRIORITY_VIDEO_IDR_UNI_STREAM);
    let send_fut = async move {
        send.write_all(&wire).await.expect("write IDR");
        send.finish().expect("finish IDR");
    };
    let recv_fut = async {
        let mut recv = ctrl_conn.accept_uni().await.expect("accept_uni IDR");
        let mut hdr_buf = [0_u8; VIDEO_STREAM_HEADER_BYTES];
        recv.read_exact(&mut hdr_buf).await.expect("read IDR hdr");
        let (app_hdr, meta) = VideoUniStreamFrameV1::decode_header(&hdr_buf).expect("decode IDR hdr");
        let mut body = vec![0_u8; meta.payload_len as usize];
        recv.read_exact(&mut body).await.expect("read IDR body");
        let decoded_frame = VideoUniStreamFrameV1 {
            app_header: app_hdr,
            meta,
            payload: body,
        };
        let mut reorder = VideoReorderBuffer::new(1);
        let outcome = reorder.on_frame_received(decoded_frame, 1_010_000, 10_000);
        let ok_idr = outcome
            .decoded_frames
            .iter()
            .filter(|f| f.is_keyframe())
            .count() as u64;
        (ok_idr, reorder.stats().decoded_goodput_bytes as usize)
    };
    let (_, res) = tokio::join!(send_fut, recv_fut);
    res
}

async fn run_cold_recovery_gates() -> Vec<GateResult> {
    let mut results = Vec::new();
    let peer_fp = [0xAA_u8; 48];
    let inst_nonce = [0x11_u8; 16];

    // 1. GATE-COLD-HOT: real probe timeout -> PathOrchestrator standby promotion -> HID + real VideoUniStreamFrameV1 IDR (<= 800 ms)
    {
        let (s1, c1, h1, k1, _, imp1_s, imp1_c) = setup_direct_pair(
            ImpairmentConfig::default(),
            ImpairmentConfig::default(),
            false,
            SdrTransportProfile::DirectLan,
        )
        .await;
        let (s2, c2, h2, k2, _, _, _) = setup_direct_pair(
            ImpairmentConfig::default(),
            ImpairmentConfig::default(),
            false,
            SdrTransportProfile::DirectLan,
        )
        .await;

        let mut orch = PathOrchestrator::new(
            peer_fp,
            inst_nonce,
            Arc::new(RemoteControlLifecyclePolicy),
        );
        orch.handle_input(
            100,
            PathInput::CandidateConnected(PathCandidate {
                conn_id: 1,
                kind: PathKind::Lan,
                initial_rtt_ms: 2,
                leg_id: 1,
                is_renewal_replacement: false,
            }),
        );
        let gen1 = match orch.poll_output() {
            Some(PathOutput::SendPathPromote {
                conn_id: 1,
                promote_generation,
                ..
            }) => promote_generation,
            other => panic!("expected primary promote, got {other:?}"),
        };
        orch.handle_input(
            105,
            PathInput::PromoteAck {
                conn_id: 1,
                promote_generation: gen1,
                accepted: true,
            },
        );
        while orch.poll_output().is_some() {}

        // Register warm standby conn_id = 2
        orch.handle_input(
            110,
            PathInput::CandidateConnected(PathCandidate {
                conn_id: 2,
                kind: PathKind::Lan,
                initial_rtt_ms: 3,
                leg_id: 2,
                is_renewal_replacement: false,
            }),
        );

        // Hold key 'W' (26) on active primary conn_id = 1 via real HidControllerSender -> HidHostReceiverFsm
        let mut hid_tx = HidControllerSender::new(16, 0xC01D_0001);
        let mut hid_rx = HidHostReceiverFsm::new(16);
        let down_pkt = hid_tx.push_events_and_build(vec![HidEventWireV1::key_down(26)], 100_000);
        let _ = k1.send_datagram(Bytes::from(down_pkt.encode().unwrap()));
        let d_down = h1.read_datagram().await.unwrap();
        let (a_down, pong_down) = hid_rx.on_datagram(&HidDatagramV1::decode(&d_down).unwrap(), 101_000, 1);
        assert_eq!(a_down, vec![InjectedHidAction::KeyDown(26)]);
        hid_tx.on_host_pong(&pong_down.unwrap());
        assert!(hid_rx.is_any_input_held());

        // Cut primary path -> real probe timeout detects silence -> PathOrchestrator promotes hot standby conn_id = 2!
        let t_cut = Instant::now();
        imp1_s.set_blackhole(true);
        imp1_c.set_blackhole(true);
        let probe_res = tokio::time::timeout(Duration::from_millis(120), k1.read_datagram()).await;
        assert!(probe_res.is_err(), "primary blackhole must trigger probe timeout");

        orch.handle_input(230, PathInput::PrimarySilentBlackholeDetected);
        let mut promoted_standby = false;
        let mut gen2 = 0_u64;
        while let Some(out) = orch.poll_output() {
            if let PathOutput::SendPathPromote {
                conn_id: 2,
                promote_generation,
                ..
            } = out
            {
                promoted_standby = true;
                gen2 = promote_generation;
            }
        }
        assert!(promoted_standby, "orchestrator must promote standby conn_id=2");
        orch.handle_input(
            235,
            PathInput::PromoteAck {
                conn_id: 2,
                promote_generation: gen2,
                accepted: true,
            },
        );
        assert_eq!(orch.promoted_conn_id(), Some(2));

        // Release held key over newly promoted conn_id = 2 and decode real 48 KiB VideoUniStreamFrameV1 IDR!
        let up_pkt = hid_tx.push_events_and_build(vec![HidEventWireV1::key_up(26)], 240_000);
        let _ = k2.send_datagram(Bytes::from(up_pkt.encode().unwrap()));
        let d_up = h2.read_datagram().await.unwrap();
        let (a_up, _) = hid_rx.on_datagram(&HidDatagramV1::decode(&d_up).unwrap(), 242_000, 2);
        assert_eq!(a_up, vec![InjectedHidAction::KeyUp(26)]);
        let (idr_ok, idr_bytes) = send_and_decode_real_idr(&h2, &k2, 2, 48 * 1024).await;
        let gap_ms = t_cut.elapsed().as_secs_f64() * 1000.0;

        s1.close();
        c1.close();
        s2.close();
        c2.close();
        let passed = gap_ms <= 800.0 && idr_ok == 1 && !hid_rx.is_any_input_held();
        results.push(GateResult {
            gate_id: "GATE-COLD-HOT".to_owned(),
            loss_model: "hot-standby-failover".to_owned(),
            passed,
            details: format!(
                "recovery_ms={gap_ms:.2} (max 800), promoted_conn=2, idr_decoded={idr_ok} ({idr_bytes}B), stuck={}",
                hid_rx.is_any_input_held()
            ),
            metrics: MixedWorkloadMetrics {
                video_idr_decoded: idr_ok,
                stuck_keys: u64::from(hid_rx.is_any_input_held()),
                ..Default::default()
            },
            interruption_ms: Some(gap_ms),
        });
    }

    // 2. GATE-COLD-NET: NetworkChanged + >500ms FailsafeLatched (F24 + zero late re-press) + 1-RTT reconnect + real IDR (<= 1500 ms)
    {
        let srv_id = DeviceIdentity::generate().unwrap();
        let cli_id = DeviceIdentity::generate().unwrap();
        let srv_pk = srv_id.public_key_array();
        let srv_fp = srv_id.fingerprint_sha384();
        let cli_pk = cli_id.public_key_array();

        let (srv_sock, srv_mux) = SdrRelayMuxSocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            PacketBufPool::new(),
            None,
        )
        .unwrap();
        let server = SdrQuicServer::bind_on_socket(
            srv_sock,
            &srv_id,
            TrustPolicy::PinnedPubkeys(vec![cli_pk]),
            PinnedOnlySessionStorage::new(None),
            AppAlpnNamespace::MiniSdrRemoteControlV1,
            srv_mux.registry(),
            4 * 1024 * 1024,
            1024 * 1024,
            None,
        )
        .unwrap();
        let srv_addr = server.local_addr().unwrap();
        let pool = PeerSessionStorePool::new();

        // Warm 1st connection to receive 1-RTT session ticket
        let (cli_sock1, _) = SdrRelayMuxSocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            PacketBufPool::new(),
            None,
        )
        .unwrap();
        let cli1 = SdrQuicClient::on_socket(
            cli_sock1,
            pool.clone(),
            AppAlpnNamespace::MiniSdrRemoteControlV1,
        )
        .unwrap();
        let (a1, c1) = tokio::join!(
            server.accept(),
            cli1.connect(srv_addr, &cli_id, &srv_pk, &srv_fp, SdrTransportProfile::DirectLan)
        );
        let a1 = a1.unwrap().unwrap();
        let (c1, _) = c1.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;

        let mut orch = PathOrchestrator::new(
            srv_fp,
            inst_nonce,
            Arc::new(RemoteControlLifecyclePolicy),
        );
        orch.handle_input(
            100,
            PathInput::CandidateConnected(PathCandidate {
                conn_id: 1,
                kind: PathKind::Lan,
                initial_rtt_ms: 2,
                leg_id: 1,
                is_renewal_replacement: false,
            }),
        );
        let g1 = match orch.poll_output() {
            Some(PathOutput::SendPathPromote {
                promote_generation, ..
            }) => promote_generation,
            other => panic!("expected promote, got {other:?}"),
        };
        orch.handle_input(
            105,
            PathInput::PromoteAck {
                conn_id: 1,
                promote_generation: g1,
                accepted: true,
            },
        );
        while orch.poll_output().is_some() {}

        // Hold isolated Left Alt (0xE2) on conn 1 -> verifies F24 mask pulse + zero late re-press!
        let mut hid_tx = HidControllerSender::new(16, 0xC01D_0002);
        let mut hid_rx = HidHostReceiverFsm::new(16);
        let alt_pkt = hid_tx.push_events_and_build(vec![HidEventWireV1::key_down(0xE2)], 100_000);
        let _ = c1.send_datagram(Bytes::from(alt_pkt.encode().unwrap()));
        let d_alt = a1.conn.read_datagram().await.unwrap();
        let (a_alt, p_alt) = hid_rx.on_datagram(&HidDatagramV1::decode(&d_alt).unwrap(), 101_000, 1);
        assert_eq!(a_alt, vec![InjectedHidAction::KeyDown(0xE2)]);
        hid_tx.on_host_pong(&p_alt.unwrap());

        // Simulate NetworkChanged + >500ms outage -> FailsafeLatched auto-releases Alt with F24!
        let t_cut = Instant::now();
        c1.close(0u32.into(), b"net-changed");
        a1.conn.close(0u32.into(), b"net-changed");
        let wd_acts = hid_rx.on_watchdog_tick(650_000);
        assert_eq!(
            wd_acts,
            vec![
                InjectedHidAction::KeyDown(HID_SCANCODE_F24),
                InjectedHidAction::KeyUp(HID_SCANCODE_F24),
                InjectedHidAction::KeyUp(0xE2),
            ]
        );
        assert!(matches!(hid_rx.failsafe_state(), FailsafeState::Latched { .. }));
        assert!(!hid_rx.is_any_input_held());
        // Late old-seq heartbeat carrying Alt pressed MUST NOT re-press Alt!
        let late_hb = hid_tx.poll_periodic_datagram(660_000, 2_000).unwrap();
        let (late_acts, _) = hid_rx.on_datagram(&late_hb, 661_000, 1);
        assert!(late_acts.is_empty(), "FailsafeLatched must block late re-press");

        orch.handle_input(650, PathInput::NetworkChanged);
        let mut saw_probe = false;
        while let Some(o) = orch.poll_output() {
            if matches!(o, PathOutput::StartDirectProbe { .. }) {
                saw_probe = true;
            }
        }
        assert!(saw_probe, "NetworkChanged must trigger direct probe");

        let (cli_sock2, _) = SdrRelayMuxSocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            PacketBufPool::new(),
            None,
        )
        .unwrap();
        let cli2 = SdrQuicClient::on_socket(
            cli_sock2,
            pool.clone(),
            AppAlpnNamespace::MiniSdrRemoteControlV1,
        )
        .unwrap();
        let (a2, c2) = tokio::join!(
            server.accept(),
            cli2.connect(srv_addr, &cli_id, &srv_pk, &srv_fp, SdrTransportProfile::DirectLan)
        );
        let a2 = a2.unwrap().unwrap();
        let (c2, _) = c2.unwrap();
        let (idr_ok, idr_bytes) = send_and_decode_real_idr(&a2.conn, &c2, 3, 48 * 1024).await;
        let gap_ms = t_cut.elapsed().as_secs_f64() * 1000.0;
        server.close();
        cli1.close();
        cli2.close();
        let passed = gap_ms <= 1500.0
            && pool.tickets_taken() >= 1
            && idr_ok == 1
            && late_acts.is_empty()
            && !hid_rx.is_any_input_held();
        results.push(GateResult {
            gate_id: "GATE-COLD-NET".to_owned(),
            loss_model: "1rtt-network-changed".to_owned(),
            passed,
            details: format!(
                "recovery_ms={gap_ms:.2} (max 1500), tickets_taken={}, idr_decoded={idr_ok} ({idr_bytes}B), f24_pulses={}, late_repress={}, stuck={}",
                pool.tickets_taken(),
                hid_rx.stats().f24_mask_pulses_injected,
                late_acts.len(),
                hid_rx.is_any_input_held()
            ),
            metrics: MixedWorkloadMetrics {
                video_idr_decoded: idr_ok,
                stuck_keys: u64::from(hid_rx.is_any_input_held()),
                ..Default::default()
            },
            interruption_ms: Some(gap_ms),
        });
    }

    // 3. GATE-COLD-BH: silent blackhole >500ms -> FailsafeLatched + PathOrchestrator rescue + real IDR (<= 2000 ms)
    {
        let (s1, c1, h1, k1, _, imp1_s, imp1_c) = setup_direct_pair(
            ImpairmentConfig::default(),
            ImpairmentConfig::default(),
            false,
            SdrTransportProfile::DirectLan,
        )
        .await;

        let mut orch = PathOrchestrator::new(
            peer_fp,
            inst_nonce,
            Arc::new(RemoteControlLifecyclePolicy),
        );
        orch.handle_input(
            100,
            PathInput::CandidateConnected(PathCandidate {
                conn_id: 1,
                kind: PathKind::Lan,
                initial_rtt_ms: 2,
                leg_id: 1,
                is_renewal_replacement: false,
            }),
        );
        let g1 = match orch.poll_output() {
            Some(PathOutput::SendPathPromote {
                promote_generation, ..
            }) => promote_generation,
            other => panic!("expected promote, got {other:?}"),
        };
        orch.handle_input(
            105,
            PathInput::PromoteAck {
                conn_id: 1,
                promote_generation: g1,
                accepted: true,
            },
        );
        while orch.poll_output().is_some() {}

        let mut hid_tx = HidControllerSender::new(16, 0xC01D_0003);
        let mut hid_rx = HidHostReceiverFsm::new(16);
        let down_pkt = hid_tx.push_events_and_build(vec![HidEventWireV1::key_down(4)], 100_000);
        let _ = k1.send_datagram(Bytes::from(down_pkt.encode().unwrap()));
        let d_down = h1.read_datagram().await.unwrap();
        let (a_down, p_down) = hid_rx.on_datagram(&HidDatagramV1::decode(&d_down).unwrap(), 101_000, 1);
        assert_eq!(a_down, vec![InjectedHidAction::KeyDown(4)]);
        hid_tx.on_host_pong(&p_down.unwrap());

        let t_cut = Instant::now();
        imp1_s.set_blackhole(true);
        imp1_c.set_blackhole(true);
        // Real 550 ms probe timeout (>500ms watchdog threshold) triggers FailsafeLatched + parallel rescue!
        let probe_res = tokio::time::timeout(Duration::from_millis(550), k1.read_datagram()).await;
        assert!(probe_res.is_err());

        let wd_acts = hid_rx.on_watchdog_tick(660_000);
        assert_eq!(wd_acts, vec![InjectedHidAction::KeyUp(4)]);
        assert!(matches!(hid_rx.failsafe_state(), FailsafeState::Latched { .. }));
        let late_hb = hid_tx.poll_periodic_datagram(670_000, 2_000).unwrap();
        let (late_acts, _) = hid_rx.on_datagram(&late_hb, 671_000, 1);
        assert!(late_acts.is_empty(), "FailsafeLatched must forbid late re-press");

        orch.handle_input(660, PathInput::PrimarySilentBlackholeDetected);
        let mut saw_rescue_dial = false;
        while let Some(o) = orch.poll_output() {
            if matches!(
                o,
                PathOutput::StartDirectProbe { .. } | PathOutput::StartRelayDial { .. }
            ) {
                saw_rescue_dial = true;
            }
        }
        assert!(saw_rescue_dial, "silent blackhole without standby must launch parallel rescue");

        let (s2, c2, h2, k2, _, _, _) = setup_direct_pair(
            ImpairmentConfig::default(),
            ImpairmentConfig::default(),
            false,
            SdrTransportProfile::DirectLan,
        )
        .await;
        let (idr_ok, idr_bytes) = send_and_decode_real_idr(&h2, &k2, 4, 48 * 1024).await;
        let gap_ms = t_cut.elapsed().as_secs_f64() * 1000.0;
        s1.close();
        c1.close();
        s2.close();
        c2.close();
        let passed = gap_ms <= 2000.0
            && idr_ok == 1
            && late_acts.is_empty()
            && !hid_rx.is_any_input_held();
        results.push(GateResult {
            gate_id: "GATE-COLD-BH".to_owned(),
            loss_model: "silent-blackhole-rescue".to_owned(),
            passed,
            details: format!(
                "recovery_ms={gap_ms:.2} (max 2000), idr_decoded={idr_ok} ({idr_bytes}B), late_repress={}, stuck={}",
                late_acts.len(),
                hid_rx.is_any_input_held()
            ),
            metrics: MixedWorkloadMetrics {
                video_idr_decoded: idr_ok,
                stuck_keys: u64::from(hid_rx.is_any_input_held()),
                ..Default::default()
            },
            interruption_ms: Some(gap_ms),
        });
    }

    results
}

#[derive(Clone, Debug)]
pub struct ModeBNodeAggConfig {
    /// Optional local external relay binary path for self-contained smoke verification; when `None`,
    /// attaches to an externally managed relay at `relay_http_addr` / `relay_udp_addr`.
    pub relay_bin: Option<std::path::PathBuf>,
    pub relay_http_addr: SocketAddr,
    pub relay_udp_addr: SocketAddr,
    pub hub_seed: [u8; 32],
    /// Multi-client source IP pool (e.g. `10.201.0.10..10.201.0.73` in Linux `ns_ctrl`, or
    /// automatic `127.0.0.10..127.0.0.73` when targeting loopback `127.0.0.1`) so 64+ concurrent
    /// sessions respect production `MaxSessionsPerIP=8` / `signalIPLim=20` / `relayOpenIPLim=20`.
    pub client_bind_ips: Vec<std::net::IpAddr>,
    pub sessions: usize,
    pub duration_secs: u64,
    pub git_commit_sha: String,
    pub kernel_release: String,
    pub cpu_cores: u32,
    pub veth_offloads_disabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ModeBNodeAggReport {
    pub mode: String,
    pub gate_id: String,
    pub git_commit_sha: String,
    pub kernel_release: String,
    pub cpu_cores: u32,
    pub veth_offloads_disabled: bool,
    pub concurrent_sessions: usize,
    pub duration_secs: f64,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub aggregate_gbps: f64,
    pub bidirectional_pps: f64,
    pub relay_latency_p99_ms: f64,
    pub relay_loss_pct: f64,
    pub passed: bool,
}

async fn bind_cnur_v3_peer_socket(
    sock: &tokio::net::UdpSocket,
    relay_addr: SocketAddr,
    token: &[u8; 8],
    subkeys: &CnurV3RoleSubkeys,
    obf_key: &[u8; 32],
    bucket_30s: u64,
) -> Result<(), String> {
    let mut req_nonce = [0_u8; 16];
    aws_lc_rs::rand::fill(&mut req_nonce).map_err(|_| "rand".to_owned())?;
    let mut pad20 = [0_u8; 20];
    aws_lc_rs::rand::fill(&mut pad20).map_err(|_| "rand".to_owned())?;
    let req = encode_v3_bind_req(subkeys, obf_key, token, bucket_30s, &req_nonce, 1, 0, &pad20, &[])
        .map_err(|e| e.to_string())?;
    let mut buf = [0_u8; 2048];
    let mut cookie = None;
    for _attempt in 0..8 {
        if let Some(c) = cookie {
            let mut cli_nonce = [0_u8; 12];
            let mut pad8 = [0_u8; 8];
            aws_lc_rs::rand::fill(&mut cli_nonce).map_err(|_| "rand".to_owned())?;
            aws_lc_rs::rand::fill(&mut pad8).map_err(|_| "rand".to_owned())?;
            let conf = encode_v3_bind_confirm(
                subkeys, obf_key, token, bucket_30s, &cli_nonce, &req_nonce, &c, 1, 0, &pad8, &[],
            )
            .map_err(|e| e.to_string())?;
            let _ = sock.send_to(&conf, relay_addr).await;
        } else {
            let _ = sock.send_to(&req, relay_addr).await;
        }
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(250), sock.recv_from(&mut buf)).await
        {
            match decode_v3_r2c_control(subkeys, token, &buf[..n]) {
                Some(CnurV3R2cControlPacket::BindChallenge(ch))
                    if ch.client_nonce16 == req_nonce =>
                {
                    cookie = Some(ch.cookie24);
                    let mut cli_nonce = [0_u8; 12];
                    let mut pad8 = [0_u8; 8];
                    aws_lc_rs::rand::fill(&mut cli_nonce).map_err(|_| "rand".to_owned())?;
                    aws_lc_rs::rand::fill(&mut pad8).map_err(|_| "rand".to_owned())?;
                    let conf = encode_v3_bind_confirm(
                        subkeys,
                        obf_key,
                        token,
                        bucket_30s,
                        &cli_nonce,
                        &req_nonce,
                        &ch.cookie24,
                        1,
                        0,
                        &pad8,
                        &[],
                    )
                    .map_err(|e| e.to_string())?;
                    let _ = sock.send_to(&conf, relay_addr).await;
                }
                Some(CnurV3R2cControlPacket::BindAck(_)) => return Ok(()),
                _ => {}
            }
        }
    }
    Err("CNUR v3 bind timed out".to_owned())
}

/// Real 64-session concurrent bidirectional CNUR v3 data-plane generator for Mode B Linux 4-vCPU
/// `GATE-NODE-AGG` (`>= 64` sessions, `>= 1.0 Gbps`, `>= 150k pps`, P99 `<= 1.0 ms`, `< 0.1%` loss).
pub async fn run_mode_b_node_agg(cfg: ModeBNodeAggConfig) -> Result<ModeBNodeAggReport, String> {
    let harness = if let Some(ref relay_bin) = cfg.relay_bin {
        ExternalRelayHarness::start_for_mode_b(relay_bin, cfg.cpu_cores.max(1) as usize)
            .await
            .map_err(|e| format!("start local external relay for mode-b: {e}"))?
    } else {
        ExternalRelayHarness::connect_external(
            cfg.relay_http_addr,
            cfg.relay_udp_addr,
            &cfg.hub_seed,
        )
        .await
        .map_err(|e| format!("connect external relay: {e}"))?
    };
    let mut relay_udp_addr = harness.udp_v3_addr();

    let sessions = cfg.sessions.max(1);
    let client_bind_ips: Vec<std::net::IpAddr> = if !cfg.client_bind_ips.is_empty() {
        cfg.client_bind_ips.clone()
    } else if relay_udp_addr.ip() == std::net::IpAddr::V4(Ipv4Addr::LOCALHOST) {
        // Default loopback alias pool 127.0.0.10..127.0.0.73 (64 distinct client IPs)
        (10_u8..74_u8)
            .map(|last| std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)))
            .collect()
    } else {
        Vec::new()
    };

    let mut pairs = Vec::with_capacity(sessions);
    for idx in 0..sessions {
        let client_ip = if client_bind_ips.is_empty() {
            None
        } else {
            Some(client_bind_ips[idx % client_bind_ips.len()])
        };
        let (open_resp, invite) = harness
            .open_distinct_pair_rc_udp_v3_session(client_ip)
            .await
            .map_err(|e| format!("open distinct RC v3 session #{idx}: {e}"))?;
        if let Ok(parsed_addr) = open_resp.udp_addr.parse::<SocketAddr>() {
            relay_udp_addr = parsed_addr;
        }
        let caller_tok: [u8; 8] = decode_strict_b64url(open_resp.udp_session_token_b64.as_str())
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "caller v3 token len".to_owned())?;
        let caller_key: [u8; 32] = decode_strict_b64url(open_resp.udp_binding_key_b64.as_str())
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "caller key len".to_owned())?;
        let callee_tok: [u8; 8] = decode_strict_b64url(invite.udp_session_token_b64.as_str())
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "callee v3 token len".to_owned())?;
        let callee_key: [u8; 32] = decode_strict_b64url(invite.udp_binding_key_b64.as_str())
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "callee key len".to_owned())?;
        let obf_key: [u8; 32] = open_resp
            .legs
            .as_ref()
            .and_then(|ls| ls.iter().find(|l| l.kind == PathLegKind::CnurV3))
            .and_then(|l| l.udp_v3_obf_key_b64.as_ref())
            .and_then(|b64| decode_strict_b64url(b64.as_str()).ok())
            .and_then(|v| v.try_into().ok())
            .unwrap_or_else(|| harness.udp_v3_obf_key());
        let bucket_30s = open_resp.server_open_unix_sec().unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        }) / 30;
        let caller_subkeys = Arc::new(CnurV3RoleSubkeys::derive(&caller_key, &caller_tok));
        let callee_subkeys = Arc::new(CnurV3RoleSubkeys::derive(&callee_key, &callee_tok));

        let bind_addr = match client_ip {
            Some(ip) => SocketAddr::new(ip, 0),
            None if relay_udp_addr.is_ipv6() => {
                SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
            }
            None => SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        };
        let s_caller = Arc::new(
            tokio::net::UdpSocket::bind(bind_addr)
                .await
                .map_err(|e| format!("bind caller UDP on {bind_addr}: {e}"))?,
        );
        let s_callee = Arc::new(
            tokio::net::UdpSocket::bind(bind_addr)
                .await
                .map_err(|e| format!("bind callee UDP on {bind_addr}: {e}"))?,
        );
        let (b1, b2) = tokio::join!(
            bind_cnur_v3_peer_socket(
                &s_caller,
                relay_udp_addr,
                &caller_tok,
                &caller_subkeys,
                &obf_key,
                bucket_30s,
            ),
            bind_cnur_v3_peer_socket(
                &s_callee,
                relay_udp_addr,
                &callee_tok,
                &callee_subkeys,
                &obf_key,
                bucket_30s,
            )
        );
        b1?;
        b2?;
        pairs.push((
            s_caller,
            caller_tok,
            caller_subkeys,
            s_callee,
            callee_tok,
            callee_subkeys,
        ));
    }

    let stop = Arc::new(AtomicBool::new(false));
    let total_sent = Arc::new(AtomicU64::new(0));
    let total_recv = Arc::new(AtomicU64::new(0));
    let total_recv_bytes = Arc::new(AtomicU64::new(0));
    let lat_samples = Arc::new(std::sync::Mutex::new(Vec::<u64>::with_capacity(65_536)));
    let t0 = Instant::now();
    let dur = Duration::from_secs(cfg.duration_secs.max(1));

    let mut tasks = Vec::with_capacity(sessions * 2 + 8);
    let mut tx_legs: Vec<(Arc<tokio::net::UdpSocket>, [u8; 8], Arc<CnurV3RoleSubkeys>)> =
        Vec::with_capacity(sessions * 2);

    for (s_caller, caller_tok, caller_subkeys, s_callee, callee_tok, callee_subkeys) in pairs {
        for (tx_sock, tx_tok, tx_keys, rx_sock, rx_tok, rx_keys) in [
            (
                Arc::clone(&s_caller),
                caller_tok,
                Arc::clone(&caller_subkeys),
                Arc::clone(&s_callee),
                callee_tok,
                Arc::clone(&callee_subkeys),
            ),
            (s_callee, callee_tok, callee_subkeys, s_caller, caller_tok, caller_subkeys),
        ] {
            let stop_rx = Arc::clone(&stop);
            let recv_c = Arc::clone(&total_recv);
            let recv_b = Arc::clone(&total_recv_bytes);
            let lats_c = Arc::clone(&lat_samples);
            tasks.push(tokio::spawn(async move {
                let mut buf = [0_u8; 2048];
                let mut local_lats = Vec::with_capacity(1024);
                let mut idx = 0_u64;
                while !stop_rx.load(Ordering::Relaxed) {
                    match tokio::time::timeout(Duration::from_millis(20), rx_sock.recv(&mut buf))
                        .await
                    {
                        Ok(Ok(n)) if n >= 28 => {
                            if let Ok((_, payload)) = decode_v3_data_frame(
                                &rx_keys,
                                CnurV3Direction::R2c,
                                &rx_tok,
                                &buf[..n],
                                None,
                            ) && payload.len() >= 8
                            {
                                let sent_us = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                                let now_us = t0.elapsed().as_micros() as u64;
                                recv_c.fetch_add(1, Ordering::Relaxed);
                                recv_b.fetch_add(n as u64, Ordering::Relaxed);
                                idx += 1;
                                if idx.is_multiple_of(16) && local_lats.len() < 2048 {
                                    local_lats.push(now_us.saturating_sub(sent_us));
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if let Ok(mut g) = lats_c.lock() {
                    g.extend_from_slice(&local_lats);
                }
            }));
            tx_legs.push((tx_sock, tx_tok, tx_keys));
        }
    }

    // Batch-paced TX worker pool (<= 8 workers instead of 128 x 760us sleep timers) to avoid
    // Tokio 1 ms timer-wheel quantization jitter on Linux 4-vCPU <= 1.0 ms P99 target.
    let worker_count = tx_legs.len().clamp(1, 8);
    let chunk_size = tx_legs.len().div_ceil(worker_count);
    for chunk in tx_legs.chunks(chunk_size) {
        let mut legs: Vec<(Arc<tokio::net::UdpSocket>, [u8; 8], Arc<CnurV3RoleSubkeys>, u32)> =
            chunk
                .iter()
                .map(|(s, tok, keys)| (Arc::clone(s), *tok, Arc::clone(keys), 1_u32))
                .collect();
        let stop_tx = Arc::clone(&stop);
        let sent_c = Arc::clone(&total_sent);
        tasks.push(tokio::spawn(async move {
            let mut payload = vec![0x5Au8; CNUR_V3_MAX_QUIC_PAYLOAD_BYTES];
            // Target 1,300 pps per unidirectional leg (166,400 pps / ~1.63 Gbps across 64 sessions):
            // 2 ms batch tick emits [3, 2, 3, 2, 3] = 13 pkts / 10 ms (1,300 pps/leg) with only 500 wakes/sec/worker.
            let batch_interval = Duration::from_millis(MODE_B_BATCH_INTERVAL_MS);
            let mut next_tick = Instant::now();
            let mut tick_idx: u64 = 0;
            while !stop_tx.load(Ordering::Relaxed) {
                let bursts_per_leg = mode_b_bursts_per_leg(tick_idx);
                for _ in 0..bursts_per_leg {
                    let now_us = t0.elapsed().as_micros() as u64;
                    payload[0..8].copy_from_slice(&now_us.to_be_bytes());
                    for (tx_sock, tx_tok, tx_keys, out_seq) in &mut legs {
                        if let Ok(wire) = encode_v3_data_frame(
                            tx_keys,
                            CnurV3Direction::C2r,
                            tx_tok,
                            *out_seq,
                            &payload,
                        ) && tx_sock.send_to(&wire, relay_udp_addr).await.is_ok()
                        {
                            *out_seq = out_seq.saturating_add(1);
                            sent_c.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                tick_idx = tick_idx.saturating_add(1);
                next_tick += batch_interval;
                let now = Instant::now();
                if next_tick > now {
                    tokio::time::sleep(next_tick - now).await;
                }
            }
        }));
    }

    tokio::time::sleep(dur).await;
    stop.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(100)).await;
    for t in tasks {
        let _ = t.await;
    }
    harness.shutdown().await;

    let elapsed_s = dur.as_secs_f64();
    let sent = total_sent.load(Ordering::Relaxed);
    let recv = total_recv.load(Ordering::Relaxed);
    let bytes = total_recv_bytes.load(Ordering::Relaxed);
    let aggregate_gbps = (bytes as f64) * 8.0 / (elapsed_s * 1_000_000_000.0);
    let bidirectional_pps = (recv as f64) / elapsed_s;
    let relay_loss_pct = if sent == 0 {
        100.0
    } else {
        (sent.saturating_sub(recv) as f64) * 100.0 / (sent as f64)
    };
    let mut lats = lat_samples.lock().map(|g| g.clone()).unwrap_or_default();
    lats.sort_unstable();
    let relay_latency_p99_ms = if lats.is_empty() {
        f64::INFINITY
    } else {
        let idx = ((lats.len() as f64) * 0.99).ceil() as usize;
        (lats[idx.saturating_sub(1).min(lats.len() - 1)] as f64) / 1000.0
    };

    let passed = sessions >= 64
        && cfg.veth_offloads_disabled
        && aggregate_gbps >= 1.0
        && bidirectional_pps >= 150_000.0
        && relay_latency_p99_ms <= 1.0
        && relay_loss_pct < 0.1;

    Ok(ModeBNodeAggReport {
        mode: "mode-b-linux-4vcpu".to_owned(),
        gate_id: "GATE-NODE-AGG".to_owned(),
        git_commit_sha: cfg.git_commit_sha,
        kernel_release: cfg.kernel_release,
        cpu_cores: cfg.cpu_cores,
        veth_offloads_disabled: cfg.veth_offloads_disabled,
        concurrent_sessions: sessions,
        duration_secs: elapsed_s,
        packets_sent: sent,
        packets_received: recv,
        aggregate_gbps,
        bidirectional_pps,
        relay_latency_p99_ms,
        relay_loss_pct,
        passed,
    })
}

pub async fn run_mode_a_suite(
    suite: GateSuite,
    relay_bin: Option<&Path>,
    legacy_baseline: bool,
) -> BenchReport {
    let jitter_p99 = measure_timer_jitter_p99_us();
    let mut gates = Vec::new();

    if matches!(suite, GateSuite::GatePhase3) {
        let p3_gates = crate::phase3_gates::run_phase3_gate_suite(relay_bin).await;
        gates.extend(p3_gates);
        let jitter_ok = jitter_p99 <= 1500;
        let all_passed = jitter_ok && gates.iter().all(|g| g.passed);
        return BenchReport {
            mode: "mode-a-phase3".to_owned(),
            baseline_legacy: legacy_baseline,
            timer_jitter_p99_us: jitter_p99,
            all_passed,
            gates,
        };
    }

    if matches!(suite, GateSuite::AllModeA | GateSuite::BaselineLan | GateSuite::GateLan) {
        gates.push(run_lan_gate("GATE-LAN-00", LossModel::None, "none", 250.0, 5.0, 15.0, legacy_baseline).await);
        gates.push(run_lan_gate("GATE-LAN-05", LossModel::Uniform(0.05), "uniform-5%", 150.0, 15.0, 25.0, legacy_baseline).await);
        gates.push(run_lan_gate("GATE-LAN-05", LossModel::CtmcGilbertElliott(0.05), "ctmc-ge-5%", 150.0, 15.0, 25.0, legacy_baseline).await);
        gates.push(run_lan_gate("GATE-LAN-15", LossModel::Uniform(0.15), "uniform-15%", 100.0, 25.0, 40.0, legacy_baseline).await);
        gates.push(run_lan_gate("GATE-LAN-15", LossModel::CtmcGilbertElliott(0.15), "ctmc-ge-15%", 100.0, 25.0, 40.0, legacy_baseline).await);
    }

    if matches!(suite, GateSuite::AllModeA | GateSuite::GateRly)
        && let Some(bin) = relay_bin
    {
        struct RelayGateSpec {
            gate_id: &'static str,
            rtt_ms: u64,
            loss: LossModel,
            label: &'static str,
            min_mbps: Option<f64>,
            max_hid_p99_ms: Option<f64>,
            max_vid_p99_ms: Option<f64>,
        }
        let relay_specs = [
            RelayGateSpec {
                gate_id: "GATE-RLY40-00",
                rtt_ms: 40,
                loss: LossModel::None,
                label: "none",
                min_mbps: Some(25.0),
                max_hid_p99_ms: Some(30.0),
                max_vid_p99_ms: Some(50.0),
            },
            RelayGateSpec {
                gate_id: "GATE-RLY40-05",
                rtt_ms: 40,
                loss: LossModel::Uniform(0.05),
                label: "uniform-5%",
                min_mbps: Some(18.0),
                max_hid_p99_ms: Some(50.0),
                max_vid_p99_ms: Some(120.0),
            },
            RelayGateSpec {
                gate_id: "GATE-RLY40-05",
                rtt_ms: 40,
                loss: LossModel::CtmcGilbertElliott(0.05),
                label: "ctmc-ge-5%",
                min_mbps: Some(18.0),
                max_hid_p99_ms: Some(50.0),
                max_vid_p99_ms: Some(120.0),
            },
            RelayGateSpec {
                gate_id: "GATE-RLY40-15",
                rtt_ms: 40,
                loss: LossModel::Uniform(0.15),
                label: "uniform-15%",
                min_mbps: Some(10.0),
                max_hid_p99_ms: Some(90.0),
                max_vid_p99_ms: Some(250.0),
            },
            RelayGateSpec {
                gate_id: "GATE-RLY40-15",
                rtt_ms: 40,
                loss: LossModel::CtmcGilbertElliott(0.15),
                label: "ctmc-ge-15%",
                min_mbps: Some(10.0),
                max_hid_p99_ms: Some(90.0),
                max_vid_p99_ms: Some(250.0),
            },
            RelayGateSpec {
                gate_id: "GATE-RLY100-OBS",
                rtt_ms: 100,
                loss: LossModel::Uniform(0.05),
                label: "uniform-5%-obs",
                min_mbps: None,
                max_hid_p99_ms: None,
                max_vid_p99_ms: None,
            },
        ];
        for spec in relay_specs {
            let mut relay = ExternalRelayHarness::start(bin)
                .await
                .expect("start external relay");
            gates.push(
                run_relay_gate(
                    &mut relay,
                    spec.gate_id,
                    spec.rtt_ms,
                    spec.loss,
                    spec.label,
                    spec.min_mbps,
                    spec.max_hid_p99_ms,
                    spec.max_vid_p99_ms,
                    legacy_baseline,
                )
                .await,
            );
            relay.shutdown().await;
        }
        if !legacy_baseline {
            let mut relay = ExternalRelayHarness::start(bin)
                .await
                .expect("start external relay for MBB");
            gates.push(run_gate_mbb_renew(&mut relay).await);
            relay.shutdown().await;
        }
    }

    if matches!(suite, GateSuite::AllModeA) && !legacy_baseline {
        gates.push(run_gate_idr_weak10(LossModel::Uniform(0.05), "uniform-5%").await);
        gates.push(run_gate_idr_weak10(LossModel::Uniform(0.15), "uniform-15%").await);
        gates.push(run_gate_cc_recover().await);
        gates.extend(run_cold_recovery_gates().await);
    }

    let jitter_ok = jitter_p99 <= 1500;
    let all_passed = jitter_ok && gates.iter().all(|g| g.passed);

    BenchReport {
        mode: "mode-a".to_owned(),
        baseline_legacy: legacy_baseline,
        timer_jitter_p99_us: jitter_p99,
        all_passed,
        gates,
    }
}

const MODE_B_BATCH_INTERVAL_MS: u64 = 2;

/// Number of CNUR DATA packets emitted per unidirectional leg on a given 2 ms batch tick.
/// Pattern `[3, 2, 3, 2, 3]` yields `13 pkts / 10 ms = 1,300 pps/leg` (`166,400 pps` across 64 sessions).
fn mode_b_bursts_per_leg(tick_idx: u64) -> usize {
    if matches!(tick_idx % 5, 0 | 2 | 4) {
        3
    } else {
        2
    }
}

#[cfg(test)]
mod tests {
    use super::{MODE_B_BATCH_INTERVAL_MS, mode_b_bursts_per_leg};

    #[test]
    fn mode_b_tx_pacer_meets_node_agg_pps_and_per_leg_rate_budget() {
        let ticks_per_sec = 1_000 / MODE_B_BATCH_INTERVAL_MS;
        let pkts_per_leg_per_sec: usize = (0..ticks_per_sec).map(mode_b_bursts_per_leg).sum();
        let sessions = 64_usize;
        let legs = sessions * 2;
        let offered_pps = pkts_per_leg_per_sec * legs;
        let wire_bytes_per_pkt = 1_200_usize + 20; // 1200B payload + 20B CNUR v3 header
        let per_leg_bytes_per_sec = pkts_per_leg_per_sec * wire_bytes_per_pkt;
        let aggregate_gbps = (offered_pps as f64) * (wire_bytes_per_pkt as f64) * 8.0 / 1e9;

        assert_eq!(pkts_per_leg_per_sec, 1_300);
        assert!(
            offered_pps >= 160_000,
            "offered_pps={offered_pps} must clear GATE-NODE-AGG >= 150,000 pps with headroom"
        );
        assert!(
            aggregate_gbps >= 1.60,
            "aggregate_gbps={aggregate_gbps:.3} must clear GATE-NODE-AGG >= 1.0 Gbps"
        );
        assert!(
            per_leg_bytes_per_sec < 4 * 1024 * 1024,
            "per_leg_bytes_per_sec={per_leg_bytes_per_sec} must remain below DefaultRCMaxBytesPerSec (4 MiB/s)"
        );
    }
}
