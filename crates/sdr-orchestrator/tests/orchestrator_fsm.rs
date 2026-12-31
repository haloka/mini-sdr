#![forbid(unsafe_code)]

use std::sync::Arc;

use sdr_orchestrator::*;
use sdr_wire::{PathLegDescriptor, PathLegKind};

fn drain_outputs(orch: &mut PathOrchestrator) -> Vec<PathOutput> {
    let mut out = Vec::new();
    while let Some(o) = orch.poll_output() {
        out.push(o);
    }
    out
}

#[test]
fn rc_lifecycle_keeps_transport_alive_in_sensitive_field_and_tombstones_clipboard() {
    let peer_fp = [0xAA; 48];
    let mut orch = PathOrchestrator::new(
        peer_fp,
        [1; 16],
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
    let outs = drain_outputs(&mut orch);
    assert!(matches!(outs[0], PathOutput::SendPathPromote { conn_id: 1, promote_generation: 1, .. }));
    orch.handle_input(
        105,
        PathInput::PromoteAck {
            conn_id: 1,
            promote_generation: 1,
            accepted: true,
        },
    );
    drain_outputs(&mut orch);
    assert_eq!(orch.promoted_conn_id(), Some(1));

    // Enter password field: remote control MUST NOT close the connection!
    orch.handle_input(200, PathInput::LifecycleChanged(LifecycleMode::SuspendedSensitive));
    let outs = drain_outputs(&mut orch);
    assert!(outs.contains(&PathOutput::SetSideChannelSuppression { suppressed: true }));
    assert!(!outs.iter().any(|o| matches!(o, PathOutput::CloseConnection { .. })));
    assert_eq!(orch.promoted_conn_id(), Some(1));

    // Clipboard tombstone guard drops passwords copied while sensitive even after exit.
    let mut guard = ClipboardTombstoneGuard::new();
    assert!(guard.should_sync_clipboard_bytes(b"normal text"));
    guard.set_sensitive_active(true);
    assert!(!guard.should_sync_clipboard_bytes(b"super-secret-password"));
    guard.set_sensitive_active(false);
    assert!(!guard.should_sync_clipboard_bytes(b"super-secret-password"));
    assert!(guard.should_sync_clipboard_bytes(b"post-sensitive text"));
}

#[test]
fn cnur_1200ms_timer_starts_at_bind_req_and_blackhole_triggers_parallel_wss() {
    let mut orch = PathOrchestrator::new(
        [0xBB; 48],
        [2; 16],
        Arc::new(RemoteControlLifecyclePolicy),
    );
    // 1. Bind started at t=1000, not blocked at t=2199, blocked at t=2200 -> WSS fallback + 5min TTL.
    orch.handle_input(
        1_000,
        PathInput::CnurBindStarted {
            relay_id: "relay-1".to_owned(),
            leg_id: 1,
        },
    );
    orch.handle_input(2_199, PathInput::Tick);
    assert!(drain_outputs(&mut orch).is_empty());
    orch.handle_input(2_200, PathInput::Tick);
    let outs = drain_outputs(&mut orch);
    assert!(outs.contains(&PathOutput::StartRelayDial {
        prefer_udp: false,
        relay_id: Some("relay-1".to_owned()),
    }));
    assert!(orch.is_udp_blocked("relay-1", 2_201));
    assert!(!orch.is_udp_blocked("relay-1", 302_200));

    // NetworkChanged clears block cache immediately.
    orch.handle_input(5_000, PathInput::NetworkChanged);
    drain_outputs(&mut orch);
    assert!(!orch.is_udp_blocked("relay-1", 5_001));

    // 2. 86B BIND_ACK succeeds, but 1222B QUIC Initial blackholed twice -> parallel WSS + 5min blackhole mark.
    for attempt in 0..2 {
        let base = 10_000 + attempt * 10_000;
        orch.handle_input(
            base,
            PathInput::CnurBindStarted {
                relay_id: "relay-1".to_owned(),
                leg_id: 1,
            },
        );
        orch.handle_input(
            base + 40,
            PathInput::UdpRelayBound {
                relay_id: "relay-1".to_owned(),
                leg_id: 1,
                has_1rtt_ticket: true,
            },
        );
        orch.handle_input(base + 2_040, PathInput::Tick);
        let outs = drain_outputs(&mut orch);
        assert!(outs.contains(&PathOutput::StartRelayDial {
            prefer_udp: false,
            relay_id: Some("relay-1".to_owned()),
        }));
    }
    assert!(orch.is_udp_blocked("relay-1", 25_000));
}

#[test]
fn monotonic_30m_mbb_renewal_and_peer_revoked_offline_reconciliation() {
    let peer_fp = [0xCC; 48];
    let mut orch = PathOrchestrator::new(
        peer_fp,
        [3; 16],
        Arc::new(RemoteControlLifecyclePolicy),
    );
    orch.handle_input(
        1_000,
        PathInput::RelayLegsOffered {
            req_mono_ms: 1_000,
            hard_expire_in_ms: 1_800_000,
            legs: vec![PathLegDescriptor {
                leg_id: 1,
                kind: PathLegKind::CnurV2,
                relay_id: "relay-1".to_owned(),
                udp_addr: Some("203.0.113.50:3478".to_owned()),
                ws_path: None,
                priority: 350,
                max_quic_mtu: 1200,
                directional_rate_bytes_per_sec: Some(4_194_304),
                directional_burst_bytes: Some(1_048_576),
                udp_session_token_b64: None,
                udp_binding_key_b64: None,
                udp_v3_obf_key_b64: None,
                hard_expire_unix_ms: Some(1_798_594_200_000),
                hard_expire_in_ms: Some(1_800_000),
            }],
        },
    );
    orch.handle_input(
        1_050,
        PathInput::CandidateConnected(PathCandidate {
            conn_id: 10,
            kind: PathKind::UdpRelay,
            initial_rtt_ms: 40,
            leg_id: 1,
            is_renewal_replacement: false,
        }),
    );
    drain_outputs(&mut orch);
    orch.handle_input(
        1_090,
        PathInput::PromoteAck {
            conn_id: 10,
            promote_generation: 1,
            accepted: true,
        },
    );
    drain_outputs(&mut orch);

    // Callee passport pre-refresh at < 5 minutes.
    orch.handle_input(
        10_000,
        PathInput::PassportRemainingMs {
            remaining_ms: 299_000,
            is_callee: true,
        },
    );
    assert!(drain_outputs(&mut orch).contains(&PathOutput::RefreshPassport {
        reconnect_signal_ws: true
    }));

    // T-90s renewal triggers StartRelayRenewal
    let t_minus_90s = 1_000 + 1_800_000 - 90_000;
    orch.handle_input(t_minus_90s, PathInput::Tick);
    assert!(drain_outputs(&mut orch).contains(&PathOutput::StartRelayRenewal));

    // Replacement connection arrives -> MBB dual-send active during Promote 1-RTT window
    orch.handle_input(
        t_minus_90s + 200,
        PathInput::CandidateConnected(PathCandidate {
            conn_id: 20,
            kind: PathKind::UdpRelay,
            initial_rtt_ms: 38,
            leg_id: 2,
            is_renewal_replacement: true,
        }),
    );
    let outs = drain_outputs(&mut orch);
    assert!(matches!(
        outs[0],
        PathOutput::SendPathPromote {
            conn_id: 20,
            promote_generation: 2,
            ..
        }
    ));
    assert_eq!(orch.mbb_dual_send_conns(), Some((10, 20)));

    orch.handle_input(
        t_minus_90s + 240,
        PathInput::PromoteAck {
            conn_id: 20,
            promote_generation: 2,
            accepted: true,
        },
    );
    let outs = drain_outputs(&mut orch);
    assert!(outs.iter().any(|o| matches!(o, PathOutput::BeginDrain { conn_id: 10, .. })));
    assert!(outs.iter().any(|o| matches!(
        o,
        PathOutput::ActivatePrimary {
            conn_id: 20,
            promote_generation: 2,
            ..
        }
    )));
    assert_eq!(orch.promoted_conn_id(), Some(20));
    assert_eq!(orch.mbb_dual_send_conns(), None);

    // Offline revocation discovered via /signal PeerDirectoryReconciled immediately tears down everything!
    orch.handle_input(
        t_minus_90s + 500,
        PathInput::PeerDirectoryReconciled {
            active_peer_fps: vec![[0x11; 48]],
        },
    );
    let outs = drain_outputs(&mut orch);
    assert!(orch.is_revoked());
    assert!(outs.contains(&PathOutput::CloseConnection {
        conn_id: 20,
        reason: b"peer-revoked"
    }));
    assert!(outs.contains(&PathOutput::DestroyAllRelaySlots));
    assert!(outs.contains(&PathOutput::PurgePeerSessionTickets {
        peer_fp_sha384: peer_fp
    }));
    assert!(outs.contains(&PathOutput::ForceReleaseAllHidOnRevoke));
}

#[test]
fn orchestrator_secondary_mbb_replacement_promotion_migration_and_cnur_v3_block() {
    let peer_fp = [0x99; 48];
    let mut orch = PathOrchestrator::new(peer_fp, [0x33; 16], Arc::new(RemoteControlLifecyclePolicy));
    orch.set_redundancy_mode(PathRedundancyMode::ActiveActiveDuplicate);
    orch.handle_input(0, PathInput::LifecycleChanged(LifecycleMode::Active));
    let _ = drain_outputs(&mut orch);

    // 1. Primary = Wi-Fi DirectWan (conn 1), Secondary = CNUR v3 UdpRelay (conn 2, 30m hard_expire)
    orch.handle_input(
        100,
        PathInput::CandidateConnected(PathCandidate {
            conn_id: 1,
            kind: PathKind::Lan,
            initial_rtt_ms: 15,
            leg_id: 0,
            is_renewal_replacement: false,
        }),
    );
    let _ = drain_outputs(&mut orch);
    orch.handle_input(
        110,
        PathInput::PromoteAck {
            conn_id: 1,
            promote_generation: 1,
            accepted: true,
        },
    );
    let _ = drain_outputs(&mut orch);
    assert_eq!(orch.promoted_conn_id(), Some(1));

    orch.handle_input(
        200,
        PathInput::RelayLegsOffered {
            req_mono_ms: 200,
            hard_expire_in_ms: 1_800_000,
            legs: vec![PathLegDescriptor {
                leg_id: 1,
                kind: PathLegKind::CnurV3,
                relay_id: "rly-v3".to_owned(),
                udp_addr: Some("1.2.3.4:3479".to_owned()),
                ws_path: None,
                priority: 100,
                max_quic_mtu: 1200,
                directional_rate_bytes_per_sec: None,
                directional_burst_bytes: None,
                udp_session_token_b64: None,
                udp_binding_key_b64: None,
                udp_v3_obf_key_b64: None,
                hard_expire_unix_ms: None,
                hard_expire_in_ms: Some(1_800_000),
            }],
        },
    );
    orch.handle_input(
        220,
        PathInput::CandidateConnected(PathCandidate {
            conn_id: 2,
            kind: PathKind::UdpRelay,
            initial_rtt_ms: 40,
            leg_id: 1,
            is_renewal_replacement: false,
        }),
    );
    assert_eq!(orch.promoted_conn_id(), Some(1));
    assert_eq!(orch.secondary_active_conn_id(), Some(2));

    // At T-90s, secondary triggers StartSecondaryRelayRenewal -> explicit SecondaryRelayReplacementConnected
    // swaps secondary 2 -> 3 and drains 2 WITHOUT disturbing primary 1!
    let t_renew = 200 + 1_800_000 - 90_000;
    orch.handle_input(t_renew, PathInput::Tick);
    assert!(drain_outputs(&mut orch).contains(&PathOutput::StartSecondaryRelayRenewal));

    orch.handle_input(
        t_renew + 500,
        PathInput::SecondaryRelayReplacementConnected {
            conn_id: 3,
            kind: PathKind::UdpRelay,
            initial_rtt_ms: 38,
            hard_expire_in_ms: 1_800_000,
        },
    );
    let outs = drain_outputs(&mut orch);
    assert_eq!(orch.promoted_conn_id(), Some(1), "primary must remain untouched");
    assert_eq!(orch.secondary_active_conn_id(), Some(3));
    assert!(outs.iter().any(|o| matches!(o, PathOutput::BeginDrain { conn_id: 2, .. })));
    assert!(outs.contains(&PathOutput::ActivateSecondary {
        conn_id: 3,
        kind: PathKind::UdpRelay
    }));

    // 2. Primary Wi-Fi (conn 1) fails -> secondary relay (conn 3) instantly promotes to primary
    //    AND migrates its `hard_expire_at_mono` + schedules direct re-probe!
    let t_fail = t_renew + 1_000;
    orch.handle_input(t_fail, PathInput::ConnectionClosed { conn_id: 1 });
    let outs = drain_outputs(&mut orch);
    assert_eq!(orch.promoted_conn_id(), Some(3));
    assert!(outs.iter().any(|o| matches!(
        o,
        PathOutput::ActivatePrimary {
            conn_id: 3,
            kind: PathKind::UdpRelay,
            ..
        }
    )));
    // Direct re-probe must fire after initial 30s backoff!
    orch.handle_input(t_fail + 30_001, PathInput::Tick);
    assert!(
        drain_outputs(&mut orch)
            .iter()
            .any(|o| matches!(o, PathOutput::StartDirectProbe { .. })),
        "promoted relay secondary must schedule direct re-probe"
    );
    // And 30m renewal on promoted relay conn 3 must fire at its T-90s!
    let t_sec_renew = (t_renew + 500) + 1_800_000 - 90_000;
    orch.handle_input(t_sec_renew, PathInput::Tick);
    assert!(
        drain_outputs(&mut orch).contains(&PathOutput::StartRelayRenewal),
        "promoted relay secondary must preserve 30m HardExpireAt renewal"
    );

    // 3. DirectProbeFailed must respect UDP block cache for PathLegKind::CnurV3 (not just CnurV2)!
    let mut orch2 = PathOrchestrator::new([0xAA; 48], [0x44; 16], Arc::new(RemoteControlLifecyclePolicy));
    orch2.handle_input(0, PathInput::LifecycleChanged(LifecycleMode::Active));
    let _ = drain_outputs(&mut orch2);
    orch2.handle_input(
        10,
        PathInput::RelayLegsOffered {
            req_mono_ms: 10,
            hard_expire_in_ms: 1_800_000,
            legs: vec![PathLegDescriptor {
                leg_id: 7,
                kind: PathLegKind::CnurV3,
                relay_id: "rly-v3-blocked".to_owned(),
                udp_addr: Some("1.2.3.4:3479".to_owned()),
                ws_path: None,
                priority: 100,
                max_quic_mtu: 1200,
                directional_rate_bytes_per_sec: None,
                directional_burst_bytes: None,
                udp_session_token_b64: None,
                udp_binding_key_b64: None,
                udp_v3_obf_key_b64: None,
                hard_expire_unix_ms: None,
                hard_expire_in_ms: Some(1_800_000),
            }],
        },
    );
    orch2.handle_input(
        20,
        PathInput::CnurBindStarted {
            relay_id: "rly-v3-blocked".to_owned(),
            leg_id: 7,
        },
    );
    orch2.handle_input(1_300, PathInput::Tick); // >1200ms triggers UDP block cache
    let _ = drain_outputs(&mut orch2);
    orch2.handle_input(2_000, PathInput::DirectProbeFailed);
    let outs2 = drain_outputs(&mut orch2);
    assert!(
        outs2.contains(&PathOutput::StartRelayDial {
            prefer_udp: false,
            relay_id: Some("rly-v3-blocked".to_owned()),
        }),
        "DirectProbeFailed must honor blocked CnurV3 node cache and dial WSS (prefer_udp=false)"
    );
}
