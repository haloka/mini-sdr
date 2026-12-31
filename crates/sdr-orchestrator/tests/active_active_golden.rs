#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sdr_orchestrator::*;
use serde_json::Value;

#[derive(Debug, Default)]
struct CountingEstopHook {
    fired: AtomicU64,
}

impl FailsafeEstopCallback for CountingEstopHook {
    fn on_dead_mans_switch_tripped(&self, _epoch: u32, _max_hid_seq: u32) {
        self.fired.fetch_add(1, Ordering::Relaxed);
    }
}

fn load_golden_08() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("spec")
        .join("golden")
        .join("08_active_active_dedup_v1.json");
    let raw = std::fs::read_to_string(path).expect("read 08_active_active_dedup_v1.json");
    serde_json::from_str(&raw).expect("parse 08_active_active_dedup_v1.json")
}

#[test]
fn verify_golden_08_active_active_dedup_all_10_vectors() {
    let doc = load_golden_08();
    let vecs = doc["vectors"].as_array().unwrap();
    assert_eq!(vecs.len(), 10);

    for v in vecs {
        let id = v["id"].as_str().unwrap();
        let hook = Arc::new(CountingEstopHook::default());
        let mut eng = ActiveActiveDedupEngine::new(Some(Arc::clone(&hook) as Arc<dyn FailsafeEstopCallback>));

        for (step_idx, step) in v["steps"].as_array().unwrap().iter().enumerate() {
            let op = step["op"].as_str().unwrap();
            let outcome = match op {
                "anchor" => eng.calibrate_epoch_anchor(
                    step["epoch"].as_u64().unwrap() as u32,
                    step["host_send_ms"].as_u64().unwrap(),
                    step["ctrl_reply_ms"].as_i64().unwrap(),
                    step["host_recv_ms"].as_u64().unwrap(),
                ),
                "pkt" => eng.on_packet(ActiveActivePacket {
                    now_ms: step["t_ms"].as_u64().unwrap(),
                    sender_ms: step.get("sender_ms").and_then(Value::as_i64),
                    leg: step["leg"].as_u64().unwrap() as u8,
                    channel_kind: step.get("channel_kind").and_then(Value::as_u64).unwrap_or(2) as u8,
                    stream_id: 16,
                    boot_epoch_id: step["epoch"].as_u64().unwrap() as u32,
                    seq: step["seq"].as_u64().unwrap() as u32,
                    is_heartbeat: step.get("heartbeat").and_then(Value::as_bool).unwrap_or(false),
                    has_explicit_down: step
                        .get("explicit_down")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    batch_failsafe_gen: step
                        .get("failsafe_gen")
                        .and_then(Value::as_u64)
                        .map(|n| n as u8),
                    require_explicit_anchor: step
                        .get("require_anchor")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                }),
                "tick" => eng.on_tick(step["t_ms"].as_u64().unwrap()),
                other => panic!("unexpected op {other} in {id}"),
            };

            assert_eq!(
                outcome.as_str(),
                step["outcome"].as_str().unwrap(),
                "{id} step {step_idx} outcome mismatch"
            );
            assert_eq!(
                eng.primary_leg(),
                step["primary_leg_after"].as_u64().unwrap() as u8,
                "{id} step {step_idx} primary_leg mismatch"
            );
            let (max_seq, bm64) = eng.hid_state(16);
            assert_eq!(
                max_seq,
                step["max_seq_after"].as_u64().unwrap() as u32,
                "{id} step {step_idx} max_seq mismatch"
            );
            assert_eq!(
                format!("0x{bm64:016x}"),
                step["bitmap64_hex_after"].as_str().unwrap(),
                "{id} step {step_idx} bitmap64 mismatch"
            );
            assert_eq!(
                eng.is_failsafe_latched(),
                step["failsafe_latched_after"].as_bool().unwrap(),
                "{id} step {step_idx} failsafe_latched mismatch"
            );
            assert_eq!(
                eng.host_failsafe_gen(),
                step["host_failsafe_gen_after"].as_u64().unwrap() as u8,
                "{id} step {step_idx} host_failsafe_gen mismatch"
            );
        }

        if let Some(exp) = v.get("expected_summary") {
            let s = eng.summary();
            assert_eq!(s.delivered_unique, exp["delivered_unique"].as_u64().unwrap(), "{id}");
            assert_eq!(s.duplicate_drops, exp["duplicate_drops"].as_u64().unwrap(), "{id}");
            assert_eq!(s.outside_window_drops, exp["outside_window_drops"].as_u64().unwrap(), "{id}");
            assert_eq!(s.retired_epoch_drops, exp["retired_epoch_drops"].as_u64().unwrap(), "{id}");
            assert_eq!(s.stale_transit_drops, exp["stale_transit_drops"].as_u64().unwrap(), "{id}");
            assert_eq!(s.unanchored_drops, exp["unanchored_drops"].as_u64().unwrap(), "{id}");
            assert_eq!(s.pre_latch_down_drops, exp["pre_latch_down_drops"].as_u64().unwrap(), "{id}");
            assert_eq!(s.final_primary_leg, exp["final_primary_leg"].as_u64().unwrap() as u8, "{id}");
            assert_eq!(s.final_video_single_tx_leg, exp["final_video_single_tx_leg"].as_u64().unwrap() as u8, "{id}");
            assert_eq!(s.video_duplicated_packets, exp["video_duplicated_packets"].as_u64().unwrap(), "{id}");
            assert_eq!(s.failsafe_latched, exp["failsafe_latched"].as_bool().unwrap(), "{id}");
            assert_eq!(s.host_failsafe_gen, exp["host_failsafe_gen"].as_u64().unwrap() as u8, "{id}");
            assert_eq!(s.estop_fired_count, exp["estop_fired_count"].as_u64().unwrap(), "{id}");
            assert_eq!(hook.fired.load(Ordering::Relaxed), s.estop_fired_count, "{id} estop callback count");
        }
    }
}

#[test]
fn suspended_sensitive_unconditionally_preempts_guards_and_clears_timers_and_slots() {
    let mut orch = PathOrchestrator::new(
        [0xAA; 48],
        [0xBB; 16],
        Arc::new(StrictDisconnectLifecyclePolicy),
    );
    orch.set_redundancy_mode(PathRedundancyMode::ActiveActiveDuplicate);
    orch.handle_input(
        1_000,
        PathInput::BackgroundGuardsChanged {
            in_flight_background_guards: 3,
        },
    );
    orch.handle_input(
        1_000,
        PathInput::CnurBindStarted {
            relay_id: "relay-1".to_owned(),
            leg_id: 1,
        },
    );
    orch.handle_input(
        1_010,
        PathInput::CandidateConnected(PathCandidate {
            conn_id: 1,
            kind: PathKind::Lan,
            initial_rtt_ms: 2,
            leg_id: 0,
            is_renewal_replacement: false,
        }),
    );
    let mut promote_gen = 0;
    while let Some(o) = orch.poll_output() {
        if let PathOutput::SendPathPromote { promote_generation, .. } = o {
            promote_gen = promote_generation;
        }
    }
    orch.handle_input(
        1_020,
        PathInput::PromoteAck {
            conn_id: 1,
            promote_generation: promote_gen,
            accepted: true,
        },
    );
    // Attach active secondary relay leg
    orch.handle_input(
        1_030,
        PathInput::CandidateConnected(PathCandidate {
            conn_id: 2,
            kind: PathKind::UdpRelay,
            initial_rtt_ms: 40,
            leg_id: 1,
            is_renewal_replacement: false,
        }),
    );
    assert_eq!(orch.low_latency_tx_conns(), vec![1, 2]);
    assert_eq!(orch.video_single_tx_conn(), Some(1));
    while orch.poll_output().is_some() {}

    // Enter SuspendedSensitive even while in_flight_background_guards == 3!
    orch.handle_input(1_100, PathInput::LifecycleChanged(LifecycleMode::SuspendedSensitive));
    let mut outs = Vec::new();
    while let Some(o) = orch.poll_output() {
        outs.push(o);
    }
    assert!(outs.contains(&PathOutput::StopAllProbes));
    assert!(outs.contains(&PathOutput::DestroyAllRelaySlots));
    assert!(outs.contains(&PathOutput::PurgeVolatileBuffers));
    assert!(outs.contains(&PathOutput::CloseConnection { conn_id: 1, reason: b"idle" }));
    assert!(outs.contains(&PathOutput::CloseConnection { conn_id: 2, reason: b"idle" }));

    // Advancing past bind_timer (1200ms) MUST NOT emit StartRelayDial under sensitive-field suspension!
    orch.handle_input(3_000, PathInput::Tick);
    while let Some(o) = orch.poll_output() {
        assert!(
            !matches!(o, PathOutput::StartRelayDial { .. }),
            "Cleared bind_timer must NEVER fire StartRelayDial during SuspendedSensitive"
        );
    }
}

#[test]
fn active_active_secondary_relay_leg_independently_renews_at_30m() {
    let mut orch = PathOrchestrator::new(
        [0x11; 48],
        [0x22; 16],
        Arc::new(RemoteControlLifecyclePolicy),
    );
    orch.set_redundancy_mode(PathRedundancyMode::ActiveActiveDuplicate);

    // Primary is Wi-Fi LAN (non-relay!)
    orch.handle_input(
        1_000,
        PathInput::CandidateConnected(PathCandidate {
            conn_id: 10,
            kind: PathKind::Lan,
            initial_rtt_ms: 2,
            leg_id: 0,
            is_renewal_replacement: false,
        }),
    );
    let mut pg = 0;
    while let Some(o) = orch.poll_output() {
        if let PathOutput::SendPathPromote { promote_generation, .. } = o {
            pg = promote_generation;
        }
    }
    orch.handle_input(
        1_010,
        PathInput::PromoteAck {
            conn_id: 10,
            promote_generation: pg,
            accepted: true,
        },
    );
    // Secondary is CNUR v3 relay with 30m hard expiry
    orch.handle_input(
        1_020,
        PathInput::CandidateConnected(PathCandidate {
            conn_id: 20,
            kind: PathKind::UdpRelay,
            initial_rtt_ms: 40,
            leg_id: 1,
            is_renewal_replacement: false,
        }),
    );
    orch.set_secondary_hard_expire_at(1_801_000);
    while orch.poll_output().is_some() {}

    // At T-90s (1_711_000 ms), secondary relay leg must independently trigger StartSecondaryRelayRenewal!
    orch.handle_input(1_711_000, PathInput::Tick);
    let mut saw_sec_renew = false;
    while let Some(o) = orch.poll_output() {
        if o == PathOutput::StartSecondaryRelayRenewal {
            saw_sec_renew = true;
        }
    }
    assert!(
        saw_sec_renew,
        "Active-active secondary relay leg must independently renew even when primary is direct LAN"
    );
}
