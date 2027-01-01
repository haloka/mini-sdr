#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use sdr_media_rc::*;
use sdr_quic::SdrBbrSharedState;
use sdr_wire::{
    HidEventWireV1, VideoCodecId, VideoFeedbackDatagramV1, VideoFeedbackKind, VideoFrameMetaV1,
    VideoUniStreamFrameV1,
};

#[test]
fn hid_double_800ms_outage_evicts_stale_batches_and_delivers_100pct_new_keys() {
    let mut tx = HidControllerSender::new(16, 0x1234_5678);
    let mut rx = HidHostReceiverFsm::new(16);

    let mut t_us: u64 = 1_000_000;
    // Initial handshake packet establishes clock offset anchor
    let pkt0 = tx.push_events_and_build(vec![HidEventWireV1::mouse_move_rel(1, 0)], t_us);
    let (_, pong0) = rx.on_datagram(&pkt0, t_us + 5_000, 1);
    tx.on_host_pong(&pong0.unwrap());

    // Two consecutive 800 ms outages with 125 Hz continuous mouse moves + discrete clicks/keys
    for outage in 0..2 {
        for tick in 0..100 {
            t_us += 8_000; // 125 Hz
            let events = if tick % 10 == 0 {
                vec![HidEventWireV1::key_down(4 + ((outage * 10 + tick / 10) as u8))]
            } else if tick % 10 == 5 {
                vec![HidEventWireV1::key_up(4 + ((outage * 10 + tick / 10) as u8))]
            } else {
                vec![HidEventWireV1::mouse_move_rel(2, -1)]
            };
            // Packets during 800 ms outage are dropped on the wire!
            let _dropped = tx.push_events_and_build(events, t_us);
        }
        // Brief recovery window with continuous moves advancing highest_applied_hid_seq > 64
        for _ in 0..5 {
            t_us += 8_000;
            let pkt = tx.push_events_and_build(vec![HidEventWireV1::mouse_move_rel(1, 1)], t_us);
            let (_, pong) = rx.on_datagram(&pkt, t_us + 5_000, 1);
            tx.on_host_pong(&pong.unwrap());
        }
    }

    assert!(
        tx.stats().hid_expired_discrete_batches > 0,
        "stale >250ms discrete batches must be actively evicted instead of clogging 8 slots"
    );

    // After recovery, 20 new discrete key presses must be 100% delivered without slot starvation!
    let mut delivered_keys = Vec::new();
    for k in 30_u8..50_u8 {
        t_us += 8_000;
        let pkt = tx.push_events_and_build(vec![HidEventWireV1::key_down(k)], t_us);
        let (acts, pong) = rx.on_datagram(&pkt, t_us + 5_000, 1);
        tx.on_host_pong(&pong.unwrap());
        for a in acts {
            if let InjectedHidAction::KeyDown(code) = a {
                delivered_keys.push(code);
            }
        }
        t_us += 8_000;
        let pkt_up = tx.push_events_and_build(vec![HidEventWireV1::key_up(k)], t_us);
        let (_, pong_up) = rx.on_datagram(&pkt_up, t_us + 5_000, 1);
        tx.on_host_pong(&pong_up.unwrap());
    }
    assert_eq!(delivered_keys, (30_u8..50_u8).collect::<Vec<_>>());
    assert_eq!(tx.unacked_discrete_len(), 0);
}

#[test]
fn hid_held_key_static_5_seconds_zero_drop_via_40ms_heartbeat() {
    let mut tx = HidControllerSender::new(16, 0xABCD_0001);
    let mut rx = HidHostReceiverFsm::new(16);
    let mut t_us: u64 = 100_000;

    // Press and hold 'W' (scancode 26)
    let p_down = tx.push_events_and_build(vec![HidEventWireV1::key_down(26)], t_us);
    let (acts, pong) = rx.on_datagram(&p_down, t_us + 2_000, 1);
    assert_eq!(acts, vec![InjectedHidAction::KeyDown(26)]);
    tx.on_host_pong(&pong.unwrap());

    // Hold static for 5 full seconds (5000 ms) with NO new events -> 40 ms heartbeats keep it alive!
    for _ in 0..500 {
        t_us += 10_000; // 10 ms steps
        if let Some(hb) = tx.poll_periodic_datagram(t_us, 2_000) {
            assert!(hb.is_heartbeat_only);
            assert_eq!(hb.seq, p_down.seq);
            let (hb_acts, hb_pong) = rx.on_datagram(&hb, t_us + 2_000, 1);
            assert!(hb_acts.is_empty(), "held key must never drop or re-press");
            tx.on_host_pong(&hb_pong.unwrap());
        }
        let wd_acts = rx.on_watchdog_tick(t_us + 2_000);
        assert!(wd_acts.is_empty(), "watchdog must not fire during 5s hold");
    }
    assert_eq!(rx.stats().failsafe_releases, 0);
    assert!(tx.stats().heartbeats_sent >= 100);
    assert!(sdr_wire::HidDatagramV1::is_scancode_pressed(
        rx.pressed_keys_bitmap(),
        26
    ));
}

#[test]
fn hid_failsafe_latched_injects_f24_for_isolated_alt_and_blocks_late_repress() {
    let mut tx = HidControllerSender::new(16, 0xCAFE_1111);
    let mut rx = HidHostReceiverFsm::new(16);
    let t0 = 1_000_000_u64;

    // Hold isolated Left Alt (0xE2)
    let p_alt = tx.push_events_and_build(vec![HidEventWireV1::key_down(0xE2)], t0);
    let (acts, pong) = rx.on_datagram(&p_alt, t0 + 1_000, 1);
    assert_eq!(acts, vec![InjectedHidAction::KeyDown(0xE2)]);
    tx.on_host_pong(&pong.unwrap());

    // 550 ms silence triggers FailsafeLatched + F24 (0x73) mask pulse before Alt KeyUp!
    let wd = rx.on_watchdog_tick(t0 + 551_000);
    assert_eq!(
        wd,
        vec![
            InjectedHidAction::KeyDown(HID_SCANCODE_F24),
            InjectedHidAction::KeyUp(HID_SCANCODE_F24),
            InjectedHidAction::KeyUp(0xE2),
        ]
    );
    assert!(matches!(rx.failsafe_state(), FailsafeState::Latched { .. }));
    assert_eq!(rx.stats().f24_mask_pulses_injected, 1);

    // A late-arriving heartbeat with Alt still set in snapshot MUST NOT re-press Alt!
    let late_hb = tx.poll_periodic_datagram(t0 + 560_000, 2_000).unwrap();
    let (late_acts, late_pong) = rx.on_datagram(&late_hb, t0 + 561_000, 1);
    assert!(late_acts.is_empty(), "FailsafeLatched must forbid snapshot re-press");
    let late_pong = late_pong.expect("pong");
    assert_eq!(late_pong.failsafe_generation, 1);

    // Phase 3 causal failsafe_generation gate: a new Down event stamped with stale gen=0
    // (before controller learns failsafe_generation=1 from pong) MUST be rejected and stay Latched!
    let pre_pong_down = tx.push_events_and_build(vec![HidEventWireV1::key_down(4)], t0 + 580_000);
    assert_eq!(pre_pong_down.batches[0].batch_failsafe_generation, 0);
    let (pre_acts, _) = rx.on_datagram(&pre_pong_down, t0 + 581_000, 1);
    assert!(
        !pre_acts.contains(&InjectedHidAction::KeyDown(4)),
        "stale failsafe_generation=0 press must be rejected while host_failsafe_gen==1"
    );
    assert!(matches!(rx.failsafe_state(), FailsafeState::Latched { .. }));

    // Once controller receives pong(failsafe_generation=1), it clears stale held state and stamps gen=1;
    // explicit new Down with matching gen=1 cleanly unlatches without re-pressing Alt!
    tx.on_host_pong(&late_pong);
    assert_eq!(tx.acked_failsafe_gen(), 1);
    let new_down = tx.push_events_and_build(vec![HidEventWireV1::key_down(4)], t0 + 600_000);
    assert_eq!(new_down.batches[0].batch_failsafe_generation, 1);
    let (new_acts, _) = rx.on_datagram(&new_down, t0 + 601_000, 1);
    assert_eq!(new_acts, vec![InjectedHidAction::KeyDown(4)]);
    assert_eq!(rx.failsafe_state(), FailsafeState::Normal);
}

#[test]
fn hid_30s_queueing_does_not_drift_anchor_and_mbb_dual_send_dedups_zero_duplicates() {
    let mut tx = HidControllerSender::new(16, 0x7777_8888);
    let mut rx = HidHostReceiverFsm::new(16);
    let t0 = 5_000_000_u64;

    let p0 = tx.push_events_and_build(vec![HidEventWireV1::mouse_move_rel(1, 0)], t0);
    let (_, pong0) = rx.on_datagram(&p0, t0 + 10_000, 1);
    tx.on_host_pong(&pong0.unwrap());

    // MBB dual-send: identical packet mirrored on conn_1 and conn_2 with same boot_epoch_id -> 1 click only!
    let p_click = tx.push_events_and_build(vec![HidEventWireV1::mouse_button_down(0)], t0 + 16_000);
    let (a1, _) = rx.on_datagram(&p_click, t0 + 26_000, 1);
    let (a2, _) = rx.on_datagram(&p_click, t0 + 28_000, 1);
    assert_eq!(a1, vec![InjectedHidAction::MouseButtonDown(0)]);
    assert!(a2.is_empty(), "MBB mirrored duplicate must produce zero duplicate clicks");

    // 30-second queued stale click: host arrives 30s late -> anchor does NOT drift upward, click rejected!
    let p_stale = tx.push_events_and_build(vec![HidEventWireV1::mouse_wheel(0, 120)], t0 + 32_000);
    let (stale_acts, _) = rx.on_datagram(&p_stale, t0 + 30_042_000, 1);
    assert!(
        stale_acts.is_empty(),
        "30s queued stale wheel event must be blocked by 250ms age guard"
    );
    assert_eq!(rx.stats().expired_age_drops, 1);
}

#[test]
fn video_idr_exempt_from_self_preemption_and_post_finish_duplicate_pli_suppressed() {
    let bbr = Arc::new(SdrBbrSharedState::new(
        1_250_000, // 10 Mbps
        Duration::from_millis(40),
        128 * 1024,
    ));
    let mut tx = VideoSenderState::new(
        VideoSenderConfig {
            pacer: VideoPacerConfig::direct_wan(),
            d_base_ms: 40,
        },
        Some(Arc::clone(&bbr)),
    );

    // Begin large 300 KiB IDR frame #10
    let d_idr = tx.begin_frame(10, true, 1920, 1080, VideoCodecId::SyntheticBench, 300_000, 1_000_000);
    assert_eq!(
        d_idr,
        VideoTxDecision::SendIdr {
            priority: PRIORITY_VIDEO_IDR_UNI_STREAM,
            preempt_old_idr_reconfig: false,
        }
    );

    // Competing P-frame while 300 KiB IDR > 2*BDP is paused!
    assert_eq!(
        tx.begin_frame(11, false, 1920, 1080, VideoCodecId::SyntheticBench, 20_000, 1_016_000),
        VideoTxDecision::PausePFrameWhileIdrDrains
    );

    // Incoming PLI for frame #9 <= in-flight IDR #10 is ignored & never self-preempts!
    tx.on_video_feedback(
        &VideoFeedbackDatagramV1 {
            stream_id: 1,
            last_decoded_frame_id: 8,
            seq: 1,
            controller_mono_us: 1_050_000,
            broken_or_acked_frame_id: 9,
            feedback_kind: VideoFeedbackKind::PliRequestIdr,
            aux_u8: 0,
        },
        1_060_000,
    );
    assert!(!tx.should_encode_idr(1_400_000));
    assert_eq!(tx.stats().idr_self_preemptions, 0);
    assert_eq!(tx.stats().pli_ignored_suppressed, 1);

    // Finish IDR #10 at t=1_250_000; late duplicate PLI within max(1.2*srtt, 50ms) is suppressed!
    tx.on_idr_finished(10, 1_250_000);
    tx.on_video_feedback(
        &VideoFeedbackDatagramV1 {
            stream_id: 1,
            last_decoded_frame_id: 8,
            seq: 2,
            controller_mono_us: 1_260_000,
            broken_or_acked_frame_id: 10,
            feedback_kind: VideoFeedbackKind::PliRequestIdr,
            aux_u8: 0,
        },
        1_280_000,
    );
    assert_eq!(tx.stats().pli_ignored_suppressed, 2);
    assert!(!tx.should_encode_idr(1_600_000));

    // Reorder buffer: orphan P-frame without predecessor counts 0 goodput bytes and emits PLI;
    // when predecessor IDR stream is actively receiving, PLI is suspended!
    let mut rx = VideoReorderBuffer::new(1);
    rx.mark_idr_stream_progress(10, 1_000_000);
    let p11 = VideoUniStreamFrameV1::new(
        1,
        11,
        false,
        VideoFrameMetaV1 {
            capture_mono_us: 1_016_000,
            payload_len: 1000,
            ref_frame_id: 10,
            width: 1920,
            height: 1080,
            codec_id: VideoCodecId::SyntheticBench,
            deadline_2ms: 25,
        },
        vec![0xAA; 1000],
    )
    .unwrap();
    let out = rx.on_frame_received(p11, 1_200_000, 40_000);
    assert!(out.decoded_frames.is_empty());
    assert!(
        out.pli_to_send.is_none(),
        "must suspend reorder timeout PLI while predecessor IDR #10 is actively receiving"
    );
    assert_eq!(rx.stats().decoded_goodput_bytes, 0);

    // IDR #10 completes -> both IDR #10 and buffered P #11 decode cleanly!
    let idr10 = VideoUniStreamFrameV1::new(
        1,
        10,
        true,
        VideoFrameMetaV1 {
            capture_mono_us: 1_000_000,
            payload_len: 2000,
            ref_frame_id: 10,
            width: 1920,
            height: 1080,
            codec_id: VideoCodecId::SyntheticBench,
            deadline_2ms: 25,
        },
        vec![0xBB; 2000],
    )
    .unwrap();
    let out2 = rx.on_frame_received(idr10, 1_250_000, 40_000);
    assert_eq!(out2.decoded_frames.len(), 2);
    assert_eq!(rx.stats().decoded_goodput_bytes, 3000);
}

#[test]
fn hid_unannounced_epoch_switch_delivers_release_actions_zero_stuck_keys() {
    let mut tx1 = HidControllerSender::new(16, 0x1111_0001);
    let mut rx = HidHostReceiverFsm::new(16);
    let t0 = 1_000_000_u64;

    // Hold 'W' (26) + Left Mouse Button (0) in epoch 1
    let p1 = tx1.push_events_and_build(
        vec![HidEventWireV1::key_down(26), HidEventWireV1::mouse_button_down(0)],
        t0,
    );
    let (acts1, _) = rx.on_datagram(&p1, t0 + 1_000, 1);
    assert_eq!(
        acts1,
        vec![
            InjectedHidAction::KeyDown(26),
            InjectedHidAction::MouseButtonDown(0)
        ]
    );
    assert!(rx.is_any_input_held());

    // Controller restarts into epoch 2 without ControlBiStream SessionEpochInit:
    // on_datagram MUST deliver KeyUp(26) & MouseButtonUp(0) before applying epoch 2 events!
    let mut tx2 = HidControllerSender::new(16, 0x2222_0002);
    let p2 = tx2.push_events_and_build(vec![HidEventWireV1::key_down(4)], t0 + 50_000);
    let (acts2, _) = rx.on_datagram(&p2, t0 + 51_000, 1);
    assert!(
        acts2.contains(&InjectedHidAction::KeyUp(26)),
        "unannounced epoch switch must release old held key 26, got {acts2:?}"
    );
    assert!(
        acts2.contains(&InjectedHidAction::MouseButtonUp(0)),
        "unannounced epoch switch must release old held mouse button 0, got {acts2:?}"
    );
    assert!(acts2.contains(&InjectedHidAction::KeyDown(4)));
    assert!(!sdr_wire::HidDatagramV1::is_scancode_pressed(
        rx.pressed_keys_bitmap(),
        26
    ));
    assert_eq!(rx.mouse_buttons_mask(), 0);
}

#[test]
fn hid_retransmit_interval_adapts_to_srtt_and_caps_32_unacked_batches() {
    assert_eq!(compute_discrete_retransmit_interval_us(200), 1_000);
    assert_eq!(compute_discrete_retransmit_interval_us(4_000), 1_000);
    assert_eq!(compute_discrete_retransmit_interval_us(10_000), 8_000);
    assert_eq!(compute_discrete_retransmit_interval_us(40_000), 20_000);
    assert_eq!(compute_discrete_retransmit_interval_us(100_000), 25_000);

    let mut tx = HidControllerSender::new(16, 0x3333_0001);
    let mut t_us = 100_000_u64;
    for i in 0..40_u8 {
        t_us += 1_000; // within 250ms window so capacity cap (32) triggers before age eviction
        let _ = tx.push_events_and_build(vec![HidEventWireV1::key_down(4 + (i % 20))], t_us);
    }
    assert_eq!(tx.unacked_discrete_len(), HID_MAX_UNACKED_DISCRETE_BATCHES);

    // On 40ms RTT relay (srtt=40_000), a newly enqueued discrete key emits at most 2 bounded
    // proactive FEC copies (+3.5ms, +27ms), and strictly obeys srtt/2 (20ms) periodic spacing
    // between retries — totaling <= 4 packets in 1 RTT (never a 1ms 40-packet flood!).
    let mut emitted_in_one_rtt = 0_u32;
    for ms in 1..=40_u64 {
        if tx
            .poll_periodic_datagram(t_us + ms * 1_000, 40_000)
            .is_some()
        {
            emitted_in_one_rtt += 1;
        }
    }
    assert!(
        (2..=4).contains(&emitted_in_one_rtt),
        "expected 2..=4 discrete retries/FEC copies in 1 RTT (40ms), got {emitted_in_one_rtt}"
    );
    // After proactive FEC is exhausted, periodic retries strictly wait 20ms (srtt/2)
    assert!(tx.next_proactive_fec_due_us(40_000).is_none());
    let anchor = t_us + 47_000;
    let _ = tx.poll_periodic_datagram(anchor, 40_000);
    assert!(tx.poll_periodic_datagram(anchor + 10_000, 40_000).is_none());
    assert!(tx.poll_periodic_datagram(anchor + 20_000, 40_000).is_some());
}

#[test]
fn video_reorder_buffer_rejects_expired_p_frame_beyond_deadline_2ms_and_requests_pli() {
    let mut rx = VideoReorderBuffer::new(1);
    let srtt_us = 40_000_u64;

    // Frame 1 (IDR) arrives cleanly in 20ms (one-way) -> establishes zero-drift clock anchor
    let idr1 = VideoUniStreamFrameV1::new(
        1,
        1,
        true,
        VideoFrameMetaV1 {
            capture_mono_us: 1_000_000,
            payload_len: 2000,
            ref_frame_id: 1,
            width: 1920,
            height: 1080,
            codec_id: VideoCodecId::SyntheticBench,
            deadline_2ms: 52, // 104 ms
        },
        vec![0xAA; 2000],
    )
    .unwrap();
    let o1 = rx.on_frame_received(idr1, 1_020_000, srtt_us);
    assert_eq!(o1.decoded_frames.len(), 1);
    assert!(o1.pli_to_send.is_none());

    // Frame 2 (P) arrives in 85ms (1-retx, within 104ms deadline) -> decoded cleanly!
    let p2 = VideoUniStreamFrameV1::new(
        1,
        2,
        false,
        VideoFrameMetaV1 {
            capture_mono_us: 1_016_000,
            payload_len: 1500,
            ref_frame_id: 1,
            width: 1920,
            height: 1080,
            codec_id: VideoCodecId::SyntheticBench,
            deadline_2ms: 52,
        },
        vec![0xBB; 1500],
    )
    .unwrap();
    let o2 = rx.on_frame_received(p2, 1_101_000, srtt_us);
    assert_eq!(o2.decoded_frames.len(), 1);
    assert!(o2.pli_to_send.is_none());
    assert_eq!(rx.stats().decoded_goodput_bytes, 3500);

    // Frame 3 (P) arrives late at 135ms (> 104ms + 8ms) -> rejected with 0 goodput + PLI emitted!
    let p3 = VideoUniStreamFrameV1::new(
        1,
        3,
        false,
        VideoFrameMetaV1 {
            capture_mono_us: 1_032_000,
            payload_len: 1500,
            ref_frame_id: 2,
            width: 1920,
            height: 1080,
            codec_id: VideoCodecId::SyntheticBench,
            deadline_2ms: 52,
        },
        vec![0xCC; 1500],
    )
    .unwrap();
    let o3 = rx.on_frame_received(p3, 1_167_000, srtt_us);
    assert!(o3.decoded_frames.is_empty());
    assert!(
        o3.pli_to_send.is_some(),
        "expired P-frame must trigger PLI_REQUEST_IDR"
    );
    assert_eq!(rx.stats().decoded_goodput_bytes, 3500);
    assert_eq!(rx.stats().undecodable_dropped_frames, 1);

    // Frame 4 (repair IDR) arrives at 160ms -> IDR is strictly exempt from deadline expiry!
    let idr4 = VideoUniStreamFrameV1::new(
        1,
        4,
        true,
        VideoFrameMetaV1 {
            capture_mono_us: 1_100_000,
            payload_len: 2000,
            ref_frame_id: 4,
            width: 1920,
            height: 1080,
            codec_id: VideoCodecId::SyntheticBench,
            deadline_2ms: 52,
        },
        vec![0xDD; 2000],
    )
    .unwrap();
    let o4 = rx.on_frame_received(idr4, 1_260_000, srtt_us);
    assert_eq!(o4.decoded_frames.len(), 1);
    assert_eq!(rx.stats().decoded_goodput_bytes, 5500);
}

#[test]
fn video_reorder_buffer_srtt_spike_does_not_ratchet_offset_or_false_drop_p_frames() {
    let mut rx = VideoReorderBuffer::new(1);

    // Frame 1 arrives during cold handshake with high initial SRTT = 60ms (actual 1-way = 10ms).
    // Anchoring on raw_offset (never subtracting initial srtt/2!) guarantees zero anchor poisoning
    // once RTT converges down to true 20ms!
    let idr1 = VideoUniStreamFrameV1::new(
        1,
        1,
        true,
        VideoFrameMetaV1 {
            capture_mono_us: 1_000_000,
            payload_len: 1000,
            ref_frame_id: 1,
            width: 1920,
            height: 1080,
            codec_id: VideoCodecId::SyntheticBench,
            deadline_2ms: 52, // 104 ms
        },
        vec![0xAA; 1000],
    )
    .unwrap();
    assert_eq!(rx.on_frame_received(idr1, 1_010_000, 60_000).decoded_frames.len(), 1);

    // True RTT converges to 20ms (one-way 10ms), then transiently spikes to 140ms on P3:
    let p2 = VideoUniStreamFrameV1::new(
        1,
        2,
        false,
        VideoFrameMetaV1 {
            capture_mono_us: 1_016_000,
            payload_len: 1000,
            ref_frame_id: 1,
            width: 1920,
            height: 1080,
            codec_id: VideoCodecId::SyntheticBench,
            deadline_2ms: 52,
        },
        vec![0xBB; 1000],
    )
    .unwrap();
    assert_eq!(rx.on_frame_received(p2, 1_026_000, 20_000).decoded_frames.len(), 1);

    // Transient SRTT spike to 140ms while P3 still arrives cleanly in 10ms:
    let p3 = VideoUniStreamFrameV1::new(
        1,
        3,
        false,
        VideoFrameMetaV1 {
            capture_mono_us: 1_032_000,
            payload_len: 1000,
            ref_frame_id: 2,
            width: 1920,
            height: 1080,
            codec_id: VideoCodecId::SyntheticBench,
            deadline_2ms: 52,
        },
        vec![0xCC; 1000],
    )
    .unwrap();
    assert_eq!(rx.on_frame_received(p3, 1_042_000, 140_000).decoded_frames.len(), 1);

    // Subsequent healthy 1-retx P4 arriving in 100ms (< 104ms + 8ms) MUST decode cleanly!
    let p4 = VideoUniStreamFrameV1::new(
        1,
        4,
        false,
        VideoFrameMetaV1 {
            capture_mono_us: 1_048_000,
            payload_len: 1000,
            ref_frame_id: 3,
            width: 1920,
            height: 1080,
            codec_id: VideoCodecId::SyntheticBench,
            deadline_2ms: 52,
        },
        vec![0xDD; 1000],
    )
    .unwrap();
    let o4 = rx.on_frame_received(p4, 1_148_000, 20_000);
    assert_eq!(
        o4.decoded_frames.len(),
        1,
        "high initial RTT + transient SRTT spike must not poison anchor or false-drop 100ms P-frame"
    );
    assert!(o4.pli_to_send.is_none());
    assert_eq!(rx.stats().undecodable_dropped_frames, 0);
}

#[test]
fn video_reorder_buffer_enforces_tight_lan_deadline_without_wan_108ms_floor() {
    let mut rx = VideoReorderBuffer::new(1);
    let lan_srtt_us = 1_000; // 1 ms DirectLan RTT

    // Frame 1 (IDR) arrives in 1 ms -> anchors LAN raw_offset cleanly
    let idr1 = VideoUniStreamFrameV1::new(
        1,
        1,
        true,
        VideoFrameMetaV1 {
            capture_mono_us: 1_000_000,
            payload_len: 2000,
            ref_frame_id: 1,
            width: 1920,
            height: 1080,
            codec_id: VideoCodecId::SyntheticBench,
            deadline_2ms: 14, // 28 ms LAN deadline
        },
        vec![0xAA; 2000],
    )
    .unwrap();
    assert_eq!(
        rx.on_frame_received(idr1, 1_001_000, lan_srtt_us)
            .decoded_frames
            .len(),
        1
    );

    // Frame 2 (P) arrives in 22 ms (within 28 ms + 4 ms LAN budget) -> decodes cleanly
    let p2 = VideoUniStreamFrameV1::new(
        1,
        2,
        false,
        VideoFrameMetaV1 {
            capture_mono_us: 1_016_000,
            payload_len: 1500,
            ref_frame_id: 1,
            width: 1920,
            height: 1080,
            codec_id: VideoCodecId::SyntheticBench,
            deadline_2ms: 14,
        },
        vec![0xBB; 1500],
    )
    .unwrap();
    let o2 = rx.on_frame_received(p2, 1_038_000, lan_srtt_us);
    assert_eq!(o2.decoded_frames.len(), 1);
    assert!(o2.pli_to_send.is_none());

    // Frame 3 (P) stalled 59 ms during CTMC burst (> 32 ms LAN limit, < 108 ms WAN floor) ->
    // MUST be rejected with 0 goodput + PLI instead of being accepted by a hardcoded WAN floor!
    let p3 = VideoUniStreamFrameV1::new(
        1,
        3,
        false,
        VideoFrameMetaV1 {
            capture_mono_us: 1_032_000,
            payload_len: 1500,
            ref_frame_id: 2,
            width: 1920,
            height: 1080,
            codec_id: VideoCodecId::SyntheticBench,
            deadline_2ms: 14,
        },
        vec![0xCC; 1500],
    )
    .unwrap();
    let o3 = rx.on_frame_received(p3, 1_091_000, lan_srtt_us);
    assert!(o3.decoded_frames.is_empty());
    assert!(
        o3.pli_to_send.is_some(),
        "stale 59 ms LAN P-frame must be rejected by wire deadline_2ms and trigger PLI"
    );
    assert_eq!(rx.stats().undecodable_dropped_frames, 1);
    assert_eq!(rx.stats().decoded_goodput_bytes, 3500);
}

#[derive(Debug, Default)]
struct MockEstopCallback {
    fired: std::sync::atomic::AtomicU64,
}

impl sdr_orchestrator::FailsafeEstopCallback for MockEstopCallback {
    fn on_dead_mans_switch_tripped(&self, _epoch: u32, _max_hid_seq: u32) {
        self.fired.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[test]
fn hid_snapshot_reconcile_gated_by_failsafe_generation_and_zombie_heartbeat_blocked() {
    let mut tx = HidControllerSender::new(16, 100);
    let mut rx = HidHostReceiverFsm::new(16);
    let estop = Arc::new(MockEstopCallback::default());
    rx.set_estop_callback(Arc::clone(&estop) as Arc<dyn sdr_orchestrator::FailsafeEstopCallback>);
    let t0 = 1_000_000_u64;

    // 1. Initial key press at gen 0
    let p1 = tx.push_events_and_build(vec![HidEventWireV1::key_down(4)], t0);
    let (a1, pong1) = rx.on_datagram(&p1, t0 + 2_000, 1);
    assert_eq!(a1, vec![InjectedHidAction::KeyDown(4)]);
    tx.on_host_pong(&pong1.unwrap());

    // 2. Zombie heartbeat (> 250ms transit age) MUST be rejected BEFORE feeding watchdog!
    let zombie = tx.poll_periodic_datagram(t0 + 40_000, 2_000).unwrap();
    let (z_acts, z_pong) = rx.on_datagram(&zombie, t0 + 450_000, 1);
    assert!(z_acts.is_empty());
    assert!(z_pong.is_none());
    assert_eq!(rx.stats().expired_age_drops, 1);

    // 3. At t0 + 503 ms (> 500 ms since t0 + 2 ms), watchdog MUST trip despite zombie heartbeat at 450 ms!
    let wd = rx.on_watchdog_tick(t0 + 503_000);
    assert_eq!(wd, vec![InjectedHidAction::KeyUp(4)]);
    assert_eq!(rx.host_failsafe_gen(), 1);
    assert_eq!(estop.fired.load(std::sync::atomic::Ordering::SeqCst), 1);

    // 4. Unlatch legitimately via pong(gen=1) + KeyDown(5)
    let hb = tx.poll_periodic_datagram(t0 + 550_000, 2_000).unwrap();
    let (_, pong_gen1) = rx.on_datagram(&hb, t0 + 552_000, 1);
    let pong_gen1 = pong_gen1.unwrap();
    assert_eq!(pong_gen1.failsafe_generation, 1);
    tx.on_host_pong(&pong_gen1);
    let p_unlatch = tx.push_events_and_build(vec![HidEventWireV1::key_down(5)], t0 + 560_000);
    let (a_unlatch, _) = rx.on_datagram(&p_unlatch, t0 + 562_000, 1);
    assert_eq!(a_unlatch, vec![InjectedHidAction::KeyDown(5)]);
    assert_eq!(rx.failsafe_state(), FailsafeState::Normal);

    // 5. Even in Normal state with host_failsafe_gen == 1, a delayed/in-flight gen=0 batch whose
    //    snapshot claims key 9 is pressed MUST NOT synthesize KeyDown(9) via reconcile_snapshot!
    let mut stale_gen0_pkt = p_unlatch.clone();
    stale_gen0_pkt.seq = p_unlatch.seq + 1;
    stale_gen0_pkt.controller_mono_us = t0 + 565_000;
    sdr_wire::HidDatagramV1::set_pressed_scancode(&mut stale_gen0_pkt.pressed_keys_bitmap, 9, true);
    stale_gen0_pkt.batches = vec![sdr_wire::HidDeltaBatchV1 {
        batch_seq: p_unlatch.seq + 1,
        batch_age_ms: 0,
        batch_failsafe_generation: 0,
        events: vec![HidEventWireV1::key_down(9)],
    }];
    let (stale_acts, _) = rx.on_datagram(&stale_gen0_pkt, t0 + 567_000, 1);
    assert!(
        !stale_acts.contains(&InjectedHidAction::KeyDown(9)),
        "snapshot reconcile must NEVER synthesize KeyDown from stale failsafe_generation batch!"
    );
    assert!(!sdr_wire::HidDatagramV1::is_scancode_pressed(
        rx.pressed_keys_bitmap(),
        9
    ));
}

#[test]
fn hid_seac_sear_anchor_calibration_and_200ppm_remainder_drift() {
    let mut rx = HidHostReceiverFsm::new(16);
    rx.set_require_explicit_anchor(true);
    let mut tx = HidControllerSender::new(16, 42);

    // Before SEAC/SEAR calibration, packet is dropped as unanchored
    let p0 = tx.push_events_and_build(vec![HidEventWireV1::key_down(4)], 1_000_000);
    let (a0, pong0) = rx.on_datagram(&p0, 2_000_000, 1);
    assert!(a0.is_empty() && pong0.is_none());
    assert_eq!(rx.stats().unanchored_drops, 1);

    // Calibrate with 20ms RTT SEAC/SEAR
    let seac = sdr_wire::EpochAnchorChallengeV1 {
        boot_epoch_id: 42,
        challenge_nonce: 0xCAFE,
        t_host_send_us: 2_010_000,
    };
    let sear = sdr_wire::EpochAnchorResponseV1 {
        boot_epoch_id: 42,
        challenge_nonce: 0xCAFE,
        t_ctrl_reply_us: 1_020_000,
    };
    assert!(rx.calibrate_epoch_anchor(&seac, &sear, 2_030_000));
    assert!(rx.is_epoch_anchored());

    // Simulate 1,000,000 ms (1000 s) with +150 ppm crystal drift via 10 ms heartbeats -> remainder
    // accumulation tracks +200 ppm cleanly so normal packets never false-expire!
    let mut ctrl_us = 1_020_000_u64;
    let mut host_us = 2_030_000_u64;
    for _ in 0..1_000 {
        ctrl_us += 10_000;
        // +150 ppm = +1.5 us per 10 ms (tests sub-1us remainder preservation!)
        host_us += 10_002;
        let pkt = tx.push_events_and_build(vec![HidEventWireV1::mouse_move_rel(1, 0)], ctrl_us);
        let (_, pong) = rx.on_datagram(&pkt, host_us, 1);
        assert!(pong.is_some());
    }
    assert_eq!(rx.stats().expired_age_drops, 0);
}

#[test]
fn hid_rx_single_leg_isomorphism_unanchored_epoch_zombie_anchor_and_seac_formula() {
    // 1. Unanchored higher epoch MUST NOT retire/advance a valid anchored current_epoch!
    let mut rx = HidHostReceiverFsm::new(16);
    rx.set_require_explicit_anchor(true);
    let seac = sdr_wire::EpochAnchorChallengeV1 {
        boot_epoch_id: 10,
        challenge_nonce: 0x1111,
        t_host_send_us: 10_000_000,
    };
    let sear = sdr_wire::EpochAnchorResponseV1 {
        boot_epoch_id: 10,
        challenge_nonce: 0x1111,
        t_ctrl_reply_us: 5_100_000,
    };
    // 200 ms RTT (100 ms OWD): anchor MUST be `t_host_send_us - t_ctrl_reply_us = 4_900_000`
    // (NOT `host_recv_us - t_ctrl_reply_us = 5_100_000`!)
    assert!(rx.calibrate_epoch_anchor(&seac, &sear, 10_200_000));

    let mut tx10 = HidControllerSender::new(16, 10);
    let p_ok = tx10.push_events_and_build(vec![HidEventWireV1::key_down(26)], 5_200_000);
    let (a_ok, pong_ok) = rx.on_datagram(&p_ok, 10_200_000, 1); // transit_age = 100 ms <= 250 ms
    assert_eq!(a_ok, vec![InjectedHidAction::KeyDown(26)]);
    assert!(pong_ok.is_some());

    // Spoofed/unanchored higher epoch 11 arrives while require_explicit_anchor == true:
    // MUST drop without releasing key 26 or retiring epoch 10!
    let mut tx11 = HidControllerSender::new(16, 11);
    let p_unanchored = tx11.push_events_and_build(vec![HidEventWireV1::key_down(4)], 1_000_000);
    let (a_bad, pong_bad) = rx.on_datagram(&p_unanchored, 10_210_000, 1);
    assert!(a_bad.is_empty() && pong_bad.is_none());
    assert_eq!(rx.stats().unanchored_drops, 1);
    assert!(sdr_wire::HidDatagramV1::is_scancode_pressed(
        rx.pressed_keys_bitmap(),
        26
    ));
    // Epoch 10 MUST still be accepted cleanly!
    let p_ok2 = tx10.push_events_and_build(vec![HidEventWireV1::mouse_move_rel(1, 0)], 5_220_000);
    let (_, pong_ok2) = rx.on_datagram(&p_ok2, 10_220_000, 1);
    assert!(pong_ok2.is_some(), "epoch 10 must remain active and not retired");

    // 2. SEAC/SEAR formula check on 200 ms RTT: a 300 ms zombie packet (`raw_offset = 5_200_000`,
    //    `excess = 300 ms > 250 ms`) MUST be rejected (would falsely pass if anchor swallowed RTT/2)!
    let p_zombie_300 = tx10.push_events_and_build(vec![HidEventWireV1::key_down(5)], 5_220_000);
    let (a_z300, pong_z300) = rx.on_datagram(&p_zombie_300, 10_420_000, 1);
    assert!(a_z300.is_empty() && pong_z300.is_none());
    assert_eq!(rx.stats().expired_age_drops, 1);

    // 3. Rejected >250ms zombie packet MUST NOT ratchet offset_anchor_us upward!
    //    Send a huge-dt zombie packet (1000s later with 600ms transit delay): if anchor ratcheted
    //    +200ms upward, a subsequent 260ms-delayed packet would falsely pass!
    let p_huge_zombie = tx10.push_events_and_build(vec![HidEventWireV1::key_down(6)], 1_005_220_000);
    let (_, pong_hz) = rx.on_datagram(&p_huge_zombie, 1_010_720_000, 1); // excess = 600ms > 250ms -> reject!
    assert!(pong_hz.is_none());
    assert_eq!(rx.stats().expired_age_drops, 2);
    // Immediately send a 260ms-delayed packet at the original time (t_host=10_380_000, t_ctrl=5_220_000 ->
    // raw_offset=5_160_000, excess=260ms > 250ms): MUST STILL BE REJECTED because anchor was NOT poisoned!
    let p_check = tx10.push_events_and_build(vec![HidEventWireV1::key_down(7)], 5_220_000);
    let (_, pong_chk) = rx.on_datagram(&p_check, 10_380_000, 1);
    assert!(
        pong_chk.is_none(),
        "rejected zombie packet must never mutate anchor or drift remainder"
    );
    assert_eq!(rx.stats().expired_age_drops, 3);
}

#[test]
fn hid_tx_out_of_order_dual_leg_pong_never_rolls_back_failsafe_generation() {
    let mut tx = HidControllerSender::new(16, 77);
    let make_pong = |host_mono_us: u64, fs_gen: u8| sdr_wire::HostTelemetryPongDatagramV1 {
        stream_id: 16,
        echoed_boot_epoch_id: 77,
        highest_applied_hid_seq: 1,
        contiguous_applied_seq: 1,
        applied_batch_bitmap_64: 0,
        echo_controller_mono_us: 1_000,
        host_mono_us,
        last_sent_idr_frame_id: 1,
        host_state_flags: 0,
        failsafe_generation: fs_gen,
    };

    // Fast leg delivers gen=2 first
    tx.on_host_pong(&make_pong(500_000, 2));
    // User presses new key 'A' (4) under gen=2
    let p_new = tx.push_events_and_build(vec![HidEventWireV1::key_down(4)], 2_000);
    assert_eq!(p_new.batches[0].batch_failsafe_generation, 2);
    assert_eq!(tx.unacked_discrete_len(), 1);

    // Slow leg delivers stale out-of-order gen=1 pong (older host_mono_us AND backward gen=1 < 2):
    // MUST NOT roll back acked_failsafe_gen to 1 or wipe pressed key 'A'!
    tx.on_host_pong(&make_pong(300_000, 1));
    assert_eq!(tx.unacked_discrete_len(), 1);
    let p_after = tx.push_events_and_build(vec![HidEventWireV1::key_down(5)], 3_000);
    assert!(
        p_after.batches.iter().all(|b| b.batch_failsafe_generation == 2),
        "stale gen=1 pong must never roll back failsafe_generation from 2 to 1"
    );
    assert!(sdr_wire::HidDatagramV1::is_scancode_pressed(
        &p_after.pressed_keys_bitmap,
        4
    ));
}

#[test]
fn video_relay_cap_uses_cnur_v3_1200_over_1220_wire_ratio() {
    // 1_000_000 B/s relay cap with Startup beta_relay=0.90 and seed_bps=1_000_000:
    // CNUR v3 ratio = 1200/1220 -> floor(0.90 * 1_000_000 * 1200 / 1220) = 885_245 B/s
    // (retired CNUR v2 ratio 1200/1222 would have yielded 883_797 B/s).
    let (target_bps, phase, _) = compute_video_target_bps(VideoPacerConfig::relay_capped(1_000_000), None);
    assert_eq!(phase, sdr_quic::BbrPhase::Startup);
    assert_eq!(target_bps, 885_245);
}
