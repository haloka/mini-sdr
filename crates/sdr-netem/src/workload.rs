use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::Connection;
use sdr_media_rc::{
    HidControllerSender, HidHostReceiverFsm, InjectedHidAction, PRIORITY_BANDWIDTH_PROBE_UNI_STREAM,
    VIDEO_RESET_P_EXPIRED, VIDEO_STOP_SUPERSEDED_BY_NEWER_IDR, VideoPacerConfig,
    VideoReorderBuffer, VideoSenderConfig, VideoSenderState, VideoTxDecision,
    compute_video_target_bps,
};
use sdr_quic::SdrBbrSharedState;
use sdr_wire::{
    APP_HEADER_VERSION_V1, APP_HEADER_WORDS_V1, ChannelKind, HidDatagramV1, HidEventWireV1,
    HostTelemetryPongDatagramV1, SdrAppFrameHeaderV1, VIDEO_STREAM_HEADER_BYTES, VideoCodecId,
    VideoFeedbackDatagramV1, VideoFrameMetaV1, VideoUniStreamFrameV1,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

#[derive(Clone, Debug)]
pub struct MixedWorkloadConfig {
    pub duration: Duration,
    pub target_video_mbps: f64,
    pub fps: u32,
    pub gop_frames: u32,
    pub idr_bytes: usize,
    pub pacer_cfg: VideoPacerConfig,
    pub legacy_baseline_mode: bool,
    pub send_5s_held_key_segment: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MixedWorkloadMetrics {
    pub duration_secs: f64,
    pub video_goodput_mbps: f64,
    pub video_frames_decoded: u64,
    pub video_idr_decoded: u64,
    pub undecodable_dropped_frames: u64,
    pub idr_self_preemptions: u64,
    pub first_idr_latency_ms: f64,
    pub video_frame_p99_ms: f64,
    pub hid_discrete_sent: u64,
    pub hid_discrete_received: u64,
    pub discrete_hid_loss: u64,
    pub hid_discrete_p99_ms: f64,
    pub stuck_keys: u64,
    pub hid_failsafe_releases: u64,
    pub held_key_5s_verified: bool,
    pub probe_padding_bytes: u64,
    /// Per-second goodput samples (Mbps) for step-response convergence gates (`GATE-CC-RECOVER`).
    pub per_second_goodput_mbps: Vec<f64>,
}

fn percentile_ms(samples_us: &mut [u64], pct: f64) -> f64 {
    if samples_us.is_empty() {
        return 0.0;
    }
    samples_us.sort_unstable();
    let idx = ((samples_us.len() as f64) * pct).ceil() as usize;
    let chosen = samples_us[idx.saturating_sub(1).min(samples_us.len() - 1)];
    (chosen as f64) / 1000.0
}

/// Runs a real end-to-end mixed `60 fps` desktop video UniStream + `125 Hz` HID datagram workload
/// over live QUIC connections (`host_conn` sends video & receives HID; `ctrl_conn` receives video
/// & sends HID).
pub async fn run_mixed_workload(
    host_conn: Connection,
    ctrl_conn: Connection,
    host_bbr: Option<Arc<SdrBbrSharedState>>,
    cfg: MixedWorkloadConfig,
) -> MixedWorkloadMetrics {
    let t0 = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let last_sent_idr = Arc::new(AtomicU32::new(0));

    // Shared tracking of injected discrete HID event timestamps for exact end-to-end P99 & loss.
    let discrete_sent_ts: Arc<Mutex<HashMap<u8, Vec<u64>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let discrete_latencies_us: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let discrete_sent_count = Arc::new(AtomicU64::new(0));
    let discrete_recv_count = Arc::new(AtomicU64::new(0));

    // 1. Host HID Receiver + Pong Responder + Video Feedback (PLI) Receiver
    let host_tx_state = Arc::new(Mutex::new(VideoSenderState::new(
        VideoSenderConfig {
            pacer: cfg.pacer_cfg,
            d_base_ms: if cfg.pacer_cfg.is_direct_lan { 28 } else { 40 },
        },
        host_bbr.clone(),
    )));
    let host_hid_fsm = Arc::new(Mutex::new(HidHostReceiverFsm::new(16)));
    let host_dgram_conn = host_conn.clone();
    let host_dgram_stop = Arc::clone(&stop);
    let host_tx_for_fb = Arc::clone(&host_tx_state);
    let host_fsm_for_rx = Arc::clone(&host_hid_fsm);
    let last_idr_for_pong = Arc::clone(&last_sent_idr);
    let sent_ts_for_host = Arc::clone(&discrete_sent_ts);
    let lat_for_host = Arc::clone(&discrete_latencies_us);
    let recv_cnt_for_host = Arc::clone(&discrete_recv_count);

    let host_dgram_task = tokio::spawn(async move {
        loop {
            if host_dgram_stop.load(Ordering::Relaxed) {
                break;
            }
            let dgram = match tokio::time::timeout(
                Duration::from_millis(50),
                host_dgram_conn.read_datagram(),
            )
            .await
            {
                Ok(Ok(b)) => b,
                Ok(Err(_)) => break,
                Err(_) => {
                    let now_us = t0.elapsed().as_micros() as u64;
                    let _ = host_fsm_for_rx.lock().await.on_watchdog_tick(now_us);
                    continue;
                }
            };
            if dgram.len() < 4 {
                continue;
            }
            match dgram[3] {
                0x02 => {
                    if let Ok(hid) = HidDatagramV1::decode(&dgram) {
                        let now_us = t0.elapsed().as_micros() as u64;
                        let idr_id = last_idr_for_pong.load(Ordering::Relaxed);
                        let (actions, pong_opt) = host_fsm_for_rx
                            .lock()
                            .await
                            .on_datagram(&hid, now_us, idr_id);
                        if !actions.is_empty() {
                            let mut ts_map = sent_ts_for_host.lock().await;
                            let mut lats = lat_for_host.lock().await;
                            for act in actions {
                                let code_opt = match act {
                                    InjectedHidAction::KeyDown(c) => Some(c),
                                    InjectedHidAction::KeyUp(c) => Some(c | 0x80),
                                    _ => None,
                                };
                                if let Some(key) = code_opt
                                    && let Some(q) = ts_map.get_mut(&key)
                                    && !q.is_empty()
                                {
                                    let sent_us = q.remove(0);
                                    lats.push(now_us.saturating_sub(sent_us));
                                    recv_cnt_for_host.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        if let Some(pong) = pong_opt
                            && let Ok(wire) = pong.encode()
                        {
                            let _ = host_dgram_conn.send_datagram(Bytes::copy_from_slice(&wire));
                        }
                    }
                }
                0x09 => {
                    if let Ok(fb) = VideoFeedbackDatagramV1::decode(&dgram) {
                        let now_us = t0.elapsed().as_micros() as u64;
                        host_tx_for_fb.lock().await.on_video_feedback(&fb, now_us);
                    }
                }
                _ => {}
            }
        }
    });

    // 2. Controller Video Receiver (strict ref-chain goodput + PLI sender)
    let ctrl_video_rx = Arc::new(Mutex::new(VideoReorderBuffer::new(1)));
    let ctrl_frame_lats_us: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let first_idr_lat_us = Arc::new(AtomicU64::new(0));
    let per_sec_bytes: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(vec![
        0_u64;
        (cfg.duration.as_secs() as usize + 3).max(4)
    ]));

    let ctrl_vid_conn = ctrl_conn.clone();
    let ctrl_vid_stop = Arc::clone(&stop);
    let ctrl_vid_buf = Arc::clone(&ctrl_video_rx);
    let ctrl_vid_lats = Arc::clone(&ctrl_frame_lats_us);
    let ctrl_first_idr = Arc::clone(&first_idr_lat_us);
    let ctrl_per_sec = Arc::clone(&per_sec_bytes);

    let ctrl_video_task = tokio::spawn(async move {
        let mut active_tasks = Vec::new();
        loop {
            if ctrl_vid_stop.load(Ordering::Relaxed) {
                break;
            }
            let mut recv = match tokio::time::timeout(
                Duration::from_millis(50),
                ctrl_vid_conn.accept_uni(),
            )
            .await
            {
                Ok(Ok(r)) => r,
                Ok(Err(_)) => break,
                Err(_) => {
                    let now_us = t0.elapsed().as_micros() as u64;
                    let srtt_us = ctrl_vid_conn.rtt().as_micros() as u64;
                    if let Some(pli) = ctrl_vid_buf.lock().await.on_tick(now_us, srtt_us)
                        && let Ok(wire) = pli.encode()
                    {
                        let _ = ctrl_vid_conn.send_datagram(Bytes::copy_from_slice(&wire));
                    }
                    continue;
                }
            };

            let buf_c = Arc::clone(&ctrl_vid_buf);
            let lats_c = Arc::clone(&ctrl_vid_lats);
            let first_idr_c = Arc::clone(&ctrl_first_idr);
            let per_sec_c = Arc::clone(&ctrl_per_sec);
            let conn_c = ctrl_vid_conn.clone();
            active_tasks.push(tokio::spawn(async move {
                let mut hdr_peek = [0_u8; 24];
                if recv.read_exact(&mut hdr_peek).await.is_err() {
                    return;
                }
                let Ok(app_hdr) = SdrAppFrameHeaderV1::decode(&hdr_peek) else {
                    return;
                };
                if app_hdr.channel_kind == ChannelKind::BandwidthProbePaddingUniStream {
                    // Drain and discard 0x08 probe padding (counts 0 goodput bytes!)
                    if let Ok(rest) = recv.read_to_end(512 * 1024).await {
                        buf_c
                            .lock()
                            .await
                            .record_probe_padding_discarded(24 + rest.len());
                    }
                    return;
                }
                if app_hdr.channel_kind != ChannelKind::VideoUniStream {
                    return;
                }
                let is_idr = (app_hdr.flags & sdr_wire::FLAG_KEYFRAME_OR_SNAPSHOT) != 0;
                {
                    let mut g = buf_c.lock().await;
                    if g.should_stop_superseded_stream(app_hdr.frame_id) {
                        let _ = recv.stop(VIDEO_STOP_SUPERSEDED_BY_NEWER_IDR.into());
                        g.record_superseded_stop();
                        return;
                    }
                    if is_idr {
                        g.mark_idr_stream_progress(
                            app_hdr.frame_id,
                            t0.elapsed().as_micros() as u64,
                        );
                    }
                }
                let mut meta_bytes = [0_u8; VIDEO_STREAM_HEADER_BYTES - 24];
                if recv.read_exact(&mut meta_bytes).await.is_err() {
                    let now_us = t0.elapsed().as_micros() as u64;
                    if let Some(pli) = buf_c.lock().await.mark_stream_reset(app_hdr.frame_id, now_us)
                        && let Ok(w) = pli.encode()
                    {
                        let _ = conn_c.send_datagram(Bytes::copy_from_slice(&w));
                    }
                    return;
                }
                let mut full_hdr = [0_u8; VIDEO_STREAM_HEADER_BYTES];
                full_hdr[..24].copy_from_slice(&hdr_peek);
                full_hdr[24..].copy_from_slice(&meta_bytes);
                let Ok((_, meta)) = VideoUniStreamFrameV1::decode_header(&full_hdr) else {
                    return;
                };
                let mut payload = vec![0_u8; meta.payload_len as usize];
                if recv.read_exact(&mut payload).await.is_err() {
                    let now_us = t0.elapsed().as_micros() as u64;
                    if let Some(pli) = buf_c.lock().await.mark_stream_reset(app_hdr.frame_id, now_us)
                        && let Ok(w) = pli.encode()
                    {
                        let _ = conn_c.send_datagram(Bytes::copy_from_slice(&w));
                    }
                    return;
                }
                let frame = VideoUniStreamFrameV1 {
                    app_header: app_hdr,
                    meta,
                    payload,
                };
                let now_us = t0.elapsed().as_micros() as u64;
                let srtt_us = conn_c.rtt().as_micros() as u64;
                let outcome = buf_c.lock().await.on_frame_received(frame, now_us, srtt_us);
                if !outcome.decoded_frames.is_empty() {
                    let sec_idx = (now_us / 1_000_000) as usize;
                    let mut lats = lats_c.lock().await;
                    let mut psec = per_sec_c.lock().await;
                    for df in &outcome.decoded_frames {
                        let lat = now_us.saturating_sub(df.meta.capture_mono_us);
                        lats.push(lat);
                        if df.is_keyframe()
                            && first_idr_c.load(Ordering::Relaxed) == 0
                        {
                            first_idr_c.store(lat.max(1), Ordering::Relaxed);
                        }
                        if sec_idx < psec.len() {
                            psec[sec_idx] = psec[sec_idx].saturating_add(df.payload.len() as u64);
                        }
                    }
                }
                if let Some(pli) = outcome.pli_to_send
                    && let Ok(wire) = pli.encode()
                {
                    let _ = conn_c.send_datagram(Bytes::copy_from_slice(&wire));
                }
            }));
        }
        for t in active_tasks {
            let _ = t.await;
        }
    });

    // 3. Controller 125 Hz HID Sender + Pong Receiver
    let hid_tx = Arc::new(Mutex::new(HidControllerSender::new(16, 0x5D80_0001)));
    let ctrl_pong_conn = ctrl_conn.clone();
    let ctrl_pong_stop = Arc::clone(&stop);
    let hid_tx_for_pong = Arc::clone(&hid_tx);
    let ctrl_pong_task = tokio::spawn(async move {
        while !ctrl_pong_stop.load(Ordering::Relaxed) {
            match tokio::time::timeout(
                Duration::from_millis(50),
                ctrl_pong_conn.read_datagram(),
            )
            .await
            {
                Ok(Ok(d)) => {
                    if let Ok(pong) = HostTelemetryPongDatagramV1::decode(&d) {
                        hid_tx_for_pong.lock().await.on_host_pong(&pong);
                    }
                }
                Ok(Err(_)) => break,
                Err(_) => {}
            }
        }
    });

    let ctrl_hid_conn = ctrl_conn.clone();
    let ctrl_hid_stop = Arc::clone(&stop);
    let hid_tx_for_send = Arc::clone(&hid_tx);
    let sent_ts_for_ctrl = Arc::clone(&discrete_sent_ts);
    let sent_cnt_for_ctrl = Arc::clone(&discrete_sent_count);
    let send_duration = cfg.duration;
    let run_5s_hold = cfg.send_5s_held_key_segment && send_duration >= Duration::from_millis(5_600);
    let legacy_hid = cfg.legacy_baseline_mode;
    let held_key_5s_done = Arc::new(AtomicBool::new(false));
    let held_key_5s_flag = Arc::clone(&held_key_5s_done);
    // Dedicated OS thread for 125 Hz (8 ms) HID + HidControllerSender::poll_periodic_datagram
    // RTT-adaptive discrete retries (2 ms on LAN srtt<=4ms; clamp(srtt/2, 8ms, 25ms) on WAN/relay).
    let ctrl_hid_send_task = tokio::task::spawn_blocking(move || {
        let precise_sleep_until = |deadline: Instant| {
            loop {
                let now = Instant::now();
                if now >= deadline {
                    return;
                }
                let rem = deadline.saturating_duration_since(now);
                if rem > Duration::from_millis(20) {
                    std::thread::sleep(rem - Duration::from_millis(20));
                } else {
                    std::thread::yield_now();
                }
            }
        };

        let mut tick_idx: u64 = 0;
        let mut active_key: Option<u8> = None;
        let mut held_5s_active = false;
        let mut held_5s_started_us: Option<u64> = None;
        let mut held_5s_completed = false;
        let mut next_tick = Instant::now();
        let mut min_hid_rtt_us: u64 = u64::MAX;
        let end_at = next_tick + send_duration.saturating_sub(Duration::from_millis(120));

        while Instant::now() < end_at && !ctrl_hid_stop.load(Ordering::Relaxed) {
            let now_us = t0.elapsed().as_micros() as u64;
            let mut events = Vec::with_capacity(2);

            // Optional 5-second continuous static held-key segment:
            // press scancode 26 ('W') at t>=200ms, hold for >=5.0s with 40ms heartbeat protection,
            // then cleanly release and verify stuck == 0 && failsafe_releases == 0.
            if run_5s_hold && !held_5s_active && !held_5s_completed && now_us >= 200_000 {
                held_5s_active = true;
                held_5s_started_us = Some(now_us);
                sent_ts_for_ctrl
                    .blocking_lock()
                    .entry(26)
                    .or_default()
                    .push(now_us);
                sent_cnt_for_ctrl.fetch_add(1, Ordering::Relaxed);
                events.push(HidEventWireV1::key_down(26));
            } else if held_5s_active
                && let Some(start_us) = held_5s_started_us
                && now_us.saturating_sub(start_us) >= 5_050_000
            {
                held_5s_active = false;
                held_5s_completed = true;
                sent_ts_for_ctrl
                    .blocking_lock()
                    .entry(26 | 0x80)
                    .or_default()
                    .push(now_us);
                sent_cnt_for_ctrl.fetch_add(1, Ordering::Relaxed);
                events.push(HidEventWireV1::key_up(26));
                held_key_5s_flag.store(true, Ordering::Relaxed);
            }

            if events.is_empty() {
                if tick_idx.is_multiple_of(12) && active_key.is_none() {
                    // Use scancodes 4..25 so we never collide with the 5s held key (26).
                    let code = 4 + ((tick_idx / 12) % 20) as u8;
                    active_key = Some(code);
                    sent_ts_for_ctrl
                        .blocking_lock()
                        .entry(code)
                        .or_default()
                        .push(now_us);
                    sent_cnt_for_ctrl.fetch_add(1, Ordering::Relaxed);
                    events.push(HidEventWireV1::key_down(code));
                } else if tick_idx % 12 == 4
                    && let Some(code) = active_key.take()
                {
                    sent_ts_for_ctrl
                        .blocking_lock()
                        .entry(code | 0x80)
                        .or_default()
                        .push(now_us);
                    sent_cnt_for_ctrl.fetch_add(1, Ordering::Relaxed);
                    events.push(HidEventWireV1::key_up(code));
                } else if !held_5s_active {
                    events.push(HidEventWireV1::mouse_move_rel(3, -2));
                }
            }

            let raw_srtt_us = ctrl_hid_conn.rtt().as_micros() as u64;
            if raw_srtt_us > 0 {
                min_hid_rtt_us = min_hid_rtt_us.min(raw_srtt_us);
            }
            // Prevent transient CTMC burst SRTT spikes (>4 ms) on DirectLan from jumping across
            // the 4 ms LAN->WAN cliff (1 ms -> 8 ms) mid-burst, while WAN/relay paths (min_rtt > 4 ms)
            // continue using live srtt_us for `clamp(srtt/2, 8ms, 25ms)`.
            let srtt_us = if min_hid_rtt_us <= 4_000 {
                min_hid_rtt_us
            } else {
                raw_srtt_us
            };
            let maybe_tick_wire = if !events.is_empty() {
                let mut g = hid_tx_for_send.blocking_lock();
                g.push_events_and_build(events, now_us).encode().ok()
            } else {
                // During static 5s held-key segment with no new events, rely strictly on
                // HidControllerSender::poll_periodic_datagram (40ms held-key heartbeat!).
                let mut g = hid_tx_for_send.blocking_lock();
                g.poll_periodic_datagram(now_us, srtt_us)
                    .and_then(|d| d.encode().ok())
            };
            if let Some(wire) = maybe_tick_wire {
                let _ = ctrl_hid_conn.send_datagram(Bytes::from(wire));
            }
            tick_idx += 1;
            let tick_base = next_tick;
            next_tick += Duration::from_millis(8);

            // Delegate sub-tick discrete retries strictly to HidControllerSender::poll_periodic_datagram:
            // - LAN (srtt <= 4 ms): 1.0 ms RTT-adaptive step;
            // - WAN / relay (srtt > 4 ms): zero polling loop; wake only if HidControllerSender
            //   schedules one of its <= 2 bounded proactive FEC copies (+3.5 ms / +27 ms) before next_tick.
            if !legacy_hid {
                let poll_step_us = sdr_media_rc::compute_discrete_retransmit_interval_us(srtt_us);
                if poll_step_us < 8_000 {
                    let mut off_us = poll_step_us;
                    while off_us < 8_000 {
                        precise_sleep_until(tick_base + Duration::from_micros(off_us + 50));
                        let maybe_retry = {
                            let mut g = hid_tx_for_send.blocking_lock();
                            if g.unacked_discrete_len() > 0 {
                                let mid_us = t0.elapsed().as_micros() as u64;
                                let live_raw = ctrl_hid_conn.rtt().as_micros() as u64;
                                if live_raw > 0 {
                                    min_hid_rtt_us = min_hid_rtt_us.min(live_raw);
                                }
                                let live_srtt = if min_hid_rtt_us <= 4_000 {
                                    min_hid_rtt_us
                                } else {
                                    live_raw
                                };
                                g.poll_periodic_datagram(mid_us, live_srtt)
                                    .and_then(|d| d.encode().ok())
                            } else {
                                None
                            }
                        };
                        if let Some(wire) = maybe_retry {
                            let _ = ctrl_hid_conn.send_datagram(Bytes::from(wire));
                        } else if hid_tx_for_send.blocking_lock().unacked_discrete_len() == 0 {
                            break;
                        }
                        off_us = off_us.saturating_add(poll_step_us);
                    }
                } else {
                    let maybe_due = hid_tx_for_send
                        .blocking_lock()
                        .next_proactive_fec_due_us(srtt_us);
                    if let Some(due_us) = maybe_due {
                        let due_at = t0 + Duration::from_micros(due_us + 50);
                        if due_at < next_tick {
                            precise_sleep_until(due_at);
                            let mid_us = t0.elapsed().as_micros() as u64;
                            let live_srtt = ctrl_hid_conn.rtt().as_micros() as u64;
                            let maybe_fec = hid_tx_for_send
                                .blocking_lock()
                                .poll_periodic_datagram(mid_us, live_srtt)
                                .and_then(|d| d.encode().ok());
                            if let Some(wire) = maybe_fec {
                                let _ = ctrl_hid_conn.send_datagram(Bytes::from(wire));
                            }
                        }
                    }
                }
            }
            precise_sleep_until(next_tick);
        }

        if held_5s_active {
            let now_us = t0.elapsed().as_micros() as u64;
            sent_ts_for_ctrl
                .blocking_lock()
                .entry(26 | 0x80)
                .or_default()
                .push(now_us);
            sent_cnt_for_ctrl.fetch_add(1, Ordering::Relaxed);
            let d = hid_tx_for_send
                .blocking_lock()
                .push_events_and_build(vec![HidEventWireV1::key_up(26)], now_us);
            if let Ok(wire) = d.encode() {
                let _ = ctrl_hid_conn.send_datagram(Bytes::from(wire));
            }
        }
        if let Some(code) = active_key.take() {
            let now_us = t0.elapsed().as_micros() as u64;
            sent_ts_for_ctrl
                .blocking_lock()
                .entry(code | 0x80)
                .or_default()
                .push(now_us);
            sent_cnt_for_ctrl.fetch_add(1, Ordering::Relaxed);
            let d = hid_tx_for_send
                .blocking_lock()
                .push_events_and_build(vec![HidEventWireV1::key_up(code)], now_us);
            if let Ok(wire) = d.encode() {
                let _ = ctrl_hid_conn.send_datagram(Bytes::from(wire));
            }
        }

        // Continue active 125 Hz (8 ms) mouse stream during the 200 ms drain window so the final
        // KeyUp receives identical 8 ms piggybacked delivery instead of falling back to idle timer.
        let flush_end = Instant::now() + Duration::from_millis(200);
        let mut flush_tick = Instant::now() + Duration::from_millis(8);
        while Instant::now() < flush_end {
            let now_us = t0.elapsed().as_micros() as u64;
            let (wire_opt, unacked) = {
                let mut g = hid_tx_for_send.blocking_lock();
                let u = g.unacked_discrete_len();
                if u == 0 {
                    (None, 0)
                } else {
                    let w = g
                        .push_events_and_build(vec![HidEventWireV1::mouse_move_rel(1, 0)], now_us)
                        .encode()
                        .ok();
                    (w, u)
                }
            };
            if unacked == 0 {
                break;
            }
            if let Some(wire) = wire_opt {
                let _ = ctrl_hid_conn.send_datagram(Bytes::from(wire));
            }
            precise_sleep_until(flush_tick);
            flush_tick += Duration::from_millis(8);
        }
    });

    // Precise 60 fps frame clock on a dedicated thread sending ticks into host_video_task so
    // Windows 15.6ms tokio::time::sleep never bunches two 60fps frames into a 2x burst!
    let (frame_tick_tx, mut frame_tick_rx) = tokio::sync::mpsc::channel::<Instant>(2);
    let tick_fps = cfg.fps.max(1);
    let tick_dur = cfg.duration;
    let tick_stop = Arc::clone(&stop);
    let frame_clock_handle = tokio::task::spawn_blocking(move || {
        let interval = Duration::from_secs_f64(1.0 / f64::from(tick_fps));
        let mut next_at = Instant::now();
        let end_at = next_at + tick_dur;
        while next_at < end_at && !tick_stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            if next_at > now {
                let rem = next_at - now;
                if rem > Duration::from_millis(18) {
                    std::thread::sleep(rem - Duration::from_millis(18));
                }
                while Instant::now() < next_at {
                    std::thread::yield_now();
                }
            }
            let _ = frame_tick_tx.try_send(Instant::now());
            next_at += interval;
        }
    });

    // 4. Host 60 fps Video UniStream Producer (with explicit pacing & IDR/P priorities)
    let host_vid_conn = host_conn.clone();
    let host_vid_state = Arc::clone(&host_tx_state);
    let host_vid_bbr = host_bbr.clone();
    let last_idr_for_tx = Arc::clone(&last_sent_idr);
    let video_cfg = cfg.clone();

    let host_video_task = tokio::spawn(async move {
        let mut frame_id: u32 = 0;
        let mut last_ref_frame_id: u32 = 0;
        let target_bytes_per_sec = (video_cfg.target_video_mbps * 1_000_000.0 / 8.0) as usize;
        let base_p_bytes = (target_bytes_per_sec / (video_cfg.fps.max(1) as usize)).clamp(2_000, 1_500_000);
        let mut last_probe_pad_at: Option<Instant> = None;
        let mut round_video_bytes: usize = 0;
        let mut slow_loss_ppm: u64 = 0;
        let mut high_loss_streak: u32 = 0;
        let mut low_loss_streak: u32 = 0;
        let mut high_loss_mode = false;

        while frame_tick_rx.recv().await.is_some() {
            frame_id = frame_id.saturating_add(1);
            let now_us = t0.elapsed().as_micros() as u64;

            let want_idr = frame_id == 1
                || (video_cfg.gop_frames > 0 && (frame_id - 1).is_multiple_of(video_cfg.gop_frames))
                || host_vid_state.lock().await.should_encode_idr(now_us);

            let (r_target_bps, bbr_phase, _) =
                compute_video_target_bps(video_cfg.pacer_cfg, host_vid_bbr.as_deref());
            // Encoder rate-control feedback from SdrBbrSharedState: account for retransmission
            // headroom inside fixed-cap relay pipes (`1 - 1.5*loss_rate`) so retransmissions NEVER
            // overflow the relay's 4 MiB/s directional bucket or build standing queues!
            let (bbr_pressure_scale, loss_headroom, loss_f) = match host_vid_bbr.as_deref() {
                Some(shared) if !video_cfg.legacy_baseline_mode => {
                    let snap = shared.snapshot();
                    let cwnd = snap.cwnd_bytes.max(32 * 1024) as f64;
                    let ratio = (snap.in_flight_bytes as f64) / cwnd;
                    let loss_f = (snap.loss_rate_ppm as f64) / 1_000_000.0;
                    let lh = (1.0 - 2.4 * loss_f).clamp(0.55, 1.0);
                    let ps = if ratio > 0.85 { 0.72 } else { 1.0 };
                    (ps, lh, loss_f)
                }
                _ => (1.0, 1.0, 0.0),
            };
            let paced_p_bytes = if video_cfg.legacy_baseline_mode {
                base_p_bytes
            } else if let Some(relay_cap) = video_cfg.pacer_cfg.relay_dir_cap_bps {
                let relay_util = if bbr_phase == sdr_quic::BbrPhase::Startup {
                    0.80
                } else {
                    0.83
                };
                // Relay-specific retx headroom (1.5x loss, floor 0.68): reserves enough margin
                // inside the relay's 4 MiB/s bucket without over-throttling s0..s2 after a
                // transient 25 ms CTMC G-E burst.
                let relay_loss_headroom = (1.0 - 1.5 * loss_f).clamp(0.68, 1.0);
                let steady_relay_bps =
                    ((relay_cap as f64) * relay_util * (1200.0 / 1222.0)) as usize;
                let eff_bps =
                    ((steady_relay_bps as f64) * relay_loss_headroom * bbr_pressure_scale) as usize;
                let frame_cap = (eff_bps / (video_cfg.fps.max(1) as usize)).clamp(4_000, 1_500_000);
                base_p_bytes.min(frame_cap)
            } else {
                let eff_bps = ((r_target_bps as f64) * loss_headroom * bbr_pressure_scale) as usize;
                let bbr_frame_cap = (eff_bps / (video_cfg.fps.max(1) as usize)).clamp(4_000, 1_500_000);
                ((base_p_bytes as f64 * loss_headroom) as usize).min(bbr_frame_cap)
            };
            let payload_len = if want_idr {
                video_cfg.idr_bytes.max(16_384)
            } else {
                paced_p_bytes
            };

            let decision = host_vid_state.lock().await.begin_frame(
                frame_id,
                want_idr,
                1920,
                1080,
                VideoCodecId::SyntheticBench,
                payload_len,
                now_us,
            );

            match decision {
                VideoTxDecision::PausePFrameWhileIdrDrains => {
                    continue;
                }
                VideoTxDecision::SendIdr { priority, .. } => {
                    let ref_id = frame_id;
                    last_ref_frame_id = frame_id;
                    let payload = vec![0x5A_u8; payload_len];
                    let frame = VideoUniStreamFrameV1::new(
                        1,
                        frame_id,
                        true,
                        VideoFrameMetaV1 {
                            capture_mono_us: now_us,
                            payload_len: payload_len as u32,
                            ref_frame_id: ref_id,
                            width: 1920,
                            height: 1080,
                            codec_id: VideoCodecId::SyntheticBench,
                            deadline_2ms: 125,
                        },
                        payload,
                    )
                    .unwrap();
                    let wire = frame.encode().unwrap();
                    if let Some(ref bbr) = host_vid_bbr {
                        bbr.set_app_pacer_queue_empty(false);
                    }
                    if let Ok(mut uni) = host_vid_conn.open_uni().await {
                        if !video_cfg.legacy_baseline_mode {
                            let _ = uni.set_priority(priority);
                        }
                        if video_cfg.legacy_baseline_mode
                            || video_cfg.pacer_cfg.is_direct_lan
                            || video_cfg.pacer_cfg.relay_dir_cap_bps.is_some()
                            || r_target_bps >= 3_000_000
                        {
                            let _ = uni.write_all(&wire).await;
                        } else {
                            // Layer-1 IDR slice pacer: smooth large IDRs in 16 KiB
                            // slices at r_target_bps so shallow bottleneck queues (e.g. 32 KiB)
                            // are never overflowed by an 80-300 KiB single-tick burst!
                            let slice_us = ((16_384_u64 * 1_000_000) / r_target_bps.max(256_000))
                                .clamp(500, 16_000);
                            for (idx, chunk) in wire.chunks(16 * 1024).enumerate() {
                                if idx > 0 {
                                    let wait = Duration::from_micros(slice_us);
                                    let _ = tokio::task::spawn_blocking(move || {
                                        let target = Instant::now() + wait;
                                        while Instant::now() < target {
                                            std::thread::yield_now();
                                        }
                                    })
                                    .await;
                                }
                                if uni.write_all(chunk).await.is_err() {
                                    break;
                                }
                            }
                        }
                        let _ = uni.finish();
                    }
                    let fin_us = t0.elapsed().as_micros() as u64;
                    host_vid_state.lock().await.on_idr_finished(frame_id, fin_us);
                    last_idr_for_tx.store(frame_id, Ordering::Relaxed);
                    if let Some(ref bbr) = host_vid_bbr {
                        bbr.set_app_pacer_queue_empty(true);
                    }
                }
                VideoTxDecision::SendPFrame { priority, d_eff_ms } => {
                    let ref_id = last_ref_frame_id.max(1);
                    last_ref_frame_id = frame_id;
                    let (srtt_ms, high_loss) = host_vid_bbr
                        .as_deref()
                        .map(|b| {
                            let s = b.snapshot();
                            // Unbiased 64-frame (~1 s) EWMA initialized from 0 (never seeded by a
                            // transient frame-1 handshake burst) with recoverable hysteresis:
                            // - 5% Uniform / CTMC G-E stays ~25k-50k ppm -> never false-latches.
                            // - Sustained 15% Uniform / CTMC G-E (~82k-140k ppm) enters
                            //   `high_loss_mode` after >= 24 frames (400 ms) > 76k ppm and cleanly
                            //   exits if smoothed loss drops < 60k ppm for >= 18 frames (300 ms).
                            slow_loss_ppm = (slow_loss_ppm * 63 + s.loss_rate_ppm) / 64;
                            if slow_loss_ppm > 76_000 {
                                high_loss_streak = high_loss_streak.saturating_add(1);
                                low_loss_streak = 0;
                                if high_loss_streak >= 24 {
                                    high_loss_mode = true;
                                }
                            } else if slow_loss_ppm < 60_000 {
                                low_loss_streak = low_loss_streak.saturating_add(1);
                                high_loss_streak = 0;
                                if low_loss_streak >= 18 {
                                    high_loss_mode = false;
                                }
                            } else {
                                high_loss_streak = 0;
                                low_loss_streak = 0;
                            }
                            ((s.srtt_us / 1000).max(1), high_loss_mode)
                        })
                        .unwrap_or((20, false));
                    let eff_deadline_ms = if high_loss {
                        d_eff_ms.saturating_add(srtt_ms.saturating_mul(2)).min(190)
                    } else {
                        d_eff_ms
                    };
                    let payload = vec![0x3C_u8; payload_len];
                    let frame = VideoUniStreamFrameV1::new(
                        1,
                        frame_id,
                        false,
                        VideoFrameMetaV1 {
                            capture_mono_us: now_us,
                            payload_len: payload_len as u32,
                            ref_frame_id: ref_id,
                            width: 1920,
                            height: 1080,
                            codec_id: VideoCodecId::SyntheticBench,
                            deadline_2ms: (eff_deadline_ms / 2).clamp(1, 255) as u8,
                        },
                        payload,
                    )
                    .unwrap();
                    let wire = frame.encode().unwrap();
                    let w_start = Instant::now();
                    if let Ok(mut uni) = host_vid_conn.open_uni().await {
                        if !video_cfg.legacy_baseline_mode {
                            let _ = uni.set_priority(priority);
                        }
                        let write_res = tokio::time::timeout(
                            Duration::from_millis(eff_deadline_ms),
                            async {
                                if video_cfg.legacy_baseline_mode {
                                    uni.write_all(&wire).await
                                } else {
                                    // Smooth 16 KiB slice writes with 64 KiB burst
                                    // so frames don't dump 300+ packets into a single 1ms burst.
                                    for chunk in wire.chunks(16 * 1024) {
                                        uni.write_all(chunk).await?;
                                    }
                                    Ok(())
                                }
                            },
                        )
                        .await;
                        match write_res {
                            Ok(Ok(())) => {
                                let _ = uni.finish();
                                // Principle 3: enforce dynamic P-frame deadline across
                                // wire delivery via non-blocking SendStream::stopped() watchdog
                                // (IDR streams are strictly exempt). Note: `stopped()` resolves
                                // only after the receiver's FIN ACK traverses the return path
                                // (+ srtt/2 + max_ack_delay), so budget return-path ACK time to
                                // avoid falsely resetting healthy 1-retx P-frames mid-flight.
                                if !video_cfg.legacy_baseline_mode {
                                    let wd_base = eff_deadline_ms
                                        .saturating_add(srtt_ms / 2)
                                        .saturating_add(8);
                                    let wd_dur = Duration::from_millis(if srtt_ms >= 15 {
                                        wd_base.max(110)
                                    } else {
                                        wd_base
                                    });
                                    let state_wd = Arc::clone(&host_vid_state);
                                    tokio::spawn(async move {
                                        if tokio::time::timeout(wd_dur, uni.stopped())
                                            .await
                                            .is_err()
                                            && uni.reset(VIDEO_RESET_P_EXPIRED.into()).is_ok()
                                        {
                                            state_wd.lock().await.on_p_frame_reset_expired();
                                        }
                                    });
                                }
                            }
                            _ => {
                                let _ = uni.reset(VIDEO_RESET_P_EXPIRED.into());
                                host_vid_state.lock().await.on_p_frame_reset_expired();
                            }
                        }
                    }
                    if let Some(ref bbr) = host_vid_bbr {
                        // Only mark pacer non-empty when the frame actually backpressured (> 2 ms).
                        let backpressured = w_start.elapsed() > Duration::from_millis(2);
                        bbr.set_app_pacer_queue_empty(!backpressured);
                    }
                }
            }

            // Optional 0x08 low-priority (-10) ProbeUp padding AT MOST ONCE per srtt ONLY when
            // BBR's estimate is depressed (< min(target_ceiling, 44.8 Mbps)) with <= 48 KiB burst
            // so step-up recovery climbs rapidly in s5 while turning off before steady-state plateau.
            round_video_bytes = round_video_bytes.saturating_add(payload_len);
            if !video_cfg.legacy_baseline_mode && video_cfg.pacer_cfg.relay_dir_cap_bps.is_none() {
                let pad_bw_ceiling = (target_bytes_per_sec as u64).min(5_600_000);
                let (srtt_dur, standing_q, bw_below_video_ceiling) = host_vid_bbr
                    .as_ref()
                    .map(|b| {
                        let s = b.snapshot();
                        (
                            Duration::from_micros(s.srtt_us.max(20_000)),
                            s.min_rtt_us >= 5_000
                                && s.srtt_us * 100 > s.min_rtt_us * 145
                                && s.loss_rate_ppm > 5_000,
                            s.b_max_bps < pad_bw_ceiling,
                        )
                    })
                    .unwrap_or((Duration::from_millis(20), false, false));
                let due_probe = last_probe_pad_at
                    .is_none_or(|last| last.elapsed() >= srtt_dur);
                if due_probe && !standing_q && bw_below_video_ceiling {
                    let pad_bytes = host_vid_state
                        .lock()
                        .await
                        .compute_probe_up_padding_bytes(round_video_bytes)
                        .min(48 * 1024);
                    round_video_bytes = 0;
                    if pad_bytes >= 8192
                        && let Ok(mut pad_uni) = host_vid_conn.open_uni().await
                    {
                        last_probe_pad_at = Some(Instant::now());
                        let _ = pad_uni.set_priority(PRIORITY_BANDWIDTH_PROBE_UNI_STREAM);
                        let hdr = SdrAppFrameHeaderV1 {
                            version: APP_HEADER_VERSION_V1,
                            channel_kind: ChannelKind::BandwidthProbePaddingUniStream,
                            flags: 0,
                            hdr_words: APP_HEADER_WORDS_V1,
                            stream_id: 1,
                            frame_id,
                            seq: 0,
                            fec_group_id: 0,
                            fec_k: 0,
                            fec_n: 0,
                            fec_symbol_idx: 0,
                        };
                        if let Ok(hb) = hdr.encode() {
                            let _ = pad_uni.write_all(&hb).await;
                            let _ = pad_uni.write_all(&vec![0_u8; pad_bytes]).await;
                            let _ = pad_uni.finish();
                            host_vid_state
                                .lock()
                                .await
                                .record_probe_padding_sent(pad_bytes);
                        }
                    }
                }
            }

        }
    });

    let _ = tokio::join!(host_video_task, ctrl_hid_send_task, frame_clock_handle);
    // Allow in-flight tail frames & final HID key-ups to arrive cleanly
    tokio::time::sleep(Duration::from_millis(250)).await;
    stop.store(true, Ordering::Relaxed);
    let _ = tokio::join!(host_dgram_task, ctrl_video_task, ctrl_pong_task);

    let elapsed_s = cfg.duration.as_secs_f64().max(0.1);
    let rx_stats = ctrl_video_rx.lock().await.stats();
    let tx_stats = host_tx_state.lock().await.stats();
    let mut frame_lats = ctrl_frame_lats_us.lock().await.clone();
    let mut hid_lats = discrete_latencies_us.lock().await.clone();
    let sent_d = discrete_sent_count.load(Ordering::Relaxed);
    let recv_d = discrete_recv_count.load(Ordering::Relaxed);
    let loss_d = sent_d.saturating_sub(recv_d);
    // Anti-fake accounting: any lost discrete HID event injects +inf latency into P99!
    for _ in 0..loss_d {
        hid_lats.push(u64::MAX / 2);
    }
    let (stuck, hid_failsafe_releases) = {
        let g = host_hid_fsm.lock().await;
        (
            u64::from(g.is_any_input_held()),
            g.stats().failsafe_releases,
        )
    };
    let psec_bytes = per_sec_bytes.lock().await.clone();
    let per_second_goodput_mbps: Vec<f64> = psec_bytes
        .into_iter()
        .take(cfg.duration.as_secs() as usize)
        .map(|b| (b as f64) * 8.0 / 1_000_000.0)
        .collect();

    MixedWorkloadMetrics {
        duration_secs: elapsed_s,
        video_goodput_mbps: (rx_stats.decoded_goodput_bytes as f64) * 8.0
            / (elapsed_s * 1_000_000.0),
        video_frames_decoded: rx_stats.decoded_frames,
        video_idr_decoded: rx_stats.decoded_idr_frames,
        undecodable_dropped_frames: rx_stats.undecodable_dropped_frames,
        idr_self_preemptions: tx_stats.idr_self_preemptions,
        first_idr_latency_ms: (first_idr_lat_us.load(Ordering::Relaxed) as f64) / 1000.0,
        video_frame_p99_ms: percentile_ms(&mut frame_lats, 0.99),
        hid_discrete_sent: sent_d,
        hid_discrete_received: recv_d,
        discrete_hid_loss: loss_d,
        hid_discrete_p99_ms: if loss_d > 0 {
            f64::INFINITY
        } else {
            percentile_ms(&mut hid_lats, 0.99)
        },
        stuck_keys: stuck,
        hid_failsafe_releases,
        held_key_5s_verified: held_key_5s_done.load(Ordering::Relaxed)
            && stuck == 0
            && hid_failsafe_releases == 0,
        probe_padding_bytes: rx_stats.probe_padding_bytes_discarded,
        per_second_goodput_mbps,
    }
}
