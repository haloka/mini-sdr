use std::collections::VecDeque;
use std::future::poll_fn;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::rand as aws_rand;
use quinn::udp::{RecvMeta, Transmit};
use sdr_wire::{
    CNUR_BIND_CHALLENGE_BYTES, CNUR_BIND_REQ_BYTES, CNUR_DATA_HEADER_BYTES,
    CNUR_MAX_DATA_PAYLOAD_BYTES, CNUR_MAX_WIRE_BYTES, CNUR_NONCE_BYTES, CNUR_TYPE_BIND_ACK,
    CNUR_TYPE_BIND_CHALLENGE, CNUR_TYPE_DATA, CnurBindingKey, CnurDomainConfig, CnurSessionToken,
    decode_and_verify_bind_ack, decode_bind_challenge, decode_data_frame, encode_bind_confirm,
    encode_bind_req, normalize_udp_addr,
};
use thiserror::Error;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::io::UdpDatagramIo;
use crate::mux::RelaySlotGuard;
use crate::pool::LeasedPacketBuf;

pub const CNUR_BIND_RETRANSMIT_OFFSETS_MS: [u64; 4] = [0, 200, 450, 800];
pub const CNUR_DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(1_200);
pub const CNUR_DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

const GRO_SLAB_BATCH_SIZE: usize = 32;
const MAX_RX_PACKETS_PER_WAKE: usize = 128;
const MAX_TX_FRAMES_PER_WAKE: usize = 64;
const MAX_GSO_COALESCE_SEGMENTS: usize = 32;
const GSO_STAGING_BYTES: usize = 64 * 1024;
const MAX_EARLY_DATA_FRAMES: usize = 32;

#[derive(Debug, Error)]
pub enum RelayClientError {
    #[error("IO error: {0}")]
    Io(#[from] io::Error),
    #[error("CNUR protocol error: {0}")]
    Protocol(String),
    #[error("CNUR handshake timed out after {0:?}")]
    HandshakeTimeout(Duration),
}

#[derive(Clone)]
pub struct CnurSessionCredentials {
    pub relay_addr: SocketAddr,
    pub session_token: CnurSessionToken,
    pub binding_key: CnurBindingKey,
    pub max_payload_bytes: usize,
    pub idle_timeout: Duration,
}

impl std::fmt::Debug for CnurSessionCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CnurSessionCredentials")
            .field("relay_addr", &"<redacted>")
            .field("session_token", &self.session_token)
            .field("binding_key", &self.binding_key)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .field("idle_timeout", &self.idle_timeout)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct CnurClientConfig {
    pub domains: CnurDomainConfig,
    pub handshake_timeout: Duration,
    /// Periodic 4-step CNUR rebind keepalive interval (default 15 s, refreshing nonce + cookie +
    /// incrementing `rebind_seq` so 60 s cookie buckets rotate cleanly and NAT port changes heal).
    pub keepalive_rebind_interval: Duration,
    /// Optional legacy baseline switch (Step 2.0B ONLY): simulates pre-optimization send-first
    /// biased priority inversion and disables GSO coalescing. MUST remain `false` in production!
    pub baseline_legacy_biased: bool,
    /// Optional Layer-2 outbound wire-rate cap (`0.96 * R_leg_cap_Bps`, `192 KiB` burst).
    pub wire_rate_cap_bps: Option<u64>,
}

impl Default for CnurClientConfig {
    fn default() -> Self {
        Self {
            domains: CnurDomainConfig::cnime_v2_compat(),
            handshake_timeout: CNUR_DEFAULT_HANDSHAKE_TIMEOUT,
            keepalive_rebind_interval: Duration::from_secs(15),
            baseline_legacy_biased: false,
            wire_rate_cap_bps: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CnurRelayEvent {
    BindStarted,
    Bound { peer_bound: bool },
    Rebound { rebind_seq: u64, peer_bound: bool },
}

pub struct CnurRelayClientHandle {
    pub virtual_addr: SocketAddr,
    pub slot_id: u16,
    task: JoinHandle<()>,
    bound_rx: watch::Receiver<bool>,
}

impl CnurRelayClientHandle {
    pub async fn wait_bound(&mut self, timeout: Duration) -> Result<(), RelayClientError> {
        if *self.bound_rx.borrow() {
            return Ok(());
        }
        let res = tokio::time::timeout(timeout, async {
            while !*self.bound_rx.borrow_and_update() {
                if self.bound_rx.changed().await.is_err() {
                    return Err(RelayClientError::Protocol("relay pump exited".to_owned()));
                }
            }
            Ok(())
        })
        .await;
        match res {
            Ok(inner) => inner,
            Err(_) => Err(RelayClientError::HandshakeTimeout(timeout)),
        }
    }

    pub fn abort(self) {
        self.task.abort();
    }
}

#[derive(Debug)]
struct PendingTx {
    data: Vec<u8>,
    segment_size: Option<usize>,
}

/// Core CNUR v2 UDP relay data-plane client with GRO slab demuxing, zero-alloc in-place 22B
/// header stamping, contiguous equal-length GSO transmit, and fair RX-first draining.
pub struct CnurUdpRelayClient;

impl CnurUdpRelayClient {
    pub fn spawn(
        io: Arc<dyn UdpDatagramIo>,
        creds: CnurSessionCredentials,
        cfg: CnurClientConfig,
        mut slot: RelaySlotGuard,
        event_tx: Option<mpsc::UnboundedSender<CnurRelayEvent>>,
    ) -> Result<CnurRelayClientHandle, RelayClientError> {
        let out_rx = slot
            .take_outbound_rx()
            .ok_or_else(|| RelayClientError::Protocol("slot outbound_rx already taken".to_owned()))?;
        let virtual_addr = slot.virtual_addr();
        let slot_id = slot.slot_id();
        let (bound_tx, bound_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            pump(io, creds, cfg, slot, out_rx, bound_tx, event_tx).await;
        });

        Ok(CnurRelayClientHandle {
            virtual_addr,
            slot_id,
            task,
            bound_rx,
        })
    }
}

/// Demuxes a single GRO slab buffer (`buf[..meta.len]`) into CNUR packets using `meta.stride`,
/// copying valid `0x04 DATA` payloads (with 22B CNUR header stripped) into pooled blocks.
/// Returns any control packets (`BIND_CHALLENGE` / `BIND_ACK`) encountered in this slab.
pub fn demux_gro_slab(
    slab: &[u8],
    meta: &RecvMeta,
    expected_token: &[u8; 16],
    slot: &RelaySlotGuard,
    inbound_batch: &mut Vec<LeasedPacketBuf>,
    control_out: &mut Vec<Vec<u8>>,
) {
    let total_len = meta.len.min(slab.len());
    if total_len == 0 {
        return;
    }
    let stride = if meta.stride == 0 {
        total_len
    } else {
        meta.stride.min(total_len)
    };
    let mut offset = 0_usize;
    while offset < total_len {
        let end = (offset + stride).min(total_len);
        let pkt = &slab[offset..end];
        offset = end;

        if pkt.len() < 6 || &pkt[0..4] != sdr_wire::CNUR_MAGIC || pkt[4] != sdr_wire::CNUR_VERSION {
            continue;
        }
        match pkt[5] {
            CNUR_TYPE_DATA => {
                if let Ok(inner_quic) = decode_data_frame(pkt, expected_token)
                    && let Some(mut block) = slot.pool().try_lease()
                    && block.write_at_zero(inner_quic)
                {
                    inbound_batch.push(block);
                }
            }
            CNUR_TYPE_BIND_CHALLENGE | CNUR_TYPE_BIND_ACK => {
                control_out.push(pkt.to_vec());
            }
            _ => {}
        }
    }
}

/// Packs contiguous equal-length CNUR frames from `queue` into `staging` for a single GSO
/// `Transmit`, splitting immediately when the next packet has a different wire length or the
/// segment limit is reached.
pub fn build_contiguous_gso_batch(
    queue: &mut VecDeque<LeasedPacketBuf>,
    session_token: &[u8; 16],
    staging: &mut Vec<u8>,
    max_gso_segments: usize,
) -> Option<Option<usize>> {
    staging.clear();
    let max_segs = max_gso_segments.clamp(1, MAX_GSO_COALESCE_SEGMENTS);
    let mut first = queue.pop_front()?;
    let first_wire = first.stamp_cnur_data_header_in_place(session_token)?;
    let seg_len = first_wire.len();
    if seg_len == 0 || seg_len > CNUR_MAX_WIRE_BYTES {
        return None;
    }
    staging.extend_from_slice(first_wire);
    let mut count = 1_usize;

    while count < max_segs && staging.len() + seg_len <= GSO_STAGING_BYTES {
        let next_expected_wire_len = match queue.front() {
            Some(front) => front.len() + CNUR_DATA_HEADER_BYTES,
            None => break,
        };
        if next_expected_wire_len != seg_len {
            break;
        }
        let mut next = queue.pop_front().expect("front checked");
        if let Some(wire) = next.stamp_cnur_data_header_in_place(session_token) {
            staging.extend_from_slice(wire);
            count += 1;
        }
    }

    if count > 1 {
        Some(Some(seg_len))
    } else {
        Some(None)
    }
}

async fn pump(
    io: Arc<dyn UdpDatagramIo>,
    creds: CnurSessionCredentials,
    cfg: CnurClientConfig,
    slot: RelaySlotGuard,
    mut out_rx: mpsc::Receiver<LeasedPacketBuf>,
    bound_tx: watch::Sender<bool>,
    event_tx: Option<mpsc::UnboundedSender<CnurRelayEvent>>,
) {
    let mut closed_rx = slot.subscribe_closed();
    let relay_addr = normalize_udp_addr(creds.relay_addr);
    let gro_segs = io.gro_segments().max(1);
    let slab_size = 1500 * gro_segs;
    let mut rx_gro_slabs: Vec<Vec<u8>> = (0..GRO_SLAB_BATCH_SIZE)
        .map(|_| vec![0_u8; slab_size])
        .collect();
    let mut rx_meta: Vec<RecvMeta> = vec![RecvMeta::default(); GRO_SLAB_BATCH_SIZE];
    let mut inbound_batch: Vec<LeasedPacketBuf> = Vec::with_capacity(64);
    let mut control_packets: Vec<Vec<u8>> = Vec::with_capacity(8);

    let mut gso_staging: Vec<u8> = Vec::with_capacity(GSO_STAGING_BYTES);
    let mut tx_staging_queue: VecDeque<LeasedPacketBuf> = VecDeque::with_capacity(MAX_TX_FRAMES_PER_WAKE);
    let mut early_queue: VecDeque<LeasedPacketBuf> = VecDeque::with_capacity(MAX_EARLY_DATA_FRAMES);
    let mut pending_tx: Option<PendingTx> = None;

    let mut client_nonce = [0_u8; CNUR_NONCE_BYTES];
    let _ = aws_rand::fill(&mut client_nonce);
    let mut rebind_seq: u64 = 1;
    let mut confirmed_rebind_seq: u64 = 0;
    let mut latest_cookie: Option<[u8; 24]> = None;
    let mut is_bound = false;
    let mut rebind_in_progress = true;

    // 4-round CNUR bind/rebind schedule: [0, 200, 450, 800] ms
    let mut bind_start = Instant::now();
    let mut next_retransmit_idx: usize;

    let send_bind_step = |io: &Arc<dyn UdpDatagramIo>,
                          cookie: Option<[u8; 24]>,
                          relay_addr: SocketAddr,
                          creds: &CnurSessionCredentials,
                          cfg: &CnurClientConfig,
                          nonce: &[u8; 16],
                          rebind_seq: u64| {
        if let Some(c) = cookie {
            if let Ok(pkt) = encode_bind_confirm(
                &cfg.domains,
                creds.session_token.as_bytes(),
                creds.binding_key.as_bytes(),
                nonce,
                &c,
                rebind_seq,
            ) {
                let tx = Transmit {
                    destination: relay_addr,
                    ecn: None,
                    contents: &pkt,
                    segment_size: None,
                    src_ip: None,
                };
                let _ = io.try_send_transmit(&tx);
            }
        } else if let Ok(pkt) =
            encode_bind_req(creds.session_token.as_bytes(), nonce, rebind_seq)
        {
            let _ = CNUR_BIND_REQ_BYTES;
            let tx = Transmit {
                destination: relay_addr,
                ecn: None,
                contents: &pkt,
                segment_size: None,
                src_ip: None,
            };
            let _ = io.try_send_transmit(&tx);
        }
    };

    // Round 0 at t=0ms
    send_bind_step(
        &io,
        latest_cookie,
        relay_addr,
        &creds,
        &cfg,
        &client_nonce,
        rebind_seq,
    );
    next_retransmit_idx = 1;
    if let Some(ref tx) = event_tx {
        let _ = tx.send(CnurRelayEvent::BindStarted);
    }

    let max_gso = if cfg.baseline_legacy_biased {
        1
    } else {
        io.max_gso_segments().clamp(1, MAX_GSO_COALESCE_SEGMENTS)
    };
    let keepalive_interval = cfg.keepalive_rebind_interval.max(Duration::from_millis(50));
    let mut next_keepalive = Instant::now() + keepalive_interval;

    // Optional Layer-2 outbound wire shaper (0.96 * leg_cap, 192 KiB burst) — strictly
    // non-blocking so RX draining is NEVER stalled by TX pacing!
    let mut shaper_tokens: f64 = 192.0 * 1024.0;
    let mut shaper_last = Instant::now();
    let mut shaper_ready_at: Option<Instant> = None;
    let shaper_rate_bps: Option<f64> = cfg.wire_rate_cap_bps.map(|r| (r as f64) * 0.96);

    loop {
        if *closed_rx.borrow() {
            break;
        }

        // Next timer wakeup (handshake/rebind retransmit, shaper refill, or keepalive)
        let mut next_deadline = if rebind_in_progress
            && next_retransmit_idx < CNUR_BIND_RETRANSMIT_OFFSETS_MS.len()
        {
            bind_start + Duration::from_millis(CNUR_BIND_RETRANSMIT_OFFSETS_MS[next_retransmit_idx])
        } else {
            next_keepalive
        };
        if let Some(ready) = shaper_ready_at
            && ready < next_deadline
        {
            next_deadline = ready;
        }

        let need_writable = pending_tx.is_some();

        if cfg.baseline_legacy_biased {
            // Legacy unoptimized path ONLY for Step 2.0B baseline reproduction:
            // intentionally prioritizes outbound channel over inbound socket (reproducing biased starvation).
            tokio::select! {
                biased;
                _ = closed_rx.changed() => {
                    if *closed_rx.borrow() { break; }
                }
                maybe_pkt = out_rx.recv(), if !need_writable => {
                    if let Some(pkt) = maybe_pkt {
                        if is_bound {
                            tx_staging_queue.push_back(pkt);
                        } else if early_queue.len() < MAX_EARLY_DATA_FRAMES {
                            early_queue.push_back(pkt);
                        }
                    } else {
                        break;
                    }
                }
                _ = poll_fn(|cx| io.poll_writable(cx)), if need_writable => {}
                _ = poll_fn(|cx| io.poll_readable(cx)) => {}
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(next_deadline)) => {}
            }
        } else if let Some(ready) = shaper_ready_at
            && Instant::now() < ready
        {
            let rem = ready.saturating_duration_since(Instant::now());
            // Windows default OS timer tick is 15.625 ms without global timeBeginPeriod(1), so
            // calling tokio::time::sleep_until for 2..18 ms token-bucket refill stalls the entire
            // relay egress (video + HID) by +15.6 ms. Yield cleanly below the OS timer quantum
            // (18 ms on Windows, 2 ms on sub-ms Unix kernels) and sleep only above it.
            #[cfg(target_os = "windows")]
            const SHAPER_SLEEP_THRESHOLD: Duration = Duration::from_millis(18);
            #[cfg(not(target_os = "windows"))]
            const SHAPER_SLEEP_THRESHOLD: Duration = Duration::from_millis(2);
            if rem <= SHAPER_SLEEP_THRESHOLD {
                tokio::select! {
                    _ = closed_rx.changed() => {
                        if *closed_rx.borrow() { break; }
                    }
                    _ = poll_fn(|cx| io.poll_readable(cx)) => {}
                    _ = tokio::task::yield_now() => {}
                }
            } else {
                tokio::select! {
                    _ = closed_rx.changed() => {
                        if *closed_rx.borrow() { break; }
                    }
                    _ = poll_fn(|cx| io.poll_readable(cx)) => {}
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(ready)) => {}
                }
            }
        } else {
            // Fair non-biased event wait: RX is always polled alongside TX/writable/timer.
            tokio::select! {
                _ = closed_rx.changed() => {
                    if *closed_rx.borrow() { break; }
                }
                _ = poll_fn(|cx| io.poll_readable(cx)) => {}
                _ = poll_fn(|cx| io.poll_writable(cx)), if need_writable => {}
                maybe_pkt = out_rx.recv(), if !need_writable && tx_staging_queue.len() < MAX_TX_FRAMES_PER_WAKE => {
                    if let Some(pkt) = maybe_pkt {
                        if is_bound {
                            tx_staging_queue.push_back(pkt);
                        } else if early_queue.len() < MAX_EARLY_DATA_FRAMES {
                            early_queue.push_back(pkt);
                        }
                    } else {
                        break;
                    }
                }
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(next_deadline)) => {}
            }
        }

        // 1. Drain RX first (up to MAX_RX_PACKETS_PER_WAKE packets until WouldBlock) so Windows
        //    WSARecvMsg (which returns Ok(1) per call) drains the full burst and NEVER starves RX!
        let mut rx_packets_this_wake = 0_usize;
        while rx_packets_this_wake < MAX_RX_PACKETS_PER_WAKE {
            let mut slices: Vec<IoSliceMut<'_>> = rx_gro_slabs
                .iter_mut()
                .map(|b| IoSliceMut::new(b.as_mut_slice()))
                .collect();
            match io.try_recv_batch(&mut slices, &mut rx_meta) {
                Ok(0) => break,
                Ok(count) => {
                    drop(slices);
                    rx_packets_this_wake += count;
                    for i in 0..count {
                        demux_gro_slab(
                            &rx_gro_slabs[i],
                            &rx_meta[i],
                            creds.session_token.as_bytes(),
                            &slot,
                            &mut inbound_batch,
                            &mut control_packets,
                        );
                    }
                    for ctrl in control_packets.drain(..) {
                        if ctrl.len() == CNUR_BIND_CHALLENGE_BYTES
                            && let Ok(ch) = decode_bind_challenge(&ctrl)
                            && ch.session_token == *creds.session_token.as_bytes()
                            && ch.client_nonce == client_nonce
                        {
                            latest_cookie = Some(ch.cookie);
                            send_bind_step(
                                &io,
                                latest_cookie,
                                relay_addr,
                                &creds,
                                &cfg,
                                &client_nonce,
                                rebind_seq,
                            );
                        } else if let Ok(ack) = decode_and_verify_bind_ack(
                            &cfg.domains,
                            &ctrl,
                            creds.session_token.as_bytes(),
                            creds.binding_key.as_bytes(),
                        ) && ack.target_rebind_seq == rebind_seq
                            && ack.target_rebind_seq > confirmed_rebind_seq
                        {
                            confirmed_rebind_seq = ack.target_rebind_seq;
                            rebind_in_progress = false;
                            next_keepalive = Instant::now() + keepalive_interval;
                            if !is_bound {
                                is_bound = true;
                                let _ = bound_tx.send(true);
                                if let Some(ref tx) = event_tx {
                                    let _ = tx.send(CnurRelayEvent::Bound {
                                        peer_bound: ack.peer_bound(),
                                    });
                                }
                                while let Some(early) = early_queue.pop_front() {
                                    tx_staging_queue.push_back(early);
                                }
                            } else if let Some(ref tx) = event_tx {
                                let _ = tx.send(CnurRelayEvent::Rebound {
                                    rebind_seq: ack.target_rebind_seq,
                                    peer_bound: ack.peer_bound(),
                                });
                            }
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        if !inbound_batch.is_empty() {
            slot.inject_inbound_batch(&mut inbound_batch);
        }

        // 2. Drive handshake/rebind retransmit schedule [0, 200, 450, 800] ms or full 4-step
        //    keepalive rebind (incrementing rebind_seq, refreshing 16B client_nonce, clearing
        //    stale cookie so 60s cookie buckets rotate cleanly & NAT port changes self-heal).
        let now = Instant::now();
        if rebind_in_progress && next_retransmit_idx < CNUR_BIND_RETRANSMIT_OFFSETS_MS.len() {
            let due = bind_start
                + Duration::from_millis(CNUR_BIND_RETRANSMIT_OFFSETS_MS[next_retransmit_idx]);
            if now >= due {
                send_bind_step(
                    &io,
                    latest_cookie,
                    relay_addr,
                    &creds,
                    &cfg,
                    &client_nonce,
                    rebind_seq,
                );
                next_retransmit_idx += 1;
            }
        } else if is_bound && now >= next_keepalive {
            next_keepalive = now + keepalive_interval;
            rebind_seq = rebind_seq.saturating_add(1);
            let _ = aws_rand::fill(&mut client_nonce);
            latest_cookie = None;
            rebind_in_progress = true;
            bind_start = now;
            next_retransmit_idx = 1;
            send_bind_step(
                &io,
                None,
                relay_addr,
                &creds,
                &cfg,
                &client_nonce,
                rebind_seq,
            );
        }

        // 3. Flush any pending WouldBlock transmit first
        if let Some(ptx) = pending_tx.take() {
            let transmit = Transmit {
                destination: relay_addr,
                ecn: None,
                contents: &ptx.data,
                segment_size: ptx.segment_size,
                src_ip: None,
            };
            match io.try_send_transmit(&transmit) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    pending_tx = Some(ptx);
                    continue;
                }
                Err(_) => {}
            }
        }

        // 4. Drain outbound TX queue (up to MAX_TX_FRAMES_PER_WAKE) and send contiguous equal-length GSO batches
        if is_bound {
            while tx_staging_queue.len() < MAX_TX_FRAMES_PER_WAKE {
                match out_rx.try_recv() {
                    Ok(pkt) => {
                        if pkt.len() <= creds.max_payload_bytes.min(CNUR_MAX_DATA_PAYLOAD_BYTES) {
                            tx_staging_queue.push_back(pkt);
                        }
                    }
                    Err(_) => break,
                }
            }

            let mut sent_frames = 0_usize;
            while sent_frames < MAX_TX_FRAMES_PER_WAKE && !tx_staging_queue.is_empty() {
                if let Some(rate) = shaper_rate_bps {
                    let now_t = Instant::now();
                    let dt = now_t.saturating_duration_since(shaper_last).as_secs_f64();
                    shaper_last = now_t;
                    shaper_tokens = (shaper_tokens + dt * rate).min(192.0 * 1024.0);
                    let next_est = tx_staging_queue
                        .front()
                        .map_or(0, |b| b.len() + CNUR_DATA_HEADER_BYTES) as f64;
                    if shaper_tokens < next_est {
                        let wait_s = (next_est - shaper_tokens) / rate;
                        shaper_ready_at = Some(now_t + Duration::from_secs_f64(wait_s.min(0.004)));
                        break;
                    }
                    shaper_ready_at = None;
                }
                let Some(seg_size_opt) = build_contiguous_gso_batch(
                    &mut tx_staging_queue,
                    creds.session_token.as_bytes(),
                    &mut gso_staging,
                    max_gso,
                ) else {
                    continue;
                };
                if shaper_rate_bps.is_some() {
                    shaper_tokens -= gso_staging.len() as f64;
                }
                let batch_frames = match seg_size_opt {
                    Some(sz) if sz > 0 => gso_staging.len() / sz,
                    _ => 1,
                };
                sent_frames += batch_frames;

                let transmit = Transmit {
                    destination: relay_addr,
                    ecn: None,
                    contents: &gso_staging,
                    segment_size: seg_size_opt,
                    src_ip: None,
                };
                match io.try_send_transmit(&transmit) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        pending_tx = Some(PendingTx {
                            data: gso_staging.clone(),
                            segment_size: seg_size_opt,
                        });
                        break;
                    }
                    Err(_) => {}
                }
            }
        }
    }
}
