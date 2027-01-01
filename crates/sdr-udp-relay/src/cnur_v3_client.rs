use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::rand as aws_rand;
use quinn::udp::{RecvMeta, Transmit};
use sdr_wire::{
    CNUR_V3_MAX_QUIC_PAYLOAD_BYTES, CNUR_V3_MAX_TAIL_PAD_BYTES, CNUR_V3_TOKEN_BYTES, CnurV3Direction,
    CnurV3Key, CnurV3ObfKey, CnurV3R2cControlPacket, CnurV3R2cPacket, CnurV3ReplayWindow,
    CnurV3RoleSubkeys, CnurV3Token, decode_v3_r2c_ctrl_or_data, encode_v3_bind_confirm,
    encode_v3_bind_req, encode_v3_data_frame, normalize_udp_addr,
};
use thiserror::Error;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::io::UdpDatagramIo;
use crate::mux::RelaySlotGuard;
use crate::pool::LeasedPacketBuf;

#[derive(Debug, Error)]
pub enum RelayClientError {
    #[error("IO error: {0}")]
    Io(#[from] io::Error),
    #[error("CNUR protocol error: {0}")]
    Protocol(String),
    #[error("CNUR handshake timed out after {0:?}")]
    HandshakeTimeout(Duration),
}

/// RTT-adaptive CNUR v3 bind retransmit offsets (ms) before ±10% CSPRNG jitter`).
pub const CNUR_V3_BIND_OFFSETS_METRO_MS: [u64; 8] = [0, 28, 70, 125, 195, 280, 380, 500];
pub const CNUR_V3_BIND_OFFSETS_LONG_HAUL_MS: [u64; 9] = [0, 35, 80, 140, 215, 305, 415, 540, 700];
pub const CNUR_V3_BIND_OFFSETS_LEGACY_MS: [u64; 4] = [0, 200, 450, 800];
pub const CNUR_V3_REBIND_BACKOFF_MS: [u64; 5] = [200, 500, 1500, 5000, 10000];
pub const CNUR_V3_CONFIRM_COMPANION_MS: u64 = 28;
pub const CNUR_V3_SEQ_RENEW_WARN_THRESHOLD: u32 = u32::MAX - 65_536;

const GRO_SLAB_BATCH_SIZE: usize = 32;
const MAX_RX_PACKETS_PER_WAKE: usize = 128;
const MAX_TX_FRAMES_PER_WAKE: usize = 64;
const MAX_EARLY_DATA_FRAMES: usize = 32;
const INVITE_DEDUP_MAX_ENTRIES: usize = 128;
const INVITE_DEDUP_TTL: Duration = Duration::from_secs(120);

/// Callee-side `(session_id, T_role)` idempotent deduplication cache`).
/// Prevents duplicate `SignalRelayInvite` pushes from spawning a second client starting from `seq = 1`.
#[derive(Debug, Default)]
pub struct CalleeRelayInviteDedupCache {
    seen: HashMap<(String, [u8; CNUR_V3_TOKEN_BYTES]), Instant>,
}

impl CalleeRelayInviteDedupCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if this `(session_id, role_token)` is newly accepted; `false` if duplicate.
    pub fn check_and_insert(
        &mut self,
        session_id: &str,
        role_token: [u8; CNUR_V3_TOKEN_BYTES],
        now: Instant,
    ) -> bool {
        self.seen
            .retain(|_, ts| now.saturating_duration_since(*ts) < INVITE_DEDUP_TTL);
        let key = (session_id.to_owned(), role_token);
        if self.seen.contains_key(&key) {
            return false;
        }
        while self.seen.len() >= INVITE_DEDUP_MAX_ENTRIES {
            if let Some(oldest) = self
                .seen
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
            {
                self.seen.remove(&oldest);
            } else {
                break;
            }
        }
        self.seen.insert(key, now);
        true
    }
}

/// Move-only one-shot CNUR v3 session credentials (deliberately NO `Clone` so the same
/// `(T_role, K_role)` can NEVER be reused across client instances starting from `seq = 1`).
pub struct CnurV3SessionCredentials {
    pub relay_addr: SocketAddr,
    pub role_token: CnurV3Token,
    pub role_key: CnurV3Key,
    pub relay_obf_key: CnurV3ObfKey,
    /// Server-authoritative open timestamp in unix seconds `(hard_expire_unix_ms - hard_expire_in_ms) / 1000`,
    /// monotonically advanced via local `Instant` for 100% wall-clock drift immunity`).
    pub server_open_unix_sec: u64,
    pub max_payload_bytes: usize,
    pub idle_timeout: Duration,
}

impl std::fmt::Debug for CnurV3SessionCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CnurV3SessionCredentials")
            .field("relay_addr", &"<redacted>")
            .field("role_token", &self.role_token)
            .field("role_key", &self.role_key)
            .field("relay_obf_key", &self.relay_obf_key)
            .field("server_open_unix_sec", &self.server_open_unix_sec)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .field("idle_timeout", &self.idle_timeout)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct CnurV3ClientConfig {
    pub rtt_hint_e2e_ms: u64,
    pub handshake_timeout: Duration,
    pub keepalive_rebind_interval: Duration,
    pub confirm_companion_offset_ms: u64,
    pub wire_rate_cap_bps: Option<u64>,
    /// ONLY for `GATE-COLD-LOSS15-PTO` before/after baseline reproduction!
    pub legacy_unoptimized_bind: bool,
}

impl Default for CnurV3ClientConfig {
    fn default() -> Self {
        Self {
            rtt_hint_e2e_ms: 40,
            handshake_timeout: Duration::from_millis(1_800),
            keepalive_rebind_interval: Duration::from_secs(10),
            confirm_companion_offset_ms: CNUR_V3_CONFIRM_COMPANION_MS,
            wire_rate_cap_bps: None,
            legacy_unoptimized_bind: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CnurV3BoundInfo {
    pub is_bound: bool,
    pub peer_bound: bool,
    pub measured_local_rtt: Option<Duration>,
    pub recommended_initial_rtt: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CnurV3RelayEvent {
    BindStarted,
    Bound { peer_bound: bool },
    PeerBoundNotified,
    Rebound { rebind_seq: u64, peer_bound: bool },
    SeqNearExhaustion { out_seq: u32 },
    SeqExhausted,
}

/// Computes Karn-filtered end-to-end calibrated `initial_rtt = clamp(0.50 * max(2 * local_rtt, hint), 22ms, 120ms)`.
#[must_use]
pub fn compute_cnur_v3_initial_rtt(
    local_to_relay_rtt: Option<Duration>,
    rtt_hint_e2e_ms: u64,
) -> Duration {
    let e2e_ms = match local_to_relay_rtt {
        Some(local) => (local.as_millis() as u64).saturating_mul(2).max(rtt_hint_e2e_ms),
        None => rtt_hint_e2e_ms.max(44),
    };
    let half = (e2e_ms / 2).clamp(22, 120);
    Duration::from_millis(half)
}

pub struct CnurV3RelayClientHandle {
    pub virtual_addr: SocketAddr,
    pub slot_id: u16,
    task: JoinHandle<()>,
    state_rx: watch::Receiver<CnurV3BoundInfo>,
}

impl CnurV3RelayClientHandle {
    pub async fn wait_bound(&mut self, timeout: Duration) -> Result<CnurV3BoundInfo, RelayClientError> {
        let cur = *self.state_rx.borrow();
        if cur.is_bound {
            return Ok(cur);
        }
        let res = tokio::time::timeout(timeout, async {
            loop {
                let info = *self.state_rx.borrow_and_update();
                if info.is_bound {
                    return Ok(info);
                }
                if self.state_rx.changed().await.is_err() {
                    return Err(RelayClientError::Protocol("v3 relay pump exited".to_owned()));
                }
            }
        })
        .await;
        match res {
            Ok(inner) => inner,
            Err(_) => Err(RelayClientError::HandshakeTimeout(timeout)),
        }
    }

    /// Waits strictly until `BIND_ACK(peer_bound == true)` (including asynchronous `newlyPaired`
    /// second `BIND_ACK`) so QUIC `connect` starts at the exact microsecond both peers are paired.
    pub async fn wait_peer_bound(
        &mut self,
        timeout: Duration,
    ) -> Result<CnurV3BoundInfo, RelayClientError> {
        let cur = *self.state_rx.borrow();
        if cur.is_bound && cur.peer_bound {
            return Ok(cur);
        }
        let res = tokio::time::timeout(timeout, async {
            loop {
                let info = *self.state_rx.borrow_and_update();
                if info.is_bound && info.peer_bound {
                    return Ok(info);
                }
                if self.state_rx.changed().await.is_err() {
                    return Err(RelayClientError::Protocol("v3 relay pump exited".to_owned()));
                }
            }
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

/// Pure-safe CNUR v3 UDP relay client with:
/// - Server-timestamp monotonic 30s bucket anchor (wall-clock drift immune);
/// - Fresh CSPRNG nonce + `0..=24 B` random tail padding + `K_obf` masked `wire_btag8` on every send/retransmit;
/// - RTT-adaptive jittered retransmit schedule + `+22 ms` fresh-nonce `BIND_CONFIRM` companion;
/// - Unconditional `48..=88 B` `r2c` control-MAC-first demux (captures async `newlyPaired` `BIND_ACK`);
/// - 2048-bit inline anti-replay sliding window + continuous `out_seq` + `u32::MAX` exhaustion guard;
/// - Idle/peer-offline anti-storm rebind backoff (`[200, 500, 1500, 5000, 10000] ms`, reset ONLY by `r2c` peer data).
pub struct CnurV3UdpRelayClient;

impl CnurV3UdpRelayClient {
    pub fn spawn(
        io: Arc<dyn UdpDatagramIo>,
        creds: CnurV3SessionCredentials,
        cfg: CnurV3ClientConfig,
        mut slot: RelaySlotGuard,
        event_tx: Option<mpsc::UnboundedSender<CnurV3RelayEvent>>,
    ) -> Result<CnurV3RelayClientHandle, RelayClientError> {
        let out_rx = slot
            .take_outbound_rx()
            .ok_or_else(|| RelayClientError::Protocol("slot outbound_rx already taken".to_owned()))?;
        let virtual_addr = slot.virtual_addr();
        let slot_id = slot.slot_id();
        let initial_info = CnurV3BoundInfo {
            is_bound: false,
            peer_bound: false,
            measured_local_rtt: None,
            recommended_initial_rtt: compute_cnur_v3_initial_rtt(None, cfg.rtt_hint_e2e_ms),
        };
        let (state_tx, state_rx) = watch::channel(initial_info);

        let task = tokio::spawn(async move {
            pump_v3(io, creds, cfg, slot, out_rx, state_tx, event_tx).await;
        });

        Ok(CnurV3RelayClientHandle {
            virtual_addr,
            slot_id,
            task,
            state_rx,
        })
    }
}

fn random_tail_pad() -> Vec<u8> {
    let mut b = [0_u8; 1];
    let _ = aws_rand::fill(&mut b);
    let len = usize::from(b[0]) % (CNUR_V3_MAX_TAIL_PAD_BYTES + 1);
    let mut pad = vec![0_u8; len];
    if !pad.is_empty() {
        let _ = aws_rand::fill(&mut pad);
    }
    pad
}

fn jitter_ms(base_ms: u64) -> u64 {
    if base_ms == 0 {
        return 0;
    }
    let mut b = [0_u8; 2];
    let _ = aws_rand::fill(&mut b);
    let r = u16::from_le_bytes(b) as i64; // 0..=65535
    // Map to [-10%, +10%]
    let span = ((base_ms as i64) / 10).max(1);
    let delta = ((r * (2 * span + 1)) / 65536) - span;
    (base_ms as i64 + delta).max(1) as u64
}

fn build_retransmit_schedule_ms(cfg: &CnurV3ClientConfig) -> Vec<u64> {
    if cfg.legacy_unoptimized_bind {
        return CNUR_V3_BIND_OFFSETS_LEGACY_MS.to_vec();
    }
    let base: &[u64] = if cfg.rtt_hint_e2e_ms <= 60 {
        &CNUR_V3_BIND_OFFSETS_METRO_MS
    } else {
        &CNUR_V3_BIND_OFFSETS_LONG_HAUL_MS
    };
    base.iter().map(|&ms| jitter_ms(ms)).collect()
}

#[allow(clippy::too_many_arguments)]
async fn pump_v3(
    io: Arc<dyn UdpDatagramIo>,
    creds: CnurV3SessionCredentials,
    cfg: CnurV3ClientConfig,
    slot: RelaySlotGuard,
    mut out_rx: mpsc::Receiver<LeasedPacketBuf>,
    state_tx: watch::Sender<CnurV3BoundInfo>,
    event_tx: Option<mpsc::UnboundedSender<CnurV3RelayEvent>>,
) {
    let mut closed_rx = slot.subscribe_closed();
    let relay_addr = normalize_udp_addr(creds.relay_addr);
    let subkeys = CnurV3RoleSubkeys::derive(creds.role_key.as_bytes(), creds.role_token.as_bytes());
    let role_tok = *creds.role_token.as_bytes();
    let obf_key = *creds.relay_obf_key.as_bytes();
    let open_mono = Instant::now();
    let current_bucket = |now: Instant| -> u64 {
        let elapsed_s = now.saturating_duration_since(open_mono).as_secs();
        creds.server_open_unix_sec.saturating_add(elapsed_s) / 30
    };

    let gro_segs = io.gro_segments().max(1);
    let slab_size = 1500 * gro_segs;
    let mut rx_gro_slabs: Vec<Vec<u8>> = (0..GRO_SLAB_BATCH_SIZE)
        .map(|_| vec![0_u8; slab_size])
        .collect();
    let mut rx_meta: Vec<RecvMeta> = vec![RecvMeta::default(); GRO_SLAB_BATCH_SIZE];
    let mut inbound_batch: Vec<LeasedPacketBuf> = Vec::with_capacity(64);
    let mut tx_staging_queue: VecDeque<LeasedPacketBuf> = VecDeque::with_capacity(MAX_TX_FRAMES_PER_WAKE);
    let mut early_queue: VecDeque<LeasedPacketBuf> = VecDeque::with_capacity(MAX_EARLY_DATA_FRAMES);
    let mut pending_tx: Option<Vec<u8>> = None;

    let mut replay_window = CnurV3ReplayWindow::new();
    let mut out_seq: u32 = 0; // Incremented to 1..u32::MAX-1; continuous across keepalives/rebinds!
    let mut warn_sent = false;

    let mut rebind_seq: u64 = 1;
    let mut confirmed_rebind_seq: u64 = 0;
    let mut active_req_nonces: Vec<([u8; 16], Instant, bool)> = Vec::new();
    let mut latest_cookie: Option<([u8; 16], [u8; 24])> = None;
    let mut confirm_companion_due: Option<Instant> = None;
    let mut is_bound = false;
    let mut peer_bound = false;
    let mut rebind_in_progress = true;
    let mut measured_local_rtt: Option<Duration> = None;

    // Anti-storm NAT-drift probing state (reset ONLY by real r2c peer data!)
    let mut tx_ack_eliciting_since_last_peer_data: u32 = 0;
    let mut last_peer_data_rx_mono: Instant = Instant::now();
    let mut rebind_backoff_idx: usize = 0;

    let mut schedule_ms = build_retransmit_schedule_ms(&cfg);
    let mut bind_start = Instant::now();
    let mut next_retransmit_idx: usize = 1;

    let send_fresh_bind_req = |io: &Arc<dyn UdpDatagramIo>,
                               now: Instant,
                               rseq: u64,
                               nonces: &mut Vec<([u8; 16], Instant, bool)>,
                               is_retransmit: bool| {
        let mut nonce16 = [0_u8; 16];
        let mut pad1 = [0_u8; 1];
        let mut pad20 = [0_u8; 20];
        let _ = aws_rand::fill(&mut nonce16);
        let _ = aws_rand::fill(&mut pad1);
        let _ = aws_rand::fill(&mut pad20);
        let tail = random_tail_pad();
        if let Ok(pkt) = encode_v3_bind_req(
            &subkeys,
            &obf_key,
            &role_tok,
            current_bucket(now),
            &nonce16,
            rseq,
            pad1[0],
            &pad20,
            &tail,
        ) {
            if nonces.len() >= 16 {
                nonces.remove(0);
            }
            nonces.push((nonce16, now, is_retransmit));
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

    let send_fresh_bind_confirm = |io: &Arc<dyn UdpDatagramIo>,
                                   now: Instant,
                                   rseq: u64,
                                   orig_nonce16: &[u8; 16],
                                   cookie24: &[u8; 24]| {
        // Fresh cli_nonce12 + fresh random tail padding on EVERY send/companion copy!
        let mut cli_nonce12 = [0_u8; 12];
        let mut pad1 = [0_u8; 1];
        let mut pad8 = [0_u8; 8];
        let _ = aws_rand::fill(&mut cli_nonce12);
        let _ = aws_rand::fill(&mut pad1);
        let _ = aws_rand::fill(&mut pad8);
        let tail = random_tail_pad();
        if let Ok(pkt) = encode_v3_bind_confirm(
            &subkeys,
            &obf_key,
            &role_tok,
            current_bucket(now),
            &cli_nonce12,
            orig_nonce16,
            cookie24,
            rseq,
            pad1[0],
            &pad8,
            &tail,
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
    };

    // Round 0
    send_fresh_bind_req(&io, bind_start, rebind_seq, &mut active_req_nonces, false);
    if let Some(ref tx) = event_tx {
        let _ = tx.send(CnurV3RelayEvent::BindStarted);
    }

    let keepalive_interval = cfg.keepalive_rebind_interval.max(Duration::from_millis(50));
    let mut next_keepalive = Instant::now() + keepalive_interval;
    const PEER_WAIT_BACKOFF_MS: [u64; 5] = [50, 100, 250, 500, 1_000];
    const REBIND_EXHAUST_RESET_GRACE_MS: u64 = 150;
    let mut peer_wait_backoff_idx: usize = 0;

    // Optional Layer-2 outbound wire shaper (non-blocking)
    let mut shaper_tokens: f64 = 192.0 * 1024.0;
    let mut shaper_last = Instant::now();
    let mut shaper_ready_at: Option<Instant> = None;
    let shaper_rate_bps: Option<f64> = cfg.wire_rate_cap_bps.map(|r| (r as f64) * 0.96);

    loop {
        if *closed_rx.borrow() {
            break;
        }

        let mut next_deadline = if rebind_in_progress && next_retransmit_idx < schedule_ms.len() {
            bind_start + Duration::from_millis(schedule_ms[next_retransmit_idx])
        } else if rebind_in_progress && !is_bound {
            let tail_base = schedule_ms.last().copied().unwrap_or(500);
            let extra_steps = (next_retransmit_idx - schedule_ms.len() + 1) as u64;
            bind_start + Duration::from_millis(tail_base.saturating_add(extra_steps * 180))
        } else if rebind_in_progress && is_bound {
            let tail_base = schedule_ms.last().copied().unwrap_or(500);
            bind_start + Duration::from_millis(tail_base.saturating_add(REBIND_EXHAUST_RESET_GRACE_MS))
        } else {
            next_keepalive
        };
        if let Some(comp_due) = confirm_companion_due
            && comp_due < next_deadline
        {
            next_deadline = comp_due;
        }
        if is_bound && peer_bound && !rebind_in_progress && tx_ack_eliciting_since_last_peer_data >= 4 {
            let probe_ms = CNUR_V3_REBIND_BACKOFF_MS[rebind_backoff_idx.min(CNUR_V3_REBIND_BACKOFF_MS.len() - 1)];
            let probe_due = last_peer_data_rx_mono + Duration::from_millis(probe_ms);
            if probe_due < next_deadline {
                next_deadline = probe_due;
            }
        }
        if let Some(ready) = shaper_ready_at
            && ready < next_deadline
        {
            next_deadline = ready;
        }

        let need_writable = pending_tx.is_some();

        if let Some(ready) = shaper_ready_at
            && Instant::now() < ready
        {
            let rem = ready.saturating_duration_since(Instant::now());
            #[cfg(target_os = "windows")]
            const SHAPER_SLEEP_THRESHOLD: Duration = Duration::from_millis(18);
            #[cfg(not(target_os = "windows"))]
            const SHAPER_SLEEP_THRESHOLD: Duration = Duration::from_millis(2);
            if rem <= SHAPER_SLEEP_THRESHOLD {
                tokio::select! {
                    _ = closed_rx.changed() => { if *closed_rx.borrow() { break; } }
                    _ = poll_fn(|cx| io.poll_readable(cx)) => {}
                    _ = tokio::task::yield_now() => {}
                }
            } else {
                tokio::select! {
                    _ = closed_rx.changed() => { if *closed_rx.borrow() { break; } }
                    _ = poll_fn(|cx| io.poll_readable(cx)) => {}
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(ready)) => {}
                }
            }
        } else {
            tokio::select! {
                _ = closed_rx.changed() => { if *closed_rx.borrow() { break; } }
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

        // 1. RX drain first: unconditionally try r2c control MAC on 48..=88B packets, fall through to DATA!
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
                    let rx_now = Instant::now();
                    for i in 0..count {
                        let meta = &rx_meta[i];
                        let total_len = meta.len.min(rx_gro_slabs[i].len());
                        if total_len == 0 {
                            continue;
                        }
                        let stride = if meta.stride == 0 {
                            total_len
                        } else {
                            meta.stride.min(total_len)
                        };
                        let mut off = 0_usize;
                        while off < total_len {
                            let end = (off + stride).min(total_len);
                            let pkt = &rx_gro_slabs[i][off..end];
                            off = end;

                            match decode_v3_r2c_ctrl_or_data(
                                &subkeys,
                                &role_tok,
                                pkt,
                                Some(&mut replay_window),
                            ) {
                                Ok(CnurV3R2cPacket::Control(
                                    CnurV3R2cControlPacket::BindChallenge(ch),
                                )) => {
                                    if let Some((_, sent_at, was_retx)) = active_req_nonces
                                        .iter()
                                        .find(|(n, _, _)| n == &ch.client_nonce16)
                                        .copied()
                                    {
                                        // Karn's algorithm: only record clean non-retransmitted RTT sample
                                        if !was_retx && measured_local_rtt.is_none() {
                                            let rtt = rx_now.saturating_duration_since(sent_at);
                                            measured_local_rtt = Some(rtt);
                                            slot.set_rtt_hint(rtt);
                                        }
                                        latest_cookie = Some((ch.client_nonce16, ch.cookie24));
                                        send_fresh_bind_confirm(
                                            &io,
                                            rx_now,
                                            rebind_seq,
                                            &ch.client_nonce16,
                                            &ch.cookie24,
                                        );
                                        if !cfg.legacy_unoptimized_bind
                                            && cfg.confirm_companion_offset_ms > 0
                                        {
                                            confirm_companion_due = Some(
                                                rx_now
                                                    + Duration::from_millis(
                                                        cfg.confirm_companion_offset_ms,
                                                    ),
                                            );
                                        }
                                    }
                                }
                                Ok(CnurV3R2cPacket::Control(CnurV3R2cControlPacket::BindAck(
                                    ack,
                                ))) => {
                                    confirm_companion_due = None;
                                    let is_async_peer_bound =
                                        is_bound && !peer_bound && ack.peer_bound();
                                    if (ack.target_rebind_seq == rebind_seq
                                        && ack.target_rebind_seq > confirmed_rebind_seq)
                                        || is_async_peer_bound
                                    {
                                        let was_bound = is_bound;
                                        is_bound = true;
                                        peer_bound |= ack.peer_bound();
                                        if ack.target_rebind_seq > confirmed_rebind_seq {
                                            confirmed_rebind_seq = ack.target_rebind_seq;
                                            rebind_in_progress = false;
                                            if peer_bound {
                                                peer_wait_backoff_idx = 0;
                                                next_keepalive = rx_now + keepalive_interval;
                                            } else {
                                                let wait_ms = PEER_WAIT_BACKOFF_MS
                                                    [peer_wait_backoff_idx.min(PEER_WAIT_BACKOFF_MS.len() - 1)];
                                                peer_wait_backoff_idx = (peer_wait_backoff_idx + 1)
                                                    .min(PEER_WAIT_BACKOFF_MS.len() - 1);
                                                next_keepalive = rx_now + Duration::from_millis(wait_ms);
                                            }
                                        } else if peer_bound {
                                            peer_wait_backoff_idx = 0;
                                            next_keepalive = rx_now + keepalive_interval;
                                        }
                                        let rec_init_rtt = compute_cnur_v3_initial_rtt(
                                            measured_local_rtt,
                                            cfg.rtt_hint_e2e_ms,
                                        );
                                        let _ = state_tx.send(CnurV3BoundInfo {
                                            is_bound,
                                            peer_bound,
                                            measured_local_rtt,
                                            recommended_initial_rtt: rec_init_rtt,
                                        });
                                        if !was_bound {
                                            if let Some(ref tx) = event_tx {
                                                let _ = tx.send(CnurV3RelayEvent::Bound {
                                                    peer_bound,
                                                });
                                            }
                                            while let Some(early) = early_queue.pop_front() {
                                                tx_staging_queue.push_back(early);
                                            }
                                        } else if is_async_peer_bound {
                                            if let Some(ref tx) = event_tx {
                                                let _ = tx.send(CnurV3RelayEvent::PeerBoundNotified);
                                            }
                                        } else if let Some(ref tx) = event_tx {
                                            let _ = tx.send(CnurV3RelayEvent::Rebound {
                                                rebind_seq: ack.target_rebind_seq,
                                                peer_bound,
                                            });
                                        }
                                    }
                                }
                                Ok(CnurV3R2cPacket::Data { payload, .. }) => {
                                    // Real r2c peer data proves peer is bound and resets NAT-drift rebind backoff!
                                    last_peer_data_rx_mono = rx_now;
                                    tx_ack_eliciting_since_last_peer_data = 0;
                                    rebind_backoff_idx = 0;
                                    if !peer_bound {
                                        peer_bound = true;
                                        peer_wait_backoff_idx = 0;
                                        next_keepalive = rx_now + keepalive_interval;
                                        let rec_init_rtt = compute_cnur_v3_initial_rtt(
                                            measured_local_rtt,
                                            cfg.rtt_hint_e2e_ms,
                                        );
                                        let _ = state_tx.send(CnurV3BoundInfo {
                                            is_bound,
                                            peer_bound: true,
                                            measured_local_rtt,
                                            recommended_initial_rtt: rec_init_rtt,
                                        });
                                        if let Some(ref tx) = event_tx {
                                            let _ = tx.send(CnurV3RelayEvent::PeerBoundNotified);
                                        }
                                    }
                                    if let Some(mut block) = slot.pool().try_lease()
                                        && block.write_at_zero(&payload)
                                    {
                                        inbound_batch.push(block);
                                    }
                                }
                                Err(_) => {}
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

        // 2. Drive companion confirm, bind retransmit, NAT-drift probe, and 10s keepalive
        let now = Instant::now();
        if let Some(due) = confirm_companion_due
            && now >= due
        {
            confirm_companion_due = None;
            if rebind_in_progress
                && let Some((orig_n, c24)) = latest_cookie
            {
                send_fresh_bind_confirm(&io, now, rebind_seq, &orig_n, &c24);
            }
        }

        if rebind_in_progress && (next_retransmit_idx < schedule_ms.len() || !is_bound) {
            let due = if next_retransmit_idx < schedule_ms.len() {
                bind_start + Duration::from_millis(schedule_ms[next_retransmit_idx])
            } else {
                let tail_base = schedule_ms.last().copied().unwrap_or(500);
                let extra_steps = (next_retransmit_idx - schedule_ms.len() + 1) as u64;
                bind_start + Duration::from_millis(tail_base.saturating_add(extra_steps * 180))
            };
            if now >= due {
                if let Some((orig_n, c24)) = latest_cookie {
                    send_fresh_bind_confirm(&io, now, rebind_seq, &orig_n, &c24);
                } else {
                    send_fresh_bind_req(&io, now, rebind_seq, &mut active_req_nonces, true);
                }
                next_retransmit_idx += 1;
            }
        } else if is_bound {
            // If an already-bound rebind exhausted its entire retransmit schedule (e.g. >500 ms
            // network outage), clear `rebind_in_progress` after the final grace window so the
            // `[200, 500, 1500, 5000, 10000] ms` NAT-drift backoff immediately regains control!
            if rebind_in_progress && next_retransmit_idx >= schedule_ms.len() {
                let tail_base = schedule_ms.last().copied().unwrap_or(500);
                let final_due = bind_start
                    + Duration::from_millis(tail_base.saturating_add(REBIND_EXHAUST_RESET_GRACE_MS));
                if now >= final_due {
                    rebind_in_progress = false;
                    latest_cookie = None;
                    confirm_companion_due = None;
                    active_req_nonces.clear();
                }
            }
            let nat_probe_due = peer_bound
                && !rebind_in_progress
                && tx_ack_eliciting_since_last_peer_data >= 4
                && now.saturating_duration_since(last_peer_data_rx_mono)
                    >= Duration::from_millis(
                        CNUR_V3_REBIND_BACKOFF_MS
                            [rebind_backoff_idx.min(CNUR_V3_REBIND_BACKOFF_MS.len() - 1)],
                    );
            if nat_probe_due || now >= next_keepalive {
                if nat_probe_due {
                    rebind_backoff_idx =
                        (rebind_backoff_idx + 1).min(CNUR_V3_REBIND_BACKOFF_MS.len() - 1);
                    tx_ack_eliciting_since_last_peer_data = 0;
                }
                next_keepalive = if peer_bound {
                    now + keepalive_interval
                } else {
                    let wait_ms = PEER_WAIT_BACKOFF_MS
                        [peer_wait_backoff_idx.min(PEER_WAIT_BACKOFF_MS.len() - 1)];
                    peer_wait_backoff_idx =
                        (peer_wait_backoff_idx + 1).min(PEER_WAIT_BACKOFF_MS.len() - 1);
                    now + Duration::from_millis(wait_ms)
                };
                rebind_seq = rebind_seq.saturating_add(1);
                active_req_nonces.clear();
                latest_cookie = None;
                confirm_companion_due = None;
                rebind_in_progress = true;
                schedule_ms = build_retransmit_schedule_ms(&cfg);
                bind_start = now;
                next_retransmit_idx = 1;
                send_fresh_bind_req(&io, now, rebind_seq, &mut active_req_nonces, false);
            }
        }

        // 3. Flush pending WouldBlock packet
        if let Some(ptx) = pending_tx.take() {
            let transmit = Transmit {
                destination: relay_addr,
                ecn: None,
                contents: &ptx,
                segment_size: None,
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

        // 4. Drain outbound TX queue, encode whitened CNUR v3 data packets (continuous out_seq!)
        if is_bound {
            let max_pay = creds.max_payload_bytes.min(CNUR_V3_MAX_QUIC_PAYLOAD_BYTES);
            while tx_staging_queue.len() < MAX_TX_FRAMES_PER_WAKE {
                match out_rx.try_recv() {
                    Ok(pkt) => {
                        if pkt.len() <= max_pay && !pkt.is_empty() {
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
                        .map_or(0, |b| b.len() + sdr_wire::CNUR_V3_DATA_HEADER_BYTES) as f64;
                    if shaper_tokens < next_est {
                        let wait_s = (next_est - shaper_tokens) / rate;
                        shaper_ready_at = Some(now_t + Duration::from_secs_f64(wait_s.min(0.004)));
                        break;
                    }
                    shaper_ready_at = None;
                }

                // Strict u32::MAX exhaustion guard (never wrap around to reuse ChaCha20 nonce!)
                if out_seq >= u32::MAX - 1 {
                    if let Some(ref tx) = event_tx {
                        let _ = tx.send(CnurV3RelayEvent::SeqExhausted);
                    }
                    return;
                }
                out_seq += 1;
                if !warn_sent && out_seq >= CNUR_V3_SEQ_RENEW_WARN_THRESHOLD {
                    warn_sent = true;
                    if let Some(ref tx) = event_tx {
                        let _ = tx.send(CnurV3RelayEvent::SeqNearExhaustion { out_seq });
                    }
                }

                let pkt = tx_staging_queue.pop_front().expect("non-empty");
                let Ok(wire) = encode_v3_data_frame(
                    &subkeys,
                    CnurV3Direction::C2r,
                    &role_tok,
                    out_seq,
                    pkt.as_slice(),
                ) else {
                    continue;
                };
                if shaper_rate_bps.is_some() {
                    shaper_tokens -= wire.len() as f64;
                }
                sent_frames += 1;
                tx_ack_eliciting_since_last_peer_data =
                    tx_ack_eliciting_since_last_peer_data.saturating_add(1);

                let transmit = Transmit {
                    destination: relay_addr,
                    ecn: None,
                    contents: &wire,
                    segment_size: None,
                    src_ip: None,
                };
                match io.try_send_transmit(&transmit) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        pending_tx = Some(wire);
                        break;
                    }
                    Err(_) => {}
                }
            }
        }
    }
}
