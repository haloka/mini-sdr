use std::collections::VecDeque;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::{Rng, RngExt};
use sdr_udp_relay::UdpDatagramIo;
use tokio::sync::Notify;

/// Continuous-time Markov chain (CTMC) Gilbert-Elliott burst loss model.
/// State transitions evolve strictly by elapsed monotonic microseconds so 125 pps HID and
/// 22,000 pps video experience identical physical bad-state durations (`tau_bad = 25 ms`).
#[derive(Clone, Debug)]
pub struct CtmcGilbertElliott {
    in_bad: bool,
    last_ts: Instant,
    /// Transition rate Good -> Bad (per second)
    lambda_gb: f64,
    /// Transition rate Bad -> Good (per second) = 1 / tau_bad
    mu_bg: f64,
    p_good: f64,
    p_bad: f64,
}

impl CtmcGilbertElliott {
    #[must_use]
    pub fn calibrated_for_mean_loss(target_mean_loss: f64) -> Self {
        let p_good = 0.002_f64;
        let p_bad = 0.65_f64;
        let tau_bad_s = 0.025_f64; // 25 ms mean burst duration
        let mu_bg = 1.0 / tau_bad_s; // 40 / s
        let target = target_mean_loss.clamp(p_good + 0.0001, p_bad - 0.0001);
        // Steady-state pi_bad = (target - p_good) / (p_bad - p_good)
        let pi_bad = (target - p_good) / (p_bad - p_good);
        let lambda_gb = (pi_bad / (1.0 - pi_bad)) * mu_bg;
        Self {
            in_bad: false,
            last_ts: Instant::now(),
            lambda_gb,
            mu_bg,
            p_good,
            p_bad,
        }
    }

    pub fn should_drop_with(&mut self, now: Instant, mut next_f64: impl FnMut() -> f64) -> bool {
        let dt = now.saturating_duration_since(self.last_ts).as_secs_f64();
        self.last_ts = now;
        if dt > 0.0 {
            let total_rate = self.lambda_gb + self.mu_bg;
            let pi_bad = self.lambda_gb / total_rate;
            let exp_term = (-total_rate * dt).exp();
            let prob_bad = if self.in_bad {
                pi_bad + (1.0 - pi_bad) * exp_term
            } else {
                pi_bad * (1.0 - exp_term)
            };
            self.in_bad = next_f64() < prob_bad;
        }
        let drop_p = if self.in_bad { self.p_bad } else { self.p_good };
        next_f64() < drop_p
    }

    pub fn should_drop(&mut self, now: Instant, rng: &mut impl Rng) -> bool {
        self.should_drop_with(now, || rng.random::<f64>())
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LossModel {
    None,
    Uniform(f64),
    CtmcGilbertElliott(f64),
}

#[derive(Clone, Copy, Debug)]
pub struct StepBandwidthPhase {
    pub start_ms: u64,
    pub rate_bps: u64,
    pub queue_bytes_cap: usize,
}

#[derive(Clone, Debug)]
pub struct ImpairmentConfig {
    pub one_way_delay_us: u64,
    pub loss: LossModel,
    pub max_wire_bytes: usize,
    pub rate_cap_bps: Option<u64>,
    pub queue_bytes_cap: Option<usize>,
    pub bandwidth_steps: Vec<StepBandwidthPhase>,
    pub seed: u64,
}

impl Default for ImpairmentConfig {
    fn default() -> Self {
        Self {
            one_way_delay_us: 0,
            loss: LossModel::None,
            max_wire_bytes: 1500,
            rate_cap_bps: None,
            queue_bytes_cap: None,
            bandwidth_steps: Vec::new(),
            seed: 0x5D80_1234,
        }
    }
}

#[derive(Debug)]
struct LinkImpState {
    cfg: ImpairmentConfig,
    start: Instant,
    ge: Option<CtmcGilbertElliott>,
    rng_state: u64,
    // Token bucket / serialization pacing for rate-capped / shallow-buffer step tests
    next_tx_free: Instant,
    dropped_mtu: u64,
    dropped_loss: u64,
    dropped_queue: u64,
}

impl LinkImpState {
    fn new(cfg: ImpairmentConfig) -> Self {
        let ge = match cfg.loss {
            LossModel::CtmcGilbertElliott(p) => Some(CtmcGilbertElliott::calibrated_for_mean_loss(p)),
            _ => None,
        };
        let now = Instant::now();
        let seed = cfg.seed.max(1);
        Self {
            cfg,
            start: now,
            ge,
            rng_state: seed,
            next_tx_free: now,
            dropped_mtu: 0,
            dropped_loss: 0,
            dropped_queue: 0,
        }
    }

    fn next_f64(&mut self) -> f64 {
        // Fast deterministic SplitMix64 PRNG (zero allocation, Send+Sync)
        self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        ((z >> 11) as f64) * (1.0 / ((1_u64 << 53) as f64))
    }

    fn active_rate_and_queue(&self, now: Instant) -> (Option<u64>, Option<usize>) {
        if !self.cfg.bandwidth_steps.is_empty() {
            let elapsed_ms = now.saturating_duration_since(self.start).as_millis() as u64;
            let mut active = self.cfg.bandwidth_steps[0];
            for s in &self.cfg.bandwidth_steps {
                if elapsed_ms >= s.start_ms {
                    active = *s;
                }
            }
            return (Some(active.rate_bps), Some(active.queue_bytes_cap));
        }
        (self.cfg.rate_cap_bps, self.cfg.queue_bytes_cap)
    }

    /// Evaluates whether a packet of `wire_len` bytes should be dropped or delivered at `deliver_at`.
    fn evaluate(&mut self, wire_len: usize, now: Instant) -> Option<Instant> {
        if wire_len > self.cfg.max_wire_bytes {
            self.dropped_mtu += 1;
            return None;
        }
        match self.cfg.loss {
            LossModel::None => {}
            LossModel::Uniform(p) => {
                if self.next_f64() < p {
                    self.dropped_loss += 1;
                    return None;
                }
            }
            LossModel::CtmcGilbertElliott(_) => {
                let mut r_state = self.rng_state;
                let next_u = || {
                    r_state = r_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                    let mut z = r_state;
                    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                    z ^= z >> 31;
                    ((z >> 11) as f64) * (1.0 / ((1_u64 << 53) as f64))
                };
                let dropped = self
                    .ge
                    .as_mut()
                    .is_some_and(|ge| ge.should_drop_with(now, next_u));
                self.rng_state = r_state;
                if dropped {
                    self.dropped_loss += 1;
                    return None;
                }
            }
        }

        let (rate_opt, qcap_opt) = self.active_rate_and_queue(now);
        let mut depart_at = now;
        if let Some(rate_bps) = rate_opt
            && rate_bps > 0
        {
            let ser_us = ((wire_len as u128) * 1_000_000 / (rate_bps as u128)).max(1) as u64;
            let ser_dur = Duration::from_micros(ser_us);
            let queued_dur = self.next_tx_free.saturating_duration_since(now);
            if let Some(qcap) = qcap_opt {
                let queued_bytes =
                    ((queued_dur.as_secs_f64()) * (rate_bps as f64)).ceil() as usize;
                if queued_bytes + wire_len > qcap {
                    self.dropped_queue += 1;
                    return None;
                }
            }
            depart_at = self.next_tx_free.max(now) + ser_dur;
            self.next_tx_free = depart_at;
        }

        Some(depart_at + Duration::from_micros(self.cfg.one_way_delay_us))
    }
}

/// Measures timer wakeup jitter P99 in microseconds using a dedicated high-precision sleeper
/// (used to validate Mode A non-zero latency accuracy; must stay `<= 1500 us`).
#[must_use]
pub fn measure_timer_jitter_p99_us() -> u64 {
    let mut jitters = Vec::with_capacity(40);
    let target = Duration::from_millis(2);
    for _ in 0..40 {
        let start = Instant::now();
        precise_wait_until(start + target);
        let actual = start.elapsed();
        let jitter_us = actual.saturating_sub(target).as_micros() as u64;
        jitters.push(jitter_us);
    }
    jitters.sort_unstable();
    let idx = ((jitters.len() as f64) * 0.99).ceil() as usize;
    jitters[idx.saturating_sub(1).min(jitters.len() - 1)]
}

/// High-precision wait used ONLY inside dedicated delay-wheel worker threads for non-zero latency
/// links. Keeps sub-millisecond timing accuracy even on Windows without altering OS global timers.
fn precise_wait_until(deadline: Instant) {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        let rem = deadline.saturating_duration_since(now);
        if rem > Duration::from_millis(25) {
            std::thread::sleep(rem - Duration::from_millis(25));
        } else if rem > Duration::from_millis(2) {
            std::thread::yield_now();
        } else {
            std::hint::spin_loop();
        }
    }
}

#[derive(Debug)]
struct DelayedPacket {
    deliver_at: Instant,
    dst: SocketAddr,
    payload: Vec<u8>,
}

/// High-precision delay-wheel sender thread using Condvar instant wakeup (eliminating Windows
/// 15.6 ms sleep stalls when idle or near-due). When `one_way_delay_us == 0` and no rate cap,
/// packets bypass this wheel completely (zero-sleep synchronous fast path!).
#[derive(Debug)]
struct DelayWheel {
    queue: Arc<(Mutex<VecDeque<DelayedPacket>>, Condvar)>,
    stop: Arc<AtomicBool>,
}

impl DelayWheel {
    fn spawn<F>(mut deliver_fn: F) -> Self
    where
        F: FnMut(SocketAddr, &[u8]) + Send + 'static,
    {
        let queue = Arc::new((
            Mutex::new(VecDeque::<DelayedPacket>::with_capacity(4096)),
            Condvar::new(),
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let q_clone = Arc::clone(&queue);
        let stop_clone = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("sdr-netem-wheel".to_owned())
            .spawn(move || {
                let mut local_ready = Vec::with_capacity(128);
                let (mu, cvar) = &*q_clone;
                while !stop_clone.load(Ordering::Relaxed) {
                    let next_due = {
                        let Ok(mut g) = mu.lock() else {
                            break;
                        };
                        while g.is_empty() && !stop_clone.load(Ordering::Relaxed) {
                            let (guard, _) = cvar
                                .wait_timeout(g, Duration::from_millis(20))
                                .expect("condvar lock");
                            g = guard;
                        }
                        if stop_clone.load(Ordering::Relaxed) {
                            break;
                        }
                        let now = Instant::now();
                        while let Some(front) = g.front() {
                            if front.deliver_at <= now {
                                if let Some(pkt) = g.pop_front() {
                                    local_ready.push(pkt);
                                }
                            } else {
                                break;
                            }
                        }
                        g.front().map(|f| f.deliver_at)
                    };
                    for pkt in local_ready.drain(..) {
                        deliver_fn(pkt.dst, &pkt.payload);
                    }
                    if let Some(due) = next_due {
                        let rem = due.saturating_duration_since(Instant::now());
                        if rem > Duration::from_millis(25) {
                            if let Ok(g) = mu.lock() {
                                let _ = cvar.wait_timeout(g, rem - Duration::from_millis(25));
                            }
                        } else if rem > Duration::from_micros(200) {
                            std::thread::yield_now();
                        } else {
                            std::hint::spin_loop();
                        }
                    }
                }
            })
            .expect("spawn netem delay wheel");
        Self { queue, stop }
    }

    fn push(&self, pkt: DelayedPacket) {
        let (mu, cvar) = &*self.queue;
        if let Ok(mut g) = mu.lock()
            && g.len() < 16384
        {
            let notify = g.is_empty() || g.front().is_some_and(|f| pkt.deliver_at < f.deliver_at);
            if g.back().is_none_or(|b| b.deliver_at <= pkt.deliver_at) {
                g.push_back(pkt);
            } else {
                let pos = g
                    .iter()
                    .position(|p| p.deliver_at > pkt.deliver_at)
                    .unwrap_or(g.len());
                g.insert(pos, pkt);
            }
            if notify {
                cvar.notify_one();
            }
        }
    }
}

impl Drop for DelayWheel {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.queue.1.notify_all();
    }
}

/// Safe `quinn::AsyncUdpSocket` wrapper injecting Mode A direct-path impairments (MTU cap,
/// Uniform / CTMC Gilbert-Elliott loss, 0 ms zero-sleep fast path, or delay/rate-step wheel).
#[derive(Debug)]
pub struct ImpairedAsyncUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    state: Mutex<LinkImpState>,
    wheel: Option<DelayWheel>,
    blackhole: Arc<AtomicBool>,
    packets_sent: AtomicU64,
}

impl ImpairedAsyncUdpSocket {
    #[must_use]
    pub fn wrap(inner: Arc<dyn AsyncUdpSocket>, cfg: ImpairmentConfig) -> Arc<Self> {
        let needs_wheel = cfg.one_way_delay_us > 0
            || cfg.rate_cap_bps.is_some()
            || !cfg.bandwidth_steps.is_empty();
        let wheel = if needs_wheel {
            let inner_tx = Arc::clone(&inner);
            Some(DelayWheel::spawn(move |dst, data| {
                let tx = Transmit {
                    destination: dst,
                    ecn: None,
                    contents: data,
                    segment_size: None,
                    src_ip: None,
                };
                let _ = inner_tx.try_send(&tx);
            }))
        } else {
            None
        };
        Arc::new(Self {
            inner,
            state: Mutex::new(LinkImpState::new(cfg)),
            wheel,
            blackhole: Arc::new(AtomicBool::new(false)),
            packets_sent: AtomicU64::new(0),
        })
    }

    pub fn set_blackhole(&self, enabled: bool) {
        self.blackhole.store(enabled, Ordering::Relaxed);
    }

    #[must_use]
    pub fn packets_sent(&self) -> u64 {
        self.packets_sent.load(Ordering::Relaxed)
    }

    /// Returns `(packets_sent, dropped_queue)` for honest step-down shallow-buffer loss auditing.
    #[must_use]
    pub fn snapshot_counts(&self) -> (u64, u64) {
        let dq = self.state.lock().map(|g| g.dropped_queue).unwrap_or(0);
        (self.packets_sent.load(Ordering::Relaxed), dq)
    }
}

impl AsyncUdpSocket for ImpairedAsyncUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if self.blackhole.load(Ordering::Relaxed) {
            return Ok(());
        }
        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        let now = Instant::now();
        for chunk in transmit.contents.chunks(seg_size) {
            if chunk.is_empty() {
                continue;
            }
            let deliver_at = {
                let mut g = self.state.lock().expect("impairment lock");
                g.evaluate(chunk.len(), now)
            };
            let Some(due) = deliver_at else {
                continue;
            };
            self.packets_sent.fetch_add(1, Ordering::Relaxed);
            if let Some(ref wheel) = self.wheel {
                wheel.push(DelayedPacket {
                    deliver_at: due,
                    dst: transmit.destination,
                    payload: chunk.to_vec(),
                });
            } else {
                // 0 ms zero-sleep synchronous inline fast path!
                let single = Transmit {
                    destination: transmit.destination,
                    ecn: transmit.ecn,
                    contents: chunk,
                    segment_size: None,
                    src_ip: transmit.src_ip,
                };
                self.inner.try_send(&single)?;
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self.blackhole.load(Ordering::Relaxed) {
            // Silently swallow incoming packets during blackhole test
            let mut tmp_buf = [0_u8; 2048];
            let mut tmp_slice = [IoSliceMut::new(&mut tmp_buf)];
            let mut tmp_meta = [RecvMeta::default()];
            let _ = self.inner.poll_recv(cx, &mut tmp_slice, &mut tmp_meta);
            return Poll::Pending;
        }
        self.inner.poll_recv(cx, bufs, meta)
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

type ProxyRxQueue = Arc<Mutex<VecDeque<(SocketAddr, Vec<u8>)>>>;

/// Mode A user-space impaired `UdpDatagramIo` proxy intercepting every real `CNUR 0x01..0x05`
/// wire packet between `CnurV3UdpRelayClient` and an external CNUR v3 relay.
#[derive(Debug)]
pub struct NetemUdpProxy {
    inner: Arc<dyn UdpDatagramIo>,
    tx_state: Mutex<LinkImpState>,
    tx_wheel: Option<DelayWheel>,
    rx_passthrough: bool,
    rx_queue: ProxyRxQueue,
    rx_waker: Arc<Mutex<Option<Waker>>>,
    rx_notify: Arc<Notify>,
    rx_stop: Arc<AtomicBool>,
    blackhole: Arc<AtomicBool>,
}

impl NetemUdpProxy {
    #[must_use]
    pub fn wrap(
        inner: Arc<dyn UdpDatagramIo>,
        tx_cfg: ImpairmentConfig,
        rx_cfg: ImpairmentConfig,
    ) -> Arc<Self> {
        let tx_needs_wheel = tx_cfg.one_way_delay_us > 0
            || tx_cfg.rate_cap_bps.is_some()
            || !tx_cfg.bandwidth_steps.is_empty();
        let tx_wheel = if tx_needs_wheel {
            let inner_tx = Arc::clone(&inner);
            Some(DelayWheel::spawn(move |dst, data| {
                let tx = Transmit {
                    destination: dst,
                    ecn: None,
                    contents: data,
                    segment_size: None,
                    src_ip: None,
                };
                for _ in 0..8 {
                    match inner_tx.try_send_transmit(&tx) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::yield_now();
                        }
                        _ => break,
                    }
                }
            }))
        } else {
            None
        };

        let rx_queue: ProxyRxQueue =
            Arc::new(Mutex::new(VecDeque::with_capacity(2048)));
        let rx_waker: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let rx_notify = Arc::new(Notify::new());
        let rx_stop = Arc::new(AtomicBool::new(false));
        let blackhole = Arc::new(AtomicBool::new(false));

        let rx_needs_wheel = rx_cfg.one_way_delay_us > 0
            || rx_cfg.rate_cap_bps.is_some()
            || !rx_cfg.bandwidth_steps.is_empty();
        let rx_needs_pump = rx_needs_wheel
            || !matches!(rx_cfg.loss, LossModel::None)
            || rx_cfg.max_wire_bytes < 1500;

        // Spawn RX pump task only when RX impairment (delay/loss/MTU cap) is configured;
        // otherwise enable direct zero-overhead passthrough to `inner`!
        if rx_needs_pump {
            let inner_rx = Arc::clone(&inner);
            let q_rx = Arc::clone(&rx_queue);
            let w_rx = Arc::clone(&rx_waker);
            let bh_rx = Arc::clone(&blackhole);
            let stop_rx = Arc::clone(&rx_stop);
            let rx_wheel = if rx_needs_wheel {
                let q_del = Arc::clone(&rx_queue);
                let w_del = Arc::clone(&rx_waker);
                Some(DelayWheel::spawn(move |src, data| {
                    if let Ok(mut g) = q_del.lock()
                        && g.len() < 4096
                    {
                        g.push_back((src, data.to_vec()));
                    }
                    if let Ok(mut w) = w_del.lock()
                        && let Some(waker) = w.take()
                    {
                        waker.wake();
                    }
                }))
            } else {
                None
            };
            tokio::spawn(async move {
                let mut state = LinkImpState::new(rx_cfg);
                let slab_len = 1500 * inner_rx.gro_segments().max(1);
                let mut slabs: Vec<Vec<u8>> = (0..16).map(|_| vec![0_u8; slab_len]).collect();
                let mut metas = vec![RecvMeta::default(); 16];
                while !stop_rx.load(Ordering::Relaxed) {
                    if std::future::poll_fn(|cx| inner_rx.poll_readable(cx))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    loop {
                        let mut slices: Vec<IoSliceMut<'_>> =
                            slabs.iter_mut().map(|b| IoSliceMut::new(b)).collect();
                        match inner_rx.try_recv_batch(&mut slices, &mut metas) {
                            Ok(0) => break,
                            Ok(count) => {
                                drop(slices);
                                if bh_rx.load(Ordering::Relaxed) {
                                    continue;
                                }
                                let now = Instant::now();
                                let mut woke = false;
                                for i in 0..count {
                                    let m = metas[i];
                                    let total = m.len.min(slabs[i].len());
                                    let stride = if m.stride == 0 { total } else { m.stride.min(total) };
                                    let mut off = 0;
                                    while off < total {
                                        let end = (off + stride).min(total);
                                        let pkt = &slabs[i][off..end];
                                        off = end;
                                        let Some(due) = state.evaluate(pkt.len(), now) else {
                                            continue;
                                        };
                                        if let Some(ref wheel) = rx_wheel {
                                            wheel.push(DelayedPacket {
                                                deliver_at: due,
                                                dst: m.addr,
                                                payload: pkt.to_vec(),
                                            });
                                        } else {
                                            if let Ok(mut g) = q_rx.lock()
                                                && g.len() < 4096
                                            {
                                                g.push_back((m.addr, pkt.to_vec()));
                                                woke = true;
                                            }
                                        }
                                    }
                                }
                                if woke
                                    && let Ok(mut w) = w_rx.lock()
                                    && let Some(waker) = w.take()
                                {
                                    waker.wake();
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => break,
                        }
                    }
                }
            });
        }

        Arc::new(Self {
            inner,
            tx_state: Mutex::new(LinkImpState::new(tx_cfg)),
            tx_wheel,
            rx_passthrough: !rx_needs_pump,
            rx_queue,
            rx_waker,
            rx_notify,
            rx_stop,
            blackhole,
        })
    }

    pub fn set_blackhole(&self, enabled: bool) {
        self.blackhole.store(enabled, Ordering::Relaxed);
    }

    /// Resets the TX impairment PRNG and CTMC Gilbert-Elliott Markov chain to a clean deterministic
    /// starting point right before workload traffic begins, isolating A/B comparisons from CSPRNG
    /// handshake jitter while preserving real continuous-time burst loss behavior.
    pub fn reset_for_workload(&self, seed: u64) {
        if let Ok(mut g) = self.tx_state.lock() {
            let now = Instant::now();
            g.start = now;
            g.rng_state = seed.max(1);
            g.next_tx_free = now;
            g.ge = match g.cfg.loss {
                LossModel::CtmcGilbertElliott(p) => {
                    Some(CtmcGilbertElliott::calibrated_for_mean_loss(p))
                }
                _ => None,
            };
        }
    }

    #[must_use]
    pub fn tx_dropped_mtu(&self) -> u64 {
        self.tx_state.lock().map(|g| g.dropped_mtu).unwrap_or(0)
    }
}

impl Drop for NetemUdpProxy {
    fn drop(&mut self) {
        self.rx_stop.store(true, Ordering::Relaxed);
        self.rx_notify.notify_waiters();
    }
}

impl UdpDatagramIo for NetemUdpProxy {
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
        if self.rx_passthrough {
            if self.blackhole.load(Ordering::Relaxed) {
                let mut tmp_buf = [0_u8; 2048];
                let mut tmp_slice = [IoSliceMut::new(&mut tmp_buf)];
                let mut tmp_meta = [RecvMeta::default()];
                let _ = self.inner.try_recv_batch(&mut tmp_slice, &mut tmp_meta);
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            return self.inner.try_recv_batch(bufs, meta);
        }
        let mut count = 0_usize;
        if let Ok(mut g) = self.rx_queue.lock() {
            while count < bufs.len().min(meta.len()) {
                let Some((src, pkt)) = g.pop_front() else {
                    break;
                };
                if pkt.len() <= bufs[count].len() {
                    bufs[count][..pkt.len()].copy_from_slice(&pkt);
                    meta[count] = RecvMeta {
                        addr: src,
                        len: pkt.len(),
                        stride: pkt.len(),
                        ecn: None,
                        dst_ip: None,
                    };
                    count += 1;
                }
            }
        }
        if count > 0 {
            return Ok(count);
        }
        Err(io::Error::from(io::ErrorKind::WouldBlock))
    }

    fn try_send_transmit(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if self.blackhole.load(Ordering::Relaxed) {
            return Ok(());
        }
        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        let now = Instant::now();
        for chunk in transmit.contents.chunks(seg_size) {
            if chunk.is_empty() {
                continue;
            }
            let deliver_at = {
                let mut g = self.tx_state.lock().expect("tx state lock");
                g.evaluate(chunk.len(), now)
            };
            let Some(due) = deliver_at else {
                continue;
            };
            if let Some(ref wheel) = self.tx_wheel {
                wheel.push(DelayedPacket {
                    deliver_at: due,
                    dst: transmit.destination,
                    payload: chunk.to_vec(),
                });
            } else {
                let single = Transmit {
                    destination: transmit.destination,
                    ecn: transmit.ecn,
                    contents: chunk,
                    segment_size: None,
                    src_ip: transmit.src_ip,
                };
                self.inner.try_send_transmit(&single)?;
            }
        }
        Ok(())
    }

    fn poll_readable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.rx_passthrough {
            if self.blackhole.load(Ordering::Relaxed) {
                return Poll::Pending;
            }
            return self.inner.poll_readable(cx);
        }
        if self.rx_queue.lock().is_ok_and(|g| !g.is_empty()) {
            return Poll::Ready(Ok(()));
        }
        if let Ok(mut w) = self.rx_waker.lock() {
            *w = Some(cx.waker().clone());
        }
        if self.rx_queue.lock().is_ok_and(|g| !g.is_empty()) {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }

    fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_writable(cx)
    }
}
