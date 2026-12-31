use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use sdr_wire::normalize_udp_addr;

use crate::mux::RelayMuxSlotRegistry;

const MAX_CLIENT_CNSA2_BOOST_PACKETS: u32 = 88;
const MAX_DEFAULT_BOOST_PACKETS: u32 = 40;
const MAX_SERVER_RELAY_BOOST_PACKETS: u32 = 100;
const MIN_CLIENT_HANDSHAKE_FLIGHT_BYTES: usize = 60;
const PEER_TRACKING_TTL: Duration = Duration::from_secs(10);
const MAX_TRACKED_PEERS: usize = 512;

/// Strict role policy for [`SdrHandshakeBooster`] (`GATE-COLD-LOSS15-PTO` validated
/// multi-copy schedules):
/// - `Client`: active initiator sends `+20 / +48 / +76 ms` staggered copies (budget `40`) for
///   `HybridBalanced`/`ClassicFast`, or `+24 / +62 ms` staggered copies (budget `88`) for
///   `Cnsa2Strict` (covering the ~14.8 KiB ML-DSA-87 server flight and 25 ms CTMC bursts in 1–2 RTTs).
/// - `ServerRelaySlotsOnly`: responder ONLY boosts Long-Header packets destined for a virtual
///   address registered in `RelayMuxSlotRegistry` (already CNUR 24B-Cookie authenticated), with
///   `+20 / +48 / +76 ms` copies (budget `100`). Direct public/LAN UDP peers receive ZERO extra
///   copies (100% RFC 9000 `<= 3.0×` compliance) and are ignored on `poll_recv` (OOM-DoS safe).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeBoosterRole {
    Client { triple_copy_for_cnsa2: bool },
    ServerRelaySlotsOnly,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HandshakeBoosterStats {
    pub extra_copies_scheduled: u64,
    pub extra_copies_sent: u64,
    pub extra_copies_cancelled_on_1rtt: u64,
    pub direct_server_packets_skipped: u64,
}

#[derive(Debug, Default)]
struct BoosterState {
    /// Destinations where handshake completion has been confirmed by an inbound Short-Header
    /// (1-RTT, `(first_byte & 0x80) == 0`) packet — disables boosting for this peer until TTL
    /// expiry (`10 s`), slot unregistration, or explicit `reset_peer`, and cancels queued copies.
    short_header_seen: HashMap<SocketAddr, Instant>,
    /// Client-side only: destinations to which we have already transmitted our QUIC Handshake
    /// flight (`(first_byte & 0xF0) & 0x30 == 0x20`, carrying ClientCertificate/ClientFinished).
    /// Prevents a server's speculative 1-RTT `NEW_SESSION_TICKET` (sent immediately after
    /// `ServerFinished` BEFORE the client transmits `ClientFinished`) from prematurely disabling
    /// boosting for `ClientFinished``).
    client_sent_handshake_flight: HashMap<SocketAddr, Instant>,
    /// Per-destination `(count, last_updated)` of extra Long-Header copies already scheduled.
    boost_counts: HashMap<SocketAddr, (u32, Instant)>,
    /// Pending delayed copies: `(due_at, dst, payload)`.
    pending: Vec<(Instant, SocketAddr, Vec<u8>)>,
}

impl BoosterState {
    fn prune_stale(
        &mut self,
        now: Instant,
        registry: Option<&RelayMuxSlotRegistry>,
        is_server: bool,
    ) {
        let keep_addr = |addr: &SocketAddr, ts: Instant| -> bool {
            if now.saturating_duration_since(ts) > PEER_TRACKING_TTL {
                return false;
            }
            if is_server {
                return registry.is_some_and(|reg| reg.is_registered_relay_slot(*addr));
            }
            true
        };
        self.short_header_seen
            .retain(|addr, &mut ts| keep_addr(addr, ts));
        self.client_sent_handshake_flight
            .retain(|addr, &mut ts| keep_addr(addr, ts));
        self.boost_counts
            .retain(|addr, &mut (_, ts)| keep_addr(addr, ts));
        self.pending.retain(|(due, dst, _)| {
            let norm = normalize_udp_addr(*dst);
            if self.short_header_seen.contains_key(&norm) {
                return false;
            }
            if is_server && !registry.is_some_and(|reg| reg.is_registered_relay_slot(*dst)) {
                return false;
            }
            now.saturating_duration_since(*due) <= PEER_TRACKING_TTL
        });

        // Hard cap against unbounded growth even on long-lived sockets
        Self::evict_oldest_to_cap(&mut self.short_header_seen, MAX_TRACKED_PEERS);
        Self::evict_oldest_to_cap(&mut self.client_sent_handshake_flight, MAX_TRACKED_PEERS);
        while self.boost_counts.len() > MAX_TRACKED_PEERS {
            let oldest = self
                .boost_counts
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(&a, _)| a);
            if let Some(a) = oldest {
                self.boost_counts.remove(&a);
            } else {
                break;
            }
        }
    }

    fn evict_oldest_to_cap(map: &mut HashMap<SocketAddr, Instant>, cap: usize) {
        while map.len() > cap {
            let oldest = map
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(&a, _)| a);
            if let Some(a) = oldest {
                map.remove(&a);
            } else {
                break;
            }
        }
    }
}

/// Safe Rust, grease-bit-safe (`(first_byte & 0x80) != 0`), RFC 9000 anti-amplification-safe
/// QUIC Long-Header staggered micro-redundancy socket wrapper`).
#[derive(Debug)]
pub struct SdrHandshakeBooster {
    inner: Arc<dyn AsyncUdpSocket>,
    role: HandshakeBoosterRole,
    registry: Option<RelayMuxSlotRegistry>,
    state: Arc<Mutex<BoosterState>>,
    extra_copies_scheduled: Arc<AtomicU64>,
    extra_copies_sent: Arc<AtomicU64>,
    extra_copies_cancelled: Arc<AtomicU64>,
    direct_server_skipped: Arc<AtomicU64>,
}

impl SdrHandshakeBooster {
    #[must_use]
    pub fn wrap(
        inner: Arc<dyn AsyncUdpSocket>,
        role: HandshakeBoosterRole,
        registry: Option<RelayMuxSlotRegistry>,
    ) -> Arc<Self> {
        let state = Arc::new(Mutex::new(BoosterState::default()));
        let extra_copies_scheduled = Arc::new(AtomicU64::new(0));
        let extra_copies_sent = Arc::new(AtomicU64::new(0));
        let extra_copies_cancelled = Arc::new(AtomicU64::new(0));
        let direct_server_skipped = Arc::new(AtomicU64::new(0));

        // Lightweight background flusher for staggered Long-Header copies
        let inner_bg = Arc::clone(&inner);
        let state_bg = Arc::clone(&state);
        let sent_bg = Arc::clone(&extra_copies_sent);
        let reg_bg = registry.clone();
        let is_server_bg = matches!(role, HandshakeBoosterRole::ServerRelaySlotsOnly);
        let weak_state = Arc::downgrade(&state_bg);
        tokio::spawn(async move {
            let mut ticks: u64 = 0;
            loop {
                tokio::time::sleep(Duration::from_millis(4)).await;
                ticks = ticks.wrapping_add(1);
                let Some(st_arc) = weak_state.upgrade() else {
                    break;
                };
                let due_now: Vec<(SocketAddr, Vec<u8>)> = {
                    let Ok(mut g) = st_arc.lock() else {
                        break;
                    };
                    let now = Instant::now();
                    if ticks.is_multiple_of(25) {
                        g.prune_stale(now, reg_bg.as_ref(), is_server_bg);
                    }
                    if g.pending.is_empty() {
                        continue;
                    }
                    let mut ready = Vec::new();
                    let mut keep = Vec::new();
                    let pending = std::mem::take(&mut g.pending);
                    for item in pending {
                        if g.short_header_seen
                            .contains_key(&normalize_udp_addr(item.1))
                        {
                            continue;
                        }
                        if now >= item.0 {
                            ready.push((item.1, item.2));
                        } else {
                            keep.push(item);
                        }
                    }
                    g.pending = keep;
                    ready
                };
                for (dst, payload) in due_now {
                    let tx = Transmit {
                        destination: dst,
                        ecn: None,
                        contents: &payload,
                        segment_size: None,
                        src_ip: None,
                    };
                    if inner_bg.try_send(&tx).is_ok() {
                        sent_bg.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });

        Arc::new(Self {
            inner,
            role,
            registry,
            state,
            extra_copies_scheduled,
            extra_copies_sent,
            extra_copies_cancelled,
            direct_server_skipped,
        })
    }

    #[must_use]
    pub fn stats(&self) -> HandshakeBoosterStats {
        HandshakeBoosterStats {
            extra_copies_scheduled: self.extra_copies_scheduled.load(Ordering::Relaxed),
            extra_copies_sent: self.extra_copies_sent.load(Ordering::Relaxed),
            extra_copies_cancelled_on_1rtt: self.extra_copies_cancelled.load(Ordering::Relaxed),
            direct_server_packets_skipped: self.direct_server_skipped.load(Ordering::Relaxed),
        }
    }

    fn mark_short_header_seen(&self, addr: SocketAddr) {
        let norm = normalize_udp_addr(addr);
        let now = Instant::now();
        let is_server = matches!(self.role, HandshakeBoosterRole::ServerRelaySlotsOnly);
        if let Ok(mut g) = self.state.lock() {
            g.prune_stale(now, self.registry.as_ref(), is_server);
            if is_server {
                let has_active_tracking = g.boost_counts.contains_key(&norm)
                    || g.pending.iter().any(|(_, dst, _)| normalize_udp_addr(*dst) == norm);
                if !has_active_tracking {
                    return;
                }
            }
            let newly_inserted = g.short_header_seen.insert(norm, now).is_none();
            if newly_inserted || !g.pending.is_empty() {
                let before = g.pending.len();
                g.pending.retain(|(_, dst, _)| normalize_udp_addr(*dst) != norm);
                let removed = before.saturating_sub(g.pending.len());
                if removed > 0 {
                    self.extra_copies_cancelled
                        .fetch_add(removed as u64, Ordering::Relaxed);
                }
            }
        }
    }

    /// Returns `(short_header_seen_len, boost_counts_len, client_handshake_len)` for bounded-memory
    /// DoS and TTL verification.
    #[must_use]
    pub fn tracked_peer_counts(&self) -> (usize, usize, usize) {
        self.state
            .lock()
            .map(|g| {
                (
                    g.short_header_seen.len(),
                    g.boost_counts.len(),
                    g.client_sent_handshake_flight.len(),
                )
            })
            .unwrap_or((0, 0, 0))
    }

    /// Triggers immediate stale-entry pruning (respecting TTL & unregistered relay slots).
    pub fn prune_stale_now(&self) {
        let now = Instant::now();
        let is_server = matches!(self.role, HandshakeBoosterRole::ServerRelaySlotsOnly);
        if let Ok(mut g) = self.state.lock() {
            g.prune_stale(now, self.registry.as_ref(), is_server);
        }
    }

    /// Resets per-peer boost tracking (used when starting a fresh cold connection to the same address).
    pub fn reset_peer(&self, addr: SocketAddr) {
        let norm = normalize_udp_addr(addr);
        if let Ok(mut g) = self.state.lock() {
            g.short_header_seen.remove(&norm);
            g.client_sent_handshake_flight.remove(&norm);
            g.boost_counts.remove(&norm);
            g.pending.retain(|(_, dst, _)| normalize_udp_addr(*dst) != norm);
        }
    }
}

impl AsyncUdpSocket for SdrHandshakeBooster {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let res = self.inner.try_send(transmit);
        if res.is_err() || transmit.contents.is_empty() {
            return res;
        }
        let dst = transmit.destination;
        let norm = normalize_udp_addr(dst);
        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);

        // Collect only Long-Header (`(first_byte & 0x80) != 0`) segments for boosting.
        // CRITICAL: NEVER cancel pending Long-Header copies on outbound Short-Header packets
        // (e.g. server's speculative NEW_SESSION_TICKET sent right after ServerHello/Finished in
        // HybridBalanced!); ONLY an INBOUND 1-RTT Short-Header packet in `poll_recv` proves the
        // peer completed the handshake and received our Long-Header flight!
        let mut long_segments: Vec<&[u8]> = Vec::new();
        for seg in transmit.contents.chunks(seg_size) {
            if !seg.is_empty() && (seg[0] & 0x80) != 0 {
                long_segments.push(seg);
            }
        }
        if long_segments.is_empty() {
            return res;
        }

        // Role gate: Server ONLY boosts authenticated RelayMuxSlotRegistry virtual slots!
        let (offsets_ms, max_budget): (&[u64], u32) = match self.role {
            HandshakeBoosterRole::ServerRelaySlotsOnly => {
                let is_relay_slot = self
                    .registry
                    .as_ref()
                    .is_some_and(|reg| reg.is_registered_relay_slot(dst));
                if !is_relay_slot {
                    self.direct_server_skipped.fetch_add(1, Ordering::Relaxed);
                    return res;
                }
                (&[20, 48, 76], MAX_SERVER_RELAY_BOOST_PACKETS)
            }
            HandshakeBoosterRole::Client {
                triple_copy_for_cnsa2: true,
            } => (&[24, 62], MAX_CLIENT_CNSA2_BOOST_PACKETS),
            HandshakeBoosterRole::Client {
                triple_copy_for_cnsa2: false,
            } => (&[20, 48, 76], MAX_DEFAULT_BOOST_PACKETS),
        };

        let now = Instant::now();
        let is_server = matches!(self.role, HandshakeBoosterRole::ServerRelaySlotsOnly);
        if let Ok(mut g) = self.state.lock() {
            g.prune_stale(now, self.registry.as_ref(), is_server);
            if g.short_header_seen.contains_key(&norm) {
                return res;
            }
            if matches!(self.role, HandshakeBoosterRole::Client { .. }) {
                for seg in &long_segments {
                    // RFC 9000 Long-Header type bits (bits 4..5): 0x20 == Handshake packet.
                    // Require >= 60 B so bare ~40-50 B Handshake ACKs sent while still receiving
                    // ServerHello/ML-DSA-87 Cert do NOT prematurely let a speculative 1-RTT
                    // NEW_SESSION_TICKET cancel boosting for ClientCertificate/ClientFinished!
                    if (seg[0] & 0x30) == 0x20 && seg.len() >= MIN_CLIENT_HANDSHAKE_FLIGHT_BYTES {
                        g.client_sent_handshake_flight.insert(norm, now);
                    }
                }
            }
            for seg in long_segments {
                for &off_ms in offsets_ms {
                    let (cnt, ts) = g.boost_counts.entry(norm).or_insert((0, now));
                    if *cnt >= max_budget {
                        break;
                    }
                    *cnt += 1;
                    *ts = now;
                    g.pending
                        .push((now + Duration::from_millis(off_ms), dst, seg.to_vec()));
                    self.extra_copies_scheduled.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        res
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let poll = self.inner.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(count)) = &poll {
            for i in 0..*count {
                let m = &meta[i];
                let len = m.len.min(bufs[i].len());
                if len > 0 && (bufs[i][0] & 0x80) == 0 {
                    // Inbound Short-Header 1-RTT packet received:
                    // - On Server: STRICTLY gate on registered RelayMuxSlotRegistry slot so
                    //   forged public 1-byte `0x00` UDP floods cannot grow `short_header_seen`.
                    // - On Client: only cancel once client has already transmitted its Handshake
                    //   flight (`ClientFinished`), ignoring server's speculative NEW_SESSION_TICKET
                    //   that arrives alongside ServerHello before ClientFinished is sent!
                    let should_cancel = match self.role {
                        HandshakeBoosterRole::ServerRelaySlotsOnly => self
                            .registry
                            .as_ref()
                            .is_some_and(|reg| reg.is_registered_relay_slot(m.addr)),
                        HandshakeBoosterRole::Client { .. } => {
                            let norm = normalize_udp_addr(m.addr);
                            self.state
                                .lock()
                                .is_ok_and(|g| g.client_sent_handshake_flight.contains_key(&norm))
                        }
                    };
                    if should_cancel {
                        self.mark_short_header_seen(m.addr);
                    }
                }
            }
        }
        poll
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
