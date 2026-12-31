use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime as QuinnRuntime, TokioRuntime, UdpPoller};
use sdr_wire::normalize_udp_addr;
use tokio::sync::{mpsc, watch};

use crate::io::build_tuned_std_udp_socket;
use crate::pool::{LeasedPacketBuf, PacketBufPool};

pub const VIRTUAL_RELAY_PORT: u16 = 41890;
pub const MAX_RELAY_SLOTS_PER_SOCKET: usize = 16;
pub const MAX_RELAY_SLOT_TX_FRAMES: usize = 1024;
pub const MAX_RELAY_SLOT_RX_FRAMES: usize = 1024;
pub const MAX_RELAY_GLOBAL_RX_FRAMES: usize = 4096;
pub const MAX_RELAY_DATAGRAM_BYTES: usize = 1500;
const MAX_RELAY_SLOT_ID: u16 = 65534;

/// Exact `(ip, port)` registry of active virtual relay slots + optional Karn-filtered local-to-relay RTT hint.
/// Used by `sdr-quic` server `accept_with` to classify relay connections WITHOUT CIDR matching
/// `198.18.0.0/15`, to gate `SdrHandshakeBooster::ServerRelaySlotsOnly` strictly to authenticated
/// relay slots`), and to inject symmetric server-side `initial_rtt``).
#[derive(Clone, Debug, Default)]
pub struct RelayMuxSlotRegistry {
    active_addrs: Arc<Mutex<HashMap<SocketAddr, Option<Duration>>>>,
}

impl RelayMuxSlotRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, addr: SocketAddr) {
        if let Ok(mut g) = self.active_addrs.lock() {
            g.entry(normalize_udp_addr(addr)).or_insert(None);
        }
    }

    pub fn set_slot_rtt_hint(&self, addr: SocketAddr, rtt_local_to_relay: Duration) {
        if let Ok(mut g) = self.active_addrs.lock()
            && let Some(slot) = g.get_mut(&normalize_udp_addr(addr))
        {
            *slot = Some(rtt_local_to_relay);
        }
    }

    #[must_use]
    pub fn slot_rtt_hint(&self, addr: SocketAddr) -> Option<Duration> {
        self.active_addrs
            .lock()
            .ok()
            .and_then(|g| g.get(&normalize_udp_addr(addr)).copied().flatten())
    }

    pub fn unregister(&self, addr: SocketAddr) {
        if let Ok(mut g) = self.active_addrs.lock() {
            g.remove(&normalize_udp_addr(addr));
        }
    }

    #[must_use]
    pub fn is_registered_relay_slot(&self, addr: SocketAddr) -> bool {
        self.active_addrs
            .lock()
            .is_ok_and(|g| g.contains_key(&normalize_udp_addr(addr)))
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.active_addrs.lock().map(|g| g.len()).unwrap_or(0)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayStatsSnapshot {
    pub tx_dropped_full: u64,
    pub tx_dropped_closed: u64,
    pub tx_dropped_oversize: u64,
    pub rx_dropped_full: u64,
    pub rx_dropped_oversize: u64,
    pub pool_exhausted_drops: u64,
}

#[derive(Debug, Default)]
struct RelayStats {
    tx_dropped_full: AtomicU64,
    tx_dropped_closed: AtomicU64,
    tx_dropped_oversize: AtomicU64,
    rx_dropped_full: AtomicU64,
    rx_dropped_oversize: AtomicU64,
}

struct RelaySlotEntry {
    mapped_addr: SocketAddr,
    out_tx: mpsc::Sender<LeasedPacketBuf>,
    closed_tx: watch::Sender<bool>,
    rx_queued: usize,
}

struct RelayInner {
    next_slot_cursor: u16,
    slots: HashMap<u16, RelaySlotEntry>,
    addr_to_slot: HashMap<SocketAddr, u16>,
    rx_queue: VecDeque<(u16, SocketAddr, LeasedPacketBuf)>,
    recv_waker: Option<Waker>,
}

impl std::fmt::Debug for RelayInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayInner")
            .field("active_slots", &self.slots.len())
            .field("rx_queue_len", &self.rx_queue.len())
            .finish()
    }
}

#[derive(Debug)]
pub(crate) struct RelayState {
    mu: Mutex<RelayInner>,
    registry: RelayMuxSlotRegistry,
    pool: PacketBufPool,
    is_dual_stack: bool,
    slot_tx_cap: usize,
    slot_rx_cap: usize,
    global_rx_cap: usize,
    stats: RelayStats,
}

impl RelayState {
    fn new(
        is_dual_stack: bool,
        pool: PacketBufPool,
        slot_depth_override: Option<usize>,
    ) -> Self {
        let depth = slot_depth_override.unwrap_or(MAX_RELAY_SLOT_TX_FRAMES);
        Self {
            mu: Mutex::new(RelayInner {
                next_slot_cursor: 1,
                slots: HashMap::new(),
                addr_to_slot: HashMap::new(),
                rx_queue: VecDeque::with_capacity(depth.min(1024)),
                recv_waker: None,
            }),
            registry: RelayMuxSlotRegistry::new(),
            pool,
            is_dual_stack,
            slot_tx_cap: depth,
            slot_rx_cap: depth,
            global_rx_cap: if slot_depth_override.is_some() {
                depth.saturating_mul(8)
            } else {
                MAX_RELAY_GLOBAL_RX_FRAMES
            },
            stats: RelayStats::default(),
        }
    }

    /// Single-lock batch injection into a virtual relay slot RX queue with a single `recv_waker` wakeup.
    pub fn inject_inbound_batch(&self, slot_id: u16, batch: &mut Vec<LeasedPacketBuf>) -> usize {
        if batch.is_empty() {
            return 0;
        }
        let mut inserted = 0_usize;
        let waker_to_wake = {
            let Ok(mut guard) = self.mu.lock() else {
                batch.clear();
                return 0;
            };
            let Some(mapped_addr) = guard.slots.get(&slot_id).map(|e| e.mapped_addr) else {
                batch.clear();
                return 0;
            };
            for pkt in batch.drain(..) {
                if pkt.is_empty() {
                    continue;
                }
                if pkt.len() > MAX_RELAY_DATAGRAM_BYTES {
                    self.stats
                        .rx_dropped_oversize
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let global_len = guard.rx_queue.len();
                let slot_queued = guard
                    .slots
                    .get(&slot_id)
                    .map(|e| e.rx_queued)
                    .unwrap_or(usize::MAX);
                if slot_queued >= self.slot_rx_cap || global_len >= self.global_rx_cap {
                    self.stats.rx_dropped_full.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if let Some(entry) = guard.slots.get_mut(&slot_id) {
                    entry.rx_queued += 1;
                    guard.rx_queue.push_back((slot_id, mapped_addr, pkt));
                    inserted += 1;
                }
            }
            if inserted > 0 {
                guard.recv_waker.take()
            } else {
                None
            }
        };
        if let Some(waker) = waker_to_wake {
            waker.wake();
        }
        inserted
    }

    fn close_slot(&self, slot_id: u16, expected_norm_addr: Option<SocketAddr>) {
        let (closed_tx, norm_removed) = {
            let Ok(mut guard) = self.mu.lock() else {
                return;
            };
            let Some(entry) = guard.slots.remove(&slot_id) else {
                return;
            };
            let norm = expected_norm_addr.unwrap_or_else(|| normalize_udp_addr(entry.mapped_addr));
            if guard.addr_to_slot.get(&norm) == Some(&slot_id) {
                guard.addr_to_slot.remove(&norm);
            } else {
                guard.addr_to_slot.retain(|_, &mut id| id != slot_id);
            }
            guard.rx_queue.retain(|(id, _, _)| *id != slot_id);
            (entry.closed_tx, norm)
        };
        self.registry.unregister(norm_removed);
        let _ = closed_tx.send(true);
    }

    fn close_all_slots(&self) {
        let (senders, addrs): (Vec<watch::Sender<bool>>, Vec<SocketAddr>) = {
            let Ok(mut guard) = self.mu.lock() else {
                return;
            };
            let addrs: Vec<SocketAddr> = guard.addr_to_slot.keys().copied().collect();
            guard.addr_to_slot.clear();
            guard.rx_queue.clear();
            let senders = guard.slots.drain().map(|(_, e)| e.closed_tx).collect();
            (senders, addrs)
        };
        for a in addrs {
            self.registry.unregister(a);
        }
        for tx in senders {
            let _ = tx.send(true);
        }
    }

    fn send_to_relay_slot(&self, dst: SocketAddr, transmit: &Transmit<'_>) -> bool {
        let norm = normalize_udp_addr(dst);
        let out_tx = {
            let Ok(guard) = self.mu.lock() else {
                return false;
            };
            let Some(&slot_id) = guard.addr_to_slot.get(&norm) else {
                return false;
            };
            let Some(entry) = guard.slots.get(&slot_id) else {
                return false;
            };
            entry.out_tx.clone()
        };

        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        for chunk in transmit.contents.chunks(seg_size) {
            if chunk.is_empty() {
                continue;
            }
            if chunk.len() > MAX_RELAY_DATAGRAM_BYTES {
                self.stats
                    .tx_dropped_oversize
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let Some(mut block) = self.pool.try_lease() else {
                self.stats.tx_dropped_full.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            if !block.write_with_cnur_headroom(chunk) {
                self.stats
                    .tx_dropped_oversize
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            match out_tx.try_send(block) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.stats.tx_dropped_full.fetch_add(1, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.stats.tx_dropped_closed.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        // Virtual relay slots NEVER return WouldBlock (prevents physical UdpPoller busy spin).
        true
    }
}

/// RAII guard for a virtual relay slot (`198.18.hi.lo:41890`).
pub struct RelaySlotGuard {
    slot_id: u16,
    norm_addr: SocketAddr,
    mapped_addr: SocketAddr,
    relay: Arc<RelayState>,
    out_rx: Option<mpsc::Receiver<LeasedPacketBuf>>,
    closed_rx: watch::Receiver<bool>,
}

impl RelaySlotGuard {
    #[must_use]
    pub fn slot_id(&self) -> u16 {
        self.slot_id
    }

    #[must_use]
    pub fn virtual_addr(&self) -> SocketAddr {
        self.mapped_addr
    }

    #[must_use]
    pub fn take_outbound_rx(&mut self) -> Option<mpsc::Receiver<LeasedPacketBuf>> {
        self.out_rx.take()
    }

    #[must_use]
    pub fn subscribe_closed(&self) -> watch::Receiver<bool> {
        self.closed_rx.clone()
    }

    pub fn inject_inbound_batch(&self, batch: &mut Vec<LeasedPacketBuf>) -> usize {
        self.relay.inject_inbound_batch(self.slot_id, batch)
    }

    pub fn set_rtt_hint(&self, rtt_local_to_relay: Duration) {
        self.relay
            .registry
            .set_slot_rtt_hint(self.norm_addr, rtt_local_to_relay);
    }

    #[must_use]
    pub fn pool(&self) -> &PacketBufPool {
        &self.relay.pool
    }
}

impl Drop for RelaySlotGuard {
    fn drop(&mut self) {
        self.relay.close_slot(self.slot_id, Some(self.norm_addr));
    }
}

/// Cloneable control handle to allocate/close virtual relay slots and query the exact
/// `RelayMuxSlotRegistry`.
#[derive(Clone, Debug)]
pub struct SdrRelayMuxHandle {
    relay: Arc<RelayState>,
}

impl SdrRelayMuxHandle {
    #[must_use]
    pub fn registry(&self) -> RelayMuxSlotRegistry {
        self.relay.registry.clone()
    }

    #[must_use]
    pub fn pool(&self) -> PacketBufPool {
        self.relay.pool.clone()
    }

    #[must_use]
    pub fn stats(&self) -> RelayStatsSnapshot {
        let p = self.relay.pool.stats();
        RelayStatsSnapshot {
            tx_dropped_full: self.relay.stats.tx_dropped_full.load(Ordering::Relaxed),
            tx_dropped_closed: self.relay.stats.tx_dropped_closed.load(Ordering::Relaxed),
            tx_dropped_oversize: self.relay.stats.tx_dropped_oversize.load(Ordering::Relaxed),
            rx_dropped_full: self.relay.stats.rx_dropped_full.load(Ordering::Relaxed),
            rx_dropped_oversize: self.relay.stats.rx_dropped_oversize.load(Ordering::Relaxed),
            pool_exhausted_drops: p.pool_exhausted_drops,
        }
    }

    pub fn allocate_relay_slot(&self) -> io::Result<RelaySlotGuard> {
        let mut guard = self
            .relay
            .mu
            .lock()
            .map_err(|_| io::Error::other("relay mux lock poisoned"))?;
        if guard.slots.len() >= MAX_RELAY_SLOTS_PER_SOCKET {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "max virtual relay slots exceeded",
            ));
        }

        let mut chosen: Option<u16> = None;
        for _ in 0..MAX_RELAY_SLOT_ID {
            let candidate = guard.next_slot_cursor;
            guard.next_slot_cursor = if candidate >= MAX_RELAY_SLOT_ID {
                1
            } else {
                candidate + 1
            };
            if !guard.slots.contains_key(&candidate) {
                chosen = Some(candidate);
                break;
            }
        }
        let slot_id = chosen.ok_or_else(|| io::Error::other("no free virtual relay slot ID"))?;
        let hi = (slot_id >> 8) as u8;
        let lo = (slot_id & 0xFF) as u8;
        let v4 = Ipv4Addr::new(198, 18 + (hi & 1), hi, lo);
        let norm_addr = SocketAddr::new(IpAddr::V4(v4), VIRTUAL_RELAY_PORT);
        let mapped_addr = if self.relay.is_dual_stack {
            SocketAddr::new(IpAddr::V6(v4.to_ipv6_mapped()), VIRTUAL_RELAY_PORT)
        } else {
            norm_addr
        };

        let (out_tx, out_rx) = mpsc::channel(self.relay.slot_tx_cap);
        let (closed_tx, closed_rx) = watch::channel(false);
        guard.slots.insert(
            slot_id,
            RelaySlotEntry {
                mapped_addr,
                out_tx,
                closed_tx,
                rx_queued: 0,
            },
        );
        guard.addr_to_slot.insert(norm_addr, slot_id);
        drop(guard);

        self.relay.registry.register(norm_addr);

        Ok(RelaySlotGuard {
            slot_id,
            norm_addr,
            mapped_addr,
            relay: Arc::clone(&self.relay),
            out_rx: Some(out_rx),
            closed_rx,
        })
    }

    pub fn close_all_slots(&self) {
        self.relay.close_all_slots();
    }
}

/// Safe `quinn::AsyncUdpSocket` multiplexing physical direct UDP traffic and up to 16 virtual
/// relay slots (`1024`-frame depth, pooled zero-copy RX/TX, exact `RelayMuxSlotRegistry`).
#[derive(Debug)]
pub struct SdrRelayMuxSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    relay: Arc<RelayState>,
}

impl SdrRelayMuxSocket {
    pub fn bind(
        bind_addr: SocketAddr,
        pool: PacketBufPool,
        slot_depth_override: Option<usize>,
    ) -> io::Result<(Arc<Self>, SdrRelayMuxHandle)> {
        let std_sock = build_tuned_std_udp_socket(bind_addr)?;
        Self::wrap_std(std_sock, pool, slot_depth_override)
    }

    pub fn wrap_std(
        std_sock: StdUdpSocket,
        pool: PacketBufPool,
        slot_depth_override: Option<usize>,
    ) -> io::Result<(Arc<Self>, SdrRelayMuxHandle)> {
        let is_dual_stack = std_sock.local_addr()?.is_ipv6();
        let inner = TokioRuntime.wrap_udp_socket(std_sock)?;
        let relay = Arc::new(RelayState::new(is_dual_stack, pool, slot_depth_override));
        let handle = SdrRelayMuxHandle {
            relay: Arc::clone(&relay),
        };
        Ok((Arc::new(Self { inner, relay }), handle))
    }

    #[must_use]
    pub fn wrap_async_udp(
        inner: Arc<dyn AsyncUdpSocket>,
        is_dual_stack: bool,
        pool: PacketBufPool,
        slot_depth_override: Option<usize>,
    ) -> (Arc<Self>, SdrRelayMuxHandle) {
        let relay = Arc::new(RelayState::new(is_dual_stack, pool, slot_depth_override));
        let handle = SdrRelayMuxHandle {
            relay: Arc::clone(&relay),
        };
        (Arc::new(Self { inner, relay }), handle)
    }
}

impl AsyncUdpSocket for SdrRelayMuxSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if self
            .relay
            .registry
            .is_registered_relay_slot(transmit.destination)
            && self.relay.send_to_relay_slot(transmit.destination, transmit)
        {
            return Ok(());
        }
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let max_count = bufs.len().min(meta.len());
        if max_count == 0 {
            return Poll::Ready(Ok(0));
        }

        // 1. Drain virtual relay inbound queue first (batch pop under one lock).
        let mut delivered = 0_usize;
        if let Ok(mut guard) = self.relay.mu.lock() {
            while delivered < max_count {
                let Some((slot_id, mapped_addr, pkt)) = guard.rx_queue.pop_front() else {
                    break;
                };
                if let Some(entry) = guard.slots.get_mut(&slot_id) {
                    entry.rx_queued = entry.rx_queued.saturating_sub(1);
                }
                let data = pkt.as_slice();
                if data.len() > bufs[delivered].len() {
                    self.relay
                        .stats
                        .rx_dropped_oversize
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                bufs[delivered][..data.len()].copy_from_slice(data);
                meta[delivered] = RecvMeta {
                    addr: mapped_addr,
                    len: data.len(),
                    stride: data.len(),
                    ecn: None,
                    dst_ip: None,
                };
                delivered += 1;
            }
            if delivered > 0 {
                return Poll::Ready(Ok(delivered));
            }
            guard.recv_waker = Some(cx.waker().clone());
        }

        // 2. Poll underlying physical UDP socket.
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
