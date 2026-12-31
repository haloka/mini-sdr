use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use sdr_wire::{CNUR_DATA_HEADER_BYTES, CNUR_SESSION_TOKEN_BYTES, encode_data_header_into};

pub const PACKET_BUF_BLOCK_BYTES: usize = 2048;
pub const CNUR_HEADROOM_BYTES: usize = CNUR_DATA_HEADER_BYTES; // 22 B
pub const MAX_IDLE_POOL_BLOCKS: usize = 1024; // 2 MiB idle cap
pub const MAX_IN_FLIGHT_POOL_BLOCKS: usize = 4096; // 8 MiB global in-flight hard cap

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacketBufPoolStats {
    pub in_flight: usize,
    pub idle: usize,
    pub pool_exhausted_drops: u64,
}

#[derive(Debug)]
struct PoolInner {
    // Intentionally Box<[u8; 2048]> so leasing/returning moves an 8-byte pointer rather than copying 2 KiB.
    #[allow(clippy::vec_box)]
    free: Mutex<Vec<Box<[u8; PACKET_BUF_BLOCK_BYTES]>>>,
    in_flight: AtomicUsize,
    pool_exhausted_drops: AtomicU64,
    max_in_flight: usize,
    max_idle: usize,
}

/// Bounded zero-allocation hot-path packet buffer pool with 22-byte CNUR headroom reservation
/// and an atomic global in-flight hard cap (`MAX_IN_FLIGHT_POOL_BLOCKS = 4096` = 8 MiB).
#[derive(Clone, Debug)]
pub struct PacketBufPool {
    inner: Arc<PoolInner>,
}

impl Default for PacketBufPool {
    fn default() -> Self {
        Self::new()
    }
}

impl PacketBufPool {
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(MAX_IN_FLIGHT_POOL_BLOCKS, MAX_IDLE_POOL_BLOCKS)
    }

    #[must_use]
    pub fn with_limits(max_in_flight: usize, max_idle: usize) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                free: Mutex::new(Vec::with_capacity(max_idle.min(256))),
                in_flight: AtomicUsize::new(0),
                pool_exhausted_drops: AtomicU64::new(0),
                max_in_flight: max_in_flight.max(1),
                max_idle,
            }),
        }
    }

    /// Leases a 2048-byte buffer block if the global in-flight cap has not been reached.
    /// Returns `None` and increments `pool_exhausted_drops` when saturated.
    #[must_use]
    pub fn try_lease(&self) -> Option<LeasedPacketBuf> {
        let mut cur = self.inner.in_flight.load(Ordering::Relaxed);
        loop {
            if cur >= self.inner.max_in_flight {
                self.inner
                    .pool_exhausted_drops
                    .fetch_add(1, Ordering::Relaxed);
                return None;
            }
            match self.inner.in_flight.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }

        let buf = self
            .inner
            .free
            .lock()
            .ok()
            .and_then(|mut v| v.pop())
            .unwrap_or_else(|| Box::new([0_u8; PACKET_BUF_BLOCK_BYTES]));

        Some(LeasedPacketBuf {
            pool: Arc::clone(&self.inner),
            buf: Some(buf),
            start: 0,
            len: 0,
        })
    }

    #[must_use]
    pub fn stats(&self) -> PacketBufPoolStats {
        let idle = self.inner.free.lock().map(|v| v.len()).unwrap_or(0);
        PacketBufPoolStats {
            in_flight: self.inner.in_flight.load(Ordering::Acquire),
            idle,
            pool_exhausted_drops: self.inner.pool_exhausted_drops.load(Ordering::Relaxed),
        }
    }
}

/// RAII leased 2048-byte buffer block returning itself to [`PacketBufPool`] on `Drop`.
#[derive(Debug)]
pub struct LeasedPacketBuf {
    pool: Arc<PoolInner>,
    buf: Option<Box<[u8; PACKET_BUF_BLOCK_BYTES]>>,
    start: usize,
    len: usize,
}

impl LeasedPacketBuf {
    /// Copies a payload into `[22 .. 22 + payload.len()]`, leaving 22 bytes of headroom for
    /// zero-allocation in-place CNUR `0x04 DATA` header stamping.
    pub fn write_with_cnur_headroom(&mut self, payload: &[u8]) -> bool {
        if CNUR_HEADROOM_BYTES + payload.len() > PACKET_BUF_BLOCK_BYTES {
            return false;
        }
        let b = self.buf.as_mut().expect("buf present");
        b[CNUR_HEADROOM_BYTES..CNUR_HEADROOM_BYTES + payload.len()].copy_from_slice(payload);
        self.start = CNUR_HEADROOM_BYTES;
        self.len = payload.len();
        true
    }

    /// Stamps the 22-byte CNUR `0x04 DATA` header in-place into `[0..22]` and exposes the full
    /// wire frame `[0 .. 22 + payload_len]`.
    pub fn stamp_cnur_data_header_in_place(
        &mut self,
        session_token: &[u8; CNUR_SESSION_TOKEN_BYTES],
    ) -> Option<&[u8]> {
        if self.start != CNUR_HEADROOM_BYTES {
            return None;
        }
        let b = self.buf.as_mut().expect("buf present");
        let hdr: &mut [u8; CNUR_DATA_HEADER_BYTES] = (&mut b[0..CNUR_DATA_HEADER_BYTES])
            .try_into()
            .expect("22B header slice");
        encode_data_header_into(hdr, session_token);
        self.start = 0;
        self.len += CNUR_DATA_HEADER_BYTES;
        Some(&b[0..self.len])
    }

    /// Copies raw bytes starting at offset 0 (used for inbound demuxed QUIC packets).
    pub fn write_at_zero(&mut self, data: &[u8]) -> bool {
        if data.len() > PACKET_BUF_BLOCK_BYTES {
            return false;
        }
        let b = self.buf.as_mut().expect("buf present");
        b[..data.len()].copy_from_slice(data);
        self.start = 0;
        self.len = data.len();
        true
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        let b = self.buf.as_ref().expect("buf present");
        &b[self.start..self.start + self.len]
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for LeasedPacketBuf {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take()
            && let Ok(mut free) = self.pool.free.lock()
            && free.len() < self.pool.max_idle
        {
            free.push(buf);
        }
        self.pool.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}
