use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use quinn::Connection;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostDatagramSchedulerStats {
    pub high_prio_sent: u64,
    pub repair_sent: u64,
    pub video_sent: u64,
    pub send_errors: u64,
}

#[derive(Debug, Default)]
struct SchedulerCounters {
    high_prio_sent: AtomicU64,
    repair_sent: AtomicU64,
    video_sent: AtomicU64,
    send_errors: AtomicU64,
}

/// Cancel-safe, native-Waker 3-tier priority QUIC datagram scheduler`):
/// 1. `high_prio` (`60 B` HID `HostTelemetryPong`, strictly highest priority);
/// 2. `repair` (urgent IR-HARQ `0x06 FecParity` repair rows, preempting new video frames with 0 ms queue delay);
/// 3. `video` (new video source + proactive parity shards, held in a single cancel-safe `pending_video` slot).
///
/// Designed specifically for `SdrEndpointRole::HostServer` (`datagram_send_buffer_size = 18 KiB`):
/// NEVER uses a `select! if space >= watermark` guard (which would deadlock without a Quinn Waker);
/// calls `conn.send_datagram_wait(shard.clone())` directly inside `biased;` `tokio::select!`.
pub struct HostDatagramScheduler {
    high_prio_tx: mpsc::Sender<Bytes>,
    repair_tx: mpsc::Sender<Bytes>,
    video_tx: mpsc::Sender<Bytes>,
    counters: Arc<SchedulerCounters>,
    task: JoinHandle<()>,
}

impl HostDatagramScheduler {
    #[must_use]
    pub fn spawn(conn: Connection, high_prio_cap: usize, video_cap: usize) -> Self {
        let (high_prio_tx, mut high_prio_rx) = mpsc::channel::<Bytes>(high_prio_cap.max(16));
        let (repair_tx, mut repair_rx) = mpsc::channel::<Bytes>(512);
        let (video_tx, mut video_rx) = mpsc::channel::<Bytes>(video_cap.max(16));
        let counters = Arc::new(SchedulerCounters::default());
        let counters_bg = Arc::clone(&counters);

        let task = tokio::spawn(async move {
            let mut pending_video: Option<Bytes> = None;
            let mut consec_repairs: u8 = 0;
            loop {
                if pending_video.is_none()
                    && consec_repairs >= 4
                    && let Ok(v) = video_rx.try_recv()
                {
                    pending_video = Some(v);
                }
                if let Some(shard) = pending_video.as_ref() {
                    let shard_clone = shard.clone();
                    let allow_repair = consec_repairs < 4;
                    tokio::select! {
                        biased;
                        maybe_hp = high_prio_rx.recv() => {
                            let Some(hp) = maybe_hp else { break; };
                            match conn.send_datagram_wait(hp).await {
                                Ok(()) => { counters_bg.high_prio_sent.fetch_add(1, Ordering::Relaxed); }
                                Err(_) => {
                                    counters_bg.send_errors.fetch_add(1, Ordering::Relaxed);
                                    break;
                                }
                            }
                        }
                        maybe_rep = repair_rx.recv(), if allow_repair => {
                            let Some(rep) = maybe_rep else { break; };
                            match conn.send_datagram_wait(rep).await {
                                Ok(()) => {
                                    counters_bg.repair_sent.fetch_add(1, Ordering::Relaxed);
                                    consec_repairs = consec_repairs.saturating_add(1);
                                }
                                Err(_) => {
                                    counters_bg.send_errors.fetch_add(1, Ordering::Relaxed);
                                    break;
                                }
                            }
                        }
                        res = conn.send_datagram_wait(shard_clone) => {
                            match res {
                                Ok(()) => {
                                    counters_bg.video_sent.fetch_add(1, Ordering::Relaxed);
                                    pending_video = None;
                                    consec_repairs = 0;
                                }
                                Err(_) => {
                                    counters_bg.send_errors.fetch_add(1, Ordering::Relaxed);
                                    break;
                                }
                            }
                        }
                    }
                } else {
                    tokio::select! {
                        biased;
                        maybe_hp = high_prio_rx.recv() => {
                            let Some(hp) = maybe_hp else { break; };
                            match conn.send_datagram_wait(hp).await {
                                Ok(()) => { counters_bg.high_prio_sent.fetch_add(1, Ordering::Relaxed); }
                                Err(_) => {
                                    counters_bg.send_errors.fetch_add(1, Ordering::Relaxed);
                                    break;
                                }
                            }
                        }
                        maybe_rep = repair_rx.recv() => {
                            let Some(rep) = maybe_rep else { break; };
                            match conn.send_datagram_wait(rep).await {
                                Ok(()) => {
                                    counters_bg.repair_sent.fetch_add(1, Ordering::Relaxed);
                                    consec_repairs = consec_repairs.saturating_add(1).min(4);
                                }
                                Err(_) => {
                                    counters_bg.send_errors.fetch_add(1, Ordering::Relaxed);
                                    break;
                                }
                            }
                        }
                        maybe_v = video_rx.recv() => {
                            let Some(v) = maybe_v else { break; };
                            pending_video = Some(v);
                        }
                    }
                }
            }
        });

        Self {
            high_prio_tx,
            repair_tx,
            video_tx,
            counters,
            task,
        }
    }

    #[must_use]
    pub fn high_prio_sender(&self) -> mpsc::Sender<Bytes> {
        self.high_prio_tx.clone()
    }

    #[must_use]
    pub fn repair_sender(&self) -> mpsc::Sender<Bytes> {
        self.repair_tx.clone()
    }

    #[must_use]
    pub fn video_sender(&self) -> mpsc::Sender<Bytes> {
        self.video_tx.clone()
    }

    pub fn try_send_high_prio(&self, dgram: Bytes) -> Result<(), mpsc::error::TrySendError<Bytes>> {
        self.high_prio_tx.try_send(dgram)
    }

    pub fn try_send_repair(&self, dgram: Bytes) -> Result<(), mpsc::error::TrySendError<Bytes>> {
        self.repair_tx.try_send(dgram)
    }

    pub async fn send_repair(&self, dgram: Bytes) -> Result<(), mpsc::error::SendError<Bytes>> {
        self.repair_tx.send(dgram).await
    }

    pub async fn send_video(&self, dgram: Bytes) -> Result<(), mpsc::error::SendError<Bytes>> {
        self.video_tx.send(dgram).await
    }

    #[must_use]
    pub fn stats(&self) -> HostDatagramSchedulerStats {
        HostDatagramSchedulerStats {
            high_prio_sent: self.counters.high_prio_sent.load(Ordering::Relaxed),
            repair_sent: self.counters.repair_sent.load(Ordering::Relaxed),
            video_sent: self.counters.video_sent.load(Ordering::Relaxed),
            send_errors: self.counters.send_errors.load(Ordering::Relaxed),
        }
    }

    pub fn abort(self) {
        self.task.abort();
    }
}
