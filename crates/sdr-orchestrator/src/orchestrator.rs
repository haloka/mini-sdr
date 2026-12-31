use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use sdr_wire::{PathLegDescriptor, PathLegKind};

use crate::policy::{HostLifecyclePolicy, LifecycleMode, SensitiveFieldBehavior};

pub type MonoMs = u64;
pub type ConnId = u64;

pub const HYSTERESIS_LEAD_MS: u32 = 15;
pub const HYSTERESIS_CONSECUTIVE_WINS: u8 = 3;
pub const SWITCH_COOLDOWN_MS: MonoMs = 45_000;
pub const DRAIN_MAX_MS: MonoMs = 15_000;
pub const IDLE_BACKGROUND_CLOSE_MS: MonoMs = 15_000;
pub const DIRECT_REPROBE_INITIAL_MS: MonoMs = 25_000;
pub const DIRECT_REPROBE_MAX_MS: MonoMs = 120_000;
pub const MAX_CONCURRENT_CANDIDATE_PROBES: usize = 2;
pub const UDP_RELAY_BLOCK_FALLBACK_MS: MonoMs = 1_200;
pub const CNUR_BIND_RETRANSMIT_OFFSETS_MS: [MonoMs; 4] = [0, 200, 450, 800];
pub const UDP_BLOCK_CACHE_TTL_MS: MonoMs = 300_000; // 5 min
pub const QUIC_HANDSHAKE_RESUMED_TIMEOUT_MS: MonoMs = 2_000;
pub const QUIC_HANDSHAKE_COLD_TIMEOUT_MS: MonoMs = 5_000;
pub const PROMOTE_ACK_TIMEOUT_MS: MonoMs = 5_000;
pub const MIN_RELAY_RENEW_INTERVAL_MS: MonoMs = 120_000;
pub const RENEW_LEAD_MS: MonoMs = 90_000;
pub const RENEW_RETRY_AT_REMAINING_MS: MonoMs = 60_000;
pub const RENEW_FALLBACK_AT_REMAINING_MS: MonoMs = 30_000;
pub const PASSPORT_PRE_REFRESH_LEAD_MS: MonoMs = 300_000; // 5 min

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathKind {
    Lan,
    Overlay,
    Ipv6,
    Stun,
    UdpRelay,
    WssRelay,
}

impl PathKind {
    #[must_use]
    pub const fn penalty_ms(self) -> u32 {
        match self {
            Self::Lan => 0,
            Self::Overlay => 3,
            Self::Ipv6 => 5,
            Self::Stun => 8,
            Self::UdpRelay => 25,
            Self::WssRelay => 45,
        }
    }

    #[must_use]
    pub const fn is_direct(self) -> bool {
        matches!(self, Self::Lan | Self::Overlay | Self::Ipv6 | Self::Stun)
    }

    #[must_use]
    pub const fn is_relay(self) -> bool {
        matches!(self, Self::UdpRelay | Self::WssRelay)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayRenewTerminalError {
    DailyQuotaExceeded,
    MonthlyFuseTripped,
    RcMonthlySubcapTripped,
    TierForbidden,
    PassportRevoked,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PathRedundancyMode {
    #[default]
    SinglePrimaryMbb,
    ActiveActiveDuplicate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathCandidate {
    pub conn_id: ConnId,
    pub kind: PathKind,
    pub initial_rtt_ms: u32,
    pub leg_id: u16,
    pub is_renewal_replacement: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathInput {
    LifecycleChanged(LifecycleMode),
    NetworkChanged,
    RelayLegsOffered {
        req_mono_ms: MonoMs,
        hard_expire_in_ms: MonoMs,
        legs: Vec<PathLegDescriptor>,
    },
    CnurBindStarted {
        relay_id: String,
        leg_id: u16,
    },
    UdpRelayBound {
        relay_id: String,
        leg_id: u16,
        has_1rtt_ticket: bool,
    },
    CandidateConnected(PathCandidate),
    /// Explicit MBB replacement for `secondary_active` relay leg (30m `HardExpireAt` renewal
    /// under `ActiveActiveDuplicate`): atomically swaps `secondary_active` and drains the old
    /// secondary leg WITHOUT disturbing `primary`.
    SecondaryRelayReplacementConnected {
        conn_id: ConnId,
        kind: PathKind,
        initial_rtt_ms: u32,
        hard_expire_in_ms: MonoMs,
    },
    RttSample {
        conn_id: ConnId,
        rtt_ms: u32,
    },
    ConnectionClosed {
        conn_id: ConnId,
    },
    PromoteAck {
        conn_id: ConnId,
        promote_generation: u64,
        accepted: bool,
    },
    DirectProbeFailed,
    DrainCompleted {
        conn_id: ConnId,
    },
    BackgroundGuardsChanged {
        in_flight_background_guards: u32,
    },
    RelayRenewFailed {
        terminal: Option<RelayRenewTerminalError>,
        retry_after_ms: Option<MonoMs>,
    },
    PassportRemainingMs {
        remaining_ms: MonoMs,
        is_callee: bool,
    },
    PeerRevoked {
        peer_fp_sha384: [u8; 48],
    },
    PeerDirectoryReconciled {
        active_peer_fps: Vec<[u8; 48]>,
    },
    PrimarySilentBlackholeDetected,
    Tick,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathOutput {
    CloseConnection {
        conn_id: ConnId,
        reason: &'static [u8],
    },
    StartDirectProbe {
        max_concurrent: usize,
    },
    StartRelayDial {
        prefer_udp: bool,
        relay_id: Option<String>,
    },
    StartRelayRenewal,
    RelayQuotaOrAuthTerminal {
        error: RelayRenewTerminalError,
        retry_after_ms: Option<MonoMs>,
    },
    RefreshPassport {
        reconnect_signal_ws: bool,
    },
    SendPathPromote {
        conn_id: ConnId,
        instance_nonce: [u8; 16],
        promote_generation: u64,
    },
    ActivatePrimary {
        conn_id: ConnId,
        kind: PathKind,
        promote_generation: u64,
    },
    ActivateSecondary {
        conn_id: ConnId,
        kind: PathKind,
    },
    BeginDrain {
        conn_id: ConnId,
        deadline_ms: MonoMs,
    },
    SetSideChannelSuppression {
        suppressed: bool,
    },
    DestroyAllRelaySlots,
    /// Clears all volatile queues (`early_queue`, FEC group assemblers, HARQ cache, retransmit buffers)
    /// on `SuspendedSensitive` preemption or `PeerRevoked`.
    PurgeVolatileBuffers,
    PurgePeerSessionTickets {
        peer_fp_sha384: [u8; 48],
    },
    ForceReleaseAllHidOnRevoke,
    StopAllProbes,
    StartSecondaryRelayRenewal,
}

#[derive(Clone, Debug)]
struct RttEstimator {
    recent: [u32; 3],
    len: usize,
    cursor: usize,
    ewma_q8: u32,
}

impl RttEstimator {
    fn new(initial_ms: u32) -> Self {
        let clamped = initial_ms.clamp(1, 60_000);
        Self {
            recent: [clamped; 3],
            len: 3,
            cursor: 0,
            ewma_q8: clamped.saturating_mul(256),
        }
    }

    fn observe(&mut self, sample_ms: u32) -> u32 {
        let clamped = sample_ms.clamp(1, 60_000);
        self.recent[self.cursor] = clamped;
        self.cursor = (self.cursor + 1) % 3;
        if self.len < 3 {
            self.len += 1;
        }
        let median = self.median_ms();
        let m_q8 = median.saturating_mul(256);
        self.ewma_q8 = (self.ewma_q8.saturating_mul(3).saturating_add(m_q8) + 2) / 4;
        self.smoothed_ms()
    }

    fn median_ms(&self) -> u32 {
        match self.len {
            0 => 1,
            1 => self.recent[0],
            2 => (self.recent[0].saturating_add(self.recent[1])) / 2,
            _ => {
                let mut a = self.recent;
                a.sort_unstable();
                a[1]
            }
        }
    }

    fn smoothed_ms(&self) -> u32 {
        ((self.ewma_q8 + 128) / 256).max(1)
    }
}

#[derive(Clone, Debug)]
struct TrackedConn {
    kind: PathKind,
    rtt: RttEstimator,
    consecutive_wins: u8,
    hard_expire_at_mono: Option<MonoMs>,
    renew_stage: u8,
}

impl TrackedConn {
    fn score_ms(&self) -> u32 {
        self.rtt.smoothed_ms().saturating_add(self.kind.penalty_ms())
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingPromote {
    conn_id: ConnId,
    promote_generation: u64,
    started_at_ms: MonoMs,
}

#[derive(Clone, Debug)]
struct ActiveBindTimer {
    relay_id: String,
    leg_id: u16,
    started_at_ms: MonoMs,
}

#[derive(Clone, Debug)]
struct ActiveQuicHandshakeTimer {
    relay_id: String,
    deadline_ms: MonoMs,
}

#[derive(Clone, Debug, Default)]
struct RelayNodeHealth {
    udp_blocked_until: Option<MonoMs>,
    udp_mtu_blackhole_until: Option<MonoMs>,
    consecutive_mtu_blackholes: u8,
}

#[derive(Clone, Debug)]
pub struct PathOrchestrator {
    peer_fp_sha384: [u8; 48],
    policy: Arc<dyn HostLifecyclePolicy>,
    instance_nonce: [u8; 16],
    next_promote_gen: u64,
    revoked: bool,
    lifecycle: LifecycleMode,
    redundancy_mode: PathRedundancyMode,
    idle_since_ms: Option<MonoMs>,
    in_flight_background_guards: u32,
    primary: Option<(ConnId, TrackedConn)>,
    secondary_active: Option<(ConnId, TrackedConn)>,
    candidates: BTreeMap<ConnId, TrackedConn>,
    draining: BTreeMap<ConnId, MonoMs>,
    pending_promote: Option<PendingPromote>,
    cooldown_until_ms: Option<MonoMs>,
    reprobe_backoff_ms: MonoMs,
    next_reprobe_at_ms: Option<MonoMs>,
    // CNUR 1200ms bind timer + 1222B QUIC Initial blackhole timer
    bind_timer: Option<ActiveBindTimer>,
    quic_hs_timer: Option<ActiveQuicHandshakeTimer>,
    node_health: HashMap<String, RelayNodeHealth>,
    // Monotonic-clock 30m HardExpireAt MBB renewal state
    hard_expire_at_mono: Option<MonoMs>,
    last_renew_attempt_mono: Option<MonoMs>,
    renew_stage: u8, // 0=none, 1=T-90s sent, 2=T-60s retried, 3=T-30s fallback launched
    renew_halted_until_mono: Option<MonoMs>,
    offered_legs: Vec<PathLegDescriptor>,
    outputs: VecDeque<PathOutput>,
}

impl PathOrchestrator {
    #[must_use]
    pub fn new(
        peer_fp_sha384: [u8; 48],
        instance_nonce: [u8; 16],
        policy: Arc<dyn HostLifecyclePolicy>,
    ) -> Self {
        Self {
            peer_fp_sha384,
            policy,
            instance_nonce,
            next_promote_gen: 0,
            revoked: false,
            lifecycle: LifecycleMode::Active,
            redundancy_mode: PathRedundancyMode::SinglePrimaryMbb,
            idle_since_ms: None,
            in_flight_background_guards: 0,
            primary: None,
            secondary_active: None,
            candidates: BTreeMap::new(),
            draining: BTreeMap::new(),
            pending_promote: None,
            cooldown_until_ms: None,
            reprobe_backoff_ms: DIRECT_REPROBE_INITIAL_MS,
            next_reprobe_at_ms: None,
            bind_timer: None,
            quic_hs_timer: None,
            node_health: HashMap::new(),
            hard_expire_at_mono: None,
            last_renew_attempt_mono: None,
            renew_stage: 0,
            renew_halted_until_mono: None,
            offered_legs: Vec::new(),
            outputs: VecDeque::new(),
        }
    }

    pub fn poll_output(&mut self) -> Option<PathOutput> {
        self.outputs.pop_front()
    }

    #[must_use]
    pub fn promoted_conn_id(&self) -> Option<ConnId> {
        self.primary.as_ref().map(|(id, _)| *id)
    }

    pub fn set_redundancy_mode(&mut self, mode: PathRedundancyMode) {
        self.redundancy_mode = mode;
    }

    #[must_use]
    pub fn redundancy_mode(&self) -> PathRedundancyMode {
        self.redundancy_mode
    }

    #[must_use]
    pub fn secondary_active_conn_id(&self) -> Option<ConnId> {
        self.secondary_active.as_ref().map(|(id, _)| *id)
    }

    /// Returns all currently protected active connection IDs (`[primary]` or `[primary, secondary_active]`)
    /// to pass to `SdrPeerConnectionTracker::register_with_protected`.
    #[must_use]
    pub fn protected_conn_ids(&self) -> Vec<ConnId> {
        let mut ids = Vec::with_capacity(2);
        if let Some((pid, _)) = self.primary {
            ids.push(pid);
        }
        if let Some((sid, _)) = self.secondary_active {
            ids.push(sid);
        }
        ids
    }

    /// Registers an independent `hard_expire_at_mono` on the active secondary relay leg.
    pub fn set_secondary_hard_expire_at(&mut self, expire_at_mono: MonoMs) {
        if let Some((_, ref mut sec)) = self.secondary_active {
            sec.hard_expire_at_mono = Some(expire_at_mono);
            sec.renew_stage = 0;
        }
    }

    /// Returns connection IDs for `TrafficClass::LowLatencyDuplicated` (`0x02 HID`, `0x07 Pong`, `0x09 Feedback`):
    /// mirrors across both `[primary, secondary_active]` when `ActiveActiveDuplicate` is active.
    #[must_use]
    pub fn low_latency_tx_conns(&self) -> Vec<ConnId> {
        let mut out = Vec::with_capacity(2);
        if let Some((pid, _)) = self.primary {
            out.push(pid);
        }
        if self.redundancy_mode == PathRedundancyMode::ActiveActiveDuplicate
            && let Some((sid, _)) = self.secondary_active
            && !out.contains(&sid)
        {
            out.push(sid);
        } else if let Some((_, target_id)) = self.mbb_dual_send_conns()
            && !out.contains(&target_id)
        {
            out.push(target_id);
        }
        out
    }

    /// Returns the SINGLE connection ID for `TrafficClass::BulkSingleLeg` (`0x01 Video`, `0x06 FEC`):
    /// strictly single-leg (`video_duplicated_packets == 0`!).
    #[must_use]
    pub fn video_single_tx_conn(&self) -> Option<ConnId> {
        self.primary.as_ref().map(|(id, _)| *id)
    }

    /// During Make-Before-Break promotion, returns `(primary_conn_id, target_conn_id)` so the
    /// controller mirrors HID datagrams onto both connections for zero-loss handoff.
    #[must_use]
    pub fn mbb_dual_send_conns(&self) -> Option<(ConnId, ConnId)> {
        let primary_id = self.primary.as_ref()?.0;
        let target_id = self.pending_promote?.conn_id;
        if primary_id != target_id {
            Some((primary_id, target_id))
        } else {
            None
        }
    }

    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked
    }

    #[must_use]
    pub fn is_udp_blocked(&self, relay_id: &str, now_ms: MonoMs) -> bool {
        self.node_health.get(relay_id).is_some_and(|h| {
            h.udp_blocked_until.is_some_and(|u| now_ms < u)
                || h.udp_mtu_blackhole_until.is_some_and(|u| now_ms < u)
        })
    }

    #[must_use]
    pub fn next_promote_generation_peek(&self) -> u64 {
        self.next_promote_gen
    }

    fn alloc_promote_gen(&mut self) -> u64 {
        self.next_promote_gen = self.next_promote_gen.saturating_add(1);
        self.next_promote_gen
    }

    pub fn handle_input(&mut self, now_ms: MonoMs, input: PathInput) {
        if self.revoked {
            if let PathInput::CandidateConnected(cand) = input {
                self.outputs.push_back(PathOutput::CloseConnection {
                    conn_id: cand.conn_id,
                    reason: b"peer-revoked",
                });
            }
            return;
        }

        match input {
            PathInput::PeerRevoked { peer_fp_sha384 } => {
                if peer_fp_sha384 == self.peer_fp_sha384 {
                    self.execute_revocation();
                }
            }
            PathInput::PeerDirectoryReconciled { active_peer_fps } => {
                if !active_peer_fps.contains(&self.peer_fp_sha384) {
                    self.execute_revocation();
                }
            }
            PathInput::LifecycleChanged(mode) => self.on_lifecycle_changed(now_ms, mode),
            PathInput::NetworkChanged => self.on_network_changed(now_ms),
            PathInput::RelayLegsOffered {
                req_mono_ms,
                hard_expire_in_ms,
                legs,
            } => {
                // Filter out unknown future leg kinds cleanly without failing (Seam 2).
                self.offered_legs = legs
                    .into_iter()
                    .filter(|l| l.kind != PathLegKind::Unknown)
                    .collect();
                if hard_expire_in_ms > 0 {
                    self.hard_expire_at_mono = Some(req_mono_ms.saturating_add(hard_expire_in_ms));
                    self.renew_stage = 0;
                    self.renew_halted_until_mono = None;
                }
            }
            PathInput::CnurBindStarted { relay_id, leg_id } => {
                self.bind_timer = Some(ActiveBindTimer {
                    relay_id,
                    leg_id,
                    started_at_ms: now_ms,
                });
            }
            PathInput::UdpRelayBound {
                relay_id,
                leg_id,
                has_1rtt_ticket,
            } => {
                if self
                    .bind_timer
                    .as_ref()
                    .is_some_and(|t| t.relay_id == relay_id && t.leg_id == leg_id)
                {
                    self.bind_timer = None;
                }
                let timeout = if has_1rtt_ticket {
                    QUIC_HANDSHAKE_RESUMED_TIMEOUT_MS
                } else {
                    QUIC_HANDSHAKE_COLD_TIMEOUT_MS
                };
                self.quic_hs_timer = Some(ActiveQuicHandshakeTimer {
                    relay_id,
                    deadline_ms: now_ms.saturating_add(timeout),
                });
            }
            PathInput::CandidateConnected(cand) => self.on_candidate_connected(now_ms, cand),
            PathInput::SecondaryRelayReplacementConnected {
                conn_id,
                kind,
                initial_rtt_ms,
                hard_expire_in_ms,
            } => self.on_secondary_relay_replacement_connected(
                now_ms,
                conn_id,
                kind,
                initial_rtt_ms,
                hard_expire_in_ms,
            ),
            PathInput::RttSample { conn_id, rtt_ms } => self.on_rtt_sample(now_ms, conn_id, rtt_ms),
            PathInput::ConnectionClosed { conn_id } => self.on_connection_closed(now_ms, conn_id),
            PathInput::PromoteAck {
                conn_id,
                promote_generation,
                accepted,
            } => self.on_promote_ack(now_ms, conn_id, promote_generation, accepted),
            PathInput::DirectProbeFailed => {
                if self.primary.is_none() && self.pending_promote.is_none() {
                    let prefer_udp = self
                        .offered_legs
                        .iter()
                        .find(|l| matches!(l.kind, PathLegKind::CnurV2 | PathLegKind::CnurV3))
                        .is_none_or(|l| !self.is_udp_blocked(&l.relay_id, now_ms));
                    let relay_id = self.offered_legs.first().map(|l| l.relay_id.clone());
                    self.outputs.push_back(PathOutput::StartRelayDial {
                        prefer_udp,
                        relay_id,
                    });
                }
            }
            PathInput::DrainCompleted { conn_id } => {
                self.draining.remove(&conn_id);
            }
            PathInput::BackgroundGuardsChanged {
                in_flight_background_guards,
            } => {
                self.in_flight_background_guards = in_flight_background_guards;
            }
            PathInput::RelayRenewFailed {
                terminal,
                retry_after_ms,
            } => {
                if let Some(err) = terminal {
                    let cool = retry_after_ms.unwrap_or(u64::MAX / 2);
                    self.renew_halted_until_mono = Some(now_ms.saturating_add(cool));
                    self.outputs.push_back(PathOutput::RelayQuotaOrAuthTerminal {
                        error: err,
                        retry_after_ms,
                    });
                    self.outputs.push_back(PathOutput::StartDirectProbe {
                        max_concurrent: MAX_CONCURRENT_CANDIDATE_PROBES,
                    });
                }
            }
            PathInput::PassportRemainingMs {
                remaining_ms,
                is_callee,
            } => {
                if remaining_ms < PASSPORT_PRE_REFRESH_LEAD_MS {
                    self.outputs.push_back(PathOutput::RefreshPassport {
                        reconnect_signal_ws: is_callee,
                    });
                }
            }
            PathInput::PrimarySilentBlackholeDetected => {
                // Emergency rescue using the same monotonic promote_generation allocator.
                if let Some((best_cand_id, _)) = self.best_candidate() {
                    self.start_promote(now_ms, best_cand_id);
                } else {
                    self.outputs.push_back(PathOutput::StartDirectProbe {
                        max_concurrent: MAX_CONCURRENT_CANDIDATE_PROBES,
                    });
                    self.outputs.push_back(PathOutput::StartRelayDial {
                        prefer_udp: true,
                        relay_id: None,
                    });
                }
            }
            PathInput::Tick => self.on_tick(now_ms),
        }
    }

    fn execute_revocation(&mut self) {
        self.revoked = true;
        self.bind_timer = None;
        self.quic_hs_timer = None;
        self.pending_promote = None;
        self.hard_expire_at_mono = None;
        self.outputs.push_back(PathOutput::StopAllProbes);
        self.close_all_connections(b"peer-revoked");
        self.outputs.push_back(PathOutput::DestroyAllRelaySlots);
        self.outputs.push_back(PathOutput::PurgeVolatileBuffers);
        self.outputs.push_back(PathOutput::PurgePeerSessionTickets {
            peer_fp_sha384: self.peer_fp_sha384,
        });
        self.outputs.push_back(PathOutput::ForceReleaseAllHidOnRevoke);
    }

    fn close_all_connections(&mut self, reason: &'static [u8]) {
        if let Some((id, _)) = self.primary.take() {
            self.outputs.push_back(PathOutput::CloseConnection {
                conn_id: id,
                reason,
            });
        }
        if let Some((id, _)) = self.secondary_active.take() {
            self.outputs.push_back(PathOutput::CloseConnection {
                conn_id: id,
                reason,
            });
        }
        let cand_ids: Vec<ConnId> = self.candidates.keys().copied().collect();
        self.candidates.clear();
        for id in cand_ids {
            self.outputs.push_back(PathOutput::CloseConnection {
                conn_id: id,
                reason,
            });
        }
        let drain_ids: Vec<ConnId> = self.draining.keys().copied().collect();
        self.draining.clear();
        for id in drain_ids {
            self.outputs.push_back(PathOutput::CloseConnection {
                conn_id: id,
                reason,
            });
        }
    }

    fn on_lifecycle_changed(&mut self, now_ms: MonoMs, mode: LifecycleMode) {
        self.lifecycle = mode;
        match mode {
            LifecycleMode::Active => {
                self.idle_since_ms = None;
                self.outputs.push_back(PathOutput::SetSideChannelSuppression {
                    suppressed: false,
                });
                if self.primary.is_none() {
                    self.outputs.push_back(PathOutput::StartDirectProbe {
                        max_concurrent: MAX_CONCURRENT_CANDIDATE_PROBES,
                    });
                }
            }
            LifecycleMode::IdleBackground => {
                self.idle_since_ms = Some(now_ms);
                if self.policy.close_on_idle_background() {
                    self.outputs.push_back(PathOutput::StopAllProbes);
                }
            }
            LifecycleMode::SuspendedSensitive => {
                match self.policy.sensitive_field_behavior() {
                    SensitiveFieldBehavior::CloseAllConnections => {
                        // Unconditionally preempts in_flight_background_guards, clears all timers,
                        // destroys all relay slots, and purges volatile queues.
                        self.bind_timer = None;
                        self.quic_hs_timer = None;
                        self.pending_promote = None;
                        self.hard_expire_at_mono = None;
                        self.outputs.push_back(PathOutput::StopAllProbes);
                        self.close_all_connections(b"idle");
                        self.outputs.push_back(PathOutput::DestroyAllRelaySlots);
                        self.outputs.push_back(PathOutput::PurgeVolatileBuffers);
                    }
                    SensitiveFieldBehavior::KeepTransportAliveSuppressSideChannels => {
                        // Remote control: keep video & HID alive, suppress side channels (clipboard).
                        self.outputs.push_back(PathOutput::SetSideChannelSuppression {
                            suppressed: true,
                        });
                    }
                }
            }
        }
    }

    fn on_network_changed(&mut self, _now_ms: MonoMs) {
        // Clear all cached UDP block & MTU blackhole penalties on network change.
        self.node_health.clear();
        self.bind_timer = None;
        self.quic_hs_timer = None;
        self.reprobe_backoff_ms = DIRECT_REPROBE_INITIAL_MS;
        self.outputs.push_back(PathOutput::StartDirectProbe {
            max_concurrent: MAX_CONCURRENT_CANDIDATE_PROBES,
        });
    }

    fn on_candidate_connected(&mut self, now_ms: MonoMs, cand: PathCandidate) {
        if self.lifecycle == LifecycleMode::SuspendedSensitive
            && self.policy.sensitive_field_behavior() == SensitiveFieldBehavior::CloseAllConnections
        {
            self.outputs.push_back(PathOutput::CloseConnection {
                conn_id: cand.conn_id,
                reason: b"idle",
            });
            return;
        }
        if cand.kind == PathKind::UdpRelay {
            if let Some(hs) = self.quic_hs_timer.take()
                && let Some(h) = self.node_health.get_mut(&hs.relay_id)
            {
                h.consecutive_mtu_blackholes = 0;
            }
            self.bind_timer = None;
        }

        let tracked = TrackedConn {
            kind: cand.kind,
            rtt: RttEstimator::new(cand.initial_rtt_ms),
            consecutive_wins: 0,
            hard_expire_at_mono: if cand.kind.is_relay() {
                self.hard_expire_at_mono
            } else {
                None
            },
            renew_stage: 0,
        };
        if self.redundancy_mode == PathRedundancyMode::ActiveActiveDuplicate
            && self.primary.is_some()
            && self.secondary_active.is_none()
            && !cand.is_renewal_replacement
        {
            self.secondary_active = Some((cand.conn_id, tracked));
            return;
        }
        self.candidates.insert(cand.conn_id, tracked);

        // Immediately promote if no primary exists or if this is a scheduled MBB renewal replacement.
        if (self.primary.is_none() || cand.is_renewal_replacement) && self.pending_promote.is_none()
        {
            self.start_promote(now_ms, cand.conn_id);
        }
    }

    fn on_secondary_relay_replacement_connected(
        &mut self,
        now_ms: MonoMs,
        conn_id: ConnId,
        kind: PathKind,
        initial_rtt_ms: u32,
        hard_expire_in_ms: MonoMs,
    ) {
        if self.lifecycle == LifecycleMode::SuspendedSensitive
            && self.policy.sensitive_field_behavior() == SensitiveFieldBehavior::CloseAllConnections
        {
            self.outputs.push_back(PathOutput::CloseConnection {
                conn_id,
                reason: b"idle",
            });
            return;
        }
        if kind == PathKind::UdpRelay {
            if let Some(hs) = self.quic_hs_timer.take()
                && let Some(h) = self.node_health.get_mut(&hs.relay_id)
            {
                h.consecutive_mtu_blackholes = 0;
            }
            self.bind_timer = None;
        }
        let hard_expire_at_mono = if hard_expire_in_ms > 0 {
            Some(now_ms.saturating_add(hard_expire_in_ms))
        } else if kind.is_relay() {
            self.hard_expire_at_mono
        } else {
            None
        };
        let tracked = TrackedConn {
            kind,
            rtt: RttEstimator::new(initial_rtt_ms),
            consecutive_wins: 0,
            hard_expire_at_mono,
            renew_stage: 0,
        };
        if let Some((old_sec_id, _)) = self.secondary_active.replace((conn_id, tracked))
            && old_sec_id != conn_id
        {
            let deadline = now_ms.saturating_add(DRAIN_MAX_MS);
            self.draining.insert(old_sec_id, deadline);
            self.outputs.push_back(PathOutput::BeginDrain {
                conn_id: old_sec_id,
                deadline_ms: deadline,
            });
        }
        self.outputs
            .push_back(PathOutput::ActivateSecondary { conn_id, kind });
    }

    fn on_rtt_sample(&mut self, now_ms: MonoMs, conn_id: ConnId, rtt_ms: u32) {
        if let Some((pid, ref mut pconn)) = self.primary
            && pid == conn_id
        {
            pconn.rtt.observe(rtt_ms);
            return;
        }
        let primary_score = self.primary.as_ref().map(|(_, p)| p.score_ms());
        let mut promote_candidate = None;
        if let Some(cand) = self.candidates.get_mut(&conn_id) {
            cand.rtt.observe(rtt_ms);
            if let Some(p_score) = primary_score {
                if cand.score_ms().saturating_add(HYSTERESIS_LEAD_MS) <= p_score {
                    cand.consecutive_wins = cand.consecutive_wins.saturating_add(1);
                    let in_cooldown = self.cooldown_until_ms.is_some_and(|c| now_ms < c);
                    if cand.consecutive_wins >= HYSTERESIS_CONSECUTIVE_WINS
                        && !in_cooldown
                        && self.pending_promote.is_none()
                    {
                        promote_candidate = Some(conn_id);
                    }
                } else {
                    cand.consecutive_wins = 0;
                }
            }
        }
        if let Some(cid) = promote_candidate {
            self.start_promote(now_ms, cid);
        }
    }

    fn start_promote(&mut self, now_ms: MonoMs, conn_id: ConnId) {
        let promote_gen = self.alloc_promote_gen();
        self.pending_promote = Some(PendingPromote {
            conn_id,
            promote_generation: promote_gen,
            started_at_ms: now_ms,
        });
        self.outputs.push_back(PathOutput::SendPathPromote {
            conn_id,
            instance_nonce: self.instance_nonce,
            promote_generation: promote_gen,
        });
    }

    fn on_promote_ack(
        &mut self,
        now_ms: MonoMs,
        conn_id: ConnId,
        promote_generation: u64,
        accepted: bool,
    ) {
        let Some(pending) = self.pending_promote else {
            return;
        };
        if pending.conn_id != conn_id || pending.promote_generation != promote_generation {
            return;
        }
        self.pending_promote = None;
        if !accepted {
            self.candidates.remove(&conn_id);
            self.outputs.push_back(PathOutput::CloseConnection {
                conn_id,
                reason: b"promote-rejected",
            });
            return;
        }
        let Some(new_primary) = self.candidates.remove(&conn_id) else {
            return;
        };
        let new_kind = new_primary.kind;
        if let Some((old_id, _)) = self.primary.replace((conn_id, new_primary))
            && old_id != conn_id
        {
            let deadline = now_ms.saturating_add(DRAIN_MAX_MS);
            self.draining.insert(old_id, deadline);
            self.outputs.push_back(PathOutput::BeginDrain {
                conn_id: old_id,
                deadline_ms: deadline,
            });
        }
        self.cooldown_until_ms = Some(now_ms.saturating_add(SWITCH_COOLDOWN_MS));
        if new_kind.is_relay() {
            self.next_reprobe_at_ms = Some(now_ms.saturating_add(self.reprobe_backoff_ms));
        } else {
            self.next_reprobe_at_ms = None;
            self.hard_expire_at_mono = None;
            self.renew_stage = 0;
        }
        self.outputs.push_back(PathOutput::ActivatePrimary {
            conn_id,
            kind: new_kind,
            promote_generation,
        });
    }

    fn on_connection_closed(&mut self, now_ms: MonoMs, conn_id: ConnId) {
        self.draining.remove(&conn_id);
        self.candidates.remove(&conn_id);
        if self
            .pending_promote
            .is_some_and(|p| p.conn_id == conn_id)
        {
            self.pending_promote = None;
        }
        if self
            .secondary_active
            .as_ref()
            .is_some_and(|(id, _)| *id == conn_id)
        {
            self.secondary_active = None;
        }
        if self.primary.as_ref().is_some_and(|(id, _)| *id == conn_id) {
            self.primary = None;
            if let Some((sec_id, sec_conn)) = self.secondary_active.take() {
                // Instant promotion of active secondary leg on primary loss: migrate its
                // `hard_expire_at_mono`/`renew_stage` and schedule direct re-probing if relay!
                let promote_gen = self.alloc_promote_gen();
                let kind = sec_conn.kind;
                self.hard_expire_at_mono = sec_conn.hard_expire_at_mono;
                self.renew_stage = sec_conn.renew_stage;
                if kind.is_relay() {
                    self.next_reprobe_at_ms = Some(now_ms.saturating_add(self.reprobe_backoff_ms));
                } else {
                    self.next_reprobe_at_ms = None;
                }
                self.primary = Some((sec_id, sec_conn));
                self.outputs.push_back(PathOutput::ActivatePrimary {
                    conn_id: sec_id,
                    kind,
                    promote_generation: promote_gen,
                });
            } else if let Some((best_id, _)) = self.best_candidate() {
                self.start_promote(now_ms, best_id);
            } else {
                self.outputs.push_back(PathOutput::StartDirectProbe {
                    max_concurrent: MAX_CONCURRENT_CANDIDATE_PROBES,
                });
            }
        }
    }

    fn best_candidate(&self) -> Option<(ConnId, u32)> {
        self.candidates
            .iter()
            .map(|(&id, c)| (id, c.score_ms()))
            .min_by_key(|&(_, score)| score)
    }

    fn on_tick(&mut self, now_ms: MonoMs) {
        // 1. 1200 ms CNUR BIND_REQ -> BIND_ACK block detection
        if let Some(ref bt) = self.bind_timer
            && now_ms.saturating_sub(bt.started_at_ms) >= UDP_RELAY_BLOCK_FALLBACK_MS
        {
            let relay_id = bt.relay_id.clone();
            self.bind_timer = None;
            let entry = self.node_health.entry(relay_id.clone()).or_default();
            entry.udp_blocked_until = Some(now_ms.saturating_add(UDP_BLOCK_CACHE_TTL_MS));
            self.outputs.push_back(PathOutput::StartRelayDial {
                prefer_udp: false,
                relay_id: Some(relay_id),
            });
        }

        // 2. 86B BIND_ACK succeeded, but 1222B QUIC Initial blackholed -> parallel WSS rescue
        if let Some(ref hs) = self.quic_hs_timer
            && now_ms >= hs.deadline_ms
        {
            let relay_id = hs.relay_id.clone();
            self.quic_hs_timer = None;
            let entry = self.node_health.entry(relay_id.clone()).or_default();
            entry.consecutive_mtu_blackholes = entry.consecutive_mtu_blackholes.saturating_add(1);
            if entry.consecutive_mtu_blackholes >= 2 {
                entry.udp_mtu_blackhole_until = Some(now_ms.saturating_add(UDP_BLOCK_CACHE_TTL_MS));
            }
            self.outputs.push_back(PathOutput::StartRelayDial {
                prefer_udp: false,
                relay_id: Some(relay_id),
            });
        }

        // 3. Pending promote timeout
        if let Some(pending) = self.pending_promote
            && now_ms.saturating_sub(pending.started_at_ms) >= PROMOTE_ACK_TIMEOUT_MS
        {
            self.pending_promote = None;
            self.candidates.remove(&pending.conn_id);
            self.outputs.push_back(PathOutput::CloseConnection {
                conn_id: pending.conn_id,
                reason: b"promote-timeout",
            });
        }

        // 4. Draining connection deadline
        let expired_drains: Vec<ConnId> = self
            .draining
            .iter()
            .filter_map(|(&id, &deadline)| (now_ms >= deadline).then_some(id))
            .collect();
        for id in expired_drains {
            self.draining.remove(&id);
            self.outputs.push_back(PathOutput::CloseConnection {
                conn_id: id,
                reason: b"path-upgraded",
            });
        }

        // 5. Monotonic-clock 30m HardExpireAt MBB renewal (T-90s, T-60s retry, T-30s parallel fallback)
        if let Some(exp) = self.hard_expire_at_mono
            && self.primary.as_ref().is_some_and(|(_, p)| p.kind.is_relay())
        {
            let halted = self
                .renew_halted_until_mono
                .is_some_and(|until| now_ms < until);
            if !halted {
                let remaining = exp.saturating_sub(now_ms);
                let interval_ok = self.last_renew_attempt_mono.is_none_or(|last| {
                    now_ms.saturating_sub(last) >= MIN_RELAY_RENEW_INTERVAL_MS
                });
                if self.renew_stage == 0 && remaining <= RENEW_LEAD_MS && interval_ok {
                    self.renew_stage = 1;
                    self.last_renew_attempt_mono = Some(now_ms);
                    self.outputs.push_back(PathOutput::StartRelayRenewal);
                } else if self.renew_stage == 1 && remaining <= RENEW_RETRY_AT_REMAINING_MS {
                    self.renew_stage = 2;
                    self.outputs.push_back(PathOutput::StartRelayRenewal);
                } else if self.renew_stage <= 2 && remaining <= RENEW_FALLBACK_AT_REMAINING_MS {
                    self.renew_stage = 3;
                    self.outputs.push_back(PathOutput::StartDirectProbe {
                        max_concurrent: MAX_CONCURRENT_CANDIDATE_PROBES,
                    });
                    self.outputs.push_back(PathOutput::StartRelayDial {
                        prefer_udp: false,
                        relay_id: None,
                    });
                }
            }
        }

        // 5b. Independent secondary active relay leg 30m HardExpireAt MBB renewal:
        //     Ensures Wi-Fi primary + CNUR v3 secondary active-active topology renews the relay leg on time!
        if let Some((_, ref mut sec)) = self.secondary_active
            && sec.kind.is_relay()
            && let Some(sec_exp) = sec.hard_expire_at_mono
        {
            let halted = self
                .renew_halted_until_mono
                .is_some_and(|until| now_ms < until);
            if !halted {
                let remaining = sec_exp.saturating_sub(now_ms);
                if sec.renew_stage == 0 && remaining <= RENEW_LEAD_MS {
                    sec.renew_stage = 1;
                    self.outputs.push_back(PathOutput::StartSecondaryRelayRenewal);
                } else if sec.renew_stage == 1 && remaining <= RENEW_RETRY_AT_REMAINING_MS {
                    sec.renew_stage = 2;
                    self.outputs.push_back(PathOutput::StartSecondaryRelayRenewal);
                } else if sec.renew_stage <= 2 && remaining <= RENEW_FALLBACK_AT_REMAINING_MS {
                    sec.renew_stage = 3;
                    self.outputs.push_back(PathOutput::StartSecondaryRelayRenewal);
                }
            }
        }

        // 6. Idle background teardown (only if policy closes on idle & no background guards)
        if self.lifecycle == LifecycleMode::IdleBackground
            && self.policy.close_on_idle_background()
            && self.in_flight_background_guards == 0
            && let Some(since) = self.idle_since_ms
            && now_ms.saturating_sub(since) >= IDLE_BACKGROUND_CLOSE_MS
        {
            self.close_all_connections(b"idle");
        }

        // 7. Relay-state silent direct re-probe backoff
        if let Some(next_at) = self.next_reprobe_at_ms
            && now_ms >= next_at
            && self.lifecycle == LifecycleMode::Active
            && self.primary.as_ref().is_some_and(|(_, p)| p.kind.is_relay())
        {
            self.reprobe_backoff_ms = (self.reprobe_backoff_ms.saturating_mul(2))
                .min(DIRECT_REPROBE_MAX_MS);
            self.next_reprobe_at_ms = Some(now_ms.saturating_add(self.reprobe_backoff_ms));
            self.outputs.push_back(PathOutput::StartDirectProbe {
                max_concurrent: MAX_CONCURRENT_CANDIDATE_PROBES,
            });
        }
    }
}
