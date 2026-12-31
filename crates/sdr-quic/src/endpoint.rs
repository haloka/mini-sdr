use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn::{AsyncUdpSocket, ClientConfig, Connection, Endpoint, ServerConfig, TokioRuntime};
use sdr_crypto::{
    AppAlpnNamespace, Cnsa2StrictProfile, CryptoError, CryptoProfile, CryptoProfileId,
    DeviceIdentity, MLDSA87_PUBKEY_BYTES, MINISDR_NEUTRAL_SNI, MultiProfileServerOptions,
    PairedPeerRecord, PeerAuth, PeerPublicKey, PeerSessionStorePool, PinnedOnlySessionStorage,
    SHA384_BYTES, TrustPolicy, UnifiedTrustState, build_multi_profile_server_crypto,
    build_profile_client_quic_crypto, verify_multi_profile_client_post_handshake,
    verify_multi_profile_server_post_handshake,
};
use sdr_orchestrator::ConnId;
use sdr_udp_relay::{RelayMuxSlotRegistry, compute_cnur_v3_initial_rtt};
use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc};
use tokio::task::JoinHandle;

use crate::bbr::SdrBbrSharedState;
use crate::profile::{
    DEFAULT_KEEP_ALIVE, SdrEndpointRole, SdrTransportProfile, build_endpoint_config,
    build_transport_config, build_transport_config_with_options, classify_peer_profile,
};

pub const MAX_CONNS_PER_PEER: usize = 4;
/// Bounded concurrent in-flight QUIC handshakes accepted by `SdrQuicServer` (prevents 1-packet
/// 30 s head-of-line DoS and multi-leg PQC blackhole deadlock).
pub const MAX_CONCURRENT_HANDSHAKES: usize = 64;
/// Explicit cold QUIC handshake timeout (`QUIC_HANDSHAKE_COLD_TIMEOUT_MS`).
pub const SERVER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const ACCEPTED_CHANNEL_CAPACITY: usize = 64;

#[derive(Debug, Error)]
pub enum SdrQuicError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("IO error: {0}")]
    Io(#[from] io::Error),
    #[error("QUIC connect error: {0}")]
    Connect(String),
    #[error("QUIC connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),
}

pub struct AcceptedSdrPeer {
    pub conn: Connection,
    pub peer_pubkey: [u8; MLDSA87_PUBKEY_BYTES],
    pub profile: SdrTransportProfile,
    pub bbr_shared: Option<Arc<SdrBbrSharedState>>,
    pub auth: PeerAuth,
}

/// Multi-profile accepted peer returned by [`SdrMultiProfileQuicServer`]`).
/// `PeerAuth::Quarantined` is strictly permitted ONLY when `negotiated_profile == Cnsa2Strict`.
pub struct AcceptedMultiProfilePeer {
    pub conn: Connection,
    pub negotiated_profile: CryptoProfileId,
    pub canonical_fp_sha384: [u8; SHA384_BYTES],
    pub peer_pubkey: PeerPublicKey,
    pub profile: SdrTransportProfile,
    pub bbr_shared: Option<Arc<SdrBbrSharedState>>,
    pub auth: PeerAuth,
}

type PeerConnMap = HashMap<[u8; SHA384_BYTES], Vec<(ConnId, Connection)>>;

/// Enforces `MAX_CONNS_PER_PEER = 4` while protecting all active legs (primary + secondary in
/// `ActiveActiveDuplicate`, or primary + MBB replacement) from eviction.
#[derive(Default, Debug)]
pub struct SdrPeerConnectionTracker {
    conns: Mutex<PeerConnMap>,
}

impl SdrPeerConnectionTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &self,
        peer_fp: [u8; SHA384_BYTES],
        conn_id: ConnId,
        conn: Connection,
        promoted_conn_id: Option<ConnId>,
    ) {
        let protected: Vec<ConnId> = promoted_conn_id.into_iter().collect();
        self.register_with_protected(peer_fp, conn_id, conn, &protected);
    }

    pub fn register_with_protected(
        &self,
        peer_fp: [u8; SHA384_BYTES],
        conn_id: ConnId,
        conn: Connection,
        protected_conn_ids: &[ConnId],
    ) {
        let Ok(mut map) = self.conns.lock() else {
            return;
        };
        let list = map.entry(peer_fp).or_default();
        list.retain(|(_, c)| c.close_reason().is_none());
        while list.len() >= MAX_CONNS_PER_PEER {
            let evict_idx = list
                .iter()
                .position(|(id, _)| !protected_conn_ids.contains(id))
                .unwrap_or(0);
            let (_, old) = list.remove(evict_idx);
            old.close(0u32.into(), b"peer-conn-cap");
        }
        list.push((conn_id, conn));
    }

    pub fn revoke_peer(&self, peer_fp: &[u8; SHA384_BYTES]) {
        if let Ok(mut map) = self.conns.lock()
            && let Some(list) = map.remove(peer_fp)
        {
            for (_, c) in list {
                c.close(1u32.into(), b"peer-revoked");
            }
        }
    }
}

/// Server endpoint that runs a bounded-concurrency background accept loop (`MAX_CONCURRENT_HANDSHAKES`,
/// `SERVER_HANDSHAKE_TIMEOUT`), classifies each incoming connection via `RelayMuxSlotRegistry` and
/// `incoming.accept_with(per_conn_cfg)` — NEVER calls `Connecting::into_0rtt()` (zero 0.5-RTT) —
/// and enforces strict `PeerAuth::Pinned` isolation on default [`Self::accept`].
pub struct SdrQuicServer {
    endpoint: Endpoint,
    accepted_rx: AsyncMutex<mpsc::Receiver<AcceptedSdrPeer>>,
    accept_task: JoinHandle<()>,
    shutdown: Arc<AtomicBool>,
}

impl SdrQuicServer {
    #[allow(clippy::too_many_arguments)]
    pub fn bind_on_socket(
        socket: Arc<dyn AsyncUdpSocket>,
        identity: &DeviceIdentity,
        trust: TrustPolicy,
        session_store: Arc<PinnedOnlySessionStorage>,
        ns: AppAlpnNamespace,
        registry: RelayMuxSlotRegistry,
        relay_leg_cap_bps: u64,
        relay_leg_burst_bytes: u64,
        forced_profile: Option<SdrTransportProfile>,
    ) -> Result<Self, SdrQuicError> {
        let profile = Cnsa2StrictProfile;
        let server_crypto: Arc<dyn quinn::crypto::ServerConfig> =
            Arc::new(profile.build_server_quic_crypto(
                identity,
                trust.clone(),
                session_store,
                ns,
            )?);
        let default_profile = forced_profile.unwrap_or(SdrTransportProfile::DirectLan);
        let (default_transport, _) = build_transport_config(default_profile, None);
        let mut default_srv_cfg = ServerConfig::with_crypto(Arc::clone(&server_crypto));
        default_srv_cfg.transport_config(default_transport);

        let endpoint = Endpoint::new_with_abstract_socket(
            build_endpoint_config(),
            Some(default_srv_cfg),
            socket,
            Arc::new(TokioRuntime),
        )?;

        let (accepted_tx, accepted_rx) = mpsc::channel(ACCEPTED_CHANNEL_CAPACITY);
        let shutdown = Arc::new(AtomicBool::new(false));
        let handshake_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));

        let endpoint_bg = endpoint.clone();
        let shutdown_bg = Arc::clone(&shutdown);
        let accept_task = tokio::spawn(async move {
            loop {
                if shutdown_bg.load(Ordering::Acquire) {
                    break;
                }
                let Some(incoming) = endpoint_bg.accept().await else {
                    break;
                };
                if shutdown_bg.load(Ordering::Acquire) {
                    incoming.refuse();
                    break;
                }
                let Ok(sem_permit) = Arc::clone(&handshake_sem).try_acquire_owned() else {
                    if incoming.may_retry() {
                        let _ = incoming.retry();
                    } else {
                        incoming.refuse();
                    }
                    continue;
                };
                let remote = incoming.remote_address();
                let chosen_profile = forced_profile.unwrap_or_else(|| {
                    classify_peer_profile(
                        remote,
                        &registry,
                        relay_leg_cap_bps,
                        relay_leg_burst_bytes,
                    )
                });
                let (transport_cfg, bbr_shared) = build_transport_config(chosen_profile, None);
                let mut per_conn_cfg = ServerConfig::with_crypto(Arc::clone(&server_crypto));
                per_conn_cfg.transport_config(transport_cfg);

                let trust_task = trust.clone();
                let tx_task = accepted_tx.clone();
                let shutdown_task = Arc::clone(&shutdown_bg);

                tokio::spawn(async move {
                    let _sem = sem_permit;
                    // STRICTLY NEVER call `Connecting::into_0rtt()` on the server (prevents 0.5-RTT before client mTLS).
                    let Ok(connecting) = incoming.accept_with(Arc::new(per_conn_cfg)) else {
                        return;
                    };
                    let Ok(Ok(conn)) =
                        tokio::time::timeout(SERVER_HANDSHAKE_TIMEOUT, connecting).await
                    else {
                        return;
                    };
                    if shutdown_task.load(Ordering::Acquire) {
                        conn.close(0u32.into(), b"server-close");
                        return;
                    }
                    let crypto_profile = Cnsa2StrictProfile;
                    let (peer_pubkey, auth) = match crypto_profile
                        .verify_post_handshake_with_auth(&conn, ns, &trust_task, None)
                    {
                        Ok(res) => res,
                        Err(_) => {
                            conn.close(1u32.into(), b"post-handshake-reject");
                            return;
                        }
                    };
                    let peer = AcceptedSdrPeer {
                        conn,
                        peer_pubkey,
                        profile: chosen_profile,
                        bbr_shared,
                        auth,
                    };
                    if let Err(err) = tx_task.try_send(peer) {
                        let rejected = err.into_inner();
                        rejected.conn.close(1u32.into(), b"accept-queue-full");
                    }
                });
            }
        });

        Ok(Self {
            endpoint,
            accepted_rx: AsyncMutex::new(accepted_rx),
            accept_task,
            shutdown,
        })
    }

    /// Binds a single-port multi-profile QUIC server (`AlpnRoutingQuicServerConfig`) supporting
    /// `Cnsa2Strict` + `HybridBalanced` (+ opt-in `ClassicFast`) with symmetric server-side Karn
    /// `initial_rtt` injection via `Incoming::accept_with` and `SdrEndpointRole::HostServer` (`18 KiB`).
    #[allow(clippy::too_many_arguments)]
    pub fn bind_multi_profile_on_socket(
        socket: Arc<dyn AsyncUdpSocket>,
        identity: &DeviceIdentity,
        trust: Arc<Mutex<UnifiedTrustState>>,
        server_opts: MultiProfileServerOptions,
        registry: RelayMuxSlotRegistry,
        relay_leg_cap_bps: u64,
        relay_leg_burst_bytes: u64,
        forced_profile: Option<SdrTransportProfile>,
        region_rtt_hint_ms: u64,
    ) -> Result<SdrMultiProfileQuicServer, SdrQuicError> {
        SdrMultiProfileQuicServer::bind_on_socket(
            socket,
            identity,
            trust,
            server_opts,
            registry,
            relay_leg_cap_bps,
            relay_leg_burst_bytes,
            forced_profile,
            region_rtt_hint_ms,
        )
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Accepts the next completed mutual-mTLS **`PeerAuth::Pinned`** connection.
    /// Quarantined pairing peers are strictly rejected and closed here (releasing their
    /// `QuarantinePermit` immediately) so remote-control callers can never accidentally admit
    /// unpinned or freshly revoked peers during an open pairing window.
    pub async fn accept(&self) -> Result<Option<AcceptedSdrPeer>, SdrQuicError> {
        let mut rx = self.accepted_rx.lock().await;
        while let Some(peer) = rx.recv().await {
            if matches!(peer.auth, PeerAuth::Pinned) {
                return Ok(Some(peer));
            }
            peer.conn.close(1u32.into(), b"quarantined-peer-rejected");
        }
        Ok(None)
    }

    /// Explicitly accepts both `PeerAuth::Pinned` and `PeerAuth::Quarantined` pairing connections
    /// (bounded by `MAX_QUARANTINED_CONNECTIONS` with RAII `QuarantinePermit`).
    pub async fn accept_including_quarantined(
        &self,
    ) -> Result<Option<AcceptedSdrPeer>, SdrQuicError> {
        let mut rx = self.accepted_rx.lock().await;
        Ok(rx.recv().await)
    }

    pub fn close(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.endpoint.close(0u32.into(), b"server-close");
        self.accept_task.abort();
    }
}

impl Drop for SdrQuicServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.accept_task.abort();
        self.endpoint.close(0u32.into(), b"server-drop");
    }
}

/// Multi-profile single-port QUIC server using `AlpnRoutingQuicServerConfig`(5)`),
/// `SdrEndpointRole::HostServer` (`18 KiB` datagram buffer), and per-connection Karn-filtered
/// `initial_rtt` injection via `Incoming::accept_with``).
/// Strictly NEVER calls `Connecting::into_0rtt()` (zero 0.5-RTT).
pub struct SdrMultiProfileQuicServer {
    endpoint: Endpoint,
    accepted_rx: AsyncMutex<mpsc::Receiver<AcceptedMultiProfilePeer>>,
    accept_task: JoinHandle<()>,
    shutdown: Arc<AtomicBool>,
}

impl SdrMultiProfileQuicServer {
    #[allow(clippy::too_many_arguments)]
    pub fn bind_on_socket(
        socket: Arc<dyn AsyncUdpSocket>,
        identity: &DeviceIdentity,
        trust: Arc<Mutex<UnifiedTrustState>>,
        server_opts: MultiProfileServerOptions,
        registry: RelayMuxSlotRegistry,
        relay_leg_cap_bps: u64,
        relay_leg_burst_bytes: u64,
        forced_profile: Option<SdrTransportProfile>,
        region_rtt_hint_ms: u64,
    ) -> Result<Self, SdrQuicError> {
        let server_crypto: Arc<dyn quinn::crypto::ServerConfig> =
            build_multi_profile_server_crypto(identity, Arc::clone(&trust), &server_opts)?;
        let default_profile = forced_profile.unwrap_or(SdrTransportProfile::DirectLan);
        let (default_transport, _) = build_transport_config_with_options(
            default_profile,
            None,
            SdrEndpointRole::HostServer,
            None,
        );
        let mut default_srv_cfg = ServerConfig::with_crypto(Arc::clone(&server_crypto));
        default_srv_cfg.transport_config(default_transport);

        let endpoint = Endpoint::new_with_abstract_socket(
            build_endpoint_config(),
            Some(default_srv_cfg),
            socket,
            Arc::new(TokioRuntime),
        )?;

        let (accepted_tx, accepted_rx) = mpsc::channel(ACCEPTED_CHANNEL_CAPACITY);
        let shutdown = Arc::new(AtomicBool::new(false));
        let handshake_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));

        let endpoint_bg = endpoint.clone();
        let shutdown_bg = Arc::clone(&shutdown);
        let allowed_namespaces = server_opts.namespaces.clone();
        let classic_policy = server_opts.classic_fast_policy;

        let accept_task = tokio::spawn(async move {
            loop {
                if shutdown_bg.load(Ordering::Acquire) {
                    break;
                }
                let Some(incoming) = endpoint_bg.accept().await else {
                    break;
                };
                if shutdown_bg.load(Ordering::Acquire) {
                    incoming.refuse();
                    break;
                }
                let Ok(sem_permit) = Arc::clone(&handshake_sem).try_acquire_owned() else {
                    if incoming.may_retry() {
                        let _ = incoming.retry();
                    } else {
                        incoming.refuse();
                    }
                    continue;
                };
                let remote = incoming.remote_address();
                let is_relay = registry.is_registered_relay_slot(remote);
                let chosen_profile = forced_profile.unwrap_or_else(|| {
                    classify_peer_profile(
                        remote,
                        &registry,
                        relay_leg_cap_bps,
                        relay_leg_burst_bytes,
                    )
                });
                let initial_rtt_override = if is_relay {
                    Some(compute_cnur_v3_initial_rtt(
                        registry.slot_rtt_hint(remote),
                        region_rtt_hint_ms,
                    ))
                } else {
                    None
                };
                let (transport_cfg, bbr_shared) = build_transport_config_with_options(
                    chosen_profile,
                    None,
                    SdrEndpointRole::HostServer,
                    initial_rtt_override,
                );
                let mut per_conn_cfg = ServerConfig::with_crypto(Arc::clone(&server_crypto));
                per_conn_cfg.transport_config(transport_cfg);

                let trust_task = Arc::clone(&trust);
                let tx_task = accepted_tx.clone();
                let shutdown_task = Arc::clone(&shutdown_bg);
                let ns_task = allowed_namespaces.clone();

                tokio::spawn(async move {
                    let _sem = sem_permit;
                    // STRICTLY NEVER call `Connecting::into_0rtt()` on server!
                    let Ok(connecting) = incoming.accept_with(Arc::new(per_conn_cfg)) else {
                        return;
                    };
                    let Ok(Ok(conn)) =
                        tokio::time::timeout(SERVER_HANDSHAKE_TIMEOUT, connecting).await
                    else {
                        return;
                    };
                    if shutdown_task.load(Ordering::Acquire) {
                        conn.close(0u32.into(), b"server-close");
                        return;
                    }
                    let (negotiated_profile, canonical_fp_sha384, peer_pubkey, auth) =
                        match verify_multi_profile_server_post_handshake(
                            &conn,
                            &ns_task,
                            classic_policy,
                            &trust_task,
                        ) {
                            Ok(res) => res,
                            Err(_) => {
                                conn.close(1u32.into(), b"post-handshake-reject");
                                return;
                            }
                        };
                    let peer = AcceptedMultiProfilePeer {
                        conn,
                        negotiated_profile,
                        canonical_fp_sha384,
                        peer_pubkey,
                        profile: chosen_profile,
                        bbr_shared,
                        auth,
                    };
                    if let Err(err) = tx_task.try_send(peer) {
                        let rejected = err.into_inner();
                        rejected.conn.close(1u32.into(), b"accept-queue-full");
                    }
                });
            }
        });

        Ok(Self {
            endpoint,
            accepted_rx: AsyncMutex::new(accepted_rx),
            accept_task,
            shutdown,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub async fn accept(&self) -> Result<Option<AcceptedMultiProfilePeer>, SdrQuicError> {
        let mut rx = self.accepted_rx.lock().await;
        while let Some(peer) = rx.recv().await {
            if matches!(peer.auth, PeerAuth::Pinned) {
                return Ok(Some(peer));
            }
            peer.conn.close(1u32.into(), b"quarantined-peer-rejected");
        }
        Ok(None)
    }

    pub async fn accept_including_quarantined(
        &self,
    ) -> Result<Option<AcceptedMultiProfilePeer>, SdrQuicError> {
        let mut rx = self.accepted_rx.lock().await;
        Ok(rx.recv().await)
    }

    pub fn close(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.endpoint.close(0u32.into(), b"server-close");
        self.accept_task.abort();
    }
}

impl Drop for SdrMultiProfileQuicServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.accept_task.abort();
        self.endpoint.close(0u32.into(), b"server-drop");
    }
}

/// Client endpoint enforcing zero 0-RTT, mandatory target fingerprint, and per-path transport tuning.
pub struct SdrQuicClient {
    endpoint: Endpoint,
    session_pool: PeerSessionStorePool,
    ns: AppAlpnNamespace,
}

impl SdrQuicClient {
    pub fn on_socket(
        socket: Arc<dyn AsyncUdpSocket>,
        session_pool: PeerSessionStorePool,
        ns: AppAlpnNamespace,
    ) -> Result<Self, SdrQuicError> {
        let endpoint = Endpoint::new_with_abstract_socket(
            build_endpoint_config(),
            None,
            socket,
            Arc::new(TokioRuntime),
        )?;
        Ok(Self {
            endpoint,
            session_pool,
            ns,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        &self,
        remote_addr: SocketAddr,
        identity: &DeviceIdentity,
        target_pubkey: &[u8; MLDSA87_PUBKEY_BYTES],
        target_fp_sha384: &[u8; SHA384_BYTES],
        profile: SdrTransportProfile,
    ) -> Result<(Connection, Option<Arc<SdrBbrSharedState>>), SdrQuicError> {
        let crypto_profile = Cnsa2StrictProfile;
        let client_crypto = crypto_profile.build_client_quic_crypto(
            identity,
            target_pubkey,
            target_fp_sha384,
            self.session_pool.resumption_for_peer(target_fp_sha384),
            self.ns,
        )?;
        let (transport_cfg, bbr_shared) = build_transport_config(profile, Some(DEFAULT_KEEP_ALIVE));
        let mut client_cfg = ClientConfig::new(Arc::new(client_crypto));
        client_cfg.transport_config(transport_cfg);

        let connecting = self
            .endpoint
            .connect_with(client_cfg, remote_addr, MINISDR_NEUTRAL_SNI)
            .map_err(|e| SdrQuicError::Connect(e.to_string()))?;

        // Enforce 0-RTT is never usable on outgoing connections.
        let connecting = match connecting.into_0rtt() {
            Ok(_) => {
                return Err(SdrQuicError::Connect(
                    "0-RTT unexpectedly enabled despite global ban".to_owned(),
                ));
            }
            Err(c) => c,
        };
        let conn = connecting.await?;

        let live_trust = TrustPolicy::PinnedPubkeys(vec![*target_pubkey]);
        if let Err(e) = crypto_profile.verify_post_handshake(
            &conn,
            self.ns,
            &live_trust,
            Some(target_fp_sha384),
        ) {
            conn.close(1u32.into(), b"post-handshake-reject");
            return Err(SdrQuicError::Crypto(e));
        }

        Ok((conn, bbr_shared))
    }

    /// Multi-profile outgoing connect with optional Karn-calibrated `initial_rtt` override
    ///. Globally enforces zero 0-RTT across all 3 `CryptoProfileId` tiers.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_profile_and_initial_rtt(
        &self,
        remote_addr: SocketAddr,
        identity: &DeviceIdentity,
        target_record: &PairedPeerRecord,
        crypto_profile: CryptoProfileId,
        transport_profile: SdrTransportProfile,
        initial_rtt_override: Option<Duration>,
    ) -> Result<(Connection, Option<Arc<SdrBbrSharedState>>), SdrQuicError> {
        let client_crypto = build_profile_client_quic_crypto(
            crypto_profile,
            identity,
            target_record,
            self.session_pool.resumption_for_peer_profile(
                &target_record.canonical_fp_sha384,
                crypto_profile,
            ),
            self.ns,
        )?;
        let (transport_cfg, bbr_shared) = build_transport_config_with_options(
            transport_profile,
            Some(DEFAULT_KEEP_ALIVE),
            SdrEndpointRole::ControllerClient,
            initial_rtt_override,
        );
        let mut client_cfg = ClientConfig::new(client_crypto);
        client_cfg.transport_config(transport_cfg);

        let connecting = self
            .endpoint
            .connect_with(client_cfg, remote_addr, MINISDR_NEUTRAL_SNI)
            .map_err(|e| SdrQuicError::Connect(e.to_string()))?;

        let connecting = match connecting.into_0rtt() {
            Ok(_) => {
                return Err(SdrQuicError::Connect(
                    "0-RTT unexpectedly enabled despite global ban".to_owned(),
                ));
            }
            Err(c) => c,
        };
        let conn = connecting.await?;

        if let Err(e) = verify_multi_profile_client_post_handshake(
            &conn,
            crypto_profile,
            self.ns,
            target_record,
        ) {
            conn.close(1u32.into(), b"post-handshake-reject");
            return Err(SdrQuicError::Crypto(e));
        }

        Ok((conn, bbr_shared))
    }

    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"client-close");
    }

    pub async fn wait_idle(&self) {
        self.endpoint.wait_idle().await;
    }

    #[must_use]
    pub fn session_pool(&self) -> &PeerSessionStorePool {
        &self.session_pool
    }
}
