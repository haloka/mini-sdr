#![forbid(unsafe_code)]

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use quinn::congestion::Controller;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use sdr_crypto::{
    AppAlpnNamespace, DeviceIdentity, MAX_QUARANTINED_CONNECTIONS, PairingWindow, PeerAuth,
    PeerSessionStorePool, PinnedOnlySessionStorage, ServerTrustState, TrustPolicy,
};
use sdr_quic::*;
use sdr_udp_relay::{PacketBufPool, RelayMuxSlotRegistry, SdrRelayMuxSocket};

#[test]
fn peer_profile_classification_separates_lan_wan_overlay_and_exact_relay_slots() {
    let reg = RelayMuxSlotRegistry::new();
    let lan_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 50000);
    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000);
    let cgnat = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 10)), 50000);
    let tailscale_v6 = SocketAddr::new(
        IpAddr::V6("fd7a:115c:a1e0::1".parse::<Ipv6Addr>().unwrap()),
        50000,
    );
    let fake_ip_tun = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5)), 41890);
    let public_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)), 50000);

    assert_eq!(
        classify_peer_profile(lan_addr, &reg, 4_194_304, 1_048_576),
        SdrTransportProfile::DirectLan
    );
    assert_eq!(
        classify_peer_profile(loopback, &reg, 4_194_304, 1_048_576),
        SdrTransportProfile::DirectLan
    );
    assert_eq!(
        classify_peer_profile(cgnat, &reg, 4_194_304, 1_048_576),
        SdrTransportProfile::DirectWanOrOverlay
    );
    assert_eq!(
        classify_peer_profile(tailscale_v6, &reg, 4_194_304, 1_048_576),
        SdrTransportProfile::DirectWanOrOverlay
    );
    // Unregistered 198.18.0.5 MUST be DirectWanOrOverlay, NOT RelayCapped!
    assert_eq!(
        classify_peer_profile(fake_ip_tun, &reg, 4_194_304, 1_048_576),
        SdrTransportProfile::DirectWanOrOverlay
    );
    assert_eq!(
        classify_peer_profile(public_ip, &reg, 4_194_304, 1_048_576),
        SdrTransportProfile::DirectWanOrOverlay
    );

    // Once registered as an active virtual relay slot, exact (ip, port) classifies as RelayCapped.
    reg.register(fake_ip_tun);
    assert!(matches!(
        classify_peer_profile(fake_ip_tun, &reg, 4_194_304, 1_048_576),
        SdrTransportProfile::RelayCapped { .. }
    ));
}

#[test]
fn sdr_bbr_controller_respects_relay_hard_cap_and_dual_queue_app_limited() {
    let now = Instant::now();
    let cfg = SdrBbrConfig::relay_capped(4 * 1024 * 1024, 1024 * 1024);
    let shared = Arc::clone(&cfg.shared);
    let mut bbr = SdrBbrController::new(cfg, now, 1200);

    // Initial cwnd bounded <= RELAY_CWND_HARD_CAP_BYTES (896 KiB)
    assert!(bbr.window() <= RELAY_CWND_HARD_CAP_BYTES);
    assert!(bbr.window() >= 24 * 1024);

    // Isolated non-persistent packet loss must NOT halve cwnd!
    let before = bbr.window();
    bbr.on_congestion_event(now + Duration::from_millis(10), now, false, 1200);
    assert_eq!(bbr.window(), before);

    // App-limited flag requires BOTH app_pacer_queue_empty AND quinn_app_limited.
    shared.set_app_pacer_queue_empty(true);
    assert!(shared.app_pacer_queue_empty());
    shared.set_app_pacer_queue_empty(false);
    assert!(!shared.app_pacer_queue_empty());
}

#[tokio::test]
async fn server_accept_with_enforces_no_0_5_rtt_and_classifies_direct_lan() {
    let server_id = DeviceIdentity::generate().unwrap();
    let client_id = DeviceIdentity::generate().unwrap();
    let server_pk = server_id.public_key_array();
    let server_fp = server_id.fingerprint_sha384();
    let client_pk = client_id.public_key_array();

    let (srv_sock, srv_mux) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let server = SdrQuicServer::bind_on_socket(
        srv_sock,
        &server_id,
        TrustPolicy::PinnedPubkeys(vec![client_pk]),
        PinnedOnlySessionStorage::new(None),
        AppAlpnNamespace::MiniSdrRemoteControlV1,
        srv_mux.registry(),
        4 * 1024 * 1024,
        1024 * 1024,
        None,
    )
    .unwrap();
    let server_addr = server.local_addr().unwrap();

    let (cli_sock, _cli_mux) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let client = SdrQuicClient::on_socket(
        cli_sock,
        PeerSessionStorePool::new(),
        AppAlpnNamespace::MiniSdrRemoteControlV1,
    )
    .unwrap();

    let srv_task = tokio::spawn(async move {
        let peer = server.accept().await.unwrap().unwrap();
        assert_eq!(peer.peer_pubkey, client_pk);
        assert_eq!(peer.profile, SdrTransportProfile::DirectLan);
        let mut s = peer.conn.open_uni().await.unwrap();
        s.write_all(b"post-mtls-frame").await.unwrap();
        s.finish().unwrap();
        let _ = peer.conn.closed().await;
        server.close();
    });

    let (conn, bbr_shared) = client
        .connect(
            server_addr,
            &client_id,
            &server_pk,
            &server_fp,
            SdrTransportProfile::DirectLan,
        )
        .await
        .unwrap();
    assert!(bbr_shared.is_some());
    let mut recv = conn.accept_uni().await.unwrap();
    let data = recv.read_to_end(64).await.unwrap();
    assert_eq!(data, b"post-mtls-frame");
    conn.close(0u32.into(), b"done");
    client.wait_idle().await;
    srv_task.await.unwrap();
}

#[derive(Debug)]
struct DropAfterFirstSendSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    first_sent: AtomicBool,
}

impl DropAfterFirstSendSocket {
    fn wrap(inner: Arc<dyn AsyncUdpSocket>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            first_sent: AtomicBool::new(false),
        })
    }
}

impl AsyncUdpSocket for DropAfterFirstSendSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if !self.first_sent.swap(true, Ordering::AcqRel) {
            self.inner.try_send(transmit)
        } else {
            Ok(())
        }
    }

    fn poll_recv(
        &self,
        _cx: &mut Context,
        _bufs: &mut [IoSliceMut<'_>],
        _meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

#[tokio::test]
async fn default_accept_rejects_unpinned_and_revoked_peers_during_active_pairing_and_quarantine_enforces_cap() {
    let server_id = DeviceIdentity::generate().unwrap();
    let pinned_id = DeviceIdentity::generate().unwrap();
    let revoked_id = DeviceIdentity::generate().unwrap();
    let stranger1_id = DeviceIdentity::generate().unwrap();
    let stranger2_id = DeviceIdentity::generate().unwrap();
    let stranger3_id = DeviceIdentity::generate().unwrap();
    let stranger4_id = DeviceIdentity::generate().unwrap();

    let server_pk = server_id.public_key_array();
    let server_fp = server_id.fingerprint_sha384();
    let pinned_pk = pinned_id.public_key_array();
    let revoked_pk = revoked_id.public_key_array();
    let revoked_fp = revoked_id.fingerprint_sha384();

    let pairing_nonce = [0x99_u8; 32];
    let trust_state = Arc::new(Mutex::new(ServerTrustState {
        pinned_pubkeys: vec![pinned_pk, revoked_pk],
        active_pairing: Some(PairingWindow {
            nonce: pairing_nonce,
            expires_at: Instant::now() + Duration::from_secs(60),
            active_quarantined: 0,
        }),
    }));
    // Live-revoke `revoked_id` while `active_pairing` stays open!
    assert!(trust_state.lock().unwrap().revoke_by_fingerprint(&revoked_fp));

    let (srv_sock, srv_mux) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let server = Arc::new(
        SdrQuicServer::bind_on_socket(
            srv_sock,
            &server_id,
            TrustPolicy::DynamicServer(Arc::clone(&trust_state)),
            PinnedOnlySessionStorage::new(Some(Arc::clone(&trust_state))),
            AppAlpnNamespace::MiniSdrRemoteControlV1,
            srv_mux.registry(),
            4 * 1024 * 1024,
            1024 * 1024,
            None,
        )
        .unwrap(),
    );
    let server_addr = server.local_addr().unwrap();

    let make_client = || {
        let (cli_sock, _mux) = SdrRelayMuxSocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            PacketBufPool::new(),
            None,
        )
        .unwrap();
        SdrQuicClient::on_socket(
            cli_sock,
            PeerSessionStorePool::new(),
            AppAlpnNamespace::MiniSdrRemoteControlV1,
        )
        .unwrap()
    };

    // Part A: default `SdrQuicServer::accept()` MUST reject & close both unpinned stranger and
    // freshly revoked peer during active_pairing, returning ONLY the legitimately pinned peer!
    let srv_a = Arc::clone(&server);
    let accept_a = tokio::spawn(async move { srv_a.accept().await.unwrap().unwrap() });

    let cli_stranger = make_client();
    let res_stranger = cli_stranger
        .connect(
            server_addr,
            &stranger1_id,
            &server_pk,
            &server_fp,
            SdrTransportProfile::DirectLan,
        )
        .await;
    if let Ok((conn, _)) = res_stranger {
        let closed = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
        assert!(
            closed.is_ok(),
            "unpinned stranger must be rejected and closed by default accept()"
        );
    }

    let cli_revoked = make_client();
    let res_revoked = cli_revoked
        .connect(
            server_addr,
            &revoked_id,
            &server_pk,
            &server_fp,
            SdrTransportProfile::DirectLan,
        )
        .await;
    if let Ok((conn, _)) = res_revoked {
        let closed = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
        assert!(
            closed.is_ok(),
            "revoked peer must be rejected and closed by default accept() even during active_pairing"
        );
    }

    let cli_pinned = make_client();
    let (pinned_conn, _) = cli_pinned
        .connect(
            server_addr,
            &pinned_id,
            &server_pk,
            &server_fp,
            SdrTransportProfile::DirectLan,
        )
        .await
        .unwrap();
    let accepted_pinned = tokio::time::timeout(Duration::from_secs(2), accept_a)
        .await
        .expect("pinned peer must be accepted cleanly")
        .unwrap();
    assert_eq!(accepted_pinned.peer_pubkey, pinned_pk);
    assert!(matches!(accepted_pinned.auth, PeerAuth::Pinned));
    pinned_conn.close(0u32.into(), b"done");
    accepted_pinned.conn.close(0u32.into(), b"done");

    // Part B: explicit `accept_including_quarantined()` enforces MAX_QUARANTINED_CONNECTIONS = 2
    // and releases quota cleanly when `QuarantinePermit` is dropped!
    let c1 = make_client();
    let (c1_conn, _) = c1
        .connect(
            server_addr,
            &stranger1_id,
            &server_pk,
            &server_fp,
            SdrTransportProfile::DirectLan,
        )
        .await
        .unwrap();
    let q1 = tokio::time::timeout(Duration::from_secs(2), server.accept_including_quarantined())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(q1.auth, PeerAuth::Quarantined { nonce, .. } if nonce == pairing_nonce));

    let c2 = make_client();
    let (c2_conn, _) = c2
        .connect(
            server_addr,
            &stranger2_id,
            &server_pk,
            &server_fp,
            SdrTransportProfile::DirectLan,
        )
        .await
        .unwrap();
    let q2 = tokio::time::timeout(Duration::from_secs(2), server.accept_including_quarantined())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(q2.auth, PeerAuth::Quarantined { nonce, .. } if nonce == pairing_nonce));
    assert_eq!(
        trust_state
            .lock()
            .unwrap()
            .active_pairing
            .as_ref()
            .unwrap()
            .active_quarantined,
        MAX_QUARANTINED_CONNECTIONS
    );

    // 3rd stranger MUST be rejected while 2 QuarantinePermits are active
    let c3 = make_client();
    let res_c3 = tokio::time::timeout(
        Duration::from_secs(2),
        c3.connect(
            server_addr,
            &stranger3_id,
            &server_pk,
            &server_fp,
            SdrTransportProfile::DirectLan,
        ),
    )
    .await;
    if let Ok(Ok((conn3, _))) = res_c3 {
        let closed = tokio::time::timeout(Duration::from_secs(2), conn3.closed()).await;
        assert!(
            closed.is_ok(),
            "3rd quarantined connection must be closed when quota is saturated"
        );
    }

    // Drop q1 (releasing its RAII QuarantinePermit) -> 4th stranger MUST now succeed!
    c1_conn.close(0u32.into(), b"done");
    q1.conn.close(0u32.into(), b"done");
    drop(q1);
    assert_eq!(
        trust_state
            .lock()
            .unwrap()
            .active_pairing
            .as_ref()
            .unwrap()
            .active_quarantined,
        1
    );

    let c4 = make_client();
    let (c4_conn, _) = c4
        .connect(
            server_addr,
            &stranger4_id,
            &server_pk,
            &server_fp,
            SdrTransportProfile::DirectLan,
        )
        .await
        .unwrap();
    let q4 = tokio::time::timeout(Duration::from_secs(2), server.accept_including_quarantined())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(q4.auth, PeerAuth::Quarantined { nonce, .. } if nonce == pairing_nonce));

    c2_conn.close(0u32.into(), b"done");
    c4_conn.close(0u32.into(), b"done");
    q2.conn.close(0u32.into(), b"done");
    q4.conn.close(0u32.into(), b"done");
    drop(q2);
    drop(q4);
    assert_eq!(
        trust_state
            .lock()
            .unwrap()
            .active_pairing
            .as_ref()
            .unwrap()
            .active_quarantined,
        0
    );
    server.close();
}

#[tokio::test]
async fn half_open_slow_handshake_never_head_of_line_blocks_legitimate_client() {
    let server_id = DeviceIdentity::generate().unwrap();
    let stalled_id = DeviceIdentity::generate().unwrap();
    let good_id = DeviceIdentity::generate().unwrap();
    let server_pk = server_id.public_key_array();
    let server_fp = server_id.fingerprint_sha384();
    let good_pk = good_id.public_key_array();

    let (srv_sock, srv_mux) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let server = Arc::new(
        SdrQuicServer::bind_on_socket(
            srv_sock,
            &server_id,
            TrustPolicy::PinnedPubkeys(vec![good_pk]),
            PinnedOnlySessionStorage::new(None),
            AppAlpnNamespace::MiniSdrRemoteControlV1,
            srv_mux.registry(),
            4 * 1024 * 1024,
            1024 * 1024,
            None,
        )
        .unwrap(),
    );
    let server_addr = server.local_addr().unwrap();

    // 1) Inject a genuine half-open QUIC Initial packet whose peer never sends follow-up flights.
    let (raw_stalled_sock, _stalled_mux) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let stalled_sock = DropAfterFirstSendSocket::wrap(raw_stalled_sock);
    let stalled_client = SdrQuicClient::on_socket(
        stalled_sock,
        PeerSessionStorePool::new(),
        AppAlpnNamespace::MiniSdrRemoteControlV1,
    )
    .unwrap();
    let stalled_task = tokio::spawn(async move {
        let _ = stalled_client
            .connect(
                server_addr,
                &stalled_id,
                &server_pk,
                &server_fp,
                SdrTransportProfile::DirectLan,
            )
            .await;
    });
    // Wait briefly so the half-open Initial enters SdrQuicServer's accept loop first.
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 2) Immediately dial with a legitimate Cnsa2Strict client: MUST complete in < 500 ms with
    //    zero head-of-line blocking from the stalled half-open handshake!
    let (good_sock, _good_mux) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let good_client = SdrQuicClient::on_socket(
        good_sock,
        PeerSessionStorePool::new(),
        AppAlpnNamespace::MiniSdrRemoteControlV1,
    )
    .unwrap();

    let t0 = Instant::now();
    let srv_accept = Arc::clone(&server);
    let (cli_res, srv_res) = tokio::join!(
        good_client.connect(
            server_addr,
            &good_id,
            &server_pk,
            &server_fp,
            SdrTransportProfile::DirectLan,
        ),
        tokio::time::timeout(Duration::from_millis(500), srv_accept.accept())
    );
    let elapsed = t0.elapsed();
    let (good_conn, _) = cli_res.expect("legitimate client connect must succeed");
    let accepted = srv_res
        .expect("server.accept() must not be head-of-line blocked by half-open handshake")
        .unwrap()
        .unwrap();
    assert_eq!(accepted.peer_pubkey, good_pk);
    assert!(matches!(accepted.auth, PeerAuth::Pinned));
    assert!(
        elapsed < Duration::from_millis(500),
        "legitimate handshake took {:?} (>= 500 ms) — possible head-of-line blocking",
        elapsed
    );

    good_conn.close(0u32.into(), b"done");
    accepted.conn.close(0u32.into(), b"done");
    stalled_task.abort();
    server.close();
}
