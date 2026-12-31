#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sdr_crypto::*;

#[derive(Debug)]
struct AllowAnyServerForNegativeTest;

impl ServerCertVerifier for AllowAnyServerForNegativeTest {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(
            rustls::CertificateError::BadSignature,
        ))
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_87]
    }
}

fn pqc_transport_config() -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    cfg.crypto_buffer_size(64 * 1024);
    Arc::new(cfg)
}

#[test]
fn three_tier_profiles_and_closed_set_alpn_invariants() {
    assert!(CryptoProfileId::Cnsa2Strict.build_profile().is_ok());
    assert_eq!(
        CryptoProfileId::HybridBalanced.build_profile().unwrap_err(),
        CryptoError::UnsupportedProfile(2)
    );
    assert_eq!(
        CryptoProfileId::ClassicFast.build_profile().unwrap_err(),
        CryptoError::UnsupportedProfile(3)
    );
    assert_eq!(
        CryptoProfileId::Cnsa2Strict
            .wire_alpn(AppAlpnNamespace::MiniSdrRemoteControlV1)
            .unwrap(),
        b"minisdr-rc/1-cnsa2"
    );
    assert_eq!(
        CryptoProfileId::HybridBalanced
            .wire_alpn(AppAlpnNamespace::MiniSdrRemoteControlV1)
            .unwrap(),
        b"minisdr-rc/1-hyb768"
    );
    assert_eq!(
        CryptoProfileId::ClassicFast
            .wire_alpn(AppAlpnNamespace::MiniSdrRemoteControlV1)
            .unwrap(),
        b"minisdr-rc/1-classic"
    );
    assert_eq!(
        CryptoProfileId::HybridBalanced
            .wire_alpn(AppAlpnNamespace::CnimeCompatV2)
            .unwrap_err(),
        CryptoError::AlpnProfileIncompatible
    );
    assert_eq!(
        CryptoProfileId::ClassicFast
            .wire_alpn(AppAlpnNamespace::CnimeCompatV2)
            .unwrap_err(),
        CryptoError::AlpnProfileIncompatible
    );
    let kx_hyb = NO_DOWNGRADE_X25519_MLKEM768.start().unwrap();
    assert!(
        kx_hyb.hybrid_component().is_none(),
        "NoDowngradeX25519MlKem768 must override hybrid_component() -> None"
    );
    let hyb_cli = hybrid_balanced_client_crypto_provider();
    assert_eq!(
        hyb_cli.cipher_suites[0].suite(),
        rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    );
    assert_eq!(hyb_cli.kx_groups.len(), 1);
    assert_eq!(hyb_cli.kx_groups[0].name(), X25519_MLKEM768_GROUP);

    let cnsa_cli = cnsa2_client_crypto_provider();
    assert_eq!(
        cnsa_cli.cipher_suites[0].suite(),
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
    );
}

#[tokio::test]
async fn cnsa2_strict_resumption_forbids_0rtt_and_live_revocation_rejects_ticket() {
    let profile = Cnsa2StrictProfile;
    let ns = AppAlpnNamespace::MiniSdrRemoteControlV1;
    let server_id = DeviceIdentity::generate().unwrap();
    let client_id = DeviceIdentity::generate().unwrap();

    let server_pk = server_id.public_key_array();
    let server_fp = server_id.fingerprint_sha384();
    let client_pk = client_id.public_key_array();
    let client_fp = client_id.fingerprint_sha384();

    let trust_state = Arc::new(Mutex::new(ServerTrustState {
        pinned_pubkeys: vec![client_pk],
        active_pairing: None,
    }));
    let server_trust = TrustPolicy::DynamicServer(Arc::clone(&trust_state));
    let server_store = PinnedOnlySessionStorage::new(Some(Arc::clone(&trust_state)));

    let server_crypto = profile
        .build_server_quic_crypto(&server_id, server_trust.clone(), server_store, ns)
        .unwrap();
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(server_crypto));
    server_cfg.transport_config(pqc_transport_config());
    let server_ep = Endpoint::server(server_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let server_addr = server_ep.local_addr().unwrap();

    let client_pool = PeerSessionStorePool::new();
    let make_client_ep = || {
        let client_crypto = profile
            .build_client_quic_crypto(
                &client_id,
                &server_pk,
                &server_fp,
                client_pool.resumption_for_peer(&server_fp),
                ns,
            )
            .unwrap();
        let mut client_cfg = ClientConfig::new(Arc::new(client_crypto));
        client_cfg.transport_config(pqc_transport_config());
        let mut ep = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        ep.set_default_client_config(client_cfg);
        ep
    };

    let srv_trust_task = server_trust.clone();
    let server_ep_task = server_ep.clone();
    let srv = tokio::spawn(async move {
        // 1. First full handshake
        let inc1 = server_ep_task.accept().await.unwrap();
        let conn1 = inc1.await.unwrap();
        let pk1 = profile
            .verify_post_handshake(&conn1, ns, &srv_trust_task, None)
            .unwrap();
        assert_eq!(pk1, client_pk);
        let mut s1 = conn1.open_uni().await.unwrap();
        s1.write_all(b"ok1").await.unwrap();
        s1.finish().unwrap();
        let _ = conn1.closed().await;

        // 2. Second connection (1-RTT resumed)
        let inc2 = server_ep_task.accept().await.unwrap();
        let conn2 = inc2.await.unwrap();
        let pk2 = profile
            .verify_post_handshake(&conn2, ns, &srv_trust_task, None)
            .unwrap();
        assert_eq!(pk2, client_pk);
        let mut s2 = conn2.open_uni().await.unwrap();
        s2.write_all(b"ok2").await.unwrap();
        s2.finish().unwrap();
        let _ = conn2.closed().await;

        // 3. After revocation, resumed attempt must be rejected during TLS handshake
        if let Some(inc3) = server_ep_task.accept().await
            && let Ok(conn3) = inc3.await
        {
            assert!(
                profile
                    .verify_post_handshake(&conn3, ns, &srv_trust_task, None)
                    .is_err(),
                "revoked peer must fail post-handshake live trust check"
            );
            conn3.close(1u32.into(), b"revoked");
        }
    });

    // Connection 1 (cold handshake)
    let client_ep1 = make_client_ep();
    let connecting1 = client_ep1.connect(server_addr, MINISDR_NEUTRAL_SNI).unwrap();
    // Client into_0rtt() MUST return Err because early data is globally disabled.
    let connecting1 = match connecting1.into_0rtt() {
        Ok(_) => panic!("0-RTT must be strictly forbidden"),
        Err(c) => c,
    };
    let conn1 = connecting1.await.unwrap();
    let verified_srv = profile
        .verify_post_handshake(
            &conn1,
            ns,
            &TrustPolicy::PinnedPubkeys(vec![server_pk]),
            Some(&server_fp),
        )
        .unwrap();
    assert_eq!(verified_srv, server_pk);
    let mut r1 = conn1.accept_uni().await.unwrap();
    let data1 = r1.read_to_end(16).await.unwrap();
    assert_eq!(data1, b"ok1");
    // Give rustls a brief moment to receive NewSessionTicket before closing.
    tokio::time::sleep(Duration::from_millis(30)).await;
    conn1.close(0u32.into(), b"bye1");
    client_ep1.wait_idle().await;
    assert!(
        client_pool.tickets_stored() >= 1,
        "1-RTT session ticket should have been stored"
    );

    // Connection 2 (1-RTT session resumption, still 0-RTT forbidden)
    let client_ep2 = make_client_ep();
    let connecting2 = client_ep2.connect(server_addr, MINISDR_NEUTRAL_SNI).unwrap();
    let connecting2 = match connecting2.into_0rtt() {
        Ok(_) => panic!("0-RTT must remain forbidden even when 1-RTT ticket exists"),
        Err(c) => c,
    };
    let conn2 = connecting2.await.unwrap();
    let mut r2 = conn2.accept_uni().await.unwrap();
    assert_eq!(r2.read_to_end(16).await.unwrap(), b"ok2");
    tokio::time::sleep(Duration::from_millis(30)).await;
    conn2.close(0u32.into(), b"bye2");
    client_ep2.wait_idle().await;
    assert!(
        client_pool.tickets_taken() >= 1,
        "1-RTT ticket should have been redeemed"
    );

    // Live revoke client on server side; even if client still holds a ticket, handshake must fail!
    assert!(trust_state.lock().unwrap().revoke_by_fingerprint(&client_fp));
    let client_ep3 = make_client_ep();
    let attempt3 = tokio::time::timeout(
        Duration::from_secs(3),
        client_ep3.connect(server_addr, MINISDR_NEUTRAL_SNI).unwrap(),
    )
    .await;
    if let Ok(Ok(conn3)) = attempt3 {
        let res = tokio::time::timeout(Duration::from_secs(2), conn3.accept_uni())
            .await
            .expect("revoked conn should close quickly");
        assert!(res.is_err(), "revoked peer must not stay connected");
    }

    server_ep.close(0u32.into(), b"done");
    srv.await.unwrap();
}

#[tokio::test]
async fn cnsa2_rejects_aes128_only_and_classical_p384_only_clients() {
    let profile = Cnsa2StrictProfile;
    let ns = AppAlpnNamespace::MiniSdrRemoteControlV1;
    let server_id = DeviceIdentity::generate().unwrap();
    let client_id = DeviceIdentity::generate().unwrap();
    let client_pk = client_id.public_key_array();

    let server_store = PinnedOnlySessionStorage::new(None);
    let server_crypto = profile
        .build_server_quic_crypto(
            &server_id,
            TrustPolicy::PinnedPubkeys(vec![client_pk]),
            server_store,
            ns,
        )
        .unwrap();
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(server_crypto));
    server_cfg.transport_config(pqc_transport_config());
    let server_ep = Endpoint::server(server_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let server_addr = server_ep.local_addr().unwrap();

    let server_ep_task = server_ep.clone();
    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok(Some(inc)) = tokio::time::timeout(Duration::from_secs(3), server_ep_task.accept()).await {
                assert!(inc.await.is_err(), "downgraded client must fail handshake");
            }
        }
    });

    let (cert, key) = client_id
        .generate_self_signed_cert(MINISDR_NEUTRAL_SNI)
        .unwrap();

    // 1) AES-128-only client
    let mut aes128_prov = (*cnsa2_crypto_provider()).clone();
    aes128_prov.cipher_suites =
        vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
    let mut aes128_tls = rustls::ClientConfig::builder_with_provider(Arc::new(aes128_prov))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AllowAnyServerForNegativeTest))
        .with_client_auth_cert(vec![cert.clone()], (*key).clone_key())
        .unwrap();
    aes128_tls.alpn_protocols = vec![profile.wire_alpn(ns).to_vec()];
    let aes128_quic = QuicClientConfig::with_initial(Arc::new(aes128_tls), quic_initial_suite().unwrap()).unwrap();
    let mut ep_aes128 = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    ep_aes128.set_default_client_config(ClientConfig::new(Arc::new(aes128_quic)));
    let res1 = tokio::time::timeout(
        Duration::from_secs(2),
        ep_aes128.connect(server_addr, MINISDR_NEUTRAL_SNI).unwrap(),
    )
    .await;
    assert!(
        !matches!(res1, Ok(Ok(_))),
        "AES-128-only client must be rejected"
    );

    // 2) Classical P-384-only client (no 0x11ED hybrid PQ group)
    let mut p384_prov = (*cnsa2_crypto_provider()).clone();
    p384_prov.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1];
    let mut p384_tls = rustls::ClientConfig::builder_with_provider(Arc::new(p384_prov))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AllowAnyServerForNegativeTest))
        .with_client_auth_cert(vec![cert], (*key).clone_key())
        .unwrap();
    p384_tls.alpn_protocols = vec![profile.wire_alpn(ns).to_vec()];
    let p384_quic = QuicClientConfig::with_initial(Arc::new(p384_tls), quic_initial_suite().unwrap()).unwrap();
    let mut ep_p384 = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    ep_p384.set_default_client_config(ClientConfig::new(Arc::new(p384_quic)));
    let res2 = tokio::time::timeout(
        Duration::from_secs(2),
        ep_p384.connect(server_addr, MINISDR_NEUTRAL_SNI).unwrap(),
    )
    .await;
    assert!(
        !matches!(res2, Ok(Ok(_))),
        "classical P-384-only client must be rejected"
    );

    server_ep.close(0u32.into(), b"done");
    let _ = srv.await;
}

#[tokio::test]
async fn active_pairing_never_bypasses_verify_post_handshake_and_records_pairing_fingerprint() {
    let profile = Cnsa2StrictProfile;
    let ns = AppAlpnNamespace::MiniSdrRemoteControlV1;
    let server_id = DeviceIdentity::generate().unwrap();
    let revoked_id = DeviceIdentity::generate().unwrap();
    let stranger1_id = DeviceIdentity::generate().unwrap();
    let stranger2_id = DeviceIdentity::generate().unwrap();

    let server_pk = server_id.public_key_array();
    let server_fp = server_id.fingerprint_sha384();
    let revoked_pk = revoked_id.public_key_array();
    let revoked_fp = revoked_id.fingerprint_sha384();
    let stranger1_pk = stranger1_id.public_key_array();
    let stranger1_fp = stranger1_id.fingerprint_sha384();

    let pairing_nonce = [0x42_u8; 32];
    let trust_state = Arc::new(Mutex::new(ServerTrustState {
        pinned_pubkeys: vec![revoked_pk],
        active_pairing: Some(PairingWindow {
            nonce: pairing_nonce,
            expires_at: std::time::Instant::now() + Duration::from_secs(60),
            active_quarantined: 0,
        }),
    }));
    // Live-revoke `revoked_id` while `active_pairing` remains open!
    assert!(trust_state.lock().unwrap().revoke_by_fingerprint(&revoked_fp));

    let server_trust = TrustPolicy::DynamicServer(Arc::clone(&trust_state));
    let server_store = PinnedOnlySessionStorage::new(Some(Arc::clone(&trust_state)));
    let server_crypto = profile
        .build_server_quic_crypto(&server_id, server_trust.clone(), server_store, ns)
        .unwrap();
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(server_crypto));
    server_cfg.transport_config(pqc_transport_config());
    let server_ep = Endpoint::server(server_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let server_addr = server_ep.local_addr().unwrap();

    let connect_as = |id: &DeviceIdentity| {
        let client_crypto = profile
            .build_client_quic_crypto(
                id,
                &server_pk,
                &server_fp,
                rustls::client::Resumption::disabled(),
                ns,
            )
            .unwrap();
        let mut client_cfg = ClientConfig::new(Arc::new(client_crypto));
        client_cfg.transport_config(pqc_transport_config());
        let mut ep = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        ep.set_default_client_config(client_cfg);
        ep
    };

    let srv_trust = server_trust.clone();
    let trust_state_srv = Arc::clone(&trust_state);
    let server_ep_task = server_ep.clone();
    let srv = tokio::spawn(async move {
        // 1) Revoked peer during active_pairing: strict verify_post_handshake MUST reject!
        let conn_rev = server_ep_task.accept().await.unwrap().await.unwrap();
        assert_eq!(
            profile.verify_post_handshake(&conn_rev, ns, &srv_trust, None),
            Err(CryptoError::PeerNotTrusted),
            "revoked peer must NEVER bypass strict verify_post_handshake during active_pairing"
        );
        let (pk_rev, auth_rev) = profile
            .verify_post_handshake_with_auth(&conn_rev, ns, &srv_trust, None)
            .unwrap();
        assert_eq!(pk_rev, revoked_pk);
        assert!(matches!(auth_rev, PeerAuth::Quarantined { nonce, .. } if nonce == pairing_nonce));
        assert_eq!(
            trust_state_srv
                .lock()
                .unwrap()
                .active_pairing
                .as_ref()
                .unwrap()
                .active_quarantined,
            1
        );

        // 2) Unpinned stranger #1: strict verify_post_handshake MUST reject, while
        //    PairingFingerprint verification MUST record `learned_pubkey`!
        let conn_s1 = server_ep_task.accept().await.unwrap().await.unwrap();
        assert_eq!(
            profile.verify_post_handshake(&conn_s1, ns, &srv_trust, None),
            Err(CryptoError::PeerNotTrusted),
            "unpinned stranger must NEVER bypass strict verify_post_handshake during active_pairing"
        );
        let learned = Arc::new(Mutex::new(None));
        let fp_policy = TrustPolicy::PairingFingerprint {
            expected_sha384: stranger1_fp,
            learned_pubkey: Arc::clone(&learned),
        };
        let verified_s1 = profile
            .verify_post_handshake(&conn_s1, ns, &fp_policy, None)
            .unwrap();
        assert_eq!(verified_s1, stranger1_pk);
        assert_eq!(
            *learned.lock().unwrap(),
            Some(stranger1_pk),
            "TrustPolicy::PairingFingerprint must write verified peer pubkey into learned_pubkey"
        );
        let (_, auth_s1) = profile
            .verify_post_handshake_with_auth(&conn_s1, ns, &srv_trust, None)
            .unwrap();
        assert!(matches!(auth_s1, PeerAuth::Quarantined { .. }));
        assert_eq!(
            trust_state_srv
                .lock()
                .unwrap()
                .active_pairing
                .as_ref()
                .unwrap()
                .active_quarantined,
            MAX_QUARANTINED_CONNECTIONS
        );

        // 3) Third quarantine authorization while 2 permits are held MUST fail atomically,
        //    and dropping one permit MUST release the slot immediately.
        assert!(
            matches!(
                profile.verify_post_handshake_with_auth(&conn_s1, ns, &srv_trust, None),
                Err(CryptoError::PeerNotTrusted)
            ),
            "3rd quarantine permit must be rejected when MAX_QUARANTINED_CONNECTIONS is saturated"
        );
        drop(auth_rev);
        assert_eq!(
            trust_state_srv
                .lock()
                .unwrap()
                .active_pairing
                .as_ref()
                .unwrap()
                .active_quarantined,
            1
        );

        // 4) Stranger #2 now fits in the freed quarantine slot
        let conn_s2 = server_ep_task.accept().await.unwrap().await.unwrap();
        let (_, auth_s2) = profile
            .verify_post_handshake_with_auth(&conn_s2, ns, &srv_trust, None)
            .unwrap();
        assert!(matches!(auth_s2, PeerAuth::Quarantined { .. }));
        drop(auth_s1);
        drop(auth_s2);
        assert_eq!(
            trust_state_srv
                .lock()
                .unwrap()
                .active_pairing
                .as_ref()
                .unwrap()
                .active_quarantined,
            0
        );
        conn_rev.close(0u32.into(), b"done");
        conn_s1.close(0u32.into(), b"done");
        conn_s2.close(0u32.into(), b"done");
    });

    let ep_rev = connect_as(&revoked_id);
    let _c_rev = ep_rev
        .connect(server_addr, MINISDR_NEUTRAL_SNI)
        .unwrap()
        .await
        .unwrap();
    let ep_s1 = connect_as(&stranger1_id);
    let _c_s1 = ep_s1
        .connect(server_addr, MINISDR_NEUTRAL_SNI)
        .unwrap()
        .await
        .unwrap();
    let ep_s2 = connect_as(&stranger2_id);
    let _c_s2 = ep_s2
        .connect(server_addr, MINISDR_NEUTRAL_SNI)
        .unwrap()
        .await
        .unwrap();

    srv.await.unwrap();
    server_ep.close(0u32.into(), b"done");
}

#[test]
fn unified_trust_dual_pop_scoped_tombstone_and_repair_unban() {
    let peer_a = DeviceIdentity::generate().unwrap();
    let peer_b = DeviceIdentity::generate().unwrap();
    let mut trust = UnifiedTrustState::default();

    // Pair peer A (ML-DSA-87 only initially)
    let fp_a = trust.pair_or_repin_peer(peer_a.public_key_array());
    let fp_b = trust.pair_or_repin_peer(peer_b.public_key_array());

    // Bind A's Ed25519 subkey using dual-signature PoP
    let proof_a = peer_a.build_ed25519_binding_proof().unwrap();
    trust.bind_ed25519_subkey(&proof_a).unwrap();
    assert_eq!(trust.find_by_ed25519(&peer_a.ed25519_public_key_array()), Some(fp_a));

    // Peer B attempting to steal A's Ed25519 pubkey (forged PoP) MUST fail!
    let mut stolen = peer_b.build_ed25519_binding_proof().unwrap();
    stolen.ed25519_pubkey = peer_a.ed25519_public_key_array();
    assert!(trust.bind_ed25519_subkey(&stolen).is_err());

    // Revoke peer A -> removes record AND inserts scoped tombstone (ed_pk_a -> fp_a)
    assert!(trust.revoke_peer(&fp_a));
    assert_eq!(trust.find_by_mldsa87(&peer_a.public_key_array()), None);
    assert_eq!(trust.find_by_ed25519(&peer_a.ed25519_public_key_array()), None);
    assert_eq!(
        trust.revoked_ed25519_tombstones.get(&peer_a.ed25519_public_key_array()),
        Some(&fp_a)
    );

    // Concurrent/late bind proof for revoked peer A MUST be rejected (no resurrection!)
    assert!(trust.bind_ed25519_subkey(&proof_a).is_err());

    // Foreign peer B cannot hijack A's tombstoned key even if A is revoked
    let mut hijacked_record = peer_b.paired_peer_record(false);
    hijacked_record.ed25519_pubkey = Some(peer_a.ed25519_public_key_array());
    assert!(trust.insert_paired_record(hijacked_record).is_err());
    assert_eq!(trust.find_by_mldsa87(&peer_b.public_key_array()), Some(fp_b));

    // Explicit re-pairing of the SAME physical device A via QR clears A's own tombstone!
    let fp_a2 = trust.pair_or_repin_peer(peer_a.public_key_array());
    assert_eq!(fp_a2, fp_a);
    trust
        .bind_ed25519_subkey(&proof_a)
        .expect("re-paired same device must be allowed to re-bind its deterministic Ed25519 subkey");
    assert_eq!(trust.find_by_ed25519(&peer_a.ed25519_public_key_array()), Some(fp_a));
}

#[tokio::test]
async fn single_port_alpn_router_isolates_profiles_blocks_downgrades_and_revokes_atomically() {
    let ns = AppAlpnNamespace::MiniSdrRemoteControlV1;
    let server_id = DeviceIdentity::generate().unwrap();
    let client_id = DeviceIdentity::generate().unwrap();
    let stranger_id = DeviceIdentity::generate().unwrap();

    let server_rec = server_id.paired_peer_record(true);
    let client_rec = client_id.paired_peer_record(true);
    let client_fp = client_rec.canonical_fp_sha384;

    let trust = Arc::new(Mutex::new(UnifiedTrustState::default()));
    {
        let mut g = trust.lock().unwrap();
        g.insert_paired_record(client_rec.clone()).unwrap();
        g.active_pairing = Some(PairingWindow {
            nonce: [0x99; 32],
            expires_at: std::time::Instant::now() + Duration::from_secs(60),
            active_quarantined: 0,
        });
    }

    // Default server options: Cnsa2Strict + HybridBalanced enabled; ClassicFast DISABLED by default!
    let opts = MultiProfileServerOptions::default();
    let router_cfg =
        build_multi_profile_server_crypto(&server_id, Arc::clone(&trust), &opts).unwrap();
    let mut srv_cfg = ServerConfig::with_crypto(router_cfg);
    srv_cfg.transport_config(pqc_transport_config());
    let srv_ep = Endpoint::server(srv_cfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let srv_addr = srv_ep.local_addr().unwrap();

    let client_pool = PeerSessionStorePool::new();
    let trust_srv = Arc::clone(&trust);
    let srv_ep_task = srv_ep.clone();
    let srv_task = tokio::spawn(async move {
        // Expect 2 valid connections: Cnsa2Strict (multi-packet ClientHello!) and HybridBalanced
        let mut seen = Vec::new();
        for _ in 0..2 {
            let inc = tokio::time::timeout(Duration::from_secs(5), srv_ep_task.accept())
                .await
                .unwrap()
                .unwrap();
            let conn = inc.await.unwrap();
            let (prof_id, fp, _, auth) = verify_multi_profile_server_post_handshake(
                &conn,
                &[ns],
                ClassicFastPolicy::DisabledByDefault,
                &trust_srv,
            )
            .unwrap();
            assert_eq!(fp, client_fp);
            assert!(matches!(auth, PeerAuth::Pinned));
            seen.push(prof_id);
            let mut u = conn.open_uni().await.unwrap();
            u.write_all(b"ok").await.unwrap();
            u.finish().unwrap();
            let _ = conn.closed().await;
        }
        // Subsequent negative handshakes (ClassicFast disabled, X25519 downgrade, AES-128 downgrade, Quarantined on HybridBalanced, revoked ticket)
        while let Ok(Some(inc)) = tokio::time::timeout(Duration::from_millis(600), srv_ep_task.accept()).await {
            if let Ok(conn) = inc.await {
                let auth_res = verify_multi_profile_server_post_handshake(
                    &conn,
                    &[ns],
                    ClassicFastPolicy::DisabledByDefault,
                    &trust_srv,
                );
                assert!(
                    !matches!(auth_res, Ok((_, _, _, PeerAuth::Pinned))),
                    "negative or revoked connection must NEVER obtain PeerAuth::Pinned"
                );
                if let Ok((prof, _, _, PeerAuth::Quarantined { .. })) = auth_res {
                    assert_eq!(
                        prof,
                        CryptoProfileId::Cnsa2Strict,
                        "PeerAuth::Quarantined is strictly allowed ONLY on Cnsa2Strict"
                    );
                }
                conn.close(1u32.into(), b"rejected");
            }
        }
        seen
    });

    // 1. Cnsa2Strict succeeds through ALPN router (2-packet fragmented ClientHello accumulation!)
    {
        let cli_crypto = build_profile_client_quic_crypto(
            CryptoProfileId::Cnsa2Strict,
            &client_id,
            &server_rec,
            client_pool.resumption_for_peer_profile(&server_rec.canonical_fp_sha384, CryptoProfileId::Cnsa2Strict),
            ns,
        )
        .unwrap();
        let mut ccfg = ClientConfig::new(cli_crypto);
        ccfg.transport_config(pqc_transport_config());
        let mut ep = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        ep.set_default_client_config(ccfg);
        let c = ep.connect(srv_addr, MINISDR_NEUTRAL_SNI).unwrap().await.unwrap();
        verify_multi_profile_client_post_handshake(&c, CryptoProfileId::Cnsa2Strict, ns, &server_rec).unwrap();
        let mut r = c.accept_uni().await.unwrap();
        assert_eq!(r.read_to_end(8).await.unwrap(), b"ok");
        tokio::time::sleep(Duration::from_millis(25)).await;
        c.close(0u32.into(), b"done");
        ep.wait_idle().await;
    }

    // 2. HybridBalanced succeeds on the SAME UDP port!
    {
        let cli_crypto = build_profile_client_quic_crypto(
            CryptoProfileId::HybridBalanced,
            &client_id,
            &server_rec,
            client_pool.resumption_for_peer_profile(&server_rec.canonical_fp_sha384, CryptoProfileId::HybridBalanced),
            ns,
        )
        .unwrap();
        let mut ccfg = ClientConfig::new(cli_crypto);
        ccfg.transport_config(pqc_transport_config());
        let mut ep = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        ep.set_default_client_config(ccfg);
        let c = ep.connect(srv_addr, MINISDR_NEUTRAL_SNI).unwrap().await.unwrap();
        verify_multi_profile_client_post_handshake(&c, CryptoProfileId::HybridBalanced, ns, &server_rec).unwrap();
        let mut r = c.accept_uni().await.unwrap();
        assert_eq!(r.read_to_end(8).await.unwrap(), b"ok");
        tokio::time::sleep(Duration::from_millis(25)).await;
        c.close(0u32.into(), b"done");
        ep.wait_idle().await;
    }

    // 3. ClassicFast MUST be rejected when ClassicFastPolicy::DisabledByDefault!
    {
        let cli_crypto = build_profile_client_quic_crypto(
            CryptoProfileId::ClassicFast,
            &client_id,
            &server_rec,
            rustls::client::Resumption::disabled(),
            ns,
        )
        .unwrap();
        let mut ep = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        ep.set_default_client_config(ClientConfig::new(cli_crypto));
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            ep.connect(srv_addr, MINISDR_NEUTRAL_SNI).unwrap(),
        )
        .await;
        assert!(!matches!(res, Ok(Ok(_))), "ClassicFast must be rejected by default");
    }

    // 4. Classical X25519-only client against HybridBalanced ALPN MUST be rejected!
    {
        let (cert, key) = client_id.generate_ed25519_self_signed_cert(MINISDR_NEUTRAL_SNI).unwrap();
        let mut prov = (*classic_fast_client_crypto_provider()).clone();
        prov.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(prov))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AllowAnyServerForNegativeTest))
            .with_client_auth_cert(vec![cert], (*key).clone_key())
            .unwrap();
        tls.alpn_protocols = vec![CryptoProfileId::HybridBalanced.wire_alpn(ns).unwrap().to_vec()];
        let qcfg = QuicClientConfig::with_initial(Arc::new(tls), quic_initial_suite().unwrap()).unwrap();
        let mut ep = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        ep.set_default_client_config(ClientConfig::new(Arc::new(qcfg)));
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            ep.connect(srv_addr, MINISDR_NEUTRAL_SNI).unwrap(),
        )
        .await;
        assert!(!matches!(res, Ok(Ok(_))), "X25519-only downgrade against HybridBalanced must fail");
    }

    // 5. AES-128-only client against HybridBalanced ALPN MUST be rejected!
    {
        let (cert, key) = client_id.generate_ed25519_self_signed_cert(MINISDR_NEUTRAL_SNI).unwrap();
        let mut prov = (*hybrid_balanced_client_crypto_provider()).clone();
        prov.cipher_suites = vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(prov))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AllowAnyServerForNegativeTest))
            .with_client_auth_cert(vec![cert], (*key).clone_key())
            .unwrap();
        tls.alpn_protocols = vec![CryptoProfileId::HybridBalanced.wire_alpn(ns).unwrap().to_vec()];
        let qcfg = QuicClientConfig::with_initial(Arc::new(tls), quic_initial_suite().unwrap()).unwrap();
        let mut ep = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        ep.set_default_client_config(ClientConfig::new(Arc::new(qcfg)));
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            ep.connect(srv_addr, MINISDR_NEUTRAL_SNI).unwrap(),
        )
        .await;
        assert!(!matches!(res, Ok(Ok(_))), "AES-128-only downgrade against HybridBalanced must fail");
    }

    // 6. Unpinned stranger MUST be rejected on HybridBalanced even while active_pairing is open!
    {
        let cli_crypto = build_profile_client_quic_crypto(
            CryptoProfileId::HybridBalanced,
            &stranger_id,
            &server_rec,
            rustls::client::Resumption::disabled(),
            ns,
        )
        .unwrap();
        let mut ep = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        ep.set_default_client_config(ClientConfig::new(cli_crypto));
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            ep.connect(srv_addr, MINISDR_NEUTRAL_SNI).unwrap(),
        )
        .await;
        if let Ok(Ok(conn)) = res {
            let uni = tokio::time::timeout(Duration::from_secs(2), conn.accept_uni())
                .await
                .expect("server must promptly close rejected stranger");
            assert!(
                uni.is_err(),
                "Quarantined pairing peer must NEVER stay connected on HybridBalanced"
            );
        }
    }

    // 7. Atomic revocation across ALL profiles invalidates BOTH Cnsa2Strict and HybridBalanced tickets!
    assert!(trust.lock().unwrap().revoke_peer(&client_fp));
    for prof in [CryptoProfileId::Cnsa2Strict, CryptoProfileId::HybridBalanced] {
        let cli_crypto = build_profile_client_quic_crypto(
            prof,
            &client_id,
            &server_rec,
            client_pool.resumption_for_peer_profile(&server_rec.canonical_fp_sha384, prof),
            ns,
        )
        .unwrap();
        let mut ccfg = ClientConfig::new(cli_crypto);
        ccfg.transport_config(pqc_transport_config());
        let mut ep = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        ep.set_default_client_config(ccfg);
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            ep.connect(srv_addr, MINISDR_NEUTRAL_SNI).unwrap(),
        )
        .await;
        if let Ok(Ok(conn)) = res {
            let uni = tokio::time::timeout(Duration::from_secs(2), conn.accept_uni())
                .await
                .expect("revoked peer must promptly close");
            assert!(
                uni.is_err(),
                "revoked peer ticket for {prof:?} must be rejected"
            );
        }
    }

    let seen = srv_task.await.unwrap();
    assert_eq!(seen, vec![CryptoProfileId::Cnsa2Strict, CryptoProfileId::HybridBalanced]);
    srv_ep.close(0u32.into(), b"done");
}

#[tokio::test]
async fn hybrid_balanced_client_rejects_malicious_aes128_only_server() {
    let ns = AppAlpnNamespace::MiniSdrRemoteControlV1;
    let server_id = DeviceIdentity::generate().unwrap();
    let client_id = DeviceIdentity::generate().unwrap();
    let server_rec = server_id.paired_peer_record(true);

    // Malicious server offering ONLY TLS13_AES_128_GCM_SHA256 with X25519MLKEM768 + Ed25519
    let mut mal_prov = (*hybrid_balanced_server_crypto_provider()).clone();
    mal_prov.cipher_suites = vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
    let (cert, key) = server_id.generate_ed25519_self_signed_cert(MINISDR_NEUTRAL_SNI).unwrap();
    let mut mal_tls = rustls::ServerConfig::builder_with_provider(Arc::new(mal_prov))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], (*key).clone_key())
        .unwrap();
    mal_tls.alpn_protocols = vec![CryptoProfileId::HybridBalanced.wire_alpn(ns).unwrap().to_vec()];
    let mal_quic =
        quinn::crypto::rustls::QuicServerConfig::with_initial(Arc::new(mal_tls), quic_initial_suite().unwrap())
            .unwrap();
    let srv_ep = Endpoint::server(
        ServerConfig::with_crypto(Arc::new(mal_quic)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    )
    .unwrap();
    let srv_addr = srv_ep.local_addr().unwrap();

    let srv_ep_bg = srv_ep.clone();
    let srv = tokio::spawn(async move {
        if let Ok(Some(inc)) = tokio::time::timeout(Duration::from_secs(2), srv_ep_bg.accept()).await {
            assert!(inc.await.is_err(), "malicious AES-128 server handshake must fail");
        }
    });

    let cli_crypto = build_profile_client_quic_crypto(
        CryptoProfileId::HybridBalanced,
        &client_id,
        &server_rec,
        rustls::client::Resumption::disabled(),
        ns,
    )
    .unwrap();
    let mut ep = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    ep.set_default_client_config(ClientConfig::new(cli_crypto));
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        ep.connect(srv_addr, MINISDR_NEUTRAL_SNI).unwrap(),
    )
    .await;
    assert!(
        !matches!(res, Ok(Ok(_))),
        "HybridBalanced client MUST reject malicious server selecting AES-128-GCM"
    );
    srv_ep.close(0u32.into(), b"done");
    let _ = srv.await;
}

#[test]
fn structured_session_storage_rejects_spoofed_subject_spki() {
    let victim = DeviceIdentity::generate().unwrap();
    let attacker = DeviceIdentity::generate().unwrap();
    let trust = Arc::new(Mutex::new(UnifiedTrustState::default()));
    trust
        .lock()
        .unwrap()
        .insert_paired_record(victim.paired_peer_record(true))
        .unwrap();

    // Attacker creates a valid Ed25519 cert whose SPKI is attacker's key, NOT victim's,
    // even if attacker embeds arbitrary CN bytes.
    let (attacker_cert, _) = attacker
        .generate_ed25519_self_signed_cert("victim-spoof-cn")
        .unwrap();
    let storage = PinnedOnlySessionStorage::for_unified_profile(
        Arc::clone(&trust),
        rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    );

    // Construct a synthetic rustls ServerSessionValue carrying attacker_cert
    let mut ssv = Vec::new();
    ssv.push(0); // no sni
    ssv.extend_from_slice(&0x0304_u16.to_be_bytes()); // TLS 1.3
    ssv.extend_from_slice(&0x1303_u16.to_be_bytes()); // ChaCha20-Poly1305
    ssv.push(32);
    ssv.extend_from_slice(&[0xAA; 32]); // master_secret
    ssv.push(0); // extended_ms
    ssv.push(1); // has_client_cert_chain
    let leaf = attacker_cert.as_ref();
    let chain_len = 3 + leaf.len();
    ssv.extend_from_slice(&[(chain_len >> 16) as u8, (chain_len >> 8) as u8, chain_len as u8]);
    ssv.extend_from_slice(&[(leaf.len() >> 16) as u8, (leaf.len() >> 8) as u8, leaf.len() as u8]);
    ssv.extend_from_slice(leaf);
    assert!(
        !storage.is_session_still_pinned(&ssv),
        "attacker cert must be rejected by strict TBS #7 SPKI extraction"
    );

    // Also verify wrong cipher suite (AES-128 = 0x1301) is rejected even for pinned victim cert!
    let (victim_cert, _) = victim
        .generate_ed25519_self_signed_cert(MINISDR_NEUTRAL_SNI)
        .unwrap();
    let mut ssv_wrong_suite = Vec::new();
    ssv_wrong_suite.push(0);
    ssv_wrong_suite.extend_from_slice(&0x0304_u16.to_be_bytes());
    ssv_wrong_suite.extend_from_slice(&0x1301_u16.to_be_bytes()); // AES-128!
    ssv_wrong_suite.push(32);
    ssv_wrong_suite.extend_from_slice(&[0xAA; 32]);
    ssv_wrong_suite.push(0);
    ssv_wrong_suite.push(1);
    let vleaf = victim_cert.as_ref();
    let vchain = 3 + vleaf.len();
    ssv_wrong_suite.extend_from_slice(&[(vchain >> 16) as u8, (vchain >> 8) as u8, vchain as u8]);
    ssv_wrong_suite.extend_from_slice(&[(vleaf.len() >> 16) as u8, (vleaf.len() >> 8) as u8, vleaf.len() as u8]);
    ssv_wrong_suite.extend_from_slice(vleaf);
    assert!(
        !storage.is_session_still_pinned(&ssv_wrong_suite),
        "session ticket with downgraded AES-128 cipher suite must be rejected"
    );

    // Valid ChaCha20 + victim Ed25519 SPKI passes!
    ssv_wrong_suite[3..5].copy_from_slice(&0x1303_u16.to_be_bytes());
    assert!(storage.is_session_still_pinned(&ssv_wrong_suite));
}
