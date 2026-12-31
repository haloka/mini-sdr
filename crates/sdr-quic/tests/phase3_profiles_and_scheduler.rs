#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use sdr_crypto::{
    AppAlpnNamespace, ClassicFastPolicy, CryptoProfileId, DeviceIdentity,
    MultiProfileServerOptions, PairedPeerRecord, PeerSessionStorePool, UnifiedTrustState,
};
use sdr_quic::{
    HostDatagramScheduler, MAX_CONNS_PER_PEER, SdrMultiProfileQuicServer, SdrPeerConnectionTracker,
    SdrQuicClient, SdrTransportProfile,
};
use sdr_udp_relay::{PacketBufPool, SdrRelayMuxSocket};

fn build_paired_pair() -> (DeviceIdentity, DeviceIdentity, PairedPeerRecord, PairedPeerRecord) {
    let srv_id = DeviceIdentity::generate().unwrap();
    let cli_id = DeviceIdentity::generate().unwrap();
    let srv_rec = srv_id.paired_peer_record(true);
    let cli_rec = cli_id.paired_peer_record(true);
    (srv_id, cli_id, srv_rec, cli_rec)
}

#[tokio::test]
async fn multi_profile_server_and_host_datagram_scheduler_preempt_pong_zero_video_loss() {
    let (srv_id, cli_id, srv_rec, cli_rec) = build_paired_pair();
    let mut trust = UnifiedTrustState::default();
    trust.insert_paired_record(cli_rec.clone()).unwrap();
    let trust = Arc::new(Mutex::new(trust));

    let (srv_sock, srv_mux) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let server = SdrMultiProfileQuicServer::bind_on_socket(
        srv_sock,
        &srv_id,
        Arc::clone(&trust),
        MultiProfileServerOptions {
            namespaces: vec![AppAlpnNamespace::MiniSdrRemoteControlV1],
            enable_hybrid_balanced: true,
            classic_fast_policy: ClassicFastPolicy::ExplicitlyEnabledForRestrictedLowPower,
        },
        srv_mux.registry(),
        4 * 1024 * 1024,
        1024 * 1024,
        Some(SdrTransportProfile::DirectLan),
        40,
    )
    .unwrap();
    let srv_addr = server.local_addr().unwrap();

    let (cli_sock, _) = SdrRelayMuxSocket::bind(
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

    // Connect with all 3 CryptoProfileId tiers + custom initial_rtt_override!
    for profile in [
        CryptoProfileId::Cnsa2Strict,
        CryptoProfileId::HybridBalanced,
        CryptoProfileId::ClassicFast,
    ] {
        let (acc_res, cli_res) = tokio::join!(
            server.accept(),
            client.connect_with_profile_and_initial_rtt(
                srv_addr,
                &cli_id,
                &srv_rec,
                profile,
                SdrTransportProfile::DirectLan,
                Some(Duration::from_millis(25)),
            )
        );
        let acc = acc_res.unwrap().unwrap();
        let (cli_conn, _) = cli_res.unwrap();
        assert_eq!(acc.negotiated_profile, profile);
        assert_eq!(acc.canonical_fp_sha384, cli_rec.canonical_fp_sha384);

        if profile == CryptoProfileId::HybridBalanced {
            // Exercise HostDatagramScheduler: flood 40 video shards + 10 high-priority 60B Pongs
            let sched = HostDatagramScheduler::spawn(acc.conn.clone(), 32, 64);
            let rx_task = tokio::spawn(async move {
                let mut pongs = 0_u64;
                let mut vids = 0_u64;
                while pongs < 10 || vids < 40 {
                    match tokio::time::timeout(Duration::from_secs(2), cli_conn.read_datagram())
                        .await
                    {
                        Ok(Ok(d)) => {
                            if d.len() == 60 && d[0] == 0x07 {
                                pongs += 1;
                            } else if d.len() == 1000 && d[0] == 0x06 {
                                vids += 1;
                            }
                        }
                        _ => break,
                    }
                }
                (pongs, vids)
            });

            for i in 0..40_u8 {
                let mut v = vec![0x06_u8; 1000];
                v[1] = i;
                sched.send_video(Bytes::from(v)).await.unwrap();
                if i % 4 == 0 {
                    let mut p = vec![0x07_u8; 60];
                    p[1] = i;
                    sched.try_send_high_prio(Bytes::from(p)).unwrap();
                }
            }
            let (pongs, vids) = rx_task.await.unwrap();
            assert_eq!(pongs, 10, "all 10 high-priority Pongs must arrive");
            assert_eq!(
                vids, 40,
                "all 40 video shards must arrive with zero scheduler loss"
            );
            let stats = sched.stats();
            assert_eq!(stats.high_prio_sent, 10);
            assert_eq!(stats.video_sent, 40);
            assert_eq!(stats.send_errors, 0);
            sched.abort();
        } else {
            cli_conn.close(0u32.into(), b"done");
            acc.conn.close(0u32.into(), b"done");
        }
    }

    server.close();
    client.close();
}

#[tokio::test]
async fn peer_connection_tracker_protects_dual_active_active_legs_from_eviction() {
    let (srv_id, cli_id, srv_rec, cli_rec) = build_paired_pair();
    let mut trust = UnifiedTrustState::default();
    trust.insert_paired_record(cli_rec.clone()).unwrap();
    let trust = Arc::new(Mutex::new(trust));

    let (srv_sock, srv_mux) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let server = SdrMultiProfileQuicServer::bind_on_socket(
        srv_sock,
        &srv_id,
        Arc::clone(&trust),
        MultiProfileServerOptions {
            namespaces: vec![AppAlpnNamespace::MiniSdrRemoteControlV1],
            enable_hybrid_balanced: true,
            classic_fast_policy: ClassicFastPolicy::DisabledByDefault,
        },
        srv_mux.registry(),
        4 * 1024 * 1024,
        1024 * 1024,
        Some(SdrTransportProfile::DirectLan),
        40,
    )
    .unwrap();
    let srv_addr = server.local_addr().unwrap();

    let (cli_sock, _) = SdrRelayMuxSocket::bind(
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

    let tracker = SdrPeerConnectionTracker::new();
    let mut conns = Vec::new();
    let total = MAX_CONNS_PER_PEER + 2;
    for idx in 1..=(total as u64) {
        let (acc_res, cli_res) = tokio::join!(
            server.accept(),
            client.connect_with_profile_and_initial_rtt(
                srv_addr,
                &cli_id,
                &srv_rec,
                CryptoProfileId::HybridBalanced,
                SdrTransportProfile::DirectLan,
                None,
            )
        );
        let acc = acc_res.unwrap().unwrap();
        let (cli_conn, _) = cli_res.unwrap();
        // Protect active-active primary (conn_id=1) AND secondary (conn_id=2)!
        tracker.register_with_protected(cli_rec.canonical_fp_sha384, idx, acc.conn.clone(), &[1, 2]);
        conns.push((idx, acc.conn, cli_conn));
    }

    // Active-Active legs 1 & 2 MUST remain open while surplus idle connections (3, 4) were evicted!
    assert!(
        conns[0].1.close_reason().is_none(),
        "protected primary leg 1 must stay open"
    );
    assert!(
        conns[1].1.close_reason().is_none(),
        "protected secondary leg 2 must stay open"
    );
    assert!(
        conns[2].1.close_reason().is_some(),
        "unprotected leg 3 must be evicted"
    );
    assert!(
        conns[3].1.close_reason().is_some(),
        "unprotected leg 4 must be evicted"
    );

    tracker.revoke_peer(&cli_rec.canonical_fp_sha384);
    assert!(conns[0].1.close_reason().is_some());
    assert!(conns[1].1.close_reason().is_some());

    server.close();
    client.close();
}
