#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::AsyncUdpSocket;
use quinn::udp::Transmit;
use sdr_udp_relay::{
    CalleeRelayInviteDedupCache, CnurV3ClientConfig, CnurV3RelayEvent, CnurV3SessionCredentials,
    CnurV3UdpRelayClient, HandshakeBoosterRole, OsQuinnUdpIo, PacketBufPool, SdrHandshakeBooster,
    SdrRelayMuxSocket, UdpDatagramIo, compute_cnur_v3_initial_rtt,
};
use sdr_wire::{
    CNUR_V3_FLAG_PEER_BOUND, CnurV3C2rControlPacket, CnurV3Direction, CnurV3Key, CnurV3ObfKey,
    CnurV3ReplayWindow, CnurV3RoleSubkeys, CnurV3Token, cnur_v3_compute_cookie24,
    decode_v3_c2r_control, decode_v3_data_frame, encode_v3_bind_ack, encode_v3_bind_challenge,
    encode_v3_data_frame,
};
use tokio::net::UdpSocket;

fn shannon_entropy_bits_per_byte(samples: &[u8]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut counts = [0_u64; 256];
    for &b in samples {
        counts[usize::from(b)] += 1;
    }
    let total = samples.len() as f64;
    let mut h = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / total;
            h -= p * p.log2();
        }
    }
    h
}

/// Minimal in-process pure-safe CNUR v3 2-peer relay server for deterministic client & wire tests.
async fn spawn_mock_cnur_v3_relay(
    tok_a: [u8; 8],
    key_a: [u8; 32],
    tok_b: [u8; 8],
    key_b: [u8; 32],
    open_unix_sec: u64,
    captured_wire_tx: Option<tokio::sync::mpsc::UnboundedSender<(bool, Vec<u8>)>>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind mock v3 relay");
    let addr = sock.local_addr().unwrap();
    let cookie_secret = [0x99_u8; 32];
    let sub_a = CnurV3RoleSubkeys::derive(&key_a, &tok_a);
    let sub_b = CnurV3RoleSubkeys::derive(&key_b, &tok_b);

    let handle = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        let mut bound_a: Option<SocketAddr> = None;
        let mut bound_b: Option<SocketAddr> = None;
        let mut win_a = CnurV3ReplayWindow::new();
        let mut win_b = CnurV3ReplayWindow::new();
        let mut seq_r2c_a: u32 = 0;
        let mut seq_r2c_b: u32 = 0;
        let mut srv_nonce_counter: u64 = 1;
        let open_mono = Instant::now();
        let cur_bucket = || (open_unix_sec + open_mono.elapsed().as_secs()) / 30;
        let mut next_srv_nonce = || -> [u8; 12] {
            srv_nonce_counter = srv_nonce_counter.wrapping_add(1);
            let mut n = [0x5C_u8; 12];
            n[4..12].copy_from_slice(&srv_nonce_counter.to_be_bytes());
            n
        };

        loop {
            let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let pkt = &buf[..n];
            let bkt = cur_bucket();
            let buckets = [bkt.saturating_sub(1), bkt, bkt.saturating_add(1)];

            // Control-first try for Role A & Role B
            let mut handled = false;
            for (is_a, tok, sub) in [(true, tok_a, &sub_a), (false, tok_b, &sub_b)] {
                if let Some(ctrl) = decode_v3_c2r_control(sub, pkt) {
                    handled = true;
                    if let Some(ref tx) = captured_wire_tx {
                        let _ = tx.send((true, pkt.to_vec()));
                    }
                    match ctrl {
                        CnurV3C2rControlPacket::BindReq(req) => {
                            let cookie = cnur_v3_compute_cookie24(
                                &cookie_secret,
                                src,
                                &tok,
                                &req.nonce16,
                                req.rebind_seq,
                                bkt,
                            );
                            let sn = next_srv_nonce();
                            let resp = encode_v3_bind_challenge(
                                sub,
                                &tok,
                                &sn,
                                &req.nonce16,
                                &cookie,
                                0,
                                &[0xAA, 0xBB, 0xCC],
                            )
                            .unwrap();
                            let _ = sock.send_to(&resp, src).await;
                        }
                        CnurV3C2rControlPacket::BindConfirm(conf) => {
                            let cookie_ok = buckets.iter().any(|&b| {
                                cnur_v3_compute_cookie24(
                                    &cookie_secret,
                                    src,
                                    &tok,
                                    &conf.orig_req_nonce16,
                                    conf.rebind_seq,
                                    b,
                                ) == conf.cookie24
                            });
                            if !cookie_ok {
                                break;
                            }
                            let was_paired = bound_a.is_some() && bound_b.is_some();
                            if is_a {
                                bound_a = Some(src);
                            } else {
                                bound_b = Some(src);
                            }
                            let now_paired = bound_a.is_some() && bound_b.is_some();
                            let flags = if now_paired {
                                CNUR_V3_FLAG_PEER_BOUND
                            } else {
                                0
                            };
                            let sn = next_srv_nonce();
                            let ack = encode_v3_bind_ack(
                                sub,
                                &tok,
                                &sn,
                                flags,
                                conf.rebind_seq,
                                &[0_u8; 8],
                                &[0x11, 0x22],
                            )
                            .unwrap();
                            let _ = sock.send_to(&ack, src).await;
                            // Async newlyPaired notification to the other already-bound peer!
                            if !was_paired && now_paired {
                                if is_a {
                                    if let Some(peer_addr) = bound_b {
                                        let sn2 = next_srv_nonce();
                                        let notify = encode_v3_bind_ack(
                                            &sub_b,
                                            &tok_b,
                                            &sn2,
                                            CNUR_V3_FLAG_PEER_BOUND,
                                            1,
                                            &[0_u8; 8],
                                            &[0x33],
                                        )
                                        .unwrap();
                                        let _ = sock.send_to(&notify, peer_addr).await;
                                    }
                                } else if let Some(peer_addr) = bound_a {
                                    let sn2 = next_srv_nonce();
                                    let notify = encode_v3_bind_ack(
                                        &sub_a,
                                        &tok_a,
                                        &sn2,
                                        CNUR_V3_FLAG_PEER_BOUND,
                                        1,
                                        &[0_u8; 8],
                                        &[0x44],
                                    )
                                    .unwrap();
                                    let _ = sock.send_to(&notify, peer_addr).await;
                                }
                            }
                        }
                    }
                    break;
                }
            }
            if handled {
                continue;
            }
            // Data path try for Role A & Role B
            for (is_a, tok, sub) in [(true, tok_a, &sub_a), (false, tok_b, &sub_b)] {
                let (src_matches, win, peer_opt, dst_sub, dst_tok, dst_seq) = if is_a {
                    (
                        bound_a == Some(src),
                        &mut win_a,
                        bound_b,
                        &sub_b,
                        &tok_b,
                        &mut seq_r2c_b,
                    )
                } else {
                    (
                        bound_b == Some(src),
                        &mut win_b,
                        bound_a,
                        &sub_a,
                        &tok_a,
                        &mut seq_r2c_a,
                    )
                };
                if !src_matches {
                    continue;
                }
                if let Ok((_seq, payload)) =
                    decode_v3_data_frame(sub, CnurV3Direction::C2r, &tok, pkt, Some(win))
                {
                    if let Some(ref tx) = captured_wire_tx {
                        let _ = tx.send((false, pkt.to_vec()));
                    }
                    if let Some(peer_addr) = peer_opt {
                        *dst_seq = dst_seq.saturating_add(1);
                        if let Ok(fwd) = encode_v3_data_frame(
                            dst_sub,
                            CnurV3Direction::R2c,
                            dst_tok,
                            *dst_seq,
                            &payload,
                        ) {
                            let _ = sock.send_to(&fwd, peer_addr).await;
                        }
                    }
                    break;
                }
            }
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn cnur_v3_client_4way_async_newly_paired_and_whitening_entropy() {
    let obf_key = [0x51_u8; 32];
    let tok_a = [0xA1_u8; 8];
    let key_a = [0x11_u8; 32];
    let tok_b = [0xB2_u8; 8];
    let key_b = [0x22_u8; 32];
    // Deliberately use a server timestamp far in the past (2020) to verify wall-clock drift immunity!
    let open_unix_sec = 1_600_000_000_u64;

    let (cap_tx, mut cap_rx) = tokio::sync::mpsc::unbounded_channel();
    let (relay_addr, relay_task) =
        spawn_mock_cnur_v3_relay(tok_a, key_a, tok_b, key_b, open_unix_sec, Some(cap_tx)).await;

    let pool_a = PacketBufPool::new();
    let (_sock_a, mux_a) =
        SdrRelayMuxSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), pool_a, None).unwrap();
    let slot_a = mux_a.allocate_relay_slot().unwrap();
    let io_a = Arc::new(
        OsQuinnUdpIo::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap(),
    );
    let mut handle_a = CnurV3UdpRelayClient::spawn(
        io_a,
        CnurV3SessionCredentials {
            relay_addr,
            role_token: CnurV3Token::new(tok_a),
            role_key: CnurV3Key::new(key_a),
            relay_obf_key: CnurV3ObfKey::new(obf_key),
            server_open_unix_sec: open_unix_sec,
            max_payload_bytes: sdr_wire::CNUR_V3_MAX_QUIC_PAYLOAD_BYTES,
            idle_timeout: Duration::from_secs(30),
        },
        CnurV3ClientConfig::default(),
        slot_a,
        None,
    )
    .unwrap();

    // Peer A binds first -> peer_bound == false initially!
    let bound_a = handle_a.wait_bound(Duration::from_secs(2)).await.unwrap();
    assert!(bound_a.is_bound);
    assert!(!bound_a.peer_bound);

    // Peer B binds shortly after -> Peer A receives async newlyPaired BIND_ACK!
    let pool_b = PacketBufPool::new();
    let (_sock_b, mux_b) =
        SdrRelayMuxSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), pool_b, None).unwrap();
    let slot_b = mux_b.allocate_relay_slot().unwrap();
    let io_b = Arc::new(
        OsQuinnUdpIo::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap(),
    );
    let mut handle_b = CnurV3UdpRelayClient::spawn(
        io_b,
        CnurV3SessionCredentials {
            relay_addr,
            role_token: CnurV3Token::new(tok_b),
            role_key: CnurV3Key::new(key_b),
            relay_obf_key: CnurV3ObfKey::new(obf_key),
            server_open_unix_sec: open_unix_sec,
            max_payload_bytes: sdr_wire::CNUR_V3_MAX_QUIC_PAYLOAD_BYTES,
            idle_timeout: Duration::from_secs(30),
        },
        CnurV3ClientConfig::default(),
        slot_b,
        None,
    )
    .unwrap();

    let (paired_a, paired_b) = tokio::join!(
        handle_a.wait_peer_bound(Duration::from_secs(2)),
        handle_b.wait_peer_bound(Duration::from_secs(2))
    );
    assert!(paired_a.unwrap().peer_bound);
    assert!(paired_b.unwrap().peer_bound);

    // Verify Karn initial_rtt helper bounds
    assert_eq!(
        compute_cnur_v3_initial_rtt(Some(Duration::from_millis(20)), 40),
        Duration::from_millis(22)
    );
    assert_eq!(
        compute_cnur_v3_initial_rtt(Some(Duration::from_millis(50)), 40),
        Duration::from_millis(50)
    );
    assert_eq!(
        compute_cnur_v3_initial_rtt(Some(Duration::from_millis(300)), 40),
        Duration::from_millis(120)
    );

    // Verify zero-byte all-zero payload whitening entropy across 1,000 data frames
    let sub_a = CnurV3RoleSubkeys::derive(&key_a, &tok_a);
    let mut replay_win = CnurV3ReplayWindow::new();
    let zero_payload = [0_u8; 1200];
    let mut data_wire_concat = Vec::with_capacity(1_000 * 1220);
    let mut first_8_set: HashSet<[u8; 8]> = HashSet::with_capacity(1_100);
    for seq in 1..=1_000_u32 {
        let frame = encode_v3_data_frame(
            &sub_a,
            CnurV3Direction::C2r,
            &tok_a,
            seq,
            &zero_payload,
        )
        .unwrap();
        let prefix: [u8; 8] = frame[0..8].try_into().unwrap();
        assert!(
            first_8_set.insert(prefix),
            "duplicate first-8B wire prefix detected at seq={seq}"
        );
        let (dec_seq, dec_payload) = decode_v3_data_frame(
            &sub_a,
            CnurV3Direction::C2r,
            &tok_a,
            &frame,
            Some(&mut replay_win),
        )
        .unwrap();
        assert_eq!(dec_seq, seq);
        assert_eq!(dec_payload, zero_payload);
        // Immediate replay MUST be rejected by 2048-bit sliding window!
        assert!(
            decode_v3_data_frame(
                &sub_a,
                CnurV3Direction::C2r,
                &tok_a,
                &frame,
                Some(&mut replay_win),
            )
            .is_err()
        );
        data_wire_concat.extend_from_slice(&frame);
    }
    let data_entropy = shannon_entropy_bits_per_byte(&data_wire_concat);
    assert!(
        data_entropy >= 7.80,
        "whitened data entropy {data_entropy:.4} < 7.80 bits/byte"
    );

    // Verify captured control packets from real 4-way handshake also exist and have unique prefixes
    let mut ctrl_seen = 0_usize;
    while let Ok((is_ctrl, pkt)) = cap_rx.try_recv() {
        if is_ctrl {
            ctrl_seen += 1;
            let prefix: [u8; 8] = pkt[0..8].try_into().unwrap();
            assert!(first_8_set.insert(prefix));
        }
    }
    assert!(
        ctrl_seen >= 4,
        "expected >= 4 control handshake packets, got {ctrl_seen}"
    );

    handle_a.abort();
    handle_b.abort();
    relay_task.abort();
}

#[test]
fn callee_relay_invite_dedup_cache_prevents_duplicate_spawn() {
    let mut cache = CalleeRelayInviteDedupCache::new();
    let t0 = Instant::now();
    assert!(cache.check_and_insert("sess-001", [0x11; 8], t0));
    assert!(
        !cache.check_and_insert("sess-001", [0x11; 8], t0 + Duration::from_secs(5)),
        "duplicate (session_id, T_role) must be rejected"
    );
    assert!(
        cache.check_and_insert("sess-001", [0x22; 8], t0 + Duration::from_secs(5)),
        "different T_role for same session_id is distinct"
    );
    assert!(
        cache.check_and_insert("sess-001", [0x11; 8], t0 + Duration::from_secs(125)),
        "expired entry past 120s TTL is evicted"
    );
}

#[tokio::test]
async fn handshake_booster_enforces_zero_direct_server_amplification_and_cancels_on_1rtt() {
    let receiver = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let recv_addr = receiver.local_addr().unwrap();

    // 1. ServerRelaySlotsOnly booster MUST skip direct unverified IP completely (0 extra copies!)
    let (srv_sock, srv_mux) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let srv_booster = SdrHandshakeBooster::wrap(
        srv_sock,
        HandshakeBoosterRole::ServerRelaySlotsOnly,
        Some(srv_mux.registry()),
    );
    let long_hdr = [0xC3_u8; 1200]; // QUIC Initial Long Header (MSB=1)
    let tx = Transmit {
        destination: recv_addr,
        ecn: None,
        contents: &long_hdr,
        segment_size: None,
        src_ip: None,
    };
    let mut srv_poller = Arc::clone(&srv_booster).create_io_poller();
    std::future::poll_fn(|cx| srv_poller.as_mut().poll_writable(cx))
        .await
        .unwrap();
    srv_booster.try_send(&tx).unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    let srv_stats = srv_booster.stats();
    assert_eq!(srv_stats.extra_copies_scheduled, 0);
    assert_eq!(srv_stats.extra_copies_sent, 0);
    assert_eq!(srv_stats.direct_server_packets_skipped, 1);

    // 2. Client booster with Cnsa2Strict triple-copy schedules 2 delayed copies (+18ms, +36ms),
    //    and sending a Short-Header (1-RTT, MSB=0) cancels queued copies immediately!
    let (cli_sock, _) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let cli_booster = SdrHandshakeBooster::wrap(
        cli_sock,
        HandshakeBoosterRole::Client {
            triple_copy_for_cnsa2: true,
        },
        None,
    );
    let mut cli_poller = Arc::clone(&cli_booster).create_io_poller();
    std::future::poll_fn(|cx| cli_poller.as_mut().poll_writable(cx))
        .await
        .unwrap();
    cli_booster.try_send(&tx).unwrap();
    let after_lh = cli_booster.stats();
    assert_eq!(after_lh.extra_copies_scheduled, 2);

    let short_hdr = [0x40_u8; 64]; // QUIC 1-RTT Short Header (MSB=0)
    // Outbound Short-Header MUST NOT prematurely cancel pending Long-Header copies (prevents
    // server's speculative NEW_SESSION_TICKET from canceling ServerHello/Finished booster copies!).
    let tx_short = Transmit {
        destination: recv_addr,
        ecn: None,
        contents: &short_hdr,
        segment_size: None,
        src_ip: None,
    };
    std::future::poll_fn(|cx| cli_poller.as_mut().poll_writable(cx))
        .await
        .unwrap();
    cli_booster.try_send(&tx_short).unwrap();
    assert_eq!(cli_booster.stats().extra_copies_cancelled_on_1rtt, 0);

    // Inbound speculative Short-Header (e.g. server NEW_SESSION_TICKET sent alongside ServerHello)
    // arriving BEFORE the client has transmitted its Handshake flight (`0xE0`, ClientFinished)
    // MUST NOT prematurely disable client-side boosting!
    let cli_addr = cli_booster.local_addr().unwrap();
    receiver.send_to(&short_hdr, cli_addr).await.unwrap();
    let mut rx_buf = [0_u8; 256];
    let mut rx_meta = [quinn::udp::RecvMeta::default(); 1];
    std::future::poll_fn(|cx| {
        let mut slice = [std::io::IoSliceMut::new(&mut rx_buf)];
        cli_booster.poll_recv(cx, &mut slice, &mut rx_meta)
    })
    .await
    .unwrap();
    assert_eq!(cli_booster.stats().extra_copies_cancelled_on_1rtt, 0);

    // Client now sends its Handshake flight (`0xE0` Long-Header Handshake = ClientFinished) -> gets boosted!
    let hs_pkt = [0xE0_u8; 64];
    let tx_hs = Transmit {
        destination: recv_addr,
        ecn: None,
        contents: &hs_pkt,
        segment_size: None,
        src_ip: None,
    };
    std::future::poll_fn(|cx| cli_poller.as_mut().poll_writable(cx))
        .await
        .unwrap();
    cli_booster.try_send(&tx_hs).unwrap();
    assert_eq!(cli_booster.stats().extra_copies_scheduled, 4);

    // Now receiving an INBOUND 1-RTT Short-Header (`HANDSHAKE_DONE`) proves handshake completion
    // and IMMEDIATELY cancels all queued Long-Header copies!
    receiver.send_to(&short_hdr, cli_addr).await.unwrap();
    std::future::poll_fn(|cx| {
        let mut slice = [std::io::IoSliceMut::new(&mut rx_buf)];
        cli_booster.poll_recv(cx, &mut slice, &mut rx_meta)
    })
    .await
    .unwrap();
    let after_sh = cli_booster.stats();
    assert_eq!(after_sh.extra_copies_cancelled_on_1rtt, 4);

    // Subsequent Long-Header to same peer after inbound 1-RTT seen schedules 0 extra copies
    std::future::poll_fn(|cx| cli_poller.as_mut().poll_writable(cx))
        .await
        .unwrap();
    cli_booster.try_send(&tx).unwrap();
    assert_eq!(cli_booster.stats().extra_copies_scheduled, 4);

    // P1-1: ServerRelaySlotsOnly poll_recv MUST ignore forged public 1-byte `0x00` Short-Header
    // floods from unregistered IPs (zero growth in short_header_seen -> OOM-DoS immune)!
    let srv_addr = srv_booster.local_addr().unwrap();
    for port_idx in 0..8_u16 {
        let spoof = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        spoof.send_to(&[0x00_u8], srv_addr).await.unwrap();
        let mut sbuf = [0_u8; 64];
        let mut smeta = [quinn::udp::RecvMeta::default(); 1];
        std::future::poll_fn(|cx| {
            let mut slice = [std::io::IoSliceMut::new(&mut sbuf)];
            srv_booster.poll_recv(cx, &mut slice, &mut smeta)
        })
        .await
        .unwrap();
        let _ = port_idx;
    }
    assert_eq!(
        srv_booster.tracked_peer_counts(),
        (0, 0, 0),
        "forged public 1-byte 0x00 packets MUST NOT populate ServerRelaySlotsOnly booster state"
    );

    // P1-1: Reconnecting / resetting peer restores cold-start boosting cleanly!
    cli_booster.reset_peer(recv_addr);
    assert_eq!(cli_booster.tracked_peer_counts(), (0, 0, 0));
    std::future::poll_fn(|cx| cli_poller.as_mut().poll_writable(cx))
        .await
        .unwrap();
    cli_booster.try_send(&tx).unwrap();
    assert_eq!(
        cli_booster.stats().extra_copies_scheduled,
        6,
        "reconnected peer must regain cold-start Long-Header boosting"
    );
}

#[tokio::test]
async fn cnur_v3_rebind_outage_past_500ms_resets_and_heals_on_nat_port_change() {
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Debug)]
    struct SwitchableBlackholeIo {
        inner: std::sync::Mutex<Arc<OsQuinnUdpIo>>,
        drop_all: Arc<AtomicBool>,
    }
    impl SwitchableBlackholeIo {
        fn swap_socket(&self, new_io: Arc<OsQuinnUdpIo>) {
            *self.inner.lock().unwrap() = new_io;
        }
    }
    impl UdpDatagramIo for SwitchableBlackholeIo {
        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            self.inner.lock().unwrap().local_addr()
        }
        fn gro_segments(&self) -> usize {
            1
        }
        fn max_gso_segments(&self) -> usize {
            1
        }
        fn try_recv_batch(
            &self,
            bufs: &mut [std::io::IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> std::io::Result<usize> {
            let io = self.inner.lock().unwrap().clone();
            let res = io.try_recv_batch(bufs, meta);
            if self.drop_all.load(Ordering::Relaxed) {
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
            res
        }
        fn try_send_transmit(&self, transmit: &Transmit<'_>) -> std::io::Result<()> {
            if self.drop_all.load(Ordering::Relaxed) {
                return Ok(());
            }
            let io = self.inner.lock().unwrap().clone();
            io.try_send_transmit(transmit)
        }
        fn poll_readable(&self, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            let io = self.inner.lock().unwrap().clone();
            io.poll_readable(cx)
        }
        fn poll_writable(&self, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            let io = self.inner.lock().unwrap().clone();
            io.poll_writable(cx)
        }
    }

    let obf_key = [0xAB_u8; 32];
    let tok_a = [0x31_u8; 8];
    let key_a = [0x41_u8; 32];
    let tok_b = [0x32_u8; 8];
    let key_b = [0x42_u8; 32];
    let open_unix_sec = 1_700_000_000_u64;
    let (relay_addr, relay_task) =
        spawn_mock_cnur_v3_relay(tok_a, key_a, tok_b, key_b, open_unix_sec, None).await;

    let drop_flag = Arc::new(AtomicBool::new(false));
    let io_a = Arc::new(SwitchableBlackholeIo {
        inner: std::sync::Mutex::new(Arc::new(
            OsQuinnUdpIo::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap(),
        )),
        drop_all: Arc::clone(&drop_flag),
    });

    let (sock_a, mux_a) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let slot_a = mux_a.allocate_relay_slot().unwrap();
    let vaddr_a = slot_a.virtual_addr();
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel();
    let cfg_a = CnurV3ClientConfig {
        keepalive_rebind_interval: Duration::from_secs(10),
        ..Default::default()
    };
    let mut handle_a = CnurV3UdpRelayClient::spawn(
        Arc::clone(&io_a) as Arc<dyn UdpDatagramIo>,
        CnurV3SessionCredentials {
            relay_addr,
            role_token: CnurV3Token::new(tok_a),
            role_key: CnurV3Key::new(key_a),
            relay_obf_key: CnurV3ObfKey::new(obf_key),
            server_open_unix_sec: open_unix_sec,
            max_payload_bytes: sdr_wire::CNUR_V3_MAX_QUIC_PAYLOAD_BYTES,
            idle_timeout: Duration::from_secs(30),
        },
        cfg_a,
        slot_a,
        Some(ev_tx),
    )
    .unwrap();

    let (_sock_b, mux_b) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let slot_b = mux_b.allocate_relay_slot().unwrap();
    let io_b = Arc::new(OsQuinnUdpIo::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap());
    let mut handle_b = CnurV3UdpRelayClient::spawn(
        io_b,
        CnurV3SessionCredentials {
            relay_addr,
            role_token: CnurV3Token::new(tok_b),
            role_key: CnurV3Key::new(key_b),
            relay_obf_key: CnurV3ObfKey::new(obf_key),
            server_open_unix_sec: open_unix_sec,
            max_payload_bytes: sdr_wire::CNUR_V3_MAX_QUIC_PAYLOAD_BYTES,
            idle_timeout: Duration::from_secs(30),
        },
        CnurV3ClientConfig::default(),
        slot_b,
        None,
    )
    .unwrap();

    let (pa, pb) = tokio::join!(
        handle_a.wait_peer_bound(Duration::from_secs(2)),
        handle_b.wait_peer_bound(Duration::from_secs(2))
    );
    assert!(pa.unwrap().peer_bound && pb.unwrap().peer_bound);

    // 1. Trigger a 650 ms outage during which Peer A sends >= 4 packets -> triggers initial NAT-drift
    //    rebind at 200 ms, which exhausts all retransmits during the outage!
    drop_flag.store(true, Ordering::Relaxed);
    let payload = [0xEE_u8; 64];
    for _ in 0..6 {
        let tx = Transmit {
            destination: vaddr_a,
            ecn: None,
            contents: &payload,
            segment_size: None,
            src_ip: None,
        };
        let _ = sock_a.try_send(&tx);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(850)).await;

    // 2. Network recovers on a NEW NAT source port (keepalive is still ~9 s away!).
    //    Send >= 4 packets -> `rebind_in_progress` MUST have reset so NAT-drift backoff triggers
    //    self-healing `Rebound` within <= 2 s (NOT stuck for 10 s)!
    io_a.swap_socket(Arc::new(
        OsQuinnUdpIo::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap(),
    ));
    drop_flag.store(false, Ordering::Relaxed);
    for _ in 0..6 {
        let tx = Transmit {
            destination: vaddr_a,
            ecn: None,
            contents: &payload,
            segment_size: None,
            src_ip: None,
        };
        let _ = sock_a.try_send(&tx);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let healed = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(ev) = ev_rx.recv().await {
            if matches!(ev, CnurV3RelayEvent::Rebound { .. }) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(
        healed,
        "CNUR v3 client must reset exhausted rebind_in_progress and self-heal on NAT port change well before 10 s keepalive"
    );

    handle_a.abort();
    handle_b.abort();
    relay_task.abort();
}

#[test]
fn packet_buf_pool_enforces_4096_hard_in_flight_cap() {
    use sdr_udp_relay::MAX_IN_FLIGHT_POOL_BLOCKS;
    let pool = PacketBufPool::new();
    let mut held = Vec::with_capacity(MAX_IN_FLIGHT_POOL_BLOCKS);
    for _ in 0..MAX_IN_FLIGHT_POOL_BLOCKS {
        held.push(pool.try_lease().expect("within 4096 cap"));
    }
    assert_eq!(pool.stats().in_flight, MAX_IN_FLIGHT_POOL_BLOCKS);
    assert!(pool.try_lease().is_none(), "4097th lease must fail closed");
    assert_eq!(pool.stats().pool_exhausted_drops, 1);

    held.pop();
    assert_eq!(pool.stats().in_flight, MAX_IN_FLIGHT_POOL_BLOCKS - 1);
    assert!(pool.try_lease().is_some());
}

#[tokio::test]
async fn relay_mux_slot_registry_matches_exact_addr_not_cidr() {
    let pool = PacketBufPool::new();
    let (_mux, handle) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        pool,
        None,
    )
    .unwrap();
    let registry = handle.registry();
    let fake_ip_tun = SocketAddr::from((Ipv4Addr::new(198, 18, 99, 77), 443));
    assert!(!registry.is_registered_relay_slot(fake_ip_tun));

    let slot = handle.allocate_relay_slot().unwrap();
    let vaddr = slot.virtual_addr();
    assert!(registry.is_registered_relay_slot(vaddr));
    assert!(!registry.is_registered_relay_slot(fake_ip_tun));

    drop(slot);
    assert!(!registry.is_registered_relay_slot(vaddr));
}

#[tokio::test]
async fn gro_3_segment_coalesced_slab_demuxes_cleanly_over_cnur_v3() {
    use quinn::AsyncUdpSocket;
    use sdr_wire::{CNUR_V3_MAX_QUIC_PAYLOAD_BYTES, CnurV3Direction, encode_v3_data_frame};
    use std::collections::VecDeque;
    use std::io::IoSliceMut;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    #[derive(Debug)]
    struct MockGroSlabIo {
        local: SocketAddr,
        relay: SocketAddr,
        role_tok: [u8; 8],
        subkeys: CnurV3RoleSubkeys,
        cookie: [u8; 24],
        rx_queue: Mutex<VecDeque<(Vec<u8>, usize)>>,
        waker: Mutex<Option<Waker>>,
    }

    impl MockGroSlabIo {
        fn enqueue_rx(&self, slab: Vec<u8>, stride: usize) {
            self.rx_queue.lock().unwrap().push_back((slab, stride));
            if let Some(w) = self.waker.lock().unwrap().take() {
                w.wake();
            }
        }
    }

    impl UdpDatagramIo for MockGroSlabIo {
        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            Ok(self.local)
        }
        fn gro_segments(&self) -> usize {
            4
        }
        fn max_gso_segments(&self) -> usize {
            1
        }
        fn try_recv_batch(
            &self,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> std::io::Result<usize> {
            let mut q = self.rx_queue.lock().unwrap();
            let mut count = 0;
            while count < bufs.len() && count < meta.len() {
                let Some((slab, stride)) = q.pop_front() else {
                    break;
                };
                bufs[count][..slab.len()].copy_from_slice(&slab);
                meta[count] = quinn::udp::RecvMeta {
                    addr: self.relay,
                    len: slab.len(),
                    stride,
                    ecn: None,
                    dst_ip: None,
                };
                count += 1;
            }
            if count == 0 {
                Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
            } else {
                Ok(count)
            }
        }
        fn try_send_transmit(&self, transmit: &Transmit<'_>) -> std::io::Result<()> {
            if let Some(ctrl) = decode_v3_c2r_control(&self.subkeys, transmit.contents) {
                let srv_nonce = [0x99_u8; 12];
                match ctrl {
                    CnurV3C2rControlPacket::BindReq(req) => {
                        let ch = encode_v3_bind_challenge(
                            &self.subkeys,
                            &self.role_tok,
                            &srv_nonce,
                            &req.nonce16,
                            &self.cookie,
                            0,
                            &[],
                        )
                        .unwrap();
                        let len = ch.len();
                        self.enqueue_rx(ch, len);
                    }
                    CnurV3C2rControlPacket::BindConfirm(conf) => {
                        let ack = encode_v3_bind_ack(
                            &self.subkeys,
                            &self.role_tok,
                            &srv_nonce,
                            CNUR_V3_FLAG_PEER_BOUND,
                            conf.rebind_seq,
                            &[0_u8; 8],
                            &[],
                        )
                        .unwrap();
                        let len = ack.len();
                        self.enqueue_rx(ack, len);
                    }
                }
            }
            Ok(())
        }
        fn poll_readable(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if !self.rx_queue.lock().unwrap().is_empty() {
                Poll::Ready(Ok(()))
            } else {
                *self.waker.lock().unwrap() = Some(cx.waker().clone());
                Poll::Pending
            }
        }
        fn poll_writable(&self, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let role_tok = [0x51_u8; 8];
    let role_key = [0x61_u8; 32];
    let obf_key = [0x71_u8; 32];
    let subkeys = CnurV3RoleSubkeys::derive(&role_key, &role_tok);
    let relay_addr = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 50), 3479));
    let io = Arc::new(MockGroSlabIo {
        local: SocketAddr::from((Ipv4Addr::LOCALHOST, 51234)),
        relay: relay_addr,
        role_tok,
        subkeys: subkeys.clone(),
        cookie: [0xC4_u8; 24],
        rx_queue: Mutex::new(VecDeque::new()),
        waker: Mutex::new(None),
    });

    let (mux, handle) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let slot = handle.allocate_relay_slot().unwrap();
    let mut client = CnurV3UdpRelayClient::spawn(
        Arc::clone(&io) as Arc<dyn UdpDatagramIo>,
        CnurV3SessionCredentials {
            relay_addr,
            role_token: CnurV3Token::new(role_tok),
            role_key: CnurV3Key::new(role_key),
            relay_obf_key: CnurV3ObfKey::new(obf_key),
            server_open_unix_sec: 1_700_000_000,
            max_payload_bytes: CNUR_V3_MAX_QUIC_PAYLOAD_BYTES,
            idle_timeout: Duration::from_secs(60),
        },
        CnurV3ClientConfig::default(),
        slot,
        None,
    )
    .unwrap();

    client
        .wait_peer_bound(Duration::from_secs(2))
        .await
        .expect("CNUR v3 mock bind");

    // Build 3 x 1220B whitened CNUR v3 R2c DATA frames coalesced into one 3660B GRO slab (stride=1220).
    let p1 = vec![0xA1_u8; CNUR_V3_MAX_QUIC_PAYLOAD_BYTES];
    let p2 = vec![0xB2_u8; CNUR_V3_MAX_QUIC_PAYLOAD_BYTES];
    let p3 = vec![0xC3_u8; CNUR_V3_MAX_QUIC_PAYLOAD_BYTES];
    let f1 = encode_v3_data_frame(&subkeys, CnurV3Direction::R2c, &role_tok, 1, &p1).unwrap();
    let f2 = encode_v3_data_frame(&subkeys, CnurV3Direction::R2c, &role_tok, 2, &p2).unwrap();
    let f3 = encode_v3_data_frame(&subkeys, CnurV3Direction::R2c, &role_tok, 3, &p3).unwrap();
    assert_eq!(f1.len(), 1220);
    assert_eq!(f2.len(), 1220);
    assert_eq!(f3.len(), 1220);

    let mut slab = Vec::with_capacity(3 * 1220);
    slab.extend_from_slice(&f1);
    slab.extend_from_slice(&f2);
    slab.extend_from_slice(&f3);
    io.enqueue_rx(slab, 1220);

    let mut received: Vec<Vec<u8>> = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while received.len() < 3 {
        let mut b0 = [0_u8; 1500];
        let mut b1 = [0_u8; 1500];
        let mut b2 = [0_u8; 1500];
        let mut metas = [quinn::udp::RecvMeta::default(); 3];
        let n = tokio::time::timeout_at(
            deadline,
            std::future::poll_fn(|cx| {
                let mut slices = [
                    IoSliceMut::new(&mut b0),
                    IoSliceMut::new(&mut b1),
                    IoSliceMut::new(&mut b2),
                ];
                mux.poll_recv(cx, &mut slices, &mut metas)
            }),
        )
        .await
        .expect("timed out waiting for GRO-demuxed CNUR v3 frames")
        .unwrap();
        let bufs = [&b0[..], &b1[..], &b2[..]];
        for i in 0..n {
            received.push(bufs[i][..metas[i].len].to_vec());
        }
    }

    assert_eq!(received.len(), 3, "must demux all 3 GRO segments");
    assert_eq!(received[0], p1);
    assert_eq!(received[1], p2);
    assert_eq!(received[2], p3);
    client.abort();
}
