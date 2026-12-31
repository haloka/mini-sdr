#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io::IoSliceMut;
use std::net::{Ipv4Addr, SocketAddr};

use quinn::AsyncUdpSocket;
use quinn::udp::RecvMeta;
use sdr_udp_relay::client::{build_contiguous_gso_batch, demux_gro_slab};
use sdr_udp_relay::*;
use sdr_wire::{CNUR_MAX_DATA_PAYLOAD_BYTES, encode_data_frame};

#[test]
fn packet_buf_pool_enforces_4096_hard_in_flight_cap() {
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
async fn gro_3_segment_coalesced_slab_demuxes_cleanly_without_cnur_header_leak() {
    let pool = PacketBufPool::new();
    let (mux, handle) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        pool.clone(),
        None,
    )
    .unwrap();
    let slot = handle.allocate_relay_slot().unwrap();
    let token = [0x42_u8; 16];

    // Build 3 x 1222B CNUR DATA packets coalesced into a single 3666B GRO slab (stride = 1222).
    let p1 = vec![0xA1_u8; 1200];
    let p2 = vec![0xB2_u8; 1200];
    let p3 = vec![0xC3_u8; 1200];
    let mut slab = Vec::with_capacity(3 * 1222);
    slab.extend_from_slice(&encode_data_frame(&token, &p1, CNUR_MAX_DATA_PAYLOAD_BYTES).unwrap());
    slab.extend_from_slice(&encode_data_frame(&token, &p2, CNUR_MAX_DATA_PAYLOAD_BYTES).unwrap());
    slab.extend_from_slice(&encode_data_frame(&token, &p3, CNUR_MAX_DATA_PAYLOAD_BYTES).unwrap());
    assert_eq!(slab.len(), 3666);

    let meta = RecvMeta {
        addr: SocketAddr::from((Ipv4Addr::new(203, 0, 113, 50), 3478)),
        len: 3666,
        stride: 1222,
        ecn: None,
        dst_ip: None,
    };

    let mut inbound = Vec::new();
    let mut ctrl = Vec::new();
    demux_gro_slab(&slab, &meta, &token, &slot, &mut inbound, &mut ctrl);
    assert!(ctrl.is_empty());
    assert_eq!(inbound.len(), 3, "must split all 3 GRO segments");
    assert_eq!(inbound[0].as_slice(), p1.as_slice());
    assert_eq!(inbound[1].as_slice(), p2.as_slice());
    assert_eq!(inbound[2].as_slice(), p3.as_slice());

    // Inject batch into mux socket and verify poll_recv delivers all 3 with zero CNUR header bytes.
    assert_eq!(slot.inject_inbound_batch(&mut inbound), 3);
    let mut b0 = [0_u8; 1500];
    let mut b1 = [0_u8; 1500];
    let mut b2 = [0_u8; 1500];
    let mut metas = [RecvMeta::default(); 3];
    let n = std::future::poll_fn(|cx| {
        let mut slices = [
            IoSliceMut::new(&mut b0),
            IoSliceMut::new(&mut b1),
            IoSliceMut::new(&mut b2),
        ];
        mux.poll_recv(cx, &mut slices, &mut metas)
    })
    .await
    .unwrap();
    assert_eq!(n, 3);
    assert_eq!(&b0[..metas[0].len], p1.as_slice());
    assert_eq!(&b1[..metas[1].len], p2.as_slice());
    assert_eq!(&b2[..metas[2].len], p3.as_slice());
}

#[test]
fn contiguous_equal_length_gso_coalesces_video_and_splits_on_heterogeneous_hid() {
    let pool = PacketBufPool::new();
    let token = [0x11_u8; 16];
    let mut queue = VecDeque::new();

    // Two 1200B video packets followed by one 108B HID packet
    for fill in [0xAA_u8, 0xBB_u8] {
        let mut b = pool.try_lease().unwrap();
        assert!(b.write_with_cnur_headroom(&vec![fill; 1200]));
        queue.push_back(b);
    }
    let mut hid = pool.try_lease().unwrap();
    assert!(hid.write_with_cnur_headroom(&[0x55_u8; 108]));
    queue.push_back(hid);

    let mut staging = Vec::new();
    // First batch must coalesce the two 1222B frames into 1 GSO Transmit (segment_size = Some(1222))
    let seg1 = build_contiguous_gso_batch(&mut queue, &token, &mut staging, 32).unwrap();
    assert_eq!(seg1, Some(1222));
    assert_eq!(staging.len(), 2444);
    assert_eq!(&staging[0..4], b"CNUR");
    assert_eq!(&staging[1222..1226], b"CNUR");

    // Second batch must emit the single 130B HID frame with segment_size = None
    let seg2 = build_contiguous_gso_batch(&mut queue, &token, &mut staging, 32).unwrap();
    assert_eq!(seg2, None);
    assert_eq!(staging.len(), 130);
    assert_eq!(&staging[0..4], b"CNUR");
    assert!(queue.is_empty());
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
async fn cnur_keepalive_rebind_increments_seq_refreshes_cookie_and_survives_nat_port_change() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;
    use sdr_wire::{
        CNUR_BIND_FLAG_PEER_BOUND, CNUR_TYPE_BIND_CONFIRM, CNUR_TYPE_BIND_REQ, CnurBindingKey,
        CnurDomainConfig, CnurSessionToken, compute_cnur_cookie24, decode_and_verify_bind_confirm,
        decode_bind_req, encode_bind_ack, encode_bind_challenge,
    };

    // Mock CNUR relay server that rotates its 60s cookie bucket between rebind_seq=1 and
    // rebind_seq=2 AND simulates NAT source port drift, rejecting any stale cookie!
    let srv_sock = tokio::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let srv_addr = srv_sock.local_addr().unwrap();

    let token = [0x33_u8; 16];
    let bkey = [0x77_u8; 32];
    let cookie_secret = [0x55_u8; 32];
    let domains = CnurDomainConfig::cnime_v2_compat();
    let domains_srv = domains.clone();
    let bucket_counter = Arc::new(AtomicU64::new(100));
    let bad_cookie_drops = Arc::new(AtomicU64::new(0));
    let bucket_c = Arc::clone(&bucket_counter);
    let drops_c = Arc::clone(&bad_cookie_drops);

    let srv_task = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        let mut last_nonce = [0_u8; 16];
        let mut last_rebind_seq = 0_u64;
        loop {
            let Ok((n, from)) = srv_sock.recv_from(&mut buf).await else {
                break;
            };
            let pkt = &buf[..n];
            if pkt.len() < 6 {
                continue;
            }
            // Simulate NAT port drift on rebind_seq >= 2 by hashing a shifted virtual source port
            let bucket = bucket_c.load(Ordering::Relaxed);
            let eff_port = if bucket > 100 {
                from.port().wrapping_add(111)
            } else {
                from.port()
            };
            let eff_from = SocketAddr::new(from.ip(), eff_port);
            match pkt[5] {
                CNUR_TYPE_BIND_REQ => {
                    let req = decode_bind_req(pkt).unwrap();
                    assert_eq!(req.session_token, token);
                    if last_rebind_seq > 0 {
                        assert!(
                            req.rebind_seq > last_rebind_seq,
                            "keepalive rebind must increment rebind_seq"
                        );
                        assert_ne!(
                            req.client_nonce, last_nonce,
                            "keepalive rebind must generate a fresh 16B client_nonce"
                        );
                    }
                    last_nonce = req.client_nonce;
                    last_rebind_seq = req.rebind_seq;
                    let cookie = compute_cnur_cookie24(
                        &domains_srv,
                        &cookie_secret,
                        eff_from,
                        &token,
                        &req.client_nonce,
                        req.rebind_seq,
                        bucket,
                    );
                    let ch = encode_bind_challenge(&token, &req.client_nonce, &cookie);
                    let _ = srv_sock.send_to(&ch, from).await;
                }
                CNUR_TYPE_BIND_CONFIRM => {
                    match decode_and_verify_bind_confirm(&domains_srv, pkt, &bkey) {
                        Ok(conf) => {
                            let expected_cookie = compute_cnur_cookie24(
                                &domains_srv,
                                &cookie_secret,
                                eff_from,
                                &conf.session_token,
                                &conf.client_nonce,
                                conf.rebind_seq,
                                bucket,
                            );
                            if conf.session_token != token || conf.cookie != expected_cookie {
                                drops_c.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            let ack = encode_bind_ack(
                                &domains_srv,
                                &token,
                                &bkey,
                                conf.rebind_seq,
                                CNUR_BIND_FLAG_PEER_BOUND,
                            )
                            .unwrap();
                            let _ = srv_sock.send_to(&ack, from).await;
                            // Rotate cookie bucket (simulating >60s expiry + NAT port change)
                            bucket_c.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => {
                            drops_c.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                _ => {}
            }
        }
    });

    let (_mux, mux_handle) = SdrRelayMuxSocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        PacketBufPool::new(),
        None,
    )
    .unwrap();
    let slot = mux_handle.allocate_relay_slot().unwrap();
    let io = Arc::new(OsQuinnUdpIo::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap());
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel();

    let mut handle = CnurUdpRelayClient::spawn(
        io,
        CnurSessionCredentials {
            relay_addr: srv_addr,
            session_token: CnurSessionToken::new(token),
            binding_key: CnurBindingKey::new(bkey),
            max_payload_bytes: 1200,
            idle_timeout: Duration::from_secs(60),
        },
        CnurClientConfig {
            domains,
            handshake_timeout: Duration::from_secs(2),
            keepalive_rebind_interval: Duration::from_millis(80),
            baseline_legacy_biased: false,
            wire_rate_cap_bps: None,
        },
        slot,
        Some(ev_tx),
    )
    .unwrap();

    handle.wait_bound(Duration::from_secs(2)).await.unwrap();
    // Wait for full 4-step keepalive rebind #2 across rotated cookie bucket + NAT port shift!
    let mut saw_rebound_2 = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(250), ev_rx.recv()).await
            && matches!(ev, CnurRelayEvent::Rebound { rebind_seq: 2, peer_bound: true })
        {
            saw_rebound_2 = true;
            break;
        }
    }
    assert!(
        saw_rebound_2,
        "client must complete 4-step CNUR rebind_seq=2 after cookie rotation & NAT port drift"
    );
    assert_eq!(
        bad_cookie_drops.load(Ordering::Relaxed),
        0,
        "must never replay expired cookie (0 DropBadCookie)"
    );
    handle.abort();
    srv_task.abort();
}
