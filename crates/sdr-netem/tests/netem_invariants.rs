#![forbid(unsafe_code)]

use std::io::IoSliceMut;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::udp::{RecvMeta, Transmit};
use sdr_netem::{CtmcGilbertElliott, ImpairmentConfig, NetemUdpProxy, measure_timer_jitter_p99_us};
use sdr_udp_relay::{OsQuinnUdpIo, UdpDatagramIo};

#[test]
fn ctmc_gilbert_elliott_calibrates_near_target_mean_loss() {
    let mut ge = CtmcGilbertElliott::calibrated_for_mean_loss(0.15);
    let mut rng = rand::rng();
    let mut t = Instant::now();
    let mut drops = 0_u64;
    let total = 20_000_u64;
    for _ in 0..total {
        // Advance 2 ms per sample (40 seconds total simulated time -> many 25ms bursts)
        t += Duration::from_millis(2);
        if ge.should_drop(t, &mut rng) {
            drops += 1;
        }
    }
    let rate = (drops as f64) / (total as f64);
    assert!(
        (0.08..=0.24).contains(&rate),
        "calibrated CTMC G-E 15% loss out of expected statistical bounds: {rate:.4}"
    );
}

#[test]
fn timer_jitter_self_check_passes_1500us_gate() {
    let p99_us = measure_timer_jitter_p99_us();
    assert!(
        p99_us <= 1500,
        "Mode A high-precision timer jitter p99={p99_us}us exceeded 1500us gate"
    );
}

#[tokio::test]
async fn netem_udp_proxy_default_lossless_rx_passthrough_works() {
    // Regression test for P1-4: default ImpairmentConfig (0ms, LossModel::None, max_wire_bytes=1500)
    // must passthrough RX directly to inner UdpDatagramIo without deadlocking on an empty queue!
    let rx_raw = Arc::new(OsQuinnUdpIo::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap());
    let rx_addr = rx_raw.local_addr().unwrap();
    let rx_proxy = NetemUdpProxy::wrap(
        rx_raw,
        ImpairmentConfig::default(),
        ImpairmentConfig::default(),
    );

    let tx_raw = Arc::new(OsQuinnUdpIo::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap());
    let payload = b"minisdr-netem-rx-passthrough-check";
    loop {
        std::future::poll_fn(|cx| tx_raw.poll_writable(cx))
            .await
            .unwrap();
        match tx_raw.try_send_transmit(&Transmit {
            destination: rx_addr,
            ecn: None,
            contents: payload,
            segment_size: None,
            src_ip: None,
        }) {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => panic!("unexpected send error: {e}"),
        }
    }

    let mut buf = [0_u8; 256];
    let mut meta = [RecvMeta::default()];
    let n = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            std::future::poll_fn(|cx| rx_proxy.poll_readable(cx))
                .await
                .unwrap();
            let mut slices = [IoSliceMut::new(&mut buf)];
            match rx_proxy.try_recv_batch(&mut slices, &mut meta) {
                Ok(n) if n > 0 => return n,
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => panic!("unexpected recv error: {e}"),
            }
        }
    })
    .await
    .expect("lossless RX passthrough must deliver packet without hanging");
    assert_eq!(n, 1);
    assert_eq!(&buf[..meta[0].len], payload);
}
