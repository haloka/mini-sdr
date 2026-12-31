#![forbid(unsafe_code)]

use std::path::PathBuf;

use bytes::Bytes;
use sdr_fec::*;
use sdr_wire::{ChannelKind, VideoCodecId, VideoFeedbackDatagramV1, VideoFrameMetaV1, VideoUniStreamFrameV1};
use serde_json::Value;

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn load_golden_06() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("spec")
        .join("golden")
        .join("06_fec_parity_v1.json");
    let raw = std::fs::read_to_string(path).expect("read 06_fec_parity_v1.json");
    serde_json::from_str(&raw).expect("parse 06_fec_parity_v1.json")
}

#[test]
fn verify_golden_06_rs_codec_and_video_shard_reassembly() {
    let doc = load_golden_06();
    let vecs = doc["vectors"].as_array().unwrap();

    // 6A: k=4, m=2 heterogeneous burst encode & erasure recovery
    let v6a = &vecs[0];
    let src_6a: Vec<Vec<u8>> = v6a["source_packets_wire_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| hex_decode(x.as_str().unwrap()))
        .collect();
    let src_6a_refs: Vec<&[u8]> = src_6a.iter().map(Vec::as_slice).collect();
    let par_6a = CauchyRsCodec::encode_group_packets_from_row(
        101,
        16,
        ChannelKind::AudioDatagram,
        100,
        6,
        0,
        2,
        &src_6a_refs,
    )
    .unwrap();
    let expected_par_6a: Vec<Vec<u8>> = v6a["parity_packets_wire_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| hex_decode(x.as_str().unwrap()))
        .collect();
    assert_eq!(par_6a, expected_par_6a);

    // Verify Cauchy generator rows
    for (p, row_hex) in v6a["cauchy_generator_rows_hex"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let got: Vec<u8> = (0..4_u8).map(|j| cauchy_coeff(4, p as u8, j)).collect();
        assert_eq!(hex_encode(&got), row_hex.as_str().unwrap());
    }

    // Recover erased sources 1 & 3 from sources {0, 2} + parities {0, 1}
    let rec_6a = CauchyRsCodec::recover_group_packets(
        4,
        6,
        101,
        16,
        ChannelKind::AudioDatagram,
        16,
        &[(0, src_6a[0].as_slice()), (2, src_6a[2].as_slice())],
        &[(0, par_6a[0].as_slice()), (1, par_6a[1].as_slice())],
    )
    .unwrap();
    assert_eq!(rec_6a.len(), 2);
    assert_eq!(rec_6a[0], (1, src_6a[1].clone()));
    assert_eq!(rec_6a[1], (3, src_6a[3].clone()));

    // 6B: k=8, m=3 video shards + incremental HARQ row p=3
    let v6b = &vecs[1];
    let src_6b: Vec<Vec<u8>> = v6b["source_packets_wire_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| hex_decode(x.as_str().unwrap()))
        .collect();
    let src_6b_refs: Vec<&[u8]> = src_6b.iter().map(Vec::as_slice).collect();
    let init_par_6b = CauchyRsCodec::encode_group_packets_from_row(
        402,
        1,
        ChannelKind::VideoUniStream,
        500,
        11,
        0,
        3,
        &src_6b_refs,
    )
    .unwrap();
    let exp_init_6b: Vec<Vec<u8>> = v6b["initial_parity_packets_wire_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| hex_decode(x.as_str().unwrap()))
        .collect();
    assert_eq!(init_par_6b, exp_init_6b);

    let harq_p3 = CauchyRsCodec::encode_group_packets_from_row(
        402,
        1,
        ChannelKind::VideoUniStream,
        503,
        11,
        3,
        1,
        &src_6b_refs,
    )
    .unwrap();
    assert_eq!(
        hex_encode(&harq_p3[0]),
        v6b["incremental_harq_row3_wire_hex"].as_str().unwrap()
    );

    // 4-loss recovery using initial parities {0,1,2} + incremental HARQ row {3}
    let rec_4 = CauchyRsCodec::recover_group_packets(
        8,
        11,
        402,
        1,
        ChannelKind::VideoUniStream,
        32,
        &[
            (1, src_6b[1].as_slice()),
            (3, src_6b[3].as_slice()),
            (4, src_6b[4].as_slice()),
            (6, src_6b[6].as_slice()),
        ],
        &[
            (0, init_par_6b[0].as_slice()),
            (1, init_par_6b[1].as_slice()),
            (2, init_par_6b[2].as_slice()),
            (3, harq_p3[0].as_slice()),
        ],
    )
    .unwrap();
    let rec_5 = rec_4.iter().find(|(idx, _)| *idx == 5).unwrap();
    assert_eq!(
        hex_encode(&rec_5.1),
        v6b["erasure_test_4_losses_with_harq"]["expected_recovered_source_5_wire_hex"]
            .as_str()
            .unwrap()
    );

    // 6C: Zero-loss Tier 0 zero-overhead invariant
    let mut ctrl = AdaptiveFecController::default();
    assert_eq!(ctrl.observe_window(200_000, 100, 0, 0, 0, 0), FecTier::Off);
    assert_eq!(ctrl.parity_bytes_sent(), 0);

    // 6H: Video shard out-of-order reassembly with erased shard 0
    let v6h = &vecs[7];
    let shards_h: Vec<Vec<u8>> = v6h["shard_packets_wire_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| hex_decode(x.as_str().unwrap()))
        .collect();
    let parity_h0 = hex_decode(v6h["parity_0_wire_hex"].as_str().unwrap());

    let mut fec_rx = FecGroupAssembler::new(1);
    let mut vid_asm = VideoShardAssembler::new();

    // Arrival order: shard_2, parity_0, shard_1 (shard_0 erased!)
    let (r1, _) = fec_rx.on_packet(&shards_h[2], 1_000, 87).unwrap();
    assert!(r1.is_empty());
    assert!(vid_asm.push_shard_wire(&shards_h[2]).unwrap().is_none());

    let (r2, _) = fec_rx.on_packet(&parity_h0, 2_000, 87).unwrap();
    assert!(r2.is_empty());

    let (r3, _) = fec_rx.on_packet(&shards_h[1], 3_000, 87).unwrap();
    assert_eq!(r3.len(), 1);
    assert_eq!(r3[0], shards_h[0]);

    assert!(vid_asm.push_shard_wire(&shards_h[1]).unwrap().is_none());
    let frame = vid_asm
        .push_shard_wire(&r3[0])
        .unwrap()
        .expect("complete reassembled video frame");
    assert_eq!(
        hex_encode(&frame.encode().unwrap()),
        v6h["expected_reassembled_video_frame_120b_hex"]
            .as_str()
            .unwrap()
    );

    // 6I: Staggered byte-identical HARQ copies serviced AT MOST ONCE
    let v6i = &vecs[8];
    let mut tx_cache = FecHarqGroupCache::new(600);
    let mut vrows_b = Vec::new();
    for s in &src_6b {
        vrows_b.push(CauchyRsCodec::build_virtual_row(s, 32).unwrap());
    }
    tx_cache.insert(
        HarqGroupSeed {
            fec_group_id: 402,
            stream_id: 1,
            frame_id: 77,
            is_idr: true,
            protected_kind: ChannelKind::VideoUniStream,
            k: 8,
            initial_n: 11,
            s_max: 32,
            next_parity_row_p: 3,
            virtual_rows: vrows_b,
        },
        100_000,
    );
    let mut serviced_rounds = 0_usize;
    for copy_hex in v6i["staggered_retransmit_copies_wire_40b_hex"]
        .as_array()
        .unwrap()
    {
        let fb = VideoFeedbackDatagramV1::decode(&hex_decode(copy_hex.as_str().unwrap())).unwrap();
        let emitted = tx_cache.on_harq_request(&fb, 110_000).unwrap();
        if !emitted.is_empty() {
            serviced_rounds += 1;
            assert_eq!(emitted.len(), 4);
        }
    }
    assert_eq!(serviced_rounds, 1);
}

#[test]
fn verify_tail_watchdog_30fps_no_false_trigger_and_static_recovery() {
    let mut wd = TailFrameWatchdog::new();
    wd.on_frame_sent(10, 0);
    // At 30 fps (33ms interval) + 40ms srtt -> threshold is max(28, 33+40) = 73ms -> NO false trigger at 33ms or 70ms!
    assert_eq!(wd.poll_due(33_000, FecTier::Heavy, 33, 40), None);
    assert_eq!(wd.poll_due(70_000, FecTier::Heavy, 33, 40), None);
    // Past 73ms without FrameDecodedAck -> emits 2 parity rows!
    assert_eq!(wd.poll_due(74_000, FecTier::Heavy, 33, 40), Some((10, 2)));
    // Ack cancels further probes
    wd.on_decoded_ack(10);
    assert_eq!(wd.poll_due(200_000, FecTier::Heavy, 33, 40), None);
}

#[test]
fn verify_small_burst_0x0a_pigeonhole_anti_coalescing_and_tier0_zero_pad() {
    let mut sender = SmallBurstFecSender::new(16);
    let burst = vec![Bytes::from_static(b"hello"), Bytes::from_static(b"world")];

    // Tier::Off -> 0 parity bytes, 0 padding!
    let (pkts_off, par_off) = sender
        .encode_burst(ChannelKind::ImeBurstDatagram, FecTier::Off, 1152, &burst)
        .unwrap();
    assert_eq!(par_off, 0);
    assert_eq!(pkts_off.len(), 2);
    assert_eq!(pkts_off[0].len(), 24 + 2 + 5);

    // Tier::Heavy -> each symbol padded > max_datagram_size/2 (pigeonhole prevents coalescing 2 in 1 UDP pkt!)
    let (pkts_heavy, par_heavy) = sender
        .encode_burst(ChannelKind::ImeBurstDatagram, FecTier::Heavy, 1152, &burst)
        .unwrap();
    assert!(par_heavy > 0);
    assert_eq!(pkts_heavy.len(), 4); // k=2 + m=2
    for p in &pkts_heavy {
        assert!(p.len() * 2 > 1152, "pigeonhole anti-coalescing invariant");
    }
    let decoded = SmallBurstFecSender::decode_ime_burst_payload(&pkts_heavy[0][24..]).unwrap();
    assert_eq!(decoded, b"hello");
}

#[test]
fn verify_video_shard_codec_roundtrip_and_small_kb_table() {
    // Verify Tier 3 small k_b lookup table matches the small-block FEC lookup table
    assert_eq!(compute_block_parity_m(FecTier::Heavy, false, 1), 3);
    assert_eq!(compute_block_parity_m(FecTier::Heavy, false, 3), 4);
    assert_eq!(compute_block_parity_m(FecTier::Heavy, false, 7), 6);
    assert_eq!(compute_block_parity_m(FecTier::Heavy, false, 10), 7);
    assert_eq!(compute_block_parity_m(FecTier::Heavy, false, 13), 8);
    assert_eq!(compute_block_parity_m(FecTier::Heavy, false, 16), 9);

    let frame = VideoUniStreamFrameV1::new(
        1,
        5,
        true,
        VideoFrameMetaV1 {
            capture_mono_us: 100_000,
            payload_len: 20_000,
            ref_frame_id: 5,
            width: 1920,
            height: 1080,
            codec_id: VideoCodecId::SyntheticBench,
            deadline_2ms: 25,
        },
        vec![0xAB; 20_000],
    )
    .unwrap();
    let mut gid = 0_u32;
    let mut pseq = 1_u32;
    let out = VideoShardCodec::shard_and_interleave_frame(
        &frame,
        FecTier::Heavy,
        &mut gid,
        &mut pseq,
        VIDEO_SHARD_MAX_PAYLOAD_BYTES,
    )
    .unwrap();
    assert_eq!(out.total_shards, 19);
    assert_eq!(out.harq_group_seeds.len(), 2); // 19 shards -> 2 balanced blocks (10 + 9)
    assert_eq!(out.harq_group_seeds[0].k, 10);
    assert_eq!(out.harq_group_seeds[1].k, 9);
}
