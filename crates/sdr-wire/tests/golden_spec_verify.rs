#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use aws_lc_rs::digest::{SHA256, digest};
use sdr_wire::*;
use serde_json::Value;

const GOLDEN_FILES: &[(&str, usize, &str, &[&str])] = &[
    (
        "01_cnur_v2_wire_and_domains.json",
        3,
        "6792fc05275900e961129195aee4423bc6597ad9cceedddfe03285951ab4a4ce",
        &[
            "1A_cnime_v2_fixed_cookie_compat",
            "1B_cnime_v2_computed_cookie_and_data_rewrite",
            "1C_custom_domain_minisdr_v2",
        ],
    ),
    (
        "02_app_frame_header_v1.json",
        7,
        "04134be30143b0418f8ef7a89d3d5efccdc70b1add801df090ce1dbe2d6a1785",
        &[
            "2A_video_keyframe_hdr_24b",
            "2B_phase3_fec_parity_hdr_24b",
            "2C_negative_bad_magic",
            "2D_negative_unsupported_version_v2",
            "2E_negative_nonzero_fec_without_flag",
            "2F_negative_invalid_hdr_words_7",
            "2G_negative_truncated_23b",
        ],
    ),
    (
        "03_video_uni_stream_v1.json",
        5,
        "0e7b765ec55e19bbe784f6dce55ff9faa2b683db9be275d7d98b1eaf5bbf4bad",
        &[
            "3A_video_idr_stream_64b",
            "3B_negative_tampered_app_hdr_frame_id",
            "3C_negative_zero_width",
            "3D_negative_zero_deadline",
            "3E_video_feedback_pli_40b",
        ],
    ),
    (
        "04_hid_datagram_snapshot_v1.json",
        6,
        "f6d9d4355f5102d035160840fc468589abb34bb506eff303d02ec709d3261f84",
        &[
            "4A_hid_keydown_and_rel_move_108b",
            "4B_hid_held_key_40ms_heartbeat_80b",
            "4C_hid_abs_pointer_u16_max_94b",
            "4D_negative_modifier_bitmap_mismatch",
            "4E_host_telemetry_pong_60b",
            "4F_hid_retransmit_older_discrete_batch_94b",
        ],
    ),
    (
        "05_control_plane_quota_and_legs_v2.json",
        5,
        "cc69be72673db5cb06a385d11924e0df86fcee93a9db505a9d65277369aa1226",
        &[
            "5A_ime_free_relay_open_response",
            "5B_ime_free_signal_relay_invite",
            "5C_remote_control_relay_open_response",
            "5D_remote_control_signal_relay_invite",
            "5E_remote_control_wss_fallback_relay_open_response",
        ],
    ),
    (
        "06_fec_parity_v1.json",
        9,
        "c182c6b8246e7d44395e5c8043de1c968009313e5db4c9994e17ea947d169e27",
        &[
            "6A_rs_k4_m2_heterogeneous_burst_encode_and_erasure_recovery",
            "6B_rs_k8_m3_video_shard_and_incremental_harq_row4",
            "6C_zero_loss_tier0_zero_overhead_invariant",
            "6D_negative_parity_without_fec_flag",
            "6E_negative_nonzero_subheader_reserved_byte",
            "6F_negative_parity_symbol_idx_in_source_range",
            "6G_negative_parity_wire_length_mismatch",
            "6H_video_shard_out_of_order_reassembly_missing_shard0",
            "6I_video_feedback_harq_extra_parity_req_40b",
        ],
    ),
    (
        "07_cnur_v3_wire.json",
        12,
        "9f8480803732691990f4e0a094f9a8ff1b290ef980e23d0d4b567c0de98ecd5d",
        &[
            "7A_cnur_v3_control_handshake_4way_whitened",
            "7B_cnur_v3_data_20b_hdr_c2r_and_r2c_relay_rewrite",
            "7C_cnur_v3_mtu_boundary_1200b_payload_1220b_wire",
            "7D_cnur_v3_anti_replay_2048bit_window_sequence",
            "7E_negative_tampered_payload_mac_mismatch",
            "7F_negative_c2r_reflected_as_r2c_rejected",
            "7G_negative_seq_zero_forged_packet",
            "7H_control_plane_cnur_v3_leg_and_frozen_manongime_isolation",
            "7I_control_plane_cnur_v3_signal_relay_invite",
            "7J_cnur_v3_server_and_client_length_collision_disambiguation",
            "7K_negative_outbound_seq_u32_max_exhausted",
            "7L_rfc8439_chacha20_and_rfc7693_blake2s_kat",
        ],
    ),
    (
        "08_active_active_dedup_v1.json",
        10,
        "061c9d54afc23d70a85c9abd848a5cb7a5b411aebe1bc802adda950640fb3937",
        &[
            "8A_dual_leg_asymmetric_rtt_zero_duplicate_apply",
            "8B_primary_leg_instant_100pct_blackhole_0ms_failover",
            "8C_extreme_skew_beyond_64_window_drop_no_hijack",
            "8D_cross_boot_epoch_rotation_and_retired_epoch_replay_guard",
            "8E_dual_leg_simultaneous_blackhole_500ms_failsafe_and_estop_hook",
            "8F_negative_zero_boot_epoch_rejected",
            "8G_negative_zero_seq_non_heartbeat_rejected",
            "8H_asymmetric_rtt_idle_late_duplicate_no_false_promote",
            "8I_bufferbloat_zombie_heartbeats_and_sticky_cross_epoch_failsafe",
            "8J_non_hid_cannot_feed_watchdog_and_causal_failsafe_gen_unlatch",
        ],
    ),
];

fn spec_golden_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("MINISDR_SPEC_DIR")
        && !dir.trim().is_empty()
    {
        return PathBuf::from(dir);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("spec")
        .join("golden")
}

fn canonicalize_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, val) in map {
                sorted.insert(k.clone(), canonicalize_value(val));
            }
            let mut out = serde_json::Map::new();
            for (k, val) in sorted {
                out.insert(k, val);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "hex length must be even");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn load_and_verify_golden(
    filename: &str,
    expected_count: usize,
    expected_sha256: &str,
    expected_ids: &[&str],
) -> Value {
    let required = std::env::var("MINISDR_SPEC_REQUIRED").ok().as_deref() == Some("1");
    let path = spec_golden_dir().join(filename);
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            panic!(
                "failed to read golden file {} (MINISDR_SPEC_REQUIRED={}): {e}",
                path.display(),
                required
            );
        }
    };
    let val: Value = serde_json::from_str(&raw).expect("valid golden json");
    let canon = canonicalize_value(&val);
    let canon_bytes = serde_json::to_vec(&canon).expect("serialize canonical json");
    let got_sha = hex_encode(digest(&SHA256, &canon_bytes).as_ref());
    assert_eq!(
        got_sha, expected_sha256,
        "canonical SHA-256 tamper mismatch for {filename}"
    );
    let vectors = val["vectors"]
        .as_array()
        .expect("vectors must be a JSON array");
    assert_eq!(
        vectors.len(),
        expected_count,
        "vector count mismatch for {filename}"
    );
    let actual_ids: Vec<&str> = vectors
        .iter()
        .map(|v| v["id"].as_str().expect("vector id string"))
        .collect();
    assert_eq!(
        actual_ids.as_slice(),
        expected_ids,
        "vector IDs mismatch for {filename}"
    );
    val
}

#[test]
fn verify_all_eight_golden_digests_and_57_vectors() {
    let mut total = 0_usize;
    for &(fname, count, sha, ids) in GOLDEN_FILES {
        let val = load_and_verify_golden(fname, count, sha, ids);
        total += val["vectors"].as_array().unwrap().len();
    }
    assert_eq!(total, 57);
}

#[test]
fn verify_golden_01_cnur_v2_wire_and_domains() {
    let (fname, count, sha, ids) = GOLDEN_FILES[0];
    let doc = load_and_verify_golden(fname, count, sha, ids);
    let vecs = doc["vectors"].as_array().unwrap();

    // 1A
    let v1a = &vecs[0];
    let dom_1a = CnurDomainConfig {
        cookie_domain: v1a["domains"]["cookie_ascii_nul"]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec(),
        confirm_domain: v1a["domains"]["confirm_ascii_nul"]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec(),
        ack_domain: v1a["domains"]["ack_ascii_nul"]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec(),
    };
    assert_eq!(dom_1a, CnurDomainConfig::cnime_v2_compat());
    let caller_tok: [u8; 16] = hex_decode(v1a["caller_token_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let binding_key: [u8; 32] = hex_decode(v1a["caller_binding_key_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let nonce: [u8; 16] = hex_decode(v1a["client_nonce_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let cookie: [u8; 24] = hex_decode(v1a["fixed_cookie_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let seq = v1a["seq_u64"].as_u64().unwrap();
    let flags = v1a["role_u8"].as_u64().unwrap() as u8;

    let req = encode_bind_req(&caller_tok, &nonce, seq).unwrap();
    assert_eq!(
        hex_encode(&req),
        v1a["expected_bind_req_64b_hex"].as_str().unwrap()
    );
    let decoded_req = decode_bind_req(&req).unwrap();
    assert_eq!(decoded_req.rebind_seq, seq);

    let confirm_mac =
        compute_cnur_confirm_mac(&dom_1a, &binding_key, &nonce, &cookie, seq, &caller_tok);
    assert_eq!(
        hex_encode(&confirm_mac),
        v1a["expected_confirm_mac_16b_hex"].as_str().unwrap()
    );
    let confirm =
        encode_bind_confirm(&dom_1a, &caller_tok, &binding_key, &nonce, &cookie, seq).unwrap();
    assert_eq!(
        hex_encode(&confirm),
        v1a["expected_bind_confirm_86b_hex"].as_str().unwrap()
    );
    decode_and_verify_bind_confirm(&dom_1a, &confirm, &binding_key).unwrap();

    let ack_mac = compute_cnur_ack_mac(&dom_1a, &binding_key, seq, flags, &caller_tok);
    assert_eq!(
        hex_encode(&ack_mac),
        v1a["expected_ack_mac_16b_hex"].as_str().unwrap()
    );
    let ack = encode_bind_ack(&dom_1a, &caller_tok, &binding_key, seq, flags).unwrap();
    assert_eq!(
        hex_encode(&ack),
        v1a["expected_bind_ack_47b_hex"].as_str().unwrap()
    );
    let decoded_ack =
        decode_and_verify_bind_ack(&dom_1a, &ack, &caller_tok, &binding_key).unwrap();
    assert!(decoded_ack.peer_bound());

    // 1B
    let v1b = &vecs[1];
    let cookie_secret: [u8; 32] = hex_decode(v1b["cookie_secret_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let client_ip: IpAddr = v1b["client_ip"].as_str().unwrap().parse().unwrap();
    let client_port = v1b["client_port"].as_u64().unwrap() as u16;
    let bucket = v1b["cookie_bucket_30s"].as_u64().unwrap();
    let callee_tok: [u8; 16] = hex_decode(v1b["callee_token_hex"].as_str().unwrap())
        .try_into()
        .unwrap();

    let computed_cookie = compute_cnur_cookie24(
        &dom_1a,
        &cookie_secret,
        SocketAddr::new(client_ip, client_port),
        &caller_tok,
        &nonce,
        seq,
        bucket,
    );
    assert_eq!(
        hex_encode(&computed_cookie),
        v1b["expected_computed_cookie_24b_hex"].as_str().unwrap()
    );
    let challenge = encode_bind_challenge(&caller_tok, &nonce, &computed_cookie);
    assert_eq!(
        hex_encode(&challenge),
        v1b["expected_bind_challenge_62b_hex"].as_str().unwrap()
    );
    assert_eq!(decode_bind_challenge(&challenge).unwrap().cookie, computed_cookie);

    let confirm_1b = encode_bind_confirm(
        &dom_1a,
        &caller_tok,
        &binding_key,
        &nonce,
        &computed_cookie,
        seq,
    )
    .unwrap();
    assert_eq!(
        hex_encode(&confirm_1b),
        v1b["expected_bind_confirm_86b_hex"].as_str().unwrap()
    );
    let payload = hex_decode(v1b["sample_quic_short_hdr_payload_16b_hex"].as_str().unwrap());
    let caller_data =
        encode_data_frame(&caller_tok, &payload, CNUR_MAX_DATA_PAYLOAD_BYTES).unwrap();
    assert_eq!(
        hex_encode(&caller_data),
        v1b["expected_caller_to_relay_data_38b_hex"].as_str().unwrap()
    );
    assert_eq!(
        decode_data_frame(&caller_data, &caller_tok).unwrap(),
        payload.as_slice()
    );
    let callee_data =
        encode_data_frame(&callee_tok, &payload, CNUR_MAX_DATA_PAYLOAD_BYTES).unwrap();
    assert_eq!(
        hex_encode(&callee_data),
        v1b["expected_relay_to_callee_data_38b_hex"].as_str().unwrap()
    );
    assert_eq!(
        cnur_billed_bytes(caller_data.len()),
        v1b["expected_billed_bytes"].as_u64().unwrap() as usize
    );

    // 1C
    let v1c = &vecs[2];
    let dom_1c = CnurDomainConfig::minisdr_v2();
    let cookie_1c = compute_cnur_cookie24(
        &dom_1c,
        &cookie_secret,
        SocketAddr::new(client_ip, client_port),
        &caller_tok,
        &nonce,
        seq,
        bucket,
    );
    assert_eq!(
        hex_encode(&cookie_1c),
        v1c["expected_computed_cookie_24b_hex"].as_str().unwrap()
    );
    let confirm_mac_1c =
        compute_cnur_confirm_mac(&dom_1c, &binding_key, &nonce, &cookie_1c, seq, &caller_tok);
    assert_eq!(
        hex_encode(&confirm_mac_1c),
        v1c["expected_confirm_mac_16b_hex"].as_str().unwrap()
    );
    let ack_mac_1c = compute_cnur_ack_mac(&dom_1c, &binding_key, seq, flags, &caller_tok);
    assert_eq!(
        hex_encode(&ack_mac_1c),
        v1c["expected_ack_mac_16b_hex"].as_str().unwrap()
    );
}

#[test]
fn verify_golden_02_app_frame_header_v1() {
    let (fname, count, sha, ids) = GOLDEN_FILES[1];
    let doc = load_and_verify_golden(fname, count, sha, ids);
    let vecs = doc["vectors"].as_array().unwrap();

    for v in vecs {
        let id = v["id"].as_str().unwrap();
        let valid = v["valid"].as_bool().unwrap();
        if valid {
            let wire = hex_decode(v["wire_24b_hex"].as_str().unwrap());
            let decoded = SdrAppFrameHeaderV1::decode(&wire).unwrap_or_else(|e| {
                panic!("vector {id} should decode cleanly: {e}");
            });
            let f = &v["fields"];
            assert_eq!(decoded.version, f["version"].as_u64().unwrap() as u8);
            assert_eq!(
                decoded.channel_kind as u8,
                f["channel_kind"].as_u64().unwrap() as u8
            );
            assert_eq!(decoded.flags, f["flags"].as_u64().unwrap() as u8);
            assert_eq!(decoded.hdr_words, f["hdr_words"].as_u64().unwrap() as u8);
            assert_eq!(decoded.stream_id, f["stream_id"].as_u64().unwrap() as u16);
            assert_eq!(decoded.frame_id, f["frame_id"].as_u64().unwrap() as u32);
            assert_eq!(decoded.seq, f["seq"].as_u64().unwrap() as u32);
            assert_eq!(
                decoded.fec_group_id,
                f["fec_group_id"].as_u64().unwrap() as u32
            );
            assert_eq!(decoded.fec_k, f["fec_k"].as_u64().unwrap() as u8);
            assert_eq!(decoded.fec_n, f["fec_n"].as_u64().unwrap() as u8);
            assert_eq!(
                decoded.fec_symbol_idx,
                f["fec_symbol_idx"].as_u64().unwrap() as u16
            );
            assert_eq!(decoded.encode().unwrap().as_slice(), wire.as_slice());
        } else {
            let wire = hex_decode(v["wire_hex"].as_str().unwrap());
            let err = SdrAppFrameHeaderV1::decode(&wire)
                .expect_err(&format!("vector {id} must fail decoding"));
            match v["expected_error"].as_str().unwrap() {
                "BadMagic" => assert_eq!(err, WireError::BadMagic),
                "UnsupportedVersion" => assert!(matches!(err, WireError::UnsupportedVersion(_))),
                "InvalidFecFields" => assert_eq!(err, WireError::InvalidFecFields),
                "InvalidHeaderLen" => assert!(matches!(err, WireError::InvalidHeaderLen(_))),
                "TruncatedHeader" => assert_eq!(err, WireError::TruncatedHeader),
                other => panic!("unexpected expected_error {other}"),
            }
        }
    }
}

#[test]
fn verify_golden_03_video_uni_stream_v1() {
    let (fname, count, sha, ids) = GOLDEN_FILES[2];
    let doc = load_and_verify_golden(fname, count, sha, ids);
    let vecs = doc["vectors"].as_array().unwrap();

    for v in vecs {
        let id = v["id"].as_str().unwrap();
        let valid = v["valid"].as_bool().unwrap();
        let kind = v["kind"].as_str().unwrap();
        let wire = hex_decode(v["full_wire_hex"].as_str().unwrap());
        match (kind, valid) {
            ("VideoUniStream", true) => {
                let decoded = VideoUniStreamFrameV1::decode(&wire).unwrap();
                let meta = &v["meta"];
                assert_eq!(
                    decoded.meta.capture_mono_us,
                    meta["capture_mono_us"].as_u64().unwrap()
                );
                assert_eq!(
                    decoded.meta.payload_len,
                    meta["payload_len"].as_u64().unwrap() as u32
                );
                assert_eq!(
                    decoded.meta.ref_frame_id,
                    meta["ref_frame_id"].as_u64().unwrap() as u32
                );
                assert_eq!(decoded.meta.width, meta["width"].as_u64().unwrap() as u16);
                assert_eq!(decoded.meta.height, meta["height"].as_u64().unwrap() as u16);
                assert_eq!(
                    decoded.meta.codec_id as u8,
                    meta["codec_id"].as_u64().unwrap() as u8
                );
                assert_eq!(
                    decoded.meta.deadline_2ms,
                    meta["deadline_2ms"].as_u64().unwrap() as u8
                );
                assert_eq!(
                    decoded.meta.effective_deadline_ms(),
                    meta["effective_deadline_ms"].as_u64().unwrap() as u16
                );
                assert_eq!(
                    hex_encode(&decoded.payload),
                    v["payload_16b_hex"].as_str().unwrap()
                );
                assert_eq!(decoded.encode().unwrap(), wire);
            }
            ("VideoUniStream", false) => {
                let err = VideoUniStreamFrameV1::decode(&wire)
                    .expect_err(&format!("vector {id} must fail"));
                match v["expected_error"].as_str().unwrap() {
                    "HeaderCrcMismatch" => assert_eq!(err, WireError::HeaderCrcMismatch),
                    "InvalidDimensions" => assert_eq!(err, WireError::InvalidDimensions),
                    "InvalidDeadline" => assert_eq!(err, WireError::InvalidDeadline(0)),
                    other => panic!("unexpected expected_error {other}"),
                }
            }
            ("VideoFeedbackDatagram", true) => {
                let decoded = VideoFeedbackDatagramV1::decode(&wire).unwrap();
                let f = &v["fields"];
                assert_eq!(decoded.stream_id, f["stream_id"].as_u64().unwrap() as u16);
                assert_eq!(
                    decoded.last_decoded_frame_id,
                    f["last_decoded_frame_id"].as_u64().unwrap() as u32
                );
                assert_eq!(decoded.seq, f["seq"].as_u64().unwrap() as u32);
                assert_eq!(
                    decoded.controller_mono_us,
                    f["controller_mono_us"].as_u64().unwrap()
                );
                assert_eq!(
                    decoded.broken_or_acked_frame_id,
                    f["broken_or_acked_frame_id"].as_u64().unwrap() as u32
                );
                assert_eq!(
                    decoded.feedback_kind as u8,
                    f["feedback_kind"].as_u64().unwrap() as u8
                );
                assert_eq!(decoded.encode().unwrap().as_slice(), wire.as_slice());
            }
            _ => panic!("unexpected golden 03 vector {id}"),
        }
    }
}

#[test]
fn verify_golden_04_hid_datagram_snapshot_v1() {
    let (fname, count, sha, ids) = GOLDEN_FILES[3];
    let doc = load_and_verify_golden(fname, count, sha, ids);
    let vecs = doc["vectors"].as_array().unwrap();

    for v in vecs {
        let id = v["id"].as_str().unwrap();
        let valid = v["valid"].as_bool().unwrap();
        let kind = v["kind"].as_str().unwrap();
        let wire = hex_decode(v["wire_hex"].as_str().unwrap());
        match (kind, valid) {
            ("HidDatagram", true) => {
                let decoded = HidDatagramV1::decode(&wire).unwrap_or_else(|e| {
                    panic!("vector {id} should decode: {e}");
                });
                let f = &v["fields"];
                assert_eq!(decoded.stream_id, f["stream_id"].as_u64().unwrap() as u16);
                assert_eq!(
                    decoded.boot_epoch_id,
                    f["boot_epoch_id"].as_u64().unwrap() as u32
                );
                assert_eq!(decoded.seq, f["seq"].as_u64().unwrap() as u32);
                assert_eq!(
                    decoded.controller_mono_us,
                    f["controller_mono_us"].as_u64().unwrap()
                );
                assert_eq!(
                    decoded.echo_host_mono_us,
                    f["echo_host_mono_us"].as_u64().unwrap()
                );
                assert_eq!(
                    decoded.modifier_mask,
                    f["modifier_mask"].as_u64().unwrap() as u8
                );
                assert_eq!(
                    decoded.mouse_buttons_mask,
                    f["mouse_buttons_mask"].as_u64().unwrap() as u8
                );
                assert_eq!(
                    decoded.pointer_abs_x,
                    f["pointer_abs_x"].as_u64().unwrap() as u16
                );
                assert_eq!(
                    decoded.pointer_abs_y,
                    f["pointer_abs_y"].as_u64().unwrap() as u16
                );
                for sc in f["pressed_scancodes"].as_array().unwrap() {
                    let code = sc.as_u64().unwrap() as u8;
                    assert!(HidDatagramV1::is_scancode_pressed(
                        &decoded.pressed_keys_bitmap,
                        code
                    ));
                }
                assert_eq!(
                    decoded.batches.len(),
                    f["history_batch_count"].as_u64().unwrap() as usize
                );
                assert_eq!(decoded.encode().unwrap(), wire);
            }
            ("HidDatagram", false) => {
                let err = HidDatagramV1::decode(&wire)
                    .expect_err(&format!("vector {id} must fail decoding"));
                assert_eq!(err, WireError::ModifierBitmapMismatch);
            }
            ("HostTelemetryPongDatagram", true) => {
                let decoded = HostTelemetryPongDatagramV1::decode(&wire).unwrap();
                let f = &v["fields"];
                assert_eq!(decoded.stream_id, f["stream_id"].as_u64().unwrap() as u16);
                assert_eq!(
                    decoded.echoed_boot_epoch_id,
                    f["echoed_boot_epoch_id"].as_u64().unwrap() as u32
                );
                assert_eq!(
                    decoded.highest_applied_hid_seq,
                    f["highest_applied_hid_seq"].as_u64().unwrap() as u32
                );
                assert_eq!(
                    decoded.applied_batch_bitmap_64,
                    f["applied_batch_bitmap_64"].as_u64().unwrap()
                );
                assert_eq!(
                    decoded.contiguous_applied_seq,
                    f["contiguous_applied_seq"].as_u64().unwrap() as u32
                );
                assert_eq!(
                    decoded.last_sent_idr_frame_id,
                    f["last_sent_idr_frame_id"].as_u64().unwrap() as u32
                );
                assert!(decoded.sensitive_field_active());
                assert!(!decoded.failsafe_latched());
                assert!(decoded.is_batch_acked(9));
                assert!(!decoded.is_batch_acked(10));
                assert!(decoded.is_batch_acked(11));
                assert_eq!(decoded.encode().unwrap().as_slice(), wire.as_slice());
            }
            _ => panic!("unexpected golden 04 vector {id}"),
        }
    }
}

#[test]
fn verify_golden_05_control_plane_quota_and_legs_v2() {
    let (fname, count, sha, ids) = GOLDEN_FILES[4];
    let doc = load_and_verify_golden(fname, count, sha, ids);
    let vecs = doc["vectors"].as_array().unwrap();

    for v in vecs {
        let id = v["id"].as_str().unwrap();
        let msg_type = v["message_type"].as_str().unwrap();
        let json_val = &v["json"];
        let json_str = serde_json::to_string(json_val).unwrap();
        assert!(
            !json_str.contains("relay_ws_url") && !json_str.contains("wss_url"),
            "SSRF violation in {id}"
        );

        match msg_type {
            "RelayOpenResponse" => {
                let parsed: SdrRelayOpenResponse =
                    serde_json::from_value(json_val.clone()).unwrap();
                validate_relay_open_response(&parsed)
                    .unwrap_or_else(|e| panic!("validate_relay_open_response failed for {id}: {e}"));

                let dbg = format!("{parsed:?}");
                if !parsed.udp_session_token_b64.is_empty() {
                    assert!(!dbg.contains(parsed.udp_session_token_b64.as_str()));
                    assert!(!dbg.contains(parsed.udp_binding_key_b64.as_str()));
                }

                let must_pass_frozen = v["must_pass_manongime_deny_unknown_fields"]
                    .as_bool()
                    .unwrap();
                let frozen_res =
                    serde_json::from_value::<FrozenImeFreeRelayOpenResponse>(json_val.clone());
                assert_eq!(
                    frozen_res.is_ok(),
                    must_pass_frozen,
                    "frozen manongime compatibility mismatch for {id}"
                );
            }
            "SignalRelayInvite" => {
                let parsed: SdrRelayInvite = serde_json::from_value(json_val.clone()).unwrap();
                let dbg = format!("{parsed:?}");
                assert!(!dbg.contains(parsed.udp_session_token_b64.as_str()));
                assert!(!dbg.contains(parsed.udp_binding_key_b64.as_str()));
                if v["must_omit_all_rc_extension_fields"]
                    .as_bool()
                    .unwrap_or(false)
                {
                    let _: FrozenImeFreeSignalRelayInvite =
                        serde_json::from_value(json_val.clone())
                            .expect("5B must pass frozen deny_unknown_fields");
                }
            }
            other => panic!("unexpected message_type {other}"),
        }
    }

    // Verify Seam 2 unknown future leg kind safely deserializes to PathLegKind::Unknown.
    let unknown_leg: PathLegDescriptor = serde_json::from_str(
        r#"{"leg_id":9,"kind":"quic_multipath_v9","priority":50,"max_quic_mtu":1350}"#,
    )
    .unwrap();
    assert_eq!(unknown_leg.kind, PathLegKind::Unknown);
}

#[test]
fn verify_golden_06_wire_level_fec_parity_and_harq_feedback() {
    let (fname, count, sha, ids) = GOLDEN_FILES[5];
    let doc = load_and_verify_golden(fname, count, sha, ids);
    let vecs = doc["vectors"].as_array().unwrap();

    // 6A parity packets decode cleanly and roundtrip byte-identically
    for p_hex in vecs[0]["parity_packets_wire_hex"].as_array().unwrap() {
        let wire = hex_decode(p_hex.as_str().unwrap());
        let pkt = FecParityPacketV1::decode(&wire).expect("6A parity must decode");
        assert_eq!(pkt.encode().unwrap(), wire);
    }

    // 6B initial + incremental HARQ parity packets decode cleanly
    for p_hex in vecs[1]["initial_parity_packets_wire_hex"].as_array().unwrap() {
        let wire = hex_decode(p_hex.as_str().unwrap());
        let pkt = FecParityPacketV1::decode(&wire).expect("6B initial parity must decode");
        assert_eq!(pkt.encode().unwrap(), wire);
    }
    let harq_wire = hex_decode(vecs[1]["incremental_harq_row3_wire_hex"].as_str().unwrap());
    let harq_pkt = FecParityPacketV1::decode(&harq_wire).expect("6B HARQ row 3 must decode");
    assert_eq!(harq_pkt.parity_row_index(), 3);
    assert_eq!(harq_pkt.encode().unwrap(), harq_wire);

    // 6C unmodified source 24B header
    let hdr_6c = hex_decode(
        vecs[2]["sample_unmodified_source_hdr_24b_hex"]
            .as_str()
            .unwrap(),
    );
    let decoded_6c = SdrAppFrameHeaderV1::decode(&hdr_6c).unwrap();
    assert_eq!(decoded_6c.flags & FLAG_FEC_ENABLED, 0);
    assert_eq!(decoded_6c.encode().unwrap().as_slice(), hdr_6c.as_slice());

    // 6D..6G negative vectors
    for v in &vecs[3..=6] {
        let id = v["id"].as_str().unwrap();
        let wire = hex_decode(v["wire_hex"].as_str().unwrap());
        let err = FecParityPacketV1::decode(&wire)
            .expect_err(&format!("vector {id} must be rejected by FecParityPacketV1::decode"));
        match v["expected_error"].as_str().unwrap() {
            "InvalidFecFields" => assert_eq!(err, WireError::InvalidFecFields, "vector {id}"),
            "NonZeroReserved" => assert_eq!(err, WireError::NonZeroReserved, "vector {id}"),
            "InvalidPayloadLen" => {
                assert!(matches!(err, WireError::InvalidPayloadLen(_)), "vector {id}");
            }
            other => panic!("unexpected error {other}"),
        }
    }

    // 6I: VideoFeedbackDatagramV1 kind=3 (FecExtraParityReq)
    let v6i = &vecs[8];
    let fb_wire = hex_decode(v6i["wire_40b_hex"].as_str().unwrap());
    let fb = VideoFeedbackDatagramV1::decode(&fb_wire).expect("6I feedback must decode");
    assert_eq!(fb.feedback_kind, VideoFeedbackKind::FecExtraParityReq);
    assert_eq!(fb.seq, 17);
    assert_eq!(fb.last_decoded_frame_id, 76);
    assert_eq!(fb.broken_or_acked_frame_id, 402);
    assert_eq!(fb.needed_symbols(), 4);
    assert_eq!(fb.encode().unwrap().as_slice(), fb_wire.as_slice());
}

#[test]
fn verify_golden_07_cnur_v3_wire_all_12_vectors() {
    let (fname, count, sha, ids) = GOLDEN_FILES[6];
    let doc = load_and_verify_golden(fname, count, sha, ids);
    let vecs = doc["vectors"].as_array().unwrap();

    // 7A: 4-way whitened control handshake + 88B disambiguation
    let v7a = &vecs[0];
    let caller_tok: [u8; 8] = hex_decode(v7a["caller_token_8b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let caller_key: [u8; 32] = hex_decode(v7a["caller_key_32b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let cookie_secret: [u8; 32] = hex_decode(v7a["cookie_secret_32b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let obf_key: [u8; 32] = hex_decode(v7a["relay_obf_key_32b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let client_ip: IpAddr = v7a["client_ip"].as_str().unwrap().parse().unwrap();
    let client_port = v7a["client_port"].as_u64().unwrap() as u16;
    let bucket = v7a["bucket_30s"].as_u64().unwrap();
    let rebind_seq = v7a["rebind_seq"].as_u64().unwrap();

    let caller_subkeys = CnurV3RoleSubkeys::derive(&caller_key, &caller_tok);
    let dsk = &v7a["derived_subkeys"];
    assert_eq!(hex_encode(&caller_subkeys.c2r_pay), dsk["c2r_pay"].as_str().unwrap());
    assert_eq!(hex_encode(&caller_subkeys.c2r_mac), dsk["c2r_mac"].as_str().unwrap());
    assert_eq!(hex_encode(&caller_subkeys.c2r_hdr), dsk["c2r_hdr"].as_str().unwrap());
    assert_eq!(hex_encode(&caller_subkeys.r2c_pay), dsk["r2c_pay"].as_str().unwrap());
    assert_eq!(hex_encode(&caller_subkeys.r2c_mac), dsk["r2c_mac"].as_str().unwrap());
    assert_eq!(hex_encode(&caller_subkeys.r2c_hdr), dsk["r2c_hdr"].as_str().unwrap());
    assert_eq!(hex_encode(&caller_subkeys.btag), dsk["btag"].as_str().unwrap());

    let btag8 = cnur_v3_bind_tag8(&caller_subkeys, &caller_tok, bucket);
    assert_eq!(
        hex_encode(&btag8),
        v7a["expected_canonical_bind_tag_8b_hex"].as_str().unwrap()
    );

    let req_nonce16: [u8; 16] = hex_decode(v7a["req_nonce_16b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let req_pad1 = hex_decode(v7a["req_pad_1b_hex"].as_str().unwrap())[0];
    let req_pad20: [u8; 20] = hex_decode(v7a["req_pad_20b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let req_tail7 = hex_decode(v7a["req_tail_pad_7b_hex"].as_str().unwrap());
    let bind_req = encode_v3_bind_req(
        &caller_subkeys,
        &obf_key,
        &caller_tok,
        bucket,
        &req_nonce16,
        rebind_seq,
        req_pad1,
        &req_pad20,
        &req_tail7,
    )
    .unwrap();
    assert_eq!(
        hex_encode(&bind_req),
        v7a["expected_bind_req_71b_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex_encode(&bind_req[0..8]),
        v7a["expected_req_wire_bind_tag_8b_hex"].as_str().unwrap()
    );
    assert!(matches!(
        decode_v3_c2r_control(&caller_subkeys, &bind_req),
        Some(CnurV3C2rControlPacket::BindReq(r)) if r.rebind_seq == rebind_seq && r.nonce16 == req_nonce16
    ));

    let cookie24 = cnur_v3_compute_cookie24(
        &cookie_secret,
        SocketAddr::new(client_ip, client_port),
        &caller_tok,
        &req_nonce16,
        rebind_seq,
        bucket,
    );
    assert_eq!(
        hex_encode(&cookie24),
        v7a["expected_cookie_24b_hex"].as_str().unwrap()
    );

    let chal_nonce12: [u8; 12] = hex_decode(v7a["chal_srv_nonce_12b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let chal_pad1 = hex_decode(v7a["chal_pad_1b_hex"].as_str().unwrap())[0];
    let chal_tail5 = hex_decode(v7a["chal_tail_pad_5b_hex"].as_str().unwrap());
    let bind_chal = encode_v3_bind_challenge(
        &caller_subkeys,
        &caller_tok,
        &chal_nonce12,
        &req_nonce16,
        &cookie24,
        chal_pad1,
        &chal_tail5,
    )
    .unwrap();
    assert_eq!(
        hex_encode(&bind_chal),
        v7a["expected_bind_challenge_69b_hex"].as_str().unwrap()
    );
    assert!(matches!(
        decode_v3_r2c_control(&caller_subkeys, &caller_tok, &bind_chal),
        Some(CnurV3R2cControlPacket::BindChallenge(c)) if c.cookie24 == cookie24
    ));

    let conf_nonce12: [u8; 12] = hex_decode(v7a["conf_cli_nonce_12b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let conf_pad1 = hex_decode(v7a["conf_pad_1b_hex"].as_str().unwrap())[0];
    let conf_pad8: [u8; 8] = hex_decode(v7a["conf_pad_8b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let conf_tail11 = hex_decode(v7a["conf_tail_pad_11b_hex"].as_str().unwrap());
    let bind_conf = encode_v3_bind_confirm(
        &caller_subkeys,
        &obf_key,
        &caller_tok,
        bucket,
        &conf_nonce12,
        &req_nonce16,
        &cookie24,
        rebind_seq,
        conf_pad1,
        &conf_pad8,
        &conf_tail11,
    )
    .unwrap();
    assert_eq!(
        hex_encode(&bind_conf),
        v7a["expected_bind_confirm_99b_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex_encode(&bind_conf[0..8]),
        v7a["expected_conf_wire_bind_tag_8b_hex"].as_str().unwrap()
    );
    assert!(matches!(
        decode_v3_c2r_control(&caller_subkeys, &bind_conf),
        Some(CnurV3C2rControlPacket::BindConfirm(c)) if c.cookie24 == cookie24 && c.rebind_seq == rebind_seq
    ));

    let ack_nonce12: [u8; 12] = hex_decode(v7a["ack_srv_nonce_12b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let ack_flags = v7a["ack_flags_u8"].as_u64().unwrap() as u8;
    let ack_pad8: [u8; 8] = hex_decode(v7a["ack_pad_8b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let ack_tail6 = hex_decode(v7a["ack_tail_pad_6b_hex"].as_str().unwrap());
    let bind_ack = encode_v3_bind_ack(
        &caller_subkeys,
        &caller_tok,
        &ack_nonce12,
        ack_flags,
        rebind_seq,
        &ack_pad8,
        &ack_tail6,
    )
    .unwrap();
    assert_eq!(
        hex_encode(&bind_ack),
        v7a["expected_bind_ack_54b_hex"].as_str().unwrap()
    );
    assert!(matches!(
        decode_v3_r2c_control(&caller_subkeys, &caller_tok, &bind_ack),
        Some(CnurV3R2cControlPacket::BindAck(a)) if a.peer_bound() && a.target_rebind_seq == rebind_seq
    ));

    // Exact 88B disambiguation: BIND_REQ(P=24) vs BIND_CONFIRM(P=0)
    let req_88b = hex_decode(v7a["expected_bind_req_88b_p24_wire_hex"].as_str().unwrap());
    let conf_88b = hex_decode(v7a["expected_bind_confirm_88b_p0_wire_hex"].as_str().unwrap());
    assert!(matches!(
        decode_v3_c2r_control(&caller_subkeys, &req_88b),
        Some(CnurV3C2rControlPacket::BindReq(r)) if r.tail_pad_len == 24
    ));
    assert!(matches!(
        decode_v3_c2r_control(&caller_subkeys, &conf_88b),
        Some(CnurV3C2rControlPacket::BindConfirm(c)) if c.tail_pad_len == 0
    ));

    // 7B: 20B data header c2r + r2c relay rewrite
    let v7b = &vecs[1];
    let callee_tok: [u8; 8] = hex_decode(v7b["callee_token_8b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let callee_key: [u8; 32] = hex_decode(v7b["callee_key_32b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let callee_subkeys = CnurV3RoleSubkeys::derive(&callee_key, &callee_tok);
    let q16 = hex_decode(v7b["sample_quic_payload_16b_hex"].as_str().unwrap());
    let c2r_1 = encode_v3_data_frame(&caller_subkeys, CnurV3Direction::C2r, &caller_tok, 1, &q16).unwrap();
    let c2r_2 = encode_v3_data_frame(&caller_subkeys, CnurV3Direction::C2r, &caller_tok, 2, &q16).unwrap();
    assert_eq!(hex_encode(&c2r_1), v7b["expected_c2r_seq1_wire_36b_hex"].as_str().unwrap());
    assert_eq!(hex_encode(&c2r_2), v7b["expected_c2r_seq2_wire_36b_hex"].as_str().unwrap());
    let (s1, p1) = decode_v3_data_frame(&caller_subkeys, CnurV3Direction::C2r, &caller_tok, &c2r_1, None).unwrap();
    assert_eq!(s1, 1);
    assert_eq!(p1, q16);
    let r2c_1 = encode_v3_data_frame(&callee_subkeys, CnurV3Direction::R2c, &callee_tok, 1, &p1).unwrap();
    assert_eq!(hex_encode(&r2c_1), v7b["expected_r2c_seq1_wire_36b_hex"].as_str().unwrap());
    assert_eq!(
        cnur_v3_billed_bytes(c2r_1.len()),
        v7b["expected_billed_bytes"].as_u64().unwrap() as usize
    );

    // 7C: 1200B payload -> 1220B wire
    let v7c = &vecs[2];
    let q1200 = hex_decode(v7c["quic_payload_1200b_hex"].as_str().unwrap());
    let wire1220 = encode_v3_data_frame(
        &caller_subkeys,
        CnurV3Direction::C2r,
        &caller_tok,
        v7c["seq_u32"].as_u64().unwrap() as u32,
        &q1200,
    )
    .unwrap();
    assert_eq!(wire1220.len(), 1220);
    assert_eq!(hex_encode(&wire1220), v7c["expected_c2r_wire_1220b_hex"].as_str().unwrap());
    assert_eq!(
        cnur_v3_billed_bytes(wire1220.len()),
        v7c["expected_billed_bytes"].as_u64().unwrap() as usize
    );

    // 7D: 2048-bit anti-replay sliding window sequence
    let v7d = &vecs[3];
    let p4 = hex_decode(v7d["payload_4b_hex"].as_str().unwrap());
    let mut win = CnurV3ReplayWindow::new();
    for step in v7d["steps"].as_array().unwrap() {
        let seq = step["seq"].as_u64().unwrap() as u32;
        let pkt = encode_v3_data_frame(&caller_subkeys, CnurV3Direction::C2r, &caller_tok, seq, &p4).unwrap();
        let outcome = match decode_v3_data_frame(
            &caller_subkeys,
            CnurV3Direction::C2r,
            &caller_tok,
            &pkt,
            Some(&mut win),
        ) {
            Ok(_) => "Accept",
            Err(r) => r.as_str(),
        };
        assert_eq!(outcome, step["outcome"].as_str().unwrap(), "7D seq={seq}");
        assert_eq!(win.max_seq(), step["max_seq_after"].as_u64().unwrap() as u32);
        assert_eq!(
            format!("0x{:016x}", win.low64()),
            step["bitmap_low64_hex_after"].as_str().unwrap()
        );
        assert_eq!(
            format!("0x{:016x}", win.word31()),
            step["bitmap_word31_hex_after"].as_str().unwrap()
        );
    }

    // 7E: Tampered payload -> DropBadMAC
    let v7e = &vecs[4];
    let w7e = hex_decode(v7e["wire_hex"].as_str().unwrap());
    assert_eq!(
        decode_v3_data_frame(&caller_subkeys, CnurV3Direction::C2r, &caller_tok, &w7e, None),
        Err(CnurV3DropReason::DropBadMAC)
    );

    // 7F: c2r reflected as r2c -> rejected
    let v7f = &vecs[5];
    let w7f = hex_decode(v7f["wire_hex"].as_str().unwrap());
    let err_7f = decode_v3_data_frame(&caller_subkeys, CnurV3Direction::R2c, &caller_tok, &w7f, None)
        .expect_err("7F must fail");
    assert_eq!(err_7f.as_str(), v7f["expected_error"].as_str().unwrap());

    // 7G: Forged seq=0 -> DropInvalidSeq
    let v7g = &vecs[6];
    let w7g = hex_decode(v7g["wire_hex"].as_str().unwrap());
    assert_eq!(
        decode_v3_data_frame(&caller_subkeys, CnurV3Direction::C2r, &caller_tok, &w7g, None),
        Err(CnurV3DropReason::DropInvalidSeq)
    );

    // 7H & 7I: Control-plane CNUR v3 RelayOpenResponse & SignalRelayInvite
    let v7h = &vecs[7];
    let parsed_7h: SdrRelayOpenResponse = serde_json::from_value(v7h["json"].clone()).unwrap();
    validate_relay_open_response(&parsed_7h).expect("7H must validate");
    assert!(
        serde_json::from_value::<FrozenImeFreeRelayOpenResponse>(v7h["json"].clone()).is_err(),
        "7H must NOT pass frozen manongime deny_unknown_fields"
    );
    let dbg_7h = format!("{parsed_7h:?}");
    assert!(!dbg_7h.contains(parsed_7h.udp_session_token_b64.as_str()));
    assert!(!dbg_7h.contains(
        parsed_7h.legs.as_ref().unwrap()[0]
            .udp_v3_obf_key_b64
            .as_ref()
            .unwrap()
            .as_str()
    ));

    let v7i = &vecs[8];
    let parsed_7i: SdrRelayInvite = serde_json::from_value(v7i["json"].clone()).unwrap();
    assert_eq!(parsed_7i.legs.as_ref().unwrap()[0].kind, PathLegKind::CnurV3);

    // 7J: Server & Client length collision disambiguation + async newlyPaired BIND_ACK
    let v7j = &vecs[9];
    let c2r_64 = hex_decode(v7j["expected_c2r_data_64b_wire_hex"].as_str().unwrap());
    let c2r_88 = hex_decode(v7j["expected_c2r_data_88b_wire_hex"].as_str().unwrap());
    assert!(decode_v3_c2r_control(&caller_subkeys, &c2r_64).is_none());
    assert!(decode_v3_c2r_control(&caller_subkeys, &c2r_88).is_none());
    let (_, p64) = decode_v3_data_frame(&caller_subkeys, CnurV3Direction::C2r, &caller_tok, &c2r_64, None).unwrap();
    assert_eq!(hex_encode(&p64), v7j["server_c2r_data_64b_quic_payload_44b_hex"].as_str().unwrap());
    let (_, p88) = decode_v3_data_frame(&caller_subkeys, CnurV3Direction::C2r, &caller_tok, &c2r_88, None).unwrap();
    assert_eq!(hex_encode(&p88), v7j["server_c2r_data_88b_quic_payload_68b_hex"].as_str().unwrap());

    let r2c_48 = hex_decode(v7j["expected_r2c_data_48b_wire_hex"].as_str().unwrap());
    let r2c_64 = hex_decode(v7j["expected_r2c_data_64b_wire_hex"].as_str().unwrap());
    let async_ack = hex_decode(v7j["client_async_newly_paired_bind_ack_48b_wire_hex"].as_str().unwrap());
    assert!(matches!(
        decode_v3_r2c_ctrl_or_data(&caller_subkeys, &caller_tok, &r2c_48, None),
        Ok(CnurV3R2cPacket::Data { seq: 20, payload })
            if hex_encode(&payload) == v7j["client_r2c_data_48b_quic_payload_28b_hex"].as_str().unwrap()
    ));
    assert!(matches!(
        decode_v3_r2c_ctrl_or_data(&caller_subkeys, &caller_tok, &r2c_64, None),
        Ok(CnurV3R2cPacket::Data { seq: 21, payload })
            if hex_encode(&payload) == v7j["client_r2c_data_64b_quic_payload_44b_hex"].as_str().unwrap()
    ));
    assert!(matches!(
        decode_v3_r2c_ctrl_or_data(&caller_subkeys, &caller_tok, &async_ack, None),
        Ok(CnurV3R2cPacket::Control(CnurV3R2cControlPacket::BindAck(ack))) if ack.peer_bound()
    ));

    // 7K: u32::MAX outbound SeqExhausted & inbound DropInvalidSeq
    let v7k = &vecs[10];
    assert_eq!(
        encode_v3_data_frame(&caller_subkeys, CnurV3Direction::C2r, &caller_tok, u32::MAX, &q16),
        Err(WireError::CnurV3SeqExhausted)
    );
    let w7k = hex_decode(v7k["forged_seq_u32_max_wire_hex"].as_str().unwrap());
    assert_eq!(
        decode_v3_data_frame(&caller_subkeys, CnurV3Direction::C2r, &caller_tok, &w7k, None),
        Err(CnurV3DropReason::DropInvalidSeq)
    );

    // 7L: RFC 8439 ChaCha20 + RFC 7693 BLAKE2s official IETF KATs
    let kat = &vecs[11]["kat"];
    let cc_key: [u8; 32] = hex_decode(kat["rfc8439_s2_4_2_key_32b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let cc_nonce: [u8; 12] = hex_decode(kat["rfc8439_s2_4_2_nonce_12b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let cc_ctr = kat["rfc8439_s2_4_2_counter"].as_u64().unwrap() as u32;
    let cc_plain = kat["rfc8439_s2_4_2_plaintext_ascii"].as_str().unwrap().as_bytes();
    let cc_got = chacha20_xor(&cc_key, &cc_nonce, cc_ctr, cc_plain);
    assert_eq!(
        hex_encode(&cc_got),
        kat["rfc8439_s2_4_2_expected_ciphertext_hex"].as_str().unwrap()
    );

    assert_eq!(
        hex_encode(&blake2s_unkeyed_256(b"abc")),
        kat["rfc7693_blake2s_256_abc_unkeyed_hex"].as_str().unwrap()
    );
    let b2_key: [u8; 32] = hex_decode(kat["keyed_blake2s_key_32b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let b2_msg = kat["keyed_blake2s_msg_ascii"].as_str().unwrap().as_bytes();
    assert_eq!(
        hex_encode(&blake2s_mac_64(&b2_key, &[b2_msg])),
        kat["expected_blake2s_64_tag8_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex_encode(&blake2s_mac_96(&b2_key, &[b2_msg])),
        kat["expected_blake2s_96_hmask12_hex"].as_str().unwrap()
    );
}

#[test]
fn verify_session_epoch_anchor_handshake_28b_roundtrip() {
    let ch = SessionEpochAnchorHandshakeV1::Challenge(EpochAnchorChallengeV1 {
        boot_epoch_id: 6001,
        challenge_nonce: 0x0102_0304_0506_0708,
        t_host_send_us: 10_000,
    });
    let ch_wire = ch.encode().unwrap();
    assert_eq!(&ch_wire[0..4], b"SEAC");
    assert_eq!(SessionEpochAnchorHandshakeV1::decode(&ch_wire).unwrap(), ch);

    let resp = SessionEpochAnchorHandshakeV1::Response(EpochAnchorResponseV1 {
        boot_epoch_id: 6001,
        challenge_nonce: 0x0102_0304_0506_0708,
        t_ctrl_reply_us: 1_020_000,
    });
    let resp_wire = resp.encode().unwrap();
    assert_eq!(&resp_wire[0..4], b"SEAR");
    assert_eq!(SessionEpochAnchorHandshakeV1::decode(&resp_wire).unwrap(), resp);
}

#[test]
fn verify_sdr_relay_map_v3_go_wire_compat_and_ed25519_signature() {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    // Deterministic Ed25519 signing key mirroring Go passport.GenerateSigningKey("ck-v3-1")
    let seed = [0x42_u8; 32];
    let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let pub_bytes: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
    let obf_b64 = encode_b64url(&[0xC0_u8; 32]);

    // Build canonical JSON signing payload matching Go `SdrRelayMapV3` field order and types.
    let canonical_payload = format!(
        r#"{{"version":3,"map_seq":7,"generated_at":1798592400,"expires_at":1798596000,"nodes":[{{"id":"relay-1","region":"region-a","signal_base_url":"https://relay-1.minisdr.invalid","relay_ws_base_url":"wss://relay-1.minisdr.invalid","stun_addrs":["relay-1.minisdr.invalid:3478"],"udp_relay_addr":"relay-1.minisdr.invalid:3478","udp_relay_v3_addr":"relay-1.minisdr.invalid:3479","udp_v3_obf_key_b64":"{obf_b64}","priority":100,"protocol_version":2}}]}}"#
    );
    let mut sign_msg = Vec::with_capacity(SDR_RELAY_MAP_V3_SIGNING_DOMAIN.len() + canonical_payload.len());
    sign_msg.extend_from_slice(SDR_RELAY_MAP_V3_SIGNING_DOMAIN);
    sign_msg.extend_from_slice(canonical_payload.as_bytes());
    let sig_b64 = encode_b64url(kp.sign(&sign_msg).as_ref());

    // Exact Go `GET /api/v1/sdr/relay-map` JSON response body
    let go_json = format!(
        r#"{{"version":3,"map_seq":7,"generated_at":1798592400,"expires_at":1798596000,"nodes":[{{"id":"relay-1","region":"region-a","signal_base_url":"https://relay-1.minisdr.invalid","relay_ws_base_url":"wss://relay-1.minisdr.invalid","stun_addrs":["relay-1.minisdr.invalid:3478"],"udp_relay_addr":"relay-1.minisdr.invalid:3478","udp_relay_v3_addr":"relay-1.minisdr.invalid:3479","udp_v3_obf_key_b64":"{obf_b64}","priority":100,"protocol_version":2}}],"kid":"ck-v3-1","signature_b64":"{sig_b64}"}}"#
    );

    let parsed: SdrRelayMapV3 = serde_json::from_str(&go_json).expect("deserialize Go SdrRelayMapV3");
    assert_eq!(parsed.version, 3);
    assert_eq!(parsed.map_seq, 7);
    assert_eq!(parsed.generated_at, 1_798_592_400);
    assert_eq!(parsed.expires_at, 1_798_596_000);
    assert_eq!(parsed.kid, "ck-v3-1");
    assert_eq!(parsed.nodes.len(), 1);
    assert_eq!(parsed.nodes[0].udp_relay_v3_addr.as_deref(), Some("relay-1.minisdr.invalid:3479"));
    assert_eq!(parsed.nodes[0].protocol_version, 2);
    assert_eq!(
        parsed.canonical_signing_payload().unwrap(),
        canonical_payload.as_bytes()
    );
    parsed
        .verify_ed25519(|kid| (kid == "ck-v3-1").then_some(pub_bytes))
        .expect("Ed25519 signature under minisdr-relaymap-v3\\0 must verify");

    // Tampering udp_v3_obf_key_b64 MUST fail signature verification
    let mut tampered = parsed.clone();
    tampered.nodes[0].udp_v3_obf_key_b64 = Some(RedactedSecretB64::new(encode_b64url(&[0xD0_u8; 32])));
    assert!(
        tampered
            .verify_ed25519(|kid| (kid == "ck-v3-1").then_some(pub_bytes))
            .is_err()
    );
}

#[test]
fn verify_sdr_relay_open_and_invite_server_unix_ms_precedence() {
    let sess_id = encode_b64url(&[0x55_u8; 32]);
    let tok8 = encode_b64url(&[0x11_u8; 8]);
    let key32 = encode_b64url(&[0x22_u8; 32]);
    // ime_free CNUR v3 response without hard_expire_unix_ms/hard_expire_in_ms, carrying server_unix_ms
    let open_json = format!(
        r#"{{"protocol_version":2,"transport":"udp","session_id":"{sess_id}","relay_id":"r1","ws_path":"","expires_at":"2026-12-30T01:00:00Z","expires_in_s":600,"max_frame_bytes":65535,"pair_timeout_s":30,"idle_timeout_s":60,"max_lifetime_s":1800,"udp_addr":"127.0.0.1:3479","udp_session_token_b64":"{tok8}","udp_binding_key_b64":"{key32}","udp_max_payload_bytes":1200,"udp_idle_timeout_s":60,"server_unix_ms":1798592400123}}"#
    );
    let open: SdrRelayOpenResponse = serde_json::from_str(&open_json).unwrap();
    assert_eq!(open.server_unix_ms, Some(1_798_592_400_123));
    assert_eq!(open.server_open_unix_sec(), Some(1_798_592_400));

    let inv_json = format!(
        r#"{{"type":"relay_invite","protocol_version":2,"transport":"udp","session_id":"{sess_id}","from_device_id":"dev-a","relay_id":"r1","ws_path":"","expires_in_s":600,"sent_at":"2026-12-30T01:00:00Z","udp_addr":"127.0.0.1:3479","udp_session_token_b64":"{tok8}","udp_binding_key_b64":"{key32}","udp_max_payload_bytes":1200,"udp_idle_timeout_s":60,"server_unix_ms":1798592405999}}"#
    );
    let inv: SdrRelayInvite = serde_json::from_str(&inv_json).unwrap();
    assert_eq!(inv.server_unix_ms, Some(1_798_592_405_999));
    assert_eq!(inv.server_open_unix_sec(), Some(1_798_592_405));
}
