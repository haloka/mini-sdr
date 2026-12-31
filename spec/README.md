# mini-sdr Cross-Language Wire & Control-Plane Specification

## Conventions

- **Byte order**: All binary headers and fields are Big-Endian (`BE`).
- **CRC-16**: `CRC-16/CCITT-FALSE` (`poly=0x1021`, `init=0xFFFF`, `xorout=0x0000`).
  - `VideoUniStream (0x01)`: covers `bytes[0..46]` (`24 B SdrAppFrameHeaderV1 + 22 B VideoFrameMetaV1`).
  - `VideoFeedbackDatagram (0x09)`: covers `bytes[0..38]`.
  - `HostTelemetryPongDatagram (0x07)`: covers `bytes[0..58]`.
- **Canonical JSON SHA-256**: UTF-8 encoding of `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
  - Go implementations must decode with `dec.UseNumber()` and encode with `enc.SetEscapeHTML(false)` + `bytes.TrimRight(..., "\r\n")`.
- **Environment variables**:
  - `MINISDR_SPEC_DIR`: Path to `spec/golden` directory.
  - `MINISDR_SPEC_REQUIRED=1`: Fail-closed hard error if spec files are missing, empty, or mismatched.

## Frozen Golden Digests

| File | Vectors | Canonical SHA-256 |
| :--- | :---: | :--- |
| `01_cnur_v2_wire_and_domains.json` | 3 | `6792fc05275900e961129195aee4423bc6597ad9cceedddfe03285951ab4a4ce` |
| `02_app_frame_header_v1.json` | 7 | `04134be30143b0418f8ef7a89d3d5efccdc70b1add801df090ce1dbe2d6a1785` |
| `03_video_uni_stream_v1.json` | 5 | `0e7b765ec55e19bbe784f6dce55ff9faa2b683db9be275d7d98b1eaf5bbf4bad` |
| `04_hid_datagram_snapshot_v1.json` | 6 | `f6d9d4355f5102d035160840fc468589abb34bb506eff303d02ec709d3261f84` |
| `05_control_plane_quota_and_legs_v2.json` | 5 | `cc69be72673db5cb06a385d11924e0df86fcee93a9db505a9d65277369aa1226` |
| `06_fec_parity_v1.json` | 9 | `c182c6b8246e7d44395e5c8043de1c968009313e5db4c9994e17ea947d169e27` |
| `07_cnur_v3_wire.json` | 12 | `9f8480803732691990f4e0a094f9a8ff1b290ef980e23d0d4b567c0de98ecd5d` |
| `08_active_active_dedup_v1.json` | 10 | `061c9d54afc23d70a85c9abd848a5cb7a5b411aebe1bc802adda950640fb3937` |
