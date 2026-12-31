# mini-sdr

Generic low-latency, high-throughput encrypted transport foundation (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`) for 1:1 remote control and real-time media/HID streaming.

## Workspace Crates

- `crates/sdr-wire`: Big-endian wire codecs (`SdrAppFrameHeaderV1`, `VideoFrameMetaV1`, `VideoFeedbackDatagram`, `HidDatagram`, `HostTelemetryPongDatagram`), parameterized `CNUR v2` and whitened `CNUR v3` wire codecs, and redacted multi-leg control-plane DTOs (`RedactedSecretB64`).
- `crates/sdr-fec`: Systematic Cauchy Reed-Solomon FEC over GF(2^8), adaptive loss-tier redundancy control, selective IR-HARQ recovery, and bounded video shard reassembly.
- `crates/sdr-crypto`: Multi-profile post-quantum & hybrid TLS 1.3 / QUIC crypto (`Cnsa2Strict`, `HybridBalanced`, `ClassicFast`) with closed-set `AppAlpnNamespace` ALPN binding, per-peer 1-RTT resumption, zero 0-RTT / zero 0.5-RTT, and live `pinned_pubkeys` verification.
- `crates/sdr-orchestrator`: Pure Sans-IO multi-path orchestrator with `HostLifecyclePolicy`, monotonic-clock 30-minute Make-Before-Break renewal, active-active deduplication and Dead-Man's Switch failsafe, `1200ms` `CnurBindStarted` timer + 4-round retransmit schedule + blackhole WSS fallback, and instant `PeerRevoked` teardown.
- `crates/sdr-udp-relay`: Safe `UdpDatagramIo` abstraction, `CNUR v2` / `CNUR v3` relay clients, QUIC Long-Header handshake booster, Linux `UDP_GRO` stride slab demuxing, bounded `PacketBufPool` (4096 blocks, 22B headroom), contiguous equal-length GSO batch transmit, 1024-frame virtual relay slots, and `RelayMuxSlotRegistry`.
- `crates/sdr-quic`: Custom `SdrBbrController` satisfying Little's Law with explicit dual-layer pacing, 3-tier priority datagram scheduler, `DirectLan` DPLPMTUD (`1452 B`, `2 ms` max ACK delay) vs `RelayCapped` (`1200 B`, `8 ms` max ACK delay), `64 KiB` crypto buffer, `16 KiB` datagram send buffer.
- `crates/sdr-media-rc`: Per-frame video UniStream scheduler (`Control(100) > IDR(80) > P(40) > Clipboard(20) > Probe(-10)`), IDR preemption/expiry exemption + 1-RTT PLI suppression, dynamic P-frame deadline, IDR-aware reorder buffer, and 125 Hz HID with 64-bit SACK retransmit, 250 ms age guard, session-scoped epoch, 40 ms held-key heartbeat, and `FailsafeLatched` FSM.
- `crates/sdr-netem`: Mode A user-space impaired UDP proxy (`NetemUdpProxy`), CTMC Gilbert-Elliott + Uniform loss, `0 ms` zero-sleep fast path, mixed 60 fps video + 125 Hz HID `sdr-bench` harness, and Mode B Linux `tc netem` suite (`scripts/netem-linux-suite.sh`).

## Cross-Language Golden Specification

All 57 byte-level golden vectors live in `spec/golden/01..08.json` and are verified against hardcoded vector IDs and canonical JSON SHA-256 digests under `MINISDR_SPEC_REQUIRED=1`.
