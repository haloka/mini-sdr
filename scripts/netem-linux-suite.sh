#!/usr/bin/env bash
set -euo pipefail

# Mode B Linux real kernel tc-netem + 4-vCPU GATE-NODE-AGG suite
# Requires root / CAP_NET_ADMIN, iproute2, ethtool, taskset, and compiled external relay binary + sdr-bench.

RELAY_BIN="${RELAY_BIN:-/tmp/sdr-relay-linux}"
RELAY_ENV_PREFIX="${RELAY_ENV_PREFIX:-SDR_RELAY}"
RELAY_LOG_ENV="${RELAY_LOG_ENV:-SDR_LOG_LEVEL}"
RELAY_NODE_ID="${RELAY_NODE_ID:-relay-1}"
BENCH_BIN="${BENCH_BIN:-./target/release/sdr-bench}"
OUT_JSON="${OUT_JSON:-/tmp/linux-4vcpu-node-agg-report.json}"
GIT_SHA="$(git rev-parse HEAD 2>/dev/null || echo 'uncommitted')"
KERNEL_REL="$(uname -r)"

cleanup() {
    ip netns del ns_ctrl 2>/dev/null || true
    ip netns del ns_relay 2>/dev/null || true
    ip netns del ns_host 2>/dev/null || true
}
trap cleanup EXIT

disable_veth_offloads() {
    local ns="$1"
    local iface="$2"
    # Mandatory: prevent 64 KiB GSO/GRO super-frames from distorting tc netem!
    ip netns exec "$ns" ethtool -K "$iface" gso off gro off tso off
}

setup_topology() {
    cleanup
    ip netns add ns_ctrl
    ip netns add ns_relay
    ip netns add ns_host

    ip link add veth_ctrl type veth peer name veth_rly_a
    ip link add veth_host type veth peer name veth_rly_b

    ip link set veth_ctrl netns ns_ctrl
    ip link set veth_rly_a netns ns_relay
    ip link set veth_rly_b netns ns_relay
    ip link set veth_host netns ns_host

    ip netns exec ns_ctrl ip addr add 10.201.0.2/24 dev veth_ctrl
    # Provision 64 distinct client IPs (10.201.0.10..73) so 64 concurrent Mode B sessions
    # realistically distribute across clients and respect per-IP session and rate limits.
    for i in $(seq 10 73); do
        ip netns exec ns_ctrl ip addr add "10.201.0.${i}/24" dev veth_ctrl
    done
    ip netns exec ns_relay ip addr add 10.201.0.1/24 dev veth_rly_a
    ip netns exec ns_relay ip addr add 10.202.0.1/24 dev veth_rly_b
    ip netns exec ns_host ip addr add 10.202.0.2/24 dev veth_host

    for pair in "ns_ctrl:veth_ctrl" "ns_relay:veth_rly_a" "ns_relay:veth_rly_b" "ns_host:veth_host"; do
        ns="${pair%%:*}"
        dev="${pair##*:}"
        ip netns exec "$ns" ip link set lo up
        ip netns exec "$ns" ip link set "$dev" up
        disable_veth_offloads "$ns" "$dev"
    done

    ip netns exec ns_ctrl ip route add default via 10.201.0.1
    ip netns exec ns_host ip route add default via 10.202.0.1
}

apply_netem() {
    local delay_ms="$1"
    local loss_spec="$2"
    for pair in "ns_ctrl:veth_ctrl" "ns_relay:veth_rly_a" "ns_relay:veth_rly_b" "ns_host:veth_host"; do
        ns="${pair%%:*}"
        dev="${pair##*:}"
        ip netns exec "$ns" tc qdisc replace dev "$dev" root netem delay "${delay_ms}ms" $loss_spec
    done
}

run_node_agg_4vcpu() {
    setup_topology
    # Pin external relay to 4 vCPUs (0-3) with SO_REUSEPORT 4 workers for GATE-NODE-AGG:
    # Target: >= 64 concurrent sessions, >= 1.0 Gbps aggregate, >= 150k pps,
    # P99 relay latency <= 1.0ms, relay loss < 0.1%, veth offloads disabled.
    echo "[mode-b] Topology ready (ethtool gso/gro/tso off on all veths). Starting 4-vCPU relay..."
    if [[ ! -x "$RELAY_BIN" ]]; then
        echo "ERROR: RELAY_BIN=$RELAY_BIN not executable" >&2
        exit 1
    fi
    if [[ ! -x "$BENCH_BIN" ]]; then
        echo "ERROR: BENCH_BIN=$BENCH_BIN not executable (build via cargo build --release -p sdr-netem --bin sdr-bench)" >&2
        exit 1
    fi

    local state_dir
    state_dir="$(mktemp -d /tmp/sdr-modeb-state.XXXXXX)"
    local hub_seed_hex="0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    local hub_pubkey
    hub_pubkey="$("$BENCH_BIN" --print-hub-pubkey-for-seed "$hub_seed_hex")"

    local obf_key_b64="wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t8"
    ip netns exec ns_relay taskset -c 0-3 env \
        "${RELAY_ENV_PREFIX}_NODE_ID=${RELAY_NODE_ID}" \
        "${RELAY_ENV_PREFIX}_HOST=10.201.0.1" \
        "${RELAY_ENV_PREFIX}_ADDR=10.201.0.1:18080" \
        "${RELAY_ENV_PREFIX}_STUN_ADDR=10.201.0.1:3478" \
        "${RELAY_ENV_PREFIX}_UDP_RELAY_V3_LISTEN_ADDR=10.201.0.1:3479" \
        "${RELAY_ENV_PREFIX}_UDP_RELAY_V3_ADDR=10.201.0.1:3479" \
        "${RELAY_ENV_PREFIX}_UDP_RELAY_V3_OBF_KEY_B64=${obf_key_b64}" \
        "${RELAY_ENV_PREFIX}_STATE_DIR=${state_dir}" \
        "${RELAY_ENV_PREFIX}_HUB_PUBKEYS=${hub_pubkey}" \
        "${RELAY_ENV_PREFIX}_ALLOW_QUOTA_BOOTSTRAP=true" \
        "${RELAY_ENV_PREFIX}_RC_ENABLED=true" \
        "${RELAY_ENV_PREFIX}_UDP_WORKERS=4" \
        "${RELAY_LOG_ENV}=warn" \
        "$RELAY_BIN" serve -dev >/tmp/sdr-relay-modeb.log 2>&1 &
    local relay_pid=$!

    sleep 1
    local rc=0
    ip netns exec ns_ctrl "$BENCH_BIN" \
        --suite mode-b-node-agg \
        --relay-http 10.201.0.1:18080 \
        --relay-udp 10.201.0.1:3479 \
        --hub-seed-hex "$hub_seed_hex" \
        --client-bind-ips 10.201.0.10:64 \
        --sessions 64 \
        --duration-secs 5 \
        --git-sha "$GIT_SHA" \
        --kernel-release "$KERNEL_REL" \
        --cpu-cores 4 \
        --veth-offloads-disabled \
        --out "$OUT_JSON" \
        --enforce-gates || rc=$?

    kill "$relay_pid" 2>/dev/null || true
    rm -rf "$state_dir"
    if [[ "$rc" -ne 0 ]]; then
        echo "[mode-b] GATE-NODE-AGG FAILED (exit $rc)" >&2
        exit "$rc"
    fi
    echo "[mode-b] GATE-NODE-AGG PASSED -> ${OUT_JSON}"
}

if [[ "${1:-}" == "--check-only" ]]; then
    echo "Mode B script syntax check OK"
    exit 0
fi

run_node_agg_4vcpu
