#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use clap::Parser;
use sdr_netem::{
    BenchReport, ExternalRelayHarness, GateSuite, ModeBNodeAggConfig, run_mode_a_suite,
    run_mode_b_node_agg,
};

#[derive(Debug, Parser)]
#[command(name = "sdr-bench", about = "mini-sdr impaired-network Mode A & Mode B benchmark harness")]
struct Args {
    /// Suite to execute: all-mode-a | baseline-lan | gate-lan | gate-rly | gate-phase3 | mode-b-node-agg
    #[arg(long, default_value = "all-mode-a")]
    suite: String,

    /// Path to external CNUR v2/v3 relay executable for Mode A relay gates
    #[arg(long)]
    relay_bin: Option<PathBuf>,

    /// External relay HTTP address for Mode B (`--suite mode-b-node-agg`)
    #[arg(long)]
    relay_http: Option<SocketAddr>,

    /// External relay UDP address for Mode B (`--suite mode-b-node-agg`)
    #[arg(long)]
    relay_udp: Option<SocketAddr>,

    /// 64-hex Ed25519 signing seed shared with Mode B external relay (`<ENV_PREFIX>_HUB_PUBKEYS`)
    #[arg(long)]
    hub_seed_hex: Option<String>,

    /// Print `kid:pubkey_b64url` for a 64-hex Ed25519 seed and exit (helper for Mode B script)
    #[arg(long)]
    print_hub_pubkey_for_seed: Option<String>,

    /// Concurrent CNUR v2 sessions for Mode B GATE-NODE-AGG (default 64)
    #[arg(long, default_value_t = 64)]
    sessions: usize,

    /// Client source IP pool for Mode B GATE-NODE-AGG: comma-separated IPs or `START_IPV4:COUNT`
    /// (e.g. `10.201.0.10:64`; defaults to `127.0.0.10:64` when targeting loopback `127.0.0.1`)
    #[arg(long)]
    client_bind_ips: Option<String>,

    /// Measurement duration in seconds for Mode B GATE-NODE-AGG (default 5)
    #[arg(long, default_value_t = 5)]
    duration_secs: u64,

    /// Git commit SHA metadata for Mode B report
    #[arg(long, default_value = "uncommitted")]
    git_sha: String,

    /// Kernel release metadata for Mode B report
    #[arg(long, default_value = "unknown")]
    kernel_release: String,

    /// CPU core count metadata for Mode B report
    #[arg(long, default_value_t = 4)]
    cpu_cores: u32,

    /// Whether Mode B harness verified ethtool gso/gro/tso off on all veth interfaces
    #[arg(long, default_value_t = false)]
    veth_offloads_disabled: bool,

    /// Run legacy unoptimized baseline configuration (Cubic + 1200B locked + 64 slots + biased)
    #[arg(long, default_value_t = false)]
    baseline_legacy: bool,

    /// Optional path to baseline-before JSON report for side-by-side comparison printing
    #[arg(long)]
    compare_baseline: Option<PathBuf>,

    /// Output JSON report path
    #[arg(long)]
    out: Option<PathBuf>,

    /// Exit non-zero if any gate or timer_jitter_p99_us > 1500 fails
    #[arg(long, default_value_t = false)]
    enforce_gates: bool,
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], String> {
    let s = hex.trim();
    if s.len() != 64 {
        return Err("hub seed must be 64 hex chars (32 bytes)".to_owned());
    }
    let mut out = [0_u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| "invalid hex in hub seed".to_owned())?;
    }
    Ok(out)
}

fn parse_client_bind_ips(spec: &str) -> Result<Vec<IpAddr>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if let Some((start_str, count_str)) = trimmed.split_once(':')
        && !start_str.contains(',')
        && let Ok(start_v4) = start_str.parse::<Ipv4Addr>()
    {
        let count: u32 = count_str
            .parse()
            .map_err(|_| format!("invalid IP pool count in {spec}"))?;
        if count == 0 || count > 4096 {
            return Err("IP pool count must be within 1..=4096".to_owned());
        }
        let base = u32::from(start_v4);
        return Ok((0..count)
            .map(|off| IpAddr::V4(Ipv4Addr::from(base.wrapping_add(off))))
            .collect());
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let p = part.trim();
        if !p.is_empty() {
            let ip: IpAddr = p
                .parse()
                .map_err(|_| format!("invalid IP address in --client-bind-ips: {p}"))?;
            out.push(ip);
        }
    }
    Ok(out)
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let args = Args::parse();

    if let Some(ref seed_hex) = args.print_hub_pubkey_for_seed {
        let seed = decode_hex_32(seed_hex).unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(2);
        });
        println!("{}", ExternalRelayHarness::hub_pubkey_spec_for_seed(&seed));
        return;
    }

    if args.suite == "mode-b-node-agg" {
        let client_bind_ips = match args.client_bind_ips.as_deref() {
            Some(spec) => parse_client_bind_ips(spec).unwrap_or_else(|e| {
                eprintln!("invalid --client-bind-ips: {e}");
                std::process::exit(2);
            }),
            None => Vec::new(),
        };
        let (relay_http, relay_udp, hub_seed) = if args.relay_bin.is_some() {
            (
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                [0_u8; 32],
            )
        } else {
            let relay_http = args.relay_http.unwrap_or_else(|| {
                eprintln!("--relay-http (or --relay-bin) is required for --suite mode-b-node-agg");
                std::process::exit(2);
            });
            let relay_udp = args.relay_udp.unwrap_or_else(|| {
                eprintln!("--relay-udp (or --relay-bin) is required for --suite mode-b-node-agg");
                std::process::exit(2);
            });
            let seed_hex = args.hub_seed_hex.as_deref().unwrap_or_else(|| {
                eprintln!("--hub-seed-hex (or --relay-bin) is required for --suite mode-b-node-agg");
                std::process::exit(2);
            });
            let hub_seed = decode_hex_32(seed_hex).unwrap_or_else(|e| {
                eprintln!("invalid --hub-seed-hex: {e}");
                std::process::exit(2);
            });
            (relay_http, relay_udp, hub_seed)
        };
        let report = run_mode_b_node_agg(ModeBNodeAggConfig {
            relay_bin: args.relay_bin,
            relay_http_addr: relay_http,
            relay_udp_addr: relay_udp,
            hub_seed,
            client_bind_ips,
            sessions: args.sessions,
            duration_secs: args.duration_secs,
            git_commit_sha: args.git_sha,
            kernel_release: args.kernel_release,
            cpu_cores: args.cpu_cores,
            veth_offloads_disabled: args.veth_offloads_disabled,
        })
        .await
        .unwrap_or_else(|e| {
            eprintln!("mode-b-node-agg failed: {e}");
            std::process::exit(1);
        });
        let status = if report.passed { "PASS" } else { "FAIL" };
        println!(
            "[{status}] GATE-NODE-AGG (mode-b-linux-4vcpu): sessions={}, aggregate={:.3}Gbps (>=1.0), pps={:.0} (>=150000), p99={:.3}ms (<=1.0), loss={:.4}% (<0.1%)",
            report.concurrent_sessions,
            report.aggregate_gbps,
            report.bidirectional_pps,
            report.relay_latency_p99_ms,
            report.relay_loss_pct
        );
        if let Some(ref out_path) = args.out {
            let json = serde_json::to_string_pretty(&report).expect("serialize mode-b report");
            std::fs::write(out_path, json).expect("write mode-b report");
            println!("Report written to {}", out_path.display());
        }
        if args.enforce_gates && !report.passed {
            std::process::exit(1);
        }
        return;
    }

    let suite = match args.suite.as_str() {
        "all-mode-a" => GateSuite::AllModeA,
        "baseline-lan" => GateSuite::BaselineLan,
        "gate-lan" => GateSuite::GateLan,
        "gate-rly" => GateSuite::GateRly,
        "gate-phase3" => GateSuite::GatePhase3,
        other => {
            eprintln!("unknown --suite {other}");
            std::process::exit(2);
        }
    };

    let report = run_mode_a_suite(suite, args.relay_bin.as_deref(), args.baseline_legacy).await;

    println!(
        "=== sdr-bench ({}, legacy={}, timer_jitter_p99_us={}) ===",
        report.mode, report.baseline_legacy, report.timer_jitter_p99_us
    );
    for g in &report.gates {
        let status = if g.passed { "PASS" } else { "FAIL" };
        println!("[{status}] {:<16} ({:<16}) {}", g.gate_id, g.loss_model, g.details);
    }

    if let Some(ref base_path) = args.compare_baseline
        && let Ok(raw) = std::fs::read_to_string(base_path)
        && let Ok(base) = serde_json::from_str::<BenchReport>(&raw)
    {
        println!("\n=== Baseline vs Optimized Comparison ===");
        for g in &report.gates {
            if let Some(bg) = base
                .gates
                .iter()
                .find(|x| x.gate_id == g.gate_id && x.loss_model == g.loss_model)
            {
                println!(
                    "{:<16} ({:<12}): goodput {:.1} -> {:.1} Mbps | hid_p99 {:.2} -> {:.2} ms | vid_p99 {:.2} -> {:.2} ms",
                    g.gate_id,
                    g.loss_model,
                    bg.metrics.video_goodput_mbps,
                    g.metrics.video_goodput_mbps,
                    bg.metrics.hid_discrete_p99_ms,
                    g.metrics.hid_discrete_p99_ms,
                    bg.metrics.video_frame_p99_ms,
                    g.metrics.video_frame_p99_ms
                );
            }
        }
    }

    if let Some(ref out_path) = args.out {
        let json = serde_json::to_string_pretty(&report).expect("serialize bench report");
        std::fs::write(out_path, json).expect("write bench report");
        println!("Report written to {}", out_path.display());
    }

    if args.enforce_gates {
        if report.timer_jitter_p99_us > 1500 {
            eprintln!(
                "FAIL: timer_jitter_p99_us={} exceeded 1500 us hard limit",
                report.timer_jitter_p99_us
            );
            std::process::exit(1);
        }
        if !report.all_passed {
            eprintln!("FAIL: one or more Mode A hard gates failed");
            std::process::exit(1);
        }
    }
}
