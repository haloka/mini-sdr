use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand as aws_rand;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use sdr_wire::{SdrRelayInvite, SdrRelayOpenResponse, encode_b64url};
use serde_json::json;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};
use tokio::process::{Child, Command};

/// Runtime profile describing environment variables, HTTP/WS paths, headers, and signing domains
/// for an external CNUR v2/v3 relay binary under test.
///
/// Defaults use neutral `mini-sdr` conventions and can be overridden via `SDR_BENCH_*`
/// environment variables when benchmarking an external relay implementation.
#[derive(Clone, Debug)]
pub struct ExternalRelayProfile {
    pub env_prefix: String,
    pub log_level_env: String,
    pub node_id: String,
    pub kid: String,
    pub passport_domain: Vec<u8>,
    pub hub_admin_domain: Vec<u8>,
    pub revocation_sync_path: String,
    pub hub_header_prefix: String,
    pub signal_path: String,
    pub relay_open_path: String,
    pub proto_header_name: String,
}

impl Default for ExternalRelayProfile {
    fn default() -> Self {
        Self {
            env_prefix: "SDR_RELAY".to_owned(),
            log_level_env: "SDR_LOG_LEVEL".to_owned(),
            node_id: "relay-1".to_owned(),
            kid: "rk-sdrbench".to_owned(),
            passport_domain: b"minisdr-passport-v2\0".to_vec(),
            hub_admin_domain: b"minisdr-hub-admin-v1\0".to_vec(),
            revocation_sync_path: "/v1/admin/revocations/sync".to_owned(),
            hub_header_prefix: "X-SDR-Hub".to_owned(),
            signal_path: "/api/v1/sdr/signal".to_owned(),
            relay_open_path: "/api/v1/sdr/relay/open".to_owned(),
            proto_header_name: "X-SDR-Proto".to_owned(),
        }
    }
}

impl ExternalRelayProfile {
    fn env_or(key: &str, default: &str) -> String {
        std::env::var(key)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default.to_owned())
    }

    fn domain_env_or(key: &str, default: &[u8]) -> Vec<u8> {
        match std::env::var(key) {
            Ok(v) if !v.is_empty() => {
                let mut bytes = v.into_bytes();
                if bytes.last() != Some(&0) {
                    bytes.push(0);
                }
                bytes
            }
            _ => default.to_vec(),
        }
    }

    #[must_use]
    pub fn from_env() -> Self {
        let d = Self::default();
        Self {
            env_prefix: Self::env_or("SDR_BENCH_RELAY_ENV_PREFIX", &d.env_prefix),
            log_level_env: Self::env_or("SDR_BENCH_RELAY_LOG_ENV", &d.log_level_env),
            node_id: Self::env_or("SDR_BENCH_RELAY_NODE_ID", &d.node_id),
            kid: Self::env_or("SDR_BENCH_RELAY_KID", &d.kid),
            passport_domain: Self::domain_env_or("SDR_BENCH_PASSPORT_DOMAIN", &d.passport_domain),
            hub_admin_domain: Self::domain_env_or(
                "SDR_BENCH_HUB_ADMIN_DOMAIN",
                &d.hub_admin_domain,
            ),
            revocation_sync_path: Self::env_or(
                "SDR_BENCH_REVOCATION_SYNC_PATH",
                &d.revocation_sync_path,
            ),
            hub_header_prefix: Self::env_or("SDR_BENCH_HUB_HEADER_PREFIX", &d.hub_header_prefix),
            signal_path: Self::env_or("SDR_BENCH_SIGNAL_PATH", &d.signal_path),
            relay_open_path: Self::env_or("SDR_BENCH_RELAY_OPEN_PATH", &d.relay_open_path),
            proto_header_name: Self::env_or("SDR_BENCH_PROTO_HEADER", &d.proto_header_name),
        }
    }

    fn env_key(&self, suffix: &str) -> String {
        format!("{}_{suffix}", self.env_prefix)
    }

    fn hub_header(&self, suffix: &str) -> String {
        format!("{}-{suffix}", self.hub_header_prefix)
    }
}

#[derive(Debug, Error)]
pub enum RelayHarnessError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("relay process error: {0}")]
    Relay(String),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

fn alloc_free_tcp_port() -> std::io::Result<u16> {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok(l.local_addr()?.port())
}

fn alloc_free_udp_port() -> std::io::Result<u16> {
    let u = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok(u.local_addr()?.port())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn random_uuid_v4() -> String {
    let mut b = [0_u8; 16];
    aws_rand::fill(&mut b).expect("rand");
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

fn issue_v2_passport(
    profile: &ExternalRelayProfile,
    kp: &Ed25519KeyPair,
    uid: &str,
    did: &str,
    srv: bool,
    rc: bool,
    pk_sha384: &[u8; 48],
) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let payload = json!({
        "v": 2,
        "pv": 2,
        "kid": profile.kid,
        "uid": uid,
        "did": did,
        "srv": srv,
        "rc": rc,
        "pk": encode_b64url(pk_sha384),
        "gen": 1,
        "ue": 1,
        "iat": now - 5,
        "exp": now + 3600
    });
    let raw = serde_json::to_vec(&payload).unwrap();
    let mut to_sign = Vec::with_capacity(profile.passport_domain.len() + raw.len());
    to_sign.extend_from_slice(&profile.passport_domain);
    to_sign.extend_from_slice(&raw);
    let sig = kp.sign(&to_sign);
    format!(
        "v2.{}.{}.{}",
        profile.kid,
        encode_b64url(&raw),
        encode_b64url(sig.as_ref())
    )
}

async fn connect_tcp(
    remote: SocketAddr,
    local_ip: Option<IpAddr>,
) -> std::io::Result<TcpStream> {
    if let Some(ip) = local_ip {
        let sock = match ip {
            IpAddr::V4(_) => TcpSocket::new_v4()?,
            IpAddr::V6(_) => TcpSocket::new_v6()?,
        };
        sock.bind(SocketAddr::new(ip, 0))?;
        sock.connect(remote).await
    } else {
        TcpStream::connect(remote).await
    }
}

/// Minimal pure-safe-Rust RFC 6455 client WebSocket over loopback TCP for relay signaling.
struct MiniWsClient {
    stream: BufReader<TcpStream>,
}

impl MiniWsClient {
    async fn connect(
        addr: SocketAddr,
        path: &str,
        proto_header: &str,
        bearer_token: &str,
    ) -> Result<Self, RelayHarnessError> {
        Self::connect_from(addr, None, path, proto_header, bearer_token).await
    }

    async fn connect_from(
        addr: SocketAddr,
        local_ip: Option<IpAddr>,
        path: &str,
        proto_header: &str,
        bearer_token: &str,
    ) -> Result<Self, RelayHarnessError> {
        let mut tcp = connect_tcp(addr, local_ip).await?;
        let mut key_raw = [0_u8; 16];
        aws_rand::fill(&mut key_raw).expect("rand");
        let ws_key = B64_STD.encode(key_raw);
        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             {proto_header}: 2\r\n\
             Authorization: Bearer {bearer_token}\r\n\r\n"
        );
        tcp.write_all(req.as_bytes()).await?;
        tcp.flush().await?;

        let mut reader = BufReader::new(tcp);
        let mut status = String::new();
        reader.read_line(&mut status).await?;
        if !status.contains("101") {
            return Err(RelayHarnessError::Relay(format!(
                "signal WS upgrade failed: {status}"
            )));
        }
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await?;
            if line == "\r\n" || line.is_empty() {
                break;
            }
        }
        Ok(Self { stream: reader })
    }

    async fn send_text(&mut self, text: &str) -> Result<(), RelayHarnessError> {
        let payload = text.as_bytes();
        let mut mask = [0_u8; 4];
        aws_rand::fill(&mut mask).expect("rand");
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x81); // FIN + Text
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        self.stream.get_mut().write_all(&frame).await?;
        self.stream.get_mut().flush().await?;
        Ok(())
    }

    async fn recv_text(&mut self) -> Result<String, RelayHarnessError> {
        loop {
            let mut hdr = [0_u8; 2];
            self.stream.read_exact(&mut hdr).await?;
            let opcode = hdr[0] & 0x0F;
            let masked = (hdr[1] & 0x80) != 0;
            let mut len = u64::from(hdr[1] & 0x7F);
            if len == 126 {
                let mut ext = [0_u8; 2];
                self.stream.read_exact(&mut ext).await?;
                len = u64::from(u16::from_be_bytes(ext));
            } else if len == 127 {
                let mut ext = [0_u8; 8];
                self.stream.read_exact(&mut ext).await?;
                len = u64::from_be_bytes(ext);
            }
            let mut mask = [0_u8; 4];
            if masked {
                self.stream.read_exact(&mut mask).await?;
            }
            let mut data = vec![0_u8; len as usize];
            self.stream.read_exact(&mut data).await?;
            if masked {
                for (i, b) in data.iter_mut().enumerate() {
                    *b ^= mask[i & 3];
                }
            }
            match opcode {
                0x1 => {
                    return String::from_utf8(data)
                        .map_err(|e| RelayHarnessError::Relay(e.to_string()));
                }
                0x9 => {
                    // Reply Pong to Ping
                    let mut pong = Vec::with_capacity(6 + data.len());
                    pong.push(0x8A);
                    pong.push(0x80 | (data.len().min(125) as u8));
                    pong.extend_from_slice(&[0, 0, 0, 0]);
                    pong.extend_from_slice(&data[..data.len().min(125)]);
                    self.stream.get_mut().write_all(&pong).await?;
                }
                0x8 => {
                    return Err(RelayHarnessError::Relay("signal WS closed".to_owned()));
                }
                _ => {}
            }
        }
    }
}

async fn http_post_json(
    addr: SocketAddr,
    path: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Result<(u16, String), RelayHarnessError> {
    http_post_json_from(addr, None, path, headers, body).await
}

async fn http_post_json_from(
    addr: SocketAddr,
    local_ip: Option<IpAddr>,
    path: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Result<(u16, String), RelayHarnessError> {
    let mut tcp = connect_tcp(addr, local_ip).await?;
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    tcp.write_all(req.as_bytes()).await?;
    tcp.write_all(body).await?;
    tcp.flush().await?;

    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).await?;
    let text = String::from_utf8_lossy(&raw);
    let (head, body_part) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| RelayHarnessError::Relay("malformed HTTP response".to_owned()))?;
    let status_line = head.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    Ok((status, body_part.to_owned()))
}

/// Manages a local external CNUR v2/v3 relay process for Mode A & Mode B
/// end-to-end relay benchmarks.
pub struct ExternalRelayHarness {
    profile: ExternalRelayProfile,
    child: Option<Child>,
    kp: Ed25519KeyPair,
    http_addr: SocketAddr,
    udp_addr: SocketAddr,
    udp_v3_addr: SocketAddr,
    udp_v3_obf_key: [u8; 32],
    state_dir: Option<PathBuf>,
    caller_passport: String,
    callee_did: String,
    callee_ws: Option<MiniWsClient>,
}

impl ExternalRelayHarness {
    pub async fn start(relay_bin: &Path) -> Result<Self, RelayHarnessError> {
        let http_port = alloc_free_tcp_port()?;
        let udp_port = alloc_free_udp_port()?;
        let http_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, http_port));
        let udp_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, udp_port));
        Self::start_with_config(relay_bin, "127.0.0.1", http_addr, udp_addr, None, true).await
    }

    /// Starts a self-contained local external relay instance for Mode B 64-session smoke verification
    /// (without wasting a dummy signal socket on `127.0.0.1`).
    pub async fn start_for_mode_b(
        relay_bin: &Path,
        udp_workers: usize,
    ) -> Result<Self, RelayHarnessError> {
        let http_port = alloc_free_tcp_port()?;
        let udp_port = alloc_free_udp_port()?;
        let http_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, http_port));
        let udp_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, udp_port));
        Self::start_with_config(
            relay_bin,
            "127.0.0.1",
            http_addr,
            udp_addr,
            Some(udp_workers.max(1)),
            false,
        )
        .await
    }

    pub async fn start_with_config(
        relay_bin: &Path,
        bind_host: &str,
        http_addr: SocketAddr,
        udp_addr: SocketAddr,
        udp_workers: Option<usize>,
        connect_default_callee: bool,
    ) -> Result<Self, RelayHarnessError> {
        let profile = ExternalRelayProfile::from_env();
        let mut seed = [0_u8; 32];
        aws_rand::fill(&mut seed).expect("rand");
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed)
            .map_err(|_| RelayHarnessError::Relay("ed25519 keygen failed".to_owned()))?;
        let pub_b64 = encode_b64url(kp.public_key().as_ref());
        let hub_pubkeys = format!("{}:{pub_b64}", profile.kid);

        let udp_v3_port = alloc_free_udp_port()?;
        let udp_v3_addr = SocketAddr::new(udp_addr.ip(), udp_v3_port);
        let mut udp_v3_obf_key = [0_u8; 32];
        aws_rand::fill(&mut udp_v3_obf_key).expect("rand");
        let obf_key_b64 = encode_b64url(&udp_v3_obf_key);

        let state_dir = std::env::temp_dir().join(format!("sdr-bench-relay-{}", random_uuid_v4()));
        std::fs::create_dir_all(&state_dir)?;

        let mut cmd = Command::new(relay_bin);
        cmd.arg("serve")
            .arg("-dev")
            .env(profile.env_key("NODE_ID"), &profile.node_id)
            .env(profile.env_key("HOST"), bind_host)
            .env(profile.env_key("ADDR"), http_addr.to_string())
            .env(profile.env_key("STUN_ADDR"), udp_addr.to_string())
            .env(profile.env_key("UDP_RELAY_ADDR"), udp_addr.to_string())
            .env(
                profile.env_key("UDP_RELAY_V3_LISTEN_ADDR"),
                udp_v3_addr.to_string(),
            )
            .env(profile.env_key("UDP_RELAY_V3_ADDR"), udp_v3_addr.to_string())
            .env(profile.env_key("UDP_RELAY_V3_OBF_KEY_B64"), &obf_key_b64)
            .env(profile.env_key("STATE_DIR"), &state_dir)
            .env(profile.env_key("HUB_PUBKEYS"), &hub_pubkeys)
            .env(profile.env_key("ALLOW_QUOTA_BOOTSTRAP"), "true")
            .env(profile.env_key("RC_ENABLED"), "true")
            .env(&profile.log_level_env, "warn")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        if let Some(w) = udp_workers {
            cmd.env(profile.env_key("UDP_WORKERS"), w.to_string());
        }
        let child = cmd.spawn()?;

        // Wait until relay HTTP port accepts connections.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if TcpStream::connect(http_addr).await.is_ok() {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(RelayHarnessError::Relay(
                    "timed out waiting for external relay HTTP listener".to_owned(),
                ));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Sync initial empty revocation snapshot so relay open endpoint is armed.
        Self::sync_revocations(&profile, &kp, http_addr).await?;

        // Issue caller + callee RC v2 Passports and optionally bring default callee online
        let uid = random_uuid_v4();
        let caller_did = random_uuid_v4();
        let callee_did = random_uuid_v4();
        let caller_passport =
            issue_v2_passport(&profile, &kp, &uid, &caller_did, false, true, &[0x11; 48]);
        let callee_ws = if connect_default_callee {
            let callee_passport =
                issue_v2_passport(&profile, &kp, &uid, &callee_did, true, true, &[0x22; 48]);
            let mut ws = MiniWsClient::connect(
                http_addr,
                &profile.signal_path,
                &profile.proto_header_name,
                &callee_passport,
            )
            .await?;
            let _welcome = ws.recv_text().await?;
            ws.send_text(r#"{"type":"presence","protocol_version":2,"nat_type":"cone"}"#)
                .await?;
            tokio::time::sleep(Duration::from_millis(50)).await;
            Some(ws)
        } else {
            None
        };

        Ok(Self {
            profile,
            child: Some(child),
            kp,
            http_addr,
            udp_addr,
            udp_v3_addr,
            udp_v3_obf_key,
            state_dir: Some(state_dir),
            caller_passport,
            callee_did,
            callee_ws,
        })
    }

    async fn sync_revocations(
        profile: &ExternalRelayProfile,
        kp: &Ed25519KeyPair,
        http_addr: SocketAddr,
    ) -> Result<(), RelayHarnessError> {
        let sync_body = br#"{"snapshot_id":1}"#;
        let ts_str = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let mut nonce = [0_u8; 16];
        aws_rand::fill(&mut nonce).expect("rand");
        let nonce_hex = hex_lower(&nonce);
        let body_sha = hex_lower(digest(&SHA256, sync_body).as_ref());
        let path = &profile.revocation_sync_path;
        let canonical = format!(
            "{}\n{}\n{}\nPOST\n{path}\n{ts_str}\n{nonce_hex}\n{body_sha}",
            profile.kid,
            profile.node_id,
            http_addr.to_string().to_ascii_lowercase()
        );
        let mut to_sign = Vec::with_capacity(profile.hub_admin_domain.len() + canonical.len());
        to_sign.extend_from_slice(&profile.hub_admin_domain);
        to_sign.extend_from_slice(canonical.as_bytes());
        let sig_b64 = encode_b64url(kp.sign(&to_sign).as_ref());
        let h_key_id = profile.hub_header("Key-ID");
        let h_node_id = profile.hub_header("Node-ID");
        let h_ts = profile.hub_header("TS");
        let h_nonce = profile.hub_header("Nonce");
        let h_sig = profile.hub_header("Sig");
        let (st, resp_body) = http_post_json(
            http_addr,
            path,
            &[
                (h_key_id.as_str(), profile.kid.clone()),
                (h_node_id.as_str(), profile.node_id.clone()),
                (h_ts.as_str(), ts_str),
                (h_nonce.as_str(), nonce_hex),
                (h_sig.as_str(), sig_b64),
            ],
            sync_body,
        )
        .await?;
        if st != 200 {
            return Err(RelayHarnessError::Relay(format!(
                "revocation sync returned HTTP {st}: {resp_body}"
            )));
        }
        Ok(())
    }

    /// Attaches to an already-running external relay (e.g. Mode B `ip netns` 4-vCPU
    /// `taskset -c 0-3` relay) using a caller-supplied Ed25519 signing seed (`hub_seed_hex`).
    /// Only performs hub revocation sync (no unused dummy `callee_ws`).
    pub async fn connect_external(
        http_addr: SocketAddr,
        udp_addr: SocketAddr,
        hub_seed: &[u8; 32],
    ) -> Result<Self, RelayHarnessError> {
        let profile = ExternalRelayProfile::from_env();
        let kp = Ed25519KeyPair::from_seed_unchecked(hub_seed)
            .map_err(|_| RelayHarnessError::Relay("ed25519 keygen failed".to_owned()))?;
        Self::sync_revocations(&profile, &kp, http_addr).await?;

        Ok(Self {
            profile,
            child: None,
            kp,
            http_addr,
            udp_addr,
            udp_v3_addr: udp_addr,
            udp_v3_obf_key: [0_u8; 32],
            state_dir: None,
            caller_passport: String::new(),
            callee_did: String::new(),
            callee_ws: None,
        })
    }

    #[must_use]
    pub fn hub_pubkey_spec_for_seed(seed: &[u8; 32]) -> String {
        let profile = ExternalRelayProfile::from_env();
        let kp = Ed25519KeyPair::from_seed_unchecked(seed).expect("seed");
        format!("{}:{}", profile.kid, encode_b64url(kp.public_key().as_ref()))
    }

    /// Opens an isolated `(uid, caller_did, callee_did)` CNUR v2 RC UDP session bound to
    /// `client_bind_ip` (spreading Mode B 64+ concurrent sessions across distinct client IPs to
    /// respect per-IP session and rate limits)
    /// with bounded retry on transient `404 peer_offline` right after `presence`.
    pub async fn open_distinct_pair_rc_udp_session(
        &self,
        client_bind_ip: Option<IpAddr>,
    ) -> Result<(SdrRelayOpenResponse, SdrRelayInvite), RelayHarnessError> {
        let uid = random_uuid_v4();
        let caller_did = random_uuid_v4();
        let callee_did = random_uuid_v4();
        let caller_pp =
            issue_v2_passport(&self.profile, &self.kp, &uid, &caller_did, false, true, &[0x11; 48]);
        let callee_pp =
            issue_v2_passport(&self.profile, &self.kp, &uid, &callee_did, true, true, &[0x22; 48]);

        let mut ws = MiniWsClient::connect_from(
            self.http_addr,
            client_bind_ip,
            &self.profile.signal_path,
            &self.profile.proto_header_name,
            &callee_pp,
        )
        .await?;
        let _welcome = ws.recv_text().await?;
        ws.send_text(r#"{"type":"presence","protocol_version":2,"nat_type":"cone"}"#)
            .await?;

        let req_body = serde_json::to_vec(&json!({
            "target_device_id": callee_did,
            "transport": "udp",
            "tier": "remote_control"
        }))?;
        let mut resp_str = String::new();
        let mut last_status = 0_u16;
        for attempt in 0..6_u8 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let (st, body) = http_post_json_from(
                self.http_addr,
                client_bind_ip,
                &self.profile.relay_open_path,
                &[
                    (self.profile.proto_header_name.as_str(), "2".to_owned()),
                    ("Authorization", format!("Bearer {caller_pp}")),
                ],
                &req_body,
            )
            .await?;
            last_status = st;
            resp_str = body;
            if st == 200 {
                break;
            }
            if st != 404 {
                return Err(RelayHarnessError::Relay(format!(
                    "{} returned HTTP {st}: {resp_str}",
                    self.profile.relay_open_path
                )));
            }
        }
        if last_status != 200 {
            return Err(RelayHarnessError::Relay(format!(
                "{} returned HTTP {last_status} after presence retries: {resp_str}",
                self.profile.relay_open_path
            )));
        }
        let open_resp: SdrRelayOpenResponse = serde_json::from_str(&resp_str)?;
        let inv_str = tokio::time::timeout(Duration::from_secs(3), ws.recv_text())
            .await
            .map_err(|_| RelayHarnessError::Relay("timed out awaiting relay_invite".to_owned()))??;
        let invite: SdrRelayInvite = serde_json::from_str(&inv_str)?;
        Ok((open_resp, invite))
    }

    #[must_use]
    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    #[must_use]
    pub fn udp_v3_addr(&self) -> SocketAddr {
        self.udp_v3_addr
    }

    #[must_use]
    pub fn udp_v3_obf_key(&self) -> [u8; 32] {
        self.udp_v3_obf_key
    }

    /// Calls `POST <relay_open_path>` (`tier = "remote_control"`, `transport = "udp"`,
    /// `cnur_version = 3`) and receives the matching CNUR v3 `SignalRelayInvite` on Callee WS.
    pub async fn open_rc_udp_v3_session(
        &mut self,
    ) -> Result<(SdrRelayOpenResponse, SdrRelayInvite), RelayHarnessError> {
        let req_body = serde_json::to_vec(&json!({
            "target_device_id": self.callee_did,
            "transport": "udp",
            "tier": "remote_control",
            "cnur_version": 3
        }))?;
        let (st, resp_str) = http_post_json(
            self.http_addr,
            &self.profile.relay_open_path,
            &[
                (self.profile.proto_header_name.as_str(), "2".to_owned()),
                ("Authorization", format!("Bearer {}", self.caller_passport)),
            ],
            &req_body,
        )
        .await?;
        if st != 200 {
            return Err(RelayHarnessError::Relay(format!(
                "{} (v3) returned HTTP {st}: {resp_str}",
                self.profile.relay_open_path
            )));
        }
        let open_resp: SdrRelayOpenResponse = serde_json::from_str(&resp_str)?;
        let ws = self.callee_ws.as_mut().ok_or_else(|| {
            RelayHarnessError::Relay("harness has no default callee_ws".to_owned())
        })?;
        let inv_str = tokio::time::timeout(Duration::from_secs(3), ws.recv_text())
            .await
            .map_err(|_| RelayHarnessError::Relay("timed out awaiting v3 relay_invite".to_owned()))??;
        let invite: SdrRelayInvite = serde_json::from_str(&inv_str)?;
        Ok((open_resp, invite))
    }

    /// Opens an isolated `(uid, caller_did, callee_did)` CNUR v3 RC UDP session bound to an
    /// optional distinct loopback IP so high-volume cold-handshake sweeps (`N = 50`) never collide
    /// with per-subject (4) or per-IP (8) rate/concurrency limits.
    pub async fn open_distinct_pair_rc_udp_v3_session(
        &self,
        client_bind_ip: Option<IpAddr>,
    ) -> Result<(SdrRelayOpenResponse, SdrRelayInvite), RelayHarnessError> {
        let uid = random_uuid_v4();
        let caller_did = random_uuid_v4();
        let callee_did = random_uuid_v4();
        let caller_pp =
            issue_v2_passport(&self.profile, &self.kp, &uid, &caller_did, false, true, &[0x11; 48]);
        let callee_pp =
            issue_v2_passport(&self.profile, &self.kp, &uid, &callee_did, true, true, &[0x22; 48]);

        let mut ws = MiniWsClient::connect_from(
            self.http_addr,
            client_bind_ip,
            &self.profile.signal_path,
            &self.profile.proto_header_name,
            &callee_pp,
        )
        .await?;
        let _welcome = ws.recv_text().await?;
        ws.send_text(r#"{"type":"presence","protocol_version":2,"nat_type":"cone"}"#)
            .await?;

        let req_body = serde_json::to_vec(&json!({
            "target_device_id": callee_did,
            "transport": "udp",
            "tier": "remote_control",
            "cnur_version": 3
        }))?;
        let mut resp_str = String::new();
        let mut last_status = 0_u16;
        for attempt in 0..6_u8 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let (st, body) = http_post_json_from(
                self.http_addr,
                client_bind_ip,
                &self.profile.relay_open_path,
                &[
                    (self.profile.proto_header_name.as_str(), "2".to_owned()),
                    ("Authorization", format!("Bearer {caller_pp}")),
                ],
                &req_body,
            )
            .await?;
            last_status = st;
            resp_str = body;
            if st == 200 {
                break;
            }
            if st != 404 {
                return Err(RelayHarnessError::Relay(format!(
                    "{} (v3) returned HTTP {st}: {resp_str}",
                    self.profile.relay_open_path
                )));
            }
        }
        if last_status != 200 {
            return Err(RelayHarnessError::Relay(format!(
                "{} (v3) returned HTTP {last_status} after presence retries: {resp_str}",
                self.profile.relay_open_path
            )));
        }
        let open_resp: SdrRelayOpenResponse = serde_json::from_str(&resp_str)?;
        let inv_str = tokio::time::timeout(Duration::from_secs(3), ws.recv_text())
            .await
            .map_err(|_| RelayHarnessError::Relay("timed out awaiting v3 relay_invite".to_owned()))??;
        let invite: SdrRelayInvite = serde_json::from_str(&inv_str)?;
        Ok((open_resp, invite))
    }

    /// Calls `POST <relay_open_path>` (`tier = "remote_control"`, `transport = "udp"`)
    /// and receives the matching `SignalRelayInvite` on the Callee WebSocket.
    pub async fn open_rc_udp_session(
        &mut self,
    ) -> Result<(SdrRelayOpenResponse, SdrRelayInvite), RelayHarnessError> {
        let req_body = serde_json::to_vec(&json!({
            "target_device_id": self.callee_did,
            "transport": "udp",
            "tier": "remote_control"
        }))?;
        let (st, resp_str) = http_post_json(
            self.http_addr,
            &self.profile.relay_open_path,
            &[
                (self.profile.proto_header_name.as_str(), "2".to_owned()),
                ("Authorization", format!("Bearer {}", self.caller_passport)),
            ],
            &req_body,
        )
        .await?;
        if st != 200 {
            return Err(RelayHarnessError::Relay(format!(
                "{} returned HTTP {st}: {resp_str}",
                self.profile.relay_open_path
            )));
        }
        let open_resp: SdrRelayOpenResponse = serde_json::from_str(&resp_str)?;
        let ws = self.callee_ws.as_mut().ok_or_else(|| {
            RelayHarnessError::Relay("harness has no default callee_ws".to_owned())
        })?;
        let inv_str = tokio::time::timeout(Duration::from_secs(3), ws.recv_text())
            .await
            .map_err(|_| RelayHarnessError::Relay("timed out awaiting relay_invite".to_owned()))??;
        let invite: SdrRelayInvite = serde_json::from_str(&inv_str)?;
        Ok((open_resp, invite))
    }

    pub async fn shutdown(mut self) {
        if let Some(ref mut c) = self.child {
            let _ = c.kill().await;
        }
        if let Some(ref dir) = self.state_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
