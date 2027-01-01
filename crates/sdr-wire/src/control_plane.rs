use std::fmt::{self, Display, Formatter};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::error::WireError;

pub const RELAY_SESSION_ID_LEN: usize = 43;
pub const RELAY_WS_PATH_PREFIX: &str = "/api/v1/ime/relay?session=";
pub const MIN_RELAY_MAX_FRAME_BYTES: usize = 1200;
pub const MAX_RELAY_MAX_FRAME_BYTES: usize = 65_535;
pub const MIN_UDP_MAX_PAYLOAD_BYTES: usize = 1200;
pub const MAX_UDP_MAX_PAYLOAD_BYTES: usize = 1500;

/// Redacted, zeroize-on-drop wrapper for base64url secrets (`udp_session_token_b64`,
/// `udp_binding_key_b64`) so secrets are never leaked into logs.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct RedactedSecretB64(Zeroizing<String>);

impl RedactedSecretB64 {
    #[must_use]
    pub fn new(s: String) -> Self {
        Self(Zeroizing::new(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for RedactedSecretB64 {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedSecretB64(<redacted>)")
    }
}

impl Display for RedactedSecretB64 {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Serialize for RedactedSecretB64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for RedactedSecretB64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(Self::new(s))
    }
}

#[must_use]
pub fn encode_b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_strict_b64url(input: &str) -> Result<Vec<u8>, WireError> {
    if input.contains('=') || input.contains('+') || input.contains('/') {
        return Err(WireError::InvalidBase64Url);
    }
    URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|_| WireError::InvalidBase64Url)
}

#[must_use]
pub fn is_valid_relay_session_id(s: &str) -> bool {
    s.len() == RELAY_SESSION_ID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && decode_strict_b64url(s).is_ok_and(|raw| raw.len() == 32)
}

#[must_use]
pub fn is_valid_relay_ws_path(ws_path: &str, session_id: &str) -> bool {
    if ws_path.contains("://")
        || ws_path.starts_with("//")
        || ws_path.contains("..")
        || ws_path.contains('\\')
        || ws_path.contains('#')
        || ws_path
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
    {
        return false;
    }
    let Some(rest) = ws_path.strip_prefix(RELAY_WS_PATH_PREFIX) else {
        return false;
    };
    rest == session_id && is_valid_relay_session_id(session_id)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathLegKind {
    CnurV3,
    RelayWss,
    Unknown,
}

impl Serialize for PathLegKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let s = match self {
            Self::CnurV3 => "cnur_v3",
            Self::RelayWss => "relay_wss",
            Self::Unknown => "unknown",
        };
        serializer.serialize_str(s)
    }
}

impl<'de> Deserialize<'de> for PathLegKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "cnur_v3" => Ok(Self::CnurV3),
            "relay_wss" => Ok(Self::RelayWss),
            "cnur_v2" => Err(serde::de::Error::custom(
                "cnur_v2 leg kind has been retired; use cnur_v3 or relay_wss",
            )),
            _ => Ok(Self::Unknown),
        }
    }
}

/// Multi-path leg descriptor (Seam 2). Strictly forbids full URLs (SSRF guard: only relative `ws_path`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathLegDescriptor {
    pub leg_id: u16,
    pub kind: PathLegKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub relay_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_path: Option<String>,
    pub priority: u16,
    pub max_quic_mtu: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directional_rate_bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directional_burst_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_session_token_b64: Option<RedactedSecretB64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_binding_key_b64: Option<RedactedSecretB64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_v3_obf_key_b64: Option<RedactedSecretB64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_expire_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_expire_in_ms: Option<u64>,
}

/// `mini-sdr` v2 control-plane `RelayOpenResponse` supporting both `ime_free` and `remote_control`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdrRelayOpenResponse {
    pub protocol_version: u16,
    pub transport: String,
    pub session_id: String,
    pub relay_id: String,
    pub ws_path: String,
    pub expires_at: String,
    pub expires_in_s: u64,
    pub max_frame_bytes: usize,
    pub pair_timeout_s: u64,
    pub idle_timeout_s: u64,
    pub max_lifetime_s: u64,
    #[serde(default)]
    pub udp_addr: String,
    #[serde(default)]
    pub udp_session_token_b64: RedactedSecretB64,
    #[serde(default)]
    pub udp_binding_key_b64: RedactedSecretB64,
    #[serde(default)]
    pub udp_max_payload_bytes: usize,
    #[serde(default)]
    pub udp_idle_timeout_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directional_rate_bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directional_burst_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_quota_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_expire_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_expire_in_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legs: Option<Vec<PathLegDescriptor>>,
}

impl SdrRelayOpenResponse {
    /// Returns the server-anchored Unix timestamp (seconds) for CNUR v3 epoch derivation,
    /// preferring explicit `server_unix_ms / 1000` (present on all CNUR v3 responses including `ime_free`)
    /// and falling back to `(hard_expire_unix_ms - hard_expire_in_ms) / 1000`.
    #[must_use]
    pub fn server_open_unix_sec(&self) -> Option<u64> {
        if let Some(ms) = self.server_unix_ms
            && ms > 0
        {
            return Some(ms / 1000);
        }
        match (self.hard_expire_unix_ms, self.hard_expire_in_ms) {
            (Some(exp), Some(in_ms)) if exp >= in_ms => Some((exp - in_ms) / 1000),
            _ => None,
        }
    }
}

/// `mini-sdr` v2 control-plane `SignalRelayInvite` supporting both `ime_free` and `remote_control`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdrRelayInvite {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub protocol_version: u16,
    pub transport: String,
    pub session_id: String,
    pub from_device_id: String,
    pub relay_id: String,
    pub ws_path: String,
    pub expires_in_s: u64,
    pub sent_at: String,
    #[serde(default)]
    pub udp_addr: String,
    #[serde(default)]
    pub udp_session_token_b64: RedactedSecretB64,
    #[serde(default)]
    pub udp_binding_key_b64: RedactedSecretB64,
    #[serde(default)]
    pub udp_max_payload_bytes: usize,
    #[serde(default)]
    pub udp_idle_timeout_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directional_rate_bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directional_burst_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_quota_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_expire_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_expire_in_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legs: Option<Vec<PathLegDescriptor>>,
}

impl SdrRelayInvite {
    /// Returns the server-anchored Unix timestamp (seconds) for CNUR v3 epoch derivation,
    /// preferring explicit `server_unix_ms / 1000` and falling back to `(hard_expire_unix_ms - hard_expire_in_ms) / 1000`.
    #[must_use]
    pub fn server_open_unix_sec(&self) -> Option<u64> {
        if let Some(ms) = self.server_unix_ms
            && ms > 0
        {
            return Some(ms / 1000);
        }
        match (self.hard_expire_unix_ms, self.hard_expire_in_ms) {
            (Some(exp), Some(in_ms)) if exp >= in_ms => Some((exp - in_ms) / 1000),
            _ => None,
        }
    }
}

/// Mirror of frozen `manongime` 16-field `RelayOpenResponse` with `#[serde(deny_unknown_fields)]`
/// for backward-compatibility verification of `ime_free` responses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenImeFreeRelayOpenResponse {
    pub protocol_version: u16,
    pub transport: String,
    pub session_id: String,
    pub relay_id: String,
    pub ws_path: String,
    pub expires_at: String,
    pub expires_in_s: u64,
    pub max_frame_bytes: usize,
    pub pair_timeout_s: u64,
    pub idle_timeout_s: u64,
    pub max_lifetime_s: u64,
    pub udp_addr: String,
    pub udp_session_token_b64: RedactedSecretB64,
    pub udp_binding_key_b64: RedactedSecretB64,
    pub udp_max_payload_bytes: usize,
    pub udp_idle_timeout_s: u64,
}

/// Mirror of frozen `manongime` 14-field `SignalRelayInvite` with `#[serde(deny_unknown_fields)]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenImeFreeSignalRelayInvite {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub protocol_version: u16,
    pub transport: String,
    pub session_id: String,
    pub from_device_id: String,
    pub relay_id: String,
    pub ws_path: String,
    pub expires_in_s: u64,
    pub sent_at: String,
    pub udp_addr: String,
    pub udp_session_token_b64: RedactedSecretB64,
    pub udp_binding_key_b64: RedactedSecretB64,
    pub udp_max_payload_bytes: usize,
    pub udp_idle_timeout_s: u64,
}

/// Validates a `SdrRelayOpenResponse` against protocol v2, SSRF, and single-transport isolation rules.
pub fn validate_relay_open_response(resp: &SdrRelayOpenResponse) -> Result<(), WireError> {
    if resp.protocol_version != 2 {
        return Err(WireError::ControlPlane("protocol_version must be 2"));
    }
    if !is_valid_relay_session_id(&resp.session_id) {
        return Err(WireError::ControlPlane("invalid 43-char session_id"));
    }
    if resp.relay_id.trim().is_empty() {
        return Err(WireError::ControlPlane("relay_id cannot be empty"));
    }
    if !(MIN_RELAY_MAX_FRAME_BYTES..=MAX_RELAY_MAX_FRAME_BYTES).contains(&resp.max_frame_bytes) {
        return Err(WireError::ControlPlane("max_frame_bytes out of range"));
    }
    match resp.transport.as_str() {
        "udp" => {
            if !resp.ws_path.is_empty() {
                return Err(WireError::ControlPlane(
                    "udp transport must not carry non-empty ws_path",
                ));
            }
            if resp.udp_addr.trim().is_empty()
                || resp.udp_session_token_b64.is_empty()
                || resp.udp_binding_key_b64.is_empty()
            {
                return Err(WireError::ControlPlane(
                    "udp transport requires udp_addr, token, and binding key",
                ));
            }
            let has_cnur_v3 = resp
                .legs
                .as_ref()
                .is_some_and(|legs| legs.iter().any(|l| l.kind == PathLegKind::CnurV3));
            if !has_cnur_v3 {
                return Err(WireError::ControlPlane(
                    "udp transport requires a cnur_v3 leg (cnur_v2 is retired)",
                ));
            }
            if decode_strict_b64url(resp.udp_session_token_b64.as_str())?.len() != 8 {
                return Err(WireError::ControlPlane(
                    "CNUR v3 udp_session_token_b64 must decode to 8 bytes",
                ));
            }
            if decode_strict_b64url(resp.udp_binding_key_b64.as_str())?.len() != 32 {
                return Err(WireError::ControlPlane(
                    "udp_binding_key_b64 must decode to 32 bytes",
                ));
            }
            if !(MIN_UDP_MAX_PAYLOAD_BYTES..=MAX_UDP_MAX_PAYLOAD_BYTES)
                .contains(&resp.udp_max_payload_bytes)
            {
                return Err(WireError::ControlPlane(
                    "udp_max_payload_bytes must be within 1200..=1500",
                ));
            }
        }
        "wss" => {
            if !is_valid_relay_ws_path(&resp.ws_path, &resp.session_id) {
                return Err(WireError::ControlPlane("invalid ws_path for wss transport"));
            }
            if !resp.udp_addr.is_empty()
                || !resp.udp_session_token_b64.is_empty()
                || !resp.udp_binding_key_b64.is_empty()
                || resp.udp_max_payload_bytes != 0
                || resp.udp_idle_timeout_s != 0
            {
                return Err(WireError::ControlPlane(
                    "wss transport must leave udp fields empty/zero",
                ));
            }
        }
        _ => return Err(WireError::ControlPlane("unsupported transport kind")),
    }
    if let Some(legs) = &resp.legs {
        for leg in legs {
            if let Some(ws) = &leg.ws_path
                && !is_valid_relay_ws_path(ws, &resp.session_id)
            {
                return Err(WireError::ControlPlane("invalid leg ws_path (SSRF guard)"));
            }
            if resp.transport == "udp" && leg.kind == PathLegKind::RelayWss {
                return Err(WireError::ControlPlane(
                    "udp single-transport response must not include relay_wss leg",
                ));
            }
            if resp.transport == "wss" && leg.kind == PathLegKind::CnurV3 {
                return Err(WireError::ControlPlane(
                    "wss single-transport response must not include cnur_v3 leg",
                ));
            }
            if leg.kind == PathLegKind::CnurV3 {
                let Some(ref obf_b64) = leg.udp_v3_obf_key_b64 else {
                    return Err(WireError::ControlPlane(
                        "cnur_v3 leg requires udp_v3_obf_key_b64",
                    ));
                };
                if decode_strict_b64url(obf_b64.as_str())?.len() != 32 {
                    return Err(WireError::ControlPlane(
                        "cnur_v3 udp_v3_obf_key_b64 must decode to 32 bytes",
                    ));
                }
                if let Some(ref tok_b64) = leg.udp_session_token_b64
                    && decode_strict_b64url(tok_b64.as_str())?.len() != 8
                {
                    return Err(WireError::ControlPlane(
                        "cnur_v3 leg udp_session_token_b64 must decode to 8 bytes",
                    ));
                }
                if let Some(ref key_b64) = leg.udp_binding_key_b64
                    && decode_strict_b64url(key_b64.as_str())?.len() != 32
                {
                    return Err(WireError::ControlPlane(
                        "cnur_v3 leg udp_binding_key_b64 must decode to 32 bytes",
                    ));
                }
            }
        }
    }
    Ok(())
}

pub const SDR_RELAY_MAP_V3_SIGNING_DOMAIN: &[u8] = b"minisdr-relaymap-v3\0";

fn is_none_or_empty_str(opt: &Option<String>) -> bool {
    opt.as_deref().is_none_or(str::is_empty)
}

fn is_none_or_empty_secret(opt: &Option<RedactedSecretB64>) -> bool {
    opt.as_ref().is_none_or(RedactedSecretB64::is_empty)
}

/// Secondary rotation signature entry in `SdrRelayMapV3::extra_sigs`, wire-identical to cross-language
/// `Signature` (`{"kid":"...","sig_b64":"..."}`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdrRelayMapSignatureV3 {
    pub kid: String,
    pub sig_b64: String,
}

/// Versioned v3 relay node entry returned by `GET /api/v1/sdr/relay-map` (strictly isolated from
/// legacy v2 relay-map payloads and field-for-field aligned with `SdrRelayMapNodeV3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdrRelayMapNodeV3 {
    pub id: String,
    pub region: String,
    pub signal_base_url: String,
    pub relay_ws_base_url: String,
    #[serde(default)]
    pub stun_addrs: Vec<String>,
    #[serde(default)]
    pub udp_relay_addr: String,
    #[serde(default, skip_serializing_if = "is_none_or_empty_str")]
    pub udp_relay_v3_addr: Option<String>,
    #[serde(default, skip_serializing_if = "is_none_or_empty_secret")]
    pub udp_v3_obf_key_b64: Option<RedactedSecretB64>,
    pub priority: i32,
    pub protocol_version: u16,
}

/// Signed `SdrRelayMapV3` directory payload (`GET /api/v1/sdr/relay-map`),
/// wire-identical to cross-language `SdrRelayMapV3`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdrRelayMapV3 {
    pub version: u16,
    pub map_seq: i64,
    pub generated_at: i64,
    pub expires_at: i64,
    pub nodes: Vec<SdrRelayMapNodeV3>,
    pub kid: String,
    pub signature_b64: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_sigs: Vec<SdrRelayMapSignatureV3>,
}

#[derive(Serialize)]
struct SdrRelayMapV3SigningPayload<'a> {
    version: u16,
    map_seq: i64,
    generated_at: i64,
    expires_at: i64,
    nodes: &'a [SdrRelayMapNodeV3],
}

impl SdrRelayMapV3 {
    pub fn validate_structure(&self) -> Result<(), WireError> {
        if self.version != 3 {
            return Err(WireError::ControlPlane("SdrRelayMapV3 version must be 3"));
        }
        if self.map_seq < 1 {
            return Err(WireError::ControlPlane("SdrRelayMapV3 map_seq must be >= 1"));
        }
        if self.expires_at <= self.generated_at {
            return Err(WireError::ControlPlane(
                "SdrRelayMapV3 expires_at must be after generated_at",
            ));
        }
        if self.nodes.is_empty() {
            return Err(WireError::ControlPlane(
                "SdrRelayMapV3 must contain at least one node",
            ));
        }
        if self.kid.trim().is_empty() || self.signature_b64.trim().is_empty() {
            return Err(WireError::ControlPlane(
                "SdrRelayMapV3 requires kid and signature_b64",
            ));
        }
        if decode_strict_b64url(&self.signature_b64)?.len() != 64 {
            return Err(WireError::ControlPlane(
                "SdrRelayMapV3 signature_b64 must decode to 64 bytes",
            ));
        }
        for extra in &self.extra_sigs {
            if extra.kid.trim().is_empty() || decode_strict_b64url(&extra.sig_b64)?.len() != 64 {
                return Err(WireError::ControlPlane(
                    "SdrRelayMapV3 extra_sigs entry must carry valid kid and 64-byte signature",
                ));
            }
        }
        let mut seen_ids = std::collections::HashSet::with_capacity(self.nodes.len());
        for node in &self.nodes {
            if node.id.trim().is_empty() || !seen_ids.insert(node.id.as_str()) {
                return Err(WireError::ControlPlane(
                    "relay map node id must be non-empty and unique",
                ));
            }
            if node.region.trim().is_empty() {
                return Err(WireError::ControlPlane("relay map node region cannot be empty"));
            }
            if node.protocol_version != 2 {
                return Err(WireError::ControlPlane(
                    "relay map node protocol_version must be 2",
                ));
            }
            if let Some(ref obf) = node.udp_v3_obf_key_b64
                && !obf.is_empty()
            {
                if is_none_or_empty_str(&node.udp_relay_v3_addr) {
                    return Err(WireError::ControlPlane(
                        "relay map node udp_v3_obf_key_b64 requires udp_relay_v3_addr",
                    ));
                }
                if decode_strict_b64url(obf.as_str())?.len() != 32 {
                    return Err(WireError::ControlPlane(
                        "relay map node udp_v3_obf_key_b64 must decode to 32 bytes",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Serializes the canonical JSON signing payload matching the canonical `SdrRelayMapV3` signing payload.
    pub fn canonical_signing_payload(&self) -> Result<Vec<u8>, WireError> {
        let payload = SdrRelayMapV3SigningPayload {
            version: self.version,
            map_seq: self.map_seq,
            generated_at: self.generated_at,
            expires_at: self.expires_at,
            nodes: &self.nodes,
        };
        serde_json::to_vec(&payload)
            .map_err(|_| WireError::ControlPlane("failed to serialize SdrRelayMapV3 signing payload"))
    }

    /// Builds `b"minisdr-relaymap-v3\0" || canonical_signing_payload()` matching Go `verifyDomain`.
    pub fn signing_message(&self) -> Result<Vec<u8>, WireError> {
        let payload = self.canonical_signing_payload()?;
        let mut msg = Vec::with_capacity(SDR_RELAY_MAP_V3_SIGNING_DOMAIN.len() + payload.len());
        msg.extend_from_slice(SDR_RELAY_MAP_V3_SIGNING_DOMAIN);
        msg.extend_from_slice(&payload);
        Ok(msg)
    }

    /// Validates structure and verifies at least one Ed25519 signature (`signature_b64` or `extra_sigs`)
    /// under `SDR_RELAY_MAP_V3_SIGNING_DOMAIN` against trusted `(kid -> ed25519_pubkey_32b)`.
    pub fn verify_ed25519<F>(&self, mut lookup_pubkey: F) -> Result<(), WireError>
    where
        F: FnMut(&str) -> Option<[u8; 32]>,
    {
        self.validate_structure()?;
        let msg = self.signing_message()?;
        let mut seen_kids = std::collections::HashSet::with_capacity(1 + self.extra_sigs.len());
        let mut verified = false;

        let primary_sig = (self.kid.as_str(), self.signature_b64.as_str());
        let all_sigs = std::iter::once(primary_sig)
            .chain(self.extra_sigs.iter().map(|s| (s.kid.as_str(), s.sig_b64.as_str())));

        for (kid, sig_b64) in all_sigs {
            if !seen_kids.insert(kid) {
                return Err(WireError::ControlPlane("duplicate kid in SdrRelayMapV3 signatures"));
            }
            let sig_bytes = decode_strict_b64url(sig_b64)?;
            if sig_bytes.len() != 64 {
                return Err(WireError::ControlPlane("invalid Ed25519 signature length"));
            }
            if let Some(pub_bytes) = lookup_pubkey(kid) {
                let verifier = aws_lc_rs::signature::UnparsedPublicKey::new(
                    &aws_lc_rs::signature::ED25519,
                    &pub_bytes,
                );
                if verifier.verify(&msg, &sig_bytes).is_ok() {
                    verified = true;
                }
            }
        }
        if !verified {
            return Err(WireError::ControlPlane("SdrRelayMapV3 Ed25519 signature verification failed"));
        }
        Ok(())
    }
}
