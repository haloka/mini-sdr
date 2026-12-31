use std::fmt::{self, Formatter};
use std::net::{IpAddr, SocketAddr};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac::{HMAC_SHA256, HMAC_SHA384, Key, sign};
use zeroize::Zeroize;

use crate::error::WireError;

pub const CNUR_MAGIC: &[u8; 4] = b"CNUR";
pub const CNUR_VERSION: u8 = 2;

pub const CNUR_TYPE_BIND_REQ: u8 = 0x01;
pub const CNUR_TYPE_BIND_CHALLENGE: u8 = 0x02;
pub const CNUR_TYPE_BIND_CONFIRM: u8 = 0x03;
pub const CNUR_TYPE_DATA: u8 = 0x04;
pub const CNUR_TYPE_BIND_ACK: u8 = 0x05;

pub const CNUR_BIND_REQ_BYTES: usize = 64;
pub const CNUR_BIND_CHALLENGE_BYTES: usize = 62;
pub const CNUR_BIND_CONFIRM_BYTES: usize = 86;
pub const CNUR_BIND_ACK_BYTES: usize = 47;
pub const CNUR_DATA_HEADER_BYTES: usize = 22;

pub const CNUR_MAX_DATA_PAYLOAD_BYTES: usize = 1200;
pub const CNUR_MAX_WIRE_BYTES: usize = 1232;
pub const CNUR_BILLING_OVERHEAD_BYTES: usize = 62;

pub const CNUR_SESSION_TOKEN_BYTES: usize = 16;
pub const CNUR_BINDING_KEY_BYTES: usize = 32;
pub const CNUR_NONCE_BYTES: usize = 16;
pub const CNUR_COOKIE_BYTES: usize = 24;
pub const CNUR_MAC_BYTES: usize = 16;
pub const CNUR_BIND_FLAG_PEER_BOUND: u8 = 0x01;

pub const CNUR_COOKIE_DOMAIN_CNIME_V2: &[u8] = b"cnur-cookie-v2\0";
pub const CNUR_CONFIRM_DOMAIN_CNIME_V2: &[u8] = b"cnime-cnur-confirm-v2\0";
pub const CNUR_ACK_DOMAIN_CNIME_V2: &[u8] = b"cnime-cnur-ack-v2\0";

pub const CNUR_COOKIE_DOMAIN_MINISDR_V2: &[u8] = b"minisdr-cookie-v2\0";
pub const CNUR_CONFIRM_DOMAIN_MINISDR_V2: &[u8] = b"minisdr-cnur-confirm-v2\0";
pub const CNUR_ACK_DOMAIN_MINISDR_V2: &[u8] = b"minisdr-cnur-ack-v2\0";

/// Deployment-level CNUR v2 HMAC domain separators (`per_deployment_config`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CnurDomainConfig {
    pub cookie_domain: Vec<u8>,
    pub confirm_domain: Vec<u8>,
    pub ack_domain: Vec<u8>,
}

impl Default for CnurDomainConfig {
    fn default() -> Self {
        Self::cnime_v2_compat()
    }
}

impl CnurDomainConfig {
    #[must_use]
    pub fn cnime_v2_compat() -> Self {
        Self {
            cookie_domain: CNUR_COOKIE_DOMAIN_CNIME_V2.to_vec(),
            confirm_domain: CNUR_CONFIRM_DOMAIN_CNIME_V2.to_vec(),
            ack_domain: CNUR_ACK_DOMAIN_CNIME_V2.to_vec(),
        }
    }

    #[must_use]
    pub fn minisdr_v2() -> Self {
        Self {
            cookie_domain: CNUR_COOKIE_DOMAIN_MINISDR_V2.to_vec(),
            confirm_domain: CNUR_CONFIRM_DOMAIN_MINISDR_V2.to_vec(),
            ack_domain: CNUR_ACK_DOMAIN_MINISDR_V2.to_vec(),
        }
    }
}

/// 32-byte per-role binding secret (`K_role`) with redacted Debug and zeroize-on-drop.
#[derive(Clone, PartialEq, Eq)]
pub struct CnurBindingKey([u8; CNUR_BINDING_KEY_BYTES]);

impl CnurBindingKey {
    #[must_use]
    pub const fn new(bytes: [u8; CNUR_BINDING_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CNUR_BINDING_KEY_BYTES] {
        &self.0
    }
}

impl fmt::Debug for CnurBindingKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("CnurBindingKey(<redacted>)")
    }
}

impl Zeroize for CnurBindingKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for CnurBindingKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// 16-byte per-role session routing token (`T_role`) with redacted Debug and zeroize-on-drop.
#[derive(Clone, PartialEq, Eq)]
pub struct CnurSessionToken([u8; CNUR_SESSION_TOKEN_BYTES]);

impl CnurSessionToken {
    #[must_use]
    pub const fn new(bytes: [u8; CNUR_SESSION_TOKEN_BYTES]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CNUR_SESSION_TOKEN_BYTES] {
        &self.0
    }
}

impl fmt::Debug for CnurSessionToken {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("CnurSessionToken(<redacted>)")
    }
}

impl Zeroize for CnurSessionToken {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for CnurSessionToken {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CnurBindReq {
    pub session_token: [u8; CNUR_SESSION_TOKEN_BYTES],
    pub client_nonce: [u8; CNUR_NONCE_BYTES],
    pub rebind_seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CnurBindChallenge {
    pub session_token: [u8; CNUR_SESSION_TOKEN_BYTES],
    pub client_nonce: [u8; CNUR_NONCE_BYTES],
    pub cookie: [u8; CNUR_COOKIE_BYTES],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CnurBindConfirm {
    pub session_token: [u8; CNUR_SESSION_TOKEN_BYTES],
    pub client_nonce: [u8; CNUR_NONCE_BYTES],
    pub cookie: [u8; CNUR_COOKIE_BYTES],
    pub rebind_seq: u64,
    pub confirm_mac: [u8; CNUR_MAC_BYTES],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CnurBindAck {
    pub target_token: [u8; CNUR_SESSION_TOKEN_BYTES],
    pub target_rebind_seq: u64,
    pub flags: u8,
    pub ack_mac: [u8; CNUR_MAC_BYTES],
}

impl CnurBindAck {
    #[must_use]
    pub const fn peer_bound(&self) -> bool {
        (self.flags & CNUR_BIND_FLAG_PEER_BOUND) != 0
    }
}

#[must_use]
pub fn normalize_udp_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => addr,
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
    }
}

#[must_use]
pub const fn cnur_billed_bytes(udp_wire_len: usize) -> usize {
    udp_wire_len.saturating_add(CNUR_BILLING_OVERHEAD_BYTES)
}

#[must_use]
pub fn compute_cnur_cookie24(
    domains: &CnurDomainConfig,
    cookie_key: &[u8; 32],
    src_addr: SocketAddr,
    session_token: &[u8; CNUR_SESSION_TOKEN_BYTES],
    client_nonce: &[u8; CNUR_NONCE_BYTES],
    rebind_seq: u64,
    time_bucket: u64,
) -> [u8; CNUR_COOKIE_BYTES] {
    let ip16 = match normalize_udp_addr(src_addr).ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    let mut msg = Vec::with_capacity(domains.cookie_domain.len() + 16 + 2 + 16 + 16 + 8 + 8);
    msg.extend_from_slice(&domains.cookie_domain);
    msg.extend_from_slice(&ip16);
    msg.extend_from_slice(&src_addr.port().to_be_bytes());
    msg.extend_from_slice(session_token);
    msg.extend_from_slice(client_nonce);
    msg.extend_from_slice(&rebind_seq.to_be_bytes());
    msg.extend_from_slice(&time_bucket.to_be_bytes());

    let key = Key::new(HMAC_SHA256, cookie_key);
    let mac = sign(&key, &msg);
    let mut out = [0_u8; CNUR_COOKIE_BYTES];
    out.copy_from_slice(&mac.as_ref()[..CNUR_COOKIE_BYTES]);
    out
}

#[must_use]
pub fn compute_cnur_confirm_mac(
    domains: &CnurDomainConfig,
    binding_key: &[u8; CNUR_BINDING_KEY_BYTES],
    client_nonce: &[u8; CNUR_NONCE_BYTES],
    cookie: &[u8; CNUR_COOKIE_BYTES],
    rebind_seq: u64,
    session_token: &[u8; CNUR_SESSION_TOKEN_BYTES],
) -> [u8; CNUR_MAC_BYTES] {
    let mut msg = Vec::with_capacity(domains.confirm_domain.len() + 16 + 24 + 8 + 16);
    msg.extend_from_slice(&domains.confirm_domain);
    msg.extend_from_slice(client_nonce);
    msg.extend_from_slice(cookie);
    msg.extend_from_slice(&rebind_seq.to_be_bytes());
    msg.extend_from_slice(session_token);

    let key = Key::new(HMAC_SHA384, binding_key);
    let mac = sign(&key, &msg);
    let mut out = [0_u8; CNUR_MAC_BYTES];
    out.copy_from_slice(&mac.as_ref()[..CNUR_MAC_BYTES]);
    out
}

#[must_use]
pub fn compute_cnur_ack_mac(
    domains: &CnurDomainConfig,
    binding_key: &[u8; CNUR_BINDING_KEY_BYTES],
    target_rebind_seq: u64,
    flags: u8,
    target_token: &[u8; CNUR_SESSION_TOKEN_BYTES],
) -> [u8; CNUR_MAC_BYTES] {
    let mut msg = Vec::with_capacity(domains.ack_domain.len() + 8 + 1 + 16);
    msg.extend_from_slice(&domains.ack_domain);
    msg.extend_from_slice(&target_rebind_seq.to_be_bytes());
    msg.push(flags);
    msg.extend_from_slice(target_token);

    let key = Key::new(HMAC_SHA384, binding_key);
    let mac = sign(&key, &msg);
    let mut out = [0_u8; CNUR_MAC_BYTES];
    out.copy_from_slice(&mac.as_ref()[..CNUR_MAC_BYTES]);
    out
}

pub fn encode_bind_req(
    session_token: &[u8; CNUR_SESSION_TOKEN_BYTES],
    client_nonce: &[u8; CNUR_NONCE_BYTES],
    rebind_seq: u64,
) -> Result<[u8; CNUR_BIND_REQ_BYTES], WireError> {
    if rebind_seq == 0 {
        return Err(WireError::Cnur("BIND_REQ rebind_seq must be >= 1"));
    }
    let mut buf = [0_u8; CNUR_BIND_REQ_BYTES];
    buf[0..4].copy_from_slice(CNUR_MAGIC);
    buf[4] = CNUR_VERSION;
    buf[5] = CNUR_TYPE_BIND_REQ;
    buf[6..22].copy_from_slice(session_token);
    buf[22..38].copy_from_slice(client_nonce);
    buf[38..46].copy_from_slice(&rebind_seq.to_be_bytes());
    Ok(buf)
}

pub fn decode_bind_req(pkt: &[u8]) -> Result<CnurBindReq, WireError> {
    if pkt.len() != CNUR_BIND_REQ_BYTES
        || &pkt[0..4] != CNUR_MAGIC
        || pkt[4] != CNUR_VERSION
        || pkt[5] != CNUR_TYPE_BIND_REQ
        || pkt[46..64].iter().any(|&b| b != 0)
    {
        return Err(WireError::Cnur("invalid BIND_REQ packet"));
    }
    let rebind_seq = u64::from_be_bytes(pkt[38..46].try_into().unwrap());
    if rebind_seq == 0 {
        return Err(WireError::Cnur("BIND_REQ rebind_seq cannot be 0"));
    }
    Ok(CnurBindReq {
        session_token: pkt[6..22].try_into().unwrap(),
        client_nonce: pkt[22..38].try_into().unwrap(),
        rebind_seq,
    })
}

#[must_use]
pub fn encode_bind_challenge(
    session_token: &[u8; CNUR_SESSION_TOKEN_BYTES],
    client_nonce: &[u8; CNUR_NONCE_BYTES],
    cookie: &[u8; CNUR_COOKIE_BYTES],
) -> [u8; CNUR_BIND_CHALLENGE_BYTES] {
    let mut buf = [0_u8; CNUR_BIND_CHALLENGE_BYTES];
    buf[0..4].copy_from_slice(CNUR_MAGIC);
    buf[4] = CNUR_VERSION;
    buf[5] = CNUR_TYPE_BIND_CHALLENGE;
    buf[6..22].copy_from_slice(session_token);
    buf[22..38].copy_from_slice(client_nonce);
    buf[38..62].copy_from_slice(cookie);
    buf
}

pub fn decode_bind_challenge(pkt: &[u8]) -> Result<CnurBindChallenge, WireError> {
    if pkt.len() != CNUR_BIND_CHALLENGE_BYTES
        || &pkt[0..4] != CNUR_MAGIC
        || pkt[4] != CNUR_VERSION
        || pkt[5] != CNUR_TYPE_BIND_CHALLENGE
    {
        return Err(WireError::Cnur("invalid BIND_CHALLENGE packet"));
    }
    Ok(CnurBindChallenge {
        session_token: pkt[6..22].try_into().unwrap(),
        client_nonce: pkt[22..38].try_into().unwrap(),
        cookie: pkt[38..62].try_into().unwrap(),
    })
}

pub fn encode_bind_confirm(
    domains: &CnurDomainConfig,
    session_token: &[u8; CNUR_SESSION_TOKEN_BYTES],
    binding_key: &[u8; CNUR_BINDING_KEY_BYTES],
    client_nonce: &[u8; CNUR_NONCE_BYTES],
    cookie: &[u8; CNUR_COOKIE_BYTES],
    rebind_seq: u64,
) -> Result<[u8; CNUR_BIND_CONFIRM_BYTES], WireError> {
    if rebind_seq == 0 {
        return Err(WireError::Cnur("BIND_CONFIRM rebind_seq must be >= 1"));
    }
    let mac = compute_cnur_confirm_mac(
        domains,
        binding_key,
        client_nonce,
        cookie,
        rebind_seq,
        session_token,
    );
    let mut buf = [0_u8; CNUR_BIND_CONFIRM_BYTES];
    buf[0..4].copy_from_slice(CNUR_MAGIC);
    buf[4] = CNUR_VERSION;
    buf[5] = CNUR_TYPE_BIND_CONFIRM;
    buf[6..22].copy_from_slice(session_token);
    buf[22..38].copy_from_slice(client_nonce);
    buf[38..62].copy_from_slice(cookie);
    buf[62..70].copy_from_slice(&rebind_seq.to_be_bytes());
    buf[70..86].copy_from_slice(&mac);
    Ok(buf)
}

pub fn decode_and_verify_bind_confirm(
    domains: &CnurDomainConfig,
    pkt: &[u8],
    binding_key: &[u8; CNUR_BINDING_KEY_BYTES],
) -> Result<CnurBindConfirm, WireError> {
    if pkt.len() != CNUR_BIND_CONFIRM_BYTES
        || &pkt[0..4] != CNUR_MAGIC
        || pkt[4] != CNUR_VERSION
        || pkt[5] != CNUR_TYPE_BIND_CONFIRM
    {
        return Err(WireError::Cnur("invalid BIND_CONFIRM packet"));
    }
    let session_token: [u8; 16] = pkt[6..22].try_into().unwrap();
    let client_nonce: [u8; 16] = pkt[22..38].try_into().unwrap();
    let cookie: [u8; 24] = pkt[38..62].try_into().unwrap();
    let rebind_seq = u64::from_be_bytes(pkt[62..70].try_into().unwrap());
    if rebind_seq == 0 {
        return Err(WireError::Cnur("BIND_CONFIRM rebind_seq cannot be 0"));
    }
    let received_mac: [u8; 16] = pkt[70..86].try_into().unwrap();
    let expected_mac = compute_cnur_confirm_mac(
        domains,
        binding_key,
        &client_nonce,
        &cookie,
        rebind_seq,
        &session_token,
    );
    if verify_slices_are_equal(&expected_mac, &received_mac).is_err() {
        return Err(WireError::Cnur("BIND_CONFIRM MAC verification failed"));
    }
    Ok(CnurBindConfirm {
        session_token,
        client_nonce,
        cookie,
        rebind_seq,
        confirm_mac: received_mac,
    })
}

pub fn encode_bind_ack(
    domains: &CnurDomainConfig,
    target_token: &[u8; CNUR_SESSION_TOKEN_BYTES],
    target_key: &[u8; CNUR_BINDING_KEY_BYTES],
    target_rebind_seq: u64,
    flags: u8,
) -> Result<[u8; CNUR_BIND_ACK_BYTES], WireError> {
    if target_rebind_seq == 0 {
        return Err(WireError::Cnur("BIND_ACK target_rebind_seq must be >= 1"));
    }
    let mac = compute_cnur_ack_mac(domains, target_key, target_rebind_seq, flags, target_token);
    let mut buf = [0_u8; CNUR_BIND_ACK_BYTES];
    buf[0..4].copy_from_slice(CNUR_MAGIC);
    buf[4] = CNUR_VERSION;
    buf[5] = CNUR_TYPE_BIND_ACK;
    buf[6..22].copy_from_slice(target_token);
    buf[22..30].copy_from_slice(&target_rebind_seq.to_be_bytes());
    buf[30] = flags;
    buf[31..47].copy_from_slice(&mac);
    Ok(buf)
}

pub fn decode_and_verify_bind_ack(
    domains: &CnurDomainConfig,
    pkt: &[u8],
    expected_token: &[u8; CNUR_SESSION_TOKEN_BYTES],
    binding_key: &[u8; CNUR_BINDING_KEY_BYTES],
) -> Result<CnurBindAck, WireError> {
    if pkt.len() != CNUR_BIND_ACK_BYTES
        || &pkt[0..4] != CNUR_MAGIC
        || pkt[4] != CNUR_VERSION
        || pkt[5] != CNUR_TYPE_BIND_ACK
    {
        return Err(WireError::Cnur("invalid BIND_ACK packet"));
    }
    let target_token: [u8; 16] = pkt[6..22].try_into().unwrap();
    if verify_slices_are_equal(&target_token, expected_token).is_err() {
        return Err(WireError::Cnur("BIND_ACK token mismatch"));
    }
    let target_rebind_seq = u64::from_be_bytes(pkt[22..30].try_into().unwrap());
    if target_rebind_seq == 0 {
        return Err(WireError::Cnur("BIND_ACK rebind_seq cannot be 0"));
    }
    let flags = pkt[30];
    let received_mac: [u8; 16] = pkt[31..47].try_into().unwrap();
    let expected_mac =
        compute_cnur_ack_mac(domains, binding_key, target_rebind_seq, flags, &target_token);
    if verify_slices_are_equal(&expected_mac, &received_mac).is_err() {
        return Err(WireError::Cnur("BIND_ACK MAC verification failed"));
    }
    Ok(CnurBindAck {
        target_token,
        target_rebind_seq,
        flags,
        ack_mac: received_mac,
    })
}

/// Writes the 22-byte `0x04 DATA` header in-place into `dst[0..22]`.
pub fn encode_data_header_into(
    dst: &mut [u8; CNUR_DATA_HEADER_BYTES],
    session_token: &[u8; CNUR_SESSION_TOKEN_BYTES],
) {
    dst[0..4].copy_from_slice(CNUR_MAGIC);
    dst[4] = CNUR_VERSION;
    dst[5] = CNUR_TYPE_DATA;
    dst[6..22].copy_from_slice(session_token);
}

pub fn encode_data_frame(
    session_token: &[u8; CNUR_SESSION_TOKEN_BYTES],
    payload: &[u8],
    max_payload_bytes: usize,
) -> Result<Vec<u8>, WireError> {
    let cap = max_payload_bytes.min(CNUR_MAX_WIRE_BYTES - CNUR_DATA_HEADER_BYTES);
    if payload.is_empty() || payload.len() > cap {
        return Err(WireError::Cnur("invalid CNUR DATA payload length"));
    }
    let mut out = Vec::with_capacity(CNUR_DATA_HEADER_BYTES + payload.len());
    out.extend_from_slice(CNUR_MAGIC);
    out.push(CNUR_VERSION);
    out.push(CNUR_TYPE_DATA);
    out.extend_from_slice(session_token);
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn decode_data_frame<'a>(
    pkt: &'a [u8],
    expected_token: &[u8; CNUR_SESSION_TOKEN_BYTES],
) -> Result<&'a [u8], WireError> {
    if pkt.len() <= CNUR_DATA_HEADER_BYTES
        || pkt.len() > CNUR_MAX_WIRE_BYTES
        || &pkt[0..4] != CNUR_MAGIC
        || pkt[4] != CNUR_VERSION
        || pkt[5] != CNUR_TYPE_DATA
    {
        return Err(WireError::Cnur("invalid CNUR DATA packet"));
    }
    if verify_slices_are_equal(&pkt[6..22], expected_token).is_err() {
        return Err(WireError::Cnur("CNUR DATA token mismatch"));
    }
    Ok(&pkt[CNUR_DATA_HEADER_BYTES..])
}
