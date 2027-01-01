use std::fmt::{self, Formatter};
use std::net::{IpAddr, SocketAddr};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac::{self, HMAC_SHA256};
use zeroize::Zeroize;

use crate::error::WireError;

pub const CNUR_V3_VERSION: u8 = 0x03;
pub const CNUR_V3_TOKEN_BYTES: usize = 8;
pub const CNUR_V3_KEY_BYTES: usize = 32;
pub const CNUR_V3_OBF_KEY_BYTES: usize = 32;
pub const CNUR_V3_DATA_HEADER_BYTES: usize = 20;
pub const CNUR_V3_MAX_QUIC_PAYLOAD_BYTES: usize = 1200;
pub const CNUR_V3_MAX_WIRE_BYTES: usize = CNUR_V3_DATA_HEADER_BYTES + CNUR_V3_MAX_QUIC_PAYLOAD_BYTES; // 1220 B
pub const CNUR_V3_REPLAY_WINDOW_BITS: usize = 2048;
pub const CNUR_V3_MAX_TAIL_PAD_BYTES: usize = 24;
pub const CNUR_V3_BILLING_OVERHEAD_BYTES: usize = 62;

pub const CNUR_V3_TYPE_BIND_REQ: u8 = 0x01;
pub const CNUR_V3_TYPE_BIND_CHALLENGE: u8 = 0x02;
pub const CNUR_V3_TYPE_BIND_CONFIRM: u8 = 0x03;
pub const CNUR_V3_TYPE_BIND_ACK: u8 = 0x05;

pub const CNUR_V3_FLAG_PEER_BOUND: u8 = 0x01;

pub const CNUR_V3_BIND_REQ_MIN_BYTES: usize = 64;
pub const CNUR_V3_BIND_REQ_MAX_BYTES: usize = 88;
pub const CNUR_V3_BIND_CHALLENGE_MIN_BYTES: usize = 64;
pub const CNUR_V3_BIND_CHALLENGE_MAX_BYTES: usize = 88;
pub const CNUR_V3_BIND_CONFIRM_MIN_BYTES: usize = 88;
pub const CNUR_V3_BIND_CONFIRM_MAX_BYTES: usize = 112;
pub const CNUR_V3_BIND_ACK_MIN_BYTES: usize = 48;
pub const CNUR_V3_BIND_ACK_MAX_BYTES: usize = 72;

const KDF_C2R_PAY: &[u8] = b"cnur3-kdf-c2r-pay\0";
const KDF_C2R_MAC: &[u8] = b"cnur3-kdf-c2r-mac\0";
const KDF_C2R_HDR: &[u8] = b"cnur3-kdf-c2r-hdr\0";
const KDF_R2C_PAY: &[u8] = b"cnur3-kdf-r2c-pay\0";
const KDF_R2C_MAC: &[u8] = b"cnur3-kdf-r2c-mac\0";
const KDF_R2C_HDR: &[u8] = b"cnur3-kdf-r2c-hdr\0";
const KDF_BTAG: &[u8] = b"cnur3-kdf-btag\0";

const DOM_BTAG: &[u8] = b"cnur3-btag\0";
const DOM_OBF: &[u8] = b"cnur3-obf\0";
const DOM_COOKIE: &[u8] = b"cnur3-cookie\0";
const DOM_C2R_CTRL: &[u8] = b"cnur3-c2r-ctrl\0";
const DOM_R2C_CTRL: &[u8] = b"cnur3-r2c-ctrl\0";
const DOM_C2R_DATA: &[u8] = b"cnur3-c2r-data\0";
const DOM_R2C_DATA: &[u8] = b"cnur3-r2c-data\0";
const DOM_C2R_HMASK: &[u8] = b"cnur3-c2r-hmask\0";
const DOM_R2C_HMASK: &[u8] = b"cnur3-r2c-hmask\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CnurV3Direction {
    C2r,
    R2c,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CnurV3DropReason {
    DropMalformed,
    DropUnknownToken,
    DropInvalidSeq,
    DropReplayTooOld,
    DropReplayDuplicate,
    DropBadMAC,
}

impl CnurV3DropReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DropMalformed => "DropMalformed",
            Self::DropUnknownToken => "DropUnknownToken",
            Self::DropInvalidSeq => "DropInvalidSeq",
            Self::DropReplayTooOld => "DropReplayTooOld",
            Self::DropReplayDuplicate => "DropReplayDuplicate",
            Self::DropBadMAC => "DropBadMAC",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CnurV3Token([u8; CNUR_V3_TOKEN_BYTES]);

impl CnurV3Token {
    #[must_use]
    pub const fn new(bytes: [u8; CNUR_V3_TOKEN_BYTES]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CNUR_V3_TOKEN_BYTES] {
        &self.0
    }
}

impl fmt::Debug for CnurV3Token {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("CnurV3Token(<redacted>)")
    }
}

impl Drop for CnurV3Token {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CnurV3Key([u8; CNUR_V3_KEY_BYTES]);

impl CnurV3Key {
    #[must_use]
    pub const fn new(bytes: [u8; CNUR_V3_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CNUR_V3_KEY_BYTES] {
        &self.0
    }
}

impl fmt::Debug for CnurV3Key {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("CnurV3Key(<redacted>)")
    }
}

impl Drop for CnurV3Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CnurV3ObfKey([u8; CNUR_V3_OBF_KEY_BYTES]);

impl CnurV3ObfKey {
    #[must_use]
    pub const fn new(bytes: [u8; CNUR_V3_OBF_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CNUR_V3_OBF_KEY_BYTES] {
        &self.0
    }
}

impl fmt::Debug for CnurV3ObfKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("CnurV3ObfKey(<redacted>)")
    }
}

impl Drop for CnurV3ObfKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Seven directionally-isolated subkeys derived via `HMAC-SHA256(K_role, label || T_role)`.
#[derive(Clone, PartialEq, Eq)]
pub struct CnurV3RoleSubkeys {
    pub c2r_pay: [u8; 32],
    pub c2r_mac: [u8; 32],
    pub c2r_hdr: [u8; 32],
    pub r2c_pay: [u8; 32],
    pub r2c_mac: [u8; 32],
    pub r2c_hdr: [u8; 32],
    pub btag: [u8; 32],
}

impl fmt::Debug for CnurV3RoleSubkeys {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("CnurV3RoleSubkeys(<redacted>)")
    }
}

impl Drop for CnurV3RoleSubkeys {
    fn drop(&mut self) {
        self.c2r_pay.zeroize();
        self.c2r_mac.zeroize();
        self.c2r_hdr.zeroize();
        self.r2c_pay.zeroize();
        self.r2c_mac.zeroize();
        self.r2c_hdr.zeroize();
        self.btag.zeroize();
    }
}

impl CnurV3RoleSubkeys {
    #[must_use]
    pub fn derive(role_key: &[u8; 32], role_token: &[u8; 8]) -> Self {
        let key = hmac::Key::new(HMAC_SHA256, role_key);
        let kdf = |label: &[u8]| -> [u8; 32] {
            let mut ctx = hmac::Context::with_key(&key);
            ctx.update(label);
            ctx.update(role_token);
            let tag = ctx.sign();
            tag.as_ref().try_into().expect("HMAC-SHA256 is 32 bytes")
        };
        Self {
            c2r_pay: kdf(KDF_C2R_PAY),
            c2r_mac: kdf(KDF_C2R_MAC),
            c2r_hdr: kdf(KDF_C2R_HDR),
            r2c_pay: kdf(KDF_R2C_PAY),
            r2c_mac: kdf(KDF_R2C_MAC),
            r2c_hdr: kdf(KDF_R2C_HDR),
            btag: kdf(KDF_BTAG),
        }
    }
}

// ============================================================================
// Pure-safe-Rust RFC 8439 ChaCha20 (stack-only, zero heap allocation)
// ============================================================================

#[inline]
fn chacha20_quarter_round(st: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    st[a] = st[a].wrapping_add(st[b]);
    st[d] = (st[d] ^ st[a]).rotate_left(16);
    st[c] = st[c].wrapping_add(st[d]);
    st[b] = (st[b] ^ st[c]).rotate_left(12);
    st[a] = st[a].wrapping_add(st[b]);
    st[d] = (st[d] ^ st[a]).rotate_left(8);
    st[c] = st[c].wrapping_add(st[d]);
    st[b] = (st[b] ^ st[c]).rotate_left(7);
}

#[must_use]
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let init: [u32; 16] = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
        u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
        u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
        u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
        u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        counter,
        u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]),
        u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]),
        u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]),
    ];
    let mut st = init;
    for _ in 0..10 {
        chacha20_quarter_round(&mut st, 0, 4, 8, 12);
        chacha20_quarter_round(&mut st, 1, 5, 9, 13);
        chacha20_quarter_round(&mut st, 2, 6, 10, 14);
        chacha20_quarter_round(&mut st, 3, 7, 11, 15);
        chacha20_quarter_round(&mut st, 0, 5, 10, 15);
        chacha20_quarter_round(&mut st, 1, 6, 11, 12);
        chacha20_quarter_round(&mut st, 2, 7, 8, 13);
        chacha20_quarter_round(&mut st, 3, 4, 9, 14);
    }
    let mut out = [0_u8; 64];
    for i in 0..16 {
        let w = st[i].wrapping_add(init[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&w);
    }
    out
}

pub fn chacha20_xor_in_place(key: &[u8; 32], nonce: &[u8; 12], initial_counter: u32, buf: &mut [u8]) {
    let mut counter = initial_counter;
    let mut off = 0_usize;
    while off < buf.len() {
        let ks = chacha20_block(key, counter, nonce);
        let take = (buf.len() - off).min(64);
        for i in 0..take {
            buf[off + i] ^= ks[i];
        }
        off += take;
        counter = counter.wrapping_add(1);
    }
}

#[must_use]
pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], initial_counter: u32, data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    chacha20_xor_in_place(key, nonce, initial_counter, &mut out);
    out
}

// ============================================================================
// Pure-safe-Rust RFC 7693 BLAKE2s (stack-only, zero heap allocation)
// ============================================================================

const BLAKE2S_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// Stack-allocated RFC 7693 BLAKE2s streaming state (supports arbitrary `outlen in 1..=32` and
/// optional key `0..=32` bytes).
pub struct Blake2sState {
    h: [u32; 8],
    t: u64,
    buf: [u8; 64],
    buf_len: usize,
    out_len: usize,
}

impl Blake2sState {
    #[must_use]
    pub fn new(key: &[u8], out_len: usize) -> Self {
        assert!((1..=32).contains(&out_len), "BLAKE2s out_len must be 1..=32");
        assert!(key.len() <= 32, "BLAKE2s key length must be <= 32");
        let mut h = BLAKE2S_IV;
        h[0] ^= 0x0101_0000 ^ ((key.len() as u32) << 8) ^ (out_len as u32);
        let mut st = Self {
            h,
            t: 0,
            buf: [0_u8; 64],
            buf_len: 0,
            out_len,
        };
        if !key.is_empty() {
            let mut block = [0_u8; 64];
            block[..key.len()].copy_from_slice(key);
            st.update(&block);
        }
        st
    }

    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buf_len == 64 {
                self.t = self.t.wrapping_add(64);
                let block = self.buf;
                self.compress(&block, false);
                self.buf_len = 0;
            }
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
        }
    }

    pub fn finalize_into(mut self, out: &mut [u8]) {
        assert_eq!(out.len(), self.out_len);
        self.t = self.t.wrapping_add(self.buf_len as u64);
        for b in &mut self.buf[self.buf_len..] {
            *b = 0;
        }
        let block = self.buf;
        self.compress(&block, true);
        let mut full = [0_u8; 32];
        for i in 0..8 {
            full[i * 4..i * 4 + 4].copy_from_slice(&self.h[i].to_le_bytes());
        }
        out.copy_from_slice(&full[..self.out_len]);
    }

    #[inline]
    fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);
    }

    fn compress(&mut self, block: &[u8; 64], is_last: bool) {
        let mut m = [0_u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        let mut v = [0_u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&BLAKE2S_IV);
        v[12] ^= self.t as u32;
        v[13] ^= (self.t >> 32) as u32;
        if is_last {
            v[14] = !v[14];
        }
        for s in &BLAKE2S_SIGMA {
            Self::g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            Self::g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            Self::g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            Self::g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            Self::g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            Self::g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            Self::g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            Self::g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }
}

#[must_use]
pub fn blake2s_unkeyed_256(data: &[u8]) -> [u8; 32] {
    let mut st = Blake2sState::new(&[], 32);
    st.update(data);
    let mut out = [0_u8; 32];
    st.finalize_into(&mut out);
    out
}

#[must_use]
pub fn blake2s_mac_64(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 8] {
    let mut st = Blake2sState::new(key, 8);
    for p in parts {
        st.update(p);
    }
    let mut out = [0_u8; 8];
    st.finalize_into(&mut out);
    out
}

#[must_use]
pub fn blake2s_mac_96(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 12] {
    let mut st = Blake2sState::new(key, 12);
    for p in parts {
        st.update(p);
    }
    let mut out = [0_u8; 12];
    st.finalize_into(&mut out);
    out
}

// ============================================================================
// CNUR v3 2048-bit ([u64; 32]) inline anti-replay sliding window
// ============================================================================

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CnurV3ReplayWindow {
    max_seq: u32,
    bitmap: [u64; 32],
}

impl CnurV3ReplayWindow {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_seq: 0,
            bitmap: [0_u64; 32],
        }
    }

    #[must_use]
    pub const fn max_seq(&self) -> u32 {
        self.max_seq
    }

    #[must_use]
    pub const fn low64(&self) -> u64 {
        self.bitmap[0]
    }

    #[must_use]
    pub const fn word31(&self) -> u64 {
        self.bitmap[31]
    }

    /// Pre-MAC read-only check (does NOT mutate window state).
    pub fn check_only(&self, seq: u32) -> Result<(), CnurV3DropReason> {
        if seq == 0 || seq == u32::MAX {
            return Err(CnurV3DropReason::DropInvalidSeq);
        }
        if self.max_seq > 0 && seq <= self.max_seq {
            let delta = (self.max_seq - seq) as usize;
            if delta >= CNUR_V3_REPLAY_WINDOW_BITS {
                return Err(CnurV3DropReason::DropReplayTooOld);
            }
            let word = delta >> 6;
            let bit = delta & 63;
            if ((self.bitmap[word] >> bit) & 1) != 0 {
                return Err(CnurV3DropReason::DropReplayDuplicate);
            }
        }
        Ok(())
    }

    /// Post-MAC commit advancing or setting the 2048-bit sliding window.
    pub fn commit(&mut self, seq: u32) {
        if self.max_seq == 0 {
            self.max_seq = seq;
            self.bitmap = [0_u64; 32];
            self.bitmap[0] = 1;
        } else if seq > self.max_seq {
            let shift = (seq - self.max_seq) as usize;
            if shift >= CNUR_V3_REPLAY_WINDOW_BITS {
                self.bitmap = [0_u64; 32];
                self.bitmap[0] = 1;
            } else {
                let word_shift = shift >> 6;
                let bit_shift = shift & 63;
                let mut next = [0_u64; 32];
                for (i, dst) in next.iter_mut().enumerate().skip(word_shift) {
                    let src = i - word_shift;
                    let mut val = self.bitmap[src] << bit_shift;
                    if bit_shift > 0 && src > 0 {
                        val |= self.bitmap[src - 1] >> (64 - bit_shift);
                    }
                    *dst = val;
                }
                next[0] |= 1;
                self.bitmap = next;
            }
            self.max_seq = seq;
        } else {
            let delta = (self.max_seq - seq) as usize;
            if delta < CNUR_V3_REPLAY_WINDOW_BITS {
                self.bitmap[delta >> 6] |= 1_u64 << (delta & 63);
            }
        }
    }
}

// ============================================================================
// Bind Tag, K_obf Obfuscation, and Stateless Cookie24
// ============================================================================

#[must_use]
pub fn cnur_v3_bind_tag8(keys: &CnurV3RoleSubkeys, role_token: &[u8; 8], bucket_30s: u64) -> [u8; 8] {
    let bkt_be = bucket_30s.to_be_bytes();
    blake2s_mac_64(&keys.btag, &[DOM_BTAG, role_token, &bkt_be])
}

#[must_use]
pub fn cnur_v3_obfuscate_btag8(
    relay_obf_key: &[u8; 32],
    btag8: &[u8; 8],
    nonce_prefix12: &[u8; 12],
) -> [u8; 8] {
    let mask = blake2s_mac_64(relay_obf_key, &[DOM_OBF, nonce_prefix12]);
    let mut out = [0_u8; 8];
    for i in 0..8 {
        out[i] = btag8[i] ^ mask[i];
    }
    out
}

#[must_use]
pub fn cnur_v3_compute_cookie24(
    cookie_secret: &[u8; 32],
    client_addr: SocketAddr,
    role_token: &[u8; 8],
    client_nonce16: &[u8; 16],
    rebind_seq: u64,
    bucket_30s: u64,
) -> [u8; 24] {
    let ip16: [u8; 16] = match client_addr.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    let key = hmac::Key::new(HMAC_SHA256, cookie_secret);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(DOM_COOKIE);
    ctx.update(&ip16);
    ctx.update(&client_addr.port().to_be_bytes());
    ctx.update(role_token);
    ctx.update(client_nonce16);
    ctx.update(&rebind_seq.to_be_bytes());
    ctx.update(&bucket_30s.to_be_bytes());
    let tag = ctx.sign();
    tag.as_ref()[..24].try_into().expect("24B cookie")
}

// ============================================================================
// CNUR v3 Control Handshake Packets (0..=24B tail padding, K_obf masked btag8)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CnurV3BindReq {
    pub wire_btag8: [u8; 8],
    pub nonce16: [u8; 16],
    pub rebind_seq: u64,
    pub tail_pad_len: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CnurV3BindChallenge {
    pub srv_nonce12: [u8; 12],
    pub client_nonce16: [u8; 16],
    pub cookie24: [u8; 24],
    pub tail_pad_len: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CnurV3BindConfirm {
    pub wire_btag8: [u8; 8],
    pub cli_nonce12: [u8; 12],
    pub orig_req_nonce16: [u8; 16],
    pub cookie24: [u8; 24],
    pub rebind_seq: u64,
    pub tail_pad_len: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CnurV3BindAck {
    pub srv_nonce12: [u8; 12],
    pub flags: u8,
    pub target_rebind_seq: u64,
    pub role_token: [u8; 8],
    pub tail_pad_len: u8,
}

impl CnurV3BindAck {
    #[must_use]
    pub const fn peer_bound(&self) -> bool {
        (self.flags & CNUR_V3_FLAG_PEER_BOUND) != 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CnurV3C2rControlPacket {
    BindReq(CnurV3BindReq),
    BindConfirm(CnurV3BindConfirm),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CnurV3R2cControlPacket {
    BindChallenge(CnurV3BindChallenge),
    BindAck(CnurV3BindAck),
}

#[allow(clippy::too_many_arguments)]
pub fn encode_v3_bind_req(
    keys: &CnurV3RoleSubkeys,
    relay_obf_key: &[u8; 32],
    role_token: &[u8; 8],
    bucket_30s: u64,
    nonce16: &[u8; 16],
    rebind_seq: u64,
    pad1: u8,
    pad20: &[u8; 20],
    tail_pad: &[u8],
) -> Result<Vec<u8>, WireError> {
    if rebind_seq == 0 || tail_pad.len() > CNUR_V3_MAX_TAIL_PAD_BYTES {
        return Err(WireError::Cnur("invalid v3 BIND_REQ params"));
    }
    let btag8 = cnur_v3_bind_tag8(keys, role_token, bucket_30s);
    let nonce12: [u8; 12] = nonce16[0..12].try_into().unwrap();
    let wire_btag8 = cnur_v3_obfuscate_btag8(relay_obf_key, &btag8, &nonce12);

    let p = tail_pad.len();
    let mut cipher = Vec::with_capacity(32 + p);
    cipher.push(CNUR_V3_TYPE_BIND_REQ);
    cipher.push(CNUR_V3_VERSION);
    cipher.push(p as u8);
    cipher.push(pad1);
    cipher.extend_from_slice(&rebind_seq.to_be_bytes());
    cipher.extend_from_slice(pad20);
    cipher.extend_from_slice(tail_pad);
    chacha20_xor_in_place(&keys.c2r_pay, &nonce12, 0, &mut cipher);

    let mac8 = blake2s_mac_64(&keys.c2r_mac, &[DOM_C2R_CTRL, &wire_btag8, nonce16, &cipher]);
    let mut pkt = Vec::with_capacity(CNUR_V3_BIND_REQ_MIN_BYTES + p);
    pkt.extend_from_slice(&wire_btag8);
    pkt.extend_from_slice(nonce16);
    pkt.extend_from_slice(&cipher);
    pkt.extend_from_slice(&mac8);
    Ok(pkt)
}

#[allow(clippy::too_many_arguments)]
pub fn encode_v3_bind_challenge(
    keys: &CnurV3RoleSubkeys,
    role_token: &[u8; 8],
    srv_nonce12: &[u8; 12],
    client_nonce16: &[u8; 16],
    cookie24: &[u8; 24],
    pad1: u8,
    tail_pad: &[u8],
) -> Result<Vec<u8>, WireError> {
    if tail_pad.len() > CNUR_V3_MAX_TAIL_PAD_BYTES {
        return Err(WireError::Cnur("invalid v3 BIND_CHALLENGE tail_pad"));
    }
    let p = tail_pad.len();
    let mut cipher = Vec::with_capacity(44 + p);
    cipher.push(CNUR_V3_TYPE_BIND_CHALLENGE);
    cipher.push(CNUR_V3_VERSION);
    cipher.push(p as u8);
    cipher.push(pad1);
    cipher.extend_from_slice(client_nonce16);
    cipher.extend_from_slice(cookie24);
    cipher.extend_from_slice(tail_pad);
    chacha20_xor_in_place(&keys.r2c_pay, srv_nonce12, 0, &mut cipher);

    let mac8 = blake2s_mac_64(
        &keys.r2c_mac,
        &[DOM_R2C_CTRL, role_token, srv_nonce12, &cipher],
    );
    let mut pkt = Vec::with_capacity(CNUR_V3_BIND_CHALLENGE_MIN_BYTES + p);
    pkt.extend_from_slice(srv_nonce12);
    pkt.extend_from_slice(&cipher);
    pkt.extend_from_slice(&mac8);
    Ok(pkt)
}

#[allow(clippy::too_many_arguments)]
pub fn encode_v3_bind_confirm(
    keys: &CnurV3RoleSubkeys,
    relay_obf_key: &[u8; 32],
    role_token: &[u8; 8],
    bucket_30s: u64,
    cli_nonce12: &[u8; 12],
    orig_req_nonce16: &[u8; 16],
    cookie24: &[u8; 24],
    rebind_seq: u64,
    pad1: u8,
    pad8: &[u8; 8],
    tail_pad: &[u8],
) -> Result<Vec<u8>, WireError> {
    if rebind_seq == 0 || tail_pad.len() > CNUR_V3_MAX_TAIL_PAD_BYTES {
        return Err(WireError::Cnur("invalid v3 BIND_CONFIRM params"));
    }
    let btag8 = cnur_v3_bind_tag8(keys, role_token, bucket_30s);
    let wire_btag8 = cnur_v3_obfuscate_btag8(relay_obf_key, &btag8, cli_nonce12);

    let p = tail_pad.len();
    let mut cipher = Vec::with_capacity(60 + p);
    cipher.push(CNUR_V3_TYPE_BIND_CONFIRM);
    cipher.push(CNUR_V3_VERSION);
    cipher.push(p as u8);
    cipher.push(pad1);
    cipher.extend_from_slice(orig_req_nonce16);
    cipher.extend_from_slice(cookie24);
    cipher.extend_from_slice(&rebind_seq.to_be_bytes());
    cipher.extend_from_slice(pad8);
    cipher.extend_from_slice(tail_pad);
    chacha20_xor_in_place(&keys.c2r_pay, cli_nonce12, 0, &mut cipher);

    let mac8 = blake2s_mac_64(
        &keys.c2r_mac,
        &[DOM_C2R_CTRL, &wire_btag8, cli_nonce12, &cipher],
    );
    let mut pkt = Vec::with_capacity(CNUR_V3_BIND_CONFIRM_MIN_BYTES + p);
    pkt.extend_from_slice(&wire_btag8);
    pkt.extend_from_slice(cli_nonce12);
    pkt.extend_from_slice(&cipher);
    pkt.extend_from_slice(&mac8);
    Ok(pkt)
}

#[allow(clippy::too_many_arguments)]
pub fn encode_v3_bind_ack(
    keys: &CnurV3RoleSubkeys,
    role_token: &[u8; 8],
    srv_nonce12: &[u8; 12],
    flags: u8,
    target_rebind_seq: u64,
    pad8: &[u8; 8],
    tail_pad: &[u8],
) -> Result<Vec<u8>, WireError> {
    if target_rebind_seq == 0 || tail_pad.len() > CNUR_V3_MAX_TAIL_PAD_BYTES {
        return Err(WireError::Cnur("invalid v3 BIND_ACK params"));
    }
    let p = tail_pad.len();
    let mut cipher = Vec::with_capacity(28 + p);
    cipher.push(CNUR_V3_TYPE_BIND_ACK);
    cipher.push(CNUR_V3_VERSION);
    cipher.push(flags);
    cipher.push(p as u8);
    cipher.extend_from_slice(&target_rebind_seq.to_be_bytes());
    cipher.extend_from_slice(role_token);
    cipher.extend_from_slice(pad8);
    cipher.extend_from_slice(tail_pad);
    chacha20_xor_in_place(&keys.r2c_pay, srv_nonce12, 0, &mut cipher);

    let mac8 = blake2s_mac_64(
        &keys.r2c_mac,
        &[DOM_R2C_CTRL, role_token, srv_nonce12, &cipher],
    );
    let mut pkt = Vec::with_capacity(CNUR_V3_BIND_ACK_MIN_BYTES + p);
    pkt.extend_from_slice(srv_nonce12);
    pkt.extend_from_slice(&cipher);
    pkt.extend_from_slice(&mac8);
    Ok(pkt)
}

/// Decodes and verifies a Client->Relay (`c2r`) control packet (`64..=112 B`), including
/// deterministic offset disambiguation at `len == 88 B` (trying `BIND_CONFIRM` at offset 20 first,
/// then `BIND_REQ` at offset 24).
pub fn decode_v3_c2r_control(
    keys: &CnurV3RoleSubkeys,
    pkt: &[u8],
) -> Option<CnurV3C2rControlPacket> {
    if !(CNUR_V3_BIND_REQ_MIN_BYTES..=CNUR_V3_BIND_CONFIRM_MAX_BYTES).contains(&pkt.len()) {
        return None;
    }
    let body = &pkt[..pkt.len() - 8];
    let got_mac = &pkt[pkt.len() - 8..];
    let want_mac = blake2s_mac_64(&keys.c2r_mac, &[DOM_C2R_CTRL, body]);
    if verify_slices_are_equal(&want_mac, got_mac).is_err() {
        return None;
    }
    let wire_btag8: [u8; 8] = pkt[0..8].try_into().ok()?;

    let try_confirm = |pkt: &[u8]| -> Option<CnurV3BindConfirm> {
        if !(CNUR_V3_BIND_CONFIRM_MIN_BYTES..=CNUR_V3_BIND_CONFIRM_MAX_BYTES).contains(&pkt.len()) {
            return None;
        }
        let cli_nonce12: [u8; 12] = pkt[8..20].try_into().ok()?;
        let plain = chacha20_xor(&keys.c2r_pay, &cli_nonce12, 0, &pkt[20..pkt.len() - 8]);
        let p = usize::from(*plain.get(2)?);
        if plain.len() != 60 + p
            || p > CNUR_V3_MAX_TAIL_PAD_BYTES
            || plain[0] != CNUR_V3_TYPE_BIND_CONFIRM
            || plain[1] != CNUR_V3_VERSION
        {
            return None;
        }
        let orig_req_nonce16: [u8; 16] = plain[4..20].try_into().ok()?;
        let cookie24: [u8; 24] = plain[20..44].try_into().ok()?;
        let rebind_seq = u64::from_be_bytes(plain[44..52].try_into().ok()?);
        if rebind_seq == 0 {
            return None;
        }
        Some(CnurV3BindConfirm {
            wire_btag8,
            cli_nonce12,
            orig_req_nonce16,
            cookie24,
            rebind_seq,
            tail_pad_len: p as u8,
        })
    };

    let try_req = |pkt: &[u8]| -> Option<CnurV3BindReq> {
        if !(CNUR_V3_BIND_REQ_MIN_BYTES..=CNUR_V3_BIND_REQ_MAX_BYTES).contains(&pkt.len()) {
            return None;
        }
        let nonce16: [u8; 16] = pkt[8..24].try_into().ok()?;
        let nonce12: [u8; 12] = nonce16[0..12].try_into().ok()?;
        let plain = chacha20_xor(&keys.c2r_pay, &nonce12, 0, &pkt[24..pkt.len() - 8]);
        let p = usize::from(*plain.get(2)?);
        if plain.len() != 32 + p
            || p > CNUR_V3_MAX_TAIL_PAD_BYTES
            || plain[0] != CNUR_V3_TYPE_BIND_REQ
            || plain[1] != CNUR_V3_VERSION
        {
            return None;
        }
        let rebind_seq = u64::from_be_bytes(plain[4..12].try_into().ok()?);
        if rebind_seq == 0 {
            return None;
        }
        Some(CnurV3BindReq {
            wire_btag8,
            nonce16,
            rebind_seq,
            tail_pad_len: p as u8,
        })
    };

    if pkt.len() < CNUR_V3_BIND_CONFIRM_MIN_BYTES {
        try_req(pkt).map(CnurV3C2rControlPacket::BindReq)
    } else if pkt.len() > CNUR_V3_BIND_REQ_MAX_BYTES {
        try_confirm(pkt).map(CnurV3C2rControlPacket::BindConfirm)
    } else {
        // Exact 88B collision boundary: try BIND_CONFIRM (offset 20, P=0) first, then BIND_REQ (offset 24, P=24).
        if let Some(conf) = try_confirm(pkt) {
            Some(CnurV3C2rControlPacket::BindConfirm(conf))
        } else {
            try_req(pkt).map(CnurV3C2rControlPacket::BindReq)
        }
    }
}

/// Decodes and verifies a Relay->Client (`r2c`) control packet (`48..=88 B`).
/// Clients MUST call this unconditionally for every `48..=88 B` datagram before falling through
/// to data decoding`), ensuring async `newlyPaired` `BIND_ACK` is never missed.
pub fn decode_v3_r2c_control(
    keys: &CnurV3RoleSubkeys,
    role_token: &[u8; 8],
    pkt: &[u8],
) -> Option<CnurV3R2cControlPacket> {
    if !(CNUR_V3_BIND_ACK_MIN_BYTES..=CNUR_V3_BIND_CHALLENGE_MAX_BYTES).contains(&pkt.len()) {
        return None;
    }
    let srv_nonce12: [u8; 12] = pkt[0..12].try_into().ok()?;
    let cipher = &pkt[12..pkt.len() - 8];
    let got_mac = &pkt[pkt.len() - 8..];
    let want_mac = blake2s_mac_64(&keys.r2c_mac, &[DOM_R2C_CTRL, role_token, &srv_nonce12, cipher]);
    if verify_slices_are_equal(&want_mac, got_mac).is_err() {
        return None;
    }
    let plain = chacha20_xor(&keys.r2c_pay, &srv_nonce12, 0, cipher);
    if plain.len() < 28 || plain[1] != CNUR_V3_VERSION {
        return None;
    }
    match plain[0] {
        CNUR_V3_TYPE_BIND_CHALLENGE => {
            let p = usize::from(plain[2]);
            if p > CNUR_V3_MAX_TAIL_PAD_BYTES || plain.len() != 44 + p {
                return None;
            }
            let client_nonce16: [u8; 16] = plain[4..20].try_into().ok()?;
            let cookie24: [u8; 24] = plain[20..44].try_into().ok()?;
            Some(CnurV3R2cControlPacket::BindChallenge(CnurV3BindChallenge {
                srv_nonce12,
                client_nonce16,
                cookie24,
                tail_pad_len: p as u8,
            }))
        }
        CNUR_V3_TYPE_BIND_ACK => {
            let flags = plain[2];
            let p = usize::from(plain[3]);
            if p > CNUR_V3_MAX_TAIL_PAD_BYTES || plain.len() != 28 + p {
                return None;
            }
            let target_rebind_seq = u64::from_be_bytes(plain[4..12].try_into().ok()?);
            let tok: [u8; 8] = plain[12..20].try_into().ok()?;
            if target_rebind_seq == 0 || verify_slices_are_equal(&tok, role_token).is_err() {
                return None;
            }
            Some(CnurV3R2cControlPacket::BindAck(CnurV3BindAck {
                srv_nonce12,
                flags,
                target_rebind_seq,
                role_token: tok,
                tail_pad_len: p as u8,
            }))
        }
        _ => None,
    }
}

// ============================================================================
// CNUR v3 20B-Header Fully Whitened Data Packet Encode / Decode
// ============================================================================

#[must_use]
pub const fn cnur_v3_billed_bytes(udp_wire_len: usize) -> usize {
    udp_wire_len + CNUR_V3_BILLING_OVERHEAD_BYTES
}

pub fn encode_v3_data_frame(
    keys: &CnurV3RoleSubkeys,
    dir: CnurV3Direction,
    role_token: &[u8; 8],
    seq: u32,
    quic_payload: &[u8],
) -> Result<Vec<u8>, WireError> {
    if seq == 0 {
        return Err(WireError::CnurV3Drop(CnurV3DropReason::DropInvalidSeq));
    }
    if seq == u32::MAX {
        return Err(WireError::CnurV3SeqExhausted);
    }
    if quic_payload.is_empty() || quic_payload.len() > CNUR_V3_MAX_QUIC_PAYLOAD_BYTES {
        return Err(WireError::InvalidPayloadLen(quic_payload.len() as u32));
    }
    let mut out = vec![0_u8; CNUR_V3_DATA_HEADER_BYTES + quic_payload.len()];
    out[CNUR_V3_DATA_HEADER_BYTES..].copy_from_slice(quic_payload);
    encode_v3_data_in_place(keys, dir, role_token, seq, &mut out)?;
    Ok(out)
}

/// Encodes a CNUR v3 data frame in-place where `wire_buf[20..]` already contains the QUIC payload.
pub fn encode_v3_data_in_place(
    keys: &CnurV3RoleSubkeys,
    dir: CnurV3Direction,
    role_token: &[u8; 8],
    seq: u32,
    wire_buf: &mut [u8],
) -> Result<(), WireError> {
    if seq == 0 {
        return Err(WireError::CnurV3Drop(CnurV3DropReason::DropInvalidSeq));
    }
    if seq == u32::MAX {
        return Err(WireError::CnurV3SeqExhausted);
    }
    if wire_buf.len() < CNUR_V3_DATA_HEADER_BYTES + 1 || wire_buf.len() > CNUR_V3_MAX_WIRE_BYTES {
        return Err(WireError::InvalidPayloadLen(wire_buf.len() as u32));
    }
    let (k_pay, k_mac, k_hdr, dom_data, dom_hmask) = match dir {
        CnurV3Direction::C2r => (
            &keys.c2r_pay,
            &keys.c2r_mac,
            &keys.c2r_hdr,
            DOM_C2R_DATA,
            DOM_C2R_HMASK,
        ),
        CnurV3Direction::R2c => (
            &keys.r2c_pay,
            &keys.r2c_mac,
            &keys.r2c_hdr,
            DOM_R2C_DATA,
            DOM_R2C_HMASK,
        ),
    };

    let mut hdr_plain = [0_u8; 12];
    hdr_plain[0..8].copy_from_slice(role_token);
    hdr_plain[8..12].copy_from_slice(&seq.to_be_bytes());

    chacha20_xor_in_place(k_pay, &hdr_plain, 1, &mut wire_buf[CNUR_V3_DATA_HEADER_BYTES..]);
    let tag8 = blake2s_mac_64(
        k_mac,
        &[dom_data, &hdr_plain, &wire_buf[CNUR_V3_DATA_HEADER_BYTES..]],
    );
    let hmask12 = blake2s_mac_96(k_hdr, &[dom_hmask, &tag8]);
    for i in 0..12 {
        wire_buf[i] = hdr_plain[i] ^ hmask12[i];
    }
    wire_buf[12..20].copy_from_slice(&tag8);
    Ok(())
}

/// Decodes and verifies a CNUR v3 data packet, enforcing token check, `1 <= seq < u32::MAX`,
/// pre-MAC 2048-bit replay pre-check, constant-time `BLAKE2s-64` MAC check, and post-MAC window commit.
pub fn decode_v3_data_frame(
    keys: &CnurV3RoleSubkeys,
    dir: CnurV3Direction,
    expected_role_token: &[u8; 8],
    pkt: &[u8],
    replay_window: Option<&mut CnurV3ReplayWindow>,
) -> Result<(u32, Vec<u8>), CnurV3DropReason> {
    if pkt.len() < CNUR_V3_DATA_HEADER_BYTES + 1 || pkt.len() > CNUR_V3_MAX_WIRE_BYTES {
        return Err(CnurV3DropReason::DropMalformed);
    }
    let (k_pay, k_mac, k_hdr, dom_data, dom_hmask) = match dir {
        CnurV3Direction::C2r => (
            &keys.c2r_pay,
            &keys.c2r_mac,
            &keys.c2r_hdr,
            DOM_C2R_DATA,
            DOM_C2R_HMASK,
        ),
        CnurV3Direction::R2c => (
            &keys.r2c_pay,
            &keys.r2c_mac,
            &keys.r2c_hdr,
            DOM_R2C_DATA,
            DOM_R2C_HMASK,
        ),
    };

    let tag8: [u8; 8] = pkt[12..20].try_into().unwrap();
    let c_pay = &pkt[CNUR_V3_DATA_HEADER_BYTES..];

    let hmask12 = blake2s_mac_96(k_hdr, &[dom_hmask, &tag8]);
    let mut hdr_plain = [0_u8; 12];
    for i in 0..12 {
        hdr_plain[i] = pkt[i] ^ hmask12[i];
    }
    if verify_slices_are_equal(&hdr_plain[0..8], expected_role_token).is_err() {
        return Err(CnurV3DropReason::DropUnknownToken);
    }
    let seq = u32::from_be_bytes([hdr_plain[8], hdr_plain[9], hdr_plain[10], hdr_plain[11]]);
    if seq == 0 || seq == u32::MAX {
        return Err(CnurV3DropReason::DropInvalidSeq);
    }

    if let Some(ref win) = replay_window {
        win.check_only(seq)?;
    }

    let want_tag8 = blake2s_mac_64(k_mac, &[dom_data, &hdr_plain, c_pay]);
    if verify_slices_are_equal(&want_tag8, &tag8).is_err() {
        return Err(CnurV3DropReason::DropBadMAC);
    }

    if let Some(win) = replay_window {
        win.commit(seq);
    }

    let plain = chacha20_xor(k_pay, &hdr_plain, 1, c_pay);
    Ok((seq, plain))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CnurV3R2cPacket {
    Control(CnurV3R2cControlPacket),
    Data { seq: u32, payload: Vec<u8> },
}

/// Client-side unconditional `48..=88 B` control-MAC-first demultiplexer with lossless fallthrough
/// to `r2c` data decoding (Golden `7J`).
pub fn decode_v3_r2c_ctrl_or_data(
    keys: &CnurV3RoleSubkeys,
    role_token: &[u8; 8],
    pkt: &[u8],
    replay_window: Option<&mut CnurV3ReplayWindow>,
) -> Result<CnurV3R2cPacket, CnurV3DropReason> {
    if (CNUR_V3_BIND_ACK_MIN_BYTES..=CNUR_V3_BIND_CHALLENGE_MAX_BYTES).contains(&pkt.len())
        && let Some(ctrl) = decode_v3_r2c_control(keys, role_token, pkt)
    {
        return Ok(CnurV3R2cPacket::Control(ctrl));
    }
    let (seq, payload) = decode_v3_data_frame(keys, CnurV3Direction::R2c, role_token, pkt, replay_window)?;
    Ok(CnurV3R2cPacket::Data { seq, payload })
}

/// Normalizes IPv4-mapped IPv6 `SocketAddr`s (`::ffff:a.b.c.d:port`) back to canonical IPv4.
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
