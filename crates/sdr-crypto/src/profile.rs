use std::any::Any;
use std::collections::HashMap;
use std::fmt::{self, Formatter};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use quinn_proto::crypto::{
    ClientConfig as QuinnCryptoClientConfig, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys,
    PacketKey, ServerConfig as QuinnCryptoServerConfig, Session as QuinnCryptoSession,
    UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, CipherSuite, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    NamedGroup, PeerMisbehaved, ProtocolVersion, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::identity::{
    CryptoError, DeviceIdentity, ED25519_PUBKEY_BYTES, Ed25519SubkeyBindingProofV1,
    MLDSA87_PUBKEY_BYTES, PairedPeerRecord, PeerPublicKey, SHA384_BYTES,
    extract_ed25519_pubkey_from_cert, extract_mldsa87_pubkey_from_cert,
    extract_peer_pubkey_from_cert, sha384_bytes, verify_ed25519, verify_mldsa87,
};
use crate::session_store::PinnedOnlySessionStorage;

pub const MINISDR_NEUTRAL_SNI: &str = "p2p.minisdr.invalid";
pub const MAX_QUARANTINED_CONNECTIONS: usize = 2;
pub const SECP384R1_MLKEM1024_GROUP: NamedGroup = NamedGroup::secp384r1MLKEM1024;
pub const X25519_MLKEM768_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

const SECP384R1_PUBKEY_LEN: usize = 97;
const MLKEM1024_CLIENT_SHARE_LEN: usize = 1568;
const MLKEM1024_SERVER_SHARE_LEN: usize = 1568;
const TLS13_SHA384_CERT_VERIFY_MSG_LEN: usize = 64 + 34 + SHA384_BYTES; // 146 B
const TLS13_SHA256_CERT_VERIFY_MSG_LEN: usize = 64 + 34 + 32; // 130 B
const MAX_BUFFERED_CLIENT_HELLO_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CryptoProfileId {
    /// Default highest security tier: SecP384r1MLKEM1024 (0x11ED) + ML-DSA-87 + TLS13_AES_256_GCM_SHA384.
    Cnsa2Strict = 1,
    /// Post-quantum lightweight balanced tier: NoDowngradeX25519MLKEM768 (0x11EC) + Ed25519 + TLS13_CHACHA20_POLY1305_SHA256.
    HybridBalanced = 2,
    /// Restricted pure-classical low-power tier: X25519 + Ed25519 + TLS13_CHACHA20_POLY1305_SHA256 (disabled by default on server).
    ClassicFast = 3,
}

impl CryptoProfileId {
    pub fn wire_alpn(self, ns: AppAlpnNamespace) -> Result<&'static [u8], CryptoError> {
        match (self, ns) {
            (Self::Cnsa2Strict, AppAlpnNamespace::MiniSdrRemoteControlV1) => Ok(b"minisdr-rc/1-cnsa2"),
            (Self::Cnsa2Strict, AppAlpnNamespace::MiniSdrImeSyncV1) => Ok(b"minisdr-ime/1-cnsa2"),
            (Self::Cnsa2Strict, AppAlpnNamespace::CnimeCompatV2) => Ok(b"cnime-p2p/2"),
            (Self::HybridBalanced, AppAlpnNamespace::MiniSdrRemoteControlV1) => {
                Ok(b"minisdr-rc/1-hyb768")
            }
            (Self::HybridBalanced, AppAlpnNamespace::MiniSdrImeSyncV1) => Ok(b"minisdr-ime/1-hyb768"),
            (Self::ClassicFast, AppAlpnNamespace::MiniSdrRemoteControlV1) => {
                Ok(b"minisdr-rc/1-classic")
            }
            (Self::ClassicFast, AppAlpnNamespace::MiniSdrImeSyncV1) => Ok(b"minisdr-ime/1-classic"),
            (Self::HybridBalanced | Self::ClassicFast, AppAlpnNamespace::CnimeCompatV2) => {
                Err(CryptoError::AlpnProfileIncompatible)
            }
        }
    }

    #[must_use]
    pub fn from_wire_alpn(alpn: &[u8]) -> Option<(Self, AppAlpnNamespace)> {
        match alpn {
            b"minisdr-rc/1-cnsa2" => Some((Self::Cnsa2Strict, AppAlpnNamespace::MiniSdrRemoteControlV1)),
            b"minisdr-ime/1-cnsa2" => Some((Self::Cnsa2Strict, AppAlpnNamespace::MiniSdrImeSyncV1)),
            b"cnime-p2p/2" => Some((Self::Cnsa2Strict, AppAlpnNamespace::CnimeCompatV2)),
            b"minisdr-rc/1-hyb768" => Some((Self::HybridBalanced, AppAlpnNamespace::MiniSdrRemoteControlV1)),
            b"minisdr-ime/1-hyb768" => Some((Self::HybridBalanced, AppAlpnNamespace::MiniSdrImeSyncV1)),
            b"minisdr-rc/1-classic" => Some((Self::ClassicFast, AppAlpnNamespace::MiniSdrRemoteControlV1)),
            b"minisdr-ime/1-classic" => Some((Self::ClassicFast, AppAlpnNamespace::MiniSdrImeSyncV1)),
            _ => None,
        }
    }

    #[must_use]
    pub const fn expected_cipher_suite(self) -> CipherSuite {
        match self {
            Self::Cnsa2Strict => CipherSuite::TLS13_AES_256_GCM_SHA384,
            Self::HybridBalanced | Self::ClassicFast => CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        }
    }

    pub fn build_profile(self) -> Result<Cnsa2StrictProfile, CryptoError> {
        match self {
            Self::Cnsa2Strict => Ok(Cnsa2StrictProfile),
            other => Err(CryptoError::UnsupportedProfile(other as u8)),
        }
    }
}

/// Explicit server-side policy gate for `ClassicFast`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ClassicFastPolicy {
    #[default]
    DisabledByDefault,
    ExplicitlyEnabledForRestrictedLowPower,
}

/// Closed-set application protocol namespace preventing arbitrary ALPN overrides or in-band downgrade.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AppAlpnNamespace {
    MiniSdrRemoteControlV1,
    MiniSdrImeSyncV1,
    CnimeCompatV2,
}

/// Hybrid post-quantum key exchange (`SecP384r1MLKEM1024`, IANA `0x11ED`).
#[derive(Debug)]
struct SecP384r1MlKem1024;

pub static SECP384R1_MLKEM1024: &dyn SupportedKxGroup = &SecP384r1MlKem1024;

struct ActiveSecP384r1MlKem1024 {
    classical: Box<dyn ActiveKeyExchange>,
    post_quantum: Box<dyn ActiveKeyExchange>,
    combined_pub_key: Vec<u8>,
}

impl SupportedKxGroup for SecP384r1MlKem1024 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, TlsError> {
        let classical = rustls::crypto::aws_lc_rs::kx_group::SECP384R1.start()?;
        let post_quantum = rustls::crypto::aws_lc_rs::kx_group::MLKEM1024.start()?;
        let mut combined_pub_key =
            Vec::with_capacity(classical.pub_key().len() + post_quantum.pub_key().len());
        combined_pub_key.extend_from_slice(classical.pub_key());
        combined_pub_key.extend_from_slice(post_quantum.pub_key());
        Ok(Box::new(ActiveSecP384r1MlKem1024 {
            classical,
            post_quantum,
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, TlsError> {
        if client_share.len() != SECP384R1_PUBKEY_LEN + MLKEM1024_CLIENT_SHARE_LEN {
            return Err(TlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        let (classical_share, pq_share) = client_share.split_at(SECP384R1_PUBKEY_LEN);
        let cl =
            rustls::crypto::aws_lc_rs::kx_group::SECP384R1.start_and_complete(classical_share)?;
        let pq = rustls::crypto::aws_lc_rs::kx_group::MLKEM1024.start_and_complete(pq_share)?;
        let mut combined_pub_key = Vec::with_capacity(cl.pub_key.len() + pq.pub_key.len());
        combined_pub_key.extend_from_slice(&cl.pub_key);
        combined_pub_key.extend_from_slice(&pq.pub_key);

        let mut secret =
            Vec::with_capacity(cl.secret.secret_bytes().len() + pq.secret.secret_bytes().len());
        secret.extend_from_slice(cl.secret.secret_bytes());
        secret.extend_from_slice(pq.secret.secret_bytes());
        Ok(CompletedKeyExchange {
            group: SECP384R1_MLKEM1024_GROUP,
            pub_key: combined_pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        SECP384R1_MLKEM1024_GROUP
    }

    fn fips(&self) -> bool {
        rustls::crypto::aws_lc_rs::kx_group::SECP384R1.fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveSecP384r1MlKem1024 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, TlsError> {
        if peer_pub_key.len() != SECP384R1_PUBKEY_LEN + MLKEM1024_SERVER_SHARE_LEN {
            return Err(TlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        let (classical_share, pq_share) = peer_pub_key.split_at(SECP384R1_PUBKEY_LEN);
        let cl = self.classical.complete(classical_share)?;
        let pq = self.post_quantum.complete(pq_share)?;
        let mut secret = Vec::with_capacity(cl.secret_bytes().len() + pq.secret_bytes().len());
        secret.extend_from_slice(cl.secret_bytes());
        secret.extend_from_slice(pq.secret_bytes());
        Ok(SharedSecret::from(secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        None
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        SECP384R1_MLKEM1024_GROUP
    }
}

/// Defense-in-depth wrapper around `X25519MLKEM768` (`0x11EC`) overriding `hybrid_component() -> None`
/// so a classical `X25519` share can NEVER be split off for silent downgrade`).
#[derive(Debug)]
pub struct NoDowngradeX25519MlKem768;

pub static NO_DOWNGRADE_X25519_MLKEM768: &dyn SupportedKxGroup = &NoDowngradeX25519MlKem768;

struct ActiveNoDowngradeX25519MlKem768(Box<dyn ActiveKeyExchange>);

impl SupportedKxGroup for NoDowngradeX25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, TlsError> {
        let inner = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768.start()?;
        Ok(Box::new(ActiveNoDowngradeX25519MlKem768(inner)))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, TlsError> {
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768.start_and_complete(client_share)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        X25519_MLKEM768_GROUP
    }

    fn fips(&self) -> bool {
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768.fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveNoDowngradeX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, TlsError> {
        self.0.complete(peer_pub_key)
    }

    /// Defense-in-depth hard lock: NEVER expose the classical X25519 component.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        None
    }

    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        X25519_MLKEM768_GROUP
    }
}

/// Server-side `Cnsa2Strict` provider (`ignore_client_order = true` + `Aes256OnlyCertResolver`
/// forbid `AES-128-GCM` session negotiation).
#[must_use]
pub fn cnsa2_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    provider.kx_groups = vec![SECP384R1_MLKEM1024];
    Arc::new(provider)
}

/// Client-side `Cnsa2Strict` provider (`TLS13_AES_256_GCM_SHA384` primary; `TLS13_AES_128_GCM_SHA256`
/// retained solely for `rustls 0.23.49` `ClientConfig::check_quic()` Initial-packet check and
/// strictly blocked for session negotiation by both `CipherSuiteEnforcingQuicClientConfig` and the
/// 146-byte SHA-384 transcript check in `verify_mldsa87_tls13_sig`).
#[must_use]
pub fn cnsa2_client_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    provider.kx_groups = vec![SECP384R1_MLKEM1024];
    Arc::new(provider)
}

/// Client-side `HybridBalanced` provider (`[ChaCha20, AES128-InitialOnly]`, `[NoDowngradeX25519MlKem768]`;
/// `CipherSuiteEnforcingQuicClientConfig` hard-rejects any `ServerHello` selecting `AES-128-GCM`).
#[must_use]
pub fn hybrid_balanced_client_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    provider.kx_groups = vec![NO_DOWNGRADE_X25519_MLKEM768];
    Arc::new(provider)
}

/// Server-side `HybridBalanced` provider (paired with `ChaCha20OnlyCertResolver` + `ignore_client_order`).
#[must_use]
pub fn hybrid_balanced_server_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    provider.kx_groups = vec![NO_DOWNGRADE_X25519_MLKEM768];
    Arc::new(provider)
}

/// Client-side `ClassicFast` provider (`[ChaCha20, AES128-InitialOnly]`, `[X25519]`;
/// `CipherSuiteEnforcingQuicClientConfig` hard-rejects any `ServerHello` selecting `AES-128-GCM`).
#[must_use]
pub fn classic_fast_client_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    Arc::new(provider)
}

/// Server-side `ClassicFast` provider (paired with `ChaCha20OnlyCertResolver` + `ignore_client_order`).
#[must_use]
pub fn classic_fast_server_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    Arc::new(provider)
}

pub fn quic_initial_suite() -> Result<rustls::quic::Suite, CryptoError> {
    rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .and_then(|suite| suite.quic_suite())
        .ok_or_else(|| CryptoError::TlsConfig("missing QUIC initial cipher suite".to_owned()))
}

#[derive(Debug)]
struct Aes256OnlyCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for Aes256OnlyCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if !client_hello
            .cipher_suites()
            .contains(&CipherSuite::TLS13_AES_256_GCM_SHA384)
        {
            return None;
        }
        Some(Arc::clone(&self.0))
    }
}

#[derive(Debug)]
struct ChaCha20OnlyCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for ChaCha20OnlyCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if !client_hello
            .cipher_suites()
            .contains(&CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
        {
            return None;
        }
        Some(Arc::clone(&self.0))
    }
}

#[derive(Clone)]
pub struct PairingWindow {
    pub nonce: [u8; 32],
    pub expires_at: Instant,
    pub active_quarantined: usize,
}

impl fmt::Debug for PairingWindow {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingWindow")
            .field("nonce", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("active_quarantined", &self.active_quarantined)
            .finish()
    }
}

impl Drop for PairingWindow {
    fn drop(&mut self) {
        self.nonce.zeroize();
    }
}

#[derive(Clone, Debug, Default)]
pub struct ServerTrustState {
    pub pinned_pubkeys: Vec<[u8; MLDSA87_PUBKEY_BYTES]>,
    pub active_pairing: Option<PairingWindow>,
}

impl ServerTrustState {
    pub fn revoke_by_fingerprint(&mut self, fp_sha384: &[u8; SHA384_BYTES]) -> bool {
        let before = self.pinned_pubkeys.len();
        self.pinned_pubkeys
            .retain(|pk| verify_slices_are_equal(&sha384_bytes(pk), fp_sha384).is_err());
        self.pinned_pubkeys.len() < before
    }
}

/// Unified multi-profile trust store keyed by `canonical_fp_sha384 = SHA-384(mldsa87_pubkey)`
/// with scoped Ed25519 revocation tombstones (`ed25519_pk -> owner_canonical_fp`).
#[derive(Clone, Debug, Default)]
pub struct UnifiedTrustState {
    pub records: Vec<PairedPeerRecord>,
    /// Scoped revocation tombstones: maps a revoked `ed25519_pubkey` to its former owner's
    /// `canonical_fp_sha384`. Foreign peers can NEVER bind a tombstoned key; only explicit
    /// re-pairing of the SAME `canonical_fp_sha384` via [`Self::pair_or_repin_peer`] clears its own tombstone.
    pub revoked_ed25519_tombstones: HashMap<[u8; ED25519_PUBKEY_BYTES], [u8; SHA384_BYTES]>,
    pub active_pairing: Option<PairingWindow>,
}

impl UnifiedTrustState {
    /// Explicitly pairs or re-pins a peer's canonical ML-DSA-87 identity (e.g. via QR pairing),
    /// clearing any self-owned Ed25519 tombstones so the same physical device can re-bind its
    /// deterministic Ed25519 subkey while permanently blocking cross-device key hijacking.
    pub fn pair_or_repin_peer(
        &mut self,
        mldsa87_pubkey: [u8; MLDSA87_PUBKEY_BYTES],
    ) -> [u8; SHA384_BYTES] {
        let fp = sha384_bytes(&mldsa87_pubkey);
        self.revoked_ed25519_tombstones
            .retain(|_, owner_fp| verify_slices_are_equal(owner_fp, &fp).is_err());
        if !self
            .records
            .iter()
            .any(|r| verify_slices_are_equal(&r.canonical_fp_sha384, &fp).is_ok())
        {
            self.records.push(PairedPeerRecord::from_mldsa87(mldsa87_pubkey));
        }
        fp
    }

    /// Inserts an already-paired record (both ML-DSA-87 and optional Ed25519) during setup/loading.
    pub fn insert_paired_record(&mut self, record: PairedPeerRecord) -> Result<(), CryptoError> {
        let computed = sha384_bytes(&record.mldsa87_pubkey);
        if verify_slices_are_equal(&computed, &record.canonical_fp_sha384).is_err() {
            return Err(CryptoError::TargetFingerprintMismatch);
        }
        if let Some(ed_pk) = record.ed25519_pubkey {
            if self.records.iter().any(|r| {
                verify_slices_are_equal(&r.canonical_fp_sha384, &record.canonical_fp_sha384).is_err()
                    && r.ed25519_pubkey
                        .is_some_and(|k| verify_slices_are_equal(&k, &ed_pk).is_ok())
            }) {
                return Err(CryptoError::SubkeyBindingRejected(
                    "ed25519 subkey already bound to another peer",
                ));
            }
            if let Some(owner_fp) = self.revoked_ed25519_tombstones.get(&ed_pk)
                && verify_slices_are_equal(owner_fp, &record.canonical_fp_sha384).is_err()
            {
                return Err(CryptoError::SubkeyBindingRejected(
                    "ed25519 subkey is tombstoned by another revoked peer",
                ));
            }
        }
        self.records
            .retain(|r| verify_slices_are_equal(&r.canonical_fp_sha384, &record.canonical_fp_sha384).is_err());
        self.records.push(record);
        Ok(())
    }

    /// In-place binds an Ed25519 subkey to an EXISTING paired record using dual-signature PoP.
    /// NEVER inserts a new record (eliminating concurrent revocation resurrection race!).
    pub fn bind_ed25519_subkey(
        &mut self,
        proof: &Ed25519SubkeyBindingProofV1,
    ) -> Result<(), CryptoError> {
        let Some(target_idx) = self.records.iter().position(|r| {
            verify_slices_are_equal(&r.canonical_fp_sha384, &proof.canonical_fp_sha384).is_ok()
        }) else {
            return Err(CryptoError::SubkeyBindingRejected(
                "peer record missing or concurrently revoked",
            ));
        };
        let mldsa_pk = self.records[target_idx].mldsa87_pubkey;
        proof.verify(&mldsa_pk)?;

        // Check global uniqueness across all other peers
        if self.records.iter().enumerate().any(|(idx, r)| {
            idx != target_idx
                && r.ed25519_pubkey
                    .is_some_and(|k| verify_slices_are_equal(&k, &proof.ed25519_pubkey).is_ok())
        }) {
            return Err(CryptoError::SubkeyBindingRejected(
                "ed25519 subkey already bound to another peer",
            ));
        }

        // Check scoped revocation tombstones (both foreign tombstones and un-cleared own tombstone)
        if self.revoked_ed25519_tombstones.contains_key(&proof.ed25519_pubkey) {
            return Err(CryptoError::SubkeyBindingRejected(
                "ed25519 subkey is present in revocation tombstones",
            ));
        }

        // Single-binding immutability
        if let Some(existing) = self.records[target_idx].ed25519_pubkey {
            if verify_slices_are_equal(&existing, &proof.ed25519_pubkey).is_ok() {
                return Ok(());
            }
            return Err(CryptoError::SubkeyBindingRejected(
                "peer already has a different bound ed25519 subkey",
            ));
        }

        self.records[target_idx].ed25519_pubkey = Some(proof.ed25519_pubkey);
        Ok(())
    }

    /// Atomically revokes a peer across all profiles and records a scoped tombstone for its Ed25519 subkey.
    pub fn revoke_peer(&mut self, canonical_fp: &[u8; SHA384_BYTES]) -> bool {
        let mut removed = false;
        let mut i = 0_usize;
        while i < self.records.len() {
            if verify_slices_are_equal(&self.records[i].canonical_fp_sha384, canonical_fp).is_ok() {
                let rec = self.records.remove(i);
                if let Some(ed_pk) = rec.ed25519_pubkey {
                    self.revoked_ed25519_tombstones
                        .insert(ed_pk, rec.canonical_fp_sha384);
                }
                removed = true;
            } else {
                i += 1;
            }
        }
        removed
    }

    #[must_use]
    pub fn find_by_mldsa87(&self, pk: &[u8; MLDSA87_PUBKEY_BYTES]) -> Option<[u8; SHA384_BYTES]> {
        self.records
            .iter()
            .find(|r| verify_slices_are_equal(&r.mldsa87_pubkey, pk).is_ok())
            .map(|r| r.canonical_fp_sha384)
    }

    #[must_use]
    pub fn find_by_ed25519(&self, pk: &[u8; ED25519_PUBKEY_BYTES]) -> Option<[u8; SHA384_BYTES]> {
        self.records
            .iter()
            .find(|r| {
                r.ed25519_pubkey
                    .is_some_and(|k| verify_slices_are_equal(&k, pk).is_ok())
            })
            .map(|r| r.canonical_fp_sha384)
    }
}

enum QuarantineBackend {
    Legacy(Arc<Mutex<ServerTrustState>>),
    Unified(Arc<Mutex<UnifiedTrustState>>),
}

pub struct QuarantinePermit {
    backend: QuarantineBackend,
    nonce: [u8; 32],
}

impl std::fmt::Debug for QuarantinePermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuarantinePermit")
            .field("nonce", &"<redacted>")
            .finish()
    }
}

impl QuarantinePermit {
    #[must_use]
    pub fn new(state: Arc<Mutex<ServerTrustState>>, nonce: [u8; 32]) -> Self {
        Self {
            backend: QuarantineBackend::Legacy(state),
            nonce,
        }
    }

    #[must_use]
    pub fn new_unified(state: Arc<Mutex<UnifiedTrustState>>, nonce: [u8; 32]) -> Self {
        Self {
            backend: QuarantineBackend::Unified(state),
            nonce,
        }
    }
}

impl Drop for QuarantinePermit {
    fn drop(&mut self) {
        match &self.backend {
            QuarantineBackend::Legacy(state) => {
                if let Ok(mut guard) = state.lock()
                    && let Some(ref mut win) = guard.active_pairing
                    && verify_slices_are_equal(&win.nonce, &self.nonce).is_ok()
                {
                    win.active_quarantined = win.active_quarantined.saturating_sub(1);
                }
            }
            QuarantineBackend::Unified(state) => {
                if let Ok(mut guard) = state.lock()
                    && let Some(ref mut win) = guard.active_pairing
                    && verify_slices_are_equal(&win.nonce, &self.nonce).is_ok()
                {
                    win.active_quarantined = win.active_quarantined.saturating_sub(1);
                }
            }
        }
        self.nonce.zeroize();
    }
}

pub enum PeerAuth {
    Pinned,
    Quarantined {
        nonce: [u8; 32],
        permit: QuarantinePermit,
    },
}

impl std::fmt::Debug for PeerAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pinned => f.write_str("PeerAuth::Pinned"),
            Self::Quarantined { permit, .. } => f
                .debug_struct("PeerAuth::Quarantined")
                .field("nonce", &"<redacted>")
                .field("permit", permit)
                .finish(),
        }
    }
}

#[derive(Clone, Debug)]
pub enum TrustPolicy {
    PinnedPubkeys(Vec<[u8; MLDSA87_PUBKEY_BYTES]>),
    PairingFingerprint {
        expected_sha384: [u8; SHA384_BYTES],
        learned_pubkey: Arc<Mutex<Option<[u8; MLDSA87_PUBKEY_BYTES]>>>,
    },
    DynamicServer(Arc<Mutex<ServerTrustState>>),
}

impl TrustPolicy {
    fn allows_tls_handshake_pubkey(&self, pk: &[u8; MLDSA87_PUBKEY_BYTES]) -> bool {
        match self {
            Self::PinnedPubkeys(keys) => keys
                .iter()
                .any(|k| verify_slices_are_equal(k, pk).is_ok()),
            Self::PairingFingerprint {
                expected_sha384, ..
            } => verify_slices_are_equal(&sha384_bytes(pk), expected_sha384).is_ok(),
            Self::DynamicServer(state) => state.lock().is_ok_and(|mut g| {
                if g.pinned_pubkeys
                    .iter()
                    .any(|k| verify_slices_are_equal(k, pk).is_ok())
                {
                    return true;
                }
                let now = Instant::now();
                match g.active_pairing.as_ref() {
                    Some(w) if w.expires_at > now => {
                        w.active_quarantined < MAX_QUARANTINED_CONNECTIONS
                    }
                    Some(_) => {
                        g.active_pairing = None;
                        false
                    }
                    None => false,
                }
            }),
        }
    }

    fn verify_strict_pinned_and_learn(
        &self,
        pk: &[u8; MLDSA87_PUBKEY_BYTES],
    ) -> Result<(), CryptoError> {
        match self {
            Self::PinnedPubkeys(keys) => {
                if keys
                    .iter()
                    .any(|k| verify_slices_are_equal(k, pk).is_ok())
                {
                    Ok(())
                } else {
                    Err(CryptoError::PeerNotTrusted)
                }
            }
            Self::PairingFingerprint {
                expected_sha384,
                learned_pubkey,
            } => {
                if verify_slices_are_equal(&sha384_bytes(pk), expected_sha384).is_err() {
                    return Err(CryptoError::PeerNotTrusted);
                }
                if let Ok(mut guard) = learned_pubkey.lock() {
                    *guard = Some(*pk);
                }
                Ok(())
            }
            Self::DynamicServer(state) => {
                let guard = state.lock().map_err(|_| CryptoError::PeerNotTrusted)?;
                if guard
                    .pinned_pubkeys
                    .iter()
                    .any(|k| verify_slices_are_equal(k, pk).is_ok())
                {
                    Ok(())
                } else {
                    Err(CryptoError::PeerNotTrusted)
                }
            }
        }
    }

    fn authorize_post_handshake(
        &self,
        pk: &[u8; MLDSA87_PUBKEY_BYTES],
    ) -> Result<PeerAuth, CryptoError> {
        match self {
            Self::PinnedPubkeys(_) | Self::PairingFingerprint { .. } => {
                self.verify_strict_pinned_and_learn(pk)?;
                Ok(PeerAuth::Pinned)
            }
            Self::DynamicServer(state) => {
                let mut guard = state.lock().map_err(|_| CryptoError::PeerNotTrusted)?;
                if guard
                    .pinned_pubkeys
                    .iter()
                    .any(|k| verify_slices_are_equal(k, pk).is_ok())
                {
                    return Ok(PeerAuth::Pinned);
                }
                let now = Instant::now();
                let permit_nonce = match guard.active_pairing.as_mut() {
                    Some(win) if win.expires_at > now => {
                        if win.active_quarantined >= MAX_QUARANTINED_CONNECTIONS {
                            None
                        } else {
                            win.active_quarantined += 1;
                            Some(win.nonce)
                        }
                    }
                    Some(_) => {
                        guard.active_pairing = None;
                        None
                    }
                    None => None,
                };
                drop(guard);
                if let Some(nonce) = permit_nonce {
                    Ok(PeerAuth::Quarantined {
                        nonce,
                        permit: QuarantinePermit::new(Arc::clone(state), nonce),
                    })
                } else {
                    Err(CryptoError::PeerNotTrusted)
                }
            }
        }
    }

    fn verify_peer_cert(&self, cert_der: &[u8]) -> Result<(), TlsError> {
        let pk = extract_mldsa87_pubkey_from_cert(cert_der)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if self.allows_tls_handshake_pubkey(&pk) {
            Ok(())
        } else {
            Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ))
        }
    }
}

fn verify_mldsa87_tls13_sig(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, TlsError> {
    if dss.scheme != SignatureScheme::ML_DSA_87 {
        return Err(TlsError::InvalidCertificate(
            CertificateError::BadSignature,
        ));
    }
    if message.len() != TLS13_SHA384_CERT_VERIFY_MSG_LEN {
        return Err(TlsError::InvalidCertificate(
            CertificateError::BadSignature,
        ));
    }
    let pk = extract_mldsa87_pubkey_from_cert(cert.as_ref())
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    verify_mldsa87(&pk, message, dss.signature())
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadSignature))?;
    Ok(HandshakeSignatureValid::assertion())
}

fn verify_ed25519_tls13_sig(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, TlsError> {
    if dss.scheme != SignatureScheme::ED25519 {
        return Err(TlsError::InvalidCertificate(
            CertificateError::BadSignature,
        ));
    }
    if message.len() != TLS13_SHA256_CERT_VERIFY_MSG_LEN {
        return Err(TlsError::InvalidCertificate(
            CertificateError::BadSignature,
        ));
    }
    let pk = extract_ed25519_pubkey_from_cert(cert.as_ref())
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    verify_ed25519(&pk, message, dss.signature())
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadSignature))?;
    Ok(HandshakeSignatureValid::assertion())
}

#[derive(Debug)]
struct PinnedMlDsaServerVerifier {
    target_pubkey: [u8; MLDSA87_PUBKEY_BYTES],
    target_fp_sha384: [u8; SHA384_BYTES],
}

impl ServerCertVerifier for PinnedMlDsaServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let pk = extract_mldsa87_pubkey_from_cert(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if verify_slices_are_equal(&pk, &self.target_pubkey).is_err()
            || verify_slices_are_equal(&sha384_bytes(&pk), &self.target_fp_sha384).is_err()
        {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(
            CertificateError::BadSignature,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_mldsa87_tls13_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_87]
    }
}

#[derive(Debug)]
struct PinnedEd25519ServerVerifier {
    target_ed25519_pubkey: [u8; ED25519_PUBKEY_BYTES],
}

impl ServerCertVerifier for PinnedEd25519ServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let pk = extract_ed25519_pubkey_from_cert(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if verify_slices_are_equal(&pk, &self.target_ed25519_pubkey).is_err() {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(
            CertificateError::BadSignature,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_ed25519_tls13_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[derive(Debug)]
struct PinnedMlDsaClientVerifier {
    policy: TrustPolicy,
    hints: Vec<DistinguishedName>,
}

impl ClientCertVerifier for PinnedMlDsaClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        self.policy.verify_peer_cert(end_entity.as_ref())?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(
            CertificateError::BadSignature,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_mldsa87_tls13_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_87]
    }
}

#[derive(Debug)]
struct UnifiedMlDsaClientVerifier {
    trust: Arc<Mutex<UnifiedTrustState>>,
    hints: Vec<DistinguishedName>,
}

impl ClientCertVerifier for UnifiedMlDsaClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let pk = extract_mldsa87_pubkey_from_cert(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let allowed = self.trust.lock().is_ok_and(|mut g| {
            if g.find_by_mldsa87(&pk).is_some() {
                return true;
            }
            let now = Instant::now();
            match g.active_pairing.as_ref() {
                Some(w) if w.expires_at > now => w.active_quarantined < MAX_QUARANTINED_CONNECTIONS,
                Some(_) => {
                    g.active_pairing = None;
                    false
                }
                None => false,
            }
        });
        if allowed {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(CertificateError::BadSignature))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_mldsa87_tls13_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_87]
    }
}

/// Strict Ed25519 client verifier for `HybridBalanced` & `ClassicFast`.
/// NEVER admits `PeerAuth::Quarantined` peers (pairing window is strictly `Cnsa2Strict`-only!).
#[derive(Debug)]
struct UnifiedEd25519PinnedClientVerifier {
    trust: Arc<Mutex<UnifiedTrustState>>,
    hints: Vec<DistinguishedName>,
}

impl ClientCertVerifier for UnifiedEd25519PinnedClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let pk = extract_ed25519_pubkey_from_cert(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let pinned = self
            .trust
            .lock()
            .is_ok_and(|g| g.find_by_ed25519(&pk).is_some());
        if pinned {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(CertificateError::UnknownIssuer))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(CertificateError::BadSignature))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_ed25519_tls13_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

// ============================================================================
// Single-port ALPN Pre-Routing QUIC ServerConfig (Physical Per-Profile Isolation)
// ============================================================================

/// Parses the RFC 8446 ClientHello `ALPN (0x0010)` extension from a complete TLS handshake message
/// (`handshake_msg[0] == 0x01`, `handshake_msg[1..4]` = 24-bit body length).
fn parse_client_hello_alpns(handshake_msg: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
    let decode_err = |reason: &'static str| TransportError {
        code: TransportErrorCode::crypto(0x32), // decode_error
        frame: None,
        reason: reason.to_owned(),
    };
    if handshake_msg.len() < 4 || handshake_msg[0] != 0x01 {
        return Err(TransportError {
            code: TransportErrorCode::crypto(0x0A), // unexpected_message
            frame: None,
            reason: "expected ClientHello".to_owned(),
        });
    }
    let body_len = ((handshake_msg[1] as usize) << 16)
        | ((handshake_msg[2] as usize) << 8)
        | (handshake_msg[3] as usize);
    if handshake_msg.len() < 4 + body_len {
        return Err(decode_err("truncated ClientHello body"));
    }
    let body = &handshake_msg[4..4 + body_len];
    // legacy_version(2) + random(32)
    let mut off = 34_usize;
    if off >= body.len() {
        return Err(decode_err("short ClientHello"));
    }
    // legacy_session_id (u8 len)
    let sid_len = usize::from(*body.get(off).ok_or_else(|| decode_err("sid"))?);
    off += 1 + sid_len;
    // cipher_suites (u16 len)
    let cs_len = u16::from_be_bytes([
        *body.get(off).ok_or_else(|| decode_err("cs0"))?,
        *body.get(off + 1).ok_or_else(|| decode_err("cs1"))?,
    ]) as usize;
    off += 2 + cs_len;
    // legacy_compression_methods (u8 len)
    let comp_len = usize::from(*body.get(off).ok_or_else(|| decode_err("comp"))?);
    off += 1 + comp_len;
    if off == body.len() {
        return Ok(Vec::new());
    }
    // extensions (u16 len)
    let ext_total = u16::from_be_bytes([
        *body.get(off).ok_or_else(|| decode_err("ext0"))?,
        *body.get(off + 1).ok_or_else(|| decode_err("ext1"))?,
    ]) as usize;
    off += 2;
    let ext_end = off + ext_total;
    if ext_end > body.len() {
        return Err(decode_err("extensions out of bounds"));
    }
    while off + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[off], body[off + 1]]);
        let ext_len = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
        off += 4;
        if off + ext_len > ext_end {
            return Err(decode_err("extension length out of bounds"));
        }
        if ext_type == 0x0010 {
            // ALPN extension: u16 list len -> repeated (u8 proto len + bytes)
            let ext_data = &body[off..off + ext_len];
            if ext_data.len() < 2 {
                return Err(decode_err("short ALPN extension"));
            }
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            if 2 + list_len != ext_data.len() {
                return Err(decode_err("invalid ALPN list length"));
            }
            let mut protocols = Vec::new();
            let mut p_off = 2_usize;
            while p_off < ext_data.len() {
                let plen = usize::from(ext_data[p_off]);
                p_off += 1;
                if plen == 0 || p_off + plen > ext_data.len() {
                    return Err(decode_err("invalid ALPN entry"));
                }
                protocols.push(ext_data[p_off..p_off + plen].to_vec());
                p_off += plen;
            }
            return Ok(protocols);
        }
        off += ext_len;
    }
    Ok(Vec::new())
}

#[derive(Clone)]
pub struct AlpnProfileRoute {
    pub alpn: &'static [u8],
    pub profile_id: CryptoProfileId,
    pub server_cfg: Arc<QuicServerConfig>,
}

/// Single-port multi-profile `quinn_proto::crypto::ServerConfig` that buffers fragmented
/// `ClientHello` CRYPTO frames (up to 8 KiB, supporting 2-packet `Cnsa2Strict` Initials) and
/// physically routes each handshake to its isolated per-profile `QuicServerConfig``).
pub struct AlpnRoutingQuicServerConfig {
    routes: Vec<AlpnProfileRoute>,
}

impl AlpnRoutingQuicServerConfig {
    pub fn new(routes: Vec<AlpnProfileRoute>) -> Result<Self, CryptoError> {
        if routes.is_empty() {
            return Err(CryptoError::TlsConfig(
                "AlpnRoutingQuicServerConfig requires at least one route".to_owned(),
            ));
        }
        Ok(Self { routes })
    }

    #[must_use]
    pub fn enabled_alpns(&self) -> Vec<&'static [u8]> {
        self.routes.iter().map(|r| r.alpn).collect()
    }
}

impl QuinnCryptoServerConfig for AlpnRoutingQuicServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        self.routes[0].server_cfg.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.routes[0]
            .server_cfg
            .retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn QuinnCryptoSession> {
        Box::new(AlpnRoutingTlsSession {
            router: self,
            version,
            params: *params,
            state: RoutingSessionState::BufferingClientHello { buf: Vec::new() },
        })
    }
}

enum RoutingSessionState {
    BufferingClientHello { buf: Vec<u8> },
    Routed { inner: Box<dyn QuinnCryptoSession> },
}

struct AlpnRoutingTlsSession {
    router: Arc<AlpnRoutingQuicServerConfig>,
    version: u32,
    params: TransportParameters,
    state: RoutingSessionState,
}

impl QuinnCryptoSession for AlpnRoutingTlsSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        match &self.state {
            RoutingSessionState::Routed { inner } => inner.initial_keys(dst_cid, side),
            RoutingSessionState::BufferingClientHello { .. } => self.router.routes[0]
                .server_cfg
                .initial_keys(self.version, dst_cid)
                .expect("valid QUIC version"),
        }
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        match &self.state {
            RoutingSessionState::BufferingClientHello { .. } => None,
            RoutingSessionState::Routed { inner } => inner.handshake_data(),
        }
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        match &self.state {
            RoutingSessionState::BufferingClientHello { .. } => None,
            RoutingSessionState::Routed { inner } => inner.peer_identity(),
        }
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        // Global zero-0-RTT invariant
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        Some(false)
    }

    fn is_handshaking(&self) -> bool {
        match &self.state {
            RoutingSessionState::BufferingClientHello { .. } => true,
            RoutingSessionState::Routed { inner } => inner.is_handshaking(),
        }
    }

    fn read_handshake(&mut self, chunk: &[u8]) -> Result<bool, TransportError> {
        match &mut self.state {
            RoutingSessionState::Routed { inner } => inner.read_handshake(chunk),
            RoutingSessionState::BufferingClientHello { buf } => {
                if buf.is_empty() && !chunk.is_empty() && chunk[0] != 0x01 {
                    return Err(TransportError {
                        code: TransportErrorCode::crypto(0x0A), // unexpected_message
                        frame: None,
                        reason: "expected ClientHello".to_owned(),
                    });
                }
                if buf.len().saturating_add(chunk.len()) > MAX_BUFFERED_CLIENT_HELLO_BYTES {
                    return Err(TransportError::from(
                        TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
                    ));
                }
                buf.extend_from_slice(chunk);
                if buf.len() < 4 {
                    return Ok(false);
                }
                let ch_len = ((buf[1] as usize) << 16)
                    | ((buf[2] as usize) << 8)
                    | (buf[3] as usize);
                if 4 + ch_len > MAX_BUFFERED_CLIENT_HELLO_BYTES {
                    return Err(TransportError::from(
                        TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
                    ));
                }
                if buf.len() < 4 + ch_len {
                    return Ok(false);
                }

                let offered_alpns = parse_client_hello_alpns(&buf[..4 + ch_len])?;
                let matched = self.router.routes.iter().find(|route| {
                    offered_alpns
                        .iter()
                        .any(|offered| offered.as_slice() == route.alpn)
                });
                let Some(route) = matched else {
                    return Err(TransportError {
                        code: TransportErrorCode::crypto(0x78), // no_application_protocol
                        frame: None,
                        reason: "unsupported or disabled ALPN crypto profile".to_owned(),
                    });
                };

                let mut inner =
                    Arc::clone(&route.server_cfg).start_session(self.version, &self.params);
                let buffered = std::mem::take(buf);
                let ready = inner.read_handshake(&buffered)?;
                self.state = RoutingSessionState::Routed { inner };
                Ok(ready)
            }
        }
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        match &self.state {
            RoutingSessionState::BufferingClientHello { .. } => Ok(None),
            RoutingSessionState::Routed { inner } => inner.transport_parameters(),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        match &mut self.state {
            RoutingSessionState::BufferingClientHello { .. } => None,
            RoutingSessionState::Routed { inner } => inner.write_handshake(buf),
        }
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        match &mut self.state {
            RoutingSessionState::BufferingClientHello { .. } => None,
            RoutingSessionState::Routed { inner } => inner.next_1rtt_keys(),
        }
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        match &self.state {
            RoutingSessionState::BufferingClientHello { .. } => false,
            RoutingSessionState::Routed { inner } => {
                inner.is_valid_retry(orig_dst_cid, header, payload)
            }
        }
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        match &self.state {
            RoutingSessionState::BufferingClientHello { .. } => Err(ExportKeyingMaterialError),
            RoutingSessionState::Routed { inner } => {
                inner.export_keying_material(output, label, context)
            }
        }
    }
}

// ============================================================================
// Multi-Profile Builders & Post-Handshake Verification
// ============================================================================

#[derive(Clone, Debug)]
pub struct MultiProfileServerOptions {
    pub namespaces: Vec<AppAlpnNamespace>,
    pub enable_hybrid_balanced: bool,
    pub classic_fast_policy: ClassicFastPolicy,
}

impl Default for MultiProfileServerOptions {
    fn default() -> Self {
        Self {
            namespaces: vec![AppAlpnNamespace::MiniSdrRemoteControlV1],
            enable_hybrid_balanced: true,
            classic_fast_policy: ClassicFastPolicy::DisabledByDefault,
        }
    }
}

fn build_isolated_server_cfg(
    identity: &DeviceIdentity,
    trust: Arc<Mutex<UnifiedTrustState>>,
    profile_id: CryptoProfileId,
    alpn: &'static [u8],
) -> Result<Arc<QuicServerConfig>, CryptoError> {
    let session_store =
        PinnedOnlySessionStorage::for_unified_profile(Arc::clone(&trust), profile_id.expected_cipher_suite());
    let mut server_tls = match profile_id {
        CryptoProfileId::Cnsa2Strict => {
            let provider = cnsa2_crypto_provider();
            let (cert, key) = identity.generate_self_signed_cert(MINISDR_NEUTRAL_SNI)?;
            let signing_key = provider
                .key_provider
                .load_private_key((*key).clone_key())
                .map_err(|e| CryptoError::TlsConfig(e.to_string()))?;
            let certified_key = Arc::new(CertifiedKey::new(vec![cert], signing_key));
            let verifier = Arc::new(UnifiedMlDsaClientVerifier {
                trust,
                hints: Vec::new(),
            });
            rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| CryptoError::TlsConfig(e.to_string()))?
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(Arc::new(Aes256OnlyCertResolver(certified_key)))
        }
        CryptoProfileId::HybridBalanced | CryptoProfileId::ClassicFast => {
            let provider = match profile_id {
                CryptoProfileId::HybridBalanced => hybrid_balanced_server_crypto_provider(),
                CryptoProfileId::ClassicFast => classic_fast_server_crypto_provider(),
                CryptoProfileId::Cnsa2Strict => unreachable!(),
            };
            let (cert, key) = identity.generate_ed25519_self_signed_cert(MINISDR_NEUTRAL_SNI)?;
            let signing_key = provider
                .key_provider
                .load_private_key((*key).clone_key())
                .map_err(|e| CryptoError::TlsConfig(e.to_string()))?;
            let certified_key = Arc::new(CertifiedKey::new(vec![cert], signing_key));
            let verifier = Arc::new(UnifiedEd25519PinnedClientVerifier {
                trust,
                hints: Vec::new(),
            });
            rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| CryptoError::TlsConfig(e.to_string()))?
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(Arc::new(ChaCha20OnlyCertResolver(certified_key)))
        }
    };
    server_tls.ignore_client_order = true;
    server_tls.alpn_protocols = vec![alpn.to_vec()];
    server_tls.session_storage = session_store;
    // Globally forbid 0-RTT on server across all profiles.
    server_tls.max_early_data_size = 0;

    let qcfg = QuicServerConfig::with_initial(Arc::new(server_tls), quic_initial_suite()?)
        .map_err(|e| CryptoError::TlsConfig(e.to_string()))?;
    Ok(Arc::new(qcfg))
}

/// Builds a single-port [`AlpnRoutingQuicServerConfig`] with physically isolated per-profile
/// `QuicServerConfig` instances`). `ClassicFast` is excluded unless explicitly enabled.
pub fn build_multi_profile_server_crypto(
    identity: &DeviceIdentity,
    trust: Arc<Mutex<UnifiedTrustState>>,
    opts: &MultiProfileServerOptions,
) -> Result<Arc<AlpnRoutingQuicServerConfig>, CryptoError> {
    let mut routes = Vec::new();
    for &ns in &opts.namespaces {
        let alpn = CryptoProfileId::Cnsa2Strict.wire_alpn(ns)?;
        routes.push(AlpnProfileRoute {
            alpn,
            profile_id: CryptoProfileId::Cnsa2Strict,
            server_cfg: build_isolated_server_cfg(
                identity,
                Arc::clone(&trust),
                CryptoProfileId::Cnsa2Strict,
                alpn,
            )?,
        });
        if opts.enable_hybrid_balanced
            && let Ok(hyb_alpn) = CryptoProfileId::HybridBalanced.wire_alpn(ns)
        {
            routes.push(AlpnProfileRoute {
                alpn: hyb_alpn,
                profile_id: CryptoProfileId::HybridBalanced,
                server_cfg: build_isolated_server_cfg(
                    identity,
                    Arc::clone(&trust),
                    CryptoProfileId::HybridBalanced,
                    hyb_alpn,
                )?,
            });
        }
        if opts.classic_fast_policy == ClassicFastPolicy::ExplicitlyEnabledForRestrictedLowPower
            && let Ok(cls_alpn) = CryptoProfileId::ClassicFast.wire_alpn(ns)
        {
            routes.push(AlpnProfileRoute {
                alpn: cls_alpn,
                profile_id: CryptoProfileId::ClassicFast,
                server_cfg: build_isolated_server_cfg(
                    identity,
                    Arc::clone(&trust),
                    CryptoProfileId::ClassicFast,
                    cls_alpn,
                )?,
            });
        }
    }
    Ok(Arc::new(AlpnRoutingQuicServerConfig::new(routes)?))
}

/// Client-side `quinn_proto::crypto::ClientConfig` wrapper that inspects the plaintext TLS 1.3
/// `ServerHello` (and `HelloRetryRequest`) `cipher_suite` field BEFORE handing it to `rustls`,
/// guaranteeing a malicious server can NEVER silently downgrade `HybridBalanced` / `ClassicFast`
/// (`0x1303`) or `Cnsa2Strict` (`0x1302`) to `TLS13_AES_128_GCM_SHA256` (`0x1301`) even though
/// `rustls 0.23.49` `ClientConfig::check_quic()` requires `AES_128` in `provider.cipher_suites`.
pub struct CipherSuiteEnforcingQuicClientConfig {
    inner: Arc<QuicClientConfig>,
    expected_suite: CipherSuite,
}

impl CipherSuiteEnforcingQuicClientConfig {
    #[must_use]
    pub fn new(inner: QuicClientConfig, expected_suite: CipherSuite) -> Self {
        Self {
            inner: Arc::new(inner),
            expected_suite,
        }
    }
}

impl QuinnCryptoClientConfig for CipherSuiteEnforcingQuicClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn QuinnCryptoSession>, ConnectError> {
        let inner = Arc::clone(&self.inner).start_session(version, server_name, params)?;
        Ok(Box::new(CipherSuiteEnforcingTlsSession {
            inner,
            expected_suite: self.expected_suite,
            sh_buf: Vec::new(),
            server_hello_verified: false,
        }))
    }
}

const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

struct CipherSuiteEnforcingTlsSession {
    inner: Box<dyn QuinnCryptoSession>,
    expected_suite: CipherSuite,
    sh_buf: Vec<u8>,
    server_hello_verified: bool,
}

impl QuinnCryptoSession for CipherSuiteEnforcingTlsSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.inner.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.inner.handshake_data()
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        Some(false)
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        if !self.server_hello_verified {
            if self.sh_buf.len().saturating_add(buf.len()) > MAX_BUFFERED_CLIENT_HELLO_BYTES {
                return Err(TransportError::from(
                    TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
                ));
            }
            self.sh_buf.extend_from_slice(buf);
            // Parse ServerHello / HelloRetryRequest header once enough bytes arrive
            while !self.server_hello_verified && self.sh_buf.len() >= 4 {
                if self.sh_buf[0] != 0x02 {
                    return Err(TransportError {
                        code: TransportErrorCode::crypto(0x0A), // unexpected_message
                        frame: None,
                        reason: "expected TLS 1.3 ServerHello".to_owned(),
                    });
                }
                let msg_len = ((self.sh_buf[1] as usize) << 16)
                    | ((self.sh_buf[2] as usize) << 8)
                    | (self.sh_buf[3] as usize);
                let total = 4 + msg_len;
                if total > MAX_BUFFERED_CLIENT_HELLO_BYTES {
                    return Err(TransportError::from(
                        TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
                    ));
                }
                if self.sh_buf.len() < total {
                    return Ok(false);
                }
                let body = &self.sh_buf[4..total];
                // legacy_version(2) + random(32) + sid_len(1) + sid + cipher_suite(2)
                if body.len() < 37 {
                    return Err(TransportError {
                        code: TransportErrorCode::crypto(0x32),
                        frame: None,
                        reason: "truncated ServerHello".to_owned(),
                    });
                }
                let is_hrr = body[2..34] == HELLO_RETRY_REQUEST_RANDOM;
                let sid_len = usize::from(body[34]);
                let cs_off = 35 + sid_len;
                if cs_off + 2 > body.len() {
                    return Err(TransportError {
                        code: TransportErrorCode::crypto(0x32),
                        frame: None,
                        reason: "malformed ServerHello session_id".to_owned(),
                    });
                }
                let selected =
                    CipherSuite::from(u16::from_be_bytes([body[cs_off], body[cs_off + 1]]));
                if selected != self.expected_suite {
                    return Err(TransportError {
                        code: TransportErrorCode::crypto(0x2F), // illegal_parameter
                        frame: None,
                        reason: "server attempted forbidden cipher suite downgrade".to_owned(),
                    });
                }
                if is_hrr {
                    // Forward HRR to inner and wait for the real ServerHello next
                    let hrr_bytes: Vec<u8> = self.sh_buf.drain(..total).collect();
                    let _ = self.inner.read_handshake(&hrr_bytes)?;
                } else {
                    self.server_hello_verified = true;
                    let all_bytes = std::mem::take(&mut self.sh_buf);
                    return self.inner.read_handshake(&all_bytes);
                }
            }
            return Ok(false);
        }
        self.inner.read_handshake(buf)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.inner.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        self.inner.write_handshake(buf)
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.inner.next_1rtt_keys()
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.inner.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.inner.export_keying_material(output, label, context)
    }
}

/// Builds a cipher-suite-enforced client `quinn::crypto::ClientConfig` (zero `AES-128-GCM`
/// downgrade possible!) for any of the three `CryptoProfileId` tiers`).
pub fn build_profile_client_quic_crypto(
    profile_id: CryptoProfileId,
    identity: &DeviceIdentity,
    target_record: &PairedPeerRecord,
    resumption: Resumption,
    ns: AppAlpnNamespace,
) -> Result<Arc<dyn QuinnCryptoClientConfig>, CryptoError> {
    let alpn = profile_id.wire_alpn(ns)?;
    let computed_fp = sha384_bytes(&target_record.mldsa87_pubkey);
    if verify_slices_are_equal(&computed_fp, &target_record.canonical_fp_sha384).is_err() {
        return Err(CryptoError::TargetFingerprintMismatch);
    }

    let mut client_tls = match profile_id {
        CryptoProfileId::Cnsa2Strict => {
            let provider = cnsa2_client_crypto_provider();
            let (cert, key) = identity.generate_self_signed_cert(MINISDR_NEUTRAL_SNI)?;
            let verifier = Arc::new(PinnedMlDsaServerVerifier {
                target_pubkey: target_record.mldsa87_pubkey,
                target_fp_sha384: target_record.canonical_fp_sha384,
            });
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| CryptoError::TlsConfig(e.to_string()))?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_client_auth_cert(vec![cert], (*key).clone_key())
                .map_err(|e| CryptoError::TlsConfig(e.to_string()))?
        }
        CryptoProfileId::HybridBalanced | CryptoProfileId::ClassicFast => {
            let target_ed = target_record.ed25519_pubkey.ok_or(
                CryptoError::SubkeyBindingRejected("target peer has no bound Ed25519 subkey"),
            )?;
            let provider = match profile_id {
                CryptoProfileId::HybridBalanced => hybrid_balanced_client_crypto_provider(),
                CryptoProfileId::ClassicFast => classic_fast_client_crypto_provider(),
                CryptoProfileId::Cnsa2Strict => unreachable!(),
            };
            let (cert, key) = identity.generate_ed25519_self_signed_cert(MINISDR_NEUTRAL_SNI)?;
            let verifier = Arc::new(PinnedEd25519ServerVerifier {
                target_ed25519_pubkey: target_ed,
            });
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| CryptoError::TlsConfig(e.to_string()))?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_client_auth_cert(vec![cert], (*key).clone_key())
                .map_err(|e| CryptoError::TlsConfig(e.to_string()))?
        }
    };

    client_tls.alpn_protocols = vec![alpn.to_vec()];
    client_tls.resumption = resumption;
    // Globally forbid 0-RTT on client across all profiles.
    client_tls.enable_early_data = false;

    let qcfg = QuicClientConfig::with_initial(Arc::new(client_tls), quic_initial_suite()?)
        .map_err(|e| CryptoError::TlsConfig(e.to_string()))?;
    Ok(Arc::new(CipherSuiteEnforcingQuicClientConfig::new(
        qcfg,
        profile_id.expected_cipher_suite(),
    )))
}

/// Server-side post-handshake verification for multi-profile endpoints`).
/// Enforces:
/// - Negotiated ALPN matches an allowed namespace & profile;
/// - Peer certificate SPKI matches profile key family (`ML-DSA-87` vs `Ed25519`);
/// - `PeerAuth::Quarantined` is STRICTLY permitted ONLY on `CryptoProfileId::Cnsa2Strict`!
pub fn verify_multi_profile_server_post_handshake(
    conn: &quinn::Connection,
    allowed_namespaces: &[AppAlpnNamespace],
    classic_fast_policy: ClassicFastPolicy,
    trust: &Arc<Mutex<UnifiedTrustState>>,
) -> Result<(CryptoProfileId, [u8; SHA384_BYTES], PeerPublicKey, PeerAuth), CryptoError> {
    let hs_data = conn
        .handshake_data()
        .and_then(|any| any.downcast::<HandshakeData>().ok())
        .ok_or(CryptoError::AlpnMismatch)?;
    let proto = hs_data.protocol.as_deref().ok_or(CryptoError::AlpnMismatch)?;
    let (profile_id, ns) =
        CryptoProfileId::from_wire_alpn(proto).ok_or(CryptoError::AlpnMismatch)?;
    if !allowed_namespaces.contains(&ns) {
        return Err(CryptoError::AlpnMismatch);
    }
    if profile_id == CryptoProfileId::ClassicFast
        && classic_fast_policy != ClassicFastPolicy::ExplicitlyEnabledForRestrictedLowPower
    {
        return Err(CryptoError::ClassicFastDisabledByPolicy);
    }

    let peer_pk = extract_peer_pubkey_from_conn(conn)?;
    let mut guard = trust.lock().map_err(|_| CryptoError::PeerNotTrusted)?;
    match (profile_id, &peer_pk) {
        (CryptoProfileId::Cnsa2Strict, PeerPublicKey::MlDsa87(pk)) => {
            if let Some(fp) = guard.find_by_mldsa87(pk) {
                return Ok((profile_id, fp, peer_pk, PeerAuth::Pinned));
            }
            let now = Instant::now();
            let permit_nonce = match guard.active_pairing.as_mut() {
                Some(win) if win.expires_at > now => {
                    if win.active_quarantined >= MAX_QUARANTINED_CONNECTIONS {
                        None
                    } else {
                        win.active_quarantined += 1;
                        Some(win.nonce)
                    }
                }
                Some(_) => {
                    guard.active_pairing = None;
                    None
                }
                None => None,
            };
            drop(guard);
            if let Some(nonce) = permit_nonce {
                let fp = sha384_bytes(pk);
                Ok((
                    profile_id,
                    fp,
                    peer_pk,
                    PeerAuth::Quarantined {
                        nonce,
                        permit: QuarantinePermit::new_unified(Arc::clone(trust), nonce),
                    },
                ))
            } else {
                Err(CryptoError::PeerNotTrusted)
            }
        }
        (
            CryptoProfileId::HybridBalanced | CryptoProfileId::ClassicFast,
            PeerPublicKey::Ed25519(pk),
        ) => {
            // Quarantined pairing peers are strictly forbidden on HybridBalanced / ClassicFast!
            let fp = guard
                .find_by_ed25519(pk)
                .ok_or(CryptoError::PeerNotTrusted)?;
            Ok((profile_id, fp, peer_pk, PeerAuth::Pinned))
        }
        _ => Err(CryptoError::UnsupportedCertificateKey),
    }
}

/// Client-side post-handshake verification for any of the three `CryptoProfileId` tiers.
pub fn verify_multi_profile_client_post_handshake(
    conn: &quinn::Connection,
    expected_profile: CryptoProfileId,
    ns: AppAlpnNamespace,
    target_record: &PairedPeerRecord,
) -> Result<PeerPublicKey, CryptoError> {
    let expected_alpn = expected_profile.wire_alpn(ns)?;
    let hs_data = conn
        .handshake_data()
        .and_then(|any| any.downcast::<HandshakeData>().ok())
        .ok_or(CryptoError::AlpnMismatch)?;
    match hs_data.protocol.as_deref() {
        Some(proto) if verify_slices_are_equal(proto, expected_alpn).is_ok() => {}
        _ => return Err(CryptoError::AlpnMismatch),
    }
    let peer_pk = extract_peer_pubkey_from_conn(conn)?;
    match (expected_profile, &peer_pk) {
        (CryptoProfileId::Cnsa2Strict, PeerPublicKey::MlDsa87(pk)) => {
            if verify_slices_are_equal(pk, &target_record.mldsa87_pubkey).is_err()
                || verify_slices_are_equal(&sha384_bytes(pk), &target_record.canonical_fp_sha384)
                    .is_err()
            {
                return Err(CryptoError::TargetFingerprintMismatch);
            }
            Ok(peer_pk)
        }
        (
            CryptoProfileId::HybridBalanced | CryptoProfileId::ClassicFast,
            PeerPublicKey::Ed25519(pk),
        ) => {
            let expected_ed = target_record
                .ed25519_pubkey
                .ok_or(CryptoError::PeerNotTrusted)?;
            if verify_slices_are_equal(pk, &expected_ed).is_err() {
                return Err(CryptoError::TargetFingerprintMismatch);
            }
            Ok(peer_pk)
        }
        _ => Err(CryptoError::UnsupportedCertificateKey),
    }
}

pub trait CryptoProfile: Send + Sync + 'static {
    fn profile_id(&self) -> CryptoProfileId;
    fn wire_alpn(&self, ns: AppAlpnNamespace) -> &'static [u8];

    fn build_server_quic_crypto(
        &self,
        identity: &DeviceIdentity,
        trust: TrustPolicy,
        session_store: Arc<PinnedOnlySessionStorage>,
        ns: AppAlpnNamespace,
    ) -> Result<QuicServerConfig, CryptoError>;

    fn build_client_quic_crypto(
        &self,
        identity: &DeviceIdentity,
        target_pubkey: &[u8; MLDSA87_PUBKEY_BYTES],
        target_fp_sha384: &[u8; SHA384_BYTES],
        resumption: Resumption,
        ns: AppAlpnNamespace,
    ) -> Result<CipherSuiteEnforcingQuicClientConfig, CryptoError>;

    fn verify_post_handshake(
        &self,
        conn: &quinn::Connection,
        ns: AppAlpnNamespace,
        live_trust: &TrustPolicy,
        expected_client_target_fp: Option<&[u8; SHA384_BYTES]>,
    ) -> Result<[u8; MLDSA87_PUBKEY_BYTES], CryptoError>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Cnsa2StrictProfile;

impl CryptoProfile for Cnsa2StrictProfile {
    fn profile_id(&self) -> CryptoProfileId {
        CryptoProfileId::Cnsa2Strict
    }

    fn wire_alpn(&self, ns: AppAlpnNamespace) -> &'static [u8] {
        CryptoProfileId::Cnsa2Strict
            .wire_alpn(ns)
            .expect("Cnsa2Strict supports all AppAlpnNamespace variants")
    }

    fn build_server_quic_crypto(
        &self,
        identity: &DeviceIdentity,
        trust: TrustPolicy,
        session_store: Arc<PinnedOnlySessionStorage>,
        ns: AppAlpnNamespace,
    ) -> Result<QuicServerConfig, CryptoError> {
        let provider = cnsa2_crypto_provider();
        let (cert, key) = identity.generate_self_signed_cert(MINISDR_NEUTRAL_SNI)?;
        let signing_key = provider
            .key_provider
            .load_private_key((*key).clone_key())
            .map_err(|e| CryptoError::TlsConfig(e.to_string()))?;
        let certified_key = Arc::new(CertifiedKey::new(vec![cert], signing_key));
        let verifier = Arc::new(PinnedMlDsaClientVerifier {
            policy: trust,
            hints: Vec::new(),
        });

        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| CryptoError::TlsConfig(e.to_string()))?
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(Arc::new(Aes256OnlyCertResolver(certified_key)));
        server_tls.ignore_client_order = true;
        server_tls.alpn_protocols = vec![self.wire_alpn(ns).to_vec()];
        server_tls.session_storage = session_store;
        // Globally forbid 0-RTT on server.
        server_tls.max_early_data_size = 0;

        QuicServerConfig::with_initial(Arc::new(server_tls), quic_initial_suite()?)
            .map_err(|e| CryptoError::TlsConfig(e.to_string()))
    }

    fn build_client_quic_crypto(
        &self,
        identity: &DeviceIdentity,
        target_pubkey: &[u8; MLDSA87_PUBKEY_BYTES],
        target_fp_sha384: &[u8; SHA384_BYTES],
        resumption: Resumption,
        ns: AppAlpnNamespace,
    ) -> Result<CipherSuiteEnforcingQuicClientConfig, CryptoError> {
        if verify_slices_are_equal(&sha384_bytes(target_pubkey), target_fp_sha384).is_err() {
            return Err(CryptoError::TargetFingerprintMismatch);
        }
        let provider = cnsa2_client_crypto_provider();
        let (cert, key) = identity.generate_self_signed_cert(MINISDR_NEUTRAL_SNI)?;
        let verifier = Arc::new(PinnedMlDsaServerVerifier {
            target_pubkey: *target_pubkey,
            target_fp_sha384: *target_fp_sha384,
        });

        let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| CryptoError::TlsConfig(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![cert], (*key).clone_key())
            .map_err(|e| CryptoError::TlsConfig(e.to_string()))?;
        client_tls.alpn_protocols = vec![self.wire_alpn(ns).to_vec()];
        client_tls.resumption = resumption;
        // Globally forbid 0-RTT on client.
        client_tls.enable_early_data = false;

        let qcfg = QuicClientConfig::with_initial(Arc::new(client_tls), quic_initial_suite()?)
            .map_err(|e| CryptoError::TlsConfig(e.to_string()))?;
        Ok(CipherSuiteEnforcingQuicClientConfig::new(
            qcfg,
            CryptoProfileId::Cnsa2Strict.expected_cipher_suite(),
        ))
    }

    fn verify_post_handshake(
        &self,
        conn: &quinn::Connection,
        ns: AppAlpnNamespace,
        live_trust: &TrustPolicy,
        expected_client_target_fp: Option<&[u8; SHA384_BYTES]>,
    ) -> Result<[u8; MLDSA87_PUBKEY_BYTES], CryptoError> {
        let hs_data = conn
            .handshake_data()
            .and_then(|any| any.downcast::<HandshakeData>().ok())
            .ok_or(CryptoError::AlpnMismatch)?;
        let expected_alpn = self.wire_alpn(ns);
        match hs_data.protocol.as_deref() {
            Some(proto) if verify_slices_are_equal(proto, expected_alpn).is_ok() => {}
            _ => return Err(CryptoError::AlpnMismatch),
        }

        let peer_pk = extract_peer_mldsa87_pubkey(conn)?;
        if let Some(expected_fp) = expected_client_target_fp
            && verify_slices_are_equal(&sha384_bytes(&peer_pk), expected_fp).is_err()
        {
            return Err(CryptoError::TargetFingerprintMismatch);
        }
        live_trust.verify_strict_pinned_and_learn(&peer_pk)?;
        Ok(peer_pk)
    }
}

impl Cnsa2StrictProfile {
    pub fn verify_post_handshake_with_auth(
        &self,
        conn: &quinn::Connection,
        ns: AppAlpnNamespace,
        live_trust: &TrustPolicy,
        expected_client_target_fp: Option<&[u8; SHA384_BYTES]>,
    ) -> Result<([u8; MLDSA87_PUBKEY_BYTES], PeerAuth), CryptoError> {
        let hs_data = conn
            .handshake_data()
            .and_then(|any| any.downcast::<HandshakeData>().ok())
            .ok_or(CryptoError::AlpnMismatch)?;
        let expected_alpn = self.wire_alpn(ns);
        match hs_data.protocol.as_deref() {
            Some(proto) if verify_slices_are_equal(proto, expected_alpn).is_ok() => {}
            _ => return Err(CryptoError::AlpnMismatch),
        }

        let peer_pk = extract_peer_mldsa87_pubkey(conn)?;
        if let Some(expected_fp) = expected_client_target_fp
            && verify_slices_are_equal(&sha384_bytes(&peer_pk), expected_fp).is_err()
        {
            return Err(CryptoError::TargetFingerprintMismatch);
        }
        let auth = live_trust.authorize_post_handshake(&peer_pk)?;
        Ok((peer_pk, auth))
    }
}

pub fn extract_peer_mldsa87_pubkey(
    conn: &quinn::Connection,
) -> Result<[u8; MLDSA87_PUBKEY_BYTES], CryptoError> {
    let certs = conn
        .peer_identity()
        .and_then(|any| any.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or(CryptoError::MissingPeerCertificate)?;
    let leaf = certs.first().ok_or(CryptoError::MissingPeerCertificate)?;
    extract_mldsa87_pubkey_from_cert(leaf.as_ref())
}

pub fn extract_peer_pubkey_from_conn(conn: &quinn::Connection) -> Result<PeerPublicKey, CryptoError> {
    let certs = conn
        .peer_identity()
        .and_then(|any| any.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or(CryptoError::MissingPeerCertificate)?;
    let leaf = certs.first().ok_or(CryptoError::MissingPeerCertificate)?;
    extract_peer_pubkey_from_cert(leaf.as_ref())
}
