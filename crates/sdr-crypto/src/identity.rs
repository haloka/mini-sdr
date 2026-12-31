use std::fmt::{self, Display, Formatter};
use std::sync::Arc;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA384, digest};
use aws_lc_rs::hmac::{self, HMAC_SHA384};
use aws_lc_rs::rand as aws_rand;
use aws_lc_rs::signature::{
    ED25519, Ed25519KeyPair, KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair,
    UnparsedPublicKey,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zeroize::Zeroize;

pub const MLDSA87_SEED_BYTES: usize = 32;
pub const MLDSA87_PUBKEY_BYTES: usize = 2592;
pub const MLDSA87_SIG_BYTES: usize = 4627;
pub const ED25519_SEED_BYTES: usize = 32;
pub const ED25519_PUBKEY_BYTES: usize = 32;
pub const ED25519_SIG_BYTES: usize = 64;
pub const SHA384_BYTES: usize = 48;

const DOMAIN_ED25519_SUBKEY: &[u8] = b"minisdr-ed25519-subkey-v1\0";
const DOMAIN_ED25519_POP: &[u8] = b"minisdr-ed25519-pop-v1\0";
const DOMAIN_ED25519_BIND: &[u8] = b"minisdr-ed25519-bind-v1\0";

/// OID 2.16.840.1.101.3.4.3.19 (id-ml-dsa-87) DER-encoded TLV.
pub(crate) const MLDSA87_OID_TLV: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
];

/// OID 1.3.101.112 (id-Ed25519) DER-encoded TLV.
pub(crate) const ED25519_OID_TLV: &[u8] = &[0x06, 0x03, 0x2B, 0x65, 0x70];

/// RFC 8410 PKCS#8 v1 prefix for a 32-byte raw Ed25519 seed.
const ED25519_PKCS8_V1_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum PeerPublicKey {
    MlDsa87([u8; MLDSA87_PUBKEY_BYTES]),
    Ed25519([u8; ED25519_PUBKEY_BYTES]),
}

/// Canonical paired-device trust record keyed by `canonical_fp_sha384 = SHA-384(mldsa87_pubkey)`.
/// Revoking `canonical_fp_sha384` atomically revokes both ML-DSA-87 and Ed25519
/// across all three `CryptoProfileId` tiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedPeerRecord {
    pub canonical_fp_sha384: [u8; SHA384_BYTES],
    pub mldsa87_pubkey: [u8; MLDSA87_PUBKEY_BYTES],
    pub ed25519_pubkey: Option<[u8; ED25519_PUBKEY_BYTES]>,
}

impl PairedPeerRecord {
    #[must_use]
    pub fn from_mldsa87(mldsa87_pubkey: [u8; MLDSA87_PUBKEY_BYTES]) -> Self {
        Self {
            canonical_fp_sha384: sha384_bytes(&mldsa87_pubkey),
            mldsa87_pubkey,
            ed25519_pubkey: None,
        }
    }

    #[must_use]
    pub fn with_ed25519(
        mldsa87_pubkey: [u8; MLDSA87_PUBKEY_BYTES],
        ed25519_pubkey: [u8; ED25519_PUBKEY_BYTES],
    ) -> Self {
        Self {
            canonical_fp_sha384: sha384_bytes(&mldsa87_pubkey),
            mldsa87_pubkey,
            ed25519_pubkey: Some(ed25519_pubkey),
        }
    }
}

/// Dual-signature proof-of-possession binding an `Ed25519` subkey to an existing `ML-DSA-87` identity:
/// 1. `sig_ed25519_pop` proves possession of the Ed25519 private key;
/// 2. `sig_mldsa87_bind` endorses the binding under the long-term ML-DSA-87 root key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ed25519SubkeyBindingProofV1 {
    pub canonical_fp_sha384: [u8; SHA384_BYTES],
    pub ed25519_pubkey: [u8; ED25519_PUBKEY_BYTES],
    pub sig_ed25519_pop: [u8; ED25519_SIG_BYTES],
    pub sig_mldsa87_bind: [u8; MLDSA87_SIG_BYTES],
}

impl Ed25519SubkeyBindingProofV1 {
    pub fn verify(&self, mldsa87_pubkey: &[u8; MLDSA87_PUBKEY_BYTES]) -> Result<(), CryptoError> {
        let computed_fp = sha384_bytes(mldsa87_pubkey);
        if verify_slices_are_equal(&computed_fp, &self.canonical_fp_sha384).is_err() {
            return Err(CryptoError::TargetFingerprintMismatch);
        }
        let mut pop_msg =
            Vec::with_capacity(DOMAIN_ED25519_POP.len() + SHA384_BYTES + ED25519_PUBKEY_BYTES);
        pop_msg.extend_from_slice(DOMAIN_ED25519_POP);
        pop_msg.extend_from_slice(&self.canonical_fp_sha384);
        pop_msg.extend_from_slice(&self.ed25519_pubkey);
        verify_ed25519(&self.ed25519_pubkey, &pop_msg, &self.sig_ed25519_pop)?;

        let mut bind_msg = Vec::with_capacity(
            DOMAIN_ED25519_BIND.len() + SHA384_BYTES + ED25519_PUBKEY_BYTES + ED25519_SIG_BYTES,
        );
        bind_msg.extend_from_slice(DOMAIN_ED25519_BIND);
        bind_msg.extend_from_slice(&self.canonical_fp_sha384);
        bind_msg.extend_from_slice(&self.ed25519_pubkey);
        bind_msg.extend_from_slice(&self.sig_ed25519_pop);
        verify_mldsa87(mldsa87_pubkey, &bind_msg, &self.sig_mldsa87_bind)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoError {
    KeyGeneration,
    InvalidSeedLength(usize),
    InvalidPublicKeyLength(usize),
    InvalidSignatureLength(usize),
    SigningFailed,
    VerificationFailed,
    CertificateEncoding(String),
    UnsupportedCertificateKey,
    UnsupportedProfile(u8),
    ClassicFastDisabledByPolicy,
    AlpnProfileIncompatible,
    SubkeyBindingRejected(&'static str),
    CipherSuiteDowngrade,
    TlsConfig(String),
    AlpnMismatch,
    PeerNotTrusted,
    TargetFingerprintMismatch,
    MissingPeerCertificate,
}

impl Display for CryptoError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyGeneration => write!(f, "identity key generation failed"),
            Self::InvalidSeedLength(n) => write!(f, "invalid identity seed length: {n}"),
            Self::InvalidPublicKeyLength(n) => write!(f, "invalid public key length: {n}"),
            Self::InvalidSignatureLength(n) => write!(f, "invalid signature length: {n}"),
            Self::SigningFailed => write!(f, "signature generation failed"),
            Self::VerificationFailed => write!(f, "signature verification failed"),
            Self::CertificateEncoding(m) => write!(f, "certificate error: {m}"),
            Self::UnsupportedCertificateKey => {
                write!(f, "certificate does not carry a valid ML-DSA-87 or Ed25519 SPKI")
            }
            Self::UnsupportedProfile(id) => write!(f, "unsupported crypto profile: {id}"),
            Self::ClassicFastDisabledByPolicy => {
                write!(f, "ClassicFast profile is disabled by server policy")
            }
            Self::AlpnProfileIncompatible => {
                write!(f, "ALPN namespace is incompatible with selected crypto profile")
            }
            Self::SubkeyBindingRejected(reason) => {
                write!(f, "Ed25519 subkey binding rejected: {reason}")
            }
            Self::CipherSuiteDowngrade => write!(f, "TLS 1.3 cipher suite downgrade rejected"),
            Self::TlsConfig(m) => write!(f, "TLS configuration error: {m}"),
            Self::AlpnMismatch => write!(f, "negotiated ALPN does not match profile namespace"),
            Self::PeerNotTrusted => write!(f, "peer identity is not in live trust policy"),
            Self::TargetFingerprintMismatch => {
                write!(f, "peer fingerprint does not match expected target")
            }
            Self::MissingPeerCertificate => write!(f, "peer did not present an mTLS certificate"),
        }
    }
}

impl std::error::Error for CryptoError {}

pub struct DeviceIdentity {
    seed: [u8; MLDSA87_SEED_BYTES],
    key_pair: PqdsaKeyPair,
    ed25519_key_pair: Ed25519KeyPair,
}

impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("seed", &"<redacted>")
            .field(
                "fingerprint_sha384_prefix",
                &encode_hex(&self.fingerprint_sha384()[..6]),
            )
            .finish()
    }
}

impl Drop for DeviceIdentity {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

fn derive_ed25519_seed(master_seed: &[u8; MLDSA87_SEED_BYTES]) -> [u8; ED25519_SEED_BYTES] {
    let key = hmac::Key::new(HMAC_SHA384, master_seed);
    let tag = hmac::sign(&key, DOMAIN_ED25519_SUBKEY);
    let mut out = [0_u8; ED25519_SEED_BYTES];
    out.copy_from_slice(&tag.as_ref()[..ED25519_SEED_BYTES]);
    out
}

impl DeviceIdentity {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = [0_u8; MLDSA87_SEED_BYTES];
        aws_rand::fill(&mut seed).map_err(|_| CryptoError::KeyGeneration)?;
        let res = Self::from_seed(seed);
        seed.zeroize();
        res
    }

    pub fn from_seed(seed: [u8; MLDSA87_SEED_BYTES]) -> Result<Self, CryptoError> {
        let key_pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &seed)
            .map_err(|_| CryptoError::KeyGeneration)?;
        let mut ed_seed = derive_ed25519_seed(&seed);
        let ed_res = Ed25519KeyPair::from_seed_unchecked(&ed_seed)
            .map_err(|_| CryptoError::KeyGeneration);
        ed_seed.zeroize();
        let ed25519_key_pair = ed_res?;
        Ok(Self {
            seed,
            key_pair,
            ed25519_key_pair,
        })
    }

    pub fn from_seed_slice(seed: &[u8]) -> Result<Self, CryptoError> {
        let mut arr: [u8; MLDSA87_SEED_BYTES] = seed
            .try_into()
            .map_err(|_| CryptoError::InvalidSeedLength(seed.len()))?;
        let res = Self::from_seed(arr);
        arr.zeroize();
        res
    }

    #[must_use]
    pub fn seed(&self) -> &[u8; MLDSA87_SEED_BYTES] {
        &self.seed
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        self.key_pair.public_key().as_ref()
    }

    #[must_use]
    pub fn public_key_array(&self) -> [u8; MLDSA87_PUBKEY_BYTES] {
        self.public_key_bytes()
            .try_into()
            .expect("aws-lc-rs ML-DSA-87 public key must be 2592 bytes")
    }

    #[must_use]
    pub fn ed25519_public_key_bytes(&self) -> &[u8] {
        self.ed25519_key_pair.public_key().as_ref()
    }

    #[must_use]
    pub fn ed25519_public_key_array(&self) -> [u8; ED25519_PUBKEY_BYTES] {
        self.ed25519_public_key_bytes()
            .try_into()
            .expect("Ed25519 public key must be 32 bytes")
    }

    #[must_use]
    pub fn fingerprint_sha384(&self) -> [u8; SHA384_BYTES] {
        sha384_bytes(self.public_key_bytes())
    }

    #[must_use]
    pub fn paired_peer_record(&self, include_ed25519: bool) -> PairedPeerRecord {
        if include_ed25519 {
            PairedPeerRecord::with_ed25519(self.public_key_array(), self.ed25519_public_key_array())
        } else {
            PairedPeerRecord::from_mldsa87(self.public_key_array())
        }
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut sig = vec![0_u8; MLDSA87_SIG_BYTES];
        let written = self
            .key_pair
            .sign(message, &mut sig)
            .map_err(|_| CryptoError::SigningFailed)?;
        sig.truncate(written);
        if sig.len() != MLDSA87_SIG_BYTES {
            return Err(CryptoError::InvalidSignatureLength(sig.len()));
        }
        Ok(sig)
    }

    #[must_use]
    pub fn sign_ed25519(&self, message: &[u8]) -> [u8; ED25519_SIG_BYTES] {
        let sig = self.ed25519_key_pair.sign(message);
        sig.as_ref()
            .try_into()
            .expect("Ed25519 signature must be 64 bytes")
    }

    /// Creates a dual-signature [`Ed25519SubkeyBindingProofV1`] proving possession of the
    /// derived Ed25519 subkey and endorsing it under the canonical ML-DSA-87 identity.
    pub fn build_ed25519_binding_proof(&self) -> Result<Ed25519SubkeyBindingProofV1, CryptoError> {
        let canonical_fp_sha384 = self.fingerprint_sha384();
        let ed25519_pubkey = self.ed25519_public_key_array();

        let mut pop_msg =
            Vec::with_capacity(DOMAIN_ED25519_POP.len() + SHA384_BYTES + ED25519_PUBKEY_BYTES);
        pop_msg.extend_from_slice(DOMAIN_ED25519_POP);
        pop_msg.extend_from_slice(&canonical_fp_sha384);
        pop_msg.extend_from_slice(&ed25519_pubkey);
        let sig_ed25519_pop = self.sign_ed25519(&pop_msg);

        let mut bind_msg = Vec::with_capacity(
            DOMAIN_ED25519_BIND.len() + SHA384_BYTES + ED25519_PUBKEY_BYTES + ED25519_SIG_BYTES,
        );
        bind_msg.extend_from_slice(DOMAIN_ED25519_BIND);
        bind_msg.extend_from_slice(&canonical_fp_sha384);
        bind_msg.extend_from_slice(&ed25519_pubkey);
        bind_msg.extend_from_slice(&sig_ed25519_pop);
        let sig_vec = self.sign(&bind_msg)?;
        let sig_mldsa87_bind: [u8; MLDSA87_SIG_BYTES] = sig_vec
            .try_into()
            .map_err(|v: Vec<u8>| CryptoError::InvalidSignatureLength(v.len()))?;

        Ok(Ed25519SubkeyBindingProofV1 {
            canonical_fp_sha384,
            ed25519_pubkey,
            sig_ed25519_pop,
            sig_mldsa87_bind,
        })
    }

    pub fn generate_self_signed_cert(
        &self,
        subject_alt_name: &str,
    ) -> Result<(CertificateDer<'static>, Arc<PrivateKeyDer<'static>>), CryptoError> {
        let pkcs8 = self
            .key_pair
            .to_pkcs8v1()
            .map_err(|_| CryptoError::CertificateEncoding("to_pkcs8v1 failed".to_owned()))?;
        let pkcs8_der = PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec());

        let mut params = rcgen::CertificateParams::new(vec![subject_alt_name.to_owned()])
            .map_err(|e| CryptoError::CertificateEncoding(e.to_string()))?;
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2036, 1, 1);
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, subject_alt_name);
        let cert = params
            .self_signed(&MlDsa87RcgenSigner(self))
            .map_err(|e| CryptoError::CertificateEncoding(e.to_string()))?;
        Ok((
            cert.der().clone(),
            Arc::new(PrivateKeyDer::Pkcs8(pkcs8_der)),
        ))
    }

    /// Generates an Ed25519 self-signed X.509 certificate for `HybridBalanced` and `ClassicFast`.
    pub fn generate_ed25519_self_signed_cert(
        &self,
        subject_alt_name: &str,
    ) -> Result<(CertificateDer<'static>, Arc<PrivateKeyDer<'static>>), CryptoError> {
        let mut ed_seed = derive_ed25519_seed(&self.seed);
        let mut pkcs8_bytes = Vec::with_capacity(ED25519_PKCS8_V1_PREFIX.len() + ED25519_SEED_BYTES);
        pkcs8_bytes.extend_from_slice(&ED25519_PKCS8_V1_PREFIX);
        pkcs8_bytes.extend_from_slice(&ed_seed);
        ed_seed.zeroize();
        let pkcs8_der = PrivatePkcs8KeyDer::from(pkcs8_bytes);

        let mut params = rcgen::CertificateParams::new(vec![subject_alt_name.to_owned()])
            .map_err(|e| CryptoError::CertificateEncoding(e.to_string()))?;
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = rcgen::date_time_ymd(2036, 1, 1);
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, subject_alt_name);
        let cert = params
            .self_signed(&Ed25519RcgenSigner(self))
            .map_err(|e| CryptoError::CertificateEncoding(e.to_string()))?;
        Ok((
            cert.der().clone(),
            Arc::new(PrivateKeyDer::Pkcs8(pkcs8_der)),
        ))
    }
}

struct MlDsa87RcgenSigner<'a>(&'a DeviceIdentity);

impl rcgen::PublicKeyData for MlDsa87RcgenSigner<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key_bytes()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ML_DSA_87
    }
}

impl rcgen::SigningKey for MlDsa87RcgenSigner<'_> {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.0.sign(msg).map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

struct Ed25519RcgenSigner<'a>(&'a DeviceIdentity);

impl rcgen::PublicKeyData for Ed25519RcgenSigner<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0.ed25519_public_key_bytes()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ED25519
    }
}

impl rcgen::SigningKey for Ed25519RcgenSigner<'_> {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.0.sign_ed25519(msg).to_vec())
    }
}

#[must_use]
pub fn sha384_bytes(data: &[u8]) -> [u8; SHA384_BYTES] {
    let out = digest(&SHA384, data);
    out.as_ref()
        .try_into()
        .expect("SHA-384 digest must be 48 bytes")
}

#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn verify_mldsa87(pubkey: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    if pubkey.len() != MLDSA87_PUBKEY_BYTES {
        return Err(CryptoError::InvalidPublicKeyLength(pubkey.len()));
    }
    if signature.len() != MLDSA87_SIG_BYTES {
        return Err(CryptoError::InvalidSignatureLength(signature.len()));
    }
    let pk = UnparsedPublicKey::new(&ML_DSA_87, pubkey);
    pk.verify(message, signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

pub fn verify_ed25519(pubkey: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    if pubkey.len() != ED25519_PUBKEY_BYTES {
        return Err(CryptoError::InvalidPublicKeyLength(pubkey.len()));
    }
    if signature.len() != ED25519_SIG_BYTES {
        return Err(CryptoError::InvalidSignatureLength(signature.len()));
    }
    let pk = UnparsedPublicKey::new(&ED25519, pubkey);
    pk.verify(message, signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

/// Strictly walks an X.509 DER certificate to TBS field #7 (`SubjectPublicKeyInfo`) and returns
/// `(algorithm_oid_seq_body, raw_subject_public_key_bytes)`. Immune to spoofed `Subject` fields.
fn extract_x509_spki(cert_der: &[u8]) -> Result<(&[u8], &[u8]), CryptoError> {
    let (cert_body, outer_rest) = der_read_tlv(cert_der, 0x30)?;
    if !outer_rest.is_empty() {
        return Err(CryptoError::UnsupportedCertificateKey);
    }
    let (tbs_tlv, after_tbs) = der_read_tlv_with_outer(cert_body, 0x30)?;
    let (_, after_outer_sig_alg) = der_read_tlv_with_outer(after_tbs, 0x30)?;
    let (_, cert_rest) = der_read_tlv_with_outer(after_outer_sig_alg, 0x03)?;
    if !cert_rest.is_empty() {
        return Err(CryptoError::UnsupportedCertificateKey);
    }

    let (mut tbs, tbs_outer_rest) = der_read_tlv(tbs_tlv, 0x30)?;
    if !tbs_outer_rest.is_empty() {
        return Err(CryptoError::UnsupportedCertificateKey);
    }

    // Optional [0] version
    if tbs.first().copied() == Some(0xA0) {
        let (_, rest) = der_read_tlv_with_outer(tbs, 0xA0)?;
        tbs = rest;
    }
    // 2: serialNumber, 3: signature, 4: issuer, 5: validity, 6: subject
    let (_, rest) = der_read_tlv_with_outer(tbs, 0x02)?;
    let (_, rest) = der_read_tlv_with_outer(rest, 0x30)?;
    let (_, rest) = der_read_tlv_with_outer(rest, 0x30)?;
    let (_, rest) = der_read_tlv_with_outer(rest, 0x30)?;
    let (_, rest) = der_read_tlv_with_outer(rest, 0x30)?;
    // 7: subjectPublicKeyInfo
    let (spki_tlv, _) = der_read_tlv_with_outer(rest, 0x30)?;
    let (spki_body, spki_outer_rest) = der_read_tlv(spki_tlv, 0x30)?;
    if !spki_outer_rest.is_empty() {
        return Err(CryptoError::UnsupportedCertificateKey);
    }

    let (alg_tlv, after_alg) = der_read_tlv_with_outer(spki_body, 0x30)?;
    let (alg_seq_body, alg_outer_rest) = der_read_tlv(alg_tlv, 0x30)?;
    if !alg_outer_rest.is_empty() {
        return Err(CryptoError::UnsupportedCertificateKey);
    }

    let (bit_str_body, spki_rest) = der_read_tlv(after_alg, 0x03)?;
    if !spki_rest.is_empty() || bit_str_body.is_empty() || bit_str_body[0] != 0x00 {
        return Err(CryptoError::UnsupportedCertificateKey);
    }
    Ok((alg_seq_body, &bit_str_body[1..]))
}

/// Extracts a raw 2592-byte ML-DSA-87 public key from an X.509 DER certificate's SubjectPublicKeyInfo.
pub fn extract_mldsa87_pubkey_from_cert(
    cert_der: &[u8],
) -> Result<[u8; MLDSA87_PUBKEY_BYTES], CryptoError> {
    let (alg_seq_body, raw_pk) = extract_x509_spki(cert_der)?;
    if alg_seq_body != MLDSA87_OID_TLV || raw_pk.len() != MLDSA87_PUBKEY_BYTES {
        return Err(CryptoError::UnsupportedCertificateKey);
    }
    raw_pk
        .try_into()
        .map_err(|_| CryptoError::UnsupportedCertificateKey)
}

/// Extracts a raw 32-byte Ed25519 public key strictly from an X.509 DER certificate's TBS field #7 SPKI.
pub fn extract_ed25519_pubkey_from_cert(
    cert_der: &[u8],
) -> Result<[u8; ED25519_PUBKEY_BYTES], CryptoError> {
    let (alg_seq_body, raw_pk) = extract_x509_spki(cert_der)?;
    if alg_seq_body != ED25519_OID_TLV || raw_pk.len() != ED25519_PUBKEY_BYTES {
        return Err(CryptoError::UnsupportedCertificateKey);
    }
    raw_pk
        .try_into()
        .map_err(|_| CryptoError::UnsupportedCertificateKey)
}

/// Extracts either an `ML-DSA-87` or `Ed25519` public key strictly from X.509 TBS field #7 SPKI.
pub fn extract_peer_pubkey_from_cert(cert_der: &[u8]) -> Result<PeerPublicKey, CryptoError> {
    let (alg_seq_body, raw_pk) = extract_x509_spki(cert_der)?;
    if alg_seq_body == MLDSA87_OID_TLV && raw_pk.len() == MLDSA87_PUBKEY_BYTES {
        let pk: [u8; MLDSA87_PUBKEY_BYTES] = raw_pk
            .try_into()
            .map_err(|_| CryptoError::UnsupportedCertificateKey)?;
        Ok(PeerPublicKey::MlDsa87(pk))
    } else if alg_seq_body == ED25519_OID_TLV && raw_pk.len() == ED25519_PUBKEY_BYTES {
        let pk: [u8; ED25519_PUBKEY_BYTES] = raw_pk
            .try_into()
            .map_err(|_| CryptoError::UnsupportedCertificateKey)?;
        Ok(PeerPublicKey::Ed25519(pk))
    } else {
        Err(CryptoError::UnsupportedCertificateKey)
    }
}

fn der_read_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), CryptoError> {
    if input.is_empty() || input[0] != expected_tag {
        return Err(CryptoError::UnsupportedCertificateKey);
    }
    let (len, hdr_len) = der_read_len(&input[1..])?;
    let start = 1 + hdr_len;
    let end = start
        .checked_add(len)
        .ok_or(CryptoError::UnsupportedCertificateKey)?;
    if end > input.len() {
        return Err(CryptoError::UnsupportedCertificateKey);
    }
    Ok((&input[start..end], &input[end..]))
}

fn der_read_tlv_with_outer(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), CryptoError> {
    if input.is_empty() || input[0] != expected_tag {
        return Err(CryptoError::UnsupportedCertificateKey);
    }
    let (len, hdr_len) = der_read_len(&input[1..])?;
    let end = (1 + hdr_len)
        .checked_add(len)
        .ok_or(CryptoError::UnsupportedCertificateKey)?;
    if end > input.len() {
        return Err(CryptoError::UnsupportedCertificateKey);
    }
    Ok((&input[..end], &input[end..]))
}

fn der_read_len(input: &[u8]) -> Result<(usize, usize), CryptoError> {
    if input.is_empty() {
        return Err(CryptoError::UnsupportedCertificateKey);
    }
    let first = input[0];
    if first < 0x80 {
        return Ok((usize::from(first), 1));
    }
    let num_octets = usize::from(first & 0x7F);
    if num_octets == 0 || num_octets > 4 || input.len() < 1 + num_octets {
        return Err(CryptoError::UnsupportedCertificateKey);
    }
    if input[1] == 0 {
        return Err(CryptoError::UnsupportedCertificateKey);
    }
    let mut len = 0_usize;
    for &b in &input[1..=num_octets] {
        len = (len << 8) | usize::from(b);
    }
    if len < 0x80 {
        return Err(CryptoError::UnsupportedCertificateKey);
    }
    Ok((len, 1 + num_octets))
}
