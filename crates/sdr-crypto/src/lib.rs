#![forbid(unsafe_code)]

pub mod identity;
pub mod profile;
pub mod session_store;

pub use identity::{
    CryptoError, DeviceIdentity, ED25519_PUBKEY_BYTES, ED25519_SEED_BYTES, ED25519_SIG_BYTES,
    Ed25519SubkeyBindingProofV1, MLDSA87_PUBKEY_BYTES, MLDSA87_SEED_BYTES, MLDSA87_SIG_BYTES,
    PairedPeerRecord, PeerPublicKey, SHA384_BYTES, encode_hex, extract_ed25519_pubkey_from_cert,
    extract_mldsa87_pubkey_from_cert, extract_peer_pubkey_from_cert, sha384_bytes, verify_ed25519,
    verify_mldsa87,
};
pub use profile::{
    AlpnProfileRoute, AlpnRoutingQuicServerConfig, AppAlpnNamespace,
    CipherSuiteEnforcingQuicClientConfig, ClassicFastPolicy, Cnsa2StrictProfile, CryptoProfile,
    CryptoProfileId, MAX_QUARANTINED_CONNECTIONS, MINISDR_NEUTRAL_SNI, MultiProfileServerOptions, NO_DOWNGRADE_X25519_MLKEM768,
    NoDowngradeX25519MlKem768, PairingWindow, PeerAuth, QuarantinePermit, SECP384R1_MLKEM1024,
    SECP384R1_MLKEM1024_GROUP, ServerTrustState, TrustPolicy, UnifiedTrustState,
    X25519_MLKEM768_GROUP, build_multi_profile_server_crypto, build_profile_client_quic_crypto,
    classic_fast_client_crypto_provider, classic_fast_server_crypto_provider,
    cnsa2_client_crypto_provider, cnsa2_crypto_provider, extract_peer_mldsa87_pubkey,
    extract_peer_pubkey_from_conn, hybrid_balanced_client_crypto_provider,
    hybrid_balanced_server_crypto_provider, quic_initial_suite,
    verify_multi_profile_client_post_handshake, verify_multi_profile_server_post_handshake,
};
pub use session_store::{
    MAX_SESSION_TICKET_AGE, PeerSessionStorePool, PinnedOnlySessionStorage,
    parse_server_session_value_leaf,
};
