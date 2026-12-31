use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::client::{ClientSessionMemoryCache, ClientSessionStore, Resumption};
use rustls::pki_types::ServerName;
use rustls::server::{ServerSessionMemoryCache, StoresServerSessions};
use rustls::{CipherSuite, NamedGroup};

use crate::identity::{
    PeerPublicKey, SHA384_BYTES, extract_peer_pubkey_from_cert,
};
use crate::profile::{CryptoProfileId, ServerTrustState, UnifiedTrustState};

/// Maximum lifetime of a TLS 1.3 resumption ticket (12 hours).
pub const MAX_SESSION_TICKET_AGE: Duration = Duration::from_secs(12 * 3600);
const MAX_PEER_SESSION_STORES: usize = 192;

/// Structured parser for rustls `ServerSessionValue` binary encoding (`rustls-0.23.47/src/msgs/persist.rs:386`):
/// `has_sni(u8) [sni_u8_len + bytes] -> version(u16=0x0304) -> cipher_suite(u16) -> master_secret(u8_len + bytes)
/// -> extended_ms(u8) -> has_cert_chain(u8=1) -> cert_chain(u24 total -> u24 leaf_len -> leaf_der)`.
/// Extracts `(cipher_suite, leaf_cert_der)` without any raw byte-window scanning, completely immune
/// to spoofed X.509 `Subject` OID injection`).
pub fn parse_server_session_value_leaf(value: &[u8]) -> Option<(CipherSuite, &[u8])> {
    let mut off = 0_usize;
    let take_u8 = |buf: &[u8], o: &mut usize| -> Option<u8> {
        let b = *buf.get(*o)?;
        *o += 1;
        Some(b)
    };
    let take_u16 = |buf: &[u8], o: &mut usize| -> Option<u16> {
        let s = buf.get(*o..*o + 2)?;
        *o += 2;
        Some(u16::from_be_bytes([s[0], s[1]]))
    };
    let take_u24 = |buf: &[u8], o: &mut usize| -> Option<usize> {
        let s = buf.get(*o..*o + 3)?;
        *o += 3;
        Some(((s[0] as usize) << 16) | ((s[1] as usize) << 8) | (s[2] as usize))
    };

    // 1. Optional SNI (u8 flag + PayloadU8)
    let has_sni = take_u8(value, &mut off)?;
    if has_sni == 1 {
        let sni_len = usize::from(take_u8(value, &mut off)?);
        if off + sni_len > value.len() {
            return None;
        }
        off += sni_len;
    } else if has_sni != 0 {
        return None;
    }

    // 2. ProtocolVersion must be TLS 1.3 (0x0304)
    let version = take_u16(value, &mut off)?;
    if version != 0x0304 {
        return None;
    }

    // 3. CipherSuite (u16 BE)
    let cs_raw = take_u16(value, &mut off)?;
    let cipher_suite = CipherSuite::from(cs_raw);

    // 4. master_secret (PayloadU8)
    let ms_len = usize::from(take_u8(value, &mut off)?);
    if off + ms_len > value.len() {
        return None;
    }
    off += ms_len;

    // 5. extended_ms (u8)
    let ems = take_u8(value, &mut off)?;
    if ems > 1 {
        return None;
    }

    // 6. has_client_cert_chain must be 1 (mandatory mTLS)
    let has_ccert = take_u8(value, &mut off)?;
    if has_ccert != 1 {
        return None;
    }

    // 7. CertificateChain: u24 total_len -> u24 leaf_len -> leaf_der
    let chain_len = take_u24(value, &mut off)?;
    if chain_len < 3 || off + chain_len > value.len() {
        return None;
    }
    let chain_end = off + chain_len;
    let leaf_len = take_u24(value, &mut off)?;
    if leaf_len == 0 || off + leaf_len > chain_end {
        return None;
    }
    let leaf_der = &value[off..off + leaf_len];
    Some((cipher_suite, leaf_der))
}

#[derive(Clone, Debug)]
enum SessionTrustBackend {
    None,
    LegacyServer(Arc<Mutex<ServerTrustState>>),
    Unified(Arc<Mutex<UnifiedTrustState>>),
}

/// Server-side TLS 1.3 1-RTT session store enforcing:
/// 1. 12-hour ticket rotation;
/// 2. Structured `ServerSessionValue` cipher suite lock (`0x1302` for Cnsa2Strict, `0x1303` for HybridBalanced/ClassicFast);
/// 3. Strict X.509 TBS field #7 SPKI extraction checked live against `ServerTrustState` or `UnifiedTrustState`.
#[derive(Debug)]
pub struct PinnedOnlySessionStorage {
    inner: Arc<dyn StoresServerSessions>,
    trust: SessionTrustBackend,
    expected_suite: Option<CipherSuite>,
    issued_at: Mutex<HashMap<Vec<u8>, Instant>>,
    max_age: Duration,
}

impl PinnedOnlySessionStorage {
    #[must_use]
    pub fn new(state: Option<Arc<Mutex<ServerTrustState>>>) -> Arc<Self> {
        Self::with_max_age(state, MAX_SESSION_TICKET_AGE)
    }

    #[must_use]
    pub fn with_max_age(
        state: Option<Arc<Mutex<ServerTrustState>>>,
        max_age: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner: ServerSessionMemoryCache::new(64),
            trust: match state {
                Some(s) => SessionTrustBackend::LegacyServer(s),
                None => SessionTrustBackend::None,
            },
            expected_suite: Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
            issued_at: Mutex::new(HashMap::new()),
            max_age,
        })
    }

    /// Creates a profile-scoped session store backed by [`UnifiedTrustState`] and locked to
    /// `expected_suite` (`TLS13_AES_256_GCM_SHA384` or `TLS13_CHACHA20_POLY1305_SHA256`).
    #[must_use]
    pub fn for_unified_profile(
        trust: Arc<Mutex<UnifiedTrustState>>,
        expected_suite: CipherSuite,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner: ServerSessionMemoryCache::new(64),
            trust: SessionTrustBackend::Unified(trust),
            expected_suite: Some(expected_suite),
            issued_at: Mutex::new(HashMap::new()),
            max_age: MAX_SESSION_TICKET_AGE,
        })
    }

    pub fn is_session_still_pinned(&self, value: &[u8]) -> bool {
        let Some((suite, leaf_der)) = parse_server_session_value_leaf(value) else {
            return false;
        };
        if let Some(expected) = self.expected_suite
            && suite != expected
        {
            return false;
        }
        let Ok(peer_pk) = extract_peer_pubkey_from_cert(leaf_der) else {
            return false;
        };
        match &self.trust {
            SessionTrustBackend::None => true,
            SessionTrustBackend::LegacyServer(state) => match peer_pk {
                PeerPublicKey::MlDsa87(pk) => state
                    .lock()
                    .is_ok_and(|g| g.pinned_pubkeys.iter().any(|k| k == &pk)),
                PeerPublicKey::Ed25519(_) => false,
            },
            SessionTrustBackend::Unified(state) => state.lock().is_ok_and(|g| match peer_pk {
                PeerPublicKey::MlDsa87(pk) => g.find_by_mldsa87(&pk).is_some(),
                PeerPublicKey::Ed25519(pk) => g.find_by_ed25519(&pk).is_some(),
            }),
        }
    }

    fn is_ticket_fresh(&self, key: &[u8], remove_entry: bool) -> bool {
        let Ok(mut map) = self.issued_at.lock() else {
            return false;
        };
        let issued = if remove_entry {
            map.remove(key)
        } else {
            map.get(key).copied()
        };
        let Some(ts) = issued else {
            return false;
        };
        if ts.elapsed() >= self.max_age {
            if !remove_entry {
                map.remove(key);
            }
            return false;
        }
        true
    }
}

impl StoresServerSessions for PinnedOnlySessionStorage {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        if !self.is_session_still_pinned(&value) {
            return false;
        }
        let now = Instant::now();
        if let Ok(mut map) = self.issued_at.lock() {
            if map.len() >= 128 {
                let max_age = self.max_age;
                map.retain(|_, ts| now.saturating_duration_since(*ts) < max_age);
            }
            while map.len() >= 128 {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, ts)| **ts)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                } else {
                    break;
                }
            }
            map.insert(key.clone(), now);
        } else {
            return false;
        }
        self.inner.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        if !self.is_ticket_fresh(key, false) {
            let _ = self.inner.take(key);
            return None;
        }
        let val = self.inner.get(key)?;
        if !self.is_session_still_pinned(&val) {
            let _ = self.inner.take(key);
            if let Ok(mut map) = self.issued_at.lock() {
                map.remove(key);
            }
            return None;
        }
        Some(val)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        let fresh = self.is_ticket_fresh(key, true);
        let val = self.inner.take(key)?;
        if !fresh || !self.is_session_still_pinned(&val) {
            return None;
        }
        Some(val)
    }

    fn can_cache(&self) -> bool {
        self.inner.can_cache()
    }
}

#[derive(Debug)]
struct IsolatedPeerSessionStore {
    inner: ClientSessionMemoryCache,
    tickets_stored: Arc<AtomicU64>,
    tickets_taken: Arc<AtomicU64>,
}

impl ClientSessionStore for IsolatedPeerSessionStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        self.inner.set_kx_hint(server_name, group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.inner.kx_hint(server_name)
    }

    fn set_tls12_session(
        &self,
        _server_name: ServerName<'static>,
        _value: rustls::client::Tls12ClientSessionValue,
    ) {
    }

    fn tls12_session(
        &self,
        _server_name: &ServerName<'_>,
    ) -> Option<rustls::client::Tls12ClientSessionValue> {
        None
    }

    fn remove_tls12_session(&self, _server_name: &ServerName<'_>) {}

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.tickets_stored.fetch_add(1, Ordering::Relaxed);
        self.inner.insert_tls13_ticket(server_name, value);
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        let out = self.inner.take_tls13_ticket(server_name);
        if out.is_some() {
            self.tickets_taken.fetch_add(1, Ordering::Relaxed);
        }
        out
    }
}

type PeerStoreMap = HashMap<([u8; SHA384_BYTES], CryptoProfileId), Arc<dyn ClientSessionStore>>;

/// Process-local in-memory pool of per-`(canonical_fp_sha384, CryptoProfileId)` isolated 1-RTT
/// TLS 1.3 session caches`). `purge_peer(&fp)` atomically clears all 3 profiles.
#[derive(Clone, Default)]
pub struct PeerSessionStorePool {
    stores: Arc<Mutex<PeerStoreMap>>,
    tickets_stored: Arc<AtomicU64>,
    tickets_taken: Arc<AtomicU64>,
}

impl PeerSessionStorePool {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn resumption_for_peer(&self, peer_fp_sha384: &[u8; SHA384_BYTES]) -> Resumption {
        self.resumption_for_peer_profile(peer_fp_sha384, CryptoProfileId::Cnsa2Strict)
    }

    #[must_use]
    pub fn resumption_for_peer_profile(
        &self,
        peer_fp_sha384: &[u8; SHA384_BYTES],
        profile_id: CryptoProfileId,
    ) -> Resumption {
        let store = self.store_for_peer_profile(peer_fp_sha384, profile_id);
        Resumption::store(store)
    }

    #[must_use]
    pub fn store_for_peer(&self, peer_fp_sha384: &[u8; SHA384_BYTES]) -> Arc<dyn ClientSessionStore> {
        self.store_for_peer_profile(peer_fp_sha384, CryptoProfileId::Cnsa2Strict)
    }

    #[must_use]
    pub fn store_for_peer_profile(
        &self,
        peer_fp_sha384: &[u8; SHA384_BYTES],
        profile_id: CryptoProfileId,
    ) -> Arc<dyn ClientSessionStore> {
        let key = (*peer_fp_sha384, profile_id);
        let mut guard = self.stores.lock().expect("session store pool lock");
        if let Some(existing) = guard.get(&key) {
            return Arc::clone(existing);
        }
        if guard.len() >= MAX_PEER_SESSION_STORES
            && let Some(first_key) = guard.keys().next().copied()
        {
            guard.remove(&first_key);
        }
        let store: Arc<dyn ClientSessionStore> = Arc::new(IsolatedPeerSessionStore {
            inner: ClientSessionMemoryCache::new(4),
            tickets_stored: Arc::clone(&self.tickets_stored),
            tickets_taken: Arc::clone(&self.tickets_taken),
        });
        guard.insert(key, Arc::clone(&store));
        store
    }

    /// Atomically purges all TLS 1.3 tickets across ALL three `CryptoProfileId` tiers for `peer_fp_sha384`.
    pub fn purge_peer(&self, peer_fp_sha384: &[u8; SHA384_BYTES]) {
        if let Ok(mut guard) = self.stores.lock() {
            guard.retain(|(fp, _), _| fp != peer_fp_sha384);
        }
    }

    pub fn evict_peer(&self, peer_fp_sha384: &[u8; SHA384_BYTES]) {
        self.purge_peer(peer_fp_sha384);
    }

    pub fn clear_all(&self) {
        if let Ok(mut guard) = self.stores.lock() {
            guard.clear();
        }
    }

    #[must_use]
    pub fn tickets_stored(&self) -> u64 {
        self.tickets_stored.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn tickets_taken(&self) -> u64 {
        self.tickets_taken.load(Ordering::Relaxed)
    }
}
