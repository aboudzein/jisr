//! `AES-256-GCM` token sealing, envelope key wrapping, and bounded `LRU` `DEK` caching.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use opensecond_connector_core::{BoxFuture, Timestamp};
use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::error::OAuthError;

const ENVELOPE_VERSION_V1: u16 = 1;
const NONCE_LEN: usize = 12;

/// Clock source used by `opensecond-connector-oauth` for token expiry and `LRU` `DEK` cache `TTL`.
pub trait OAuthClock: Send + Sync + fmt::Debug {
    /// Returns the current `UTC` timestamp.
    fn now(&self) -> Timestamp;
}

/// Production [`OAuthClock`] delegating to wall-clock `Timestamp::now()`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemOAuthClock;

impl OAuthClock for SystemOAuthClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}

/// Deterministic thread-safe [`OAuthClock`] for tests and simulations.
#[derive(Debug)]
pub struct ManualOAuthClock {
    unix_secs: AtomicI64,
}

impl ManualOAuthClock {
    /// Initializes the clock at `initial`.
    pub const fn new(initial: Timestamp) -> Self {
        Self {
            unix_secs: AtomicI64::new(initial.unix_secs()),
        }
    }

    /// Advances the clock forward by `secs` seconds.
    pub fn advance_secs(&self, secs: i64) -> Timestamp {
        let prev = self.unix_secs.fetch_add(secs, Ordering::SeqCst);
        Timestamp::from_unix_secs(prev.saturating_add(secs))
    }

    /// Sets the clock directly to `ts`.
    pub fn set(&self, ts: Timestamp) {
        self.unix_secs.store(ts.unix_secs(), Ordering::SeqCst);
    }
}

impl OAuthClock for ManualOAuthClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_secs(self.unix_secs.load(Ordering::SeqCst))
    }
}

/// Encrypted credential payload stored inside [`crate::StoredOAuthRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedEnvelope {
    /// Format version (currently `1`).
    pub version: u16,
    /// Optional key identifier or external `KMS` key `ARN` for rotation/auditing.
    pub key_id: Option<String>,
    /// Provider-wrapped `DEK` bytes when envelope encryption is used (`None` for direct key).
    #[serde(default, with = "opt_bytes_b64")]
    pub encrypted_data_key: Option<Vec<u8>>,
    /// 12-byte `AES-256-GCM` nonce.
    #[serde(with = "bytes_b64")]
    pub nonce: Vec<u8>,
    /// Authenticated `AES-256-GCM` ciphertext and 16-byte authentication tag.
    #[serde(with = "bytes_b64")]
    pub ciphertext: Vec<u8>,
}

/// Port encrypting and authenticating `OAuth` tokens with associated data (`AAD`).
pub trait SecretCipher: Send + Sync {
    /// Seals `plaintext` bound to authenticated context `aad`.
    fn seal<'a>(
        &'a self,
        aad: &'a str,
        plaintext: &'a [u8],
    ) -> BoxFuture<'a, Result<SealedEnvelope, OAuthError>>;

    /// Opens and authenticates `envelope` against context `aad`.
    fn open<'a>(
        &'a self,
        aad: &'a str,
        envelope: &'a SealedEnvelope,
    ) -> BoxFuture<'a, Result<Zeroizing<Vec<u8>>, OAuthError>>;
}

impl<T: SecretCipher + ?Sized> SecretCipher for Arc<T> {
    fn seal<'a>(
        &'a self,
        aad: &'a str,
        plaintext: &'a [u8],
    ) -> BoxFuture<'a, Result<SealedEnvelope, OAuthError>> {
        (**self).seal(aad, plaintext)
    }

    fn open<'a>(
        &'a self,
        aad: &'a str,
        envelope: &'a SealedEnvelope,
    ) -> BoxFuture<'a, Result<Zeroizing<Vec<u8>>, OAuthError>> {
        (**self).open(aad, envelope)
    }
}

/// Direct 256-bit `AES-256-GCM` cipher suitable for local development and deterministic tests.
#[derive(Clone)]
pub struct LocalAesGcmCipher {
    key_id: Option<String>,
    key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for LocalAesGcmCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalAesGcmCipher")
            .field("key_id", &self.key_id)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl LocalAesGcmCipher {
    /// Creates a cipher backed by a 32-byte `AES-256-GCM` key.
    pub fn from_key(key: [u8; 32]) -> Self {
        Self {
            key_id: None,
            key: Zeroizing::new(key),
        }
    }

    /// Creates a cipher by decoding a `Base64` 32-byte key.
    ///
    /// # Errors
    ///
    /// Returns [`OAuthError::Cipher`] if `b64` is invalid `Base64` or does not decode to 32 bytes.
    pub fn from_base64_key(b64: &str) -> Result<Self, OAuthError> {
        let bytes = Zeroizing::new(
            STANDARD
                .decode(b64.trim())
                .map_err(|err| OAuthError::Cipher(format!("invalid base64 key: {err}")))?,
        );
        let key: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| OAuthError::Cipher("expected 32-byte AES-256 key".to_owned()))?;
        Ok(Self::from_key(key))
    }

    /// Attaches an optional key identifier recorded in sealed envelopes.
    #[must_use]
    pub fn with_key_id(mut self, key_id: impl Into<String>) -> Self {
        self.key_id = Some(key_id.into());
        self
    }

    fn seal_sync(&self, aad: &str, plaintext: &[u8]) -> Result<SealedEnvelope, OAuthError> {
        let (nonce, ciphertext) = encrypt_with_key(&self.key, aad, plaintext)?;
        Ok(SealedEnvelope {
            version: ENVELOPE_VERSION_V1,
            key_id: self.key_id.clone(),
            encrypted_data_key: None,
            nonce,
            ciphertext,
        })
    }

    fn open_sync(
        &self,
        aad: &str,
        envelope: &SealedEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, OAuthError> {
        if envelope.version != ENVELOPE_VERSION_V1 {
            return Err(OAuthError::Cipher(format!(
                "unsupported envelope version {}",
                envelope.version
            )));
        }
        if envelope.encrypted_data_key.is_some() {
            return Err(OAuthError::Cipher(
                "local cipher cannot open envelope with wrapped data key".to_owned(),
            ));
        }
        decrypt_with_key(&self.key, aad, &envelope.nonce, &envelope.ciphertext)
    }
}

impl SecretCipher for LocalAesGcmCipher {
    fn seal<'a>(
        &'a self,
        aad: &'a str,
        plaintext: &'a [u8],
    ) -> BoxFuture<'a, Result<SealedEnvelope, OAuthError>> {
        Box::pin(std::future::ready(self.seal_sync(aad, plaintext)))
    }

    fn open<'a>(
        &'a self,
        aad: &'a str,
        envelope: &'a SealedEnvelope,
    ) -> BoxFuture<'a, Result<Zeroizing<Vec<u8>>, OAuthError>> {
        Box::pin(std::future::ready(self.open_sync(aad, envelope)))
    }
}

/// Pair of plaintext and provider-wrapped data encryption key returned by [`KeyWrappingProvider`].
pub struct GeneratedDataKey {
    /// Optional provider key identifier or `ARN`.
    pub key_id: Option<String>,
    /// Plaintext 32-byte `AES-256` data key (redacted in `Debug` and zeroized on drop).
    pub plaintext_key: Zeroizing<[u8; 32]>,
    /// Opaque ciphertext copy wrapped by the external `KMS` / key-wrapping service.
    pub encrypted_key: Vec<u8>,
}

impl fmt::Debug for GeneratedDataKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedDataKey")
            .field("key_id", &self.key_id)
            .field("plaintext_key", &"[REDACTED]")
            .field("encrypted_key_len", &self.encrypted_key.len())
            .finish()
    }
}

/// External key-wrapping provider (`AWS KMS`, `GCP KMS`, `Vault`) plugged into [`EnvelopeCipher`].
pub trait KeyWrappingProvider: Send + Sync {
    /// Generates a fresh 256-bit `DEK` and returns both plaintext and wrapped copies.
    fn generate_data_key<'a>(
        &'a self,
        aad: &'a str,
    ) -> BoxFuture<'a, Result<GeneratedDataKey, OAuthError>>;

    /// Unwraps an `encrypted_key` bound to `aad`, returning the 256-bit plaintext `DEK`.
    fn decrypt_data_key<'a>(
        &'a self,
        aad: &'a str,
        encrypted_key: &'a [u8],
    ) -> BoxFuture<'a, Result<Zeroizing<[u8; 32]>, OAuthError>>;
}

/// Snapshot of [`EnvelopeCipher`] data-key cache hit/miss counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DataKeyCacheStats {
    /// Number of decrypts served directly from the `LRU` cache without hitting `KMS`.
    pub hits: u64,
    /// Number of cache misses or expired entries requiring `decrypt_data_key`.
    pub misses: u64,
    /// Current number of cached data keys.
    pub entries: usize,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CacheKey {
    aad: String,
    encrypted_key: Vec<u8>,
}

struct CachedKeyEntry {
    key: Zeroizing<[u8; 32]>,
    expires_at_utc: Timestamp,
}

struct LruKeyCache {
    max_entries: usize,
    ttl_secs: u64,
    entries: BTreeMap<CacheKey, CachedKeyEntry>,
    order: VecDeque<CacheKey>,
}

impl LruKeyCache {
    fn new(max_entries: usize, ttl_secs: u64) -> Self {
        Self {
            max_entries,
            ttl_secs,
            entries: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&mut self, key: &CacheKey, now: Timestamp) -> Option<Zeroizing<[u8; 32]>> {
        if self.max_entries == 0 || self.ttl_secs == 0 {
            return None;
        }
        let expired = self
            .entries
            .get(key)
            .is_some_and(|entry| entry.expires_at_utc.is_expired_at(now));
        if expired {
            self.entries.remove(key);
            self.order.retain(|item| item != key);
            return None;
        }
        let found = self.entries.get(key).map(|entry| entry.key.clone())?;
        self.order.retain(|item| item != key);
        self.order.push_back(key.clone());
        Some(found)
    }

    fn insert(&mut self, key: CacheKey, dek: Zeroizing<[u8; 32]>, now: Timestamp) {
        if self.max_entries == 0 || self.ttl_secs == 0 {
            return;
        }
        let ttl = i64::try_from(self.ttl_secs).unwrap_or(i64::MAX);
        let entry = CachedKeyEntry {
            key: dek,
            expires_at_utc: now.plus_secs(ttl),
        };
        if self.entries.contains_key(&key) {
            self.order.retain(|item| item != &key);
        } else {
            while self.entries.len() >= self.max_entries {
                if let Some(evicted) = self.order.pop_front() {
                    self.entries.remove(&evicted);
                } else {
                    break;
                }
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, entry);
    }
}

/// Envelope cipher pairing [`KeyWrappingProvider`] with an in-memory bounded `LRU` `DEK` cache.
///
/// Defaults match production recommendations (`1_000` cached entries, `3_600` second `TTL`),
/// with `Zeroizing<[u8; 32]>` zeroing keys upon eviction or expiry.
pub struct EnvelopeCipher<K> {
    provider: Arc<K>,
    cache: Mutex<LruKeyCache>,
    clock: Arc<dyn OAuthClock>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl<K> fmt::Debug for EnvelopeCipher<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stats = self.cache_stats();
        f.debug_struct("EnvelopeCipher")
            .field("cache_entries", &stats.entries)
            .field("hits", &stats.hits)
            .field("misses", &stats.misses)
            .finish_non_exhaustive()
    }
}

impl<K> EnvelopeCipher<K> {
    /// Returns a snapshot of `DEK` cache hits, misses, and current resident count.
    pub fn cache_stats(&self) -> DataKeyCacheStats {
        let guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        DataKeyCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            entries: guard.entries.len(),
        }
    }
}

impl<K> EnvelopeCipher<K>
where
    K: KeyWrappingProvider,
{
    /// Constructs an [`EnvelopeCipher`] with default cache bounds (`1_000` entries, `1h` `TTL`).
    pub fn new(provider: Arc<K>) -> Self {
        Self::with_cache_limits(provider, 1_000, 3_600)
    }

    /// Constructs an [`EnvelopeCipher`] with explicit `max_entries` and `ttl_secs`.
    pub fn with_cache_limits(provider: Arc<K>, max_entries: usize, ttl_secs: u64) -> Self {
        Self {
            provider,
            cache: Mutex::new(LruKeyCache::new(max_entries, ttl_secs)),
            clock: Arc::new(SystemOAuthClock),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Replaces the clock used for cache `TTL` expiry checks.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn OAuthClock>) -> Self {
        self.clock = clock;
        self
    }
}

impl<K> SecretCipher for EnvelopeCipher<K>
where
    K: KeyWrappingProvider + 'static,
{
    fn seal<'a>(
        &'a self,
        aad: &'a str,
        plaintext: &'a [u8],
    ) -> BoxFuture<'a, Result<SealedEnvelope, OAuthError>> {
        Box::pin(async move {
            let generated = self.provider.generate_data_key(aad).await?;
            let (nonce, ciphertext) = encrypt_with_key(&generated.plaintext_key, aad, plaintext)?;
            let now = self.clock.now();
            {
                let mut guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
                guard.insert(
                    CacheKey {
                        aad: aad.to_owned(),
                        encrypted_key: generated.encrypted_key.clone(),
                    },
                    generated.plaintext_key,
                    now,
                );
            }
            Ok(SealedEnvelope {
                version: ENVELOPE_VERSION_V1,
                key_id: generated.key_id,
                encrypted_data_key: Some(generated.encrypted_key),
                nonce,
                ciphertext,
            })
        })
    }

    fn open<'a>(
        &'a self,
        aad: &'a str,
        envelope: &'a SealedEnvelope,
    ) -> BoxFuture<'a, Result<Zeroizing<Vec<u8>>, OAuthError>> {
        Box::pin(async move {
            if envelope.version != ENVELOPE_VERSION_V1 {
                return Err(OAuthError::Cipher(format!(
                    "unsupported envelope version {}",
                    envelope.version
                )));
            }
            let Some(encrypted_key) = envelope.encrypted_data_key.as_ref() else {
                return Err(OAuthError::Cipher(
                    "envelope is missing encrypted_data_key".to_owned(),
                ));
            };
            let cache_key = CacheKey {
                aad: aad.to_owned(),
                encrypted_key: encrypted_key.clone(),
            };
            let now = self.clock.now();
            let cached = {
                let mut guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
                guard.get(&cache_key, now)
            };

            if let Some(hit) = cached {
                self.hits.fetch_add(1, Ordering::Relaxed);
                decrypt_with_key(&hit, aad, &envelope.nonce, &envelope.ciphertext)
            } else {
                self.misses.fetch_add(1, Ordering::Relaxed);
                let fresh = self.provider.decrypt_data_key(aad, encrypted_key).await?;
                let plaintext =
                    decrypt_with_key(&fresh, aad, &envelope.nonce, &envelope.ciphertext)?;
                let mut guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
                guard.insert(cache_key, fresh, now);
                Ok(plaintext)
            }
        })
    }
}

fn encrypt_with_key(
    key_bytes: &[u8; 32],
    aad: &str,
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), OAuthError> {
    let mut nonce_bytes = [0_u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key_bytes));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| OAuthError::Cipher("AES-256-GCM encryption failed".to_owned()))?;
    Ok((nonce_bytes.to_vec(), ciphertext))
}

fn decrypt_with_key(
    key_bytes: &[u8; 32],
    aad: &str,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, OAuthError> {
    if nonce.len() != NONCE_LEN {
        return Err(OAuthError::Cipher(format!(
            "invalid AES-256-GCM nonce length {}",
            nonce.len()
        )));
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key_bytes));
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| {
            OAuthError::Cipher("AES-256-GCM authentication failed (wrong key or AAD)".to_owned())
        })?;
    Ok(Zeroizing::new(plaintext))
}

mod bytes_b64 {
    use super::*;

    pub(super) fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        STANDARD.decode(raw).map_err(serde::de::Error::custom)
    }
}

#[expect(clippy::ref_option)]
mod opt_bytes_b64 {
    use super::*;

    pub(super) fn serialize<S>(value: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => serializer.serialize_some(&STANDARD.encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        opt.map(|raw| STANDARD.decode(raw).map_err(serde::de::Error::custom))
            .transpose()
    }
}
