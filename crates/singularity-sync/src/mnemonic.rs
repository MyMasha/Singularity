//! BIP-39-style 24-word (256-bit entropy + SHA-256 checksum) mnemonic generator/validator,
//! Brave Sync v2-style daily rotating 25th anti-replay word, and RFC 5869 HKDF-SHA256
//! domain-separated key hierarchy.

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Number of permanent seed words (24 × 11 bits = 264 bits = 256-bit entropy + 8-bit SHA-256 checksum).
pub const PERMANENT_WORD_COUNT: usize = 24;
/// Number of words in a time-bound enrollment phrase (24 permanent + 1 daily rotating anti-replay word).
pub const ENROLLMENT_WORD_COUNT: usize = 25;

const HKDF_SALT: &[u8] = b"singularity-sync-v1-hkdf-salt";
const DOMAIN_DAILY_WORD: &[u8] = b"singularity-sync/v1/daily-25th-word";
const DOMAIN_CHAIN_ID: &[u8] = b"singularity-sync/v1/chain-id";
const DOMAIN_ED25519_IDENTITY: &[u8] = b"singularity-sync/v1/ed25519-identity";
const DOMAIN_CONTENT_KEY: &[u8] = b"singularity-sync/v1/xchacha20-content";
const DOMAIN_VAULT_SUBKEY: &[u8] = b"singularity-sync/v1/vault-subkey";
const DOMAIN_X25519_P2P: &[u8] = b"singularity-sync/v1/x25519-p2p";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MnemonicError {
    #[error("Invalid mnemonic word count: expected {expected}, got {actual}")]
    InvalidWordCount { expected: usize, actual: usize },
    #[error("Unknown word at position {index}: word is not in the Singularity 2048-word dictionary")]
    UnknownWord { index: usize, word: String },
    #[error("Mnemonic SHA-256 checksum verification failed (typo or corrupted phrase)")]
    ChecksumMismatch,
    #[error("25th daily rotating anti-replay word is expired or invalid for UTC date {utc_date}")]
    ExpiredOrInvalid25thWord { utc_date: String },
    #[error("HKDF-SHA256 output length {0} exceeds RFC 5869 maximum (8160 bytes)")]
    HkdfInvalidLength(usize),
}

/// 256-bit secret key material that is automatically zeroized from RAM when dropped
/// and redacted in `Debug` output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey32 {
    bytes: [u8; 32],
}

impl SecretKey32 {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    pub fn ct_eq_bytes(&self, other: &Self) -> bool {
        bool::from(self.bytes.ct_eq(&other.bytes))
    }
}

impl fmt::Debug for SecretKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey32([REDACTED])")
    }
}

/// Complete domain-separated key hierarchy derived from a 24-word sync mnemonic via HKDF-SHA256.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SyncMasterKeys {
    /// Public 64-char hex chain identifier safe for routing/discovery (reveals no key material).
    #[zeroize(skip)]
    pub chain_id: String,
    identity_seed: SecretKey32,
    content_encryption_key: SecretKey32,
    vault_subkey: SecretKey32,
    p2p_x25519_seed: SecretKey32,
    hkdf_prk: SecretKey32,
}

impl fmt::Debug for SyncMasterKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncMasterKeys")
            .field("chain_id", &self.chain_id)
            .field("identity_seed", &"[REDACTED]")
            .field("content_encryption_key", &"[REDACTED]")
            .field("vault_subkey", &"[REDACTED]")
            .field("p2p_x25519_seed", &"[REDACTED]")
            .finish()
    }
}

impl SyncMasterKeys {
    /// Returns the chain's Ed25519 identity signing key.
    pub fn identity_signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(self.identity_seed.as_bytes())
    }

    /// Returns the chain's Ed25519 identity verifying (public) key.
    pub fn identity_verifying_key(&self) -> VerifyingKey {
        self.identity_signing_key().verifying_key()
    }

    /// Returns the chain's Ed25519 public key encoded as lowercase hex.
    pub fn identity_pubkey_hex(&self) -> String {
        hex::encode(self.identity_verifying_key().as_bytes())
    }

    /// Returns the 256-bit XChaCha20-Poly1305 content encryption key (`ZeroizeOnDrop`).
    pub fn content_encryption_key(&self) -> &SecretKey32 {
        &self.content_encryption_key
    }

    /// Returns the domain-separated 256-bit Vault synchronization sub-key (`ZeroizeOnDrop`).
    pub fn vault_subkey(&self) -> &SecretKey32 {
        &self.vault_subkey
    }

    /// Returns the chain's static X25519 secret key for P2P peer handshakes.
    pub fn p2p_x25519_secret(&self) -> X25519StaticSecret {
        X25519StaticSecret::from(*self.p2p_x25519_seed.as_bytes())
    }

    /// Returns the chain's static X25519 public key.
    pub fn p2p_x25519_public(&self) -> X25519PublicKey {
        X25519PublicKey::from(&self.p2p_x25519_secret())
    }

    /// Derives an additional 32-byte domain-separated subkey from the HKDF PRK.
    pub fn derive_custom_subkey(&self, domain_info: &[u8]) -> SecretKey32 {
        let out = hkdf_sha256_expand_32(self.hkdf_prk.as_bytes(), domain_info);
        SecretKey32::from_bytes(*out)
    }
}

/// Wrapper around parsed mnemonic word strings that zeroizes every word on drop.
struct ZeroizingWords(Vec<String>);

impl std::ops::Deref for ZeroizingWords {
    type Target = [String];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for ZeroizingWords {
    fn drop(&mut self) {
        for word in &mut self.0 {
            word.zeroize();
        }
        self.0.clear();
    }
}

/// A validated 256-bit zero-knowledge sync mnemonic (24 permanent words + daily rotating 25th word).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SyncMnemonic {
    entropy: [u8; 32],
}

impl fmt::Debug for SyncMnemonic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SyncMnemonic([REDACTED 256-BIT ENTROPY])")
    }
}

impl SyncMnemonic {
    /// Generates a brand-new cryptographically random 256-bit mnemonic using `OsRng`.
    pub fn generate() -> Self {
        let mut entropy = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(entropy.as_mut());
        Self { entropy: *entropy }
    }

    /// Creates a mnemonic directly from raw 256-bit entropy bytes.
    pub fn from_entropy(entropy: [u8; 32]) -> Self {
        Self { entropy }
    }

    /// Exposes the raw 256-bit entropy slice (handle with care; zeroized on drop).
    pub fn entropy_bytes(&self) -> &[u8; 32] {
        &self.entropy
    }

    /// Encodes the 256-bit entropy + 8-bit SHA-256 checksum into 24 words from `WORDLIST`.
    pub fn to_24_words(&self) -> [&'static str; PERMANENT_WORD_COUNT] {
        let mut digest = Sha256::digest(self.entropy);
        let checksum_byte = digest[0];
        digest.as_mut_slice().zeroize();

        let mut bits_264 = Zeroizing::new([0u8; 33]);
        bits_264[..32].copy_from_slice(&self.entropy);
        bits_264[32] = checksum_byte;

        let mut words = [""; PERMANENT_WORD_COUNT];
        for (i, slot) in words.iter_mut().enumerate() {
            let idx = (extract_11_bits(&bits_264, i * 11) & 0x07FF) as usize;
            *slot = WORDLIST[idx];
        }
        words
    }

    /// Returns the space-separated 24-word permanent sync phrase.
    pub fn to_24_word_phrase(&self) -> String {
        self.to_24_words().join(" ")
    }

    /// Computes the Brave Sync v2-style 25th daily rotating anti-replay word for `utc_unix_secs`.
    pub fn daily_25th_word(&self, utc_unix_secs: u64) -> &'static str {
        compute_daily_25th_word(&self.entropy, utc_unix_secs)
    }

    /// Returns the 25-word time-bound enrollment phrase (24 permanent words + daily 25th word).
    pub fn to_25_word_phrase(&self, utc_unix_secs: u64) -> String {
        let mut words = [""; ENROLLMENT_WORD_COUNT];
        words[..PERMANENT_WORD_COUNT].copy_from_slice(&self.to_24_words());
        words[PERMANENT_WORD_COUNT] = self.daily_25th_word(utc_unix_secs);
        words.join(" ")
    }

    fn from_24_tokens(tokens: &[String]) -> Result<Self, MnemonicError> {
        if tokens.len() != PERMANENT_WORD_COUNT {
            return Err(MnemonicError::InvalidWordCount {
                expected: PERMANENT_WORD_COUNT,
                actual: tokens.len(),
            });
        }
        let mut bits_264 = Zeroizing::new([0u8; 33]);
        for (i, token) in tokens.iter().enumerate() {
            let idx = lookup_word_index(token).ok_or_else(|| MnemonicError::UnknownWord {
                index: i,
                word: "[REDACTED]".to_string(),
            })?;
            write_11_bits(&mut bits_264, i * 11, idx as u16);
        }

        let mut entropy = Zeroizing::new([0u8; 32]);
        entropy.copy_from_slice(&bits_264[..32]);
        let provided_checksum = bits_264[32];

        let mut digest = Sha256::digest(*entropy);
        let expected_checksum = digest[0];
        digest.as_mut_slice().zeroize();
        if !bool::from(provided_checksum.ct_eq(&expected_checksum)) {
            return Err(MnemonicError::ChecksumMismatch);
        }

        Ok(Self { entropy: *entropy })
    }

    /// Parses and validates a permanent 24-word mnemonic phrase (verifying the 8-bit SHA-256 checksum).
    pub fn from_24_words(phrase: &str) -> Result<Self, MnemonicError> {
        let count = phrase.split_whitespace().count();
        if count != PERMANENT_WORD_COUNT {
            return Err(MnemonicError::InvalidWordCount {
                expected: PERMANENT_WORD_COUNT,
                actual: count,
            });
        }
        let tokens = ZeroizingWords(
            phrase
                .split_whitespace()
                .map(|w| w.trim().to_ascii_lowercase())
                .collect(),
        );
        Self::from_24_tokens(&tokens)
    }

    /// Parses and strictly validates a 25-word enrollment phrase against `utc_unix_secs`
    /// (exact UTC calendar day match; rejects replayed phrases from earlier/future days).
    pub fn from_25_words(phrase: &str, utc_unix_secs: u64) -> Result<Self, MnemonicError> {
        Self::from_25_words_with_day_tolerance(phrase, utc_unix_secs, 0)
    }

    /// Parses and validates a 25-word enrollment phrase allowing up to `tolerance_days`
    /// (e.g., `1` for midnight UTC clock skew; `0` for strict same-day anti-replay).
    pub fn from_25_words_with_day_tolerance(
        phrase: &str,
        utc_unix_secs: u64,
        tolerance_days: u64,
    ) -> Result<Self, MnemonicError> {
        const MAX_DAY_TOLERANCE: u64 = 366;
        let count = phrase.split_whitespace().count();
        if count != ENROLLMENT_WORD_COUNT {
            return Err(MnemonicError::InvalidWordCount {
                expected: ENROLLMENT_WORD_COUNT,
                actual: count,
            });
        }
        let tokens = ZeroizingWords(
            phrase
                .split_whitespace()
                .map(|w| w.trim().to_ascii_lowercase())
                .collect(),
        );

        let mnemonic = Self::from_24_tokens(&tokens[..PERMANENT_WORD_COUNT])?;

        let provided_25th = &tokens[PERMANENT_WORD_COUNT];
        let provided_idx = lookup_word_index(provided_25th).ok_or_else(|| {
            MnemonicError::UnknownWord {
                index: PERMANENT_WORD_COUNT,
                word: "[REDACTED]".to_string(),
            }
        })? as u16;

        let effective_tolerance = tolerance_days.min(MAX_DAY_TOLERANCE);
        let today = utc_day_number(utc_unix_secs);
        let min_day = today.saturating_sub(effective_tolerance);
        let max_day = today.saturating_add(effective_tolerance);

        let mut matched = subtle::Choice::from(0u8);
        for day in min_day..=max_day {
            let expected_idx = compute_daily_25th_word_index(&mnemonic.entropy, day);
            matched |= provided_idx.ct_eq(&expected_idx);
        }

        if !bool::from(matched) {
            return Err(MnemonicError::ExpiredOrInvalid25thWord {
                utc_date: format_utc_date(utc_unix_secs),
            });
        }

        Ok(mnemonic)
    }

    /// Derives the complete domain-separated `SyncMasterKeys` hierarchy using RFC 5869 HKDF-SHA256.
    pub fn derive_master_keys(&self) -> SyncMasterKeys {
        self.derive_master_keys_with_passphrase(b"")
    }

    /// Derives `SyncMasterKeys` using RFC 5869 HKDF-SHA256 with an optional extra user passphrase.
    pub fn derive_master_keys_with_passphrase(&self, optional_passphrase: &[u8]) -> SyncMasterKeys {
        let mut salt = Zeroizing::new(Vec::with_capacity(
            HKDF_SALT.len() + 1 + optional_passphrase.len(),
        ));
        salt.extend_from_slice(HKDF_SALT);
        if !optional_passphrase.is_empty() {
            salt.push(0x00);
            salt.extend_from_slice(optional_passphrase);
        }

        let prk = Zeroizing::new(hkdf_sha256_extract(&salt, &self.entropy));
        drop(salt);

        let chain_id_bytes = hkdf_sha256_expand_32(&prk, DOMAIN_CHAIN_ID);
        let identity_seed = hkdf_sha256_expand_32(&prk, DOMAIN_ED25519_IDENTITY);
        let content_key = hkdf_sha256_expand_32(&prk, DOMAIN_CONTENT_KEY);
        let vault_subkey = hkdf_sha256_expand_32(&prk, DOMAIN_VAULT_SUBKEY);
        let x25519_seed = hkdf_sha256_expand_32(&prk, DOMAIN_X25519_P2P);

        let chain_id = hex::encode(*chain_id_bytes);

        SyncMasterKeys {
            chain_id,
            identity_seed: SecretKey32::from_bytes(*identity_seed),
            content_encryption_key: SecretKey32::from_bytes(*content_key),
            vault_subkey: SecretKey32::from_bytes(*vault_subkey),
            p2p_x25519_seed: SecretKey32::from_bytes(*x25519_seed),
            hkdf_prk: SecretKey32::from_bytes(*prk),
        }
    }
}

/// Returns the number of whole UTC days since the Unix epoch (1970-01-01).
pub fn utc_day_number(utc_unix_secs: u64) -> u64 {
    utc_unix_secs / 86_400
}

/// Formats `utc_unix_secs` as an ISO-8601 UTC date string (`YYYY-MM-DD`) in pure Rust.
pub fn format_utc_date(utc_unix_secs: u64) -> String {
    // Howard Hinnant's civil-from-days algorithm (exact for all proleptic Gregorian dates).
    let z = utc_day_number(utc_unix_secs) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}")
}

/// Infallible RFC 2104 HMAC-SHA256 with guaranteed zeroization of key blocks and intermediate digests.
fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = Zeroizing::new([0u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let mut hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
        hashed.as_mut_slice().zeroize();
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    drop(k_block);

    let mut inner = Sha256::new();
    inner.update(*ipad);
    for part in parts {
        inner.update(part);
    }
    let mut inner_hash = inner.finalize();
    drop(ipad);

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_hash);
    inner_hash.as_mut_slice().zeroize();
    drop(opad);

    let mut digest = outer.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    out
}

/// Infallible single-block RFC 5869 HKDF-Expand for 32-byte subkeys (`T(1) = HMAC(PRK, info || 0x01)`).
fn hkdf_sha256_expand_32(prk: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    hmac_sha256_parts(prk, &[info, &[1u8]])
}

/// Computes the 25th daily rotating word bound to the sync chain entropy and the UTC calendar day.
pub fn compute_daily_25th_word(entropy: &[u8; 32], utc_unix_secs: u64) -> &'static str {
    let idx = (compute_daily_25th_word_index(entropy, utc_day_number(utc_unix_secs)) & 0x07FF)
        as usize;
    WORDLIST[idx]
}

fn compute_daily_25th_word_index(entropy: &[u8; 32], utc_day: u64) -> u16 {
    let day_bytes = utc_day.to_be_bytes();
    let tag = hmac_sha256_parts(entropy, &[DOMAIN_DAILY_WORD, &day_bytes]);
    let raw = u16::from_be_bytes([tag[0], tag[1]]);
    raw & 0x07FF // 11 bits -> 0..2048
}

/// Looks up a lowercase word in the sorted 2048-word dictionary in O(log n).
pub fn lookup_word_index(word: &str) -> Option<usize> {
    WORDLIST.binary_search(&word).ok()
}

/// RFC 5869 HKDF-Extract using HMAC-SHA256.
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let effective_salt = if salt.is_empty() { &[0u8; 32][..] } else { salt };
    *hmac_sha256_parts(effective_salt, &[ikm])
}

/// RFC 5869 HKDF-Expand using HMAC-SHA256.
pub fn hkdf_sha256_expand(prk: &[u8; 32], info: &[u8], okm: &mut [u8]) -> Result<(), MnemonicError> {
    const HASH_LEN: usize = 32;
    const MAX_OUT: usize = 255 * HASH_LEN;
    if okm.len() > MAX_OUT {
        return Err(MnemonicError::HkdfInvalidLength(okm.len()));
    }
    if okm.is_empty() {
        return Ok(());
    }

    let mut prev = Zeroizing::new([0u8; HASH_LEN]);
    let mut has_prev = false;
    let mut offset = 0usize;
    let mut counter: u8 = 1;

    while offset < okm.len() {
        let counter_byte = [counter];
        let block = if has_prev {
            hmac_sha256_parts(prk, &[prev.as_ref(), info, &counter_byte])
        } else {
            hmac_sha256_parts(prk, &[info, &counter_byte])
        };
        prev.copy_from_slice(block.as_ref());
        has_prev = true;

        let take = (okm.len() - offset).min(HASH_LEN);
        okm[offset..offset + take].copy_from_slice(&prev[..take]);
        offset += take;
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

fn extract_11_bits(data: &[u8; 33], bit_offset: usize) -> u16 {
    let mut value: u16 = 0;
    for i in 0..11 {
        let pos = bit_offset + i;
        let byte = data.get(pos / 8).copied().unwrap_or(0);
        let bit = (byte >> (7 - (pos % 8))) & 1;
        value = (value << 1) | u16::from(bit);
    }
    value
}

fn write_11_bits(data: &mut [u8; 33], bit_offset: usize, value: u16) {
    for i in 0..11 {
        let pos = bit_offset + i;
        let bit = ((value >> (10 - i)) & 1) as u8;
        if bit == 1 {
            if let Some(slot) = data.get_mut(pos / 8) {
                *slot |= 1 << (7 - (pos % 8));
            }
        }
    }
}

// Built-in 2048-word deterministic English BIP-39 compatible wordlist (11 bits per word).
// Sorted strictly in ascending ASCII order to enable zero-allocation O(log n) binary search.
pub(crate) static WORDLIST: [&str; 2048] = [
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
    "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
    "acoustic", "acquire", "across", "act", "action", "actor", "actress", "actual",
    "adapt", "add", "addict", "address", "adjust", "admit", "adult", "advance",
    "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album",
    "alcohol", "alert", "alien", "all", "alley", "allow", "almost", "alone",
    "alpha", "already", "also", "alter", "always", "amateur", "amazing", "among",
    "amount", "amused", "analyst", "anchor", "ancient", "anger", "angle", "angry",
    "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
    "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april",
    "arch", "arctic", "area", "arena", "argue", "arm", "armed", "armor",
    "army", "around", "arrange", "arrest", "arrive", "arrow", "art", "artefact",
    "artist", "artwork", "ask", "aspect", "assault", "asset", "assist", "assume",
    "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
    "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado",
    "avoid", "awake", "aware", "away", "awesome", "awful", "awkward", "axis",
    "baby", "bachelor", "bacon", "badge", "bag", "balance", "balcony", "ball",
    "bamboo", "banana", "banner", "bar", "barely", "bargain", "barrel", "base",
    "basic", "basket", "battle", "beach", "bean", "beauty", "because", "become",
    "beef", "before", "begin", "behave", "behind", "believe", "below", "belt",
    "bench", "benefit", "best", "betray", "better", "between", "beyond", "bicycle",
    "bid", "bike", "bind", "biology", "bird", "birth", "bitter", "black",
    "blade", "blame", "blanket", "blast", "bleak", "bless", "blind", "blood",
    "blossom", "blouse", "blue", "blur", "blush", "board", "boat", "body",
    "boil", "bomb", "bone", "bonus", "book", "boost", "border", "boring",
    "borrow", "boss", "bottom", "bounce", "box", "boy", "bracket", "brain",
    "brand", "brass", "brave", "bread", "breeze", "brick", "bridge", "brief",
    "bright", "bring", "brisk", "broccoli", "broken", "bronze", "broom", "brother",
    "brown", "brush", "bubble", "buddy", "budget", "buffalo", "build", "bulb",
    "bulk", "bullet", "bundle", "bunker", "burden", "burger", "burst", "bus",
    "business", "busy", "butter", "buyer", "buzz", "cabbage", "cabin", "cable",
    "cactus", "cage", "cake", "call", "calm", "camera", "camp", "can",
    "canal", "cancel", "candy", "cannon", "canoe", "canvas", "canyon", "capable",
    "capital", "captain", "car", "carbon", "card", "cargo", "carpet", "carry",
    "cart", "case", "cash", "casino", "castle", "casual", "cat", "catalog",
    "catch", "category", "cattle", "caught", "cause", "caution", "cave", "ceiling",
    "celery", "cement", "census", "century", "cereal", "certain", "chair", "chalk",
    "champion", "change", "chaos", "chapter", "charge", "chase", "chat", "cheap",
    "check", "cheese", "chef", "cherry", "chest", "chicken", "chief", "child",
    "chimney", "choice", "choose", "chronic", "chuckle", "chunk", "cigar", "cinnamon",
    "circle", "citizen", "city", "civil", "claim", "clap", "clarify", "claw",
    "clay", "clean", "clerk", "clever", "click", "client", "cliff", "climb",
    "clinic", "clip", "clock", "clog", "close", "cloth", "cloud", "clown",
    "club", "clump", "cluster", "clutch", "coach", "coast", "coconut", "code",
    "coffee", "coil", "coin", "collect", "color", "column", "combine", "come",
    "comfort", "comic", "common", "company", "concert", "conduct", "confirm", "congress",
    "connect", "consider", "control", "convince", "cook", "cool", "copper", "copy",
    "coral", "core", "corn", "correct", "cost", "cotton", "couch", "country",
    "couple", "course", "cousin", "cover", "coyote", "crack", "cradle", "craft",
    "cram", "crane", "crash", "crater", "crawl", "crazy", "cream", "credit",
    "creek", "crew", "cricket", "crime", "crisp", "critic", "crop", "cross",
    "crouch", "crowd", "crucial", "cruel", "cruise", "crumble", "crunch", "crush",
    "cry", "crystal", "cube", "culture", "cup", "cupboard", "curious", "current",
    "curtain", "curve", "cushion", "custom", "cute", "cycle", "dad", "damage",
    "damp", "dance", "danger", "daring", "dash", "daughter", "dawn", "day",
    "deal", "debate", "debris", "decade", "december", "decide", "decline", "decorate",
    "decrease", "deer", "defense", "define", "defy", "degree", "delay", "deliver",
    "demand", "demise", "denial", "dentist", "deny", "depart", "depend", "deposit",
    "depth", "deputy", "derive", "describe", "desert", "design", "desk", "despair",
    "destroy", "detail", "detect", "develop", "device", "devote", "diagram", "dial",
    "diamond", "diary", "dice", "diesel", "diet", "differ", "digital", "dignity",
    "dilemma", "dinner", "dinosaur", "direct", "dirt", "disagree", "discover", "disease",
    "dish", "dismiss", "disorder", "display", "distance", "divert", "divide", "divorce",
    "dizzy", "doctor", "document", "dog", "doll", "dolphin", "domain", "donate",
    "donkey", "donor", "door", "dose", "double", "dove", "draft", "dragon",
    "drama", "drastic", "draw", "dream", "dress", "drift", "drill", "drink",
    "drip", "drive", "drop", "drum", "dry", "duck", "dumb", "dune",
    "during", "dust", "dutch", "duty", "dwarf", "dynamic", "eager", "eagle",
    "early", "earn", "earth", "easily", "east", "easy", "echo", "ecology",
    "economy", "edge", "edit", "educate", "effort", "egg", "eight", "either",
    "elbow", "elder", "electric", "elegant", "element", "elephant", "elevator", "elite",
    "else", "embark", "embody", "embrace", "emerge", "emotion", "employ", "empower",
    "empty", "enable", "enact", "end", "endless", "endorse", "enemy", "energy",
    "enforce", "engage", "engine", "enhance", "enjoy", "enlist", "enough", "enrich",
    "enroll", "ensure", "enter", "entire", "entry", "envelope", "episode", "equal",
    "equip", "era", "erase", "erode", "erosion", "error", "erupt", "escape",
    "essay", "essence", "estate", "eternal", "ethics", "evidence", "evil", "evoke",
    "evolve", "exact", "example", "excess", "exchange", "excite", "exclude", "excuse",
    "execute", "exercise", "exhaust", "exhibit", "exile", "exist", "exit", "exotic",
    "expand", "expect", "expire", "explain", "expose", "express", "extend", "extra",
    "eye", "eyebrow", "fabric", "face", "faculty", "fade", "faint", "faith",
    "fall", "false", "fame", "family", "famous", "fan", "fancy", "fantasy",
    "farm", "fashion", "fat", "fatal", "father", "fatigue", "fault", "favorite",
    "feature", "february", "federal", "fee", "feed", "feel", "female", "fence",
    "festival", "fetch", "fever", "few", "fiber", "fiction", "field", "figure",
    "file", "film", "filter", "final", "find", "fine", "finger", "finish",
    "fire", "firm", "first", "fiscal", "fish", "fit", "fitness", "fix",
    "flag", "flame", "flash", "flat", "flavor", "flee", "flight", "flip",
    "float", "flock", "floor", "flower", "fluid", "flush", "fly", "foam",
    "focus", "fog", "foil", "fold", "follow", "food", "foot", "force",
    "forest", "forget", "fork", "fortune", "forum", "forward", "fossil", "foster",
    "found", "fox", "fragile", "frame", "frequent", "fresh", "friend", "fringe",
    "frog", "front", "frost", "frown", "frozen", "fruit", "fuel", "fun",
    "funny", "furnace", "fury", "future", "gadget", "gain", "galaxy", "gallery",
    "game", "gap", "garage", "garbage", "garden", "garlic", "garment", "gas",
    "gasp", "gate", "gather", "gauge", "gaze", "general", "genius", "genre",
    "gentle", "genuine", "gesture", "ghost", "giant", "gift", "ginger", "giraffe",
    "girl", "give", "glad", "glance", "glare", "glass", "glide", "glimpse",
    "globe", "gloom", "glory", "glove", "glow", "glue", "goat", "goddess",
    "gold", "good", "goose", "gorilla", "gospel", "gossip", "govern", "gown",
    "grab", "grace", "grain", "grant", "grape", "grass", "gravity", "great",
    "green", "grid", "grief", "grit", "grocery", "group", "grow", "grunt",
    "guard", "guess", "guide", "guilt", "guitar", "gun", "gym", "habit",
    "hair", "half", "hammer", "hamster", "hand", "happy", "harbor", "hard",
    "harsh", "harvest", "hat", "have", "hawk", "hazard", "head", "health",
    "heart", "heavy", "hedgehog", "height", "hello", "helmet", "help", "hen",
    "hero", "hidden", "high", "hill", "hint", "hip", "hire", "history",
    "hobby", "hockey", "hold", "hole", "holiday", "hollow", "home", "honey",
    "hood", "hope", "horn", "horror", "horse", "hospital", "host", "hotel",
    "hour", "hover", "hub", "huge", "human", "humble", "humor", "hundred",
    "hungry", "hunt", "hurdle", "hurry", "hurt", "husband", "hybrid", "ice",
    "icon", "idea", "identify", "idle", "ignore", "ill", "illegal", "illness",
    "image", "imitate", "immense", "immune", "impact", "impose", "improve", "impulse",
    "inch", "include", "income", "increase", "index", "indicate", "indoor", "industry",
    "infant", "inflict", "inform", "inhale", "inherit", "initial", "inject", "injury",
    "inmate", "inner", "innocent", "input", "inquiry", "insane", "insect", "inside",
    "inspire", "install", "intact", "interest", "into", "invest", "invite", "involve",
    "iron", "island", "isolate", "issue", "item", "ivory", "jacket", "jaguar",
    "jar", "jazz", "jealous", "jeans", "jelly", "jewel", "job", "join",
    "joke", "journey", "joy", "judge", "juice", "jump", "jungle", "junior",
    "junk", "just", "kangaroo", "keen", "keep", "ketchup", "key", "kick",
    "kid", "kidney", "kind", "kingdom", "kiss", "kit", "kitchen", "kite",
    "kitten", "kiwi", "knee", "knife", "knock", "know", "lab", "label",
    "labor", "ladder", "lady", "lake", "lamp", "language", "laptop", "large",
    "later", "latin", "laugh", "laundry", "lava", "law", "lawn", "lawsuit",
    "layer", "lazy", "leader", "leaf", "learn", "leave", "lecture", "left",
    "leg", "legal", "legend", "leisure", "lemon", "lend", "length", "lens",
    "leopard", "lesson", "letter", "level", "liar", "liberty", "library", "license",
    "life", "lift", "light", "like", "limb", "limit", "link", "lion",
    "liquid", "list", "little", "live", "lizard", "load", "loan", "lobster",
    "local", "lock", "logic", "lonely", "long", "loop", "lottery", "loud",
    "lounge", "love", "loyal", "lucky", "luggage", "lumber", "lunar", "lunch",
    "luxury", "lyrics", "machine", "mad", "magic", "magnet", "maid", "mail",
    "main", "major", "make", "mammal", "man", "manage", "mandate", "mango",
    "mansion", "manual", "maple", "marble", "march", "margin", "marine", "market",
    "marriage", "mask", "mass", "master", "match", "material", "math", "matrix",
    "matter", "maximum", "maze", "meadow", "mean", "measure", "meat", "mechanic",
    "medal", "media", "melody", "melt", "member", "memory", "mention", "menu",
    "mercy", "merge", "merit", "merry", "mesh", "message", "metal", "method",
    "middle", "midnight", "milk", "million", "mimic", "mind", "minimum", "minor",
    "minute", "miracle", "mirror", "misery", "miss", "mistake", "mix", "mixture",
    "mobile", "model", "modify", "mom", "moment", "monitor", "monkey", "monster",
    "month", "moon", "moral", "more", "morning", "mosquito", "mother", "motion",
    "motor", "mountain", "mouse", "move", "movie", "much", "muffin", "mule",
    "multiply", "muscle", "museum", "mushroom", "music", "must", "mutual", "myself",
    "mystery", "myth", "naive", "name", "napkin", "narrow", "nasty", "nation",
    "nature", "near", "neck", "need", "negative", "neglect", "neither", "nephew",
    "nerve", "nest", "net", "network", "neutral", "never", "news", "next",
    "nice", "night", "noble", "noise", "nominee", "noodle", "normal", "north",
    "nose", "notable", "note", "nothing", "notice", "novel", "now", "nuclear",
    "number", "nurse", "nut", "oak", "obey", "object", "oblige", "obscure",
    "observe", "obtain", "obvious", "occur", "ocean", "october", "odor", "off",
    "offer", "office", "often", "oil", "okay", "old", "olive", "olympic",
    "omit", "once", "one", "onion", "online", "only", "open", "opera",
    "opinion", "oppose", "option", "orange", "orbit", "orchard", "order", "ordinary",
    "organ", "orient", "original", "orphan", "ostrich", "other", "outdoor", "outer",
    "output", "outside", "oval", "oven", "over", "own", "owner", "oxygen",
    "oyster", "ozone", "pact", "paddle", "page", "pair", "palace", "palm",
    "panda", "panel", "panic", "panther", "paper", "parade", "parent", "park",
    "parrot", "party", "pass", "patch", "path", "patient", "patrol", "pattern",
    "pause", "pave", "payment", "peace", "peanut", "pear", "peasant", "pelican",
    "pen", "penalty", "pencil", "people", "pepper", "perfect", "permit", "person",
    "pet", "phone", "photo", "phrase", "physical", "piano", "picnic", "picture",
    "piece", "pig", "pigeon", "pill", "pilot", "pink", "pioneer", "pipe",
    "pistol", "pitch", "pizza", "place", "planet", "plastic", "plate", "play",
    "please", "pledge", "pluck", "plug", "plunge", "poem", "poet", "point",
    "polar", "pole", "police", "pond", "pony", "pool", "popular", "portion",
    "position", "possible", "post", "potato", "pottery", "pouch", "pound", "pour",
    "powder", "power", "practice", "praise", "predict", "prefer", "prepare", "present",
    "pretty", "prevent", "price", "pride", "primary", "prime", "principle", "print",
    "prior", "prison", "private", "prize", "problem", "process", "produce", "profit",
    "program", "project", "promote", "proof", "property", "prosper", "protect", "proud",
    "provide", "public", "pudding", "pull", "pulp", "pulse", "pumpkin", "punch",
    "pupil", "puppy", "purchase", "purity", "purpose", "purse", "push", "put",
    "puzzle", "pyramid", "quality", "quantum", "quarter", "question", "quick", "quit",
    "quiz", "quote", "rabbit", "raccoon", "race", "rack", "radar", "radio",
    "rail", "rain", "raise", "rally", "ramp", "ranch", "random", "range",
    "rapid", "rare", "rate", "rather", "raven", "raw", "razor", "ready",
    "real", "reason", "rebel", "rebuild", "recall", "receive", "recipe", "record",
    "recycle", "reduce", "reflect", "reform", "refuse", "region", "regret", "regular",
    "reject", "relax", "release", "relief", "rely", "remain", "remember", "remind",
    "remove", "render", "renew", "rent", "reopen", "repair", "repeat", "replace",
    "report", "require", "rescue", "resemble", "resist", "resource", "response", "result",
    "retire", "retreat", "return", "reunion", "reveal", "review", "reward", "rhythm",
    "rib", "ribbon", "rice", "rich", "ride", "ridge", "rifle", "right",
    "rigid", "ring", "riot", "ripple", "risk", "ritual", "rival", "river",
    "road", "roast", "robot", "robust", "rocket", "romance", "roof", "rookie",
    "room", "rose", "rotate", "rough", "round", "route", "royal", "rubber",
    "rude", "rug", "rule", "run", "runway", "rural", "sad", "saddle",
    "sadness", "safe", "sail", "salad", "salmon", "salon", "salt", "salute",
    "same", "sample", "sand", "satisfy", "satoshi", "sauce", "sausage", "save",
    "say", "scale", "scan", "scare", "scatter", "scene", "scheme", "school",
    "science", "scissors", "scorpion", "scout", "scrap", "screen", "script", "scrub",
    "sea", "search", "season", "seat", "second", "secret", "section", "security",
    "seed", "seek", "segment", "select", "sell", "seminar", "senior", "sense",
    "sentence", "series", "service", "session", "settle", "setup", "seven", "shadow",
    "shaft", "shallow", "share", "shed", "shell", "sheriff", "shield", "shift",
    "shine", "ship", "shiver", "shock", "shoe", "shoot", "shop", "short",
    "shoulder", "shove", "shrimp", "shrug", "shuffle", "shy", "sibling", "sick",
    "side", "siege", "sight", "sign", "silent", "silk", "silly", "silver",
    "similar", "simple", "since", "sing", "siren", "sister", "situate", "six",
    "size", "skate", "sketch", "ski", "skill", "skin", "skirt", "skull",
    "slab", "slam", "sleep", "slender", "slice", "slide", "slight", "slim",
    "slogan", "slot", "slow", "small", "smart", "smile", "smoke", "smooth",
    "snack", "snake", "snap", "sniff", "snow", "soap", "soccer", "social",
    "sock", "soda", "soft", "solar", "soldier", "solid", "solution", "solve",
    "someone", "song", "soon", "sorry", "sort", "soul", "sound", "soup",
    "source", "south", "space", "spare", "spatial", "spawn", "speak", "special",
    "speed", "spell", "spend", "sphere", "spice", "spider", "spike", "spin",
    "spirit", "split", "spoil", "sponsor", "spoon", "sport", "spot", "spray",
    "spread", "spring", "spy", "square", "squeeze", "squirrel", "stable", "stadium",
    "staff", "stage", "stairs", "stamp", "stand", "start", "state", "stay",
    "steak", "steel", "stem", "step", "stereo", "stick", "still", "sting",
    "stock", "stomach", "stone", "stool", "story", "stove", "strategy", "street",
    "strike", "strong", "struggle", "student", "stuff", "stumble", "style", "subject",
    "submit", "subway", "success", "such", "sudden", "suffer", "sugar", "suggest",
    "suit", "summer", "sun", "sunny", "sunset", "super", "supply", "supreme",
    "sure", "surface", "surge", "surprise", "surround", "survey", "suspect", "sustain",
    "swallow", "swamp", "swap", "swarm", "swear", "sweat", "sweet", "swift",
    "swim", "swing", "switch", "sword", "symbol", "symptom", "syrup", "system",
    "table", "tackle", "tag", "tail", "talent", "talk", "tank", "tape",
    "target", "task", "taste", "tattoo", "taxi", "teach", "team", "tell",
    "ten", "tenant", "tennis", "tent", "term", "test", "text", "thank",
    "that", "theme", "then", "theory", "there", "they", "thing", "this",
    "thought", "three", "thrive", "throw", "thumb", "thunder", "ticket", "tide",
    "tiger", "tilt", "timber", "time", "tiny", "tip", "tired", "tissue",
    "title", "toast", "tobacco", "today", "toddler", "toe", "together", "toilet",
    "token", "tomato", "tomorrow", "tone", "tongue", "tonight", "tool", "tooth",
    "top", "topic", "topple", "torch", "tornado", "tortoise", "toss", "total",
    "tourist", "toward", "tower", "town", "toy", "track", "trade", "traffic",
    "tragic", "train", "transfer", "trap", "trash", "travel", "tray", "treat",
    "tree", "trend", "trial", "tribe", "trick", "trigger", "trim", "trip",
    "trophy", "trouble", "truck", "true", "truly", "trumpet", "trust", "truth",
    "try", "tube", "tuition", "tumble", "tuna", "tunnel", "turkey", "turn",
    "turtle", "twelve", "twenty", "twice", "twin", "twist", "two", "type",
    "typical", "ugly", "umbrella", "unable", "unaware", "uncle", "uncover", "under",
    "undo", "unfair", "unfold", "unhappy", "uniform", "unique", "unit", "universe",
    "unknown", "unlock", "until", "unusual", "unveil", "update", "upgrade", "uphold",
    "upon", "upper", "upset", "urban", "urge", "usage", "use", "used",
    "useful", "useless", "usual", "utility", "vacant", "vacuum", "vague", "valid",
    "valley", "valve", "van", "vanish", "vapor", "various", "vast", "vault",
    "vehicle", "velvet", "vendor", "venture", "venue", "verb", "verify", "version",
    "very", "vessel", "veteran", "viable", "vibrant", "vicious", "victory", "video",
    "view", "village", "vintage", "violin", "virtual", "virus", "visa", "visit",
    "visual", "vital", "vivid", "vocal", "voice", "void", "volcano", "volume",
    "vote", "voyage", "wage", "wagon", "wait", "walk", "wall", "walnut",
    "want", "warfare", "warm", "warrior", "wash", "wasp", "waste", "water",
    "wave", "way", "wealth", "weapon", "wear", "weather", "web", "wedding",
    "weekend", "weird", "welcome", "west", "wet", "whale", "what", "wheat",
    "wheel", "when", "where", "whip", "whisper", "wide", "width", "wife",
    "wild", "will", "win", "window", "wine", "wing", "wink", "winner",
    "winter", "wire", "wisdom", "wise", "wish", "witness", "wolf", "woman",
    "wonder", "wood", "wool", "word", "work", "world", "worry", "worth",
    "wrap", "wreck", "wrestle", "wrist", "write", "wrong", "yard", "year",
    "yellow", "you", "young", "youth", "zebra", "zero", "zone", "zoo",
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn wordlist_is_exact_2048_unique_and_sorted() {
        assert_eq!(WORDLIST.len(), 2048);
        let unique: HashSet<&str> = WORDLIST.iter().copied().collect();
        assert_eq!(unique.len(), 2048);
        for pair in WORDLIST.windows(2) {
            assert!(pair[0] < pair[1], "Wordlist not strictly sorted: {} >= {}", pair[0], pair[1]);
        }
    }

    #[test]
    fn mnemonic_24_and_25_word_roundtrip_and_anti_replay() {
        let m = SyncMnemonic::generate();
        let phrase_24 = m.to_24_word_phrase();
        assert_eq!(phrase_24.split_whitespace().count(), 24);

        let restored_24 = SyncMnemonic::from_24_words(&phrase_24).expect("Valid 24-word phrase");
        assert_eq!(restored_24.entropy_bytes(), m.entropy_bytes());

        // Day 2026-11-26 UTC (~1795651200)
        let day_1 = 1_795_651_200u64;
        assert_eq!(format_utc_date(day_1), "2026-11-26");
        let phrase_25 = m.to_25_word_phrase(day_1);
        assert_eq!(phrase_25.split_whitespace().count(), 25);

        // Same day (different hour) succeeds
        let restored_25 =
            SyncMnemonic::from_25_words(&phrase_25, day_1 + 43_200).expect("Same UTC day");
        assert_eq!(restored_25.entropy_bytes(), m.entropy_bytes());

        // Previous day or next day fails strict anti-replay check
        assert!(matches!(
            SyncMnemonic::from_25_words(&phrase_25, day_1 + 86_400),
            Err(MnemonicError::ExpiredOrInvalid25thWord { .. })
        ));
        assert!(matches!(
            SyncMnemonic::from_25_words(&phrase_25, day_1 - 86_400),
            Err(MnemonicError::ExpiredOrInvalid25thWord { .. })
        ));

        // Tolerance of 1 day accepts midnight boundary skew
        assert!(SyncMnemonic::from_25_words_with_day_tolerance(&phrase_25, day_1 + 86_400, 1).is_ok());

        // Tampering with the checksum word (word 23, flipping its LSB via `idx ^ 1`) keeps all
        // 256 entropy bits identical while changing the 8-bit SHA-256 checksum, guaranteeing a
        // deterministic `ChecksumMismatch` with zero 1/256 random checksum collision probability.
        let mut tampered: Vec<&str> = phrase_24.split_whitespace().collect();
        let last_idx = WORDLIST
            .iter()
            .position(|&w| w == tampered[23])
            .expect("valid BIP-39 word");
        tampered[23] = WORDLIST[last_idx ^ 1];
        assert!(matches!(
            SyncMnemonic::from_24_words(&tampered.join(" ")),
            Err(MnemonicError::ChecksumMismatch)
        ));
    }

    #[test]
    fn hkdf_domain_separation_produces_distinct_keys() {
        let m = SyncMnemonic::from_entropy([0x42u8; 32]);
        let k1 = m.derive_master_keys();
        let k2 = m.derive_master_keys();
        assert_eq!(k1.chain_id, k2.chain_id);
        assert_eq!(k1.chain_id.len(), 64);
        assert!(k1.content_encryption_key().ct_eq_bytes(k2.content_encryption_key()));
        assert!(k1.vault_subkey().ct_eq_bytes(k2.vault_subkey()));

        // Domain separation: content key != vault subkey != identity seed
        assert!(!k1.content_encryption_key().ct_eq_bytes(k1.vault_subkey()));
        assert_ne!(
            k1.content_encryption_key().as_bytes(),
            k1.identity_signing_key().to_bytes().as_slice()
        );

        // Passphrase changes all derived keys
        let k_pass = m.derive_master_keys_with_passphrase(b"extra-passphrase");
        assert_ne!(k1.chain_id, k_pass.chain_id);
        assert!(!k1.content_encryption_key().ct_eq_bytes(k_pass.content_encryption_key()));

        // Debug redaction check
        let dbg = format!("{k1:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&hex::encode(k1.content_encryption_key().as_bytes())));
    }

    #[test]
    fn rfc5869_hkdf_sha256_test_vectors_and_bounded_day_tolerance() {
        // RFC 5869 Appendix A.1 (Test Case 1)
        let ikm = [0x0bu8; 22];
        let salt: [u8; 13] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let prk = hkdf_sha256_extract(&salt, &ikm);
        assert_eq!(
            hex::encode(prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let mut okm = [0u8; 42];
        hkdf_sha256_expand(&prk, &info, &mut okm).unwrap();
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );

        // RFC 5869 Appendix A.2 (Test Case 2 — salt > 64-byte SHA-256 block size)
        let ikm2: Vec<u8> = (0x00u8..=0x4f).collect();
        let salt2: Vec<u8> = (0x60u8..=0xaf).collect();
        let info2: Vec<u8> = (0xb0u8..=0xff).collect();
        let prk2 = hkdf_sha256_extract(&salt2, &ikm2);
        assert_eq!(
            hex::encode(prk2),
            "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
        );
        let mut okm2 = [0u8; 82];
        hkdf_sha256_expand(&prk2, &info2, &mut okm2).unwrap();
        assert_eq!(
            hex::encode(okm2),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c\
             59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71\
             cc30c58179ec3e87c14c01d5c1f3434f1d87"
        );

        // Huge tolerance_days must terminate quickly without CPU DoS
        let m = SyncMnemonic::from_entropy([0x11u8; 32]);
        let day = 1_795_651_200u64;
        let phrase_25 = m.to_25_word_phrase(day);
        assert!(SyncMnemonic::from_25_words_with_day_tolerance(&phrase_25, day, u64::MAX).is_ok());
    }
}
