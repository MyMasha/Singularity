//! Argon2id Key Derivation (RFC 9106), HKDF-SHA256 (RFC 5869), XChaCha20-Poly1305 AEAD,
//! Multi-Slot DEK/KEK Wrapping, STREAM AEAD Attachments, and Ephemeral Singularity Send.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, AeadInPlace, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use hmac::Mac;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Debug, Error)]
pub enum VaultCryptoError {
    #[error("Invalid Argon2id parameters: {0}")]
    InvalidArgon2Params(String),
    #[error("Argon2id key derivation failed: {0}")]
    KdfFailed(String),
    #[error("XChaCha20-Poly1305 AEAD encryption failed")]
    EncryptionFailed,
    #[error("XChaCha20-Poly1305 AEAD authentication/decryption failed (wrong master password or tampered vault)")]
    DecryptionFailed,
    #[error("Invalid key length or encoding: {0}")]
    InvalidKey(String),
    #[error("Invalid recovery key format: {0}")]
    InvalidRecoveryKey(String),
    #[error("PIN slot has been permanently destroyed after reaching maximum failed attempts")]
    PinSlotDestroyed,
    #[error("Requested DEK wrapping slot was not found: {0}")]
    SlotNotFound(String),
    #[error("STREAM attachment error: {0}")]
    StreamAttachmentError(String),
    #[error("Ephemeral Singularity Send expired or view limit reached: {0}")]
    SendExpiredOrExhausted(String),
    #[error("Unsupported vault schema version: {0}")]
    UnsupportedVersion(String),
}

/// Safe bounds for untrusted `.singularity-vault` Argon2id headers (prevents OOM/CPU DoS).
pub const MIN_ARGON2_MEMORY_KIB: u32 = 4_096;
pub const MAX_ARGON2_MEMORY_KIB: u32 = 1_048_576; // 1 GiB
pub const MIN_ARGON2_ITERATIONS: u32 = 1;
pub const MAX_ARGON2_ITERATIONS: u32 = 64;
pub const MIN_ARGON2_PARALLELISM: u32 = 1;
pub const MAX_ARGON2_PARALLELISM: u32 = 16;

/// Default maximum failed attempts for PIN DEK slot before automatic slot destruction.
pub const DEFAULT_PIN_MAX_ATTEMPTS: u8 = 5;

/// Minimum Argon2id memory cost (64 MiB) required for PIN DEK slots.
pub const MIN_PIN_ARGON2_MEMORY_KIB: u32 = 65_536;
/// Minimum Argon2id iterations required for PIN DEK slots.
pub const MIN_PIN_ARGON2_ITERATIONS: u32 = 3;
/// Minimum PIN byte length required for PIN DEK slots.
pub const MIN_PIN_LENGTH_BYTES: usize = 6;

/// Standard STREAM AEAD chunk size for encrypted vault attachments (64 KiB).
pub const ATTACHMENT_CHUNK_SIZE: usize = 64 * 1024;

/// Hard upper bounds enforced during STREAM attachment unsealing to prevent memory exhaustion.
pub const MAX_ATTACHMENT_PLAINTEXT_SIZE: u64 = 64 * 1024 * 1024; // 64 MiB
pub const MAX_ATTACHMENT_CHUNK_SIZE: usize = 16 * 1024 * 1024; // 16 MiB
pub const MAX_ATTACHMENT_CHUNKS: usize = 16_384;

/// Constant-time byte slice comparison backed by `subtle::ConstantTimeEq`.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// RFC 5869 HKDF-Extract using HMAC-SHA256.
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let effective_salt: &[u8] = if salt.is_empty() { &[0u8; 32] } else { salt };
    let mut mac = crate::util::hmac_sha256_infallible(effective_salt);
    mac.update(ikm);
    let mut raw = mac.finalize().into_bytes();
    let mut prk = [0u8; 32];
    prk.copy_from_slice(&raw);
    raw.as_mut_slice().zeroize();
    prk
}

/// Infallible single-block RFC 5869 HKDF-SHA256 deriving a 32-byte key wrapped in `Zeroizing`.
fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = Zeroizing::new(hkdf_sha256_extract(salt, ikm));
    let mut mac = crate::util::hmac_sha256_infallible(prk.as_ref());
    mac.update(info);
    mac.update(&[1u8]);
    let mut raw = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&raw);
    raw.as_mut_slice().zeroize();
    out
}

/// RFC 5869 HKDF-Expand using HMAC-SHA256 (supports up to 255 * 32 = 8160 bytes).
pub fn hkdf_sha256_expand(
    prk: &[u8; 32],
    info: &[u8],
    okm: &mut [u8],
) -> Result<(), VaultCryptoError> {
    if okm.len() > 255 * 32 {
        return Err(VaultCryptoError::KdfFailed(
            "HKDF-SHA256 output length exceeds 255 * 32 bytes".into(),
        ));
    }
    if okm.is_empty() {
        return Ok(());
    }
    let base_mac = crate::util::hmac_sha256_infallible(prk);
    let mut prev = Zeroizing::new([0u8; 32]);
    let mut has_prev = false;
    let mut offset = 0usize;
    let mut counter: u8 = 1;

    while offset < okm.len() {
        let mut mac = base_mac.clone();
        if has_prev {
            mac.update(prev.as_ref());
        }
        mac.update(info);
        mac.update(&[counter]);
        let mut block = mac.finalize().into_bytes();

        prev.copy_from_slice(&block);
        block.zeroize();
        has_prev = true;

        let take = (okm.len() - offset).min(32);
        okm[offset..offset + take].copy_from_slice(&prev[..take]);

        offset += take;
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

/// One-shot RFC 5869 HKDF-SHA256 (Extract + Expand).
pub fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    okm: &mut [u8],
) -> Result<(), VaultCryptoError> {
    let prk = Zeroizing::new(hkdf_sha256_extract(salt, ikm));
    hkdf_sha256_expand(&prk, info, okm)
}

/// Argon2id tuning parameters persisted in the `.singularity-vault` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2idConfig {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Argon2idConfig {
    pub fn validate_bounds(&self) -> Result<(), VaultCryptoError> {
        if !(MIN_ARGON2_MEMORY_KIB..=MAX_ARGON2_MEMORY_KIB).contains(&self.memory_kib) {
            return Err(VaultCryptoError::InvalidArgon2Params(format!(
                "memory_kib {} out of allowed range {}..={}",
                self.memory_kib, MIN_ARGON2_MEMORY_KIB, MAX_ARGON2_MEMORY_KIB
            )));
        }
        if !(MIN_ARGON2_ITERATIONS..=MAX_ARGON2_ITERATIONS).contains(&self.iterations) {
            return Err(VaultCryptoError::InvalidArgon2Params(format!(
                "iterations {} out of allowed range {}..={}",
                self.iterations, MIN_ARGON2_ITERATIONS, MAX_ARGON2_ITERATIONS
            )));
        }
        if !(MIN_ARGON2_PARALLELISM..=MAX_ARGON2_PARALLELISM).contains(&self.parallelism) {
            return Err(VaultCryptoError::InvalidArgon2Params(format!(
                "parallelism {} out of allowed range {}..={}",
                self.parallelism, MIN_ARGON2_PARALLELISM, MAX_ARGON2_PARALLELISM
            )));
        }
        Ok(())
    }
}

impl Default for Argon2idConfig {
    fn default() -> Self {
        Self {
            memory_kib: 65_536, // Hardened Argon2id memory cost (64 MiB default; configurable up to 1 GiB)
            iterations: 3,
            parallelism: 2,
        }
    }
}

/// 256-bit derived master key that is automatically zeroized from RAM when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DerivedVaultKey {
    bytes: [u8; 32],
}

impl fmt::Debug for DerivedVaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedVaultKey([REDACTED])")
    }
}

impl DerivedVaultKey {
    /// Constructs a `DerivedVaultKey` from raw 32-byte key material.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Returns a borrowed view of the 32-byte key material.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Derives a domain-separated 256-bit subkey via HKDF-SHA256.
    pub fn derive_subkey(&self, salt: &[u8], info: &[u8]) -> Result<Self, VaultCryptoError> {
        let mut okm = Zeroizing::new([0u8; 32]);
        hkdf_sha256(salt, &self.bytes, info, okm.as_mut())?;
        Ok(Self { bytes: *okm })
    }

    /// Derives a 256-bit key from `master_password` and a 256-bit random `salt` via Argon2id v0x13.
    pub fn derive_argon2id(
        master_password: &[u8],
        salt: &[u8; 32],
        cfg: Argon2idConfig,
    ) -> Result<Self, VaultCryptoError> {
        cfg.validate_bounds()?;
        let params = Params::new(cfg.memory_kib, cfg.iterations, cfg.parallelism, Some(32))
            .map_err(|e| VaultCryptoError::InvalidArgon2Params(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut derived = Self { bytes: [0u8; 32] };
        argon2
            .hash_password_into(master_password, salt, &mut derived.bytes)
            .map_err(|e| VaultCryptoError::KdfFailed(e.to_string()))?;

        Ok(derived)
    }

    /// Encrypts `plaintext` with 192-bit nonce XChaCha20-Poly1305 and authenticated associated data (`aad`).
    pub fn encrypt_xchacha20_poly1305(
        &self,
        plaintext: &[u8],
        nonce_24: &[u8; 24],
        aad: &[u8],
    ) -> Result<Vec<u8>, VaultCryptoError> {
        aead_encrypt(&self.bytes, plaintext, nonce_24, aad)
    }

    /// Decrypts and verifies `ciphertext` with 192-bit nonce XChaCha20-Poly1305 and `aad`.
    pub fn decrypt_xchacha20_poly1305(
        &self,
        ciphertext: &[u8],
        nonce_24: &[u8; 24],
        aad: &[u8],
    ) -> Result<Vec<u8>, VaultCryptoError> {
        aead_decrypt(&self.bytes, ciphertext, nonce_24, aad)
    }

    /// Encrypts `buffer` in place (appending the 16-byte Poly1305 tag) to avoid duplicating buffers.
    pub(crate) fn encrypt_in_place(
        &self,
        buffer: &mut Vec<u8>,
        nonce_24: &[u8; 24],
        aad: &[u8],
    ) -> Result<(), VaultCryptoError> {
        aead_encrypt_in_place(&self.bytes, buffer, nonce_24, aad)
    }

    /// Decrypts and authenticates `buffer` in place (truncating the 16-byte tag) to avoid copies.
    pub(crate) fn decrypt_in_place(
        &self,
        buffer: &mut Vec<u8>,
        nonce_24: &[u8; 24],
        aad: &[u8],
    ) -> Result<(), VaultCryptoError> {
        aead_decrypt_in_place(&self.bytes, buffer, nonce_24, aad)
    }
}

fn aead_encrypt(
    key: &[u8; 32],
    plaintext: &[u8],
    nonce_24: &[u8; 24],
    aad: &[u8],
) -> Result<Vec<u8>, VaultCryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(
            XNonce::from_slice(nonce_24),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultCryptoError::EncryptionFailed)
}

fn aead_decrypt(
    key: &[u8; 32],
    ciphertext: &[u8],
    nonce_24: &[u8; 24],
    aad: &[u8],
) -> Result<Vec<u8>, VaultCryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(
            XNonce::from_slice(nonce_24),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultCryptoError::DecryptionFailed)
}

fn aead_encrypt_in_place(
    key: &[u8; 32],
    buffer: &mut Vec<u8>,
    nonce_24: &[u8; 24],
    aad: &[u8],
) -> Result<(), VaultCryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt_in_place(XNonce::from_slice(nonce_24), aad, buffer)
        .map_err(|_| VaultCryptoError::EncryptionFailed)
}

fn aead_decrypt_in_place(
    key: &[u8; 32],
    buffer: &mut Vec<u8>,
    nonce_24: &[u8; 24],
    aad: &[u8],
) -> Result<(), VaultCryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt_in_place(XNonce::from_slice(nonce_24), aad, buffer)
        .map_err(|_| VaultCryptoError::DecryptionFailed)
}

/// Generates a cryptographically strong 256-bit hybrid entropy seed by mixing 256 bits from the
/// OS CSPRNG (`OsRng`) with dynamic runtime/timing entropy (exact nanosecond wall-clock timestamp,
/// process ID, high-precision monotonic counter, atomic sequence counter, and stack ASLR address)
/// through RFC 5869 `HKDF-SHA256`.
///
/// Reinforces `OsRng` for vault DEK and salt generation without ever weakening its 256-bit base
/// entropy; all intermediate buffers are wrapped in `Zeroizing`.
pub fn generate_hybrid_entropy_seed() -> Zeroizing<[u8; 32]> {
    static START_INSTANT: OnceLock<Instant> = OnceLock::new();
    static CALL_COUNTER: AtomicU64 = AtomicU64::new(0);

    let mut os_ikm = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(os_ikm.as_mut());

    let mut os_salt_nonce = Zeroizing::new([0u8; 16]);
    OsRng.fill_bytes(os_salt_nonce.as_mut());

    let wall_nanos: u128 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mono_nanos: u128 = START_INSTANT.get_or_init(Instant::now).elapsed().as_nanos();
    let pid: u32 = std::process::id();
    let seq: u64 = CALL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let stack_probe: u8 = 0;
    let stack_addr: u64 = (&stack_probe as *const u8 as usize) as u64;

    let mut dynamic_salt = Zeroizing::new([0u8; 68]);
    dynamic_salt[0..16].copy_from_slice(os_salt_nonce.as_ref());
    dynamic_salt[16..32].copy_from_slice(&wall_nanos.to_le_bytes());
    dynamic_salt[32..48].copy_from_slice(&mono_nanos.to_le_bytes());
    dynamic_salt[48..52].copy_from_slice(&pid.to_le_bytes());
    dynamic_salt[52..60].copy_from_slice(&seq.to_le_bytes());
    dynamic_salt[60..68].copy_from_slice(&stack_addr.to_le_bytes());

    hkdf_sha256_32(
        dynamic_salt.as_ref(),
        os_ikm.as_ref(),
        b"singularity-vault-hybrid-entropy-v1",
    )
}

/// Generates a cryptographically random 256-bit salt (hybrid HKDF-SHA256 over `OsRng` + dynamic
/// entropy) and 192-bit XChaCha20 nonce.
pub fn generate_salt_and_xnonce() -> ([u8; 32], [u8; 24]) {
    let salt = generate_hybrid_entropy_seed();
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    (*salt, nonce)
}

/// Random 256-bit Vault Data Encryption Key (DEK) wrapped by one or more KEK slots.
/// Automatically zeroized from memory when dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DataEncryptionKey {
    bytes: [u8; 32],
}

impl fmt::Debug for DataEncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DataEncryptionKey([REDACTED])")
    }
}

impl DataEncryptionKey {
    /// Generates a fresh cryptographically random 256-bit DEK from `generate_hybrid_entropy_seed()`.
    pub fn generate() -> Self {
        let seed = generate_hybrid_entropy_seed();
        Self { bytes: *seed }
    }

    /// Wraps raw 32-byte key material as a `DataEncryptionKey`.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Returns the raw 32-byte DEK slice.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Derives a domain-separated 256-bit subkey from this DEK using HKDF-SHA256.
    pub fn derive_subkey(
        &self,
        salt: &[u8],
        info: &[u8],
    ) -> Result<DerivedVaultKey, VaultCryptoError> {
        let mut okm = Zeroizing::new([0u8; 32]);
        hkdf_sha256(salt, &self.bytes, info, okm.as_mut())?;
        Ok(DerivedVaultKey::from_bytes(*okm))
    }

    /// Encrypts `plaintext` directly with this DEK using XChaCha20-Poly1305.
    pub fn encrypt_xchacha20_poly1305(
        &self,
        plaintext: &[u8],
        nonce_24: &[u8; 24],
        aad: &[u8],
    ) -> Result<Vec<u8>, VaultCryptoError> {
        aead_encrypt(&self.bytes, plaintext, nonce_24, aad)
    }

    /// Decrypts `ciphertext` directly with this DEK using XChaCha20-Poly1305.
    pub fn decrypt_xchacha20_poly1305(
        &self,
        ciphertext: &[u8],
        nonce_24: &[u8; 24],
        aad: &[u8],
    ) -> Result<Vec<u8>, VaultCryptoError> {
        aead_decrypt(&self.bytes, ciphertext, nonce_24, aad)
    }

    /// Encrypts `buffer` in place using this DEK (eliminating a duplicate ciphertext buffer).
    pub(crate) fn encrypt_in_place(
        &self,
        buffer: &mut Vec<u8>,
        nonce_24: &[u8; 24],
        aad: &[u8],
    ) -> Result<(), VaultCryptoError> {
        aead_encrypt_in_place(&self.bytes, buffer, nonce_24, aad)
    }

    /// Decrypts `buffer` in place using this DEK (eliminating a duplicate plaintext buffer).
    pub(crate) fn decrypt_in_place(
        &self,
        buffer: &mut Vec<u8>,
        nonce_24: &[u8; 24],
        aad: &[u8],
    ) -> Result<(), VaultCryptoError> {
        aead_decrypt_in_place(&self.bytes, buffer, nonce_24, aad)
    }
}

/// 256-bit emergency recovery key formatted in human-readable RFC 4648 Base32 groups.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey256 {
    bytes: [u8; 32],
}

impl fmt::Debug for RecoveryKey256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey256([REDACTED])")
    }
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Encodes a 256-bit key into 13 hyphen-separated groups of 4 uppercase RFC 4648 Base32 characters.
pub fn format_recovery_key_base32(key: &[u8; 32]) -> String {
    let mut grouped = String::with_capacity(64);
    let mut bit_buffer: u32 = 0;
    let mut bit_count: u8 = 0;
    let mut char_count: usize = 0;

    let mut push_b32 = |idx: usize| {
        if char_count > 0 && char_count.is_multiple_of(4) {
            grouped.push('-');
        }
        grouped.push(BASE32_ALPHABET[idx] as char);
        char_count += 1;
    };

    for &byte in key {
        bit_buffer = (bit_buffer << 8) | u32::from(byte);
        bit_count += 8;
        while bit_count >= 5 {
            bit_count -= 5;
            let idx = ((bit_buffer >> bit_count) & 0x1F) as usize;
            push_b32(idx);
        }
    }
    if bit_count > 0 {
        let idx = ((bit_buffer << (5 - bit_count)) & 0x1F) as usize;
        push_b32(idx);
    }

    grouped
}

/// Parses a Base32-grouped 256-bit emergency recovery key (case-insensitive, ignores spaces/hyphens).
pub fn parse_recovery_key_base32(formatted: &str) -> Result<[u8; 32], VaultCryptoError> {
    let mut bit_buffer: u32 = 0;
    let mut bit_count: u8 = 0;
    let mut out = Zeroizing::new([0u8; 32]);
    let mut out_len: usize = 0;
    let mut seen_padding = false;

    for ch in formatted.chars() {
        if ch == '-' || ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
            continue;
        }
        if ch == '=' {
            seen_padding = true;
            continue;
        }
        if seen_padding {
            return Err(VaultCryptoError::InvalidRecoveryKey(format!(
                "Unexpected Base32 character '{}' after '=' padding",
                ch
            )));
        }
        let upper = ch.to_ascii_uppercase();
        let val: u32 = match upper {
            'A'..='Z' => (upper as u32) - ('A' as u32),
            '2'..='7' => (upper as u32) - ('2' as u32) + 26,
            other => {
                return Err(VaultCryptoError::InvalidRecoveryKey(format!(
                    "Invalid Base32 character '{}'",
                    other
                )));
            }
        };
        bit_buffer = (bit_buffer << 5) | val;
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            if out_len >= 32 {
                bit_buffer.zeroize();
                return Err(VaultCryptoError::InvalidRecoveryKey(
                    "Recovery key exceeds 32 bytes (256 bits)".into(),
                ));
            }
            out[out_len] = ((bit_buffer >> bit_count) & 0xFF) as u8;
            out_len += 1;
        }
    }

    // Verify canonical zero padding bits
    let trailing_bits = if bit_count > 0 {
        bit_buffer & ((1u32 << bit_count) - 1)
    } else {
        0
    };
    bit_buffer.zeroize();
    if trailing_bits != 0 {
        return Err(VaultCryptoError::InvalidRecoveryKey(
            "Non-zero trailing padding bits in Base32 recovery key".into(),
        ));
    }

    if out_len != 32 {
        return Err(VaultCryptoError::InvalidRecoveryKey(format!(
            "Expected 32-byte (256-bit) recovery key, decoded {} bytes",
            out_len
        )));
    }

    Ok(*out)
}

impl RecoveryKey256 {
    /// Generates a new cryptographically random 256-bit emergency recovery key.
    pub fn generate() -> Self {
        let seed = generate_hybrid_entropy_seed();
        Self { bytes: *seed }
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    pub fn to_formatted_base32(&self) -> String {
        format_recovery_key_base32(&self.bytes)
    }

    pub fn from_formatted_base32(formatted: &str) -> Result<Self, VaultCryptoError> {
        Ok(Self {
            bytes: parse_recovery_key_base32(formatted)?,
        })
    }
}

/// Kind of Key Encryption Key (KEK) slot wrapping the Vault DEK in V2 envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "slot_type", rename_all = "snake_case")]
pub enum DekSlotKind {
    MasterPassword {
        kdf_config: Argon2idConfig,
        salt_base64: String,
    },
    BiometricOs {
        key_label: String,
        salt_base64: String,
    },
    PinCode {
        kdf_config: Argon2idConfig,
        salt_base64: String,
        failed_attempts: u8,
        max_attempts: u8,
    },
    RecoveryKey256 {
        salt_base64: String,
    },
}

/// A wrapped DEK slot allowing independent unlock methods (Master Password, OS Biometrics,
/// PIN with automatic destruction after `max_attempts`, and 256-bit Recovery Key).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedDekSlot {
    pub slot_id: String,
    pub kind: DekSlotKind,
    pub wrap_xnonce_base64: String,
    pub wrapped_dek_base64: String,
    pub created_at_unix: u64,
    #[serde(default)]
    pub destroyed: bool,
}

fn build_slot_aad(
    slot_id: &str,
    slot_tag: &str,
    salt: &[u8; 32],
    xnonce: &[u8; 24],
    extra: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + slot_id.len() + slot_tag.len() + extra.len());
    aad.extend_from_slice(b"SINGULARITY-DEK-SLOT-V2:");
    aad.extend_from_slice(slot_tag.as_bytes());
    aad.push(b':');
    aad.extend_from_slice(slot_id.as_bytes());
    aad.extend_from_slice(salt);
    aad.extend_from_slice(xnonce);
    aad.extend_from_slice(extra);
    aad
}

fn decode_fixed_b64<const N: usize, const MAX_B64: usize>(
    s: &str,
) -> Result<[u8; N], VaultCryptoError> {
    if s.len() > MAX_B64 {
        return Err(VaultCryptoError::DecryptionFailed);
    }
    let mut tmp = Zeroizing::new([0u8; MAX_B64]);
    let n = BASE64
        .decode_slice(s, tmp.as_mut())
        .map_err(|_| VaultCryptoError::DecryptionFailed)?;
    if n != N {
        return Err(VaultCryptoError::DecryptionFailed);
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&tmp[..N]);
    Ok(out)
}

pub(crate) fn decode_32_b64(s: &str) -> Result<[u8; 32], VaultCryptoError> {
    decode_fixed_b64::<32, 48>(s)
}

pub(crate) fn decode_24_b64(s: &str) -> Result<[u8; 24], VaultCryptoError> {
    decode_fixed_b64::<24, 36>(s)
}

fn decode_15_b64(s: &str) -> Result<[u8; 15], VaultCryptoError> {
    decode_fixed_b64::<15, 24>(s)
}

pub(crate) fn decode_b64_zeroizing(s: &str) -> Result<Zeroizing<Vec<u8>>, VaultCryptoError> {
    let mut buf = Zeroizing::new(Vec::with_capacity((s.len() / 4).saturating_mul(3).saturating_add(3)));
    BASE64
        .decode_vec(s, &mut buf)
        .map_err(|_| VaultCryptoError::DecryptionFailed)?;
    Ok(buf)
}

fn kdf_config_aad_extra(kdf_config: Argon2idConfig) -> [u8; 12] {
    let mut extra = [0u8; 12];
    extra[0..4].copy_from_slice(&kdf_config.memory_kib.to_le_bytes());
    extra[4..8].copy_from_slice(&kdf_config.iterations.to_le_bytes());
    extra[8..12].copy_from_slice(&kdf_config.parallelism.to_le_bytes());
    extra
}

fn unwrap_dek_in_place(
    kek: &DerivedVaultKey,
    buf: &mut Zeroizing<Vec<u8>>,
    xnonce: &[u8; 24],
    aad: &[u8],
) -> Result<DataEncryptionKey, VaultCryptoError> {
    kek.decrypt_in_place(buf, xnonce, aad)?;
    if buf.len() != 32 {
        return Err(VaultCryptoError::DecryptionFailed);
    }
    let mut dek_arr = Zeroizing::new([0u8; 32]);
    dek_arr.copy_from_slice(buf);
    Ok(DataEncryptionKey::from_bytes(*dek_arr))
}

fn derive_pin_kek_with_device_pepper(
    pin: &[u8],
    device_pepper: &[u8; 32],
    salt: &[u8; 32],
    kdf_config: Argon2idConfig,
) -> Result<DerivedVaultKey, VaultCryptoError> {
    kdf_config.validate_bounds()?;
    if kdf_config.memory_kib < MIN_PIN_ARGON2_MEMORY_KIB
        || kdf_config.iterations < MIN_PIN_ARGON2_ITERATIONS
    {
        return Err(VaultCryptoError::InvalidArgon2Params(
            "PIN slot requires hardened Argon2id parameters (>= 64 MiB, >= 3 iterations)".into(),
        ));
    }
    if constant_time_eq(device_pepper, &[0u8; 32]) {
        return Err(VaultCryptoError::InvalidKey(
            "PIN slot requires a non-zero 32-byte OS keychain device_pepper".into(),
        ));
    }
    let mut peppered_pin = Zeroizing::new([0u8; 32]);
    hkdf_sha256(
        device_pepper,
        pin,
        b"singularity-vault-v2-pin-device-pepper",
        peppered_pin.as_mut(),
    )?;
    DerivedVaultKey::derive_argon2id(peppered_pin.as_ref(), salt, kdf_config)
}

impl WrappedDekSlot {
    /// Returns `true` if this slot has been permanently destroyed (e.g. PIN exceeded attempts).
    pub fn is_destroyed(&self) -> bool {
        self.destroyed
    }

    /// Permanently destroys this slot by wiping its wrapped ciphertext and nonce.
    pub fn destroy(&mut self) {
        self.wrapped_dek_base64.zeroize();
        self.wrapped_dek_base64.clear();
        self.wrap_xnonce_base64.zeroize();
        self.wrap_xnonce_base64.clear();
        self.destroyed = true;
    }

    /// Wraps `dek` in a `MasterPassword` Argon2id KEK slot.
    pub fn wrap_master_password(
        slot_id: impl Into<String>,
        dek: &DataEncryptionKey,
        master_password: &[u8],
        kdf_config: Argon2idConfig,
        created_at_unix: u64,
    ) -> Result<Self, VaultCryptoError> {
        kdf_config.validate_bounds()?;
        let slot_id = slot_id.into();
        let (salt, xnonce) = generate_salt_and_xnonce();
        let kek = DerivedVaultKey::derive_argon2id(master_password, &salt, kdf_config)?;
        let extra = kdf_config_aad_extra(kdf_config);
        let aad = build_slot_aad(&slot_id, "master_password", &salt, &xnonce, &extra);
        let wrapped = kek.encrypt_xchacha20_poly1305(dek.as_bytes(), &xnonce, &aad)?;

        Ok(Self {
            slot_id,
            kind: DekSlotKind::MasterPassword {
                kdf_config,
                salt_base64: BASE64.encode(salt),
            },
            wrap_xnonce_base64: BASE64.encode(xnonce),
            wrapped_dek_base64: BASE64.encode(wrapped),
            created_at_unix,
            destroyed: false,
        })
    }

    /// Wraps `dek` in an OS Biometric Keychain KEK slot (using HKDF-SHA256 over the OS secret).
    pub fn wrap_biometric_os(
        slot_id: impl Into<String>,
        dek: &DataEncryptionKey,
        key_label: impl Into<String>,
        biometric_os_secret: &[u8],
        created_at_unix: u64,
    ) -> Result<Self, VaultCryptoError> {
        if biometric_os_secret.len() < 16 {
            return Err(VaultCryptoError::InvalidKey(
                "OS biometric secret must be at least 16 bytes".into(),
            ));
        }
        let slot_id = slot_id.into();
        let key_label = key_label.into();
        let (salt, xnonce) = generate_salt_and_xnonce();
        let mut kek_bytes = Zeroizing::new([0u8; 32]);
        hkdf_sha256(
            &salt,
            biometric_os_secret,
            b"singularity-vault-v2-biometric-kek",
            kek_bytes.as_mut(),
        )?;
        let kek = DerivedVaultKey::from_bytes(*kek_bytes);

        let aad = build_slot_aad(
            &slot_id,
            "biometric_os",
            &salt,
            &xnonce,
            key_label.as_bytes(),
        );
        let wrapped = kek.encrypt_xchacha20_poly1305(dek.as_bytes(), &xnonce, &aad)?;

        Ok(Self {
            slot_id,
            kind: DekSlotKind::BiometricOs {
                key_label,
                salt_base64: BASE64.encode(salt),
            },
            wrap_xnonce_base64: BASE64.encode(xnonce),
            wrapped_dek_base64: BASE64.encode(wrapped),
            created_at_unix,
            destroyed: false,
        })
    }

    /// Wraps `dek` in a hardened PIN Code slot bound to a 32-byte OS keychain/hardware `device_pepper`,
    /// enforcing minimum 6-byte PIN length, hardened Argon2id parameters (>= 64 MiB, >= 3 iterations),
    /// and bounded attempts (default 5) with automatic self-destruction.
    pub fn wrap_pin_code_with_pepper(
        slot_id: impl Into<String>,
        dek: &DataEncryptionKey,
        pin: &[u8],
        device_pepper: &[u8; 32],
        kdf_config: Argon2idConfig,
        max_attempts: u8,
        created_at_unix: u64,
    ) -> Result<Self, VaultCryptoError> {
        if pin.len() < MIN_PIN_LENGTH_BYTES {
            return Err(VaultCryptoError::InvalidKey(
                "PIN must be at least 6 bytes".into(),
            ));
        }
        let effective_max = if max_attempts == 0 {
            DEFAULT_PIN_MAX_ATTEMPTS
        } else {
            max_attempts
        };
        let slot_id = slot_id.into();
        let (salt, xnonce) = generate_salt_and_xnonce();
        let kek = derive_pin_kek_with_device_pepper(pin, device_pepper, &salt, kdf_config)?;
        let mut extra = [0u8; 13];
        extra[0..12].copy_from_slice(&kdf_config_aad_extra(kdf_config));
        extra[12] = effective_max;
        let aad = build_slot_aad(&slot_id, "pin_code", &salt, &xnonce, &extra);
        let wrapped = kek.encrypt_xchacha20_poly1305(dek.as_bytes(), &xnonce, &aad)?;

        Ok(Self {
            slot_id,
            kind: DekSlotKind::PinCode {
                kdf_config,
                salt_base64: BASE64.encode(salt),
                failed_attempts: 0,
                max_attempts: effective_max,
            },
            wrap_xnonce_base64: BASE64.encode(xnonce),
            wrapped_dek_base64: BASE64.encode(wrapped),
            created_at_unix,
            destroyed: false,
        })
    }

    /// Deprecated unpeppered PIN slot wrapper — fails closed because wrapping a vault DEK with only
    /// a low-entropy PIN allows offline brute-force bypassing `max_attempts`.
    /// Use [`Self::wrap_pin_code_with_pepper`] with a 32-byte OS keychain/hardware secret instead.
    #[deprecated(
        note = "Unpeppered PIN slots are vulnerable to offline brute-force; use wrap_pin_code_with_pepper"
    )]
    pub fn wrap_pin_code(
        _slot_id: impl Into<String>,
        _dek: &DataEncryptionKey,
        _pin: &[u8],
        _kdf_config: Argon2idConfig,
        _max_attempts: u8,
        _created_at_unix: u64,
    ) -> Result<Self, VaultCryptoError> {
        Err(VaultCryptoError::InvalidKey(
            "PIN slot requires a 32-byte OS keychain device_pepper; use wrap_pin_code_with_pepper"
                .into(),
        ))
    }

    /// Wraps `dek` in a 256-bit Emergency Recovery Key slot.
    pub fn wrap_recovery_key(
        slot_id: impl Into<String>,
        dek: &DataEncryptionKey,
        recovery_key: &RecoveryKey256,
        created_at_unix: u64,
    ) -> Result<Self, VaultCryptoError> {
        let slot_id = slot_id.into();
        let (salt, xnonce) = generate_salt_and_xnonce();
        let mut kek_bytes = Zeroizing::new([0u8; 32]);
        hkdf_sha256(
            &salt,
            recovery_key.as_bytes(),
            b"singularity-vault-v2-recovery-kek",
            kek_bytes.as_mut(),
        )?;
        let kek = DerivedVaultKey::from_bytes(*kek_bytes);

        let aad = build_slot_aad(&slot_id, "recovery_key_256", &salt, &xnonce, &[]);
        let wrapped = kek.encrypt_xchacha20_poly1305(dek.as_bytes(), &xnonce, &aad)?;

        Ok(Self {
            slot_id,
            kind: DekSlotKind::RecoveryKey256 {
                salt_base64: BASE64.encode(salt),
            },
            wrap_xnonce_base64: BASE64.encode(xnonce),
            wrapped_dek_base64: BASE64.encode(wrapped),
            created_at_unix,
            destroyed: false,
        })
    }

    /// Unwraps the DEK from a `MasterPassword` slot.
    pub fn unwrap_master_password(
        &self,
        master_password: &[u8],
    ) -> Result<DataEncryptionKey, VaultCryptoError> {
        if self.destroyed {
            return Err(VaultCryptoError::DecryptionFailed);
        }
        let DekSlotKind::MasterPassword {
            kdf_config,
            ref salt_base64,
        } = self.kind
        else {
            return Err(VaultCryptoError::SlotNotFound("master_password".into()));
        };
        kdf_config.validate_bounds()?;
        let salt = decode_32_b64(salt_base64)?;
        let xnonce = decode_24_b64(&self.wrap_xnonce_base64)?;
        let mut buf = decode_b64_zeroizing(&self.wrapped_dek_base64)?;

        let kek = DerivedVaultKey::derive_argon2id(master_password, &salt, kdf_config)?;
        let extra = kdf_config_aad_extra(kdf_config);
        let aad = build_slot_aad(&self.slot_id, "master_password", &salt, &xnonce, &extra);

        unwrap_dek_in_place(&kek, &mut buf, &xnonce, &aad)
    }

    /// Unwraps the DEK from an OS Biometric slot.
    pub fn unwrap_biometric_os(
        &self,
        biometric_os_secret: &[u8],
    ) -> Result<DataEncryptionKey, VaultCryptoError> {
        if self.destroyed {
            return Err(VaultCryptoError::DecryptionFailed);
        }
        let DekSlotKind::BiometricOs {
            ref key_label,
            ref salt_base64,
        } = self.kind
        else {
            return Err(VaultCryptoError::SlotNotFound("biometric_os".into()));
        };
        let salt = decode_32_b64(salt_base64)?;
        let xnonce = decode_24_b64(&self.wrap_xnonce_base64)?;
        let mut buf = decode_b64_zeroizing(&self.wrapped_dek_base64)?;

        let mut kek_bytes = Zeroizing::new([0u8; 32]);
        hkdf_sha256(
            &salt,
            biometric_os_secret,
            b"singularity-vault-v2-biometric-kek",
            kek_bytes.as_mut(),
        )?;
        let kek = DerivedVaultKey::from_bytes(*kek_bytes);

        let aad = build_slot_aad(
            &self.slot_id,
            "biometric_os",
            &salt,
            &xnonce,
            key_label.as_bytes(),
        );
        unwrap_dek_in_place(&kek, &mut buf, &xnonce, &aad)
    }

    /// Unwraps the DEK from a hardened `PinCode` slot bound to a 32-byte OS keychain `device_pepper`.
    /// Increments `failed_attempts` on incorrect PIN and permanently destroys the slot once
    /// `failed_attempts >= max_attempts` (default 5). Resets `failed_attempts` to 0 on success.
    pub fn unwrap_pin_code_with_pepper(
        &mut self,
        pin: &[u8],
        device_pepper: &[u8; 32],
    ) -> Result<DataEncryptionKey, VaultCryptoError> {
        if self.destroyed {
            return Err(VaultCryptoError::PinSlotDestroyed);
        }
        let (kdf_config, salt_result, failed_attempts, max_attempts) = match self.kind {
            DekSlotKind::PinCode {
                kdf_config,
                ref salt_base64,
                failed_attempts,
                max_attempts,
            } => (
                kdf_config,
                decode_32_b64(salt_base64),
                failed_attempts,
                max_attempts,
            ),
            _ => return Err(VaultCryptoError::SlotNotFound("pin_code".into())),
        };
        let effective_max = max_attempts.max(1);
        if failed_attempts >= effective_max {
            self.destroy();
            return Err(VaultCryptoError::PinSlotDestroyed);
        }
        let salt = salt_result?;
        let xnonce = decode_24_b64(&self.wrap_xnonce_base64)?;
        let mut buf = decode_b64_zeroizing(&self.wrapped_dek_base64)?;

        let kek = derive_pin_kek_with_device_pepper(pin, device_pepper, &salt, kdf_config)?;
        let mut extra = [0u8; 13];
        extra[0..12].copy_from_slice(&kdf_config_aad_extra(kdf_config));
        extra[12] = effective_max;
        let aad = build_slot_aad(&self.slot_id, "pin_code", &salt, &xnonce, &extra);

        match kek.decrypt_in_place(&mut buf, &xnonce, &aad) {
            Ok(()) if buf.len() == 32 => {
                if let DekSlotKind::PinCode {
                    ref mut failed_attempts,
                    ..
                } = self.kind
                {
                    *failed_attempts = 0;
                }
                let mut dek_arr = Zeroizing::new([0u8; 32]);
                dek_arr.copy_from_slice(&buf);
                Ok(DataEncryptionKey::from_bytes(*dek_arr))
            }
            Ok(()) => Err(VaultCryptoError::DecryptionFailed),
            Err(_) => {
                let mut should_destroy = false;
                if let DekSlotKind::PinCode {
                    ref mut failed_attempts,
                    ..
                } = self.kind
                {
                    *failed_attempts = failed_attempts.saturating_add(1);
                    if *failed_attempts >= effective_max {
                        should_destroy = true;
                    }
                }
                if should_destroy {
                    self.destroy();
                    Err(VaultCryptoError::PinSlotDestroyed)
                } else {
                    Err(VaultCryptoError::DecryptionFailed)
                }
            }
        }
    }

    /// Deprecated unpeppered PIN unwrap — fails closed to prevent offline PIN brute-force.
    /// Use [`Self::unwrap_pin_code_with_pepper`] with the 32-byte OS keychain `device_pepper`.
    #[deprecated(
        note = "Unpeppered PIN slots are vulnerable to offline brute-force; use unwrap_pin_code_with_pepper"
    )]
    pub fn unwrap_pin_code(&mut self, _pin: &[u8]) -> Result<DataEncryptionKey, VaultCryptoError> {
        Err(VaultCryptoError::InvalidKey(
            "PIN slot requires a 32-byte OS keychain device_pepper; use unwrap_pin_code_with_pepper"
                .into(),
        ))
    }

    /// Unwraps the DEK from a `RecoveryKey256` slot using a Base32-formatted recovery key.
    pub fn unwrap_recovery_key(
        &self,
        recovery_key_base32: &str,
    ) -> Result<DataEncryptionKey, VaultCryptoError> {
        if self.destroyed {
            return Err(VaultCryptoError::DecryptionFailed);
        }
        let DekSlotKind::RecoveryKey256 { ref salt_base64 } = self.kind else {
            return Err(VaultCryptoError::SlotNotFound("recovery_key_256".into()));
        };
        let recovery_key = RecoveryKey256::from_formatted_base32(recovery_key_base32)?;
        let salt = decode_32_b64(salt_base64)?;
        let xnonce = decode_24_b64(&self.wrap_xnonce_base64)?;
        let mut buf = decode_b64_zeroizing(&self.wrapped_dek_base64)?;

        let mut kek_bytes = Zeroizing::new([0u8; 32]);
        hkdf_sha256(
            &salt,
            recovery_key.as_bytes(),
            b"singularity-vault-v2-recovery-kek",
            kek_bytes.as_mut(),
        )?;
        let kek = DerivedVaultKey::from_bytes(*kek_bytes);

        let aad = build_slot_aad(&self.slot_id, "recovery_key_256", &salt, &xnonce, &[]);
        unwrap_dek_in_place(&kek, &mut buf, &xnonce, &aad)
    }
}

/// Encrypted STREAM AEAD attachment sealed in 64 KiB XChaCha20-Poly1305 chunks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedAttachment {
    pub attachment_id: String,
    pub filename: String,
    pub mime_type: String,
    pub plaintext_size: u64,
    pub chunk_size: usize,
    pub salt_base64: String,
    pub nonce_prefix_base64: String,
    pub chunks_base64: Vec<String>,
}

fn build_stream_chunk_nonce(prefix_15: &[u8; 15], chunk_index: u64, is_final: bool) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[..15].copy_from_slice(prefix_15);
    nonce[15..23].copy_from_slice(&chunk_index.to_le_bytes());
    nonce[23] = u8::from(is_final);
    nonce
}

fn build_stream_chunk_aad_prefix(
    attachment_id: &str,
    filename: &str,
    mime_type: &str,
) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(68 + attachment_id.len() + filename.len() + mime_type.len());
    aad.extend_from_slice(b"SINGULARITY-STREAM-ATTACHMENT-V2:");
    aad.extend_from_slice(&(attachment_id.len() as u64).to_le_bytes());
    aad.extend_from_slice(attachment_id.as_bytes());
    aad.extend_from_slice(&(filename.len() as u64).to_le_bytes());
    aad.extend_from_slice(filename.as_bytes());
    aad.extend_from_slice(&(mime_type.len() as u64).to_le_bytes());
    aad.extend_from_slice(mime_type.as_bytes());
    // Reserve 9-byte trailer updated in-place per chunk (chunk_index: u64 LE + is_final: u8)
    aad.extend_from_slice(&[0u8; 9]);
    aad
}

#[inline]
fn set_stream_chunk_aad_trailer(aad: &mut [u8], chunk_index: u64, is_final: bool) {
    let trailer_start = aad.len() - 9;
    aad[trailer_start..trailer_start + 8].copy_from_slice(&chunk_index.to_le_bytes());
    aad[trailer_start + 8] = u8::from(is_final);
}

/// Seals `plaintext` as an authenticated STREAM AEAD attachment in 64 KiB `XChaCha20-Poly1305` chunks
/// using a per-attachment HKDF-SHA256 subkey derived from `dek`.
pub fn seal_attachment_chunks(
    dek: &DataEncryptionKey,
    attachment_id: &str,
    filename: &str,
    mime_type: &str,
    plaintext: &[u8],
) -> Result<SealedAttachment, VaultCryptoError> {
    seal_attachment_chunks_with_chunk_size(
        dek,
        attachment_id,
        filename,
        mime_type,
        plaintext,
        ATTACHMENT_CHUNK_SIZE,
    )
}

/// Seals `plaintext` as an authenticated STREAM AEAD attachment with an explicit `chunk_size`.
pub fn seal_attachment_chunks_with_chunk_size(
    dek: &DataEncryptionKey,
    attachment_id: &str,
    filename: &str,
    mime_type: &str,
    plaintext: &[u8],
    chunk_size: usize,
) -> Result<SealedAttachment, VaultCryptoError> {
    if chunk_size == 0 {
        return Err(VaultCryptoError::StreamAttachmentError(
            "chunk_size must be greater than 0".into(),
        ));
    }
    if attachment_id.trim().is_empty() {
        return Err(VaultCryptoError::StreamAttachmentError(
            "attachment_id cannot be empty".into(),
        ));
    }

    let salt = *generate_hybrid_entropy_seed();
    let mut nonce_prefix = [0u8; 15];
    OsRng.fill_bytes(&mut nonce_prefix);

    let info = format!("singularity-vault-v2-attachment:{}", attachment_id);
    let subkey = dek.derive_subkey(&salt, info.as_bytes())?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(subkey.as_bytes()));
    let mut aad = build_stream_chunk_aad_prefix(attachment_id, filename, mime_type);

    let mut chunks_base64 = Vec::new();
    if plaintext.is_empty() {
        let nonce = build_stream_chunk_nonce(&nonce_prefix, 0, true);
        set_stream_chunk_aad_trailer(&mut aad, 0, true);
        let mut ct_buf = Zeroizing::new(Vec::with_capacity(16));
        cipher
            .encrypt_in_place(XNonce::from_slice(&nonce), &aad, &mut *ct_buf)
            .map_err(|_| VaultCryptoError::EncryptionFailed)?;
        chunks_base64.push(BASE64.encode(&*ct_buf));
    } else {
        let total_chunks = plaintext.len().div_ceil(chunk_size);
        chunks_base64.reserve(total_chunks);
        let mut ct_buf = Zeroizing::new(Vec::with_capacity(
            chunk_size.min(plaintext.len()).saturating_add(16),
        ));
        for (idx, chunk) in plaintext.chunks(chunk_size).enumerate() {
            let is_final = idx + 1 == total_chunks;
            let nonce = build_stream_chunk_nonce(&nonce_prefix, idx as u64, is_final);
            set_stream_chunk_aad_trailer(&mut aad, idx as u64, is_final);
            ct_buf.clear();
            ct_buf.extend_from_slice(chunk);
            cipher
                .encrypt_in_place(XNonce::from_slice(&nonce), &aad, &mut *ct_buf)
                .map_err(|_| VaultCryptoError::EncryptionFailed)?;
            chunks_base64.push(BASE64.encode(&*ct_buf));
        }
    }

    Ok(SealedAttachment {
        attachment_id: attachment_id.to_string(),
        filename: filename.to_string(),
        mime_type: mime_type.to_string(),
        plaintext_size: plaintext.len() as u64,
        chunk_size,
        salt_base64: BASE64.encode(salt),
        nonce_prefix_base64: BASE64.encode(nonce_prefix),
        chunks_base64,
    })
}

/// Unseals and authenticates a STREAM AEAD attachment, enforcing hard chunk/total size bounds
/// and returning a `Zeroizing<Vec<u8>>` buffer.
pub fn unseal_attachment_chunks_zeroizing(
    dek: &DataEncryptionKey,
    sealed: &SealedAttachment,
) -> Result<Zeroizing<Vec<u8>>, VaultCryptoError> {
    if sealed.chunks_base64.is_empty() {
        return Err(VaultCryptoError::StreamAttachmentError(
            "Sealed attachment has no chunks".into(),
        ));
    }
    if sealed.chunk_size == 0 || sealed.chunk_size > MAX_ATTACHMENT_CHUNK_SIZE {
        return Err(VaultCryptoError::StreamAttachmentError(
            "Sealed attachment chunk_size exceeds allowed bounds".into(),
        ));
    }
    if sealed.plaintext_size > MAX_ATTACHMENT_PLAINTEXT_SIZE {
        return Err(VaultCryptoError::StreamAttachmentError(
            "Sealed attachment plaintext_size exceeds allowed maximum".into(),
        ));
    }
    if sealed.chunks_base64.len() > MAX_ATTACHMENT_CHUNKS {
        return Err(VaultCryptoError::StreamAttachmentError(
            "Sealed attachment chunk count exceeds allowed maximum".into(),
        ));
    }
    let expected_chunks = if sealed.plaintext_size == 0 {
        1usize
    } else {
        (sealed.plaintext_size as usize).div_ceil(sealed.chunk_size)
    };
    if sealed.chunks_base64.len() != expected_chunks {
        return Err(VaultCryptoError::StreamAttachmentError(
            "Sealed attachment chunk count does not match declared plaintext_size".into(),
        ));
    }

    let salt = decode_32_b64(&sealed.salt_base64)?;
    let nonce_prefix = decode_15_b64(&sealed.nonce_prefix_base64)?;

    let info = format!("singularity-vault-v2-attachment:{}", sealed.attachment_id);
    let subkey = dek.derive_subkey(&salt, info.as_bytes())?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(subkey.as_bytes()));
    let mut aad = build_stream_chunk_aad_prefix(
        &sealed.attachment_id,
        &sealed.filename,
        &sealed.mime_type,
    );

    let max_ct_len = sealed.chunk_size.saturating_add(16);
    let max_b64_len = max_ct_len.div_ceil(3).saturating_mul(4);
    let total_chunks = sealed.chunks_base64.len();
    let mut output = Zeroizing::new(Vec::with_capacity(sealed.plaintext_size as usize));
    let mut chunk_buf = Zeroizing::new(Vec::with_capacity(
        sealed.chunk_size.min(ATTACHMENT_CHUNK_SIZE).saturating_add(16),
    ));

    for (idx, chunk_b64) in sealed.chunks_base64.iter().enumerate() {
        if chunk_b64.len() > max_b64_len {
            return Err(VaultCryptoError::StreamAttachmentError(
                "Encoded attachment chunk exceeds maximum allowed size".into(),
            ));
        }
        let is_final = idx + 1 == total_chunks;
        chunk_buf.clear();
        BASE64
            .decode_vec(chunk_b64, &mut chunk_buf)
            .map_err(|_| VaultCryptoError::DecryptionFailed)?;
        if chunk_buf.len() > max_ct_len {
            return Err(VaultCryptoError::StreamAttachmentError(
                "Decoded attachment chunk exceeds maximum allowed size".into(),
            ));
        }
        let nonce = build_stream_chunk_nonce(&nonce_prefix, idx as u64, is_final);
        set_stream_chunk_aad_trailer(&mut aad, idx as u64, is_final);
        cipher
            .decrypt_in_place(XNonce::from_slice(&nonce), &aad, &mut *chunk_buf)
            .map_err(|_| VaultCryptoError::DecryptionFailed)?;
        let next_len = output.len().saturating_add(chunk_buf.len()) as u64;
        if next_len > sealed.plaintext_size || next_len > MAX_ATTACHMENT_PLAINTEXT_SIZE {
            return Err(VaultCryptoError::StreamAttachmentError(
                "Authenticated plaintext exceeds declared attachment size".into(),
            ));
        }
        output.extend_from_slice(&chunk_buf);
    }

    if output.len() as u64 != sealed.plaintext_size {
        return Err(VaultCryptoError::StreamAttachmentError(
            "Authenticated plaintext length mismatch".into(),
        ));
    }

    Ok(output)
}

/// Unseals and authenticates a STREAM AEAD attachment, defeating chunk reordering, truncation,
/// or cross-attachment splicing. Prefer [`unseal_attachment_chunks_zeroizing`] for automatic wipe.
pub fn unseal_attachment_chunks(
    dek: &DataEncryptionKey,
    sealed: &SealedAttachment,
) -> Result<Vec<u8>, VaultCryptoError> {
    let mut out = unseal_attachment_chunks_zeroizing(dek, sealed)?;
    Ok(std::mem::take(&mut *out))
}

/// X25519 keypair used for asymmetric encrypted `Singularity Send` and CXP sharing.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SendX25519Keypair {
    secret_bytes: [u8; 32],
    #[zeroize(skip)]
    public_bytes: [u8; 32],
}

impl fmt::Debug for SendX25519Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendX25519Keypair")
            .field("public_key_base64", &BASE64.encode(self.public_bytes))
            .field("secret_bytes", &"[REDACTED]")
            .finish()
    }
}

impl SendX25519Keypair {
    /// Generates a fresh random X25519 keypair using `OsRng`.
    pub fn generate() -> Self {
        let secret = X25519StaticSecret::random_from_rng(OsRng);
        let public = X25519PublicKey::from(&secret);
        Self {
            secret_bytes: secret.to_bytes(),
            public_bytes: public.to_bytes(),
        }
    }

    pub fn from_secret_bytes(secret_bytes: [u8; 32]) -> Self {
        let secret = X25519StaticSecret::from(secret_bytes);
        let public = X25519PublicKey::from(&secret);
        Self {
            secret_bytes: secret.to_bytes(),
            public_bytes: public.to_bytes(),
        }
    }

    pub fn public_key_bytes(&self) -> &[u8; 32] {
        &self.public_bytes
    }

    pub fn public_key_base64(&self) -> String {
        BASE64.encode(self.public_bytes)
    }

    pub fn secret_key_bytes(&self) -> &[u8; 32] {
        &self.secret_bytes
    }
}

/// Type of content transported inside an ephemeral `Singularity Send`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SendPayloadType {
    Text,
    File { filename: String, mime_type: String },
    VaultItem,
}

/// Protection mechanism for a `Singularity Send` envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SendProtection {
    Password {
        kdf_config: Argon2idConfig,
        salt_base64: String,
    },
    X25519 {
        ephemeral_public_key_base64: String,
        salt_base64: String,
    },
}

/// Ephemeral encrypted sharing envelope (`Singularity Send`) protected by password (Argon2id)
/// or recipient X25519 public key, enforcing authenticated TTL and maximum view count.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingularitySendEnvelope {
    pub send_id: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub max_views: u32,
    pub current_views: u32,
    pub payload_type: SendPayloadType,
    pub protection: SendProtection,
    pub xnonce_base64: String,
    pub ciphertext_base64: String,
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn build_send_aad(
    send_id: &str,
    created_at_unix: u64,
    expires_at_unix: u64,
    max_views: u32,
    payload_type: &SendPayloadType,
    protection_bytes: &[u8],
    xnonce: &[u8; 24],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(112 + send_id.len() + protection_bytes.len());
    aad.extend_from_slice(b"SINGULARITY-SEND-V1:");
    push_len_prefixed(&mut aad, send_id.as_bytes());
    aad.extend_from_slice(&created_at_unix.to_le_bytes());
    aad.extend_from_slice(&expires_at_unix.to_le_bytes());
    aad.extend_from_slice(&max_views.to_le_bytes());
    match payload_type {
        SendPayloadType::Text => aad.push(0u8),
        SendPayloadType::VaultItem => aad.push(1u8),
        SendPayloadType::File {
            filename,
            mime_type,
        } => {
            aad.push(2u8);
            push_len_prefixed(&mut aad, filename.as_bytes());
            push_len_prefixed(&mut aad, mime_type.as_bytes());
        }
    }
    push_len_prefixed(&mut aad, protection_bytes);
    aad.extend_from_slice(xnonce);
    aad
}

fn send_password_prot_bytes(kdf_config: Argon2idConfig, salt: &[u8; 32]) -> [u8; 47] {
    let mut prot_bytes = [0u8; 47];
    prot_bytes[0..3].copy_from_slice(b"pwd");
    prot_bytes[3..15].copy_from_slice(&kdf_config_aad_extra(kdf_config));
    prot_bytes[15..47].copy_from_slice(salt);
    prot_bytes
}

fn derive_send_x25519_key_and_prot(
    salt: &[u8; 32],
    shared_bytes: &[u8; 32],
    eph_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
) -> Result<(DerivedVaultKey, [u8; 70]), VaultCryptoError> {
    let mut info = [0u8; 91];
    info[0..27].copy_from_slice(b"singularity-send-v1-x25519:");
    info[27..59].copy_from_slice(eph_pub);
    info[59..91].copy_from_slice(recipient_pub);

    let mut key_bytes = Zeroizing::new([0u8; 32]);
    hkdf_sha256(salt, shared_bytes, &info, key_bytes.as_mut())?;
    let key = DerivedVaultKey::from_bytes(*key_bytes);

    let mut prot_bytes = [0u8; 70];
    prot_bytes[0..6].copy_from_slice(b"x25519");
    prot_bytes[6..38].copy_from_slice(eph_pub);
    prot_bytes[38..70].copy_from_slice(salt);
    Ok((key, prot_bytes))
}

impl SingularitySendEnvelope {
    /// Returns `true` if the Send has expired at `now_unix` or exhausted its view budget.
    pub fn is_expired_or_exhausted(&self, now_unix: u64) -> bool {
        now_unix > self.expires_at_unix
            || self.current_views >= self.max_views
            || self.ciphertext_base64.is_empty()
    }

    /// Returns the number of remaining views before automatic self-destruction.
    pub fn remaining_views(&self) -> u32 {
        self.max_views.saturating_sub(self.current_views)
    }

    fn check_openable(&mut self, now_unix: u64) -> Result<(), VaultCryptoError> {
        if now_unix > self.expires_at_unix {
            self.ciphertext_base64.zeroize();
            self.ciphertext_base64.clear();
            return Err(VaultCryptoError::SendExpiredOrExhausted(
                "Send TTL has expired".into(),
            ));
        }
        if self.current_views >= self.max_views || self.ciphertext_base64.is_empty() {
            return Err(VaultCryptoError::SendExpiredOrExhausted(
                "Send view limit reached".into(),
            ));
        }
        Ok(())
    }

    fn consume_view(&mut self) {
        self.current_views = self.current_views.saturating_add(1);
        if self.current_views >= self.max_views {
            self.ciphertext_base64.zeroize();
            self.ciphertext_base64.clear();
        }
    }

    /// Creates a password-protected ephemeral `Singularity Send`.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_with_password(
        send_id: impl Into<String>,
        plaintext: &[u8],
        payload_type: SendPayloadType,
        password: &[u8],
        kdf_config: Argon2idConfig,
        created_at_unix: u64,
        ttl_secs: u64,
        max_views: u32,
    ) -> Result<Self, VaultCryptoError> {
        if ttl_secs == 0 || max_views == 0 {
            return Err(VaultCryptoError::SendExpiredOrExhausted(
                "ttl_secs and max_views must be greater than 0".into(),
            ));
        }
        kdf_config.validate_bounds()?;
        let send_id = send_id.into();
        let expires_at_unix = created_at_unix.saturating_add(ttl_secs);
        let (salt, xnonce) = generate_salt_and_xnonce();
        let key = DerivedVaultKey::derive_argon2id(password, &salt, kdf_config)?;
        let prot_bytes = send_password_prot_bytes(kdf_config, &salt);

        let aad = build_send_aad(
            &send_id,
            created_at_unix,
            expires_at_unix,
            max_views,
            &payload_type,
            &prot_bytes,
            &xnonce,
        );
        let ct = key.encrypt_xchacha20_poly1305(plaintext, &xnonce, &aad)?;

        Ok(Self {
            send_id,
            created_at_unix,
            expires_at_unix,
            max_views,
            current_views: 0,
            payload_type,
            protection: SendProtection::Password {
                kdf_config,
                salt_base64: BASE64.encode(salt),
            },
            xnonce_base64: BASE64.encode(xnonce),
            ciphertext_base64: BASE64.encode(ct),
        })
    }

    /// Creates an X25519 public-key encrypted ephemeral `Singularity Send` using an ephemeral sender key.
    pub fn seal_with_x25519(
        send_id: impl Into<String>,
        plaintext: &[u8],
        payload_type: SendPayloadType,
        recipient_public_key: &[u8; 32],
        created_at_unix: u64,
        ttl_secs: u64,
        max_views: u32,
    ) -> Result<Self, VaultCryptoError> {
        if ttl_secs == 0 || max_views == 0 {
            return Err(VaultCryptoError::SendExpiredOrExhausted(
                "ttl_secs and max_views must be greater than 0".into(),
            ));
        }
        let send_id = send_id.into();
        let expires_at_unix = created_at_unix.saturating_add(ttl_secs);
        let (salt, xnonce) = generate_salt_and_xnonce();

        let eph_secret = X25519StaticSecret::random_from_rng(OsRng);
        let eph_public = X25519PublicKey::from(&eph_secret);
        let recipient_pub = X25519PublicKey::from(*recipient_public_key);
        let shared = eph_secret.diffie_hellman(&recipient_pub);
        if !shared.was_contributory() {
            return Err(VaultCryptoError::InvalidKey(
                "Non-contributory X25519 public key rejected".into(),
            ));
        }

        let (key, prot_bytes) = derive_send_x25519_key_and_prot(
            &salt,
            shared.as_bytes(),
            eph_public.as_bytes(),
            recipient_pub.as_bytes(),
        )?;

        let aad = build_send_aad(
            &send_id,
            created_at_unix,
            expires_at_unix,
            max_views,
            &payload_type,
            &prot_bytes,
            &xnonce,
        );
        let ct = key.encrypt_xchacha20_poly1305(plaintext, &xnonce, &aad)?;

        Ok(Self {
            send_id,
            created_at_unix,
            expires_at_unix,
            max_views,
            current_views: 0,
            payload_type,
            protection: SendProtection::X25519 {
                ephemeral_public_key_base64: BASE64.encode(eph_public.as_bytes()),
                salt_base64: BASE64.encode(salt),
            },
            xnonce_base64: BASE64.encode(xnonce),
            ciphertext_base64: BASE64.encode(ct),
        })
    }

    /// Opens a password-protected `Singularity Send`, returning a `Zeroizing<Vec<u8>>` buffer.
    pub fn open_with_password_zeroizing(
        &mut self,
        password: &[u8],
        now_unix: u64,
    ) -> Result<Zeroizing<Vec<u8>>, VaultCryptoError> {
        self.check_openable(now_unix)?;

        let SendProtection::Password {
            kdf_config,
            ref salt_base64,
        } = self.protection
        else {
            return Err(VaultCryptoError::DecryptionFailed);
        };
        kdf_config.validate_bounds()?;
        let salt = decode_32_b64(salt_base64)?;
        let xnonce = decode_24_b64(&self.xnonce_base64)?;
        let mut buf = decode_b64_zeroizing(&self.ciphertext_base64)?;

        let key = DerivedVaultKey::derive_argon2id(password, &salt, kdf_config)?;
        let prot_bytes = send_password_prot_bytes(kdf_config, &salt);

        let aad = build_send_aad(
            &self.send_id,
            self.created_at_unix,
            self.expires_at_unix,
            self.max_views,
            &self.payload_type,
            &prot_bytes,
            &xnonce,
        );
        key.decrypt_in_place(&mut buf, &xnonce, &aad)?;
        self.consume_view();
        Ok(buf)
    }

    /// Opens a password-protected `Singularity Send`, enforcing TTL and max views.
    /// Prefer [`Self::open_with_password_zeroizing`] for automatic memory wiping on drop.
    pub fn open_with_password(
        &mut self,
        password: &[u8],
        now_unix: u64,
    ) -> Result<Vec<u8>, VaultCryptoError> {
        let mut out = self.open_with_password_zeroizing(password, now_unix)?;
        Ok(std::mem::take(&mut *out))
    }

    /// Opens an X25519-protected `Singularity Send`, returning a `Zeroizing<Vec<u8>>` buffer.
    pub fn open_with_x25519_zeroizing(
        &mut self,
        recipient_secret_bytes: &[u8; 32],
        now_unix: u64,
    ) -> Result<Zeroizing<Vec<u8>>, VaultCryptoError> {
        self.check_openable(now_unix)?;

        let SendProtection::X25519 {
            ref ephemeral_public_key_base64,
            ref salt_base64,
        } = self.protection
        else {
            return Err(VaultCryptoError::DecryptionFailed);
        };
        let eph_pub_bytes = decode_32_b64(ephemeral_public_key_base64)?;
        let salt = decode_32_b64(salt_base64)?;
        let xnonce = decode_24_b64(&self.xnonce_base64)?;
        let mut buf = decode_b64_zeroizing(&self.ciphertext_base64)?;

        let recipient_secret = X25519StaticSecret::from(*recipient_secret_bytes);
        let recipient_pub = X25519PublicKey::from(&recipient_secret);
        let eph_pub = X25519PublicKey::from(eph_pub_bytes);
        let shared = recipient_secret.diffie_hellman(&eph_pub);
        if !shared.was_contributory() {
            return Err(VaultCryptoError::DecryptionFailed);
        }

        let (key, prot_bytes) = derive_send_x25519_key_and_prot(
            &salt,
            shared.as_bytes(),
            eph_pub.as_bytes(),
            recipient_pub.as_bytes(),
        )?;

        let aad = build_send_aad(
            &self.send_id,
            self.created_at_unix,
            self.expires_at_unix,
            self.max_views,
            &self.payload_type,
            &prot_bytes,
            &xnonce,
        );
        key.decrypt_in_place(&mut buf, &xnonce, &aad)?;
        self.consume_view();
        Ok(buf)
    }

    /// Opens an X25519-protected `Singularity Send` using the recipient's 32-byte private key.
    /// Prefer [`Self::open_with_x25519_zeroizing`] for automatic memory wiping on drop.
    pub fn open_with_x25519(
        &mut self,
        recipient_secret_bytes: &[u8; 32],
        now_unix: u64,
    ) -> Result<Vec<u8>, VaultCryptoError> {
        let mut out = self.open_with_x25519_zeroizing(recipient_secret_bytes, now_unix)?;
        Ok(std::mem::take(&mut *out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_kdf() -> Argon2idConfig {
        Argon2idConfig {
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
        }
    }

    #[test]
    fn test_hkdf_sha256_rfc5869_test_vector_1() {
        // RFC 5869 Appendix A.1 Test Case 1
        let ikm = [0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let mut okm = [0u8; 42];
        hkdf_sha256(&salt, &ikm, &info, &mut okm).unwrap();
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn test_recovery_key_base32_roundtrip_and_formatting() {
        let rk = RecoveryKey256::generate();
        let formatted = rk.to_formatted_base32();
        // 52 Base32 chars split into 13 groups of 4 with 12 hyphens => 64 chars
        assert_eq!(formatted.len(), 64);
        assert_eq!(formatted.split('-').count(), 13);
        assert!(formatted.split('-').all(|g| g.len() == 4));

        // Lowercase and spaces accepted
        let parsed = RecoveryKey256::from_formatted_base32(&formatted.to_lowercase().replace('-', " "))
            .expect("parse recovery key");
        assert_eq!(parsed.as_bytes(), rk.as_bytes());
        assert_eq!(format!("{:?}", rk), "RecoveryKey256([REDACTED])");
    }

    fn hardened_pin_kdf() -> Argon2idConfig {
        Argon2idConfig {
            memory_kib: MIN_PIN_ARGON2_MEMORY_KIB,
            iterations: MIN_PIN_ARGON2_ITERATIONS,
            parallelism: 1,
        }
    }

    #[test]
    fn test_dek_multi_slots_and_pin_auto_destruction() {
        let dek = DataEncryptionKey::generate();
        let rk = RecoveryKey256::generate();
        let bio_secret = [0x42u8; 32];
        let device_pepper = [0xA5u8; 32];
        let wrong_pepper = [0x5Au8; 32];

        // Weak PIN KDF, short PIN (< 6 bytes), all-zero pepper, and legacy unpeppered API must fail
        assert!(matches!(
            WrappedDekSlot::wrap_pin_code_with_pepper(
                "slot-pin-weak-kdf",
                &dek,
                b"951753",
                &device_pepper,
                fast_kdf(),
                5,
                1000
            ),
            Err(VaultCryptoError::InvalidArgon2Params(_))
        ));
        assert!(matches!(
            WrappedDekSlot::wrap_pin_code_with_pepper(
                "slot-pin-short",
                &dek,
                b"1234",
                &device_pepper,
                hardened_pin_kdf(),
                5,
                1000
            ),
            Err(VaultCryptoError::InvalidKey(_))
        ));
        assert!(matches!(
            WrappedDekSlot::wrap_pin_code_with_pepper(
                "slot-pin-zero-pepper",
                &dek,
                b"951753",
                &[0u8; 32],
                hardened_pin_kdf(),
                5,
                1000
            ),
            Err(VaultCryptoError::InvalidKey(_))
        ));
        #[allow(deprecated)]
        {
            assert!(matches!(
                WrappedDekSlot::wrap_pin_code("slot-legacy", &dek, b"951753", hardened_pin_kdf(), 5, 1000),
                Err(VaultCryptoError::InvalidKey(_))
            ));
        }

        let master_slot =
            WrappedDekSlot::wrap_master_password("slot-master", &dek, b"MasterPass!2026", fast_kdf(), 1000)
                .unwrap();
        let bio_slot =
            WrappedDekSlot::wrap_biometric_os("slot-bio", &dek, "touchid-main", &bio_secret, 1000)
                .unwrap();
        let mut pin_slot = WrappedDekSlot::wrap_pin_code_with_pepper(
            "slot-pin",
            &dek,
            b"951753",
            &device_pepper,
            hardened_pin_kdf(),
            5,
            1000,
        )
        .unwrap();
        let rec_slot =
            WrappedDekSlot::wrap_recovery_key("slot-rec", &dek, &rk, 1000).unwrap();

        assert_eq!(
            master_slot.unwrap_master_password(b"MasterPass!2026").unwrap().as_bytes(),
            dek.as_bytes()
        );
        assert_eq!(
            bio_slot.unwrap_biometric_os(&bio_secret).unwrap().as_bytes(),
            dek.as_bytes()
        );
        assert_eq!(
            rec_slot.unwrap_recovery_key(&rk.to_formatted_base32()).unwrap().as_bytes(),
            dek.as_bytes()
        );

        // Wrong device pepper fails even with the correct PIN
        assert!(matches!(
            pin_slot.unwrap_pin_code_with_pepper(b"951753", &wrong_pepper),
            Err(VaultCryptoError::DecryptionFailed)
        ));
        // Correct PIN + correct pepper resets failed_attempts counter to 0
        assert_eq!(
            pin_slot
                .unwrap_pin_code_with_pepper(b"951753", &device_pepper)
                .unwrap()
                .as_bytes(),
            dek.as_bytes()
        );

        // 4 wrong PIN attempts still leave 1 attempt; correct PIN resets counter
        for _ in 0..4 {
            assert!(matches!(
                pin_slot.unwrap_pin_code_with_pepper(b"000000", &device_pepper),
                Err(VaultCryptoError::DecryptionFailed)
            ));
            assert!(!pin_slot.is_destroyed());
        }
        assert_eq!(
            pin_slot
                .unwrap_pin_code_with_pepper(b"951753", &device_pepper)
                .unwrap()
                .as_bytes(),
            dek.as_bytes()
        );

        // 5 consecutive wrong PIN attempts permanently self-destruct the PIN slot
        for i in 0..4 {
            assert!(
                matches!(
                    pin_slot.unwrap_pin_code_with_pepper(b"111111", &device_pepper),
                    Err(VaultCryptoError::DecryptionFailed)
                ),
                "attempt {} should fail without destroying yet",
                i + 1
            );
        }
        assert!(matches!(
            pin_slot.unwrap_pin_code_with_pepper(b"111111", &device_pepper),
            Err(VaultCryptoError::PinSlotDestroyed)
        ));
        assert!(pin_slot.is_destroyed());
        assert!(pin_slot.wrapped_dek_base64.is_empty());

        // Even the real PIN now fails permanently
        assert!(matches!(
            pin_slot.unwrap_pin_code_with_pepper(b"951753", &device_pepper),
            Err(VaultCryptoError::PinSlotDestroyed)
        ));
    }

    #[test]
    fn test_stream_aead_attachments_multi_chunk_and_tamper_detection() {
        let dek = DataEncryptionKey::generate();
        // 150 KiB payload -> 3 chunks (64 KiB + 64 KiB + 22 KiB)
        let data: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();

        let sealed = seal_attachment_chunks(&dek, "att-1", "passport.pdf", "application/pdf", &data)
            .expect("seal attachment");
        assert_eq!(sealed.chunks_base64.len(), 3);
        let unsealed = unseal_attachment_chunks(&dek, &sealed).expect("unseal attachment");
        assert_eq!(unsealed, data);

        // Empty attachment roundtrip
        let empty = seal_attachment_chunks(&dek, "att-empty", "empty.txt", "text/plain", &[])
            .expect("seal empty");
        assert_eq!(unseal_attachment_chunks(&dek, &empty).unwrap(), Vec::<u8>::new());

        // Truncation attack (dropping final chunk) MUST fail
        let mut truncated = sealed.clone();
        truncated.chunks_base64.pop();
        truncated.plaintext_size = (128 * 1024) as u64;
        assert!(unseal_attachment_chunks(&dek, &truncated).is_err());

        // Chunk reordering attack MUST fail
        let mut reordered = sealed.clone();
        reordered.chunks_base64.swap(0, 1);
        assert!(unseal_attachment_chunks(&dek, &reordered).is_err());
    }

    #[test]
    fn test_singularity_send_password_and_x25519_with_ttl_and_max_views() {
        // Password mode with max_views = 2
        let mut send_pwd = SingularitySendEnvelope::seal_with_password(
            "send-1",
            b"top-secret-api-token",
            SendPayloadType::Text,
            b"share-pass",
            fast_kdf(),
            1_000,
            300,
            2,
        )
        .unwrap();

        assert_eq!(
            send_pwd.open_with_password(b"share-pass", 1_010).unwrap(),
            b"top-secret-api-token"
        );
        assert_eq!(send_pwd.remaining_views(), 1);
        assert_eq!(
            send_pwd.open_with_password(b"share-pass", 1_020).unwrap(),
            b"top-secret-api-token"
        );
        assert_eq!(send_pwd.remaining_views(), 0);
        assert!(send_pwd.ciphertext_base64.is_empty());
        assert!(matches!(
            send_pwd.open_with_password(b"share-pass", 1_025),
            Err(VaultCryptoError::SendExpiredOrExhausted(_))
        ));

        // X25519 mode with TTL expiration & AAD tampering rejection
        let alice = SendX25519Keypair::generate();
        let bob = SendX25519Keypair::generate();
        let mut send_x = SingularitySendEnvelope::seal_with_x25519(
            "send-2",
            b"x25519-encrypted-secret",
            SendPayloadType::File {
                filename: "key.pem".into(),
                mime_type: "application/x-pem-file".into(),
            },
            alice.public_key_bytes(),
            2_000,
            60,
            1,
        )
        .unwrap();

        // Tampering with expires_at_unix must fail AEAD AAD check
        let mut tampered = send_x.clone();
        tampered.expires_at_unix = 9_999_999;
        assert!(tampered.open_with_x25519(alice.secret_key_bytes(), 2_010).is_err());

        // Wrong recipient key fails
        assert!(send_x.open_with_x25519(bob.secret_key_bytes(), 2_010).is_err());

        // Expired timestamp fails
        let mut expired = send_x.clone();
        assert!(matches!(
            expired.open_with_x25519(alice.secret_key_bytes(), 2_061),
            Err(VaultCryptoError::SendExpiredOrExhausted(_))
        ));

        // Valid recipient within TTL succeeds and burns single view
        assert_eq!(
            send_x.open_with_x25519(alice.secret_key_bytes(), 2_030).unwrap(),
            b"x25519-encrypted-secret"
        );
        assert!(send_x.is_expired_or_exhausted(2_031));
    }

    #[test]
    fn test_singularity_send_aad_rejects_field_shift_forgery() {
        // Reproduce the unframed AAD shift attack:
        // created_at_unix = 0x65646362 (LE bytes b"bcde\0\0\0\0", valid UTF-8)
        // and filename = "my_file:key.pem" ("my_" + "file:" + "key.pem").
        // Without length-prefixing & binary payload_type discriminants, shifting 8 bytes
        // into send_id/created_at/expires_at/max_views produced a byte-identical AAD.
        let recipient = SendX25519Keypair::generate();
        let created_at: u64 = 0x65646362;
        let ttl_secs: u64 = 60;
        let max_views: u32 = 1;
        let orig = SingularitySendEnvelope::seal_with_x25519(
            "s",
            b"secret-private-key",
            SendPayloadType::File {
                filename: "my_file:key.pem".into(),
                mime_type: "application/x-pem-file".into(),
            },
            recipient.public_key_bytes(),
            created_at,
            ttl_secs,
            max_views,
        )
        .expect("seal send envelope");

        // Construct the exact 8-byte shifted forged envelope with huge TTL and max_views
        let mut forged = orig.clone();
        let mut forged_send_id_bytes = orig.send_id.as_bytes().to_vec();
        forged_send_id_bytes.extend_from_slice(&orig.created_at_unix.to_le_bytes());
        forged.send_id = String::from_utf8(forged_send_id_bytes).expect("valid UTF-8 forged send_id");
        forged.created_at_unix = orig.expires_at_unix;

        let mut forged_exp_bytes = [0u8; 8];
        forged_exp_bytes[0..4].copy_from_slice(&orig.max_views.to_le_bytes());
        forged_exp_bytes[4..8].copy_from_slice(b"file");
        forged.expires_at_unix = u64::from_le_bytes(forged_exp_bytes);
        forged.max_views = u32::from_le_bytes(*b":my_");
        forged.payload_type = SendPayloadType::File {
            filename: "key.pem".into(),
            mime_type: "application/x-pem-file".into(),
        };

        assert!(forged.expires_at_unix > orig.expires_at_unix);
        assert!(forged.max_views > orig.max_views);

        // Must be rejected by AEAD authentication with DecryptionFailed
        assert!(matches!(
            forged.open_with_x25519(recipient.secret_key_bytes(), orig.expires_at_unix + 10_000),
            Err(VaultCryptoError::DecryptionFailed)
        ));

        // Original envelope still opens cleanly within TTL
        let mut valid = orig;
        assert_eq!(
            valid
                .open_with_x25519(recipient.secret_key_bytes(), created_at + 10)
                .expect("open valid envelope"),
            b"secret-private-key"
        );
    }

    #[test]
    fn test_generate_hybrid_entropy_seed_distinct_and_nonzero() {
        let s1 = generate_hybrid_entropy_seed();
        let s2 = generate_hybrid_entropy_seed();
        assert_ne!(*s1, [0u8; 32]);
        assert_ne!(*s2, [0u8; 32]);
        assert_ne!(*s1, *s2);
    }

    #[test]
    fn test_recovery_key_rejects_chars_after_padding() {
        let rk = RecoveryKey256::generate();
        let formatted = rk.to_formatted_base32();
        // Trailing '=' padding is allowed
        let with_trailing = format!("{}====", formatted);
        assert_eq!(
            parse_recovery_key_base32(&with_trailing).unwrap(),
            *rk.as_bytes()
        );
        // '=' in the middle followed by Base32 characters must fail
        let mid_pad = format!("{}={}", &formatted[..8], &formatted[8..]);
        assert!(matches!(
            parse_recovery_key_base32(&mid_pad),
            Err(VaultCryptoError::InvalidRecoveryKey(_))
        ));

        // Oversized recovery key (> 32 decoded bytes) must fail cleanly
        let oversized = format!("{}AAAA", formatted);
        assert!(matches!(
            parse_recovery_key_base32(&oversized),
            Err(VaultCryptoError::InvalidRecoveryKey(_))
        ));

        // hkdf_sha256_32 must match hkdf_sha256 byte-for-byte
        let mut expected = [0u8; 32];
        hkdf_sha256(b"salt-123", b"ikm-456", b"info-789", &mut expected).unwrap();
        assert_eq!(*hkdf_sha256_32(b"salt-123", b"ikm-456", b"info-789"), expected);
    }
}
