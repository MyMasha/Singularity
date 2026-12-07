//! Shared crate-internal helpers for `singularity-vault`:
//! UTF-8 BOM stripping, ASCII case-insensitive matching, domain suffix matching,
//! canonical AAD KDF-parameter encoding, TOTP serde defaults, and random hex IDs.

use crate::crypto::Argon2idConfig;
use rand_core::{OsRng, RngCore};

/// Strips a leading UTF-8 Byte Order Mark (`\u{FEFF}`) if present.
#[inline]
pub(crate) fn strip_utf8_bom(input: &str) -> &str {
    input.strip_prefix('\u{FEFF}').unwrap_or(input)
}

/// ASCII case-insensitive prefix test without heap allocation.
#[inline]
pub(crate) fn starts_with_ascii_ci(input: &str, prefix: &str) -> bool {
    input
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|b| b.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Strips `prefix` from `input` case-insensitively (ASCII) and returns the remainder slice.
#[inline]
pub(crate) fn strip_prefix_ascii_ci<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if starts_with_ascii_ci(input, prefix) && input.is_char_boundary(prefix.len()) {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

/// Returns `true` if lowercase `host_lower` equals `domain_lower` or is a dot-separated subdomain.
#[inline]
pub(crate) fn host_is_or_subdomain_lower(host_lower: &str, domain_lower: &str) -> bool {
    if host_lower.is_empty() || domain_lower.is_empty() {
        return false;
    }
    host_lower == domain_lower
        || (host_lower.len() > domain_lower.len()
            && host_lower.ends_with(domain_lower)
            && host_lower.as_bytes()[host_lower.len() - domain_lower.len() - 1] == b'.')
}

/// Serde default for standard RFC 6238 TOTP digit length (`6`).
#[inline]
pub(crate) fn default_totp_digits() -> u32 {
    6
}

/// Serde default for standard RFC 6238 TOTP period in seconds (`30`).
#[inline]
pub(crate) fn default_totp_period() -> u64 {
    30
}

/// Appends canonical little-endian Argon2id parameters, 32-byte salt, and 24-byte XNonce to an AAD buffer.
#[inline]
pub(crate) fn append_kdf_salt_xnonce(
    aad: &mut Vec<u8>,
    kdf_config: Argon2idConfig,
    salt: &[u8; 32],
    xnonce: &[u8; 24],
) {
    aad.extend_from_slice(&kdf_config.memory_kib.to_le_bytes());
    aad.extend_from_slice(&kdf_config.iterations.to_le_bytes());
    aad.extend_from_slice(&kdf_config.parallelism.to_le_bytes());
    aad.extend_from_slice(salt);
    aad.extend_from_slice(xnonce);
}

/// Generates a random 64-bit CSPRNG hex identifier formatted as `{prefix}-{16 hex chars}`.
pub(crate) fn generate_random_hex_id(prefix: &str) -> String {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    let mut hex_buf = [0u8; 16];
    let _ = hex::encode_to_slice(bytes, &mut hex_buf);
    let mut out = String::with_capacity(prefix.len() + 1 + 16);
    out.push_str(prefix);
    out.push('-');
    // SAFETY/infallible: hex::encode_to_slice only writes ASCII hex digits
    if let Ok(hex_str) = std::str::from_utf8(&hex_buf) {
        out.push_str(hex_str);
    }
    out
}

macro_rules! define_hmac_infallible {
    ($fn_name:ident, $hash_ty:ty, $digest_trait:path, $doc:literal) => {
        #[doc = $doc]
        pub(crate) fn $fn_name(key: &[u8]) -> hmac::Hmac<$hash_ty> {
            use $digest_trait as _;
            use hmac::{
                digest::{Key, KeyInit},
                Hmac,
            };
            use zeroize::Zeroize;

            let mut key_block = Key::<Hmac<$hash_ty>>::default();
            if key.len() > key_block.len() {
                let mut digest = <$hash_ty>::digest(key);
                let n = digest.len().min(key_block.len());
                key_block[..n].copy_from_slice(&digest[..n]);
                digest.as_mut_slice().zeroize();
            } else {
                key_block[..key.len()].copy_from_slice(key);
            }
            let mac = Hmac::<$hash_ty>::new(&key_block);
            key_block.as_mut_slice().zeroize();
            mac
        }
    };
}

define_hmac_infallible!(
    hmac_sha1_infallible,
    sha1::Sha1,
    sha1::Digest,
    "Infallibly initializes HMAC-SHA1 for any key length (RFC 2104 §2), zeroizing temporary key buffers."
);
define_hmac_infallible!(
    hmac_sha256_infallible,
    sha2::Sha256,
    sha2::Digest,
    "Infallibly initializes HMAC-SHA256 for any key length (RFC 2104 §2), zeroizing temporary key buffers."
);
define_hmac_infallible!(
    hmac_sha512_infallible,
    sha2::Sha512,
    sha2::Digest,
    "Infallibly initializes HMAC-SHA512 for any key length (RFC 2104 §2), zeroizing temporary key buffers."
);

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};

    #[test]
    fn test_infallible_hmac_parity_across_all_key_lengths() {
        let msg = b"singularity-vault-hmac-parity-message";
        for key_len in [0usize, 1, 20, 32, 63, 64, 65, 127, 128, 129, 256] {
            let key: Vec<u8> = (0..key_len).map(|i| (i.wrapping_mul(31) & 0xFF) as u8).collect();

            let mut m1 = hmac_sha1_infallible(&key);
            m1.update(msg);
            let mut r1 = Hmac::<sha1::Sha1>::new_from_slice(&key).unwrap();
            r1.update(msg);
            assert_eq!(m1.finalize().into_bytes(), r1.finalize().into_bytes());

            let mut m256 = hmac_sha256_infallible(&key);
            m256.update(msg);
            let mut r256 = Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
            r256.update(msg);
            assert_eq!(m256.finalize().into_bytes(), r256.finalize().into_bytes());

            let mut m512 = hmac_sha512_infallible(&key);
            m512.update(msg);
            let mut r512 = Hmac::<sha2::Sha512>::new_from_slice(&key).unwrap();
            r512.update(msg);
            assert_eq!(m512.finalize().into_bytes(), r512.finalize().into_bytes());
        }
    }
}

