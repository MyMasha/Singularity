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
