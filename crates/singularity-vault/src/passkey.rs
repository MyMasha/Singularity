//! FIDO2 / WebAuthn Level 3 Software Passkey Authenticator (Asymmetric Ed25519 / COSE EdDSA -8
//! and NIST P-256 / COSE ES256 -7 with RFC 6979 Deterministic ECDSA, Canonical CTAP2 CBOR/COSE
//! Attestation Encoding, `prf`/`hmac-secret` HKDF Extension, Strict RP ID Validation, and WebAuthn Signal API Level 3).

use crate::crypto::hkdf_sha256;
use crate::matcher::is_public_suffix;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// WebAuthn authenticatorData flag bits (W3C WebAuthn Level 2/3 §6.1).
pub const WEBAUTHN_FLAG_UP: u8 = 0x01; // User Present
pub const WEBAUTHN_FLAG_UV: u8 = 0x04; // User Verified
pub const WEBAUTHN_FLAG_BE: u8 = 0x08; // Backup Eligible
pub const WEBAUTHN_FLAG_BS: u8 = 0x10; // Backup State
pub const WEBAUTHN_FLAG_AT: u8 = 0x40; // Attested Credential Data Included
pub const WEBAUTHN_FLAG_ED: u8 = 0x80; // Extension Data Included

/// 16-byte Singularity Vault Software Authenticator AAGUID (UUID `53696e67-756c-4a72-8974-795661756c74`).
pub const SINGULARITY_PASSKEY_AAGUID: [u8; 16] = [
    0x53, 0x69, 0x6e, 0x67, 0x75, 0x6c, 0x4a, 0x72, 0x89, 0x74, 0x79, 0x56, 0x61, 0x75, 0x6c, 0x74,
];

/// COSE algorithm identifier supported for stored passkeys (IANA COSE Algorithms Registry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[repr(i32)]
pub enum PasskeyAlgorithm {
    #[default]
    Ed25519 = -8,
    Es256 = -7,
    Rs256 = -257,
}

impl PasskeyAlgorithm {
    pub fn cose_alg_id(self) -> i32 {
        self as i32
    }

    pub fn from_cose_alg_id(alg: i32) -> Option<Self> {
        match alg {
            -8 => Some(PasskeyAlgorithm::Ed25519),
            -7 => Some(PasskeyAlgorithm::Es256),
            -257 => Some(PasskeyAlgorithm::Rs256),
            _ => None,
        }
    }
}

/// Audit log entry recording passkey lifecycle and authentication events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAuditEvent {
    pub timestamp_unix: u64,
    pub action: String,
    pub rp_id: String,
    pub origin: Option<String>,
    pub user_verified: bool,
}

/// Resident Passkey credential stored inside the encrypted `.singularity-vault`.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredPasskeyCredential {
    pub credential_id_hex: String,
    pub rp_id: String,
    pub user_handle_hex: String,
    pub user_display_name: String,
    #[serde(default)]
    pub public_key_hex: String,
    pub secret_seed_hex: String,
    pub sign_count: u32,
    #[serde(default)]
    pub algorithm: PasskeyAlgorithm,
    #[serde(default)]
    pub rp_name: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub created_at_unix: u64,
    #[serde(default)]
    pub last_used_at_unix: Option<u64>,
    #[serde(default)]
    pub linked_item_id: Option<String>,
    #[serde(default)]
    pub trashed_at: Option<u64>,
    #[serde(default)]
    pub audit_log: Vec<PasskeyAuditEvent>,
}

impl fmt::Debug for StoredPasskeyCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPasskeyCredential")
            .field("credential_id_hex", &self.credential_id_hex)
            .field("rp_id", &self.rp_id)
            .field("rp_name", &self.rp_name)
            .field("user_handle_hex", &self.user_handle_hex)
            .field("user_name", &self.user_name)
            .field("user_display_name", &self.user_display_name)
            .field("public_key_hex", &self.public_key_hex)
            .field("secret_seed_hex", &"[REDACTED]")
            .field("sign_count", &self.sign_count)
            .field("algorithm", &self.algorithm)
            .field("created_at_unix", &self.created_at_unix)
            .field("last_used_at_unix", &self.last_used_at_unix)
            .field("linked_item_id", &self.linked_item_id)
            .field("trashed_at", &self.trashed_at)
            .field("audit_log_len", &self.audit_log.len())
            .finish()
    }
}

impl Drop for StoredPasskeyCredential {
    fn drop(&mut self) {
        self.secret_seed_hex.zeroize();
    }
}

/// WebAuthn `AuthenticatorAssertionResponse` produced by Singularity's Ed25519 passkey authenticator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAssertionResponse {
    pub credential_id_hex: String,
    pub rp_id_hash_hex: String,
    pub public_key_hex: String,
    pub flags_byte: u8,
    pub sign_count: u32,
    pub authenticator_data_hex: String,
    pub signature_hex: String,
}

/// WebAuthn registration attestation output containing canonical CBOR attestationObject & COSE key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyAttestationObject {
    pub credential_id_hex: String,
    pub aaguid_hex: String,
    pub cose_public_key_cbor: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub attestation_object_cbor: Vec<u8>,
}

/// Output of the WebAuthn `prf` / CTAP2 `hmac-secret` extension derived via HKDF-SHA256.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PrfExtensionOutput {
    pub first: [u8; 32],
    pub second: Option<[u8; 32]>,
}

impl fmt::Debug for PrfExtensionOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrfExtensionOutput")
            .field("first", &"[REDACTED]")
            .field("second", &self.second.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Validates a WebAuthn Relying Party ID (`rpId`) per W3C WebAuthn Level 3 §5.4.2:
/// must be a valid registrable domain string (`eTLD+1` or subdomain, or `localhost`), lowercased,
/// with no scheme, port, path, wildcard, whitespace, public suffix, or raw IP address.
pub fn validate_rp_id(rp_id: &str) -> Result<String, String> {
    let normalized = rp_id.trim().to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > 253 {
        return Err("WebAuthn rp_id must be 1..=253 ASCII characters".into());
    }
    if normalized.contains("://")
        || normalized.contains('/')
        || normalized.contains('\\')
        || normalized.contains(':')
        || normalized.contains('*')
        || normalized.contains('@')
        || normalized.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("Invalid WebAuthn rp_id '{}'", rp_id));
    }
    if normalized.starts_with('.') || normalized.ends_with('.') || normalized.contains("..") {
        return Err(format!("Malformed domain labels in rp_id '{}'", rp_id));
    }
    if normalized.starts_with('[') || normalized.ends_with(']') {
        return Err(format!(
            "Raw IPv6 address '{}' is not a valid WebAuthn rp_id",
            rp_id
        ));
    }
    // Single-pass label validation & IPv4/numeric-TLD rejection (avoids allocating Vec<&str>)
    let mut label_count = 0usize;
    let mut all_ipv4_octets = true;
    let mut last_label = "";
    for label in normalized.split('.') {
        label_count += 1;
        last_label = label;
        if label_count > 4 || label.parse::<u8>().is_err() {
            all_ipv4_octets = false;
        }
        if label.is_empty() || label.len() > 63 {
            return Err(format!("Invalid label length in rp_id '{}'", rp_id));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "Domain label '{}' in rp_id cannot start or end with '-'",
                label
            ));
        }
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(format!(
                "Invalid character in rp_id label '{}'",
                label
            ));
        }
    }
    let last_is_numeric_or_hex = !last_label.is_empty()
        && (last_label.bytes().all(|b| b.is_ascii_digit())
            || (last_label.len() > 2
                && last_label.starts_with("0x")
                && last_label[2..].bytes().all(|b| b.is_ascii_hexdigit())));
    if (label_count == 4 && all_ipv4_octets)
        || (normalized != "localhost" && last_is_numeric_or_hex)
    {
        return Err(format!(
            "Raw IPv4 or numeric-TLD address '{}' is not a valid WebAuthn rp_id",
            rp_id
        ));
    }
    // W3C WebAuthn Level 3 §5.4.2: reject single-label TLDs (other than "localhost")
    // and known multi-label public suffixes (must be at least an eTLD+1).
    if normalized != "localhost" && (!normalized.contains('.') || is_public_suffix(&normalized)) {
        return Err(format!(
            "Public suffix '{}' is not a valid WebAuthn rp_id (must be at least eTLD+1 or 'localhost')",
            rp_id
        ));
    }
    Ok(normalized)
}

// --- Pure-Rust Canonical CTAP2 CBOR Encoder (RFC 8949 §4.2) ---

fn cbor_write_type_and_arg(major: u8, arg: u64, out: &mut Vec<u8>) {
    let major_bits = major << 5;
    if arg < 24 {
        out.push(major_bits | (arg as u8));
    } else if arg <= u8::MAX as u64 {
        out.push(major_bits | 24);
        out.push(arg as u8);
    } else if arg <= u16::MAX as u64 {
        out.push(major_bits | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u32::MAX as u64 {
        out.push(major_bits | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(major_bits | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

fn cbor_write_uint(v: u64, out: &mut Vec<u8>) {
    cbor_write_type_and_arg(0, v, out);
}

fn cbor_write_int(v: i64, out: &mut Vec<u8>) {
    if v >= 0 {
        cbor_write_type_and_arg(0, v as u64, out);
    } else {
        // CBOR negative int encodes (-1 - n) as major 1 with argument n
        let n = (-1i128 - i128::from(v)) as u64;
        cbor_write_type_and_arg(1, n, out);
    }
}

fn cbor_write_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    cbor_write_type_and_arg(2, bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn cbor_write_text(text: &str, out: &mut Vec<u8>) {
    cbor_write_type_and_arg(3, text.len() as u64, out);
    out.extend_from_slice(text.as_bytes());
}

fn cbor_write_map_header(len: usize, out: &mut Vec<u8>) {
    cbor_write_type_and_arg(5, len as u64, out);
}

/// Encodes a 32-byte Ed25519 public key into a CTAP2 canonical CBOR COSE_Key (OKP / EdDSA -8 / Ed25519).
/// Map entries in canonical CTAP2 key order: `{ 1: 1 (OKP), 3: -8 (EdDSA), -1: 6 (Ed25519), -2: bstr(x) }`.
pub fn encode_cose_ed25519_public_key(public_key: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    cbor_write_map_header(4, &mut out);
    // 1: kty = 1 (OKP)
    cbor_write_uint(1, &mut out);
    cbor_write_uint(1, &mut out);
    // 3: alg = -8 (EdDSA)
    cbor_write_uint(3, &mut out);
    cbor_write_int(-8, &mut out);
    // -1: crv = 6 (Ed25519)
    cbor_write_int(-1, &mut out);
    cbor_write_uint(6, &mut out);
    // -2: x = 32-byte public key
    cbor_write_int(-2, &mut out);
    cbor_write_bytes(public_key, &mut out);
    out
}

/// Encodes an uncompressed P-256 (ES256, alg -7) public key `(x, y)` into canonical CTAP2 COSE_Key CBOR.
pub fn encode_cose_es256_public_key(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(80);
    cbor_write_map_header(5, &mut out);
    cbor_write_uint(1, &mut out);
    cbor_write_uint(2, &mut out); // EC2
    cbor_write_uint(3, &mut out);
    cbor_write_int(-7, &mut out); // ES256
    cbor_write_int(-1, &mut out);
    cbor_write_uint(1, &mut out); // P-256
    cbor_write_int(-2, &mut out);
    cbor_write_bytes(x, &mut out);
    cbor_write_int(-3, &mut out);
    cbor_write_bytes(y, &mut out);
    out
}

/// Encodes an RSA (RS256, alg -257) public key `(n, e)` into canonical CTAP2 COSE_Key CBOR.
pub fn encode_cose_rs256_public_key(modulus_n: &[u8], exponent_e: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + modulus_n.len() + exponent_e.len());
    cbor_write_map_header(4, &mut out);
    cbor_write_uint(1, &mut out);
    cbor_write_uint(3, &mut out); // RSA
    cbor_write_uint(3, &mut out);
    cbor_write_int(-257, &mut out); // RS256
    cbor_write_int(-1, &mut out);
    cbor_write_bytes(modulus_n, &mut out);
    cbor_write_int(-2, &mut out);
    cbor_write_bytes(exponent_e, &mut out);
    out
}

/// Builds a W3C WebAuthn `authenticatorData` byte buffer.
/// When `attested_cred_data` is `Some((aaguid, credential_id, cose_public_key_cbor))`,
/// sets the `AT` (`0x40`) flag and appends `aaguid || u16_be(cred_id.len()) || cred_id || cose_public_key_cbor`.
pub fn build_authenticator_data(
    rp_id: &str,
    flags: u8,
    sign_count: u32,
    attested_cred_data: Option<(&[u8; 16], &[u8], &[u8])>,
) -> Result<Vec<u8>, String> {
    let normalized_rp = validate_rp_id(rp_id)?;
    let rp_id_hash: [u8; 32] = Sha256::digest(normalized_rp.as_bytes()).into();

    let mut effective_flags = flags;
    if attested_cred_data.is_some() {
        effective_flags |= WEBAUTHN_FLAG_AT;
    }

    let extra_len = attested_cred_data
        .map(|(_, cid, pk)| {
            16usize
                .saturating_add(2)
                .saturating_add(cid.len())
                .saturating_add(pk.len())
        })
        .unwrap_or(0);
    let mut auth_data = Vec::with_capacity(37usize.saturating_add(extra_len));
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(effective_flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());

    if let Some((aaguid, cred_id, cose_pub_key)) = attested_cred_data {
        let cred_len: u16 = cred_id
            .len()
            .try_into()
            .map_err(|_| "WebAuthn credential ID exceeds 65535 bytes".to_string())?;
        auth_data.extend_from_slice(aaguid);
        auth_data.extend_from_slice(&cred_len.to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(cose_pub_key);
    }

    Ok(auth_data)
}

/// Encodes a WebAuthn `"none"` CBOR `attestationObject` in canonical CTAP2 key order:
/// `{ "fmt": "none", "attStmt": {}, "authData": bstr(auth_data) }`.
pub fn encode_cbor_attestation_object(auth_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36 + auth_data.len());
    cbor_write_map_header(3, &mut out);
    // Canonical CTAP2 CBOR text-key order: shorter byte length first, then lexicographic:
    // "fmt" (3) < "attStmt" (7) < "authData" (8)
    cbor_write_text("fmt", &mut out);
    cbor_write_text("none", &mut out);
    cbor_write_text("attStmt", &mut out);
    cbor_write_map_header(0, &mut out);
    cbor_write_text("authData", &mut out);
    cbor_write_bytes(auth_data, &mut out);
    out
}

/// Pure-Rust NIST P-256 (secp256r1) + SHA-256 + RFC 6979 deterministic ECDSA (COSE ES256, alg -7)
/// with strict ASN.1 DER signature encoding/decoding and zero external ECC crate dependencies.
mod p256_es256 {
    use super::*;

    type U256 = [u64; 4]; // Little-endian 64-bit limbs: [l0 (LSB), l1, l2, l3 (MSB)]

    /// Field prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1
    const P: U256 = [
        0xFFFF_FFFF_FFFF_FFFF,
        0x0000_0000_FFFF_FFFF,
        0x0000_0000_0000_0000,
        0xFFFF_FFFF_0000_0001,
    ];
    /// p - 2 for Fermat modular inversion in F_p
    const P_MINUS_2: U256 = [
        0xFFFF_FFFF_FFFF_FFFD,
        0x0000_0000_FFFF_FFFF,
        0x0000_0000_0000_0000,
        0xFFFF_FFFF_0000_0001,
    ];
    /// Curve parameter b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
    const B_STD: U256 = [
        0x3BCE_3C3E_27D2_604B,
        0x651D_06B0_CC53_B0F6,
        0xB3EB_BD55_7698_86BC,
        0x5AC6_35D8_AA3A_93E7,
    ];
    /// Generator X coordinate G_x
    const GX_STD: U256 = [
        0xF4A1_3945_D898_C296,
        0x7703_7D81_2DEB_33A0,
        0xF8BC_E6E5_63A4_40F2,
        0x6B17_D1F2_E12C_4247,
    ];
    /// Generator Y coordinate G_y
    const GY_STD: U256 = [
        0xCBB6_4068_37BF_51F5,
        0x2BCE_3357_6B31_5ECE,
        0x8EE7_EB4A_7C0F_9E16,
        0x4FE3_42E2_FE1A_7F9B,
    ];
    /// Group order n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    const N: U256 = [
        0xF3B9_CAC2_FC63_2551,
        0xBCE6_FAAD_A717_9E84,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_0000_0000,
    ];
    /// n - 2 for Fermat modular inversion in F_n
    const N_MINUS_2: U256 = [
        0xF3B9_CAC2_FC63_254F,
        0xBCE6_FAAD_A717_9E84,
        0xFFFF_FFFF_FFFF_FFFF,
        0xFFFF_FFFF_0000_0000,
    ];
    /// (n - 1) / 2 for low-S canonicalization
    const N_HALF: U256 = [
        0x79DC_E561_7E31_92A8,
        0xDE73_7D56_D38B_CF42,
        0x7FFF_FFFF_FFFF_FFFF,
        0x7FFF_FFFF_8000_0000,
    ];

    const ZERO: U256 = [0, 0, 0, 0];
    const ONE: U256 = [1, 0, 0, 0];

    const P_N0: u64 = mont_neg_inv64(P[0]);
    const P_R: U256 = u256_sub(ZERO, P).0;
    const P_R2: U256 = compute_r2(P);

    const N_N0: u64 = mont_neg_inv64(N[0]);
    const N_R: U256 = u256_sub(ZERO, N).0;
    const N_R2: U256 = compute_r2(N);

    const B_MONT: U256 = fp_to_mont(B_STD);
    const B3_MONT: U256 = fp_add(fp_double(B_MONT), B_MONT);
    const A_MONT: U256 = fp_sub(ZERO, fp_add(fp_double(P_R), P_R)); // -3 mod P in Montgomery form
    const GX_MONT: U256 = fp_to_mont(GX_STD);
    const GY_MONT: U256 = fp_to_mont(GY_STD);

    const fn mont_neg_inv64(m0: u64) -> u64 {
        let mut inv = 1u64;
        let mut i = 0;
        while i < 6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
            i += 1;
        }
        inv.wrapping_neg()
    }

    const fn u256_is_zero(a: U256) -> bool {
        (a[0] | a[1] | a[2] | a[3]) == 0
    }

    const fn u256_eq(a: U256, b: U256) -> bool {
        ((a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2]) | (a[3] ^ b[3])) == 0
    }

    const fn u256_gte(a: U256, b: U256) -> bool {
        let (_, borrow) = u256_sub(a, b);
        !borrow
    }

    const fn u256_select(cond: bool, a: U256, b: U256) -> U256 {
        let mask = 0u64.wrapping_sub(cond as u64);
        let nmask = !mask;
        [
            (a[0] & mask) | (b[0] & nmask),
            (a[1] & mask) | (b[1] & nmask),
            (a[2] & mask) | (b[2] & nmask),
            (a[3] & mask) | (b[3] & nmask),
        ]
    }

    const fn u256_add(a: U256, b: U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        let mut i = 0;
        while i < 4 {
            let sum = (a[i] as u128) + (b[i] as u128) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
            i += 1;
        }
        (out, carry != 0)
    }

    const fn u256_sub(a: U256, b: U256) -> (U256, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        let mut i = 0;
        while i < 4 {
            let (d1, b1) = a[i].overflowing_sub(b[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            out[i] = d2;
            borrow = (b1 as u64) | (b2 as u64);
            i += 1;
        }
        (out, borrow != 0)
    }

    const fn mod_add(a: U256, b: U256, m: U256) -> U256 {
        let (sum, carry) = u256_add(a, b);
        let (sub, borrow) = u256_sub(sum, m);
        u256_select(carry || !borrow, sub, sum)
    }

    const fn mod_sub(a: U256, b: U256, m: U256) -> U256 {
        let (diff, borrow) = u256_sub(a, b);
        let (wrapped, _) = u256_add(diff, m);
        u256_select(borrow, wrapped, diff)
    }

    const fn compute_r2(m: U256) -> U256 {
        let mut acc = u256_sub(ZERO, m).0; // R mod m = 2^256 - m
        let mut i = 0;
        while i < 256 {
            acc = mod_add(acc, acc, m);
            i += 1;
        }
        acc
    }

    const fn mont_mul(a: U256, b: U256, m: U256, n0_prime: u64) -> U256 {
        let mut t = [0u64; 9];
        let mut i = 0;
        while i < 4 {
            let mut carry = 0u128;
            let mut j = 0;
            while j < 4 {
                let prod = (a[i] as u128) * (b[j] as u128) + (t[i + j] as u128) + carry;
                t[i + j] = prod as u64;
                carry = prod >> 64;
                j += 1;
            }
            t[i + 4] = carry as u64;
            i += 1;
        }
        let mut i = 0;
        while i < 4 {
            let u = t[i].wrapping_mul(n0_prime);
            let mut carry = 0u128;
            let mut j = 0;
            while j < 4 {
                let acc = (t[i + j] as u128) + (u as u128) * (m[j] as u128) + carry;
                t[i + j] = acc as u64;
                carry = acc >> 64;
                j += 1;
            }
            let mut k = i + 4;
            while k < 9 {
                let acc = (t[k] as u128) + carry;
                t[k] = acc as u64;
                carry = acc >> 64;
                k += 1;
            }
            i += 1;
        }
        let res = [t[4], t[5], t[6], t[7]];
        let (sub, borrow) = u256_sub(res, m);
        u256_select(t[8] != 0 || !borrow, sub, res)
    }

    #[inline]
    const fn fp_to_mont(a: U256) -> U256 {
        mont_mul(a, P_R2, P, P_N0)
    }

    #[inline]
    const fn fp_from_mont(a: U256) -> U256 {
        mont_mul(a, ONE, P, P_N0)
    }

    #[inline]
    const fn fp_add(a: U256, b: U256) -> U256 {
        mod_add(a, b, P)
    }

    #[inline]
    const fn fp_sub(a: U256, b: U256) -> U256 {
        mod_sub(a, b, P)
    }

    #[inline]
    const fn fp_double(a: U256) -> U256 {
        mod_add(a, a, P)
    }

    #[inline]
    const fn fp_mul(a: U256, b: U256) -> U256 {
        mont_mul(a, b, P, P_N0)
    }

    #[inline]
    const fn fp_sq(a: U256) -> U256 {
        mont_mul(a, a, P, P_N0)
    }

    fn fp_inv(a_mont: U256) -> U256 {
        mont_pow(a_mont, P_MINUS_2, P, P_N0, P_R)
    }

    #[inline]
    const fn fn_to_mont(a: U256) -> U256 {
        mont_mul(a, N_R2, N, N_N0)
    }

    #[inline]
    const fn fn_from_mont(a: U256) -> U256 {
        mont_mul(a, ONE, N, N_N0)
    }

    #[inline]
    const fn fn_add(a: U256, b: U256) -> U256 {
        mod_add(a, b, N)
    }

    #[inline]
    const fn fn_mul(a: U256, b: U256) -> U256 {
        fn_from_mont(mont_mul(fn_to_mont(a), fn_to_mont(b), N, N_N0))
    }

    fn fn_inv(a: U256) -> U256 {
        fn_from_mont(mont_pow(fn_to_mont(a), N_MINUS_2, N, N_N0, N_R))
    }

    fn mont_pow(base_mont: U256, exp: U256, m: U256, n0: u64, one_mont: U256) -> U256 {
        let mut acc = one_mont;
        for limb_idx in (0..4).rev() {
            let limb = exp[limb_idx];
            for bit_idx in (0..64).rev() {
                acc = mont_mul(acc, acc, m, n0);
                let multiplied = mont_mul(acc, base_mont, m, n0);
                acc = u256_select(((limb >> bit_idx) & 1) == 1, multiplied, acc);
            }
        }
        acc
    }

    fn u256_from_be_bytes(bytes: &[u8; 32]) -> U256 {
        [
            u64::from_be_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
            u64::from_be_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            u64::from_be_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            u64::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
        ]
    }

    fn u256_to_be_bytes(a: U256) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&a[3].to_be_bytes());
        out[8..16].copy_from_slice(&a[2].to_be_bytes());
        out[16..24].copy_from_slice(&a[1].to_be_bytes());
        out[24..32].copy_from_slice(&a[0].to_be_bytes());
        out
    }

    #[inline]
    fn reduce_mod_n(a: U256) -> U256 {
        let (sub, borrow) = u256_sub(a, N);
        u256_select(!borrow, sub, a)
    }

    /// Homogeneous projective point `(X : Y : Z)` with `(x, y) = (X/Z, Y/Z)` in Montgomery form mod P.
    #[derive(Clone, Copy)]
    struct ProjPoint {
        x: U256,
        y: U256,
        z: U256,
    }

    impl ProjPoint {
        const INFINITY: Self = Self {
            x: ZERO,
            y: P_R,
            z: ZERO,
        };

        const GENERATOR: Self = Self {
            x: GX_MONT,
            y: GY_MONT,
            z: P_R,
        };

        #[inline]
        fn is_infinity(self) -> bool {
            u256_is_zero(self.z)
        }

        #[inline]
        fn select(cond: bool, a: Self, b: Self) -> Self {
            Self {
                x: u256_select(cond, a.x, b.x),
                y: u256_select(cond, a.y, b.y),
                z: u256_select(cond, a.z, b.z),
            }
        }

        #[inline]
        fn zeroize(&mut self) {
            self.x.zeroize();
            self.y.zeroize();
            self.z.zeroize();
        }
    }

    /// Complete branchless projective point addition on prime-order P-256
    /// (Renes-Costello-Batina 2016, ePrint 2015/1060, Algorithm 1 specialized to `a = -3`, `b3 = 3b`).
    /// Valid for all pairs `(p1, p2)` including `p1 == O`, `p2 == O`, `p1 == p2`, and `p1 == -p2`
    /// with zero secret-dependent branches.
    fn point_add(p1: ProjPoint, p2: ProjPoint) -> ProjPoint {
        let mut t0 = fp_mul(p1.x, p2.x);
        let mut t1 = fp_mul(p1.y, p2.y);
        let mut t2 = fp_mul(p1.z, p2.z);
        let t3 = fp_sub(
            fp_mul(fp_add(p1.x, p1.y), fp_add(p2.x, p2.y)),
            fp_add(t0, t1),
        ); // X1*Y2 + X2*Y1
        let mut t4 = fp_sub(
            fp_mul(fp_add(p1.x, p1.z), fp_add(p2.x, p2.z)),
            fp_add(t0, t2),
        ); // X1*Z2 + X2*Z1
        let t5 = fp_sub(
            fp_mul(fp_add(p1.y, p1.z), fp_add(p2.y, p2.z)),
            fp_add(t1, t2),
        ); // Y1*Z2 + Y2*Z1

        let mut z3 = fp_add(fp_mul(B3_MONT, t2), fp_mul(A_MONT, t4));
        let mut x3 = fp_sub(t1, z3);
        z3 = fp_add(t1, z3);
        let mut y3 = fp_mul(x3, z3);

        t1 = fp_add(fp_double(t0), t0); // 3 * X1 * X2
        t2 = fp_mul(A_MONT, t2); // a * Z1 * Z2
        t4 = fp_mul(B3_MONT, t4); // b3 * (X1*Z2 + X2*Z1)
        t1 = fp_add(t1, t2); // 3*X1*X2 + a*Z1*Z2
        t2 = fp_mul(A_MONT, fp_sub(t0, t2)); // a * (X1*X2 - a*Z1*Z2)
        t4 = fp_add(t4, t2);
        t0 = fp_mul(t1, t4);
        y3 = fp_add(y3, t0);

        t0 = fp_mul(t5, t4);
        x3 = fp_sub(fp_mul(t3, x3), t0);
        t0 = fp_mul(t3, t1);
        z3 = fp_add(fp_mul(t5, z3), t0);

        t0.zeroize();
        t1.zeroize();
        t2.zeroize();
        t4.zeroize();

        ProjPoint {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Straight-line complete projective point doubling on P-256 (`point_add(p, p)`).
    #[inline]
    fn point_double(p: ProjPoint) -> ProjPoint {
        point_add(p, p)
    }

    /// Constant-time double-and-add-always scalar multiplication `scalar * base` using
    /// complete branchless Renes-Costello-Batina addition and masked selection.
    fn scalar_mul(scalar: U256, base: ProjPoint) -> ProjPoint {
        let mut acc = ProjPoint::INFINITY;
        for limb_idx in (0..4).rev() {
            let mut limb = scalar[limb_idx];
            for bit_idx in (0..64).rev() {
                acc = point_double(acc);
                let mut added = point_add(acc, base);
                let bit = ((limb >> bit_idx) & 1) == 1;
                acc = ProjPoint::select(bit, added, acc);
                added.zeroize();
            }
            limb.zeroize();
        }
        acc
    }

    fn to_affine(p: ProjPoint) -> Option<(U256, U256)> {
        if p.is_infinity() {
            return None;
        }
        let z_inv = fp_inv(p.z);
        let x = fp_from_mont(fp_mul(p.x, z_inv));
        let y = fp_from_mont(fp_mul(p.y, z_inv));
        Some((x, y))
    }

    fn validate_affine_point(x: U256, y: U256) -> Result<ProjPoint, String> {
        if u256_gte(x, P) || u256_gte(y, P) {
            return Err("P-256 public key coordinate exceeds field prime".into());
        }
        let xm = fp_to_mont(x);
        let ym = fp_to_mont(y);
        let lhs = fp_sq(ym);
        let x2 = fp_sq(xm);
        let x3 = fp_mul(x2, xm);
        let three_x = fp_add(fp_double(xm), xm);
        let rhs = fp_add(fp_sub(x3, three_x), B_MONT);
        if !u256_eq(lhs, rhs) {
            return Err("P-256 public key point is not on secp256r1 curve".into());
        }
        Ok(ProjPoint {
            x: xm,
            y: ym,
            z: P_R,
        })
    }

    /// Generates a cryptographically uniform P-256 private scalar `d in [1, n - 1]`.
    pub(super) fn generate_private_key_bytes() -> Zeroizing<[u8; 32]> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        loop {
            OsRng.fill_bytes(bytes.as_mut());
            let d = u256_from_be_bytes(&bytes);
            if !u256_is_zero(d) && !u256_gte(d, N) {
                return bytes;
            }
        }
    }

    /// Derives the uncompressed SEC1 P-256 public key `0x04 || x || y` (65 bytes) from `d_bytes`.
    pub(super) fn derive_public_key_uncompressed(d_bytes: &[u8; 32]) -> Result<[u8; 65], String> {
        let d = Zeroizing::new(u256_from_be_bytes(d_bytes));
        if u256_is_zero(*d) || u256_gte(*d, N) {
            return Err("Invalid P-256 private scalar (must satisfy 1 <= d < n)".into());
        }
        let mut q = scalar_mul(*d, ProjPoint::GENERATOR);
        let affine = to_affine(q);
        q.zeroize();
        let (x, y) = affine.ok_or_else(|| "Derived P-256 point at infinity".to_string())?;
        let mut out = [0u8; 65];
        out[0] = 0x04;
        out[1..33].copy_from_slice(&u256_to_be_bytes(x));
        out[33..65].copy_from_slice(&u256_to_be_bytes(y));
        Ok(out)
    }

    /// Decodes and validates a 65-byte uncompressed SEC1 P-256 public key `0x04 || x || y`.
    pub(super) fn decode_public_key_uncompressed(
        sec1_bytes: &[u8],
    ) -> Result<([u8; 32], [u8; 32]), String> {
        if sec1_bytes.len() != 65 || sec1_bytes[0] != 0x04 {
            return Err("Invalid ES256 uncompressed SEC1 public key (expected 65 bytes starting with 0x04)".into());
        }
        let mut x_bytes = [0u8; 32];
        let mut y_bytes = [0u8; 32];
        x_bytes.copy_from_slice(&sec1_bytes[1..33]);
        y_bytes.copy_from_slice(&sec1_bytes[33..65]);
        let x = u256_from_be_bytes(&x_bytes);
        let y = u256_from_be_bytes(&y_bytes);
        let _ = validate_affine_point(x, y)?;
        Ok((x_bytes, y_bytes))
    }

    fn hmac_sha256(key: &[u8; 32], chunks: &[&[u8]]) -> Result<[u8; 32], String> {
        let mut mac = Hmac::<Sha256>::new_from_slice(key)
            .map_err(|_| "HMAC-SHA256 initialization failed".to_string())?;
        for chunk in chunks {
            mac.update(chunk);
        }
        Ok(mac.finalize().into_bytes().into())
    }

    /// RFC 6979 §3.2 deterministic ECDSA (P-256 + SHA-256), returning raw `(r, s)` 32-byte big-endian integers.
    pub(super) fn sign_rfc6979_raw(
        d_bytes: &[u8; 32],
        message: &[u8],
    ) -> Result<([u8; 32], [u8; 32]), String> {
        let d = Zeroizing::new(u256_from_be_bytes(d_bytes));
        if u256_is_zero(*d) || u256_gte(*d, N) {
            return Err("Invalid P-256 private scalar (must satisfy 1 <= d < n)".into());
        }

        let h1: [u8; 32] = Sha256::digest(message).into();
        let z = Zeroizing::new(reduce_mod_n(u256_from_be_bytes(&h1)));
        let bx_h1 = u256_to_be_bytes(*z);

        let mut v = Zeroizing::new([0x01u8; 32]);
        let mut k_hmac = Zeroizing::new([0x00u8; 32]);

        *k_hmac = hmac_sha256(&k_hmac, &[v.as_slice(), &[0x00], d_bytes.as_slice(), &bx_h1])?;
        *v = hmac_sha256(&k_hmac, &[v.as_slice()])?;
        *k_hmac = hmac_sha256(&k_hmac, &[v.as_slice(), &[0x01], d_bytes.as_slice(), &bx_h1])?;
        *v = hmac_sha256(&k_hmac, &[v.as_slice()])?;

        for _ in 0..1024 {
            *v = hmac_sha256(&k_hmac, &[v.as_slice()])?;
            let k = Zeroizing::new(u256_from_be_bytes(&v));
            if !u256_is_zero(*k) && !u256_gte(*k, N) {
                let mut r_point = scalar_mul(*k, ProjPoint::GENERATOR);
                let affine = to_affine(r_point);
                r_point.zeroize();
                if let Some((mut rx, mut ry)) = affine {
                    let r = reduce_mod_n(rx);
                    rx.zeroize();
                    ry.zeroize();
                    if !u256_is_zero(r) {
                        let k_inv = Zeroizing::new(fn_inv(*k));
                        let rd = Zeroizing::new(fn_mul(r, *d));
                        let z_plus_rd = Zeroizing::new(fn_add(*z, *rd));
                        let s = fn_mul(*k_inv, *z_plus_rd);
                        if !u256_is_zero(s) {
                            return Ok((u256_to_be_bytes(r), u256_to_be_bytes(s)));
                        }
                    }
                }
            }
            *k_hmac = hmac_sha256(&k_hmac, &[v.as_slice(), &[0x00]])?;
            *v = hmac_sha256(&k_hmac, &[v.as_slice()])?;
        }

        Err("RFC 6979 deterministic nonce generation exceeded safety iteration bound".into())
    }

    /// Signs `message` with ES256 (P-256 + SHA-256 + RFC 6979), canonicalizing to low-S
    /// and encoding the result as strict ASN.1 DER (`SEQUENCE { INTEGER r, INTEGER s }`) per W3C WebAuthn.
    pub(super) fn sign_webauthn_der(d_bytes: &[u8; 32], message: &[u8]) -> Result<Vec<u8>, String> {
        let (r_bytes, mut s_bytes) = sign_rfc6979_raw(d_bytes, message)?;
        let s = u256_from_be_bytes(&s_bytes);
        // Normalize to low-S (`s <= (n - 1) / 2`) to eliminate ECDSA signature malleability.
        if !u256_gte(N_HALF, s) {
            let low_s = u256_sub(N, s).0;
            s_bytes = u256_to_be_bytes(low_s);
        }
        Ok(encode_ecdsa_der(&r_bytes, &s_bytes))
    }

    /// Encodes `(r, s)` as canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
    pub(super) fn encode_ecdsa_der(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
        fn encode_der_uint(val: &[u8; 32], out: &mut Vec<u8>) {
            let first_nz = val.iter().position(|&b| b != 0).unwrap_or(31);
            let slice = &val[first_nz..];
            let needs_pad = (slice[0] & 0x80) != 0;
            out.push(0x02);
            out.push((slice.len() + usize::from(needs_pad)) as u8);
            if needs_pad {
                out.push(0x00);
            }
            out.extend_from_slice(slice);
        }
        let mut body = Vec::with_capacity(70);
        encode_der_uint(r, &mut body);
        encode_der_uint(s, &mut body);
        let mut der = Vec::with_capacity(2 + body.len());
        der.push(0x30);
        der.push(body.len() as u8);
        der.extend_from_slice(&body);
        der
    }

    /// Strictly parses canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`,
    /// rejecting trailing bytes, non-minimal padding, or negative/zero integers.
    pub(super) fn decode_ecdsa_der(der: &[u8]) -> Result<([u8; 32], [u8; 32]), String> {
        if der.len() < 8 || der.len() > 72 || der[0] != 0x30 {
            return Err("Invalid ASN.1 DER ECDSA signature header".into());
        }
        let seq_len = der[1] as usize;
        if seq_len + 2 != der.len() {
            return Err("Invalid ASN.1 DER ECDSA signature sequence length".into());
        }
        let mut pos = 2usize;
        let parse_int = |buf: &[u8], cursor: &mut usize| -> Result<[u8; 32], String> {
            if *cursor + 2 > buf.len() || buf[*cursor] != 0x02 {
                return Err("Invalid ASN.1 DER INTEGER tag in ECDSA signature".into());
            }
            let len = buf[*cursor + 1] as usize;
            *cursor += 2;
            if len == 0 || *cursor + len > buf.len() {
                return Err("Invalid ASN.1 DER INTEGER length in ECDSA signature".into());
            }
            let raw = &buf[*cursor..*cursor + len];
            *cursor += len;
            // Reject negative numbers (MSB set without leading 0x00) and non-canonical leading zeros
            if (raw[0] & 0x80) != 0 {
                return Err("Negative ASN.1 DER INTEGER in ECDSA signature".into());
            }
            let trimmed = if raw[0] == 0x00 {
                if raw.len() == 1 || (raw[1] & 0x80) == 0 {
                    return Err("Non-canonical leading zero in ASN.1 DER ECDSA signature".into());
                }
                &raw[1..]
            } else {
                raw
            };
            if trimmed.is_empty() || trimmed.len() > 32 {
                return Err("ASN.1 DER ECDSA integer exceeds 256 bits".into());
            }
            let mut out = [0u8; 32];
            out[32 - trimmed.len()..].copy_from_slice(trimmed);
            Ok(out)
        };
        let r = parse_int(der, &mut pos)?;
        let s = parse_int(der, &mut pos)?;
        if pos != der.len() {
            return Err("Trailing bytes in ASN.1 DER ECDSA signature".into());
        }
        Ok((r, s))
    }

    /// Verifies a raw `(r, s)` ECDSA P-256 + SHA-256 signature against uncompressed SEC1 public key `pub_sec1`.
    pub(super) fn verify_raw(
        pub_sec1: &[u8],
        message: &[u8],
        r_bytes: &[u8; 32],
        s_bytes: &[u8; 32],
    ) -> Result<(), String> {
        let (x_bytes, y_bytes) = decode_public_key_uncompressed(pub_sec1)?;
        let q = validate_affine_point(u256_from_be_bytes(&x_bytes), u256_from_be_bytes(&y_bytes))?;
        let r = u256_from_be_bytes(r_bytes);
        let s = u256_from_be_bytes(s_bytes);
        if u256_is_zero(r) || u256_gte(r, N) || u256_is_zero(s) || u256_gte(s, N) {
            return Err("ES256 signature components out of range (1..n)".into());
        }
        let h: [u8; 32] = Sha256::digest(message).into();
        let z = reduce_mod_n(u256_from_be_bytes(&h));
        let w = fn_inv(s);
        let u1 = fn_mul(z, w);
        let u2 = fn_mul(r, w);
        let p1 = scalar_mul(u1, ProjPoint::GENERATOR);
        let p2 = scalar_mul(u2, q);
        let sum = point_add(p1, p2);
        let (x1, _) =
            to_affine(sum).ok_or_else(|| "ES256 verification resulted in point at infinity".to_string())?;
        let v = reduce_mod_n(x1);
        if u256_eq(v, r) {
            Ok(())
        } else {
            Err("ES256 (P-256) WebAuthn signature verification failed".into())
        }
    }

    /// Verifies an ASN.1 DER-encoded ES256 (P-256 + SHA-256) signature against uncompressed SEC1 public key.
    pub(super) fn verify_webauthn_der(
        pub_sec1: &[u8],
        message: &[u8],
        der_sig: &[u8],
    ) -> Result<(), String> {
        let (r, s) = decode_ecdsa_der(der_sig)?;
        verify_raw(pub_sec1, message, &r, &s)
    }
}

/// Derives the lowercase hex-encoded 65-byte uncompressed SEC1 P-256 public key for CXF validation.
pub(crate) fn derive_es256_public_key_uncompressed_hex(
    d_bytes: &[u8; 32],
) -> Result<String, String> {
    let pub_sec1 = p256_es256::derive_public_key_uncompressed(d_bytes)?;
    Ok(hex::encode(pub_sec1))
}

impl StoredPasskeyCredential {
    fn enroll_ed25519_infallible(
        normalized_rp: String,
        rp_name: &str,
        user_name: &str,
        user_display_name: &str,
        linked_item_id: Option<String>,
        now_unix: u64,
    ) -> Self {
        let mut cred_id = [0u8; 16];
        let mut user_handle = [0u8; 16];
        let mut secret_seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut cred_id);
        OsRng.fill_bytes(&mut user_handle);
        OsRng.fill_bytes(secret_seed.as_mut());

        let signing_key = SigningKey::from_bytes(&secret_seed);
        let pub_hex = hex::encode(signing_key.verifying_key().as_bytes());
        let seed_hex = hex::encode(*secret_seed);
        drop(secret_seed);

        Self {
            credential_id_hex: hex::encode(cred_id),
            rp_id: normalized_rp.clone(),
            user_handle_hex: hex::encode(user_handle),
            user_display_name: user_display_name.to_string(),
            public_key_hex: pub_hex,
            secret_seed_hex: seed_hex,
            sign_count: 0,
            algorithm: PasskeyAlgorithm::Ed25519,
            rp_name: rp_name.to_string(),
            user_name: user_name.to_string(),
            created_at_unix: now_unix,
            last_used_at_unix: None,
            linked_item_id,
            trashed_at: None,
            audit_log: vec![PasskeyAuditEvent {
                timestamp_unix: now_unix,
                action: "enrolled".to_string(),
                rp_id: normalized_rp,
                origin: None,
                user_verified: true,
            }],
        }
    }

    fn enroll_es256(
        normalized_rp: String,
        rp_name: &str,
        user_name: &str,
        user_display_name: &str,
        linked_item_id: Option<String>,
        now_unix: u64,
    ) -> Result<Self, String> {
        let mut cred_id = [0u8; 16];
        let mut user_handle = [0u8; 16];
        OsRng.fill_bytes(&mut cred_id);
        OsRng.fill_bytes(&mut user_handle);

        let secret_scalar = p256_es256::generate_private_key_bytes();
        let pub_sec1 = p256_es256::derive_public_key_uncompressed(&secret_scalar)?;
        let pub_hex = hex::encode(pub_sec1);
        let seed_hex = hex::encode(*secret_scalar);
        drop(secret_scalar);

        Ok(Self {
            credential_id_hex: hex::encode(cred_id),
            rp_id: normalized_rp.clone(),
            user_handle_hex: hex::encode(user_handle),
            user_display_name: user_display_name.to_string(),
            public_key_hex: pub_hex,
            secret_seed_hex: seed_hex,
            sign_count: 0,
            algorithm: PasskeyAlgorithm::Es256,
            rp_name: rp_name.to_string(),
            user_name: user_name.to_string(),
            created_at_unix: now_unix,
            last_used_at_unix: None,
            linked_item_id,
            trashed_at: None,
            audit_log: vec![PasskeyAuditEvent {
                timestamp_unix: now_unix,
                action: "enrolled".to_string(),
                rp_id: normalized_rp,
                origin: None,
                user_verified: true,
            }],
        })
    }

    /// Enrolls a new resident FIDO2/WebAuthn Ed25519 passkey for `rp_id`,
    /// failing closed on invalid WebAuthn `rp_id` values so un-signable passkeys are never created.
    pub fn enroll_new(rp_id: &str, user_display_name: &str) -> Result<Self, String> {
        let normalized_rp = validate_rp_id(rp_id)?;
        Ok(Self::enroll_ed25519_infallible(
            normalized_rp,
            rp_id,
            user_display_name,
            user_display_name,
            None,
            0,
        ))
    }

    /// Enrolls a new resident passkey with full V2 metadata and initial audit event.
    /// Supports [`PasskeyAlgorithm::Ed25519`] (COSE `-8`) and [`PasskeyAlgorithm::Es256`] (COSE `-7`, P-256),
    /// and fails closed for unsupported algorithms (e.g. RS256) or invalid WebAuthn `rp_id` values.
    pub fn enroll_new_with_metadata(
        rp_id: &str,
        rp_name: &str,
        user_name: &str,
        user_display_name: &str,
        algorithm: PasskeyAlgorithm,
        linked_item_id: Option<String>,
        now_unix: u64,
    ) -> Result<Self, String> {
        let normalized_rp = validate_rp_id(rp_id)?;
        match algorithm {
            PasskeyAlgorithm::Ed25519 => Ok(Self::enroll_ed25519_infallible(
                normalized_rp,
                rp_name,
                user_name,
                user_display_name,
                linked_item_id,
                now_unix,
            )),
            PasskeyAlgorithm::Es256 => Self::enroll_es256(
                normalized_rp,
                rp_name,
                user_name,
                user_display_name,
                linked_item_id,
                now_unix,
            ),
            PasskeyAlgorithm::Rs256 => Err(format!(
                "Unsupported passkey algorithm {:?}: only Ed25519 (COSE -8) and ES256 (COSE -7) are supported",
                algorithm
            )),
        }
    }

    /// Returns `true` if this passkey has been moved to trash or revoked via Signal API.
    pub fn is_trashed(&self) -> bool {
        self.trashed_at.is_some()
    }

    /// Produces a WebAuthn registration `attestationObject` (`fmt: "none"`, `AT=0x40`, Singularity AAGUID,
    /// and canonical CBOR COSE_Key) for this Ed25519 or ES256 passkey.
    pub fn build_attestation_object(
        &self,
        user_verified: bool,
    ) -> Result<PasskeyAttestationObject, String> {
        if self.is_trashed() {
            return Err("Cannot build attestation object for trashed or revoked passkey".into());
        }
        let cose_public_key_cbor = match self.algorithm {
            PasskeyAlgorithm::Ed25519 => {
                let mut pub_arr = [0u8; 32];
                hex::decode_to_slice(&self.public_key_hex, &mut pub_arr).map_err(|_| {
                    "Invalid Ed25519 public key length (expected 32 bytes)".to_string()
                })?;
                encode_cose_ed25519_public_key(&pub_arr)
            }
            PasskeyAlgorithm::Es256 => {
                let pub_bytes = hex::decode(&self.public_key_hex)
                    .map_err(|_| "Invalid ES256 public key hex encoding".to_string())?;
                let (x, y) = p256_es256::decode_public_key_uncompressed(&pub_bytes)?;
                encode_cose_es256_public_key(&x, &y)
            }
            PasskeyAlgorithm::Rs256 => {
                return Err(format!(
                    "Unsupported passkey algorithm {:?}: attestation supports Ed25519 (COSE -8) and ES256 (COSE -7)",
                    self.algorithm
                ));
            }
        };
        let cred_id_bytes = hex::decode(&self.credential_id_hex).map_err(|e| e.to_string())?;

        let mut flags = WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_BE | WEBAUTHN_FLAG_BS | WEBAUTHN_FLAG_AT;
        if user_verified {
            flags |= WEBAUTHN_FLAG_UV;
        }

        let authenticator_data = build_authenticator_data(
            &self.rp_id,
            flags,
            self.sign_count,
            Some((&SINGULARITY_PASSKEY_AAGUID, &cred_id_bytes, &cose_public_key_cbor)),
        )?;
        let attestation_object_cbor = encode_cbor_attestation_object(&authenticator_data);

        Ok(PasskeyAttestationObject {
            credential_id_hex: self.credential_id_hex.clone(),
            aaguid_hex: hex::encode(SINGULARITY_PASSKEY_AAGUID),
            cose_public_key_cbor,
            authenticator_data,
            attestation_object_cbor,
        })
    }

    /// Derives deterministic 32-byte WebAuthn `prf` / CTAP2 `hmac-secret` extension outputs
    /// using HKDF-SHA256 bound to this credential's private seed, `rp_id`, and `credential_id`.
    pub fn derive_prf_extension(
        &self,
        salt1: &[u8],
        salt2: Option<&[u8]>,
    ) -> Result<PrfExtensionOutput, String> {
        if self.is_trashed() {
            return Err("Cannot evaluate PRF extension on trashed passkey".into());
        }
        if salt1.is_empty() {
            return Err("WebAuthn PRF salt1 cannot be empty".into());
        }
        if let Some(s2) = salt2 {
            if s2.is_empty() {
                return Err("WebAuthn PRF salt2 cannot be empty when present".into());
            }
        }

        let mut seed_arr = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(&self.secret_seed_hex, seed_arr.as_mut())
            .map_err(|_| "Invalid passkey seed length (expected 32 bytes)".to_string())?;

        let ctx_info = format!("singularity-prf-root:{}:{}", self.rp_id, self.credential_id_hex);
        let mut prf_root = Zeroizing::new([0u8; 32]);
        hkdf_sha256(
            b"singularity-webauthn-prf-v1",
            seed_arr.as_ref(),
            ctx_info.as_bytes(),
            prf_root.as_mut(),
        )
        .map_err(|e| e.to_string())?;
        drop(seed_arr);

        let mut first = Zeroizing::new([0u8; 32]);
        hkdf_sha256(salt1, prf_root.as_ref(), b"WebAuthn PRF\0", first.as_mut())
            .map_err(|e| e.to_string())?;

        let second = if let Some(s2) = salt2 {
            let mut out2 = Zeroizing::new([0u8; 32]);
            hkdf_sha256(s2, prf_root.as_ref(), b"WebAuthn PRF\0", out2.as_mut())
                .map_err(|e| e.to_string())?;
            Some(*out2)
        } else {
            None
        };

        Ok(PrfExtensionOutput {
            first: *first,
            second,
        })
    }

    pub(crate) fn push_audit_event(&mut self, event: PasskeyAuditEvent) {
        self.audit_log.push(event);
        if self.audit_log.len() > 100 {
            let drain = self.audit_log.len() - 100;
            self.audit_log.drain(0..drain);
        }
    }

    /// Generates an asymmetric Ed25519 or ES256 WebAuthn CTAP2 assertion over `client_data_json`
    /// verifying strict RP ID binding. Does NOT falsely assert `UV=1` without user verification;
    /// use [`Self::sign_webauthn_assertion_with_uv`] after explicit biometric/PIN verification.
    pub fn sign_webauthn_assertion(
        &mut self,
        requesting_rp_id: &str,
        client_data_json: &[u8],
    ) -> Result<PasskeyAssertionResponse, String> {
        self.sign_webauthn_assertion_with_uv(requesting_rp_id, client_data_json, false)
    }

    /// Generates an asymmetric Ed25519 or ES256 WebAuthn CTAP2 assertion over `client_data_json`,
    /// setting the `UV` (User Verified) flag strictly according to `user_verified`.
    pub fn sign_webauthn_assertion_with_uv(
        &mut self,
        requesting_rp_id: &str,
        client_data_json: &[u8],
        user_verified: bool,
    ) -> Result<PasskeyAssertionResponse, String> {
        self.sign_webauthn_assertion_audited(requesting_rp_id, client_data_json, user_verified, 0)
    }

    /// Generates an asymmetric Ed25519 or ES256 WebAuthn CTAP2 assertion and records an audit event at `now_unix`.
    pub fn sign_webauthn_assertion_audited(
        &mut self,
        requesting_rp_id: &str,
        client_data_json: &[u8],
        user_verified: bool,
        now_unix: u64,
    ) -> Result<PasskeyAssertionResponse, String> {
        if self.is_trashed() {
            return Err("Cannot assert with a trashed or revoked passkey".into());
        }
        if self.algorithm == PasskeyAlgorithm::Rs256 {
            return Err(format!(
                "Unsupported passkey algorithm {:?}: assertion signing supports Ed25519 (COSE -8) and ES256 (COSE -7)",
                self.algorithm
            ));
        }
        let normalized_req = validate_rp_id(requesting_rp_id)?;
        let normalized_self = validate_rp_id(&self.rp_id)?;
        if normalized_self != normalized_req {
            return Err(format!(
                "WebAuthn Phishing Guard: passkey bound to '{}' cannot assert for '{}'",
                self.rp_id, requesting_rp_id
            ));
        }

        // Defense-in-depth: validate clientDataJSON type, challenge, and origin coherence before signing.
        validate_client_data_json(client_data_json, &normalized_self, true)?;

        let next_count = self
            .sign_count
            .checked_add(1)
            .ok_or_else(|| "WebAuthn sign_count overflow; credential must be rotated".to_string())?;

        let mut seed_arr = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(&self.secret_seed_hex, seed_arr.as_mut())
            .map_err(|_| "Invalid passkey private key length (expected 32 bytes)".to_string())?;

        let rp_id_hash: [u8; 32] = Sha256::digest(normalized_self.as_bytes()).into();
        let mut flags_byte: u8 = WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_BE | WEBAUTHN_FLAG_BS;
        if user_verified {
            flags_byte |= WEBAUTHN_FLAG_UV;
        }

        // Build authenticatorData (37 bytes) || SHA-256(clientDataJSON) (32 bytes) on the stack
        let client_data_hash: [u8; 32] = Sha256::digest(client_data_json).into();
        let mut signed_payload = [0u8; 69];
        signed_payload[..32].copy_from_slice(&rp_id_hash);
        signed_payload[32] = flags_byte;
        signed_payload[33..37].copy_from_slice(&next_count.to_be_bytes());
        signed_payload[37..69].copy_from_slice(&client_data_hash);

        let (pub_hex, signature_hex) = match self.algorithm {
            PasskeyAlgorithm::Ed25519 => {
                let signing_key = SigningKey::from_bytes(&seed_arr);
                drop(seed_arr);
                let verifying_key = signing_key.verifying_key();
                let derived_pub_hex = hex::encode(verifying_key.as_bytes());
                let signature: Signature = signing_key.sign(&signed_payload);
                (derived_pub_hex, hex::encode(signature.to_bytes()))
            }
            PasskeyAlgorithm::Es256 => {
                let derived_pub_sec1 = p256_es256::derive_public_key_uncompressed(&seed_arr)?;
                let derived_pub_hex = hex::encode(derived_pub_sec1);
                if !self.public_key_hex.is_empty()
                    && !self.public_key_hex.eq_ignore_ascii_case(&derived_pub_hex)
                {
                    return Err(
                        "ES256 credential public_key_hex does not match P-256 private scalar"
                            .into(),
                    );
                }
                let der_sig = p256_es256::sign_webauthn_der(&seed_arr, &signed_payload)?;
                drop(seed_arr);
                (derived_pub_hex, hex::encode(der_sig))
            }
            PasskeyAlgorithm::Rs256 => {
                return Err("Unsupported passkey algorithm Rs256".into());
            }
        };

        if self.public_key_hex.is_empty() {
            self.public_key_hex = pub_hex.clone();
        }
        self.sign_count = next_count;
        if now_unix > 0 {
            self.last_used_at_unix = Some(now_unix);
        }

        #[derive(Deserialize)]
        struct ClientDataOriginProbe<'a> {
            #[serde(borrow)]
            origin: Option<Cow<'a, str>>,
        }
        let origin_opt = serde_json::from_slice::<ClientDataOriginProbe<'_>>(client_data_json)
            .ok()
            .and_then(|p| p.origin.map(Cow::into_owned));
        self.push_audit_event(PasskeyAuditEvent {
            timestamp_unix: now_unix,
            action: "assertion".to_string(),
            rp_id: normalized_self,
            origin: origin_opt,
            user_verified,
        });

        Ok(PasskeyAssertionResponse {
            credential_id_hex: self.credential_id_hex.clone(),
            rp_id_hash_hex: hex::encode(rp_id_hash),
            public_key_hex: pub_hex,
            flags_byte,
            sign_count: self.sign_count,
            authenticator_data_hex: hex::encode(&signed_payload[..37]),
            signature_hex,
        })
    }

    /// Verifies an Ed25519 or ES256 (P-256) WebAuthn assertion using only the public key (Relying Party side),
    /// validating RP ID hash, `UP` flag, `authenticatorData` integrity, `clientDataJSON`
    /// (`type == "webauthn.get"`, non-empty `challenge`, and required `origin`/`rp_id` coherence),
    /// and the cryptographic signature.
    pub fn verify_webauthn_assertion(
        public_key_hex: &str,
        expected_rp_id: &str,
        client_data_json: &[u8],
        assertion: &PasskeyAssertionResponse,
    ) -> Result<(), String> {
        Self::verify_webauthn_assertion_with_policy(
            public_key_hex,
            expected_rp_id,
            client_data_json,
            assertion,
            None,
            false,
            true,
        )
    }

    /// Full Relying Party WebAuthn assertion verifier enforcing:
    /// - `UP` flag (always mandatory) and `UV` flag (when `require_user_verification == true`)
    /// - Monotonic `sign_count` (accepting `0 -> 0` or strictly increasing, rejecting rollback/cloning)
    /// - `clientDataJSON` parsing (`type == "webauthn.get"`, non-empty `challenge`, `origin`/`rp_id` coherence)
    /// - Ed25519 (32-byte pubkey) or ES256 / P-256 (65-byte uncompressed SEC1 pubkey + ASN.1 DER signature)
    ///   verification over `authenticatorData || SHA-256(clientDataJSON)`.
    pub fn verify_webauthn_assertion_with_policy(
        public_key_hex: &str,
        expected_rp_id: &str,
        client_data_json: &[u8],
        assertion: &PasskeyAssertionResponse,
        previous_sign_count: Option<u32>,
        require_user_verification: bool,
        require_origin: bool,
    ) -> Result<(), String> {
        let normalized_rp = validate_rp_id(expected_rp_id)?;
        let pub_bytes =
            hex::decode(public_key_hex).map_err(|_| "Invalid passkey public key hex".to_string())?;
        let is_es256 = match pub_bytes.len() {
            32 => false,
            65 if pub_bytes[0] == 0x04 => true,
            _ => {
                return Err(
                    "Invalid passkey public key length (expected 32-byte Ed25519 or 65-byte SEC1 P-256)"
                        .to_string(),
                )
            }
        };

        let expected_rp_hash: [u8; 32] = Sha256::digest(normalized_rp.as_bytes()).into();
        let auth_data = hex::decode(&assertion.authenticator_data_hex).map_err(|e| e.to_string())?;
        if auth_data.len() < 37 || !bool::from(auth_data[..32].ct_eq(&expected_rp_hash)) {
            return Err("RP ID hash mismatch in authenticatorData".into());
        }
        if !assertion.rp_id_hash_hex.is_empty() {
            let mut claimed_hash = [0u8; 32];
            if hex::decode_to_slice(&assertion.rp_id_hash_hex, &mut claimed_hash).is_err()
                || !bool::from(claimed_hash.ct_eq(&expected_rp_hash))
            {
                return Err("RP ID hash field mismatch with authenticatorData".into());
            }
        }

        // Validate UP (mandatory) and UV (if required) flags from signed authenticatorData[32]
        let auth_flags = auth_data[32];
        if auth_flags != assertion.flags_byte {
            return Err("Assertion flags_byte does not match authenticatorData".into());
        }
        if (auth_flags & WEBAUTHN_FLAG_UP) == 0 {
            return Err("WebAuthn User Present (UP) flag is not set".into());
        }
        if require_user_verification && (auth_flags & WEBAUTHN_FLAG_UV) == 0 {
            return Err("WebAuthn User Verified (UV) flag required but not set".into());
        }

        // Validate sign_count consistency & monotonic progression (0->0 or strictly increasing)
        let auth_sign_count =
            u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
        if auth_sign_count != assertion.sign_count {
            return Err("Assertion sign_count does not match authenticatorData".into());
        }
        if let Some(prev) = previous_sign_count {
            let monotonic_ok = (prev == 0 && auth_sign_count == 0) || auth_sign_count > prev;
            if !monotonic_ok {
                return Err(format!(
                    "WebAuthn sign_count regression/cloning detected (prev={}, got={})",
                    prev, auth_sign_count
                ));
            }
        }

        // Validate clientDataJSON structure, type, challenge, and origin/rp_id coherence
        validate_client_data_json(client_data_json, &normalized_rp, require_origin)?;

        let client_data_hash: [u8; 32] = Sha256::digest(client_data_json).into();
        let mut signed_payload = Vec::with_capacity(auth_data.len().saturating_add(32));
        signed_payload.extend_from_slice(&auth_data);
        signed_payload.extend_from_slice(&client_data_hash);

        if is_es256 {
            let sig_bytes = hex::decode(&assertion.signature_hex)
                .map_err(|_| "Invalid ES256 signature hex".to_string())?;
            p256_es256::verify_webauthn_der(&pub_bytes, &signed_payload, &sig_bytes)
        } else {
            let mut pub_arr = [0u8; 32];
            pub_arr.copy_from_slice(&pub_bytes);
            let verifying_key = VerifyingKey::from_bytes(&pub_arr)
                .map_err(|e| format!("Invalid public key: {}", e))?;
            let mut sig_arr = [0u8; 64];
            hex::decode_to_slice(&assertion.signature_hex, &mut sig_arr)
                .map_err(|_| "Invalid Ed25519 signature length".to_string())?;
            let signature = Signature::from_bytes(&sig_arr);
            verifying_key
                .verify(&signed_payload, &signature)
                .map_err(|_| "Ed25519 WebAuthn signature verification failed".to_string())
        }
    }
}

// --- WebAuthn Level 3 Signal API ---

/// WebAuthn Signal API Level 3 `PublicKeyCredential.signalUnknownCredential`:
/// Marks a credential rejected by the Relying Party as trashed/revoked.
pub fn signal_unknown_credential(
    passkeys: &mut [StoredPasskeyCredential],
    rp_id: &str,
    credential_id_hex: &str,
    now_unix: u64,
) -> Result<bool, String> {
    let normalized_rp = validate_rp_id(rp_id)?;
    let target_id = credential_id_hex.trim();
    let mut found = false;

    for pk in passkeys.iter_mut() {
        if pk.rp_id.eq_ignore_ascii_case(&normalized_rp)
            && pk.credential_id_hex.eq_ignore_ascii_case(target_id)
            && pk.trashed_at.is_none()
        {
            pk.trashed_at = Some(now_unix);
            pk.push_audit_event(PasskeyAuditEvent {
                timestamp_unix: now_unix,
                action: "signal_unknown_credential".to_string(),
                rp_id: normalized_rp.clone(),
                origin: None,
                user_verified: false,
            });
            found = true;
        }
    }
    Ok(found)
}

/// WebAuthn Signal API Level 3 `PublicKeyCredential.signalAllAcceptedCredentials`:
/// Synchronizes the vault's credentials for `(rp_id, user_handle_hex)` by trashing any credential
/// not present in `accepted_credential_ids_hex`. Returns count of newly trashed credentials.
pub fn signal_all_accepted_credentials(
    passkeys: &mut [StoredPasskeyCredential],
    rp_id: &str,
    user_handle_hex: &str,
    accepted_credential_ids_hex: &[String],
    now_unix: u64,
) -> Result<usize, String> {
    let normalized_rp = validate_rp_id(rp_id)?;
    let target_handle = user_handle_hex.trim();
    let accepted: HashSet<String> = accepted_credential_ids_hex
        .iter()
        .map(|id| id.trim().to_ascii_lowercase())
        .collect();

    let mut trashed_count = 0usize;
    for pk in passkeys.iter_mut() {
        if pk.rp_id.eq_ignore_ascii_case(&normalized_rp)
            && pk.user_handle_hex.eq_ignore_ascii_case(target_handle)
            && pk.trashed_at.is_none()
        {
            let is_accepted = if pk.credential_id_hex.bytes().all(|b| !b.is_ascii_uppercase()) {
                accepted.contains(pk.credential_id_hex.as_str())
            } else {
                accepted.contains(&pk.credential_id_hex.to_ascii_lowercase())
            };
            if !is_accepted {
                pk.trashed_at = Some(now_unix);
                pk.push_audit_event(PasskeyAuditEvent {
                    timestamp_unix: now_unix,
                    action: "signal_all_accepted_credentials_removed".to_string(),
                    rp_id: normalized_rp.clone(),
                    origin: None,
                    user_verified: false,
                });
                trashed_count += 1;
            }
        }
    }
    Ok(trashed_count)
}

/// WebAuthn Signal API Level 3 `PublicKeyCredential.signalCurrentUserDetails`:
/// Updates `user_name` and `user_display_name` across all active passkeys for `(rp_id, user_handle_hex)`.
/// Returns count of updated credentials.
pub fn signal_current_user_details(
    passkeys: &mut [StoredPasskeyCredential],
    rp_id: &str,
    user_handle_hex: &str,
    new_user_name: &str,
    new_display_name: &str,
    now_unix: u64,
) -> Result<usize, String> {
    let normalized_rp = validate_rp_id(rp_id)?;
    let target_handle = user_handle_hex.trim();

    let mut updated = 0usize;
    for pk in passkeys.iter_mut() {
        if pk.rp_id.eq_ignore_ascii_case(&normalized_rp)
            && pk.user_handle_hex.eq_ignore_ascii_case(target_handle)
            && pk.trashed_at.is_none()
        {
            pk.user_name = new_user_name.to_string();
            pk.user_display_name = new_display_name.to_string();
            pk.push_audit_event(PasskeyAuditEvent {
                timestamp_unix: now_unix,
                action: "signal_current_user_details".to_string(),
                rp_id: normalized_rp.clone(),
                origin: None,
                user_verified: false,
            });
            updated += 1;
        }
    }
    Ok(updated)
}

fn validate_client_data_json(
    client_data_json: &[u8],
    expected_rp_id: &str,
    require_origin: bool,
) -> Result<(), String> {
    let val: serde_json::Value = serde_json::from_slice(client_data_json)
        .map_err(|e| format!("Invalid clientDataJSON: {}", e))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "clientDataJSON must be a JSON object".to_string())?;

    let typ = obj
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "clientDataJSON missing string 'type'".to_string())?;
    if typ != "webauthn.get" {
        return Err(format!(
            "Invalid clientDataJSON type '{}' (expected 'webauthn.get')",
            typ
        ));
    }

    let challenge = obj
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "clientDataJSON missing string 'challenge'".to_string())?;
    if challenge.trim().is_empty() {
        return Err("clientDataJSON 'challenge' must not be empty".into());
    }

    match obj.get("origin") {
        Some(origin_val) => {
            let origin = origin_val
                .as_str()
                .ok_or_else(|| "clientDataJSON 'origin' must be a string".to_string())?;
            validate_origin_matches_rp_id(origin, expected_rp_id)?;
        }
        None if require_origin => {
            return Err("clientDataJSON missing required 'origin'".into());
        }
        None => {}
    }

    Ok(())
}

fn validate_origin_matches_rp_id(origin: &str, expected_rp_id: &str) -> Result<(), String> {
    let rp_lower = validate_rp_id(expected_rp_id)?;

    let (scheme, authority) = origin
        .split_once("://")
        .ok_or_else(|| format!("Malformed WebAuthn origin '{}'", origin))?;
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('\\')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("Invalid WebAuthn origin authority '{}'", origin));
    }

    let parse_strict_port = |port_str: &str| -> Result<u16, String> {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err("Invalid port in WebAuthn origin".to_string());
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| "Invalid port in WebAuthn origin".to_string())?;
        if port == 0 {
            return Err("Invalid port 0 in WebAuthn origin".into());
        }
        Ok(port)
    };

    let host = if let Some(rest) = authority.strip_prefix('[') {
        let (v6, after) = rest
            .split_once(']')
            .ok_or_else(|| "Malformed IPv6 WebAuthn origin".to_string())?;
        if !after.is_empty() {
            let port_str = after
                .strip_prefix(':')
                .ok_or_else(|| "Malformed port in IPv6 WebAuthn origin".to_string())?;
            let _ = parse_strict_port(port_str)?;
        }
        format!("[{}]", v6).to_ascii_lowercase()
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let _ = parse_strict_port(port_str)?;
        h.to_ascii_lowercase()
    } else {
        authority.to_ascii_lowercase()
    };

    let is_secure_scheme = scheme.eq_ignore_ascii_case("https")
        || (scheme.eq_ignore_ascii_case("http")
            && matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]"));
    if !is_secure_scheme {
        return Err(format!(
            "WebAuthn origin '{}' must use https:// (or http://localhost)",
            origin
        ));
    }

    let is_loopback_ip = matches!(host.as_str(), "127.0.0.1" | "[::1]");
    if is_loopback_ip {
        if rp_lower != "localhost" && rp_lower != host {
            return Err(format!(
                "WebAuthn loopback origin host '{}' is not coherent with rp_id '{}'",
                host, rp_lower
            ));
        }
        return Ok(());
    }

    // Validate host syntax before suffix matching (rejects ".github.com", "a..github.com", "a:b.github.com")
    let validated_host = validate_rp_id(&host).map_err(|_| {
        format!(
            "WebAuthn origin host '{}' is not a valid domain",
            host
        )
    })?;

    let host_matches = crate::util::host_is_or_subdomain_lower(&validated_host, &rp_lower);
    if !host_matches {
        return Err(format!(
            "WebAuthn origin host '{}' is not coherent with rp_id '{}'",
            validated_host, rp_lower
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_honest_uv_flag_and_strict_verification_checks() {
        let mut pk = StoredPasskeyCredential::enroll_new("github.com", "alice").expect("enroll");
        let client_data =
            br#"{"type":"webauthn.get","challenge":"Y2hhbGxlbmdl","origin":"https://auth.github.com"}"#;

        // Default sign_webauthn_assertion MUST NOT force UV=1 without user verification
        let no_uv = pk
            .sign_webauthn_assertion("github.com", client_data)
            .expect("sign without UV");
        assert_ne!(no_uv.flags_byte & WEBAUTHN_FLAG_UP, 0);
        assert_eq!(no_uv.flags_byte & WEBAUTHN_FLAG_UV, 0);

        // Passes when UV is not required, fails when UV IS required
        assert!(StoredPasskeyCredential::verify_webauthn_assertion_with_policy(
            &pk.public_key_hex,
            "github.com",
            client_data,
            &no_uv,
            Some(0),
            false,
            true,
        )
        .is_ok());
        assert!(StoredPasskeyCredential::verify_webauthn_assertion_with_policy(
            &pk.public_key_hex,
            "github.com",
            client_data,
            &no_uv,
            Some(0),
            true,
            true,
        )
        .is_err());

        // Signing with explicit user_verified=true sets UV=1 and passes strict check with monotonic sign_count
        let with_uv = pk
            .sign_webauthn_assertion_with_uv("github.com", client_data, true)
            .expect("sign with UV");
        assert_ne!(with_uv.flags_byte & WEBAUTHN_FLAG_UV, 0);
        assert_eq!(with_uv.sign_count, 2);
        assert!(StoredPasskeyCredential::verify_webauthn_assertion_with_policy(
            &pk.public_key_hex,
            "github.com",
            client_data,
            &with_uv,
            Some(1),
            true,
            true,
        )
        .is_ok());

        // Cloned / non-advancing sign_count (2 -> 2 or 3 -> 2) MUST be rejected
        assert!(StoredPasskeyCredential::verify_webauthn_assertion_with_policy(
            &pk.public_key_hex,
            "github.com",
            client_data,
            &with_uv,
            Some(2),
            true,
            true,
        )
        .is_err());
        assert!(StoredPasskeyCredential::verify_webauthn_assertion_with_policy(
            &pk.public_key_hex,
            "github.com",
            client_data,
            &with_uv,
            Some(5),
            true,
            true,
        )
        .is_err());
    }

    #[test]
    fn test_client_data_json_origin_type_challenge_and_up_validation() {
        let mut pk = StoredPasskeyCredential::enroll_new("github.com", "bob").expect("enroll");
        let cred_id_hex = pk.credential_id_hex.clone();
        let pub_key_hex = pk.public_key_hex.clone();
        let seed_bytes = hex::decode(&pk.secret_seed_hex).unwrap();
        let signing_key = SigningKey::from_bytes(&seed_bytes.try_into().unwrap());
        let rp_hash: [u8; 32] = Sha256::digest(b"github.com").into();

        let forge_assertion = |cd: &[u8], flags: u8, sign_count: u32| -> PasskeyAssertionResponse {
            let mut auth_data = Vec::with_capacity(37);
            auth_data.extend_from_slice(&rp_hash);
            auth_data.push(flags);
            auth_data.extend_from_slice(&sign_count.to_be_bytes());
            let cd_hash: [u8; 32] = Sha256::digest(cd).into();
            let mut msg = auth_data.clone();
            msg.extend_from_slice(&cd_hash);
            let sig = signing_key.sign(&msg);
            PasskeyAssertionResponse {
                credential_id_hex: cred_id_hex.clone(),
                rp_id_hash_hex: hex::encode(rp_hash),
                public_key_hex: pub_key_hex.clone(),
                flags_byte: flags,
                sign_count,
                authenticator_data_hex: hex::encode(&auth_data),
                signature_hex: hex::encode(sig.to_bytes()),
            }
        };

        // Wrong type ("webauthn.create") must fail on both signing and verification
        let bad_type =
            br#"{"type":"webauthn.create","challenge":"abc","origin":"https://github.com"}"#;
        assert!(pk
            .sign_webauthn_assertion_with_uv("github.com", bad_type, true)
            .is_err());
        let a_type = forge_assertion(bad_type, WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV, 1);
        assert!(StoredPasskeyCredential::verify_webauthn_assertion(
            &pk.public_key_hex,
            "github.com",
            bad_type,
            &a_type,
        )
        .is_err());

        // Mismatched origin ("https://evilgithub.com") must fail on both signing and verification
        let bad_origin =
            br#"{"type":"webauthn.get","challenge":"abc","origin":"https://evilgithub.com"}"#;
        assert!(pk
            .sign_webauthn_assertion_with_uv("github.com", bad_origin, true)
            .is_err());
        let a_origin = forge_assertion(bad_origin, WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV, 2);
        assert!(StoredPasskeyCredential::verify_webauthn_assertion(
            &pk.public_key_hex,
            "github.com",
            bad_origin,
            &a_origin,
        )
        .is_err());

        // Missing origin must fail by default on both signing and verification
        let no_origin = br#"{"type":"webauthn.get","challenge":"abc"}"#;
        assert!(pk
            .sign_webauthn_assertion_with_uv("github.com", no_origin, true)
            .is_err());
        let a_no_origin = forge_assertion(no_origin, WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV, 3);
        assert!(StoredPasskeyCredential::verify_webauthn_assertion(
            &pk.public_key_hex,
            "github.com",
            no_origin,
            &a_no_origin,
        )
        .is_err());

        // Insecure http:// non-localhost origin must fail on both signing and verification
        let http_origin =
            br#"{"type":"webauthn.get","challenge":"abc","origin":"http://github.com"}"#;
        assert!(pk
            .sign_webauthn_assertion_with_uv("github.com", http_origin, true)
            .is_err());
        let a_http = forge_assertion(http_origin, WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV, 4);
        assert!(StoredPasskeyCredential::verify_webauthn_assertion(
            &pk.public_key_hex,
            "github.com",
            http_origin,
            &a_http,
        )
        .is_err());

        // Loopback IPv4/IPv6 origins on localhost must succeed (and fail for non-localhost rp_id)
        assert!(validate_origin_matches_rp_id("http://127.0.0.1:8080", "localhost").is_ok());
        assert!(validate_origin_matches_rp_id("http://[::1]:8080", "localhost").is_ok());
        assert!(validate_origin_matches_rp_id("http://127.0.0.1:8080", "github.com").is_err());
        assert!(validate_origin_matches_rp_id("http://[::1]:8080", "github.com").is_err());

        // Missing UP flag (0x00) must fail even if properly signed by authenticator key
        let good_cd =
            br#"{"type":"webauthn.get","challenge":"abc","origin":"https://github.com"}"#;
        let forged_no_up = forge_assertion(good_cd, 0x00, 0);
        assert!(StoredPasskeyCredential::verify_webauthn_assertion_with_policy(
            &pk.public_key_hex,
            "github.com",
            good_cd,
            &forged_no_up,
            Some(0),
            false,
            true,
        )
        .is_err());

        // Sign count 0 -> 0 with UP=1 IS accepted per WebAuthn spec
        let zero_counter_ok = forge_assertion(good_cd, WEBAUTHN_FLAG_UP, 0);
        assert!(StoredPasskeyCredential::verify_webauthn_assertion_with_policy(
            &pk.public_key_hex,
            "github.com",
            good_cd,
            &zero_counter_ok,
            Some(0),
            false,
            true,
        )
        .is_ok());

        // Debug redaction hides Ed25519 secret seed
        let dbg_pk = format!("{:?}", pk);
        assert!(dbg_pk.contains("[REDACTED]"));
        assert!(!dbg_pk.contains(&pk.secret_seed_hex));
    }

    #[test]
    fn test_cbor_attestation_cose_key_prf_and_signal_api_level3() {
        // Strict rp_id validation (including public suffix rejection per WebAuthn Level 3 §5.4.2)
        assert_eq!(validate_rp_id("GitHub.COM").unwrap(), "github.com");
        assert_eq!(validate_rp_id("localhost").unwrap(), "localhost");
        assert_eq!(validate_rp_id("example.co.uk").unwrap(), "example.co.uk");
        assert_eq!(validate_rp_id("alice.github.io").unwrap(), "alice.github.io");
        assert!(validate_rp_id("https://github.com").is_err());
        assert!(validate_rp_id("127.0.0.1").is_err());
        assert!(validate_rp_id("*.github.com").is_err());
        assert!(validate_rp_id("github.com:443").is_err());
        assert!(validate_rp_id("com").is_err());
        assert!(validate_rp_id("org").is_err());
        assert!(validate_rp_id("co.uk").is_err());
        assert!(validate_rp_id("github.io").is_err());
        assert!(validate_rp_id("s3.amazonaws.com").is_err());
        assert!(validate_origin_matches_rp_id("https://evil.com", "com").is_err());
        assert!(validate_origin_matches_rp_id("https://evil.co.uk", "co.uk").is_err());
        assert!(validate_origin_matches_rp_id("https://evil.github.io", "github.io").is_err());
        assert!(validate_origin_matches_rp_id("https://app.example.co.uk", "example.co.uk").is_ok());

        // Canonical CBOR COSE_Key and AttestationObject
        let pk1 = StoredPasskeyCredential::enroll_new_with_metadata(
            "github.com",
            "GitHub",
            "alice@example.com",
            "Alice",
            PasskeyAlgorithm::Ed25519,
            Some("item-1".into()),
            10_000,
        )
        .expect("enroll Ed25519 passkey");
        let att = pk1.build_attestation_object(true).expect("build attestation");
        // Ed25519 COSE key is exact 42 bytes starting with 0xA4 0x01 0x01 0x03 0x27 0x20 0x06 0x21 0x58 0x20
        assert_eq!(att.cose_public_key_cbor.len(), 42);
        assert_eq!(
            &att.cose_public_key_cbor[..10],
            &[0xA4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20]
        );
        // authenticatorData has AT flag (0x40), UV flag (0x04), and Singularity AAGUID at bytes 37..53
        assert_ne!(att.authenticator_data[32] & WEBAUTHN_FLAG_AT, 0);
        assert_ne!(att.authenticator_data[32] & WEBAUTHN_FLAG_UV, 0);
        assert_eq!(&att.authenticator_data[37..53], &SINGULARITY_PASSKEY_AAGUID);
        // Attestation object starts with map(3), "fmt", "none", "attStmt", {}
        assert_eq!(att.attestation_object_cbor[0], 0xA3);
        assert!(att
            .attestation_object_cbor
            .windows(4)
            .any(|w| w == b"none"));

        // PRF / hmac-secret deterministic derivation
        let prf_a = pk1.derive_prf_extension(b"salt-one", Some(b"salt-two")).unwrap();
        let prf_b = pk1.derive_prf_extension(b"salt-one", Some(b"salt-two")).unwrap();
        assert_eq!(prf_a.first, prf_b.first);
        assert_eq!(prf_a.second, prf_b.second);
        assert_ne!(prf_a.first, prf_a.second.unwrap());
        assert!(format!("{:?}", prf_a).contains("[REDACTED]"));

        // Signal API Level 3
        let mut pk2 = StoredPasskeyCredential::enroll_new("github.com", "Alice").expect("enroll");
        pk2.user_handle_hex = pk1.user_handle_hex.clone();
        let mut pk3 = StoredPasskeyCredential::enroll_new("github.com", "Alice").expect("enroll");
        pk3.user_handle_hex = pk1.user_handle_hex.clone();

        let keep_id = pk1.credential_id_hex.clone();
        let handle = pk1.user_handle_hex.clone();
        let mut list = vec![pk1, pk2, pk3];

        // signal_current_user_details updates all 3
        let updated = signal_current_user_details(
            &mut list,
            "github.com",
            &handle,
            "alice.new@example.com",
            "Alice Updated",
            20_000,
        )
        .unwrap();
        assert_eq!(updated, 3);
        assert_eq!(list[0].user_display_name, "Alice Updated");
        assert_eq!(list[0].user_name, "alice.new@example.com");

        // signal_all_accepted_credentials trashes the 2 stale credentials
        let removed = signal_all_accepted_credentials(
            &mut list,
            "github.com",
            &handle,
            std::slice::from_ref(&keep_id),
            21_000,
        )
        .unwrap();
        assert_eq!(removed, 2);
        assert!(!list[0].is_trashed());
        assert!(list[1].is_trashed());
        assert!(list[2].is_trashed());

        // signal_unknown_credential trashes the remaining credential
        assert!(signal_unknown_credential(&mut list, "github.com", &keep_id, 22_000).unwrap());
        assert!(list[0].is_trashed());
    }

    #[test]
    fn test_v1_passkey_json_backcompat_and_cose_es256_rs256() {
        // Legacy V1 StoredPasskeyCredential JSON (without V2 fields) must deserialize cleanly
        let pk_live = StoredPasskeyCredential::enroll_new("example.org", "alice").expect("enroll");
        let v1_json = serde_json::json!({
            "credential_id_hex": pk_live.credential_id_hex,
            "rp_id": pk_live.rp_id,
            "user_handle_hex": pk_live.user_handle_hex,
            "user_display_name": pk_live.user_display_name,
            "public_key_hex": pk_live.public_key_hex,
            "secret_seed_hex": pk_live.secret_seed_hex,
            "sign_count": 3
        })
        .to_string();
        let restored: StoredPasskeyCredential =
            serde_json::from_str(&v1_json).expect("deserialize legacy V1 passkey");
        assert_eq!(restored.algorithm, PasskeyAlgorithm::Ed25519);
        assert_eq!(restored.sign_count, 3);
        assert!(!restored.is_trashed());

        // ES256 & RS256 COSE key encoders
        let es256 = encode_cose_es256_public_key(&[0x11u8; 32], &[0x22u8; 32]);
        assert_eq!(es256[0], 0xA5); // map(5)
        assert_eq!(es256[3], 0x03); // key 3 (alg)
        assert_eq!(es256[4], 0x26); // -7 (ES256)

        let rs256 = encode_cose_rs256_public_key(&[0xAAu8; 32], &[0x01, 0x00, 0x01]);
        assert_eq!(rs256[0], 0xA4); // map(4)
        assert_eq!(PasskeyAlgorithm::from_cose_alg_id(-257), Some(PasskeyAlgorithm::Rs256));
    }

    #[test]
    fn test_unsupported_passkey_algorithms_fail_closed_without_mutating_sign_count() {
        let client_data =
            br#"{"type":"webauthn.get","challenge":"Y2hhbGxlbmdl","origin":"https://github.com"}"#;

        // RS256 remains unsupported and must fail closed without mutating credential state
        assert!(StoredPasskeyCredential::enroll_new_with_metadata(
            "github.com",
            "GitHub",
            "alice@example.com",
            "Alice",
            PasskeyAlgorithm::Rs256,
            None,
            1_000,
        )
        .is_err());

        let mut cred = StoredPasskeyCredential::enroll_new("github.com", "Alice").expect("enroll");
        cred.algorithm = PasskeyAlgorithm::Rs256;
        cred.sign_count = 7;
        let audit_len_before = cred.audit_log.len();

        assert!(cred.build_attestation_object(true).is_err());
        assert!(cred
            .sign_webauthn_assertion_audited("github.com", client_data, true, 2_000)
            .is_err());
        assert_eq!(cred.sign_count, 7);
        assert_eq!(cred.last_used_at_unix, None);
        assert_eq!(cred.audit_log.len(), audit_len_before);

        // Corrupted ES256 credential (32-byte Ed25519 pubkey relabeled as ES256) must also fail closed
        let mut bad_es256 =
            StoredPasskeyCredential::enroll_new("github.com", "Alice").expect("enroll");
        bad_es256.algorithm = PasskeyAlgorithm::Es256;
        bad_es256.sign_count = 9;
        let bad_audit_before = bad_es256.audit_log.len();
        assert!(bad_es256.build_attestation_object(true).is_err());
        assert!(bad_es256
            .sign_webauthn_assertion_audited("github.com", client_data, true, 2_000)
            .is_err());
        assert_eq!(bad_es256.sign_count, 9);
        assert_eq!(bad_es256.audit_log.len(), bad_audit_before);
    }

    #[test]
    fn test_es256_p256_rfc6979_official_vectors_and_webauthn_roundtrip() {
        // 1. Official RFC 6979 Appendix A.2.5 (ECDSA, 256 bits, NIST P-256, SHA-256)
        let mut priv_d = [0u8; 32];
        hex::decode_to_slice(
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
            &mut priv_d,
        )
        .unwrap();
        let pub_sec1 = p256_es256::derive_public_key_uncompressed(&priv_d).expect("derive P-256 pubkey");
        assert_eq!(pub_sec1[0], 0x04);
        assert_eq!(
            hex::encode(&pub_sec1[1..33]),
            "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
        );
        assert_eq!(
            hex::encode(&pub_sec1[33..65]),
            "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
        );

        // Vector 1: message = "sample"
        let (r_sample, s_sample) =
            p256_es256::sign_rfc6979_raw(&priv_d, b"sample").expect("sign sample");
        assert_eq!(
            hex::encode(r_sample),
            "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
        );
        assert_eq!(
            hex::encode(s_sample),
            "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
        );
        p256_es256::verify_raw(&pub_sec1, b"sample", &r_sample, &s_sample)
            .expect("verify RFC 6979 sample");
        assert!(p256_es256::verify_raw(&pub_sec1, b"Sample", &r_sample, &s_sample).is_err());

        // Vector 2: message = "test"
        let (r_test, s_test) = p256_es256::sign_rfc6979_raw(&priv_d, b"test").expect("sign test");
        assert_eq!(
            hex::encode(r_test),
            "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367"
        );
        assert_eq!(
            hex::encode(s_test),
            "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083"
        );
        p256_es256::verify_raw(&pub_sec1, b"test", &r_test, &s_test)
            .expect("verify RFC 6979 test");

        // 2. Full WebAuthn ES256 (COSE -7) enrollment, attestation, assertion signing, and verification
        let mut es_pk = StoredPasskeyCredential::enroll_new_with_metadata(
            "github.com",
            "GitHub",
            "alice@example.com",
            "Alice",
            PasskeyAlgorithm::Es256,
            Some("login-es256".into()),
            100_000,
        )
        .expect("enroll ES256 passkey");
        assert_eq!(es_pk.algorithm, PasskeyAlgorithm::Es256);
        assert_eq!(es_pk.public_key_hex.len(), 130); // 65-byte SEC1 uncompressed 0x04 || X || Y

        let att = es_pk
            .build_attestation_object(true)
            .expect("ES256 COSE -7 attestation");
        // ES256 COSE_Key: map(5), {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: bstr(32), -3: bstr(32)} = 77 bytes
        assert_eq!(att.cose_public_key_cbor.len(), 77);
        assert_eq!(
            &att.cose_public_key_cbor[..9],
            &[0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58]
        );

        let client_data =
            br#"{"type":"webauthn.get","challenge":"ZXMyNTYtY2hhbGxlbmdl","origin":"https://github.com"}"#;
        let assertion = es_pk
            .sign_webauthn_assertion_audited("github.com", client_data, true, 100_005)
            .expect("ES256 assertion sign");
        assert_eq!(assertion.sign_count, 1);

        // Verify passes with strict policy
        StoredPasskeyCredential::verify_webauthn_assertion_with_policy(
            &es_pk.public_key_hex,
            "github.com",
            client_data,
            &assertion,
            Some(0),
            true,
            true,
        )
        .expect("verify ES256 assertion");

        // Tampered signature must fail
        let mut tampered = assertion.clone();
        let mut sig_bytes = hex::decode(&tampered.signature_hex).unwrap();
        let last = sig_bytes.len() - 1;
        sig_bytes[last] ^= 0x01;
        tampered.signature_hex = hex::encode(sig_bytes);
        assert!(StoredPasskeyCredential::verify_webauthn_assertion(
            &es_pk.public_key_hex,
            "github.com",
            client_data,
            &tampered,
        )
        .is_err());

        // Tampered clientDataJSON must fail
        let wrong_cd =
            br#"{"type":"webauthn.get","challenge":"d3JvbmctY2hhbGxlbmdl","origin":"https://github.com"}"#;
        assert!(StoredPasskeyCredential::verify_webauthn_assertion(
            &es_pk.public_key_hex,
            "github.com",
            wrong_cd,
            &assertion,
        )
        .is_err());
    }

    #[test]
    fn test_signal_api_audit_log_cap_and_strict_origin_host_port_validation() {
        let mut list = vec![StoredPasskeyCredential::enroll_new("github.com", "Alice").expect("enroll")];
        let handle = list[0].user_handle_hex.clone();
        for i in 0..150u64 {
            let updated = signal_current_user_details(
                &mut list,
                "github.com",
                &handle,
                &format!("alice-{}", i),
                "Alice",
                1_000 + i,
            )
            .unwrap();
            assert_eq!(updated, 1);
        }
        assert_eq!(
            list[0].audit_log.len(),
            100,
            "Signal API audit_log must remain capped at 100 entries"
        );

        // Malformed origin hosts and signed ports must be rejected
        for bad_origin in [
            "https://github.com:+443",
            "https://.github.com",
            "https://a..github.com",
            "https://a:b.github.com:443",
            "https://-bad.github.com",
        ] {
            assert!(
                validate_origin_matches_rp_id(bad_origin, "github.com").is_err(),
                "Malformed origin '{}' must be rejected",
                bad_origin
            );
        }
        assert!(validate_origin_matches_rp_id("https://auth.github.com:8443", "github.com").is_ok());
        assert!(validate_origin_matches_rp_id("http://localhost:3000", "localhost").is_ok());

        // Shortened/non-canonical IPv4 and numeric-TLD forms must be rejected as rp_id
        for bad_rp in ["127.1", "192.168.1", "0x7f.0.0.1", "1.2.3.999", "0x7f.0x00.0x00.0x01"] {
            assert!(
                validate_rp_id(bad_rp).is_err(),
                "Numeric/IPv4-like rp_id '{}' must be rejected",
                bad_rp
            );
        }

        // Both enroll_new and enroll_new_with_metadata must fail closed on invalid rp_id
        assert!(StoredPasskeyCredential::enroll_new("com", "Alice").is_err());
        assert!(StoredPasskeyCredential::enroll_new("https://github.com", "Alice").is_err());
        assert!(StoredPasskeyCredential::enroll_new_with_metadata(
            "com",
            "Bad",
            "alice",
            "Alice",
            PasskeyAlgorithm::Ed25519,
            None,
            1_000,
        )
        .is_err());
    }
}
