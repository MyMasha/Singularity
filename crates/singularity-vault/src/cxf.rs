//! FIDO Alliance Credential Exchange Format (CXF v1.0) Serialization/Deserialization
//! and Credential Exchange Protocol (CXP) Authenticated Encrypted Envelope.

use crate::crypto::{
    decode_24_b64, decode_32_b64, decode_b64_zeroizing, generate_salt_and_xnonce, hkdf_sha256,
    Argon2idConfig, DerivedVaultKey, VaultCryptoError,
};
use crate::format::{
    parse_card_expiry, resolve_card_brand, CardPayload, IdentityPayload, LoginPayload,
    SecureNotePayload, VaultFolder, VaultItem, VaultItemKind, VaultPlaintextPayloadV2,
};
use crate::matcher::VaultUriEntry;
use crate::passkey::{PasskeyAlgorithm, StoredPasskeyCredential};
use crate::payment::mask_card_number;
use crate::totp::{OtpKind, TotpAlgorithm};
use crate::util::{default_totp_digits, default_totp_period, strip_utf8_bom};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

pub const CXP_ENVELOPE_MAGIC: &str = "SINGULARITY-CXP-V1-XCHACHA20-POLY1305";

#[derive(Debug, Error)]
pub enum CxfError {
    #[error("CXF JSON serialization/deserialization error: {0}")]
    Json(String),
    #[error("Unsupported CXF version {major}.{minor}")]
    UnsupportedVersion { major: u16, minor: u16 },
    #[error("CXP cryptographic error: {0}")]
    Crypto(#[from] VaultCryptoError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CxfVersion {
    pub major: u16,
    pub minor: u16,
}

impl Default for CxfVersion {
    fn default() -> Self {
        Self { major: 1, minor: 0 }
    }
}

/// Top-level FIDO Alliance Credential Exchange Format (`CXF`) export document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfExportDocument {
    #[serde(default)]
    pub version: CxfVersion,
    pub exporter: String,
    pub timestamp: u64,
    #[serde(default)]
    pub accounts: Vec<CxfAccount>,
}

impl CxfExportDocument {
    pub(crate) fn validate_version(&self) -> Result<(), CxfError> {
        if self.version.major != 1 {
            return Err(CxfError::UnsupportedVersion {
                major: self.version.major,
                minor: self.version.minor,
            });
        }
        Ok(())
    }
}

/// Account container inside a CXF export document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfAccount {
    pub id: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub full_name: Option<String>,
    #[serde(default)]
    pub collections: Vec<CxfCollection>,
    #[serde(default)]
    pub items: Vec<CxfItem>,
}

/// Collection / folder grouping inside a CXF account.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfCollection {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub sub_collections: Vec<String>,
    #[serde(default)]
    pub items: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfScope {
    #[serde(default)]
    pub urls: Vec<String>,
}

/// A single transferable CXF item containing one or more typed credentials.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfItem {
    pub id: String,
    #[serde(default)]
    pub creation_at: Option<u64>,
    #[serde(default)]
    pub modified_at: Option<u64>,
    pub title: String,
    #[serde(default)]
    pub subtitle: Option<String>,
    #[serde(default)]
    pub favorite: Option<bool>,
    #[serde(default)]
    pub scope: Option<CxfScope>,
    #[serde(default)]
    pub credentials: Vec<CxfCredential>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfPasskeyCredential {
    pub credential_id: String,
    pub rp_id: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub user_display_name: String,
    pub user_handle: String,
    pub key: String,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default = "default_ed25519_alg")]
    pub algorithm: i32,
    #[serde(default)]
    pub sign_count: u32,
}

fn default_ed25519_alg() -> i32 {
    PasskeyAlgorithm::Ed25519.cose_alg_id()
}

impl fmt::Debug for CxfPasskeyCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CxfPasskeyCredential")
            .field("credential_id", &self.credential_id)
            .field("rp_id", &self.rp_id)
            .field("user_name", &self.user_name)
            .field("key", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl Drop for CxfPasskeyCredential {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfBasicAuthCredential {
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub urls: Vec<String>,
}

impl fmt::Debug for CxfBasicAuthCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CxfBasicAuthCredential")
            .field("user_name", &self.user_name)
            .field("password", &"[REDACTED]")
            .field("urls", &self.urls)
            .finish()
    }
}

impl Drop for CxfBasicAuthCredential {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfTotpCredential {
    pub secret: String,
    #[serde(default = "default_totp_period")]
    pub period: u64,
    #[serde(default = "default_totp_digits")]
    pub digits: u32,
    #[serde(default = "default_sha1_str")]
    pub algorithm: String,
    #[serde(default)]
    pub issuer: Option<String>,
}

fn default_sha1_str() -> String {
    "SHA1".to_string()
}

impl fmt::Debug for CxfTotpCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CxfTotpCredential")
            .field("secret", &"[REDACTED]")
            .field("period", &self.period)
            .field("digits", &self.digits)
            .field("algorithm", &self.algorithm)
            .field("issuer", &self.issuer)
            .finish()
    }
}

impl Drop for CxfTotpCredential {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfNoteCredential {
    pub content: String,
}

impl fmt::Debug for CxfNoteCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CxfNoteCredential")
            .field("content", &"[REDACTED]")
            .finish()
    }
}

impl Drop for CxfNoteCredential {
    fn drop(&mut self) {
        self.content.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfCreditCardCredential {
    pub number: String,
    #[serde(default)]
    pub full_name: String,
    #[serde(default)]
    pub card_type: String,
    #[serde(default)]
    pub verification_number: String,
    #[serde(default)]
    pub expiry_date: String, // "YYYY-MM"
}

impl fmt::Debug for CxfCreditCardCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CxfCreditCardCredential")
            .field("number", &mask_card_number(&self.number))
            .field("full_name", &self.full_name)
            .field("card_type", &self.card_type)
            .field("verification_number", &"[REDACTED]")
            .field("expiry_date", &self.expiry_date)
            .finish()
    }
}

impl Drop for CxfCreditCardCredential {
    fn drop(&mut self) {
        self.number.zeroize();
        self.verification_number.zeroize();
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CxfAddressCredential {
    #[serde(default)]
    pub full_name: String,
    #[serde(default)]
    pub street: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub zip: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub tel: String,
    #[serde(default)]
    pub email: String,
}

impl fmt::Debug for CxfAddressCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CxfAddressCredential")
            .field("full_name", &self.full_name)
            .field("street", &"[REDACTED]")
            .field("city", &self.city)
            .field("tel", &"[REDACTED]")
            .field("email", &self.email)
            .finish()
    }
}

impl Drop for CxfAddressCredential {
    fn drop(&mut self) {
        self.street.zeroize();
        self.tel.zeroize();
    }
}

/// FIDO Alliance CXF credential union supporting `passkey`, `basic-auth`, `totp`, `note`,
/// `credit-card`, and `address`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum CxfCredential {
    #[serde(rename = "passkey")]
    Passkey(CxfPasskeyCredential),
    #[serde(rename = "basic-auth")]
    BasicAuth(CxfBasicAuthCredential),
    #[serde(rename = "totp")]
    Totp(CxfTotpCredential),
    #[serde(rename = "note")]
    Note(CxfNoteCredential),
    #[serde(rename = "credit-card")]
    CreditCard(CxfCreditCardCredential),
    #[serde(rename = "address")]
    Address(CxfAddressCredential),
}

fn passkey_to_cxf(pk: &StoredPasskeyCredential) -> CxfPasskeyCredential {
    CxfPasskeyCredential {
        credential_id: pk.credential_id_hex.clone(),
        rp_id: pk.rp_id.clone(),
        user_name: pk.user_name.clone(),
        user_display_name: pk.user_display_name.clone(),
        user_handle: pk.user_handle_hex.clone(),
        key: pk.secret_seed_hex.clone(),
        public_key: Some(pk.public_key_hex.clone()),
        algorithm: pk.algorithm.cose_alg_id(),
        sign_count: pk.sign_count,
    }
}

/// Exports an unlocked V2 vault payload into a FIDO Alliance CXF v1.0 document in O(N + P + F).
/// For explicit warnings about non-native CXF item types or extended fields, prefer
/// [`export_vault_to_cxf_with_warnings`].
pub fn export_vault_to_cxf(
    payload: &VaultPlaintextPayloadV2,
    account_email: &str,
    now_unix: u64,
) -> CxfExportDocument {
    export_vault_to_cxf_with_warnings(payload, account_email, now_unix).0
}

/// Exports an unlocked V2 vault payload into a FIDO Alliance CXF v1.0 document while returning
/// explicit warnings whenever non-native item types or extended fields are serialized into notes.
pub fn export_vault_to_cxf_with_warnings(
    payload: &VaultPlaintextPayloadV2,
    account_email: &str,
    now_unix: u64,
) -> (CxfExportDocument, Vec<String>) {
    let mut warnings: Vec<String> = Vec::new();
    // Pre-index active passkeys by credential_id and linked_item_id -> O(P)
    let mut passkey_by_cred_id: HashMap<&str, usize> =
        HashMap::with_capacity(payload.passkeys.len());
    let mut passkeys_by_linked_item: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, pk) in payload.passkeys.iter().enumerate() {
        if pk.is_trashed() {
            continue;
        }
        passkey_by_cred_id
            .entry(pk.credential_id_hex.as_str())
            .or_insert(idx);
        if let Some(ref linked_id) = pk.linked_item_id {
            passkeys_by_linked_item
                .entry(linked_id.as_str())
                .or_default()
                .push(idx);
        }
    }
    let mut exported_pk = vec![false; payload.passkeys.len()];

    // Pre-index folder hierarchy and folder->items membership -> O(F + N)
    let mut sub_folders: HashMap<&str, Vec<String>> = HashMap::new();
    for child in &payload.folders {
        if let Some(ref pid) = child.parent_id {
            sub_folders
                .entry(pid.as_str())
                .or_default()
                .push(child.id.clone());
        }
    }
    let mut folder_items: HashMap<&str, Vec<String>> = HashMap::new();

    let mut cxf_items: Vec<CxfItem> = Vec::with_capacity(payload.items.len());
    let mut matched_pk_indices: Vec<usize> = Vec::new();

    for item in &payload.items {
        if item.is_trashed() {
            continue;
        }
        if let Some(ref fid) = item.folder_id {
            folder_items
                .entry(fid.as_str())
                .or_default()
                .push(item.id.clone());
        }

        let mut creds = Vec::new();
        let mut urls = Vec::new();

        match &item.kind {
            VaultItemKind::Login(l) => {
                urls = l.uris.iter().map(|u| u.uri.clone()).collect();
                creds.push(CxfCredential::BasicAuth(CxfBasicAuthCredential {
                    user_name: l.username.clone(),
                    password: l.password.clone(),
                    urls: urls.clone(),
                }));
                if let Some(ref secret) = l.totp_secret_base32 {
                    if !secret.trim().is_empty() {
                        creds.push(CxfCredential::Totp(CxfTotpCredential {
                            secret: secret.clone(),
                            period: l.totp_period_sec,
                            digits: l.totp_digits,
                            algorithm: l.totp_algorithm.as_otpauth_str().to_string(),
                            issuer: Some(item.name.clone()),
                        }));
                    }
                }
                if !l.notes.trim().is_empty() {
                    creds.push(CxfCredential::Note(CxfNoteCredential {
                        content: l.notes.clone(),
                    }));
                }
                if l.otp_kind != OtpKind::Totp
                    || !l.password_history.is_empty()
                    || !item.custom_fields.is_empty()
                {
                    warnings.push(format!(
                        "Login '{}' has extended Singularity fields (otp_kind/password_history/custom_fields) not representable in CXF v1.0",
                        item.id
                    ));
                }

                matched_pk_indices.clear();
                for cred_id in &l.passkey_ids {
                    if let Some(&pk_idx) = passkey_by_cred_id.get(cred_id.as_str()) {
                        matched_pk_indices.push(pk_idx);
                    }
                }
                if let Some(linked_indices) = passkeys_by_linked_item.get(item.id.as_str()) {
                    matched_pk_indices.extend_from_slice(linked_indices);
                }
                if matched_pk_indices.len() > 1 {
                    matched_pk_indices.sort_unstable();
                    matched_pk_indices.dedup();
                }
                for &pk_idx in &matched_pk_indices {
                    exported_pk[pk_idx] = true;
                    creds.push(CxfCredential::Passkey(passkey_to_cxf(
                        &payload.passkeys[pk_idx],
                    )));
                }
            }
            VaultItemKind::Card(c) => {
                let expiry_date = format!("{:04}-{:02}", c.exp_year, c.exp_month);
                creds.push(CxfCredential::CreditCard(CxfCreditCardCredential {
                    number: c.number.clone(),
                    full_name: c.cardholder_name.clone(),
                    card_type: c.brand.display_name().to_string(),
                    verification_number: c.cvv.clone(),
                    expiry_date,
                }));
                let mut note_lines: Vec<String> = Vec::new();
                if let Some(ref pin) = c.pin {
                    if !pin.is_empty() {
                        note_lines.push(format!("pin={}", pin));
                    }
                }
                if let Some(ref addr) = c.billing_address {
                    if !addr.is_empty() {
                        note_lines.push(format!("billing_address={}", addr));
                    }
                }
                if !c.notes.trim().is_empty() {
                    note_lines.push(c.notes.clone());
                }
                if !note_lines.is_empty() {
                    if c.pin.is_some() || c.billing_address.is_some() {
                        warnings.push(format!(
                            "Card '{}' stores pin/billing_address inside a CXF note credential",
                            item.id
                        ));
                    }
                    creds.push(CxfCredential::Note(CxfNoteCredential {
                        content: note_lines.join("\n"),
                    }));
                }
            }
            VaultItemKind::Identity(id) => {
                let full_name = format!("{} {}", id.first_name, id.last_name)
                    .trim()
                    .to_string();
                creds.push(CxfCredential::Address(CxfAddressCredential {
                    full_name,
                    street: id.address1.clone(),
                    city: id.city.clone(),
                    state: id.state.clone(),
                    zip: id.postal_code.clone(),
                    country: id.country.clone(),
                    tel: id.phone.clone(),
                    email: id.email.clone(),
                }));
                let mut extra_lines: Vec<String> = Vec::new();
                if !id.title.is_empty() {
                    extra_lines.push(format!("title={}", id.title));
                }
                if !id.middle_name.is_empty() {
                    extra_lines.push(format!("middle_name={}", id.middle_name));
                }
                if !id.company.is_empty() {
                    extra_lines.push(format!("company={}", id.company));
                }
                if !id.address2.is_empty() {
                    extra_lines.push(format!("address2={}", id.address2));
                }
                if let Some(ref v) = id.birth_date {
                    extra_lines.push(format!("birth_date={}", v));
                }
                if let Some(ref v) = id.national_id {
                    extra_lines.push(format!("national_id={}", v));
                }
                if let Some(ref v) = id.passport_number {
                    extra_lines.push(format!("passport_number={}", v));
                }
                if let Some(ref v) = id.driver_license {
                    extra_lines.push(format!("driver_license={}", v));
                }
                if !id.notes.trim().is_empty() {
                    extra_lines.push(format!("notes={}", id.notes));
                }
                if !extra_lines.is_empty() {
                    warnings.push(format!(
                        "Identity '{}' stores extended PII fields inside a CXF note credential",
                        item.id
                    ));
                    creds.push(CxfCredential::Note(CxfNoteCredential {
                        content: extra_lines.join("\n"),
                    }));
                }
            }
            VaultItemKind::SecureNote(n) => {
                creds.push(CxfCredential::Note(CxfNoteCredential {
                    content: n.body.clone(),
                }));
            }
            VaultItemKind::SshKey(s) => {
                warnings.push(format!(
                    "SshKey '{}' flattened into CXF note credential (type lossy on generic CXF import)",
                    item.id
                ));
                let mut lines = vec![
                    format!("[SSH KEY {}]", s.key_type),
                    format!("fingerprint_sha256={}", s.fingerprint_sha256),
                    s.public_key_openssh.clone(),
                    s.private_key_pem.clone(),
                ];
                if let Some(ref pp) = s.passphrase {
                    lines.push(format!("passphrase={}", pp));
                }
                if !s.notes.trim().is_empty() {
                    lines.push(format!("notes={}", s.notes));
                }
                creds.push(CxfCredential::Note(CxfNoteCredential {
                    content: lines.join("\n"),
                }));
            }
            VaultItemKind::ApiSecret(a) => {
                warnings.push(format!(
                    "ApiSecret '{}' flattened into CXF note credential (type lossy on generic CXF import)",
                    item.id
                ));
                let mut lines = vec![
                    format!("service={}", a.service_name),
                    format!("api_key={}", a.api_key),
                ];
                if let Some(ref ep) = a.endpoint_url {
                    lines.push(format!("endpoint_url={}", ep));
                }
                if let Some(ref sec) = a.api_secret {
                    lines.push(format!("api_secret={}", sec));
                }
                if let Some(ref tok) = a.access_token {
                    lines.push(format!("access_token={}", tok));
                }
                if !a.scopes.is_empty() {
                    lines.push(format!("scopes={}", a.scopes.join(",")));
                }
                if let Some(exp) = a.expires_at_unix {
                    lines.push(format!("expires_at_unix={}", exp));
                }
                if !a.notes.trim().is_empty() {
                    lines.push(format!("notes={}", a.notes));
                }
                creds.push(CxfCredential::Note(CxfNoteCredential {
                    content: lines.join("\n"),
                }));
            }
            VaultItemKind::License(lic) => {
                warnings.push(format!(
                    "License '{}' flattened into CXF note credential (type lossy on generic CXF import)",
                    item.id
                ));
                let mut lines = vec![
                    format!("product={}", lic.product_name),
                    format!("license={}", lic.license_key),
                ];
                if let Some(ref ver) = lic.version {
                    lines.push(format!("version={}", ver));
                }
                if !lic.licensed_to.is_empty() {
                    lines.push(format!("licensed_to={}", lic.licensed_to));
                }
                if let Some(ref email) = lic.registered_email {
                    lines.push(format!("registered_email={}", email));
                }
                if let Some(ref pd) = lic.purchase_date {
                    lines.push(format!("purchase_date={}", pd));
                }
                if let Some(exp) = lic.expires_at_unix {
                    lines.push(format!("expires_at_unix={}", exp));
                }
                if !lic.notes.trim().is_empty() {
                    lines.push(format!("notes={}", lic.notes));
                }
                creds.push(CxfCredential::Note(CxfNoteCredential {
                    content: lines.join("\n"),
                }));
            }
            VaultItemKind::Wifi(w) => {
                warnings.push(format!(
                    "Wifi '{}' flattened into CXF note credential (type lossy on generic CXF import)",
                    item.id
                ));
                let mut lines = vec![
                    format!("ssid={}", w.ssid),
                    format!("security={}", w.security_protocol),
                    format!("password={}", w.password),
                    format!("hidden={}", w.hidden),
                ];
                if !w.notes.trim().is_empty() {
                    lines.push(format!("notes={}", w.notes));
                }
                creds.push(CxfCredential::Note(CxfNoteCredential {
                    content: lines.join("\n"),
                }));
            }
        }

        cxf_items.push(CxfItem {
            id: item.id.clone(),
            creation_at: Some(item.created_at_unix),
            modified_at: Some(item.updated_at_unix),
            title: item.name.clone(),
            subtitle: None,
            favorite: Some(item.favorite),
            scope: if urls.is_empty() {
                None
            } else {
                Some(CxfScope { urls })
            },
            credentials: creds,
            tags: item.tags.clone(),
        });
    }

    // Export standalone passkeys not linked to a Login item -> O(P)
    for (idx, pk) in payload.passkeys.iter().enumerate() {
        if pk.is_trashed() || exported_pk[idx] {
            continue;
        }
        cxf_items.push(CxfItem {
            id: format!("passkey-{}", pk.credential_id_hex),
            creation_at: Some(pk.created_at_unix),
            modified_at: pk.last_used_at_unix,
            title: if pk.rp_name.is_empty() {
                pk.rp_id.clone()
            } else {
                pk.rp_name.clone()
            },
            subtitle: Some(pk.user_display_name.clone()),
            favorite: Some(false),
            scope: if pk.rp_id.trim().is_empty() {
                None
            } else {
                Some(CxfScope {
                    urls: vec![format!("https://{}", pk.rp_id.trim())],
                })
            },
            credentials: vec![CxfCredential::Passkey(passkey_to_cxf(pk))],
            tags: vec!["passkey".to_string()],
        });
    }

    // Build collections from pre-indexed VaultFolders -> O(F)
    let collections: Vec<CxfCollection> = payload
        .folders
        .iter()
        .map(|f| CxfCollection {
            id: f.id.clone(),
            title: f.name.clone(),
            sub_collections: sub_folders.remove(f.id.as_str()).unwrap_or_default(),
            items: folder_items.remove(f.id.as_str()).unwrap_or_default(),
        })
        .collect();

    let doc = CxfExportDocument {
        version: CxfVersion::default(),
        exporter: "Singularity Vault".to_string(),
        timestamp: now_unix,
        accounts: vec![CxfAccount {
            id: "singularity-primary".to_string(),
            user_name: account_email.to_string(),
            email: account_email.to_string(),
            full_name: None,
            collections,
            items: cxf_items,
        }],
    };
    (doc, warnings)
}

fn normalize_cxf_totp(t: &CxfTotpCredential) -> (Option<String>, TotpAlgorithm, u32, u64) {
    let secret = {
        let trimmed = t.secret.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    };
    let alg = TotpAlgorithm::from_otpauth_str(&t.algorithm).unwrap_or(TotpAlgorithm::Sha1);
    let digits = if (6..=8).contains(&t.digits) {
        t.digits
    } else {
        default_totp_digits()
    };
    let period = if t.period == 0 {
        default_totp_period()
    } else {
        t.period
    };
    (secret, alg, digits, period)
}

/// Converts a FIDO CXF document back into V2 `VaultItem`s, `VaultFolder`s, and `StoredPasskeyCredential`s.
/// For explicit rejection warnings on malformed/unsupported passkeys, prefer [`import_cxf_to_vault_parts_checked`].
pub fn import_cxf_to_vault_parts(
    doc: &CxfExportDocument,
    now_unix: u64,
) -> (Vec<VaultItem>, Vec<VaultFolder>, Vec<StoredPasskeyCredential>) {
    let (items, folders, passkeys, _warnings) = import_cxf_to_vault_parts_checked(doc, now_unix);
    (items, folders, passkeys)
}

/// Validates and converts a FIDO CXF document into V2 vault parts while collecting explicit
/// warnings for rejected passkeys (unsupported algorithm, invalid hex, seed length, or key mismatch)
/// and duplicate credential entries.
pub fn import_cxf_to_vault_parts_checked(
    doc: &CxfExportDocument,
    now_unix: u64,
) -> (
    Vec<VaultItem>,
    Vec<VaultFolder>,
    Vec<StoredPasskeyCredential>,
    Vec<String>,
) {
    let mut items = Vec::new();
    let mut folders = Vec::new();
    let mut passkeys = Vec::new();
    let mut warnings = Vec::new();
    let mut seen_folder_ids: HashSet<String> = HashSet::new();

    for account in &doc.accounts {
        // Reconstruct folder parent relationships from collections (blocking self-loops)
        let mut parent_map: HashMap<&str, &str> = HashMap::new();
        let mut item_folder_map: HashMap<&str, &str> = HashMap::new();

        for col in &account.collections {
            let col_id = col.id.trim();
            if col_id.is_empty() {
                continue;
            }
            for sub in &col.sub_collections {
                let sub_id = sub.trim();
                if sub_id.is_empty() || sub_id == col_id {
                    continue;
                }
                // Walk existing ancestors of `col_id` to prevent 2-node and multi-node cycles
                let mut creates_cycle = false;
                let mut cursor = Some(col_id);
                let mut steps = 0usize;
                while let Some(curr) = cursor {
                    if curr == sub_id || steps > account.collections.len() {
                        creates_cycle = true;
                        break;
                    }
                    steps += 1;
                    cursor = parent_map.get(curr).copied();
                }
                if !creates_cycle {
                    parent_map.insert(sub_id, col_id);
                }
            }
            for item_id in &col.items {
                let iid = item_id.trim();
                if !iid.is_empty() {
                    item_folder_map.insert(iid, col_id);
                }
            }
        }
        for col in &account.collections {
            let col_id = col.id.trim();
            if col_id.is_empty() || !seen_folder_ids.insert(col_id.to_string()) {
                continue;
            }
            let title = col.title.trim();
            folders.push(VaultFolder {
                id: col_id.to_string(),
                name: if title.is_empty() {
                    "Untitled".to_string()
                } else {
                    title.to_string()
                },
                parent_id: parent_map.get(col_id).map(|&p| p.to_string()),
                icon: None,
                color: None,
                revision: 1,
                updated_at_unix: now_unix,
            });
        }

        for cxf_item in &account.items {
            let created = cxf_item.creation_at.unwrap_or(now_unix);
            let modified = cxf_item.modified_at.unwrap_or(now_unix);
            let resolved_id = {
                let trimmed = cxf_item.id.trim();
                if trimmed.is_empty() {
                    format!("cxf-item-{}", items.len() + 1)
                } else {
                    trimmed.to_string()
                }
            };
            let resolved_title = {
                let trimmed = cxf_item.title.trim();
                if trimmed.is_empty() {
                    "Untitled".to_string()
                } else {
                    trimmed.to_string()
                }
            };

            let mut basic_auth: Option<&CxfBasicAuthCredential> = None;
            let mut totp: Option<&CxfTotpCredential> = None;
            let mut note_parts: Vec<&str> = Vec::new();
            let mut card: Option<&CxfCreditCardCredential> = None;
            let mut addr: Option<&CxfAddressCredential> = None;
            let mut item_passkeys: Vec<String> = Vec::new();
            let passkeys_start = passkeys.len();

            for cred in &cxf_item.credentials {
                match cred {
                    CxfCredential::BasicAuth(b) => {
                        if basic_auth.is_none() {
                            basic_auth = Some(b);
                        } else {
                            warnings.push(format!(
                                "Item '{}' contained duplicate basic-auth credential; kept first",
                                resolved_id
                            ));
                        }
                    }
                    CxfCredential::Totp(t) => {
                        if totp.is_none() {
                            totp = Some(t);
                        } else {
                            warnings.push(format!(
                                "Item '{}' contained duplicate totp credential; kept first",
                                resolved_id
                            ));
                        }
                    }
                    CxfCredential::Note(n) => {
                        if !n.content.is_empty() {
                            note_parts.push(n.content.as_str());
                        }
                    }
                    CxfCredential::CreditCard(c) => {
                        if card.is_none() {
                            card = Some(c);
                        } else {
                            warnings.push(format!(
                                "Item '{}' contained duplicate credit-card credential; kept first",
                                resolved_id
                            ));
                        }
                    }
                    CxfCredential::Address(a) => {
                        if addr.is_none() {
                            addr = Some(a);
                        } else {
                            warnings.push(format!(
                                "Item '{}' contained duplicate address credential; kept first",
                                resolved_id
                            ));
                        }
                    }
                    CxfCredential::Passkey(pk) => {
                        let cred_id = pk.credential_id.trim();
                        if cred_id.is_empty() {
                            warnings.push(format!(
                                "Item '{}' passkey skipped: empty credential_id",
                                resolved_id
                            ));
                            continue;
                        }
                        let Ok(normalized_rp) = crate::passkey::validate_rp_id(&pk.rp_id) else {
                            warnings.push(format!(
                                "Passkey '{}' skipped: invalid rp_id '{}'",
                                cred_id, pk.rp_id
                            ));
                            continue;
                        };
                        let algorithm = match PasskeyAlgorithm::from_cose_alg_id(pk.algorithm) {
                            Some(alg @ (PasskeyAlgorithm::Ed25519 | PasskeyAlgorithm::Es256)) => alg,
                            Some(other) => {
                                warnings.push(format!(
                                    "Passkey '{}' skipped: unsupported COSE algorithm {:?} ({})",
                                    cred_id, other, pk.algorithm
                                ));
                                continue;
                            }
                            None => {
                                warnings.push(format!(
                                    "Passkey '{}' skipped: unknown COSE algorithm ID {}",
                                    cred_id, pk.algorithm
                                ));
                                continue;
                            }
                        };
                        let user_handle_trimmed = pk.user_handle.trim();
                        if !user_handle_trimmed.is_empty()
                            && hex::decode(user_handle_trimmed).is_err()
                        {
                            warnings.push(format!(
                                "Passkey '{}' skipped: malformed user_handle hex",
                                cred_id
                            ));
                            continue;
                        }
                        let mut seed_arr = Zeroizing::new([0u8; 32]);
                        if hex::decode_to_slice(pk.key.trim(), seed_arr.as_mut()).is_err() {
                            warnings.push(format!(
                                "Passkey '{}' skipped: private key must be 32-byte hex",
                                cred_id
                            ));
                            continue;
                        }
                        let derived_pub_hex = match algorithm {
                            PasskeyAlgorithm::Ed25519 => {
                                let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed_arr);
                                hex::encode(signing_key.verifying_key().as_bytes())
                            }
                            PasskeyAlgorithm::Es256 => {
                                match crate::passkey::derive_es256_public_key_uncompressed_hex(
                                    &seed_arr,
                                ) {
                                    Ok(h) => h,
                                    Err(e) => {
                                        warnings.push(format!(
                                            "Passkey '{}' skipped: invalid ES256 private scalar ({})",
                                            cred_id, e
                                        ));
                                        continue;
                                    }
                                }
                            }
                            PasskeyAlgorithm::Rs256 => continue,
                        };
                        if let Some(ref claimed_pub) = pk.public_key {
                            let claimed_trimmed = claimed_pub.trim();
                            if !claimed_trimmed.is_empty() {
                                if hex::decode(claimed_trimmed).is_err()
                                    || !claimed_trimmed.eq_ignore_ascii_case(&derived_pub_hex)
                                {
                                    warnings.push(format!(
                                        "Passkey '{}' skipped: public_key does not match private key",
                                        cred_id
                                    ));
                                    continue;
                                }
                            }
                        }
                        if !item_passkeys.iter().any(|existing| existing == cred_id) {
                            item_passkeys.push(cred_id.to_string());
                        }
                        passkeys.push(StoredPasskeyCredential {
                            credential_id_hex: cred_id.to_string(),
                            rp_id: normalized_rp,
                            user_handle_hex: user_handle_trimmed.to_string(),
                            user_display_name: pk.user_display_name.clone(),
                            public_key_hex: derived_pub_hex,
                            secret_seed_hex: hex::encode(*seed_arr),
                            sign_count: pk.sign_count,
                            algorithm,
                            rp_name: resolved_title.clone(),
                            user_name: pk.user_name.clone(),
                            created_at_unix: created,
                            last_used_at_unix: cxf_item.modified_at,
                            linked_item_id: Some(resolved_id.clone()),
                            trashed_at: None,
                            audit_log: Vec::new(),
                        });
                    }
                }
            }
            let merged_note = note_parts.join("\n\n");

            let kind = if let Some(b) = basic_auth {
                let mut uris: Vec<VaultUriEntry> = b
                    .urls
                    .iter()
                    .filter(|u| !u.trim().is_empty())
                    .map(|u| VaultUriEntry::base_domain(u.clone()))
                    .collect();
                if uris.is_empty() {
                    if let Some(ref scope) = cxf_item.scope {
                        uris = scope
                            .urls
                            .iter()
                            .filter(|u| !u.trim().is_empty())
                            .map(|u| VaultUriEntry::base_domain(u.clone()))
                            .collect();
                    }
                }
                let (totp_secret, totp_alg, totp_digits, totp_period) = match totp {
                    Some(t) => normalize_cxf_totp(t),
                    None => (
                        None,
                        TotpAlgorithm::Sha1,
                        default_totp_digits(),
                        default_totp_period(),
                    ),
                };
                Some(VaultItemKind::Login(LoginPayload {
                    username: b.user_name.clone(),
                    password: b.password.clone(),
                    uris,
                    totp_secret_base32: totp_secret,
                    totp_algorithm: totp_alg,
                    totp_digits,
                    totp_period_sec: totp_period,
                    otp_kind: OtpKind::Totp,
                    password_history: Vec::new(),
                    passkey_ids: item_passkeys,
                    autofill_on_page_load: false,
                    notes: merged_note.clone(),
                }))
            } else if let Some(c) = card {
                let (exp_year, exp_month) = parse_card_expiry(&c.expiry_date);
                let brand = resolve_card_brand(&c.card_type, &c.number);
                Some(VaultItemKind::Card(CardPayload {
                    cardholder_name: c.full_name.clone(),
                    number: c.number.clone(),
                    brand,
                    exp_month,
                    exp_year,
                    cvv: c.verification_number.clone(),
                    pin: None,
                    billing_address: None,
                    notes: merged_note.clone(),
                }))
            } else if let Some(a) = addr {
                let (first, last) = match a.full_name.trim().split_once(' ') {
                    Some((f, l)) => (f.to_string(), l.trim().to_string()),
                    None => (a.full_name.trim().to_string(), String::new()),
                };
                let mut idp = IdentityPayload::default();
                idp.first_name = first;
                idp.last_name = last;
                idp.email = a.email.clone();
                idp.phone = a.tel.clone();
                idp.address1 = a.street.clone();
                idp.city = a.city.clone();
                idp.state = a.state.clone();
                idp.postal_code = a.zip.clone();
                idp.country = a.country.clone();
                if !merged_note.is_empty() {
                    idp.notes = merged_note.clone();
                }
                Some(VaultItemKind::Identity(idp))
            } else if !merged_note.is_empty() {
                Some(VaultItemKind::SecureNote(SecureNotePayload {
                    body: merged_note,
                    markdown: false,
                }))
            } else if let Some(t) = totp {
                // Standalone TOTP item
                let uris = cxf_item
                    .scope
                    .as_ref()
                    .map(|s| {
                        s.urls
                            .iter()
                            .filter(|u| !u.trim().is_empty())
                            .map(|u| VaultUriEntry::base_domain(u.clone()))
                            .collect()
                    })
                    .unwrap_or_default();
                let (totp_secret, totp_alg, totp_digits, totp_period) = normalize_cxf_totp(t);
                let mut lp = LoginPayload::default();
                lp.username = cxf_item.subtitle.clone().unwrap_or_default();
                lp.uris = uris;
                lp.totp_secret_base32 = totp_secret;
                lp.totp_algorithm = totp_alg;
                lp.totp_digits = totp_digits;
                lp.totp_period_sec = totp_period;
                lp.otp_kind = OtpKind::Totp;
                lp.passkey_ids = item_passkeys;
                Some(VaultItemKind::Login(lp))
            } else {
                None
            };

            if let Some(item_kind) = kind {
                let folder_id = item_folder_map
                    .get(cxf_item.id.trim())
                    .map(|&fid| fid.to_string());
                let mut item = VaultItem::new(resolved_id, resolved_title, item_kind, created);
                item.updated_at_unix = modified;
                item.favorite = cxf_item.favorite.unwrap_or(false);
                item.tags = cxf_item.tags.clone();
                item.folder_id = folder_id;
                items.push(item);
            } else {
                // Standalone passkey CXF item has no VaultItem counterpart; avoid dangling linked_item_id
                for pk in &mut passkeys[passkeys_start..] {
                    pk.linked_item_id = None;
                }
            }
        }
    }

    (items, folders, passkeys, warnings)
}

pub fn serialize_cxf_json(doc: &CxfExportDocument) -> Result<String, CxfError> {
    serde_json::to_string_pretty(doc).map_err(|e| CxfError::Json(e.to_string()))
}

pub fn deserialize_cxf_json(json: &str) -> Result<CxfExportDocument, CxfError> {
    let cleaned = strip_utf8_bom(json).trim();
    let doc: CxfExportDocument =
        serde_json::from_str(cleaned).map_err(|e| CxfError::Json(e.to_string()))?;
    doc.validate_version()?;
    Ok(doc)
}

// ============================================================================
// CXP AUTHENTICATED ENCRYPTED ENVELOPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CxpProtection {
    Password {
        kdf_config: Argon2idConfig,
        salt_base64: String,
    },
    X25519 {
        ephemeral_public_key_base64: String,
        salt_base64: String,
    },
}

/// FIDO CXP encrypted transfer envelope wrapping a `CxfExportDocument` with XChaCha20-Poly1305.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CxpEncryptedEnvelope {
    pub magic: String,
    pub cxf_version: CxfVersion,
    pub exporter: String,
    pub timestamp: u64,
    pub protection: CxpProtection,
    pub xnonce_base64: String,
    pub ciphertext_base64: String,
}

fn push_cxp_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn build_cxp_aad(
    magic: &str,
    version: CxfVersion,
    exporter: &str,
    timestamp: u64,
    extra: &[u8],
    xnonce: &[u8; 24],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(76 + magic.len() + exporter.len() + extra.len());
    push_cxp_len_prefixed(&mut aad, magic.as_bytes());
    aad.extend_from_slice(&version.major.to_le_bytes());
    aad.extend_from_slice(&version.minor.to_le_bytes());
    push_cxp_len_prefixed(&mut aad, exporter.as_bytes());
    aad.extend_from_slice(&timestamp.to_le_bytes());
    push_cxp_len_prefixed(&mut aad, extra);
    aad.extend_from_slice(xnonce);
    aad
}

const CXP_X25519_INFO_PREFIX: &[u8; 26] = b"singularity-cxp-v1-x25519:";

fn build_cxp_pwd_extra(kdf_config: Argon2idConfig, salt: &[u8; 32]) -> [u8; 47] {
    let mut extra = [0u8; 47];
    extra[0..3].copy_from_slice(b"pwd");
    extra[3..7].copy_from_slice(&kdf_config.memory_kib.to_le_bytes());
    extra[7..11].copy_from_slice(&kdf_config.iterations.to_le_bytes());
    extra[11..15].copy_from_slice(&kdf_config.parallelism.to_le_bytes());
    extra[15..47].copy_from_slice(salt);
    extra
}

fn build_cxp_x25519_info(eph_pub: &[u8; 32], rec_pub: &[u8; 32]) -> [u8; 90] {
    let mut info = [0u8; 90];
    info[0..26].copy_from_slice(CXP_X25519_INFO_PREFIX);
    info[26..58].copy_from_slice(eph_pub);
    info[58..90].copy_from_slice(rec_pub);
    info
}

fn build_cxp_x25519_extra(eph_pub: &[u8; 32], salt: &[u8; 32]) -> [u8; 70] {
    let mut extra = [0u8; 70];
    extra[0..6].copy_from_slice(b"x25519");
    extra[6..38].copy_from_slice(eph_pub);
    extra[38..70].copy_from_slice(salt);
    extra
}

fn derive_cxp_x25519_key(
    salt: &[u8; 32],
    eph_pub: &[u8; 32],
    rec_pub: &[u8; 32],
    shared_bytes: &[u8; 32],
) -> Result<(DerivedVaultKey, [u8; 70]), VaultCryptoError> {
    let info = build_cxp_x25519_info(eph_pub, rec_pub);
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    hkdf_sha256(salt, shared_bytes, &info, key_bytes.as_mut())?;
    Ok((
        DerivedVaultKey::from_bytes(*key_bytes),
        build_cxp_x25519_extra(eph_pub, salt),
    ))
}

fn estimate_cxf_doc_json_capacity(doc: &CxfExportDocument) -> usize {
    let items_count: usize = doc.accounts.iter().map(|a| a.items.len()).sum();
    let cols_count: usize = doc.accounts.iter().map(|a| a.collections.len()).sum();
    items_count
        .saturating_mul(384)
        .saturating_add(cols_count.saturating_mul(128))
        .saturating_add(512)
        .saturating_add(16)
}

impl CxpEncryptedEnvelope {
    fn seal_with_key_and_extra(
        doc: &CxfExportDocument,
        key: &DerivedVaultKey,
        extra: &[u8],
        xnonce: [u8; 24],
        protection: CxpProtection,
    ) -> Result<Self, CxfError> {
        let mut buf = Zeroizing::new(Vec::with_capacity(estimate_cxf_doc_json_capacity(doc)));
        serde_json::to_writer(&mut *buf, doc).map_err(|e| CxfError::Json(e.to_string()))?;
        let aad = build_cxp_aad(
            CXP_ENVELOPE_MAGIC,
            doc.version,
            &doc.exporter,
            doc.timestamp,
            extra,
            &xnonce,
        );
        key.encrypt_in_place(&mut buf, &xnonce, &aad)?;

        Ok(Self {
            magic: CXP_ENVELOPE_MAGIC.to_string(),
            cxf_version: doc.version,
            exporter: doc.exporter.clone(),
            timestamp: doc.timestamp,
            protection,
            xnonce_base64: BASE64.encode(xnonce),
            ciphertext_base64: BASE64.encode(&*buf),
        })
    }

    fn unseal_with_key_and_extra(
        &self,
        key: &DerivedVaultKey,
        extra: &[u8],
        xnonce: &[u8; 24],
    ) -> Result<CxfExportDocument, CxfError> {
        let mut buf = decode_b64_zeroizing(&self.ciphertext_base64)?;
        let aad = build_cxp_aad(
            &self.magic,
            self.cxf_version,
            &self.exporter,
            self.timestamp,
            extra,
            xnonce,
        );
        key.decrypt_in_place(&mut buf, xnonce, &aad)?;
        let doc = serde_json::from_slice::<CxfExportDocument>(&buf)
            .map_err(|e| CxfError::Json(e.to_string()))?;
        doc.validate_version()?;
        Ok(doc)
    }

    /// Seals a `CxfExportDocument` into a password-protected CXP envelope (Argon2id + XChaCha20-Poly1305).
    pub fn seal_with_password(
        doc: &CxfExportDocument,
        password: &[u8],
        kdf_config: Argon2idConfig,
    ) -> Result<Self, CxfError> {
        kdf_config.validate_bounds()?;
        let (salt, xnonce) = generate_salt_and_xnonce();
        let key = DerivedVaultKey::derive_argon2id(password, &salt, kdf_config)?;
        let extra = build_cxp_pwd_extra(kdf_config, &salt);
        Self::seal_with_key_and_extra(
            doc,
            &key,
            &extra,
            xnonce,
            CxpProtection::Password {
                kdf_config,
                salt_base64: BASE64.encode(salt),
            },
        )
    }

    /// Seals a `CxfExportDocument` into an X25519-encrypted CXP envelope for a recipient public key.
    pub fn seal_with_x25519(
        doc: &CxfExportDocument,
        recipient_public_key: &[u8; 32],
    ) -> Result<Self, CxfError> {
        let (salt, xnonce) = generate_salt_and_xnonce();
        let eph_secret = X25519StaticSecret::random_from_rng(OsRng);
        let eph_pub = X25519PublicKey::from(&eph_secret);
        let rec_pub = X25519PublicKey::from(*recipient_public_key);
        let shared = eph_secret.diffie_hellman(&rec_pub);
        if !shared.was_contributory() {
            return Err(VaultCryptoError::InvalidKey("Non-contributory X25519 key".into()).into());
        }

        let (key, extra) =
            derive_cxp_x25519_key(&salt, eph_pub.as_bytes(), rec_pub.as_bytes(), shared.as_bytes())?;

        Self::seal_with_key_and_extra(
            doc,
            &key,
            &extra,
            xnonce,
            CxpProtection::X25519 {
                ephemeral_public_key_base64: BASE64.encode(eph_pub.as_bytes()),
                salt_base64: BASE64.encode(salt),
            },
        )
    }

    /// Unseals a password-protected CXP envelope back into a `CxfExportDocument`.
    pub fn unseal_with_password(&self, password: &[u8]) -> Result<CxfExportDocument, CxfError> {
        if self.magic != CXP_ENVELOPE_MAGIC {
            return Err(VaultCryptoError::DecryptionFailed.into());
        }
        let CxpProtection::Password {
            kdf_config,
            ref salt_base64,
        } = self.protection
        else {
            return Err(VaultCryptoError::DecryptionFailed.into());
        };
        kdf_config.validate_bounds()?;
        let salt = decode_32_b64(salt_base64)?;
        let xnonce = decode_24_b64(&self.xnonce_base64)?;
        let key = DerivedVaultKey::derive_argon2id(password, &salt, kdf_config)?;
        let extra = build_cxp_pwd_extra(kdf_config, &salt);
        self.unseal_with_key_and_extra(&key, &extra, &xnonce)
    }

    /// Unseals an X25519-protected CXP envelope using the recipient's 32-byte private key.
    pub fn unseal_with_x25519(
        &self,
        recipient_secret_bytes: &[u8; 32],
    ) -> Result<CxfExportDocument, CxfError> {
        if self.magic != CXP_ENVELOPE_MAGIC {
            return Err(VaultCryptoError::DecryptionFailed.into());
        }
        let CxpProtection::X25519 {
            ref ephemeral_public_key_base64,
            ref salt_base64,
        } = self.protection
        else {
            return Err(VaultCryptoError::DecryptionFailed.into());
        };
        let eph_pub_arr = decode_32_b64(ephemeral_public_key_base64)?;
        let salt = decode_32_b64(salt_base64)?;
        let xnonce = decode_24_b64(&self.xnonce_base64)?;

        let rec_secret = X25519StaticSecret::from(*recipient_secret_bytes);
        let rec_pub = X25519PublicKey::from(&rec_secret);
        let eph_pub = X25519PublicKey::from(eph_pub_arr);
        let shared = rec_secret.diffie_hellman(&eph_pub);
        if !shared.was_contributory() {
            return Err(VaultCryptoError::DecryptionFailed.into());
        }

        let (key, extra) =
            derive_cxp_x25519_key(&salt, eph_pub.as_bytes(), rec_pub.as_bytes(), shared.as_bytes())?;
        self.unseal_with_key_and_extra(&key, &extra, &xnonce)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SendX25519Keypair;
    use crate::payment::CardBrand;

    #[test]
    fn test_cxf_export_import_roundtrip_and_cxp_encrypted_envelopes() {
        let mut payload = VaultPlaintextPayloadV2::default();
        payload.folders.push(VaultFolder {
            id: "f-work".into(),
            name: "Work".into(),
            parent_id: None,
            icon: None,
            color: None,
            revision: 1,
            updated_at_unix: 100,
        });
        let pk = StoredPasskeyCredential::enroll_new("github.com", "alice").expect("enroll");
        let mut lp = LoginPayload::default();
        lp.username = "alice@example.com".into();
        lp.password = "CxfSecret!Password#99".into();
        lp.uris = vec![VaultUriEntry::base_domain("https://github.com")];
        lp.totp_secret_base32 = Some("JBSWY3DPEHPK3PXP".into());
        lp.passkey_ids = vec![pk.credential_id_hex.clone()];
        let mut login_item = VaultItem::new("it-1", "GitHub", VaultItemKind::Login(lp), 1_000);
        login_item.folder_id = Some("f-work".into());

        let mut cp = CardPayload::default();
        cp.cardholder_name = "Alice Liddell".into();
        cp.number = "4242424242424242".into();
        cp.brand = CardBrand::Visa;
        cp.exp_month = 8;
        cp.exp_year = 2029;
        cp.cvv = "321".into();
        let card_item = VaultItem::new("it-2", "Main Visa", VaultItemKind::Card(cp), 1_000);
        payload.items.push(login_item);
        payload.items.push(card_item);
        payload.passkeys.push(pk);

        let doc = export_vault_to_cxf(&payload, "alice@example.com", 2_000);
        let json = serialize_cxf_json(&doc).expect("serialize CXF");
        assert!(json.contains("\"basic-auth\""));
        assert!(json.contains("\"totp\""));
        assert!(json.contains("\"passkey\""));
        assert!(json.contains("\"credit-card\""));

        let parsed = deserialize_cxf_json(&json).expect("deserialize CXF");
        let (items, folders, passkeys) = import_cxf_to_vault_parts(&parsed, 3_000);
        assert_eq!(items.len(), 2);
        assert_eq!(folders.len(), 1);
        assert_eq!(passkeys.len(), 1);

        // CXP Password Envelope
        let fast_kdf = Argon2idConfig {
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
        };
        let cxp_pwd = CxpEncryptedEnvelope::seal_with_password(&doc, b"transfer-code", fast_kdf)
            .expect("seal CXP pwd");
        assert!(cxp_pwd.unseal_with_password(b"wrong").is_err());
        let unsealed_pwd = cxp_pwd.unseal_with_password(b"transfer-code").unwrap();
        assert_eq!(unsealed_pwd.accounts[0].items.len(), 2);

        // CXP X25519 Envelope
        let recipient = SendX25519Keypair::generate();
        let cxp_x = CxpEncryptedEnvelope::seal_with_x25519(&doc, recipient.public_key_bytes())
            .expect("seal CXP x25519");
        let unsealed_x = cxp_x.unseal_with_x25519(recipient.secret_key_bytes()).unwrap();
        assert_eq!(unsealed_x.accounts[0].items.len(), 2);
    }

    #[test]
    fn test_cxp_aad_is_length_prefixed_and_rejects_field_boundary_shifts() {
        let ver = CxfVersion::default();
        let xnonce = [0x42u8; 24];
        let ts: u64 = 0x65646362; // LE: b"bcde\0\0\0\0"
        let extra = b"x25519extra";

        // Shifting exporter boundary into timestamp must produce a different AAD
        let aad_a = build_cxp_aad(CXP_ENVELOPE_MAGIC, ver, "exp", ts, extra, &xnonce);
        let mut shifted_exporter = b"exp".to_vec();
        shifted_exporter.extend_from_slice(&ts.to_le_bytes());
        let shifted_exporter_str = String::from_utf8(shifted_exporter).unwrap();
        let shifted_ts = u64::from_le_bytes(extra[..8].try_into().unwrap());
        let aad_b = build_cxp_aad(
            CXP_ENVELOPE_MAGIC,
            ver,
            &shifted_exporter_str,
            shifted_ts,
            &extra[8..],
            &xnonce,
        );
        assert_ne!(aad_a, aad_b);
    }

    #[test]
    fn test_cxf_hierarchical_export_with_linked_and_standalone_passkeys() {
        let mut payload = VaultPlaintextPayloadV2::default();
        // Hierarchical folders: root -> child-a -> grandchild, root -> child-b, standalone-folder
        let folders = [
            ("f-root", "Root", None),
            ("f-child-a", "Child A", Some("f-root")),
            ("f-grand", "Grandchild", Some("f-child-a")),
            ("f-child-b", "Child B", Some("f-root")),
            ("f-other", "Other", None),
        ];
        for (id, name, parent) in folders {
            payload.folders.push(VaultFolder {
                id: id.into(),
                name: name.into(),
                parent_id: parent.map(String::from),
                icon: None,
                color: None,
                revision: 1,
                updated_at_unix: 100,
            });
        }

        // Passkeys:
        // 1) linked via both passkey_ids AND linked_item_id -> must be emitted ONCE on login-0
        // 2) linked via linked_item_id only -> must be emitted on login-1
        // 3) linked via passkey_ids only -> must be emitted on login-2
        // 4) standalone active passkey -> must become standalone CxfItem
        // 5) trashed passkey -> must be excluded
        let mut pk_dual = StoredPasskeyCredential::enroll_new("dual.example", "dual-user").expect("enroll");
        pk_dual.linked_item_id = Some("login-0".into());

        let mut pk_by_link = StoredPasskeyCredential::enroll_new("link.example", "link-user").expect("enroll");
        pk_by_link.linked_item_id = Some("login-1".into());

        let pk_by_id = StoredPasskeyCredential::enroll_new("id.example", "id-user").expect("enroll");
        let pk_standalone = StoredPasskeyCredential::enroll_new("solo.example", "solo-user").expect("enroll");
        let mut pk_trashed = StoredPasskeyCredential::enroll_new("trash.example", "trash-user").expect("enroll");
        pk_trashed.trashed_at = Some(500);

        let dual_id = pk_dual.credential_id_hex.clone();
        let by_id_hex = pk_by_id.credential_id_hex.clone();
        let solo_hex = pk_standalone.credential_id_hex.clone();

        payload.passkeys.push(pk_dual);
        payload.passkeys.push(pk_by_link);
        payload.passkeys.push(pk_by_id);
        payload.passkeys.push(pk_standalone);
        payload.passkeys.push(pk_trashed);

        // Add 60 active login items across hierarchy + 1 trashed item
        let folder_ids = ["f-root", "f-child-a", "f-grand", "f-child-b", "f-other"];
        for i in 0..60 {
            let mut lp = LoginPayload::default();
            lp.username = format!("user{}@example.com", i);
            lp.password = format!("Pass#{}", i);
            lp.uris = vec![VaultUriEntry::base_domain(format!("https://site{}.example", i))];
            if i == 0 {
                lp.passkey_ids.push(dual_id.clone());
            } else if i == 2 {
                lp.passkey_ids.push(by_id_hex.clone());
            }
            let mut item = VaultItem::new(
                format!("login-{}", i),
                format!("Site {}", i),
                VaultItemKind::Login(lp),
                1_000,
            );
            item.folder_id = Some(folder_ids[i % folder_ids.len()].to_string());
            payload.items.push(item);
        }
        let mut trashed_item = VaultItem::new(
            "trashed-1",
            "Trashed Note",
            VaultItemKind::SecureNote(SecureNotePayload {
                body: "gone".into(),
                markdown: false,
            }),
            1_000,
        );
        trashed_item.folder_id = Some("f-root".into());
        trashed_item.move_to_trash(1_100);
        payload.items.push(trashed_item);

        let doc = export_vault_to_cxf(&payload, "arch@singularity.dev", 2_000);
        assert_eq!(doc.accounts.len(), 1);
        let acc = &doc.accounts[0];

        // 60 active logins + 1 standalone passkey = 61 CXF items (trashed item & trashed passkey excluded)
        assert_eq!(acc.items.len(), 61);

        let count_passkeys = |item_id: &str| -> usize {
            acc.items
                .iter()
                .find(|it| it.id == item_id)
                .unwrap()
                .credentials
                .iter()
                .filter(|c| matches!(c, CxfCredential::Passkey(_)))
                .count()
        };
        assert_eq!(count_passkeys("login-0"), 1, "dual-linked passkey must not duplicate");
        assert_eq!(count_passkeys("login-1"), 1, "linked_item_id passkey must attach");
        assert_eq!(count_passkeys("login-2"), 1, "passkey_ids passkey must attach");
        assert!(
            acc.items.iter().any(|it| it.id == format!("passkey-{}", solo_hex)),
            "standalone passkey must export as standalone CXF item"
        );

        // Verify hierarchical collections and non-trashed item counts (60 / 5 = 12 per folder)
        let root_col = acc.collections.iter().find(|c| c.id == "f-root").unwrap();
        assert_eq!(root_col.sub_collections, vec!["f-child-a", "f-child-b"]);
        assert_eq!(root_col.items.len(), 12);
        let child_a = acc.collections.iter().find(|c| c.id == "f-child-a").unwrap();
        assert_eq!(child_a.sub_collections, vec!["f-grand"]);
        assert_eq!(child_a.items.len(), 12);

        // Roundtrip through CXP Password and X25519 in-place AEAD envelopes
        let fast_kdf = Argon2idConfig {
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
        };
        let cxp_pwd = CxpEncryptedEnvelope::seal_with_password(&doc, b"pw-secret", fast_kdf).unwrap();
        let dec_pwd = cxp_pwd.unseal_with_password(b"pw-secret").unwrap();
        assert_eq!(dec_pwd.accounts[0].items.len(), 61);
        assert_eq!(dec_pwd.accounts[0].collections.len(), 5);

        let recipient = SendX25519Keypair::generate();
        let other = SendX25519Keypair::generate();
        let cxp_x = CxpEncryptedEnvelope::seal_with_x25519(&doc, recipient.public_key_bytes()).unwrap();
        assert!(cxp_x.unseal_with_x25519(other.secret_key_bytes()).is_err());
        let dec_x = cxp_x.unseal_with_x25519(recipient.secret_key_bytes()).unwrap();
        assert_eq!(dec_x.accounts[0].items.len(), 61);

        // Import back into vault parts preserves parent_id hierarchy
        let (re_items, re_folders, re_pks) = import_cxf_to_vault_parts(&dec_x, 3_000);
        assert_eq!(re_items.len(), 60);
        assert_eq!(re_folders.len(), 5);
        assert_eq!(re_pks.len(), 4);
        assert_eq!(
            re_folders.iter().find(|f| f.id == "f-grand").unwrap().parent_id.as_deref(),
            Some("f-child-a")
        );
    }

    #[test]
    fn test_cxf_standalone_passkey_unlinked_bom_and_cxp_version_check() {
        let mut payload = VaultPlaintextPayloadV2::default();
        let solo_pk = StoredPasskeyCredential::enroll_new("solo.example", "alice").expect("enroll");
        payload.passkeys.push(solo_pk);

        let doc = export_vault_to_cxf(&payload, "alice@solo.example", 1_000);
        let bom_json = format!("\u{FEFF}{}", serialize_cxf_json(&doc).unwrap());
        let parsed = deserialize_cxf_json(&bom_json).expect("BOM-prefixed CXF JSON must parse");
        let (items, _folders, passkeys) = import_cxf_to_vault_parts(&parsed, 2_000);
        assert!(items.is_empty());
        assert_eq!(passkeys.len(), 1);
        assert_eq!(
            passkeys[0].linked_item_id, None,
            "Standalone CXF passkey must not retain a dangling linked_item_id"
        );

        // CXP unseal must reject documents with unsupported major version != 1
        let mut v2_doc = doc;
        v2_doc.version = CxfVersion { major: 2, minor: 0 };
        let fast_kdf = Argon2idConfig {
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
        };
        let env_pwd = CxpEncryptedEnvelope::seal_with_password(&v2_doc, b"secret", fast_kdf).unwrap();
        assert!(matches!(
            env_pwd.unseal_with_password(b"secret"),
            Err(CxfError::UnsupportedVersion { major: 2, minor: 0 })
        ));
        let kp = SendX25519Keypair::generate();
        let env_x = CxpEncryptedEnvelope::seal_with_x25519(&v2_doc, kp.public_key_bytes()).unwrap();
        assert!(matches!(
            env_x.unseal_with_x25519(kp.secret_key_bytes()),
            Err(CxfError::UnsupportedVersion { major: 2, minor: 0 })
        ));
    }

    #[test]
    fn test_cxf_import_malformed_edge_cases_self_loop_totp_zero_and_empty_ids() {
        let doc = CxfExportDocument {
            version: CxfVersion::default(),
            exporter: "External".into(),
            timestamp: 1_000,
            accounts: vec![CxfAccount {
                id: "acc-1".into(),
                user_name: "alice".into(),
                email: "alice@example.com".into(),
                full_name: None,
                collections: vec![
                    CxfCollection {
                        id: "col-self".into(),
                        title: "SelfLoop".into(),
                        sub_collections: vec!["col-self".into()],
                        items: vec![],
                    },
                    CxfCollection {
                        id: "col-self".into(),
                        title: "Duplicate".into(),
                        sub_collections: vec![],
                        items: vec![],
                    },
                ],
                items: vec![
                    CxfItem {
                        id: "  ".into(),
                        creation_at: None,
                        modified_at: None,
                        title: "".into(),
                        subtitle: Some("alice".into()),
                        favorite: None,
                        scope: None,
                        credentials: vec![
                            CxfCredential::Totp(CxfTotpCredential {
                                secret: "JBSWY3DPEHPK3PXP".into(),
                                period: 0,
                                digits: 0,
                                algorithm: "SHA1".into(),
                                issuer: None,
                            }),
                            CxfCredential::Passkey(CxfPasskeyCredential {
                                credential_id: "cred-ok".into(),
                                rp_id: "example.com".into(),
                                user_name: "alice".into(),
                                user_display_name: "Alice".into(),
                                user_handle: "01".into(),
                                key: "01".repeat(32),
                                public_key: None,
                                algorithm: -8,
                                sign_count: 0,
                            }),
                            CxfCredential::Passkey(CxfPasskeyCredential {
                                credential_id: "cred-bad-alg".into(),
                                rp_id: "example.com".into(),
                                user_name: "alice".into(),
                                user_display_name: "Alice".into(),
                                user_handle: "01".into(),
                                key: "02".repeat(32),
                                public_key: None,
                                algorithm: -999,
                                sign_count: 0,
                            }),
                            CxfCredential::Passkey(CxfPasskeyCredential {
                                credential_id: "cred-bad-seed".into(),
                                rp_id: "example.com".into(),
                                user_name: "alice".into(),
                                user_display_name: "Alice".into(),
                                user_handle: "01".into(),
                                key: "aa".into(),
                                public_key: None,
                                algorithm: -8,
                                sign_count: 0,
                            }),
                            CxfCredential::Passkey(CxfPasskeyCredential {
                                credential_id: "".into(),
                                rp_id: "example.com".into(),
                                user_name: "".into(),
                                user_display_name: "".into(),
                                user_handle: "".into(),
                                key: "".into(),
                                public_key: None,
                                algorithm: -8,
                                sign_count: 0,
                            }),
                        ],
                        tags: vec![],
                    },
                    CxfItem {
                        id: "card-iso".into(),
                        creation_at: None,
                        modified_at: None,
                        title: "Card".into(),
                        subtitle: None,
                        favorite: None,
                        scope: None,
                        credentials: vec![CxfCredential::CreditCard(CxfCreditCardCredential {
                            number: "4242424242424242".into(),
                            full_name: "Alice".into(),
                            card_type: "".into(),
                            verification_number: "123".into(),
                            expiry_date: "2030-07-15".into(),
                        })],
                        tags: vec![],
                    },
                ],
            }],
        };

        let (items, folders, passkeys) = import_cxf_to_vault_parts(&doc, 2_000);
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0].parent_id, None, "Self-referential collection parent must be dropped");
        assert_eq!(items.len(), 2);
        assert!(!items[0].id.is_empty());
        assert_eq!(items[0].name, "Untitled");
        assert_eq!(passkeys.len(), 1, "Empty credential_id passkey must be skipped");
        assert_eq!(passkeys[0].linked_item_id.as_deref(), Some(items[0].id.as_str()));
        if let VaultItemKind::Login(ref l) = items[0].kind {
            assert_eq!(l.totp_period_sec, 30);
            assert_eq!(l.totp_digits, 6);
            assert_eq!(l.passkey_ids, vec!["cred-ok".to_string()]);
        } else {
            panic!("Expected standalone TOTP login item");
        }
        if let VaultItemKind::Card(ref c) = items[1].kind {
            assert_eq!(c.exp_year, 2030);
            assert_eq!(c.exp_month, 7);
            assert_eq!(c.brand, CardBrand::Visa);
        } else {
            panic!("Expected Card item");
        }
    }
}
