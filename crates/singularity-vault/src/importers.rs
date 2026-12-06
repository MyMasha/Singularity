//! Multi-Manager Vault Importers (12 Formats with Auto-Detection), Pure-Rust RFC 4180 CSV Parser,
//! Conflict Preview, Configurable Atomic Merge (`Skip` / `Overwrite` / `KeepBoth`),
//! and Exporters (CSV, Plain JSON, and Password-Protected Encrypted JSON).

use crate::crypto::{
    decode_24_b64, decode_32_b64, decode_b64_zeroizing, generate_salt_and_xnonce, Argon2idConfig,
    DerivedVaultKey, VaultCryptoError,
};
use crate::cxf::{deserialize_cxf_json, import_cxf_to_vault_parts};
use crate::format::{
    estimate_v2_payload_json_capacity, CardPayload, CustomField, CustomFieldKind, IdentityPayload,
    LoginPayload, SecureNotePayload, VaultFolder, VaultItem, VaultItemKind, VaultPlaintextPayload,
    VaultPlaintextPayloadV2,
};
use crate::matcher::{extract_etld_plus_one, UriMatchRule, VaultUriEntry};
use crate::passkey::StoredPasskeyCredential;
use crate::payment::{detect_card_brand, CardBrand};
use crate::totp::{decode_base32_secret, format_otpauth_uri, parse_otpauth_uri, OtpAuthConfig};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const SINGULARITY_ENCRYPTED_EXPORT_MAGIC: &str =
    "SINGULARITY-EXPORT-ENCRYPTED-V1-XCHACHA20-POLY1305";

#[derive(Debug, Error)]
pub enum ImportError {
    #[error("Unable to auto-detect import format: {0}")]
    UnknownFormat(String),
    #[error("Malformed CSV input: {0}")]
    InvalidCsv(String),
    #[error("Malformed JSON input: {0}")]
    InvalidJson(String),
    #[error("Encrypted export cryptographic error: {0}")]
    Crypto(#[from] VaultCryptoError),
}

/// Supported password manager import formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportFormat {
    ChromeCsv,
    FirefoxCsv,
    BitwardenJson,
    BitwardenCsv,
    OnePasswordCsv,
    KeePassCsv,
    ProtonPassCsv,
    ProtonPassJson,
    DashlaneCsv,
    LastPassCsv,
    SingularityJson,
    FidoCxf,
}

/// Strategy applied to conflicting items during atomic vault import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolution {
    #[default]
    Skip,
    Overwrite,
    KeepBoth,
}

/// Conflict detected between an existing vault item and an incoming imported item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportConflict {
    pub existing_item_id: String,
    pub existing_name: String,
    pub incoming_item: VaultItem,
    pub reason: String,
}

/// Pre-commit analysis previewing additions, exact duplicates, and conflicts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportPreview {
    pub format: ImportFormat,
    pub new_items: Vec<VaultItem>,
    pub duplicates: Vec<VaultItem>,
    pub conflicts: Vec<ImportConflict>,
    pub folders: Vec<VaultFolder>,
    pub passkeys: Vec<StoredPasskeyCredential>,
    pub warnings: Vec<String>,
}

/// Summary of mutations committed atomically by [`apply_import_atomic`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ImportApplyResult {
    pub added: usize,
    pub overwritten: usize,
    pub skipped: usize,
    pub kept_both: usize,
    pub folders_added: usize,
    pub passkeys_added: usize,
}

// ============================================================================
// PURE-RUST RFC 4180 CSV PARSER & WRITER
// ============================================================================

/// Parses the next non-blank RFC 4180 CSV row directly from `cleaned.as_bytes()`.
/// ASCII delimiters (`"`, `,`, `\r`, `\n`) never appear inside multi-byte UTF-8 sequences,
/// so byte indexing is 100% UTF-8 boundary safe and avoids allocating `Vec<char>`.
fn parse_next_csv_row(
    cleaned: &str,
    pos: &mut usize,
    row_buf: &mut Vec<String>,
) -> Result<bool, ImportError> {
    let bytes = cleaned.as_bytes();
    let len = bytes.len();

    loop {
        if *pos >= len {
            return Ok(false);
        }
        row_buf.clear();

        loop {
            if *pos >= len {
                // Reached EOF immediately after a trailing comma -> final empty field
                row_buf.push(String::new());
                break;
            }

            if bytes[*pos] == b'"' {
                *pos += 1;
                let mut seg_start = *pos;
                let mut unescaped: Option<String> = None;

                loop {
                    while *pos < len && bytes[*pos] != b'"' {
                        *pos += 1;
                    }
                    if *pos >= len {
                        return Err(ImportError::InvalidCsv(
                            "Unterminated quoted CSV field".into(),
                        ));
                    }
                    if *pos + 1 < len && bytes[*pos + 1] == b'"' {
                        // Escaped double-quote `""`
                        let buf = unescaped.get_or_insert_with(|| {
                            String::with_capacity((*pos - seg_start).saturating_add(16))
                        });
                        buf.push_str(&cleaned[seg_start..*pos]);
                        buf.push('"');
                        *pos += 2;
                        seg_start = *pos;
                    } else {
                        // Closing quote
                        let close_pos = *pos;
                        *pos += 1;

                        // Preserve any trailing unquoted chars before delimiter/EOL
                        let tail_start = *pos;
                        while *pos < len
                            && bytes[*pos] != b','
                            && bytes[*pos] != b'\r'
                            && bytes[*pos] != b'\n'
                        {
                            *pos += 1;
                        }
                        let tail_end = *pos;

                        let field = match unescaped {
                            Some(mut buf) => {
                                buf.push_str(&cleaned[seg_start..close_pos]);
                                if tail_end > tail_start {
                                    buf.push_str(&cleaned[tail_start..tail_end]);
                                }
                                buf
                            }
                            None if tail_end == tail_start => {
                                cleaned[seg_start..close_pos].to_string()
                            }
                            None => {
                                let mut buf = String::with_capacity(
                                    (close_pos - seg_start) + (tail_end - tail_start),
                                );
                                buf.push_str(&cleaned[seg_start..close_pos]);
                                buf.push_str(&cleaned[tail_start..tail_end]);
                                buf
                            }
                        };
                        row_buf.push(field);
                        break;
                    }
                }
            } else {
                // Unquoted field: zero-copy slice directly from `cleaned`
                let start = *pos;
                while *pos < len
                    && bytes[*pos] != b','
                    && bytes[*pos] != b'\r'
                    && bytes[*pos] != b'\n'
                {
                    *pos += 1;
                }
                row_buf.push(cleaned[start..*pos].to_string());
            }

            if *pos >= len {
                break;
            }
            match bytes[*pos] {
                b',' => {
                    *pos += 1;
                }
                b'\r' => {
                    if *pos + 1 < len && bytes[*pos + 1] == b'\n' {
                        *pos += 2;
                    } else {
                        *pos += 1;
                    }
                    break;
                }
                b'\n' => {
                    *pos += 1;
                    break;
                }
                _ => unreachable!(),
            }
        }

        if !(row_buf.len() == 1 && row_buf[0].is_empty()) {
            return Ok(true);
        }
    }
}

/// Parses only the first non-blank RFC 4180 CSV header row in O(header_len).
fn parse_csv_header_row(input: &str) -> Result<Option<Vec<String>>, ImportError> {
    let cleaned = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut pos = 0usize;
    let mut row = Vec::new();
    if parse_next_csv_row(cleaned, &mut pos, &mut row)? {
        Ok(Some(row))
    } else {
        Ok(None)
    }
}

/// Parses an RFC 4180 CSV document (supporting UTF-8 BOM, CRLF/LF, quoted fields with
/// embedded commas/newlines, and escaped `""` double quotes) directly on UTF-8 bytes.
pub fn parse_csv_rfc4180(input: &str) -> Result<Vec<Vec<String>>, ImportError> {
    let cleaned = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut pos = 0usize;

    while parse_next_csv_row(cleaned, &mut pos, &mut current_row)? {
        let cap = current_row.len();
        rows.push(std::mem::replace(&mut current_row, Vec::with_capacity(cap)));
    }

    Ok(rows)
}

fn encode_csv_field_rfc4180(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        let escaped = field.replace('"', "\"\"");
        format!("\"{}\"", escaped)
    } else {
        field.to_string()
    }
}

fn encode_csv_row_rfc4180(fields: &[String]) -> String {
    fields
        .iter()
        .map(|f| encode_csv_field_rfc4180(f))
        .collect::<Vec<_>>()
        .join(",")
}

// ============================================================================
// FORMAT AUTO-DETECTION
// ============================================================================

/// JSON field shape recorded by [`ImportJsonProbe`] without allocating nested `serde_json::Value` trees.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum ProbeFieldKind {
    #[default]
    Missing,
    Other,
    Array,
    Object,
}

impl ProbeFieldKind {
    fn is_present(self) -> bool {
        self != Self::Missing
    }
    fn is_array(self) -> bool {
        self == Self::Array
    }
    fn is_object(self) -> bool {
        self == Self::Object
    }
}

impl<'de> Deserialize<'de> for ProbeFieldKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KindVisitor;
        impl<'de> Visitor<'de> for KindVisitor {
            type Value = ProbeFieldKind;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ProbeFieldKind::Other)
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(ProbeFieldKind::Other)
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(ProbeFieldKind::Other)
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ProbeFieldKind::Other)
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(ProbeFieldKind::Other)
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(ProbeFieldKind::Other)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(ProbeFieldKind::Array)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(ProbeFieldKind::Object)
            }
        }
        deserializer.deserialize_any(KindVisitor)
    }
}

fn deserialize_opt_str_or_ignore<'de, D>(
    deserializer: D,
) -> Result<Option<Cow<'de, str>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptStrVisitor;
    impl<'de> Visitor<'de> for OptStrVisitor {
        type Value = Option<Cow<'de, str>>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an optional JSON string")
        }
        fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
            Ok(Some(Cow::Borrowed(v)))
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(Cow::Owned(v.to_string())))
        }
        fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(Some(Cow::Owned(v)))
        }
        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(None)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(None)
        }
    }
    deserializer.deserialize_any(OptStrVisitor)
}

/// Lightweight streaming JSON top-level schema probe avoiding `serde_json::Value` DOM allocation.
#[derive(Deserialize)]
struct ImportJsonProbe<'a> {
    #[serde(default)]
    ciphertext_base64: ProbeFieldKind,
    #[serde(default, borrow, deserialize_with = "deserialize_opt_str_or_ignore")]
    magic: Option<Cow<'a, str>>,
    #[serde(default)]
    accounts: ProbeFieldKind,
    #[serde(default)]
    version: ProbeFieldKind,
    #[serde(default)]
    vaults: ProbeFieldKind,
    #[serde(default)]
    schema_version: ProbeFieldKind,
    #[serde(default)]
    singularity_export_version: ProbeFieldKind,
    #[serde(default)]
    items: ProbeFieldKind,
    #[serde(default)]
    folders: ProbeFieldKind,
    #[serde(default)]
    passkeys: ProbeFieldKind,
    #[serde(default)]
    credentials: ProbeFieldKind,
}

impl ImportJsonProbe<'_> {
    fn is_encrypted_singularity(&self) -> bool {
        if self.ciphertext_base64.is_present() {
            return true;
        }
        self.magic
            .as_deref()
            .map(|m| {
                m.starts_with("SINGULARITY-EXPORT-ENCRYPTED-")
                    || m.starts_with("SINGULARITY-VAULT-")
            })
            .unwrap_or(false)
    }

    fn has_singularity_plaintext_key(&self) -> bool {
        self.items.is_present()
            || self.folders.is_present()
            || self.passkeys.is_present()
            || self.credentials.is_present()
    }
}

fn detect_json_import_format(trimmed: &str) -> Result<ImportFormat, ImportError> {
    let probe: ImportJsonProbe<'_> =
        serde_json::from_str(trimmed).map_err(|e| ImportError::InvalidJson(e.to_string()))?;
    if probe.is_encrypted_singularity() {
        return Err(ImportError::InvalidJson(
            "Encrypted Singularity vault or export must be decrypted before plaintext import"
                .into(),
        ));
    }
    if probe.accounts.is_array() && probe.version.is_present() {
        return Ok(ImportFormat::FidoCxf);
    }
    if probe.vaults.is_object() {
        return Ok(ImportFormat::ProtonPassJson);
    }
    if probe.schema_version.is_present()
        || probe.singularity_export_version.is_present()
        || probe
            .magic
            .as_deref()
            .map(|m| m.starts_with("SINGULARITY-"))
            .unwrap_or(false)
    {
        return Ok(ImportFormat::SingularityJson);
    }
    if probe.items.is_array() {
        return Ok(ImportFormat::BitwardenJson);
    }
    Err(ImportError::UnknownFormat(
        "Unrecognized JSON vault schema".into(),
    ))
}

fn detect_csv_format_from_headers(header_row: &[String]) -> Result<ImportFormat, ImportError> {
    let headers: Vec<String> = header_row
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let has = |col: &str| headers.iter().any(|h| h == col);

    if has("login_username") && has("login_password") {
        return Ok(ImportFormat::BitwardenCsv);
    }
    if has("httprealm") || has("formactionorigin") || has("timepasswordchanged") {
        return Ok(ImportFormat::FirefoxCsv);
    }
    if has("grouping") && has("extra") && has("fav") {
        return Ok(ImportFormat::LastPassCsv);
    }
    if has("username2") || has("otpsecret") {
        return Ok(ImportFormat::DashlaneCsv);
    }
    if has("vault") && (has("totp") || has("email")) && has("password") {
        return Ok(ImportFormat::ProtonPassCsv);
    }
    if has("otpauth")
        || (has("title") && has("website") && has("password"))
        || (has("title") && has("archived") && has("url"))
    {
        return Ok(ImportFormat::OnePasswordCsv);
    }
    if (has("account") && has("login name") && has("web site"))
        || (has("group") && has("title") && has("username") && has("url"))
    {
        return Ok(ImportFormat::KeePassCsv);
    }
    if has("url") && has("username") && has("password") {
        return Ok(ImportFormat::ChromeCsv);
    }

    Err(ImportError::UnknownFormat(format!(
        "Unrecognized CSV header columns: {:?}",
        headers
    )))
}

/// Auto-detects the source password manager format from raw CSV or JSON content.
pub fn detect_import_format(input: &str) -> Result<ImportFormat, ImportError> {
    let trimmed = input.strip_prefix('\u{FEFF}').unwrap_or(input).trim();
    if trimmed.is_empty() {
        return Err(ImportError::UnknownFormat("Input is empty".into()));
    }

    if trimmed.starts_with('{') {
        return detect_json_import_format(trimmed);
    }

    let header_row = parse_csv_header_row(trimmed)?
        .ok_or_else(|| ImportError::UnknownFormat("Empty CSV input".into()))?;
    detect_csv_format_from_headers(&header_row)
}

// ============================================================================
// PER-FORMAT PARSERS
// ============================================================================

struct ParsedBundle {
    items: Vec<VaultItem>,
    folders: Vec<VaultFolder>,
    passkeys: Vec<StoredPasskeyCredential>,
    warnings: Vec<String>,
}

fn col_map(header: &[String]) -> HashMap<String, usize> {
    header
        .iter()
        .enumerate()
        .map(|(i, h)| (h.trim().to_ascii_lowercase(), i))
        .collect()
}

fn get_col<'a>(row: &'a [String], cols: &HashMap<String, usize>, names: &[&str]) -> &'a str {
    for &n in names {
        if let Some(&idx) = cols.get(n) {
            if let Some(val) = row.get(idx) {
                return val.trim();
            }
        }
    }
    ""
}

fn get_col_raw<'a>(row: &'a [String], cols: &HashMap<String, usize>, names: &[&str]) -> &'a str {
    for &n in names {
        if let Some(&idx) = cols.get(n) {
            if let Some(val) = row.get(idx) {
                return val.as_str();
            }
        }
    }
    ""
}

fn apply_totp_str(login: &mut LoginPayload, raw_totp: &str, warnings: &mut Vec<String>) {
    let trimmed = raw_totp.trim();
    if trimmed.is_empty() {
        return;
    }
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        match parse_otpauth_uri(trimmed) {
            Ok(cfg) => {
                login.totp_secret_base32 = Some(cfg.secret_base32.clone());
                login.totp_algorithm = cfg.algorithm;
                login.totp_digits = cfg.digits;
                login.totp_period_sec = cfg.period_sec;
                login.otp_kind = cfg.kind;
            }
            Err(e) => warnings.push(format!("Skipped malformed otpauth URI: {}", e)),
        }
    } else if let Ok(mut decoded) = decode_base32_secret(trimmed) {
        decoded.zeroize();
        login.totp_secret_base32 = Some(trimmed.to_ascii_uppercase());
    } else {
        warnings.push("Skipped invalid non-Base32 TOTP secret".into());
    }
}

fn get_or_create_folder(
    folders: &mut Vec<VaultFolder>,
    folder_by_lower_name: &mut HashMap<String, String>,
    folder_name: &str,
    now_unix: u64,
) -> Option<String> {
    let trimmed = folder_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(existing_id) = folder_by_lower_name.get(&lower) {
        return Some(existing_id.clone());
    }
    let id = format!("folder-imp-{}", folders.len() + 1);
    folders.push(VaultFolder {
        id: id.clone(),
        name: trimmed.to_string(),
        parent_id: None,
        icon: None,
        color: None,
        revision: 1,
        updated_at_unix: now_unix,
    });
    folder_by_lower_name.insert(lower, id.clone());
    Some(id)
}

struct LoginImportSpec<'a> {
    idx: usize,
    prefix: &'a str,
    name: &'a str,
    url: &'a str,
    username: &'a str,
    password: &'a str,
    totp: &'a str,
    notes: &'a str,
    favorite: bool,
    folder_id: Option<String>,
    now_unix: u64,
}

fn make_login_item(spec: LoginImportSpec<'_>, warnings: &mut Vec<String>) -> VaultItem {
    let resolved_name = if !spec.name.trim().is_empty() {
        spec.name.trim().to_string()
    } else if let Some(dom) = extract_etld_plus_one(spec.url) {
        dom
    } else if !spec.url.trim().is_empty() {
        spec.url.trim().to_string()
    } else {
        format!("Imported Login {}", spec.idx + 1)
    };

    let uris = if spec.url.trim().is_empty() {
        Vec::new()
    } else {
        vec![VaultUriEntry::new(spec.url.trim(), UriMatchRule::BaseDomain)]
    };

    let mut login = LoginPayload::default();
    login.username = spec.username.to_string();
    login.password = spec.password.to_string();
    login.uris = uris;
    login.notes = spec.notes.to_string();
    apply_totp_str(&mut login, spec.totp, warnings);

    let mut item = VaultItem::new(
        format!("{}-{}", spec.prefix, spec.idx + 1),
        resolved_name,
        VaultItemKind::Login(login),
        spec.now_unix,
    );
    item.favorite = spec.favorite;
    item.folder_id = spec.folder_id;
    item
}

fn parse_csv_bundle_from_rows(
    format: ImportFormat,
    rows: &[Vec<String>],
    now_unix: u64,
) -> Result<ParsedBundle, ImportError> {
    if rows.is_empty() {
        return Err(ImportError::InvalidCsv("Empty CSV document".into()));
    }
    let cols = col_map(&rows[0]);
    let mut items = Vec::with_capacity(rows.len().saturating_sub(1));
    let mut folders = Vec::new();
    let mut folder_by_lower_name: HashMap<String, String> = HashMap::new();
    let mut warnings = Vec::new();

    for (idx, row) in rows.iter().skip(1).enumerate() {
        if row.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        match format {
            ImportFormat::ChromeCsv => {
                let name = get_col(row, &cols, &["name", "title"]);
                let url = get_col(row, &cols, &["url", "origin"]);
                let user = get_col(row, &cols, &["username"]);
                let pass = get_col_raw(row, &cols, &["password"]);
                let note = get_col(row, &cols, &["note", "notes"]);
                let totp = get_col(row, &cols, &["totp"]);
                let folder = get_col(row, &cols, &["folder"]);
                let fav = matches!(
                    get_col(row, &cols, &["favorite"]).to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                );
                let fid =
                    get_or_create_folder(&mut folders, &mut folder_by_lower_name, folder, now_unix);
                items.push(make_login_item(
                    LoginImportSpec {
                        idx,
                        prefix: "chrome",
                        name,
                        url,
                        username: user,
                        password: pass,
                        totp,
                        notes: note,
                        favorite: fav,
                        folder_id: fid,
                        now_unix,
                    },
                    &mut warnings,
                ));
            }
            ImportFormat::FirefoxCsv => {
                let url = get_col(row, &cols, &["url"]);
                let user = get_col(row, &cols, &["username"]);
                let pass = get_col_raw(row, &cols, &["password"]);
                items.push(make_login_item(
                    LoginImportSpec {
                        idx,
                        prefix: "firefox",
                        name: "",
                        url,
                        username: user,
                        password: pass,
                        totp: "",
                        notes: "",
                        favorite: false,
                        folder_id: None,
                        now_unix,
                    },
                    &mut warnings,
                ));
            }
            ImportFormat::BitwardenCsv => {
                let item_type = get_col(row, &cols, &["type"]).to_ascii_lowercase();
                let folder = get_col(row, &cols, &["folder"]);
                let fid =
                    get_or_create_folder(&mut folders, &mut folder_by_lower_name, folder, now_unix);
                let fav = matches!(
                    get_col(row, &cols, &["favorite"]).to_ascii_lowercase().as_str(),
                    "1" | "true"
                );
                let name = get_col(row, &cols, &["name"]);
                let notes = get_col(row, &cols, &["notes"]);

                if item_type == "note" {
                    let mut it = VaultItem::new(
                        format!("bw-csv-{}", idx + 1),
                        if name.is_empty() { "Note" } else { name },
                        VaultItemKind::SecureNote(SecureNotePayload {
                            body: notes.to_string(),
                            markdown: false,
                        }),
                        now_unix,
                    );
                    it.favorite = fav;
                    it.folder_id = fid;
                    items.push(it);
                } else {
                    let uri = get_col(row, &cols, &["login_uri"]);
                    let user = get_col(row, &cols, &["login_username"]);
                    let pass = get_col_raw(row, &cols, &["login_password"]);
                    let totp = get_col(row, &cols, &["login_totp"]);
                    let mut it = make_login_item(
                        LoginImportSpec {
                            idx,
                            prefix: "bw-csv",
                            name,
                            url: uri,
                            username: user,
                            password: pass,
                            totp,
                            notes,
                            favorite: fav,
                            folder_id: fid,
                            now_unix,
                        },
                        &mut warnings,
                    );
                    let fields_raw = get_col(row, &cols, &["fields"]);
                    for line in fields_raw.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            it.custom_fields.push(CustomField {
                                name: k.trim().to_string(),
                                value: v.trim().to_string(),
                                kind: CustomFieldKind::Text,
                            });
                        }
                    }
                    items.push(it);
                }
            }
            ImportFormat::OnePasswordCsv => {
                let title = get_col(row, &cols, &["title"]);
                let url = get_col(row, &cols, &["url", "website"]);
                let user = get_col(row, &cols, &["username"]);
                let pass = get_col_raw(row, &cols, &["password"]);
                let totp = get_col(row, &cols, &["otpauth", "one-time password"]);
                let notes = get_col(row, &cols, &["notes"]);
                let fav = matches!(
                    get_col(row, &cols, &["favorite"]).to_ascii_lowercase().as_str(),
                    "1" | "true"
                );
                let tags_raw = get_col(row, &cols, &["tags"]);
                let mut it = make_login_item(
                    LoginImportSpec {
                        idx,
                        prefix: "1p",
                        name: title,
                        url,
                        username: user,
                        password: pass,
                        totp,
                        notes,
                        favorite: fav,
                        folder_id: None,
                        now_unix,
                    },
                    &mut warnings,
                );
                if !tags_raw.is_empty() {
                    it.tags = tags_raw
                        .split([',', ';'])
                        .map(|t| t.trim().to_string())
                        .filter(|t| !t.is_empty())
                        .collect();
                }
                items.push(it);
            }
            ImportFormat::KeePassCsv => {
                let group = get_col(row, &cols, &["group"]);
                let fid =
                    get_or_create_folder(&mut folders, &mut folder_by_lower_name, group, now_unix);
                let title = get_col(row, &cols, &["title", "account"]);
                let url = get_col(row, &cols, &["url", "web site"]);
                let user = get_col(row, &cols, &["username", "login name"]);
                let pass = get_col_raw(row, &cols, &["password"]);
                let totp = get_col(row, &cols, &["totp"]);
                let notes = get_col(row, &cols, &["notes", "comments"]);
                items.push(make_login_item(
                    LoginImportSpec {
                        idx,
                        prefix: "keepass",
                        name: title,
                        url,
                        username: user,
                        password: pass,
                        totp,
                        notes,
                        favorite: false,
                        folder_id: fid,
                        now_unix,
                    },
                    &mut warnings,
                ));
            }
            ImportFormat::ProtonPassCsv => {
                let name = get_col(row, &cols, &["name"]);
                let url = get_col(row, &cols, &["url"]);
                let user = {
                    let u = get_col(row, &cols, &["username"]);
                    if u.is_empty() {
                        get_col(row, &cols, &["email"])
                    } else {
                        u
                    }
                };
                let pass = get_col_raw(row, &cols, &["password"]);
                let totp = get_col(row, &cols, &["totp"]);
                let note = get_col(row, &cols, &["note"]);
                let vault = get_col(row, &cols, &["vault"]);
                let fid =
                    get_or_create_folder(&mut folders, &mut folder_by_lower_name, vault, now_unix);
                items.push(make_login_item(
                    LoginImportSpec {
                        idx,
                        prefix: "proton-csv",
                        name,
                        url,
                        username: user,
                        password: pass,
                        totp,
                        notes: note,
                        favorite: false,
                        folder_id: fid,
                        now_unix,
                    },
                    &mut warnings,
                ));
            }
            ImportFormat::DashlaneCsv => {
                let title = get_col(row, &cols, &["title"]);
                let url = get_col(row, &cols, &["url"]);
                let user = {
                    let u1 = get_col(row, &cols, &["username"]);
                    if !u1.is_empty() {
                        u1
                    } else {
                        get_col(row, &cols, &["username2", "username3"])
                    }
                };
                let pass = get_col_raw(row, &cols, &["password"]);
                let totp = get_col(row, &cols, &["otpsecret"]);
                let note = get_col(row, &cols, &["note"]);
                let cat = get_col(row, &cols, &["category"]);
                let fid =
                    get_or_create_folder(&mut folders, &mut folder_by_lower_name, cat, now_unix);
                items.push(make_login_item(
                    LoginImportSpec {
                        idx,
                        prefix: "dashlane",
                        name: title,
                        url,
                        username: user,
                        password: pass,
                        totp,
                        notes: note,
                        favorite: false,
                        folder_id: fid,
                        now_unix,
                    },
                    &mut warnings,
                ));
            }
            ImportFormat::LastPassCsv => {
                let url = get_col(row, &cols, &["url"]);
                let name = get_col(row, &cols, &["name"]);
                let user = get_col(row, &cols, &["username"]);
                let pass = get_col_raw(row, &cols, &["password"]);
                let totp = get_col(row, &cols, &["totp"]);
                let extra = get_col(row, &cols, &["extra"]);
                let group = get_col(row, &cols, &["grouping"]);
                let fav = matches!(
                    get_col(row, &cols, &["fav"]).to_ascii_lowercase().as_str(),
                    "1" | "true"
                );
                let fid =
                    get_or_create_folder(&mut folders, &mut folder_by_lower_name, group, now_unix);
                if url.eq_ignore_ascii_case("http://sn") {
                    let mut it = VaultItem::new(
                        format!("lp-{}", idx + 1),
                        if name.is_empty() { "Secure Note" } else { name },
                        VaultItemKind::SecureNote(SecureNotePayload {
                            body: extra.to_string(),
                            markdown: false,
                        }),
                        now_unix,
                    );
                    it.favorite = fav;
                    it.folder_id = fid;
                    items.push(it);
                } else {
                    items.push(make_login_item(
                        LoginImportSpec {
                            idx,
                            prefix: "lp",
                            name,
                            url,
                            username: user,
                            password: pass,
                            totp,
                            notes: extra,
                            favorite: fav,
                            folder_id: fid,
                            now_unix,
                        },
                        &mut warnings,
                    ));
                }
            }
            _ => unreachable!(),
        }
    }

    Ok(ParsedBundle {
        items,
        folders,
        passkeys: Vec::new(),
        warnings,
    })
}

fn parse_csv_bundle(
    format: ImportFormat,
    input: &str,
    now_unix: u64,
) -> Result<ParsedBundle, ImportError> {
    let rows = parse_csv_rfc4180(input)?;
    parse_csv_bundle_from_rows(format, &rows, now_unix)
}

fn parse_bitwarden_json(input: &str, now_unix: u64) -> Result<ParsedBundle, ImportError> {
    let cleaned = input.strip_prefix('\u{FEFF}').unwrap_or(input).trim();
    let root: Value =
        serde_json::from_str(cleaned).map_err(|e| ImportError::InvalidJson(e.to_string()))?;
    if root.get("encrypted").and_then(|v| v.as_bool()) == Some(true) {
        return Err(ImportError::InvalidJson(
            "Encrypted Bitwarden JSON export must be decrypted before import".into(),
        ));
    }
    let mut folders = Vec::new();
    let mut items = Vec::new();
    let mut warnings = Vec::new();

    if let Some(f_arr) = root.get("folders").and_then(|v| v.as_array()) {
        for f in f_arr {
            let id = f.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let name = f.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if !id.is_empty() && !name.is_empty() {
                folders.push(VaultFolder {
                    id,
                    name,
                    parent_id: None,
                    icon: None,
                    color: None,
                    revision: 1,
                    updated_at_unix: now_unix,
                });
            }
        }
    }

    let arr = root
        .get("items")
        .and_then(|v| v.as_array())
        .ok_or_else(|| ImportError::InvalidJson("Bitwarden JSON missing 'items' array".into()))?;

    for (idx, raw) in arr.iter().enumerate() {
        let id = raw
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("bw-json-{}", idx + 1));
        let name = raw
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("Untitled")
            .to_string();
        let notes = raw
            .get("notes")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let favorite = raw.get("favorite").and_then(|v| v.as_bool()).unwrap_or(false);
        let folder_id = raw
            .get("folderId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(String::from);
        let bw_type = raw.get("type").and_then(|v| v.as_u64()).unwrap_or(1);

        let kind = match bw_type {
            1 => {
                let l = raw.get("login");
                let username = l
                    .and_then(|v| v.get("username"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let password = l
                    .and_then(|v| v.get("password"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let mut uris = Vec::new();
                if let Some(u_arr) = l.and_then(|v| v.get("uris")).and_then(|v| v.as_array()) {
                    for u in u_arr {
                        if let Some(u_str) = u.get("uri").and_then(|v| v.as_str()) {
                            let rule = match u.get("match").and_then(|v| v.as_u64()) {
                                Some(1) => UriMatchRule::Host,
                                Some(2) => UriMatchRule::StartsWith,
                                Some(3) => UriMatchRule::Exact,
                                Some(4) => UriMatchRule::GlobRegex,
                                Some(5) => UriMatchRule::Never,
                                _ => UriMatchRule::BaseDomain,
                            };
                            uris.push(VaultUriEntry::new(u_str, rule));
                        }
                    }
                }
                let mut login = LoginPayload::default();
                login.username = username;
                login.password = password;
                login.uris = uris;
                login.notes = notes;
                if let Some(totp) = l.and_then(|v| v.get("totp")).and_then(|v| v.as_str()) {
                    apply_totp_str(&mut login, totp, &mut warnings);
                }
                VaultItemKind::Login(login)
            }
            2 => VaultItemKind::SecureNote(SecureNotePayload {
                body: notes,
                markdown: false,
            }),
            3 => {
                let c = raw.get("card");
                let number = c
                    .and_then(|v| v.get("number"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let brand_str = c.and_then(|v| v.get("brand")).and_then(|v| v.as_str()).unwrap_or("");
                let brand = match CardBrand::from_name(brand_str) {
                    CardBrand::Unknown => detect_card_brand(&number),
                    b => b,
                };
                let exp_month = c
                    .and_then(|v| v.get("expMonth"))
                    .and_then(|v| {
                        v.as_str()
                            .and_then(|s| s.trim().parse::<u8>().ok())
                            .or_else(|| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                    })
                    .unwrap_or(0);
                let exp_year = c
                    .and_then(|v| v.get("expYear"))
                    .and_then(|v| {
                        v.as_str()
                            .and_then(|s| s.trim().parse::<u16>().ok())
                            .or_else(|| v.as_u64().and_then(|n| u16::try_from(n).ok()))
                    })
                    .unwrap_or(0);
                VaultItemKind::Card(CardPayload {
                    cardholder_name: c
                        .and_then(|v| v.get("cardholderName"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    number,
                    brand,
                    exp_month,
                    exp_year,
                    cvv: c
                        .and_then(|v| v.get("code"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    pin: None,
                    billing_address: None,
                    notes,
                })
            }
            4 => {
                let id_obj = raw.get("identity");
                let s = |k: &str| {
                    id_obj
                        .and_then(|v| v.get(k))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string()
                };
                VaultItemKind::Identity(IdentityPayload {
                    title: s("title"),
                    first_name: s("firstName"),
                    middle_name: s("middleName"),
                    last_name: s("lastName"),
                    email: s("email"),
                    phone: s("phone"),
                    company: s("company"),
                    address1: s("address1"),
                    address2: s("address2"),
                    city: s("city"),
                    state: s("state"),
                    postal_code: s("postalCode"),
                    country: s("country"),
                    national_id: {
                        let v = s("ssn");
                        if v.is_empty() { None } else { Some(v) }
                    },
                    passport_number: {
                        let v = s("passportNumber");
                        if v.is_empty() { None } else { Some(v) }
                    },
                    driver_license: {
                        let v = s("licenseNumber");
                        if v.is_empty() { None } else { Some(v) }
                    },
                    birth_date: None,
                    notes,
                })
            }
            other => {
                warnings.push(format!("Skipped unsupported Bitwarden item type {}", other));
                continue;
            }
        };

        let mut item = VaultItem::new(id, name, kind, now_unix);
        item.favorite = favorite;
        item.folder_id = folder_id;
        if let Some(fields) = raw.get("fields").and_then(|v| v.as_array()) {
            for f in fields {
                let fname = f.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let fval = f.get("value").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let fkind = match f.get("type").and_then(|v| v.as_u64()) {
                    Some(1) => CustomFieldKind::Hidden,
                    Some(2) => CustomFieldKind::Boolean,
                    Some(3) => CustomFieldKind::Linked,
                    _ => CustomFieldKind::Text,
                };
                if !fname.is_empty() {
                    item.custom_fields.push(CustomField {
                        name: fname,
                        value: fval,
                        kind: fkind,
                    });
                }
            }
        }
        items.push(item);
    }

    Ok(ParsedBundle {
        items,
        folders,
        passkeys: Vec::new(),
        warnings,
    })
}

fn parse_protonpass_json(input: &str, now_unix: u64) -> Result<ParsedBundle, ImportError> {
    let cleaned = input.strip_prefix('\u{FEFF}').unwrap_or(input).trim();
    let root: Value =
        serde_json::from_str(cleaned).map_err(|e| ImportError::InvalidJson(e.to_string()))?;
    let vaults = root
        .get("vaults")
        .and_then(|v| v.as_object())
        .ok_or_else(|| ImportError::InvalidJson("ProtonPass JSON missing 'vaults' object".into()))?;

    let mut items = Vec::new();
    let mut folders = Vec::new();
    let mut folder_by_lower_name: HashMap<String, String> = HashMap::new();
    let mut warnings = Vec::new();

    for (vault_id, vault_val) in vaults {
        let vault_name = vault_val
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(vault_id);
        let fid =
            get_or_create_folder(&mut folders, &mut folder_by_lower_name, vault_name, now_unix);
        let Some(v_items) = vault_val.get("items").and_then(|v| v.as_array()) else {
            continue;
        };

        for (idx, raw) in v_items.iter().enumerate() {
            let item_id = raw
                .get("itemId")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(String::from)
                .unwrap_or_else(|| format!("proton-{}-{}", vault_id, idx + 1));
            let data = raw.get("data").unwrap_or(raw);
            let meta = data.get("metadata").unwrap_or(data);
            let name = meta
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("Untitled")
                .to_string();
            let note = meta
                .get("note")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let content = data.get("content").unwrap_or(data);
            let item_type = data.get("type").and_then(|v| v.as_str()).unwrap_or("login");

            let kind = match item_type {
                "note" => VaultItemKind::SecureNote(SecureNotePayload {
                    body: note,
                    markdown: false,
                }),
                "creditCard" => {
                    let number = content
                        .get("number")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let brand = detect_card_brand(&number);
                    let exp = content.get("expirationDate").and_then(|v| v.as_str()).unwrap_or("");
                    let (exp_year, exp_month) = if let Some((y, m)) = exp.trim().split_once('-') {
                        (y.trim().parse().unwrap_or(0), m.trim().parse().unwrap_or(0))
                    } else {
                        (0, 0)
                    };
                    VaultItemKind::Card(CardPayload {
                        cardholder_name: content
                            .get("cardholderName")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        number,
                        brand,
                        exp_month,
                        exp_year,
                        cvv: content
                            .get("verificationNumber")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        pin: content.get("pin").and_then(|v| v.as_str()).map(String::from),
                        billing_address: None,
                        notes: note,
                    })
                }
                _ => {
                    let item_email = content
                        .get("itemEmail")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let username_field = content
                        .get("username")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let username = if !item_email.is_empty() {
                        item_email.to_string()
                    } else {
                        username_field.to_string()
                    };
                    let password = content
                        .get("password")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let uris: Vec<VaultUriEntry> = content
                        .get("urls")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|u| u.as_str())
                                .map(|s| VaultUriEntry::base_domain(s.to_string()))
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut login = LoginPayload::default();
                    login.username = username;
                    login.password = password;
                    login.uris = uris;
                    login.notes = note;
                    if let Some(totp) = content.get("totpUri").and_then(|v| v.as_str()) {
                        apply_totp_str(&mut login, totp, &mut warnings);
                    }
                    VaultItemKind::Login(login)
                }
            };

            let mut item = VaultItem::new(item_id, name, kind, now_unix);
            item.folder_id = fid.clone();
            items.push(item);
        }
    }

    Ok(ParsedBundle {
        items,
        folders,
        passkeys: Vec::new(),
        warnings,
    })
}

fn parse_singularity_json(input: &str, now_unix: u64) -> Result<ParsedBundle, ImportError> {
    let trimmed = input.strip_prefix('\u{FEFF}').unwrap_or(input).trim();
    let probe: ImportJsonProbe<'_> =
        serde_json::from_str(trimmed).map_err(|e| ImportError::InvalidJson(e.to_string()))?;
    if probe.is_encrypted_singularity() {
        return Err(ImportError::InvalidJson(
            "Encrypted Singularity vault or export must be decrypted before plaintext import"
                .into(),
        ));
    }
    if !probe.has_singularity_plaintext_key() {
        return Err(ImportError::InvalidJson(
            "Singularity plaintext JSON must contain at least one of: items, folders, passkeys, credentials"
                .into(),
        ));
    }
    let payload: VaultPlaintextPayloadV2 =
        if probe.credentials.is_array() && !probe.items.is_present() {
            let v1: VaultPlaintextPayload = serde_json::from_str(trimmed)
                .map_err(|e| ImportError::InvalidJson(e.to_string()))?;
            VaultPlaintextPayloadV2::from_v1(&v1, now_unix)
        } else {
            serde_json::from_str(trimmed).map_err(|e| ImportError::InvalidJson(e.to_string()))?
        };
    Ok(ParsedBundle {
        items: payload.items,
        folders: payload.folders,
        passkeys: payload.passkeys,
        warnings: Vec::new(),
    })
}

fn parse_bundle(
    format: ImportFormat,
    input: &str,
    now_unix: u64,
) -> Result<ParsedBundle, ImportError> {
    match format {
        ImportFormat::ChromeCsv
        | ImportFormat::FirefoxCsv
        | ImportFormat::BitwardenCsv
        | ImportFormat::OnePasswordCsv
        | ImportFormat::KeePassCsv
        | ImportFormat::ProtonPassCsv
        | ImportFormat::DashlaneCsv
        | ImportFormat::LastPassCsv => parse_csv_bundle(format, input, now_unix),
        ImportFormat::BitwardenJson => parse_bitwarden_json(input, now_unix),
        ImportFormat::ProtonPassJson => parse_protonpass_json(input, now_unix),
        ImportFormat::SingularityJson => parse_singularity_json(input, now_unix),
        ImportFormat::FidoCxf => {
            let doc = deserialize_cxf_json(input)
                .map_err(|e| ImportError::InvalidJson(e.to_string()))?;
            let (items, folders, passkeys) = import_cxf_to_vault_parts(&doc, now_unix);
            Ok(ParsedBundle {
                items,
                folders,
                passkeys,
                warnings: Vec::new(),
            })
        }
    }
}

// ============================================================================
// CONFLICT PREVIEW & CONFIGURABLE ATOMIC MERGE
// ============================================================================

fn item_identity_key(item: &VaultItem) -> String {
    match &item.kind {
        VaultItemKind::Login(l) => {
            let domain = l
                .primary_uri()
                .and_then(extract_etld_plus_one)
                .unwrap_or_else(|| item.name.trim().to_ascii_lowercase());
            format!("login|{}|{}", domain, l.username.trim().to_ascii_lowercase())
        }
        other => format!("{}|{}", other.type_name(), item.name.trim().to_ascii_lowercase()),
    }
}

fn items_content_equal(a: &VaultItem, b: &VaultItem) -> bool {
    match (&a.kind, &b.kind) {
        (VaultItemKind::Login(la), VaultItemKind::Login(lb)) => {
            la.username == lb.username
                && la.password == lb.password
                && la.totp_secret_base32 == lb.totp_secret_base32
                && la.notes == lb.notes
        }
        (VaultItemKind::Card(ca), VaultItemKind::Card(cb)) => {
            ca.number == cb.number && ca.exp_month == cb.exp_month && ca.exp_year == cb.exp_year
        }
        (VaultItemKind::SecureNote(na), VaultItemKind::SecureNote(nb)) => na.body == nb.body,
        (VaultItemKind::Wifi(wa), VaultItemKind::Wifi(wb)) => {
            wa.ssid == wb.ssid && wa.password == wb.password
        }
        (VaultItemKind::ApiSecret(aa), VaultItemKind::ApiSecret(ab)) => {
            aa.service_name == ab.service_name && aa.api_key == ab.api_key
        }
        (VaultItemKind::License(la), VaultItemKind::License(lb)) => {
            la.product_name == lb.product_name && la.license_key == lb.license_key
        }
        (VaultItemKind::SshKey(sa), VaultItemKind::SshKey(sb)) => {
            sa.private_key_pem == sb.private_key_pem
        }
        (VaultItemKind::Identity(ia), VaultItemKind::Identity(ib)) => {
            ia.email == ib.email && ia.first_name == ib.first_name && ia.last_name == ib.last_name
        }
        _ => false,
    }
}

/// Classifies an already-parsed import bundle into `new_items`, exact `duplicates`, and
/// `conflicts` against `existing_items` without re-serializing or re-parsing.
pub(crate) fn preview_import_from_bundle(
    existing_items: &[VaultItem],
    format: ImportFormat,
    items: Vec<VaultItem>,
    folders: Vec<VaultFolder>,
    passkeys: Vec<StoredPasskeyCredential>,
    warnings: Vec<String>,
) -> ImportPreview {
    let mut existing_by_key: HashMap<String, &VaultItem> =
        HashMap::with_capacity(existing_items.len());
    for ex in existing_items {
        if !ex.is_trashed() {
            existing_by_key.insert(item_identity_key(ex), ex);
        }
    }

    let mut new_items = Vec::new();
    let mut duplicates = Vec::new();
    let mut conflicts = Vec::new();

    for incoming in items {
        let key = item_identity_key(&incoming);
        if let Some(&existing) = existing_by_key.get(&key) {
            if items_content_equal(existing, &incoming) {
                duplicates.push(incoming);
            } else {
                conflicts.push(ImportConflict {
                    existing_item_id: existing.id.clone(),
                    existing_name: existing.name.clone(),
                    incoming_item: incoming,
                    reason: format!("Differing credentials/content for key '{}'", key),
                });
            }
        } else {
            new_items.push(incoming);
        }
    }

    ImportPreview {
        format,
        new_items,
        duplicates,
        conflicts,
        folders,
        passkeys,
        warnings,
    }
}

/// Parses an import payload (auto-detecting format if `format_override` is `None`) in a single pass
/// for CSV and classifies every incoming entry into `new_items`, exact `duplicates`, or `conflicts`
/// against `existing_items`.
pub fn preview_import(
    existing_items: &[VaultItem],
    input: &str,
    format_override: Option<ImportFormat>,
    now_unix: u64,
) -> Result<ImportPreview, ImportError> {
    let (format, bundle) = match format_override {
        Some(f) => (f, parse_bundle(f, input, now_unix)?),
        None => {
            let trimmed = input.strip_prefix('\u{FEFF}').unwrap_or(input).trim();
            if trimmed.is_empty() {
                return Err(ImportError::UnknownFormat("Input is empty".into()));
            }
            if trimmed.starts_with('{') {
                let f = detect_json_import_format(trimmed)?;
                let b = parse_bundle(f, trimmed, now_unix)?;
                (f, b)
            } else {
                // Single-pass CSV: parse once, detect format from header row, convert rows directly
                let rows = parse_csv_rfc4180(input)?;
                let header_row = rows
                    .first()
                    .ok_or_else(|| ImportError::UnknownFormat("Empty CSV input".into()))?;
                let f = detect_csv_format_from_headers(header_row)?;
                let b = parse_csv_bundle_from_rows(f, &rows, now_unix)?;
                (f, b)
            }
        }
    };

    Ok(preview_import_from_bundle(
        existing_items,
        format,
        bundle.items,
        bundle.folders,
        bundle.passkeys,
        bundle.warnings,
    ))
}

/// Atomically applies an [`ImportPreview`] onto `payload` in O(N + K + F + P) using `resolution`
/// (`Skip`, `Overwrite`, or `KeepBoth`). Because this commit step is infallible, mutations are
/// applied in-place without cloning the vault or its multi-megabyte attachments.
pub fn apply_import_atomic(
    payload: &mut VaultPlaintextPayloadV2,
    preview: ImportPreview,
    resolution: ConflictResolution,
    now_unix: u64,
) -> ImportApplyResult {
    let mut result = ImportApplyResult::default();

    // 1. Pre-index folders by lowercased name and by ID for O(1) deduplication and collision-free IDs
    let mut folder_by_lower_name: HashMap<String, String> =
        HashMap::with_capacity(payload.folders.len() + preview.folders.len());
    let mut existing_folder_ids: HashSet<String> =
        HashSet::with_capacity(payload.folders.len() + preview.folders.len());
    for f in &payload.folders {
        folder_by_lower_name
            .entry(f.name.to_ascii_lowercase())
            .or_insert_with(|| f.id.clone());
        existing_folder_ids.insert(f.id.clone());
    }

    let ensure_unique_folder_id = |ids: &mut HashSet<String>, base_id: &str| -> String {
        let base = if base_id.trim().is_empty() {
            "folder-imp"
        } else {
            base_id
        };
        if !ids.contains(base) {
            let s = base.to_string();
            ids.insert(s.clone());
            return s;
        }
        let mut n = 1usize;
        loop {
            let cand = format!("{}-copy-{}", base, n);
            if !ids.contains(&cand) {
                ids.insert(cand.clone());
                return cand;
            }
            n += 1;
        }
    };

    let mut folder_id_remap: HashMap<String, String> = HashMap::with_capacity(preview.folders.len());
    let added_folders_start = payload.folders.len();
    for mut folder in preview.folders {
        let lower_name = folder.name.to_ascii_lowercase();
        if let Some(existing_id) = folder_by_lower_name.get(&lower_name) {
            folder_id_remap.insert(folder.id, existing_id.clone());
        } else {
            let old_id = folder.id.clone();
            let unique_id = ensure_unique_folder_id(&mut existing_folder_ids, &old_id);
            folder.id = unique_id.clone();
            folder_id_remap.insert(old_id, unique_id.clone());
            folder_by_lower_name.insert(lower_name, unique_id);
            payload.folders.push(folder);
            result.folders_added += 1;
        }
    }

    // Second pass: remap parent_id for newly added hierarchical folders (e.g. CXF collections)
    for folder in &mut payload.folders[added_folders_start..] {
        if let Some(ref pid) = folder.parent_id {
            if let Some(mapped) = folder_id_remap.get(pid) {
                if mapped != &folder.id {
                    folder.parent_id = Some(mapped.clone());
                } else {
                    folder.parent_id = None;
                }
            }
        }
    }

    let remap_folder = |item: &mut VaultItem| {
        if let Some(ref fid) = item.folder_id {
            if let Some(mapped) = folder_id_remap.get(fid) {
                item.folder_id = Some(mapped.clone());
            }
        }
    };

    // Pre-index existing items by ID for O(1) uniqueness checks and O(1) Overwrite lookups
    let mut item_idx_by_id: HashMap<String, usize> =
        HashMap::with_capacity(payload.items.len() + preview.new_items.len());
    for (idx, it) in payload.items.iter().enumerate() {
        item_idx_by_id.entry(it.id.clone()).or_insert(idx);
    }

    let ensure_unique_id = |map: &HashMap<String, usize>, base_id: &str| -> String {
        if !map.contains_key(base_id) {
            return base_id.to_string();
        }
        let mut n = 1usize;
        loop {
            let cand = format!("{}-copy-{}", base_id, n);
            if !map.contains_key(&cand) {
                return cand;
            }
            n += 1;
        }
    };

    // 2. Add new items
    payload.items.reserve(preview.new_items.len());
    for mut item in preview.new_items {
        remap_folder(&mut item);
        item.id = ensure_unique_id(&item_idx_by_id, &item.id);
        let new_idx = payload.items.len();
        item_idx_by_id.insert(item.id.clone(), new_idx);
        payload.items.push(item);
        result.added += 1;
    }

    // 3. Skip exact duplicates
    result.skipped += preview.duplicates.len();

    // 4. Resolve conflicts according to policy
    for conflict in preview.conflicts {
        let mut incoming = conflict.incoming_item;
        remap_folder(&mut incoming);
        match resolution {
            ConflictResolution::Skip => {
                result.skipped += 1;
            }
            ConflictResolution::Overwrite => {
                if let Some(&existing_idx) = item_idx_by_id.get(&conflict.existing_item_id) {
                    let existing = &mut payload.items[existing_idx];
                    // Preserve password history & linked passkey_ids when overwriting a Login item
                    if let (
                        VaultItemKind::Login(ref mut ex_login),
                        VaultItemKind::Login(ref mut inc_login),
                    ) = (&mut existing.kind, &mut incoming.kind)
                    {
                        let password_changed = ex_login.password != inc_login.password;
                        let mut merged_passkey_ids = std::mem::take(&mut ex_login.passkey_ids);
                        for pk_id in std::mem::take(&mut inc_login.passkey_ids) {
                            if !merged_passkey_ids.contains(&pk_id) {
                                merged_passkey_ids.push(pk_id);
                            }
                        }
                        inc_login.passkey_ids = merged_passkey_ids;

                        let new_pw = std::mem::take(&mut inc_login.password);
                        inc_login.password_history = std::mem::take(&mut ex_login.password_history);
                        inc_login.password = std::mem::take(&mut ex_login.password);
                        inc_login.update_password(new_pw, now_unix);
                        existing.kind = incoming.kind;
                        if password_changed {
                            existing.password_updated_at_unix = Some(now_unix);
                        }
                    } else {
                        existing.kind = incoming.kind;
                    }
                    if incoming.folder_id.is_some() {
                        existing.folder_id = incoming.folder_id;
                    }
                    existing.name = incoming.name;
                    existing.updated_at_unix = now_unix;
                    existing.revision = existing.revision.saturating_add(1);
                    result.overwritten += 1;
                } else {
                    incoming.id = ensure_unique_id(&item_idx_by_id, &incoming.id);
                    let new_idx = payload.items.len();
                    item_idx_by_id.insert(incoming.id.clone(), new_idx);
                    payload.items.push(incoming);
                    result.added += 1;
                }
            }
            ConflictResolution::KeepBoth => {
                incoming.id = ensure_unique_id(&item_idx_by_id, &incoming.id);
                incoming.name = format!("{} (Imported)", incoming.name);
                let new_idx = payload.items.len();
                item_idx_by_id.insert(incoming.id.clone(), new_idx);
                payload.items.push(incoming);
                result.kept_both += 1;
            }
        }
    }

    // 5. Merge passkeys in O(P) (deduplicated case-insensitively by credential_id_hex)
    if !preview.passkeys.is_empty() {
        let mut existing_passkeys: HashSet<String> =
            HashSet::with_capacity(payload.passkeys.len() + preview.passkeys.len());
        for p in &payload.passkeys {
            existing_passkeys.insert(p.credential_id_hex.to_ascii_lowercase());
        }
        for pk in preview.passkeys {
            let key = pk.credential_id_hex.to_ascii_lowercase();
            if existing_passkeys.insert(key) {
                payload.passkeys.push(pk);
                result.passkeys_added += 1;
            }
        }
    }

    payload.bump_revision(now_unix);
    result
}

// ============================================================================
// EXPORTERS: CSV, PLAIN JSON, PASSWORD-PROTECTED ENCRYPTED JSON
// ============================================================================

/// Exports active (non-trashed) Login items into RFC 4180 CSV (`name,url,username,password,totp,folder,favorite,notes`).
pub fn export_to_csv(items: &[VaultItem], folders: &[VaultFolder]) -> String {
    let folder_names: HashMap<&str, &str> = folders
        .iter()
        .map(|f| (f.id.as_str(), f.name.as_str()))
        .collect();

    let mut lines = Vec::new();
    lines.push("name,url,username,password,totp,folder,favorite,notes".to_string());

    for item in items {
        if item.is_trashed() {
            continue;
        }
        let VaultItemKind::Login(ref l) = item.kind else {
            continue;
        };
        let url = l.primary_uri().unwrap_or("").to_string();
        let totp_uri = l
            .totp_secret_base32
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .and_then(|sec| {
                format_otpauth_uri(&OtpAuthConfig {
                    kind: l.otp_kind,
                    issuer: Some(item.name.clone()),
                    account_name: l.username.clone(),
                    secret_base32: sec.to_string(),
                    algorithm: l.totp_algorithm,
                    digits: l.totp_digits,
                    period_sec: l.totp_period_sec,
                })
                .ok()
            })
            .unwrap_or_default();
        let folder = item
            .folder_id
            .as_deref()
            .and_then(|fid| folder_names.get(fid).copied())
            .unwrap_or("")
            .to_string();
        let fav = if item.favorite { "1" } else { "0" }.to_string();
        let mut row = vec![
            item.name.clone(),
            url,
            l.username.clone(),
            l.password.clone(),
            totp_uri,
            folder,
            fav,
            l.notes.clone(),
        ];
        lines.push(encode_csv_row_rfc4180(&row));
        for field in &mut row {
            field.zeroize();
        }
    }

    lines.join("\n")
}

/// Exports the unlocked V2 vault payload as pretty-printed plaintext Singularity JSON.
pub fn export_to_plain_json(payload: &VaultPlaintextPayloadV2) -> Result<String, ImportError> {
    serde_json::to_string_pretty(payload).map_err(|e| ImportError::InvalidJson(e.to_string()))
}

/// Password-protected encrypted Singularity JSON export envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedJsonExportEnvelope {
    pub magic: String,
    pub exported_at_unix: u64,
    pub kdf_config: Argon2idConfig,
    pub salt_base64: String,
    pub xnonce_base64: String,
    pub ciphertext_base64: String,
}

fn build_export_aad(
    magic: &str,
    exported_at_unix: u64,
    kdf_config: Argon2idConfig,
    salt: &[u8; 32],
    xnonce: &[u8; 24],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(magic.len() + 76);
    aad.extend_from_slice(magic.as_bytes());
    aad.extend_from_slice(&exported_at_unix.to_le_bytes());
    aad.extend_from_slice(&kdf_config.memory_kib.to_le_bytes());
    aad.extend_from_slice(&kdf_config.iterations.to_le_bytes());
    aad.extend_from_slice(&kdf_config.parallelism.to_le_bytes());
    aad.extend_from_slice(salt);
    aad.extend_from_slice(xnonce);
    aad
}

/// Exports the unlocked V2 vault payload as a password-protected Argon2id + XChaCha20-Poly1305 JSON file.
pub fn export_to_encrypted_json(
    payload: &VaultPlaintextPayloadV2,
    export_password: &[u8],
    kdf_config: Argon2idConfig,
    now_unix: u64,
) -> Result<String, ImportError> {
    kdf_config.validate_bounds()?;
    let (salt, xnonce) = generate_salt_and_xnonce();
    let key = DerivedVaultKey::derive_argon2id(export_password, &salt, kdf_config)?;

    let mut buf = Zeroizing::new(Vec::with_capacity(estimate_v2_payload_json_capacity(payload)));
    serde_json::to_writer(&mut *buf, payload)
        .map_err(|e| ImportError::InvalidJson(e.to_string()))?;
    let aad = build_export_aad(
        SINGULARITY_ENCRYPTED_EXPORT_MAGIC,
        now_unix,
        kdf_config,
        &salt,
        &xnonce,
    );
    key.encrypt_in_place(&mut buf, &xnonce, &aad)?;

    let env = EncryptedJsonExportEnvelope {
        magic: SINGULARITY_ENCRYPTED_EXPORT_MAGIC.to_string(),
        exported_at_unix: now_unix,
        kdf_config,
        salt_base64: BASE64.encode(salt),
        xnonce_base64: BASE64.encode(xnonce),
        ciphertext_base64: BASE64.encode(&*buf),
    };
    serde_json::to_string_pretty(&env).map_err(|e| ImportError::InvalidJson(e.to_string()))
}

/// Decrypts a password-protected Singularity encrypted JSON export back into `VaultPlaintextPayloadV2`.
pub fn import_from_encrypted_json(
    encrypted_json: &str,
    export_password: &[u8],
) -> Result<VaultPlaintextPayloadV2, ImportError> {
    let cleaned = encrypted_json
        .strip_prefix('\u{FEFF}')
        .unwrap_or(encrypted_json)
        .trim();
    let env: EncryptedJsonExportEnvelope = serde_json::from_str(cleaned)
        .map_err(|e| ImportError::InvalidJson(e.to_string()))?;
    if env.magic != SINGULARITY_ENCRYPTED_EXPORT_MAGIC {
        return Err(VaultCryptoError::UnsupportedVersion(env.magic).into());
    }
    env.kdf_config.validate_bounds()?;

    let salt = decode_32_b64(&env.salt_base64)?;
    let xnonce = decode_24_b64(&env.xnonce_base64)?;
    let mut buf = decode_b64_zeroizing(&env.ciphertext_base64)?;

    let key = DerivedVaultKey::derive_argon2id(export_password, &salt, env.kdf_config)?;
    let aad = build_export_aad(
        &env.magic,
        env.exported_at_unix,
        env.kdf_config,
        &salt,
        &xnonce,
    );
    key.decrypt_in_place(&mut buf, &xnonce, &aad)?;
    serde_json::from_slice::<VaultPlaintextPayloadV2>(&buf)
        .map_err(|e| ImportError::InvalidJson(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc4180_csv_parser_quoted_newlines_and_escapes() {
        let csv = "\u{FEFF}name,url,username,password,note\r\n\"Git,Hub\",https://github.com,alice,\"p\"\"ass,1\",\"line1\nline2\"\r\n";
        let rows = parse_csv_rfc4180(csv).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1][0], "Git,Hub");
        assert_eq!(rows[1][3], "p\"ass,1");
        assert_eq!(rows[1][4], "line1\nline2");
    }

    #[test]
    fn test_format_auto_detection_all_12_formats() {
        assert_eq!(
            detect_import_format("name,url,username,password,note\nGH,https://github.com,a,b,").unwrap(),
            ImportFormat::ChromeCsv
        );
        assert_eq!(
            detect_import_format("url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\nhttps://a.com,u,p,,,,0,0,0").unwrap(),
            ImportFormat::FirefoxCsv
        );
        assert_eq!(
            detect_import_format("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,GH,,,,https://github.com,u,p,").unwrap(),
            ImportFormat::BitwardenCsv
        );
        assert_eq!(
            detect_import_format(r#"{"folders":[],"items":[{"id":"1","type":1,"name":"GH","login":{"username":"a","password":"b"}}]}"#).unwrap(),
            ImportFormat::BitwardenJson
        );
        assert_eq!(
            detect_import_format("Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nGH,https://github.com,a,b,,0,0,,").unwrap(),
            ImportFormat::OnePasswordCsv
        );
        assert_eq!(
            detect_import_format("Group,Title,Username,Password,URL,Notes,TOTP\nRoot,GH,a,b,https://github.com,,").unwrap(),
            ImportFormat::KeePassCsv
        );
        assert_eq!(
            detect_import_format("name,url,email,username,password,note,totp,vault\nGH,https://github.com,a@b.c,a,b,,,Personal").unwrap(),
            ImportFormat::ProtonPassCsv
        );
        assert_eq!(
            detect_import_format(r#"{"vaults":{"v1":{"name":"Personal","items":[]}}}"#).unwrap(),
            ImportFormat::ProtonPassJson
        );
        assert_eq!(
            detect_import_format("username,username2,username3,title,password,note,url,category,otpSecret\na,,,GH,b,,https://github.com,Work,").unwrap(),
            ImportFormat::DashlaneCsv
        );
        assert_eq!(
            detect_import_format("url,username,password,totp,extra,name,grouping,fav\nhttps://github.com,a,b,,,GH,Work,1").unwrap(),
            ImportFormat::LastPassCsv
        );
        assert_eq!(
            detect_import_format(r#"{"schema_version":"V2","items":[],"folders":[],"passkeys":[]}"#).unwrap(),
            ImportFormat::SingularityJson
        );
        assert_eq!(
            detect_import_format(r#"{"version":{"major":1,"minor":0},"exporter":"Test","timestamp":1,"accounts":[]}"#).unwrap(),
            ImportFormat::FidoCxf
        );
    }

    #[test]
    fn test_conflict_preview_atomic_merge_and_exporters() {
        let mut vault = VaultPlaintextPayloadV2::default();
        let mut l1 = LoginPayload::default();
        l1.username = "alice".into();
        l1.password = "old-password".into();
        l1.uris = vec![VaultUriEntry::base_domain("https://github.com")];
        vault
            .items
            .push(VaultItem::new("ex-1", "GitHub", VaultItemKind::Login(l1), 1_000));

        let mut l2 = LoginPayload::default();
        l2.username = "123456".into();
        l2.password = "same-password".into();
        l2.uris = vec![VaultUriEntry::base_domain("https://mullvad.net")];
        vault
            .items
            .push(VaultItem::new("ex-2", "Mullvad", VaultItemKind::Login(l2), 1_000));

        let csv_in = "\
name,url,username,password,note
GitHub,https://github.com,alice,new-rotated-password,updated
Mullvad,https://mullvad.net,123456,same-password,
Proton,https://proton.me,alice@proton.me,proton-secret,mail";

        let preview = preview_import(&vault.items, csv_in, None, 2_000).unwrap();
        assert_eq!(preview.format, ImportFormat::ChromeCsv);
        assert_eq!(preview.new_items.len(), 1);
        assert_eq!(preview.duplicates.len(), 1);
        assert_eq!(preview.conflicts.len(), 1);

        // Overwrite policy updates GitHub and keeps old password in password_history
        let res = apply_import_atomic(&mut vault, preview, ConflictResolution::Overwrite, 2_000);
        assert_eq!(res.added, 1);
        assert_eq!(res.overwritten, 1);
        assert_eq!(res.skipped, 1);
        assert_eq!(vault.items.len(), 3);
        if let VaultItemKind::Login(ref l) = vault.items[0].kind {
            assert_eq!(l.password, "new-rotated-password");
            assert_eq!(l.password_history.len(), 1);
            assert_eq!(l.password_history[0].password, "old-password");
        } else {
            panic!("Expected login item");
        }

        // Export CSV, Plain JSON, and Password-Protected Encrypted JSON roundtrip
        let exported_csv = export_to_csv(&vault.items, &vault.folders);
        assert!(exported_csv.contains("new-rotated-password"));
        assert!(exported_csv.contains("proton-secret"));

        let exported_plain = export_to_plain_json(&vault).unwrap();
        let re_preview = preview_import(&[], &exported_plain, None, 3_000).unwrap();
        assert_eq!(re_preview.format, ImportFormat::SingularityJson);
        assert_eq!(re_preview.new_items.len(), 3);

        let fast_kdf = Argon2idConfig {
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
        };
        let exported_enc =
            export_to_encrypted_json(&vault, b"export-secret-pw", fast_kdf, 3_000).unwrap();
        assert!(!exported_enc.contains("new-rotated-password"));
        assert!(import_from_encrypted_json(&exported_enc, b"wrong").is_err());
        let decrypted = import_from_encrypted_json(&exported_enc, b"export-secret-pw").unwrap();
        assert_eq!(decrypted.items.len(), 3);
    }

    #[test]
    fn test_all_manager_parsers_and_skip_keepboth_policies() {
        // Bitwarden JSON (Login + Card + Identity + Note + Folder + CustomFields)
        let bw_json = r#"{
            "folders": [{"id": "f1", "name": "Finance"}],
            "items": [
                {
                    "id": "i1", "type": 1, "name": "Bank", "folderId": "f1", "favorite": true,
                    "notes": "main bank",
                    "login": {
                        "username": "alice", "password": "BankSecret#1",
                        "totp": "otpauth://totp/Bank:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=30",
                        "uris": [{"uri": "https://bank.example.com/login", "match": 1}]
                    },
                    "fields": [{"name": "Account", "value": "FR761234", "type": 1}]
                },
                {
                    "id": "i2", "type": 3, "name": "Visa Card",
                    "card": {"cardholderName": "Alice", "number": "4242424242424242", "brand": "Visa", "expMonth": "12", "expYear": "2029", "code": "999"}
                },
                {
                    "id": "i3", "type": 4, "name": "My ID",
                    "identity": {"firstName": "Alice", "lastName": "Liddell", "email": "alice@example.com"}
                },
                {
                    "id": "i4", "type": 2, "name": "Recovery", "notes": "secret-seed-words"
                }
            ]
        }"#;
        let bw_prev = preview_import(&[], bw_json, None, 1_000).unwrap();
        assert_eq!(bw_prev.format, ImportFormat::BitwardenJson);
        assert_eq!(bw_prev.new_items.len(), 4);
        assert_eq!(bw_prev.folders.len(), 1);
        assert_eq!(bw_prev.new_items[0].custom_fields.len(), 1);
        assert_eq!(bw_prev.new_items[0].custom_fields[0].kind, CustomFieldKind::Hidden);

        // ProtonPass JSON
        let pp_json = r#"{
            "vaults": {
                "v1": {
                    "name": "Personal",
                    "items": [
                        {
                            "itemId": "p1",
                            "data": {
                                "type": "login",
                                "metadata": {"name": "Proton", "note": "mail"},
                                "content": {"itemEmail": "alice@proton.me", "password": "PpSecret!9", "urls": ["https://proton.me"], "totpUri": "JBSWY3DPEHPK3PXP"}
                            }
                        }
                    ]
                }
            }
        }"#;
        let pp_prev = preview_import(&[], pp_json, None, 1_000).unwrap();
        assert_eq!(pp_prev.format, ImportFormat::ProtonPassJson);
        assert_eq!(pp_prev.new_items.len(), 1);

        // 1Password, KeePass, Dashlane, LastPass (including Secure Note http://sn), Firefox, Bitwarden CSV
        let lp_csv = "url,username,password,totp,extra,name,grouping,fav\nhttps://gh.com,u,p,JBSWY3DPEHPK3PXP,note,GH,Dev,1\nhttp://sn,,, ,secret-note-body,MyNote,Notes,0";
        let lp_prev = preview_import(&[], lp_csv, None, 1_000).unwrap();
        assert_eq!(lp_prev.format, ImportFormat::LastPassCsv);
        assert_eq!(lp_prev.new_items.len(), 2);
        assert!(matches!(lp_prev.new_items[1].kind, VaultItemKind::SecureNote(_)));

        let op_csv = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nGitLab,https://gitlab.com,alice,glpass,JBSWY3DPEHPK3PXP,1,0,\"dev,ci\",note";
        let op_prev = preview_import(&[], op_csv, None, 1_000).unwrap();
        assert_eq!(op_prev.format, ImportFormat::OnePasswordCsv);
        assert_eq!(op_prev.new_items[0].tags, vec!["dev", "ci"]);

        let kp_csv = "Group,Title,Username,Password,URL,Notes,TOTP\nRoot,Server,root,s3cr3t,https://srv.local,ssh,\n";
        let kp_prev = preview_import(&[], kp_csv, None, 1_000).unwrap();
        assert_eq!(kp_prev.format, ImportFormat::KeePassCsv);
        assert_eq!(kp_prev.new_items.len(), 1);

        let dl_csv = "username,username2,username3,title,password,note,url,category,otpSecret\n,alice@ex.com,,Portal,dlpass,n,https://portal.example,Work,JBSWY3DPEHPK3PXP";
        let dl_prev = preview_import(&[], dl_csv, None, 1_000).unwrap();
        assert_eq!(dl_prev.format, ImportFormat::DashlaneCsv);
        assert_eq!(dl_prev.new_items.len(), 1);

        // Test ConflictResolution::Skip and ConflictResolution::KeepBoth
        let mut target = VaultPlaintextPayloadV2::default();
        apply_import_atomic(&mut target, bw_prev, ConflictResolution::Skip, 1_000);
        let conflict_csv = "name,url,username,password,note\nBank,https://bank.example.com,alice,DifferentPass#2,";
        let c_prev_skip = preview_import(&target.items, conflict_csv, None, 2_000).unwrap();
        assert_eq!(c_prev_skip.conflicts.len(), 1);
        let skip_res = apply_import_atomic(&mut target, c_prev_skip, ConflictResolution::Skip, 2_000);
        assert_eq!(skip_res.skipped, 1);
        assert_eq!(target.items.len(), 4);

        let c_prev_both = preview_import(&target.items, conflict_csv, None, 2_100).unwrap();
        let both_res =
            apply_import_atomic(&mut target, c_prev_both, ConflictResolution::KeepBoth, 2_100);
        assert_eq!(both_res.kept_both, 1);
        assert_eq!(target.items.len(), 5);
    }

    #[test]
    fn test_successive_csv_imports_assign_unique_folder_ids_and_remap_parent_id() {
        let mut vault = VaultPlaintextPayloadV2::default();

        // First CSV import creates folder "Work" (gets folder-imp-1)
        let csv_work = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,0,login,Jira,,,,https://jira.work.example,alice,pw1,";
        let prev1 = preview_import(&vault.items, csv_work, None, 1_000).unwrap();
        assert_eq!(prev1.folders.len(), 1);
        assert_eq!(prev1.folders[0].id, "folder-imp-1");
        let res1 = apply_import_atomic(&mut vault, prev1, ConflictResolution::Skip, 1_000);
        assert_eq!(res1.folders_added, 1);
        assert_eq!(res1.added, 1);

        // Second CSV import creates folder "Personal" (also parsed as folder-imp-1 -> must get unique ID!)
        let csv_personal = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nPersonal,0,login,Blog,,,,https://blog.personal.example,bob,pw2,";
        let prev2 = preview_import(&vault.items, csv_personal, None, 2_000).unwrap();
        assert_eq!(prev2.folders.len(), 1);
        assert_eq!(prev2.folders[0].id, "folder-imp-1");
        let res2 = apply_import_atomic(&mut vault, prev2, ConflictResolution::Skip, 2_000);
        assert_eq!(res2.folders_added, 1);
        assert_eq!(res2.added, 1);

        assert_eq!(vault.folders.len(), 2);
        let work_folder = vault.folders.iter().find(|f| f.name == "Work").unwrap();
        let personal_folder = vault.folders.iter().find(|f| f.name == "Personal").unwrap();
        assert_ne!(
            work_folder.id, personal_folder.id,
            "Distinct folders imported across runs must never collide on ID"
        );

        let jira = vault.items.iter().find(|i| i.name == "Jira").unwrap();
        let blog = vault.items.iter().find(|i| i.name == "Blog").unwrap();
        assert_eq!(jira.folder_id.as_deref(), Some(work_folder.id.as_str()));
        assert_eq!(blog.folder_id.as_deref(), Some(personal_folder.id.as_str()));

        // Hierarchical import where parent folder "Work" already exists under work_folder.id
        // and incoming bundle uses a different ID ("cxf-parent-1") for "Work" + child "Engineering"
        let child_preview = ImportPreview {
            format: ImportFormat::FidoCxf,
            new_items: Vec::new(),
            duplicates: Vec::new(),
            conflicts: Vec::new(),
            folders: vec![
                VaultFolder {
                    id: "cxf-parent-1".into(),
                    name: "Work".into(),
                    parent_id: None,
                    icon: None,
                    color: None,
                    revision: 1,
                    updated_at_unix: 3_000,
                },
                VaultFolder {
                    id: "folder-imp-1".into(), // also collides with existing work_folder.id!
                    name: "Engineering".into(),
                    parent_id: Some("cxf-parent-1".into()),
                    icon: None,
                    color: None,
                    revision: 1,
                    updated_at_unix: 3_000,
                },
            ],
            passkeys: Vec::new(),
            warnings: Vec::new(),
        };
        let work_id_before = work_folder.id.clone();
        let res3 = apply_import_atomic(&mut vault, child_preview, ConflictResolution::Skip, 3_000);
        assert_eq!(res3.folders_added, 1);
        let eng_folder = vault
            .folders
            .iter()
            .find(|f| f.name == "Engineering")
            .expect("Engineering sub-folder added");
        assert_ne!(eng_folder.id, work_id_before);
        assert_eq!(
            eng_folder.parent_id.as_deref(),
            Some(work_id_before.as_str()),
            "Sub-folder parent_id must be remapped to existing parent folder ID"
        );
    }

    #[test]
    fn test_preview_import_rejects_encrypted_singularity_exports_and_vaults() {
        use crate::format::EncryptedSingularityVaultEnvelopeV2;

        let mut vault = VaultPlaintextPayloadV2::default();
        let mut login = LoginPayload::default();
        login.username = "alice".into();
        login.password = "Secret#123".into();
        login.uris = vec![VaultUriEntry::base_domain("https://example.com")];
        vault.items.push(VaultItem::new(
            "item-1",
            "Example",
            VaultItemKind::Login(login),
            1_000,
        ));

        let fast_kdf = Argon2idConfig {
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
        };

        // 1. Encrypted JSON export must be rejected by both auto-detect and explicit SingularityJson
        let encrypted_export =
            export_to_encrypted_json(&vault, b"export-pw", fast_kdf, 1_000).unwrap();
        assert!(matches!(
            preview_import(&[], &encrypted_export, None, 2_000),
            Err(ImportError::InvalidJson(_))
        ));
        assert!(matches!(
            preview_import(&[], &encrypted_export, Some(ImportFormat::SingularityJson), 2_000),
            Err(ImportError::InvalidJson(_))
        ));

        // 2. Sealed V2 vault envelope must be rejected by both auto-detect and explicit SingularityJson
        let (env_v2, _dek) = EncryptedSingularityVaultEnvelopeV2::seal_with_master_password(
            &vault,
            b"master-pw",
            fast_kdf,
            "vault-1",
            1_000,
        )
        .unwrap();
        let v2_json = env_v2.to_json_pretty().unwrap();
        assert!(matches!(
            preview_import(&[], &v2_json, None, 2_000),
            Err(ImportError::InvalidJson(_))
        ));
        assert!(matches!(
            preview_import(&[], &v2_json, Some(ImportFormat::SingularityJson), 2_000),
            Err(ImportError::InvalidJson(_))
        ));

        // 3. JSON with schema_version but no plaintext payload keys must be rejected
        assert!(matches!(
            preview_import(&[], r#"{"schema_version":"V2"}"#, None, 2_000),
            Err(ImportError::InvalidJson(_))
        ));
    }

    #[test]
    fn test_csv_byte_parser_utf8_quotes_crlf_and_header_probe() {
        // Multi-byte UTF-8 (accents, CJK, emoji), BOM, CRLF/CR/LF, escaped quotes, embedded commas/newlines,
        // blank lines, and trailing empty field at EOF
        let csv = "\u{FEFF}name,url,username,password,note\r\n\
                   \r\n\
                   \"Café 🔐, 日本語\",https://cafe.example,étudiant@例え.jp,\"p\"\"w\r\nline2\",\"hello, \"\"world\"\"\"\r\n\
                   Simple,https://simple.example,bob,secret,\n\
                   CRLine,https://cr.example,carol,pw3,end\r\
                   Trailing,https://eof.example,dave,pw4,";

        let header = parse_csv_header_row(csv).unwrap().unwrap();
        assert_eq!(header, vec!["name", "url", "username", "password", "note"]);

        let rows = parse_csv_rfc4180(csv).unwrap();
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[1], vec!["Café 🔐, 日本語", "https://cafe.example", "étudiant@例え.jp", "p\"w\r\nline2", "hello, \"world\""]);
        assert_eq!(rows[2], vec!["Simple", "https://simple.example", "bob", "secret", ""]);
        assert_eq!(rows[3], vec!["CRLine", "https://cr.example", "carol", "pw3", "end"]);
        assert_eq!(rows[4], vec!["Trailing", "https://eof.example", "dave", "pw4", ""]);

        // Single-pass preview_import matches auto-detected format and parses all 4 UTF-8 items
        let preview = preview_import(&[], csv, None, 1_000).unwrap();
        assert_eq!(preview.format, ImportFormat::ChromeCsv);
        assert_eq!(preview.new_items.len(), 4);
        assert_eq!(preview.new_items[0].name, "Café 🔐, 日本語");

        // Unterminated quote must still fail with InvalidCsv
        let bad_csv = "name,url,username,password\n\"unterminated,https://a.com,u,p";
        assert!(matches!(
            parse_csv_rfc4180(bad_csv),
            Err(ImportError::InvalidCsv(_))
        ));
    }

    #[test]
    fn test_apply_import_1000_plus_1000_items_conflicts_and_attachments() {
        use crate::crypto::{seal_attachment_chunks, unseal_attachment_chunks, DataEncryptionKey};

        let dek = DataEncryptionKey::generate();
        let attachment_blob = vec![0xD7u8; 256 * 1024];
        let sealed_att = seal_attachment_chunks(
            &dek,
            "att-large",
            "keys.bin",
            "application/octet-stream",
            &attachment_blob,
        )
        .unwrap();

        let make_base_vault = || {
            let mut v = VaultPlaintextPayloadV2::default();
            v.attachments.push(sealed_att.clone());
            for f in 0..10 {
                v.folders.push(VaultFolder {
                    id: format!("ex-f-{}", f),
                    name: format!("Folder {}", f),
                    parent_id: None,
                    icon: None,
                    color: None,
                    revision: 1,
                    updated_at_unix: 1_000,
                });
            }
            for i in 0..1_000 {
                let mut lp = LoginPayload::default();
                lp.username = format!("user{}", i);
                lp.password = format!("old-pass-{}", i);
                lp.uris = vec![VaultUriEntry::base_domain(format!(
                    "https://svc{}.example.com",
                    i
                ))];
                let mut it = VaultItem::new(
                    format!("ex-{}", i),
                    format!("Service {}", i),
                    VaultItemKind::Login(lp),
                    1_000,
                );
                it.folder_id = Some(format!("ex-f-{}", i % 10));
                v.items.push(it);
            }
            v.passkeys
                .push(StoredPasskeyCredential::enroll_new("svc0.example.com", "user0"));
            v
        };

        // Build 1,000 incoming CSV rows:
        // - 0..300: exact duplicates
        // - 300..600: conflicts (different password)
        // - 600..1000: brand new items (indices 1000..1400)
        let mut csv = String::with_capacity(128 * 1024);
        csv.push_str("name,url,username,password,folder,note\n");
        for i in 0..300 {
            csv.push_str(&format!(
                "Service {},https://svc{}.example.com,user{},old-pass-{},Folder {},\n",
                i,
                i,
                i,
                i,
                i % 10
            ));
        }
        for i in 300..600 {
            csv.push_str(&format!(
                "Service {},https://svc{}.example.com,user{},rotated-pass-{},Folder {},updated\n",
                i,
                i,
                i,
                i,
                i % 10
            ));
        }
        for i in 1_000..1_400 {
            csv.push_str(&format!(
                "Service {},https://svc{}.example.com,user{},brand-new-{},Folder {},\n",
                i,
                i,
                i,
                i,
                i % 15
            ));
        }

        // 1. Overwrite policy
        let mut v_overwrite = make_base_vault();
        let prev_ow = preview_import(&v_overwrite.items, &csv, None, 2_000).unwrap();
        assert_eq!(prev_ow.duplicates.len(), 300);
        assert_eq!(prev_ow.conflicts.len(), 300);
        assert_eq!(prev_ow.new_items.len(), 400);
        let res_ow = apply_import_atomic(
            &mut v_overwrite,
            prev_ow,
            ConflictResolution::Overwrite,
            2_000,
        );
        assert_eq!(res_ow.added, 400);
        assert_eq!(res_ow.overwritten, 300);
        assert_eq!(res_ow.skipped, 300);
        assert_eq!(res_ow.folders_added, 5); // Folder 10..15
        assert_eq!(v_overwrite.items.len(), 1_400);
        // Verify attachment preserved verbatim and password history kept on overwritten item
        assert_eq!(v_overwrite.attachments.len(), 1);
        assert_eq!(
            unseal_attachment_chunks(&dek, &v_overwrite.attachments[0]).unwrap(),
            attachment_blob
        );
        if let VaultItemKind::Login(ref l) = v_overwrite.items[300].kind {
            assert_eq!(l.password, "rotated-pass-300");
            assert_eq!(l.password_history.len(), 1);
            assert_eq!(l.password_history[0].password, "old-pass-300");
        } else {
            panic!("Expected login item at index 300");
        }

        // 2. KeepBoth policy
        let mut v_both = make_base_vault();
        let prev_both = preview_import(&v_both.items, &csv, None, 2_000).unwrap();
        let res_both =
            apply_import_atomic(&mut v_both, prev_both, ConflictResolution::KeepBoth, 2_000);
        assert_eq!(res_both.added, 400);
        assert_eq!(res_both.kept_both, 300);
        assert_eq!(res_both.skipped, 300);
        assert_eq!(v_both.items.len(), 1_700);
        let unique_ids: HashSet<&str> = v_both.items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(unique_ids.len(), 1_700, "all item IDs must remain unique");
        assert_eq!(v_both.attachments.len(), 1);

        // 3. Skip policy
        let mut v_skip = make_base_vault();
        let prev_skip = preview_import(&v_skip.items, &csv, None, 2_000).unwrap();
        let res_skip = apply_import_atomic(&mut v_skip, prev_skip, ConflictResolution::Skip, 2_000);
        assert_eq!(res_skip.added, 400);
        assert_eq!(res_skip.skipped, 600);
        assert_eq!(v_skip.items.len(), 1_400);
        if let VaultItemKind::Login(ref l) = v_skip.items[300].kind {
            assert_eq!(l.password, "old-pass-300");
        } else {
            panic!("Expected login item at index 300");
        }

        // 4. Encrypted JSON export/import roundtrip (in-place AEAD) with attachments intact
        let fast_kdf = Argon2idConfig {
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
        };
        let enc_json =
            export_to_encrypted_json(&v_overwrite, b"bulk-export-pw", fast_kdf, 3_000).unwrap();
        let dec = import_from_encrypted_json(&enc_json, b"bulk-export-pw").unwrap();
        assert_eq!(dec.items.len(), 1_400);
        assert_eq!(dec.attachments.len(), 1);
        assert_eq!(
            unseal_attachment_chunks(&dek, &dec.attachments[0]).unwrap(),
            attachment_blob
        );
    }

    #[test]
    fn test_importer_edge_cases_bom_v1_encrypted_bw_csv_spaces_proton_and_overwrite() {
        // 1. BOM-prefixed Bitwarden JSON (with numeric expMonth/expYear) and ProtonPass JSON (with empty itemEmail)
        let bom_bw = "\u{FEFF}{\"items\":[{\"id\":\"\",\"type\":3,\"name\":\"Card\",\"card\":{\"number\":\"4242424242424242\",\"expMonth\":12,\"expYear\":2029,\"code\":\"123\"}}]}";
        let bw_prev = preview_import(&[], bom_bw, None, 1_000).unwrap();
        assert_eq!(bw_prev.format, ImportFormat::BitwardenJson);
        assert_eq!(bw_prev.new_items.len(), 1);
        assert!(!bw_prev.new_items[0].id.is_empty());
        if let VaultItemKind::Card(ref c) = bw_prev.new_items[0].kind {
            assert_eq!(c.exp_month, 12);
            assert_eq!(c.exp_year, 2029);
        } else {
            panic!("Expected Card item");
        }

        let bom_pp = "\u{FEFF}{\"vaults\":{\"v1\":{\"name\":\"Personal\",\"items\":[{\"itemId\":\"\",\"data\":{\"type\":\"login\",\"metadata\":{\"name\":\"Forum\"},\"content\":{\"itemEmail\":\"\",\"username\":\"alice_handle\",\"password\":\"Sec!1\",\"urls\":[\"https://forum.example\"]}}}]}}}";
        let pp_prev = preview_import(&[], bom_pp, None, 1_000).unwrap();
        assert_eq!(pp_prev.format, ImportFormat::ProtonPassJson);
        assert_eq!(pp_prev.new_items.len(), 1);
        if let VaultItemKind::Login(ref l) = pp_prev.new_items[0].kind {
            assert_eq!(l.username, "alice_handle");
        } else {
            panic!("Expected Login item");
        }

        // 2. Encrypted Bitwarden JSON must be rejected instead of importing ciphertext strings
        let enc_bw = r#"{"encrypted":true,"items":[{"id":"1","type":1,"name":"2.abc|def","login":{"username":"2.u","password":"2.p"}}]}"#;
        assert!(matches!(
            preview_import(&[], enc_bw, None, 1_000),
            Err(ImportError::InvalidJson(_))
        ));

        // 3. Legacy V1 plaintext Singularity JSON ("credentials") must import credentials instead of dropping them
        let v1_json = r#"{"schema_version":"V1","credentials":[{"id":"c1","origin_url":"https://legacy.example","username":"bob","password_secret":"LegacyPw!9","totp_secret_base32":null,"totp_algorithm":"Sha1","totp_digits":6,"totp_period_sec":30,"notes":"hi"}],"passkeys":[]}"#;
        let v1_prev = preview_import(&[], v1_json, None, 1_000).unwrap();
        assert_eq!(v1_prev.format, ImportFormat::SingularityJson);
        assert_eq!(v1_prev.new_items.len(), 1);
        if let VaultItemKind::Login(ref l) = v1_prev.new_items[0].kind {
            assert_eq!(l.password, "LegacyPw!9");
        } else {
            panic!("Expected Login item from V1 credentials");
        }

        // 4. CSV password with leading/trailing spaces must be preserved verbatim
        let csv_spaces = "name,url,username,password,note\nSpaced,https://spaced.example,alice,\"  pass with spaces  \",note\n";
        let sp_prev = preview_import(&[], csv_spaces, None, 1_000).unwrap();
        if let VaultItemKind::Login(ref l) = sp_prev.new_items[0].kind {
            assert_eq!(l.password, "  pass with spaces  ");
        } else {
            panic!("Expected Login item");
        }

        // 5. Overwrite must preserve passkey_ids, keep password_updated_at_unix if password unchanged, and apply remapped folder_id
        let mut vault = VaultPlaintextPayloadV2::default();
        let mut ex_login = LoginPayload::default();
        ex_login.username = "alice".into();
        ex_login.password = "SameSecret!1".into();
        ex_login.uris = vec![VaultUriEntry::base_domain("https://github.com")];
        ex_login.passkey_ids = vec!["pk-linked-1".into()];
        let ex_item = VaultItem::new("gh-1", "GitHub", VaultItemKind::Login(ex_login), 1_000);
        vault.items.push(ex_item);

        let csv_meta_update =
            "name,url,username,password,folder,note\nGitHub,https://github.com,alice,SameSecret!1,Work,updated note\n";
        let ow_prev = preview_import(&vault.items, csv_meta_update, None, 2_000).unwrap();
        assert_eq!(ow_prev.conflicts.len(), 1);
        let res = apply_import_atomic(&mut vault, ow_prev, ConflictResolution::Overwrite, 2_000);
        assert_eq!(res.overwritten, 1);
        assert_eq!(vault.items[0].password_updated_at_unix, Some(1_000));
        assert!(vault.items[0].folder_id.is_some());
        if let VaultItemKind::Login(ref l) = vault.items[0].kind {
            assert_eq!(l.passkey_ids, vec!["pk-linked-1".to_string()]);
            assert_eq!(l.notes, "updated note");
        } else {
            panic!("Expected Login item");
        }

        // 6. BOM-prefixed encrypted JSON export must decrypt cleanly
        let fast_kdf = Argon2idConfig {
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
        };
        let enc_json = export_to_encrypted_json(&vault, b"pw", fast_kdf, 3_000).unwrap();
        let bom_enc = format!("\u{FEFF}{}", enc_json);
        let dec = import_from_encrypted_json(&bom_enc, b"pw").unwrap();
        assert_eq!(dec.items.len(), 1);
    }
}
