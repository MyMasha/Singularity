//! Offline DOM batch translation engine, user translation preferences, and
//! Ed25519 + SHA-256 verified local language packs stored in `<root>/models/translate/`.

use crate::detect::{detect_language, DetectionResult};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use thiserror::Error;

const PACK_SIGNING_DOMAIN: &[u8] = b"SINGULARITY-TRANSLATE-PACK-V1";
const MAX_PACK_MANIFEST_BYTES: u64 = 1024 * 1024; // 1 MiB
const MAX_PACK_PAYLOAD_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
const MAX_PACK_ENTRIES: usize = 250_000;

/// Linux `aarch64`/`arm`/`powerpc`/`powerpc64` `O_NOFOLLOW` flag (`0100000` octal = `0x8000`;
/// `0x10000` is `O_DIRECT` on arm64).
#[cfg(any(
    test,
    all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    )
))]
const O_NOFOLLOW_LINUX_AARCH64: i32 = 0o100000;

fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, TranslateError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink()
        || is_windows_reparse_point(&meta)
        || !meta.file_type().is_file()
    {
        return Err(TranslateError::InvalidPackJson(
            "Refused symlink, reparse point, or non-regular translation pack file".to_string(),
        ));
    }
    if meta.len() > max_bytes {
        return Err(TranslateError::PackSizeMismatch {
            expected: max_bytes,
            actual: meta.len(),
        });
    }
    let file = fs::File::open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() || is_windows_reparse_point(&fmeta) {
        return Err(TranslateError::InvalidPackJson(
            "Refused non-regular or reparse-point translation pack file handle".to_string(),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(TranslateError::PackSizeMismatch {
            expected: max_bytes,
            actual: buf.len() as u64,
        });
    }
    Ok(buf)
}

#[cfg(windows)]
fn is_windows_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_windows_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

fn reject_symlink_or_reparse(path: &Path, expect_dir: bool) -> Result<(), TranslateError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        let bad_type = if expect_dir {
            !meta.file_type().is_dir()
        } else {
            !meta.file_type().is_file()
        };
        if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) || bad_type {
            return Err(TranslateError::InvalidPackJson(
                "Refused to write through symlink, reparse point, or non-regular file".to_string(),
            ));
        }
    }
    Ok(())
}

fn stage_temp_regular_file_no_symlink(path: &Path, data: &[u8]) -> Result<PathBuf, TranslateError> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let parent = path.parent().ok_or_else(|| {
        TranslateError::InvalidPackJson("Target pack file path has no parent directory".to_string())
    })?;
    reject_symlink_or_reparse(parent, true)?;
    reject_symlink_or_reparse(path, false)?;

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("pack");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{base_name}.{}.{seq}.tmp", std::process::id()));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x20000); // O_NOFOLLOW (libc-verified)
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW_LINUX_AARCH64); // 0o100000 == 0x8000 (libc-verified)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0100); // O_NOFOLLOW on Apple & BSD (libc-verified)
    }

    let write_res: Result<(), TranslateError> = (|| {
        let mut file = opts.open(&tmp_path)?;
        let fmeta = file.metadata()?;
        if !fmeta.file_type().is_file() || is_windows_reparse_point(&fmeta) {
            return Err(TranslateError::InvalidPackJson(
                "Refused to write to non-regular temporary file descriptor".to_string(),
            ));
        }
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(tmp_path)
}

fn write_regular_file_no_symlink(path: &Path, data: &[u8]) -> Result<(), TranslateError> {
    let parent = path.parent().ok_or_else(|| {
        TranslateError::InvalidPackJson("Target pack file path has no parent directory".to_string())
    })?;
    let tmp_path = stage_temp_regular_file_no_symlink(path, data)?;

    // Re-verify target & parent immediately before atomic rename
    if let Err(err) = reject_symlink_or_reparse(parent, true)
        .and_then(|()| reject_symlink_or_reparse(path, false))
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(TranslateError::Io(err));
    }
    Ok(())
}

/// Stages both payload and manifest temp files before replacing either destination, and rolls
/// back the payload file if renaming the manifest fails so an existing pack is never bricked.
fn write_pack_files_atomic(
    payload_path: &Path,
    payload_bytes: &[u8],
    manifest_path: &Path,
    manifest_bytes: &[u8],
) -> Result<(), TranslateError> {
    let parent = payload_path.parent().ok_or_else(|| {
        TranslateError::InvalidPackJson("Target pack file path has no parent directory".to_string())
    })?;
    reject_symlink_or_reparse(parent, true)?;
    reject_symlink_or_reparse(payload_path, false)?;
    reject_symlink_or_reparse(manifest_path, false)?;

    let payload_tmp = stage_temp_regular_file_no_symlink(payload_path, payload_bytes)?;
    let manifest_tmp = match stage_temp_regular_file_no_symlink(manifest_path, manifest_bytes) {
        Ok(p) => p,
        Err(err) => {
            let _ = fs::remove_file(&payload_tmp);
            return Err(err);
        }
    };

    let prev_payload_exists = fs::symlink_metadata(payload_path).is_ok();
    let prev_payload_backup = if prev_payload_exists {
        read_regular_file_bounded(payload_path, MAX_PACK_PAYLOAD_BYTES).ok()
    } else {
        None
    };

    if let Err(err) = reject_symlink_or_reparse(parent, true)
        .and_then(|()| reject_symlink_or_reparse(payload_path, false))
        .and_then(|()| reject_symlink_or_reparse(manifest_path, false))
    {
        let _ = fs::remove_file(&payload_tmp);
        let _ = fs::remove_file(&manifest_tmp);
        return Err(err);
    }

    if let Err(err) = fs::rename(&payload_tmp, payload_path) {
        let _ = fs::remove_file(&payload_tmp);
        let _ = fs::remove_file(&manifest_tmp);
        return Err(TranslateError::Io(err));
    }

    if let Err(err) = reject_symlink_or_reparse(parent, true)
        .and_then(|()| reject_symlink_or_reparse(manifest_path, false))
    {
        let _ = fs::remove_file(&manifest_tmp);
        if let Some(old) = prev_payload_backup {
            let _ = write_regular_file_no_symlink(payload_path, &old);
        } else if !prev_payload_exists {
            let _ = fs::remove_file(payload_path);
        }
        return Err(err);
    }

    if let Err(err) = fs::rename(&manifest_tmp, manifest_path) {
        let _ = fs::remove_file(&manifest_tmp);
        if let Some(old) = prev_payload_backup {
            let _ = write_regular_file_no_symlink(payload_path, &old);
        } else if !prev_payload_exists {
            let _ = fs::remove_file(payload_path);
        }
        return Err(TranslateError::Io(err));
    }

    Ok(())
}

#[derive(Debug, Error)]
pub enum TranslateError {
    #[error("Invalid language code '{0}' (expected 2-8 ASCII letters/hyphens)")]
    InvalidLanguageCode(String),
    #[error("Unsupported offline language pair '{src}' -> '{dst}' (no local pack installed)")]
    UnsupportedLanguagePair { src: String, dst: String },
    #[error("Pack size mismatch: manifest declares {expected} bytes, payload has {actual} bytes")]
    PackSizeMismatch { expected: u64, actual: u64 },
    #[error("Pack SHA-256 integrity check failed: expected {expected}, computed {actual}")]
    PackHashMismatch { expected: String, actual: String },
    #[error("Pack signer public key does not match trusted key")]
    UntrustedSigner,
    #[error("Pack Ed25519 signature verification failed: {0}")]
    InvalidSignature(String),
    #[error("Invalid translation pack JSON: {0}")]
    InvalidPackJson(String),
    #[error("Filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Action recommended by `TranslationPrefs::evaluate_page_policy` for a loaded web page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PageTranslationAction {
    Disabled,
    AlreadyTargetLanguage,
    NeverTranslateSite,
    NeverTranslateLanguage,
    AutoTranslate,
    PromptUser,
    ManualOnly,
}

fn deserialize_normalized_sites<'de, D>(deserializer: D) -> Result<BTreeSet<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = BTreeSet::<String>::deserialize(deserializer)?;
    let mut normalized = BTreeSet::new();
    for entry in raw {
        let host = normalize_host(&entry);
        if !host.is_empty() {
            normalized.insert(host);
        }
    }
    Ok(normalized)
}

#[inline]
fn host_needs_normalization(host: &str) -> bool {
    let trimmed = host.trim();
    trimmed.len() != host.len()
        || trimmed.ends_with('.')
        || trimmed.bytes().any(|b| {
            b.is_ascii_uppercase()
                || matches!(b, b'/' | b'?' | b'#' | b'\\' | b'@' | b'[' | b':')
        })
}

/// Persistent local user preferences for offline page and selection translation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslationPrefs {
    pub enabled: bool,
    pub target_lang: String,
    pub auto_prompt_on_foreign_page: bool,
    pub always_translate_langs: BTreeSet<String>,
    pub never_translate_langs: BTreeSet<String>,
    #[serde(default, deserialize_with = "deserialize_normalized_sites")]
    pub never_translate_sites: BTreeSet<String>,
    pub selection_popup_enabled: bool,
}

impl Default for TranslationPrefs {
    fn default() -> Self {
        Self {
            enabled: true,
            target_lang: "en".to_string(),
            auto_prompt_on_foreign_page: true,
            always_translate_langs: BTreeSet::new(),
            never_translate_langs: BTreeSet::new(),
            never_translate_sites: BTreeSet::new(),
            selection_popup_enabled: true,
        }
    }
}

impl TranslationPrefs {
    pub fn add_always_translate_lang(&mut self, lang: &str) {
        let code = normalize_lang(lang);
        if code.is_empty() {
            return;
        }
        self.never_translate_langs.remove(&code);
        self.always_translate_langs.insert(code);
    }

    pub fn add_never_translate_lang(&mut self, lang: &str) {
        let code = normalize_lang(lang);
        if code.is_empty() {
            return;
        }
        self.always_translate_langs.remove(&code);
        self.never_translate_langs.insert(code);
    }

    pub fn add_never_translate_site(&mut self, host: &str) {
        let normalized = normalize_host(host);
        if !normalized.is_empty() {
            self.never_translate_sites.insert(normalized);
        }
    }

    pub fn remove_never_translate_site(&mut self, host: &str) -> bool {
        self.never_translate_sites.remove(&normalize_host(host))
    }

    /// Normalizes all stored language codes and site entries in-place.
    pub fn normalize(&mut self) {
        self.target_lang = normalize_lang(&self.target_lang);
        self.always_translate_langs = self
            .always_translate_langs
            .iter()
            .map(|l| normalize_lang(l))
            .filter(|l| !l.is_empty())
            .collect();
        self.never_translate_langs = self
            .never_translate_langs
            .iter()
            .map(|l| normalize_lang(l))
            .filter(|l| !l.is_empty())
            .collect();
        self.never_translate_sites = self
            .never_translate_sites
            .iter()
            .map(|s| normalize_host(s))
            .filter(|s| !s.is_empty())
            .collect();
    }

    /// Evaluates per-site and per-language rules to decide whether to auto-translate, prompt, or skip.
    pub fn evaluate_page_policy(
        &self,
        detected_lang: &str,
        site_host: &str,
    ) -> PageTranslationAction {
        if !self.enabled {
            return PageTranslationAction::Disabled;
        }
        let detected = normalize_lang_cow(detected_lang);
        let target = normalize_lang_cow(&self.target_lang);
        if detected.is_empty() || detected == "und" || detected == target {
            return PageTranslationAction::AlreadyTargetLanguage;
        }

        let host = normalize_host_cow(site_host);
        if !host.is_empty() {
            // Fast path O(depth * log S) for normalized entries stored via setter or serde.
            let mut matched_site = self.never_translate_sites.contains(host.as_ref());
            if !matched_site {
                let mut rest = host.as_ref();
                while let Some((_, suffix)) = rest.split_once('.') {
                    if self.never_translate_sites.contains(suffix) {
                        matched_site = true;
                        break;
                    }
                    rest = suffix;
                }
            }
            // Compatibility fallback only for entries mutated directly through the public field.
            if !matched_site
                && self.never_translate_sites.iter().any(|raw_blocked| {
                    if !host_needs_normalization(raw_blocked) {
                        return false;
                    }
                    let blocked = normalize_host_cow(raw_blocked);
                    !blocked.is_empty()
                        && (host.as_ref() == blocked.as_ref()
                            || host
                                .strip_suffix(blocked.as_ref())
                                .is_some_and(|prefix| prefix.ends_with('.')))
                })
            {
                matched_site = true;
            }
            if matched_site {
                return PageTranslationAction::NeverTranslateSite;
            }
        }

        if self.never_translate_langs.contains(detected.as_ref()) {
            return PageTranslationAction::NeverTranslateLanguage;
        }

        if self.always_translate_langs.contains(detected.as_ref()) {
            return PageTranslationAction::AutoTranslate;
        }

        if self.auto_prompt_on_foreign_page {
            PageTranslationAction::PromptUser
        } else {
            PageTranslationAction::ManualOnly
        }
    }
}

/// Cryptographically signed metadata for an offline `<src>-<dst>` language pack stored in
/// `<root>/models/translate/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineLanguagePack {
    pub id: String,
    pub source_lang: String,
    pub target_lang: String,
    pub version: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub ed25519_signature_hex: String,
    pub signer_pubkey_hex: String,
}

impl OfflineLanguagePack {
    /// Returns the canonical local storage directory `<root>/models/translate/`.
    pub fn models_translate_dir(root: &Path) -> PathBuf {
        root.join("models").join("translate")
    }

    fn pack_file_path(&self, root: &Path, suffix: &str) -> Result<PathBuf, TranslateError> {
        validate_lang_code(&self.source_lang)?;
        validate_lang_code(&self.target_lang)?;
        Ok(Self::models_translate_dir(root)
            .join(format!("{}-{}{suffix}", self.source_lang, self.target_lang)))
    }

    /// Returns the payload path `<root>/models/translate/<src>-<dst>.json`.
    pub fn payload_path(&self, root: &Path) -> Result<PathBuf, TranslateError> {
        self.pack_file_path(root, ".json")
    }

    /// Returns the manifest path `<root>/models/translate/<src>-<dst>.pack.json`.
    pub fn manifest_path(&self, root: &Path) -> Result<PathBuf, TranslateError> {
        self.pack_file_path(root, ".pack.json")
    }

    /// Creates a signed `OfflineLanguagePack` manifest over `payload_bytes` using `signing_key`.
    pub fn create_signed(
        source_lang: &str,
        target_lang: &str,
        version: impl Into<String>,
        payload_bytes: &[u8],
        signing_key: &SigningKey,
    ) -> Result<Self, TranslateError> {
        let src = normalize_lang(source_lang);
        let dst = normalize_lang(target_lang);
        validate_lang_code(&src)?;
        validate_lang_code(&dst)?;

        if (payload_bytes.len() as u64) > MAX_PACK_PAYLOAD_BYTES {
            return Err(TranslateError::PackSizeMismatch {
                expected: MAX_PACK_PAYLOAD_BYTES,
                actual: payload_bytes.len() as u64,
            });
        }

        let id = format!("{src}-{dst}");
        let version = version.into();
        let size_bytes = payload_bytes.len() as u64;
        let sha256_hex = hex::encode(Sha256::digest(payload_bytes));
        let signer_pubkey_hex = hex::encode(signing_key.verifying_key().as_bytes());

        let msg = canonical_pack_signing_bytes(&src, &dst, &version, size_bytes, &sha256_hex)?;
        let signature: Signature = signing_key.sign(&msg);

        Ok(Self {
            id,
            source_lang: src,
            target_lang: dst,
            version,
            size_bytes,
            sha256_hex,
            ed25519_signature_hex: hex::encode(signature.to_bytes()),
            signer_pubkey_hex,
        })
    }

    /// Verifies exact payload byte length, SHA-256 digest, trusted signer public key,
    /// and Ed25519 cryptographic signature via `ed25519-dalek`.
    pub fn verify_payload(
        &self,
        payload_bytes: &[u8],
        trusted_pubkey_hex: &str,
    ) -> Result<(), TranslateError> {
        validate_lang_code(&self.source_lang)?;
        validate_lang_code(&self.target_lang)?;

        let id_matches = self
            .id
            .strip_prefix(&self.source_lang)
            .and_then(|s| s.strip_prefix('-'))
            == Some(self.target_lang.as_str());
        if !id_matches {
            return Err(TranslateError::InvalidSignature(format!(
                "Pack id '{}' does not match '{}-{}'",
                self.id, self.source_lang, self.target_lang
            )));
        }

        if (payload_bytes.len() as u64) > MAX_PACK_PAYLOAD_BYTES {
            return Err(TranslateError::PackSizeMismatch {
                expected: MAX_PACK_PAYLOAD_BYTES,
                actual: payload_bytes.len() as u64,
            });
        }

        if payload_bytes.len() as u64 != self.size_bytes {
            return Err(TranslateError::PackSizeMismatch {
                expected: self.size_bytes,
                actual: payload_bytes.len() as u64,
            });
        }

        let computed_hash = hex::encode(Sha256::digest(payload_bytes));
        if !computed_hash.eq_ignore_ascii_case(&self.sha256_hex) {
            return Err(TranslateError::PackHashMismatch {
                expected: self.sha256_hex.clone(),
                actual: computed_hash,
            });
        }

        if !self
            .signer_pubkey_hex
            .eq_ignore_ascii_case(trusted_pubkey_hex)
        {
            return Err(TranslateError::UntrustedSigner);
        }

        let mut pubkey_arr = [0u8; 32];
        hex::decode_to_slice(trusted_pubkey_hex, &mut pubkey_arr)
            .map_err(|e| TranslateError::InvalidSignature(e.to_string()))?;
        let verifying_key = VerifyingKey::from_bytes(&pubkey_arr)
            .map_err(|e| TranslateError::InvalidSignature(e.to_string()))?;

        let mut sig_arr = [0u8; 64];
        hex::decode_to_slice(&self.ed25519_signature_hex, &mut sig_arr)
            .map_err(|e| TranslateError::InvalidSignature(e.to_string()))?;
        let signature = Signature::from_bytes(&sig_arr);

        let msg = canonical_pack_signing_bytes(
            &self.source_lang,
            &self.target_lang,
            &self.version,
            self.size_bytes,
            &computed_hash,
        )?;
        verifying_key
            .verify(&msg, &signature)
            .map_err(|e| TranslateError::InvalidSignature(e.to_string()))?;

        Ok(())
    }

    /// Verifies `payload_bytes` cryptographically and structurally (valid `LocalTranslationTable`
    /// whose language pair matches the signed manifest), installs both the payload and manifest
    /// under `<root>/models/translate/` without following symlinks, and returns both the saved
    /// payload path and the already-parsed `LocalTranslationTable` (avoiding a second JSON parse).
    pub fn install_verified_returning_table(
        &self,
        root: &Path,
        payload_bytes: &[u8],
        trusted_pubkey_hex: &str,
    ) -> Result<(PathBuf, LocalTranslationTable), TranslateError> {
        self.verify_payload(payload_bytes, trusted_pubkey_hex)?;
        let table: LocalTranslationTable = serde_json::from_slice(payload_bytes)
            .map_err(|e| TranslateError::InvalidPackJson(e.to_string()))?;
        if normalize_lang_cow(&table.source_lang) != self.source_lang
            || normalize_lang_cow(&table.target_lang) != self.target_lang
        {
            return Err(TranslateError::InvalidPackJson(
                "Payload language pair does not match signed manifest".to_string(),
            ));
        }
        validate_table_entry_count(&table)?;

        let check_dir = |p: &Path, msg: &str| -> Result<(), TranslateError> {
            if let Ok(meta) = fs::symlink_metadata(p) {
                if meta.file_type().is_symlink()
                    || is_windows_reparse_point(&meta)
                    || !meta.file_type().is_dir()
                {
                    return Err(TranslateError::InvalidPackJson(msg.to_string()));
                }
            }
            Ok(())
        };

        check_dir(
            &root.join("models"),
            "Refused symlinked or reparse-point translation models parent directory",
        )?;
        let dir = Self::models_translate_dir(root);
        check_dir(
            &dir,
            "Refused symlinked or reparse-point translation models directory",
        )?;
        fs::create_dir_all(&dir)?;
        let dir_meta = fs::symlink_metadata(&dir)?;
        if dir_meta.file_type().is_symlink()
            || is_windows_reparse_point(&dir_meta)
            || !dir_meta.file_type().is_dir()
        {
            return Err(TranslateError::InvalidPackJson(
                "Refused symlinked or reparse-point translation models directory".to_string(),
            ));
        }

        let payload_path = self.payload_path(root)?;
        let manifest_path = self.manifest_path(root)?;

        let manifest_json = serde_json::to_vec_pretty(self)
            .map_err(|e| TranslateError::InvalidPackJson(e.to_string()))?;
        write_pack_files_atomic(&payload_path, payload_bytes, &manifest_path, &manifest_json)?;

        Ok((payload_path, table))
    }

    /// Verifies `payload_bytes` cryptographically and structurally (valid `LocalTranslationTable`
    /// whose language pair matches the signed manifest), then installs both the payload and
    /// manifest under `<root>/models/translate/` without following symlinks.
    pub fn install_verified(
        &self,
        root: &Path,
        payload_bytes: &[u8],
        trusted_pubkey_hex: &str,
    ) -> Result<PathBuf, TranslateError> {
        let (payload_path, _table) =
            self.install_verified_returning_table(root, payload_bytes, trusted_pubkey_hex)?;
        Ok(payload_path)
    }
}

fn canonical_pack_signing_bytes(
    source_lang: &str,
    target_lang: &str,
    version: &str,
    size_bytes: u64,
    sha256_hex: &str,
) -> Result<Vec<u8>, TranslateError> {
    fn push_lp_field(
        msg: &mut Vec<u8>,
        label: &str,
        value: &str,
    ) -> Result<(), TranslateError> {
        if value.as_bytes().contains(&0) {
            return Err(TranslateError::InvalidSignature(format!(
                "Pack signing field '{label}' must not contain NUL bytes"
            )));
        }
        let len = u32::try_from(value.len()).map_err(|_| {
            TranslateError::InvalidSignature(format!("Pack signing field '{label}' too large"))
        })?;
        msg.extend_from_slice(&len.to_be_bytes());
        msg.extend_from_slice(value.as_bytes());
        msg.push(0x00);
        Ok(())
    }

    let mut msg = Vec::with_capacity(
        160 + source_lang.len() + target_lang.len() + version.len() + sha256_hex.len(),
    );
    msg.extend_from_slice(PACK_SIGNING_DOMAIN);
    msg.push(0x00);
    push_lp_field(&mut msg, "source_lang", source_lang)?;
    push_lp_field(&mut msg, "target_lang", target_lang)?;
    push_lp_field(&mut msg, "version", version)?;
    msg.extend_from_slice(&size_bytes.to_be_bytes());
    msg.push(0x00);
    push_lp_field(&mut msg, "sha256_hex", sha256_hex)?;
    Ok(msg)
}

/// JSON schema for local offline translation packs loaded from `<root>/models/translate/`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalTranslationTable {
    pub source_lang: String,
    pub target_lang: String,
    #[serde(default)]
    pub phrases: BTreeMap<String, String>,
    #[serde(default)]
    pub words: BTreeMap<String, String>,
}

fn validate_table_entry_count(table: &LocalTranslationTable) -> Result<(), TranslateError> {
    let total = table.phrases.len().saturating_add(table.words.len());
    if total > MAX_PACK_ENTRIES {
        return Err(TranslateError::InvalidPackJson(format!(
            "Translation table contains {total} entries, exceeding cap of {MAX_PACK_ENTRIES}"
        )));
    }
    Ok(())
}

const MAX_PHRASE_WINDOW: usize = 5;

#[derive(Debug, Clone, Default)]
struct LexiconWordEntry {
    word_translation: Option<Cow<'static, str>>,
    single_phrase_translation: Option<Cow<'static, str>>,
    /// Maximum word count (`2..=MAX_PHRASE_WINDOW`, or `0` if no multi-word phrase starts with
    /// this normalized word).
    max_phrase_words: u8,
    /// Bitmask where bit `k` (`2..=MAX_PHRASE_WINDOW`) is set iff at least one `k`-word phrase
    /// starts with this normalized word.
    phrase_len_mask: u8,
}

#[derive(Debug, Clone, Default)]
struct LexiconPair {
    entries: HashMap<Cow<'static, str>, LexiconWordEntry>,
    phrases: HashMap<Cow<'static, str>, Cow<'static, str>>,
}

impl LexiconPair {
    fn from_slices(
        phrases: &[(&'static str, &'static str)],
        words: &[(&'static str, &'static str)],
    ) -> Self {
        let mut pair = Self {
            entries: HashMap::with_capacity(words.len() + phrases.len()),
            phrases: HashMap::with_capacity(phrases.len()),
        };
        for &(src, dst) in phrases {
            pair.insert_phrase_cow(normalize_phrase_key_cow(src), Cow::Borrowed(dst));
        }
        for &(src, dst) in words {
            pair.insert_word_cow(normalize_word_cow(src), Cow::Borrowed(dst));
        }
        pair
    }

    fn insert_phrase_cow(&mut self, key: Cow<'static, str>, dst: Cow<'static, str>) {
        let wc = key.split_whitespace().count();
        if wc == 0 {
            return;
        }
        if wc == 1 {
            let entry = self.entries.entry(key).or_default();
            entry.single_phrase_translation = Some(dst);
            return;
        }
        if wc <= MAX_PHRASE_WINDOW {
            let first_word_key: Option<Cow<'static, str>> = match &key {
                Cow::Borrowed(s) => s.split(' ').next().map(Cow::Borrowed),
                Cow::Owned(s) => s.split(' ').next().map(|w| Cow::Owned(w.to_string())),
            };
            if let Some(first_word) = first_word_key {
                let entry = self.entries.entry(first_word).or_default();
                let wc_u8 = wc as u8;
                if wc_u8 > entry.max_phrase_words {
                    entry.max_phrase_words = wc_u8;
                }
                entry.phrase_len_mask |= 1u8 << wc_u8;
            }
            self.phrases.insert(key, dst);
        }
    }

    fn insert_word_cow(&mut self, key: Cow<'static, str>, dst: Cow<'static, str>) {
        if key.is_empty() {
            return;
        }
        let entry = self.entries.entry(key).or_default();
        entry.word_translation = Some(dst);
    }

    fn insert_phrase(&mut self, src: &str, dst: &str) {
        self.insert_phrase_cow(Cow::Owned(normalize_phrase_key(src)), Cow::Owned(dst.to_string()));
    }

    fn insert_word(&mut self, src: &str, dst: &str) {
        let mut key = String::with_capacity(src.len());
        push_normalized_word(&mut key, src);
        self.insert_word_cow(Cow::Owned(key), Cow::Owned(dst.to_string()));
    }

    fn merge_table(&mut self, table: &LocalTranslationTable) {
        self.phrases.reserve(table.phrases.len());
        self.entries.reserve(table.words.len());
        for (k, v) in &table.phrases {
            self.insert_phrase(k, v);
        }
        for (k, v) in &table.words {
            self.insert_word(k, v);
        }
    }
}

const BUILTIN_PAIR_NAMES: [(&str, &str); 6] = [
    ("fr", "en"),
    ("en", "fr"),
    ("es", "en"),
    ("en", "es"),
    ("de", "en"),
    ("en", "de"),
];

fn builtin_lexicon(src: &str, dst: &str) -> Option<&'static Arc<LexiconPair>> {
    static FR_EN: OnceLock<Arc<LexiconPair>> = OnceLock::new();
    static EN_FR: OnceLock<Arc<LexiconPair>> = OnceLock::new();
    static ES_EN: OnceLock<Arc<LexiconPair>> = OnceLock::new();
    static EN_ES: OnceLock<Arc<LexiconPair>> = OnceLock::new();
    static DE_EN: OnceLock<Arc<LexiconPair>> = OnceLock::new();
    static EN_DE: OnceLock<Arc<LexiconPair>> = OnceLock::new();

    match (src, dst) {
        ("fr", "en") => Some(FR_EN.get_or_init(|| Arc::new(builtin_fr_en()))),
        ("en", "fr") => Some(EN_FR.get_or_init(|| Arc::new(builtin_en_fr()))),
        ("es", "en") => Some(ES_EN.get_or_init(|| Arc::new(builtin_es_en()))),
        ("en", "es") => Some(EN_ES.get_or_init(|| Arc::new(builtin_en_es()))),
        ("de", "en") => Some(DE_EN.get_or_init(|| Arc::new(builtin_de_en()))),
        ("en", "de") => Some(EN_DE.get_or_init(|| Arc::new(builtin_en_de()))),
        _ => None,
    }
}

enum ResolvedLexicons<'a> {
    SameLang,
    Direct(&'a LexiconPair),
    Pivot(&'a LexiconPair, &'a LexiconPair),
}

struct TranslateCtx<'a> {
    lexicon: &'a LexiconPair,
    src_lang: &'a str,
    dst_lang: &'a str,
}

/// 100% offline DOM batch translation engine with built-in FR↔EN, ES↔EN, DE↔EN dictionaries
/// and cryptographically verified local JSON pack loading.
pub struct OfflineTranslationEngine {
    prefs: TranslationPrefs,
    lexicons: BTreeMap<String, BTreeMap<String, Arc<LexiconPair>>>,
    installed_packs: BTreeMap<String, OfflineLanguagePack>,
}

impl Default for OfflineTranslationEngine {
    fn default() -> Self {
        Self::new(TranslationPrefs::default())
    }
}

impl OfflineTranslationEngine {
    /// Creates an offline translation engine with lazily initialized built-in FR↔EN, ES↔EN, and DE↔EN packs.
    pub fn new(prefs: TranslationPrefs) -> Self {
        Self {
            prefs,
            lexicons: BTreeMap::new(),
            installed_packs: BTreeMap::new(),
        }
    }

    #[inline]
    fn get_lexicon(&self, src: &str, dst: &str) -> Option<&LexiconPair> {
        self.lexicons
            .get(src)
            .and_then(|targets| targets.get(dst))
            .map(Arc::as_ref)
            .or_else(|| builtin_lexicon(src, dst).map(Arc::as_ref))
    }

    pub fn prefs(&self) -> &TranslationPrefs {
        &self.prefs
    }

    pub fn prefs_mut(&mut self) -> &mut TranslationPrefs {
        &mut self.prefs
    }

    pub fn installed_packs(&self) -> Vec<&OfflineLanguagePack> {
        self.installed_packs.values().collect()
    }

    /// Lists all directly available `(source_lang, target_lang)` pairs without materializing built-in maps.
    pub fn available_pairs(&self) -> Vec<(String, String)> {
        let mut pairs: BTreeSet<(String, String)> = BTreeSet::new();
        for &(src, dst) in &BUILTIN_PAIR_NAMES {
            pairs.insert((src.to_string(), dst.to_string()));
        }
        for (src, targets) in &self.lexicons {
            for dst in targets.keys() {
                pairs.insert((src.clone(), dst.clone()));
            }
        }
        pairs.into_iter().collect()
    }

    /// Merges a local `LocalTranslationTable` into the engine without touching any network.
    pub fn load_table(&mut self, table: LocalTranslationTable) -> Result<(), TranslateError> {
        let src = normalize_lang(&table.source_lang);
        let dst = normalize_lang(&table.target_lang);
        validate_lang_code(&src)?;
        validate_lang_code(&dst)?;
        validate_table_entry_count(&table)?;
        let targets = self.lexicons.entry(src.clone()).or_default();
        let entry = targets.entry(dst.clone()).or_insert_with(|| {
            builtin_lexicon(&src, &dst)
                .map(Arc::clone)
                .unwrap_or_default()
        });
        Arc::make_mut(entry).merge_table(&table);
        Ok(())
    }

    /// Parses and loads a local JSON translation table payload directly into memory.
    pub fn load_table_json(&mut self, json_bytes: &[u8]) -> Result<(), TranslateError> {
        if (json_bytes.len() as u64) > MAX_PACK_PAYLOAD_BYTES {
            return Err(TranslateError::PackSizeMismatch {
                expected: MAX_PACK_PAYLOAD_BYTES,
                actual: json_bytes.len() as u64,
            });
        }
        let table: LocalTranslationTable = serde_json::from_slice(json_bytes)
            .map_err(|e| TranslateError::InvalidPackJson(e.to_string()))?;
        self.load_table(table)
    }

    /// Verifies an `OfflineLanguagePack` (SHA-256 + Ed25519), saves it under
    /// `<root>/models/translate/`, and immediately loads its lexicon into the engine
    /// without parsing the JSON payload twice.
    pub fn install_and_load_verified_pack(
        &mut self,
        root: &Path,
        pack: OfflineLanguagePack,
        payload_bytes: &[u8],
        trusted_pubkey_hex: &str,
    ) -> Result<PathBuf, TranslateError> {
        let (saved_path, table) =
            pack.install_verified_returning_table(root, payload_bytes, trusted_pubkey_hex)?;
        self.load_table(table)?;
        self.installed_packs.insert(pack.id.clone(), pack);
        Ok(saved_path)
    }

    /// Scans `<root>/models/translate/` and loads all `.pack.json` packs that pass
    /// strict Ed25519 + SHA-256 verification against `trusted_pubkey_hex`.
    /// Symlinks, oversized files, and individually corrupted/untrusted packs are skipped
    /// without aborting loading of remaining valid packs.
    pub fn load_verified_packs_from_disk(
        &mut self,
        root: &Path,
        trusted_pubkey_hex: &str,
    ) -> Result<usize, TranslateError> {
        let dir = OfflineLanguagePack::models_translate_dir(root);
        let dir_meta = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(TranslateError::Io(e)),
        };
        if dir_meta.file_type().is_symlink()
            || is_windows_reparse_point(&dir_meta)
            || !dir_meta.file_type().is_dir()
        {
            return Ok(0);
        }

        let mut manifest_paths: Vec<PathBuf> = Vec::new();
        for entry_res in fs::read_dir(&dir)? {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            let is_manifest = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".pack.json"));
            if is_manifest {
                manifest_paths.push(path);
            }
        }
        manifest_paths.sort();

        let mut loaded = 0usize;
        for path in manifest_paths {
            let Ok(manifest_bytes) = read_regular_file_bounded(&path, MAX_PACK_MANIFEST_BYTES)
            else {
                continue;
            };
            let Ok(pack) = serde_json::from_slice::<OfflineLanguagePack>(&manifest_bytes) else {
                continue;
            };
            let Ok(payload_path) = pack.payload_path(root) else {
                continue;
            };
            let Ok(payload_bytes) =
                read_regular_file_bounded(&payload_path, MAX_PACK_PAYLOAD_BYTES)
            else {
                continue;
            };
            if pack.verify_payload(&payload_bytes, trusted_pubkey_hex).is_err() {
                continue;
            }
            let Ok(table) = serde_json::from_slice::<LocalTranslationTable>(&payload_bytes) else {
                continue;
            };
            if normalize_lang_cow(&table.source_lang) != pack.source_lang
                || normalize_lang_cow(&table.target_lang) != pack.target_lang
            {
                continue;
            }
            if self.load_table(table).is_err() {
                continue;
            }
            self.installed_packs.insert(pack.id.clone(), pack);
            loaded += 1;
        }
        Ok(loaded)
    }

    /// Convenience helper to detect the source language of a sample text offline.
    pub fn detect_language(&self, text: &str) -> DetectionResult {
        detect_language(text)
    }

    fn resolve_lexicons<'a>(
        &'a self,
        src: &'a str,
        dst: &'a str,
    ) -> Result<(Cow<'a, str>, Cow<'a, str>, ResolvedLexicons<'a>), TranslateError> {
        let src_norm = normalize_lang_cow(src);
        let dst_norm = normalize_lang_cow(dst);
        validate_lang_code(&src_norm)?;
        validate_lang_code(&dst_norm)?;

        if src_norm == dst_norm {
            return Ok((src_norm, dst_norm, ResolvedLexicons::SameLang));
        }
        if let Some(direct) = self.get_lexicon(&src_norm, &dst_norm) {
            return Ok((src_norm, dst_norm, ResolvedLexicons::Direct(direct)));
        }
        // Offline pivot via English if both legs exist (e.g. fr -> en -> de)
        if src_norm != "en" && dst_norm != "en" {
            if let (Some(leg1), Some(leg2)) = (
                self.get_lexicon(&src_norm, "en"),
                self.get_lexicon("en", &dst_norm),
            ) {
                return Ok((src_norm, dst_norm, ResolvedLexicons::Pivot(leg1, leg2)));
            }
        }
        Err(TranslateError::UnsupportedLanguagePair {
            src: src_norm.into_owned(),
            dst: dst_norm.into_owned(),
        })
    }

    fn translate_one_node(
        text: &str,
        src_lang: &str,
        dst_lang: &str,
        resolved: &ResolvedLexicons<'_>,
        scratch: &mut TranslateScratch,
    ) -> String {
        match resolved {
            ResolvedLexicons::SameLang => text.to_string(),
            ResolvedLexicons::Direct(lexicon) => {
                let mut out = String::with_capacity(text.len().saturating_add(16));
                let ctx = TranslateCtx {
                    lexicon,
                    src_lang,
                    dst_lang,
                };
                translate_node_preserving_markup_into(text, &ctx, scratch, &mut out);
                out
            }
            ResolvedLexicons::Pivot(leg1, leg2) => {
                scratch.mid_buf.clear();
                scratch.mid_buf.reserve(text.len().saturating_add(16));
                let ctx1 = TranslateCtx {
                    lexicon: leg1,
                    src_lang,
                    dst_lang: "en",
                };
                let mut mid = std::mem::take(&mut scratch.mid_buf);
                translate_node_preserving_markup_into(text, &ctx1, scratch, &mut mid);
                let mut out = String::with_capacity(mid.len().saturating_add(16));
                let ctx2 = TranslateCtx {
                    lexicon: leg2,
                    src_lang: "en",
                    dst_lang,
                };
                translate_node_preserving_markup_into(&mid, &ctx2, scratch, &mut out);
                scratch.mid_buf = mid;
                out
            }
        }
    }

    /// Translates a batch of DOM text / inline-HTML nodes completely offline,
    /// preserving inline tags, numbers, URLs, punctuation, whitespace, and capitalization.
    pub fn translate_batch(
        &self,
        src: &str,
        dst: &str,
        nodes: &[String],
    ) -> Result<Vec<String>, TranslateError> {
        let (src_norm, dst_norm, resolved) = self.resolve_lexicons(src, dst)?;
        if matches!(resolved, ResolvedLexicons::SameLang) {
            return Ok(nodes.to_vec());
        }
        let mut scratch = TranslateScratch::new();
        let mut out = Vec::with_capacity(nodes.len());
        for node in nodes {
            out.push(Self::translate_one_node(
                node,
                &src_norm,
                &dst_norm,
                &resolved,
                &mut scratch,
            ));
        }
        Ok(out)
    }

    /// Translates a single text/HTML node offline.
    pub fn translate_text(
        &self,
        src: &str,
        dst: &str,
        text: &str,
    ) -> Result<String, TranslateError> {
        let (src_norm, dst_norm, resolved) = self.resolve_lexicons(src, dst)?;
        if matches!(resolved, ResolvedLexicons::SameLang) {
            return Ok(text.to_string());
        }
        let mut scratch = TranslateScratch::new();
        Ok(Self::translate_one_node(
            text,
            &src_norm,
            &dst_norm,
            &resolved,
            &mut scratch,
        ))
    }
}

// ============================================================================
// Composable TranslationProvider Trait & Provider Chain
// ============================================================================

/// Pluggable offline translation backend interface enabling custom dictionary engines,
/// domain-specific glossaries, or local neural NMT models to integrate cleanly without
/// any network dependency.
pub trait TranslationProvider: Send + Sync {
    /// Stable provider identifier (e.g. `"singularity-offline-lexicon"`).
    fn provider_id(&self) -> &str;

    /// Lists all directly available `(source_lang, target_lang)` pairs.
    fn supported_pairs(&self) -> Vec<(String, String)>;

    /// Returns `true` if this provider can translate `src -> dst` (directly or via pivot).
    fn supports_pair(&self, src: &str, dst: &str) -> bool {
        let s = normalize_lang_cow(src);
        let d = normalize_lang_cow(dst);
        if validate_lang_code(&s).is_err() || validate_lang_code(&d).is_err() {
            return false;
        }
        if s == d {
            return true;
        }
        self.supported_pairs().iter().any(|(ps, pd)| {
            ps.trim().eq_ignore_ascii_case(s.as_ref())
                && pd.trim().eq_ignore_ascii_case(d.as_ref())
        })
    }

    /// Translates a single text or inline-HTML node offline.
    fn translate_text(
        &self,
        src: &str,
        dst: &str,
        text: &str,
    ) -> Result<String, TranslateError>;

    /// Translates a batch of DOM nodes offline. Default implementation delegates per-node;
    /// providers with reusable scratch buffers or batched inference should override this.
    fn translate_batch(
        &self,
        src: &str,
        dst: &str,
        nodes: &[String],
    ) -> Result<Vec<String>, TranslateError> {
        let mut out = Vec::with_capacity(nodes.len());
        for node in nodes {
            out.push(self.translate_text(src, dst, node)?);
        }
        Ok(out)
    }
}

impl TranslationProvider for OfflineTranslationEngine {
    fn provider_id(&self) -> &str {
        "singularity-offline-lexicon"
    }

    fn supported_pairs(&self) -> Vec<(String, String)> {
        self.available_pairs()
    }

    fn supports_pair(&self, src: &str, dst: &str) -> bool {
        self.resolve_lexicons(src, dst).is_ok()
    }

    fn translate_text(
        &self,
        src: &str,
        dst: &str,
        text: &str,
    ) -> Result<String, TranslateError> {
        OfflineTranslationEngine::translate_text(self, src, dst, text)
    }

    fn translate_batch(
        &self,
        src: &str,
        dst: &str,
        nodes: &[String],
    ) -> Result<Vec<String>, TranslateError> {
        OfflineTranslationEngine::translate_batch(self, src, dst, nodes)
    }
}

/// Priority-ordered chain of offline [`TranslationProvider`] engines (e.g. a custom local neural
/// model or glossary provider tried first, falling back cleanly to [`OfflineTranslationEngine`]).
#[derive(Default)]
pub struct TranslationProviderChain {
    providers: Vec<Box<dyn TranslationProvider>>,
}

impl TranslationProviderChain {
    pub fn new() -> Self {
        Self {
            providers: Vec::new(),
        }
    }

    /// Appends a translation provider at the end of the fallback chain.
    pub fn push_provider<P: TranslationProvider + 'static>(&mut self, provider: P) -> &mut Self {
        self.providers.push(Box::new(provider));
        self
    }

    /// Appends a pre-boxed translation provider at the end of the fallback chain.
    pub fn push_boxed(&mut self, provider: Box<dyn TranslationProvider>) -> &mut Self {
        self.providers.push(provider);
        self
    }

    pub fn len(&self) -> usize {
        self.providers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }

    pub fn provider_ids(&self) -> Vec<&str> {
        self.providers.iter().map(|p| p.provider_id()).collect()
    }
}

impl TranslationProvider for TranslationProviderChain {
    fn provider_id(&self) -> &str {
        "singularity-provider-chain"
    }

    fn supported_pairs(&self) -> Vec<(String, String)> {
        let mut set: BTreeSet<(String, String)> = BTreeSet::new();
        for provider in &self.providers {
            for (src, dst) in provider.supported_pairs() {
                set.insert((normalize_lang(&src), normalize_lang(&dst)));
            }
        }
        set.into_iter().collect()
    }

    fn supports_pair(&self, src: &str, dst: &str) -> bool {
        let s = normalize_lang_cow(src);
        let d = normalize_lang_cow(dst);
        if validate_lang_code(&s).is_err() || validate_lang_code(&d).is_err() {
            return false;
        }
        if s == d {
            return true;
        }
        self.providers.iter().any(|p| p.supports_pair(&s, &d))
    }

    fn translate_text(
        &self,
        src: &str,
        dst: &str,
        text: &str,
    ) -> Result<String, TranslateError> {
        let s = normalize_lang_cow(src);
        let d = normalize_lang_cow(dst);
        validate_lang_code(&s)?;
        validate_lang_code(&d)?;
        if s == d {
            return Ok(text.to_string());
        }
        let mut last_err: Option<TranslateError> = None;
        for provider in &self.providers {
            if provider.supports_pair(&s, &d) {
                match provider.translate_text(&s, &d, text) {
                    Ok(res) => return Ok(res),
                    Err(err) => last_err = Some(err),
                }
            }
        }
        Err(last_err.unwrap_or_else(|| TranslateError::UnsupportedLanguagePair {
            src: s.into_owned(),
            dst: d.into_owned(),
        }))
    }

    fn translate_batch(
        &self,
        src: &str,
        dst: &str,
        nodes: &[String],
    ) -> Result<Vec<String>, TranslateError> {
        let s = normalize_lang_cow(src);
        let d = normalize_lang_cow(dst);
        validate_lang_code(&s)?;
        validate_lang_code(&d)?;
        if s == d {
            return Ok(nodes.to_vec());
        }
        let mut last_err: Option<TranslateError> = None;
        for provider in &self.providers {
            if provider.supports_pair(&s, &d) {
                match provider.translate_batch(&s, &d, nodes) {
                    Ok(res) => return Ok(res),
                    Err(err) => last_err = Some(err),
                }
            }
        }
        Err(last_err.unwrap_or_else(|| TranslateError::UnsupportedLanguagePair {
            src: s.into_owned(),
            dst: d.into_owned(),
        }))
    }
}

struct TranslateScratch {
    key_buf: String,
    tokens: Vec<TokenSpan>,
    mid_buf: String,
}

impl TranslateScratch {
    fn new() -> Self {
        Self {
            key_buf: String::with_capacity(64),
            tokens: Vec::with_capacity(64),
            mid_buf: String::new(),
        }
    }
}

#[derive(Debug)]
enum MarkupSegment<'a> {
    Tag(&'a str),
    Text(&'a str),
}

struct InlineTagMeta<'a> {
    name: &'a str,
    is_closing: bool,
    is_self_closing: bool,
}

fn parse_inline_tag_meta(candidate: &str) -> Option<InlineTagMeta<'_>> {
    let inner = candidate.strip_prefix('<')?.strip_suffix('>')?;
    if inner.contains('<') {
        return None;
    }
    let (is_closing, after_slash) = if let Some(rest) = inner.strip_prefix('/') {
        // Reject repeated slashes like `<//foo>`
        if rest.starts_with('/') {
            return None;
        }
        (true, rest)
    } else {
        (false, inner)
    };

    let bytes = after_slash.as_bytes();
    if bytes.first().is_none_or(|b| !b.is_ascii_alphabetic()) {
        return None;
    }
    let name_end = bytes
        .iter()
        .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b':')))
        .unwrap_or(bytes.len());
    let name = &after_slash[..name_end];
    let rest = &after_slash[name_end..];

    if is_closing {
        if rest.trim_matches(|c: char| c.is_ascii_whitespace()).is_empty() {
            return Some(InlineTagMeta {
                name,
                is_closing: true,
                is_self_closing: false,
            });
        }
        return None;
    }

    if let Some(first_ch) = rest.chars().next() {
        if !(first_ch.is_ascii_whitespace() || first_ch == '/') {
            return None;
        }
    }
    let trimmed_rest = rest.trim_matches(|c: char| c.is_ascii_whitespace());
    let (attr_part, is_self_closing) = match trimmed_rest.strip_suffix('/') {
        Some(before) => (before.trim_end_matches(|c: char| c.is_ascii_whitespace()), true),
        None => (trimmed_rest, false),
    };
    // Avoid swallowing math/prose comparisons such as `x<y and y>z` that contain multiple
    // whitespace-separated bare words with no `=` attribute assignment.
    if !attr_part.is_empty()
        && !attr_part.contains('=')
        && attr_part.split_ascii_whitespace().nth(1).is_some()
    {
        return None;
    }

    Some(InlineTagMeta {
        name,
        is_closing: false,
        is_self_closing,
    })
}

fn find_closing_raw_text_tag(input: &str, start: usize, tag_name: &str) -> usize {
    let bytes = input.as_bytes();
    let name_bytes = tag_name.as_bytes();
    let mut i = start;
    while i + 2 + name_bytes.len() <= bytes.len() {
        if bytes[i] == b'<' && bytes[i + 1] == b'/' {
            let name_start = i + 2;
            let name_end = name_start + name_bytes.len();
            if bytes[name_start..name_end].eq_ignore_ascii_case(name_bytes) {
                let mut j = name_end;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'>' {
                    return j + 1;
                }
            }
        }
        i += 1;
    }
    input.len()
}

fn for_each_markup_segment<'a>(input: &'a str, mut emit: impl FnMut(MarkupSegment<'a>)) {
    let bytes = input.as_bytes();
    if !bytes.contains(&b'<') {
        if !input.is_empty() {
            emit(MarkupSegment::Text(input));
        }
        return;
    }

    let mut i = 0usize;
    let mut text_start = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            // Pre-check that the character after optional single '/' is ASCII alphabetic before
            // scanning for '>' so inputs like `"<<<<<...>"` stay strictly O(N).
            let after_opt_slash = bytes
                .get(i + 1)
                .map(|&b| if b == b'/' { i + 2 } else { i + 1 })
                .unwrap_or(bytes.len());
            let maybe_tag_start = bytes
                .get(after_opt_slash)
                .is_some_and(|b| b.is_ascii_alphabetic());
            if maybe_tag_start {
                if let Some(rel_end) = input[i + 1..].find('>') {
                    let tag_end = i + 1 + rel_end + 1;
                    let candidate = &input[i..tag_end];
                    if let Some(meta) = parse_inline_tag_meta(candidate) {
                        if i > text_start {
                            emit(MarkupSegment::Text(&input[text_start..i]));
                        }
                        if !meta.is_closing
                            && !meta.is_self_closing
                            && (meta.name.eq_ignore_ascii_case("script")
                                || meta.name.eq_ignore_ascii_case("style"))
                        {
                            let raw_end = find_closing_raw_text_tag(input, tag_end, meta.name);
                            emit(MarkupSegment::Tag(&input[i..raw_end]));
                            i = raw_end;
                            text_start = i;
                            continue;
                        }
                        emit(MarkupSegment::Tag(candidate));
                        i = tag_end;
                        text_start = i;
                        continue;
                    }
                } else {
                    // No closing '>' remains anywhere in the input: consume the rest in O(N).
                    break;
                }
            }
        }
        i += 1;
    }

    if text_start < input.len() {
        emit(MarkupSegment::Text(&input[text_start..]));
    }
}

#[cfg(test)]
fn split_inline_markup(input: &str) -> Vec<MarkupSegment<'_>> {
    let mut segments = Vec::new();
    for_each_markup_segment(input, |seg| segments.push(seg));
    segments
}

#[derive(Debug, Clone, Copy)]
struct TokenSpan {
    start: usize,
    end: usize,
    is_word: bool,
}

#[inline]
fn starts_with_url_scheme_ci(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://"))
        || (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"http://"))
        || (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"mailto:"))
}

fn tokenize_text_preserving_punctuation_into(text: &str, tokens: &mut Vec<TokenSpan>) {
    tokens.clear();
    let mut chars = text.char_indices().peekable();

    while let Some(&(start, ch)) = chars.peek() {
        // Keep URLs / placeholders / numbers completely verbatim as Literal tokens
        let rest = &text[start..];
        if starts_with_url_scheme_ci(rest) {
            let mut end = start;
            while let Some(&(idx, c)) = chars.peek() {
                if c.is_whitespace() || matches!(c, ')' | ']' | '"' | '\'') {
                    break;
                }
                end = idx + c.len_utf8();
                chars.next();
            }
            tokens.push(TokenSpan {
                start,
                end,
                is_word: false,
            });
            continue;
        }

        // Preserve `{0}` / `{{var}}` / `{{ var }}` placeholders verbatim
        if ch == '{' {
            if let Some(close_rel) = rest.strip_prefix("{{").and_then(|s| s.find("}}")) {
                let inner = &rest[2..2 + close_rel];
                if !inner.contains('\n')
                    && !inner.contains('\r')
                    && !inner.contains('{')
                    && inner.len() <= 128
                {
                    let target_end = start + 2 + close_rel + 2;
                    while let Some(&(idx, _)) = chars.peek() {
                        if idx >= target_end {
                            break;
                        }
                        chars.next();
                    }
                    tokens.push(TokenSpan {
                        start,
                        end: target_end,
                        is_word: false,
                    });
                    continue;
                }
            }
            let mut end = start;
            while let Some(&(idx, c)) = chars.peek() {
                end = idx + c.len_utf8();
                chars.next();
                if c == '}' {
                    if let Some(&(idx2, c2)) = chars.peek() {
                        if c2 == '}' {
                            chars.next();
                            end = idx2 + c2.len_utf8();
                        }
                    }
                    break;
                }
                if c.is_whitespace() {
                    break;
                }
            }
            tokens.push(TokenSpan {
                start,
                end,
                is_word: false,
            });
            continue;
        }

        // Preserve printf-style `%s`, `%d`, `%.2f`
        if ch == '%' {
            let mut end = start + ch.len_utf8();
            chars.next();
            while let Some(&(idx, c)) = chars.peek() {
                if c.is_ascii_alphanumeric() || c == '.' {
                    end = idx + c.len_utf8();
                    chars.next();
                } else {
                    break;
                }
            }
            tokens.push(TokenSpan {
                start,
                end,
                is_word: false,
            });
            continue;
        }

        if ch.is_alphabetic() {
            let mut end = start;
            while let Some(&(idx, c)) = chars.peek() {
                if c.is_alphabetic()
                    || c == '\''
                    || c == '’'
                    || (c == '-'
                        && text[idx + 1..]
                            .chars()
                            .next()
                            .is_some_and(|next_c| next_c.is_alphabetic()))
                {
                    end = idx + c.len_utf8();
                    chars.next();
                } else {
                    break;
                }
            }
            let slice = &text[start..end];
            // Strip trailing apostrophe back to literal if word ended with one
            let trimmed = slice.trim_end_matches(['\'', '’']);
            let trimmed_end = start + trimmed.len();
            if trimmed_end > start {
                tokens.push(TokenSpan {
                    start,
                    end: trimmed_end,
                    is_word: true,
                });
                if trimmed_end < end {
                    tokens.push(TokenSpan {
                        start: trimmed_end,
                        end,
                        is_word: false,
                    });
                }
            } else {
                tokens.push(TokenSpan {
                    start,
                    end,
                    is_word: false,
                });
            }
        } else {
            let mut end = start;
            while let Some(&(idx, c)) = chars.peek() {
                if c.is_alphabetic() || c == '{' || c == '%' {
                    break;
                }
                end = idx + c.len_utf8();
                chars.next();
            }
            tokens.push(TokenSpan {
                start,
                end,
                is_word: false,
            });
        }
    }
}

fn translate_node_preserving_markup_into(
    node: &str,
    ctx: &TranslateCtx<'_>,
    scratch: &mut TranslateScratch,
    out: &mut String,
) {
    let mut at_sentence_start = true;
    if !node.as_bytes().contains(&b'<') {
        if !node.is_empty() {
            translate_text_segment_into(node, ctx, &mut at_sentence_start, scratch, out);
        }
        return;
    }

    for_each_markup_segment(node, |seg| match seg {
        MarkupSegment::Tag(tag) => out.push_str(tag),
        MarkupSegment::Text(text) => {
            translate_text_segment_into(text, ctx, &mut at_sentence_start, scratch, out);
        }
    });
}

fn push_normalized_word(buf: &mut String, word: &str) {
    for ch in word.chars() {
        if ch == '’' {
            buf.push('\'');
        } else if ch.is_ascii() {
            buf.push(ch.to_ascii_lowercase());
        } else {
            for lc in ch.to_lowercase() {
                buf.push(lc);
            }
        }
    }
}

fn translate_text_segment_into(
    text: &str,
    ctx: &TranslateCtx<'_>,
    at_sentence_start: &mut bool,
    scratch: &mut TranslateScratch,
    out: &mut String,
) {
    let key_buf = &mut scratch.key_buf;
    let tokens = &mut scratch.tokens;
    tokenize_text_preserving_punctuation_into(text, tokens);
    let text_bytes = text.as_bytes();
    let mut orig_words = [""; MAX_PHRASE_WINDOW];
    let mut prefix_lens = [0usize; MAX_PHRASE_WINDOW];
    let mut i = 0usize;

    while i < tokens.len() {
        let tok = tokens[i];
        if !tok.is_word {
            let lit = &text[tok.start..tok.end];
            let resets_sentence = if lit.is_ascii() {
                lit.as_bytes()
                    .iter()
                    .any(|&b| matches!(b, b'.' | b'!' | b'?' | b'\n' | b':'))
            } else {
                lit.chars()
                    .any(|c| matches!(c, '.' | '!' | '?' | '\n' | ':' | '—'))
            };
            if resets_sentence {
                *at_sentence_start = true;
            }
            out.push_str(lit);
            i += 1;
            continue;
        }

        let first_word = &text[tok.start..tok.end];
        key_buf.clear();
        push_normalized_word(key_buf, first_word);
        let first_word_len = key_buf.len();

        // Single HashMap lookup resolves both word/1-word-phrase translation AND whether any
        // multi-word phrase starts with this word.
        let word_entry = ctx.lexicon.entries.get(key_buf.as_str());
        let mut matched_phrase: Option<(usize, &str, usize)> = None;

        if let Some(entry) = word_entry {
            let max_wc = (entry.max_phrase_words as usize).min(MAX_PHRASE_WINDOW);
            if max_wc > 1 {
                orig_words[0] = first_word;
                let mut avail = 1usize;
                let mut next_tok_idx = i + 1;
                while avail < max_wc && next_tok_idx + 1 < tokens.len() {
                    let space_tok = tokens[next_tok_idx];
                    if space_tok.is_word
                        || space_tok.end - space_tok.start != 1
                        || text_bytes[space_tok.start] != b' '
                    {
                        break;
                    }
                    let word_tok = tokens[next_tok_idx + 1];
                    if !word_tok.is_word {
                        break;
                    }
                    orig_words[avail] = &text[word_tok.start..word_tok.end];
                    avail += 1;
                    next_tok_idx += 2;
                }

                if avail >= 2 {
                    let avail_mask = (((1u16 << (avail + 1)) - 1) & !0b11u16) as u8;
                    let valid_mask = entry.phrase_len_mask & avail_mask;
                    if valid_mask != 0 {
                        let highest_wc = (7 - valid_mask.leading_zeros()) as usize;
                        // Incremental normalization of words 2..=highest_wc (each normalized once)
                        prefix_lens[0] = first_word_len;
                        for w_idx in 1..highest_wc {
                            key_buf.push(' ');
                            push_normalized_word(key_buf, orig_words[w_idx]);
                            prefix_lens[w_idx] = key_buf.len();
                        }
                        for wc in (2..=highest_wc).rev() {
                            if (valid_mask & (1u8 << wc)) == 0 {
                                continue;
                            }
                            if let Some(translated) =
                                ctx.lexicon.phrases.get(&key_buf[..prefix_lens[wc - 1]])
                            {
                                matched_phrase = Some((i + wc * 2 - 1, translated.as_ref(), wc));
                                break;
                            }
                        }
                    }
                }
            }
        }

        if let Some((next_idx, translated, word_count)) = matched_phrase {
            push_phrase_cased(out, &orig_words[..word_count], translated);
            *at_sentence_start = false;
            i = next_idx;
            continue;
        }

        // Single-word translation (including French elisions like `l'utilisateur`, `d'accord`)
        translate_single_word_resolved_into(
            first_word,
            &key_buf[..first_word_len],
            word_entry,
            ctx,
            *at_sentence_start,
            out,
        );
        *at_sentence_start = false;
        i += 1;
    }
}

fn translate_single_word_resolved_into(
    word: &str,
    norm_word: &str,
    word_entry: Option<&LexiconWordEntry>,
    ctx: &TranslateCtx<'_>,
    at_sentence_start: bool,
    out: &mut String,
) {
    let suppress_mid_sentence_title =
        ctx.src_lang == "de" && ctx.dst_lang != "de" && !at_sentence_start;
    if let Some(direct) = word_entry.and_then(|e| {
        e.word_translation
            .as_deref()
            .or(e.single_phrase_translation.as_deref())
    }) {
        push_word_cased(out, word, direct, suppress_mid_sentence_title);
        return;
    }

    // Handle French elisions (l', d', qu', n', c', j', s') cleanly without injecting English
    // into non-English target languages: translate the full prefix via `lexicon.entries` first,
    // and only fall back to literal English defaults when `dst_lang == "en"`.
    if ctx.src_lang == "fr" {
        if let Some((prefix, stem)) = norm_word.split_once('\'') {
            let elision_spec = match prefix {
                "l" => Some(("le", "the")),
                "d" => Some(("de", "of")),
                "qu" => Some(("que", "that")),
                "n" => Some(("ne", "not")),
                "c" => Some(("ce", "it")),
                "j" => Some(("je", "I")),
                "s" => Some(("si", "if")),
                _ => None,
            };
            if let Some((full_prefix, en_fallback)) = elision_spec {
                let translated_prefix = ctx
                    .lexicon
                    .entries
                    .get(full_prefix)
                    .and_then(|e| e.word_translation.as_deref())
                    .or_else(|| (ctx.dst_lang == "en").then_some(en_fallback));
                if let Some(p_tr) = translated_prefix {
                    let stem_tr = ctx
                        .lexicon
                        .entries
                        .get(stem)
                        .and_then(|e| e.word_translation.as_deref())
                        .unwrap_or(stem);
                    push_elision_cased(out, word, p_tr, stem_tr);
                    return;
                }
            }
        }
    }

    // Unknown proper noun / technical term preserved verbatim
    out.push_str(word);
}

#[derive(Clone, Copy)]
enum WordCasing {
    Keep,
    AllUpper,
    CapitalizeFirst,
}

fn classify_word_casing(original: &str, suppress_mid_sentence_title: bool) -> WordCasing {
    let mut alpha_count = 0usize;
    let mut first_upper = false;
    let mut all_upper = true;
    for ch in original.chars() {
        if ch.is_alphabetic() {
            let is_up = ch.is_uppercase();
            if alpha_count == 0 {
                first_upper = is_up;
            }
            if !is_up {
                all_upper = false;
            }
            alpha_count += 1;
        }
    }
    if alpha_count == 0 {
        WordCasing::Keep
    } else if alpha_count > 1 && all_upper {
        WordCasing::AllUpper
    } else if first_upper && !suppress_mid_sentence_title {
        WordCasing::CapitalizeFirst
    } else {
        WordCasing::Keep
    }
}

fn push_uppercased(out: &mut String, s: &str) {
    for ch in s.chars() {
        if ch.is_ascii() {
            out.push(ch.to_ascii_uppercase());
        } else {
            for up in ch.to_uppercase() {
                out.push(up);
            }
        }
    }
}

fn push_capitalized_first(out: &mut String, s: &str) {
    let mut chars = s.chars();
    if let Some(first) = chars.next() {
        if first.is_ascii() {
            out.push(first.to_ascii_uppercase());
        } else {
            for up in first.to_uppercase() {
                out.push(up);
            }
        }
        out.push_str(chars.as_str());
    }
}

fn push_word_cased(
    out: &mut String,
    original: &str,
    translated: &str,
    suppress_mid_sentence_title: bool,
) {
    match classify_word_casing(original, suppress_mid_sentence_title) {
        WordCasing::AllUpper => push_uppercased(out, translated),
        WordCasing::CapitalizeFirst => push_capitalized_first(out, translated),
        WordCasing::Keep => out.push_str(translated),
    }
}

fn push_elision_cased(out: &mut String, original: &str, p_tr: &str, stem_tr: &str) {
    match classify_word_casing(original, false) {
        WordCasing::AllUpper => {
            push_uppercased(out, p_tr);
            out.push(' ');
            push_uppercased(out, stem_tr);
        }
        WordCasing::CapitalizeFirst => {
            push_capitalized_first(out, p_tr);
            out.push(' ');
            out.push_str(stem_tr);
        }
        WordCasing::Keep => {
            out.push_str(p_tr);
            out.push(' ');
            out.push_str(stem_tr);
        }
    }
}

fn push_phrase_cased(out: &mut String, orig_words: &[&str], translated: &str) {
    let all_upper = orig_words.iter().all(|w| {
        let mut has_alpha = false;
        let mut all_up = true;
        for ch in w.chars() {
            if ch.is_alphabetic() {
                has_alpha = true;
                if !ch.is_uppercase() {
                    all_up = false;
                    break;
                }
            }
        }
        has_alpha && all_up
    });
    if all_upper {
        push_uppercased(out, translated);
        return;
    }
    if let Some(first) = orig_words.first() {
        if first
            .chars()
            .find(|c| c.is_alphabetic())
            .is_some_and(|c| c.is_uppercase())
        {
            push_capitalized_first(out, translated);
            return;
        }
    }
    out.push_str(translated);
}

fn normalize_lang(lang: &str) -> String {
    lang.trim().to_ascii_lowercase()
}

fn normalize_lang_cow(lang: &str) -> Cow<'_, str> {
    let trimmed = lang.trim();
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

fn normalize_host_cow(host: &str) -> Cow<'_, str> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Cow::Borrowed("");
    }
    let needs_slow_path = trimmed.ends_with('.')
        || trimmed.bytes().any(|b| {
            b.is_ascii_uppercase()
                || matches!(b, b'/' | b'?' | b'#' | b'\\' | b'@' | b'[' | b':')
        });
    if !needs_slow_path {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(normalize_host(trimmed))
    }
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    let without_scheme = if let Some(rest) = trimmed.strip_prefix("https://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else if let Some((scheme, rest)) = trimmed.split_once("://") {
        let valid_scheme = !scheme.is_empty()
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if valid_scheme {
            rest
        } else {
            trimmed.as_str()
        }
    } else {
        trimmed.as_str()
    };

    let authority = without_scheme
        .split(['/', '?', '#', '\\'])
        .next()
        .unwrap_or("");
    if authority.is_empty() {
        return String::new();
    }

    let host_port = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };

    if let Some(after_lb) = host_port.strip_prefix('[') {
        let Some((v6_inner, _after_rb)) = after_lb.split_once(']') else {
            return String::new();
        };
        if v6_inner.is_empty() {
            return String::new();
        }
        let canonical = v6_inner
            .parse::<std::net::Ipv6Addr>()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| v6_inner.to_string());
        return format!("[{canonical}]");
    }

    if let Ok(addr) = host_port.parse::<std::net::Ipv6Addr>() {
        return format!("[{addr}]");
    }

    host_port
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_string()
}

fn normalize_word_cow(word: &'static str) -> Cow<'static, str> {
    if word
        .bytes()
        .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
    {
        Cow::Borrowed(word)
    } else {
        let mut out = String::with_capacity(word.len());
        push_normalized_word(&mut out, word);
        Cow::Owned(out)
    }
}

fn normalize_phrase_key_cow(phrase: &'static str) -> Cow<'static, str> {
    let needs_norm = phrase.starts_with(char::is_whitespace)
        || phrase.ends_with(char::is_whitespace)
        || phrase.contains("  ")
        || phrase.bytes().any(|b| !b.is_ascii() || b.is_ascii_uppercase() || (b.is_ascii_whitespace() && b != b' '));
    if !needs_norm {
        Cow::Borrowed(phrase)
    } else {
        Cow::Owned(normalize_phrase_key(phrase))
    }
}

fn normalize_phrase_key(phrase: &str) -> String {
    let mut out = String::with_capacity(phrase.len());
    for (idx, word) in phrase.split_whitespace().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        push_normalized_word(&mut out, word);
    }
    out
}

fn validate_lang_code(code: &str) -> Result<(), TranslateError> {
    if code.len() < 2
        || code.len() > 8
        || !code
            .chars()
            .all(|c| c.is_ascii_lowercase() || c == '-')
        || code.starts_with('-')
        || code.ends_with('-')
        || code.contains("--")
    {
        return Err(TranslateError::InvalidLanguageCode(code.to_string()));
    }
    Ok(())
}

fn builtin_fr_en() -> LexiconPair {
    LexiconPair::from_slices(
        &[
            ("bonjour le monde", "hello world"),
            ("s'il vous plaît", "please"),
            ("merci beaucoup", "thank you very much"),
            ("comment allez-vous", "how are you"),
            ("vie privée", "privacy"),
            ("navigation privée", "private browsing"),
            ("mot de passe", "password"),
            ("mots de passe", "passwords"),
            ("nouvel onglet", "new tab"),
            ("hors ligne", "offline"),
            ("en ligne", "online"),
            ("sans compte", "without an account"),
            ("mise à jour", "update"),
            ("traduire cette page", "translate this page"),
            ("mode sombre", "dark mode"),
            ("mode clair", "light mode"),
            ("tout sélectionner", "select all"),
            ("enregistrer sous", "save as"),
            ("ouvrir le lien", "open link"),
            ("copier le lien", "copy link"),
            ("ce navigateur", "this browser"),
        ],
        &[
            ("bonjour", "hello"),
            ("bonsoir", "good evening"),
            ("salut", "hi"),
            ("merci", "thank you"),
            ("oui", "yes"),
            ("non", "no"),
            ("le", "the"),
            ("la", "the"),
            ("les", "the"),
            ("un", "a"),
            ("une", "a"),
            ("des", "some"),
            ("du", "of the"),
            ("de", "of"),
            ("et", "and"),
            ("ou", "or"),
            ("mais", "but"),
            ("avec", "with"),
            ("sans", "without"),
            ("pour", "for"),
            ("dans", "in"),
            ("sur", "on"),
            ("par", "by"),
            ("ce", "this"),
            ("cet", "this"),
            ("cette", "this"),
            ("ces", "these"),
            ("votre", "your"),
            ("vos", "your"),
            ("notre", "our"),
            ("mon", "my"),
            ("ma", "my"),
            ("est", "is"),
            ("sont", "are"),
            ("être", "be"),
            ("avoir", "have"),
            ("protège", "protects"),
            ("protéger", "protect"),
            ("fonctionne", "works"),
            ("entièrement", "completely"),
            ("toujours", "always"),
            ("jamais", "never"),
            ("rapidement", "quickly"),
            ("rapide", "fast"),
            ("sécurisé", "secure"),
            ("sécurité", "security"),
            ("localement", "locally"),
            ("local", "local"),
            ("navigateur", "browser"),
            ("paramètres", "settings"),
            ("favoris", "bookmarks"),
            ("historique", "history"),
            ("téléchargements", "downloads"),
            ("onglet", "tab"),
            ("onglets", "tabs"),
            ("fenêtre", "window"),
            ("page", "page"),
            ("site", "site"),
            ("recherche", "search"),
            ("rechercher", "search"),
            ("données", "data"),
            ("fichier", "file"),
            ("fichiers", "files"),
            ("dossier", "folder"),
            ("clé", "key"),
            ("clés", "keys"),
            ("synchronisation", "synchronization"),
            ("traduction", "translation"),
            ("traduire", "translate"),
            ("langue", "language"),
            ("langues", "languages"),
            ("réseau", "network"),
            ("appareil", "device"),
            ("appareils", "devices"),
            ("monde", "world"),
            ("utilisateur", "user"),
            ("bienvenue", "welcome"),
            ("fermer", "close"),
            ("ouvrir", "open"),
            ("enregistrer", "save"),
            ("supprimer", "delete"),
            ("annuler", "cancel"),
            ("confirmer", "confirm"),
            ("activer", "enable"),
            ("désactiver", "disable"),
            ("aucun", "no"),
            ("aucune", "no"),
            ("tout", "all"),
            ("tous", "all"),
            ("toutes", "all"),
            ("plus", "more"),
            ("moins", "less"),
            ("très", "very"),
            ("bien", "well"),
            ("nouveau", "new"),
            ("nouvelle", "new"),
            ("ici", "here"),
            ("maintenant", "now"),
            ("aujourd'hui", "today"),
            ("chiffré", "encrypted"),
            ("chiffrée", "encrypted"),
            ("chiffrés", "encrypted"),
        ],
    )
}

fn builtin_en_fr() -> LexiconPair {
    LexiconPair::from_slices(
        &[
            ("hello world", "bonjour le monde"),
            ("thank you very much", "merci beaucoup"),
            ("thank you", "merci"),
            ("how are you", "comment allez-vous"),
            ("private browsing", "navigation privée"),
            ("new tab", "nouvel onglet"),
            ("dark mode", "mode sombre"),
            ("light mode", "mode clair"),
            ("translate this page", "traduire cette page"),
            ("open link", "ouvrir le lien"),
            ("copy link", "copier le lien"),
            ("save as", "enregistrer sous"),
            ("select all", "tout sélectionner"),
            ("this browser", "ce navigateur"),
        ],
        &[
            ("hello", "bonjour"),
            ("hi", "salut"),
            ("please", "s'il vous plaît"),
            ("thanks", "merci"),
            ("yes", "oui"),
            ("no", "non"),
            ("the", "le"),
            ("a", "un"),
            ("an", "un"),
            ("and", "et"),
            ("or", "ou"),
            ("but", "mais"),
            ("with", "avec"),
            ("without", "sans"),
            ("for", "pour"),
            ("in", "dans"),
            ("on", "sur"),
            ("of", "de"),
            ("to", "à"),
            ("this", "ce"),
            ("these", "ces"),
            ("your", "votre"),
            ("our", "notre"),
            ("my", "mon"),
            ("is", "est"),
            ("are", "sont"),
            ("protects", "protège"),
            ("protect", "protéger"),
            ("works", "fonctionne"),
            ("completely", "entièrement"),
            ("offline", "hors ligne"),
            ("online", "en ligne"),
            ("always", "toujours"),
            ("never", "jamais"),
            ("fast", "rapide"),
            ("quickly", "rapidement"),
            ("secure", "sécurisé"),
            ("security", "sécurité"),
            ("privacy", "vie privée"),
            ("locally", "localement"),
            ("local", "local"),
            ("browser", "navigateur"),
            ("settings", "paramètres"),
            ("bookmarks", "favoris"),
            ("history", "historique"),
            ("downloads", "téléchargements"),
            ("password", "mot de passe"),
            ("passwords", "mots de passe"),
            ("tab", "onglet"),
            ("tabs", "onglets"),
            ("window", "fenêtre"),
            ("page", "page"),
            ("site", "site"),
            ("search", "recherche"),
            ("data", "données"),
            ("file", "fichier"),
            ("files", "fichiers"),
            ("folder", "dossier"),
            ("key", "clé"),
            ("keys", "clés"),
            ("synchronization", "synchronisation"),
            ("translation", "traduction"),
            ("translate", "traduire"),
            ("language", "langue"),
            ("languages", "langues"),
            ("network", "réseau"),
            ("device", "appareil"),
            ("devices", "appareils"),
            ("world", "monde"),
            ("user", "utilisateur"),
            ("welcome", "bienvenue"),
            ("close", "fermer"),
            ("open", "ouvrir"),
            ("save", "enregistrer"),
            ("delete", "supprimer"),
            ("cancel", "annuler"),
            ("confirm", "confirmer"),
            ("enable", "activer"),
            ("disable", "désactiver"),
            ("all", "tous"),
            ("more", "plus"),
            ("less", "moins"),
            ("very", "très"),
            ("new", "nouveau"),
            ("here", "ici"),
            ("now", "maintenant"),
            ("today", "aujourd'hui"),
            ("encrypted", "chiffré"),
            ("update", "mise à jour"),
        ],
    )
}

fn builtin_es_en() -> LexiconPair {
    LexiconPair::from_slices(
        &[
            ("hola mundo", "hello world"),
            ("muchas gracias", "thank you very much"),
            ("por favor", "please"),
            ("sin conexión", "offline"),
            ("nueva pestaña", "new tab"),
            ("modo oscuro", "dark mode"),
            ("traducir esta página", "translate this page"),
            ("este navegador", "this browser"),
        ],
        &[
            ("hola", "hello"),
            ("gracias", "thank you"),
            ("sí", "yes"),
            ("no", "no"),
            ("el", "the"),
            ("la", "the"),
            ("los", "the"),
            ("las", "the"),
            ("un", "a"),
            ("una", "a"),
            ("y", "and"),
            ("o", "or"),
            ("pero", "but"),
            ("con", "with"),
            ("sin", "without"),
            ("para", "for"),
            ("en", "in"),
            ("de", "of"),
            ("este", "this"),
            ("esta", "this"),
            ("tu", "your"),
            ("su", "your"),
            ("es", "is"),
            ("son", "are"),
            ("protege", "protects"),
            ("funciona", "works"),
            ("completamente", "completely"),
            ("siempre", "always"),
            ("nunca", "never"),
            ("rápido", "fast"),
            ("seguro", "secure"),
            ("seguridad", "security"),
            ("privacidad", "privacy"),
            ("navegador", "browser"),
            ("configuración", "settings"),
            ("configuraciones", "settings"),
            ("marcadores", "bookmarks"),
            ("historial", "history"),
            ("descargas", "downloads"),
            ("contraseña", "password"),
            ("pestaña", "tab"),
            ("ventana", "window"),
            ("página", "page"),
            ("buscar", "search"),
            ("datos", "data"),
            ("archivo", "file"),
            ("carpeta", "folder"),
            ("traducción", "translation"),
            ("traducir", "translate"),
            ("idioma", "language"),
            ("mundo", "world"),
            ("bienvenido", "welcome"),
            ("cerrar", "close"),
            ("abrir", "open"),
            ("guardar", "save"),
            ("eliminar", "delete"),
            ("cifrado", "encrypted"),
        ],
    )
}

fn builtin_en_es() -> LexiconPair {
    LexiconPair::from_slices(
        &[
            ("hello world", "hola mundo"),
            ("thank you very much", "muchas gracias"),
            ("thank you", "gracias"),
            ("new tab", "nueva pestaña"),
            ("dark mode", "modo oscuro"),
            ("translate this page", "traducir esta página"),
            ("this browser", "este navegador"),
        ],
        &[
            ("hello", "hola"),
            ("please", "por favor"),
            ("yes", "sí"),
            ("no", "no"),
            ("the", "el"),
            ("a", "un"),
            ("and", "y"),
            ("or", "o"),
            ("but", "pero"),
            ("with", "con"),
            ("without", "sin"),
            ("for", "para"),
            ("in", "en"),
            ("of", "de"),
            ("this", "este"),
            ("your", "tu"),
            ("is", "es"),
            ("are", "son"),
            ("protects", "protege"),
            ("works", "funciona"),
            ("completely", "completamente"),
            ("offline", "sin conexión"),
            ("always", "siempre"),
            ("never", "nunca"),
            ("fast", "rápido"),
            ("secure", "seguro"),
            ("security", "seguridad"),
            ("privacy", "privacidad"),
            ("browser", "navegador"),
            ("settings", "configuración"),
            ("bookmarks", "marcadores"),
            ("history", "historial"),
            ("downloads", "descargas"),
            ("password", "contraseña"),
            ("tab", "pestaña"),
            ("window", "ventana"),
            ("page", "página"),
            ("search", "buscar"),
            ("data", "datos"),
            ("file", "archivo"),
            ("folder", "carpeta"),
            ("translation", "traducción"),
            ("translate", "traducir"),
            ("language", "idioma"),
            ("world", "mundo"),
            ("welcome", "bienvenido"),
            ("close", "cerrar"),
            ("open", "abrir"),
            ("save", "guardar"),
            ("delete", "eliminar"),
            ("encrypted", "cifrado"),
        ],
    )
}

fn builtin_de_en() -> LexiconPair {
    LexiconPair::from_slices(
        &[
            ("hallo welt", "hello world"),
            ("vielen dank", "thank you very much"),
            ("neuer tab", "new tab"),
            ("dunkler modus", "dark mode"),
            ("diese seite übersetzen", "translate this page"),
            ("dieser browser", "this browser"),
        ],
        &[
            ("hallo", "hello"),
            ("danke", "thank you"),
            ("bitte", "please"),
            ("ja", "yes"),
            ("nein", "no"),
            ("der", "the"),
            ("die", "the"),
            ("das", "the"),
            ("ein", "a"),
            ("eine", "a"),
            ("und", "and"),
            ("oder", "or"),
            ("aber", "but"),
            ("mit", "with"),
            ("ohne", "without"),
            ("für", "for"),
            ("in", "in"),
            ("von", "of"),
            ("dieser", "this"),
            ("diese", "this"),
            ("ihre", "your"),
            ("ist", "is"),
            ("sind", "are"),
            ("schützt", "protects"),
            ("funktioniert", "works"),
            ("vollständig", "completely"),
            ("offline", "offline"),
            ("immer", "always"),
            ("niemals", "never"),
            ("schnell", "fast"),
            ("sicher", "secure"),
            ("sicherheit", "security"),
            ("datenschutz", "privacy"),
            ("privatsphäre", "privacy"),
            ("lokal", "locally"),
            ("browser", "browser"),
            ("einstellungen", "settings"),
            ("lesezeichen", "bookmarks"),
            ("verlauf", "history"),
            ("passwort", "password"),
            ("fenster", "window"),
            ("seite", "page"),
            ("suche", "search"),
            ("daten", "data"),
            ("datei", "file"),
            ("ordner", "folder"),
            ("übersetzung", "translation"),
            ("übersetzen", "translate"),
            ("sprache", "language"),
            ("welt", "world"),
            ("willkommen", "welcome"),
            ("schließen", "close"),
            ("öffnen", "open"),
            ("speichern", "save"),
            ("löschen", "delete"),
            ("verschlüsselt", "encrypted"),
        ],
    )
}

fn builtin_en_de() -> LexiconPair {
    LexiconPair::from_slices(
        &[
            ("hello world", "hallo Welt"),
            ("thank you very much", "vielen Dank"),
            ("thank you", "danke"),
            ("new tab", "neuer Tab"),
            ("dark mode", "dunkler Modus"),
            ("translate this page", "diese Seite übersetzen"),
            ("this browser", "dieser Browser"),
        ],
        &[
            ("hello", "hallo"),
            ("please", "bitte"),
            ("yes", "ja"),
            ("no", "nein"),
            ("the", "die"),
            ("a", "ein"),
            ("and", "und"),
            ("or", "oder"),
            ("but", "aber"),
            ("with", "mit"),
            ("without", "ohne"),
            ("for", "für"),
            ("in", "in"),
            ("of", "von"),
            ("this", "dieser"),
            ("your", "ihre"),
            ("is", "ist"),
            ("are", "sind"),
            ("protects", "schützt"),
            ("works", "funktioniert"),
            ("completely", "vollständig"),
            ("offline", "offline"),
            ("always", "immer"),
            ("never", "niemals"),
            ("fast", "schnell"),
            ("secure", "sicher"),
            ("security", "sicherheit"),
            ("privacy", "datenschutz"),
            ("locally", "lokal"),
            ("browser", "browser"),
            ("settings", "einstellungen"),
            ("bookmarks", "lesezeichen"),
            ("history", "verlauf"),
            ("password", "passwort"),
            ("window", "fenster"),
            ("page", "seite"),
            ("search", "suche"),
            ("data", "daten"),
            ("file", "datei"),
            ("folder", "ordner"),
            ("translation", "übersetzung"),
            ("translate", "übersetzen"),
            ("language", "sprache"),
            ("world", "welt"),
            ("welcome", "willkommen"),
            ("close", "schließen"),
            ("open", "öffnen"),
            ("save", "speichern"),
            ("delete", "löschen"),
            ("encrypted", "verschlüsselt"),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_root(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "singularity_translate_engine_{label}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn split_inline_markup_handles_unclosed_angle_brackets_in_linear_time() {
        let unclosed_tags = "<a".repeat(25_000);
        let segs = split_inline_markup(&unclosed_tags);
        assert_eq!(segs.len(), 1);
        assert!(matches!(segs[0], MarkupSegment::Text(t) if t.len() == 50_000));

        let repeated_lt_then_gt = format!("{}>", "<".repeat(25_000));
        let segs2 = split_inline_markup(&repeated_lt_then_gt);
        assert_eq!(segs2.len(), 1);
        assert!(matches!(segs2[0], MarkupSegment::Text(t) if t.len() == 25_001));

        let mixed = "Bonjour <b>monde</b> <unclosed <still unclosed";
        let segs3 = split_inline_markup(mixed);
        assert_eq!(segs3.len(), 5);
        assert!(matches!(segs3[1], MarkupSegment::Tag("<b>")));
        assert!(matches!(segs3[3], MarkupSegment::Tag("</b>")));
        assert!(matches!(segs3[4], MarkupSegment::Text(" <unclosed <still unclosed")));
    }

    #[test]
    fn load_verified_packs_skips_corrupted_and_oversized_packs_individually() {
        let root = unique_temp_root("skip_bad");
        let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let trusted_pub = hex::encode(signing_key.verifying_key().as_bytes());
        let untrusted_key = SigningKey::from_bytes(&[0x99u8; 32]);

        let mut words = BTreeMap::new();
        words.insert("ciao".to_string(), "hello".to_string());
        let valid_table = LocalTranslationTable {
            source_lang: "it".to_string(),
            target_lang: "en".to_string(),
            phrases: BTreeMap::new(),
            words,
        };
        let valid_payload = serde_json::to_vec(&valid_table).unwrap();
        let valid_pack = OfflineLanguagePack::create_signed(
            "it",
            "en",
            "1.0.0",
            &valid_payload,
            &signing_key,
        )
        .unwrap();

        // Install a valid pack first
        let mut installer = OfflineTranslationEngine::default();
        installer
            .install_and_load_verified_pack(&root, valid_pack, &valid_payload, &trusted_pub)
            .unwrap();

        let dir = OfflineLanguagePack::models_translate_dir(&root);

        // Drop a corrupted JSON manifest
        fs::write(dir.join("00-corrupt.pack.json"), b"{not valid json").unwrap();

        // Drop an untrusted signed pack
        let mut bad_words = BTreeMap::new();
        bad_words.insert("ola".to_string(), "hi".to_string());
        let bad_table = LocalTranslationTable {
            source_lang: "pt".to_string(),
            target_lang: "en".to_string(),
            phrases: BTreeMap::new(),
            words: bad_words,
        };
        let bad_payload = serde_json::to_vec(&bad_table).unwrap();
        let bad_pack = OfflineLanguagePack::create_signed(
            "pt",
            "en",
            "1.0.0",
            &bad_payload,
            &untrusted_key,
        )
        .unwrap();
        fs::write(dir.join("pt-en.json"), &bad_payload).unwrap();
        fs::write(
            dir.join("pt-en.pack.json"),
            serde_json::to_vec(&bad_pack).unwrap(),
        )
        .unwrap();

        // Drop an oversized manifest (> 1 MiB)
        fs::write(
            dir.join("zz-oversized.pack.json"),
            vec![b' '; (MAX_PACK_MANIFEST_BYTES as usize) + 64],
        )
        .unwrap();

        let mut reloaded = OfflineTranslationEngine::default();
        let count = reloaded
            .load_verified_packs_from_disk(&root, &trusted_pub)
            .expect("must skip invalid packs and load valid ones");
        assert_eq!(count, 1);
        assert_eq!(reloaded.translate_text("it", "en", "ciao").unwrap(), "hello");
        assert!(reloaded.translate_text("pt", "en", "ola").is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pack_signing_bytes_distinguish_hyphenated_language_codes_and_validate_payload_before_write() {
        let m1 = canonical_pack_signing_bytes("zh-cn", "en", "1.0.0", 42, "abcd").unwrap();
        let m2 = canonical_pack_signing_bytes("zh", "cn-en", "1.0.0", 42, "abcd").unwrap();
        assert_ne!(m1, m2);
        assert!(canonical_pack_signing_bytes("en", "fr", "1.0\0evil", 42, "abcd").is_err());
        assert!(canonical_pack_signing_bytes("en\0", "fr", "1.0.0", 42, "abcd").is_err());

        let root = unique_temp_root("validate_before_write");
        let signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
        let trusted_pub = hex::encode(signing_key.verifying_key().as_bytes());

        // 1. Signed invalid JSON must NOT be written to disk
        let bad_json = b"{not valid json}";
        let bad_pack =
            OfflineLanguagePack::create_signed("it", "en", "1.0.0", bad_json, &signing_key)
                .unwrap();
        assert!(matches!(
            bad_pack.install_verified(&root, bad_json, &trusted_pub),
            Err(TranslateError::InvalidPackJson(_))
        ));
        assert!(!bad_pack.payload_path(&root).unwrap().exists());

        // 2. Signed valid JSON whose table language pair mismatches manifest must NOT be written
        let mismatched_table = LocalTranslationTable {
            source_lang: "fr".to_string(),
            target_lang: "de".to_string(),
            phrases: BTreeMap::new(),
            words: BTreeMap::new(),
        };
        let mismatched_bytes = serde_json::to_vec(&mismatched_table).unwrap();
        let mismatched_pack = OfflineLanguagePack::create_signed(
            "it",
            "en",
            "1.0.0",
            &mismatched_bytes,
            &signing_key,
        )
        .unwrap();
        assert!(matches!(
            mismatched_pack.install_verified(&root, &mismatched_bytes, &trusted_pub),
            Err(TranslateError::InvalidPackJson(_))
        ));
        assert!(!mismatched_pack.payload_path(&root).unwrap().exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn normalize_host_blocks_never_translate_sites_bypasses() {
        assert_eq!(normalize_host("HTTPS://bank.example/login"), "bank.example");
        assert_eq!(
            normalize_host("https://user:pass@bank.example:8443/path?x=1#top"),
            "bank.example"
        );
        assert_eq!(
            normalize_host("https://a@b@bank.example/"),
            "bank.example"
        );
        assert_eq!(normalize_host("https://[::1]:8080/login"), "[::1]");
        assert_eq!(normalize_host("https://[0:0:0:0:0:0:0:1]:8080"), "[::1]");
        assert_eq!(normalize_host("::1"), "[::1]");

        let mut prefs = TranslationPrefs::default();
        prefs.add_always_translate_lang("fr");
        prefs.add_never_translate_site("bank.example");
        prefs.add_never_translate_site("[::1]");

        assert_eq!(
            prefs.evaluate_page_policy("fr", "HTTPS://bank.example/login"),
            PageTranslationAction::NeverTranslateSite
        );
        assert_eq!(
            prefs.evaluate_page_policy("fr", "https://user:pass@sub.bank.example:8443"),
            PageTranslationAction::NeverTranslateSite
        );
        assert_eq!(
            prefs.evaluate_page_policy("fr", "https://[::1]:8080/secret"),
            PageTranslationAction::NeverTranslateSite
        );
    }

    #[test]
    fn linux_aarch64_o_nofollow_constant_and_no_symlink_write() {
        assert_eq!(O_NOFOLLOW_LINUX_AARCH64, 0x8000);
        assert_eq!(O_NOFOLLOW_LINUX_AARCH64, 0o100000);
        assert_ne!(O_NOFOLLOW_LINUX_AARCH64, 0x10000); // 0x10000 is O_DIRECT on Linux aarch64

        let root = unique_temp_root("o_nofollow_write");
        let target = root.join("pack.json");
        // Unaligned 53-byte write must succeed without EINVAL
        let payload = br#"{"source_lang":"fr","target_lang":"de","words":{"a":1}"#;
        assert_eq!(payload.len(), 54);
        write_regular_file_no_symlink(&target, &payload[..53])
            .expect("unaligned 53-byte write must succeed");
        assert_eq!(fs::read(&target).unwrap(), &payload[..53]);

        #[cfg(unix)]
        {
            let link = root.join("link.json");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(matches!(
                write_regular_file_no_symlink(&link, b"overwrite"),
                Err(TranslateError::InvalidPackJson(_))
            ));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn french_elisions_use_target_lexicon_and_do_not_inject_english_into_non_english_pairs() {
        let mut engine = OfflineTranslationEngine::default();
        let mut words = BTreeMap::new();
        words.insert("le".to_string(), "der".to_string());
        words.insert("utilisateur".to_string(), "benutzer".to_string());
        engine
            .load_table(LocalTranslationTable {
                source_lang: "fr".to_string(),
                target_lang: "de".to_string(),
                phrases: BTreeMap::new(),
                words,
            })
            .expect("load direct fr->de table");

        let translated = engine
            .translate_text("fr", "de", "l'utilisateur")
            .expect("translate fr->de elision");
        assert!(!translated.contains("the"));
        assert_eq!(translated, "der benutzer");

        // Capitalized form preserves casing without English leakage
        assert_eq!(
            engine.translate_text("fr", "de", "L'utilisateur").unwrap(),
            "Der benutzer"
        );

        // Elision whose full prefix is absent from fr->de must NOT fall back to English ("of")
        let untranslated_prefix = engine
            .translate_text("fr", "de", "d'utilisateur")
            .expect("translate fr->de elision without prefix mapping");
        assert!(!untranslated_prefix.contains("of"));
        assert_eq!(untranslated_prefix, "d'utilisateur");

        // Built-in fr->en still translates French elisions cleanly (lexicon + English fallback)
        assert_eq!(
            engine.translate_text("fr", "en", "l'utilisateur").unwrap(),
            "the user"
        );
        assert_eq!(
            engine.translate_text("fr", "en", "d'utilisateur").unwrap(),
            "of user"
        );
        assert_eq!(
            engine.translate_text("fr", "en", "qu'utilisateur").unwrap(),
            "that user"
        );
    }

    #[test]
    fn first_word_index_and_overlapping_multi_word_and_single_word_phrases() {
        let mut engine = OfflineTranslationEngine::default();
        let mut phrases = BTreeMap::new();
        phrases.insert("alpha beta".to_string(), "two words".to_string());
        phrases.insert("alpha beta gamma delta".to_string(), "four words".to_string());
        phrases.insert("solo".to_string(), "only phrase".to_string());
        phrases.insert("collide".to_string(), "from phrase".to_string());
        phrases.insert(
            "one two three four five".to_string(),
            "five words".to_string(),
        );
        // 6-word phrase exceeds MAX_PHRASE_WINDOW (5) and must not corrupt max_phrase_words
        phrases.insert(
            "alpha beta gamma delta epsilon zeta".to_string(),
            "six words ignored".to_string(),
        );

        let mut words = BTreeMap::new();
        words.insert("alpha".to_string(), "one".to_string());
        words.insert("beta".to_string(), "two".to_string());
        words.insert("gamma".to_string(), "three".to_string());
        words.insert("delta".to_string(), "four".to_string());
        words.insert("collide".to_string(), "from word".to_string());
        words.insert("plain".to_string(), "simple".to_string());

        engine
            .load_table(LocalTranslationTable {
                source_lang: "zz".to_string(),
                target_lang: "en".to_string(),
                phrases,
                words,
            })
            .expect("load zz->en");

        let lex = engine.get_lexicon("zz", "en").expect("zz->en lexicon");
        let alpha_entry = lex.entries.get("alpha").expect("alpha indexed");
        assert_eq!(alpha_entry.max_phrase_words, 4);
        assert_eq!(alpha_entry.phrase_len_mask, (1 << 2) | (1 << 4));
        assert_eq!(alpha_entry.word_translation.as_deref(), Some("one"));

        let plain_entry = lex.entries.get("plain").expect("plain indexed");
        assert_eq!(plain_entry.max_phrase_words, 0);
        assert_eq!(plain_entry.phrase_len_mask, 0);

        let solo_entry = lex.entries.get("solo").expect("solo indexed");
        assert_eq!(solo_entry.word_translation, None);
        assert_eq!(
            solo_entry.single_phrase_translation.as_deref(),
            Some("only phrase")
        );

        // Greedy longest match (4 > 2 > 1), 3-word miss falls back to 2-word phrase, 5-word match,
        // 1-word phrase fallback, and word precedence over 1-word phrase.
        assert_eq!(
            engine
                .translate_text(
                    "zz",
                    "en",
                    "Alpha beta gamma delta! Alpha beta gamma. Alpha beta. Alpha. One two three four five. Solo & collide & plain."
                )
                .unwrap(),
            "Four words! Two words three. Two words. One. Five words. Only phrase & from word & simple."
        );
    }

    #[test]
    fn translate_batch_2000_dom_nodes_direct_and_pivot_parity() {
        let engine = OfflineTranslationEngine::default();
        let templates = [
            "Bonjour le monde! Ce navigateur protège votre vie privée (100% hors ligne).",
            "<b>Bonjour le monde</b> — <a href=\"https://singularity.local/fr\">Ouvrir le lien</a>",
            "Merci beaucoup pour votre sécurité et votre mot de passe chiffré.",
            "PARAMÈTRES: <span>Mode sombre</span>, <i>Nouvel onglet</i>, {0} (%s) — 2026",
            "L'utilisateur fonctionne localement, rapidement et toujours sans compte.",
            "Bienvenue sur https://example.org/docs/fr/index.html — tout sélectionner!",
            "Navigation privée avec <code class=\"k\">mise à jour</code> <unclosed <tag",
            "Texte simple sans balise ni expression connue: SingularityBrowser v3.0.8.",
        ];

        let mut nodes = Vec::with_capacity(2_000);
        for i in 0..2_000 {
            let tpl = templates[i % templates.len()];
            if i % 2 == 0 {
                // Plain text fast-path (no '<') vs inline HTML path depending on template
                nodes.push(format!("{tpl} [{i}]"));
            } else {
                nodes.push(format!("Item {i}: {tpl}"));
            }
        }

        // Direct FR -> EN batch must match per-node translate_text 100% across all 2,000 nodes
        let batch_en = engine
            .translate_batch("fr", "en", &nodes)
            .expect("FR->EN 2000-node batch");
        assert_eq!(batch_en.len(), 2_000);
        for (idx, (node, got)) in nodes.iter().zip(batch_en.iter()).enumerate() {
            let single = engine.translate_text("fr", "en", node).unwrap();
            assert_eq!(got, &single, "FR->EN parity mismatch at node {idx}");
        }
        assert!(batch_en[0].starts_with(
            "Hello world! This browser protects your privacy (100% offline). [0]"
        ));
        assert!(batch_en[1].contains(
            "<b>Hello world</b> — <a href=\"https://singularity.local/fr\">Open link</a>"
        ));

        // Pivot FR -> DE batch (reusing mid_buf & TokenSpan scratch) must match per-node 100%
        let batch_de = engine
            .translate_batch("fr", "de", &nodes)
            .expect("FR->DE 2000-node pivot batch");
        assert_eq!(batch_de.len(), 2_000);
        for (idx, (node, got)) in nodes.iter().zip(batch_de.iter()).enumerate() {
            let single = engine.translate_text("fr", "de", node).unwrap();
            assert_eq!(got, &single, "FR->DE pivot parity mismatch at node {idx}");
        }
        assert!(batch_de[0].contains("Hallo Welt!"));
        assert!(batch_de[0].contains("Dieser Browser"));
    }

    #[test]
    fn install_verified_returning_table_parses_once_and_preserves_crypto_and_schema_checks() {
        let root = unique_temp_root("install_ret_table");
        let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
        let trusted_pub = hex::encode(signing_key.verifying_key().as_bytes());
        let untrusted_pub = hex::encode(SigningKey::from_bytes(&[0x88u8; 32]).verifying_key().as_bytes());

        let mut phrases = BTreeMap::new();
        phrases.insert("bom dia mundo".to_string(), "good morning world".to_string());
        phrases.insert("obrigado".to_string(), "thank you".to_string());
        let mut words = BTreeMap::new();
        words.insert("navegador".to_string(), "browser".to_string());
        let table = LocalTranslationTable {
            source_lang: "pt".to_string(),
            target_lang: "en".to_string(),
            phrases,
            words,
        };
        let payload = serde_json::to_vec(&table).unwrap();
        let pack = OfflineLanguagePack::create_signed("pt", "en", "1.2.0", &payload, &signing_key)
            .unwrap();

        // Untrusted key fails without writing files
        assert!(matches!(
            pack.install_verified_returning_table(&root, &payload, &untrusted_pub),
            Err(TranslateError::UntrustedSigner)
        ));
        assert!(!pack.payload_path(&root).unwrap().exists());

        // Verified install returns both path and parsed table directly
        let (path, returned_table) = pack
            .install_verified_returning_table(&root, &payload, &trusted_pub)
            .expect("verified install returning table");
        assert!(path.exists());
        assert!(pack.manifest_path(&root).unwrap().exists());
        assert_eq!(returned_table, table);

        // Engine install_and_load_verified_pack loads phrases (multi + 1-word) and words accurately
        let mut engine = OfflineTranslationEngine::default();
        let saved = engine
            .install_and_load_verified_pack(&root, pack, &payload, &trusted_pub)
            .expect("install and load");
        assert_eq!(saved, path);
        assert_eq!(
            engine
                .translate_text("pt", "en", "Bom dia mundo! Obrigado, navegador.")
                .unwrap(),
            "Good morning world! Thank you, browser."
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn translation_prefs_ignores_blank_langs_and_normalizes_deserialized_sites() {
        let mut prefs = TranslationPrefs::default();
        prefs.add_always_translate_lang("   ");
        prefs.add_never_translate_lang("");
        assert!(prefs.always_translate_langs.is_empty());
        assert!(prefs.never_translate_langs.is_empty());

        // Simulate unnormalized entries loaded directly from hand-edited JSON
        prefs.add_always_translate_lang("fr");
        prefs
            .never_translate_sites
            .insert("HTTPS://Bank.Example./login".to_string());
        assert_eq!(
            prefs.evaluate_page_policy("fr", "https://sub.bank.example/account"),
            PageTranslationAction::NeverTranslateSite
        );
    }

    #[test]
    fn test_utf8_boundaries_case_insensitive_urls_and_custom_translation_provider_chain() {
        let engine = OfflineTranslationEngine::default();
        // Multi-byte UTF-8, emojis, nested {{var}}, unclosed '{', uppercase HTTPS URL
        let tricky = "🔥 <b>Bonjour</b> {{utilisateur}} {non_fermé HTTPS://EXAMPLE.ORG/fr/bonjour 日本語!";
        let res = engine.translate_text("fr", "en", tricky).expect("translate tricky utf8");
        assert!(res.contains("<b>Hello</b>"));
        assert!(res.contains("{{utilisateur}}"));
        assert!(res.contains("HTTPS://EXAMPLE.ORG/fr/bonjour"));
        assert!(res.contains("日本語!"));

        // Reject double-hyphen invalid language code
        assert!(matches!(
            engine.translate_text("en--us", "fr", "hello"),
            Err(TranslateError::InvalidLanguageCode(_))
        ));

        // Custom TranslationProvider plugged ahead of OfflineTranslationEngine in a chain
        struct CustomGlossaryProvider;
        impl TranslationProvider for CustomGlossaryProvider {
            fn provider_id(&self) -> &str {
                "custom-ja-en-glossary"
            }
            fn supported_pairs(&self) -> Vec<(String, String)> {
                vec![("ja".to_string(), "en".to_string())]
            }
            fn translate_text(
                &self,
                src: &str,
                dst: &str,
                text: &str,
            ) -> Result<String, TranslateError> {
                if src == "ja" && dst == "en" {
                    Ok(text.replace("ブラウザ", "Browser"))
                } else {
                    Err(TranslateError::UnsupportedLanguagePair {
                        src: src.to_string(),
                        dst: dst.to_string(),
                    })
                }
            }
        }

        let mut chain = TranslationProviderChain::new();
        chain
            .push_provider(CustomGlossaryProvider)
            .push_provider(OfflineTranslationEngine::default());
        assert_eq!(
            chain.provider_ids(),
            vec!["custom-ja-en-glossary", "singularity-offline-lexicon"]
        );
        assert!(chain.supports_pair("ja", "en"));
        assert!(chain.supports_pair("fr", "de")); // pivot supported by OfflineTranslationEngine
        assert_eq!(
            chain.translate_text("ja", "en", "Singularity ブラウザ").unwrap(),
            "Singularity Browser"
        );
        assert_eq!(
            chain
                .translate_batch("fr", "en", &["Bonjour le monde!".to_string()])
                .unwrap(),
            vec!["Hello world!".to_string()]
        );
    }
}
