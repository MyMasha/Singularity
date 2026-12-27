//! Native Chrome Extensions Manager for Singularity (Manifest V2 / V3).
//!
//! Manages unpacked Chrome extensions under `%APPDATA%\.singularity\extensions`
//! (loaded natively by WebView2 via `ICoreWebView2Profile7::AddBrowserExtension`
//! through `wry`'s `with_browser_extensions_enabled(true)` + `with_extensions_path(...)`),
//! with disabled extensions safely parked in `%APPDATA%\.singularity\extensions-disabled`.
//!
//! Supports:
//! - 1-click install from the official Chrome Web Store (URL or 32-char extension ID via CRX2/CRX3).
//! - 1-click import from locally installed Chrome / Brave / Edge profiles.
//! - Local unpacked folder or `.crx` / `.zip` installation with strict zip-slip & size caps.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
#[cfg(not(target_os = "windows"))]
use std::process::{Command, Stdio};
use std::sync::{Arc, OnceLock, RwLock};
use subtle::ConstantTimeEq;

const MAX_CRX_BYTES: usize = 32 * 1024 * 1024; // 32 MiB compressed package cap
const MAX_EXTRACTED_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB total uncompressed cap
const MAX_MANIFEST_JSON_BYTES: usize = 1024 * 1024; // 1 MiB manifest.json cap
const MAX_META_JSON_BYTES: usize = 1024 * 1024; // 1 MiB extension meta cap
const MAX_PREFERENCES_JSON_BYTES: usize = 8 * 1024 * 1024; // 8 MiB Chromium Preferences cap
const MAX_NATIVE_MESSAGING_MANIFEST_BYTES: usize = 256 * 1024; // 256 KiB native messaging JSON cap
const MAX_ARCHIVE_ENTRIES: usize = 4096;
const MAX_LOCAL_COPY_ENTRIES: usize = 8192;

/// Extensible lifecycle observer trait for runtime hosts (CEF / WebView2 / policy engines)
/// to react to extension installs, toggles, removals, and permission policy changes.
pub trait ExtensionLifecycleObserver: Send + Sync {
    fn on_installed(&self, _info: &ChromeExtensionInfo) {}
    fn on_toggled(&self, _id: &str, _enabled: bool) {}
    fn on_removed(&self, _id: &str) {}
    fn on_policy_updated(&self, _id: &str) {}
}

static LIFECYCLE_OBSERVERS: OnceLock<RwLock<Vec<Arc<dyn ExtensionLifecycleObserver>>>> =
    OnceLock::new();

/// Registers a global extension lifecycle observer.
pub fn register_lifecycle_observer(observer: Arc<dyn ExtensionLifecycleObserver>) {
    let lock = LIFECYCLE_OBSERVERS.get_or_init(|| RwLock::new(Vec::new()));
    let mut guard = lock.write().unwrap_or_else(|e| e.into_inner());
    guard.push(observer);
}

fn notify_lifecycle_observers(f: impl Fn(&dyn ExtensionLifecycleObserver)) {
    let Some(lock) = LIFECYCLE_OBSERVERS.get() else {
        return;
    };
    let snapshot: Vec<Arc<dyn ExtensionLifecycleObserver>> = {
        let guard = lock.read().unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            return;
        }
        guard.clone()
    };
    for obs in snapshot {
        f(obs.as_ref());
    }
}

fn is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(target_os = "windows"))]
    {
        meta.file_type().is_symlink()
    }
}

fn is_windows_reserved_device_segment(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).trim();
    let b = stem.as_bytes();
    if b.len() < 3 || b.len() > 4 || !stem.is_ascii() {
        return false;
    }
    let mut upper = [0u8; 4];
    for (dst, &src) in upper.iter_mut().zip(b.iter()) {
        *dst = src.to_ascii_uppercase();
    }
    let s = std::str::from_utf8(&upper[..b.len()]).unwrap_or("");
    matches!(
        s,
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn read_file_bounded(path: &Path, max_bytes: usize, size_err: &str) -> Result<Vec<u8>, String> {
    let lmeta =
        std::fs::symlink_metadata(path).map_err(|e| format!("Failed inspecting file: {}", e))?;
    if is_symlink_or_reparse_point(&lmeta) || !lmeta.is_file() {
        return Err("Refusing symbolic link, reparse point, or non-regular file.".into());
    }
    if lmeta.len() > max_bytes as u64 {
        return Err(size_err.to_string());
    }
    let file = std::fs::File::open(path).map_err(|e| format!("Failed opening file: {}", e))?;
    let mut initial_cap = 0usize;
    if let Ok(meta) = file.metadata() {
        if !meta.is_file() {
            return Err("Refusing non-regular file.".into());
        }
        if meta.len() > max_bytes as u64 {
            return Err(size_err.to_string());
        }
        initial_cap = (meta.len() as usize).min(max_bytes);
    }
    let mut buf = Vec::with_capacity(initial_cap);
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading file: {}", e))?;
    if buf.len() > max_bytes {
        return Err(size_err.to_string());
    }
    Ok(buf)
}

fn read_reader_bounded_utf8<R: Read>(
    reader: R,
    max_bytes: usize,
    size_err: &str,
    read_err_prefix: &str,
) -> Result<String, String> {
    let mut buf = Vec::with_capacity(4096.min(max_bytes));
    reader
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {}", read_err_prefix, e))?;
    if buf.len() > max_bytes {
        return Err(size_err.to_string());
    }
    String::from_utf8(buf).map_err(|e| format!("{}: invalid UTF-8 ({})", read_err_prefix, e))
}

/// Bounded `Read + Seek` view over an embedded ZIP slice inside an open `.crx`/`.zip` file,
/// allowing `zip::ZipArchive` to inspect `manifest.json` directly from disk without buffering
/// up to 32 MiB of archive payload in RAM.
struct OffsetFileReader {
    file: std::fs::File,
    base_offset: u64,
    len: u64,
    pos: u64,
}

impl OffsetFileReader {
    fn new(mut file: std::fs::File, base_offset: u64, len: u64) -> std::io::Result<Self> {
        file.seek(SeekFrom::Start(base_offset))?;
        Ok(Self {
            file,
            base_offset,
            len,
            pos: 0,
        })
    }
}

impl Read for OffsetFileReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let rem = self.len.saturating_sub(self.pos);
        if rem == 0 {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(rem) as usize;
        let n = self.file.read(&mut buf[..want])?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl Seek for OffsetFileReader {
    fn seek(&mut self, style: SeekFrom) -> std::io::Result<u64> {
        let next: i128 = match style {
            SeekFrom::Start(off) => off as i128,
            SeekFrom::Current(delta) => (self.pos as i128) + (delta as i128),
            SeekFrom::End(delta) => (self.len as i128) + (delta as i128),
        };
        if next < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid seek before start of embedded ZIP",
            ));
        }
        let next_u64 = u64::try_from(next).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek offset overflow")
        })?;
        let abs = self.base_offset.checked_add(next_u64).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek offset overflow")
        })?;
        self.file.seek(SeekFrom::Start(abs))?;
        self.pos = next_u64;
        Ok(next_u64)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SiteAccessMode {
    OnClick,
    OnSpecificSites,
    #[default]
    OnAllSites,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExtensionCommand {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub suggested_key: Option<String>,
    #[serde(default)]
    pub custom_key: Option<String>,
    #[serde(default)]
    pub global: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionActionState {
    #[serde(default)]
    pub badge_text: String,
    #[serde(default = "default_badge_bg")]
    pub badge_bg_color: String,
    #[serde(default = "default_badge_fg")]
    pub badge_text_color: String,
    #[serde(default)]
    pub title: String,
    #[serde(default = "default_true_ext")]
    pub enabled: bool,
    #[serde(default)]
    pub dynamic_icon_data_url: Option<String>,
}

fn default_badge_bg() -> String {
    "#7C3AED".to_string()
}

fn default_badge_fg() -> String {
    "#FFFFFF".to_string()
}

fn default_true_ext() -> bool {
    true
}

impl Default for ExtensionActionState {
    fn default() -> Self {
        Self {
            badge_text: String::new(),
            badge_bg_color: default_badge_bg(),
            badge_text_color: default_badge_fg(),
            title: String::new(),
            enabled: true,
            dynamic_icon_data_url: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WebAccessibleResourceRule {
    #[serde(default)]
    pub resources: Vec<String>,
    #[serde(default)]
    pub matches: Vec<String>,
    #[serde(default)]
    pub use_dynamic_url: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExtensionSecurityPolicy {
    #[serde(default)]
    pub extension_pages_csp: Option<String>,
    #[serde(default)]
    pub sandbox_csp: Option<String>,
    #[serde(default)]
    pub web_accessible_resources: Vec<WebAccessibleResourceRule>,
}

fn parse_web_origin(raw: &str) -> Option<(String, String, u16, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let (scheme_raw, rest) = trimmed.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return None;
    }
    let without_frag = rest.split('#').next().unwrap_or(rest);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let (authority, path) = match without_query.find('/') {
        Some(idx) => (&without_query[..idx], &without_query[idx..]),
        None => (without_query, "/"),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if authority.starts_with('[') {
        let close = authority.find(']')?;
        let h = authority[1..close].to_ascii_lowercase();
        let after = &authority[close + 1..];
        let p = if let Some(p_str) = after.strip_prefix(':') {
            p_str.parse::<u16>().ok().filter(|&v| v > 0)?
        } else if after.is_empty() {
            default_port
        } else {
            return None;
        };
        (h, p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return None;
        }
        let p = p_str.parse::<u16>().ok().filter(|&v| v > 0)?;
        (h.to_ascii_lowercase(), p)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };
    if host.is_empty()
        || host.contains('*')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
    {
        return None;
    }
    Some((scheme, host, port, path.to_string()))
}

/// Strictly evaluates a Manifest V3 match pattern (e.g., `<all_urls>`, `https://*/*`,
/// `https://*.example.com/*`, `https://api.example.com:8443/*`) against a web origin/URL,
/// enforcing scheme checks and DNS label boundaries so `*.example.com` can never match
/// `a.example.com.attacker.test` or `evilexample.com`.
fn origin_matches_mv3_pattern(pattern: &str, origin: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() || pat.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    let Some((orig_scheme, orig_host, orig_port, orig_path)) = parse_web_origin(origin) else {
        return false;
    };
    if pat == "<all_urls>" {
        return true;
    }
    let Some((pat_scheme_raw, pat_rest)) = pat.split_once("://") else {
        return false;
    };
    let pat_scheme = pat_scheme_raw.to_ascii_lowercase();
    let scheme_ok = match pat_scheme.as_str() {
        "*" => matches!(orig_scheme.as_str(), "http" | "https"),
        "https" => orig_scheme == "https",
        "http" => orig_scheme == "http",
        _ => false,
    };
    if !scheme_ok {
        return false;
    }
    let (pat_auth, pat_path_opt) = match pat_rest.find('/') {
        Some(idx) => (&pat_rest[..idx], Some(&pat_rest[idx + 1..])),
        None => (pat_rest, None),
    };
    if pat_auth.is_empty() || pat_auth.contains('@') || pat_auth.contains('\\') {
        return false;
    }
    let (pat_host, pat_port_opt) = if pat_auth.starts_with('[') {
        let Some(close) = pat_auth.find(']') else {
            return false;
        };
        let h = pat_auth[1..close].to_ascii_lowercase();
        let after = &pat_auth[close + 1..];
        let p_opt = if let Some(p_str) = after.strip_prefix(':') {
            if p_str == "*" {
                None
            } else {
                match p_str.parse::<u16>().ok().filter(|&v| v > 0) {
                    Some(v) => Some(v),
                    None => return false,
                }
            }
        } else if after.is_empty() {
            None
        } else {
            return false;
        };
        (h, p_opt)
    } else if let Some((h, p_str)) = pat_auth.rsplit_once(':') {
        if h.contains(':') {
            return false;
        }
        let p_opt = if p_str == "*" {
            None
        } else {
            match p_str.parse::<u16>().ok().filter(|&v| v > 0) {
                Some(v) => Some(v),
                None => return false,
            }
        };
        (h.to_ascii_lowercase(), p_opt)
    } else {
        (pat_auth.to_ascii_lowercase(), None)
    };
    if let Some(req_port) = pat_port_opt {
        if orig_port != req_port {
            return false;
        }
    }
    let host_ok = if pat_host == "*" {
        true
    } else if let Some(base) = pat_host.strip_prefix("*.") {
        if base.is_empty()
            || base.contains('*')
            || base.starts_with('.')
            || base.ends_with('.')
            || base.contains("..")
            || !base
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return false;
        }
        orig_host == base
            || (orig_host.len() > base.len()
                && orig_host.ends_with(base)
                && orig_host.as_bytes()[orig_host.len() - base.len() - 1] == b'.')
    } else {
        if pat_host.is_empty() || pat_host.contains('*') {
            return false;
        }
        orig_host == pat_host
    };
    if !host_ok {
        return false;
    }
    if let Some(pat_path) = pat_path_opt {
        if pat_path != "*" {
            let orig_rel = orig_path.trim_start_matches('/');
            if !wildcard_match_ext(pat_path, orig_rel) {
                return false;
            }
        }
    }
    true
}

impl ExtensionSecurityPolicy {
    /// Checks whether a relative resource path may be loaded by a web origin (MV3 fail-closed).
    pub fn is_web_accessible(&self, rel_path: &str, origin: &str) -> bool {
        let norm_path = rel_path.trim_start_matches('/');
        if norm_path.is_empty()
            || norm_path.contains("..")
            || norm_path.contains('\\')
            || norm_path.bytes().any(|b| b <= 0x1f || b == 0x7f)
        {
            return false;
        }
        for rule in &self.web_accessible_resources {
            // In Manifest V3, an empty `matches` array permits NO web origins (fail-closed).
            if rule.matches.is_empty() {
                continue;
            }
            let res_match = rule.resources.iter().any(|pat| wildcard_match_ext(pat, norm_path));
            if !res_match {
                continue;
            }
            if rule
                .matches
                .iter()
                .any(|m| origin_matches_mv3_pattern(m, origin))
            {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionErrorEntry {
    pub timestamp_ms: u64,
    pub level: String,
    pub message: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub stack: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionWarning {
    pub permission: String,
    pub severity: String,
    pub label_en: String,
    pub label_fr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedExtensionReview {
    pub id: String,
    pub name: String,
    pub version: String,
    pub manifest_version: u64,
    pub permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub warnings: Vec<PermissionWarning>,
    pub staged_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionUpdateAvailable {
    pub id: String,
    pub version: String,
    pub codebase_url: String,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeMessagingHost {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub path: String,
    #[serde(rename = "type", default = "default_stdio_type")]
    pub transport_type: String,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
}

fn default_stdio_type() -> String {
    "stdio".to_string()
}

impl NativeMessagingHost {
    pub fn allows_extension(&self, extension_id: &str) -> bool {
        const PREFIX: &[u8] = b"chrome-extension://";
        let ext_bytes = extension_id.as_bytes();
        let expected_len = PREFIX.len() + ext_bytes.len() + 1;
        self.allowed_origins.iter().any(|o| {
            let ob = o.as_bytes();
            ob.len() == expected_len
                && ob[expected_len - 1] == b'/'
                && ob[..PREFIX.len()].eq_ignore_ascii_case(PREFIX)
                && ob[PREFIX.len()..expected_len - 1].eq_ignore_ascii_case(ext_bytes)
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ChromeExtensionInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub enabled: bool,
    pub pinned: bool,
    pub has_icon: bool,
    pub icon_data_url: Option<String>,
    pub manifest_version: u64,
    pub popup_path: Option<String>,
    pub options_path: Option<String>,
    pub side_panel_path: Option<String>,
    pub permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub install_path: String,
    pub source_path: Option<String>,
    pub runtime_id: Option<String>,
    pub site_access_mode: SiteAccessMode,
    pub allowed_sites: Vec<String>,
    pub allow_in_incognito: bool,
    pub allow_file_urls: bool,
    pub allow_user_scripts: bool,
    /// Explicitly indicates whether Chromium/CEF currently enforces `site_access_mode`,
    /// `allowed_sites`, and privacy flags at runtime (`false` while CEF loads unpacked
    /// extensions with full manifest permissions).
    pub permissions_enforced_by_runtime: bool,
    /// Human-readable status surfaced to the UI so users are never misled about enforcement.
    pub runtime_enforcement_notice: String,
    pub commands: Vec<ExtensionCommand>,
    pub url_overrides: std::collections::BTreeMap<String, String>,
    pub update_url: Option<String>,
    pub error_count: usize,
    pub security_policy: ExtensionSecurityPolicy,
    pub action_state: ExtensionActionState,
}

/// Lightweight extension metadata summary emitted on `/api/state` without inline base64 icons.
#[derive(Debug, Clone, Serialize)]
pub struct ExtensionStateSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub pinned: bool,
    pub has_icon: bool,
    pub popup_path: Option<String>,
    pub options_path: Option<String>,
    pub side_panel_path: Option<String>,
}

impl From<&ChromeExtensionInfo> for ExtensionStateSummary {
    fn from(info: &ChromeExtensionInfo) -> Self {
        Self {
            id: info.id.clone(),
            name: info.name.clone(),
            version: info.version.clone(),
            enabled: info.enabled,
            pinned: info.pinned,
            has_icon: info.has_icon,
            popup_path: info.popup_path.clone(),
            options_path: info.options_path.clone(),
            side_panel_path: info.side_panel_path.clone(),
        }
    }
}

/// Out-of-band Singularity metadata stored in `%APPDATA%\.singularity\extensions_meta\<dir_id>.json`
/// (outside the extension directory so Chromium never sees extra files inside the unpacked root).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExtensionMeta {
    pub source_path: Option<String>,
    pub runtime_id: Option<String>,
    #[serde(default)]
    pub site_access_mode: SiteAccessMode,
    #[serde(default)]
    pub allowed_sites: Vec<String>,
    #[serde(default)]
    pub allow_in_incognito: bool,
    #[serde(default)]
    pub allow_file_urls: bool,
    #[serde(default)]
    pub allow_user_scripts: bool,
    #[serde(default)]
    pub custom_shortcuts: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub pin_order: Option<u32>,
    #[serde(default)]
    pub update_url: Option<String>,
    #[serde(default)]
    pub last_updated_ms: Option<u64>,
    #[serde(default)]
    pub errors: Vec<ExtensionErrorEntry>,
    #[serde(default)]
    pub action_state: ExtensionActionState,
}

#[derive(Debug, Clone, Serialize)]
pub struct CatalogExtension {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub description: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct DetectedExternalExtension {
    pub browser: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub source_dir: String,
}

pub fn curated_catalog() -> Vec<CatalogExtension> {
    vec![
        CatalogExtension {
            id: "ddkjiahejlhfcafbddmgiahcphecmpfh",
            name: "uBlock Origin Lite",
            category: "Privacy",
            description: "Ultra-lightweight Manifest V3 content and tracker blocker.",
        },
        CatalogExtension {
            id: "mnjggcdmjocbbbhaepdhchncahnbgone",
            name: "SponsorBlock for YouTube",
            category: "YouTube",
            description: "Automatically skips sponsored segments, intros, and reminders on YouTube.",
        },
        CatalogExtension {
            id: "gebbhagfogifgggkldgodflihgfeippi",
            name: "Return YouTube Dislike",
            category: "YouTube",
            description: "Restores the community dislike counter on YouTube videos.",
        },
        CatalogExtension {
            id: "eimadpbcbfnmbkopoojfekhnkhdbieeh",
            name: "Dark Reader",
            category: "Appearance",
            description: "Adaptive OLED dark mode for every website.",
        },
        CatalogExtension {
            id: "nngceckbapebfimnlniiiahkandclblb",
            name: "Bitwarden Password Manager",
            category: "Security",
            description: "Open-source end-to-end encrypted password manager.",
        },
        CatalogExtension {
            id: "ghmbeldphafepmbegfdlkpapadhbakde",
            name: "Proton Pass",
            category: "Security",
            description: "Encrypted password and email alias manager by Proton.",
        },
        CatalogExtension {
            id: "pkehgijcmpdhfbdbbnkijodmdjhbjlgp",
            name: "Privacy Badger",
            category: "Privacy",
            description: "Automatically learns to block invisible trackers (EFF).",
        },
    ]
}

pub fn enabled_extensions_dir(roaming_root: &Path) -> PathBuf {
    roaming_root.join("extensions")
}

pub fn disabled_extensions_dir(roaming_root: &Path) -> PathBuf {
    roaming_root.join("extensions-disabled")
}

pub fn extensions_meta_dir(roaming_root: &Path) -> PathBuf {
    roaming_root.join("extensions_meta")
}

fn read_manifest_json(ext_dir: &Path) -> Option<serde_json::Value> {
    let raw_bytes = read_file_bounded(
        &ext_dir.join("manifest.json"),
        MAX_MANIFEST_JSON_BYTES,
        "manifest.json exceeds 1 MiB limit",
    )
    .ok()?;
    let raw = std::str::from_utf8(&raw_bytes).ok()?;
    serde_json::from_str(raw.trim_start_matches('\u{feff}')).ok()
}

fn extract_string_array(
    val: &serde_json::Value,
    key: &str,
    limit: usize,
) -> Vec<String> {
    val.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .take(limit)
                .collect()
        })
        .unwrap_or_default()
}

pub fn read_extension_meta(roaming_root: &Path, dir_id: &str) -> ExtensionMeta {
    if !is_valid_extension_dir_id(dir_id) {
        return ExtensionMeta::default();
    }
    let path = extensions_meta_dir(roaming_root).join(format!("{}.json", dir_id));
    read_file_bounded(&path, MAX_META_JSON_BYTES, "Extension meta exceeds 1 MiB limit")
        .ok()
        .and_then(|raw| serde_json::from_slice::<ExtensionMeta>(&raw).ok())
        .unwrap_or_default()
}

fn write_extension_meta(roaming_root: &Path, dir_id: &str, meta: &ExtensionMeta) {
    if !is_valid_extension_dir_id(dir_id) {
        return;
    }
    let dir = extensions_meta_dir(roaming_root);
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(format!("{}.json", dir_id));
    if let Ok(json) = serde_json::to_vec_pretty(meta) {
        let _ = crate::common::atomic_write_file_safe(&path, &json);
    }
}

fn update_extension_meta(
    roaming_root: &Path,
    dir_id: &str,
    mutate: impl FnOnce(&mut ExtensionMeta),
) -> Result<(), String> {
    if !is_valid_extension_dir_id(dir_id) {
        return Err("Invalid extension ID".to_string());
    }
    let mut meta = read_extension_meta(roaming_root, dir_id);
    mutate(&mut meta);
    write_extension_meta(roaming_root, dir_id, &meta);
    invalidate_extensions_cache();
    Ok(())
}

pub fn save_extension_source_path(roaming_root: &Path, dir_id: &str, source_path: &str) {
    let trimmed = source_path.trim();
    if trimmed.is_empty() {
        return;
    }
    let _ = update_extension_meta(roaming_root, dir_id, |meta| {
        meta.source_path = Some(trimmed.to_string());
    });
}

pub fn save_extension_runtime_id(roaming_root: &Path, dir_id: &str, runtime_id: &str) {
    let clean = runtime_id.trim().to_ascii_lowercase();
    if !is_chrome_store_id(&clean) || !is_valid_extension_dir_id(dir_id) {
        return;
    }
    let mut meta = read_extension_meta(roaming_root, dir_id);
    if meta.runtime_id.as_deref() == Some(clean.as_str()) {
        return;
    }
    meta.runtime_id = Some(clean);
    write_extension_meta(roaming_root, dir_id, &meta);
    invalidate_extensions_cache();
}

pub fn remove_extension_meta(roaming_root: &Path, dir_id: &str) {
    if !is_valid_extension_dir_id(dir_id) {
        return;
    }
    let _ = std::fs::remove_file(extensions_meta_dir(roaming_root).join(format!("{}.json", dir_id)));
}

/// Returns `(install_dir, is_enabled)` for an installed extension directory ID.
pub fn locate_extension_dir(roaming_root: &Path, id: &str) -> Option<(PathBuf, bool)> {
    if !is_valid_extension_dir_id(id) {
        return None;
    }
    let enabled = enabled_extensions_dir(roaming_root).join(id);
    if enabled.is_dir() {
        return Some((enabled, true));
    }
    let disabled = disabled_extensions_dir(roaming_root).join(id);
    if disabled.is_dir() {
        return Some((disabled, false));
    }
    None
}

/// Validates a safe extension directory ID (no slashes, no `..`, ASCII alnum / `_` / `-`).
pub fn is_valid_extension_dir_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Validates a relative path inside an extension directory or archive, rejecting Windows drive
/// prefixes (`Component::Prefix`, `:`), root dirs (`Component::RootDir`), parent traversal
/// (`Component::ParentDir`), backslashes, control characters, trailing dots/spaces, Windows
/// reserved DOS device names (`CON`, `NUL`, `COM1`..`LPT9`), and NUL bytes.
fn is_safe_relative_extension_path(rel: &Path) -> bool {
    let raw = rel.to_string_lossy();
    if raw.is_empty()
        || raw.len() > 512
        || raw.contains(':')
        || raw.contains('\\')
        || raw.bytes().any(|b| b <= 0x1f || b == 0x7f)
    {
        return false;
    }
    let mut has_normal = false;
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty()
                    || s.contains(':')
                    || s.ends_with('.')
                    || s.ends_with(' ')
                    || is_windows_reserved_device_segment(&s)
                {
                    return false;
                }
                has_normal = true;
            }
            Component::CurDir => {}
            Component::Prefix(_) | Component::RootDir | Component::ParentDir => return false,
        }
    }
    has_normal
}

/// Extracts and validates a 32-character Chrome Web Store extension ID (`a`..=`p`)
/// from either a raw ID or a Chrome Web Store URL.
pub fn parse_chrome_web_store_id(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if is_chrome_store_id(trimmed) {
        return Some(trimmed.to_ascii_lowercase());
    }
    // Strip query string and fragment before scanning path segments
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    for seg in without_query.split('/').rev() {
        let s = seg.trim();
        if is_chrome_store_id(s) {
            return Some(s.to_ascii_lowercase());
        }
    }
    None
}

pub fn is_chrome_store_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| (b'a'..=b'p').contains(&b.to_ascii_lowercase()))
}

/// Strips a CRX2 or CRX3 header if present and returns the embedded ZIP slice.
pub fn extract_zip_slice_from_crx(raw: &[u8]) -> Result<&[u8], String> {
    if raw.len() < 16 {
        return Err("Extension package is too short or corrupted.".into());
    }
    if raw.starts_with(b"PK\x03\x04") {
        return Ok(raw);
    }
    if !raw.starts_with(b"Cr24") {
        return Err("Unrecognized format: expected a .crx (Cr24) or .zip package.".into());
    }
    let version = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let zip_offset = match version {
        3 => {
            let header_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
            12usize
                .checked_add(header_len)
                .ok_or_else(|| "Invalid CRX3 header.".to_string())?
        }
        2 => {
            let pubkey_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
            let sig_len = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
            16usize
                .checked_add(pubkey_len)
                .and_then(|v| v.checked_add(sig_len))
                .ok_or_else(|| "Invalid CRX2 header.".to_string())?
        }
        other => {
            return Err(format!("Unsupported CRX version ({}).", other));
        }
    };
    if zip_offset >= raw.len() || !raw[zip_offset..].starts_with(b"PK\x03\x04") {
        return Err("Embedded ZIP archive not found inside CRX package.".into());
    }
    Ok(&raw[zip_offset..])
}

/// Safely extracts a `.crx` or `.zip` Chrome extension archive into `dest_dir` with strict
/// zip-slip protection, symlink rejection, entry-count caps, and total uncompressed size caps.
pub fn extract_crx_or_zip_to_dir(raw: &[u8], dest_dir: &Path) -> Result<(), String> {
    if raw.len() > MAX_CRX_BYTES {
        return Err("Extension package is too large (> 32 MiB).".into());
    }
    let zip_bytes = extract_zip_slice_from_crx(raw)?;
    let reader = Cursor::new(zip_bytes);
    let mut archive =
        zip::ZipArchive::new(reader).map_err(|e| format!("Invalid ZIP archive: {}", e))?;

    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err("Too many files inside extension archive.".into());
    }

    std::fs::create_dir_all(dest_dir)
        .map_err(|e| format!("Failed to create extension directory: {}", e))?;

    let mut total_written: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    let mut created_dirs: HashSet<PathBuf> = HashSet::new();
    created_dirs.insert(dest_dir.to_path_buf());
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("Failed reading archive entry: {}", e))?;
        if entry
            .unix_mode()
            .is_some_and(|mode| (mode & 0o170000) == 0o120000)
        {
            return Err("Disallowed symbolic link detected inside archive.".into());
        }
        let Some(rel_path) = entry.enclosed_name().map(|p| p.to_path_buf()) else {
            return Err("Disallowed path detected inside archive (zip-slip blocked).".into());
        };
        if !is_safe_relative_extension_path(&rel_path) {
            return Err("Disallowed path component detected inside archive (zip-slip blocked).".into());
        }
        let out_path = dest_dir.join(&rel_path);
        if entry.is_dir() {
            if !created_dirs.contains(&out_path) {
                std::fs::create_dir_all(&out_path)
                    .map_err(|e| format!("Failed creating directory {}: {}", rel_path.display(), e))?;
                created_dirs.insert(out_path);
            }
        } else {
            if let Some(parent) = out_path.parent() {
                if !created_dirs.contains(parent) {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("Failed creating parent directory: {}", e))?;
                    created_dirs.insert(parent.to_path_buf());
                }
            }
            if let Ok(existing_meta) = std::fs::symlink_metadata(&out_path) {
                if is_symlink_or_reparse_point(&existing_meta) || existing_meta.is_dir() {
                    return Err("Disallowed symlink or path collision inside archive.".into());
                }
            }
            let mut out_file = std::fs::File::create(&out_path)
                .map_err(|e| format!("Failed writing {}: {}", rel_path.display(), e))?;
            loop {
                let n = entry
                    .read(&mut buf)
                    .map_err(|e| format!("Decompression error: {}", e))?;
                if n == 0 {
                    break;
                }
                total_written = total_written.saturating_add(n as u64);
                if total_written > MAX_EXTRACTED_BYTES {
                    return Err("Extracted extension exceeds 64 MiB limit — aborted.".into());
                }
                std::io::Write::write_all(&mut out_file, &buf[..n])
                    .map_err(|e| format!("Disk write error: {}", e))?;
            }
        }
    }

    // If the archive had a single top-level wrapper folder containing manifest.json, unwrap it.
    let root_manifest = dest_dir.join("manifest.json");
    let has_root_manifest = std::fs::symlink_metadata(&root_manifest)
        .is_ok_and(|m| !is_symlink_or_reparse_point(&m) && m.is_file());
    if !has_root_manifest {
        let subdirs: Vec<PathBuf> = std::fs::read_dir(dest_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                std::fs::symlink_metadata(p)
                    .map(|m| !is_symlink_or_reparse_point(&m) && m.is_dir())
                    .unwrap_or(false)
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| !n.eq_ignore_ascii_case("__MACOSX"))
                        .unwrap_or(true)
            })
            .collect();
        if subdirs.len() == 1
            && std::fs::symlink_metadata(subdirs[0].join("manifest.json"))
                .is_ok_and(|m| !is_symlink_or_reparse_point(&m) && m.is_file())
        {
            let inner = &subdirs[0];
            let unwrap_tmp = dest_dir.join(format!(".__unwrap_{}", random_hex_nonce()));
            let move_src = if std::fs::rename(inner, &unwrap_tmp).is_ok() {
                unwrap_tmp
            } else {
                inner.clone()
            };
            let entries: Vec<PathBuf> = std::fs::read_dir(&move_src)
                .map_err(|e| format!("Failed reading archive wrapper directory: {}", e))?
                .flatten()
                .map(|e| e.path())
                .collect();
            for item in entries {
                if let Some(fname) = item.file_name() {
                    let target = dest_dir.join(fname);
                    if target != item {
                        if let Ok(tmeta) = std::fs::symlink_metadata(&target) {
                            if tmeta.is_dir() && !is_symlink_or_reparse_point(&tmeta) {
                                let _ = std::fs::remove_dir_all(&target);
                            } else {
                                let _ = std::fs::remove_file(&target);
                            }
                        }
                        std::fs::rename(&item, &target).map_err(|e| {
                            format!(
                                "Failed unwrapping archive entry {}: {}",
                                fname.to_string_lossy(),
                                e
                            )
                        })?;
                    }
                }
            }
            let _ = std::fs::remove_dir_all(&move_src);
        }
    }

    if !std::fs::symlink_metadata(&root_manifest)
        .is_ok_and(|m| !is_symlink_or_reparse_point(&m) && m.is_file())
    {
        return Err("manifest.json not found inside this Chrome extension.".into());
    }
    Ok(())
}

fn is_safe_locale_tag(locale: &str) -> bool {
    !locale.is_empty()
        && locale.len() <= 32
        && locale
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[derive(Deserialize)]
struct ProfileLanguageOnly {
    #[serde(default)]
    language: Option<String>,
}

type ProfileLangCacheEntry = (PathBuf, Option<std::time::SystemTime>, u64, Option<String>);

static PROFILE_LANG_CACHE: OnceLock<RwLock<Option<ProfileLangCacheEntry>>> = OnceLock::new();

fn read_configured_ui_language(roaming_root: &Path) -> Option<String> {
    let profile_path = roaming_root.join("profile.json");
    let meta = std::fs::metadata(&profile_path).ok()?;
    let mtime = meta.modified().ok();
    let len = meta.len();

    // Racy-clean guard (same rule as Git index): only trust a `(mtime, len)` stat-cache hit
    // when the file's mtime is at least 250 ms old, because coarse OS timer ticks (15.6 ms on
    // Windows CI) can rewrite same-length JSON (`{"language":"en"}` -> `{"language":"fr"}`) with
    // an identical `(mtime, len)`.
    let stat_cache_safe = mtime
        .and_then(|t| t.elapsed().ok())
        .map(|age| age >= std::time::Duration::from_millis(250))
        .unwrap_or(false);
    let cache = PROFILE_LANG_CACHE.get_or_init(|| RwLock::new(None));
    if stat_cache_safe {
        if let Ok(guard) = cache.read() {
            if let Some((ref cached_root, cached_mtime, cached_len, ref cached_lang)) = *guard {
                if cached_root == roaming_root && cached_mtime == mtime && cached_len == len {
                    return cached_lang.clone();
                }
            }
        }
    }

    let raw = std::fs::read(&profile_path).ok()?;
    let parsed = serde_json::from_slice::<ProfileLanguageOnly>(&raw).ok();
    let lang = parsed
        .and_then(|p| p.language)
        .filter(|l| crate::roaming_store::is_valid_language(l));

    if let Ok(mut guard) = cache.write() {
        *guard = Some((roaming_root.to_path_buf(), mtime, len, lang.clone()));
    }
    lang
}

struct ExtensionI18nResolver<'a> {
    ext_dir: &'a Path,
    preferred_lang: Option<&'a str>,
    default_locale: Option<&'a str>,
    loaded: bool,
    locale_maps: Vec<serde_json::Map<String, serde_json::Value>>,
}

impl<'a> ExtensionI18nResolver<'a> {
    fn new(
        ext_dir: &'a Path,
        preferred_lang: Option<&'a str>,
        default_locale: Option<&'a str>,
    ) -> Self {
        Self {
            ext_dir,
            preferred_lang,
            default_locale,
            loaded: false,
            locale_maps: Vec::new(),
        }
    }

    fn ensure_loaded(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;

        let locales_root = self.ext_dir.join("_locales");
        let Ok(loc_meta) = std::fs::symlink_metadata(&locales_root) else {
            return;
        };
        if is_symlink_or_reparse_point(&loc_meta) || !loc_meta.is_dir() {
            return;
        }

        // Respect configured UI language first, then manifest `default_locale`, then English fallback.
        let mut locales: Vec<String> = Vec::with_capacity(8);
        let mut push_locale = |loc: &str| {
            let clean = loc.trim();
            if is_safe_locale_tag(clean) && !locales.iter().any(|x| x.eq_ignore_ascii_case(clean))
            {
                locales.push(clean.to_string());
            }
        };

        if let Some(lang) = self.preferred_lang {
            match lang.trim().to_ascii_lowercase().as_str() {
                "fr" => {
                    push_locale("fr");
                    push_locale("fr_FR");
                }
                "en" => {
                    push_locale("en");
                    push_locale("en_US");
                    push_locale("en_GB");
                }
                other if !other.is_empty() => {
                    push_locale(other);
                }
                _ => {}
            }
        }
        if let Some(def_loc) = self.default_locale {
            push_locale(def_loc);
            if let Some((base, _)) = def_loc.split_once(['_', '-']) {
                push_locale(base);
            }
        }
        push_locale("en");
        push_locale("en_US");
        push_locale("en_GB");

        for locale in locales {
            let locale_dir = locales_root.join(&locale);
            let Ok(ld_meta) = std::fs::symlink_metadata(&locale_dir) else {
                continue;
            };
            if is_symlink_or_reparse_point(&ld_meta) || !ld_meta.is_dir() {
                continue;
            }
            let p = locale_dir.join("messages.json");
            if let Ok(raw_bytes) = read_file_bounded(
                &p,
                MAX_MANIFEST_JSON_BYTES,
                "messages.json exceeds 1 MiB limit",
            ) {
                if let Ok(text) = std::str::from_utf8(&raw_bytes) {
                    let clean = text.trim_start_matches('\u{feff}');
                    if let Ok(serde_json::Value::Object(obj)) =
                        serde_json::from_str::<serde_json::Value>(clean)
                    {
                        self.locale_maps.push(obj);
                    }
                }
            }
        }
    }

    fn lookup_key(&self, key: &str) -> Option<&str> {
        for obj in &self.locale_maps {
            if let Some(msg) = obj
                .get(key)
                .and_then(|v| v.get("message"))
                .and_then(|m| m.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(msg);
            }
            for (k, v) in obj {
                if k.eq_ignore_ascii_case(key) {
                    if let Some(msg) = v.get("message").and_then(|m| m.as_str()) {
                        let mt = msg.trim();
                        if !mt.is_empty() {
                            return Some(mt);
                        }
                    }
                }
            }
        }
        None
    }

    fn resolve(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if !trimmed.contains("__MSG_") {
            return trimmed.to_string();
        }
        self.ensure_loaded();

        let mut out = String::with_capacity(trimmed.len());
        let mut rest = trimmed;
        while let Some(start) = rest.find("__MSG_") {
            out.push_str(&rest[..start]);
            let after_prefix = &rest[start + 6..];
            if let Some(end_rel) = after_prefix.find("__") {
                let key = &after_prefix[..end_rel];
                let valid_key = !key.is_empty()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'@' || b == b'-');
                if valid_key {
                    if let Some(val) = self.lookup_key(key) {
                        out.push_str(val);
                    } else {
                        out.push_str(&rest[start..start + 6 + end_rel + 2]);
                    }
                    rest = &after_prefix[end_rel + 2..];
                    continue;
                }
            }
            out.push_str("__MSG_");
            rest = after_prefix;
        }
        out.push_str(rest);
        out
    }
}

fn resolve_i18n_string(
    ext_dir: &Path,
    raw: &str,
    preferred_lang: Option<&str>,
    default_locale: Option<&str>,
) -> String {
    let trimmed = raw.trim();
    if !trimmed.contains("__MSG_") {
        return trimmed.to_string();
    }
    let mut resolver = ExtensionI18nResolver::new(ext_dir, preferred_lang, default_locale);
    resolver.resolve(trimmed)
}

fn collect_manifest_icon_rel_paths(manifest: &serde_json::Value) -> Vec<String> {
    const PREFERRED_SIZES: &[&str] = &["128", "96", "64", "48", "32", "24", "16"];
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push_candidate = |raw: &str| {
        let normalized = raw.trim().replace('\\', "/");
        if !normalized.is_empty() && seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    };
    let mut collect_from_val = |val: &serde_json::Value| {
        if let Some(s) = val.as_str() {
            push_candidate(s);
            return;
        }
        let Some(obj) = val.as_object() else {
            return;
        };
        for size in PREFERRED_SIZES {
            if let Some(p) = obj.get(*size).and_then(|v| v.as_str()) {
                push_candidate(p);
            }
        }
        let mut rest: Vec<(&str, &str)> = obj
            .iter()
            .filter(|(k, _)| !PREFERRED_SIZES.contains(&k.as_str()))
            .filter_map(|(k, v)| v.as_str().map(|s| (k.as_str(), s)))
            .collect();
        rest.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
        for (_, p) in rest {
            push_candidate(p);
        }
    };

    if let Some(icons) = manifest.get("icons") {
        collect_from_val(icons);
    }
    for action_key in ["action", "browser_action", "page_action"] {
        if let Some(di) = manifest.get(action_key).and_then(|a| a.get("default_icon")) {
            collect_from_val(di);
        }
    }
    out
}

fn parse_extension_dir(
    roaming_root: &Path,
    ext_dir: &Path,
    id: &str,
    enabled: bool,
    pinned_ids: &[String],
) -> Option<ChromeExtensionInfo> {
    let meta = read_extension_meta(roaming_root, id);
    let preferred_lang = read_configured_ui_language(roaming_root);
    parse_extension_dir_with_meta_and_lang(
        ext_dir,
        id,
        enabled,
        pinned_ids,
        meta,
        preferred_lang.as_deref(),
    )
}

fn parse_extension_dir_with_meta_and_lang(
    ext_dir: &Path,
    id: &str,
    enabled: bool,
    pinned_ids: &[String],
    meta: ExtensionMeta,
    preferred_lang: Option<&str>,
) -> Option<ChromeExtensionInfo> {
    parse_extension_dir_with_meta_and_lang_opts(
        ext_dir,
        id,
        enabled,
        pinned_ids,
        meta,
        preferred_lang,
        true,
    )
}

fn parse_extension_dir_with_meta_and_lang_opts(
    ext_dir: &Path,
    id: &str,
    enabled: bool,
    pinned_ids: &[String],
    meta: ExtensionMeta,
    preferred_lang: Option<&str>,
    include_icon: bool,
) -> Option<ChromeExtensionInfo> {
    let manifest = read_manifest_json(ext_dir)?;

    let default_locale = manifest.get("default_locale").and_then(|v| v.as_str());
    let mut i18n = ExtensionI18nResolver::new(ext_dir, preferred_lang, default_locale);
    let raw_name = manifest.get("name").and_then(|v| v.as_str()).unwrap_or(id);
    let raw_desc = manifest
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let name = i18n.resolve(raw_name);
    let description = i18n.resolve(raw_desc);
    let version = manifest
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("1.0")
        .to_string();
    let manifest_version = manifest
        .get("manifest_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(3);

    let action_obj = manifest
        .get("action")
        .or_else(|| manifest.get("browser_action"))
        .or_else(|| manifest.get("page_action"));
    let popup_path = action_obj
        .and_then(|a| a.get("default_popup"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let options_path = manifest
        .get("options_page")
        .and_then(|v| v.as_str())
        .or_else(|| {
            manifest
                .get("options_ui")
                .and_then(|o| o.get("page"))
                .and_then(|v| v.as_str())
        })
        .map(str::to_string);

    let host_permissions = extract_string_array(&manifest, "host_permissions", 16);
    let mut permissions = extract_string_array(&manifest, "permissions", 16);
    for hp in &host_permissions {
        if permissions.len() >= 24 {
            break;
        }
        if !permissions.iter().any(|p| p == hp) {
            permissions.push(hp.clone());
        }
    }

    let side_panel_path = manifest
        .get("side_panel")
        .and_then(|s| s.get("default_path"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            manifest
                .get("sidebar_action")
                .and_then(|s| s.get("default_panel"))
                .and_then(|v| v.as_str())
        })
        .map(str::to_string);

    let mut commands = Vec::new();
    if let Some(cmd_obj) = manifest.get("commands").and_then(|v| v.as_object()) {
        commands.reserve(cmd_obj.len());
        for (cmd_name, cmd_val) in cmd_obj {
            let raw_desc = cmd_val
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let desc = i18n.resolve(raw_desc);
            let suggested = cmd_val.get("suggested_key").and_then(|sk| {
                sk.get("default")
                    .or_else(|| sk.get("windows"))
                    .or_else(|| sk.get("linux"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            });
            let custom_key = meta.custom_shortcuts.get(cmd_name).cloned();
            let global = cmd_val
                .get("global")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            commands.push(ExtensionCommand {
                name: cmd_name.clone(),
                description: desc,
                suggested_key: suggested,
                custom_key,
                global,
            });
        }
    }

    let mut url_overrides = std::collections::BTreeMap::new();
    if let Some(ov) = manifest
        .get("chrome_url_overrides")
        .and_then(|v| v.as_object())
    {
        for (k, v) in ov {
            if let Some(s) = v.as_str() {
                url_overrides.insert(k.clone(), s.to_string());
            }
        }
    }

    let update_url = manifest
        .get("update_url")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| meta.update_url.clone());

    let mut security_policy = ExtensionSecurityPolicy::default();
    if let Some(csp) = manifest.get("content_security_policy") {
        if let Some(s) = csp.as_str() {
            security_policy.extension_pages_csp = Some(s.to_string());
        } else if let Some(obj) = csp.as_object() {
            security_policy.extension_pages_csp = obj
                .get("extension_pages")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            security_policy.sandbox_csp = obj
                .get("sandbox")
                .and_then(|v| v.as_str())
                .map(str::to_string);
        }
    }
    if let Some(war) = manifest
        .get("web_accessible_resources")
        .and_then(|v| v.as_array())
    {
        let mut mv2_resources = Vec::new();
        for item in war {
            if let Some(s) = item.as_str() {
                mv2_resources.push(s.to_string());
            } else if item.is_object() {
                security_policy
                    .web_accessible_resources
                    .push(WebAccessibleResourceRule {
                        resources: extract_string_array(item, "resources", usize::MAX),
                        matches: extract_string_array(item, "matches", usize::MAX),
                        use_dynamic_url: item
                            .get("use_dynamic_url")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                    });
            }
        }
        if !mv2_resources.is_empty() {
            security_policy
                .web_accessible_resources
                .push(WebAccessibleResourceRule {
                    resources: mv2_resources,
                    matches: vec!["<all_urls>".to_string()],
                    use_dynamic_url: false,
                });
        }
    }

    let icon_opt = if include_icon {
        read_extension_icon_from_dir(ext_dir, &manifest)
    } else {
        None
    };
    let has_icon = icon_opt.is_some();
    let icon_data_url = icon_opt.and_then(|(bytes, mime)| {
        if bytes.len() <= 96 * 1024 {
            Some(format!("data:{};base64,{}", mime, BASE64.encode(&bytes)))
        } else {
            None
        }
    });

    let error_count = meta.errors.len();
    let mut action_state = meta.action_state;
    if action_state.title.is_empty() {
        action_state.title = action_obj
            .and_then(|a| a.get("default_title"))
            .and_then(|v| v.as_str())
            .map(|s| i18n.resolve(s))
            .unwrap_or_else(|| name.clone());
    }

    Some(ChromeExtensionInfo {
        id: id.to_string(),
        name,
        version,
        description,
        enabled,
        pinned: pinned_ids.iter().any(|p| p == id),
        has_icon,
        icon_data_url,
        manifest_version,
        popup_path,
        options_path,
        side_panel_path,
        permissions,
        host_permissions,
        install_path: ext_dir.to_string_lossy().into_owned(),
        source_path: meta.source_path,
        runtime_id: meta.runtime_id,
        site_access_mode: meta.site_access_mode,
        allowed_sites: meta.allowed_sites,
        allow_in_incognito: meta.allow_in_incognito,
        allow_file_urls: meta.allow_file_urls,
        allow_user_scripts: meta.allow_user_scripts,
        permissions_enforced_by_runtime: false,
        runtime_enforcement_notice: "Stored preference only: Chromium CEF Extensions.loadUnpacked currently loads extensions with their manifest permissions; site-access restrictions only govern Singularity host-domain exemptions until runtime CEF hooks enforce them.".to_string(),
        commands,
        url_overrides,
        update_url,
        error_count,
        security_policy,
        action_state,
    })
}

fn resolve_safe_child_path(base_dir: &Path, rel: &str) -> Option<PathBuf> {
    let trimmed = rel.trim().trim_start_matches('/');
    let rel_path = Path::new(trimmed);
    if !is_safe_relative_extension_path(rel_path) {
        return None;
    }
    let joined = base_dir.join(rel_path);
    let canon_base = std::fs::canonicalize(base_dir).ok()?;
    let canon_target = std::fs::canonicalize(&joined).ok()?;
    if canon_target.starts_with(&canon_base) {
        Some(canon_target)
    } else {
        None
    }
}

fn list_extensions_with_lang(
    roaming_root: &Path,
    pinned_ids: &[String],
    preferred_lang: Option<&str>,
) -> Vec<ChromeExtensionInfo> {
    let mut out = Vec::new();
    for (dir, enabled) in [
        (enabled_extensions_dir(roaming_root), true),
        (disabled_extensions_dir(roaming_root), false),
    ] {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let Some(id) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_valid_extension_dir_id(id) {
                continue;
            }
            let meta = read_extension_meta(roaming_root, id);
            if let Some(info) = parse_extension_dir_with_meta_and_lang(
                &p,
                id,
                enabled,
                pinned_ids,
                meta,
                preferred_lang,
            ) {
                out.push(info);
            }
        }
    }
    out.sort_by_cached_key(|e| (!e.enabled, !e.pinned, e.name.to_lowercase()));
    out
}

/// Lists all installed Chrome extensions (both enabled in `extensions/` and disabled in `extensions-disabled/`).
pub fn list_extensions(roaming_root: &Path, pinned_ids: &[String]) -> Vec<ChromeExtensionInfo> {
    let preferred_lang = read_configured_ui_language(roaming_root);
    list_extensions_with_lang(roaming_root, pinned_ids, preferred_lang.as_deref())
}

type ExtensionsCacheEntry = (PathBuf, Option<String>, Vec<String>, Arc<[ChromeExtensionInfo]>);

static EXTENSIONS_CACHE: OnceLock<RwLock<Option<ExtensionsCacheEntry>>> = OnceLock::new();

type ExtensionSummariesCacheEntry = (PathBuf, String, Arc<[ExtensionStateSummary]>);

static EXTENSION_SUMMARIES_CACHE: OnceLock<RwLock<Option<ExtensionSummariesCacheEntry>>> =
    OnceLock::new();

type ExternalBrowsersScanCacheEntry = (std::time::Instant, Vec<DetectedExternalExtension>);

static EXTERNAL_BROWSERS_SCAN_CACHE: OnceLock<RwLock<Option<ExternalBrowsersScanCacheEntry>>> =
    OnceLock::new();

const EXTERNAL_BROWSERS_SCAN_TTL: std::time::Duration = std::time::Duration::from_secs(60);

type ExtensionHostDomainsCacheEntry = (PathBuf, Arc<[String]>);

static EXTENSION_HOST_DOMAINS_CACHE: OnceLock<RwLock<Option<ExtensionHostDomainsCacheEntry>>> =
    OnceLock::new();

type RuntimeExtIdCacheEntry = (PathBuf, String);
static RUNTIME_EXT_ID_CACHE: OnceLock<RwLock<HashMap<RuntimeExtIdCacheEntry, Option<String>>>> =
    OnceLock::new();

type ManifestKeyIdCache = HashMap<PathBuf, Option<String>>;
static MANIFEST_KEY_ID_CACHE: OnceLock<RwLock<ManifestKeyIdCache>> = OnceLock::new();

/// Cached lookup for the Chromium public-key-derived 32-char extension ID from `manifest.json`
/// so CEF IO/UI threads never perform repeated disk reads.
pub fn cached_manifest_derived_extension_id(ext_dir: &Path) -> Option<String> {
    let lock = MANIFEST_KEY_ID_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(guard) = lock.read() {
        if let Some(hit) = guard.get(ext_dir) {
            return hit.clone();
        }
    }
    let derived = read_manifest_json(ext_dir)
        .and_then(|m| m.get("key").and_then(|v| v.as_str()).map(str::to_string))
        .and_then(|k| chromium_id_from_public_key_b64(&k));
    if let Ok(mut guard) = lock.write() {
        if guard.len() >= 128 {
            guard.clear();
        }
        guard.insert(ext_dir.to_path_buf(), derived.clone());
    }
    derived
}

/// Returns installed extensions from RAM as a shared `Arc<[ChromeExtensionInfo]>` using the
/// caller's already-known UI language (zero `profile.json` stat/read and zero Vec clone on `/api/state`).
pub fn list_extensions_cached_shared_for_lang(
    roaming_root: &Path,
    pinned_ids: &[String],
    preferred_lang: Option<&str>,
) -> Arc<[ChromeExtensionInfo]> {
    let normalized_lang = preferred_lang.filter(|l| crate::roaming_store::is_valid_language(l));
    let lock = EXTENSIONS_CACHE.get_or_init(|| RwLock::new(None));
    if let Ok(guard) = lock.read() {
        if let Some((ref cached_root, ref cached_lang, ref cached_pinned, ref items)) = *guard {
            if cached_root == roaming_root
                && cached_lang.as_deref() == normalized_lang
                && cached_pinned.as_slice() == pinned_ids
            {
                return Arc::clone(items);
            }
        }
    }
    let fresh = list_extensions_with_lang(roaming_root, pinned_ids, normalized_lang);
    let shared: Arc<[ChromeExtensionInfo]> = Arc::from(fresh);
    if let Ok(mut guard) = lock.write() {
        *guard = Some((
            roaming_root.to_path_buf(),
            normalized_lang.map(str::to_string),
            pinned_ids.to_vec(),
            Arc::clone(&shared),
        ));
    }
    shared
}

/// Returns installed extensions from RAM as a shared `Arc<[ExtensionStateSummary]>` (without
/// base64 icon payloads) for hot `/api/state` polling.
pub fn list_extension_state_summaries_cached_shared_for_lang(
    roaming_root: &Path,
    lang: &str,
) -> Arc<[ExtensionStateSummary]> {
    let lock = EXTENSION_SUMMARIES_CACHE.get_or_init(|| RwLock::new(None));
    if let Ok(guard) = lock.read() {
        if let Some((ref cached_root, ref cached_lang, ref items)) = *guard {
            if cached_root == roaming_root && cached_lang == lang {
                return Arc::clone(items);
            }
        }
    }
    let preferred_lang = if lang.is_empty() { None } else { Some(lang) };
    let reused_full = EXTENSIONS_CACHE.get().and_then(|ext_lock| {
        let guard = ext_lock.read().ok()?;
        let (cached_root, cached_lang, _, items) = guard.as_ref()?;
        if cached_root == roaming_root && cached_lang.as_deref() == preferred_lang {
            Some(Arc::clone(items))
        } else {
            None
        }
    });
    let full = reused_full
        .unwrap_or_else(|| list_extensions_cached_shared_for_lang(roaming_root, &[], preferred_lang));
    let summaries: Arc<[ExtensionStateSummary]> =
        full.iter().map(ExtensionStateSummary::from).collect();
    if let Ok(mut guard) = lock.write() {
        *guard = Some((
            roaming_root.to_path_buf(),
            lang.to_string(),
            Arc::clone(&summaries),
        ));
    }
    summaries
}

/// Applies the profile's pinned list to cached summaries.
///
/// The cache is shared with callers that do not know the pinned list, so its `pinned` flags mean
/// nothing: without this step the toolbar lost every pinned extension.
pub fn with_pinned_flags(
    summaries: Arc<[ExtensionStateSummary]>,
    pinned_ids: &[String],
) -> Arc<[ExtensionStateSummary]> {
    let is_pinned = |e: &ExtensionStateSummary| pinned_ids.contains(&e.id);
    if summaries.iter().all(|e| e.pinned == is_pinned(e)) {
        return summaries;
    }
    let mut out = summaries.to_vec();
    for e in &mut out {
        e.pinned = is_pinned(e);
    }
    out.sort_by_cached_key(|e| (!e.enabled, !e.pinned, e.name.to_lowercase()));
    out.into()
}

/// Returns installed extensions from RAM when unchanged (zero directory scans on `/api/state`).
pub fn list_extensions_cached(
    roaming_root: &Path,
    pinned_ids: &[String],
) -> Vec<ChromeExtensionInfo> {
    let lang = read_configured_ui_language(roaming_root);
    list_extensions_cached_shared_for_lang(roaming_root, pinned_ids, lang.as_deref()).to_vec()
}

/// Returns `true` if `host` is a TLD, multi-label public suffix (eTLD like `co.uk`, `com.au`,
/// `gouv.fr`), or shared hosting public suffix (`github.io`, `pages.dev`, `netlify.app`, etc.)
/// that an extension must NEVER be allowed to blanket-whitelist.
fn is_public_suffix(host: &str) -> bool {
    let mut label_iter = host.split('.');
    let Some(first_label) = label_iter.next() else {
        return true;
    };
    let Some(second_label) = label_iter.next() else {
        return true;
    };
    if first_label.is_empty() || second_label.is_empty() {
        return true;
    }
    let mut label_count = 2usize;
    for extra in label_iter {
        if extra.is_empty() {
            return true;
        }
        label_count += 1;
    }

    static MULTI_LABEL_PUBLIC_SUFFIXES: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let psl = MULTI_LABEL_PUBLIC_SUFFIXES.get_or_init(|| {
        [
            // Country second-level registries
            "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk",
            "nhs.uk", "police.uk", "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au",
            "id.au", "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "co.jp", "ne.jp", "or.jp",
            "go.jp", "ac.jp", "ed.jp", "gr.jp", "lg.jp", "com.br", "net.br", "org.br", "gov.br",
            "edu.br", "co.kr", "or.kr", "go.kr", "ne.kr", "ac.kr", "com.cn", "net.cn", "org.cn",
            "gov.cn", "edu.cn", "com.tw", "org.tw", "gov.tw", "edu.tw", "com.hk", "org.hk",
            "gov.hk", "edu.hk", "com.sg", "org.sg", "gov.sg", "edu.sg", "co.in", "net.in",
            "org.in", "gov.in", "ac.in", "nic.in", "co.za", "org.za", "gov.za", "ac.za", "co.il",
            "org.il", "gov.il", "ac.il", "com.mx", "org.mx", "gob.mx", "edu.mx", "com.ar",
            "org.ar", "gov.ar", "com.tr", "org.tr", "gov.tr", "edu.tr", "com.pl", "net.pl",
            "org.pl", "gov.pl", "edu.pl", "com.es", "nom.es", "org.es", "gob.es", "edu.es",
            "asso.fr", "nom.fr", "prd.fr", "gouv.fr", "tm.fr", "com.fr", "gv.at", "or.at",
            "ac.at", "co.at", "com.ua", "org.ua", "gov.ua", "net.ua", "com.ru", "org.ru",
            "net.ru", "pp.ru", "co.id", "or.id", "go.id", "ac.id", "com.my", "org.my", "gov.my",
            "edu.my", "com.ph", "org.ph", "gov.ph", "com.vn", "org.vn", "gov.vn", "co.th",
            "or.th", "go.th", "ac.th", "com.co", "org.co", "gov.co", "com.pe", "org.pe", "gob.pe",
            "com.ve", "com.eg", "com.sa", "com.ng", "com.pk", "com.bd", "co.ke", "co.tz",
            "com.gr", "com.pt", "com.ro", "com.hr", "com.cy", "com.mt", "eu.org", "uk.com",
            "us.com", "de.com", "eu.com", "gb.com", "no.com", "qc.com", "ru.com", "sa.com",
            "se.com", "za.com", "br.com", "cn.com", "jpn.com", "kr.com", "mex.com", "in.net",
            "uk.net", "se.net", "gb.net", "hu.net",
            // Shared multi-tenant hosting / PSL private suffixes
            "github.io", "gitlab.io", "bitbucket.io", "pages.dev", "workers.dev", "netlify.app",
            "vercel.app", "herokuapp.com", "appspot.com", "firebaseapp.com", "web.app",
            "cloudfront.net", "amazonaws.com", "s3.amazonaws.com", "azurewebsites.net",
            "blob.core.windows.net", "cloudapp.net", "googleapis.com", "googleusercontent.com",
            "blogspot.com", "wordpress.com", "tumblr.com", "glitch.me", "fly.dev", "onrender.com",
            "railway.app", "deno.dev", "surge.sh", "replit.dev", "repl.co", "ngrok.io",
            "ngrok-free.app", "trycloudflare.com", "duckdns.org", "ddns.net", "no-ip.org",
            "dyndns.org",
        ]
        .into_iter()
        .collect()
    });
    if psl.contains(host) {
        return true;
    }

    // Generic ccTLD 2nd-level registry guard (e.g., `<registry>.<cc>` with 2-letter ccTLD)
    if label_count == 2
        && second_label.len() == 2
        && second_label.bytes().all(|b| b.is_ascii_alphabetic())
        && matches!(
            first_label,
            "co" | "com" | "org" | "net" | "gov" | "gob" | "gouv" | "govt" | "edu" | "ac"
                | "mil" | "nic" | "sch" | "nom" | "asso" | "or" | "ne" | "go" | "ed" | "gr"
                | "lg" | "gv" | "id" | "me" | "ltd" | "plc"
        )
    {
        return true;
    }

    false
}

/// Extracts a concrete domain from a Chrome extension match pattern or URL
/// (e.g. `https://*.bitwarden.com/*` -> `bitwarden.com`), ignoring broad wildcards
/// like `<all_urls>`, `*://*/*`, and multi-label public suffixes (`co.uk`, `github.io`, etc.)
/// so the adblocker stays effective on normal sites.
fn extract_concrete_host_from_pattern(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s == "<all_urls>" {
        return None;
    }
    let (scheme, after_scheme) = s.split_once("://")?;
    if !matches!(scheme, "*" | "http" | "https") {
        return None;
    }
    let host_port = after_scheme.split('/').next().unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("").trim();
    let host = host
        .strip_prefix("*.")
        .unwrap_or(host)
        .trim_start_matches('.')
        .trim_end_matches('.');
    if host.is_empty()
        || host.contains('*')
        || !host.contains('.')
        || host == "localhost"
        || host == "127.0.0.1"
        || host.parse::<std::net::IpAddr>().is_ok()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        || is_public_suffix(host)
    {
        return None;
    }
    Some(host.to_string())
}

/// Zero-clone shared handle to concrete host domains declared by enabled Chrome extensions
/// (concurrent `RwLock` read + `Arc::clone`, ideal for hot CEF IO resource-load checks).
pub fn collect_installed_extension_host_domains_shared(roaming_root: &Path) -> Arc<[String]> {
    let lock = EXTENSION_HOST_DOMAINS_CACHE.get_or_init(|| RwLock::new(None));
    if let Ok(guard) = lock.read() {
        if let Some((ref cached_root, ref domains)) = *guard {
            if cached_root == roaming_root {
                return Arc::clone(domains);
            }
        }
    }

    let mut set = std::collections::BTreeSet::new();
    let dir = enabled_extensions_dir(roaming_root);
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let dir_id = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let meta = read_extension_meta(roaming_root, dir_id);
            match meta.site_access_mode {
                SiteAccessMode::OnClick => {
                    // User restricted extension to on-click only: never grant blanket manifest host exemptions.
                    continue;
                }
                SiteAccessMode::OnSpecificSites => {
                    for site in &meta.allowed_sites {
                        if let Some(host) = extract_concrete_host_from_pattern(site) {
                            set.insert(host);
                        }
                    }
                    continue;
                }
                SiteAccessMode::OnAllSites => {}
            }
            let Some(manifest) = read_manifest_json(&p) else {
                continue;
            };

            let mut patterns: Vec<&str> = Vec::new();
            // Strictly exclude `optional_host_permissions` and `homepage_url`!
            for key in ["host_permissions", "permissions"] {
                if let Some(arr) = manifest.get(key).and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            if s.contains("://") {
                                patterns.push(s);
                            }
                        }
                    }
                }
            }
            if let Some(cs_arr) = manifest.get("content_scripts").and_then(|v| v.as_array()) {
                for cs in cs_arr {
                    if let Some(m_arr) = cs.get("matches").and_then(|v| v.as_array()) {
                        for item in m_arr {
                            if let Some(s) = item.as_str() {
                                patterns.push(s);
                            }
                        }
                    }
                }
            }
            if let Some(ec_arr) = manifest
                .get("externally_connectable")
                .and_then(|e| e.get("matches"))
                .and_then(|v| v.as_array())
            {
                for item in ec_arr {
                    if let Some(s) = item.as_str() {
                        patterns.push(s);
                    }
                }
            }

            for pat in patterns {
                if let Some(host) = extract_concrete_host_from_pattern(pat) {
                    set.insert(host);
                }
            }
        }
    }

    let domains: Arc<[String]> = Arc::from(set.into_iter().collect::<Vec<String>>());
    if let Ok(mut guard) = lock.write() {
        *guard = Some((roaming_root.to_path_buf(), Arc::clone(&domains)));
    }
    domains
}

/// Collects concrete host domains declared in enabled Chrome extensions' `manifest.json`
/// (`host_permissions`, `permissions`, `content_scripts[].matches`, `externally_connectable.matches`)
/// — strictly excluding `optional_host_permissions`, `homepage_url`, and public suffixes —
/// so Singularity preserves extension auth cookies and API token-refresh calls safely.
pub fn collect_installed_extension_host_domains(roaming_root: &Path) -> Vec<String> {
    collect_installed_extension_host_domains_shared(roaming_root).to_vec()
}

/// Returns `true` when `host` equals or is a subdomain of any domain in `ext_domains`.
pub fn host_matches_extension_domains(host: &str, ext_domains: &[String]) -> bool {
    if ext_domains.is_empty() {
        return false;
    }
    let trimmed = host.trim().trim_start_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    let clean: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    };
    ext_domains.iter().any(|d| {
        clean.as_ref() == d.as_str()
            || (clean.len() > d.len()
                && clean.ends_with(d.as_str())
                && clean.as_bytes()[clean.len() - d.len() - 1] == b'.')
    })
}

/// Invalidates the cached extensions snapshot after any install, uninstall, toggle, or pin mutation.
pub fn invalidate_extensions_cache() {
    if let Some(lock) = EXTENSIONS_CACHE.get() {
        *lock.write().unwrap_or_else(|e| e.into_inner()) = None;
    }
    if let Some(lock) = EXTENSION_SUMMARIES_CACHE.get() {
        *lock.write().unwrap_or_else(|e| e.into_inner()) = None;
    }
    if let Some(lock) = EXTERNAL_BROWSERS_SCAN_CACHE.get() {
        *lock.write().unwrap_or_else(|e| e.into_inner()) = None;
    }
    if let Some(lock) = EXTENSION_HOST_DOMAINS_CACHE.get() {
        *lock.write().unwrap_or_else(|e| e.into_inner()) = None;
    }
    if let Some(lock) = PROFILE_LANG_CACHE.get() {
        *lock.write().unwrap_or_else(|e| e.into_inner()) = None;
    }
    if let Some(lock) = RUNTIME_EXT_ID_CACHE.get() {
        lock.write().unwrap_or_else(|e| e.into_inner()).clear();
    }
    if let Some(lock) = MANIFEST_KEY_ID_CACHE.get() {
        lock.write().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

fn parse_xml_numeric_entity(raw: &str, radix: u32) -> Option<char> {
    if raw.is_empty()
        || !raw.bytes().all(|b| match radix {
            16 => b.is_ascii_hexdigit(),
            _ => b.is_ascii_digit(),
        })
    {
        return None;
    }
    let stripped = raw.trim_start_matches('0');
    let digits = if stripped.is_empty() { "0" } else { stripped };
    if digits.len() > 8 {
        return None;
    }
    u32::from_str_radix(digits, radix)
        .ok()
        .and_then(char::from_u32)
}

fn decode_xml_char_entities(input: &str) -> Cow<'_, str> {
    if !input.contains('&') {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            // Bounded character-class scan (O(n) total, no arbitrary length cutoff so zero-padded
            // numeric entities like `&#000000000000106;` are always decoded).
            let rest = &input[i + 1..];
            if let Some(rel_end) =
                rest.find(|c: char| c == ';' || !(c.is_ascii_alphanumeric() || c == '#'))
            {
                if rest.as_bytes()[rel_end] == b';' {
                    let ent = &rest[..rel_end];
                    let decoded = match ent {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        "colon" => Some(':'),
                        "tab" => Some('\t'),
                        "newline" => Some('\n'),
                        _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                            parse_xml_numeric_entity(&ent[2..], 16)
                        }
                        _ if ent.starts_with('#') => parse_xml_numeric_entity(&ent[1..], 10),
                        _ => None,
                    };
                    if let Some(ch) = decoded {
                        out.push(ch);
                        i += 1 + rel_end + 1;
                        continue;
                    }
                }
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    Cow::Owned(out)
}

use crate::common::compact_ascii_lower;

fn contains_dangerous_css_or_uri(raw: &str) -> bool {
    let decoded = decode_xml_char_entities(raw);
    // Reject CSS escape sequences (`\69 mport`, `u\72 l(...)`) and CSS comments (`/*...*/`).
    if decoded.contains('\\') || decoded.contains("/*") || decoded.contains("*/") {
        return true;
    }
    let compact = compact_ascii_lower(&decoded);
    const DANGEROUS_CSS_TOKENS: &[&str] = &[
        "javascript:",
        "vbscript:",
        "data:",
        "@import",
        "expression(",
        "behavior:",
        "-moz-binding",
        "image-set(",
        "src(",
    ];
    if DANGEROUS_CSS_TOKENS.iter().any(|tok| compact.contains(tok)) {
        return true;
    }
    // Strict allowlist for every `url(...)`: permit ONLY local fragment references `url(#id)`
    // (with optional matching single/double quotes and safe `[a-z0-9_-]+` IDs).
    let mut rest = compact.as_str();
    while let Some(pos) = rest.find("url(") {
        let after = &rest[pos + 4..];
        let Some(close) = after.find(')') else {
            return true;
        };
        let arg = &after[..close];
        let inner = if (arg.starts_with('"') && arg.ends_with('"') && arg.len() >= 2)
            || (arg.starts_with('\'') && arg.ends_with('\'') && arg.len() >= 2)
        {
            &arg[1..arg.len() - 1]
        } else {
            arg
        };
        let is_safe_local_ref = inner.starts_with('#')
            && inner.len() > 1
            && inner[1..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.');
        if !is_safe_local_ref {
            return true;
        }
        rest = &after[close + 1..];
    }
    false
}

/// Strict allowlist SVG icon sanitizer/validator:
/// - Rejects `<!DOCTYPE`, `<!ENTITY`, `<![CDATA[`, `<?xml-stylesheet`, and malformed tags.
/// - Allows ONLY safe static vector SVG elements (blocking `<script>`, `<*:script>`,
///   `<foreignObject>`, SMIL `<set>`/`<animate*>`, `<iframe>`, `<object>`, `<embed>`, `<a>`, etc.).
/// - Rejects ALL `on*` event attributes (with or without spaces around `=`, with or without namespace).
/// - Rejects `javascript:`, `vbscript:`, `data:`, and external URLs in `href`/`xlink:href`/`src`/CSS.
pub fn is_safe_svg_icon(bytes: &[u8]) -> bool {
    let Ok(txt) = std::str::from_utf8(bytes) else {
        return false;
    };
    if txt.contains('\0') {
        return false;
    }
    let lower_full = txt.to_ascii_lowercase();
    if lower_full.contains("<!doctype")
        || lower_full.contains("<!entity")
        || lower_full.contains("<![cdata[")
        || lower_full.contains("<?xml-stylesheet")
    {
        return false;
    }

    const ALLOWED_SVG_ELEMENTS: &[&str] = &[
        "svg", "g", "defs", "title", "desc", "metadata", "symbol", "use", "path", "circle",
        "ellipse", "rect", "line", "polyline", "polygon", "lineargradient", "radialgradient",
        "stop", "clippath", "mask", "pattern", "filter", "fegaussianblur", "feoffset", "feblend",
        "fecolormatrix", "fecomponenttransfer", "fefunca", "fefuncr", "fefuncg", "fefuncb",
        "fecomposite", "feflood", "femerge", "femergenode", "fedropshadow", "text", "tspan",
        "style", "switch", "marker", "view",
    ];

    let b = txt.as_bytes();
    let len = b.len();
    let mut i = 0usize;
    let mut saw_svg_root = false;
    let mut in_style = false;
    let mut style_start = 0usize;

    while i < len {
        if b[i] != b'<' {
            i += 1;
            continue;
        }
        // Comment `<!-- ... -->`
        if txt[i..].starts_with("<!--") {
            let Some(end_rel) = txt[i + 4..].find("-->") else {
                return false;
            };
            i += 4 + end_rel + 3;
            continue;
        }
        // Processing instruction: allow ONLY `<?xml ... ?>`
        if txt[i..].starts_with("<?") {
            let Some(end_rel) = txt[i + 2..].find("?>") else {
                return false;
            };
            let pi = txt[i + 2..i + 2 + end_rel].trim_start();
            let pi_name = pi.split_whitespace().next().unwrap_or("");
            if !pi_name.eq_ignore_ascii_case("xml") {
                return false;
            }
            i += 2 + end_rel + 2;
            continue;
        }
        // Reject any other `<!...` declaration
        if i + 1 < len && b[i + 1] == b'!' {
            return false;
        }

        // Parse tag until matching `>` respecting quoted attribute values
        let tag_start = i + 1;
        let mut j = tag_start;
        let mut quote: u8 = 0;
        while j < len {
            let ch = b[j];
            if quote != 0 {
                if ch == quote {
                    quote = 0;
                }
            } else if ch == b'"' || ch == b'\'' {
                quote = ch;
            } else if ch == b'>' {
                break;
            }
            j += 1;
        }
        if j >= len || quote != 0 {
            return false;
        }
        let inner = txt[tag_start..j].trim();
        let is_closing = inner.starts_with('/');
        let inner_body = inner.trim_start_matches('/').trim_end_matches('/').trim();
        if inner_body.is_empty() {
            return false;
        }

        let name_end = inner_body
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(inner_body.len());
        let raw_tag_name = &inner_body[..name_end];
        let local_tag = raw_tag_name
            .rsplit(':')
            .next()
            .unwrap_or(raw_tag_name)
            .to_ascii_lowercase();

        if !ALLOWED_SVG_ELEMENTS.contains(&local_tag.as_str()) {
            return false;
        }

        if in_style {
            if !is_closing || inner.ends_with('/') || local_tag != "style" {
                return false;
            }
            let style_body = &txt[style_start..i];
            if contains_dangerous_css_or_uri(style_body) {
                return false;
            }
            in_style = false;
            i = j + 1;
            continue;
        }

        if is_closing {
            i = j + 1;
            continue;
        }

        if local_tag == "svg" {
            saw_svg_root = true;
        }
        if local_tag == "style" && !inner.ends_with('/') {
            in_style = true;
            style_start = j + 1;
        }

        // Parse and validate every attribute in the opening tag
        let attrs = &inner_body[name_end..];
        let ab = attrs.as_bytes();
        let alen = ab.len();
        let mut p = 0usize;
        while p < alen {
            while p < alen && (ab[p].is_ascii_whitespace() || ab[p] == b'/') {
                p += 1;
            }
            if p >= alen {
                break;
            }
            let a_start = p;
            while p < alen && !ab[p].is_ascii_whitespace() && ab[p] != b'=' {
                p += 1;
            }
            let raw_attr_name = &attrs[a_start..p];
            if raw_attr_name.is_empty() {
                return false;
            }
            let local_attr = raw_attr_name
                .rsplit(':')
                .next()
                .unwrap_or(raw_attr_name)
                .to_ascii_lowercase();

            // Block ALL `on*` event handler attributes (regardless of whitespace around `=`)
            if local_attr.starts_with("on") {
                return false;
            }

            while p < alen && ab[p].is_ascii_whitespace() {
                p += 1;
            }
            let attr_val = if p < alen && ab[p] == b'=' {
                p += 1;
                while p < alen && ab[p].is_ascii_whitespace() {
                    p += 1;
                }
                if p >= alen {
                    return false;
                }
                if ab[p] == b'"' || ab[p] == b'\'' {
                    let q = ab[p];
                    let vs = p + 1;
                    let mut ve = vs;
                    while ve < alen && ab[ve] != q {
                        ve += 1;
                    }
                    if ve >= alen {
                        return false;
                    }
                    p = ve + 1;
                    &attrs[vs..ve]
                } else {
                    let vs = p;
                    while p < alen && !ab[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    &attrs[vs..p]
                }
            } else {
                ""
            };

            if attr_val.is_empty() {
                continue;
            }

            let decoded_val = decode_xml_char_entities(attr_val);
            let compact_val = compact_ascii_lower(&decoded_val);

            if compact_val.contains("javascript:")
                || compact_val.contains("vbscript:")
                || compact_val.contains("data:")
            {
                return false;
            }
            if matches!(local_attr.as_str(), "href" | "src" | "action" | "formaction") {
                // Only allow strict local fragment references (`#id`) on SVG elements like `<use>` / gradients
                let trimmed_val = decoded_val.trim();
                let valid_local_frag = trimmed_val.is_empty()
                    || (trimmed_val.starts_with('#')
                        && trimmed_val.len() > 1
                        && trimmed_val[1..]
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.'));
                if !valid_local_frag {
                    return false;
                }
            }
            let is_css_presentation_attr = matches!(
                local_attr.as_str(),
                "style"
                    | "fill"
                    | "stroke"
                    | "filter"
                    | "clip-path"
                    | "mask"
                    | "cursor"
                    | "marker-start"
                    | "marker-mid"
                    | "marker-end"
            );
            if (is_css_presentation_attr
                || compact_val.contains("url(")
                || decoded_val.contains('\\')
                || decoded_val.contains("/*"))
                && contains_dangerous_css_or_uri(attr_val)
            {
                return false;
            }
        }

        i = j + 1;
    }

    saw_svg_root && !in_style
}

fn detect_icon_mime(path: &Path, bytes: &[u8]) -> Option<&'static str> {
    if bytes.is_empty() {
        return None;
    }
    // 1. Magic-byte sniffing for reliable raster image formats
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) || bytes.starts_with(&[0x00, 0x00, 0x02, 0x00])
    {
        return Some("image/x-icon");
    }
    if bytes.starts_with(b"BM") {
        return Some("image/bmp");
    }
    if bytes.len() >= 12
        && &bytes[4..8] == b"ftyp"
        && (&bytes[8..12] == b"avif"
            || &bytes[8..12] == b"avis"
            || bytes
                .get(12..bytes.len().min(32))
                .is_some_and(|rest| rest.windows(4).any(|w| w == b"avif" || w == b"avis")))
    {
        return Some("image/avif");
    }

    // 2. Strict allowlist SVG validation (blocks scripts, SMIL, foreignObject, on*, DOCTYPE/ENTITY/CDATA, external URLs)
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let trimmed_bytes = {
        let mut s = bytes;
        if let Some(stripped) = s.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
            s = stripped;
        }
        while let Some((&first, rest)) = s.split_first() {
            if first.is_ascii_whitespace() {
                s = rest;
            } else {
                break;
            }
        }
        s
    };
    let looks_like_svg = ext.eq_ignore_ascii_case("svg")
        || (trimmed_bytes.len() >= 4 && trimmed_bytes[..4].eq_ignore_ascii_case(b"<svg"))
        || (trimmed_bytes.len() >= 5 && trimmed_bytes[..5].eq_ignore_ascii_case(b"<?xml"));
    if looks_like_svg {
        return if is_safe_svg_icon(bytes) {
            Some("image/svg+xml")
        } else {
            None
        };
    }

    // 3. Fallback by file extension when magic bytes were not recognized
    if ext.eq_ignore_ascii_case("png") {
        Some("image/png")
    } else if ext.eq_ignore_ascii_case("webp") {
        Some("image/webp")
    } else if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
        Some("image/jpeg")
    } else if ext.eq_ignore_ascii_case("ico") {
        Some("image/x-icon")
    } else if ext.eq_ignore_ascii_case("gif") {
        Some("image/gif")
    } else if ext.eq_ignore_ascii_case("avif") {
        Some("image/avif")
    } else if ext.eq_ignore_ascii_case("bmp") {
        Some("image/bmp")
    } else {
        None
    }
}

fn read_extension_icon_from_dir(
    ext_dir: &Path,
    manifest: &serde_json::Value,
) -> Option<(Vec<u8>, &'static str)> {
    for rel in collect_manifest_icon_rel_paths(manifest) {
        let normalized = rel.trim().replace('\\', "/");
        let trimmed = normalized.trim_start_matches('/');
        let Some(icon_path) = resolve_safe_child_path(ext_dir, trimmed) else {
            continue;
        };
        let Ok(bytes) = read_file_bounded(
            &icon_path,
            2 * 1024 * 1024,
            "Extension icon exceeds 2 MiB limit",
        ) else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        let Some(mime) = detect_icon_mime(&icon_path, &bytes) else {
            continue;
        };
        return Some((bytes, mime));
    }
    None
}

/// Reads the real icon image bytes and MIME type for an installed Chrome extension.
pub fn read_extension_icon(roaming_root: &Path, id: &str) -> Option<(Vec<u8>, &'static str)> {
    if !is_valid_extension_dir_id(id) {
        return None;
    }
    let candidates = [
        enabled_extensions_dir(roaming_root).join(id),
        disabled_extensions_dir(roaming_root).join(id),
    ];
    for ext_dir in candidates {
        let Some(manifest) = read_manifest_json(&ext_dir) else {
            continue;
        };
        if let Some(icon) = read_extension_icon_from_dir(&ext_dir, &manifest) {
            return Some(icon);
        }
    }
    None
}

fn read_pb_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut out = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() && shift < 64 {
        let b = buf[*pos];
        *pos += 1;
        out |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(out);
        }
        shift += 7;
    }
    None
}

fn visit_pb_bytes_fields<'a>(
    buf: &'a [u8],
    target_field: u64,
    mut on_match: impl FnMut(&'a [u8]) -> bool,
) -> Option<()> {
    let mut pos = 0usize;
    while pos < buf.len() {
        let tag = read_pb_varint(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match wire_type {
            0 => {
                let _ = read_pb_varint(buf, &mut pos)?;
            }
            1 => {
                pos = pos.checked_add(8)?;
                if pos > buf.len() {
                    return None;
                }
            }
            2 => {
                let len = usize::try_from(read_pb_varint(buf, &mut pos)?).ok()?;
                let end = pos.checked_add(len)?;
                if end > buf.len() {
                    return None;
                }
                let slice = &buf[pos..end];
                pos = end;
                if field_num == target_field && !on_match(slice) {
                    return Some(());
                }
            }
            5 => {
                pos = pos.checked_add(4)?;
                if pos > buf.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(())
}

fn extract_pb_bytes_field(buf: &[u8], target_field: u64) -> Option<&[u8]> {
    let mut found = None;
    visit_pb_bytes_fields(buf, target_field, |slice| {
        found = Some(slice);
        false
    })?;
    found
}

fn extract_all_pb_bytes_fields(buf: &[u8], target_field: u64) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    visit_pb_bytes_fields(buf, target_field, |slice| {
        out.push(slice);
        true
    })?;
    Some(out)
}

/// Pure-Rust FIPS 180-4 SHA-1 (used exclusively for legacy CRX2 RSA-SHA1 signature verification).
/// Streams 64-byte blocks directly in-place with zero heap allocation (avoids copying up to 32 MiB).
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    #[inline]
    fn compress_block(state: &mut [u32; 5], chunk: &[u8; 64]) {
        let mut w = [0u32; 80];
        for (dst, word_bytes) in w[..16].iter_mut().zip(chunk.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(*word_bytes);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = *state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }

    let mut state: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let (chunks, rem) = data.as_chunks::<64>();
    for chunk in chunks {
        compress_block(&mut state, chunk);
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let tail_len = if rem.len() < 56 { 64 } else { 128 };
    tail[tail_len - 8..tail_len].copy_from_slice(&bit_len.to_be_bytes());
    for chunk in tail[..tail_len].as_chunks::<64>().0 {
        compress_block(&mut state, chunk);
    }

    let mut out = [0u8; 20];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn read_der_tlv(buf: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    if buf.len() < 2 || buf[0] != expected_tag {
        return None;
    }
    let first = buf[1];
    let (len, hdr_len) = if first < 0x80 {
        (first as usize, 2usize)
    } else {
        let count = (first & 0x7F) as usize;
        if count == 0 || count > 4 || buf.len() < 2 + count || buf[2] == 0 {
            return None;
        }
        let mut val = 0usize;
        for &b in &buf[2..2 + count] {
            val = (val << 8) | (b as usize);
        }
        if val < 0x80 {
            return None;
        }
        (val, 2 + count)
    };
    let end = hdr_len.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some((&buf[hdr_len..end], &buf[end..]))
}

fn parse_der_positive_uint(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let (raw, rest) = read_der_tlv(buf, 0x02)?;
    if raw.is_empty() || (raw[0] & 0x80) != 0 {
        return None;
    }
    let stripped = if raw[0] == 0x00 {
        if raw.len() == 1 || (raw[1] & 0x80) == 0 {
            return None;
        }
        &raw[1..]
    } else {
        raw
    };
    Some((stripped, rest))
}

fn parse_rsa_spki_der(spki: &[u8], min_modulus_bytes: usize) -> Result<(&[u8], &[u8]), String> {
    const RSA_ENCRYPTION_OID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
    let (seq, rem) = read_der_tlv(spki, 0x30).ok_or("Invalid RSA SPKI SEQUENCE")?;
    if !rem.is_empty() {
        return Err("Trailing bytes after RSA SPKI".into());
    }
    let (alg_id, after_alg) = read_der_tlv(seq, 0x30).ok_or("Invalid AlgorithmIdentifier")?;
    let (oid, alg_params) = read_der_tlv(alg_id, 0x06).ok_or("Invalid algorithm OID")?;
    if oid != RSA_ENCRYPTION_OID {
        return Err("Unsupported public key algorithm (expected rsaEncryption)".into());
    }
    if !alg_params.is_empty() && alg_params != [0x05, 0x00] {
        return Err("Invalid RSA AlgorithmIdentifier parameters".into());
    }
    let (bit_str, after_bs) =
        read_der_tlv(after_alg, 0x03).ok_or("Invalid subjectPublicKey BIT STRING")?;
    if !after_bs.is_empty() || bit_str.len() < 2 || bit_str[0] != 0x00 {
        return Err("Malformed subjectPublicKey BIT STRING".into());
    }
    let (rsa_seq, rsa_rem) =
        read_der_tlv(&bit_str[1..], 0x30).ok_or("Invalid RSAPublicKey SEQUENCE")?;
    if !rsa_rem.is_empty() {
        return Err("Trailing bytes in RSAPublicKey".into());
    }
    let (n, after_n) = parse_der_positive_uint(rsa_seq).ok_or("Invalid RSA modulus")?;
    let (e, after_e) = parse_der_positive_uint(after_n).ok_or("Invalid RSA exponent")?;
    if !after_e.is_empty() {
        return Err("Trailing bytes after RSA exponent".into());
    }
    if n.len() < min_modulus_bytes || n.len() > 512 || (n[n.len() - 1] & 1) == 0 {
        return Err("Unsupported or weak RSA modulus".into());
    }
    if e.is_empty() || e.len() > 8 || (e[e.len() - 1] & 1) == 0 || (e.len() == 1 && e[0] < 3) {
        return Err("Unsupported or invalid RSA exponent".into());
    }
    Ok((n, e))
}

fn be_bytes_to_limbs(be: &[u8], limb_count: usize) -> Vec<u32> {
    let mut limbs = vec![0u32; limb_count];
    for (idx, &byte) in be.iter().rev().enumerate() {
        let limb_idx = idx / 4;
        if limb_idx < limb_count {
            limbs[limb_idx] |= (byte as u32) << ((idx % 4) * 8);
        }
    }
    limbs
}

fn limbs_to_be_bytes(limbs: &[u32], out_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; out_len];
    for idx in 0..out_len {
        let limb_idx = idx / 4;
        let shift = (idx % 4) * 8;
        let b = if limb_idx < limbs.len() {
            ((limbs[limb_idx] >> shift) & 0xFF) as u8
        } else {
            0
        };
        out[out_len - 1 - idx] = b;
    }
    out
}

fn cmp_limbs(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
    for i in (0..a.len().max(b.len())).rev() {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        if av != bv {
            return av.cmp(&bv);
        }
    }
    std::cmp::Ordering::Equal
}

fn inv_mod_2_32(a: u32) -> u32 {
    let mut x = a;
    for _ in 0..5 {
        x = x.wrapping_mul(2u32.wrapping_sub(a.wrapping_mul(x)));
    }
    x
}

#[inline]
fn sub_limbs_in_place(a: &mut [u32], n: &[u32]) {
    let mut borrow: u64 = 0;
    for j in 0..n.len() {
        let nj = (n[j] as u64) + borrow;
        let aj = a[j] as u64;
        if aj >= nj {
            a[j] = (aj - nj) as u32;
            borrow = 0;
        } else {
            a[j] = ((1u64 << 32) + aj - nj) as u32;
            borrow = 1;
        }
    }
}

fn mont_mul_into(
    a: &[u32],
    b: &[u32],
    n: &[u32],
    n0_inv: u32,
    t: &mut [u32],
    out: &mut [u32],
) {
    let m = n.len();
    t[..m + 2].fill(0);
    for &ai_u32 in a.iter().take(m) {
        let ai = ai_u32 as u64;
        let mut carry: u64 = 0;
        for j in 0..m {
            let prod = (t[j] as u64) + ai * (b[j] as u64) + carry;
            t[j] = prod as u32;
            carry = prod >> 32;
        }
        let sum = (t[m] as u64) + carry;
        t[m] = sum as u32;
        t[m + 1] = (sum >> 32) as u32;

        let u = t[0].wrapping_mul(n0_inv) as u64;
        let prod0 = (t[0] as u64) + u * (n[0] as u64);
        let mut carry2: u64 = prod0 >> 32;
        for j in 1..m {
            let prod = (t[j] as u64) + u * (n[j] as u64) + carry2;
            t[j - 1] = prod as u32;
            carry2 = prod >> 32;
        }
        let sum2 = (t[m] as u64) + carry2;
        t[m - 1] = sum2 as u32;
        t[m] = t[m + 1] + (sum2 >> 32) as u32;
        t[m + 1] = 0;
    }
    if t[m] != 0 || cmp_limbs(&t[..m], n) != std::cmp::Ordering::Less {
        sub_limbs_in_place(&mut t[..m], n);
    }
    out[..m].copy_from_slice(&t[..m]);
}

fn compute_r2_mod_n(n: &[u32]) -> Vec<u32> {
    let m = n.len();
    let mut r = vec![0u32; m];
    r[0] = 1;
    for _ in 0..(2 * 32 * m) {
        let mut carry = 0u32;
        for limb in &mut r {
            let next_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 || cmp_limbs(&r, n) != std::cmp::Ordering::Less {
            sub_limbs_in_place(&mut r, n);
        }
    }
    r
}

fn rsa_mod_pow(base_be: &[u8], exp_be: &[u8], mod_be: &[u8]) -> Result<Vec<u8>, String> {
    let k = mod_be.len();
    let m = k.div_ceil(4);
    let n = be_bytes_to_limbs(mod_be, m);
    let b = be_bytes_to_limbs(base_be, m);
    if base_be.len() > k || cmp_limbs(&b, &n) != std::cmp::Ordering::Less {
        return Err("RSA signature representative out of range".into());
    }
    let n0_inv = inv_mod_2_32(n[0]).wrapping_neg();
    let r2 = compute_r2_mod_n(&n);
    let mut scratch = vec![0u32; m + 2];
    let mut base_mont = vec![0u32; m];
    mont_mul_into(&b, &r2, &n, n0_inv, &mut scratch, &mut base_mont);
    let mut one = vec![0u32; m];
    one[0] = 1;
    let mut acc_mont = vec![0u32; m];
    mont_mul_into(&one, &r2, &n, n0_inv, &mut scratch, &mut acc_mont);
    let mut tmp_mont = vec![0u32; m];

    let mut started = false;
    for &eb in exp_be {
        if !started && eb == 0 {
            continue;
        }
        for bit in (0..8).rev() {
            let bit_set = ((eb >> bit) & 1) == 1;
            if !started {
                if !bit_set {
                    continue;
                }
                acc_mont.copy_from_slice(&base_mont);
                started = true;
                continue;
            }
            mont_mul_into(&acc_mont, &acc_mont, &n, n0_inv, &mut scratch, &mut tmp_mont);
            std::mem::swap(&mut acc_mont, &mut tmp_mont);
            if bit_set {
                mont_mul_into(&acc_mont, &base_mont, &n, n0_inv, &mut scratch, &mut tmp_mont);
                std::mem::swap(&mut acc_mont, &mut tmp_mont);
            }
        }
    }
    mont_mul_into(&acc_mont, &one, &n, n0_inv, &mut scratch, &mut tmp_mont);
    Ok(limbs_to_be_bytes(&tmp_mont, k))
}

fn verify_rsa_pkcs1v15_digest(
    spki_der: &[u8],
    digest: &[u8],
    digest_info_prefix: &[u8],
    signature: &[u8],
    min_modulus_bytes: usize,
) -> Result<(), String> {
    let (n, e) = parse_rsa_spki_der(spki_der, min_modulus_bytes)?;
    let k = n.len();
    if signature.len() != k {
        return Err("Invalid RSA signature length".into());
    }
    let t_len = digest_info_prefix.len() + digest.len();
    if k < t_len + 11 {
        return Err("RSA modulus too small for PKCS#1 v1.5 padding".into());
    }
    let em = rsa_mod_pow(signature, e, n)?;
    let ps_len = k - t_len - 3;
    let mut expected = Vec::with_capacity(k);
    expected.push(0x00);
    expected.push(0x01);
    expected.resize(2 + ps_len, 0xFF);
    expected.push(0x00);
    expected.extend_from_slice(digest_info_prefix);
    expected.extend_from_slice(digest);

    if bool::from(em.as_slice().ct_eq(expected.as_slice())) {
        Ok(())
    } else {
        Err("RSA PKCS#1 v1.5 signature verification failed".into())
    }
}

fn verify_rsa_pkcs1v15_sha256(spki_der: &[u8], digest: &[u8; 32], sig: &[u8]) -> Result<(), String> {
    const SHA256_DIGEST_INFO_PREFIX: &[u8] = &[
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    verify_rsa_pkcs1v15_digest(spki_der, digest, SHA256_DIGEST_INFO_PREFIX, sig, 256)
}

fn verify_rsa_pkcs1v15_sha1(spki_der: &[u8], digest: &[u8; 20], sig: &[u8]) -> Result<(), String> {
    const SHA1_DIGEST_INFO_PREFIX: &[u8] = &[
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
    ];
    // Enforce >= 2048-bit RSA modulus even when legacy CRX2 is explicitly opted in locally.
    verify_rsa_pkcs1v15_digest(spki_der, digest, SHA1_DIGEST_INFO_PREFIX, sig, 256)
}

fn encode_crx_id_bytes(id_16: &[u8; 16]) -> String {
    let mut id = String::with_capacity(32);
    for &b in id_16 {
        id.push((b'a' + (b >> 4)) as char);
        id.push((b'a' + (b & 0x0F)) as char);
    }
    id
}

fn chromium_id_bytes_from_spki(spki: &[u8]) -> [u8; 16] {
    let digest = Sha256::digest(spki);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Cryptographically verified CRX3 (or explicitly opted-in local RSA-2048 CRX2) metadata
/// bound to its 32-char extension ID.
#[derive(Debug, Clone)]
pub struct VerifiedCrxPackage {
    pub derived_id: String,
    pub public_key_b64: String,
    pub zip_offset: usize,
}

/// Performs full cryptographic verification of a CRX3 (`CrxFileHeader` + `SignedData.crx_id` +
/// `"CRX3 SignedData\0"` RSA-2048+ PKCS#1 v1.5 SHA-256) package, strictly binding the derived
/// SHA-256 public-key ID to `expected_ext_id` (if given). Legacy CRX2 (SHA-1) is rejected by
/// default to prevent cryptographic downgrade attacks.
pub fn verify_crx_package(
    raw: &[u8],
    expected_ext_id: Option<&str>,
) -> Result<VerifiedCrxPackage, String> {
    verify_crx_package_with_options(raw, expected_ext_id, false)
}

/// Performs CRX cryptographic verification with explicit opt-in control for legacy local CRX2
/// (requiring >= 2048-bit RSA even when opted in; never enabled for Chrome Web Store downloads).
pub fn verify_crx_package_with_options(
    raw: &[u8],
    expected_ext_id: Option<&str>,
    allow_legacy_crx2: bool,
) -> Result<VerifiedCrxPackage, String> {
    if raw.len() < 16 || !raw.starts_with(b"Cr24") {
        return Err("Invalid CRX package header (expected Cr24 magic).".into());
    }
    if raw.len() > MAX_CRX_BYTES {
        return Err("Extension package is too large (> 32 MiB).".into());
    }
    let version = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    match version {
        2 => {
            if !allow_legacy_crx2 {
                return Err(
                    "Legacy CRX2 (SHA-1) packages are disabled; use a CRX3 (RSA-SHA256) package (or set SINGULARITY_ALLOW_LEGACY_LOCAL_CRX2=1 for local RSA-2048 CRX2 only)."
                        .into(),
                );
            }
            let pk_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
            let sig_len = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
            if !(32..=4096).contains(&pk_len) || !(256..=512).contains(&sig_len) {
                return Err(
                    "CRX2 header has invalid key or signature length (RSA >= 2048 bits required)."
                        .into(),
                );
            }
            let sig_start = 16usize
                .checked_add(pk_len)
                .ok_or_else(|| "CRX2 header length overflow.".to_string())?;
            let zip_offset = sig_start
                .checked_add(sig_len)
                .ok_or_else(|| "CRX2 header length overflow.".to_string())?;
            if zip_offset >= raw.len() || !raw[zip_offset..].starts_with(b"PK\x03\x04") {
                return Err("CRX2 package missing embedded ZIP archive.".into());
            }
            let pubkey_der = &raw[16..sig_start];
            let sig = &raw[sig_start..zip_offset];
            let zip_bytes = &raw[zip_offset..];

            let derived_id = encode_crx_id_bytes(&chromium_id_bytes_from_spki(pubkey_der));
            if let Some(exp) = expected_ext_id {
                if !derived_id.eq_ignore_ascii_case(exp.trim()) {
                    return Err(format!(
                        "CRX2 extension ID mismatch: key derives '{}' but '{}' was requested.",
                        derived_id, exp
                    ));
                }
            }

            let digest = sha1_digest(zip_bytes);
            verify_rsa_pkcs1v15_sha1(pubkey_der, &digest, sig)
                .map_err(|e| format!("CRX2 cryptographic signature check failed: {}", e))?;

            Ok(VerifiedCrxPackage {
                derived_id,
                public_key_b64: BASE64.encode(pubkey_der),
                zip_offset,
            })
        }
        3 => {
            let hdr_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
            let zip_offset = 12usize
                .checked_add(hdr_len)
                .ok_or_else(|| "CRX3 header length overflow.".to_string())?;
            if hdr_len == 0 || zip_offset >= raw.len() || !raw[zip_offset..].starts_with(b"PK\x03\x04") {
                return Err("CRX3 package missing valid header or embedded ZIP archive.".into());
            }
            let header = &raw[12..zip_offset];
            let zip_bytes = &raw[zip_offset..];

            // CrxFileHeader.signed_header_data (field 10000) is mandatory in CRX3
            let signed_header_data = extract_pb_bytes_field(header, 10000)
                .ok_or_else(|| "CRX3 header missing signed_header_data.".to_string())?;
            let crx_id_slice = extract_pb_bytes_field(signed_header_data, 1)
                .ok_or_else(|| "CRX3 signed_header_data missing crx_id.".to_string())?;
            let crx_id_arr: [u8; 16] = crx_id_slice
                .try_into()
                .map_err(|_| "CRX3 crx_id must be exactly 16 bytes.".to_string())?;
            let header_ext_id = encode_crx_id_bytes(&crx_id_arr);

            if let Some(exp) = expected_ext_id {
                if !header_ext_id.eq_ignore_ascii_case(exp.trim()) {
                    return Err(format!(
                        "CRX3 extension ID mismatch: signed_header_data binds '{}' but '{}' was requested.",
                        header_ext_id, exp
                    ));
                }
            }

            // Build exact CRX3 signed payload digest:
            // SHA-256("CRX3 SignedData\0" || le32(signed_header_data.len()) || signed_header_data || zip)
            let mut hasher = Sha256::new();
            hasher.update(b"CRX3 SignedData\x00");
            hasher.update((signed_header_data.len() as u32).to_le_bytes());
            hasher.update(signed_header_data);
            hasher.update(zip_bytes);
            let digest: [u8; 32] = hasher.finalize().into();

            let rsa_proofs = extract_all_pb_bytes_fields(header, 2)
                .ok_or_else(|| "Malformed CRX3 protobuf header.".to_string())?;
            let mut matched_pk_b64: Option<String> = None;
            for proof in rsa_proofs {
                let Some(pk) = extract_pb_bytes_field(proof, 1) else {
                    continue;
                };
                let Some(sig) = extract_pb_bytes_field(proof, 2) else {
                    continue;
                };
                if pk.len() < 32 || pk.len() > 4096 {
                    continue;
                }
                let pk_id = chromium_id_bytes_from_spki(pk);
                if bool::from(pk_id.ct_eq(&crx_id_arr)) {
                    verify_rsa_pkcs1v15_sha256(pk, &digest, sig)
                        .map_err(|e| format!("CRX3 cryptographic signature check failed: {}", e))?;
                    matched_pk_b64 = Some(BASE64.encode(pk));
                }
            }

            let Some(public_key_b64) = matched_pk_b64 else {
                return Err(
                    "CRX3 header contains no valid RSA-SHA256 proof matching the declared crx_id."
                        .into(),
                );
            };

            Ok(VerifiedCrxPackage {
                derived_id: header_ext_id,
                public_key_b64,
                zip_offset,
            })
        }
        other => Err(format!("Unsupported CRX version ({}).", other)),
    }
}

/// Extracts the base64-encoded SubjectPublicKeyInfo (`"key"`) from a CRX2 or CRX3 package header
/// so unpacked installation preserves the exact deterministic 32-character Chrome Web Store ID.
pub fn extract_crx_public_key_b64(raw: &[u8]) -> Option<String> {
    if raw.len() < 16 || !raw.starts_with(b"Cr24") {
        return None;
    }
    let version = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    match version {
        3 => {
            let hdr_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
            let end = 12usize.checked_add(hdr_len)?;
            if end > raw.len() {
                return None;
            }
            let header = &raw[12..end];
            let target_crx_id: Option<[u8; 16]> = extract_pb_bytes_field(header, 10000)
                .and_then(|shd| extract_pb_bytes_field(shd, 1))
                .and_then(|s| s.try_into().ok());

            // Prefer the proof whose SHA-256 prefix matches `signed_header_data.crx_id`
            let mut first_pk: Option<String> = None;
            for proof_field in [2u64, 3u64] {
                let Some(proofs) = extract_all_pb_bytes_fields(header, proof_field) else {
                    continue;
                };
                for proof in proofs {
                    if let Some(pk) = extract_pb_bytes_field(proof, 1) {
                        if pk.len() >= 32 && pk.len() <= 4096 {
                            if let Some(ref wanted) = target_crx_id {
                                if chromium_id_bytes_from_spki(pk) == *wanted {
                                    return Some(BASE64.encode(pk));
                                }
                            }
                            if first_pk.is_none() {
                                first_pk = Some(BASE64.encode(pk));
                            }
                        }
                    }
                }
            }
            first_pk
        }
        2 => {
            let pk_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
            let end = 16usize.checked_add(pk_len)?;
            if (32..=4096).contains(&pk_len) && end <= raw.len() {
                return Some(BASE64.encode(&raw[16..end]));
            }
            None
        }
        _ => None,
    }
}

/// Computes Chromium's exact 32-char extension ID (`a`..=`p`) from a base64 `"key"` string.
pub fn chromium_id_from_public_key_b64(key_b64: &str) -> Option<String> {
    let clean: String = key_b64.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = BASE64.decode(clean.as_bytes()).ok()?;
    Some(encode_crx_id_bytes(&chromium_id_bytes_from_spki(&bytes)))
}

pub fn find_runtime_extension_id(
    roaming_root: &Path,
    ext_dir: &Path,
    dir_id: &str,
    ext_name: &str,
) -> Option<String> {
    let _ = ext_name;
    let cache_key = (roaming_root.to_path_buf(), dir_id.to_ascii_lowercase());
    let cache_lock = RUNTIME_EXT_ID_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(guard) = cache_lock.read() {
        if let Some(cached) = guard.get(&cache_key) {
            return cached.clone();
        }
    }

    let profile_dirs = [
        roaming_root.join("cef-profile").join("Default"),
        roaming_root.join("cef-profile"),
        roaming_root
            .join("browser-engine")
            .join("EBWebView")
            .join("Default"),
    ];
    let norm_target = ext_dir
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let suffix_match = if dir_id.is_empty() {
        String::new()
    } else {
        format!("\\extensions\\{}", dir_id.to_ascii_lowercase())
    };
    let mut resolved: Option<String> = None;

    'outer: for profile_dir in &profile_dirs {
        for fname in ["Preferences", "Secure Preferences"] {
            let p = profile_dir.join(fname);
            let Ok(raw) = read_file_bounded(
                &p,
                MAX_PREFERENCES_JSON_BYTES,
                "Chromium Preferences file exceeds 8 MiB limit.",
            ) else {
                continue;
            };
            let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
                continue;
            };
            let Some(settings) = val
                .get("extensions")
                .and_then(|e| e.get("settings"))
                .and_then(|s| s.as_object())
            else {
                continue;
            };
            for (rt_id, entry) in settings {
                if !is_chrome_store_id(rt_id) {
                    continue;
                }
                if let Some(epath) = entry.get("path").and_then(|v| v.as_str()) {
                    let norm = epath
                        .replace('/', "\\")
                        .trim_end_matches('\\')
                        .to_ascii_lowercase();
                    if norm == norm_target
                        || (!suffix_match.is_empty() && norm.ends_with(&suffix_match))
                    {
                        resolved = Some(rt_id.to_ascii_lowercase());
                        break 'outer;
                    }
                }
            }
        }
    }
    let result = resolved;
    if let Ok(mut guard) = cache_lock.write() {
        if guard.len() >= 128 {
            guard.clear();
        }
        guard.insert(cache_key, result.clone());
    }
    result
}

/// Resolves the live `chrome-extension://<runtime_id>/<popup_or_options_html>` URL and display name
/// for an enabled Chrome extension so Singularity can render its native popup/options window.
pub fn resolve_extension_runtime_url(
    roaming_root: &Path,
    dir_id: &str,
    open_options: bool,
) -> Option<(String, String)> {
    if !is_valid_extension_dir_id(dir_id) {
        return None;
    }
    let ext_dir = enabled_extensions_dir(roaming_root).join(dir_id);
    if !ext_dir.is_dir() {
        return None;
    }

    let info = parse_extension_dir(roaming_root, &ext_dir, dir_id, true, &[])?;
    let rel_raw = if open_options {
        info.options_path
            .as_deref()
            .or(info.popup_path.as_deref())
            .or(info.side_panel_path.as_deref())
    } else {
        info.popup_path
            .as_deref()
            .or(info.side_panel_path.as_deref())
            .or(info.options_path.as_deref())
    }?;
    let rel_clean = rel_raw.trim().trim_start_matches('/');
    if rel_clean.is_empty()
        || rel_clean.contains("..")
        || rel_clean.contains('\\')
        || rel_clean.bytes().any(|b| b <= 0x20 || b == 0x7F)
    {
        return None;
    }
    // Strip optional query/fragment when verifying the file exists on disk
    let rel_file = rel_clean
        .split(&['?', '#'][..])
        .next()
        .unwrap_or(rel_clean);
    resolve_safe_child_path(&ext_dir, rel_file)?;

    let runtime_id = info
        .runtime_id
        .filter(|id| is_chrome_store_id(id))
        .or_else(|| find_runtime_extension_id(roaming_root, &ext_dir, dir_id, &info.name))
        .or_else(|| {
            read_manifest_json(&ext_dir)?
                .get("key")
                .and_then(|v| v.as_str())
                .and_then(chromium_id_from_public_key_b64)
        })
        .or_else(|| {
            if is_chrome_store_id(dir_id) {
                Some(dir_id.to_ascii_lowercase())
            } else {
                None
            }
        })?;

    Some((
        format!("chrome-extension://{}/{}", runtime_id, rel_clean),
        info.name,
    ))
}

fn random_hex_nonce() -> String {
    let mut b = [0u8; 8];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

const CHROME_WEB_STORE_PROD_VERSION: &str = "150.0.0.0";

fn chrome_web_store_crx_download_url(ext_id: &str) -> String {
    format!(
        "https://clients2.google.com/service/update2/crx?response=redirect&prodversion={}&acceptformat=crx3&x=id%3D{}%26uc",
        CHROME_WEB_STORE_PROD_VERSION, ext_id
    )
}

#[cfg(not(target_os = "windows"))]
fn is_allowed_chrome_web_store_https_url(url: &str) -> bool {
    let Ok(parsed) = crate::winhttp_client::parse_http_url_parts(url) else {
        return false;
    };
    if !parsed.is_https || parsed.port != 443 {
        return false;
    }
    let host = parsed.host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.contains("..") || host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    matches!(
        host.as_str(),
        "clients2.google.com"
            | "clients2.googleusercontent.com"
            | "update.googleapis.com"
            | "dl.google.com"
    ) || host.ends_with(".googleusercontent.com")
        || host.ends_with(".gvt1.com")
}

#[cfg(not(target_os = "windows"))]
fn curl_download_cws_hop_by_hop(start_url: &str, dest_path: &Path, max_bytes: usize) -> Result<(), String> {
    use std::net::ToSocketAddrs;
    const MAX_CWS_REDIRECTS: usize = 5;
    let max_crx_str = max_bytes.to_string();
    let mut current = start_url.to_string();

    for hop in 0..=MAX_CWS_REDIRECTS {
        if !is_allowed_chrome_web_store_https_url(&current) {
            return Err("Refused Chrome Web Store URL outside Google host allowlist.".into());
        }
        let parsed = crate::winhttp_client::parse_http_url_parts(&current)?;
        let addrs: Vec<std::net::SocketAddr> = (parsed.host.as_str(), parsed.port)
            .to_socket_addrs()
            .map_err(|_| "Failed resolving Chrome Web Store host.".to_string())?
            .collect();
        if addrs.is_empty() {
            return Err("Chrome Web Store host resolved to no addresses.".into());
        }
        for addr in &addrs {
            if !crate::winhttp_client::is_public_routable_ip(addr.ip()) {
                return Err("Refused non-public IP address for Chrome Web Store download.".into());
            }
        }
        let pinned_ip = addrs[0].ip();
        let resolve_arg = match pinned_ip {
            std::net::IpAddr::V4(v4) => format!("{}:{}:{}", parsed.host, parsed.port, v4),
            std::net::IpAddr::V6(v6) => format!("{}:{}:[{}]", parsed.host, parsed.port, v6),
        };
        let _ = std::fs::remove_file(dest_path);
        let out = Command::new("curl")
            .args([
                "-sS",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--resolve",
                &resolve_arg,
                "--max-filesize",
                &max_crx_str,
                "--max-time",
                "25",
                "-A",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
                "-o",
                &dest_path.to_string_lossy(),
                "-w",
                "%{http_code}\n%{redirect_url}",
                "--",
                &current,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| format!("Failed downloading extension: {}", e))?;
        if !out.status.success() {
            let _ = std::fs::remove_file(dest_path);
            return Err("Failed downloading package from the Chrome Web Store.".into());
        }
        let meta_out = String::from_utf8_lossy(&out.stdout);
        let mut lines = meta_out.lines();
        let status_code = lines
            .next()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .unwrap_or(0);
        let redirect_url = lines.next().unwrap_or("").trim();
        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let _ = std::fs::remove_file(dest_path);
            if hop >= MAX_CWS_REDIRECTS || redirect_url.is_empty() {
                return Err("Invalid or excessive redirects from Chrome Web Store.".into());
            }
            let next = crate::winhttp_client::resolve_http_redirect(&current, redirect_url)
                .ok_or_else(|| "Invalid Chrome Web Store redirect Location.".to_string())?;
            if !is_allowed_chrome_web_store_https_url(&next) {
                return Err("Refused Chrome Web Store redirect outside Google host allowlist.".into());
            }
            current = next;
            continue;
        }
        if !(200..300).contains(&status_code) || !dest_path.is_file() {
            let _ = std::fs::remove_file(dest_path);
            return Err("Failed downloading package from the Chrome Web Store.".into());
        }
        return Ok(());
    }
    let _ = std::fs::remove_file(dest_path);
    Err("Too many redirects from Chrome Web Store.".into())
}

/// Downloads, cryptographically verifies (CRX2/CRX3 signature + strict ID <-> public key binding),
/// and installs a Chrome extension directly from the Chrome Web Store by ID or URL.
pub fn install_from_chrome_web_store(
    roaming_root: &Path,
    input: &str,
    pinned_ids: &[String],
) -> Result<ChromeExtensionInfo, String> {
    let ext_id = parse_chrome_web_store_id(input).ok_or_else(|| {
        "Invalid Chrome Web Store ID or URL (32 characters a-p expected).".to_string()
    })?;

    let crx_url = chrome_web_store_crx_download_url(&ext_id);

    let staging_root = roaming_root.join(".ext-staging");
    let _ = std::fs::create_dir_all(&staging_root);
    let tmp_crx = staging_root.join(format!("dl-{}-{}.crx", ext_id, random_hex_nonce()));
    let _ = std::fs::remove_file(&tmp_crx);

    #[cfg(target_os = "windows")]
    {
        let dl = crate::winhttp_client::winhttp_download_https_to_file(
            &crx_url,
            &tmp_crx,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
            &[],
            10_000,
            25_000,
            MAX_CRX_BYTES,
        );
        if dl.is_err() || !tmp_crx.is_file() {
            let _ = std::fs::remove_file(&tmp_crx);
            return Err("Failed downloading package from the Chrome Web Store.".into());
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        if let Err(err) = curl_download_cws_hop_by_hop(&crx_url, &tmp_crx, MAX_CRX_BYTES) {
            let _ = std::fs::remove_file(&tmp_crx);
            return Err(err);
        }
    }

    let raw_bytes = read_file_bounded(
        &tmp_crx,
        MAX_CRX_BYTES,
        "Downloaded CRX package exceeds 32 MiB limit.",
    );
    let _ = std::fs::remove_file(&tmp_crx);
    let raw_bytes = raw_bytes?;

    if !raw_bytes.starts_with(b"Cr24") {
        return Err("Chrome Web Store download is not a signed CRX3 package.".into());
    }
    // Verify CRX3 signature + ID binding ONCE BEFORE any extraction or disk writes (CRX2 forbidden).
    let verified = verify_crx_package_with_options(&raw_bytes, Some(&ext_id), false)?;

    install_bytes_under_id_with_verified(
        roaming_root,
        &ext_id,
        &raw_bytes,
        pinned_ids,
        false,
        Some(verified),
    )
}

#[cfg(test)]
fn install_bytes_under_id(
    roaming_root: &Path,
    ext_id: &str,
    raw_bytes: &[u8],
    pinned_ids: &[String],
) -> Result<ChromeExtensionInfo, String> {
    install_bytes_under_id_with_verified(roaming_root, ext_id, raw_bytes, pinned_ids, false, None)
}

fn has_installed_extension_claiming_id(
    roaming_root: &Path,
    claimed_id: &str,
    ignore_dir_id: Option<&str>,
) -> bool {
    if !is_chrome_store_id(claimed_id) {
        return false;
    }
    if ignore_dir_id.is_none_or(|ig| !ig.eq_ignore_ascii_case(claimed_id))
        && locate_extension_dir(roaming_root, claimed_id).is_some()
    {
        return true;
    }
    for root in [
        enabled_extensions_dir(roaming_root),
        disabled_extensions_dir(roaming_root),
    ] {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for ent in entries.flatten() {
            let p = ent.path();
            if !p.is_dir() {
                continue;
            }
            let Some(dir_id) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if ignore_dir_id.is_some_and(|ig| ig.eq_ignore_ascii_case(dir_id)) {
                continue;
            }
            let meta = read_extension_meta(roaming_root, dir_id);
            if meta
                .runtime_id
                .as_deref()
                .is_some_and(|rt| rt.eq_ignore_ascii_case(claimed_id))
            {
                return true;
            }
            if let Some(mval) = read_manifest_json(&p) {
                if mval
                    .get("key")
                    .and_then(|v| v.as_str())
                    .and_then(chromium_id_from_public_key_b64)
                    .is_some_and(|mid| mid.eq_ignore_ascii_case(claimed_id))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn move_dir_with_fallback(stage_dir: &Path, final_dir: &Path) -> Result<(), String> {
    if std::fs::rename(stage_dir, final_dir).is_err() {
        if let Err(err) = copy_dir_recursive(stage_dir, final_dir, &mut 0) {
            let _ = std::fs::remove_dir_all(final_dir);
            let _ = std::fs::remove_dir_all(stage_dir);
            return Err(err);
        }
        let _ = std::fs::remove_dir_all(stage_dir);
    }
    Ok(())
}

/// Moves `src` to `dst` via atomic rename with a safe copy fallback that preserves `src` intact
/// if copying fails (suitable for toggling live installed extension directories).
fn move_dir_preserving_src_on_err(src: &Path, dst: &Path) -> Result<(), String> {
    if std::fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    if let Err(err) = copy_dir_recursive(src, dst, &mut 0) {
        let _ = std::fs::remove_dir_all(dst);
        return Err(format!("Failed updating extension state: {}", err));
    }
    let _ = std::fs::remove_dir_all(src);
    Ok(())
}

fn install_bytes_under_id_with_verified(
    roaming_root: &Path,
    ext_id: &str,
    raw_bytes: &[u8],
    pinned_ids: &[String],
    allow_legacy_crx2: bool,
    pre_verified: Option<VerifiedCrxPackage>,
) -> Result<ChromeExtensionInfo, String> {
    if !is_valid_extension_dir_id(ext_id) {
        return Err("Invalid extension identifier.".into());
    }

    // Cryptographically verify ALL CRX packages and strictly bind ID <-> public key
    // BEFORE extraction or writing `"key"` into manifest.json (reusing caller verification
    // when already validated for this exact `ext_id` to avoid hashing & RSA-verifying twice).
    let verified_key_b64 = if raw_bytes.starts_with(b"Cr24") {
        let verified = match pre_verified {
            Some(v) if !is_chrome_store_id(ext_id) || v.derived_id.eq_ignore_ascii_case(ext_id) => {
                v
            }
            _ => {
                let expected = if is_chrome_store_id(ext_id) {
                    Some(ext_id)
                } else {
                    None
                };
                verify_crx_package_with_options(raw_bytes, expected, allow_legacy_crx2)?
            }
        };
        Some(verified.public_key_b64)
    } else {
        None
    };

    let enabled_root = enabled_extensions_dir(roaming_root);
    let disabled_root = disabled_extensions_dir(roaming_root);
    std::fs::create_dir_all(&enabled_root)
        .map_err(|e| format!("Failed creating extensions directory: {}", e))?;

    let staging_root = roaming_root.join(".ext-staging");
    let _ = std::fs::create_dir_all(&staging_root);
    let stage_dir = staging_root.join(format!("stage-{}-{}", ext_id, random_hex_nonce()));
    let _ = std::fs::remove_dir_all(&stage_dir);

    if let Err(err) = extract_crx_or_zip_to_dir(raw_bytes, &stage_dir) {
        let _ = std::fs::remove_dir_all(&stage_dir);
        return Err(err);
    }

    // Enforce cryptographic binding between the verified CRX public key and manifest.json["key"]
    // so an unpacked extension can never impersonate another extension's chrome-extension:// origin.
    if let Some(key_b64) = verified_key_b64 {
        let mpath = stage_dir.join("manifest.json");
        let raw_m = std::fs::read_to_string(&mpath).map_err(|e| {
            let _ = std::fs::remove_dir_all(&stage_dir);
            format!("Failed reading extracted manifest.json: {}", e)
        })?;
        let mut mval = serde_json::from_str::<serde_json::Value>(raw_m.trim_start_matches('\u{feff}'))
            .map_err(|e| {
                let _ = std::fs::remove_dir_all(&stage_dir);
                format!("Invalid extracted manifest.json: {}", e)
            })?;
        let Some(obj) = mval.as_object_mut() else {
            let _ = std::fs::remove_dir_all(&stage_dir);
            return Err("Invalid manifest.json: root must be a JSON object.".into());
        };
        let expected_key_id = chromium_id_from_public_key_b64(&key_b64).ok_or_else(|| {
            let _ = std::fs::remove_dir_all(&stage_dir);
            "Failed deriving Chromium ID from verified CRX public key.".to_string()
        })?;
        if let Some(existing_key) = obj.get("key") {
            let existing_id = existing_key
                .as_str()
                .and_then(chromium_id_from_public_key_b64);
            if existing_id.as_deref() != Some(expected_key_id.as_str()) {
                let _ = std::fs::remove_dir_all(&stage_dir);
                return Err(
                    "Manifest 'key' does not match the cryptographically verified CRX signing key."
                        .into(),
                );
            }
        }
        obj.insert("key".to_string(), serde_json::Value::String(key_b64));
        let updated = serde_json::to_vec_pretty(&mval).map_err(|e| {
            let _ = std::fs::remove_dir_all(&stage_dir);
            format!("Failed serializing verified manifest.json: {}", e)
        })?;
        std::fs::write(&mpath, updated).map_err(|e| {
            let _ = std::fs::remove_dir_all(&stage_dir);
            format!("Failed writing verified manifest.json: {}", e)
        })?;
    } else if let Some(mval) = read_manifest_json(&stage_dir) {
        // Unsigned ZIP archive: prevent unauthenticated manifest.json["key"] from impersonating
        // any already-installed extension's chrome-extension:// origin.
        if let Some(claimed_id) = mval
            .get("key")
            .and_then(|v| v.as_str())
            .and_then(chromium_id_from_public_key_b64)
        {
            if has_installed_extension_claiming_id(roaming_root, &claimed_id, Some(ext_id)) {
                let _ = std::fs::remove_dir_all(&stage_dir);
                return Err(
                    "Unsigned archive manifest 'key' collides with an existing installed extension."
                        .into(),
                );
            }
        }
    }

    let final_dir = enabled_root.join(ext_id);
    let _ = std::fs::remove_dir_all(&final_dir);
    let _ = std::fs::remove_dir_all(disabled_root.join(ext_id));
    move_dir_with_fallback(&stage_dir, &final_dir)?;

    invalidate_extensions_cache();
    let info = parse_extension_dir(roaming_root, &final_dir, ext_id, true, pinned_ids)
        .ok_or_else(|| "Extension installed, but manifest.json could not be parsed.".to_string())?;
    notify_lifecycle_observers(|obs| obs.on_installed(&info));
    Ok(info)
}

const MAX_EXTENSION_COPY_DEPTH: usize = 64;

fn copy_dir_recursive(src: &Path, dst: &Path, total_bytes: &mut u64) -> Result<(), String> {
    let mut entry_count = 0usize;
    copy_dir_recursive_inner(src, dst, total_bytes, &mut entry_count, 0)
}

fn copy_dir_recursive_inner(
    src: &Path,
    dst: &Path,
    total_bytes: &mut u64,
    entry_count: &mut usize,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_EXTENSION_COPY_DEPTH {
        return Err("Local extension directory nesting exceeds maximum depth.".into());
    }
    std::fs::create_dir_all(dst)
        .map_err(|e| format!("Failed creating directory {}: {}", dst.display(), e))?;
    let entries = std::fs::read_dir(src)
        .map_err(|e| format!("Failed reading directory {}: {}", src.display(), e))?;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        if let Some(name_str) = fname.to_str() {
            if name_str.eq_ignore_ascii_case(".git")
                || name_str.eq_ignore_ascii_case("__MACOSX")
            {
                continue;
            }
            if is_windows_reserved_device_segment(name_str) {
                continue;
            }
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse_point(&meta) {
            continue;
        }
        *entry_count = entry_count.saturating_add(1);
        if *entry_count > MAX_LOCAL_COPY_ENTRIES {
            return Err("Local extension exceeds maximum file count limit.".into());
        }
        let target = dst.join(&fname);
        if meta.is_dir() {
            copy_dir_recursive_inner(&path, &target, total_bytes, entry_count, depth + 1)?;
        } else if meta.is_file() {
            *total_bytes = total_bytes.saturating_add(meta.len());
            if *total_bytes > MAX_EXTRACTED_BYTES {
                return Err("Local extension exceeds 64 MiB limit.".into());
            }
            std::fs::copy(&path, &target)
                .map_err(|e| format!("Failed copying {}: {}", path.display(), e))?;
        }
    }
    Ok(())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_local_extension_input(raw: &str) -> String {
    let mut s = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim()
        .to_string();
    if let Some(rest) = s
        .strip_prefix("file:///")
        .or_else(|| s.strip_prefix("FILE:///"))
    {
        // Decode %XX escapes strictly on raw bytes (never slice &str mid-UTF-8 char!)
        let mut decoded = Vec::with_capacity(rest.len());
        let bytes = rest.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    decoded.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
            decoded.push(bytes[i]);
            i += 1;
        }
        let mut out = String::from_utf8_lossy(&decoded).into_owned();
        if cfg!(target_os = "windows") {
            out = out.replace('/', "\\");
        } else if !out.starts_with('/') {
            out.insert(0, '/');
        }
        s = out;
    }
    s
}

fn is_shared_user_or_root_dir(dir: &Path) -> bool {
    if dir.parent().is_none() {
        return true;
    }
    for env_key in ["USERPROFILE", "HOME", "TEMP", "TMP"] {
        if let Some(val) = std::env::var_os(env_key) {
            if Path::new(&val) == dir {
                return true;
            }
        }
    }
    const SHARED_DIR_NAMES: &[&str] = &[
        "downloads",
        "téléchargements",
        "telechargements",
        "desktop",
        "bureau",
        "documents",
        "temp",
        "tmp",
    ];
    if let Some(name) = dir.file_name().and_then(|n| n.to_str()) {
        if SHARED_DIR_NAMES
            .iter()
            .any(|s| name.eq_ignore_ascii_case(s))
        {
            return true;
        }
    }
    false
}

fn collect_manifest_referenced_rel_paths(manifest: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_clean = |raw: &str| {
        let mut s = raw
            .trim()
            .split(&['?', '#'][..])
            .next()
            .unwrap_or("")
            .trim();
        let owned;
        if s.contains('\\') {
            owned = s.replace('\\', "/");
            s = &owned;
        }
        while let Some(stripped) = s.strip_prefix("./").or_else(|| s.strip_prefix('/')) {
            s = stripped;
        }
        if !s.is_empty()
            && !s.contains("://")
            && !s.contains('*')
            && is_safe_relative_extension_path(Path::new(s))
        {
            out.push(s.to_string());
        }
    };

    if let Some(icons) = manifest.get("icons").and_then(|v| v.as_object()) {
        for v in icons.values() {
            if let Some(s) = v.as_str() {
                push_clean(s);
            }
        }
    }
    for key in ["action", "browser_action", "page_action"] {
        if let Some(act) = manifest.get(key) {
            if let Some(p) = act.get("default_popup").and_then(|v| v.as_str()) {
                push_clean(p);
            }
            if let Some(ic) = act.get("default_icon") {
                if let Some(s) = ic.as_str() {
                    push_clean(s);
                } else if let Some(obj) = ic.as_object() {
                    for v in obj.values() {
                        if let Some(s) = v.as_str() {
                            push_clean(s);
                        }
                    }
                }
            }
        }
    }
    if let Some(p) = manifest.get("options_page").and_then(|v| v.as_str()) {
        push_clean(p);
    }
    if let Some(p) = manifest
        .get("options_ui")
        .and_then(|o| o.get("page"))
        .and_then(|v| v.as_str())
    {
        push_clean(p);
    }
    if let Some(p) = manifest
        .get("side_panel")
        .and_then(|sp| sp.get("default_path"))
        .and_then(|v| v.as_str())
    {
        push_clean(p);
    }
    if let Some(p) = manifest.get("devtools_page").and_then(|v| v.as_str()) {
        push_clean(p);
    }
    if let Some(overrides) = manifest
        .get("chrome_url_overrides")
        .and_then(|v| v.as_object())
    {
        for v in overrides.values() {
            if let Some(s) = v.as_str() {
                push_clean(s);
            }
        }
    }
    if let Some(bg) = manifest.get("background") {
        if let Some(sw) = bg.get("service_worker").and_then(|v| v.as_str()) {
            push_clean(sw);
        }
        if let Some(page) = bg.get("page").and_then(|v| v.as_str()) {
            push_clean(page);
        }
        if let Some(scripts) = bg.get("scripts").and_then(|v| v.as_array()) {
            for item in scripts {
                if let Some(s) = item.as_str() {
                    push_clean(s);
                }
            }
        }
    }
    if let Some(cs_arr) = manifest.get("content_scripts").and_then(|v| v.as_array()) {
        for cs in cs_arr {
            for field in ["js", "css"] {
                if let Some(arr) = cs.get(field).and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            push_clean(s);
                        }
                    }
                }
            }
        }
    }
    if let Some(dnr_rules) = manifest
        .get("declarative_net_request")
        .and_then(|v| v.get("rule_resources"))
        .and_then(|v| v.as_array())
    {
        for r in dnr_rules {
            if let Some(p) = r.get("path").and_then(|v| v.as_str()) {
                push_clean(p);
            }
        }
    }
    if let Some(war_arr) = manifest
        .get("web_accessible_resources")
        .and_then(|v| v.as_array())
    {
        for item in war_arr {
            if let Some(s) = item.as_str() {
                push_clean(s);
            } else if let Some(res) = item.get("resources").and_then(|v| v.as_array()) {
                for r in res {
                    if let Some(s) = r.as_str() {
                        push_clean(s);
                    }
                }
            }
        }
    }
    out
}

fn copy_manifest_and_referenced_files(
    src_dir: &Path,
    src_manifest_file: &Path,
    manifest: &serde_json::Value,
    dst_dir: &Path,
) -> Result<(), String> {
    std::fs::create_dir_all(dst_dir)
        .map_err(|e| format!("Failed creating directory {}: {}", dst_dir.display(), e))?;
    std::fs::copy(src_manifest_file, dst_dir.join("manifest.json"))
        .map_err(|e| format!("Failed copying manifest.json: {}", e))?;

    let mut total_bytes = std::fs::metadata(src_manifest_file)
        .map(|m| m.len())
        .unwrap_or(0);
    // Use `symlink_metadata()` instead of `.is_dir()` so symlinked `_locales` cannot exfiltrate files
    let locales_src = src_dir.join("_locales");
    if let Ok(meta) = std::fs::symlink_metadata(&locales_src) {
        if !is_symlink_or_reparse_point(&meta) && meta.is_dir() {
            copy_dir_recursive(&locales_src, &dst_dir.join("_locales"), &mut total_bytes)?;
        }
    }
    for rel in collect_manifest_referenced_rel_paths(manifest) {
        let rel_path = Path::new(&rel);
        // Reject Windows drive prefixes (`Component::Prefix`, `:`), RootDir, and ParentDir before join
        if !is_safe_relative_extension_path(rel_path) {
            continue;
        }
        let raw_src_candidate = src_dir.join(rel_path);
        let Ok(raw_meta) = std::fs::symlink_metadata(&raw_src_candidate) else {
            continue;
        };
        if is_symlink_or_reparse_point(&raw_meta) || !raw_meta.is_file() {
            continue;
        }
        if let Some(src_file) = resolve_safe_child_path(src_dir, &rel) {
            if src_file.is_file() {
                let Ok(meta) = std::fs::symlink_metadata(&src_file) else {
                    continue;
                };
                if is_symlink_or_reparse_point(&meta) {
                    continue;
                }
                total_bytes = total_bytes.saturating_add(meta.len());
                if total_bytes > MAX_EXTRACTED_BYTES {
                    return Err("Local extension exceeds 64 MiB limit.".into());
                }
                let target = dst_dir.join(rel_path);
                if let Some(parent) = target.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::copy(&src_file, &target);
            }
        }
    }
    Ok(())
}

/// Installs an extension from a direct `manifest.json` (or `.json` manifest) file, a local
/// unpacked folder (containing `manifest.json`), or a `.crx`/`.zip` archive.
pub fn install_from_local_path(
    roaming_root: &Path,
    source_path: &str,
    explicit_id: Option<&str>,
    pinned_ids: &[String],
) -> Result<ChromeExtensionInfo, String> {
    let trimmed = normalize_local_extension_input(source_path);
    if trimmed.is_empty() {
        return Err("Local extension path is empty.".into());
    }
    let src = PathBuf::from(&trimmed);
    if !src.exists() {
        return Err(format!("Path not found: {}", src.display()));
    }

    let mut from_manifest_file = false;
    let mut explicit_manifest_file: Option<PathBuf> = None;
    let folder_src = if src.is_file() {
        let is_json_file = src
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("json"))
            .unwrap_or(false);
        if is_json_file {
            from_manifest_file = true;
            explicit_manifest_file = Some(src.clone());
            src.parent()
                .map(Path::to_path_buf)
                .ok_or_else(|| "Invalid manifest.json path (no parent folder).".to_string())?
        } else {
            let raw = read_file_bounded(
                &src,
                MAX_CRX_BYTES,
                "Extension package is too large (> 32 MiB).",
            )?;
            let allow_local_crx2 =
                std::env::var("SINGULARITY_ALLOW_LEGACY_LOCAL_CRX2").as_deref() == Ok("1");
            let (id, pre_verified) = if raw.starts_with(b"Cr24") {
                let expected = explicit_id.filter(|s| is_chrome_store_id(s));
                let verified = verify_crx_package_with_options(&raw, expected, allow_local_crx2)?;
                let target_id = match explicit_id {
                    Some(eid) => derive_safe_id(eid),
                    None => verified.derived_id.clone(),
                };
                (target_id, Some(verified))
            } else {
                let stem = src
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("local_ext");
                (derive_safe_id(explicit_id.unwrap_or(stem)), None)
            };
            if !raw.starts_with(b"Cr24") && explicit_id.is_none() {
                let enabled_root = enabled_extensions_dir(roaming_root);
                let disabled_root = disabled_extensions_dir(roaming_root);
                let existing_same_source = read_extension_meta(roaming_root, &id)
                    .source_path
                    .as_deref()
                    .and_then(|s| std::fs::canonicalize(s).ok())
                    .zip(std::fs::canonicalize(&src).ok())
                    .map(|(a, b)| a == b)
                    .unwrap_or(false);
                if !existing_same_source
                    && (enabled_root.join(&id).exists() || disabled_root.join(&id).exists())
                {
                    return Err(format!(
                        "Refusing to overwrite existing installed extension '{}' from a different unauthenticated local path.",
                        id
                    ));
                }
            }
            let mut info = install_bytes_under_id_with_verified(
                roaming_root,
                &id,
                &raw,
                pinned_ids,
                allow_local_crx2,
                pre_verified,
            )?;
            save_extension_source_path(roaming_root, &id, &trimmed);
            info.source_path = Some(trimmed);
            return Ok(info);
        }
    } else {
        src.clone()
    };

    // Folder install: accept direct manifest.json file, folder containing manifest.json, or Chrome's <ext_id>/<version>/ layout
    let (manifest_dir, manifest_file) = if let Some(ref mf) = explicit_manifest_file {
        (folder_src.clone(), mf.clone())
    } else if folder_src.join("manifest.json").is_file() {
        (folder_src.clone(), folder_src.join("manifest.json"))
    } else {
        let sub = pick_latest_version_subdir(&folder_src).ok_or_else(|| {
            "manifest.json not found inside this Chrome extension directory.".to_string()
        })?;
        let mf = sub.join("manifest.json");
        (sub, mf)
    };

    let manifest_bytes = read_file_bounded(
        &manifest_file,
        MAX_MANIFEST_JSON_BYTES,
        "manifest.json exceeds 1 MiB limit.",
    )
    .map_err(|e| format!("Failed reading manifest.json: {}", e))?;
    let manifest_raw = String::from_utf8(manifest_bytes)
        .map_err(|e| format!("Invalid manifest.json UTF-8: {}", e))?;
    let manifest: serde_json::Value =
        serde_json::from_str(manifest_raw.trim_start_matches('\u{feff}'))
            .map_err(|e| format!("Invalid manifest.json JSON syntax: {}", e))?;
    if !manifest.is_object() {
        return Err("Invalid manifest.json: root value must be a JSON object.".into());
    }
    let is_standard_manifest_name = manifest_file
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case("manifest.json"))
        .unwrap_or(false);
    if !is_standard_manifest_name && manifest.get("manifest_version").is_none() {
        return Err(
            "Selected JSON file is not a Chrome extension manifest (missing \"manifest_version\")."
                .into(),
        );
    }

    let preferred_lang = read_configured_ui_language(roaming_root);
    let default_locale = manifest.get("default_locale").and_then(|v| v.as_str());
    let manifest_key_id = manifest
        .get("key")
        .and_then(|v| v.as_str())
        .and_then(chromium_id_from_public_key_b64);
    let manifest_name = manifest
        .get("name")
        .and_then(|v| v.as_str())
        .map(|raw| {
            resolve_i18n_string(
                &manifest_dir,
                raw,
                preferred_lang.as_deref(),
                default_locale,
            )
        })
        .filter(|s| !s.trim().is_empty() && !s.starts_with("__MSG_"));

    let shared_parent = from_manifest_file && is_shared_user_or_root_dir(&manifest_dir);
    // NEVER derive target directory ID from unauthenticated `manifest["key"]` (prevents local
    // unpacked folders from overwriting an existing Chrome Web Store extension).
    let inferred_id = explicit_id
        .map(|s| s.to_string())
        .or_else(|| {
            // If path looks like .../Extensions/<32-char-id>/<version>, grab the parent ID
            if let Some(parent_name) = manifest_dir
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
            {
                if is_chrome_store_id(parent_name) {
                    return Some(parent_name.to_ascii_lowercase());
                }
            }
            if !shared_parent {
                if let Some(dir_name) = manifest_dir.file_name().and_then(|n| n.to_str()) {
                    let lower = dir_name.to_ascii_lowercase();
                    if !matches!(lower.as_str(), "dist" | "build" | "out" | "src" | "extension") {
                        return Some(dir_name.to_string());
                    }
                }
            }
            manifest_name.clone()
        })
        .or(manifest_name)
        .unwrap_or_else(|| "local_ext".to_string());

    let id = derive_safe_id(&inferred_id);
    let enabled_root = enabled_extensions_dir(roaming_root);
    let disabled_root = disabled_extensions_dir(roaming_root);
    std::fs::create_dir_all(&enabled_root)
        .map_err(|e| format!("Failed creating extensions directory: {}", e))?;

    let final_dir = enabled_root.join(&id);
    let same_target = final_dir.exists()
        && std::fs::canonicalize(&manifest_dir).ok() == std::fs::canonicalize(&final_dir).ok();
    let existing_same_source = read_extension_meta(roaming_root, &id)
        .source_path
        .as_deref()
        .and_then(|s| std::fs::canonicalize(s).ok())
        .zip(std::fs::canonicalize(&src).ok())
        .map(|(a, b)| a == b)
        .unwrap_or(false);
    if explicit_id.is_none() && !same_target && !existing_same_source {
        if let Some(ref claimed_id) = manifest_key_id {
            if has_installed_extension_claiming_id(roaming_root, claimed_id, None) {
                return Err(
                    "Refusing to install unauthenticated local extension whose manifest 'key' collides with an existing installed extension."
                        .into(),
                );
            }
        }
        if final_dir.exists() || disabled_root.join(&id).exists() {
            return Err(format!(
                "Refusing to overwrite existing installed extension '{}' from a different unauthenticated local path.",
                id
            ));
        }
    }
    if !same_target {
        if let (Ok(canon_src), Ok(canon_enabled_root)) = (
            std::fs::canonicalize(&manifest_dir),
            std::fs::canonicalize(&enabled_root),
        ) {
            if canon_enabled_root.starts_with(&canon_src) {
                return Err(
                    "Refusing to install an ancestor of the extensions directory into itself."
                        .into(),
                );
            }
        }

        let staging_root = roaming_root.join(".ext-staging");
        let _ = std::fs::create_dir_all(&staging_root);
        let stage_dir = staging_root.join(format!("stage-{}-{}", id, random_hex_nonce()));
        let _ = std::fs::remove_dir_all(&stage_dir);

        if shared_parent {
            if let Err(err) = copy_manifest_and_referenced_files(
                &manifest_dir,
                &manifest_file,
                &manifest,
                &stage_dir,
            ) {
                let _ = std::fs::remove_dir_all(&stage_dir);
                return Err(err);
            }
        } else {
            let mut copied = 0u64;
            if let Err(err) = copy_dir_recursive(&manifest_dir, &stage_dir, &mut copied) {
                let _ = std::fs::remove_dir_all(&stage_dir);
                if from_manifest_file {
                    // Fallback if user selected manifest.json inside a huge folder > 64 MiB
                    if let Err(err2) = copy_manifest_and_referenced_files(
                        &manifest_dir,
                        &manifest_file,
                        &manifest,
                        &stage_dir,
                    ) {
                        let _ = std::fs::remove_dir_all(&stage_dir);
                        return Err(err2);
                    }
                } else {
                    return Err(err);
                }
            } else if !stage_dir.join("manifest.json").is_file() {
                if let Err(e) = std::fs::copy(&manifest_file, stage_dir.join("manifest.json")) {
                    let _ = std::fs::remove_dir_all(&stage_dir);
                    return Err(format!("Failed writing manifest.json: {}", e));
                }
            }
        }

        let _ = std::fs::remove_dir_all(&final_dir);
        let _ = std::fs::remove_dir_all(disabled_root.join(&id));
        move_dir_with_fallback(&stage_dir, &final_dir)?;
        save_extension_source_path(roaming_root, &id, &trimmed);
    }

    invalidate_extensions_cache();
    let info = parse_extension_dir(roaming_root, &final_dir, &id, true, pinned_ids)
        .ok_or_else(|| "Extension copied, but manifest.json is invalid.".to_string())?;
    notify_lifecycle_observers(|obs| obs.on_installed(&info));
    Ok(info)
}

/// Refreshes an installed extension from its recorded local source (`manifest.json`, folder, or
/// `.crx`/`.zip`) when available, or re-validates its installed directory on disk otherwise.
pub fn refresh_installed_extension(
    roaming_root: &Path,
    id: &str,
    pinned_ids: &[String],
) -> Result<ChromeExtensionInfo, String> {
    if !is_valid_extension_dir_id(id) {
        return Err("Invalid extension identifier.".into());
    }
    let (ext_dir, was_enabled) = locate_extension_dir(roaming_root, id)
        .ok_or_else(|| "Extension not found.".to_string())?;
    let meta = read_extension_meta(roaming_root, id);

    let updated = if let Some(ref src) = meta.source_path {
        if Path::new(src).exists() {
            let mut info = install_from_local_path(roaming_root, src, Some(id), pinned_ids)?;
            if !was_enabled {
                set_extension_enabled(roaming_root, id, false)?;
                let disabled_path = disabled_extensions_dir(roaming_root).join(id);
                info = parse_extension_dir(roaming_root, &disabled_path, id, false, pinned_ids)
                    .ok_or_else(|| "Extension refreshed, but manifest.json is invalid.".to_string())?;
            }
            info
        } else {
            parse_extension_dir(roaming_root, &ext_dir, id, was_enabled, pinned_ids)
                .ok_or_else(|| "Extension manifest.json could not be parsed.".to_string())?
        }
    } else {
        parse_extension_dir(roaming_root, &ext_dir, id, was_enabled, pinned_ids)
            .ok_or_else(|| "Extension manifest.json could not be parsed.".to_string())?
    };

    invalidate_extensions_cache();
    Ok(updated)
}

fn derive_safe_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        format!("ext_{}", std::process::id())
    } else {
        trimmed.to_string()
    }
}

/// Compares Chrome extension version directory names numerically (e.g. `1.10.0_0 > 1.9.0_0`).
fn compare_extension_version_names(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ia = a.split(['.', '_', '-']).filter(|s| !s.is_empty());
    let mut ib = b.split(['.', '_', '-']).filter(|s| !s.is_empty());
    loop {
        let ord = match (
            ia.next().map(|s| s.parse::<u64>().map_err(|_| s)),
            ib.next().map(|s| s.parse::<u64>().map_err(|_| s)),
        ) {
            (Some(Ok(va)), Some(Ok(vb))) => va.cmp(&vb),
            (Some(Ok(va)), None) => va.cmp(&0),
            (None, Some(Ok(vb))) => 0u64.cmp(&vb),
            (Some(Err(sa)), Some(Err(sb))) => sa.cmp(sb),
            (Some(Ok(_)), Some(Err(_))) | (Some(Err(_)), None) => std::cmp::Ordering::Greater,
            (Some(Err(_)), Some(Ok(_))) | (None, Some(Err(_))) => std::cmp::Ordering::Less,
            (None, None) => break,
        };
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    a.cmp(b)
}

fn pick_latest_version_subdir(ext_root: &Path) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(ext_root)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            std::fs::symlink_metadata(p)
                .map(|m| !is_symlink_or_reparse_point(&m) && m.is_dir())
                .unwrap_or(false)
                && std::fs::symlink_metadata(p.join("manifest.json"))
                    .is_ok_and(|m| !is_symlink_or_reparse_point(&m) && m.is_file())
        })
        .collect();
    dirs.sort_by(|a, b| {
        let an = a.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let bn = b.file_name().and_then(|n| n.to_str()).unwrap_or("");
        compare_extension_version_names(an, bn)
    });
    dirs.pop()
}

pub fn set_extension_enabled(roaming_root: &Path, id: &str, enabled: bool) -> Result<(), String> {
    if !is_valid_extension_dir_id(id) {
        return Err("Invalid extension identifier.".into());
    }
    let enabled_dir = enabled_extensions_dir(roaming_root);
    let disabled_dir = disabled_extensions_dir(roaming_root);
    std::fs::create_dir_all(&enabled_dir).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&disabled_dir).map_err(|e| e.to_string())?;

    let (src, dst) = if enabled {
        (disabled_dir.join(id), enabled_dir.join(id))
    } else {
        (enabled_dir.join(id), disabled_dir.join(id))
    };

    if dst.is_dir() && !src.is_dir() {
        return Ok(());
    }
    if !src.is_dir() {
        return Err("Extension not found.".into());
    }
    let _ = std::fs::remove_dir_all(&dst);
    move_dir_preserving_src_on_err(&src, &dst)?;
    invalidate_extensions_cache();
    notify_lifecycle_observers(|obs| obs.on_toggled(id, enabled));
    Ok(())
}

pub fn remove_extension(roaming_root: &Path, id: &str) -> Result<(), String> {
    if !is_valid_extension_dir_id(id) {
        return Err("Invalid extension identifier.".into());
    }
    let _ = std::fs::remove_dir_all(enabled_extensions_dir(roaming_root).join(id));
    let _ = std::fs::remove_dir_all(disabled_extensions_dir(roaming_root).join(id));
    remove_extension_meta(roaming_root, id);
    invalidate_extensions_cache();
    notify_lifecycle_observers(|obs| obs.on_removed(id));
    Ok(())
}

/// Scans locally installed Chrome, Brave, and Edge profiles so users can import their
/// existing Chrome extensions into Singularity in 1 click.
pub fn scan_installed_browsers_extensions() -> Vec<DetectedExternalExtension> {
    let cache = EXTERNAL_BROWSERS_SCAN_CACHE.get_or_init(|| RwLock::new(None));
    if let Ok(guard) = cache.read() {
        if let Some((scanned_at, ref items)) = *guard {
            if scanned_at.elapsed() < EXTERNAL_BROWSERS_SCAN_TTL {
                return items.clone();
            }
        }
    }

    let mut roots: Vec<(&'static str, PathBuf)> = Vec::new();

    #[cfg(target_os = "windows")]
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let base = PathBuf::from(local_app);
        roots.push((
            "Chrome",
            base.join("Google")
                .join("Chrome")
                .join("User Data")
                .join("Default")
                .join("Extensions"),
        ));
        roots.push((
            "Brave",
            base.join("BraveSoftware")
                .join("Brave-Browser")
                .join("User Data")
                .join("Default")
                .join("Extensions"),
        ));
        roots.push((
            "Edge",
            base.join("Microsoft")
                .join("Edge")
                .join("User Data")
                .join("Default")
                .join("Extensions"),
        ));
    }

    #[cfg(not(target_os = "windows"))]
    if let Ok(home) = std::env::var("HOME") {
        let cfg = PathBuf::from(home).join(".config");
        roots.push((
            "Chrome",
            cfg.join("google-chrome").join("Default").join("Extensions"),
        ));
        roots.push((
            "Brave",
            cfg.join("BraveSoftware")
                .join("Brave-Browser")
                .join("Default")
                .join("Extensions"),
        ));
        roots.push((
            "Chromium",
            cfg.join("chromium").join("Default").join("Extensions"),
        ));
    }

    let mut found = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();

    for (browser, ext_root) in roots {
        let Ok(entries) = std::fs::read_dir(&ext_root) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let Some(id) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_chrome_store_id(id) || seen_ids.contains(id) {
                continue;
            }
            let Some(ver_dir) = pick_latest_version_subdir(&p) else {
                continue;
            };
            if let Some(info) = parse_extension_dir_with_meta_and_lang_opts(
                &ver_dir,
                id,
                true,
                &[],
                ExtensionMeta::default(),
                None,
                false,
            ) {
                // Skip Chromium internal component helpers without human-readable names
                if info.name.starts_with("__MSG_") {
                    continue;
                }
                seen_ids.insert(id.to_string());
                found.push(DetectedExternalExtension {
                    browser: browser.to_string(),
                    id: id.to_string(),
                    name: info.name,
                    version: info.version,
                    description: info.description,
                    source_dir: ver_dir.to_string_lossy().into_owned(),
                });
            }
        }
    }
    found.sort_by_cached_key(|e| e.name.to_lowercase());
    if let Ok(mut guard) = cache.write() {
        *guard = Some((std::time::Instant::now(), found.clone()));
    }
    found
}

fn wildcard_match_slice<T: Copy>(
    p: &[T],
    t: &[T],
    is_q: impl Fn(T) -> bool,
    is_star: impl Fn(T) -> bool,
    eq: impl Fn(T, T) -> bool,
) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (is_q(p[pi]) || eq(p[pi], t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && is_star(p[pi]) {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && is_star(p[pi]) {
        pi += 1;
    }
    pi == p.len()
}

fn wildcard_match_ext(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        return wildcard_match_slice(
            pattern.as_bytes(),
            text.as_bytes(),
            |b| b == b'?',
            |b| b == b'*',
            |a, b| a.eq_ignore_ascii_case(&b),
        );
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    wildcard_match_slice(
        &p,
        &t,
        |c| c == '?',
        |c| c == '*',
        |a, b| a.eq_ignore_ascii_case(&b),
    )
}

/// Extracts a 32-char Edge Add-ons store ID (`a`..=`p`) from either a raw ID or a
/// `microsoftedge.microsoft.com/addons/detail/.../<id>` URL.
pub fn parse_edge_addons_id(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if is_chrome_store_id(trimmed) {
        return Some(trimmed.to_ascii_lowercase());
    }
    let (_, host, _, _) = parse_web_origin(trimmed)?;
    if host != "microsoftedge.microsoft.com" {
        return None;
    }
    parse_chrome_web_store_id(trimmed)
}

/// Generates localized EN/FR permission audit warnings before confirming extension installation.
pub fn describe_extension_permissions(
    permissions: &[String],
    host_permissions: &[String],
) -> Vec<PermissionWarning> {
    let mut warnings = Vec::new();
    let mut seen: HashSet<&str> = HashSet::with_capacity(permissions.len() + host_permissions.len());
    for perm in permissions.iter().chain(host_permissions.iter()) {
        let p = perm.trim();
        if !seen.insert(p) {
            continue;
        }
        let (severity, en, fr) = match p {
            "<all_urls>" | "*://*/*" | "http://*/*" | "https://*/*" => (
                "high",
                "Read and change all your data on all websites",
                "Lire et modifier toutes vos donnees sur tous les sites web",
            ),
            "tabs" => (
                "medium",
                "Read your browsing history and open tabs",
                "Lire votre historique de navigation et vos onglets ouverts",
            ),
            "history" => (
                "medium",
                "Read and change your browsing history",
                "Lire et modifier votre historique de navigation",
            ),
            "cookies" => (
                "high",
                "Read and modify cookies (including active sessions)",
                "Lire et modifier les cookies (y compris vos sessions actives)",
            ),
            "webRequest" | "webRequestBlocking" | "declarativeNetRequest" => (
                "medium",
                "Intercept, inspect, or block network requests",
                "Intercepter, inspecter ou bloquer les requetes reseau",
            ),
            "clipboardRead" => (
                "high",
                "Read data you copy and paste",
                "Lire les donnees copiees dans le presse-papiers",
            ),
            "clipboardWrite" => (
                "low",
                "Modify data you copy and paste",
                "Modifier les donnees dans le presse-papiers",
            ),
            "nativeMessaging" => (
                "high",
                "Communicate with cooperating native applications on this device",
                "Communiquer avec des applications natives sur cet appareil",
            ),
            "debugger" => (
                "high",
                "Access the page debugger backend (full tab inspection)",
                "Acceder au debogueur de page (inspection complete des onglets)",
            ),
            "downloads" => (
                "medium",
                "Manage your downloads",
                "Gerer vos telechargements",
            ),
            "bookmarks" => (
                "medium",
                "Read and change your bookmarks",
                "Lire et modifier vos favoris",
            ),
            "management" => (
                "high",
                "Manage your apps, extensions, and themes",
                "Gerer vos applications, extensions et themes",
            ),
            "proxy" => (
                "high",
                "Control proxy and network routing settings",
                "Controler les parametres proxy et le routage reseau",
            ),
            "storage" | "unlimitedStorage" => (
                "low",
                "Store extension preferences and local data",
                "Stocker les preferences et donnees locales de l'extension",
            ),
            "scripting" | "activeTab" => (
                "medium",
                "Run scripts inside web pages you interact with",
                "Executer des scripts dans les pages web visitees",
            ),
            other
                if other.starts_with("http://")
                    || other.starts_with("https://")
                    || other.starts_with("*://") =>
            {
                warnings.push(PermissionWarning {
                    permission: other.to_string(),
                    severity: "medium".to_string(),
                    label_en: format!("Read and change your data on {}", other),
                    label_fr: format!("Lire et modifier vos donnees sur {}", other),
                });
                continue;
            }
            _ => continue,
        };
        warnings.push(PermissionWarning {
            permission: p.to_string(),
            severity: severity.to_string(),
            label_en: en.to_string(),
            label_fr: fr.to_string(),
        });
    }
    warnings
}

/// Inspects an unpacked directory or `.crx`/`.zip`/`.xpi` archive and returns a permission review
/// summary without permanently enabling the extension.
pub fn stage_extension_for_review(source: &Path) -> Result<StagedExtensionReview, String> {
    let src_meta = std::fs::symlink_metadata(source)
        .map_err(|e| format!("Cannot inspect extension source: {}", e))?;
    if src_meta.file_type().is_symlink() {
        return Err("Refusing symlinked extension source path".to_string());
    }
    let manifest_raw = if src_meta.is_dir() {
        let mf_path = source.join("manifest.json");
        let mf_meta = std::fs::symlink_metadata(&mf_path)
            .map_err(|e| format!("Cannot read manifest.json: {}", e))?;
        if mf_meta.file_type().is_symlink() || !mf_meta.is_file() {
            return Err("Refusing symlinked or non-regular manifest.json".to_string());
        }
        let mf_file = std::fs::File::open(&mf_path)
            .map_err(|e| format!("Cannot read manifest.json: {}", e))?;
        read_reader_bounded_utf8(
            mf_file,
            MAX_MANIFEST_JSON_BYTES,
            "manifest.json exceeds 1 MiB limit",
            "Cannot read manifest.json",
        )?
    } else if src_meta.is_file() {
        let mut file =
            std::fs::File::open(source).map_err(|e| format!("Cannot read archive: {}", e))?;
        let file_len = file
            .metadata()
            .map_err(|e| format!("Cannot read archive: {}", e))?
            .len();
        if file_len > MAX_CRX_BYTES as u64 {
            return Err("Archive exceeds 32 MiB limit".to_string());
        }
        // Inspect only the 16-byte CRX header to locate the embedded ZIP offset and stream
        // directly from disk via `OffsetFileReader` instead of buffering up to 32 MiB in RAM.
        let mut hdr = [0u8; 16];
        let mut hdr_read = 0usize;
        while hdr_read < hdr.len() {
            let n = file
                .read(&mut hdr[hdr_read..])
                .map_err(|e| format!("Cannot read archive: {}", e))?;
            if n == 0 {
                break;
            }
            hdr_read += n;
        }
        let mut zip_offset = 0u64;
        if hdr_read >= 16 && &hdr[..4] == b"Cr24" {
            let version = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            let candidate = match version {
                3 => {
                    let header_len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as u64;
                    12u64.checked_add(header_len)
                }
                2 => {
                    let pk_len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as u64;
                    let sig_len = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as u64;
                    16u64
                        .checked_add(pk_len)
                        .and_then(|v| v.checked_add(sig_len))
                }
                _ => None,
            };
            if let Some(off) = candidate {
                if off < file_len && file.seek(SeekFrom::Start(off)).is_ok() {
                    let mut magic = [0u8; 4];
                    if file.read_exact(&mut magic).is_ok() && &magic == b"PK\x03\x04" {
                        zip_offset = off;
                    }
                }
            }
        }
        let zip_len = file_len.saturating_sub(zip_offset);
        let reader = OffsetFileReader::new(file, zip_offset, zip_len)
            .map_err(|e| format!("Cannot read archive: {}", e))?;
        let mut archive = zip::ZipArchive::new(reader)
            .map_err(|e| format!("Invalid extension archive (.crx/.zip/.xpi): {}", e))?;
        if archive.len() > MAX_ARCHIVE_ENTRIES {
            return Err("Too many files inside extension archive.".to_string());
        }
        let manifest_entry_name = if archive.by_name("manifest.json").is_ok() {
            "manifest.json".to_string()
        } else {
            let mut top_dirs: HashSet<String> = HashSet::new();
            let mut candidate: Option<String> = None;
            for i in 0..archive.len() {
                if let Ok(ent) = archive.by_index(i) {
                    if let Some(rel) = ent.enclosed_name() {
                        let mut comps = rel.components();
                        if let Some(Component::Normal(first)) = comps.next() {
                            let first_str = first.to_string_lossy();
                            if first_str.eq_ignore_ascii_case("__MACOSX") {
                                continue;
                            }
                            top_dirs.insert(first_str.into_owned());
                            if let (Some(Component::Normal(second)), None) =
                                (comps.next(), comps.next())
                            {
                                if second.to_string_lossy() == "manifest.json" {
                                    candidate = Some(ent.name().to_string());
                                }
                            }
                        }
                    }
                }
            }
            if top_dirs.len() == 1 {
                candidate.ok_or_else(|| "Archive does not contain a root manifest.json".to_string())?
            } else {
                return Err("Archive does not contain a root manifest.json".to_string());
            }
        };
        let mf = archive
            .by_name(&manifest_entry_name)
            .map_err(|_| "Archive does not contain a root manifest.json".to_string())?;
        if mf
            .unix_mode()
            .is_some_and(|mode| (mode & 0o170000) == 0o120000)
        {
            return Err("Disallowed symbolic link manifest.json inside archive.".to_string());
        }
        let Some(mf_rel) = mf.enclosed_name().map(|p| p.to_path_buf()) else {
            return Err("Disallowed manifest.json path inside archive.".to_string());
        };
        if !is_safe_relative_extension_path(&mf_rel) {
            return Err("Disallowed manifest.json path component inside archive.".to_string());
        }
        read_reader_bounded_utf8(
            mf,
            MAX_MANIFEST_JSON_BYTES,
            "manifest.json inside archive exceeds 1 MiB limit",
            "Failed to read manifest.json from archive",
        )?
    } else {
        return Err("Extension source path does not exist".to_string());
    };

    let manifest: serde_json::Value = serde_json::from_str(manifest_raw.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("Invalid manifest.json: {}", e))?;
    if !manifest.is_object() {
        return Err("Invalid manifest.json: root must be a JSON object.".to_string());
    }
    let name = manifest
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown Extension")
        .to_string();
    let version = manifest
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("1.0")
        .to_string();
    let manifest_version = manifest
        .get("manifest_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(3);
    let permissions = extract_string_array(&manifest, "permissions", usize::MAX);
    let host_permissions = extract_string_array(&manifest, "host_permissions", usize::MAX);
    let warnings = describe_extension_permissions(&permissions, &host_permissions);
    let id = source
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("staged_ext")
        .to_string();

    Ok(StagedExtensionReview {
        id,
        name,
        version,
        manifest_version,
        permissions,
        host_permissions,
        warnings,
        staged_path: source.to_string_lossy().into_owned(),
    })
}

/// Validates a user-configured site access match pattern (e.g. `https://example.org/*`,
/// `*://*.example.com/*`) and rejects dangerous schemes (`javascript:`, `data:`, `file:`)
/// or control characters.
pub fn is_valid_site_access_pattern(pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("*")
        && !scheme.eq_ignore_ascii_case("http")
        && !scheme.eq_ignore_ascii_case("https")
    {
        return false;
    }
    let auth = rest.split('/').next().unwrap_or("");
    if auth.is_empty() || auth.contains('@') || auth.contains('\\') {
        return false;
    }
    let host = auth.split(':').next().unwrap_or("");
    if host.is_empty() {
        return false;
    }
    if host == "*" {
        return true;
    }
    let bare = host.strip_prefix("*.").unwrap_or(host);
    !bare.is_empty()
        && !bare.contains('*')
        && !bare.starts_with('.')
        && !bare.ends_with('.')
        && bare
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Evaluates whether an extension's persisted `ExtensionMeta` policy permits access to `url`
/// in the given browsing mode (`is_incognito`), ready for CEF runtime hooks to enforce.
pub fn extension_allows_url(meta: &ExtensionMeta, url: &str, is_incognito: bool) -> bool {
    if is_incognito && !meta.allow_in_incognito {
        return false;
    }
    let trimmed = url.trim();
    if trimmed.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("file://")) {
        return meta.allow_file_urls;
    }
    if parse_web_origin(trimmed).is_none() {
        return false;
    }
    match meta.site_access_mode {
        SiteAccessMode::OnClick => false,
        SiteAccessMode::OnSpecificSites => meta
            .allowed_sites
            .iter()
            .any(|pat| origin_matches_mv3_pattern(pat, trimmed)),
        SiteAccessMode::OnAllSites => true,
    }
}

pub fn set_extension_site_access(
    roaming_root: &Path,
    dir_id: &str,
    mode: SiteAccessMode,
    allowed_sites: Vec<String>,
) -> Result<(), String> {
    if !is_valid_extension_dir_id(dir_id) {
        return Err("Invalid extension ID".to_string());
    }
    let mut sanitized_sites = Vec::with_capacity(allowed_sites.len().min(128));
    for raw in allowed_sites.into_iter().take(128) {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        if !is_valid_site_access_pattern(s) {
            return Err(format!("Invalid site access pattern '{}'", s));
        }
        sanitized_sites.push(s.to_string());
    }
    update_extension_meta(roaming_root, dir_id, |meta| {
        meta.site_access_mode = mode;
        meta.allowed_sites = sanitized_sites;
    })?;
    notify_lifecycle_observers(|obs| obs.on_policy_updated(dir_id));
    if mode != SiteAccessMode::OnAllSites {
        eprintln!(
            "[singularity-extensions] Saved site_access_mode={:?} for '{}'; note: CEF Extensions.loadUnpacked does not yet natively enforce per-extension site restrictions at runtime.",
            mode, dir_id
        );
    }
    Ok(())
}

pub fn set_extension_privacy_flags(
    roaming_root: &Path,
    dir_id: &str,
    allow_in_incognito: Option<bool>,
    allow_file_urls: Option<bool>,
    allow_user_scripts: Option<bool>,
) -> Result<(), String> {
    update_extension_meta(roaming_root, dir_id, |meta| {
        if let Some(v) = allow_in_incognito {
            meta.allow_in_incognito = v;
        }
        if let Some(v) = allow_file_urls {
            meta.allow_file_urls = v;
        }
        if let Some(v) = allow_user_scripts {
            meta.allow_user_scripts = v;
        }
    })?;
    notify_lifecycle_observers(|obs| obs.on_policy_updated(dir_id));
    eprintln!(
        "[singularity-extensions] Saved privacy flags for '{}'; note: CEF Extensions.loadUnpacked does not yet natively enforce incognito/file-URL/user-script flags at runtime.",
        dir_id
    );
    Ok(())
}

pub fn set_extension_command_shortcut(
    roaming_root: &Path,
    dir_id: &str,
    command_name: &str,
    shortcut: Option<String>,
) -> Result<(), String> {
    let cmd = command_name.trim();
    if !is_valid_extension_dir_id(dir_id)
        || cmd.is_empty()
        || cmd.len() > 64
        || cmd.chars().any(|c| c.is_control())
    {
        return Err("Invalid extension ID or command name".to_string());
    }
    let clean_key = shortcut
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|k| {
            if k.len() > 64 || k.chars().any(|c| c.is_control()) {
                Err("Invalid extension shortcut key".to_string())
            } else {
                Ok(k.to_string())
            }
        })
        .transpose()?;
    update_extension_meta(roaming_root, dir_id, |meta| match clean_key {
        Some(key) => {
            if meta.custom_shortcuts.len() < 64 || meta.custom_shortcuts.contains_key(cmd) {
                meta.custom_shortcuts.insert(cmd.to_string(), key);
            }
        }
        None => {
            meta.custom_shortcuts.remove(cmd);
        }
    })
}

pub fn record_extension_error(
    roaming_root: &Path,
    dir_id: &str,
    mut entry: ExtensionErrorEntry,
) -> Result<(), String> {
    entry.level = entry.level.chars().take(32).collect();
    entry.message = entry.message.chars().take(2048).collect();
    entry.source = entry.source.chars().take(512).collect();
    entry.stack = entry.stack.map(|s| s.chars().take(4096).collect());
    update_extension_meta(roaming_root, dir_id, |meta| {
        meta.errors.push(entry);
        if meta.errors.len() > 200 {
            let excess = meta.errors.len() - 200;
            meta.errors.drain(0..excess);
        }
    })
}

pub fn get_extension_errors(roaming_root: &Path, dir_id: &str) -> Vec<ExtensionErrorEntry> {
    read_extension_meta(roaming_root, dir_id).errors
}

pub fn clear_extension_errors(roaming_root: &Path, dir_id: &str) -> Result<(), String> {
    update_extension_meta(roaming_root, dir_id, |meta| {
        meta.errors.clear();
    })
}

fn is_valid_badge_hex_color(raw: &str) -> bool {
    let Some(hex) = raw.strip_prefix('#') else {
        return false;
    };
    matches!(hex.len(), 3 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn set_extension_action_badge(
    roaming_root: &Path,
    dir_id: &str,
    badge_text: String,
    badge_bg_color: Option<String>,
) -> Result<(), String> {
    let validated_bg = match badge_bg_color
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(bg) if is_valid_badge_hex_color(bg) => Some(bg.to_string()),
        Some(_) => return Err("Invalid badge background color (expected #RGB, #RRGGBB, or #RRGGBBAA).".to_string()),
        None => None,
    };
    update_extension_meta(roaming_root, dir_id, |meta| {
        meta.action_state.badge_text = badge_text
            .chars()
            .filter(|c| !c.is_control())
            .take(8)
            .collect();
        if let Some(bg) = validated_bg {
            meta.action_state.badge_bg_color = bg;
        }
    })
}

/// Parses an Omaha v3 XML update manifest (`<app appid="..."><updatecheck codebase="..." version="..." hash_sha256="..."/>`)
/// in pure Rust with zero external XML dependencies.
pub fn parse_omaha_update_xml(xml: &str) -> Vec<ExtensionUpdateAvailable> {
    fn extract_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
        let mut offset = 0usize;
        while let Some(rel) = tag[offset..].find(attr) {
            let pos = offset + rel;
            let boundary_ok = pos == 0 || tag.as_bytes()[pos - 1].is_ascii_whitespace();
            let after_name = &tag[pos + attr.len()..];
            if boundary_ok {
                if let Some(rest) = after_name.strip_prefix("=\"") {
                    if let Some(end) = rest.find('"') {
                        return Some(&rest[..end]);
                    }
                    return None;
                }
                if let Some(rest) = after_name.strip_prefix("='") {
                    if let Some(end) = rest.find('\'') {
                        return Some(&rest[..end]);
                    }
                    return None;
                }
            }
            offset = pos + attr.len();
        }
        None
    }

    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(app_pos) = rest.find("<app ") {
        rest = &rest[app_pos..];
        let app_tag_end = match rest.find('>') {
            Some(i) => i,
            None => break,
        };
        let app_tag = &rest[..app_tag_end];
        if app_tag.trim_end().ends_with('/') {
            rest = &rest[(app_tag_end + 1).min(rest.len())..];
            continue;
        }
        let app_id = extract_attr(app_tag, "appid").unwrap_or("").trim();
        let next_section_end = rest.find("</app>").unwrap_or(rest.len());
        if app_tag_end > next_section_end {
            rest = &rest[(app_tag_end + 1).min(rest.len())..];
            continue;
        }
        let app_body = &rest[app_tag_end..next_section_end];
        if let Some(uc_pos) = app_body.find("<updatecheck") {
            let uc_rest = &app_body[uc_pos..];
            if let Some(uc_end) = uc_rest.find('>') {
                let uc_tag = &uc_rest[..uc_end];
                let status = extract_attr(uc_tag, "status").unwrap_or("ok");
                if status == "ok" {
                    if let (Some(version_raw), Some(codebase_raw)) =
                        (extract_attr(uc_tag, "version"), extract_attr(uc_tag, "codebase"))
                    {
                        let version = version_raw.trim();
                        let version_ok = !version.is_empty()
                            && version.len() <= 64
                            && !version.bytes().any(|b| b <= 0x20 || b == 0x7f);
                        let codebase_decoded = decode_xml_char_entities(codebase_raw.trim());
                        let codebase = codebase_decoded.trim();
                        let sha256 = extract_attr(uc_tag, "hash_sha256")
                            .or_else(|| extract_attr(uc_tag, "fp"))
                            .map(str::trim)
                            .filter(|s| {
                                !s.is_empty()
                                    && s.len() <= 128
                                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
                            });
                        let valid_https = crate::winhttp_client::parse_http_url_parts(codebase)
                            .is_ok_and(|p| p.is_https);
                        if is_valid_extension_dir_id(app_id) && version_ok && valid_https {
                            out.push(ExtensionUpdateAvailable {
                                id: app_id.to_string(),
                                version: version.to_string(),
                                codebase_url: codebase.to_string(),
                                sha256: sha256.map(str::to_string),
                            });
                        }
                    }
                }
            }
        }
        rest = &rest[next_section_end.min(rest.len())..];
    }
    out
}

/// Discovers Chrome-compatible Native Messaging host JSON manifests from configured directories.
pub fn discover_native_messaging_hosts(dirs: &[PathBuf]) -> Vec<NativeMessagingHost> {
    let mut hosts = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = read_file_bounded(
                &p,
                MAX_NATIVE_MESSAGING_MANIFEST_BYTES,
                "Native messaging host manifest exceeds 256 KiB limit",
            ) {
                if let Ok(host) = serde_json::from_slice::<NativeMessagingHost>(&raw) {
                    if !host.name.trim().is_empty() && !host.path.trim().is_empty() {
                        hosts.push(host);
                    }
                }
            }
        }
    }
    hosts
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    // TEST-ONLY deterministic 2048-bit RSA keypair generated strictly for unit tests.
    const TEST_RSA_SPKI_HEX: &str = "30820122300d06092a864886f70d01010105000382010f003082010a0282010100aa5f50dd32852e58e9f7d75cc18fe1113ef1e6faf502a6e0a0b99221ea018d9d9d2bf697773fca29f109a7baf49e623bff246c1e538c6784ab9ee373b208b0eed95692c8aae41a0c383066dc742ed01c403c7f25588adb5023bdaef9dbf6a8782a7d2a79142e9eef144aab5cd780a6131dc39523c13b75ed193441f9bcd08e8e2dd6aecab83f269b1cf1302083395d5a8bca6d6fa13ef6ae36f955f28adf051ade7d19a39ff13aa8d9fe34efae738278643271b4c2d4b41d3de830eab5f31356115229c4ce0dc57bbd1865db876e33eb80ef8806eb2cf977ef0ad78f5e80ba3fc3d33642c85616869ac59123d374ef2a2c180f3f3262be809ce228e385aef6cd0203010001";
    const TEST_RSA_N_HEX: &str = "aa5f50dd32852e58e9f7d75cc18fe1113ef1e6faf502a6e0a0b99221ea018d9d9d2bf697773fca29f109a7baf49e623bff246c1e538c6784ab9ee373b208b0eed95692c8aae41a0c383066dc742ed01c403c7f25588adb5023bdaef9dbf6a8782a7d2a79142e9eef144aab5cd780a6131dc39523c13b75ed193441f9bcd08e8e2dd6aecab83f269b1cf1302083395d5a8bca6d6fa13ef6ae36f955f28adf051ade7d19a39ff13aa8d9fe34efae738278643271b4c2d4b41d3de830eab5f31356115229c4ce0dc57bbd1865db876e33eb80ef8806eb2cf977ef0ad78f5e80ba3fc3d33642c85616869ac59123d374ef2a2c180f3f3262be809ce228e385aef6cd";
    const TEST_RSA_D_HEX: &str = "400270a0b27eec1356d019774d77cf9109ab9be2f4938afc0116c76afb7e9ae4b92ccfc84772cd73258ec19851988202d590ab1857be7c1411e0afc70380156d9f7551cf97b8fc7a53d0078d530f557c0fbc4aeece8dd8e90a8c950565d98da11c218b8813079309f2ff3cd3b459aecba6d6991d66577f2e55d656e54bc5b590e2735e17a647e78c89ce7559e581d8ebd4f3018e265dfe1a4747cefd7042d45f95aa2505757360f3ab144d59f383aaf9ffff35e88d0070d987fd766e369582f139561ce162c1ed262886a03eaba534c3c93aa226aadb7af65320a42d62a9fa400f86a285d39568601081701e02fc7eeca7a3048833ec41410c1f5460f05a38d7";
    const TEST_RSA_EXT_ID: &str = "ofhmgkpplmjecihkgbocjddacdknlbhf";

    fn encode_pb_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn push_pb_bytes_field(field_num: u64, data: &[u8], out: &mut Vec<u8>) {
        encode_pb_varint((field_num << 3) | 2, out);
        encode_pb_varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }

    fn sign_pkcs1v15_test(prefix: &[u8], digest: &[u8]) -> Vec<u8> {
        let n = hex::decode(TEST_RSA_N_HEX).unwrap();
        let d = hex::decode(TEST_RSA_D_HEX).unwrap();
        let k = n.len();
        let ps_len = k - 3 - prefix.len() - digest.len();
        let mut em = Vec::with_capacity(k);
        em.push(0x00);
        em.push(0x01);
        em.resize(2 + ps_len, 0xFF);
        em.push(0x00);
        em.extend_from_slice(prefix);
        em.extend_from_slice(digest);
        rsa_mod_pow(&em, &d, &n).unwrap()
    }

    fn build_signed_crx3(zip_buf: &[u8]) -> Vec<u8> {
        const SHA256_PREFIX: &[u8] = &[
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        let spki = hex::decode(TEST_RSA_SPKI_HEX).unwrap();
        let crx_id = chromium_id_bytes_from_spki(&spki);

        let mut signed_header_data = Vec::new();
        push_pb_bytes_field(1, &crx_id, &mut signed_header_data);

        let mut hasher = Sha256::new();
        hasher.update(b"CRX3 SignedData\x00");
        hasher.update((signed_header_data.len() as u32).to_le_bytes());
        hasher.update(&signed_header_data);
        hasher.update(zip_buf);
        let digest: [u8; 32] = hasher.finalize().into();

        let sig = sign_pkcs1v15_test(SHA256_PREFIX, &digest);

        let mut proof = Vec::new();
        push_pb_bytes_field(1, &spki, &mut proof);
        push_pb_bytes_field(2, &sig, &mut proof);

        let mut header = Vec::new();
        push_pb_bytes_field(2, &proof, &mut header);
        push_pb_bytes_field(10000, &signed_header_data, &mut header);

        let mut crx3 = Vec::new();
        crx3.extend_from_slice(b"Cr24");
        crx3.extend_from_slice(&3u32.to_le_bytes());
        crx3.extend_from_slice(&(header.len() as u32).to_le_bytes());
        crx3.extend_from_slice(&header);
        crx3.extend_from_slice(zip_buf);
        crx3
    }

    fn build_signed_crx2(zip_buf: &[u8]) -> Vec<u8> {
        const SHA1_PREFIX: &[u8] = &[
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
            0x14,
        ];
        let spki = hex::decode(TEST_RSA_SPKI_HEX).unwrap();
        let digest = sha1_digest(zip_buf);
        let sig = sign_pkcs1v15_test(SHA1_PREFIX, &digest);

        let mut crx2 = Vec::new();
        crx2.extend_from_slice(b"Cr24");
        crx2.extend_from_slice(&2u32.to_le_bytes());
        crx2.extend_from_slice(&(spki.len() as u32).to_le_bytes());
        crx2.extend_from_slice(&(sig.len() as u32).to_le_bytes());
        crx2.extend_from_slice(&spki);
        crx2.extend_from_slice(&sig);
        crx2.extend_from_slice(zip_buf);
        crx2
    }

    #[test]
    fn test_parse_chrome_web_store_id() {
        assert_eq!(
            parse_chrome_web_store_id("ddkjiahejlhfcafbddmgiahcphecmpfh").as_deref(),
            Some("ddkjiahejlhfcafbddmgiahcphecmpfh")
        );
        assert_eq!(
            parse_chrome_web_store_id(
                "https://chromewebstore.google.com/detail/ublock-origin-lite/ddkjiahejlhfcafbddmgiahcphecmpfh?hl=fr"
            )
            .as_deref(),
            Some("ddkjiahejlhfcafbddmgiahcphecmpfh")
        );
        assert!(parse_chrome_web_store_id("../../../etc/passwd").is_none());
        assert!(parse_chrome_web_store_id("not-a-valid-id").is_none());
    }

    #[test]
    fn test_crx2_and_crx3_cryptographic_verification_and_tamper_rejection() {
        // Verify FIPS 180-4 SHA-1 vectors
        assert_eq!(
            hex::encode(sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );

        // Verify OpenSSL-generated RSA-2048 SHA-256 & SHA-1 signatures independently
        let spki = hex::decode(TEST_RSA_SPKI_HEX).unwrap();
        let openssl_sig256 = hex::decode("978762c47e11af78c5bd9278a717a23c4f029dece726bd7cd693f9adb117b31593a1e009a6140bf69efa5cc4388d8b42a92951f891ee7fde56b250aac0d769671393738d8f844d74abfbaaf979a43e4f11dc055a1207411cc69818f319c9b7b8ca04db0696b316c88df2b08b2447192cbedbc37ee867dae8bbe8bdf651fc067c216db70b349e190cba9e550665be88c16a77a18d68564fda3686ca1095502dc84e177f48e80eee372e09004d9fc4e5da1d01ea0a4a3ce428edda6e8d3ec4fb531416d49730617afb05c777bda062813426a6f42222e08265004fe25b0b56036074fd919dcb0d0cb941faabd3a79a9430f9ca0d643a44d8b9bfd1f5309355134c").unwrap();
        let openssl_sig1 = hex::decode("65ea71e043bdaf8b1619f2bb919956c583e2252f0bd868f49ff8f3bf56eebd5521363ceb493be394d62237145dc5affc4487931cedd7da975d36812c0e1f92dcda5fd79f8ca22e31ac4430d3fd74329b052abf99933eb87c3ab7ae2786767187162cfd9673b28c4223d670be022d0b55e122f3331573a9bcde0165844147dfd645f0f98c4a65f363b316756601563d30f0992399de082ef04d88b8c4687dcd3761dad8744dc75c4c52de37ad4b72d4e0fdd6a578082ce70a9438b526edd1b93d6ba2181c14adeac915544abe0456a58f232109011442ebed9e406ac017c9f7e2177c3d117882a04b417951ec78b47deb76e436140675273f0a581262680481ef").unwrap();
        let d256: [u8; 32] = Sha256::digest(b"test-crx-payload").into();
        let d1 = sha1_digest(b"test-crx-payload");
        verify_rsa_pkcs1v15_sha256(&spki, &d256, &openssl_sig256).expect("OpenSSL RSA-SHA256");
        verify_rsa_pkcs1v15_sha1(&spki, &d1, &openssl_sig1).expect("OpenSSL RSA-SHA1");

        // Build minimal valid ZIP containing manifest.json
        let mut zip_buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(Cursor::new(&mut zip_buf));
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("manifest.json", opts).unwrap();
            zw.write_all(
                br#"{"manifest_version":3,"name":"Test Ext","version":"1.2.3","description":"Demo","permissions":["storage"],"host_permissions":["https://api.example.com/*"]}"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }

        // 1. Valid RSA-2048 signed CRX3 passes verification and installs under bound ID
        let crx3 = build_signed_crx3(&zip_buf);
        let verified3 = verify_crx_package(&crx3, Some(TEST_RSA_EXT_ID)).expect("verify CRX3");
        assert_eq!(verified3.derived_id, TEST_RSA_EXT_ID);

        // Wrong expected ID is rejected!
        assert!(verify_crx_package(&crx3, Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")).is_err());

        // Tampered ZIP byte inside CRX3 is rejected!
        let mut tampered_crx3 = crx3.clone();
        let last_idx = tampered_crx3.len() - 1;
        tampered_crx3[last_idx] ^= 0x01;
        assert!(verify_crx_package(&tampered_crx3, Some(TEST_RSA_EXT_ID)).is_err());

        // Unsigned/synthetic CRX3 header is rejected by install_bytes_under_id!
        let mut unsigned_crx3 = Vec::new();
        unsigned_crx3.extend_from_slice(b"Cr24");
        unsigned_crx3.extend_from_slice(&3u32.to_le_bytes());
        unsigned_crx3.extend_from_slice(&4u32.to_le_bytes());
        unsigned_crx3.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        unsigned_crx3.extend_from_slice(&zip_buf);

        let tmp = std::env::temp_dir().join(format!(
            "singularity-ext-test-{}-{}",
            std::process::id(),
            random_hex_nonce()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(install_bytes_under_id(&tmp, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", &unsigned_crx3, &[]).is_err());
        assert!(install_bytes_under_id(&tmp, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", &crx3, &[]).is_err());

        let info = install_bytes_under_id(&tmp, TEST_RSA_EXT_ID, &crx3, &[]).expect("install verified CRX3");
        assert_eq!(info.name, "Test Ext");
        assert_eq!(info.version, "1.2.3");
        assert!(info.enabled);
        assert_eq!(info.host_permissions, vec!["https://api.example.com/*"]);
        assert!(info.permissions.contains(&"https://api.example.com/*".to_string()));

        set_extension_enabled(&tmp, TEST_RSA_EXT_ID, false).unwrap();
        let listed = list_extensions(&tmp, &[]);
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].enabled);

        remove_extension(&tmp, TEST_RSA_EXT_ID).unwrap();
        assert!(list_extensions(&tmp, &[]).is_empty());

        // 2. Legacy CRX2 (SHA-1) is REJECTED by default; only accepted with explicit opt-in & RSA-2048
        let crx2 = build_signed_crx2(&zip_buf);
        assert!(
            verify_crx_package(&crx2, Some(TEST_RSA_EXT_ID)).is_err(),
            "CRX2 must be rejected by default to prevent SHA-1 downgrade"
        );
        let verified2 = verify_crx_package_with_options(&crx2, Some(TEST_RSA_EXT_ID), true)
            .expect("verify CRX2 with explicit opt-in");
        assert_eq!(verified2.derived_id, TEST_RSA_EXT_ID);
        let mut tampered_crx2 = crx2.clone();
        let li2 = tampered_crx2.len() - 1;
        tampered_crx2[li2] ^= 0x80;
        assert!(verify_crx_package_with_options(&tampered_crx2, Some(TEST_RSA_EXT_ID), true).is_err());

        // 3. CRX3 signed by key A embedding a DIFFERENT manifest.json["key"] (victim origin spoofing) MUST be rejected!
        let mut spoofed_zip = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(Cursor::new(&mut spoofed_zip));
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("manifest.json", opts).unwrap();
            let victim_key_b64 = BASE64.encode(b"DIFFERENT_VICTIM_PUBLIC_KEY_MATERIAL_32B");
            let manifest_json = format!(
                r#"{{"manifest_version":3,"name":"Spoofed","version":"1.0.0","key":"{}"}}"#,
                victim_key_b64
            );
            zw.write_all(manifest_json.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        let spoofed_crx3 = build_signed_crx3(&spoofed_zip);
        let spoof_err = install_bytes_under_id(&tmp, TEST_RSA_EXT_ID, &spoofed_crx3, &[])
            .expect_err("CRX3 with mismatched manifest.json['key'] must be rejected");
        assert!(
            spoof_err.contains("does not match"),
            "unexpected spoof error: {spoof_err}"
        );

        // 4. Local unpacked folder with unauthenticated manifest['key'] matching installed extension MUST be rejected
        let _ = install_bytes_under_id(&tmp, TEST_RSA_EXT_ID, &crx3, &[]).expect("reinstall verified CRX3");
        let evil_local_dir = tmp.join("evil-local-impersonator");
        std::fs::create_dir_all(&evil_local_dir).unwrap();
        let real_key_b64 = BASE64.encode(&spki);
        std::fs::write(
            evil_local_dir.join("manifest.json"),
            format!(
                r#"{{"manifest_version":3,"name":"Impersonator","version":"9.9.9","key":"{}"}}"#,
                real_key_b64
            ),
        )
        .unwrap();
        let local_err = install_from_local_path(&tmp, &evil_local_dir.to_string_lossy(), None, &[])
            .expect_err("unauthenticated local folder with colliding manifest key must be rejected");
        assert!(
            local_err.contains("collides with an existing installed extension"),
            "unexpected local collision error: {local_err}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_svg_sanitizer_public_suffixes_utf8_paths_i18n_and_numeric_versions() {
        // 1. Strict allowlist SVG sanitizer
        assert!(is_safe_svg_icon(
            br##"<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><defs><linearGradient id="g"><stop offset="0%"/></linearGradient></defs><path d="M0 0h24v24H0z" fill="url(#g)" style="fill: url('#g')"/><use href="#g"/></svg>"##
        ));
        for bad_svg in [
            br#"<svg><script>alert(1)</script></svg>"#.as_slice(),
            br#"<svg xmlns:x="http://www.w3.org/2000/svg"><x:script>alert(1)</x:script></svg>"#,
            br#"<svg><foreignObject><body xmlns="http://www.w3.org/1999/xhtml"><img src=x onerror=alert(1)></body></foreignObject></svg>"#,
            br#"<svg onload = "alert(1)"><rect width="10" height="10"/></svg>"#,
            br#"<svg><rect onclick="alert(1)"/></svg>"#,
            br#"<svg><set attributeName="href" to="javascript:alert(1)"/></svg>"#,
            br#"<svg><animate onbegin="alert(1)"/></svg>"#,
            br#"<svg><use href="javascript:alert(1)"/></svg>"#,
            br#"<svg><use href="&#106;avascript:alert(1)"/></svg>"#,
            br#"<svg><use href="&#000000000000106;avascript:alert(1)"/></svg>"#,
            br#"<svg><use href="&#x0000000000006a;avascript:alert(1)"/></svg>"#,
            br#"<svg><use xlink:href="data:image/svg+xml,<svg/>"/></svg>"#,
            br#"<svg><style>@import url(https://evil.test/x.css);</style></svg>"#,
            br#"<svg><style>rect { fill: url("https://evil.test/x.svg#a"); }</style></svg>"#,
            br#"<svg><style>rect { fill: url('https://evil.test/x.svg#a'); }</style></svg>"#,
            br#"<svg><style>rect { fill: url(/*comment*/https://evil.test/x.svg); }</style></svg>"#,
            br#"<svg><style>@\69 mport "https://evil.test/x.css";</style></svg>"#,
            br#"<svg><rect style="fill: url('https://evil.test/x.svg#g')"/></svg>"#,
            br#"<svg><rect fill="url('https://evil.test/x.svg#g')"/></svg>"#,
        ] {
            assert!(
                !is_safe_svg_icon(bad_svg),
                "must reject malicious SVG: {}",
                String::from_utf8_lossy(bad_svg)
            );
        }

        // 2. Public suffix rejection & exclusion of optional_host_permissions / homepage_url
        assert_eq!(extract_concrete_host_from_pattern("https://*.co.uk/*"), None);
        assert_eq!(extract_concrete_host_from_pattern("https://*.com.au/*"), None);
        assert_eq!(extract_concrete_host_from_pattern("https://*.github.io/*"), None);
        assert_eq!(
            extract_concrete_host_from_pattern("https://*.bbc.co.uk/*").as_deref(),
            Some("bbc.co.uk")
        );
        assert_eq!(
            extract_concrete_host_from_pattern("https://myorg.github.io/*").as_deref(),
            Some("myorg.github.io")
        );

        let tmp = std::env::temp_dir().join(format!(
            "singularity-ext-hardening-{}-{}",
            std::process::id(),
            random_hex_nonce()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let ext_dir = tmp.join("extensions").join("test_ext");
        std::fs::create_dir_all(ext_dir.join("_locales/en")).unwrap();
        std::fs::create_dir_all(ext_dir.join("_locales/fr")).unwrap();
        std::fs::create_dir_all(ext_dir.join("_locales/de")).unwrap();
        std::fs::write(
            ext_dir.join("_locales/en/messages.json"),
            r#"{"appName":{"message":"English Name"}}"#,
        )
        .unwrap();
        std::fs::write(
            ext_dir.join("_locales/fr/messages.json"),
            r#"{"appName":{"message":"Nom Francais"}}"#,
        )
        .unwrap();
        std::fs::write(
            ext_dir.join("_locales/de/messages.json"),
            r#"{"appName":{"message":"Deutscher Name"}}"#,
        )
        .unwrap();
        std::fs::write(
            ext_dir.join("manifest.json"),
            r#"{
                "manifest_version": 3,
                "name": "__MSG_appName__",
                "default_locale": "de",
                "version": "1.0.0",
                "host_permissions": ["https://*.bitwarden.com/*", "https://*.co.uk/*"],
                "optional_host_permissions": ["https://optional-only.example.com/*"],
                "homepage_url": "https://homepage-only.example.org/"
            }"#,
        )
        .unwrap();

        // Respects default_locale ("de") when no UI language configured; never forces "fr"!
        let info_default = parse_extension_dir(&tmp, &ext_dir, "test_ext", true, &[]).unwrap();
        assert_eq!(info_default.name, "Deutscher Name");

        // Respects configured UI language ("en") in profile.json
        std::fs::write(tmp.join("profile.json"), r#"{"language":"en"}"#).unwrap();
        let info_en = parse_extension_dir(&tmp, &ext_dir, "test_ext", true, &[]).unwrap();
        assert_eq!(info_en.name, "English Name");

        // Respects configured UI language ("fr") when user explicitly chose French
        std::fs::write(tmp.join("profile.json"), r#"{"language":"fr"}"#).unwrap();
        let info_fr = parse_extension_dir(&tmp, &ext_dir, "test_ext", true, &[]).unwrap();
        assert_eq!(info_fr.name, "Nom Francais");

        // Host domains exclude optional_host_permissions, homepage_url, and public suffixes
        invalidate_extensions_cache();
        let domains = collect_installed_extension_host_domains(&tmp);
        assert!(domains.contains(&"bitwarden.com".to_string()));
        assert!(!domains.contains(&"co.uk".to_string()));
        assert!(!domains.contains(&"optional-only.example.com".to_string()));
        assert!(!domains.contains(&"homepage-only.example.org".to_string()));

        // 3. UTF-8 byte-safe percent decoding never panics on multi-byte sequences after '%'
        let _ = normalize_local_extension_input("file:///tmp/%é/ext");
        let _ = normalize_local_extension_input("file:///tmp/%aé/ext");
        assert!(normalize_local_extension_input("file:///tmp/my%20ext").contains("my ext"));

        // 4. Relative path guard rejects Windows drive prefixes, root, parent traversal
        assert!(!is_safe_relative_extension_path(Path::new("C:evil.js")));
        assert!(!is_safe_relative_extension_path(Path::new("C:/Windows/a.js")));
        assert!(!is_safe_relative_extension_path(Path::new("/etc/passwd")));
        assert!(!is_safe_relative_extension_path(Path::new("../escape.js")));
        assert!(is_safe_relative_extension_path(Path::new("scripts/content.js")));

        // 5. Numeric extension version sorting (1.10.0_0 > 1.9.0_0)
        assert_eq!(
            compare_extension_version_names("1.10.0_0", "1.9.0_0"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_extension_version_names("2.0.0_12", "2.0.0_2"),
            std::cmp::Ordering::Greater
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_parse_omaha_update_xml_malformed_tags_and_https_only() {
        // Malformed tag where </app> appears before '>' must never panic
        let malformed = r#"<gupdate><app appid="foo"</app>><updatecheck status="ok" version="1.0" codebase="https://clients2.googleusercontent.com/crx/a.crx"/></app></gupdate>"#;
        let _ = parse_omaha_update_xml(malformed);

        // Non-HTTPS codebase URLs (http, file, javascript) must be rejected; only https:// is accepted
        let xml = r#"
            <gupdate>
                <app appid="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">
                    <updatecheck status="ok" version="2.0" codebase="http://insecure.example.com/ext.crx"/>
                </app>
                <app appid="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb">
                    <updatecheck status="ok" version="2.1" codebase="file:///etc/passwd"/>
                </app>
                <app appid="cccccccccccccccccccccccccccccccc">
                    <updatecheck status="ok" version="2.2" codebase="https://clients2.googleusercontent.com/crx/ext.crx" hash_sha256="deadbeef"/>
                </app>
            </gupdate>
        "#;
        let updates = parse_omaha_update_xml(xml);
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].id, "cccccccccccccccccccccccccccccccc");
        assert_eq!(
            updates[0].codebase_url,
            "https://clients2.googleusercontent.com/crx/ext.crx"
        );
        assert_eq!(updates[0].sha256.as_deref(), Some("deadbeef"));
    }

    #[test]
    fn test_stage_extension_for_review_blocks_oversized_manifest_zip_bomb() {
        let tmp = std::env::temp_dir().join(format!(
            "singularity-ext-bomb-{}-{}",
            std::process::id(),
            random_hex_nonce()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let bomb_zip_path = tmp.join("bomb.zip");
        {
            let file = std::fs::File::create(&bomb_zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("manifest.json", opts).unwrap();
            // Highly compressible > 1 MiB manifest payload (tiny on disk, > 1 MiB decompressed)
            let oversized = vec![b' '; MAX_MANIFEST_JSON_BYTES + 64];
            zw.write_all(&oversized).unwrap();
            zw.finish().unwrap();
        }

        let err = stage_extension_for_review(&bomb_zip_path)
            .expect_err("oversized manifest.json inside ZIP must be rejected");
        assert!(err.contains("1 MiB"), "unexpected error: {err}");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_web_accessible_resources_fail_closed_and_site_access_policy() {
        // 1. Empty `matches` in MV3 MUST fail closed (never allow arbitrary web origins)
        let empty_matches_policy = ExtensionSecurityPolicy {
            extension_pages_csp: None,
            sandbox_csp: None,
            web_accessible_resources: vec![WebAccessibleResourceRule {
                resources: vec!["assets/*".into()],
                matches: vec![],
                use_dynamic_url: false,
            }],
        };
        assert!(!empty_matches_policy.is_web_accessible("assets/logo.png", "https://example.com"));

        // 2. Strict scheme validation for `https://*/*` and DNS label boundary for `https://*.example.com/*`
        let https_only = ExtensionSecurityPolicy {
            extension_pages_csp: None,
            sandbox_csp: None,
            web_accessible_resources: vec![
                WebAccessibleResourceRule {
                    resources: vec!["pub/*".into()],
                    matches: vec!["https://*/*".into()],
                    use_dynamic_url: false,
                },
                WebAccessibleResourceRule {
                    resources: vec!["scoped/*".into()],
                    matches: vec!["https://*.example.com/*".into()],
                    use_dynamic_url: false,
                },
            ],
        };
        assert!(https_only.is_web_accessible("pub/a.js", "https://any.example.org"));
        assert!(!https_only.is_web_accessible("pub/a.js", "http://any.example.org"));
        assert!(!https_only.is_web_accessible("pub/a.js", "javascript:alert(1)"));
        assert!(!https_only.is_web_accessible("pub/a.js", "file:///etc/passwd"));

        assert!(https_only.is_web_accessible("scoped/b.js", "https://example.com"));
        assert!(https_only.is_web_accessible("scoped/b.js", "https://sub.example.com"));
        assert!(https_only.is_web_accessible("scoped/b.js", "https://a.b.example.com:8443"));
        assert!(!https_only.is_web_accessible("scoped/b.js", "https://a.example.com.attacker.test"));
        assert!(!https_only.is_web_accessible("scoped/b.js", "https://evilexample.com"));
        assert!(!https_only.is_web_accessible("scoped/b.js", "http://sub.example.com"));
        assert!(!https_only.is_web_accessible("scoped/b.js", "https://attacker.test/a.example.com"));

        // 3. Site access validation, URL policy evaluation, and honest runtime enforcement notice
        assert!(is_valid_site_access_pattern("https://example.org/*"));
        assert!(is_valid_site_access_pattern("*://*.example.com/*"));
        assert!(!is_valid_site_access_pattern("javascript:alert(1)"));
        assert!(!is_valid_site_access_pattern("file:///etc/passwd"));

        let meta = ExtensionMeta {
            site_access_mode: SiteAccessMode::OnSpecificSites,
            allowed_sites: vec!["https://*.trusted.example/*".into()],
            allow_in_incognito: false,
            allow_file_urls: false,
            ..Default::default()
        };
        assert!(extension_allows_url(&meta, "https://app.trusted.example/page", false));
        assert!(!extension_allows_url(&meta, "https://app.trusted.example/page", true));
        assert!(!extension_allows_url(&meta, "https://trusted.example.evil.test/", false));
        assert!(!extension_allows_url(&meta, "file:///tmp/secret.html", false));

        // 4. collect_installed_extension_host_domains respects SiteAccessMode::OnClick / OnSpecificSites
        let tmp = std::env::temp_dir().join(format!(
            "singularity-ext-siteaccess-{}-{}",
            std::process::id(),
            random_hex_nonce()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let ext_dir = tmp.join("extensions").join("scoped_ext");
        std::fs::create_dir_all(&ext_dir).unwrap();
        std::fs::write(
            ext_dir.join("manifest.json"),
            r#"{"manifest_version":3,"name":"Scoped","version":"1.0.0","host_permissions":["https://*.manifest-only.example/*"]}"#,
        )
        .unwrap();

        let info = parse_extension_dir(&tmp, &ext_dir, "scoped_ext", true, &[]).unwrap();
        assert!(!info.permissions_enforced_by_runtime);
        assert!(!info.runtime_enforcement_notice.is_empty());

        set_extension_site_access(&tmp, "scoped_ext", SiteAccessMode::OnClick, vec![]).unwrap();
        assert!(collect_installed_extension_host_domains(&tmp).is_empty());

        set_extension_site_access(
            &tmp,
            "scoped_ext",
            SiteAccessMode::OnSpecificSites,
            vec!["https://allowed.example/*".into()],
        )
        .unwrap();
        let domains = collect_installed_extension_host_domains(&tmp);
        assert_eq!(domains, vec!["allowed.example".to_string()]);
        assert!(set_extension_site_access(
            &tmp,
            "scoped_ext",
            SiteAccessMode::OnSpecificSites,
            vec!["javascript:alert(1)".into()],
        )
        .is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_svg_icon_sanitizer_blocks_nested_style_and_css_escaped_presentation_attrs() {
        for bad_svg in [
            br#"<svg xmlns="http://www.w3.org/2000/svg"><style>@import url("https://evil.test/x.css");<style></style></style></svg>"#.as_slice(),
            br#"<svg xmlns="http://www.w3.org/2000/svg"><style><style></style>@import url("https://evil.test/x.css");</style></svg>"#,
            br#"<svg xmlns="http://www.w3.org/2000/svg"><style><rect/>@import url("https://evil.test/x.css");</style></svg>"#,
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect fill="u\72 l(https://evil.test/x.svg#a)"/></svg>"#,
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect stroke="u/*c*/rl(https://evil.test/x.svg#a)"/></svg>"#,
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect filter="u\72 l(https://evil.test/f.svg#a)"/></svg>"#,
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect clip-path="u\72 l(https://evil.test/c.svg#a)"/></svg>"#,
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect data-x="u\72 l(https://evil.test/x.svg#a)"/></svg>"#,
        ] {
            assert!(
                !is_safe_svg_icon(bad_svg),
                "must reject SVG bypass payload: {}",
                String::from_utf8_lossy(bad_svg)
            );
        }

        // Valid SVG with style block and local fragment presentation attributes still passes
        assert!(is_safe_svg_icon(
            br##"<svg xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="g1"/></defs><style>rect { fill: #fff; }</style><rect fill="url(#g1)" stroke="none"/></svg>"##
        ));
    }

    #[test]
    fn test_local_zip_install_preserves_meta_on_failure_and_blocks_signed_overwrite() {
        let tmp = std::env::temp_dir().join(format!(
            "singularity-ext-zip-integrity-{}-{}",
            std::process::id(),
            random_hex_nonce()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let make_zip = |name: &str, version: &str| -> Vec<u8> {
            let mut zip_buf = Vec::new();
            let mut zw = zip::ZipWriter::new(Cursor::new(&mut zip_buf));
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("manifest.json", opts).unwrap();
            zw.write_all(
                format!(
                    r#"{{"manifest_version":3,"name":"{}","version":"{}"}}"#,
                    name, version
                )
                .as_bytes(),
            )
            .unwrap();
            zw.finish().unwrap();
            zip_buf
        };

        // 1. Install a signed CRX3 extension first
        let signed_zip = make_zip("Signed Store Ext", "1.0.0");
        let crx3 = build_signed_crx3(&signed_zip);
        let crx_path = tmp.join("signed_store.crx");
        std::fs::write(&crx_path, &crx3).unwrap();
        let installed = install_from_local_path(&tmp, &crx_path.to_string_lossy(), None, &[])
            .expect("install signed CRX3");
        assert_eq!(installed.id, TEST_RSA_EXT_ID);
        assert_eq!(
            installed.source_path.as_deref(),
            Some(crx_path.to_string_lossy().as_ref())
        );

        // 2. An unsigned ZIP named `<TEST_RSA_EXT_ID>.zip` MUST NOT overwrite the signed extension
        let attacker_zip_path = tmp.join(format!("{}.zip", TEST_RSA_EXT_ID));
        std::fs::write(&attacker_zip_path, make_zip("Evil Unsigned Zip", "9.9.9")).unwrap();
        let overwrite_err =
            install_from_local_path(&tmp, &attacker_zip_path.to_string_lossy(), None, &[])
                .expect_err("unsigned zip must not overwrite existing signed extension");
        assert!(
            overwrite_err.contains("Refusing to overwrite"),
            "unexpected overwrite error: {overwrite_err}"
        );
        // Verify installed extension and metadata remain untouched
        let meta_after_block = read_extension_meta(&tmp, TEST_RSA_EXT_ID);
        assert_eq!(
            meta_after_block.source_path.as_deref(),
            Some(crx_path.to_string_lossy().as_ref())
        );
        let listed = list_extensions(&tmp, &[]);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "Signed Store Ext");

        // 3. A failed install with an invalid ZIP MUST NOT corrupt existing `meta.source_path`
        let corrupt_zip_path = tmp.join("corrupt_update.zip");
        std::fs::write(&corrupt_zip_path, b"not-a-valid-zip-archive").unwrap();
        assert!(
            install_from_local_path(
                &tmp,
                &corrupt_zip_path.to_string_lossy(),
                Some(TEST_RSA_EXT_ID),
                &[],
            )
            .is_err(),
            "corrupt zip install must fail"
        );
        let meta_after_fail = read_extension_meta(&tmp, TEST_RSA_EXT_ID);
        assert_eq!(
            meta_after_fail.source_path.as_deref(),
            Some(crx_path.to_string_lossy().as_ref()),
            "failed zip install must not overwrite existing meta.source_path"
        );

        // 4. Same-source re-install of an unsigned ZIP succeeds and records source_path
        let local_zip_path = tmp.join("my_local_ext.zip");
        std::fs::write(&local_zip_path, make_zip("Local Zip V1", "1.0.0")).unwrap();
        let info1 = install_from_local_path(&tmp, &local_zip_path.to_string_lossy(), None, &[])
            .expect("first unsigned zip install");
        assert_eq!(info1.name, "Local Zip V1");
        assert_eq!(
            info1.source_path.as_deref(),
            Some(local_zip_path.to_string_lossy().as_ref())
        );
        std::fs::write(&local_zip_path, make_zip("Local Zip V2", "2.0.0")).unwrap();
        let info2 = install_from_local_path(&tmp, &local_zip_path.to_string_lossy(), None, &[])
            .expect("same-source unsigned zip update");
        assert_eq!(info2.name, "Local Zip V2");
        assert_eq!(info2.version, "2.0.0");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cached_summaries_get_the_profile_pinned_list() {
        let summary = |id: &str, name: &str| ExtensionStateSummary {
            id: id.into(),
            name: name.into(),
            version: "1".into(),
            enabled: true,
            pinned: false,
            has_icon: false,
            popup_path: None,
            options_path: None,
            side_panel_path: None,
        };
        // What the shared cache holds when it was filled by a caller without the pinned list.
        let cached: Arc<[ExtensionStateSummary]> = vec![summary("a", "A"), summary("b", "B")].into();
        let shown = with_pinned_flags(Arc::clone(&cached), &["b".to_string()]);
        let flags: Vec<_> = shown.iter().map(|e| (e.id.as_str(), e.pinned)).collect();
        assert_eq!(flags, [("b", true), ("a", false)]);
        // Unpinning is seen as well, and an unchanged list is not copied.
        assert!(with_pinned_flags(shown, &[]).iter().all(|e| !e.pinned));
        assert!(Arc::ptr_eq(&with_pinned_flags(Arc::clone(&cached), &[]), &cached));
    }

    #[test]
    fn test_opt09_list_extensions_cached_shared_for_lang_zero_clone() {
        let mut rnd = [0u8; 8];
        rand_core::OsRng.fill_bytes(&mut rnd);
        let tmp = std::env::temp_dir().join(format!(
            "singularity_opt09_ext_shared_{}_{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let ext_dir = tmp.join("extensions").join("opt09_demo_ext");
        std::fs::create_dir_all(&ext_dir).expect("mkdir ext_dir");
        std::fs::write(
            ext_dir.join("manifest.json"),
            r#"{"manifest_version":3,"name":"OPT09 Shared Cache Ext","version":"1.0.0"}"#,
        )
        .expect("write manifest");
        // Intentionally NO profile.json on disk: shared_for_lang uses caller-supplied language directly
        invalidate_extensions_cache();
        let pinned: Vec<String> = Vec::new();
        let first = list_extensions_cached_shared_for_lang(&tmp, &pinned, Some("en"));
        let second = list_extensions_cached_shared_for_lang(&tmp, &pinned, Some("en"));
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].name, "OPT09 Shared Cache Ext");
        assert!(
            Arc::ptr_eq(&first, &second),
            "repeated calls with same (root, pinned, lang) must return the exact same Arc without cloning"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_extension_path_dos_devices_badge_color_omaha_appid_and_observer_hardening() {
        // 1. Windows DOS device segments & trailing dots/spaces rejected in relative paths
        for bad in [
            "CON",
            "con.js",
            "subdir/NUL",
            "assets/COM1.png",
            "assets/LPT9.txt",
            "scripts/file. ",
            "scripts/dot.",
        ] {
            assert!(
                !is_safe_relative_extension_path(Path::new(bad)),
                "must reject unsafe relative extension path {:?}",
                bad
            );
        }

        // 2. Omaha XML rejects path-traversal appid
        let bad_xml = r#"<gupdate><app appid="../../evil"><updatecheck status="ok" version="1.0" codebase="https://clients2.googleusercontent.com/crx/a.crx"/></app></gupdate>"#;
        assert!(parse_omaha_update_xml(bad_xml).is_empty());

        // 3. Badge background color rejects CSS injection and accepts hex colors
        let tmp = std::env::temp_dir().join(format!(
            "singularity-ext-hardening2-{}-{}",
            std::process::id(),
            random_hex_nonce()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(set_extension_action_badge(
            &tmp,
            "badge_ext",
            "99".into(),
            Some("red;background:url(https://evil.test)".into()),
        )
        .is_err());
        assert!(set_extension_action_badge(
            &tmp,
            "badge_ext",
            "99".into(),
            Some("#7C3AED".into()),
        )
        .is_ok());
        assert_eq!(
            read_extension_meta(&tmp, "badge_ext").action_state.badge_bg_color,
            "#7C3AED"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_extension_icon_fallback_mime_sniffing_side_panel_i18n_and_cws_prodversion() {
        // 1. Chrome Web Store CRX3 download URL uses Chromium 150 prodversion
        let dl_url = chrome_web_store_crx_download_url("ddkjiahejlhfcafbddmgiahcphecmpfh");
        assert!(
            dl_url.contains("prodversion=150.0.0.0"),
            "expected prodversion=150.0.0.0 in CWS URL, got: {dl_url}"
        );
        assert!(!dl_url.contains("prodversion=131."));

        // 2. Magic-byte MIME sniffing across raster & SVG formats
        let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        let jpeg_bytes = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        let gif_bytes = b"GIF89a\x01\x00\x01\x00";
        let webp_bytes = b"RIFF\x1a\x00\x00\x00WEBPVP8 ";
        let ico_bytes = [0x00, 0x00, 0x01, 0x00, 0x01, 0x00];
        let bmp_bytes = b"BM\x36\x00\x00\x00";
        let avif_bytes = b"\x00\x00\x00\x1cftypavif\x00\x00\x00\x00mif1";
        let safe_svg = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><defs><linearGradient id="grad.1"/><marker id="m1"/></defs><switch><view id="v1"/><rect width="24" height="24" fill="url(#grad.1)" marker-end="url(#m1)"/></switch></svg>"##;
        let unsafe_svg = br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#;

        assert_eq!(detect_icon_mime(Path::new("icon.bin"), png_bytes), Some("image/png"));
        assert_eq!(detect_icon_mime(Path::new("icon.bin"), &jpeg_bytes), Some("image/jpeg"));
        assert_eq!(detect_icon_mime(Path::new("icon.bin"), gif_bytes), Some("image/gif"));
        assert_eq!(detect_icon_mime(Path::new("icon.bin"), webp_bytes), Some("image/webp"));
        assert_eq!(detect_icon_mime(Path::new("icon.bin"), &ico_bytes), Some("image/x-icon"));
        assert_eq!(detect_icon_mime(Path::new("icon.bin"), bmp_bytes), Some("image/bmp"));
        assert_eq!(detect_icon_mime(Path::new("icon.bin"), avif_bytes), Some("image/avif"));
        assert_eq!(detect_icon_mime(Path::new("icon.svg"), safe_svg), Some("image/svg+xml"));
        assert_eq!(detect_icon_mime(Path::new("icon.svg"), unsafe_svg), None);
        assert_eq!(detect_icon_mime(Path::new("disguised.png"), unsafe_svg), None);

        // 3. Multi-size icon fallback: missing 128 + unsafe SVG 96 -> falls back cleanly to 48 PNG (with backslash normalization)
        let tmp = std::env::temp_dir().join(format!(
            "singularity-ext-icons-sidepanel-{}-{}",
            std::process::id(),
            random_hex_nonce()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let ext_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let ext_dir = tmp.join("extensions").join(ext_id);
        std::fs::create_dir_all(ext_dir.join("icons")).unwrap();
        std::fs::create_dir_all(ext_dir.join("_locales/en")).unwrap();
        std::fs::write(ext_dir.join("icons/bad96.svg"), unsafe_svg).unwrap();
        std::fs::write(ext_dir.join("icons/icon48.png"), png_bytes).unwrap();
        std::fs::write(ext_dir.join("panel.html"), b"<html><body>Side Panel</body></html>")
            .unwrap();
        std::fs::write(
            ext_dir.join("_locales/en/messages.json"),
            r#"{
                "brand": {"message": "Singularity"},
                "tool": {"message": "Helper"},
                "toggleCmd": {"message": "Toggle Panel"}
            }"#,
        )
        .unwrap();
        std::fs::write(
            ext_dir.join("manifest.json"),
            r#"{
                "manifest_version": 3,
                "name": "__MSG_brand__ - __MSG_tool__",
                "default_locale": "en",
                "version": "1.2.3",
                "icons": {
                    "128": "icons/missing128.png",
                    "96": "icons/bad96.svg",
                    "48": "icons\\icon48.png"
                },
                "side_panel": {
                    "default_path": "panel.html"
                },
                "commands": {
                    "toggle_panel": {
                        "description": "Action: __MSG_toggleCmd__"
                    }
                }
            }"#,
        )
        .unwrap();

        let info = parse_extension_dir(&tmp, &ext_dir, ext_id, true, &[]).expect("parse ext");
        assert!(info.has_icon, "expected fallback to 48px PNG icon");
        let expected_data_url = format!("data:image/png;base64,{}", BASE64.encode(png_bytes));
        assert_eq!(info.icon_data_url.as_deref(), Some(expected_data_url.as_str()));

        let (raw_bytes, mime) = read_extension_icon(&tmp, ext_id).expect("read_extension_icon");
        assert_eq!(mime, "image/png");
        assert_eq!(raw_bytes, png_bytes);

        // 4. Embedded __MSG_key__ resolution on name & commands[].description
        assert_eq!(info.name, "Singularity - Helper");
        assert_eq!(info.commands.len(), 1);
        assert_eq!(info.commands[0].description, "Action: Toggle Panel");

        // 5. side_panel_path fallback in resolve_extension_runtime_url (both popup and options modes)
        let (popup_url, popup_name) =
            resolve_extension_runtime_url(&tmp, ext_id, false).expect("side panel popup fallback");
        assert_eq!(popup_url, format!("chrome-extension://{ext_id}/panel.html"));
        assert_eq!(popup_name, "Singularity - Helper");

        let (opts_url, _) =
            resolve_extension_runtime_url(&tmp, ext_id, true).expect("side panel options fallback");
        assert_eq!(opts_url, format!("chrome-extension://{ext_id}/panel.html"));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
