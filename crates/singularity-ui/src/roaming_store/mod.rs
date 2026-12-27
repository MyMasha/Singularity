//! `%APPDATA%\.singularity` (`Roaming\.singularity`) Encrypted User Profile & Session Token Vault.
//!
//! Creates and manages the `.singularity` directory in Windows `AppData\Roaming\.singularity`
//! (or `~/.singularity` on Unix):
//! - `master.dpapi` / `master.key` : 256-bit master key protected by Windows DPAPI (`CryptProtectData`)
//! - `tokens.enc`                  : XChaCha20-Poly1305 AEAD encrypted OAuth & session tokens
//!   (Google, Microsoft, GitHub, Discord, Twitch, Apple, etc.)
//! - `vault.singularity-vault`     : Argon2id + XChaCha20-Poly1305 zero-knowledge password/2FA vault
//! - `settings.toml`               : Persisted user overrides across all 2,165 engine settings
//! - `profile.json`                : Bookmarks, search engine, onboarding state, history, preferences
//! - `browser-engine/`             : Persistent isolated WebView2 runtime profile directory

use rand_core::{OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
#[cfg(not(unix))]
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod cookies;
mod crypto;
mod persist_worker;
#[cfg(test)]
mod tests;

pub use cookies::{
    classify_auth_cookie, classify_tracker_or_malicious_cookie, is_google_accounts_domain,
    is_protected_session_or_functional_cookie, is_singularity_loopback_session_cookie,
    is_transient_google_login_cookie, CookieThreatKind,
};
use cookies::to_ascii_lowercase_cow;
pub use crypto::derive_hybrid_dynamic_master_key;
#[cfg(target_os = "windows")]
use crypto::dpapi_protect;
#[cfg(not(target_os = "windows"))]
use crypto::{
    encode_unix_sealed_master_key, try_load_unix_keyring_key, try_store_unix_keyring_key,
};
use crypto::{
    encode_aead_envelope, encode_sync_chain_envelope, load_aead_envelope_from_path,
    load_encrypted_sync_chain_from_path, load_or_create_master_key, MASTER_KEY_INIT_LOCK,
};
use persist_worker::profile_persist_worker;

pub const ENABLED_EXTENSIONS_SUBDIR: &str = "extensions";
const TOKENS_ENVELOPE_MAGIC: &str = "SINGULARITY-ROAMING-TOKENS-V3-XCHACHA20-POLY1305";
const SYNC_CHAIN_ENVELOPE_MAGIC: &str = "SINGULARITY-ROAMING-SYNC-CHAIN-V1-XCHACHA20-POLY1305";
#[cfg(not(target_os = "windows"))]
const UNIX_SEALED_KEY_MAGIC: &str = "SINGULARITY-UNIX-MASTER-V3";

fn tighten_private_dirs(dirs: &[&Path]) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for d in dirs {
            if let Ok(meta) = std::fs::metadata(d) {
                let mut perms = meta.permissions();
                perms.set_mode(0o700);
                let _ = std::fs::set_permissions(d, perms);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dirs;
    }
}

/// Resolves `%APPDATA%\.singularity` on Windows (`C:\Users\<User>\AppData\Roaming\.singularity`)
/// or `~/.singularity` on Linux/macOS.
pub fn resolve_roaming_singularity_dir() -> PathBuf {
    if let Ok(override_dir) = std::env::var("SINGULARITY_ROAMING_DIR") {
        if !override_dir.trim().is_empty() {
            return PathBuf::from(override_dir);
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                return PathBuf::from(appdata).join(singularity_channel::PROFILE_DIR_NAME);
            }
        }
        if let Ok(userprofile) = std::env::var("USERPROFILE") {
            if !userprofile.trim().is_empty() {
                return PathBuf::from(userprofile)
                    .join("AppData")
                    .join("Roaming")
                    .join(singularity_channel::PROFILE_DIR_NAME);
            }
        }
    }

    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(singularity_channel::PROFILE_DIR_NAME);
        }
    }

    // Isolated per-PID fallback instead of shared predictable `/tmp/.singularity`
    std::env::temp_dir().join(format!(".singularity-{}", std::process::id()))
}

/// Ensures `%APPDATA%\.singularity` and its `browser-engine` subdirectory exist.
/// Master key creation/unsealing happens strictly once inside `open_at_with_launch_args`.
pub fn ensure_roaming_dir_initialized() -> Result<PathBuf, String> {
    let dir = resolve_roaming_singularity_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("Failed to create {}: {}", dir.display(), e))?;
    let engine_dir = dir.join("browser-engine");
    let _ = std::fs::create_dir_all(&engine_dir);
    tighten_private_dirs(&[&dir, &engine_dir]);
    Ok(dir)
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EncryptedAuthTokenRecord {
    pub id: String,
    pub provider: String,
    pub domain: String,
    pub path: String,
    pub token_name: String,
    pub secret_value: String,
    pub http_only: bool,
    pub secure: bool,
    #[serde(default)]
    #[zeroize(skip)]
    pub same_site: Option<String>,
    #[serde(default)]
    #[zeroize(skip)]
    pub host_only: bool,
    #[zeroize(skip)]
    pub expires_unix: Option<i64>,
    #[zeroize(skip)]
    pub updated_unix: u64,
    pub kind: String,
}

impl fmt::Debug for EncryptedAuthTokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedAuthTokenRecord")
            .field("id", &self.id)
            .field("provider", &self.provider)
            .field("domain", &self.domain)
            .field("path", &self.path)
            .field("token_name", &self.token_name)
            .field("secret_value", &"[REDACTED]")
            .field("http_only", &self.http_only)
            .field("secure", &self.secure)
            .field("same_site", &self.same_site)
            .field("host_only", &self.host_only)
            .field("expires_unix", &self.expires_unix)
            .field("updated_unix", &self.updated_unix)
            .field("kind", &self.kind)
            .finish()
    }
}

impl EncryptedAuthTokenRecord {
    /// Returns a strictly redacted preview without exposing prefix characters or exact byte length.
    pub fn masked_preview(&self) -> String {
        let mut len = 0usize;
        let mut prev = '\0';
        let mut last = '\0';
        for ch in self.secret_value.chars() {
            prev = last;
            last = ch;
            len += 1;
        }
        if len >= 20 {
            let mut out = String::with_capacity("••••••••••".len() + prev.len_utf8() + last.len_utf8());
            out.push_str("••••••••••");
            out.push(prev);
            out.push(last);
            out
        } else {
            "••••••••••".to_string()
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct RoamingTokensPlaintext {
    pub sessions: Vec<EncryptedAuthTokenRecord>,
    pub saved_mullvad_account: Option<String>,
}

impl fmt::Debug for RoamingTokensPlaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoamingTokensPlaintext")
            .field("sessions", &self.sessions)
            .field(
                "saved_mullvad_account",
                &self.saved_mullvad_account.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Drop for RoamingTokensPlaintext {
    fn drop(&mut self) {
        if let Some(ref mut acc) = self.saved_mullvad_account {
            acc.zeroize();
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct EncryptedTokensEnvelope {
    magic: String,
    xnonce_base64: String,
    ciphertext_base64: String,
}

impl fmt::Debug for EncryptedTokensEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedTokensEnvelope")
            .field("magic", &self.magic)
            .field("xnonce_base64", &"[REDACTED]")
            .field("ciphertext_base64", &"[REDACTED]")
            .finish()
    }
}

/// Encrypted-at-rest representation of the local Zero-Knowledge Sync Chain stored in
/// `%APPDATA%\.singularity\sync_chain.enc` (sealed with XChaCha20-Poly1305 under the roaming
/// master key). Redacts the permanent 24-word mnemonic in `Debug` output and zeroizes it on `Drop`.
#[derive(Clone, Serialize, Deserialize)]
pub struct PersistedSyncChainRecord {
    pub permanent_phrase: String,
    pub device_name: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub created_unix: u64,
    #[serde(default)]
    pub state: Option<singularity_sync::PersistedSyncState>,
}

impl fmt::Debug for PersistedSyncChainRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersistedSyncChainRecord")
            .field("permanent_phrase", &"[REDACTED]")
            .field("device_name", &self.device_name)
            .field("platform", &self.platform)
            .field("created_unix", &self.created_unix)
            .field("has_state", &self.state.is_some())
            .finish()
    }
}

impl Drop for PersistedSyncChainRecord {
    fn drop(&mut self) {
        self.permanent_phrase.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BookmarkEntry {
    pub id: String,
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryItem {
    pub title: String,
    pub url: String,
    pub visited_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedTabEntry {
    pub title: String,
    pub url: String,
    #[serde(default)]
    pub media_time_sec: Option<u64>,
    #[serde(default)]
    pub scroll_y: Option<u32>,
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub favicon_url: Option<String>,
    #[serde(default)]
    pub pinned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedTabGroup {
    pub id: String,
    pub title: String,
    pub color: String,
    #[serde(default)]
    pub collapsed: bool,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowGeometry {
    #[serde(default)]
    pub pos_x: Option<i32>,
    #[serde(default)]
    pub pos_y: Option<i32>,
    #[serde(default)]
    pub width: Option<u32>,
    #[serde(default)]
    pub height: Option<u32>,
    #[serde(default)]
    pub maximized: bool,
}

/// Borrowing serialization view of `WindowSessionFile` to serialize without cloning
/// `tabs`, `tab_groups`, or `window_id`.
#[derive(Serialize)]
struct WindowSessionFileRef<'a> {
    window_id: &'a str,
    pid: u32,
    updated_unix: u64,
    active_tab_index: usize,
    tabs: &'a [SavedTabEntry],
    tab_groups: &'a [SavedTabGroup],
    geometry: WindowGeometry,
    closed_while_other_live: bool,
}

/// Lightweight header deserialized by `has_other_live_windows_at` so checking for sibling live
/// windows never allocates or parses `tabs`/`tab_groups`/`geometry`.
#[derive(Deserialize)]
struct WindowSessionHeader {
    window_id: String,
    pid: u32,
}

/// Borrowing view of the session-relevant subset of a window snapshot used to compute a separate
/// digest for `sessions/<window_id>.json` (excluding `history`, `theme_id`, `bookmarks`, etc.).
#[derive(Serialize)]
struct WindowSessionDigestView<'a> {
    active_tab_index: usize,
    tabs: &'a [SavedTabEntry],
    tab_groups: &'a [SavedTabGroup],
    geometry: WindowGeometry,
}

struct Sha256Writer(Sha256);

impl std::io::Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn compute_window_session_digest(
    profile: &UserProfile,
    geometry: WindowGeometry,
) -> Option<[u8; 32]> {
    let view = WindowSessionDigestView {
        active_tab_index: profile.active_tab_index,
        tabs: &profile.saved_tabs,
        tab_groups: &profile.saved_tab_groups,
        geometry,
    };
    let mut writer = Sha256Writer(Sha256::new());
    serde_json::to_writer(&mut writer, &view).ok()?;
    Some(writer.0.finalize().into())
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_default();
    name.push(".bak");
    path.with_file_name(name)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowSessionFile {
    pub window_id: String,
    pub pid: u32,
    pub updated_unix: u64,
    #[serde(default)]
    pub active_tab_index: usize,
    #[serde(default)]
    pub tabs: Vec<SavedTabEntry>,
    #[serde(default)]
    pub tab_groups: Vec<SavedTabGroup>,
    #[serde(default)]
    pub geometry: WindowGeometry,
    /// Set to `true` only when this window closed cleanly while another Singularity window
    /// remained alive, so a window manually closed minutes/hours earlier is pruned on next
    /// boot while windows closed together during Windows Restart (<= 20s) or power loss all reopen.
    #[serde(default)]
    pub closed_while_other_live: bool,
}

/// Single-use sibling window restoration payload written under `%APPDATA%\.singularity\handoff\restore-<id>.json`
/// so restarting after running 2+ Singularity windows reopens EVERY window separately with its own
/// tabs, tab groups, active tab, and saved screen position/size instead of merging them into one!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowRestorePayload {
    /// The restored window keeps its session id, so its session file and checkpoint entry always
    /// describe one window.
    #[serde(default)]
    pub window_id: String,
    #[serde(default)]
    pub active_tab_index: usize,
    #[serde(default)]
    pub tabs: Vec<SavedTabEntry>,
    #[serde(default)]
    pub tab_groups: Vec<SavedTabGroup>,
    #[serde(default)]
    pub geometry: WindowGeometry,
}

/// Authenticated peer descriptor published by each live Singularity window in
/// `%APPDATA%\.singularity\windows\<window_id>.json` for instant cross-window tab transfers.
#[derive(Clone, Serialize, Deserialize)]
pub struct LiveWindowDescriptor {
    pub window_id: String,
    pub pid: u32,
    pub port: u16,
    pub hwnd: isize,
    pub transfer_token: String,
    pub updated_unix: u64,
}

impl fmt::Debug for LiveWindowDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveWindowDescriptor")
            .field("window_id", &self.window_id)
            .field("pid", &self.pid)
            .field("port", &self.port)
            .field("hwnd", &self.hwnd)
            .field("transfer_token", &"[REDACTED]")
            .field("updated_unix", &self.updated_unix)
            .finish()
    }
}

impl Drop for LiveWindowDescriptor {
    fn drop(&mut self) {
        self.transfer_token.zeroize();
    }
}

/// Single-use tab detach handoff payload written under `%APPDATA%\.singularity\handoff\<id>.json`
/// so tearing a tab out into a brand-new window never exposes URLs on OS command lines.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TabHandoffPayload {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub favicon_url: Option<String>,
    #[serde(default)]
    pub media_time_sec: Option<u64>,
    #[serde(default)]
    pub scroll_y: Option<u32>,
    #[serde(default)]
    pub pos_x: Option<i32>,
    #[serde(default)]
    pub pos_y: Option<i32>,
}

/// Validates a safe window session identifier (`1..=64` bytes, strictly `[A-Za-z0-9_-]`;
/// rejects `.`, `..`, `/`, `\`, `:`, NUL, and any path traversal sequence).
pub fn is_valid_window_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn is_valid_handoff_id(id: &str) -> bool {
    (16..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn default_restore_session() -> bool {
    true
}

fn default_tab_unload_mode() -> String {
    "medium".to_string()
}

fn default_tab_unload_custom_minutes() -> u64 {
    120
}

#[inline]
fn is_media_time_param(key: &str) -> bool {
    key.is_empty()
        || key.eq_ignore_ascii_case("t")
        || key.eq_ignore_ascii_case("time_continue")
        || key.eq_ignore_ascii_case("start")
}

/// Strips volatile timestamp query parameters (`t=`, `time_continue=`, `start=`) so we can match
/// the same video across reloads or update its resume second cleanly.
pub fn normalize_url_without_media_time(url: &str) -> String {
    let without_hash = url.split_once('#').map_or(url, |(b, _)| b);
    let Some((base, query)) = without_hash.split_once('?') else {
        return without_hash.to_string();
    };
    let mut out = String::with_capacity(without_hash.len());
    out.push_str(base);
    let mut first = true;
    for pair in query.split('&') {
        if is_media_time_param(pair.split('=').next().unwrap_or("")) {
            continue;
        }
        out.push(if first { '?' } else { '&' });
        out.push_str(pair);
        first = false;
    }
    out
}

const MAX_TAB_METADATA_ENTRIES: usize = 2000;
const MAX_TAB_METADATA_JSON_BYTES: u64 = 4 * 1024 * 1024;

fn default_tab_metadata_version() -> u32 {
    1
}

/// Persistent per-URL tab metadata cached in `%APPDATA%\.singularity\tab_titles.json`
/// so unloaded/sleeping or restored tabs always keep their real video/page title and
/// exact media playback position instead of degrading to domain placeholders like `youtube.com`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TabMetadataEntry {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_time_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scroll_y: Option<u32>,
    #[serde(default)]
    pub updated_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TabMetadataFile {
    #[serde(default = "default_tab_metadata_version")]
    version: u32,
    #[serde(default)]
    entries: HashMap<String, TabMetadataEntry>,
}

#[derive(Serialize)]
struct TabMetadataFileRef<'a> {
    version: u32,
    entries: &'a HashMap<String, TabMetadataEntry>,
}

static LAST_TAB_META_BACKUP_UNIX: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

fn is_valid_youtube_id(id: &str) -> bool {
    (6..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Computes a stable canonical lookup key for tab titles and media positions.
/// YouTube watch / youtu.be / shorts / live URLs normalize to their canonical video URL
/// so transient query parameters (`t=`, `pp=`, `si=`, `feature=`, `list=`, etc.) still match
/// the exact saved video title and playback position.
pub fn canonical_tab_metadata_key(url: &str) -> String {
    let trimmed = url.trim();
    let without_hash = trimmed.split_once('#').map_or(trimmed, |(b, _)| b);
    let after_scheme = without_hash
        .strip_prefix("https://")
        .or_else(|| without_hash.strip_prefix("http://"))
        .or_else(|| {
            let lower = to_ascii_lowercase_cow(without_hash);
            if lower.starts_with("https://") {
                Some(&without_hash[8..])
            } else if lower.starts_with("http://") {
                Some(&without_hash[7..])
            } else {
                None
            }
        });
    if let Some(rest) = after_scheme {
        let (host_port, path_and_query) = match rest.find(['/', '?']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        let host_lower = to_ascii_lowercase_cow(host_port);
        let (path, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        if matches!(
            host_lower.as_ref(),
            "www.youtube.com" | "youtube.com" | "m.youtube.com" | "music.youtube.com"
        ) {
            let path_lower = to_ascii_lowercase_cow(path);
            if path_lower == "/watch" || path_lower == "/watch/" {
                if let Some(q) = query {
                    for pair in q.split('&') {
                        if let Some((k, v)) = pair.split_once('=') {
                            if k.eq_ignore_ascii_case("v") && is_valid_youtube_id(v) {
                                let canon_host = if host_lower.as_ref() == "music.youtube.com" {
                                    "music.youtube.com"
                                } else {
                                    "www.youtube.com"
                                };
                                return format!("https://{}/watch?v={}", canon_host, v);
                            }
                        }
                    }
                }
            } else if let Some(seg) = path.strip_prefix("/shorts/").or_else(|| {
                path_lower
                    .strip_prefix("/shorts/")
                    .map(|_| &path["/shorts/".len()..])
            }) {
                let id = seg.split('/').next().unwrap_or("");
                if is_valid_youtube_id(id) {
                    return format!("https://www.youtube.com/shorts/{}", id);
                }
            } else if let Some(seg) = path.strip_prefix("/live/").or_else(|| {
                path_lower
                    .strip_prefix("/live/")
                    .map(|_| &path["/live/".len()..])
            }) {
                let id = seg.split('/').next().unwrap_or("");
                if is_valid_youtube_id(id) {
                    return format!("https://www.youtube.com/live/{}", id);
                }
            }
        } else if host_lower.as_ref() == "youtu.be" || host_lower.as_ref() == "www.youtu.be" {
            let id = path.trim_start_matches('/').split('/').next().unwrap_or("");
            if is_valid_youtube_id(id) {
                return format!("https://www.youtube.com/watch?v={}", id);
            }
        }
    }
    normalize_url_without_media_time(trimmed)
}

fn strip_leading_notification_badge(title_lower: &str) -> &str {
    let bytes = title_lower.as_bytes();
    if bytes.first() == Some(&b'(') {
        if let Some(close_idx) = bytes.iter().position(|&b| b == b')') {
            if close_idx > 1 && bytes[1..close_idx].iter().all(|b| b.is_ascii_digit()) {
                return title_lower[close_idx + 1..].trim_start();
            }
        }
    }
    title_lower
}

/// Returns `true` when `title` is a transient/placeholder/domain-only label (such as
/// `"youtube.com"`, `"www.youtube.com/watch?v=..."`, `"YouTube"`, or `"YouTube · En attente"`)
/// rather than a real document/video title.
pub fn is_placeholder_tab_title(url: &str, title: &str) -> bool {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return true;
    }
    let t_low = trimmed.to_lowercase();
    if matches!(
        t_low.as_str(),
        "new tab"
            | "nouvel onglet"
            | "about:blank"
            | "loading..."
            | "chargement..."
            | "youtube · standby"
            | "youtube · en attente"
    ) {
        return true;
    }
    if t_low.starts_with("http://")
        || t_low.starts_with("https://")
        || t_low.starts_with("file:///")
    {
        return true;
    }

    let u_trim = url.trim();
    let u_low = to_ascii_lowercase_cow(u_trim);
    let after_scheme = u_low
        .strip_prefix("https://")
        .or_else(|| u_low.strip_prefix("http://"));
    if let Some(rest) = after_scheme {
        let (host_port, path_and_query) = match rest.find(['/', '?', '#']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        let host = host_port.split(':').next().unwrap_or(host_port);
        let bare_host = host.strip_prefix("www.").unwrap_or(host);
        if !host.is_empty()
            && (t_low == host
                || t_low == bare_host
                || t_low == host_port
                || t_low.starts_with(&format!("{}/", host))
                || t_low.starts_with(&format!("{}/", bare_host))
                || t_low.starts_with(&format!("{}?", host))
                || t_low.starts_with(&format!("{}?", bare_host)))
        {
            return true;
        }
        let is_youtube_host = matches!(
            bare_host,
            "youtube.com" | "m.youtube.com" | "music.youtube.com" | "youtu.be"
        );
        if is_youtube_host {
            let path = path_and_query
                .split(['?', '#'])
                .next()
                .unwrap_or("");
            let is_specific_yt_page = bare_host == "youtu.be" && path.len() > 1
                || path.starts_with("/watch")
                || path.starts_with("/shorts/")
                || path.starts_with("/live/")
                || path.starts_with("/embed/")
                || path.starts_with("/playlist")
                || path.starts_with("/@")
                || path.starts_with("/channel/")
                || path.starts_with("/c/")
                || path.starts_with("/user/")
                || path.starts_with("/results");
            if is_specific_yt_page {
                let stripped = strip_leading_notification_badge(&t_low);
                if matches!(
                    stripped,
                    "youtube" | "youtube music" | "youtube.com" | "youtu.be"
                ) {
                    return true;
                }
            }
        }
    }
    false
}

/// Sanitize a tab title before persisting to `tab_titles.json`.
fn sanitize_tab_title_for_store(title: &str) -> String {
    title
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect::<String>()
        .trim()
        .to_string()
}

fn load_tab_metadata_file(root_dir: &Path) -> HashMap<String, TabMetadataEntry> {
    let path = root_dir.join("tab_titles.json");
    for candidate in [path.clone(), path.with_extension("json.bak")] {
        if let Ok(raw) = read_regular_file_bounded(&candidate, MAX_TAB_METADATA_JSON_BYTES) {
            if let Ok(parsed) = serde_json::from_slice::<TabMetadataFile>(&raw) {
                return parsed.entries;
            }
        }
    }
    HashMap::new()
}

/// Injects an exact video playback timestamp into supported video URLs (YouTube watch/youtu.be,
/// Twitch VODs) when restoring a tab after shutdown/crash or RAM unload. For all other sites,
/// returns the original URL unchanged (handled by the universal HTML5 `<video>` resume seeker).
pub fn apply_media_timestamp_to_url(url: &str, time_sec: u64) -> String {
    if time_sec < 3 {
        return url.to_string();
    }
    let lower = to_ascii_lowercase_cow(url.trim());
    let after_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"));
    let Some(after_scheme) = after_scheme else {
        return url.to_string();
    };
    let has_yt_watch_path = |prefix: &str| {
        after_scheme
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['?', '#', '/']))
    };
    let is_youtube_watch = (has_yt_watch_path("www.youtube.com/watch")
        || has_yt_watch_path("youtube.com/watch")
        || has_yt_watch_path("m.youtube.com/watch")
        || has_yt_watch_path("music.youtube.com/watch")
        || after_scheme.starts_with("youtu.be/"))
        && !after_scheme.contains("/live");
    let is_twitch_vod = after_scheme.starts_with("www.twitch.tv/videos/")
        || after_scheme.starts_with("twitch.tv/videos/")
        || after_scheme.starts_with("m.twitch.tv/videos/");

    if !is_youtube_watch && !is_twitch_vod {
        return url.to_string();
    }

    let (without_hash, hash) = match url.split_once('#') {
        Some((b, h)) => (b, Some(h)),
        None => (url, None),
    };
    let (base, existing_query) = match without_hash.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (without_hash, None),
    };

    let mut rebuilt = String::with_capacity(url.len() + 20);
    rebuilt.push_str(base);
    rebuilt.push('?');
    let mut has_param = false;
    if let Some(q) = existing_query {
        for pair in q.split('&') {
            if is_media_time_param(pair.split('=').next().unwrap_or("")) {
                continue;
            }
            if has_param {
                rebuilt.push('&');
            }
            rebuilt.push_str(pair);
            has_param = true;
        }
    }
    if has_param {
        rebuilt.push('&');
    }
    if is_youtube_watch {
        let _ = std::fmt::Write::write_fmt(&mut rebuilt, format_args!("t={}s", time_sec));
    } else {
        let h = time_sec / 3600;
        let m = (time_sec % 3600) / 60;
        let s = time_sec % 60;
        let _ = std::fmt::Write::write_fmt(&mut rebuilt, format_args!("t={}h{}m{}s", h, m, s));
    }
    if let Some(h) = hash {
        let mut kept_hash = String::new();
        for part in h.split('&') {
            if is_media_time_param(part.split('=').next().unwrap_or("")) {
                continue;
            }
            if !kept_hash.is_empty() {
                kept_hash.push('&');
            }
            kept_hash.push_str(part);
        }
        if !kept_hash.is_empty() {
            rebuilt.push('#');
            rebuilt.push_str(&kept_hash);
        }
    }
    rebuilt
}

/// Computes the tab RAM unload timeout in seconds for the 4 supported memory-saver modes:
/// - `"low"`    : relaxed memory saving (2 hours / 120 min)
/// - `"medium"` : balanced memory saving — unloads silent background tabs after 15 min (default)
/// - `"hard"`   : ultra-low RAM — unloads silent background tabs after 3 min
/// - `"custom"` : user-selected delay (`custom_minutes`, clamped 1 min..=30 days)
pub fn tab_unload_timeout_seconds(mode: &str, custom_minutes: u64) -> u64 {
    match mode {
        "low" => 2 * 3600,
        "medium" => 15 * 60,
        "hard" => 3 * 60,
        "custom" => custom_minutes.clamp(1, 43_200) * 60,
        _ => 15 * 60,
    }
}

pub fn default_theme_id() -> String {
    "singularity".to_string()
}

pub fn default_surface_mode() -> String {
    "trou_noir".to_string()
}

/// Validates a persisted surface mode identifier (`"trou_noir"`, `"soleil_dark"`, `"soleil_light"`).
pub fn is_valid_surface_mode(s: &str) -> bool {
    matches!(s, "trou_noir" | "soleil_dark" | "soleil_light")
}

pub fn default_language() -> String {
    "en".to_string()
}

/// Validates a persisted UI language identifier (`"en"` English or `"fr"` French).
pub fn is_valid_language(lang: &str) -> bool {
    matches!(lang, "en" | "fr")
}

/// Validates a persisted UI / WebGL2 theme identifier (6 cosmic themes + 4 Nature themes).
pub fn is_valid_theme_id(id: &str) -> bool {
    matches!(
        id,
        "singularity"
            | "soleil"
            | "pulsar"
            | "nebuleuse"
            | "eclipse"
            | "aurore"
            | "foret"
            | "ocean"
            | "riviere"
            | "montagnes"
    )
}

fn default_startup_mode() -> String {
    "restore".to_string()
}
fn default_bookmarks_bar_visibility() -> String {
    "new_tab_only".to_string()
}
fn default_tab_bar_placement() -> String {
    "top_compact".to_string()
}
fn default_sidebar_width_px() -> u32 {
    248
}
fn default_ui_density() -> String {
    "normal".to_string()
}
fn default_corner_radius_px() -> u8 {
    10
}
fn default_zoom_percent() -> u16 {
    100
}
fn default_prism_download_manager_enabled() -> bool {
    true
}

fn deserialize_null_default_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

fn default_search_engine_id() -> String {
    "ddg".to_string()
}
fn default_mullvad_entry_relay() -> String {
    "se-got-wg-001".to_string()
}
fn default_mullvad_exit_relay() -> String {
    "ch-zrh-wg-001".to_string()
}
fn default_mullvad_multihop() -> bool {
    true
}
fn default_power_saver_policy() -> String {
    "below_20".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserProfile {
    #[serde(default)]
    pub onboarding_completed: bool,
    #[serde(default)]
    pub tutorial_v1_completed: bool,
    #[serde(default = "default_language")]
    pub language: String,
    #[serde(default = "default_theme_id")]
    pub theme_id: String,
    #[serde(default = "default_surface_mode")]
    pub surface_mode: String,
    #[serde(default)]
    pub power_saver_mode: bool,
    #[serde(default = "default_power_saver_policy")]
    pub power_saver_policy: String,
    #[serde(default = "default_search_engine_id")]
    pub default_search_engine: String,
    #[serde(default, deserialize_with = "deserialize_null_default_string")]
    pub private_search_engine: String,
    #[serde(default = "default_startup_mode")]
    pub startup_mode: String,
    #[serde(default, alias = "startup_custom_urls")]
    pub startup_urls: Vec<String>,
    #[serde(default = "default_restore_session")]
    pub restore_session: bool,
    #[serde(default)]
    pub session_restore_v2_migrated: bool,
    #[serde(default)]
    pub active_tab_index: usize,
    #[serde(default = "default_tab_unload_mode")]
    pub tab_unload_mode: String,
    #[serde(default = "default_tab_unload_custom_minutes")]
    pub tab_unload_custom_minutes: u64,
    #[serde(default = "default_bookmarks_bar_visibility")]
    pub bookmarks_bar_visibility: String,
    #[serde(default = "default_tab_bar_placement")]
    pub tab_bar_placement: String,
    #[serde(default = "default_sidebar_width_px")]
    pub sidebar_width_px: u32,
    #[serde(default = "default_ui_density")]
    pub ui_density: String,
    #[serde(default = "default_corner_radius_px")]
    pub corner_radius_px: u8,
    #[serde(default)]
    pub download_dir: Option<String>,
    #[serde(default)]
    pub ask_where_to_save: bool,
    #[serde(default = "default_prism_download_manager_enabled")]
    pub prism_download_manager_enabled: bool,
    #[serde(default)]
    pub auto_open_safe_extensions: Vec<String>,
    #[serde(default = "default_zoom_percent")]
    pub default_zoom_percent: u16,
    #[serde(default)]
    pub text_only_zoom: bool,
    #[serde(default)]
    pub muted_origins: Vec<String>,
    #[serde(default)]
    pub extension_blocked_sites: Vec<String>,
    #[serde(default)]
    pub developer_mode: bool,
    #[serde(default)]
    pub pinned_extensions: Vec<String>,
    #[serde(default)]
    pub strict_mullvad_killswitch: bool,
    #[serde(default)]
    pub mullvad_auto_connect: bool,
    #[serde(default)]
    pub mullvad_linked: bool,
    #[serde(default)]
    pub mullvad_bypass_domains: Vec<String>,
    #[serde(default)]
    pub adblock_disabled_domains: Vec<String>,
    #[serde(default)]
    pub ignored_update_version: String,
    #[serde(default)]
    pub password_never_save_domains: Vec<String>,
    #[serde(default)]
    pub password_dismiss_counts: HashMap<String, u32>,
    #[serde(default = "default_mullvad_entry_relay")]
    pub mullvad_entry_relay: String,
    #[serde(default = "default_mullvad_exit_relay")]
    pub mullvad_exit_relay: String,
    #[serde(default = "default_mullvad_multihop")]
    pub mullvad_multihop: bool,
    #[serde(default = "default_bookmarks")]
    pub bookmarks: Vec<BookmarkEntry>,
    #[serde(default)]
    pub history: Vec<HistoryItem>,
    #[serde(default)]
    pub saved_tabs: Vec<SavedTabEntry>,
    #[serde(default)]
    pub saved_tab_groups: Vec<SavedTabGroup>,
    #[serde(default)]
    pub site_policies: HashMap<String, singularity_core::SiteShieldsPolicy>,
    #[serde(default)]
    pub translate_prefs: Option<singularity_translate::TranslationPrefs>,
    #[serde(skip)]
    pub runtime_prefs_hydrated: bool,
}

impl Default for UserProfile {
    fn default() -> Self {
        Self {
            onboarding_completed: false,
            tutorial_v1_completed: false,
            language: default_language(),
            theme_id: default_theme_id(),
            surface_mode: default_surface_mode(),
            power_saver_mode: false,
            power_saver_policy: default_power_saver_policy(),
            default_search_engine: "ddg".to_string(),
            private_search_engine: "ddg".to_string(),
            startup_mode: default_startup_mode(),
            startup_urls: Vec::new(),
            restore_session: true,
            session_restore_v2_migrated: true,
            active_tab_index: 0,
            tab_unload_mode: default_tab_unload_mode(),
            tab_unload_custom_minutes: default_tab_unload_custom_minutes(),
            bookmarks_bar_visibility: default_bookmarks_bar_visibility(),
            tab_bar_placement: default_tab_bar_placement(),
            sidebar_width_px: default_sidebar_width_px(),
            ui_density: default_ui_density(),
            corner_radius_px: default_corner_radius_px(),
            download_dir: None,
            ask_where_to_save: false,
            prism_download_manager_enabled: default_prism_download_manager_enabled(),
            auto_open_safe_extensions: Vec::new(),
            default_zoom_percent: default_zoom_percent(),
            text_only_zoom: false,
            muted_origins: Vec::new(),
            extension_blocked_sites: Vec::new(),
            developer_mode: false,
            pinned_extensions: Vec::new(),
            strict_mullvad_killswitch: false,
            mullvad_auto_connect: false,
            mullvad_linked: false,
            mullvad_bypass_domains: Vec::new(),
            adblock_disabled_domains: Vec::new(),
            ignored_update_version: String::new(),
            password_never_save_domains: Vec::new(),
            password_dismiss_counts: HashMap::new(),
            mullvad_entry_relay: "se-got-wg-001".to_string(),
            mullvad_exit_relay: "ch-zrh-wg-001".to_string(),
            mullvad_multihop: true,
            bookmarks: default_bookmarks(),
            history: Vec::new(),
            saved_tabs: Vec::new(),
            saved_tab_groups: Vec::new(),
            site_policies: HashMap::new(),
            translate_prefs: None,
            runtime_prefs_hydrated: false,
        }
    }
}

pub fn default_bookmarks() -> Vec<BookmarkEntry> {
    vec![
        BookmarkEntry {
            id: "bm-google".into(),
            title: "Google".into(),
            url: "https://www.google.com".into(),
        },
        BookmarkEntry {
            id: "bm-youtube".into(),
            title: "YouTube".into(),
            url: "https://www.youtube.com".into(),
        },
        BookmarkEntry {
            id: "bm-github".into(),
            title: "GitHub".into(),
            url: "https://github.com".into(),
        },
        BookmarkEntry {
            id: "bm-discord".into(),
            title: "Discord".into(),
            url: "https://discord.com/app".into(),
        },
        BookmarkEntry {
            id: "bm-twitch".into(),
            title: "Twitch".into(),
            url: "https://www.twitch.tv".into(),
        },
        BookmarkEntry {
            id: "bm-wikipedia".into(),
            title: "Wikipedia".into(),
            url: "https://en.wikipedia.org".into(),
        },
        BookmarkEntry {
            id: "bm-ddg".into(),
            title: "DuckDuckGo".into(),
            url: "https://duckduckgo.com".into(),
        },
    ]
}

use crate::common::is_browser_record_alive;
#[cfg(any(test, all(not(unix), not(target_os = "windows"))))]
use crate::common::is_process_alive;

fn generate_window_id() -> String {
    let mut rnd = [0u8; 6];
    OsRng.fill_bytes(&mut rnd);
    format!("win-{}-{}", std::process::id(), hex::encode(rnd))
}

#[inline]
fn is_regular_non_symlink_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file())
}

fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Refusing non-regular or symlink file",
        ));
    }
    if meta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "File exceeds maximum allowed size",
        ));
    }
    let file = std::fs::File::open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() || fmeta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "File exceeds maximum allowed size",
        ));
    }
    let mut out = Vec::with_capacity((fmeta.len() as usize).min(max_bytes as usize));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "File exceeds maximum allowed size",
        ));
    }
    Ok(out)
}

fn load_json_with_bak<T: DeserializeOwned>(path: &Path) -> Option<T> {
    const MAX_SESSION_JSON_BYTES: u64 = 32 * 1024 * 1024;
    for candidate in [path.to_path_buf(), path.with_extension("json.bak")] {
        if let Ok(raw) = read_regular_file_bounded(&candidate, MAX_SESSION_JSON_BYTES) {
            if let Ok(parsed) = serde_json::from_slice::<T>(&raw) {
                return Some(parsed);
            }
        }
    }
    None
}

fn load_window_session_file(path: &Path) -> Option<WindowSessionFile> {
    load_json_with_bak(path)
}

fn load_window_session_header(path: &Path) -> Option<WindowSessionHeader> {
    load_json_with_bak(path)
}

/// Atomically writes an encrypted vault envelope directly to `path` so callers can persist
/// sealed vault envelopes without holding `shell_mutex`.
pub(crate) fn write_vault_envelope_at_path(
    path: &Path,
    encrypted_envelope: &str,
) -> Result<(), String> {
    atomic_write(path, encrypted_envelope.as_bytes())
}

/// High-level manager for `%APPDATA%\.singularity` encrypted tokens, user profile, settings, and vault.
pub struct RoamingSingularityStore {
    root_dir: PathBuf,
    window_id: String,
    ui_slot_lock_path: Option<PathBuf>,
    pub window_geometry: WindowGeometry,
    pub pending_restore_window_ids: Vec<String>,
    pub restored_windows_count: usize,
    pub merged_windows_count: usize,
    pub is_secondary_live_window: bool,
    pub startup_handoff: Option<TabHandoffPayload>,
    master_key: [u8; 32],
    pub profile: UserProfile,
    pub tokens: RoamingTokensPlaintext,
    pub tab_metadata: HashMap<String, TabMetadataEntry>,
    deleted_token_ids: HashMap<String, u64>,
    last_merged_tokens_stamp: Option<TokensDiskStamp>,
}

impl fmt::Debug for RoamingSingularityStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoamingSingularityStore")
            .field("root_dir", &self.root_dir)
            .field("window_id", &self.window_id)
            .field("is_secondary_live_window", &self.is_secondary_live_window)
            .field("master_key", &"[REDACTED]")
            .field("tokens", &self.tokens)
            .finish()
    }
}

impl Drop for RoamingSingularityStore {
    fn drop(&mut self) {
        self.flush_async_persistence();
        self.release_ui_webview_slot();
        self.master_key.zeroize();
    }
}

impl RoamingSingularityStore {
    pub fn open_default() -> Result<Self, String> {
        Self::open_default_with_launch_args(None, None, false)
    }

    pub fn open_default_with_options(
        detach_handoff_id: Option<&str>,
        force_new_window: bool,
    ) -> Result<Self, String> {
        Self::open_default_with_launch_args(detach_handoff_id, None, force_new_window)
    }

    pub fn open_default_with_launch_args(
        detach_handoff_id: Option<&str>,
        restore_session_id: Option<&str>,
        force_new_window: bool,
    ) -> Result<Self, String> {
        let dir = ensure_roaming_dir_initialized()?;
        Self::open_at_with_launch_args(dir, detach_handoff_id, restore_session_id, force_new_window)
    }

    pub fn open_at(root_dir: PathBuf) -> Result<Self, String> {
        Self::open_at_with_launch_args(root_dir, None, None, false)
    }

    pub fn open_at_with_options(
        root_dir: PathBuf,
        detach_handoff_id: Option<&str>,
        force_new_window: bool,
    ) -> Result<Self, String> {
        Self::open_at_with_launch_args(root_dir, detach_handoff_id, None, force_new_window)
    }

    pub fn open_at_with_launch_args(
        root_dir: PathBuf,
        detach_handoff_id: Option<&str>,
        restore_session_id: Option<&str>,
        force_new_window: bool,
    ) -> Result<Self, String> {
        let root_dir: PathBuf = root_dir.components().collect();
        std::fs::create_dir_all(&root_dir)
            .map_err(|e| format!("Cannot create {}: {}", root_dir.display(), e))?;
        let engine_dir = root_dir.join("browser-engine");
        let sessions_dir = root_dir.join("sessions");
        let favicons_dir = root_dir.join("favicons");
        let windows_dir = root_dir.join("windows");
        let handoff_dir = root_dir.join("handoff");
        for d in [
            &engine_dir,
            &sessions_dir,
            &favicons_dir,
            &windows_dir,
            &handoff_dir,
        ] {
            let _ = std::fs::create_dir_all(d);
        }
        tighten_private_dirs(&[
            &root_dir,
            &engine_dir,
            &sessions_dir,
            &favicons_dir,
            &windows_dir,
            &handoff_dir,
        ]);

        recover_interrupted_key_rotation(&root_dir)?;
        let master_key = load_or_create_master_key(&root_dir)?;
        let mut profile = load_profile(&root_dir)?;
        let mut migrated_profile = false;
        if !profile.session_restore_v2_migrated {
            profile.restore_session = true;
            profile.session_restore_v2_migrated = true;
            migrated_profile = true;
        }
        let tokens = load_encrypted_tokens(&root_dir, &master_key)?;
        let mut window_id = generate_window_id();
        let current_pid = std::process::id();

        let startup_handoff = detach_handoff_id
            .and_then(|id| Self::consume_detach_handoff(&root_dir, id));
        let restore_payload = if startup_handoff.is_none() {
            restore_session_id.and_then(|id| Self::consume_window_restore_handoff(&root_dir, id))
        } else {
            None
        };

        let mut window_geometry = WindowGeometry::default();
        let mut pending_restore_window_ids: Vec<String> = Vec::new();
        let mut restored_windows_count = 0usize;
        let merged_windows_count = 0usize;
        let mut is_secondary_live_window = false;
        let mut claimed_dead_paths: Vec<PathBuf> = Vec::new();

        let mut startup_sessions_lock: Option<InterProcessFileLock> = None;
        if let Some(ref h) = startup_handoff {
            // Torn-off tab window: boot cleanly with ONLY this detached tab (never steal or
            // duplicate another window's open tabs!).
            is_secondary_live_window = true;
            profile.saved_tabs.clear();
            profile.saved_tab_groups.clear();
            profile.active_tab_index = 0;
            let trimmed_url = h.url.trim();
            let is_valid_settings = trimmed_url == "singularity://settings"
                || (trimmed_url.starts_with("singularity://settings/")
                    && trimmed_url.len() <= 64
                    && trimmed_url["singularity://settings/".len()..]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
            if trimmed_url.starts_with("https://")
                || trimmed_url.starts_with("http://")
                || is_valid_settings
            {
                profile.saved_tabs.push(SavedTabEntry {
                    title: if h.title.trim().is_empty() {
                        trimmed_url.to_string()
                    } else {
                        h.title.trim().chars().take(180).collect()
                    },
                    url: trimmed_url.to_string(),
                    media_time_sec: h.media_time_sec,
                    scroll_y: h.scroll_y,
                    group_id: None,
                    favicon_url: h.favicon_url.clone(),
                    pinned: false,
                });
            }
        } else if let Some(rp) = restore_payload {
            // Sibling window spawned on multi-window restart: restore ONLY this window's own
            // tabs, tab groups, active tab, and saved screen geometry!
            is_secondary_live_window = true;
            if is_valid_window_id(&rp.window_id) {
                window_id = rp.window_id;
            }
            profile.saved_tabs = rp.tabs;
            profile.saved_tab_groups = rp.tab_groups;
            profile.active_tab_index = rp
                .active_tab_index
                .min(profile.saved_tabs.len().saturating_sub(1));
            window_geometry = rp.geometry;
            restored_windows_count = 1;
        } else if force_new_window {
            is_secondary_live_window = true;
            profile.saved_tabs.clear();
            profile.saved_tab_groups.clear();
            profile.active_tab_index = 0;
        } else {
            // Multi-window crash-proof separate session restoration:
            // - Simultaneous Singularity windows each persist their own `sessions/<win_id>.json`
            //   (tabs, tab groups, active tab, and screen geometry).
            // - On restart, Window #1 claims the first dead session and queues each remaining
            //   non-empty dead window session as a single-use `--restore-session <id>` handoff
            //   so EVERY previously open window reopens separately with its own tabs (never merged!).
            // Serialize startup session claiming & planned_restart.flag consumption across
            // concurrent cold starts so dead sessions and restore handoffs are never duplicated.
            startup_sessions_lock =
                Some(InterProcessFileLock::acquire(&root_dir.join(".startup_sessions.lock"))?);
            let crashed_prev = crate::crash_guard::has_unclean_crash_sentinel(&root_dir);
            let planned_restart = crate::crash_guard::consume_planned_restart_flag(&root_dir);
            let restore_all_checkpoint = crashed_prev || planned_restart;
            let mut live_other_windows = 0usize;
            let mut dead_sessions: Vec<(PathBuf, WindowSessionFile)> = Vec::new();
            if let Ok(entries) = std::fs::read_dir(&sessions_dir) {
                for ent in entries.flatten() {
                    let p = ent.path();
                    if p.extension().and_then(|e| e.to_str()) != Some("json") {
                        continue;
                    }
                    if p.file_name().and_then(|n| n.to_str()) == Some("crash_checkpoint.json") {
                        continue;
                    }
                    if let Some(sess) = load_window_session_file(&p) {
                        if sess.pid != current_pid && is_browser_record_alive(sess.pid, &p) {
                            live_other_windows += 1;
                        } else {
                            dead_sessions.push((p, sess));
                        }
                    }
                }
            }

            if live_other_windows > 0 {
                // Another Singularity window is already live: start this new window cleanly
                // with its own independent tab list without touching dead session files!
                is_secondary_live_window = true;
                profile.saved_tabs.clear();
                profile.saved_tab_groups.clear();
                profile.active_tab_index = 0;
            } else {
                let mut all_non_empty: Vec<WindowSessionFile> = Vec::new();
                dead_sessions.sort_by_key(|(_, s)| s.updated_unix);
                for (path, sess) in dead_sessions {
                    claimed_dead_paths.push(path);
                    if !sess.tabs.is_empty() {
                        all_non_empty.push(sess);
                    }
                }
                let mut checkpoint_only: HashSet<String> = HashSet::new();
                if restore_all_checkpoint || all_non_empty.is_empty() {
                    for cp_sess in Self::load_crash_checkpoint_at(&root_dir) {
                        if cp_sess.tabs.is_empty() {
                            continue;
                        }
                        if let Some(existing) =
                            all_non_empty.iter_mut().find(|s| s.window_id == cp_sess.window_id)
                        {
                            // A window the user closed stays closed even if the checkpoint predates it.
                            if cp_sess.updated_unix >= existing.updated_unix
                                && !existing.closed_while_other_live
                            {
                                *existing = cp_sess;
                            }
                        } else {
                            checkpoint_only.insert(cp_sess.window_id.clone());
                            all_non_empty.push(cp_sess);
                        }
                    }
                }
                if !all_non_empty.is_empty() {
                    let latest_active_unix = all_non_empty
                        .iter()
                        .filter(|s| !s.closed_while_other_live)
                        .map(|s| s.updated_unix)
                        .max()
                        .or_else(|| all_non_empty.iter().map(|s| s.updated_unix).max())
                        .unwrap_or(0);
                    // Restore every window still open at exit (`!closed_while_other_live`) OR closed
                    // within 20s of the last window (multi-window exit). After a crash or planned
                    // restart, a window known only from the checkpoint is always restored; one
                    // whose own session file says the user closed it stays closed.
                    all_non_empty.retain(|s| {
                        !s.closed_while_other_live
                            || (restore_all_checkpoint && checkpoint_only.contains(&s.window_id))
                            || latest_active_unix.saturating_sub(s.updated_unix) <= 20
                    });
                    all_non_empty.truncate(if profile.restore_session { 8 } else { 1 });

                    // Restored windows get new ids. Being killed at any step below must neither
                    // reopen a window twice (old and new id both on disk) nor lose one: the
                    // checkpoint first holds everything, then the old files go, then ids change.
                    let checkpoint_path = sessions_dir.join("crash_checkpoint.json");
                    let write_checkpoint = |windows: &[WindowSessionFile]| {
                        serde_json::to_vec(windows)
                            .map_err(|e| e.to_string())
                            .and_then(|b| atomic_write(&checkpoint_path, &b).map_err(|e| e.to_string()))
                            .is_ok()
                    };
                    if write_checkpoint(&all_non_empty) {
                        for old_p in &claimed_dead_paths {
                            let _ = std::fs::remove_file(old_p);
                            let _ = std::fs::remove_file(old_p.with_extension("json.bak"));
                        }
                    }
                    for (i, sess) in all_non_empty.iter_mut().enumerate() {
                        sess.window_id = if i == 0 { window_id.clone() } else { generate_window_id() };
                        sess.pid = current_pid;
                        sess.closed_while_other_live = false;
                    }
                    let _ = write_checkpoint(&all_non_empty);
                    let mut dead_iter = all_non_empty.into_iter();

                    if let Some(first) = dead_iter.next() {
                        profile.saved_tabs = first.tabs;
                        profile.saved_tab_groups = first.tab_groups;
                        profile.active_tab_index = first
                            .active_tab_index
                            .min(profile.saved_tabs.len().saturating_sub(1));
                        window_geometry = first.geometry;
                        restored_windows_count = 1;

                        if profile.restore_session {
                            // Spawn each additional dead window as its own independent Singularity window
                            // (capped at 7 extra windows = 8 total for safety).
                            for sibling in dead_iter {
                                // On disk before the window is live, so a crash during startup
                                // cannot lose it once the checkpoint lists only live windows.
                                if let Ok(bytes) = serde_json::to_vec(&sibling) {
                                    let _ = atomic_write(
                                        &sessions_dir.join(format!("{}.json", sibling.window_id)),
                                        &bytes,
                                    );
                                }
                                let rp = WindowRestorePayload {
                                    window_id: sibling.window_id,
                                    active_tab_index: sibling.active_tab_index,
                                    tabs: sibling.tabs,
                                    tab_groups: sibling.tab_groups,
                                    geometry: sibling.geometry,
                                };
                                if let Ok(rid) = Self::write_window_restore_handoff_at(&root_dir, &rp) {
                                    pending_restore_window_ids.push(rid);
                                }
                            }
                            restored_windows_count += pending_restore_window_ids.len();
                        }
                    }
                }
            }
        }

        let tab_metadata = load_tab_metadata_file(&root_dir);
        let mut store = Self {
            root_dir,
            window_id,
            ui_slot_lock_path: None,
            window_geometry,
            pending_restore_window_ids,
            restored_windows_count,
            merged_windows_count,
            is_secondary_live_window,
            startup_handoff,
            master_key: *master_key,
            profile,
            tokens,
            tab_metadata,
            deleted_token_ids: HashMap::new(),
            last_merged_tokens_stamp: None,
        };
        if !store.profile.saved_tabs.is_empty() && !store.tab_metadata.is_empty() {
            let mut enriched = store.profile.saved_tabs.clone();
            if store.enrich_saved_tabs_from_metadata(&mut enriched) {
                store.profile.saved_tabs = enriched;
            }
        }

        if !claimed_dead_paths.is_empty() {
            let _ = store.save_window_session();
            if !store.is_secondary_live_window {
                let _ = store.save_profile();
            }
            for old_p in claimed_dead_paths {
                if old_p != store.window_session_file_path() {
                    let _ = std::fs::remove_file(&old_p);
                    let _ = std::fs::remove_file(old_p.with_extension("json.bak"));
                }
            }
        } else if migrated_profile || !store.profile_file_path().exists() {
            let _ = store.save_profile();
        } else if !store.profile.saved_tabs.is_empty() {
            let _ = store.save_window_session();
        }
        drop(startup_sessions_lock);

        if !store.tokens_file_path().exists() {
            let _lock = InterProcessFileLock::acquire(&store.root_dir.join(".tokens.lock"))?;
            if !store.tokens_file_path().exists() {
                store.write_tokens_unlocked()?;
            }
        }

        Ok(store)
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn window_id(&self) -> &str {
        &self.window_id
    }

    pub fn sessions_dir(&self) -> PathBuf {
        self.root_dir.join("sessions")
    }

    pub fn favicons_dir(&self) -> PathBuf {
        self.root_dir.join("favicons")
    }

    pub fn windows_dir(&self) -> PathBuf {
        self.root_dir.join("windows")
    }

    pub fn handoff_dir(&self) -> PathBuf {
        self.root_dir.join("handoff")
    }

    fn window_session_path_checked(sessions_dir: &Path, window_id: &str) -> Result<PathBuf, String> {
        if !is_valid_window_id(window_id) {
            return Err("Invalid window_id".into());
        }
        Ok(sessions_dir.join(format!("{}.json", window_id)))
    }

    pub fn window_session_file_path(&self) -> PathBuf {
        Self::window_session_path_checked(&self.sessions_dir(), &self.window_id)
            .unwrap_or_else(|_| self.sessions_dir().join("invalid.json"))
    }

    /// Deletes this window's persisted session files (called when exiting empty or after moving
    /// this window's only tab into another window so it never reopens as a duplicate ghost window).
    pub fn delete_window_session(&self) {
        self.delete_window_session_for(&self.window_id);
    }

    pub fn live_window_file_path(&self) -> PathBuf {
        let safe_id = if is_valid_window_id(&self.window_id) {
            self.window_id.as_str()
        } else {
            "invalid"
        };
        self.windows_dir().join(format!("{}.json", safe_id))
    }

    /// Publishes this window's authenticated loopback transfer descriptor so other Singularity
    /// windows can drop dragged tabs directly into this window.
    pub fn register_live_window(&self, port: u16, hwnd: isize, transfer_token: &str) {
        if !is_valid_window_id(&self.window_id) {
            return;
        }
        let _ = std::fs::create_dir_all(self.windows_dir());
        let desc = LiveWindowDescriptor {
            window_id: self.window_id.clone(),
            pid: std::process::id(),
            port,
            hwnd,
            transfer_token: transfer_token.to_string(),
            updated_unix: unix_now(),
        };
        if let Ok(bytes) = serde_json::to_vec(&desc) {
            let bytes = Zeroizing::new(bytes);
            let _ = atomic_write(&self.live_window_file_path(), &bytes);
        }
    }

    /// Removes this window's live peer descriptor on clean shutdown.
    pub fn unregister_live_window(&self) {
        if !is_valid_window_id(&self.window_id) {
            return;
        }
        let _ = std::fs::remove_file(self.live_window_file_path());
    }

    /// Lists all other currently alive Singularity windows (pruning stale descriptors from dead PIDs).
    pub fn list_other_live_windows(&self) -> Vec<LiveWindowDescriptor> {
        const MAX_LIVE_WINDOW_DESC_BYTES: u64 = 1024 * 1024;
        let current_pid = std::process::id();
        let Ok(entries) = std::fs::read_dir(self.windows_dir()) else {
            return Vec::new();
        };
        let mut live = Vec::new();
        for ent in entries.flatten() {
            let p = ent.path();
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw_bytes) = read_regular_file_bounded(&p, MAX_LIVE_WINDOW_DESC_BYTES) else {
                continue;
            };
            let raw_bytes = Zeroizing::new(raw_bytes);
            let Ok(desc) = serde_json::from_slice::<LiveWindowDescriptor>(&raw_bytes) else {
                let _ = std::fs::remove_file(&p);
                continue;
            };
            if desc.window_id == self.window_id || desc.pid == current_pid {
                continue;
            }
            if is_browser_record_alive(desc.pid, &p) {
                live.push(desc);
            } else {
                let _ = std::fs::remove_file(&p);
            }
        }
        live.sort_by_key(|d| d.updated_unix);
        live
    }

    fn write_handoff_json<T: Serialize>(
        root_dir: &Path,
        prefix: &str,
        payload: &T,
        label: &str,
    ) -> Result<String, String> {
        let dir = root_dir.join("handoff");
        let _ = std::fs::create_dir_all(&dir);
        let mut rnd = [0u8; 16];
        OsRng.fill_bytes(&mut rnd);
        let id = hex::encode(rnd);
        let bytes = serde_json::to_vec(payload)
            .map_err(|e| format!("Failed serializing {}: {}", label, e))?;
        atomic_write(&dir.join(format!("{}{}.json", prefix, id)), &bytes)?;
        Ok(id)
    }

    fn consume_handoff_json<T: DeserializeOwned>(
        root_dir: &Path,
        prefix: &str,
        handoff_id: &str,
    ) -> Option<T> {
        if !is_valid_handoff_id(handoff_id) {
            return None;
        }
        const MAX_HANDOFF_BYTES: u64 = 1024 * 1024;
        let path = root_dir
            .join("handoff")
            .join(format!("{}{}.json", prefix, handoff_id));
        let raw = read_regular_file_bounded(&path, MAX_HANDOFF_BYTES).ok()?;
        let _ = std::fs::remove_file(&path);
        serde_json::from_slice::<T>(&raw).ok()
    }

    /// Writes a single-use tab detach handoff file and returns its random 32-hex-char ID.
    pub fn write_detach_handoff(&self, payload: &TabHandoffPayload) -> Result<String, String> {
        Self::write_handoff_json(&self.root_dir, "", payload, "tab handoff")
    }

    /// Reads and immediately deletes a single-use tab detach handoff file.
    pub fn consume_detach_handoff(root_dir: &Path, handoff_id: &str) -> Option<TabHandoffPayload> {
        Self::consume_handoff_json(root_dir, "", handoff_id)
    }

    /// Writes a single-use sibling window restore handoff (`handoff/restore-<id>.json`).
    pub fn write_window_restore_handoff_at(
        root_dir: &Path,
        payload: &WindowRestorePayload,
    ) -> Result<String, String> {
        Self::write_handoff_json(root_dir, "restore-", payload, "window restore handoff")
    }

    /// Reads and immediately deletes a single-use sibling window restore handoff.
    pub fn consume_window_restore_handoff(
        root_dir: &Path,
        restore_id: &str,
    ) -> Option<WindowRestorePayload> {
        Self::consume_handoff_json(root_dir, "restore-", restore_id)
    }

    /// Pure Chromium (CEF) persistent profile & cache directory (`%APPDATA%\.singularity\cef-profile`).
    /// Shared across ALL windows & tabs inside Singularity's single Chromium browser process (0% Edge!).
    pub fn chromium_profile_dir(&self) -> PathBuf {
        self.root_dir.join("cef-profile")
    }

    pub fn webview_engine_dir(&self) -> PathBuf {
        self.root_dir.join("browser-engine")
    }

    pub fn ui_webview_dir(&self) -> PathBuf {
        self.root_dir.join("browser-ui")
    }

    /// Generates a unique collision-free window session identifier for a new in-process CEF window.
    pub fn new_window_session_id() -> String {
        generate_window_id()
    }

    /// Persists a specific in-process window's tabs, groups, active tab, and geometry to
    /// `sessions/<window_id>.json` (+ `.bak`), enabling clean multi-window restart inside a single
    /// low-RAM Chromium process.
    #[allow(clippy::too_many_arguments)]
    pub fn save_window_session_for(
        &self,
        window_id: &str,
        tabs: &[SavedTabEntry],
        tab_groups: &[SavedTabGroup],
        active_tab_index: usize,
        geometry: WindowGeometry,
        closed_while_other_live: bool,
        write_backup: bool,
    ) -> Result<(), String> {
        let sessions_dir = self.sessions_dir();
        let path = Self::window_session_path_checked(&sessions_dir, window_id)?;
        profile_persist_worker().invalidate_profile_key(&self.root_dir, window_id);
        let _ = std::fs::create_dir_all(&sessions_dir);
        let sess = WindowSessionFileRef {
            window_id,
            pid: std::process::id(),
            updated_unix: unix_now(),
            active_tab_index: active_tab_index.min(tabs.len().saturating_sub(1)),
            tabs,
            tab_groups,
            geometry,
            closed_while_other_live,
        };
        let mut bytes = Vec::with_capacity(256 + tabs.len() * 192 + tab_groups.len() * 64);
        serde_json::to_writer(&mut bytes, &sess)
            .map_err(|e| format!("Window session serialization error: {}", e))?;
        atomic_write(&path, &bytes)?;
        if write_backup && !tabs.is_empty() {
            let _ = atomic_write(&path.with_extension("json.bak"), &bytes);
        }
        Ok(())
    }

    /// Deletes a specific in-process window's persisted session files when closed empty or
    /// after its only tab was transferred to another window.
    pub fn delete_window_session_for(&self, window_id: &str) {
        let Ok(p) = Self::window_session_path_checked(&self.sessions_dir(), window_id) else {
            return;
        };
        profile_persist_worker().invalidate_profile_key(&self.root_dir, window_id);
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(p.with_extension("json.bak"));
    }

    /// Coalesced async persistence for the rolling multi-window crash-recovery checkpoint
    /// containing ALL open windows, tabs, groups, active indices, geometries, and video timestamps.
    pub fn save_crash_checkpoint(&self, sessions: &[WindowSessionFile]) {
        if sessions.is_empty() {
            return;
        }
        let path = self.sessions_dir().join("crash_checkpoint.json");
        if let Ok(bytes) = serde_json::to_vec(sessions) {
            self.schedule_atomic_file_write(path, bytes, false);
        }
    }

    /// Zero-stall coalesced async persistence for the rolling multi-window crash-recovery
    /// checkpoint, serializing `sessions` on `singularity-io-persist` off the Win32 UI thread.
    pub fn schedule_crash_checkpoint(&self, sessions: Vec<WindowSessionFile>) {
        if sessions.is_empty() {
            return;
        }
        let path = self.sessions_dir().join("crash_checkpoint.json");
        let write_path = path.clone();
        self.schedule_file_save_fn(
            path,
            Box::new(move || {
                if let Some(parent) = write_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                }
                if let Ok(bytes) = serde_json::to_vec(&sessions) {
                    if !file_bytes_equal(&write_path, &bytes) {
                        let _ = atomic_write(&write_path, &bytes);
                    }
                }
            }),
        );
    }

    /// Synchronously persists the rolling multi-window crash-recovery checkpoint (clean shutdown).
    #[allow(dead_code)]
    pub fn flush_live_crash_checkpoint(&self, sessions: &[WindowSessionFile]) {
        if sessions.is_empty() {
            return;
        }
        let sessions_dir = self.sessions_dir();
        let _ = std::fs::create_dir_all(&sessions_dir);
        let path = sessions_dir.join("crash_checkpoint.json");
        self.invalidate_atomic_file_write(&path);
        if let Ok(bytes) = serde_json::to_vec(sessions) {
            let _ = atomic_write(&path, &bytes);
        }
    }

    /// Loads the rolling multi-window crash-recovery checkpoint if present.
    pub fn load_crash_checkpoint_at(root_dir: &Path) -> Vec<WindowSessionFile> {
        const MAX_CHECKPOINT_BYTES: u64 = 16 * 1024 * 1024;
        let p = root_dir.join("sessions").join("crash_checkpoint.json");
        let Ok(bytes) = read_regular_file_bounded(&p, MAX_CHECKPOINT_BYTES) else {
            return Vec::new();
        };
        serde_json::from_slice::<Vec<WindowSessionFile>>(&bytes).unwrap_or_default()
    }

    /// Allocates an isolated, reusable per-live-window WebView2 user-data directory
    /// (`browser-ui-slots/slot-<N>`) using an inter-process lock and atomic `.owner.pid` writes
    /// (temp + fsync + rename — never leaving a 0-byte file observable during creation).
    pub fn allocate_ui_webview_slot(&mut self) -> PathBuf {
        if let Some(ref existing_lock) = self.ui_slot_lock_path {
            if let Some(parent) = existing_lock.parent() {
                return parent.to_path_buf();
            }
        }
        let slots_root = self.root_dir.join("browser-ui-slots");
        let _ = std::fs::create_dir_all(&slots_root);
        let safe_id = if is_valid_window_id(&self.window_id) {
            self.window_id.as_str()
        } else {
            "fallback"
        };
        let _slot_guard = match InterProcessFileLock::acquire(&slots_root.join(".slots.lock")) {
            Ok(guard) => guard,
            Err(err) => {
                eprintln!(
                    "[singularity] Failed to acquire .slots.lock ({}); using isolated ephemeral UI slot",
                    err
                );
                let fallback = slots_root.join(format!("ephemeral-{}", safe_id));
                let _ = std::fs::create_dir_all(&fallback);
                return fallback;
            }
        };
        let current_pid = std::process::id();
        let owner_payload = format!("{}\n{}\n", current_pid, self.window_id);

        for idx in 0..32usize {
            let slot_dir = slots_root.join(format!("slot-{}", idx));
            let _ = std::fs::create_dir_all(&slot_dir);
            let lock_path = slot_dir.join(".owner.pid");

            if let Ok(raw) = std::fs::read_to_string(&lock_path) {
                let mut lines = raw.lines();
                let owner_pid = lines
                    .next()
                    .and_then(|l| l.trim().parse::<u32>().ok())
                    .unwrap_or(0);
                let owner_win = lines.next().unwrap_or("").trim();
                if owner_pid != 0
                    && is_browser_record_alive(owner_pid, &lock_path)
                    && (owner_pid != current_pid || owner_win != self.window_id)
                {
                    continue;
                }
            }

            // Atomic temp+fsync+rename guarantees no concurrent process ever sees a 0-byte `.owner.pid`.
            if atomic_write(&lock_path, owner_payload.as_bytes()).is_ok() {
                self.ui_slot_lock_path = Some(lock_path);
                return slot_dir;
            }
        }

        let fallback = slots_root.join(format!("ephemeral-{}", safe_id));
        let _ = std::fs::create_dir_all(&fallback);
        fallback
    }

    pub fn release_ui_webview_slot(&mut self) {
        if let Some(lock_path) = self.ui_slot_lock_path.take() {
            let slots_root = self.root_dir.join("browser-ui-slots");
            match InterProcessFileLock::acquire(&slots_root.join(".slots.lock")) {
                Ok(_slot_guard) => {
                    let expected = format!("{}\n{}\n", std::process::id(), self.window_id);
                    if std::fs::read_to_string(&lock_path).ok().as_deref()
                        == Some(expected.as_str())
                    {
                        let _ = std::fs::remove_file(lock_path);
                    }
                }
                Err(err) => {
                    eprintln!(
                        "[singularity] Failed to acquire .slots.lock while releasing {}: {}",
                        lock_path.display(),
                        err
                    );
                }
            }
        }
    }

    pub fn extensions_dir(&self) -> PathBuf {
        self.root_dir.join(ENABLED_EXTENSIONS_SUBDIR)
    }

    pub fn effective_tab_unload_seconds(&self) -> u64 {
        tab_unload_timeout_seconds(
            &self.profile.tab_unload_mode,
            self.profile.tab_unload_custom_minutes,
        )
    }

    pub fn tokens_file_path(&self) -> PathBuf {
        self.root_dir.join("tokens.enc")
    }

    pub fn tokens_backup_file_path(&self) -> PathBuf {
        self.root_dir.join("tokens.enc.bak")
    }

    pub fn tokens_pre_update_backup_file_path(&self) -> PathBuf {
        self.root_dir.join("tokens.pre-update.enc")
    }

    pub fn sync_chain_file_path(&self) -> PathBuf {
        self.root_dir.join("sync_chain.enc")
    }

    /// Encrypts the zero-knowledge sync chain record with XChaCha20-Poly1305 AEAD using the
    /// roaming master key and writes it atomically to `sync_chain.enc`.
    pub fn save_sync_chain(&self, record: &PersistedSyncChainRecord) -> Result<(), String> {
        let encoded = encode_sync_chain_envelope(record, &self.master_key)?;
        let _lock = InterProcessFileLock::acquire(&self.root_dir.join(".sync_chain.lock"))?;
        atomic_write(&self.sync_chain_file_path(), &encoded)
    }

    /// Loads and decrypts `sync_chain.enc` if present. Returns `Ok(None)` when no sync chain is
    /// persisted on disk (lock-free `NotFound` short-circuit before acquiring `.sync_chain.lock`).
    pub fn load_sync_chain(&self) -> Result<Option<PersistedSyncChainRecord>, String> {
        let path = self.sync_chain_file_path();
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("Failed inspecting {}: {}", path.display(), e)),
        }
        let _lock = InterProcessFileLock::acquire(&self.root_dir.join(".sync_chain.lock"))?;
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("Failed inspecting {}: {}", path.display(), e)),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "Refusing non-regular sync_chain.enc at {}",
                path.display()
            ));
        }
        load_encrypted_sync_chain_from_path(&path, &self.master_key).map(Some)
    }

    /// Removes `sync_chain.enc` from disk when leaving the sync chain.
    pub fn delete_sync_chain(&self) -> Result<(), String> {
        let path = self.sync_chain_file_path();
        let _lock = InterProcessFileLock::acquire(&self.root_dir.join(".sync_chain.lock"))?;
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("Failed removing {}: {}", path.display(), e)),
        }
    }

    pub fn downloads_history_file_path(&self) -> PathBuf {
        self.root_dir.join("downloads_history.json")
    }

    pub fn vault_file_path(&self) -> PathBuf {
        self.root_dir.join("vault.singularity-vault")
    }

    pub fn settings_file_path(&self) -> PathBuf {
        self.root_dir.join("settings.toml")
    }

    pub fn profile_file_path(&self) -> PathBuf {
        self.root_dir.join("profile.json")
    }

    pub fn profile_backup_file_path(&self) -> PathBuf {
        self.root_dir.join("profile.json.bak")
    }

    pub fn has_encrypted_vault_on_disk(&self) -> bool {
        is_regular_non_symlink_file(&self.vault_file_path())
    }

    pub fn read_vault_envelope_from_disk(&self) -> Result<String, String> {
        const MAX_VAULT_ENVELOPE_BYTES: u64 = 32 * 1024 * 1024;
        let bytes = read_regular_file_bounded(&self.vault_file_path(), MAX_VAULT_ENVELOPE_BYTES)
            .map_err(|e| format!("Impossible de lire le coffre-fort: {}", e))?;
        String::from_utf8(bytes)
            .map_err(|e| format!("Impossible de lire le coffre-fort: {}", e))
    }

    pub fn write_vault_envelope_to_disk(&self, encrypted_envelope: &str) -> Result<(), String> {
        atomic_write(&self.vault_file_path(), encrypted_envelope.as_bytes())
    }

    fn has_other_live_windows_at(root_dir: &Path, own_window_id: &str) -> bool {
        let current_pid = std::process::id();
        let Ok(entries) = std::fs::read_dir(root_dir.join("sessions")) else {
            return false;
        };
        for ent in entries.flatten() {
            let p = ent.path();
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                if stem == "crash_checkpoint" || stem == own_window_id {
                    continue;
                }
            }
            if let Some(sess) = load_window_session_header(&p) {
                if sess.window_id != own_window_id
                    && sess.pid != current_pid
                    && is_browser_record_alive(sess.pid, &p)
                {
                    return true;
                }
            }
        }
        false
    }

    fn write_window_session_snapshot(
        root_dir: &Path,
        window_id: &str,
        profile: &UserProfile,
        geometry: WindowGeometry,
        closed_while_other_live: bool,
        write_backup: bool,
    ) -> Result<(), String> {
        let sessions_dir = root_dir.join("sessions");
        let path = Self::window_session_path_checked(&sessions_dir, window_id)?;
        let _ = std::fs::create_dir_all(&sessions_dir);
        let sess = WindowSessionFileRef {
            window_id,
            pid: std::process::id(),
            updated_unix: unix_now(),
            active_tab_index: profile.active_tab_index,
            tabs: &profile.saved_tabs,
            tab_groups: &profile.saved_tab_groups,
            geometry,
            closed_while_other_live,
        };
        let mut bytes = Vec::with_capacity(
            256 + profile.saved_tabs.len() * 192 + profile.saved_tab_groups.len() * 64,
        );
        serde_json::to_writer(&mut bytes, &sess)
            .map_err(|e| format!("Window session serialization error: {}", e))?;
        atomic_write(&path, &bytes)?;
        if write_backup && !profile.saved_tabs.is_empty() {
            let _ = atomic_write(&path.with_extension("json.bak"), &bytes);
        }
        Ok(())
    }

    fn write_profile_snapshot_with_json(
        root_dir: &Path,
        window_id: &str,
        profile: &UserProfile,
        geometry: WindowGeometry,
        write_backup: bool,
        write_session: bool,
        pre_serialized_json: Option<Vec<u8>>,
    ) -> Result<(), String> {
        if !is_valid_window_id(window_id) {
            return Err("Invalid window_id".into());
        }
        if write_session {
            let _ = Self::write_window_session_snapshot(
                root_dir,
                window_id,
                profile,
                geometry,
                false,
                write_backup,
            );
        }
        // Pre-serialize BEFORE acquiring `.profile.lock` so CPU serialization runs off-lock and
        // avoids cloning `UserProfile` on the common single-window path.
        let mut json = match pre_serialized_json {
            Some(buf) => buf,
            None => serialize_user_profile_prealloc(profile)?,
        };
        let mut has_saved_tabs = !profile.saved_tabs.is_empty();

        // Serialize read-modify-write on profile.json across concurrent processes/threads.
        let _profile_lock = InterProcessFileLock::acquire(&root_dir.join(".profile.lock"))?;
        if Self::has_other_live_windows_at(root_dir, window_id) {
            let existing_disk = load_profile_unlocked(root_dir);
            if !existing_disk.saved_tabs.is_empty() {
                let mut merged = profile.clone();
                merged.saved_tabs = existing_disk.saved_tabs;
                merged.saved_tab_groups = existing_disk.saved_tab_groups;
                merged.active_tab_index = existing_disk.active_tab_index;
                has_saved_tabs = true;
                json.clear();
                serde_json::to_writer(&mut json, &merged)
                    .map_err(|e| format!("Profile serialization error: {}", e))?;
            }
        }
        let profile_path = root_dir.join("profile.json");
        if !file_bytes_equal(&profile_path, &json) {
            atomic_write(&profile_path, &json)?;
        }
        if write_backup {
            let bak_path = root_dir.join("profile.json.bak");
            let would_clobber_saved_tabs = !has_saved_tabs
                && read_regular_file_bounded(&bak_path, 32 * 1024 * 1024)
                    .ok()
                    .and_then(|raw| serde_json::from_slice::<UserProfile>(&raw).ok())
                    .is_some_and(|p| !p.saved_tabs.is_empty());
            if !would_clobber_saved_tabs && !file_bytes_equal(&bak_path, &json) {
                let _ = atomic_write(&bak_path, &json);
            }
        }
        Ok(())
    }

    fn write_profile_snapshot(
        root_dir: &Path,
        window_id: &str,
        profile: &UserProfile,
        geometry: WindowGeometry,
        write_backup: bool,
    ) -> Result<(), String> {
        Self::write_profile_snapshot_with_json(
            root_dir,
            window_id,
            profile,
            geometry,
            write_backup,
            true,
            None,
        )
    }

    /// Atomically persists THIS window's own tabs, active tab, tab groups, and window geometry to
    /// `sessions/<window_id>.json` + `.bak` so multiple simultaneous windows never clash.
    pub fn save_window_session(&self) -> Result<(), String> {
        profile_persist_worker().invalidate_profile_key(&self.root_dir, &self.window_id);
        let res = Self::write_window_session_snapshot(
            &self.root_dir,
            &self.window_id,
            &self.profile,
            self.window_geometry,
            false,
            true,
        );
        if res.is_ok() {
            if let Some(sdig) = compute_window_session_digest(&self.profile, self.window_geometry) {
                profile_persist_worker().record_written_session_state(
                    &self.root_dir,
                    &self.window_id,
                    sdig,
                    true,
                );
            }
        }
        res
    }

    /// Persists or cleans up THIS window's session on clean exit:
    /// - If this window has zero saved web tabs, removes its session file (no blank ghost windows).
    /// - Otherwise saves its final tabs & screen geometry and records whether another Singularity
    ///   window was still alive at close time (so Windows Restart / multi-window exit reopens all
    ///   windows separately while a window manually closed long before shutdown stays closed).
    pub fn save_window_session_on_close(&self) {
        if self.profile.saved_tabs.is_empty() {
            self.delete_window_session();
            return;
        }
        profile_persist_worker().invalidate_profile_key(&self.root_dir, &self.window_id);
        let other_live = Self::has_other_live_windows_at(&self.root_dir, &self.window_id);
        let _ = Self::write_window_session_snapshot(
            &self.root_dir,
            &self.window_id,
            &self.profile,
            self.window_geometry,
            other_live,
            true,
        );
    }

    pub fn save_profile(&self) -> Result<(), String> {
        profile_persist_worker().invalidate_profile_key(&self.root_dir, &self.window_id);
        let res = Self::write_profile_snapshot(
            &self.root_dir,
            &self.window_id,
            &self.profile,
            self.window_geometry,
            true,
        );
        if res.is_ok() {
            if let Some(sdig) = compute_window_session_digest(&self.profile, self.window_geometry) {
                profile_persist_worker().record_written_session_state(
                    &self.root_dir,
                    &self.window_id,
                    sdig,
                    true,
                );
            }
        }
        res
    }

    /// Zero-stall non-blocking persistence for hot UI / HTTP paths: clones the in-memory profile
    /// in microseconds and coalesces disk flushes on a dedicated background Rust I/O thread
    /// (writing `.bak` mirrors at most every 30s so NTFS `FlushFileBuffers` never stalls the UI).
    pub fn schedule_save_profile(&self) {
        profile_persist_worker().enqueue(
            self.root_dir.clone(),
            self.window_id.clone(),
            self.profile.clone(),
            self.window_geometry,
        );
    }

    /// Synchronously drains any pending background profile/settings/tokens/file writes (called on clean shutdown).
    pub fn flush_async_persistence(&self) {
        profile_persist_worker().flush_now();
    }

    /// Zero-stall non-blocking persistence for `settings.toml`: coalesces rapid setting edits on
    /// the background I/O thread and skips disk writes when the content is unchanged.
    pub fn schedule_save_settings_toml(&self, toml_content: String) {
        profile_persist_worker().enqueue_settings(self.root_dir.clone(), toml_content);
    }

    /// Zero-stall non-blocking persistence for `tokens.enc`: clones only the token payload and a
    /// `Zeroizing` copy of the master key, encrypting and writing off-lock on the background I/O thread.
    pub fn schedule_save_tokens(&self) {
        profile_persist_worker().enqueue_tokens(
            self.root_dir.clone(),
            self.tokens.clone(),
            Zeroizing::new(self.master_key),
        );
    }

    /// Zero-stall non-blocking coalesced atomic file write (drained by [`flush_async_persistence`]).
    /// When `write_backup` is `true`, a crash-safe `<file>.bak` mirror is also updated atomically.
    pub fn schedule_atomic_file_write(&self, path: PathBuf, bytes: Vec<u8>, write_backup: bool) {
        profile_persist_worker().enqueue_atomic_file(path, bytes, write_backup);
    }

    /// Zero-stall coalesced custom store persistence callback keyed by `path` (drained by
    /// [`flush_async_persistence`] and cancelled by [`invalidate_atomic_file_write`]).
    pub(crate) fn schedule_file_save_fn(&self, path: PathBuf, save_fn: Box<dyn FnOnce() + Send>) {
        profile_persist_worker().enqueue_file_save_fn(path, save_fn);
    }

    /// Per-path synchronous barrier: cancels any queued async write for `path` and waits for
    /// any in-flight worker write targeting `path` to complete before a synchronous write/delete.
    pub fn invalidate_atomic_file_write(&self, path: &Path) {
        profile_persist_worker().invalidate_file_path(path);
    }

    /// Updates the saved video playback timestamp & scroll offset of the matching saved tab
    /// in memory (returns `true` if modified).
    pub fn update_saved_tab_media_progress(
        &mut self,
        url: &str,
        time_sec: u64,
        scroll_y: u32,
    ) -> bool {
        let norm_target = normalize_url_without_media_time(url);
        let canon_target = canonical_tab_metadata_key(url);
        let mut changed = false;
        for entry in &mut self.profile.saved_tabs {
            if normalize_url_without_media_time(&entry.url) == norm_target
                || canonical_tab_metadata_key(&entry.url) == canon_target
            {
                let next_time = if time_sec >= 2 { Some(time_sec) } else { entry.media_time_sec };
                let next_scroll = if scroll_y > 0 { Some(scroll_y) } else { entry.scroll_y };
                if entry.media_time_sec != next_time || entry.scroll_y != next_scroll {
                    entry.media_time_sec = next_time;
                    entry.scroll_y = next_scroll;
                    changed = true;
                }
                break;
            }
        }
        changed
    }

    pub fn tab_titles_file_path(&self) -> PathBuf {
        self.root_dir.join("tab_titles.json")
    }

    fn prune_tab_metadata_if_needed(&mut self) {
        if self.tab_metadata.len() <= MAX_TAB_METADATA_ENTRIES {
            return;
        }
        // 10% eviction hysteresis so consecutive inserts don't re-sort 2,000+ entries each time.
        let target_len = MAX_TAB_METADATA_ENTRIES.saturating_sub(MAX_TAB_METADATA_ENTRIES / 10);
        let mut keys_by_age: Vec<(u64, String)> = self
            .tab_metadata
            .iter()
            .map(|(k, v)| (v.updated_unix, k.clone()))
            .collect();
        keys_by_age.sort_unstable_by_key(|a| a.0);
        let excess = self.tab_metadata.len().saturating_sub(target_len);
        for (_, k) in keys_by_age.into_iter().take(excess) {
            self.tab_metadata.remove(&k);
        }
    }

    /// Records a real (non-placeholder) page/video title for `url` in `tab_metadata`
    /// and repairs any matching `profile.saved_tabs` entry whose title was a placeholder.
    pub fn record_tab_title(&mut self, url: &str, title: &str) -> bool {
        if url.trim().is_empty() || is_placeholder_tab_title(url, title) {
            return false;
        }
        let clean_title = sanitize_tab_title_for_store(title);
        if clean_title.is_empty() || is_placeholder_tab_title(url, &clean_title) {
            return false;
        }
        let key = canonical_tab_metadata_key(url);
        if key.is_empty() {
            return false;
        }
        let now = unix_now();
        let mut changed = false;
        let entry = self.tab_metadata.entry(key.clone()).or_default();
        if entry.title != clean_title {
            entry.title = clean_title.clone();
            entry.updated_unix = now;
            changed = true;
        } else if entry.updated_unix == 0 {
            entry.updated_unix = now;
        }
        for saved in &mut self.profile.saved_tabs {
            if canonical_tab_metadata_key(&saved.url) == key
                && (saved.title != clean_title
                    && (saved.title.trim().is_empty()
                        || is_placeholder_tab_title(&saved.url, &saved.title)))
            {
                saved.title = clean_title.clone();
            }
        }
        if changed {
            self.prune_tab_metadata_if_needed();
        }
        changed
    }

    /// Records exact video playback position (`media_time_ms`) and scroll offset in `tab_metadata`
    /// (persisted to `tab_titles.json`) and keeps `profile.saved_tabs` in sync.
    pub fn record_tab_media_progress(
        &mut self,
        url: &str,
        media_time_ms: u64,
        scroll_y: u32,
        reset_media: bool,
    ) -> bool {
        let key = canonical_tab_metadata_key(url);
        if key.is_empty() {
            return false;
        }
        let clamped_ms = media_time_ms.min(864_000_000);
        let clamped_scroll = scroll_y.min(10_000_000);
        let now = unix_now();
        let mut changed = false;

        let entry = self.tab_metadata.entry(key.clone()).or_default();
        if reset_media && clamped_ms < 1000 {
            if entry.media_time_ms.is_some() {
                entry.media_time_ms = None;
                entry.updated_unix = now;
                changed = true;
            }
        } else if clamped_ms >= 500 {
            let prev = entry.media_time_ms.unwrap_or(0);
            if prev.abs_diff(clamped_ms) >= 500 || entry.media_time_ms.is_none() {
                entry.media_time_ms = Some(clamped_ms);
                entry.updated_unix = now;
                changed = true;
            }
        }
        if clamped_scroll > 0 && entry.scroll_y != Some(clamped_scroll) {
            entry.scroll_y = Some(clamped_scroll);
            entry.updated_unix = now;
            changed = true;
        }

        for saved in &mut self.profile.saved_tabs {
            if canonical_tab_metadata_key(&saved.url) == key {
                if reset_media && clamped_ms < 1000 {
                    saved.media_time_sec = None;
                } else if clamped_ms >= 1000 {
                    saved.media_time_sec = Some(clamped_ms / 1000);
                }
                if clamped_scroll > 0 {
                    saved.scroll_y = Some(clamped_scroll);
                }
            }
        }

        if changed {
            self.prune_tab_metadata_if_needed();
        }
        changed
    }

    /// Looks up the best saved non-placeholder title for `url` in O(1) from `tab_titles.json`
    /// without scanning the full bookmark/history arrays.
    pub fn lookup_tab_title(&self, url: &str) -> Option<&str> {
        let key = canonical_tab_metadata_key(url);
        let entry = self.tab_metadata.get(&key)?;
        let t = entry.title.trim();
        if !t.is_empty() && !is_placeholder_tab_title(url, t) {
            Some(t)
        } else {
            None
        }
    }

    /// Looks up the saved exact playback timestamp (in milliseconds) for `url` from `tab_titles.json`.
    pub fn lookup_tab_media_time_ms(&self, url: &str) -> Option<u64> {
        let key = canonical_tab_metadata_key(url);
        self.tab_metadata
            .get(&key)
            .and_then(|e| e.media_time_ms)
            .filter(|&ms| ms >= 500)
    }

    /// Looks up the saved vertical scroll position for `url` from `tab_titles.json`.
    pub fn lookup_tab_scroll_y(&self, url: &str) -> Option<u32> {
        let key = canonical_tab_metadata_key(url);
        self.tab_metadata
            .get(&key)
            .and_then(|e| e.scroll_y)
            .filter(|&sy| sy > 0)
    }

    /// Replaces any missing/placeholder titles (e.g. `"youtube.com"`, `"YouTube"`) and fills
    /// missing `media_time_sec` / `scroll_y` on `tabs` using persisted `tab_titles.json` metadata.
    pub fn enrich_saved_tabs_from_metadata(&self, tabs: &mut [SavedTabEntry]) -> bool {
        let mut modified = false;
        for tab in tabs {
            if tab.title.trim().is_empty() || is_placeholder_tab_title(&tab.url, &tab.title) {
                if let Some(real_title) = self.lookup_tab_title(&tab.url) {
                    tab.title = real_title.to_string();
                    modified = true;
                }
            }
            if tab.media_time_sec.is_none() {
                if let Some(ms) = self.lookup_tab_media_time_ms(&tab.url) {
                    let sec = ms / 1000;
                    if sec >= 1 {
                        tab.media_time_sec = Some(sec);
                        modified = true;
                    }
                }
            }
            if tab.scroll_y.is_none() {
                if let Some(sy) = self.lookup_tab_scroll_y(&tab.url) {
                    tab.scroll_y = Some(sy);
                    modified = true;
                }
            }
        }
        modified
    }

    /// Bidirectional sync used when persisting `saved_tabs`:
    /// 1. Records real titles and media progress from `tabs` into `tab_metadata`.
    /// 2. Repairs any placeholder title (e.g. `"youtube.com"`) or missing timestamp in `tabs`
    ///    from `tab_metadata`.
    ///
    /// Returns `true` if `tab_metadata` changed and should be saved to `tab_titles.json`.
    pub fn ingest_saved_tabs_into_metadata(&mut self, tabs: &mut [SavedTabEntry]) -> bool {
        let mut metadata_dirty = false;
        for tab in tabs {
            if !tab.title.trim().is_empty() && !is_placeholder_tab_title(&tab.url, &tab.title) {
                if self.record_tab_title(&tab.url, &tab.title) {
                    metadata_dirty = true;
                }
            } else if let Some(real_title) = self.lookup_tab_title(&tab.url) {
                tab.title = real_title.to_string();
            }
            if let Some(sec) = tab.media_time_sec.filter(|&s| s >= 1) {
                let key = canonical_tab_metadata_key(&tab.url);
                let existing_ms = self
                    .tab_metadata
                    .get(&key)
                    .and_then(|e| e.media_time_ms)
                    .unwrap_or(0);
                // Preserve finer sub-second precision when seconds match, otherwise record incoming sec
                if existing_ms / 1000 != sec
                    && self.record_tab_media_progress(
                        &tab.url,
                        sec.saturating_mul(1000),
                        tab.scroll_y.unwrap_or(0),
                        false,
                    )
                {
                    metadata_dirty = true;
                }
            } else if let Some(ms) = self.lookup_tab_media_time_ms(&tab.url) {
                let sec = ms / 1000;
                if sec >= 1 {
                    tab.media_time_sec = Some(sec);
                }
            }
            if tab.scroll_y.is_none() {
                if let Some(sy) = self.lookup_tab_scroll_y(&tab.url) {
                    tab.scroll_y = Some(sy);
                }
            }
        }
        metadata_dirty
    }

    fn serialize_tab_metadata_bytes(&self) -> Result<Vec<u8>, String> {
        let payload = TabMetadataFileRef {
            version: default_tab_metadata_version(),
            entries: &self.tab_metadata,
        };
        serde_json::to_vec(&payload)
            .map_err(|e| format!("Tab metadata serialization error: {}", e))
    }

    /// Synchronously writes `tab_titles.json` (plus throttled 30s `.bak` crash mirror).
    pub fn save_tab_metadata(&self) -> Result<(), String> {
        let path = self.tab_titles_file_path();
        self.invalidate_atomic_file_write(&path);
        let bytes = self.serialize_tab_metadata_bytes()?;
        if !file_bytes_equal(&path, &bytes) {
            atomic_write(&path, &bytes)?;
        }
        let now = unix_now();
        let last_bak = LAST_TAB_META_BACKUP_UNIX.load(std::sync::atomic::Ordering::Acquire);
        if now.saturating_sub(last_bak) >= 30 {
            let bak = path.with_extension("json.bak");
            if !file_bytes_equal(&bak, &bytes) {
                let _ = atomic_write(&bak, &bytes);
            }
            LAST_TAB_META_BACKUP_UNIX.store(now, std::sync::atomic::Ordering::Release);
        }
        Ok(())
    }

    /// Schedules an off-lock atomic write of `tab_titles.json` (with 30s `.bak` throttle).
    pub fn schedule_save_tab_metadata(&self) {
        if let Ok(bytes) = self.serialize_tab_metadata_bytes() {
            let now = unix_now();
            let last_bak = LAST_TAB_META_BACKUP_UNIX.load(std::sync::atomic::Ordering::Acquire);
            let write_bak = now.saturating_sub(last_bak) >= 30;
            if write_bak {
                LAST_TAB_META_BACKUP_UNIX.store(now, std::sync::atomic::Ordering::Release);
            }
            self.schedule_atomic_file_write(self.tab_titles_file_path(), bytes, write_bak);
        }
    }

    /// Clears all persisted tab titles & media timestamps (called on full Clear Browsing Data).
    pub fn clear_tab_metadata(&mut self) -> Result<(), String> {
        self.tab_metadata.clear();
        let path = self.tab_titles_file_path();
        self.invalidate_atomic_file_write(&path);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("json.bak"));
        Ok(())
    }

    pub fn save_settings_toml(&self, toml_content: &str) -> Result<(), String> {
        profile_persist_worker().invalidate_settings_key(&self.root_dir);
        let path = self.settings_file_path();
        if file_bytes_equal(&path, toml_content.as_bytes()) {
            return Ok(());
        }
        atomic_write(&path, toml_content.as_bytes())
    }

    pub fn load_settings_toml(&self) -> Option<String> {
        const MAX_SETTINGS_TOML_BYTES: u64 = 4 * 1024 * 1024;
        let bytes =
            read_regular_file_bounded(&self.settings_file_path(), MAX_SETTINGS_TOML_BYTES).ok()?;
        String::from_utf8(bytes).ok()
    }

    fn write_tokens_unlocked(&mut self) -> Result<(), String> {
        self.last_merged_tokens_stamp = None;
        let encoded = encode_tokens_envelope(&self.tokens, &self.master_key)?;
        write_tokens_encoded_with_backup(&self.root_dir, &encoded)?;
        self.last_merged_tokens_stamp = tokens_disk_stamp_from_bytes(&self.root_dir, &encoded);
        Ok(())
    }

    /// Encrypts `self.tokens` with XChaCha20-Poly1305 AEAD OFF-LOCK and writes atomically to
    /// `tokens.enc` (plus redundant `tokens.enc.bak`) while holding `.tokens.lock` solely for the
    /// atomic disk commit.
    pub fn save_tokens(&self) -> Result<(), String> {
        profile_persist_worker().invalidate_tokens_key(&self.root_dir);
        let encoded = encode_tokens_envelope(&self.tokens, &self.master_key)?;
        let _lock = InterProcessFileLock::acquire(&self.root_dir.join(".tokens.lock"))?;
        write_tokens_encoded_with_backup(&self.root_dir, &encoded)
    }

    /// Encrypts the current in-memory tokens snapshot with a fresh XNonce and writes it atomically
    /// to `tokens.pre-update.enc` under `.tokens.lock` before applying a browser update.
    pub fn save_pre_update_tokens_backup(&self) -> Result<(), String> {
        let encoded = encode_tokens_envelope(&self.tokens, &self.master_key)?;
        let _lock = InterProcessFileLock::acquire(&self.root_dir.join(".tokens.lock"))?;
        atomic_write(&self.tokens_pre_update_backup_file_path(), &encoded)
    }

    fn remove_pre_update_backup_unlocked(&self) {
        let pre_path = self.tokens_pre_update_backup_file_path();
        if pre_path.exists() {
            let _ = std::fs::remove_file(pre_path);
        }
    }

    /// Regenerates the 256-bit hybrid dynamic master key via `derive_hybrid_dynamic_master_key()`,
    /// seals it into OS-protected storage (Windows DPAPI `master.dpapi` or Unix OS keyring /
    /// sealed `master.key`), and re-encrypts `tokens.enc` + `tokens.enc.bak` (as well as
    /// `tokens.pre-update.enc` if present) without losing active sessions.
    pub fn rotate_master_key(&mut self) -> Result<(), String> {
        // Drain queued async writes first so no background task commits stale ciphertext encrypted
        // under the previous master key after rotation completes.
        self.flush_async_persistence();
        let _ = profile_persist_worker().invalidate_tokens_key(&self.root_dir);

        let _guard = MASTER_KEY_INIT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _key_lock = InterProcessFileLock::acquire(&self.root_dir.join(".keyring.lock"))?;
        let _tokens_lock = InterProcessFileLock::acquire(&self.root_dir.join(".tokens.lock"))?;
        let _sync_lock = InterProcessFileLock::acquire(&self.root_dir.join(".sync_chain.lock"))?;

        // Refuse master-key rotation if sibling Singularity processes are still running with the
        // old key in RAM (otherwise they could overwrite `tokens.enc` under the superseded key).
        if !self.list_other_live_windows().is_empty() {
            return Err(
                "Cannot rotate master key while other Singularity windows/processes are active."
                    .into(),
            );
        }

        // Merge any newer tokens written on disk under the current master key before rotating.
        // Fail closed if existing token files cannot be read or decrypted.
        let _ = self.merge_disk_tokens_unlocked()?;

        let new_key = derive_hybrid_dynamic_master_key();
        let encoded_new = encode_tokens_envelope(&self.tokens, &new_key)?;
        let pre_update_path = self.tokens_pre_update_backup_file_path();
        let encoded_pre_update = if is_regular_non_symlink_file(&pre_update_path) {
            Some(encode_tokens_envelope(&self.tokens, &new_key)?)
        } else {
            None
        };
        let sync_chain_path = self.sync_chain_file_path();
        let encoded_sync_chain = if std::fs::symlink_metadata(&sync_chain_path).is_ok() {
            let record = load_encrypted_sync_chain_from_path(&sync_chain_path, &self.master_key)?;
            Some(encode_sync_chain_envelope(&record, &new_key)?)
        } else {
            None
        };

        let tokens_path = self.tokens_file_path();
        let tokens_bak_path = self.tokens_backup_file_path();
        let old_tokens_bytes = if is_regular_non_symlink_file(&tokens_path) {
            Some(std::fs::read(&tokens_path).map_err(|e| format!("Failed reading tokens.enc: {}", e))?)
        } else {
            None
        };
        let old_tokens_bak_bytes = if is_regular_non_symlink_file(&tokens_bak_path) {
            Some(std::fs::read(&tokens_bak_path).map_err(|e| format!("Failed reading tokens.enc.bak: {}", e))?)
        } else {
            None
        };
        let old_sync_chain_bytes = if is_regular_non_symlink_file(&sync_chain_path) {
            Some(std::fs::read(&sync_chain_path).map_err(|e| format!("Failed reading sync_chain.enc: {}", e))?)
        } else {
            None
        };
        let old_pre_update_bytes = if is_regular_non_symlink_file(&pre_update_path) {
            Some(std::fs::read(&pre_update_path).map_err(|e| format!("Failed reading tokens.pre-update.enc: {}", e))?)
        } else {
            None
        };

        let restore_data_files = |tok_old: &Option<Vec<u8>>,
                                  bak_old: &Option<Vec<u8>>,
                                  sync_old: &Option<Vec<u8>>,
                                  pre_old: &Option<Vec<u8>>| {
            if let Some(ref b) = tok_old {
                let _ = atomic_write(&tokens_path, b);
            }
            match bak_old {
                Some(ref b) => {
                    let _ = atomic_write(&tokens_bak_path, b);
                }
                None => {
                    let _ = std::fs::remove_file(&tokens_bak_path);
                }
            }
            if let Some(ref b) = sync_old {
                let _ = atomic_write(&sync_chain_path, b);
            }
            if let Some(ref b) = pre_old {
                let _ = atomic_write(&pre_update_path, b);
            }
        };

        // Determine key storage mode and prepare staged key bytes (if file-backed).
        #[cfg(target_os = "windows")]
        #[allow(clippy::type_complexity)]
        let (key_file_name, old_key_bytes, staged_key_bytes, also_keyring): (
            Option<&'static str>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            bool,
        ) = {
            let dpapi_path = self.root_dir.join("master.dpapi");
            let sealed_new = dpapi_protect(new_key.as_ref())?;
            let old_dpapi = if is_regular_non_symlink_file(&dpapi_path) {
                Some(std::fs::read(&dpapi_path).map_err(|e| format!("Failed reading master.dpapi: {}", e))?)
            } else {
                None
            };
            (Some("master.dpapi"), old_dpapi, Some(sealed_new), false)
        };
        #[cfg(not(target_os = "windows"))]
        #[allow(clippy::type_complexity)]
        let (key_file_name, old_key_bytes, staged_key_bytes, also_keyring): (
            Option<&'static str>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            bool,
        ) = {
            let key_path = self.root_dir.join("master.key");
            let key_meta = std::fs::symlink_metadata(&key_path).ok();
            if let Some(ref meta) = key_meta {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(format!(
                        "Refusing non-regular master.key during rotation at {}",
                        key_path.display()
                    ));
                }
            }
            if key_meta.is_some() {
                let encoded_key = encode_unix_sealed_master_key(&self.root_dir, &new_key)?;
                let old_k = Some(
                    std::fs::read(&key_path)
                        .map_err(|e| format!("Failed reading master.key: {}", e))?,
                );
                let has_keyring = try_load_unix_keyring_key(&self.root_dir).is_some();
                (Some("master.key"), old_k, Some(encoded_key), has_keyring)
            } else if try_load_unix_keyring_key(&self.root_dir).is_some() {
                (None, None, None, true)
            } else if std::env::var("SINGULARITY_ALLOW_LOCAL_KEYFILE_FALLBACK").as_deref()
                == Ok("1")
                || cfg!(test)
            {
                let encoded_key = encode_unix_sealed_master_key(&self.root_dir, &new_key)?;
                (Some("master.key"), None, Some(encoded_key), false)
            } else {
                return Err(
                    "OS keyring unavailable during master key rotation; refusing insecure fallback."
                        .into(),
                );
            }
        };

        // Phase 0: Durably back up exact original files BEFORE touching any live file.
        let stage_res = (|| -> Result<(), String> {
            if let Some(ref b) = old_tokens_bytes {
                atomic_write(&self.root_dir.join("tokens.enc.rot.old"), b)?;
            }
            if let Some(ref b) = old_tokens_bak_bytes {
                atomic_write(&self.root_dir.join("tokens.enc.bak.rot.old"), b)?;
            }
            if let Some(ref b) = old_sync_chain_bytes {
                atomic_write(&self.root_dir.join("sync_chain.enc.rot.old"), b)?;
            }
            if let Some(ref b) = old_pre_update_bytes {
                atomic_write(&self.root_dir.join("tokens.pre-update.enc.rot.old"), b)?;
            }
            if let (Some(kname), Some(ref b)) = (key_file_name, &old_key_bytes) {
                atomic_write(&self.root_dir.join(format!("{}.rot.old", kname)), b)?;
            }
            // Phase 1: Stage ALL newly encrypted ciphertexts + key file BEFORE commit.
            atomic_write(&self.root_dir.join("tokens.enc.rot.new"), &encoded_new)?;
            if let Some(ref b) = encoded_sync_chain {
                atomic_write(&self.root_dir.join("sync_chain.enc.rot.new"), b)?;
            }
            if let Some(ref b) = encoded_pre_update {
                atomic_write(&self.root_dir.join("tokens.pre-update.enc.rot.new"), b)?;
            }
            if let (Some(kname), Some(ref b)) = (key_file_name, &staged_key_bytes) {
                atomic_write(&self.root_dir.join(format!("{}.rot.new", kname)), b)?;
            }
            let journal = KeyRotationJournal {
                phase: "prepared".to_string(),
                key_file_name: key_file_name.map(str::to_string),
                old_key_existed: old_key_bytes.is_some(),
                old_tokens_existed: old_tokens_bytes.is_some(),
                old_tokens_bak_existed: old_tokens_bak_bytes.is_some(),
                has_sync_chain: encoded_sync_chain.is_some(),
                has_pre_update: encoded_pre_update.is_some(),
                keyring_only: key_file_name.is_none(),
            };
            write_key_rotation_journal(&self.root_dir, &journal)
        })();
        if let Err(err) = stage_res {
            cleanup_key_rotation_artifacts(&self.root_dir, key_file_name);
            return Err(format!(
                "Failed staging master key rotation (no live files modified): {}",
                err
            ));
        }

        // Phase 2: Mark journal committing, then commit re-encrypted ciphertexts and key.
        let commit_phase = if key_file_name.is_none() {
            "committing_keyring"
        } else {
            "committing"
        };
        let commit_journal = KeyRotationJournal {
            phase: commit_phase.to_string(),
            key_file_name: key_file_name.map(str::to_string),
            old_key_existed: old_key_bytes.is_some(),
            old_tokens_existed: old_tokens_bytes.is_some(),
            old_tokens_bak_existed: old_tokens_bak_bytes.is_some(),
            has_sync_chain: encoded_sync_chain.is_some(),
            has_pre_update: encoded_pre_update.is_some(),
            keyring_only: key_file_name.is_none(),
        };
        if let Err(err) = write_key_rotation_journal(&self.root_dir, &commit_journal) {
            cleanup_key_rotation_artifacts(&self.root_dir, key_file_name);
            return Err(format!("Failed advancing key rotation journal: {}", err));
        }

        let commit_res = (|| -> Result<(), String> {
            atomic_write(&tokens_path, &encoded_new)?;
            atomic_write(&tokens_bak_path, &encoded_new)?;
            if let Some(ref b) = encoded_sync_chain {
                atomic_write(&sync_chain_path, b)?;
            }
            if let Some(ref b) = encoded_pre_update {
                atomic_write(&pre_update_path, b)?;
            }
            if let (Some(kname), Some(ref b)) = (key_file_name, &staged_key_bytes) {
                atomic_write(&self.root_dir.join(kname), b)?;
            }
            #[cfg(not(target_os = "windows"))]
            if also_keyring && !try_store_unix_keyring_key(&self.root_dir, &new_key) {
                return Err("OS keyring rejected updated master key during rotation".into());
            }
            #[cfg(target_os = "windows")]
            let _ = also_keyring;
            Ok(())
        })();

        if let Err(err) = commit_res {
            restore_data_files(
                &old_tokens_bytes,
                &old_tokens_bak_bytes,
                &old_sync_chain_bytes,
                &old_pre_update_bytes,
            );
            if let Some(kname) = key_file_name {
                let kp = self.root_dir.join(kname);
                match old_key_bytes {
                    Some(ref b) => {
                        let _ = atomic_write(&kp, b);
                    }
                    None => {
                        let _ = std::fs::remove_file(&kp);
                    }
                }
            }
            #[cfg(not(target_os = "windows"))]
            if also_keyring {
                let _ = try_store_unix_keyring_key(&self.root_dir, &self.master_key);
            }
            cleanup_key_rotation_artifacts(&self.root_dir, key_file_name);
            return Err(format!(
                "Failed committing master key rotation (rolled back cleanly): {}",
                err
            ));
        }

        // Phase 3: Remove journal FIRST while all live files are durable, then delete temp artifacts.
        cleanup_key_rotation_artifacts(&self.root_dir, key_file_name);

        self.master_key.zeroize();
        self.master_key.copy_from_slice(&*new_key);
        self.last_merged_tokens_stamp = tokens_disk_stamp_from_bytes(&self.root_dir, &encoded_new);
        Ok(())
    }

    /// Loads lightweight persisted download history from `%APPDATA%\.singularity\downloads_history.json`
    /// (with `.bak` fallback). Returns an empty vector if missing or corrupt.
    pub fn load_downloads_history(&self) -> Vec<singularity_core::DownloadRecord> {
        const MAX_DOWNLOADS_HISTORY_BYTES: u64 = 16 * 1024 * 1024;
        for path in [
            self.downloads_history_file_path(),
            self.root_dir.join("downloads_history.json.bak"),
        ] {
            if let Ok(raw) = read_regular_file_bounded(&path, MAX_DOWNLOADS_HISTORY_BYTES) {
                if let Ok(parsed) =
                    serde_json::from_slice::<Vec<singularity_core::DownloadRecord>>(&raw)
                {
                    return parsed;
                }
            }
        }
        Vec::new()
    }

    fn serialize_downloads_history(
        records: &[singularity_core::DownloadRecord],
    ) -> Result<Vec<u8>, String> {
        const MAX_PERSISTED_DOWNLOADS: usize = 500;
        let filtered: Vec<&singularity_core::DownloadRecord> = records
            .iter()
            .filter(|r| !r.ephemeral_private)
            .collect();
        let start = filtered.len().saturating_sub(MAX_PERSISTED_DOWNLOADS);
        serde_json::to_vec(&filtered[start..])
            .map_err(|e| format!("Failed serializing downloads history: {}", e))
    }

    /// Persists download history atomically to `downloads_history.json` (capped to the 500 most
    /// recent non-private entries to keep startup fast, storage lightweight, and private browsing zero-leak).
    pub fn save_downloads_history(
        &self,
        records: &[singularity_core::DownloadRecord],
    ) -> Result<(), String> {
        let path = self.downloads_history_file_path();
        self.invalidate_atomic_file_write(&path);
        let bytes = Self::serialize_downloads_history(records)?;
        if file_bytes_equal(&path, &bytes) {
            return Ok(());
        }
        atomic_write(&path, &bytes)?;
        let _ = atomic_write(&self.root_dir.join("downloads_history.json.bak"), &bytes);
        Ok(())
    }

    /// Zero-stall coalesced persistence for `downloads_history.json` + `.bak` on the background
    /// persistence worker (drained by [`flush_async_persistence`]).
    pub fn schedule_save_downloads_history(&self, records: &[singularity_core::DownloadRecord]) {
        if let Ok(bytes) = Self::serialize_downloads_history(records) {
            self.schedule_atomic_file_write(self.downloads_history_file_path(), bytes, true);
        }
    }

    #[inline]
    fn is_expired_or_transient_cookie(rec: &EncryptedAuthTokenRecord, now_unix: i64) -> bool {
        rec.kind == "cookie_session"
            && (rec.expires_unix.is_some_and(|exp| exp <= now_unix)
                || is_transient_google_login_cookie(&rec.domain, &rec.token_name))
    }

    #[inline]
    fn token_record_differs(
        existing: &EncryptedAuthTokenRecord,
        incoming: &EncryptedAuthTokenRecord,
    ) -> bool {
        existing.secret_value != incoming.secret_value
            || existing.expires_unix != incoming.expires_unix
            || existing.same_site != incoming.same_site
            || existing.host_only != incoming.host_only
            || existing.http_only != incoming.http_only
            || existing.secure != incoming.secure
            || existing.path != incoming.path
            || existing.provider != incoming.provider
            || existing.domain != incoming.domain
            || existing.token_name != incoming.token_name
            || existing.kind != incoming.kind
    }

    fn apply_token_records_batch(&mut self, incoming: Vec<EncryptedAuthTokenRecord>) -> usize {
        let mut id_to_idx: HashMap<String, usize> =
            HashMap::with_capacity(self.tokens.sessions.len() + incoming.len());
        for (idx, r) in self.tokens.sessions.iter().enumerate() {
            id_to_idx.insert(r.id.clone(), idx);
        }

        let mut changed = 0usize;
        for rec in incoming {
            if let Some(&idx) = id_to_idx.get(&rec.id) {
                let existing = &mut self.tokens.sessions[idx];
                if rec.updated_unix < existing.updated_unix {
                    continue;
                }
                if Self::token_record_differs(existing, &rec) {
                    self.deleted_token_ids.remove(&rec.id);
                    *existing = rec;
                    changed += 1;
                }
            } else if !self
                .deleted_token_ids
                .get(&rec.id)
                .is_some_and(|&deleted_at| rec.updated_unix <= deleted_at)
            {
                self.deleted_token_ids.remove(&rec.id);
                let idx = self.tokens.sessions.len();
                let id = rec.id.clone();
                self.tokens.sessions.push(rec);
                id_to_idx.insert(id, idx);
                changed += 1;
            }
        }
        changed
    }

    fn merge_disk_tokens_unlocked(&mut self) -> Result<bool, String> {
        let now_unix = unix_now() as i64;
        let mut disk_needs_rewrite = false;
        // Skip redundant XChaCha20-Poly1305 decrypt only when `tokens.enc` (mtime, size, SHA-256)
        // is unchanged since this store instance last merged or wrote it.
        let stamp_opt = read_tokens_disk_stamp(&self.root_dir);
        if stamp_opt.is_some() && self.last_merged_tokens_stamp == stamp_opt {
            return Ok(false);
        }
        let (mut disk_tokens, loaded_from_primary) =
            match load_encrypted_tokens_unlocked_with_source(&self.root_dir, &self.master_key) {
                Ok(v) => v,
                Err(err) => {
                    self.last_merged_tokens_stamp = None;
                    return Err(err);
                }
            };
        let mut id_to_idx: HashMap<String, usize> =
            HashMap::with_capacity(self.tokens.sessions.len());
        for (idx, rec) in self.tokens.sessions.iter().enumerate() {
            id_to_idx.insert(rec.id.clone(), idx);
        }
        for disk_rec in std::mem::take(&mut disk_tokens.sessions) {
            if Self::is_expired_or_transient_cookie(&disk_rec, now_unix) {
                disk_needs_rewrite = true;
                continue;
            }
            if self
                .deleted_token_ids
                .get(&disk_rec.id)
                .is_some_and(|&deleted_at| disk_rec.updated_unix <= deleted_at)
            {
                disk_needs_rewrite = true;
                continue;
            }
            if let Some(&idx) = id_to_idx.get(&disk_rec.id) {
                let existing = &mut self.tokens.sessions[idx];
                if disk_rec.updated_unix > existing.updated_unix {
                    *existing = disk_rec;
                }
            } else {
                let idx = self.tokens.sessions.len();
                let id = disk_rec.id.clone();
                self.tokens.sessions.push(disk_rec);
                id_to_idx.insert(id, idx);
            }
        }
        if self.tokens.saved_mullvad_account.is_none() {
            self.tokens.saved_mullvad_account = disk_tokens.saved_mullvad_account.take();
        }
        self.last_merged_tokens_stamp = if loaded_from_primary && !disk_needs_rewrite {
            stamp_opt
        } else {
            None
        };
        Ok(disk_needs_rewrite)
    }

    fn record_deleted_token_id(&mut self, token_id: String, deleted_at: u64) {
        self.deleted_token_ids
            .entry(token_id)
            .and_modify(|ts| *ts = (*ts).max(deleted_at))
            .or_insert(deleted_at);
    }

    fn prune_expired_or_transient_cookie_tokens_unlocked(&mut self, now_u64: u64) -> usize {
        let now_unix = now_u64 as i64;
        let before = self.tokens.sessions.len();
        let mut removed: Vec<(String, u64)> = Vec::new();
        self.tokens.sessions.retain(|rec| {
            let stale = Self::is_expired_or_transient_cookie(rec, now_unix);
            if stale {
                removed.push((rec.id.clone(), now_u64.max(rec.updated_unix)));
            }
            !stale
        });
        for (id, ts) in removed {
            self.record_deleted_token_id(id, ts);
        }
        before.saturating_sub(self.tokens.sessions.len())
    }

    /// Inserts or updates a session/OAuth token and persists `tokens.enc` encrypted on disk
    /// under an inter-process exclusive lock (merging concurrent disk updates by newest timestamp,
    /// preventing resurrection of tokens deleted during this session, and skipping disk rewrites
    /// when a stale or identical record causes no state change).
    pub fn upsert_token(&mut self, record: EncryptedAuthTokenRecord) -> Result<(), String> {
        let had_pending = profile_persist_worker().invalidate_tokens_key(&self.root_dir);
        let _lock = InterProcessFileLock::acquire(&self.root_dir.join(".tokens.lock"))?;
        let disk_needs_rewrite = self.merge_disk_tokens_unlocked()?;
        let now_u64 = unix_now();
        let now_unix = now_u64 as i64;
        if Self::is_expired_or_transient_cookie(&record, now_unix) {
            let before = self.tokens.sessions.len();
            self.tokens.sessions.retain(|r| r.id != record.id);
            self.record_deleted_token_id(record.id.clone(), now_u64.max(record.updated_unix));
            if self.tokens.sessions.len() != before || disk_needs_rewrite || had_pending {
                self.write_tokens_unlocked()?;
            }
            return Ok(());
        }
        let mut changed = false;
        if let Some(existing) = self.tokens.sessions.iter_mut().find(|r| r.id == record.id) {
            if record.updated_unix >= existing.updated_unix {
                let differs = Self::token_record_differs(existing, &record);
                self.deleted_token_ids.remove(&record.id);
                *existing = record;
                if differs {
                    changed = true;
                }
            }
        } else if !self
            .deleted_token_ids
            .get(&record.id)
            .is_some_and(|&deleted_at| record.updated_unix <= deleted_at)
        {
            self.deleted_token_ids.remove(&record.id);
            self.tokens.sessions.push(record);
            changed = true;
        }
        if changed || disk_needs_rewrite || had_pending || !self.tokens_file_path().exists() {
            self.write_tokens_unlocked()?;
        }
        Ok(())
    }

    /// Batch-upserts multiple captured browser cookies/tokens and writes `tokens.enc` once if changed,
    /// serialized across processes with an exclusive `.tokens.lock`.
    /// Never persists or resurrects expired cookies or transient/rotating Google OAuth/login cookies.
    pub fn upsert_tokens_batch(
        &mut self,
        incoming: Vec<EncryptedAuthTokenRecord>,
    ) -> Result<usize, String> {
        if incoming.is_empty() {
            return Ok(0);
        }
        let had_pending = profile_persist_worker().invalidate_tokens_key(&self.root_dir);
        let _lock = InterProcessFileLock::acquire(&self.root_dir.join(".tokens.lock"))?;
        let disk_needs_rewrite = self.merge_disk_tokens_unlocked()?;
        let now_u64 = unix_now();
        let now_unix = now_u64 as i64;
        let mut changed = self.prune_expired_or_transient_cookie_tokens_unlocked(now_u64);

        let mut drop_ids: HashSet<String> = HashSet::new();
        let mut valid_incoming: Vec<EncryptedAuthTokenRecord> = Vec::with_capacity(incoming.len());
        for rec in incoming {
            if Self::is_expired_or_transient_cookie(&rec, now_unix) {
                self.record_deleted_token_id(rec.id.clone(), now_u64.max(rec.updated_unix));
                drop_ids.insert(rec.id.clone());
            } else {
                valid_incoming.push(rec);
            }
        }
        if !drop_ids.is_empty() {
            let before = self.tokens.sessions.len();
            self.tokens.sessions.retain(|r| !drop_ids.contains(&r.id));
            changed += before.saturating_sub(self.tokens.sessions.len());
        }

        changed += self.apply_token_records_batch(valid_incoming);
        if changed > 0 || disk_needs_rewrite || had_pending {
            self.write_tokens_unlocked()?;
        }
        Ok(changed)
    }

    /// Reconciles `tokens.enc` against a full live Chromium `CookieStore` snapshot:
    /// - Prunes expired cookies and transient/rotating Google login cookies.
    /// - When `prune_missing` is `true` (a full cookie scan observed live cookies), removes any
    ///   previously persisted `cookie_session` token that Chromium/the provider has since deleted
    ///   or rotated away, preventing stale-cookie resurrection on next restart (`CookieMismatch`).
    pub fn reconcile_cookie_tokens_snapshot(
        &mut self,
        live_cookies: Vec<EncryptedAuthTokenRecord>,
        prune_missing: bool,
    ) -> Result<usize, String> {
        let had_pending = profile_persist_worker().invalidate_tokens_key(&self.root_dir);
        let _lock = InterProcessFileLock::acquire(&self.root_dir.join(".tokens.lock"))?;
        let disk_needs_rewrite = self.merge_disk_tokens_unlocked()?;
        let now_u64 = unix_now();
        let now_unix = now_u64 as i64;
        let mut changed = self.prune_expired_or_transient_cookie_tokens_unlocked(now_u64);

        let filtered: Vec<EncryptedAuthTokenRecord> = live_cookies
            .into_iter()
            .filter(|rec| !Self::is_expired_or_transient_cookie(rec, now_unix))
            .collect();

        if prune_missing {
            let live_ids: HashSet<&str> = filtered.iter().map(|r| r.id.as_str()).collect();
            let before = self.tokens.sessions.len();
            let mut pruned: Vec<(String, u64)> = Vec::new();
            self.tokens.sessions.retain(|existing| {
                if existing.kind == "cookie_session" && !live_ids.contains(existing.id.as_str()) {
                    pruned.push((existing.id.clone(), now_u64.max(existing.updated_unix)));
                    false
                } else {
                    true
                }
            });
            for (id, ts) in pruned {
                self.record_deleted_token_id(id, ts);
            }
            changed += before.saturating_sub(self.tokens.sessions.len());
        }

        changed += self.apply_token_records_batch(filtered);

        if changed > 0 || disk_needs_rewrite || had_pending {
            self.write_tokens_unlocked()?;
        }
        Ok(changed)
    }

    /// Removes all encrypted tokens matching a specific provider (e.g. `"Google"`, `"Microsoft"`),
    /// token ID, or `"ALL"` wildcard under `.tokens.lock`.
    pub fn remove_tokens_by_provider_or_id(&mut self, target: &str) -> Result<usize, String> {
        let had_pending = profile_persist_worker().invalidate_tokens_key(&self.root_dir);
        let _lock = InterProcessFileLock::acquire(&self.root_dir.join(".tokens.lock"))?;
        let disk_needs_rewrite = self.merge_disk_tokens_unlocked()?;
        let before = self.tokens.sessions.len();
        let mut removed_entries: Vec<(String, u64)> = Vec::new();
        if target.eq_ignore_ascii_case("ALL") {
            for t in &self.tokens.sessions {
                removed_entries.push((t.id.clone(), t.updated_unix));
            }
            self.tokens.sessions.clear();
        } else {
            self.tokens.sessions.retain(|t| {
                let keep = !t.provider.eq_ignore_ascii_case(target) && t.id != target;
                if !keep {
                    removed_entries.push((t.id.clone(), t.updated_unix));
                }
                keep
            });
            if removed_entries.is_empty() {
                self.record_deleted_token_id(target.to_string(), unix_now());
            }
        }
        for (id, ts) in removed_entries {
            self.record_deleted_token_id(id, ts);
        }
        let removed = before.saturating_sub(self.tokens.sessions.len());
        if removed > 0 || disk_needs_rewrite || had_pending {
            self.write_tokens_unlocked()?;
        }
        // Always purge any pre-update backup snapshot when explicitly removing tokens so deleted
        // credentials can never be resurrected from `tokens.pre-update.enc`.
        self.remove_pre_update_backup_unlocked();
        Ok(removed)
    }

    pub fn clear_all_tokens(&mut self) -> Result<(), String> {
        profile_persist_worker().invalidate_tokens_key(&self.root_dir);
        let _lock = InterProcessFileLock::acquire(&self.root_dir.join(".tokens.lock"))?;
        let _ = self.merge_disk_tokens_unlocked()?;
        let removed_entries: Vec<(String, u64)> = self
            .tokens
            .sessions
            .iter()
            .map(|t| (t.id.clone(), t.updated_unix))
            .collect();
        for (id, ts) in removed_entries {
            self.record_deleted_token_id(id, ts);
        }
        self.tokens.sessions.clear();
        self.write_tokens_unlocked()?;
        self.remove_pre_update_backup_unlocked();
        Ok(())
    }

    /// Records a history item in RAM without forcing an immediate disk `fsync`.
    /// Call `save_profile()` periodically or on shutdown to persist coalesced updates.
    pub fn record_history_in_memory(&mut self, title: &str, url: &str) {
        if !url.starts_with("https://") && !url.starts_with("http://") {
            return;
        }
        let now = unix_now();
        self.profile.history.retain(|h| h.url != url);
        self.profile.history.insert(
            0,
            HistoryItem {
                title: if title.trim().is_empty() {
                    url.to_string()
                } else {
                    title.trim().to_string()
                },
                url: url.to_string(),
                visited_unix: now,
            },
        );
        if self.profile.history.len() > 400 {
            self.profile.history.truncate(400);
        }
    }

    pub fn record_history(&mut self, title: &str, url: &str) {
        self.record_history_in_memory(title, url);
        let _ = self.save_profile();
    }

    pub fn toggle_bookmark(&mut self, title: &str, url: &str) -> bool {
        if !url.starts_with("https://") && !url.starts_with("http://") {
            return false;
        }
        if let Some(pos) = self.profile.bookmarks.iter().position(|b| b.url == url) {
            self.profile.bookmarks.remove(pos);
            let _ = self.save_profile();
            false
        } else {
            let mut rnd = [0u8; 6];
            OsRng.fill_bytes(&mut rnd);
            let id = format!("bm-{}-{}", unix_now(), hex::encode(rnd));
            self.profile.bookmarks.push(BookmarkEntry {
                id,
                title: if title.trim().is_empty() {
                    url.to_string()
                } else {
                    title.trim().to_string()
                },
                url: url.to_string(),
            });
            let _ = self.save_profile();
            true
        }
    }
}


pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_763_500_000)
}

/// Cross-platform exclusive inter-process file lock protecting read-modify-write operations on
/// `profile.json`, `tokens.enc`, `.slots.lock`, and `.keyring.lock`.
/// - On Unix (Linux/macOS): uses kernel advisory `flock(LOCK_EX)` on an open file descriptor
///   (per-open-file-description semantics serialize both threads and processes cleanly, and the
///   lock file is never unlinked while in use to avoid inode races).
/// - On Windows/other non-Unix: uses atomic exclusive lock-file creation (`atomic_write_create_new`)
///   carrying `PID\ntimestamp\n` with automatic stale-lock recovery for dead PIDs or expired locks.
#[cfg(unix)]
struct InterProcessFileLock {
    file: std::fs::File,
}

#[cfg(unix)]
impl InterProcessFileLock {
    fn acquire(lock_path: &Path) -> Result<Self, String> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        const LOCK_EX: i32 = 2;
        const LOCK_NB: i32 = 4;
        extern "C" {
            fn flock(fd: i32, operation: i32) -> i32;
        }

        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        if let Ok(meta) = std::fs::symlink_metadata(lock_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "Refusing non-regular lock file {}",
                    lock_path.display()
                ));
            }
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(lock_path)
            .map_err(|e| format!("Failed opening lock {}: {}", lock_path.display(), e))?;

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let ret = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
            if ret == 0 {
                return Ok(Self { file });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == std::io::ErrorKind::WouldBlock {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "Timed out acquiring exclusive lock {}",
                        lock_path.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            return Err(format!("flock failed on {}: {}", lock_path.display(), err));
        }
    }
}

#[cfg(unix)]
impl Drop for InterProcessFileLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        const LOCK_UN: i32 = 8;
        extern "C" {
            fn flock(fd: i32, operation: i32) -> i32;
        }
        unsafe {
            let _ = flock(self.file.as_raw_fd(), LOCK_UN);
        }
    }
}

#[cfg(all(not(unix), not(target_os = "windows")))]
fn parse_lock_file_metadata(raw: &str) -> (u32, u64, Option<&str>) {
    let mut lines = raw.lines();
    let owner_pid = lines
        .next()
        .and_then(|l| l.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let created_unix = lines
        .next()
        .and_then(|l| l.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let owner_token = lines.next().map(str::trim).filter(|s| !s.is_empty());
    (owner_pid, created_unix, owner_token)
}

#[cfg(all(not(unix), not(target_os = "windows")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockOwnerCheck {
    Matches,
    NotFound,
    ForeignOwner,
    TransientIoError,
}

#[cfg(all(not(unix), not(target_os = "windows")))]
fn check_lock_file_owner(lock_path: &Path, expected_owner_token: &str) -> LockOwnerCheck {
    match std::fs::read_to_string(lock_path) {
        Ok(raw) => {
            let (_pid, _ts, token) = parse_lock_file_metadata(&raw);
            if token == Some(expected_owner_token) {
                LockOwnerCheck::Matches
            } else {
                LockOwnerCheck::ForeignOwner
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => LockOwnerCheck::NotFound,
        Err(_) => LockOwnerCheck::TransientIoError,
    }
}

#[cfg(all(not(unix), not(target_os = "windows")))]
fn lock_file_matches_owner(lock_path: &Path, expected_owner_token: &str) -> bool {
    check_lock_file_owner(lock_path, expected_owner_token) == LockOwnerCheck::Matches
}

#[cfg(not(unix))]
fn normalize_lock_path_key(lock_path: &Path) -> PathBuf {
    let resolved = match (lock_path.parent(), lock_path.file_name()) {
        (Some(parent), Some(name)) => {
            let canon_parent = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
            canon_parent.join(name)
        }
        _ => std::fs::canonicalize(lock_path).unwrap_or_else(|_| lock_path.to_path_buf()),
    };
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(resolved.to_string_lossy().to_ascii_lowercase())
    }
    #[cfg(not(target_os = "windows"))]
    {
        resolved
    }
}

/// Owned intra-process mutex guard keyed by canonical lock-file path.
/// Serializes threads inside the same process BEFORE touching the NTFS lock file so concurrent
/// test threads / multi-window workers never collide on `owner_pid == std::process::id()`.
/// Uses `Weak` map entries and prunes unused entries on `Drop` to prevent unbounded map growth.
#[cfg(not(unix))]
struct OwnedIntraProcessLock {
    key: PathBuf,
    state: std::sync::Arc<(Mutex<bool>, Condvar)>,
}

#[cfg(not(unix))]
type IntraLockMap = HashMap<PathBuf, std::sync::Weak<(Mutex<bool>, Condvar)>>;

#[cfg(not(unix))]
fn intra_process_lock_map() -> &'static Mutex<IntraLockMap> {
    static LOCK_MAP: OnceLock<Mutex<IntraLockMap>> = OnceLock::new();
    LOCK_MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(not(unix))]
impl OwnedIntraProcessLock {
    fn lock(lock_path: &Path) -> Self {
        let key = normalize_lock_path_key(lock_path);
        let state = {
            let mut map = intra_process_lock_map().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(&key).and_then(std::sync::Weak::upgrade) {
                existing
            } else {
                if map.len() > 128 {
                    map.retain(|_, w| w.strong_count() > 0);
                }
                let arc = std::sync::Arc::new((Mutex::new(false), Condvar::new()));
                map.insert(key.clone(), std::sync::Arc::downgrade(&arc));
                arc
            }
        };
        let mut held = state.0.lock().unwrap_or_else(|e| e.into_inner());
        while *held {
            held = state.1.wait(held).unwrap_or_else(|e| e.into_inner());
        }
        *held = true;
        drop(held);
        Self { key, state }
    }
}

#[cfg(not(unix))]
impl Drop for OwnedIntraProcessLock {
    fn drop(&mut self) {
        let mut held = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
        *held = false;
        self.state.1.notify_one();
        drop(held);
        // Remove the map entry iff we hold the sole strong reference under `map_mutex`
        // (no other thread can upgrade the Weak while `map_mutex` is held).
        let mut map = intra_process_lock_map().lock().unwrap_or_else(|e| e.into_inner());
        if std::sync::Arc::strong_count(&self.state) == 1 {
            map.remove(&self.key);
        }
    }
}

#[cfg(all(not(unix), not(target_os = "windows")))]
fn unique_lock_quarantine_path(lock_path: &Path, tag: &str) -> PathBuf {
    let parent = lock_path.parent().unwrap_or_else(|| Path::new("."));
    let name = lock_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("lock");
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    parent.join(format!(
        ".{}.{}.{}.{}.tmp",
        name,
        tag,
        std::process::id(),
        hex::encode(rnd)
    ))
}

#[cfg(all(not(unix), not(target_os = "windows")))]
fn is_lock_content_stale(raw: &str) -> bool {
    let (owner_pid, created_unix, _token) = parse_lock_file_metadata(raw);
    (owner_pid != 0 && !is_process_alive(owner_pid))
        || (created_unix != 0 && unix_now().saturating_sub(created_unix) > 30)
}

#[cfg(not(unix))]
struct InterProcessFileLock {
    #[cfg(not(target_os = "windows"))]
    path: PathBuf,
    #[cfg(not(target_os = "windows"))]
    owner_token: String,
    #[cfg(target_os = "windows")]
    handle: Option<std::fs::File>,
    // Dropped AFTER `Drop::drop` releases the OS lock, guaranteeing no intra-process waiter wakes early.
    _intra_guard: Option<OwnedIntraProcessLock>,
}

#[cfg(not(unix))]
impl InterProcessFileLock {
    fn acquire(lock_path: &Path) -> Result<Self, String> {
        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!("Failed creating lock directory {}: {}", parent.display(), e)
                })?;
            }
        }

        let intra_guard = OwnedIntraProcessLock::lock(lock_path);

        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use std::os::windows::io::AsRawHandle;
            const FILE_SHARE_READ: u32 = 0x0000_0001;
            const FILE_SHARE_WRITE: u32 = 0x0000_0002;
            const FILE_SHARE_DELETE: u32 = 0x0000_0004;
            const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
            const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
            #[repr(C)]
            struct Overlapped {
                internal: usize,
                internal_high: usize,
                offset: u32,
                offset_high: u32,
                h_event: *mut core::ffi::c_void,
            }
            #[link(name = "kernel32")]
            extern "system" {
                fn LockFileEx(
                    h_file: *mut core::ffi::c_void,
                    dw_flags: u32,
                    dw_reserved: u32,
                    n_number_of_bytes_to_lock_low: u32,
                    n_number_of_bytes_to_lock_high: u32,
                    lp_overlapped: *mut Overlapped,
                ) -> i32;
            }
            // Open/create persistent 0-byte `.lock` file and NEVER unlink it on drop, avoiding
            // NTFS create/rename/delete churn and sharing-violation storms.
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .open(lock_path)
                .map_err(|e| format!("Failed opening persistent lock {}: {}", lock_path.display(), e))?;
            let raw = file.as_raw_handle();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let mut ov = Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    h_event: core::ptr::null_mut(),
                };
                // SAFETY: `raw` is a valid open file handle kept alive by `file`, and `ov` is stack-local.
                let ok = unsafe {
                    LockFileEx(
                        raw,
                        LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                        0,
                        1,
                        0,
                        &mut ov,
                    )
                };
                if ok != 0 {
                    return Ok(Self {
                        handle: Some(file),
                        _intra_guard: Some(intra_guard),
                    });
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "Timed out acquiring LockFileEx exclusive lock {}",
                        lock_path.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(4));
            }
        }

        #[cfg(not(target_os = "windows"))]
        {
            let mut nonce = [0u8; 16];
            OsRng.fill_bytes(&mut nonce);
            let owner_token = format!("{}:{}", std::process::id(), hex::encode(nonce));
            let deadline = Instant::now() + Duration::from_secs(5);

            loop {
                let payload = format!("{}\n{}\n{}\n", std::process::id(), unix_now(), owner_token);
                if atomic_write_create_new(lock_path, payload.as_bytes())? {
                    return Ok(Self {
                        path: lock_path.to_path_buf(),
                        owner_token,
                        _intra_guard: Some(intra_guard),
                    });
                }

                // Detect stale locks owned by dead PIDs or expired (>30s) crash leftovers.
                let mut expected_stale_raw: Option<String> = None;
                let mut is_stale = false;
                if let Ok(raw) = std::fs::read_to_string(lock_path) {
                    if is_lock_content_stale(&raw) {
                        is_stale = true;
                        expected_stale_raw = Some(raw);
                    }
                } else if let Ok(meta) = std::fs::metadata(lock_path) {
                    if let Ok(modified) = meta.modified() {
                        if modified
                            .elapsed()
                            .map(|d| d > Duration::from_secs(30))
                            .unwrap_or(false)
                        {
                            is_stale = true;
                        }
                    }
                }

                if is_stale {
                    let identity_still_matches = match expected_stale_raw.as_deref() {
                        Some(expected) => {
                            std::fs::read_to_string(lock_path).ok().as_deref() == Some(expected)
                        }
                        None => std::fs::metadata(lock_path)
                            .and_then(|m| m.modified())
                            .ok()
                            .and_then(|t| t.elapsed().ok())
                            .is_some_and(|d| d > Duration::from_secs(30)),
                    };
                    if identity_still_matches {
                        let quarantine = unique_lock_quarantine_path(lock_path, "stale");
                        if std::fs::rename(lock_path, &quarantine).is_ok() {
                            let safe_to_delete = match expected_stale_raw.as_deref() {
                                Some(expected) => {
                                    std::fs::read_to_string(&quarantine).ok().as_deref()
                                        == Some(expected)
                                }
                                None => std::fs::read_to_string(&quarantine)
                                    .map(|raw| raw.is_empty() || is_lock_content_stale(&raw))
                                    .unwrap_or(true),
                            };
                            if safe_to_delete {
                                let _ = std::fs::remove_file(&quarantine);
                            } else {
                                let _ = std::fs::hard_link(&quarantine, lock_path)
                                    .or_else(|_| std::fs::rename(&quarantine, lock_path));
                                let _ = std::fs::remove_file(&quarantine);
                            }
                            continue;
                        }
                    }
                }

                if Instant::now() >= deadline {
                    return Err(format!(
                        "Timed out acquiring exclusive lock {}",
                        lock_path.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(8));
            }
        }
    }
}

#[cfg(not(unix))]
impl Drop for InterProcessFileLock {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::io::AsRawHandle;
            #[repr(C)]
            struct Overlapped {
                internal: usize,
                internal_high: usize,
                offset: u32,
                offset_high: u32,
                h_event: *mut core::ffi::c_void,
            }
            #[link(name = "kernel32")]
            extern "system" {
                fn UnlockFileEx(
                    h_file: *mut core::ffi::c_void,
                    dw_reserved: u32,
                    n_number_of_bytes_to_lock_low: u32,
                    n_number_of_bytes_to_lock_high: u32,
                    lp_overlapped: *mut Overlapped,
                ) -> i32;
            }
            if let Some(file) = self.handle.take() {
                let mut ov = Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    h_event: core::ptr::null_mut(),
                };
                // SAFETY: `file` is valid and still open while `UnlockFileEx` releases the byte lock.
                unsafe {
                    let _ = UnlockFileEx(file.as_raw_handle(), 0, 1, 0, &mut ov);
                }
                // File handle closes on drop without unlinking the persistent `.lock` file.
            }
        }

        #[cfg(not(target_os = "windows"))]
        for attempt in 0..40u64 {
            match check_lock_file_owner(&self.path, &self.owner_token) {
                LockOwnerCheck::NotFound | LockOwnerCheck::ForeignOwner => return,
                LockOwnerCheck::TransientIoError => {
                    let delay_ms = (2 + attempt).min(20);
                    std::thread::sleep(Duration::from_millis(delay_ms));
                    continue;
                }
                LockOwnerCheck::Matches => {}
            }
            let release_tmp = unique_lock_quarantine_path(&self.path, "rel");
            match std::fs::rename(&self.path, &release_tmp) {
                Ok(()) => {
                    if lock_file_matches_owner(&release_tmp, &self.owner_token) {
                        let _ = std::fs::remove_file(&release_tmp);
                    } else {
                        let _ = std::fs::hard_link(&release_tmp, &self.path)
                            .or_else(|_| std::fs::rename(&release_tmp, &self.path));
                        let _ = std::fs::remove_file(&release_tmp);
                    }
                    return;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(_) => {
                    if attempt >= 5
                        && check_lock_file_owner(&self.path, &self.owner_token)
                            == LockOwnerCheck::Matches
                    {
                        match std::fs::remove_file(&self.path) {
                            Ok(()) => return,
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                            Err(_) => {}
                        }
                    }
                    let delay_ms = (2 + attempt).min(20);
                    std::thread::sleep(Duration::from_millis(delay_ms));
                }
            }
        }
    }
}

fn load_profile_unlocked(root_dir: &Path) -> UserProfile {
    const MAX_PROFILE_JSON_BYTES: u64 = 32 * 1024 * 1024;
    const KNOWN_PROFILE_KEYS: &[&str] = &[
        "onboarding_completed",
        "tutorial_v1_completed",
        "language",
        "theme_id",
        "surface_mode",
        "power_saver_mode",
        "power_saver_policy",
        "default_search_engine",
        "private_search_engine",
        "startup_mode",
        "startup_urls",
        "startup_custom_urls",
        "restore_session",
        "session_restore_v2_migrated",
        "active_tab_index",
        "tab_unload_mode",
        "tab_unload_custom_minutes",
        "bookmarks_bar_visibility",
        "tab_bar_placement",
        "sidebar_width_px",
        "ui_density",
        "corner_radius_px",
        "download_dir",
        "ask_where_to_save",
        "prism_download_manager_enabled",
        "auto_open_safe_extensions",
        "default_zoom_percent",
        "text_only_zoom",
        "muted_origins",
        "extension_blocked_sites",
        "developer_mode",
        "pinned_extensions",
        "strict_mullvad_killswitch",
        "mullvad_auto_connect",
        "mullvad_linked",
        "mullvad_bypass_domains",
        "adblock_disabled_domains",
        "ignored_update_version",
        "password_never_save_domains",
        "password_dismiss_counts",
        "mullvad_entry_relay",
        "mullvad_exit_relay",
        "mullvad_multihop",
        "bookmarks",
        "history",
        "saved_tabs",
        "saved_tab_groups",
    ];
    for candidate in ["profile.json", "profile.json.bak"] {
        let path = root_dir.join(candidate);
        if let Ok(raw) = read_regular_file_bounded(&path, MAX_PROFILE_JSON_BYTES) {
            // Single-pass streaming deserialization (avoids full serde_json::Value DOM double-parse).
            if let Ok(parsed) = serde_json::from_slice::<UserProfile>(&raw) {
                let has_known_key = KNOWN_PROFILE_KEYS.iter().any(|k| {
                    let kb = k.as_bytes();
                    let quoted_len = kb.len() + 2;
                    raw.windows(quoted_len).any(|w| {
                        w[0] == b'"' && w[quoted_len - 1] == b'"' && &w[1..quoted_len - 1] == kb
                    })
                });
                if has_known_key {
                    return parsed;
                }
            }
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) {
                if val.as_object().is_some_and(|obj| {
                    obj.keys().any(|k| KNOWN_PROFILE_KEYS.contains(&k.as_str()))
                }) {
                    if let Ok(parsed) = serde_json::from_value::<UserProfile>(val) {
                        return parsed;
                    }
                }
            }
        }
    }
    UserProfile::default()
}

fn load_profile(root_dir: &Path) -> Result<UserProfile, String> {
    let _lock = InterProcessFileLock::acquire(&root_dir.join(".profile.lock"))?;
    Ok(load_profile_unlocked(root_dir))
}

fn serialize_user_profile_prealloc(profile: &UserProfile) -> Result<Vec<u8>, String> {
    let cap = 1024
        + profile.saved_tabs.len() * 192
        + profile.bookmarks.len() * 96
        + profile.history.len() * 96;
    let mut json = Vec::with_capacity(cap);
    serde_json::to_writer(&mut json, profile)
        .map_err(|e| format!("Profile serialization error: {}", e))?;
    Ok(json)
}

fn encode_tokens_envelope(
    tokens: &RoamingTokensPlaintext,
    master_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    encode_aead_envelope(
        tokens,
        TOKENS_ENVELOPE_MAGIC,
        master_key,
        64 + tokens.sessions.len() * 320,
        "tokens.enc",
    )
}

/// Returns `true` iff `path` is a regular non-symlink file whose on-disk bytes already match
/// `expected`, letting callers skip temp-file creation, `FlushFileBuffers` (`sync_all`), and rename.
fn file_bytes_equal(path: &Path, expected: &[u8]) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() != expected.len() as u64 {
        return false;
    }
    read_regular_file_bounded(path, expected.len() as u64)
        .map(|existing| existing.as_slice() == expected)
        .unwrap_or(false)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TokensDiskStamp {
    modified: Option<SystemTime>,
    len: u64,
    sha256: [u8; 32],
}

fn tokens_disk_stamp_from_bytes(root_dir: &Path, encoded: &[u8]) -> Option<TokensDiskStamp> {
    let meta = std::fs::symlink_metadata(root_dir.join("tokens.enc"))
        .ok()
        .filter(|m| !m.file_type().is_symlink() && m.is_file())?;
    if meta.len() != encoded.len() as u64 {
        return None;
    }
    let sha256: [u8; 32] = Sha256::digest(encoded).into();
    Some(TokensDiskStamp {
        modified: meta.modified().ok(),
        len: meta.len(),
        sha256,
    })
}

fn read_tokens_disk_stamp(root_dir: &Path) -> Option<TokensDiskStamp> {
    let path = root_dir.join("tokens.enc");
    let meta = std::fs::symlink_metadata(&path)
        .ok()
        .filter(|m| !m.file_type().is_symlink() && m.is_file())?;
    if meta.len() > MAX_TOKENS_ENVELOPE_BYTES {
        return None;
    }
    let bytes = read_regular_file_bounded(&path, MAX_TOKENS_ENVELOPE_BYTES).ok()?;
    if bytes.len() as u64 != meta.len() {
        return None;
    }
    let sha256: [u8; 32] = Sha256::digest(&bytes).into();
    Some(TokensDiskStamp {
        modified: meta.modified().ok(),
        len: bytes.len() as u64,
        sha256,
    })
}

fn write_tokens_encoded_with_backup(root_dir: &Path, encoded: &[u8]) -> Result<(), String> {
    atomic_write(&root_dir.join("tokens.enc"), encoded)?;
    let _ = atomic_write(&root_dir.join("tokens.enc.bak"), encoded);
    Ok(())
}

const MAX_TOKENS_ENVELOPE_BYTES: u64 = 32 * 1024 * 1024;

fn load_encrypted_tokens_from_path(
    path: &Path,
    master_key: &[u8; 32],
) -> Result<RoamingTokensPlaintext, String> {
    load_aead_envelope_from_path(
        path,
        master_key,
        TOKENS_ENVELOPE_MAGIC,
        MAX_TOKENS_ENVELOPE_BYTES,
        "tokens.enc",
    )
}

fn load_encrypted_tokens_unlocked_with_source(
    root_dir: &Path,
    master_key: &[u8; 32],
) -> Result<(RoamingTokensPlaintext, bool), String> {
    let candidates = [
        (root_dir.join("tokens.enc"), true),
        (root_dir.join("tokens.enc.bak"), false),
        (root_dir.join("tokens.pre-update.enc"), false),
    ];
    let mut saw_any = false;
    let mut first_err: Option<String> = None;
    for (path, is_primary) in &candidates {
        if std::fs::symlink_metadata(path).is_err() {
            continue;
        }
        saw_any = true;
        match load_encrypted_tokens_from_path(path, master_key) {
            Ok(tokens) => return Ok((tokens, *is_primary)),
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    if !saw_any {
        return Ok((RoamingTokensPlaintext::default(), false));
    }
    Err(first_err.unwrap_or_else(|| "Failed to load encrypted tokens".to_string()))
}

fn load_encrypted_tokens_unlocked(
    root_dir: &Path,
    master_key: &[u8; 32],
) -> Result<RoamingTokensPlaintext, String> {
    load_encrypted_tokens_unlocked_with_source(root_dir, master_key).map(|(tokens, _)| tokens)
}

fn load_encrypted_tokens(
    root_dir: &Path,
    master_key: &[u8; 32],
) -> Result<RoamingTokensPlaintext, String> {
    let _lock = InterProcessFileLock::acquire(&root_dir.join(".tokens.lock"))?;
    load_encrypted_tokens_unlocked(root_dir, master_key)
}

/// Removes a leftover `tokens.pre-update.enc` recovery snapshot at startup once `tokens.enc`
/// (or `tokens.enc.bak`) is verified decryptable under the existing master key, preventing
/// stale pre-update token ciphertexts from lingering on disk indefinitely.
pub fn purge_stale_pre_update_tokens_backup_at(root_dir: &Path) {
    let pre_path = root_dir.join("tokens.pre-update.enc");
    if !is_regular_non_symlink_file(&pre_path) {
        return;
    }
    // Load the master key before acquiring `.tokens.lock` so we never invert the lock order
    // (`MASTER_KEY_INIT_LOCK` -> `.keyring.lock` -> `.tokens.lock`) used by `rotate_master_key()`.
    // If a key rotation happens before `.tokens.lock` is acquired, AEAD decryption below fails
    // safely and `tokens.pre-update.enc` is preserved.
    let Ok(master_key) = load_or_create_master_key(root_dir) else {
        return;
    };
    let Ok(_lock) = InterProcessFileLock::acquire(&root_dir.join(".tokens.lock")) else {
        return;
    };
    if !is_regular_non_symlink_file(&pre_path) {
        return;
    }
    let primary_path = root_dir.join("tokens.enc");
    let backup_path = root_dir.join("tokens.enc.bak");
    let primary_ok = is_regular_non_symlink_file(&primary_path)
        && load_encrypted_tokens_from_path(&primary_path, &master_key).is_ok();
    let backup_ok = !primary_ok
        && is_regular_non_symlink_file(&backup_path)
        && load_encrypted_tokens_from_path(&backup_path, &master_key).is_ok();
    if primary_ok || backup_ok {
        let _ = std::fs::remove_file(&pre_path);
    }
}

pub fn purge_stale_pre_update_tokens_backup() {
    purge_stale_pre_update_tokens_backup_at(&resolve_roaming_singularity_dir());
}

/// Atomically writes `bytes` to `target` using an exclusive random temporary file created with
/// `0o600` permissions on Unix (preventing TOCTOU permission windows and concurrent temp collisions).
pub(crate) use crate::common::atomic_write_file_safe as atomic_write;
use crate::common::atomic_write_create_new;

#[derive(Serialize, Deserialize)]
struct KeyRotationJournal {
    phase: String,
    key_file_name: Option<String>,
    old_key_existed: bool,
    old_tokens_existed: bool,
    old_tokens_bak_existed: bool,
    has_sync_chain: bool,
    has_pre_update: bool,
    keyring_only: bool,
}

fn key_rotation_journal_path(root_dir: &Path) -> PathBuf {
    root_dir.join("key_rotation.journal")
}

fn write_key_rotation_journal(root_dir: &Path, journal: &KeyRotationJournal) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(journal)
        .map_err(|e| format!("Failed serializing key rotation journal: {}", e))?;
    atomic_write(&key_rotation_journal_path(root_dir), &bytes)
}

fn cleanup_key_rotation_artifacts(root_dir: &Path, key_file_name: Option<&str>) {
    // Remove journal FIRST so a crash during cleanup never triggers a spurious rollback.
    let _ = std::fs::remove_file(key_rotation_journal_path(root_dir));
    for base in [
        "tokens.enc",
        "tokens.enc.bak",
        "sync_chain.enc",
        "tokens.pre-update.enc",
    ] {
        let _ = std::fs::remove_file(root_dir.join(format!("{}.rot.new", base)));
        let _ = std::fs::remove_file(root_dir.join(format!("{}.rot.old", base)));
    }
    for kname in key_file_name.into_iter().chain(["master.dpapi", "master.key"]) {
        let _ = std::fs::remove_file(root_dir.join(format!("{}.rot.new", kname)));
        let _ = std::fs::remove_file(root_dir.join(format!("{}.rot.old", kname)));
    }
}

/// Recovers any interrupted `rotate_master_key` transaction found at startup before loading the
/// master key or encrypted token store.
fn recover_interrupted_key_rotation(root_dir: &Path) -> Result<(), String> {
    let jpath = key_rotation_journal_path(root_dir);
    if !is_regular_non_symlink_file(&jpath) {
        return Ok(());
    }
    let _guard = MASTER_KEY_INIT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _key_lock = InterProcessFileLock::acquire(&root_dir.join(".keyring.lock"))?;
    let _tokens_lock = InterProcessFileLock::acquire(&root_dir.join(".tokens.lock"))?;
    let _sync_lock = InterProcessFileLock::acquire(&root_dir.join(".sync_chain.lock"))?;
    if !is_regular_non_symlink_file(&jpath) {
        return Ok(());
    }
    let raw = read_regular_file_bounded(&jpath, 64 * 1024)
        .map_err(|e| format!("Failed reading {}: {}", jpath.display(), e))?;
    let journal: KeyRotationJournal = serde_json::from_slice(&raw)
        .map_err(|e| format!("Corrupted key_rotation.journal: {}", e))?;
    let key_name = journal
        .key_file_name
        .as_deref()
        .filter(|n| matches!(*n, "master.dpapi" | "master.key"));

    let restore_from_old = || -> Result<(), String> {
        let restore_one = |live: &str, existed: bool| -> Result<(), String> {
            let old_p = root_dir.join(format!("{}.rot.old", live));
            let live_p = root_dir.join(live);
            if is_regular_non_symlink_file(&old_p) {
                let bytes = std::fs::read(&old_p)
                    .map_err(|e| format!("Failed reading {}: {}", old_p.display(), e))?;
                atomic_write(&live_p, &bytes)?;
            } else if !existed {
                let _ = std::fs::remove_file(&live_p);
            }
            Ok(())
        };
        restore_one("tokens.enc", journal.old_tokens_existed)?;
        restore_one("tokens.enc.bak", journal.old_tokens_bak_existed)?;
        if journal.has_sync_chain {
            restore_one("sync_chain.enc", true)?;
        }
        if journal.has_pre_update {
            restore_one("tokens.pre-update.enc", true)?;
        }
        if let Some(kname) = key_name {
            restore_one(kname, journal.old_key_existed)?;
        }
        Ok(())
    };

    if journal.phase == "committing" {
        let tok_new = root_dir.join("tokens.enc.rot.new");
        let sync_new = root_dir.join("sync_chain.enc.rot.new");
        let pre_new = root_dir.join("tokens.pre-update.enc.rot.new");
        let key_new = key_name.map(|k| root_dir.join(format!("{}.rot.new", k)));
        let all_staged_present = is_regular_non_symlink_file(&tok_new)
            && (!journal.has_sync_chain || is_regular_non_symlink_file(&sync_new))
            && (!journal.has_pre_update || is_regular_non_symlink_file(&pre_new))
            && key_new
                .as_ref()
                .is_none_or(|p| is_regular_non_symlink_file(p));
        if all_staged_present {
            let tok_bytes = std::fs::read(&tok_new)
                .map_err(|e| format!("Failed reading {}: {}", tok_new.display(), e))?;
            atomic_write(&root_dir.join("tokens.enc"), &tok_bytes)?;
            atomic_write(&root_dir.join("tokens.enc.bak"), &tok_bytes)?;
            if journal.has_sync_chain {
                let b = std::fs::read(&sync_new)
                    .map_err(|e| format!("Failed reading {}: {}", sync_new.display(), e))?;
                atomic_write(&root_dir.join("sync_chain.enc"), &b)?;
            }
            if journal.has_pre_update {
                let b = std::fs::read(&pre_new)
                    .map_err(|e| format!("Failed reading {}: {}", pre_new.display(), e))?;
                atomic_write(&root_dir.join("tokens.pre-update.enc"), &b)?;
            }
            if let (Some(kname), Some(ref kp)) = (key_name, key_new) {
                let b = std::fs::read(kp)
                    .map_err(|e| format!("Failed reading {}: {}", kp.display(), e))?;
                atomic_write(&root_dir.join(kname), &b)?;
            }
        } else {
            restore_from_old()?;
        }
    } else if journal.phase == "committing_keyring" && journal.keyring_only {
        #[cfg(not(target_os = "windows"))]
        {
            if let Some(cur_key) = try_load_unix_keyring_key(root_dir) {
                let live_ok = load_encrypted_tokens_from_path(
                    &root_dir.join("tokens.enc"),
                    &cur_key,
                )
                .is_ok();
                if !live_ok {
                    let old_tok = root_dir.join("tokens.enc.rot.old");
                    let old_ok = is_regular_non_symlink_file(&old_tok)
                        && load_encrypted_tokens_from_path(&old_tok, &cur_key).is_ok();
                    if old_ok {
                        restore_from_old()?;
                    }
                }
            }
        }
    }
    // For "prepared" (crash before commit started), live files were never modified; just clean up.
    cleanup_key_rotation_artifacts(root_dir, key_name);
    Ok(())
}

#[cfg(not(target_os = "windows"))]
#[derive(Serialize, Deserialize)]
struct UnixSealedMasterKey {
    magic: String,
    salt_b64: String,
    xnonce_b64: String,
    ciphertext_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_memory_kib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_iterations: Option<u32>,
}

#[cfg(not(target_os = "windows"))]
impl fmt::Debug for UnixSealedMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnixSealedMasterKey")
            .field("magic", &self.magic)
            .field("salt_b64", &"[REDACTED]")
            .field("xnonce_b64", &"[REDACTED]")
            .field("ciphertext_b64", &"[REDACTED]")
            .finish()
    }
}


