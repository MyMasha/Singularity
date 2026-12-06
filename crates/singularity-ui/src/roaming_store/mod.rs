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

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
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
    is_protected_session_or_functional_cookie, is_transient_google_login_cookie, CookieThreatKind,
};
#[allow(unused_imports)]
use cookies::*;
pub use crypto::derive_hybrid_dynamic_master_key;
#[allow(unused_imports)]
use crypto::*;
#[allow(unused_imports)]
use persist_worker::*;

pub const ENABLED_EXTENSIONS_SUBDIR: &str = "extensions";
const TOKENS_ENVELOPE_MAGIC: &str = "SINGULARITY-ROAMING-TOKENS-V3-XCHACHA20-POLY1305";
const SYNC_CHAIN_ENVELOPE_MAGIC: &str = "SINGULARITY-ROAMING-SYNC-CHAIN-V1-XCHACHA20-POLY1305";
#[cfg(not(target_os = "windows"))]
const UNIX_SEALED_KEY_MAGIC: &str = "SINGULARITY-UNIX-MASTER-V3";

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
                return PathBuf::from(appdata).join(".singularity");
            }
        }
        if let Ok(userprofile) = std::env::var("USERPROFILE") {
            if !userprofile.trim().is_empty() {
                return PathBuf::from(userprofile)
                    .join("AppData")
                    .join("Roaming")
                    .join(".singularity");
            }
        }
    }

    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".singularity");
        }
    }

    // Isolated per-PID fallback instead of shared predictable `/tmp/.singularity`
    std::env::temp_dir().join(format!(".singularity-{}", std::process::id()))
}

/// Ensures `%APPDATA%\.singularity` and its `browser-engine` subdirectory exist and initializes
/// the sealed master key if not yet created.
pub fn ensure_roaming_dir_initialized() -> Result<PathBuf, String> {
    let dir = resolve_roaming_singularity_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("Failed to create {}: {}", dir.display(), e))?;
    let engine_dir = dir.join("browser-engine");
    let _ = std::fs::create_dir_all(&engine_dir);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for d in [&dir, &engine_dir] {
            if let Ok(meta) = std::fs::metadata(d) {
                let mut perms = meta.permissions();
                perms.set_mode(0o700);
                let _ = std::fs::set_permissions(d, perms);
            }
        }
    }

    let mut key = load_or_create_master_key(&dir)?;
    key.zeroize();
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

/// Strips volatile timestamp query parameters (`t=`, `time_continue=`, `start=`) so we can match
/// the same video across reloads or update its resume second cleanly.
pub fn normalize_url_without_media_time(url: &str) -> String {
    let without_hash = match url.split_once('#') {
        Some((b, _)) => b,
        None => url,
    };
    let Some((base, query)) = without_hash.split_once('?') else {
        return without_hash.to_string();
    };
    let mut out = String::with_capacity(without_hash.len());
    out.push_str(base);
    let mut first = true;
    for pair in query.split('&') {
        let key = pair.split('=').next().unwrap_or("");
        if key.is_empty()
            || key.eq_ignore_ascii_case("t")
            || key.eq_ignore_ascii_case("time_continue")
            || key.eq_ignore_ascii_case("start")
        {
            continue;
        }
        out.push(if first { '?' } else { '&' });
        out.push_str(pair);
        first = false;
    }
    out
}

/// Injects an exact video playback timestamp into supported video URLs (YouTube watch/youtu.be,
/// Twitch VODs) when restoring a tab after shutdown/crash or RAM unload. For all other sites,
/// returns the original URL unchanged (handled by the universal HTML5 `<video>` resume seeker).
pub fn apply_media_timestamp_to_url(url: &str, time_sec: u64) -> String {
    if time_sec < 3 {
        return url.to_string();
    }
    let lower = to_ascii_lowercase_cow(url);
    let is_youtube_watch = (lower.contains("://www.youtube.com/watch")
        || lower.contains("://youtube.com/watch")
        || lower.contains("://m.youtube.com/watch")
        || lower.contains("://music.youtube.com/watch")
        || lower.contains("://youtu.be/"))
        && !lower.contains("/live");
    let is_twitch_vod = lower.contains("://www.twitch.tv/videos/")
        || lower.contains("://twitch.tv/videos/")
        || lower.contains("://m.twitch.tv/videos/");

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
            let key = pair.split('=').next().unwrap_or("");
            if key.is_empty()
                || key.eq_ignore_ascii_case("t")
                || key.eq_ignore_ascii_case("time_continue")
                || key.eq_ignore_ascii_case("start")
            {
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
        rebuilt.push('#');
        rebuilt.push_str(h);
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

fn deserialize_null_default_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserProfile {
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
    pub strict_mullvad_killswitch: bool,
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
    pub mullvad_entry_relay: String,
    pub mullvad_exit_relay: String,
    pub mullvad_multihop: bool,
    pub bookmarks: Vec<BookmarkEntry>,
    pub history: Vec<HistoryItem>,
    pub saved_tabs: Vec<SavedTabEntry>,
    #[serde(default)]
    pub saved_tab_groups: Vec<SavedTabGroup>,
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

#[cfg(target_os = "windows")]
fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
        fn GetExitCodeProcess(handle: *mut core::ffi::c_void, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(h, &mut code);
        CloseHandle(h);
        ok != 0 && code == STILL_ACTIVE
    }
}

#[cfg(not(target_os = "windows"))]
fn is_process_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    const EPERM: i32 = 1;
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let ret = unsafe { kill(pid as i32, 0) };
    if ret == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(EPERM)
}

fn generate_window_id() -> String {
    let mut rnd = [0u8; 6];
    OsRng.fill_bytes(&mut rnd);
    format!("win-{}-{}", std::process::id(), hex::encode(rnd))
}

fn load_window_session_file(path: &Path) -> Option<WindowSessionFile> {
    if let Ok(raw) = std::fs::read_to_string(path) {
        if let Ok(parsed) = serde_json::from_str::<WindowSessionFile>(&raw) {
            return Some(parsed);
        }
    }
    let bak = path.with_extension("json.bak");
    if let Ok(raw) = std::fs::read_to_string(&bak) {
        if let Ok(parsed) = serde_json::from_str::<WindowSessionFile>(&raw) {
            return Some(parsed);
        }
    }
    None
}

fn load_window_session_header(path: &Path) -> Option<WindowSessionHeader> {
    if let Ok(raw) = std::fs::read(path) {
        if let Ok(parsed) = serde_json::from_slice::<WindowSessionHeader>(&raw) {
            return Some(parsed);
        }
    }
    let bak = path.with_extension("json.bak");
    if let Ok(raw) = std::fs::read(&bak) {
        if let Ok(parsed) = serde_json::from_slice::<WindowSessionHeader>(&raw) {
            return Some(parsed);
        }
    }
    None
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
    deleted_token_ids: HashMap<String, u64>,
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
        std::fs::create_dir_all(&root_dir)
            .map_err(|e| format!("Cannot create {}: {}", root_dir.display(), e))?;
        let engine_dir = root_dir.join("browser-engine");
        let sessions_dir = root_dir.join("sessions");
        let favicons_dir = root_dir.join("favicons");
        let windows_dir = root_dir.join("windows");
        let handoff_dir = root_dir.join("handoff");
        let _ = std::fs::create_dir_all(&engine_dir);
        let _ = std::fs::create_dir_all(&sessions_dir);
        let _ = std::fs::create_dir_all(&favicons_dir);
        let _ = std::fs::create_dir_all(&windows_dir);
        let _ = std::fs::create_dir_all(&handoff_dir);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for d in [
                &root_dir,
                &engine_dir,
                &sessions_dir,
                &favicons_dir,
                &windows_dir,
                &handoff_dir,
            ] {
                if let Ok(meta) = std::fs::metadata(d) {
                    let mut perms = meta.permissions();
                    perms.set_mode(0o700);
                    let _ = std::fs::set_permissions(d, perms);
                }
            }
        }

        let master_key = load_or_create_master_key(&root_dir)?;
        let mut profile = load_profile(&root_dir)?;
        let mut migrated_profile = false;
        if !profile.session_restore_v2_migrated {
            profile.restore_session = true;
            profile.session_restore_v2_migrated = true;
            migrated_profile = true;
        }
        let tokens = load_encrypted_tokens(&root_dir, &master_key)?;
        let window_id = generate_window_id();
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
                        if sess.pid != current_pid && is_process_alive(sess.pid) {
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
                if restore_all_checkpoint || all_non_empty.is_empty() {
                    for cp_sess in Self::load_crash_checkpoint_at(&root_dir) {
                        if cp_sess.tabs.is_empty() {
                            continue;
                        }
                        if let Some(existing) =
                            all_non_empty.iter_mut().find(|s| s.window_id == cp_sess.window_id)
                        {
                            if cp_sess.updated_unix >= existing.updated_unix {
                                *existing = cp_sess;
                            }
                        } else {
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
                    // On crash recovery or planned OS/updater restart, restore EVERY non-empty
                    // window from the last checkpoint. On normal restart, restore every window
                    // still open at exit (`!closed_while_other_live`) OR closed within 20s of the
                    // last window (multi-window exit).
                    let non_empty_dead: Vec<WindowSessionFile> = all_non_empty
                        .into_iter()
                        .filter(|s| {
                            restore_all_checkpoint
                                || !s.closed_while_other_live
                                || latest_active_unix.saturating_sub(s.updated_unix) <= 20
                        })
                        .collect();

                    if let Some(first) = non_empty_dead.first() {
                        profile.saved_tabs = first.tabs.clone();
                        profile.saved_tab_groups = first.tab_groups.clone();
                        profile.active_tab_index = first
                            .active_tab_index
                            .min(profile.saved_tabs.len().saturating_sub(1));
                        window_geometry = first.geometry;
                        restored_windows_count = 1;

                        if profile.restore_session {
                            // Spawn each additional dead window as its own independent Singularity window
                            // (capped at 7 extra windows = 8 total for safety).
                            for sibling in non_empty_dead.into_iter().skip(1).take(7) {
                                let rp = WindowRestorePayload {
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

        let store = Self {
            root_dir,
            window_id,
            ui_slot_lock_path: None,
            window_geometry,
            pending_restore_window_ids,
            restored_windows_count,
            merged_windows_count,
            is_secondary_live_window,
            startup_handoff,
            master_key,
            profile,
            tokens,
            deleted_token_ids: HashMap::new(),
        };

        if !store.tokens_file_path().exists() {
            let _lock = InterProcessFileLock::acquire(&store.root_dir.join(".tokens.lock"))?;
            if !store.tokens_file_path().exists() {
                store.write_tokens_unlocked()?;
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
            let Ok(raw) = std::fs::read_to_string(&p) else {
                continue;
            };
            let Ok(desc) = serde_json::from_str::<LiveWindowDescriptor>(&raw) else {
                let _ = std::fs::remove_file(&p);
                continue;
            };
            if desc.window_id == self.window_id || desc.pid == current_pid {
                continue;
            }
            if is_process_alive(desc.pid) {
                live.push(desc);
            } else {
                let _ = std::fs::remove_file(&p);
            }
        }
        live.sort_by_key(|d| d.updated_unix);
        live
    }

    /// Writes a single-use tab detach handoff file and returns its random 32-hex-char ID.
    pub fn write_detach_handoff(&self, payload: &TabHandoffPayload) -> Result<String, String> {
        let dir = self.handoff_dir();
        let _ = std::fs::create_dir_all(&dir);
        let mut rnd = [0u8; 16];
        OsRng.fill_bytes(&mut rnd);
        let id = hex::encode(rnd);
        let bytes = serde_json::to_vec(payload)
            .map_err(|e| format!("Failed serializing tab handoff: {}", e))?;
        atomic_write(&dir.join(format!("{}.json", id)), &bytes)?;
        Ok(id)
    }

    /// Reads and immediately deletes a single-use tab detach handoff file.
    pub fn consume_detach_handoff(root_dir: &Path, handoff_id: &str) -> Option<TabHandoffPayload> {
        if !is_valid_handoff_id(handoff_id) {
            return None;
        }
        let path = root_dir
            .join("handoff")
            .join(format!("{}.json", handoff_id));
        let raw = std::fs::read_to_string(&path).ok()?;
        let _ = std::fs::remove_file(&path);
        serde_json::from_str::<TabHandoffPayload>(&raw).ok()
    }

    /// Writes a single-use sibling window restore handoff (`handoff/restore-<id>.json`).
    pub fn write_window_restore_handoff_at(
        root_dir: &Path,
        payload: &WindowRestorePayload,
    ) -> Result<String, String> {
        let dir = root_dir.join("handoff");
        let _ = std::fs::create_dir_all(&dir);
        let mut rnd = [0u8; 16];
        OsRng.fill_bytes(&mut rnd);
        let id = hex::encode(rnd);
        let bytes = serde_json::to_vec(payload)
            .map_err(|e| format!("Failed serializing window restore handoff: {}", e))?;
        atomic_write(&dir.join(format!("restore-{}.json", id)), &bytes)?;
        Ok(id)
    }

    /// Reads and immediately deletes a single-use sibling window restore handoff.
    pub fn consume_window_restore_handoff(
        root_dir: &Path,
        restore_id: &str,
    ) -> Option<WindowRestorePayload> {
        if !is_valid_handoff_id(restore_id) {
            return None;
        }
        let path = root_dir
            .join("handoff")
            .join(format!("restore-{}.json", restore_id));
        let raw = std::fs::read_to_string(&path).ok()?;
        let _ = std::fs::remove_file(&path);
        serde_json::from_str::<WindowRestorePayload>(&raw).ok()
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
        let mut rnd = [0u8; 6];
        OsRng.fill_bytes(&mut rnd);
        format!("win-{}-{}", std::process::id(), hex::encode(rnd))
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

    /// Atomically persists a rolling multi-window crash-recovery checkpoint containing ALL open
    /// windows, tabs, groups, active indices, geometries, and latest video timestamps.
    pub fn save_crash_checkpoint(&self, sessions: &[WindowSessionFile]) {
        if sessions.is_empty() {
            return;
        }
        let sessions_dir = self.sessions_dir();
        let _ = std::fs::create_dir_all(&sessions_dir);
        if let Ok(bytes) = serde_json::to_vec(sessions) {
            let _ = atomic_write(&sessions_dir.join("crash_checkpoint.json"), &bytes);
        }
    }

    /// Loads the rolling multi-window crash-recovery checkpoint if present.
    pub fn load_crash_checkpoint_at(root_dir: &Path) -> Vec<WindowSessionFile> {
        let p = root_dir.join("sessions").join("crash_checkpoint.json");
        let Ok(bytes) = std::fs::read(&p) else {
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
                    && is_process_alive(owner_pid)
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
    /// persisted on disk.
    pub fn load_sync_chain(&self) -> Result<Option<PersistedSyncChainRecord>, String> {
        let path = self.sync_chain_file_path();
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
        self.vault_file_path().is_file()
    }

    pub fn read_vault_envelope_from_disk(&self) -> Result<String, String> {
        std::fs::read_to_string(self.vault_file_path())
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
                    && is_process_alive(sess.pid)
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
        if write_backup && has_saved_tabs {
            let bak_path = root_dir.join("profile.json.bak");
            if !file_bytes_equal(&bak_path, &json) {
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
        let mut changed = false;
        for entry in &mut self.profile.saved_tabs {
            if normalize_url_without_media_time(&entry.url) == norm_target {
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

    pub fn save_settings_toml(&self, toml_content: &str) -> Result<(), String> {
        profile_persist_worker().invalidate_settings_key(&self.root_dir);
        let path = self.settings_file_path();
        if file_bytes_equal(&path, toml_content.as_bytes()) {
            return Ok(());
        }
        atomic_write(&path, toml_content.as_bytes())
    }

    pub fn load_settings_toml(&self) -> Option<String> {
        std::fs::read_to_string(self.settings_file_path()).ok()
    }

    fn write_tokens_unlocked(&self) -> Result<(), String> {
        let encoded = encode_tokens_envelope(&self.tokens, &self.master_key)?;
        write_tokens_encoded_with_backup(&self.root_dir, &encoded)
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
        let _ = self.merge_disk_tokens_unlocked();

        let new_key = derive_hybrid_dynamic_master_key();
        let encoded_new = encode_tokens_envelope(&self.tokens, &new_key)?;
        let pre_update_path = self.tokens_pre_update_backup_file_path();
        let encoded_pre_update = if pre_update_path.is_file() {
            Some(encode_tokens_envelope(&self.tokens, &new_key)?)
        } else {
            None
        };
        let sync_chain_path = self.sync_chain_file_path();
        let encoded_sync_chain = if sync_chain_path.is_file() {
            let record = load_encrypted_sync_chain_from_path(&sync_chain_path, &self.master_key)?;
            Some(encode_sync_chain_envelope(&record, &new_key)?)
        } else {
            None
        };

        let tokens_path = self.tokens_file_path();
        let tokens_bak_path = self.tokens_backup_file_path();
        let old_tokens_bytes = std::fs::read(&tokens_path).ok();
        let old_sync_chain_bytes = std::fs::read(&sync_chain_path).ok();

        let commit_reencrypted = || -> Result<(), String> {
            atomic_write(&tokens_path, &encoded_new)?;
            if let Err(bak_err) = atomic_write(&tokens_bak_path, &encoded_new) {
                if let Some(ref old_tok) = old_tokens_bytes {
                    let _ = atomic_write(&tokens_path, old_tok);
                }
                return Err(bak_err);
            }
            if let Some(ref sync_bytes) = encoded_sync_chain {
                if let Err(sync_err) = atomic_write(&sync_chain_path, sync_bytes) {
                    if let Some(ref old_tok) = old_tokens_bytes {
                        let _ = atomic_write(&tokens_path, old_tok);
                        let _ = atomic_write(&tokens_bak_path, old_tok);
                    }
                    if let Some(ref old_sync) = old_sync_chain_bytes {
                        let _ = atomic_write(&sync_chain_path, old_sync);
                    }
                    return Err(sync_err);
                }
            }
            Ok(())
        };

        #[cfg(target_os = "windows")]
        {
            let dpapi_path = self.root_dir.join("master.dpapi");
            let sealed_new = dpapi_protect(new_key.as_ref())?;
            let old_dpapi_bytes = std::fs::read(&dpapi_path).ok();

            atomic_write(&dpapi_path, &sealed_new)?;
            if let Err(err) = commit_reencrypted() {
                if let Some(old_bytes) = old_dpapi_bytes {
                    let _ = atomic_write(&dpapi_path, &old_bytes);
                }
                return Err(format!(
                    "Failed re-encrypting tokens.enc during master key rotation (rolled back): {}",
                    err
                ));
            }
        }

        #[cfg(not(target_os = "windows"))]
        {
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
                let old_key_bytes = std::fs::read(&key_path).ok();
                atomic_write(&key_path, &encoded_key)?;
                if let Err(err) = commit_reencrypted() {
                    if let Some(old_bytes) = old_key_bytes {
                        let _ = atomic_write(&key_path, &old_bytes);
                    }
                    return Err(format!(
                        "Failed re-encrypting tokens.enc during master key rotation (rolled back): {}",
                        err
                    ));
                }
                if try_load_unix_keyring_key(&self.root_dir).is_some() {
                    let _ = try_store_unix_keyring_key(&self.root_dir, &new_key);
                }
            } else if try_store_unix_keyring_key(&self.root_dir, &new_key) {
                if let Err(err) = commit_reencrypted() {
                    let _ = try_store_unix_keyring_key(&self.root_dir, &self.master_key);
                    return Err(format!(
                        "Failed re-encrypting tokens.enc during master key rotation (rolled back): {}",
                        err
                    ));
                }
            } else if std::env::var("SINGULARITY_ALLOW_LOCAL_KEYFILE_FALLBACK").as_deref()
                == Ok("1")
                || cfg!(test)
            {
                let encoded_key = encode_unix_sealed_master_key(&self.root_dir, &new_key)?;
                atomic_write(&key_path, &encoded_key)?;
                if let Err(err) = commit_reencrypted() {
                    let _ = std::fs::remove_file(&key_path);
                    return Err(format!(
                        "Failed re-encrypting tokens.enc during master key rotation (rolled back): {}",
                        err
                    ));
                }
            } else {
                return Err(
                    "OS keyring unavailable during master key rotation; refusing insecure fallback."
                        .into(),
                );
            }
        }

        if let Some(ref pre_bytes) = encoded_pre_update {
            if atomic_write(&pre_update_path, pre_bytes).is_err() {
                let _ = std::fs::remove_file(&pre_update_path);
            }
        }

        self.master_key.zeroize();
        self.master_key.copy_from_slice(&*new_key);
        Ok(())
    }

    /// Loads lightweight persisted download history from `%APPDATA%\.singularity\downloads_history.json`
    /// (with `.bak` fallback). Returns an empty vector if missing or corrupt.
    pub fn load_downloads_history(&self) -> Vec<singularity_core::DownloadRecord> {
        for path in [
            self.downloads_history_file_path(),
            self.root_dir.join("downloads_history.json.bak"),
        ] {
            if let Ok(raw) = std::fs::read(&path) {
                if let Ok(parsed) = serde_json::from_slice::<Vec<singularity_core::DownloadRecord>>(&raw) {
                    return parsed;
                }
            }
        }
        Vec::new()
    }

    /// Persists download history atomically to `downloads_history.json` (capped to the 500 most
    /// recent non-private entries to keep startup fast, storage lightweight, and private browsing zero-leak).
    pub fn save_downloads_history(
        &self,
        records: &[singularity_core::DownloadRecord],
    ) -> Result<(), String> {
        const MAX_PERSISTED_DOWNLOADS: usize = 500;
        let path = self.downloads_history_file_path();
        self.invalidate_atomic_file_write(&path);
        let filtered: Vec<&singularity_core::DownloadRecord> = records
            .iter()
            .filter(|r| !r.ephemeral_private)
            .collect();
        let slice = if filtered.len() > MAX_PERSISTED_DOWNLOADS {
            &filtered[filtered.len() - MAX_PERSISTED_DOWNLOADS..]
        } else {
            &filtered[..]
        };
        let bytes = serde_json::to_vec(slice)
            .map_err(|e| format!("Failed serializing downloads history: {}", e))?;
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
        const MAX_PERSISTED_DOWNLOADS: usize = 500;
        let filtered: Vec<&singularity_core::DownloadRecord> = records
            .iter()
            .filter(|r| !r.ephemeral_private)
            .collect();
        let slice = if filtered.len() > MAX_PERSISTED_DOWNLOADS {
            &filtered[filtered.len() - MAX_PERSISTED_DOWNLOADS..]
        } else {
            &filtered[..]
        };
        if let Ok(bytes) = serde_json::to_vec(slice) {
            self.schedule_atomic_file_write(self.downloads_history_file_path(), bytes, true);
        }
    }

    fn merge_disk_tokens_unlocked(&mut self) -> bool {
        let now_unix = unix_now() as i64;
        let mut disk_needs_rewrite = false;
        if let Ok(mut disk_tokens) =
            load_encrypted_tokens_unlocked(&self.root_dir, &self.master_key)
        {
            let mut id_to_idx: HashMap<String, usize> =
                HashMap::with_capacity(self.tokens.sessions.len());
            for (idx, rec) in self.tokens.sessions.iter().enumerate() {
                id_to_idx.insert(rec.id.clone(), idx);
            }
            for disk_rec in std::mem::take(&mut disk_tokens.sessions) {
                if disk_rec.kind == "cookie_session"
                    && (disk_rec.expires_unix.is_some_and(|exp| exp <= now_unix)
                        || is_transient_google_login_cookie(&disk_rec.domain, &disk_rec.token_name))
                {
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
        }
        disk_needs_rewrite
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
            let stale = rec.kind == "cookie_session"
                && (rec.expires_unix.is_some_and(|exp| exp <= now_unix)
                    || is_transient_google_login_cookie(&rec.domain, &rec.token_name));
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
        let disk_needs_rewrite = self.merge_disk_tokens_unlocked();
        let now_u64 = unix_now();
        let now_unix = now_u64 as i64;
        if record.kind == "cookie_session"
            && (record.expires_unix.is_some_and(|exp| exp <= now_unix)
                || is_transient_google_login_cookie(&record.domain, &record.token_name))
        {
            let id = record.id.clone();
            self.record_deleted_token_id(id.clone(), now_u64.max(record.updated_unix));
            let before = self.tokens.sessions.len();
            self.tokens.sessions.retain(|r| r.id != id);
            if self.tokens.sessions.len() != before || disk_needs_rewrite || had_pending {
                self.write_tokens_unlocked()?;
            }
            return Ok(());
        }
        let mut changed = false;
        if let Some(existing) = self.tokens.sessions.iter_mut().find(|r| r.id == record.id) {
            if record.updated_unix >= existing.updated_unix {
                let differs = existing.secret_value != record.secret_value
                    || existing.expires_unix != record.expires_unix
                    || existing.same_site != record.same_site
                    || existing.host_only != record.host_only
                    || existing.http_only != record.http_only
                    || existing.secure != record.secure
                    || existing.path != record.path
                    || existing.provider != record.provider
                    || existing.domain != record.domain
                    || existing.token_name != record.token_name
                    || existing.kind != record.kind
                    || record.updated_unix > existing.updated_unix;
                let id = record.id.clone();
                *existing = record;
                self.deleted_token_ids.remove(&id);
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
        let disk_needs_rewrite = self.merge_disk_tokens_unlocked();
        let now_u64 = unix_now();
        let now_unix = now_u64 as i64;
        let mut changed = self.prune_expired_or_transient_cookie_tokens_unlocked(now_u64);

        let mut drop_ids: HashSet<String> = HashSet::new();
        let mut valid_incoming: Vec<EncryptedAuthTokenRecord> = Vec::with_capacity(incoming.len());
        for rec in incoming {
            if rec.kind == "cookie_session"
                && (rec.expires_unix.is_some_and(|exp| exp <= now_unix)
                    || is_transient_google_login_cookie(&rec.domain, &rec.token_name))
            {
                let id = rec.id.clone();
                self.record_deleted_token_id(id.clone(), now_u64.max(rec.updated_unix));
                drop_ids.insert(id);
            } else {
                valid_incoming.push(rec);
            }
        }
        if !drop_ids.is_empty() {
            let before = self.tokens.sessions.len();
            self.tokens.sessions.retain(|r| !drop_ids.contains(&r.id));
            changed += before.saturating_sub(self.tokens.sessions.len());
        }

        let mut id_to_idx: HashMap<String, usize> =
            HashMap::with_capacity(self.tokens.sessions.len() + valid_incoming.len());
        for (idx, r) in self.tokens.sessions.iter().enumerate() {
            id_to_idx.insert(r.id.clone(), idx);
        }

        for rec in valid_incoming {
            if let Some(&idx) = id_to_idx.get(&rec.id) {
                let existing = &mut self.tokens.sessions[idx];
                if rec.updated_unix < existing.updated_unix {
                    continue;
                }
                if existing.secret_value != rec.secret_value
                    || existing.expires_unix != rec.expires_unix
                    || existing.same_site != rec.same_site
                    || existing.host_only != rec.host_only
                    || existing.http_only != rec.http_only
                    || existing.secure != rec.secure
                    || existing.path != rec.path
                    || existing.provider != rec.provider
                    || existing.domain != rec.domain
                    || existing.token_name != rec.token_name
                    || existing.kind != rec.kind
                    || rec.updated_unix > existing.updated_unix
                {
                    let id = rec.id.clone();
                    *existing = rec;
                    self.deleted_token_ids.remove(&id);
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
        let disk_needs_rewrite = self.merge_disk_tokens_unlocked();
        let now_u64 = unix_now();
        let now_unix = now_u64 as i64;
        let mut changed = self.prune_expired_or_transient_cookie_tokens_unlocked(now_u64);

        let filtered: Vec<EncryptedAuthTokenRecord> = live_cookies
            .into_iter()
            .filter(|rec| {
                !(rec.kind == "cookie_session"
                    && (rec.expires_unix.is_some_and(|exp| exp <= now_unix)
                        || is_transient_google_login_cookie(&rec.domain, &rec.token_name)))
            })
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

        let mut id_to_idx: HashMap<String, usize> =
            HashMap::with_capacity(self.tokens.sessions.len() + filtered.len());
        for (idx, r) in self.tokens.sessions.iter().enumerate() {
            id_to_idx.insert(r.id.clone(), idx);
        }

        for rec in filtered {
            if let Some(&idx) = id_to_idx.get(&rec.id) {
                let existing = &mut self.tokens.sessions[idx];
                if rec.updated_unix < existing.updated_unix {
                    continue;
                }
                if existing.secret_value != rec.secret_value
                    || existing.expires_unix != rec.expires_unix
                    || existing.same_site != rec.same_site
                    || existing.host_only != rec.host_only
                    || existing.http_only != rec.http_only
                    || existing.secure != rec.secure
                    || existing.path != rec.path
                    || existing.provider != rec.provider
                    || existing.domain != rec.domain
                    || existing.token_name != rec.token_name
                    || existing.kind != rec.kind
                    || rec.updated_unix > existing.updated_unix
                {
                    let id = rec.id.clone();
                    *existing = rec;
                    self.deleted_token_ids.remove(&id);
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
        let disk_needs_rewrite = self.merge_disk_tokens_unlocked();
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
        let _ = self.merge_disk_tokens_unlocked();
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

#[cfg(not(unix))]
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

#[cfg(not(unix))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockOwnerCheck {
    Matches,
    NotFound,
    ForeignOwner,
    TransientIoError,
}

#[cfg(not(unix))]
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

#[cfg(not(unix))]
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
#[cfg(not(unix))]
struct OwnedIntraProcessLock {
    state: std::sync::Arc<(Mutex<bool>, Condvar)>,
}

#[cfg(not(unix))]
impl OwnedIntraProcessLock {
    fn lock(lock_path: &Path) -> Self {
        static LOCK_MAP: OnceLock<Mutex<HashMap<PathBuf, std::sync::Arc<(Mutex<bool>, Condvar)>>>> =
            OnceLock::new();
        let key = normalize_lock_path_key(lock_path);
        let state = {
            let map_mutex = LOCK_MAP.get_or_init(|| Mutex::new(HashMap::new()));
            let mut map = map_mutex.lock().unwrap_or_else(|e| e.into_inner());
            std::sync::Arc::clone(
                map.entry(key)
                    .or_insert_with(|| std::sync::Arc::new((Mutex::new(false), Condvar::new()))),
            )
        };
        let mut held = state.0.lock().unwrap_or_else(|e| e.into_inner());
        while *held {
            held = state.1.wait(held).unwrap_or_else(|e| e.into_inner());
        }
        *held = true;
        drop(held);
        Self { state }
    }
}

#[cfg(not(unix))]
impl Drop for OwnedIntraProcessLock {
    fn drop(&mut self) {
        let mut held = self.state.0.lock().unwrap_or_else(|e| e.into_inner());
        *held = false;
        self.state.1.notify_one();
    }
}

#[cfg(not(unix))]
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

#[cfg(not(unix))]
fn is_lock_content_stale(raw: &str) -> bool {
    let (owner_pid, created_unix, _token) = parse_lock_file_metadata(raw);
    (owner_pid != 0 && !is_process_alive(owner_pid))
        || (created_unix != 0 && unix_now().saturating_sub(created_unix) > 30)
}

#[cfg(not(unix))]
struct InterProcessFileLock {
    path: PathBuf,
    owner_token: String,
    #[cfg(target_os = "windows")]
    handle: Option<std::fs::File>,
    // Dropped AFTER `Drop::drop` removes the on-disk lock file, guaranteeing no intra-process
    // waiter wakes until the `.lock` file has been fully cleaned up on disk.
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

        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let owner_token = format!("{}:{}", std::process::id(), hex::encode(nonce));
        let deadline = Instant::now() + Duration::from_secs(5);

        loop {
            let payload = format!("{}\n{}\n{}\n", std::process::id(), unix_now(), owner_token);

            #[cfg(target_os = "windows")]
            {
                use std::os::windows::fs::OpenOptionsExt;
                // Grant FILE_SHARE_READ only (no FILE_SHARE_WRITE, no FILE_SHARE_DELETE):
                // other processes may inspect the `pid:nonce` owner identity, while the Windows
                // kernel prevents any concurrent process from overwriting, renaming, or deleting
                // an actively held lock file.
                const FILE_SHARE_READ: u32 = 0x0000_0001;
                match std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .share_mode(FILE_SHARE_READ)
                    .open(lock_path)
                {
                    Ok(mut file) => {
                        if let Err(e) = file.write_all(payload.as_bytes()).and_then(|_| file.flush())
                        {
                            drop(file);
                            let _ = std::fs::remove_file(lock_path);
                            return Err(format!(
                                "Failed writing lock {}: {}",
                                lock_path.display(),
                                e
                            ));
                        }
                        return Ok(Self {
                            path: lock_path.to_path_buf(),
                            owner_token,
                            handle: Some(file),
                            _intra_guard: Some(intra_guard),
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e)
                        if matches!(e.raw_os_error(), Some(5) | Some(32))
                            || e.kind() == std::io::ErrorKind::PermissionDenied =>
                    {
                        if Instant::now() >= deadline {
                            return Err(format!(
                                "Timed out acquiring exclusive lock {} ({})",
                                lock_path.display(),
                                e
                            ));
                        }
                        std::thread::sleep(Duration::from_millis(4));
                        continue;
                    }
                    Err(e) => {
                        return Err(format!(
                            "Failed creating exclusive lock {}: {}",
                            lock_path.display(),
                            e
                        ));
                    }
                }
            }

            #[cfg(not(target_os = "windows"))]
            {
                if atomic_write_create_new(lock_path, payload.as_bytes())? {
                    return Ok(Self {
                        path: lock_path.to_path_buf(),
                        owner_token,
                        _intra_guard: Some(intra_guard),
                    });
                }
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
                // Re-verify expected stale owner identity right before attempting an atomic rename
                // to a unique quarantine path so we never remove a freshly acquired live lock.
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

#[cfg(not(unix))]
impl Drop for InterProcessFileLock {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        let _ = self.handle.take();

        // Never delete a lock file that no longer belongs to this exact `pid:nonce` owner.
        // Retry with bounded backoff (~500 ms total) so Windows Defender / transient NTFS
        // sharing violations never leave behind an orphaned `.lock` file owned by our live PID.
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
    for candidate in ["profile.json", "profile.json.bak"] {
        let path = root_dir.join(candidate);
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Ok(parsed) = serde_json::from_str::<UserProfile>(&raw) {
                return parsed;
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
    let cipher = XChaCha20Poly1305::new(Key::from_slice(master_key));
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let xnonce = XNonce::from_slice(&nonce_bytes);

    let mut plaintext = Zeroizing::new(Vec::with_capacity(64 + tokens.sessions.len() * 320));
    serde_json::to_writer(&mut *plaintext, tokens)
        .map_err(|e| format!("Token store serialization error: {}", e))?;

    let payload = Payload {
        msg: plaintext.as_slice(),
        aad: TOKENS_ENVELOPE_MAGIC.as_bytes(),
    };
    let ciphertext = cipher
        .encrypt(xnonce, payload)
        .map_err(|_| "XChaCha20-Poly1305 token encryption failed".to_string())?;
    drop(plaintext);

    let env = EncryptedTokensEnvelope {
        magic: TOKENS_ENVELOPE_MAGIC.to_string(),
        xnonce_base64: BASE64.encode(nonce_bytes),
        ciphertext_base64: BASE64.encode(&ciphertext),
    };
    let mut encoded = Vec::with_capacity(
        176usize.saturating_add(ciphertext.len().saturating_mul(4) / 3),
    );
    serde_json::to_writer(&mut encoded, &env)
        .map_err(|e| format!("Envelope serialization error: {}", e))?;
    Ok(encoded)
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
    std::fs::read(path)
        .map(|existing| existing.as_slice() == expected)
        .unwrap_or(false)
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
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Failed inspecting {}: {}", path.display(), e))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing non-regular tokens file at {}",
            path.display()
        ));
    }
    if meta.len() > MAX_TOKENS_ENVELOPE_BYTES {
        return Err("tokens.enc exceeds maximum allowed size".into());
    }
    let raw = std::fs::read(path).map_err(|e| e.to_string())?;
    let env: EncryptedTokensEnvelope =
        serde_json::from_slice(&raw).map_err(|_| "Invalid tokens.enc envelope".to_string())?;
    if env.magic != TOKENS_ENVELOPE_MAGIC {
        return Err("Unsupported tokens.enc magic header".into());
    }

    let mut nonce_buf = [0u8; 36];
    let nonce_len = if env.xnonce_base64.len() <= 44 {
        BASE64
            .decode_slice(&env.xnonce_base64, &mut nonce_buf)
            .map_err(|_| "Invalid nonce base64".to_string())?
    } else {
        return Err("Invalid XNonce length".to_string());
    };
    if nonce_len != 24 {
        return Err("Invalid XNonce length".to_string());
    }
    let nonce_arr: [u8; 24] = nonce_buf[..24]
        .try_into()
        .map_err(|_| "Invalid XNonce length".to_string())?;
    let ciphertext = BASE64
        .decode(&env.ciphertext_base64)
        .map_err(|_| "Invalid ciphertext base64".to_string())?;

    let cipher = XChaCha20Poly1305::new(Key::from_slice(master_key));
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce_arr),
                Payload {
                    msg: &ciphertext,
                    aad: env.magic.as_bytes(),
                },
            )
            .map_err(|_| "AEAD authentication failed for tokens.enc".to_string())?,
    );

    serde_json::from_slice::<RoamingTokensPlaintext>(&plaintext)
        .map_err(|_| "Malformed decrypted token payload".to_string())
}

fn load_encrypted_tokens_unlocked(
    root_dir: &Path,
    master_key: &[u8; 32],
) -> Result<RoamingTokensPlaintext, String> {
    let candidates = [
        root_dir.join("tokens.enc"),
        root_dir.join("tokens.enc.bak"),
        root_dir.join("tokens.pre-update.enc"),
    ];
    let mut saw_any = false;
    let mut first_err: Option<String> = None;
    for path in &candidates {
        if std::fs::symlink_metadata(path).is_err() {
            continue;
        }
        saw_any = true;
        match load_encrypted_tokens_from_path(path, master_key) {
            Ok(tokens) => return Ok(tokens),
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    if !saw_any {
        return Ok(RoamingTokensPlaintext::default());
    }
    Err(first_err.unwrap_or_else(|| "Failed to load encrypted tokens".to_string()))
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
    if !pre_path.is_file() {
        return;
    }
    // Load the master key before acquiring `.tokens.lock` so we never invert the lock order
    // (`MASTER_KEY_INIT_LOCK` -> `.keyring.lock` -> `.tokens.lock`) used by `rotate_master_key()`.
    // If a key rotation happens before `.tokens.lock` is acquired, AEAD decryption below fails
    // safely and `tokens.pre-update.enc` is preserved.
    let Ok(raw_key) = load_or_create_master_key(root_dir) else {
        return;
    };
    let master_key = Zeroizing::new(raw_key);
    let Ok(_lock) = InterProcessFileLock::acquire(&root_dir.join(".tokens.lock")) else {
        return;
    };
    if !pre_path.is_file() {
        return;
    }
    let primary_ok = root_dir.join("tokens.enc").is_file()
        && load_encrypted_tokens_from_path(&root_dir.join("tokens.enc"), &master_key).is_ok();
    let backup_ok = !primary_ok
        && root_dir.join("tokens.enc.bak").is_file()
        && load_encrypted_tokens_from_path(&root_dir.join("tokens.enc.bak"), &master_key).is_ok();
    if primary_ok || backup_ok {
        let _ = std::fs::remove_file(&pre_path);
    }
}

pub fn purge_stale_pre_update_tokens_backup() {
    purge_stale_pre_update_tokens_backup_at(&resolve_roaming_singularity_dir());
}

#[cfg(target_os = "windows")]
fn is_transient_windows_rename_error(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(e.raw_os_error(), Some(5) | Some(32))
}

fn rename_with_windows_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        const MAX_ATTEMPTS: u64 = 12;
        for attempt in 0..MAX_ATTEMPTS {
            match std::fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(e) if is_transient_windows_rename_error(&e) && attempt + 1 < MAX_ATTEMPTS => {
                    let delay_ms = (5 * (attempt + 1)).min(50);
                    std::thread::sleep(Duration::from_millis(delay_ms));
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::fs::rename(src, dst)
    }
}

/// Atomically writes `bytes` to `target` using an exclusive random temporary file created with
/// `0o600` permissions on Unix (preventing TOCTOU permission windows and concurrent temp collisions).
pub(crate) fn atomic_write(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| format!("Invalid atomic_write target path: {}", target.display()))?;
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let tmp = parent.join(format!(
        ".{}.{}.{}.tmp",
        file_name,
        std::process::id(),
        hex::encode(rnd)
    ));

    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?
        };
        #[cfg(not(unix))]
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;

        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed writing {}: {}", tmp.display(), e));
    }

    if let Err(e) = rename_with_windows_retry(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed committing {}: {}", target.display(), e));
    }
    Ok(())
}

/// Atomically creates `target` ONLY if it does not already exist.
/// Returns `Ok(true)` if created by this caller, or `Ok(false)` if another thread/process won the race.
fn atomic_write_create_new(target: &Path, bytes: &[u8]) -> Result<bool, String> {
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            format!(
                "Invalid atomic_write_create_new target path: {}",
                target.display()
            )
        })?;
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let tmp = parent.join(format!(
        ".{}.{}.{}.init.tmp",
        file_name,
        std::process::id(),
        hex::encode(rnd)
    ));

    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?
        };
        #[cfg(not(unix))]
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;

        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed writing {}: {}", tmp.display(), e));
    }

    match std::fs::hard_link(&tmp, target) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp);
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp);
            Ok(false)
        }
        Err(_) => {
            // Fallback for filesystems without hard-link support (e.g., FAT32/exFAT)
            let _ = std::fs::remove_file(&tmp);
            let open_res = {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(target)
                }
                #[cfg(not(unix))]
                {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(target)
                }
            };
            let mut f = match open_res {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
                Err(e) => return Err(format!("Failed creating {}: {}", target.display(), e)),
            };
            if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
                drop(f);
                let _ = std::fs::remove_file(target);
                return Err(format!("Failed creating {}: {}", target.display(), e));
            }
            Ok(true)
        }
    }
}

#[cfg(not(target_os = "windows"))]
#[derive(Serialize, Deserialize)]
struct UnixSealedMasterKey {
    magic: String,
    salt_b64: String,
    xnonce_b64: String,
    ciphertext_b64: String,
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


