//! `%APPDATA%\.singularity` (`Roaming\.singularity`) Encrypted User Profile & Session Token Vault.
//!
//! Creates and manages the `.singularity` directory in Windows `AppData\Roaming\.singularity`
//! (or `~/.singularity` on Unix):
//! - `master.dpapi` / `master.key` : 256-bit master key protected by Windows DPAPI (`CryptProtectData`)
//! - `tokens.enc`                  : XChaCha20-Poly1305 AEAD encrypted OAuth & session tokens
//!                                   (Google, Microsoft, GitHub, Discord, Twitch, Apple, etc.)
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

pub const ENABLED_EXTENSIONS_SUBDIR: &str = "extensions";
const TOKENS_ENVELOPE_MAGIC: &str = "SINGULARITY-ROAMING-TOKENS-V3-XCHACHA20-POLY1305";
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
    #[serde(default)]
    pub private_search_engine: Option<String>,
    #[serde(default = "default_startup_mode")]
    pub startup_mode: String,
    #[serde(default)]
    pub startup_custom_urls: Vec<String>,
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
    pub pinned_tab_urls: Vec<String>,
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
            private_search_engine: Some("ddg".to_string()),
            startup_mode: default_startup_mode(),
            startup_custom_urls: Vec::new(),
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
            pinned_tab_urls: Vec::new(),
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

        let _guard = MASTER_KEY_INIT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _key_lock = InterProcessFileLock::acquire(&self.root_dir.join(".keyring.lock"))?;
        let _tokens_lock = InterProcessFileLock::acquire(&self.root_dir.join(".tokens.lock"))?;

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

        let tokens_path = self.tokens_file_path();
        let tokens_bak_path = self.tokens_backup_file_path();
        let old_tokens_bytes = std::fs::read(&tokens_path).ok();

        let commit_reencrypted = || -> Result<(), String> {
            atomic_write(&tokens_path, &encoded_new)?;
            if let Err(bak_err) = atomic_write(&tokens_bak_path, &encoded_new) {
                if let Some(ref old_tok) = old_tokens_bytes {
                    let _ = atomic_write(&tokens_path, old_tok);
                }
                return Err(bak_err);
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
            if key_path.exists() {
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
    /// recent entries to keep startup fast and storage lightweight).
    pub fn save_downloads_history(
        &self,
        records: &[singularity_core::DownloadRecord],
    ) -> Result<(), String> {
        const MAX_PERSISTED_DOWNLOADS: usize = 500;
        let path = self.downloads_history_file_path();
        self.invalidate_atomic_file_write(&path);
        let slice = if records.len() > MAX_PERSISTED_DOWNLOADS {
            &records[records.len() - MAX_PERSISTED_DOWNLOADS..]
        } else {
            records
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
        let slice = if records.len() > MAX_PERSISTED_DOWNLOADS {
            &records[records.len() - MAX_PERSISTED_DOWNLOADS..]
        } else {
            records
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
                    .map_or(false, |&deleted_at| disk_rec.updated_unix <= deleted_at)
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
            .map_or(false, |&deleted_at| record.updated_unix < deleted_at)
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
        let _ = self.merge_disk_tokens_unlocked();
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
                .map_or(false, |&deleted_at| rec.updated_unix <= deleted_at)
            {
                self.deleted_token_ids.remove(&rec.id);
                let idx = self.tokens.sessions.len();
                let id = rec.id.clone();
                self.tokens.sessions.push(rec);
                id_to_idx.insert(id, idx);
                changed += 1;
            }
        }
        if changed > 0 || had_pending {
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
        let _ = self.merge_disk_tokens_unlocked();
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
                .map_or(false, |&deleted_at| rec.updated_unix <= deleted_at)
            {
                self.deleted_token_ids.remove(&rec.id);
                let idx = self.tokens.sessions.len();
                let id = rec.id.clone();
                self.tokens.sessions.push(rec);
                id_to_idx.insert(id, idx);
                changed += 1;
            }
        }

        if changed > 0 || had_pending {
            self.write_tokens_unlocked()?;
        }
        Ok(changed)
    }

    /// Removes all encrypted tokens matching a specific provider (e.g. `"Google"`, `"Microsoft"`),
    /// token ID, or `"ALL"` wildcard under `.tokens.lock`.
    pub fn remove_tokens_by_provider_or_id(&mut self, target: &str) -> Result<usize, String> {
        let had_pending = profile_persist_worker().invalidate_tokens_key(&self.root_dir);
        let _lock = InterProcessFileLock::acquire(&self.root_dir.join(".tokens.lock"))?;
        self.merge_disk_tokens_unlocked();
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
        if removed > 0 || had_pending {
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
        self.merge_disk_tokens_unlocked();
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

fn to_ascii_lowercase_cow(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(s.to_ascii_lowercase())
    } else {
        Cow::Borrowed(s)
    }
}

fn contains_ascii_ignore_case(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let nlen = needle_lower.len();
    if nlen == 0 {
        return true;
    }
    if haystack.len() < nlen {
        return false;
    }
    let first = needle_lower[0];
    let limit = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= limit {
        if haystack[i].to_ascii_lowercase() == first
            && haystack[i..i + nlen].eq_ignore_ascii_case(needle_lower)
        {
            return true;
        }
        i += 1;
    }
    false
}

fn domain_in_set(domain_no_leading_dot: &str, set: &HashSet<&'static str>) -> bool {
    let mut cur = domain_no_leading_dot;
    loop {
        if set.contains(cur) {
            return true;
        }
        match cur.find('.') {
            Some(dot) => cur = &cur[dot + 1..],
            None => return false,
        }
    }
}

fn matches_domain_or_sub(domain_no_leading_dot: &str, suffix: &str) -> bool {
    domain_no_leading_dot == suffix
        || (domain_no_leading_dot.len() > suffix.len()
            && domain_no_leading_dot.ends_with(suffix)
            && domain_no_leading_dot.as_bytes()[domain_no_leading_dot.len() - suffix.len() - 1]
                == b'.')
}

fn is_google_or_youtube_domain(d: &str) -> bool {
    static GOOGLE_DOMAINS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let set = GOOGLE_DOMAINS.get_or_init(|| {
        [
            "google.com",
            "google.fr",
            "google.be",
            "google.ch",
            "google.ca",
            "google.co.uk",
            "google.de",
            "google.es",
            "google.it",
            "google.nl",
            "google.jp",
            "google.co.jp",
            "google.com.au",
            "google.co.in",
            "google.com.br",
            "youtube.com",
            "youtu.be",
        ]
        .into_iter()
        .collect()
    });
    domain_in_set(d, set)
}

#[inline]
fn is_google_accounts_domain_norm(d: &str) -> bool {
    d == "accounts.google.com"
        || d.ends_with(".accounts.google.com")
        || d == "accounts.youtube.com"
        || d.ends_with(".accounts.youtube.com")
}

/// Returns `true` for Google / YouTube authentication hostnames whose cookies belong strictly to
/// Chromium's native SQLite cookie store and must never be scrubbed or overwritten externally.
pub fn is_google_accounts_domain(domain: &str) -> bool {
    let d = to_ascii_lowercase_cow(domain.trim().trim_start_matches('.'));
    is_google_accounts_domain_norm(&d)
}

/// Returns `true` for transient, rotating, or login-challenge Google/YouTube cookies that MUST
/// NEVER be captured into `tokens.enc` or re-injected into Chromium on startup (doing so creates
/// mismatches against live `.google.com` cookies and triggers `accounts.google.com/CookieMismatch`).
///
/// Persistent host-only `accounts.google.com` session cookies (`LSID`, `__Host-1PLSID`,
/// `__Host-3PLSID`, `ACCOUNT_CHOOSER`) are explicitly allowed ONLY when the normalized domain is
/// the exact host `"accounts.google.com"` (never `.accounts.google.com` or any other domain) so
/// encrypted Google sessions survive browser updates cleanly.
pub fn is_transient_google_login_cookie(domain: &str, cookie_name: &str) -> bool {
    let raw_lower = to_ascii_lowercase_cow(domain.trim());
    let d = raw_lower.trim_start_matches('.');
    let n = to_ascii_lowercase_cow(cookie_name.trim());
    if is_google_accounts_domain_norm(d) {
        if raw_lower.as_ref() == "accounts.google.com"
            && matches!(
                n.as_ref(),
                "lsid" | "__host-1plsid" | "__host-3plsid" | "account_chooser"
            )
        {
            return false;
        }
        return true;
    }
    if !is_google_or_youtube_domain(d) {
        return false;
    }
    matches!(
        n.as_ref(),
        "__host-gaps"
            | "gaps"
            | "galx"
            | "lsolh"
            | "checkcookie"
            | "osid"
            | "lsid"
            | "__host-1plsid"
            | "__host-3plsid"
            | "__secure-1psidts"
            | "__secure-3psidts"
            | "__secure-1psidcc"
            | "__secure-3psidcc"
            | "otz"
            | "account_chooser"
            | "smsv"
            | "nid"
            | "aec"
            | "socs"
    )
}

fn classify_auth_cookie_norm(d: &str, n: &str) -> Option<&'static str> {
    if is_google_or_youtube_domain(d) {
        const GOOGLE_AUTH: &[&str] = &[
            "sid",
            "hsid",
            "ssid",
            "apisid",
            "sapisid",
            "lsid",
            "__secure-1psid",
            "__secure-3psid",
            "__secure-1papisid",
            "__secure-3papisid",
            "__secure-1psidts",
            "__secure-3psidts",
            "__secure-1psidcc",
            "__secure-3psidcc",
            "__host-gaps",
            "__host-1plsid",
            "__host-3plsid",
            "account_chooser",
            "login_info",
            "smsv",
        ];
        if GOOGLE_AUTH.contains(&n) || n.contains("psid") || n.contains("oauth") {
            return Some("Google");
        }
    }

    let is_microsoft = matches_domain_or_sub(d, "live.com")
        || matches_domain_or_sub(d, "microsoft.com")
        || matches_domain_or_sub(d, "microsoftonline.com")
        || matches_domain_or_sub(d, "office.com")
        || matches_domain_or_sub(d, "outlook.com");
    if is_microsoft {
        const MS_AUTH: &[&str] = &[
            "estsauth",
            "estsauthpersistent",
            "estsauthlight",
            "wlssc",
            "mspauth",
            "mspprof",
            "mspok",
            "pplstate",
            "signinstatecookie",
            "oparams",
            "rpssecauth",
            "anon",
            "nap",
        ];
        if MS_AUTH.contains(&n) || n.contains("auth") || n.contains("token") {
            return Some("Microsoft");
        }
    }

    if matches_domain_or_sub(d, "github.com") {
        if matches!(
            n,
            "user_session" | "__host-user_session_same_site" | "logged_in" | "dotcom_user" | "_gh_sess"
        ) {
            return Some("GitHub");
        }
    }

    if matches_domain_or_sub(d, "discord.com") {
        if n.contains("token") || n == "__dcfduid" || n == "__sdcfduid" {
            return Some("Discord");
        }
    }

    if matches_domain_or_sub(d, "twitch.tv") {
        if matches!(n, "auth-token" | "persistent" | "login" | "twilight-user") {
            return Some("Twitch");
        }
    }

    if matches_domain_or_sub(d, "apple.com") || matches_domain_or_sub(d, "icloud.com") {
        if n.contains("myacinfo") || n.contains("webauth") || n == "dsid" {
            return Some("Apple");
        }
    }

    if matches_domain_or_sub(d, "x.com") || matches_domain_or_sub(d, "twitter.com") {
        if matches!(n, "auth_token" | "ct0" | "twid") {
            return Some("X / Twitter");
        }
    }

    if is_tiktok_domain(d) {
        const TIKTOK_AUTH: &[&str] = &[
            "sessionid",
            "sessionid_ss",
            "sid_tt",
            "uid_tt",
            "uid_tt_ss",
            "sid_guard",
            "sid_ucp_v1",
            "ssid_ucp_v1",
            "odin_tt",
            "cmpl_token",
            "tt_chain_token",
            "passport_auth_status",
            "passport_auth_status_ss",
        ];
        if TIKTOK_AUTH.contains(&n) {
            return Some("TikTok");
        }
    }

    // Generic OAuth / SSO / Session cookies on other sites
    if n.contains("access_token")
        || n.contains("refresh_token")
        || n.contains("id_token")
        || n.contains("auth_token")
        || n.contains("session_token")
        || n == "sessionid"
        || n == "connect.sid"
    {
        return Some("Session Web");
    }

    None
}

/// Classifies whether a browser cookie is an authentication/login session token (Google, Microsoft,
/// GitHub, Discord, Twitch, Apple, X, or OAuth/SSO session cookies) that should be encrypted in
/// `%APPDATA%\.singularity\tokens.enc`.
pub fn classify_auth_cookie(domain: &str, cookie_name: &str) -> Option<&'static str> {
    let d = to_ascii_lowercase_cow(domain.trim_start_matches('.'));
    let n = to_ascii_lowercase_cow(cookie_name);
    classify_auth_cookie_norm(&d, &n)
}

fn is_tiktok_domain(d: &str) -> bool {
    static TIKTOK_DOMAINS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let set = TIKTOK_DOMAINS.get_or_init(|| {
        [
            "tiktok.com",
            "tiktokv.com",
            "tiktokv.eu",
            "tiktokv.us",
            "tiktokw.us",
            "tiktokw.eu",
            "byteoversea.com",
            "bytedance.com",
            "byteimg.com",
            "bytescm.com",
            "tiktokcdn.com",
            "tiktokcdn-us.com",
            "tiktokcdn-eu.com",
            "tiktokcdn-in.com",
            "ttwstatic.com",
            "ttlivecdn.com",
            "tiktokstaticb.com",
            "ibytedtos.com",
            "ibyteimg.com",
            "muscdn.com",
            "musical.ly",
            "tiktokglobalshop.com",
        ]
        .into_iter()
        .collect()
    });
    domain_in_set(d, set)
}

/// Classification for selective cookie scrubbing: ONLY trackers, ad-network cookies, and
/// malicious/injected cookies are ever removed; 100% of login tokens, sessions, consent,
/// CSRF, anti-bot, and functional cookies are strictly preserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieThreatKind {
    Tracker,
    Advertising,
    Malicious,
}

fn is_protected_session_or_functional_cookie_norm(d: &str, n: &str) -> bool {
    if classify_auth_cookie_norm(d, n).is_some() {
        return true;
    }
    if n.starts_with("__host-") || n.starts_with("__secure-") {
        return true;
    }
    // Preserve ALL first-party TikTok anti-bot, feed, device & pixel-compat cookies on TikTok's own
    // domains (while still blocking 3rd-party `_ttp` ad pixel cookies on external websites).
    if is_tiktok_domain(d) {
        return true;
    }
    // Preserve ALL cookies on `accounts.google.com` and `accounts.youtube.com` unconditionally
    // so Google login/OAuth flows never lose challenge or CSRF state.
    if is_google_accounts_domain_norm(d) {
        return true;
    }
    static ESSENTIAL_COOKIES: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let essential = ESSENTIAL_COOKIES.get_or_init(|| {
        [
            // Google / YouTube consent, login-flow, security & playback state
            "socs",
            "consent",
            "aec",
            "nid",
            "otz",
            "gaps",
            "galx",
            "lsolh",
            "checkcookie",
            "osid",
            "sidcc",
            "1p_jar",
            "search_samesite",
            "google_abuse_exemption",
            "pref",
            "gps",
            "ysc",
            "visitor_info1_live",
            "visitor_privacy_metadata",
            "login_info",
            "ogp",
            "ogpc",
            "dv",
            "cgic",
            "stx_gp",
            // TikTok / anti-bot / Cloudflare / Akamai / DataDome / WAF / CSRF / standard web sessions
            "ttwid",
            "mstoken",
            "s_v_web_id",
            "tt_csrf_token",
            "passport_csrf_token",
            "passport_csrf_token_default",
            "passport_fe_beating_status",
            "tt_webid",
            "tt_webid_v2",
            "store-idc",
            "store-country-code",
            "tt-target-idc",
            "webapp_launch_mode",
            "ak_bmsc",
            "bm_sz",
            "_abck",
            "datadome",
            "px3",
            "_px3",
            "_pxvid",
            "cf_clearance",
            "__cf_bm",
            "_cfuvid",
            "cf_chl_2",
            "cf_chl_prog",
            "csrftoken",
            "csrf_token",
            "xsrf-token",
            "__requestverificationtoken",
            "phpsessid",
            "jsessionid",
            "aspsessionid",
            "asp.net_sessionid",
            "laravel_session",
            "_session_id",
            "session_id",
            "session",
            "sid",
            "remember_me",
            "c_user",
            "xs",
            "datr",
            "sb",
            "wd",
        ]
        .into_iter()
        .collect()
    });
    if essential.contains(n) {
        return true;
    }
    // Never protect unambiguous ad/analytics cookie prefixes even if they contain words like "session".
    if n.starts_with("_hj")
        || n.starts_with("_ga")
        || n.starts_with("_gid")
        || n.starts_with("_gcl_")
        || n.starts_with("_gac_")
        || n.starts_with("_fb")
        || n.starts_with("cto_")
        || n.starts_with("pbjs_")
        || n.starts_with("_pbjs_")
        || n.starts_with("__utm")
        || n.starts_with("_vwo_")
        || n.starts_with("_vis_opt_")
        || n.starts_with("ajs_")
        || n.starts_with("amcv")
    {
        return false;
    }
    n.contains("csrf")
        || n.contains("xsrf")
        || n.contains("session")
        || n.contains("sess")
        || n.contains("auth")
        || n.contains("token")
        || n.contains("jwt")
        || n.contains("login")
        || n.contains("logged")
        || n.contains("refresh")
        || n.contains("remember")
        || n.contains("identity")
        || n.contains("oauth")
        || n.contains("sso")
        || n.contains("vault")
        || n.contains("bearer")
        || n.contains("account")
        || n.contains("cred")
        || n.contains("member")
}

/// Returns `true` for cookies that are strictly protected (auth tokens, `__Host-`/`__Secure-`
/// security cookies, Google/YouTube consent & anti-abuse cookies, TikTok first-party session &
/// anti-bot cookies, Cloudflare/CSRF/session cookies) and must NEVER be deleted by selective cleanup.
pub fn is_protected_session_or_functional_cookie(domain: &str, cookie_name: &str) -> bool {
    let d = to_ascii_lowercase_cow(domain.trim_start_matches('.'));
    let n = to_ascii_lowercase_cow(cookie_name.trim());
    is_protected_session_or_functional_cookie_norm(&d, &n)
}

/// Classifies whether a cookie is strictly a tracker, advertising cookie, or malicious cookie
/// eligible for surgical deletion. Returns `None` for all legitimate session, login, consent,
/// and functional cookies.
pub fn classify_tracker_or_malicious_cookie(
    domain: &str,
    cookie_name: &str,
    cookie_value: &str,
) -> Option<CookieThreatKind> {
    // 1. Malicious / XSS-injected / cookie-bombing payloads (checked even before name allowlist
    //    except for pure auth tokens — an oversized >8 KiB or `<script>` payload is never valid).
    let val_bytes = cookie_value.as_bytes();
    let has_injection_payload = val_bytes.len() > 8192
        || contains_ascii_ignore_case(val_bytes, b"<script")
        || contains_ascii_ignore_case(val_bytes, b"</script")
        || contains_ascii_ignore_case(val_bytes, b"javascript:")
        || contains_ascii_ignore_case(val_bytes, b"vbscript:")
        || contains_ascii_ignore_case(val_bytes, b"onerror=")
        || contains_ascii_ignore_case(val_bytes, b"onload=")
        || contains_ascii_ignore_case(val_bytes, b"document.cookie");
    if has_injection_payload {
        return Some(CookieThreatKind::Malicious);
    }

    let d = to_ascii_lowercase_cow(domain.trim_start_matches('.'));
    let n = to_ascii_lowercase_cow(cookie_name.trim());

    static MALICIOUS_DOMAINS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let mal_set = MALICIOUS_DOMAINS.get_or_init(|| {
        [
            "coinhive.com",
            "coin-hive.com",
            "cryptoloot.pro",
            "jsecoin.com",
            "minero.cc",
            "webminepool.com",
            "propellerads.com",
            "popads.net",
            "popcash.net",
            "exoclick.com",
            "juicyads.com",
            "trafficjunky.net",
            "clickadu.com",
            "hilltopads.net",
            "adsterra.com",
            "acscdn.com",
            "pushame.com",
            "monetag.com",
            "onclickalgo.com",
            "onclkds.com",
            "pushwelcome.com",
            "notifpush.com",
        ]
        .into_iter()
        .collect()
    });
    if domain_in_set(&d, mal_set) {
        return Some(CookieThreatKind::Malicious);
    }

    // 2. Dedicated advertising network domains (never host user login accounts; checked BEFORE
    //    cookie-name protection so ad-network cookies named `*sess*`, `*token*`, or `__Secure-*`
    //    are still scrubbed).
    static AD_DOMAINS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let ad_dom_set = AD_DOMAINS.get_or_init(|| {
        [
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "adservice.google.com",
            "adservice.google.fr",
            "ads.google.com",
            "adnxs.com",
            "criteo.com",
            "criteo.net",
            "taboola.com",
            "outbrain.com",
            "pubmatic.com",
            "rubiconproject.com",
            "openx.net",
            "casalemedia.com",
            "advertising.com",
            "adsrvr.org",
            "amazon-adsystem.com",
            "sharethrough.com",
            "smartadserver.com",
            "bidswitch.net",
            "moatads.com",
            "doubleverify.com",
            "adsafeprotected.com",
            "indexww.com",
            "lijit.com",
            "yieldmo.com",
            "teads.tv",
            "33across.com",
            "mathtag.com",
            "turn.com",
            "adform.net",
            "adroll.com",
            "rtbhouse.com",
            "zemanta.com",
            "revcontent.com",
            "mgid.com",
            "ads-twitter.com",
            "ads.linkedin.com",
            "px.ads.linkedin.com",
            "bat.bing.com",
            "media.net",
            "sovrn.com",
            "gumgum.com",
            "triplelift.com",
            "spotxchange.com",
            "springserve.com",
            "lkqd.net",
            "adcolony.com",
            "applovin.com",
            "unityads.unity3d.com",
            "vungle.com",
            "ironsrc.com",
            "flurry.com",
        ]
        .into_iter()
        .collect()
    });
    if domain_in_set(&d, ad_dom_set) {
        return Some(CookieThreatKind::Advertising);
    }

    // 3. Dedicated analytics, behavioral tracking & data-broker domains (checked BEFORE
    //    cookie-name protection so tracker domains cannot evade scrubbing with `*sess*`/`*token*`).
    static TRACKER_DOMAINS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let trk_dom_set = TRACKER_DOMAINS.get_or_init(|| {
        [
            "google-analytics.com",
            "googletagmanager.com",
            "analytics.google.com",
            "facebook.net",
            "connect.facebook.net",
            "scorecardresearch.com",
            "quantserve.com",
            "hotjar.com",
            "mouseflow.com",
            "fullstory.com",
            "mixpanel.com",
            "segment.io",
            "segment.com",
            "amplitude.com",
            "clarity.ms",
            "demdex.net",
            "krxd.net",
            "bluekai.com",
            "rlcdn.com",
            "tapad.com",
            "exelator.com",
            "eyeota.net",
            "agkn.com",
            "crwdcntrl.net",
            "lotame.com",
            "omtrdc.net",
            "2o7.net",
            "everesttech.net",
            "newrelic.com",
            "nr-data.net",
            "bugsnag.com",
            "sentry-cdn.com",
            "branch.io",
            "adjust.com",
            "appsflyer.com",
            "kochava.com",
            "singular.net",
            "chartbeat.net",
            "parsely.com",
            "kissmetrics.com",
            "crazyegg.com",
            "luckyorange.com",
            "inspectlet.com",
            "heap.io",
            "heapanalytics.com",
            "pendo.io",
        ]
        .into_iter()
        .collect()
    });
    if domain_in_set(&d, trk_dom_set) {
        return Some(CookieThreatKind::Tracker);
    }

    // 4. Hard protection for all first-party auth tokens, sessions, consent, security & functional cookies.
    if is_protected_session_or_functional_cookie_norm(&d, &n) {
        return None;
    }

    // 5. Unambiguous first-party-injected advertising cookies (Meta Pixel, Google Ads, Criteo, Prebid, etc.).
    static AD_COOKIE_NAMES: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let ad_names = AD_COOKIE_NAMES.get_or_init(|| {
        [
            "_gcl_au",
            "_gcl_aw",
            "_gcl_dc",
            "_gcl_gb",
            "_gcl_gf",
            "_gcl_ha",
            "_fbp",
            "_fbc",
            "_uetvid",
            "_uetsid",
            "_ttp",
            "_tt_enable_cookie",
            "_pin_unauth",
            "_scid",
            "_sctr",
            "_rdt_uuid",
            "li_fat_id",
            "li_sugr",
            "_li_dcdm_c",
            "cto_bundle",
            "cto_bidid",
            "cto_tld_test",
            "_sharedid",
            "sharedid",
            "_pubcid",
            "anj",
            "uuid2",
            "tuuid",
            "tuuid_lu",
            "everest_g_v2",
            "ad-id",
            "ad-privacy",
            "ads_prefs",
            "taboola_select",
            "trc_cookie_storage",
            "outbrain_cid_fetch",
        ]
        .into_iter()
        .collect()
    });
    if ad_names.contains(n.as_ref())
        || n.starts_with("_gcl_")
        || n.starts_with("_gac_")
        || n.starts_with("pbjs_")
        || n.starts_with("_pbjs_")
        || n.starts_with("panoramaid")
        || n.starts_with("cto_")
    {
        return Some(CookieThreatKind::Advertising);
    }

    // 6. Unambiguous analytics / session-replay / behavioral tracker cookies.
    static TRACKER_COOKIE_NAMES: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let trk_names = TRACKER_COOKIE_NAMES.get_or_init(|| {
        [
            "_ga",
            "_gid",
            "_gat",
            "__utma",
            "__utmb",
            "__utmc",
            "__utmt",
            "__utmz",
            "__utmv",
            "_clck",
            "_clsk",
            "_hjid",
            "_hjfirstseen",
            "_hjabsolutesessioninprogress",
            "_hjincludedinpageviewsample",
            "_hjtldtest",
            "ajs_anonymous_id",
            "ajs_group_id",
            "hubspotutk",
            "__hstc",
            "__hssc",
            "__hssrc",
            "_mkto_trk",
            "optimizelyenduserid",
            "demdex",
            "dpm",
            "s_vi",
            "s_fid",
            "s_cc",
            "s_sq",
            "_ym_uid",
            "_ym_d",
            "_ym_isad",
            "_ym_visorc",
            "_cc_id",
            "_cc_aud",
            "_cc_cc",
            "_cc_dc",
            "lotame_domain_check",
            "personalization_id",
        ]
        .into_iter()
        .collect()
    });
    if trk_names.contains(n.as_ref())
        || n.starts_with("_ga_")
        || n.starts_with("_gat_")
        || n.starts_with("_hjsession")
        || n.starts_with("_vwo_uuid")
        || n.starts_with("_vis_opt_")
        || (n.starts_with("mp_") && n.ends_with("_mixpanel"))
        || n.starts_with("amplitude_id_")
        || n.starts_with("_sp_id.")
        || n.starts_with("_sp_ses.")
        || n.starts_with("amcv_")
        || n.starts_with("amcvs_")
    {
        return Some(CookieThreatKind::Tracker);
    }

    None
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
            let _ = std::fs::create_dir_all(parent);
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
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
            std::fs::create_dir_all(parent).map_err(|e| {
                format!("Failed creating lock directory {}: {}", parent.display(), e)
            })?;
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
    let mut encoded = Vec::with_capacity(160 + (ciphertext.len() * 4 / 3) + 16);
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

fn load_encrypted_tokens_from_path(
    path: &Path,
    master_key: &[u8; 32],
) -> Result<RoamingTokensPlaintext, String> {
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
        if !path.is_file() {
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
    let Ok(_lock) = InterProcessFileLock::acquire(&root_dir.join(".tokens.lock")) else {
        return;
    };
    if !pre_path.is_file() {
        return;
    }
    let Ok(raw_key) = load_or_create_master_key(root_dir) else {
        return;
    };
    let master_key = Zeroizing::new(raw_key);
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
fn atomic_write(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("singularity");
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
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("singularity");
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
            let direct = (|| -> std::io::Result<()> {
                #[cfg(unix)]
                let mut f = {
                    use std::os::unix::fs::OpenOptionsExt;
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(target)?
                };
                #[cfg(not(unix))]
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(target)?;
                f.write_all(bytes)?;
                f.sync_all()?;
                Ok(())
            })();
            match direct {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                Err(e) => Err(format!("Failed creating {}: {}", target.display(), e)),
            }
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

#[cfg(not(target_os = "windows"))]
fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    const BLOCK_LEN: usize = 64;
    let mut key_block = Zeroizing::new([0u8; BLOCK_LEN]);
    if key.len() > BLOCK_LEN {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_LEN]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_LEN]);
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad.as_ref());
    inner.update(data);
    let inner_arr: [u8; 32] = inner.finalize().into();
    let inner_hash = Zeroizing::new(inner_arr);

    let mut outer = Sha256::new();
    outer.update(opad.as_ref());
    outer.update(inner_hash.as_ref());
    let out: [u8; 32] = outer.finalize().into();
    Zeroizing::new(out)
}

/// RFC 5869 HKDF-SHA256 (Extract + 32-byte Expand).
#[cfg(not(target_os = "windows"))]
fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = hmac_sha256(salt, ikm);
    let mut expand_in = Zeroizing::new(Vec::with_capacity(info.len() + 1));
    expand_in.extend_from_slice(info);
    expand_in.push(1u8);
    hmac_sha256(prk.as_ref(), &expand_in)
}

#[cfg(not(target_os = "windows"))]
fn read_unix_kek_seed_file(seed_path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let meta = std::fs::symlink_metadata(seed_path)
        .map_err(|e| format!("Failed inspecting {}: {}", seed_path.display(), e))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("Refusing non-regular kek.seed at {}", seed_path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o077) != 0 {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            std::fs::set_permissions(seed_path, perms)
                .map_err(|e| format!("Failed tightening permissions on {}: {}", seed_path.display(), e))?;
        }
    }
    let bytes = Zeroizing::new(
        std::fs::read(seed_path)
            .map_err(|e| format!("Failed reading {}: {}", seed_path.display(), e))?,
    );
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| "Corrupted kek.seed length (expected 32 bytes)".to_string())?;
    Ok(Zeroizing::new(arr))
}

/// Loads (or atomically creates with `0o600` permissions when `create_if_missing` is `true`) the
/// random 256-bit local KEK seed persisted at `<root_dir>/kek.seed`.
#[cfg(not(target_os = "windows"))]
fn load_or_create_unix_kek_seed(
    root_dir: &Path,
    create_if_missing: bool,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let seed_path = root_dir.join("kek.seed");
    if seed_path.exists() || std::fs::symlink_metadata(&seed_path).is_ok() {
        return read_unix_kek_seed_file(&seed_path);
    }
    if !create_if_missing {
        return Err("Missing kek.seed required to unseal Unix master.key".into());
    }

    let mut fresh = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(fresh.as_mut());
    if !atomic_write_create_new(&seed_path, fresh.as_ref())? {
        return read_unix_kek_seed_file(&seed_path);
    }
    Ok(fresh)
}

/// Derives the Unix master-key wrapping KEK from the random `0o600` `kek.seed` secret combined
/// with per-envelope 256-bit `salt` and domain-separated `root_dir` via HKDF-SHA256 + Argon2id.
/// Never derives KEKs solely from world-readable machine/environment metadata.
#[cfg(not(target_os = "windows"))]
fn derive_unix_sealed_kek(
    salt: &[u8; 32],
    root_dir: &Path,
    create_seed: bool,
) -> Result<singularity_vault::DerivedVaultKey, String> {
    let seed = load_or_create_unix_kek_seed(root_dir, create_seed)?;
    let mut info = Vec::with_capacity(64 + root_dir.as_os_str().len());
    info.extend_from_slice(b"Singularity-Unix-MasterKey-KEK-v3:");
    info.extend_from_slice(root_dir.to_string_lossy().as_bytes());
    let hkdf_ikm = hkdf_sha256(salt, seed.as_ref(), &info);
    let kdf_cfg = singularity_vault::Argon2idConfig {
        memory_kib: 4_096,
        iterations: 2,
        parallelism: 1,
    };
    singularity_vault::DerivedVaultKey::derive_argon2id(hkdf_ikm.as_ref(), salt, kdf_cfg)
        .map_err(|e| format!("Failed deriving Unix master KEK via Argon2id: {}", e))
}

#[cfg(not(target_os = "windows"))]
fn unix_keyring_account_id(root_dir: &Path) -> String {
    let mut h = Sha256::new();
    h.update(root_dir.to_string_lossy().as_bytes());
    let digest = hex::encode(h.finalize());
    format!("roaming-master-{}", &digest[..16])
}

#[cfg(target_os = "macos")]
fn resolve_macos_security_bin() -> Option<&'static Path> {
    let p = Path::new("/usr/bin/security");
    p.is_file().then_some(p)
}

#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
fn resolve_unix_secret_tool_bin() -> Option<&'static Path> {
    const CANDIDATES: &[&str] = &["/usr/bin/secret-tool", "/usr/local/bin/secret-tool"];
    CANDIDATES.iter().map(Path::new).find(|p| p.is_file())
}

#[cfg(not(target_os = "windows"))]
fn try_load_unix_keyring_key(root_dir: &Path) -> Option<[u8; 32]> {
    let account = unix_keyring_account_id(root_dir);
    #[cfg(target_os = "macos")]
    let out = {
        let bin = resolve_macos_security_bin()?;
        std::process::Command::new(bin)
            .args([
                "find-generic-password",
                "-s",
                "singularity-browser",
                "-a",
                &account,
                "-w",
            ])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?
    };
    #[cfg(not(target_os = "macos"))]
    let out = {
        let bin = resolve_unix_secret_tool_bin()?;
        std::process::Command::new(bin)
            .args([
                "lookup",
                "service",
                "singularity-browser",
                "account",
                &account,
            ])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?
    };

    if !out.status.success() {
        return None;
    }
    let raw = Zeroizing::new(String::from_utf8(out.stdout).ok()?);
    let decoded = Zeroizing::new(BASE64.decode(raw.trim()).ok()?);
    decoded.as_slice().try_into().ok()
}

#[cfg(not(target_os = "windows"))]
fn try_store_unix_keyring_key(root_dir: &Path, master_key: &[u8; 32]) -> bool {
    let account = unix_keyring_account_id(root_dir);
    let encoded = Zeroizing::new(BASE64.encode(master_key));
    #[cfg(target_os = "macos")]
    {
        let Some(bin) = resolve_macos_security_bin() else {
            return false;
        };
        // Pass the secret exclusively via interactive stdin (`security -i`) so the master key
        // NEVER appears in argv / `ps` process listings.
        let Ok(mut child) = std::process::Command::new(bin)
            .arg("-i")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
        else {
            return false;
        };
        let cmd_line = Zeroizing::new(format!(
            "add-generic-password -U -s singularity-browser -a {} -w {}\n",
            account,
            encoded.as_str()
        ));
        if let Some(mut stdin) = child.stdin.take() {
            if stdin.write_all(cmd_line.as_bytes()).is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
        let Ok(out) = child.wait_with_output() else {
            return false;
        };
        let stderr_text = String::from_utf8_lossy(&out.stderr);
        out.status.success() && !stderr_text.contains("security:")
    }
    #[cfg(not(target_os = "macos"))]
    {
        let Some(bin) = resolve_unix_secret_tool_bin() else {
            return false;
        };
        let Ok(mut child) = std::process::Command::new(bin)
            .args([
                "store",
                "--label=Singularity Browser Roaming Master Key",
                "service",
                "singularity-browser",
                "account",
                &account,
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        else {
            return false;
        };
        if let Some(mut stdin) = child.stdin.take() {
            if stdin.write_all(encoded.as_bytes()).is_err() {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
        child.wait().is_ok_and(|s| s.success())
    }
}

static MASTER_KEY_INIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(target_os = "windows")]
fn read_dpapi_master_key(dpapi_path: &Path) -> Result<[u8; 32], String> {
    // Fail closed if existing master.dpapi cannot be read or unprotected — NEVER silently overwrite!
    let sealed = std::fs::read(dpapi_path)
        .map_err(|e| format!("Failed reading {}: {}", dpapi_path.display(), e))?;
    let unsealed = Zeroizing::new(dpapi_unprotect(&sealed)?);
    let arr: [u8; 32] = unsealed
        .as_slice()
        .try_into()
        .map_err(|_| "Corrupted master.dpapi key length".to_string())?;
    Ok(arr)
}

#[cfg(not(target_os = "windows"))]
fn read_unix_master_key(key_path: &Path, root_dir: &Path) -> Result<[u8; 32], String> {
    // Fail closed on existing key file — NEVER silently regenerate and destroy tokens.enc
    let meta = std::fs::symlink_metadata(key_path)
        .map_err(|e| format!("Failed inspecting {}: {}", key_path.display(), e))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("Refusing non-regular master.key at {}", key_path.display()));
    }
    let raw = Zeroizing::new(
        std::fs::read_to_string(key_path)
            .map_err(|e| format!("Failed reading {}: {}", key_path.display(), e))?,
    );
    if let Ok(sealed) = serde_json::from_str::<UnixSealedMasterKey>(raw.trim()) {
        if sealed.magic != UNIX_SEALED_KEY_MAGIC {
            return Err("Unsupported Unix master.key magic header".into());
        }
        let salt_vec = BASE64
            .decode(&sealed.salt_b64)
            .map_err(|_| "Invalid master.key salt".to_string())?;
        let nonce_vec = BASE64
            .decode(&sealed.xnonce_b64)
            .map_err(|_| "Invalid master.key nonce".to_string())?;
        let ct = BASE64
            .decode(&sealed.ciphertext_b64)
            .map_err(|_| "Invalid master.key ciphertext".to_string())?;
        let salt: [u8; 32] = salt_vec
            .try_into()
            .map_err(|_| "Invalid master.key salt length".to_string())?;
        let xnonce: [u8; 24] = nonce_vec
            .try_into()
            .map_err(|_| "Invalid master.key nonce length".to_string())?;
        let kek = derive_unix_sealed_kek(&salt, root_dir, false)?;
        let pt = Zeroizing::new(
            kek.decrypt_xchacha20_poly1305(&ct, &xnonce, UNIX_SEALED_KEY_MAGIC.as_bytes())
                .map_err(|_| "Failed to unseal Unix master.key".to_string())?,
        );
        let arr: [u8; 32] = pt
            .as_slice()
            .try_into()
            .map_err(|_| "Invalid unsealed master.key length".to_string())?;
        return Ok(arr);
    }

    // Legacy Base64 plaintext migration path (auto-re-seals to authenticated v3 Argon2id/HKDF envelope)
    let decoded = Zeroizing::new(
        BASE64
            .decode(raw.trim())
            .map_err(|_| "Corrupted master.key file".to_string())?,
    );
    let arr: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| "Invalid legacy master.key length".to_string())?;
    save_unix_sealed_master_key(key_path, root_dir, &arr)
        .map_err(|e| format!("Failed migrating legacy plaintext master.key to sealed v3 envelope: {}", e))?;
    Ok(arr)
}

#[cfg(target_os = "windows")]
fn collect_windows_dynamic_entropy(out: &mut Vec<u8>) {
    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        fn QueryPerformanceCounter(lp_performance_count: *mut i64) -> i32;
    }

    let mut qpc: i64 = 0;
    if unsafe { QueryPerformanceCounter(&mut qpc) } != 0 {
        out.extend_from_slice(&qpc.to_le_bytes());
    }
    qpc.zeroize();

    let mut mem = MemoryStatusEx {
        dw_length: core::mem::size_of::<MemoryStatusEx>() as u32,
        dw_memory_load: 0,
        ull_total_phys: 0,
        ull_avail_phys: 0,
        ull_total_page_file: 0,
        ull_avail_page_file: 0,
        ull_total_virtual: 0,
        ull_avail_virtual: 0,
        ull_avail_extended_virtual: 0,
    };
    if unsafe { GlobalMemoryStatusEx(&mut mem) } != 0 {
        out.extend_from_slice(&mem.dw_memory_load.to_le_bytes());
        out.extend_from_slice(&mem.ull_total_phys.to_le_bytes());
        out.extend_from_slice(&mem.ull_avail_phys.to_le_bytes());
        out.extend_from_slice(&mem.ull_total_page_file.to_le_bytes());
        out.extend_from_slice(&mem.ull_avail_page_file.to_le_bytes());
        out.extend_from_slice(&mem.ull_total_virtual.to_le_bytes());
        out.extend_from_slice(&mem.ull_avail_virtual.to_le_bytes());
    }
    mem.dw_memory_load.zeroize();
    mem.ull_total_phys.zeroize();
    mem.ull_avail_phys.zeroize();
    mem.ull_total_page_file.zeroize();
    mem.ull_avail_page_file.zeroize();
    mem.ull_total_virtual.zeroize();
    mem.ull_avail_virtual.zeroize();
    mem.ull_avail_extended_virtual.zeroize();
}

fn sample_dir_entropy_bounded(
    dir: &Path,
    hasher: &mut Sha256,
    max_entries: usize,
    deadline: Instant,
) -> u32 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut count: u32 = 0;
    for ent in entries.take(max_entries) {
        if Instant::now() >= deadline {
            break;
        }
        if let Ok(entry) = ent {
            count = count.saturating_add(1);
            let name = entry.file_name();
            let lossy = name.to_string_lossy();
            hasher.update((lossy.len() as u32).to_le_bytes());
            hasher.update(lossy.as_bytes());
        }
    }
    count
}

/// Derives a fresh 256-bit roaming master key using a hybrid RFC 5869 `HKDF-SHA256` construction
/// combining:
/// - **256 bits of `OsRng`** (`BCryptGenRandom` on Windows / OS hardware CSPRNG) as IKM, and
/// - A dynamic installation-time entropy salt containing a fresh 128-bit `OsRng` nonce, exact
///   nanosecond `SystemTime::now()`, high-precision `Instant::now()` elapsed nanoseconds + atomic
///   sequence counter, Windows `QueryPerformanceCounter` & `GlobalMemoryStatusEx` (free/total
///   physical RAM and pagefile), `std::process::id()`, stack ASLR address, and fast bounded
///   directory entry sampling of `%LOCALAPPDATA%` / `%TEMP%`.
///
/// Never replaces `OsRng` with weak metrics alone; every intermediate buffer is zeroized on drop.
pub fn derive_hybrid_dynamic_master_key() -> Zeroizing<[u8; 32]> {
    static START_INSTANT: OnceLock<Instant> = OnceLock::new();
    static KEY_DERIVE_COUNTER: AtomicU64 = AtomicU64::new(0);

    let mut os_ikm = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(os_ikm.as_mut());

    let mut os_salt_nonce = Zeroizing::new([0u8; 16]);
    OsRng.fill_bytes(os_salt_nonce.as_mut());

    let mut dynamic_entropy = Zeroizing::new(Vec::with_capacity(256));
    dynamic_entropy.extend_from_slice(os_salt_nonce.as_ref());

    let wall_nanos: u128 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    dynamic_entropy.extend_from_slice(&wall_nanos.to_le_bytes());

    let mono_nanos: u128 = START_INSTANT.get_or_init(Instant::now).elapsed().as_nanos();
    dynamic_entropy.extend_from_slice(&mono_nanos.to_le_bytes());

    let seq: u64 = KEY_DERIVE_COUNTER.fetch_add(1, Ordering::Relaxed);
    dynamic_entropy.extend_from_slice(&seq.to_le_bytes());

    dynamic_entropy.extend_from_slice(&std::process::id().to_le_bytes());

    let stack_probe: u8 = 0;
    let stack_addr: u64 = (&stack_probe as *const u8 as usize) as u64;
    dynamic_entropy.extend_from_slice(&stack_addr.to_le_bytes());

    #[cfg(target_os = "windows")]
    collect_windows_dynamic_entropy(&mut dynamic_entropy);

    // Bounded non-blocking directory sampling (max 128 entries/dir, 10ms total budget).
    let deadline = Instant::now() + Duration::from_millis(10);
    let mut dir_hasher = Sha256::new();
    #[cfg(target_os = "windows")]
    let sample_dirs: [Option<PathBuf>; 2] = [
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
        std::env::var_os("TEMP")
            .or_else(|| std::env::var_os("TMP"))
            .map(PathBuf::from)
            .or_else(|| Some(std::env::temp_dir())),
    ];
    #[cfg(not(target_os = "windows"))]
    let sample_dirs: [Option<PathBuf>; 2] = [
        std::env::var_os("XDG_DATA_HOME")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from),
        Some(std::env::temp_dir()),
    ];
    for maybe_dir in sample_dirs.into_iter().flatten() {
        let count = sample_dir_entropy_bounded(&maybe_dir, &mut dir_hasher, 128, deadline);
        dynamic_entropy.extend_from_slice(&count.to_le_bytes());
    }
    let dir_digest_arr: [u8; 32] = dir_hasher.finalize().into();
    let dir_digest = Zeroizing::new(dir_digest_arr);
    dynamic_entropy.extend_from_slice(dir_digest.as_ref());

    let mut derived = Zeroizing::new([0u8; 32]);
    singularity_vault::hkdf_sha256(
        dynamic_entropy.as_ref(),
        os_ikm.as_ref(),
        b"Singularity-Roaming-Hybrid-MasterKey-v4",
        derived.as_mut(),
    )
    .expect("32-byte HKDF-SHA256 output is always within RFC 5869 bounds");
    derived
}

fn load_or_create_master_key(root_dir: &Path) -> Result<[u8; 32], String> {
    // Lock-free fast path on Windows: once `master.dpapi` is atomically committed on disk, it is
    // immutable; unseal via DPAPI outside `MASTER_KEY_INIT_LOCK` and `.keyring.lock`.
    // Any read/unseal failure falls through to the serialized fail-closed path below.
    #[cfg(target_os = "windows")]
    {
        let dpapi_path = root_dir.join("master.dpapi");
        if dpapi_path.is_file() {
            if let Ok(key) = read_dpapi_master_key(&dpapi_path) {
                return Ok(key);
            }
        }
    }

    let _guard = MASTER_KEY_INIT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _file_lock = InterProcessFileLock::acquire(&root_dir.join(".keyring.lock"))?;
    let tokens_exist = root_dir.join("tokens.enc").exists()
        || root_dir.join("tokens.enc.bak").exists()
        || root_dir.join("tokens.pre-update.enc").exists();

    #[cfg(target_os = "windows")]
    {
        let dpapi_path = root_dir.join("master.dpapi");
        if dpapi_path.exists() {
            return read_dpapi_master_key(&dpapi_path);
        }
        if tokens_exist {
            return Err(
                "Refusing to regenerate master.dpapi while encrypted tokens.enc already exists."
                    .into(),
            );
        }

        let fresh_key = derive_hybrid_dynamic_master_key();
        let sealed = dpapi_protect(fresh_key.as_ref())?;
        if !atomic_write_create_new(&dpapi_path, &sealed)? {
            return read_dpapi_master_key(&dpapi_path);
        }
        return Ok(*fresh_key);
    }

    #[cfg(not(target_os = "windows"))]
    {
        let key_path = root_dir.join("master.key");
        if !key_path.exists() {
            if let Some(keyring_key) = try_load_unix_keyring_key(root_dir) {
                return Ok(keyring_key);
            }
            if tokens_exist {
                return Err(
                    "OS keyring unavailable or locked while encrypted tokens.enc already exists; refusing to generate a replacement master key."
                        .into(),
                );
            }
        }
        if key_path.exists() {
            return read_unix_master_key(&key_path, root_dir);
        }

        let fresh_key = derive_hybrid_dynamic_master_key();
        // Prefer OS keyring (GNOME Keyring / KWallet via verified absolute secret-tool path or
        // macOS Keychain via /usr/bin/security -i stdin); fail closed without keyring unless
        // explicitly opted in for headless environments.
        if try_store_unix_keyring_key(root_dir, &fresh_key) {
            return Ok(*fresh_key);
        }
        if std::env::var("SINGULARITY_ALLOW_LOCAL_KEYFILE_FALLBACK").as_deref() != Ok("1")
            && !cfg!(test)
        {
            return Err(
                "OS keyring unavailable; refusing insecure co-located kek.seed/master.key fallback (set SINGULARITY_ALLOW_LOCAL_KEYFILE_FALLBACK=1 only for headless environments)."
                    .into(),
            );
        }
        let encoded = encode_unix_sealed_master_key(root_dir, &fresh_key)?;
        if !atomic_write_create_new(&key_path, &encoded)? {
            return read_unix_master_key(&key_path, root_dir);
        }
        Ok(*fresh_key)
    }
}

#[cfg(not(target_os = "windows"))]
fn encode_unix_sealed_master_key(
    root_dir: &Path,
    master_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; 32];
    let mut xnonce = [0u8; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut xnonce);
    let kek = derive_unix_sealed_kek(&salt, root_dir, true)?;
    let ct = kek
        .encrypt_xchacha20_poly1305(
            master_key.as_ref(),
            &xnonce,
            UNIX_SEALED_KEY_MAGIC.as_bytes(),
        )
        .map_err(|_| "Failed to seal Unix master.key".to_string())?;
    let env = UnixSealedMasterKey {
        magic: UNIX_SEALED_KEY_MAGIC.to_string(),
        salt_b64: BASE64.encode(salt),
        xnonce_b64: BASE64.encode(xnonce),
        ciphertext_b64: BASE64.encode(ct),
    };
    serde_json::to_vec_pretty(&env).map_err(|e| format!("Failed serializing master.key: {}", e))
}

#[cfg(not(target_os = "windows"))]
fn save_unix_sealed_master_key(
    key_path: &Path,
    root_dir: &Path,
    master_key: &[u8; 32],
) -> Result<(), String> {
    let encoded = encode_unix_sealed_master_key(root_dir, master_key)?;
    atomic_write(key_path, &encoded)
}

#[cfg(target_os = "windows")]
const DPAPI_ENTROPY: &[u8] = b"Singularity-Roaming-DPAPI-Entropy-v3";

#[cfg(target_os = "windows")]
#[repr(C)]
struct CryptoApiBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[cfg(target_os = "windows")]
#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        p_data_in: *const CryptoApiBlob,
        sz_data_descr: *const u16,
        p_optional_entropy: *const CryptoApiBlob,
        pv_reserved: *mut core::ffi::c_void,
        p_prompt_struct: *mut core::ffi::c_void,
        dw_flags: u32,
        p_data_out: *mut CryptoApiBlob,
    ) -> i32;

    fn CryptUnprotectData(
        p_data_in: *const CryptoApiBlob,
        ppsz_data_descr: *mut *mut u16,
        p_optional_entropy: *const CryptoApiBlob,
        pv_reserved: *mut core::ffi::c_void,
        p_prompt_struct: *mut core::ffi::c_void,
        dw_flags: u32,
        p_data_out: *mut CryptoApiBlob,
    ) -> i32;
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
}

#[cfg(target_os = "windows")]
fn dpapi_protect(secret: &[u8]) -> Result<Vec<u8>, String> {
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    // `CryptProtectData` treats `pDataIn` and `pOptionalEntropy` strictly as read-only inputs;
    // passing pointers directly avoids extra heap copies of secret key material.
    let data_in = CryptoApiBlob {
        cb_data: secret.len() as u32,
        pb_data: secret.as_ptr() as *mut u8,
    };
    let entropy = CryptoApiBlob {
        cb_data: DPAPI_ENTROPY.len() as u32,
        pb_data: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut data_out = CryptoApiBlob {
        cb_data: 0,
        pb_data: core::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &data_in,
            core::ptr::null(),
            &entropy,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };

    if ok == 0 || data_out.pb_data.is_null() {
        return Err("Windows DPAPI CryptProtectData failed".into());
    }

    let out_slice =
        unsafe { core::slice::from_raw_parts(data_out.pb_data, data_out.cb_data as usize) };
    let result = out_slice.to_vec();
    unsafe {
        LocalFree(data_out.pb_data as *mut core::ffi::c_void);
    }
    Ok(result)
}

#[cfg(target_os = "windows")]
fn dpapi_unprotect(sealed: &[u8]) -> Result<Vec<u8>, String> {
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    let data_in = CryptoApiBlob {
        cb_data: sealed.len() as u32,
        pb_data: sealed.as_ptr() as *mut u8,
    };
    let entropy = CryptoApiBlob {
        cb_data: DPAPI_ENTROPY.len() as u32,
        pb_data: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut data_out = CryptoApiBlob {
        cb_data: 0,
        pb_data: core::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &data_in,
            core::ptr::null_mut(),
            &entropy,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };

    if ok == 0 || data_out.pb_data.is_null() {
        return Err("Windows DPAPI CryptUnprotectData failed".into());
    }

    let out_slice =
        unsafe { core::slice::from_raw_parts_mut(data_out.pb_data, data_out.cb_data as usize) };
    let result = out_slice.to_vec();
    // Volatile zeroize prevents compiler dead-store elimination before LocalFree
    out_slice.zeroize();
    unsafe {
        LocalFree(data_out.pb_data as *mut core::ffi::c_void);
    }
    Ok(result)
}

enum PendingFileWrite {
    AtomicBytes { bytes: Vec<u8>, write_backup: bool },
    CustomSave(Box<dyn FnOnce() + Send>),
}

struct PersistQueueState {
    /// Per-`(root_dir, window_id)` dirty profile snapshots so concurrent saves from multiple
    /// windows or during active disk I/O are never overwritten or dropped.
    dirty: HashMap<(PathBuf, String), (UserProfile, WindowGeometry, u64)>,
    /// Per-`root_dir` coalesced `settings.toml` payloads.
    dirty_settings: HashMap<PathBuf, (String, u64)>,
    /// Per-`root_dir` coalesced encrypted `tokens.enc` payloads (encrypted off-lock on worker).
    dirty_tokens: HashMap<PathBuf, (RoamingTokensPlaintext, Zeroizing<[u8; 32]>, u64)>,
    /// Per-`PathBuf` coalesced generic atomic file writes / custom store snapshots.
    dirty_files: HashMap<PathBuf, (PendingFileWrite, u64)>,
    /// Keys currently drained by the worker thread and actively being persisted off-lock.
    in_flight_profiles: HashSet<(PathBuf, String)>,
    in_flight_settings: HashSet<PathBuf>,
    in_flight_tokens: HashSet<PathBuf>,
    in_flight_files: HashSet<PathBuf>,
    /// Cached `(sha256(profile_json), geometry, has_backup)` per `(root_dir, window_id)` so
    /// unchanged snapshots skip redundant disk I/O while synchronous writes/deletes can
    /// invalidate cached entries atomically under `state`.
    last_written_state_by_key: HashMap<(PathBuf, String), ([u8; 32], WindowGeometry, bool)>,
    /// Separate cached `(sha256(window_session_view), has_backup)` per `(root_dir, window_id)` so
    /// edits to `history`, `theme_id`, `bookmarks`, etc. do NOT rewrite + fsync `sessions/<wid>.json`.
    last_written_session_state_by_key: HashMap<(PathBuf, String), ([u8; 32], bool)>,
    /// Monotonic invalidation generations so an in-flight worker write started before a
    /// synchronous barrier never commits stale data or repopulates a stale digest cache entry.
    profile_invalidation_gen_by_key: HashMap<(PathBuf, String), u64>,
    profile_invalidation_gen_by_root: HashMap<PathBuf, u64>,
    settings_invalidation_gen: HashMap<PathBuf, u64>,
    tokens_invalidation_gen: HashMap<PathBuf, u64>,
    file_invalidation_gen: HashMap<PathBuf, u64>,
    in_flight: usize,
    flush_requested: bool,
    generation: u64,
    flushed_generation: u64,
}

impl PersistQueueState {
    fn is_queues_empty(&self) -> bool {
        self.dirty.is_empty()
            && self.dirty_settings.is_empty()
            && self.dirty_tokens.is_empty()
            && self.dirty_files.is_empty()
    }
}

fn sort_and_filter_persist_batch(
    mut batch: Vec<(PathBuf, String, UserProfile, WindowGeometry, u64)>,
    last_written_gen_by_key: &HashMap<(PathBuf, String), u64>,
) -> Vec<(PathBuf, String, UserProfile, WindowGeometry, u64)> {
    batch.sort_by_key(|entry| entry.4);
    if last_written_gen_by_key.is_empty() {
        return batch;
    }
    batch
        .into_iter()
        .filter(|(root_dir, window_id, _, _, gen_id)| {
            last_written_gen_by_key
                .get(&(root_dir.clone(), window_id.clone()))
                .map_or(true, |&prev| *gen_id > prev)
        })
        .collect()
}

struct ProfilePersistWorker {
    state: Mutex<PersistQueueState>,
    wake_cond: Condvar,
    done_cond: Condvar,
}

impl ProfilePersistWorker {
    fn spawn() -> &'static Self {
        static INSTANCE: OnceLock<ProfilePersistWorker> = OnceLock::new();
        INSTANCE.get_or_init(|| {
            let worker = ProfilePersistWorker {
                state: Mutex::new(PersistQueueState {
                    dirty: HashMap::new(),
                    dirty_settings: HashMap::new(),
                    dirty_tokens: HashMap::new(),
                    dirty_files: HashMap::new(),
                    in_flight_profiles: HashSet::new(),
                    in_flight_settings: HashSet::new(),
                    in_flight_tokens: HashSet::new(),
                    in_flight_files: HashSet::new(),
                    last_written_state_by_key: HashMap::new(),
                    last_written_session_state_by_key: HashMap::new(),
                    profile_invalidation_gen_by_key: HashMap::new(),
                    profile_invalidation_gen_by_root: HashMap::new(),
                    settings_invalidation_gen: HashMap::new(),
                    tokens_invalidation_gen: HashMap::new(),
                    file_invalidation_gen: HashMap::new(),
                    in_flight: 0,
                    flush_requested: false,
                    generation: 0,
                    flushed_generation: 0,
                }),
                wake_cond: Condvar::new(),
                done_cond: Condvar::new(),
            };
            let _ = std::thread::Builder::new()
                .name("singularity-io-persist".into())
                .spawn(|| {
                    // Wait until OnceLock initialization completes, then loop forever draining
                    // dirty snapshots until convergence so concurrent writes are never lost.
                    let w = profile_persist_worker();
                    let mut last_backup_at = Instant::now()
                        .checked_sub(Duration::from_secs(60))
                        .unwrap_or_else(Instant::now);
                    let mut last_written_gen_by_key: HashMap<(PathBuf, String), u64> =
                        HashMap::new();
                    loop {
                        let (
                            batch,
                            settings_batch,
                            tokens_batch,
                            files_batch,
                            batch_max_gen,
                            force_bak,
                        ) = {
                            let mut st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                            loop {
                                while st.is_queues_empty() {
                                    if st.in_flight == 0 && st.generation > st.flushed_generation {
                                        st.flushed_generation = st.generation;
                                        w.done_cond.notify_all();
                                    }
                                    if st.flush_requested {
                                        st.flush_requested = false;
                                        if st.generation > st.flushed_generation {
                                            st.flushed_generation = st.generation;
                                        }
                                        w.done_cond.notify_all();
                                    }
                                    st = w.wake_cond.wait(st).unwrap_or_else(|e| e.into_inner());
                                }
                                // Brief 220ms coalescing window so rapid tab switches / title ticks
                                // collapse per `(root_dir, window_id)` instead of hammering disk I/O.
                                if !st.flush_requested {
                                    let (guard, _) = w
                                        .wake_cond
                                        .wait_timeout(st, Duration::from_millis(220))
                                        .unwrap_or_else(|e| e.into_inner());
                                    st = guard;
                                }
                                // A synchronous barrier may have cancelled and emptied all queues
                                // during the coalescing window; loop back to advance
                                // flushed_generation and sleep cleanly.
                                if st.is_queues_empty() {
                                    continue;
                                }
                                break;
                            }
                            let batch: Vec<(PathBuf, String, UserProfile, WindowGeometry, u64)> =
                                st.dirty
                                    .drain()
                                    .map(|((root_dir, window_id), (profile, geometry, gen_id))| {
                                        (root_dir, window_id, profile, geometry, gen_id)
                                    })
                                    .collect();
                            for (root_dir, window_id, _, _, _) in &batch {
                                st.in_flight_profiles
                                    .insert((root_dir.clone(), window_id.clone()));
                            }
                            let settings_batch: Vec<(PathBuf, String, u64)> = st
                                .dirty_settings
                                .drain()
                                .map(|(root_dir, (toml, gen_id))| (root_dir, toml, gen_id))
                                .collect();
                            for (root_dir, _, _) in &settings_batch {
                                st.in_flight_settings.insert(root_dir.clone());
                            }
                            let tokens_batch: Vec<(
                                PathBuf,
                                RoamingTokensPlaintext,
                                Zeroizing<[u8; 32]>,
                                u64,
                            )> = st
                                .dirty_tokens
                                .drain()
                                .map(|(root_dir, (tokens, key, gen_id))| {
                                    (root_dir, tokens, key, gen_id)
                                })
                                .collect();
                            for (root_dir, _, _, _) in &tokens_batch {
                                st.in_flight_tokens.insert(root_dir.clone());
                            }
                            let files_batch: Vec<(PathBuf, PendingFileWrite, u64)> = st
                                .dirty_files
                                .drain()
                                .map(|(path, (payload, gen_id))| (path, payload, gen_id))
                                .collect();
                            for (path, _, _) in &files_batch {
                                st.in_flight_files.insert(path.clone());
                            }

                            let max_profile_gen = batch.iter().map(|e| e.4).max().unwrap_or(0);
                            let max_settings_gen =
                                settings_batch.iter().map(|e| e.2).max().unwrap_or(0);
                            let max_tokens_gen =
                                tokens_batch.iter().map(|e| e.3).max().unwrap_or(0);
                            let max_files_gen =
                                files_batch.iter().map(|e| e.2).max().unwrap_or(0);
                            let batch_max_gen = max_profile_gen
                                .max(max_settings_gen)
                                .max(max_tokens_gen)
                                .max(max_files_gen)
                                .max(st.flushed_generation);
                            let force_bak = st.flush_requested;
                            let total_items = batch.len()
                                + settings_batch.len()
                                + tokens_batch.len()
                                + files_batch.len();
                            st.in_flight += total_items;
                            (
                                batch,
                                settings_batch,
                                tokens_batch,
                                files_batch,
                                batch_max_gen,
                                force_bak,
                            )
                        };

                        let batch_len = batch.len()
                            + settings_batch.len()
                            + tokens_batch.len()
                            + files_batch.len();
                        let ordered_batch =
                            sort_and_filter_persist_batch(batch, &last_written_gen_by_key);
                        let mut wrote_backup = false;
                        for (root_dir, window_id, profile, geometry, gen_id) in ordered_batch {
                            let write_backup =
                                force_bak || last_backup_at.elapsed() >= Duration::from_secs(30);
                            let key = (root_dir.clone(), window_id.clone());
                            let (key_superseded, cached_state, cached_session_state) = {
                                let st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                                let superseded = st
                                    .profile_invalidation_gen_by_key
                                    .get(&key)
                                    .is_some_and(|&inv_gen| inv_gen >= gen_id);
                                let root_invalidated = st
                                    .profile_invalidation_gen_by_root
                                    .get(&root_dir)
                                    .is_some_and(|&inv_gen| inv_gen >= gen_id);
                                let cached = if superseded || root_invalidated {
                                    None
                                } else {
                                    st.last_written_state_by_key.get(&key).copied()
                                };
                                let cached_sess = if superseded || root_invalidated {
                                    None
                                } else {
                                    st.last_written_session_state_by_key.get(&key).copied()
                                };
                                (superseded, cached, cached_sess)
                            };
                            if key_superseded {
                                last_written_gen_by_key.insert(key, gen_id);
                                continue;
                            }
                            let pre_json = serialize_user_profile_prealloc(&profile).ok();
                            let digest_opt: Option<[u8; 32]> =
                                pre_json.as_deref().map(|b| Sha256::digest(b).into());
                            let session_digest_opt: Option<[u8; 32]> =
                                compute_window_session_digest(&profile, geometry);
                            let session_exists =
                                RoamingSingularityStore::window_session_path_checked(
                                    &root_dir.join("sessions"),
                                    &window_id,
                                )
                                .is_ok_and(|p| p.is_file());
                            let skip_session_write = match (session_digest_opt, cached_session_state)
                            {
                                (Some(sdig), Some((prev_sdig, prev_shas_bak))) => {
                                    let sess_bak_satisfied = !write_backup
                                        || prev_shas_bak
                                        || profile.saved_tabs.is_empty();
                                    prev_sdig == sdig && sess_bak_satisfied && session_exists
                                }
                                _ => false,
                            };
                            let write_session = !skip_session_write;

                            if let (Some(digest), Some((prev_digest, prev_geom, prev_has_bak))) =
                                (digest_opt, cached_state)
                            {
                                let bak_satisfied = !write_backup
                                    || prev_has_bak
                                    || profile.saved_tabs.is_empty();
                                if prev_digest == digest
                                    && prev_geom == geometry
                                    && bak_satisfied
                                    && !write_session
                                    && root_dir.join("profile.json").is_file()
                                    && session_exists
                                {
                                    last_written_gen_by_key.insert(key, gen_id);
                                    continue;
                                }
                            }
                            if RoamingSingularityStore::write_profile_snapshot_with_json(
                                &root_dir,
                                &window_id,
                                &profile,
                                geometry,
                                write_backup,
                                write_session,
                                pre_json,
                            )
                            .is_ok()
                            {
                                if digest_opt.is_some()
                                    || (write_session && session_digest_opt.is_some())
                                {
                                    let mut st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                                    let invalidated_since = st
                                        .profile_invalidation_gen_by_key
                                        .get(&key)
                                        .is_some_and(|&inv_gen| inv_gen >= gen_id)
                                        || st
                                            .profile_invalidation_gen_by_root
                                            .get(&root_dir)
                                            .is_some_and(|&inv_gen| inv_gen >= gen_id);
                                    if !invalidated_since {
                                        if let Some(digest) = digest_opt {
                                            st.last_written_state_by_key.retain(|(r, w_id), _| {
                                                r != &root_dir || w_id == &window_id
                                            });
                                            let prev_has_bak = st
                                                .last_written_state_by_key
                                                .get(&key)
                                                .is_some_and(|&(d, g, hb)| {
                                                    d == digest && g == geometry && hb
                                                });
                                            st.last_written_state_by_key.insert(
                                                key.clone(),
                                                (digest, geometry, write_backup || prev_has_bak),
                                            );
                                        }
                                        if write_session {
                                            if let Some(sdig) = session_digest_opt {
                                                let prev_shas_bak = st
                                                    .last_written_session_state_by_key
                                                    .get(&key)
                                                    .is_some_and(|&(d, hb)| d == sdig && hb);
                                                st.last_written_session_state_by_key.insert(
                                                    key.clone(),
                                                    (sdig, write_backup || prev_shas_bak),
                                                );
                                            }
                                        }
                                    }
                                }
                                last_written_gen_by_key.insert(key, gen_id);
                                if write_backup {
                                    wrote_backup = true;
                                }
                            }
                        }
                        if wrote_backup {
                            last_backup_at = Instant::now();
                        }

                        for (root_dir, toml_content, gen_id) in settings_batch {
                            let superseded = {
                                let st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                                st.settings_invalidation_gen
                                    .get(&root_dir)
                                    .is_some_and(|&inv_gen| inv_gen >= gen_id)
                            };
                            if superseded {
                                continue;
                            }
                            let path = root_dir.join("settings.toml");
                            if !file_bytes_equal(&path, toml_content.as_bytes()) {
                                let _ = atomic_write(&path, toml_content.as_bytes());
                            }
                        }

                        for (root_dir, tokens, master_key, gen_id) in tokens_batch {
                            let superseded = {
                                let st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                                st.tokens_invalidation_gen
                                    .get(&root_dir)
                                    .is_some_and(|&inv_gen| inv_gen >= gen_id)
                            };
                            if superseded {
                                continue;
                            }
                            if let Ok(encoded) = encode_tokens_envelope(&tokens, &master_key) {
                                if let Ok(_lock) =
                                    InterProcessFileLock::acquire(&root_dir.join(".tokens.lock"))
                                {
                                    let _ = write_tokens_encoded_with_backup(&root_dir, &encoded);
                                }
                            }
                        }

                        for (path, payload, gen_id) in files_batch {
                            let superseded = {
                                let st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                                st.file_invalidation_gen
                                    .get(&path)
                                    .is_some_and(|&inv_gen| inv_gen >= gen_id)
                            };
                            if superseded {
                                continue;
                            }
                            match payload {
                                PendingFileWrite::AtomicBytes {
                                    bytes,
                                    write_backup,
                                } => {
                                    if let Some(parent) = path.parent() {
                                        let _ = std::fs::create_dir_all(parent);
                                    }
                                    if !file_bytes_equal(&path, &bytes) {
                                        let _ = atomic_write(&path, &bytes);
                                    }
                                    if write_backup {
                                        let bak = backup_path_for(&path);
                                        if !file_bytes_equal(&bak, &bytes) {
                                            let _ = atomic_write(&bak, &bytes);
                                        }
                                    }
                                }
                                PendingFileWrite::CustomSave(save_fn) => {
                                    save_fn();
                                }
                            }
                        }

                        let mut st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.in_flight_profiles.clear();
                        st.in_flight_settings.clear();
                        st.in_flight_tokens.clear();
                        st.in_flight_files.clear();
                        st.in_flight = st.in_flight.saturating_sub(batch_len);
                        if batch_max_gen > st.flushed_generation {
                            st.flushed_generation = batch_max_gen;
                        }
                        if st.is_queues_empty() && st.in_flight == 0 {
                            if st.generation > st.flushed_generation {
                                st.flushed_generation = st.generation;
                            }
                            st.flush_requested = false;
                        }
                        w.done_cond.notify_all();
                    }
                });
            worker
        })
    }

    fn enqueue(
        &self,
        root_dir: PathBuf,
        window_id: String,
        profile: UserProfile,
        geometry: WindowGeometry,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let gen_id = st.generation;
        st.dirty
            .insert((root_dir, window_id), (profile, geometry, gen_id));
        self.wake_cond.notify_one();
    }

    fn enqueue_settings(&self, root_dir: PathBuf, toml_content: String) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let gen_id = st.generation;
        st.dirty_settings.insert(root_dir, (toml_content, gen_id));
        self.wake_cond.notify_one();
    }

    fn enqueue_tokens(
        &self,
        root_dir: PathBuf,
        tokens: RoamingTokensPlaintext,
        master_key: Zeroizing<[u8; 32]>,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let gen_id = st.generation;
        st.dirty_tokens
            .insert(root_dir, (tokens, master_key, gen_id));
        self.wake_cond.notify_one();
    }

    fn enqueue_atomic_file(&self, path: PathBuf, bytes: Vec<u8>, write_backup: bool) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let gen_id = st.generation;
        let effective_backup = match st.dirty_files.get(&path) {
            Some((
                PendingFileWrite::AtomicBytes {
                    write_backup: prev, ..
                },
                _,
            )) => *prev || write_backup,
            _ => write_backup,
        };
        st.dirty_files.insert(
            path,
            (
                PendingFileWrite::AtomicBytes {
                    bytes,
                    write_backup: effective_backup,
                },
                gen_id,
            ),
        );
        self.wake_cond.notify_one();
    }

    fn enqueue_file_save_fn(&self, path: PathBuf, save_fn: Box<dyn FnOnce() + Send>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let gen_id = st.generation;
        st.dirty_files
            .insert(path, (PendingFileWrite::CustomSave(save_fn), gen_id));
        self.wake_cond.notify_one();
    }

    fn record_written_session_state(
        &self,
        root_dir: &Path,
        window_id: &str,
        session_digest: [u8; 32],
        has_backup: bool,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.last_written_session_state_by_key.insert(
            (root_dir.to_path_buf(), window_id.to_string()),
            (session_digest, has_backup),
        );
    }

    /// Lightweight per-key barrier invoked BEFORE any synchronous write or deletion of
    /// `profile.json` or `sessions/<window_id>.json`:
    /// 1. Cancels any queued stale snapshot for `(root_dir, window_id)`.
    /// 2. Invalidates `last_written_state_by_key` & `last_written_session_state_by_key` for `root_dir`
    ///    so future async writes never skip persisting a reverted snapshot due to a stale digest.
    /// 3. Waits for any already-drained in-flight profile write on `root_dir` to finish so it can
    ///    never commit after the synchronous write/delete.
    fn invalidate_profile_key(&self, root_dir: &Path, window_id: &str) {
        let key = (root_dir.to_path_buf(), window_id.to_string());
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let inv_gen = st.generation;
        st.dirty.remove(&key);
        st.profile_invalidation_gen_by_key
            .insert(key.clone(), inv_gen);
        st.profile_invalidation_gen_by_root
            .insert(root_dir.to_path_buf(), inv_gen);
        st.last_written_state_by_key
            .retain(|(r, _), _| r != root_dir);
        st.last_written_session_state_by_key
            .retain(|(r, _), _| r != root_dir);

        let deadline = Instant::now() + Duration::from_secs(5);
        while st.in_flight_profiles.iter().any(|(r, _)| r == root_dir) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .done_cond
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }

        if st.dirty.get(&key).is_some_and(|e| e.2 <= inv_gen) {
            st.dirty.remove(&key);
        }
        st.last_written_state_by_key
            .retain(|(r, _), _| r != root_dir);
        st.last_written_session_state_by_key
            .retain(|(r, _), _| r != root_dir);
        if st.is_queues_empty() && st.in_flight == 0 && st.generation > st.flushed_generation {
            st.flushed_generation = st.generation;
            self.done_cond.notify_all();
        }
    }

    /// Lightweight per-`root_dir` barrier invoked BEFORE any synchronous `settings.toml` write.
    fn invalidate_settings_key(&self, root_dir: &Path) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let inv_gen = st.generation;
        st.dirty_settings.remove(root_dir);
        st.settings_invalidation_gen
            .insert(root_dir.to_path_buf(), inv_gen);

        let deadline = Instant::now() + Duration::from_secs(5);
        while st.in_flight_settings.contains(root_dir) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .done_cond
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }

        if st
            .dirty_settings
            .get(root_dir)
            .is_some_and(|e| e.1 <= inv_gen)
        {
            st.dirty_settings.remove(root_dir);
        }
        if st.is_queues_empty() && st.in_flight == 0 && st.generation > st.flushed_generation {
            st.flushed_generation = st.generation;
            self.done_cond.notify_all();
        }
    }

    /// Lightweight per-`root_dir` barrier invoked BEFORE acquiring `.tokens.lock` for any
    /// synchronous `tokens.enc` write/delete. Returns `true` if a queued or in-flight async
    /// token write was superseded so callers with conditional write paths still persist the
    /// latest in-memory tokens snapshot.
    fn invalidate_tokens_key(&self, root_dir: &Path) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let inv_gen = st.generation;
        let mut had_pending = st.dirty_tokens.remove(root_dir).is_some()
            || st.in_flight_tokens.contains(root_dir);
        st.tokens_invalidation_gen
            .insert(root_dir.to_path_buf(), inv_gen);

        let deadline = Instant::now() + Duration::from_secs(5);
        while st.in_flight_tokens.contains(root_dir) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .done_cond
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }

        if st
            .dirty_tokens
            .get(root_dir)
            .is_some_and(|e| e.2 <= inv_gen)
        {
            st.dirty_tokens.remove(root_dir);
            had_pending = true;
        }
        if st.is_queues_empty() && st.in_flight == 0 && st.generation > st.flushed_generation {
            st.flushed_generation = st.generation;
            self.done_cond.notify_all();
        }
        had_pending
    }

    /// Lightweight per-`Path` barrier invoked BEFORE any synchronous write/delete of a file
    /// persisted via `schedule_atomic_file_write` / `schedule_file_save_fn`.
    fn invalidate_file_path(&self, path: &Path) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let inv_gen = st.generation;
        st.dirty_files.remove(path);
        st.file_invalidation_gen.insert(path.to_path_buf(), inv_gen);

        let deadline = Instant::now() + Duration::from_secs(5);
        while st.in_flight_files.contains(path) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .done_cond
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }

        if st.dirty_files.get(path).is_some_and(|e| e.1 <= inv_gen) {
            st.dirty_files.remove(path);
        }
        if st.is_queues_empty() && st.in_flight == 0 && st.generation > st.flushed_generation {
            st.flushed_generation = st.generation;
            self.done_cond.notify_all();
        }
    }

    fn flush_now(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let target = st.generation;
        if st.is_queues_empty() && st.in_flight == 0 && st.flushed_generation >= target {
            return;
        }
        st.flush_requested = true;
        self.wake_cond.notify_one();
        let deadline = Instant::now() + Duration::from_secs(5);
        while st.flushed_generation < target {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .done_cond
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }
    }
}

fn profile_persist_worker() -> &'static ProfilePersistWorker {
    ProfilePersistWorker::spawn()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_test_dir(prefix: &str) -> PathBuf {
        let mut rnd = [0u8; 6];
        OsRng.fill_bytes(&mut rnd);
        std::env::temp_dir().join(format!("{}_{}_{}", prefix, unix_now(), hex::encode(rnd)))
    }

    #[test]
    fn test_roaming_singularity_encrypted_google_microsoft_tokens_roundtrip() {
        let test_dir = unique_test_dir("singularity_roaming_test");
        let _ = std::fs::remove_dir_all(&test_dir);

        {
            let mut store = RoamingSingularityStore::open_at(test_dir.clone())
                .expect("Initialize .singularity directory");

            assert_eq!(
                classify_auth_cookie(".google.com", "__Secure-1PSID"),
                Some("Google")
            );
            assert_eq!(
                classify_auth_cookie("login.microsoftonline.com", "ESTSAUTHPERSISTENT"),
                Some("Microsoft")
            );

            store
                .upsert_token(EncryptedAuthTokenRecord {
                    id: "Google::.google.com::__Secure-1PSID".into(),
                    provider: "Google".into(),
                    domain: ".google.com".into(),
                    path: "/".into(),
                    token_name: "__Secure-1PSID".into(),
                    secret_value: "g.a000secretGoogleSessionToken998877".into(),
                    http_only: true,
                    secure: true,
                    same_site: Some("lax".into()),
                    host_only: false,
                    expires_unix: Some(1_900_000_000),
                    updated_unix: unix_now(),
                    kind: "cookie_session".into(),
                })
                .expect("Encrypt Google token");

            store
                .upsert_token(EncryptedAuthTokenRecord {
                    id: "Microsoft::login.live.com::WLSSC".into(),
                    provider: "Microsoft".into(),
                    domain: "login.live.com".into(),
                    path: "/".into(),
                    token_name: "WLSSC".into(),
                    secret_value: "msft_live_encrypted_oauth_session_token_445566".into(),
                    http_only: true,
                    secure: true,
                    same_site: Some("none".into()),
                    host_only: true,
                    expires_unix: Some(1_900_000_000),
                    updated_unix: unix_now(),
                    kind: "cookie_session".into(),
                })
                .expect("Encrypt Microsoft token");

            // Verify raw file on disk does NOT contain plaintext secrets
            let raw_disk = std::fs::read_to_string(store.tokens_file_path()).unwrap();
            assert!(!raw_disk.contains("g.a000secretGoogleSessionToken998877"));
            assert!(!raw_disk.contains("msft_live_encrypted_oauth_session_token_445566"));
        }

        // Re-open store from disk and verify AEAD decryption restores both Google & Microsoft tokens
        let reopened =
            RoamingSingularityStore::open_at(test_dir.clone()).expect("Re-open .singularity");
        assert_eq!(reopened.tokens.sessions.len(), 2);
        assert!(reopened.tokens.sessions.iter().any(|t| {
            t.provider == "Google"
                && t.secret_value == "g.a000secretGoogleSessionToken998877"
                && t.same_site.as_deref() == Some("lax")
                && !t.host_only
        }));
        assert!(reopened.tokens.sessions.iter().any(|t| {
            t.provider == "Microsoft"
                && t.secret_value == "msft_live_encrypted_oauth_session_token_445566"
                && t.same_site.as_deref() == Some("none")
                && t.host_only
        }));

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_concurrent_first_launch_never_corrupts_master_key_or_tokens() {
        let test_dir = unique_test_dir("singularity_concurrent_init");
        let _ = std::fs::remove_dir_all(&test_dir);

        let handles: Vec<_> = (0..16)
            .map(|_| {
                let dir = test_dir.clone();
                std::thread::spawn(move || {
                    let store = RoamingSingularityStore::open_at(dir)
                        .expect("Concurrent first-launch open_at must never fail");
                    store.master_key
                })
            })
            .collect();

        let keys: Vec<[u8; 32]> = handles
            .into_iter()
            .map(|h| h.join().expect("Worker thread panicked"))
            .collect();
        for k in &keys[1..] {
            assert_eq!(
                k, &keys[0],
                "All concurrent instances must converge on the exact same master key"
            );
        }

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_is_valid_window_id_and_path_traversal_rejection() {
        assert!(is_valid_window_id("win-1234-abcdef01"));
        assert!(is_valid_window_id("Main_Window-0"));
        assert!(is_valid_window_id(&"a".repeat(64)));

        for bad in [
            "",
            &"a".repeat(65),
            ".",
            "..",
            "../evil",
            "a/b",
            "a\\b",
            "C:win",
            "win\0id",
            "win id",
            "win.json",
        ] {
            assert!(
                !is_valid_window_id(bad),
                "Expected invalid window_id to be rejected: {:?}",
                bad
            );
        }

        let test_dir = unique_test_dir("singularity_winid_test");
        let _ = std::fs::remove_dir_all(&test_dir);
        let store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let res = store.save_window_session_for(
            "../escaped_session",
            &[],
            &[],
            0,
            WindowGeometry::default(),
            false,
            true,
        );
        assert!(res.is_err(), "Path traversal window_id must return Err");
        assert!(!test_dir.join("escaped_session.json").exists());
        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_debug_redacts_secrets_on_all_sensitive_structs() {
        let token_secret = "SUPER_SECRET_OAUTH_TOKEN_XYZ_987654";
        let mullvad_secret = "1122334455667788";
        let transfer_secret = "PEER_TRANSFER_TOKEN_SECRET_ABC";

        let rec = EncryptedAuthTokenRecord {
            id: "id-1".into(),
            provider: "Google".into(),
            domain: ".google.com".into(),
            path: "/".into(),
            token_name: "SID".into(),
            secret_value: token_secret.into(),
            http_only: true,
            secure: true,
            same_site: Some("strict".into()),
            host_only: true,
            expires_unix: None,
            updated_unix: 100,
            kind: "cookie_session".into(),
        };
        let rec_dbg = format!("{:?}", rec);
        assert!(rec_dbg.contains("[REDACTED]"));
        assert!(!rec_dbg.contains(token_secret));

        let plain = RoamingTokensPlaintext {
            sessions: vec![rec],
            saved_mullvad_account: Some(mullvad_secret.into()),
        };
        let plain_dbg = format!("{:?}", plain);
        assert!(plain_dbg.contains("[REDACTED]"));
        assert!(!plain_dbg.contains(token_secret));
        assert!(!plain_dbg.contains(mullvad_secret));

        let desc = LiveWindowDescriptor {
            window_id: "win-1".into(),
            pid: 42,
            port: 9999,
            hwnd: 1,
            transfer_token: transfer_secret.into(),
            updated_unix: 100,
        };
        let desc_dbg = format!("{:?}", desc);
        assert!(desc_dbg.contains("[REDACTED]"));
        assert!(!desc_dbg.contains(transfer_secret));

        let env = EncryptedTokensEnvelope {
            magic: TOKENS_ENVELOPE_MAGIC.into(),
            xnonce_base64: "NONCE_RAW_LEAK".into(),
            ciphertext_base64: "CIPHER_RAW_LEAK".into(),
        };
        let env_dbg = format!("{:?}", env);
        assert!(env_dbg.contains("[REDACTED]"));
        assert!(!env_dbg.contains("NONCE_RAW_LEAK"));
        assert!(!env_dbg.contains("CIPHER_RAW_LEAK"));

        let test_dir = unique_test_dir("singularity_dbg_store");
        let _ = std::fs::remove_dir_all(&test_dir);
        let store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let store_dbg = format!("{:?}", store);
        assert!(store_dbg.contains("master_key: \"[REDACTED]\""));
        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_ad_and_tracker_domains_override_session_cookie_name_protection() {
        assert_eq!(
            classify_tracker_or_malicious_cookie(
                ".doubleclick.net",
                "__Secure-ad_session_token",
                "val"
            ),
            Some(CookieThreatKind::Advertising)
        );
        assert_eq!(
            classify_tracker_or_malicious_cookie("ads.google.com", "session_token", "val"),
            Some(CookieThreatKind::Advertising)
        );
        assert_eq!(
            classify_tracker_or_malicious_cookie(".hotjar.com", "hj_session_token", "val"),
            Some(CookieThreatKind::Tracker)
        );
        // First-party legitimate login/session cookies remain strictly protected
        assert_eq!(
            classify_tracker_or_malicious_cookie(".google.com", "__Secure-1PSID", "val"),
            None
        );
        assert_eq!(
            classify_tracker_or_malicious_cookie("accounts.google.com", "SID", "val"),
            None
        );
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn test_unix_kek_seed_v3_and_posix_kill_process_liveness() {
        assert!(is_process_alive(std::process::id()));
        assert!(!is_process_alive(0));

        let test_dir = unique_test_dir("singularity_unix_kek_v3");
        let _ = std::fs::remove_dir_all(&test_dir);
        std::fs::create_dir_all(&test_dir).unwrap();

        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        let key_path = test_dir.join("master.key");
        save_unix_sealed_master_key(&key_path, &test_dir, &key).expect("Seal v3 master.key");

        let seed_path = test_dir.join("kek.seed");
        assert!(seed_path.is_file(), "Random 256-bit kek.seed must be created");
        assert_eq!(std::fs::read(&seed_path).unwrap().len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&seed_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "kek.seed must have strict 0600 permissions");
        }

        let raw_key_json = std::fs::read_to_string(&key_path).unwrap();
        let parsed: UnixSealedMasterKey = serde_json::from_str(&raw_key_json).unwrap();
        assert_eq!(parsed.magic, UNIX_SEALED_KEY_MAGIC);
        let dbg = format!("{:?}", parsed);
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&parsed.ciphertext_b64));

        let recovered = read_unix_master_key(&key_path, &test_dir).expect("Unseal v3 master.key");
        assert_eq!(recovered, key);

        // Removing kek.seed must fail closed and NOT silently create a replacement seed.
        std::fs::remove_file(&seed_path).unwrap();
        assert!(read_unix_master_key(&key_path, &test_dir).is_err());
        assert!(!seed_path.exists());

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_ui_webview_slot_atomic_owner_pid_and_distinct_slots() {
        let test_dir = unique_test_dir("singularity_slots_test");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store_a = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let mut store_b = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let slot_a = store_a.allocate_ui_webview_slot();
        let slot_b = store_b.allocate_ui_webview_slot();
        assert_ne!(slot_a, slot_b, "Distinct window instances must receive distinct slots");

        let pid_str = std::process::id().to_string();
        for (slot, win_id) in [(&slot_a, store_a.window_id()), (&slot_b, store_b.window_id())] {
            let owner = std::fs::read_to_string(slot.join(".owner.pid")).unwrap();
            assert!(!owner.trim().is_empty());
            assert!(owner.contains(&pid_str));
            assert!(owner.contains(win_id));
        }

        drop(store_a);
        drop(store_b);
        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_profile_persist_worker_concurrent_multi_window_convergence() {
        let dir_a = unique_test_dir("singularity_persist_a");
        let dir_b = unique_test_dir("singularity_persist_b");
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);

        let mut store_a = RoamingSingularityStore::open_at(dir_a.clone()).unwrap();
        let mut store_b = RoamingSingularityStore::open_at(dir_b.clone()).unwrap();

        store_a.profile.default_search_engine = "brave".into();
        store_b.profile.default_search_engine = "startpage".into();
        store_a.profile.saved_tabs.push(SavedTabEntry {
            title: "Alpha".into(),
            url: "https://alpha.example".into(),
            media_time_sec: None,
            scroll_y: None,
            group_id: None,
            favicon_url: None,
        });
        store_b.profile.saved_tabs.push(SavedTabEntry {
            title: "Beta".into(),
            url: "https://beta.example".into(),
            media_time_sec: None,
            scroll_y: None,
            group_id: None,
            favicon_url: None,
        });

        // Back-to-back async schedules for distinct windows must BOTH converge on disk.
        store_a.schedule_save_profile();
        store_b.schedule_save_profile();
        store_b.flush_async_persistence();

        let loaded_a = load_profile(&dir_a).unwrap();
        let loaded_b = load_profile(&dir_b).unwrap();
        assert_eq!(loaded_a.default_search_engine, "brave");
        assert_eq!(loaded_b.default_search_engine, "startpage");
        assert!(loaded_a.saved_tabs.iter().any(|t| t.url == "https://alpha.example"));
        assert!(loaded_b.saved_tabs.iter().any(|t| t.url == "https://beta.example"));

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[cfg(not(unix))]
    #[test]
    fn test_inter_process_file_lock_pid_nonce_and_drop_ownership_guard() {
        let test_dir = unique_test_dir("singularity_lock_guard");
        let _ = std::fs::remove_dir_all(&test_dir);
        std::fs::create_dir_all(&test_dir).unwrap();
        let lock_path = test_dir.join(".guard.lock");

        // 1. Acquired lock writes `pid\nunix\npid:nonce\n` and cleans up on Drop
        let active_token = {
            let lock = InterProcessFileLock::acquire(&lock_path).expect("acquire fresh lock");
            let raw = std::fs::read_to_string(&lock_path).expect("read live lock");
            let (pid, ts, token) = parse_lock_file_metadata(&raw);
            assert_eq!(pid, std::process::id());
            assert!(ts > 0);
            assert_eq!(token, Some(lock.owner_token.as_str()));
            assert!(lock_file_matches_owner(&lock_path, &lock.owner_token));
            assert!(!lock_file_matches_owner(&lock_path, "999999:deadbeef"));
            lock.owner_token.clone()
        };
        assert!(!lock_path.exists(), "owned lock must be removed on Drop");

        // 2. Stale lock from a dead PID is atomically reclaimed
        std::fs::write(&lock_path, "4294967294\n1\n4294967294:stale0001\n").unwrap();
        {
            let lock = InterProcessFileLock::acquire(&lock_path).expect("reclaim stale lock");
            assert_ne!(lock.owner_token, active_token);
            assert!(lock_file_matches_owner(&lock_path, &lock.owner_token));

            // 3. Dropping a stale/foreign lock guard with a different owner_token MUST NOT
            //    delete the currently held lock file!
            let foreign = InterProcessFileLock {
                path: lock_path.clone(),
                owner_token: "123456:foreign_nonce".to_string(),
                #[cfg(target_os = "windows")]
                handle: None,
                _intra_guard: None,
            };
            drop(foreign);

            assert!(
                lock_path.exists(),
                "dropping a non-owner lock guard must never delete another process's lock"
            );
            assert!(lock_file_matches_owner(&lock_path, &lock.owner_token));
        }
        assert!(!lock_path.exists());

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_persist_batch_sorts_by_gen_id_and_skips_stale_generations() {
        let dir = PathBuf::from("test_root");
        let mut last_written: HashMap<(PathBuf, String), u64> = HashMap::new();
        last_written.insert((dir.clone(), "win-a".into()), 5);

        let batch = vec![
            (dir.clone(), "win-b".into(), UserProfile::default(), WindowGeometry::default(), 9),
            (dir.clone(), "win-a".into(), UserProfile::default(), WindowGeometry::default(), 4),
            (dir.clone(), "win-a".into(), UserProfile::default(), WindowGeometry::default(), 5),
            (dir.clone(), "win-c".into(), UserProfile::default(), WindowGeometry::default(), 2),
            (dir.clone(), "win-a".into(), UserProfile::default(), WindowGeometry::default(), 7),
        ];

        let ordered = sort_and_filter_persist_batch(batch, &last_written);
        let gens: Vec<(&str, u64)> = ordered
            .iter()
            .map(|(_, wid, _, _, g)| (wid.as_str(), *g))
            .collect();
        assert_eq!(gens, vec![("win-c", 2), ("win-a", 7), ("win-b", 9)]);
    }

    #[test]
    fn test_oauth_tokens_prevent_deleted_resurrection_and_stale_rotation_overwrite() {
        let test_dir = unique_test_dir("singularity_token_merge_test");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mk_token = |id: &str, secret: &str, updated_unix: u64| EncryptedAuthTokenRecord {
            id: id.into(),
            provider: "Google".into(),
            domain: ".google.com".into(),
            path: "/".into(),
            token_name: "SID".into(),
            secret_value: secret.into(),
            http_only: true,
            secure: true,
            same_site: Some("lax".into()),
            host_only: false,
            expires_unix: Some(2_000_000_000),
            updated_unix,
            kind: "cookie_session".into(),
        };

        let mut store_a = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        store_a
            .upsert_token(mk_token("tok-1", "secret-v1", 1000))
            .unwrap();
        let mut store_b = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();

        // 1. store_b rotates tok-1 to v2 (t=2000). A stale write from store_a must NOT clobber v2.
        store_b
            .upsert_token(mk_token("tok-1", "secret-v2", 2000))
            .unwrap();
        store_a
            .upsert_token(mk_token("tok-1", "secret-v1-stale", 1500))
            .unwrap();
        let reopened1 = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let tok1 = reopened1
            .tokens
            .sessions
            .iter()
            .find(|t| t.id == "tok-1")
            .expect("tok-1 present");
        assert_eq!(tok1.secret_value, "secret-v2");
        assert_eq!(tok1.updated_unix, 2000);

        // 2. store_a deletes tok-1; store_b writes unrelated tok-2 (re-persisting its stale tok-1@2000);
        //    store_a then upserts tok-3 and must NOT resurrect tok-1@2000.
        assert_eq!(store_a.remove_tokens_by_provider_or_id("tok-1").unwrap(), 1);
        store_b
            .upsert_token(mk_token("tok-2", "other-secret", 2100))
            .unwrap();
        store_a
            .upsert_token(mk_token("tok-3", "third-secret", 2200))
            .unwrap();

        let reopened2 = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert!(
            !reopened2.tokens.sessions.iter().any(|t| t.id == "tok-1"),
            "Deleted token must not be resurrected by stale disk copy"
        );
        assert!(reopened2.tokens.sessions.iter().any(|t| t.id == "tok-2"));
        assert!(reopened2.tokens.sessions.iter().any(|t| t.id == "tok-3"));

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_google_transient_cookies_not_resurrected_and_snapshot_reconcile_prunes_deleted() {
        let test_dir = unique_test_dir("singularity_google_cookie_reconcile");
        let _ = std::fs::remove_dir_all(&test_dir);

        // 1. accounts.google.com and transient Google login cookies are protected from tracker
        //    deletion AND flagged as non-resurrectable login-flow cookies.
        assert!(is_google_accounts_domain("accounts.google.com"));
        assert!(is_google_accounts_domain(".accounts.youtube.com"));
        assert!(is_protected_session_or_functional_cookie(
            "accounts.google.com",
            "GAPS"
        ));
        assert!(is_protected_session_or_functional_cookie(
            "accounts.google.com",
            "GALX"
        ));
        assert!(is_protected_session_or_functional_cookie(
            ".google.com",
            "SIDCC"
        ));
        for (dom, name) in [
            ("accounts.google.com", "__Host-GAPS"),
            ("accounts.google.com", "GAPS"),
            ("accounts.google.com", "GALX"),
            (".accounts.google.com", "LSID"),
            (".accounts.google.com", "__Host-1PLSID"),
            (".accounts.google.com", "__Host-3PLSID"),
            (".accounts.google.com", "ACCOUNT_CHOOSER"),
            (".google.com", "LSID"),
            (".google.com", "__Secure-1PSIDTS"),
            (".google.com", "__Secure-3PSIDTS"),
            (".google.com", "__Secure-1PSIDCC"),
            (".google.com", "__Secure-3PSIDCC"),
            (".google.com", "OTZ"),
            (".google.com", "SMSV"),
            (".google.com", "NID"),
            (".google.com", "AEC"),
            (".google.com", "SOCS"),
        ] {
            assert!(
                is_transient_google_login_cookie(dom, name),
                "Expected ({dom}, {name}) to be marked transient"
            );
        }
        assert!(!is_transient_google_login_cookie(".google.com", "__Secure-1PSID"));
        assert!(!is_transient_google_login_cookie(".google.com", "SID"));
        // Host-only persistent accounts.google.com session cookies are allowed for encrypted backup
        for name in ["LSID", "__Host-1PLSID", "__Host-3PLSID", "ACCOUNT_CHOOSER"] {
            assert!(
                !is_transient_google_login_cookie("accounts.google.com", name),
                "Expected host-only (accounts.google.com, {name}) to be allowed for persistence"
            );
        }

        let now = unix_now();
        let future = Some(now as i64 + 86_400);
        let past = Some(now as i64 - 60);

        let mk = |id: &str, dom: &str, name: &str, secret: &str, exp: Option<i64>, ts: u64| {
            EncryptedAuthTokenRecord {
                id: id.into(),
                provider: "Google".into(),
                domain: dom.into(),
                path: "/".into(),
                token_name: name.into(),
                secret_value: secret.into(),
                http_only: true,
                secure: true,
                same_site: Some("unspecified".into()),
                host_only: !dom.starts_with('.'),
                expires_unix: exp,
                updated_unix: ts,
                kind: "cookie_session".into(),
            }
        };

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();

        // 2. upsert_tokens_batch must ignore transient Google login cookies, non-host-only
        //    accounts.google.com cookies, and expired cookies while saving valid long-lived auth
        //    cookies (including host-only accounts.google.com LSID).
        let batch = vec![
            mk("Google::.google.com::__Secure-1PSID", ".google.com", "__Secure-1PSID", "live-1", future, now),
            mk("Google::.google.com::SID", ".google.com", "SID", "live-sid", future, now),
            mk("Google::accounts.google.com::__Host-GAPS", "accounts.google.com", "__Host-GAPS", "gaps-1", future, now),
            mk("Google::accounts.google.com::LSID", "accounts.google.com", "LSID", "lsid-1", future, now),
            mk("Google::.accounts.google.com::LSID", ".accounts.google.com", "LSID", "bad-dot-lsid", future, now),
            mk("Google::.google.com::HSID", ".google.com", "HSID", "expired-hsid", past, now),
        ];
        store.upsert_tokens_batch(batch).unwrap();
        assert_eq!(store.tokens.sessions.len(), 3);
        assert!(store.tokens.sessions.iter().any(|t| t.token_name == "__Secure-1PSID"));
        assert!(store.tokens.sessions.iter().any(|t| t.token_name == "SID"));
        assert!(store
            .tokens
            .sessions
            .iter()
            .any(|t| t.domain == "accounts.google.com" && t.token_name == "LSID"));

        // 3. Full Chromium snapshot reconciliation prunes cookies that Chromium/Google deleted
        //    so they can never be resurrected on next boot.
        let remaining_live = vec![mk(
            "Google::.google.com::__Secure-1PSID",
            ".google.com",
            "__Secure-1PSID",
            "live-2",
            future,
            now + 10,
        )];
        store
            .reconcile_cookie_tokens_snapshot(remaining_live, true)
            .unwrap();
        let reopened = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert_eq!(reopened.tokens.sessions.len(), 1);
        assert_eq!(reopened.tokens.sessions[0].token_name, "__Secure-1PSID");
        assert_eq!(reopened.tokens.sessions[0].secret_value, "live-2");

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_atomic_write_and_inter_process_lock_parallel_contention() {
        let test_dir = unique_test_dir("singularity_win_lock_retry");
        let _ = std::fs::remove_dir_all(&test_dir);
        std::fs::create_dir_all(&test_dir).unwrap();

        let target = test_dir.join("profile.json");
        let lock_path = test_dir.join(".profile.lock");

        let handles: Vec<_> = (0..12)
            .map(|tid| {
                let target = target.clone();
                let lock_path = lock_path.clone();
                std::thread::spawn(move || {
                    for iter in 0..8 {
                        let _lock = InterProcessFileLock::acquire(&lock_path)
                            .expect("InterProcessFileLock::acquire must not time out under intra-process contention");
                        let payload = format!(r#"{{"tid":{},"iter":{}}}"#, tid, iter);
                        atomic_write(&target, payload.as_bytes())
                            .expect("atomic_write must succeed cleanly with Windows rename retry");
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().expect("worker thread panicked");
        }

        assert!(target.is_file(), "target file must exist after parallel writes");
        #[cfg(not(unix))]
        assert!(
            !lock_path.exists(),
            "InterProcessFileLock::drop must never leave an orphaned .lock file on disk"
        );

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_master_key_fails_closed_when_tokens_enc_exists_without_key() {
        let test_dir = unique_test_dir("singularity_master_key_fail_closed");
        let _ = std::fs::remove_dir_all(&test_dir);
        std::fs::create_dir_all(&test_dir).unwrap();

        // Simulate existing encrypted tokens.enc while master key is missing/unavailable.
        std::fs::write(test_dir.join("tokens.enc"), b"{\"magic\":\"encrypted\"}").unwrap();
        let err = load_or_create_master_key(&test_dir)
            .expect_err("must refuse regenerating master key when tokens.enc already exists");
        assert!(
            err.contains("tokens.enc"),
            "unexpected fail-closed error: {err}"
        );
        #[cfg(target_os = "windows")]
        assert!(!test_dir.join("master.dpapi").exists());
        #[cfg(not(target_os = "windows"))]
        assert!(!test_dir.join("master.key").exists());

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_nature_themes_surface_modes_and_profile_backwards_compat() {
        for id in [
            "singularity",
            "soleil",
            "pulsar",
            "nebuleuse",
            "eclipse",
            "aurore",
            "foret",
            "ocean",
            "riviere",
            "montagnes",
        ] {
            assert!(is_valid_theme_id(id), "expected valid theme id: {id}");
        }
        assert!(!is_valid_theme_id("invalid_theme"));

        for mode in ["trou_noir", "soleil_dark", "soleil_light"] {
            assert!(is_valid_surface_mode(mode), "expected valid surface mode: {mode}");
        }
        assert!(!is_valid_surface_mode("invalid_surface"));

        let legacy_json = r#"{
            "onboarding_completed": true,
            "default_search_engine": "ddg",
            "strict_mullvad_killswitch": false,
            "mullvad_auto_connect": false,
            "mullvad_entry_relay": "se-got-wg-001",
            "mullvad_exit_relay": "ch-zrh-wg-001",
            "mullvad_multihop": true,
            "bookmarks": [],
            "history": [],
            "saved_tabs": []
        }"#;
        let parsed: UserProfile = serde_json::from_str(legacy_json).expect("legacy UserProfile JSON must parse");
        assert_eq!(parsed.surface_mode, "trou_noir");
        assert!(!parsed.power_saver_mode);
        assert!(!parsed.mullvad_linked);
        assert!(parsed.mullvad_bypass_domains.is_empty());
        assert!(parsed.adblock_disabled_domains.is_empty());
        assert!(parsed.ignored_update_version.is_empty());
        assert!(parsed.password_never_save_domains.is_empty());
        assert!(parsed.password_dismiss_counts.is_empty());
    }

    #[test]
    fn test_derive_hybrid_dynamic_master_key_distinct_and_nonzero() {
        let key_a = derive_hybrid_dynamic_master_key();
        let key_b = derive_hybrid_dynamic_master_key();
        assert_ne!(*key_a, [0u8; 32], "derived master key A must be non-zero");
        assert_ne!(*key_b, [0u8; 32], "derived master key B must be non-zero");
        assert_ne!(
            *key_a, *key_b,
            "two calls to derive_hybrid_dynamic_master_key must produce distinct 256-bit keys"
        );
    }

    #[test]
    fn test_rotate_master_key_reencrypts_tokens_and_backup_without_session_loss() {
        let test_dir = unique_test_dir("singularity_rotate_master_key");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let old_key = store.master_key;
        let now = unix_now();
        store
            .upsert_token(EncryptedAuthTokenRecord {
                id: "Google::.google.com::__Secure-1PSID".into(),
                provider: "Google".into(),
                domain: ".google.com".into(),
                path: "/".into(),
                token_name: "__Secure-1PSID".into(),
                secret_value: "rotate-session-secret-xyz".into(),
                http_only: true,
                secure: true,
                same_site: Some("lax".into()),
                host_only: false,
                expires_unix: Some(now as i64 + 86_400),
                updated_unix: now,
                kind: "cookie_session".into(),
            })
            .unwrap();
        store.save_pre_update_tokens_backup().unwrap();

        store.rotate_master_key().expect("rotate_master_key must succeed");
        assert_ne!(store.master_key, old_key, "rotated master key must differ from previous key");
        assert_ne!(store.master_key, [0u8; 32]);

        // Re-opening from disk must unseal the rotated master key and decrypt tokens.enc intact
        let reopened = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert_eq!(reopened.master_key, store.master_key);
        assert_eq!(reopened.tokens.sessions.len(), 1);
        assert_eq!(reopened.tokens.sessions[0].secret_value, "rotate-session-secret-xyz");

        // Corrupt primary tokens.enc -> tokens.enc.bak must also decrypt under the rotated key
        std::fs::write(store.tokens_file_path(), b"{corrupted").unwrap();
        let reopened_bak = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert_eq!(reopened_bak.tokens.sessions.len(), 1);
        assert_eq!(reopened_bak.tokens.sessions[0].secret_value, "rotate-session-secret-xyz");

        // Corrupt both tokens.enc and tokens.enc.bak -> tokens.pre-update.enc must also decrypt
        std::fs::write(store.tokens_backup_file_path(), b"{corrupted").unwrap();
        let reopened_pre = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert_eq!(reopened_pre.tokens.sessions.len(), 1);
        assert_eq!(reopened_pre.tokens.sessions[0].secret_value, "rotate-session-secret-xyz");

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_tokens_redundant_backup_pre_update_and_downloads_history_persistence() {
        let test_dir = unique_test_dir("singularity_tokens_backup_and_dl_history");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let now = unix_now();
        store
            .upsert_token(EncryptedAuthTokenRecord {
                id: "Google::accounts.google.com::LSID".into(),
                provider: "Google".into(),
                domain: "accounts.google.com".into(),
                path: "/".into(),
                token_name: "LSID".into(),
                secret_value: "lsid-secret-v1".into(),
                http_only: true,
                secure: true,
                same_site: Some("lax".into()),
                host_only: true,
                expires_unix: Some(now as i64 + 86_400),
                updated_unix: now,
                kind: "cookie_session".into(),
            })
            .unwrap();
        assert!(store.tokens_file_path().is_file());
        assert!(store.tokens_backup_file_path().is_file());

        store.save_pre_update_tokens_backup().unwrap();
        assert!(store.tokens_pre_update_backup_file_path().is_file());

        // Corrupt primary tokens.enc -> must recover from tokens.enc.bak
        std::fs::write(store.tokens_file_path(), b"{truncated").unwrap();
        let recovered_from_bak = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert_eq!(recovered_from_bak.tokens.sessions.len(), 1);
        assert_eq!(recovered_from_bak.tokens.sessions[0].secret_value, "lsid-secret-v1");

        // Corrupt both tokens.enc and tokens.enc.bak -> must recover from tokens.pre-update.enc
        std::fs::write(store.tokens_backup_file_path(), b"{corrupt").unwrap();
        let recovered_from_pre = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert_eq!(recovered_from_pre.tokens.sessions.len(), 1);
        assert_eq!(recovered_from_pre.tokens.sessions[0].secret_value, "lsid-secret-v1");

        // Lightweight downloads_history.json round-trip
        let mut dm = singularity_core::DownloadManager::default();
        dm.enqueue_download(
            "https://example.org/file.pdf",
            "file.pdf",
            None,
            Some("application/pdf"),
            Some(2048),
            true,
            None,
            now,
        );
        store.save_downloads_history(dm.records()).unwrap();
        let loaded_dl = store.load_downloads_history();
        assert_eq!(loaded_dl.len(), 1);
        assert_eq!(loaded_dl[0].filename, "file.pdf");

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_s1_pre_update_backup_purged_on_delete_clear_startup_and_transient_upsert_filtered() {
        let test_dir = unique_test_dir("singularity_s1_pre_update_and_upsert");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let now = unix_now();

        // 1. upsert_token must reject transient Google login cookies when kind == "cookie_session"
        store
            .upsert_token(EncryptedAuthTokenRecord {
                id: "Google::.accounts.google.com::__Host-GAPS".into(),
                provider: "Google".into(),
                domain: ".accounts.google.com".into(),
                path: "/".into(),
                token_name: "__Host-GAPS".into(),
                secret_value: "transient-challenge-cookie".into(),
                http_only: true,
                secure: true,
                same_site: Some("lax".into()),
                host_only: false,
                expires_unix: Some(now as i64 + 3600),
                updated_unix: now,
                kind: "cookie_session".into(),
            })
            .unwrap();
        assert!(
            store.tokens.sessions.is_empty(),
            "upsert_token must filter transient .accounts.google.com login cookies"
        );

        // 2. remove_tokens_by_provider_or_id must purge tokens.pre-update.enc so deleted tokens cannot resurrect
        store
            .upsert_token(EncryptedAuthTokenRecord {
                id: "Google::.google.com::__Secure-1PSID".into(),
                provider: "Google".into(),
                domain: ".google.com".into(),
                path: "/".into(),
                token_name: "__Secure-1PSID".into(),
                secret_value: "secret-a".into(),
                http_only: true,
                secure: true,
                same_site: Some("lax".into()),
                host_only: false,
                expires_unix: Some(now as i64 + 86_400),
                updated_unix: now,
                kind: "cookie_session".into(),
            })
            .unwrap();
        store.save_pre_update_tokens_backup().unwrap();
        assert!(store.tokens_pre_update_backup_file_path().is_file());
        assert_eq!(store.remove_tokens_by_provider_or_id("Google").unwrap(), 1);
        assert!(
            !store.tokens_pre_update_backup_file_path().exists(),
            "remove_tokens_by_provider_or_id must delete tokens.pre-update.enc"
        );

        // 3. clear_all_tokens must also purge tokens.pre-update.enc
        store
            .upsert_token(EncryptedAuthTokenRecord {
                id: "GitHub::.github.com::user_session".into(),
                provider: "GitHub".into(),
                domain: ".github.com".into(),
                path: "/".into(),
                token_name: "user_session".into(),
                secret_value: "secret-b".into(),
                http_only: true,
                secure: true,
                same_site: Some("lax".into()),
                host_only: false,
                expires_unix: Some(now as i64 + 86_400),
                updated_unix: now + 1,
                kind: "cookie_session".into(),
            })
            .unwrap();
        store.save_pre_update_tokens_backup().unwrap();
        assert!(store.tokens_pre_update_backup_file_path().is_file());
        store.clear_all_tokens().unwrap();
        assert!(
            !store.tokens_pre_update_backup_file_path().exists(),
            "clear_all_tokens must delete tokens.pre-update.enc"
        );

        // 4. purge_stale_pre_update_tokens_backup_at removes pre-update when tokens.enc is valid,
        //    but preserves it if both tokens.enc and tokens.enc.bak are corrupted.
        store.save_pre_update_tokens_backup().unwrap();
        purge_stale_pre_update_tokens_backup_at(&test_dir);
        assert!(
            !store.tokens_pre_update_backup_file_path().exists(),
            "startup maintenance must purge stale tokens.pre-update.enc when tokens.enc is healthy"
        );

        store.save_pre_update_tokens_backup().unwrap();
        std::fs::write(store.tokens_file_path(), b"{corrupt").unwrap();
        std::fs::write(store.tokens_backup_file_path(), b"{corrupt").unwrap();
        purge_stale_pre_update_tokens_backup_at(&test_dir);
        assert!(
            store.tokens_pre_update_backup_file_path().is_file(),
            "startup maintenance must preserve tokens.pre-update.enc if primary & backup are corrupted"
        );

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_sync_save_profile_and_delete_session_cancel_pending_async_snapshot() {
        let test_dir = unique_test_dir("singularity_fix05_sync_profile_race");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        store.record_history_in_memory("Sensitive Page", "https://sensitive.example/secret");
        store.profile.saved_tabs.push(SavedTabEntry {
            title: "Sensitive Tab".into(),
            url: "https://sensitive.example/secret".into(),
            media_time_sec: None,
            scroll_y: None,
            group_id: None,
            favicon_url: None,
        });

        // 1. Enqueue async profile snapshot with history, then immediately clear history and
        //    save synchronously before the 220ms coalescing window elapses.
        store.schedule_save_profile();
        store.profile.history.clear();
        store.save_profile().unwrap();
        store.flush_async_persistence();

        let loaded = load_profile(&test_dir).unwrap();
        assert!(
            loaded.history.is_empty(),
            "stale async profile snapshot must never resurrect history cleared by save_profile()"
        );
        let reopened = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert!(
            reopened.profile.history.is_empty(),
            "reopened store must observe empty history after sync save_profile()"
        );

        // 2. Enqueue async profile snapshot, then immediately delete the window session file.
        //    Flushing the async worker must NOT recreate the deleted session file.
        store.schedule_save_profile();
        store.delete_window_session();
        store.flush_async_persistence();
        assert!(
            !store.window_session_file_path().exists(),
            "stale async profile snapshot must never recreate a deleted window session file"
        );

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_async_save_profile_after_sync_save_invalidates_digest_cache() {
        let test_dir = unique_test_dir("singularity_fix05_digest_cache");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();

        // State A persisted asynchronously -> populates worker digest cache for (root, window_id).
        store.profile.default_search_engine = "brave".into();
        store.profile.history = vec![HistoryItem {
            title: "State A".into(),
            url: "https://state-a.example".into(),
            visited_unix: 1_700_000_001,
        }];
        let profile_a = store.profile.clone();
        store.schedule_save_profile();
        store.flush_async_persistence();
        assert_eq!(load_profile(&test_dir).unwrap().default_search_engine, "brave");

        // State B persisted synchronously -> must invalidate worker digest cache.
        store.profile.default_search_engine = "startpage".into();
        store.profile.history = vec![HistoryItem {
            title: "State B".into(),
            url: "https://state-b.example".into(),
            visited_unix: 1_700_000_002,
        }];
        store.save_profile().unwrap();
        assert_eq!(
            load_profile(&test_dir).unwrap().default_search_engine,
            "startpage"
        );

        // Revert back to exact State A and persist asynchronously -> worker must NOT skip write!
        store.profile = profile_a;
        store.schedule_save_profile();
        store.flush_async_persistence();

        let loaded = load_profile(&test_dir).unwrap();
        assert_eq!(
            loaded.default_search_engine, "brave",
            "async A -> sync B -> async A must persist A instead of skipping via stale digest cache"
        );
        assert_eq!(loaded.history.len(), 1);
        assert_eq!(loaded.history[0].url, "https://state-a.example");

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_sync_tokens_and_settings_cancel_pending_async_writes() {
        let test_dir = unique_test_dir("singularity_fix05_tokens_settings_race");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        let now = unix_now();
        let tok = EncryptedAuthTokenRecord {
            id: "Google::.google.com::__Secure-1PSID".into(),
            provider: "Google".into(),
            domain: ".google.com".into(),
            path: "/".into(),
            token_name: "__Secure-1PSID".into(),
            secret_value: "secret-async-token".into(),
            http_only: true,
            secure: true,
            same_site: Some("lax".into()),
            host_only: false,
            expires_unix: Some(now as i64 + 86_400),
            updated_unix: now,
            kind: "cookie_session".into(),
        };

        // 1. Schedule async token save, then immediately clear_all_tokens() synchronously.
        store.tokens.sessions.push(tok.clone());
        store.schedule_save_tokens();
        store.clear_all_tokens().unwrap();
        store.flush_async_persistence();

        let reopened = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert!(
            reopened.tokens.sessions.is_empty(),
            "stale async tokens snapshot must never resurrect tokens wiped by clear_all_tokens()"
        );

        // 2. Schedule async settings write, then immediately overwrite via save_settings_toml().
        store.schedule_save_settings_toml("theme = \"stale\"\n".into());
        store.save_settings_toml("theme = \"fresh\"\n").unwrap();
        store.flush_async_persistence();
        assert_eq!(
            store.load_settings_toml().as_deref(),
            Some("theme = \"fresh\"\n"),
            "stale async settings.toml snapshot must never overwrite synchronous save_settings_toml()"
        );

        // 3. If a pending async token snapshot is superseded by an idempotent upsert_token(),
        //    the pending in-memory token must still be flushed synchronously and not lost.
        let tok2 = EncryptedAuthTokenRecord {
            id: "GitHub::.github.com::user_session".into(),
            provider: "GitHub".into(),
            domain: ".github.com".into(),
            path: "/".into(),
            token_name: "user_session".into(),
            secret_value: "secret-pending-gh".into(),
            http_only: true,
            secure: true,
            same_site: Some("lax".into()),
            host_only: false,
            expires_unix: Some(now as i64 + 86_400),
            updated_unix: now + 10,
            kind: "cookie_session".into(),
        };
        store.tokens.sessions.push(tok2.clone());
        store.schedule_save_tokens();
        store.upsert_token(tok2.clone()).unwrap();
        store.flush_async_persistence();

        let reopened2 = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        assert!(
            reopened2.tokens.sessions.iter().any(|t| t.id == tok2.id),
            "superseding a pending async token save with an idempotent upsert_token must still persist it"
        );

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn test_opt08_session_digest_skips_session_rewrite_on_history_only_edit() {
        let test_dir = unique_test_dir("singularity_opt08_session_digest");
        let _ = std::fs::remove_dir_all(&test_dir);

        let mut store = RoamingSingularityStore::open_at(test_dir.clone()).unwrap();
        store.profile.saved_tabs = vec![SavedTabEntry {
            title: "Singularity".into(),
            url: "https://singularity.example/home".into(),
            media_time_sec: None,
            scroll_y: Some(100),
            group_id: None,
            favicon_url: None,
        }];
        store.save_profile().unwrap();

        let session_path = test_dir
            .join("sessions")
            .join(format!("{}.json", store.window_id()));
        assert!(session_path.is_file(), "window session file must exist after save_profile");
        let mtime_before = std::fs::metadata(&session_path)
            .unwrap()
            .modified()
            .unwrap();

        // Wait briefly so any rewrite would produce a distinct filesystem mtime
        std::thread::sleep(Duration::from_millis(35));

        // Mutate ONLY profile.history (session tabs/groups/geometry unchanged)
        store.record_history_in_memory("Rust Docs", "https://doc.rust-lang.org/std/");
        store.schedule_save_profile();
        store.flush_async_persistence();

        let mtime_after_history = std::fs::metadata(&session_path)
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(
            mtime_before, mtime_after_history,
            "history-only async save must NOT rewrite/fsync sessions/<wid>.json"
        );
        let profile_raw = std::fs::read_to_string(store.profile_file_path()).unwrap();
        assert!(
            profile_raw.contains("https://doc.rust-lang.org/std/"),
            "profile.json must still persist the updated history entry"
        );

        // Now mutate saved_tabs -> sessions/<wid>.json MUST be updated
        std::thread::sleep(Duration::from_millis(35));
        store.profile.saved_tabs.push(SavedTabEntry {
            title: "Second Tab".into(),
            url: "https://example.org/second".into(),
            media_time_sec: None,
            scroll_y: None,
            group_id: None,
            favicon_url: None,
        });
        store.schedule_save_profile();
        store.flush_async_persistence();

        let session_raw = std::fs::read_to_string(&session_path).unwrap();
        assert!(
            session_raw.contains("https://example.org/second"),
            "session file must update when saved_tabs changes"
        );

        // Verify schedule_atomic_file_write + backup mirror + flush_async_persistence
        let custom_file = test_dir.join("opt08_custom.json");
        let custom_bak = test_dir.join("opt08_custom.json.bak");
        store.schedule_atomic_file_write(custom_file.clone(), b"{\"ok\":true}".to_vec(), true);
        store.flush_async_persistence();
        assert_eq!(std::fs::read(&custom_file).unwrap(), b"{\"ok\":true}");
        assert_eq!(std::fs::read(&custom_bak).unwrap(), b"{\"ok\":true}");

        // Verify has_other_live_windows_at skips crash_checkpoint.json and own window_id
        std::fs::write(
            test_dir.join("sessions").join("crash_checkpoint.json"),
            b"{\"window_id\":\"crash_checkpoint\",\"pid\":1}",
        )
        .unwrap();
        assert!(!RoamingSingularityStore::has_other_live_windows_at(
            &test_dir,
            store.window_id()
        ));

        let _ = std::fs::remove_dir_all(&test_dir);
    }
}
