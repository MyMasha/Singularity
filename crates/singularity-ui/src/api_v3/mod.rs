//! Unified HTTP API v3.0 & Internal Pages (`browser://`) Router for Singularity Browser.
//!
//! Covers all 10 functional parity domains behind `server.rs`'s existing
//! constant-time `X-Singularity-Token`, `Host`, `Origin`, and `Sec-Fetch-Site` guards.

use crate::bookmarks_store::{
    BookmarkNodeKind, BookmarkTreeNode, ROOT_BOOKMARK_BAR, ROOT_MOBILE_BOOKMARKS,
    ROOT_OTHER_BOOKMARKS,
};
use crate::omnibox::{
    OmniboxBookmarkCandidate, OmniboxExtensionCandidate, OmniboxHistoryCandidate, OmniboxOpenTab,
    OmniboxQueryContext, OmniboxSettingCandidate,
};
use crate::history_store::HistoryQueryParams;
use crate::roaming_store::unix_now;
use crate::server::{HttpResponse, ParsedHttpRequest, ServerConfig};
use crate::shell::SingularityBrowserShell;
use singularity_core::{is_blocked_open_download_path, is_safe_auto_open_filename};
use rand_core::{OsRng, RngCore};
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

mod routes_browsing;
mod routes_downloads_media;
mod routes_extensions_perf;
mod routes_internal;
mod routes_tools_privacy;
mod routes_vault;
mod routes_workspace_sync;
#[cfg(test)]
mod tests;

pub(crate) use routes_internal::handle_browser_internal_page;
pub use routes_tools_privacy::{
    apply_permission_prompt_decision, evaluate_site_permissions, evaluate_site_permissions_at,
    map_cef_media_permissions_mask, map_cef_prompt_permissions_mask, normalize_permission_origin,
    parse_permission_kind, permission_kind_to_str, PermissionEvalOutcome,
};
pub use routes_vault::{
    build_vault_autofill_script, classify_password_form_submission, is_safe_autofill_origin,
    PasswordPromptCheck,
};
#[cfg(test)]
use routes_browsing::{parse_remote_search_suggestions, validate_remote_suggest_url};

const MAX_STAGE_REVIEW_CRX_BYTES: u64 = 32 * 1024 * 1024;

pub type CefDownloadControlHook = Arc<dyn Fn(u32, &str) + Send + Sync>;
type DownloadFsHook = Arc<dyn Fn(&str, &[String], &[String]) -> Result<(), String> + Send + Sync>;
type DownloadOpenDirHook = Arc<dyn Fn(Option<&str>) -> Result<(), String> + Send + Sync>;

static CEF_DOWNLOAD_CONTROL_HOOK: OnceLock<CefDownloadControlHook> = OnceLock::new();
static DOWNLOAD_OPEN_HOOK: OnceLock<DownloadFsHook> = OnceLock::new();
static DOWNLOAD_REVEAL_HOOK: OnceLock<DownloadFsHook> = OnceLock::new();
static DOWNLOAD_OPEN_DIR_HOOK: OnceLock<DownloadOpenDirHook> = OnceLock::new();

/// Registers the live CEF download control callback (`(cef_download_id, action)` where `action`
/// is `"pause" | "resume" | "cancel"`). Called by `windows_loop.rs` on Windows startup.
pub fn register_cef_download_control_hook(cb: CefDownloadControlHook) {
    let _ = CEF_DOWNLOAD_CONTROL_HOOK.set(cb);
}

/// Metadata-only cookie descriptor exposed to the UI and `/api/privacy/cookies`.
/// SECURITY: Intentionally omits `value` so cookie secrets can never be read, serialized, or logged.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CookieMetadataItem {
    pub name: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: String,
    pub expires_unix: Option<i64>,
}

/// Domain-grouped cookie metadata summary (never carries cookie values).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CookieDomainSummary {
    pub domain: String,
    pub count: usize,
    pub cookies: Vec<CookieMetadataItem>,
}

/// Thread-safe cross-platform hook for listing/deleting CEF cookies (metadata only) and clearing cache.
pub trait CefCookieControlHook: Send + Sync {
    fn list_cookies(&self) -> Vec<CookieDomainSummary>;
    fn delete_domain(&self, domain: &str) -> u32;
    fn delete_one(&self, domain: &str, name: &str, path: &str) -> bool;
    fn clear_all_cookies_and_cache(&self, clear_cookies: bool, clear_cache: bool);

    /// Clears cookies created at or after `cutoff_unix_secs` (or all cookies when `None`)
    /// and/or clears the HTTP browser cache.
    fn clear_cookies_and_cache_since(
        &self,
        clear_cookies: bool,
        clear_cache: bool,
        cutoff_unix_secs: Option<i64>,
    ) {
        #[cfg(target_os = "windows")]
        if cutoff_unix_secs.is_some() {
            crate::cef_runtime::clear_cookies_and_cache_since_cef(
                clear_cookies,
                clear_cache,
                cutoff_unix_secs,
            );
            return;
        }
        let _ = cutoff_unix_secs;
        self.clear_all_cookies_and_cache(clear_cookies, clear_cache);
    }
}

static CEF_COOKIE_CONTROL_HOOK: OnceLock<std::sync::RwLock<Option<Arc<dyn CefCookieControlHook>>>> =
    OnceLock::new();

const MAX_SECURITY_EXCEPTIONS: usize = 512;
const SECURITY_EXCEPTION_TTL: std::time::Duration = std::time::Duration::from_secs(3600);
const HTTP_ALLOW_ONCE_TTL: std::time::Duration = std::time::Duration::from_secs(300);

#[derive(Default)]
struct BoundedSecurityExceptionSet {
    entries: std::collections::HashMap<String, std::time::Instant>,
}

impl BoundedSecurityExceptionSet {
    fn insert(&mut self, key: String, ttl: std::time::Duration) {
        let now = std::time::Instant::now();
        self.entries
            .retain(|_, ts| now.saturating_duration_since(*ts) < ttl);
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_SECURITY_EXCEPTIONS {
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.entries.insert(key, now);
    }

    fn contains_fresh(&self, key: &str, ttl: std::time::Duration) -> bool {
        self.entries.get(key).is_some_and(|ts| ts.elapsed() < ttl)
    }

    fn take_fresh(&mut self, key: &str, ttl: std::time::Duration) -> bool {
        let now = std::time::Instant::now();
        self.entries
            .retain(|_, ts| now.saturating_duration_since(*ts) < ttl);
        self.entries
            .remove(key)
            .is_some_and(|ts| now.saturating_duration_since(ts) < ttl)
    }
}

static CERT_BYPASS_EXCEPTIONS: OnceLock<std::sync::RwLock<BoundedSecurityExceptionSet>> =
    OnceLock::new();
static HTTP_ALLOW_EXCEPTIONS: OnceLock<std::sync::RwLock<BoundedSecurityExceptionSet>> =
    OnceLock::new();

fn normalize_security_exception_token(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((_, rest)) = trimmed.split_once("://") {
        let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = if auth.starts_with('[') {
            auth.split(']')
                .next()
                .map(|s| s.trim_start_matches('['))
                .unwrap_or("")
        } else {
            auth.split(':').next().unwrap_or("")
        };
        host.trim().trim_end_matches('.').to_ascii_lowercase()
    } else {
        trimmed
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase()
    }
}

fn normalize_scoped_url_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let (scheme_raw, rest) = without_frag.split_once("://")?;
    let scheme = if scheme_raw.eq_ignore_ascii_case("https") {
        "https"
    } else if scheme_raw.eq_ignore_ascii_case("http") {
        "http"
    } else {
        return None;
    };
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host_port = if let Some(after_open) = authority.strip_prefix('[') {
        let (addr, tail) = after_open.split_once(']')?;
        let norm_addr = addr.trim().to_ascii_lowercase();
        if let Some(port_str) = tail.strip_prefix(':') {
            let port: u16 = port_str.parse().ok()?;
            if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
                format!("[{}]", norm_addr)
            } else {
                format!("[{}]:{}", norm_addr, port)
            }
        } else if tail.is_empty() {
            format!("[{}]", norm_addr)
        } else {
            return None;
        }
    } else {
        let (host_raw, port_opt) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        let norm_host = host_raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm_host.is_empty() {
            return None;
        }
        if let Some(p_str) = port_opt {
            let port: u16 = p_str.parse().ok()?;
            if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
                norm_host
            } else {
                format!("{}:{}", norm_host, port)
            }
        } else {
            norm_host
        }
    };
    let pq = if path_and_query.is_empty() {
        "/"
    } else if path_and_query.starts_with('?') {
        // Normalize bare query URLs to include root slash.
        return Some(format!("{}://{}/{}", scheme, host_port, path_and_query));
    } else {
        path_and_query
    };
    Some(format!("{}://{}{}", scheme, host_port, pq))
}

fn security_exception_scope_key(indicator: &str) -> Option<String> {
    let trimmed = indicator.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        normalize_scoped_url_key(trimmed).map(|u| format!("url:{}", u))
    } else {
        let host = normalize_security_exception_token(trimmed);
        (!host.is_empty()).then(|| format!("host:{}", host))
    }
}

pub(crate) fn record_cert_bypass_exception(indicator: &str) {
    let Some(key) = security_exception_scope_key(indicator) else {
        return;
    };
    let lock = CERT_BYPASS_EXCEPTIONS.get_or_init(|| std::sync::RwLock::new(Default::default()));
    let mut guard = lock.write().unwrap_or_else(|e| e.into_inner());
    guard.insert(key, SECURITY_EXCEPTION_TTL);
}

pub(crate) fn record_allow_http_once_exception(indicator: &str) {
    let Some(key) = security_exception_scope_key(indicator) else {
        return;
    };
    let lock = HTTP_ALLOW_EXCEPTIONS.get_or_init(|| std::sync::RwLock::new(Default::default()));
    let mut guard = lock.write().unwrap_or_else(|e| e.into_inner());
    guard.insert(key, HTTP_ALLOW_ONCE_TTL);
}

static DOWNLOADS_REVISION: AtomicU64 = AtomicU64::new(1);
static HAS_ACTIVE_DOWNLOADS: AtomicBool = AtomicBool::new(false);

pub(crate) fn downloads_revision() -> u64 {
    DOWNLOADS_REVISION.load(Ordering::Acquire)
}

pub(crate) fn bump_downloads_revision() -> u64 {
    DOWNLOADS_REVISION.fetch_add(1, Ordering::AcqRel) + 1
}

pub(crate) fn has_active_downloads() -> bool {
    HAS_ACTIVE_DOWNLOADS.load(Ordering::Acquire)
}

pub(crate) fn set_has_active_downloads(active: bool) {
    HAS_ACTIVE_DOWNLOADS.store(active, Ordering::Release);
}

static OMNIBOX_MIRROR_GEN: AtomicU64 = AtomicU64::new(1);

pub(crate) fn invalidate_omnibox_mirror() {
    OMNIBOX_MIRROR_GEN.fetch_add(1, Ordering::AcqRel);
}

#[derive(Clone)]
struct OmniboxMirrorHistoryItem {
    url: String,
    title: String,
    visit_count: u32,
    typed_count: u32,
    last_visit_unix: u64,
    favicon_url: Option<String>,
}

struct OmniboxMirrorBookmarkItem {
    id: String,
    url: String,
    title: String,
    nickname: Option<String>,
    visit_count: u32,
    last_visited_unix: Option<u64>,
    canon: String,
    host_lower: String,
}

struct OmniboxReadMirror {
    root_dir: PathBuf,
    generation: u64,
    is_private: bool,
    engine: crate::omnibox::OmniboxEngine,
    saved_tabs: Vec<OmniboxOpenTab>,
    history_items: Vec<OmniboxMirrorHistoryItem>,
    profile_history: Vec<(String, String, u64)>,
    store_bookmarks: Vec<OmniboxMirrorBookmarkItem>,
    store_bookmark_canons: HashSet<String>,
    profile_bookmarks: Vec<(String, String, String, String)>,
}

fn omnibox_read_mirror() -> &'static Arc<RwLock<Option<OmniboxReadMirror>>> {
    static MIRROR: OnceLock<Arc<RwLock<Option<OmniboxReadMirror>>>> = OnceLock::new();
    MIRROR.get_or_init(|| Arc::new(RwLock::new(None)))
}

/// Checks whether a session certificate bypass exception was granted for `host` or `url`.
/// Strictly isolated from `allow_http_once` and `threat_guard` session exceptions.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn is_cert_bypassed(
    _shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
    host: &str,
    url: &str,
) -> bool {
    let Some(lock) = CERT_BYPASS_EXCEPTIONS.get() else {
        return false;
    };
    let url_key = normalize_scoped_url_key(url).map(|u| format!("url:{}", u));
    let host_norm = normalize_security_exception_token(host);
    let host_key = (!host_norm.is_empty()).then(|| format!("host:{}", host_norm));
    let guard = lock.read().unwrap_or_else(|e| e.into_inner());
    url_key
        .as_deref()
        .is_some_and(|k| guard.contains_fresh(k, SECURITY_EXCEPTION_TTL))
        || host_key
            .as_deref()
            .is_some_and(|k| guard.contains_fresh(k, SECURITY_EXCEPTION_TTL))
}

/// Checks and consumes a one-time plaintext HTTP exception (`allow_http_once`) for `host` or `url`.
/// Strictly isolated from TLS certificate bypasses and `threat_guard` session exceptions.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn is_http_allowed_for_host_or_url(
    _shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
    host: &str,
    url: &str,
) -> bool {
    let Some(lock) = HTTP_ALLOW_EXCEPTIONS.get() else {
        return false;
    };
    let url_key = normalize_scoped_url_key(url).map(|u| format!("url:{}", u));
    let host_norm = normalize_security_exception_token(host);
    let host_key = (!host_norm.is_empty()).then(|| format!("host:{}", host_norm));
    let mut guard = lock.write().unwrap_or_else(|e| e.into_inner());
    if url_key
        .as_deref()
        .is_some_and(|k| guard.take_fresh(k, HTTP_ALLOW_ONCE_TTL))
    {
        return true;
    }
    host_key
        .as_deref()
        .is_some_and(|k| guard.take_fresh(k, HTTP_ALLOW_ONCE_TTL))
}

/// Registers the live CEF cookie & cache control hook. Called by `windows_loop.rs` on Windows startup.
pub fn register_cef_cookie_control_hook(hook: Arc<dyn CefCookieControlHook>) {
    let lock = CEF_COOKIE_CONTROL_HOOK.get_or_init(|| std::sync::RwLock::new(None));
    let mut guard = lock.write().unwrap_or_else(|e| e.into_inner());
    *guard = Some(hook);
}

pub(crate) fn get_cef_cookie_control_hook() -> Option<Arc<dyn CefCookieControlHook>> {
    let lock = CEF_COOKIE_CONTROL_HOOK.get()?;
    lock.read().unwrap_or_else(|e| e.into_inner()).clone()
}

#[cfg(test)]
pub(crate) fn clear_cef_cookie_control_hook() {
    if let Some(lock) = CEF_COOKIE_CONTROL_HOOK.get() {
        let mut guard = lock.write().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }
}

/// Registers the native OS open/reveal/open-folder hooks (backed by `win32_native` on Windows).
#[cfg(target_os = "windows")]
pub(crate) fn register_download_fs_hooks(
    open_fn: DownloadFsHook,
    reveal_fn: DownloadFsHook,
    open_dir_fn: DownloadOpenDirHook,
) {
    let _ = DOWNLOAD_OPEN_HOOK.set(open_fn);
    let _ = DOWNLOAD_REVEAL_HOOK.set(reveal_fn);
    let _ = DOWNLOAD_OPEN_DIR_HOOK.set(open_dir_fn);
}

const PENDING_PASSWORD_PROMPT_TTL_SECS: u64 = 300;
#[cfg(any(target_os = "windows", test))]
const MAX_PENDING_PASSWORD_PROMPTS: usize = 16;

struct PendingPasswordPrompt {
    domain: String,
    origin: String,
    username: String,
    password: Zeroizing<String>,
    created_unix: u64,
}

static PENDING_PASSWORD_PROMPTS: OnceLock<Mutex<HashMap<String, PendingPasswordPrompt>>> =
    OnceLock::new();

fn pending_password_prompts_store() -> &'static Mutex<HashMap<String, PendingPasswordPrompt>> {
    PENDING_PASSWORD_PROMPTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn prune_expired_pending_prompts(map: &mut HashMap<String, PendingPasswordPrompt>, now: u64) {
    map.retain(|_, entry| now.saturating_sub(entry.created_unix) <= PENDING_PASSWORD_PROMPT_TTL_SECS);
}

/// Registers a captured password in a short-lived Rust-only `Zeroizing<String>` store and returns
/// an opaque CSPRNG `prompt_id` so cleartext passwords never travel through UI IPC or floating
/// popover state (`FloatingPopoverState.pending_open` / `window.__sgPendingPopover`).
#[cfg(any(target_os = "windows", test))]
pub(crate) fn register_pending_password_prompt(
    domain: String,
    origin: String,
    username: String,
    password: Zeroizing<String>,
) -> String {
    let mut rnd = [0u8; 16];
    OsRng.fill_bytes(&mut rnd);
    let prompt_id = hex::encode(rnd);
    let now = unix_now();
    let mut map = pending_password_prompts_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    prune_expired_pending_prompts(&mut map, now);
    while map.len() >= MAX_PENDING_PASSWORD_PROMPTS {
        let oldest_key = map
            .iter()
            .min_by_key(|(_, v)| v.created_unix)
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest_key {
            map.remove(&k);
        } else {
            break;
        }
    }
    map.insert(
        prompt_id.clone(),
        PendingPasswordPrompt {
            domain,
            origin,
            username,
            password,
            created_unix: now,
        },
    );
    prompt_id
}

fn peek_pending_password_prompt(prompt_id: &str) -> Option<(String, String, String, Zeroizing<String>)> {
    let trimmed = prompt_id.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let now = unix_now();
    let mut map = pending_password_prompts_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    prune_expired_pending_prompts(&mut map, now);
    map.get(trimmed).map(|e| {
        (
            e.domain.clone(),
            e.origin.clone(),
            e.username.clone(),
            e.password.clone(),
        )
    })
}

fn take_pending_password_prompt(prompt_id: &str) -> Option<PendingPasswordPrompt> {
    let trimmed = prompt_id.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let now = unix_now();
    let mut map = pending_password_prompts_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    prune_expired_pending_prompts(&mut map, now);
    map.remove(trimmed)
}

const DOWNLOAD_FILE_EXISTS_CACHE_TTL: Duration = Duration::from_secs(2);
const DOWNLOAD_FILE_EXISTS_CACHE_MAX_ENTRIES: usize = 1024;

static DOWNLOAD_FILE_EXISTS_CACHE: OnceLock<Mutex<HashMap<String, (bool, Instant)>>> =
    OnceLock::new();

fn cached_download_file_exists(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return false;
    }
    let cache = DOWNLOAD_FILE_EXISTS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let now = Instant::now();
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&(exists, ts)) = guard.get(trimmed) {
            if now.saturating_duration_since(ts) < DOWNLOAD_FILE_EXISTS_CACHE_TTL {
                return exists;
            }
        }
    }
    let exists = Path::new(trimmed).is_file();
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= DOWNLOAD_FILE_EXISTS_CACHE_MAX_ENTRIES {
        guard.retain(|_, &mut (_, ts)| {
            now.saturating_duration_since(ts) < DOWNLOAD_FILE_EXISTS_CACHE_TTL
        });
        if guard.len() >= DOWNLOAD_FILE_EXISTS_CACHE_MAX_ENTRIES {
            guard.clear();
        }
    }
    guard.insert(trimmed.to_string(), (exists, now));
    exists
}

/// Unified hardened local path verification shared across download open/reveal fallback,
/// `/api/downloads/verify_sha256`, and `/api/extensions/stage_review`:
/// - Rejects UNC/device paths, traversal (`..`), non-disk prefixes, relative paths, and NTFS ADS (`:`).
/// - Verifies leaf metadata (regular file or directory, no symlink/reparse point) and optional max byte size.
/// - Walks every ancestor directory via `symlink_metadata` to reject symlink/junction/reparse traversal.
/// - Canonicalizes and rejects resolved `\\?\UNC\` network paths.
fn verify_safe_local_path(
    raw_path: &str,
    expect_file: bool,
    max_len: Option<usize>,
    max_file_bytes: Option<u64>,
) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if let Some(limit) = max_len {
        if trimmed.len() > limit {
            return Err("Path exceeds maximum allowed length.".to_string());
        }
    }
    if is_unc_or_device_path(trimmed) || has_parent_dir_component(trimmed) {
        return Err("Invalid or disallowed local path.".to_string());
    }
    let target = Path::new(trimmed);
    if !target.is_absolute() {
        return Err("Path must be absolute.".to_string());
    }
    for comp in target.components() {
        match comp {
            Component::ParentDir => return Err("Path traversal is not permitted.".to_string()),
            Component::Prefix(pref) => {
                if !matches!(pref.kind(), std::path::Prefix::Disk(_)) {
                    return Err("Only local drive paths are permitted.".to_string());
                }
            }
            Component::Normal(seg) if seg.to_string_lossy().contains(':') => {
                return Err("Alternate data streams are not permitted.".to_string());
            }
            _ => {}
        }
    }
    let meta = std::fs::symlink_metadata(target)
        .map_err(|_| "Target path does not exist or is not accessible.".to_string())?;
    let expected_kind_ok = if expect_file {
        meta.file_type().is_file()
    } else {
        meta.file_type().is_dir()
    };
    if is_unsafe_symlink_or_reparse(target, &meta) || !expected_kind_ok {
        return Err(if expect_file {
            "Target must be an existing regular file.".to_string()
        } else {
            "Target must be an existing directory.".to_string()
        });
    }
    if let Some(max_bytes) = max_file_bytes {
        if meta.len() > max_bytes {
            return Err(format!(
                "Target file exceeds maximum size limit ({} bytes).",
                max_bytes
            ));
        }
    }
    for anc in target.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc.parent().is_none() {
            break;
        }
        let ameta = std::fs::symlink_metadata(anc)
            .map_err(|_| "Parent directory is not accessible.".to_string())?;
        if is_unsafe_symlink_or_reparse(anc, &ameta) {
            return Err("Symbolic links or reparse points in path are not permitted.".to_string());
        }
    }
    let canon = std::fs::canonicalize(target)
        .map_err(|_| "Unable to resolve canonical path.".to_string())?;
    if is_unc_canonical_path(&canon) {
        return Err("UNC network paths are not permitted.".to_string());
    }
    Ok(canon)
}

#[inline]
pub(super) fn is_unc_canonical_path(canon: &Path) -> bool {
    let s = canon.to_string_lossy();
    s.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("\\\\?\\UNC\\"))
}

fn validate_fallback_download_target(
    raw_path: &str,
    tracked_paths: &[String],
) -> Result<PathBuf, String> {
    let canon_target = verify_safe_local_path(raw_path, true, None, None)?;
    let target_name = canon_target.file_name();
    for tracked in tracked_paths {
        let tracked_trimmed = tracked.trim();
        if tracked_trimmed.is_empty() {
            continue;
        }
        // Fast O(1) filename pre-filter: since `verify_safe_local_path` rejects symlinks/reparse
        // points on both leaf and ancestors, any matching tracked path must share the leaf filename.
        if let (Some(tn), Some(cand_name)) = (target_name, Path::new(tracked_trimmed).file_name()) {
            #[cfg(target_os = "windows")]
            let name_eq = tn
                .to_string_lossy()
                .eq_ignore_ascii_case(&cand_name.to_string_lossy());
            #[cfg(not(target_os = "windows"))]
            let name_eq = tn == cand_name;
            if !name_eq {
                continue;
            }
        }
        if let Ok(ct) = verify_safe_local_path(tracked_trimmed, true, None, None) {
            if ct == canon_target {
                return Ok(canon_target);
            }
        }
    }
    Err("Only tracked downloaded files may be opened or revealed.".to_string())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::common::resolve_verified_os_opener;

const BLOCKED_OPEN_DOWNLOAD_ERR: &str =
    "Opening executable or potentially dangerous file types directly is blocked; use Show in Folder instead.";

fn invoke_open_download_file(
    path: &str,
    allowed_dirs: &[String],
    tracked_paths: &[String],
) -> Result<(), String> {
    if is_blocked_open_download_path(path) {
        return Err(BLOCKED_OPEN_DOWNLOAD_ERR.to_string());
    }
    if let Some(hook) = DOWNLOAD_OPEN_HOOK.get() {
        return hook(path, allowed_dirs, tracked_paths);
    }
    let canon = validate_fallback_download_target(path, tracked_paths)?;
    if is_blocked_open_download_path(&canon.to_string_lossy()) {
        return Err(BLOCKED_OPEN_DOWNLOAD_ERR.to_string());
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let opener = resolve_verified_os_opener()?;
        std::process::Command::new(opener)
            .arg(&canon)
            .spawn()
            .map_err(|e| format!("Failed to open file: {}", e))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = canon;
        Err("Native download open hook not registered.".to_string())
    }
}

fn invoke_reveal_download_file(
    path: &str,
    allowed_dirs: &[String],
    tracked_paths: &[String],
) -> Result<(), String> {
    if let Some(hook) = DOWNLOAD_REVEAL_HOOK.get() {
        return hook(path, allowed_dirs, tracked_paths);
    }
    let canon = validate_fallback_download_target(path, tracked_paths)?;
    #[cfg(target_os = "macos")]
    {
        let opener = resolve_verified_os_opener()?;
        std::process::Command::new(opener)
            .arg("-R")
            .arg(&canon)
            .spawn()
            .map_err(|e| format!("Failed to reveal file: {}", e))?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let opener = resolve_verified_os_opener()?;
        let parent = canon.parent().unwrap_or(&canon);
        std::process::Command::new(opener)
            .arg(parent)
            .spawn()
            .map_err(|e| format!("Failed to reveal file: {}", e))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = canon;
        Err("Native download reveal hook not registered.".to_string())
    }
}

fn invoke_open_downloads_folder(custom_dir: Option<&str>) -> Result<(), String> {
    if let Some(hook) = DOWNLOAD_OPEN_DIR_HOOK.get() {
        return hook(custom_dir);
    }
    let fallback_dir = custom_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(crate::server::resolve_downloads_dir);
    let canon = verify_safe_local_path(&fallback_dir.to_string_lossy(), false, None, None)?;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let opener = resolve_verified_os_opener()?;
        std::process::Command::new(opener)
            .arg(&canon)
            .spawn()
            .map_err(|e| format!("Failed to open downloads folder: {}", e))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = canon;
        Err("Native downloads folder hook not registered.".to_string())
    }
}

#[inline]
fn is_dangerous_auto_open_filename(filename: &str) -> bool {
    !is_safe_auto_open_filename(filename)
}

fn is_unc_or_device_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.is_empty()
        || trimmed.bytes().any(|b| b <= 0x1f || b == 0x7f)
        || trimmed.starts_with("\\\\")
        || trimmed.starts_with("//")
}

fn has_parent_dir_component(raw: &str) -> bool {
    raw.split(['/', '\\']).any(|seg| seg == "..")
        || Path::new(raw)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
}

#[cfg(target_os = "windows")]
fn is_benign_windows_reparse_tag(tag: u32) -> bool {
    // Cloud Files / OneDrive Known Folder Move (`IO_REPARSE_TAG_CLOUD` .. `IO_REPARSE_TAG_CLOUD_F`)
    const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0xFFFF_0000;
    const IO_REPARSE_TAG_CLOUD_PREFIX: u32 = 0x9000_0000;
    // Windows Overlay Filter (NTFS compact compression) & Data Deduplication
    const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;
    const IO_REPARSE_TAG_DEDUP: u32 = 0x8000_0013;

    (tag & IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD_PREFIX
        || tag == IO_REPARSE_TAG_WOF
        || tag == IO_REPARSE_TAG_DEDUP
}

#[cfg(target_os = "windows")]
fn query_windows_reparse_tag(path: &Path) -> Option<u32> {
    use std::os::windows::ffi::OsStrExt;
    #[repr(C)]
    struct Win32FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }
    #[repr(C)]
    struct Win32FindDataW {
        dw_file_attributes: u32,
        ft_creation_time: Win32FileTime,
        ft_last_access_time: Win32FileTime,
        ft_last_write_time: Win32FileTime,
        n_file_size_high: u32,
        n_file_size_low: u32,
        dw_reserved0: u32,
        dw_reserved1: u32,
        c_file_name: [u16; 260],
        c_alternate_file_name: [u16; 14],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn FindFirstFileW(
            lp_file_name: *const u16,
            lp_find_file_data: *mut Win32FindDataW,
        ) -> isize;
        fn FindClose(h_find_file: isize) -> i32;
    }

    // `FindFirstFileW` rejects trailing backslashes on directories (except drive roots).
    let raw = path.to_string_lossy();
    let trimmed = if raw.len() > 3 {
        raw.trim_end_matches(['\\', '/'])
    } else {
        raw.as_ref()
    };
    let wide: Vec<u16> = std::ffi::OsStr::new(trimmed)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut data: Win32FindDataW = unsafe { std::mem::zeroed() };
    let handle = unsafe { FindFirstFileW(wide.as_ptr(), &mut data) };
    if handle == -1isize || handle == 0 {
        return None;
    }
    unsafe {
        let _ = FindClose(handle);
    }
    Some(data.dw_reserved0)
}

/// Returns `true` if `path`/`meta` is a symlink, NTFS junction/mount-point, or unknown/unsafe
/// Windows reparse point. Permits verified benign OS filesystem reparse tags on Windows (OneDrive
/// Cloud Files, WOF compression, Dedup) so user Downloads folders synced with OneDrive work.
pub(crate) fn is_unsafe_symlink_or_reparse(path: &Path, meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return match query_windows_reparse_tag(path) {
                Some(tag) => !is_benign_windows_reparse_tag(tag),
                None => true,
            };
        }
    }
    #[cfg(not(target_os = "windows"))]
    let _ = path;
    false
}

// ============================================================================
// EXTENSIBLE API V3 ROUTE MODULE & REQUEST CONTEXT ARCHITECTURE
// ============================================================================

/// Shared per-request context passed to every [`ApiRouteModule`] handler.
pub(crate) struct RouteContext<'a> {
    pub(crate) path: &'a str,
    pub(crate) req: &'a ParsedHttpRequest,
    pub(crate) params: &'a HashMap<String, String>,
    pub(crate) shell_mutex: &'a Arc<Mutex<SingularityBrowserShell>>,
    pub(crate) cfg: Option<&'a ServerConfig>,
}

impl<'a> RouteContext<'a> {
    #[inline]
    pub(crate) fn new(
        req: &'a ParsedHttpRequest,
        params: &'a HashMap<String, String>,
        shell_mutex: &'a Arc<Mutex<SingularityBrowserShell>>,
        cfg: Option<&'a ServerConfig>,
    ) -> Self {
        Self {
            path: req.path.as_str(),
            req,
            params,
            shell_mutex,
            cfg,
        }
    }

    #[inline]
    pub(super) fn is_post(&self) -> bool {
        self.req.method == "POST"
    }

    #[inline]
    pub(super) fn lock_shell(&self) -> MutexGuard<'a, SingularityBrowserShell> {
        lock_shell(self.shell_mutex)
    }

    #[inline]
    pub(super) fn require_post(&self) -> Result<(), HttpResponse> {
        if self.req.method != "POST" {
            return Err(HttpResponse::json_bytes(
                "405 Method Not Allowed",
                b"{\"error\":\"POST method required.\"}",
            ));
        }
        Ok(())
    }

    #[inline]
    pub(super) fn require_get(&self) -> Result<(), HttpResponse> {
        if !self.req.method.eq_ignore_ascii_case("GET") {
            return Err(err_json("405 Method Not Allowed", "GET required"));
        }
        Ok(())
    }

    #[inline]
    pub(super) fn parse_json_strict(&self) -> Result<serde_json::Value, HttpResponse> {
        parse_json_body_strict(self.req)
    }

    #[inline]
    pub(super) fn post_json(&self) -> Result<serde_json::Value, HttpResponse> {
        require_post(self.req)
    }

    #[inline]
    pub(super) fn param(&self, key: &str) -> &'a str {
        param_str(self.params, key)
    }

    #[inline]
    pub(super) fn param_flag(&self, key: &str) -> bool {
        param_flag(self.params, key)
    }

    #[inline]
    pub(super) fn param_usize_clamped(
        &self,
        key: &str,
        default: usize,
        min: usize,
        max: usize,
    ) -> usize {
        self.params
            .get(key)
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(default)
            .clamp(min, max)
    }
}

/// Extensible domain router trait for API v3 endpoint groups.
///
/// To add a new API v3 domain group:
/// 1. Implement `ApiRouteModule` for a zero-sized unit struct with its owned path `prefixes()`.
/// 2. Append `&your_module::YourRoutes` to [`API_V3_MODULES`].
pub(crate) trait ApiRouteModule: Sync {
    /// Stable human-readable domain identifier for diagnostics & registry introspection.
    #[allow(dead_code)]
    fn name(&self) -> &'static str;

    /// Disjoint URL path prefixes owned by this module (O(1) pre-filter before entering match table).
    fn prefixes(&self) -> &'static [&'static str];

    /// Attempts to handle `ctx.path`; returns `None` if the route is not owned by this module.
    fn handle(&self, ctx: &RouteContext<'_>) -> Option<HttpResponse>;
}

/// Strict JSON body parser for API v3 endpoints:
/// - Empty or ASCII-whitespace-only bodies return an empty JSON object `{}`.
/// - Malformed non-empty JSON payloads fail cleanly with `400 Bad Request` instead of silently
///   substituting `{}`.
pub(super) fn parse_json_body_strict(req: &ParsedHttpRequest) -> Result<serde_json::Value, HttpResponse> {
    if req.body.is_empty() || req.body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(serde_json::Value::Object(serde_json::Map::new()));
    }
    serde_json::from_slice(&req.body)
        .map_err(|_| err_json("400 Bad Request", "Invalid JSON request body"))
}

/// Enforces `POST` on mutating / secret-handling v3 endpoints and strictly parses the JSON body.
pub(super) fn require_post(req: &ParsedHttpRequest) -> Result<serde_json::Value, HttpResponse> {
    if req.method != "POST" {
        return Err(HttpResponse::json_bytes(
            "405 Method Not Allowed",
            b"{\"error\":\"POST method required.\"}",
        ));
    }
    parse_json_body_strict(req)
}

macro_rules! try_resp {
    ($expr:expr) => {
        match $expr {
            Ok(v) => v,
            Err(r) => return Some(r),
        }
    };
}
pub(super) use try_resp;

#[inline]
pub(super) fn lock_shell(
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> MutexGuard<'_, SingularityBrowserShell> {
    shell_mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[inline]
pub(super) fn jstr<'a>(body: &'a serde_json::Value, key: &str) -> &'a str {
    body.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

#[inline]
pub(super) fn jstr_or<'a>(body: &'a serde_json::Value, key: &str, default: &'a str) -> &'a str {
    body.get(key).and_then(|v| v.as_str()).unwrap_or(default)
}

#[inline]
pub(super) fn jstr_opt<'a>(body: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    body.get(key).and_then(|v| v.as_str())
}

#[inline]
pub(super) fn jbool(body: &serde_json::Value, key: &str, default: bool) -> bool {
    body.get(key).and_then(|v| v.as_bool()).unwrap_or(default)
}

#[inline]
pub(super) fn ju64(body: &serde_json::Value, key: &str, default: u64) -> u64 {
    body.get(key).and_then(|v| v.as_u64()).unwrap_or(default)
}

pub(super) fn jstr_vec_bounded(
    body: &serde_json::Value,
    key: &str,
    max_items: usize,
    max_item_bytes: usize,
) -> Vec<String> {
    body.get(key)
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .take(max_items)
                .filter_map(|x| x.as_str())
                .filter(|s| s.len() <= max_item_bytes && !has_control_chars(s))
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn deserialize_json<T: serde::de::DeserializeOwned>(
    val: serde_json::Value,
    err_msg: &str,
) -> Result<T, HttpResponse> {
    serde_json::from_value(val).map_err(|_| err_json("400 Bad Request", err_msg))
}

pub(super) fn deserialize_field<T: serde::de::DeserializeOwned>(
    body: &serde_json::Value,
    key: &str,
    err_msg: &str,
) -> Result<T, HttpResponse> {
    let raw = body.get(key).cloned().unwrap_or(serde_json::Value::Null);
    serde_json::from_value(raw).map_err(|_| err_json("400 Bad Request", err_msg))
}

#[inline]
pub(super) fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

pub(super) fn validate_nonempty_str<'a>(
    raw: &'a str,
    field: &str,
    max_len: usize,
) -> Result<&'a str, HttpResponse> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len || has_control_chars(trimmed) {
        return Err(err_json(
            "400 Bad Request",
            format!("Invalid or missing '{field}'"),
        ));
    }
    Ok(trimmed)
}

pub(super) fn validate_bounded_str<'a>(
    raw: &'a str,
    field: &str,
    max_len: usize,
    allow_newlines: bool,
) -> Result<&'a str, HttpResponse> {
    if raw.len() > max_len {
        return Err(err_json(
            "400 Bad Request",
            format!("Field '{field}' exceeds maximum length ({max_len} bytes)"),
        ));
    }
    let bad_ctrl = if allow_newlines {
        raw.bytes()
            .any(|b| (b <= 0x1f && !matches!(b, b'\n' | b'\r' | b'\t')) || b == 0x7f)
    } else {
        has_control_chars(raw)
    };
    if bad_ctrl {
        return Err(err_json(
            "400 Bad Request",
            format!("Field '{field}' contains disallowed control characters"),
        ));
    }
    Ok(raw)
}

pub(super) fn validate_slug_id<'a>(
    raw: &'a str,
    field: &str,
    max_len: usize,
    allow_dot: bool,
) -> Result<&'a str, HttpResponse> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_') || (allow_dot && b == b'.')
        })
    {
        return Err(err_json(
            "400 Bad Request",
            format!("Invalid or missing '{field}'"),
        ));
    }
    Ok(trimmed)
}

pub(super) fn validate_http_url<'a>(
    raw: &'a str,
    max_len: usize,
    err_msg: &str,
) -> Result<&'a str, HttpResponse> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || has_control_chars(trimmed)
        || crate::server::parse_http_url_authority(trimmed).is_err()
    {
        return Err(err_json("400 Bad Request", err_msg));
    }
    Ok(trimmed)
}

pub(super) fn j_opt_usize(
    body: &serde_json::Value,
    key: &str,
    default: usize,
    err_msg: &str,
) -> Result<usize, HttpResponse> {
    match body.get(key) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| err_json("400 Bad Request", err_msg)),
    }
}

pub(super) fn j_opt_usize_opt(
    body: &serde_json::Value,
    key: &str,
    err_msg: &str,
) -> Result<Option<usize>, HttpResponse> {
    match body.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| err_json("400 Bad Request", err_msg)),
    }
}

pub(super) fn j_opt_u32(
    body: &serde_json::Value,
    key: &str,
    default: u32,
    err_msg: &str,
) -> Result<u32, HttpResponse> {
    match body.get(key) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| err_json("400 Bad Request", err_msg)),
    }
}

pub(super) fn j_opt_u64(
    body: &serde_json::Value,
    key: &str,
    default: u64,
    err_msg: &str,
) -> Result<u64, HttpResponse> {
    match body.get(key) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| err_json("400 Bad Request", err_msg)),
    }
}

pub(super) fn j_opt_u8_max(
    body: &serde_json::Value,
    key: &str,
    default: u8,
    max: u8,
    err_msg: &str,
) -> Result<u8, HttpResponse> {
    match body.get(key) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(v) => match v.as_u64() {
            Some(n) if n <= u64::from(max) => Ok(n as u8),
            _ => Err(err_json("400 Bad Request", err_msg)),
        },
    }
}

pub(super) fn j_opt_finite_f64(
    body: &serde_json::Value,
    key: &str,
    err_msg: &str,
) -> Result<Option<f64>, HttpResponse> {
    match body.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => match v.as_f64() {
            Some(f) if f.is_finite() => Ok(Some(f)),
            _ => Err(err_json("400 Bad Request", err_msg)),
        },
    }
}

#[inline]
fn param_str<'a>(params: &'a HashMap<String, String>, key: &str) -> &'a str {
    params.get(key).map(String::as_str).unwrap_or("")
}

#[inline]
fn param_flag(params: &HashMap<String, String>, key: &str) -> bool {
    params.get(key).is_some_and(|v| v == "1" || v == "true")
}

#[inline]
pub(super) fn ok_true() -> HttpResponse {
    HttpResponse::json_ok_true()
}

#[inline]
pub(super) fn ok_flag(ok: bool) -> HttpResponse {
    HttpResponse::json_ok_flag(ok)
}

#[inline]
pub(super) fn ok_or_bad_req<E: std::fmt::Display>(res: Result<(), E>) -> HttpResponse {
    match res {
        Ok(()) => ok_true(),
        Err(e) => err_json("400 Bad Request", e.to_string()),
    }
}

pub(super) fn finish_ok_json(res: Result<Vec<u8>, serde_json::Error>) -> HttpResponse {
    match res {
        Ok(bytes) => HttpResponse::new("200 OK", "application/json; charset=utf-8", bytes),
        Err(e) => HttpResponse::json_error("500 Internal Server Error", &e.to_string()),
    }
}

#[inline]
pub(super) fn ok_json<T: serde::Serialize>(val: &T) -> HttpResponse {
    finish_ok_json(serde_json::to_vec(val))
}

#[inline]
pub(super) fn err_json(status: &'static str, msg: impl AsRef<str>) -> HttpResponse {
    HttpResponse::json_error(status, msg.as_ref())
}

fn parse_nonzero_port(p_str: &str) -> Option<u16> {
    if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    p_str.parse::<u16>().ok().filter(|&p| p > 0)
}

/// Strictly parses an HTTP(S) URL or origin into its canonical lowercase origin
/// (`scheme://host[:port]`, default ports `:443`/`:80` omitted, path/query/fragment stripped).
///
/// Rejects non-HTTP(S) schemes (`javascript:`, `file:`, `data:`, `blob:`, `about:`), userinfo
/// (`user@host`), backslashes (`\`), whitespace, control characters, malformed host labels, and
/// zero/invalid ports.
///
/// When `require_secure_or_loopback` is `true`, public `http://` origins are rejected and only
/// `https://` or loopback `http://localhost` / `http://127.0.0.1` / `http://[::1]` are accepted.
pub(super) fn parse_canonical_http_origin(
    raw: &str,
    require_secure_or_loopback: bool,
) -> Option<String> {
    if raw.is_empty() || raw.len() > 2048 || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let (scheme_raw, rest) = raw.split_once("://")?;
    let scheme = if scheme_raw.eq_ignore_ascii_case("https") {
        "https"
    } else if scheme_raw.eq_ignore_ascii_case("http") {
        "http"
    } else {
        return None;
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }

    let (host, is_ipv6, port_opt): (String, bool, Option<u16>) = if authority.starts_with('[') {
        let close_idx = authority.find(']')?;
        let ipv6_addr = authority[1..close_idx].parse::<std::net::Ipv6Addr>().ok()?;
        let after = &authority[close_idx + 1..];
        let port = if after.is_empty() {
            None
        } else {
            Some(parse_nonzero_port(after.strip_prefix(':')?)?)
        };
        (ipv6_addr.to_string(), true, port)
    } else {
        let mut parts = authority.split(':');
        let host_raw = parts.next()?;
        let port_raw = parts.next();
        if parts.next().is_some()
            || host_raw.is_empty()
            || host_raw.len() > 253
            || host_raw.starts_with('.')
            || host_raw.ends_with('.')
            || host_raw.contains("..")
        {
            return None;
        }
        for label in host_raw.split('.') {
            if label.is_empty() || label.len() > 63 {
                return None;
            }
            let bytes = label.as_bytes();
            if !bytes[0].is_ascii_alphanumeric()
                || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
                || !bytes.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return None;
            }
        }
        let port = match port_raw {
            None => None,
            Some(p_str) => Some(parse_nonzero_port(p_str)?),
        };
        (host_raw.to_ascii_lowercase(), false, port)
    };

    if require_secure_or_loopback && scheme == "http" {
        let is_loopback = if is_ipv6 {
            host == "::1"
        } else {
            host == "localhost" || host == "127.0.0.1"
        };
        if !is_loopback {
            return None;
        }
    }

    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = port_opt.unwrap_or(default_port);
    let canonical = match (is_ipv6, port == default_port) {
        (true, true) => format!("{scheme}://[{host}]"),
        (true, false) => format!("{scheme}://[{host}]:{port}"),
        (false, true) => format!("{scheme}://{host}"),
        (false, false) => format!("{scheme}://{host}:{port}"),
    };
    Some(canonical)
}

#[cfg(not(target_os = "windows"))]
pub(super) fn parse_curl_http_response(raw: &[u8]) -> Option<(u16, Option<String>, &[u8])> {
    let mut slice = raw;
    loop {
        let sep = slice.windows(4).position(|w| w == b"\r\n\r\n")?;
        let header_block = std::str::from_utf8(&slice[..sep]).ok()?;
        let body = &slice[sep + 4..];
        let mut lines = header_block.split("\r\n");
        let status_line = lines.next()?;
        let mut parts = status_line.split_whitespace();
        let _http_ver = parts.next()?;
        let code: u16 = parts.next()?.parse().ok()?;
        if (100..200).contains(&code)
            || (code == 200
                && status_line
                    .to_ascii_lowercase()
                    .contains("connection established"))
        {
            slice = body;
            continue;
        }
        let location = lines.find_map(|line| {
            let (name, val) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("location")
                .then(|| val.trim().to_string())
        });
        return Some((code, location, body));
    }
}

#[cfg(not(target_os = "windows"))]
pub(super) fn run_curl_bounded(
    mut cmd: std::process::Command,
    max_total_bytes: usize,
) -> Result<Vec<u8>, String> {
    use std::io::Read;
    use std::process::Stdio;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn HTTPS downloader: {}", e))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Downloader stdout unavailable".to_string())?;

    let cap = max_total_bytes.saturating_add(1);
    let mut out = Vec::with_capacity(max_total_bytes.min(64 * 1024));
    let mut chunk = [0u8; 16 * 1024];
    let mut exceeded = false;

    loop {
        match stdout.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = cap.saturating_sub(out.len());
                let take = n.min(remaining);
                out.extend_from_slice(&chunk[..take]);
                if out.len() > max_total_bytes {
                    exceeded = true;
                    break;
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                drop(stdout);
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Read error while downloading HTTPS response: {}", e));
            }
        }
    }

    drop(stdout);
    if exceeded {
        let _ = child.kill();
        let _ = child.wait();
        return Err("HTTPS response exceeds maximum allowed size".into());
    }
    let status = child
        .wait()
        .map_err(|e| format!("Downloader wait failed: {}", e))?;
    if !status.success() {
        return Err("HTTPS download failed or timed out".into());
    }
    Ok(out)
}

#[cfg(not(target_os = "windows"))]
#[allow(clippy::too_many_arguments)]
pub(super) fn build_pinned_https_curl_command(
    url: &str,
    parsed: &crate::winhttp_client::ParsedHttpUrl,
    resolved_ips: &[std::net::IpAddr],
    max_bytes: usize,
    connect_timeout: &str,
    max_time: &str,
    user_agent: &str,
    accept_header: &str,
) -> std::process::Command {
    let mut cmd = std::process::Command::new("curl");
    for var in [
        "http_proxy",
        "https_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
        "no_proxy",
        "NO_PROXY",
    ] {
        cmd.env_remove(var);
    }
    cmd.args([
        "--noproxy",
        "*",
        "--max-redirs",
        "0",
        "-sS",
        "-i",
        "-g",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-filesize",
        &max_bytes.to_string(),
        "--connect-timeout",
        connect_timeout,
        "--max-time",
        max_time,
        "-A",
        user_agent,
        "-H",
        accept_header,
    ]);
    let bare_host = parsed
        .host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    let target_url: std::borrow::Cow<'_, str> = if let Some((scheme, rest)) = url.split_once("://") {
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let suffix = &rest[auth_end..];
        let (userinfo, host_port) = match authority.rsplit_once('@') {
            Some((u, hp)) => (Some(u), hp),
            None => (None, authority),
        };
        let normalized_hp = if host_port.starts_with('[') {
            std::borrow::Cow::Borrowed(host_port)
        } else if let Some((h, p)) = host_port.split_once(':') {
            let trimmed_h = h.trim_end_matches('.');
            if trimmed_h.len() == h.len() {
                std::borrow::Cow::Borrowed(host_port)
            } else {
                std::borrow::Cow::Owned(format!("{}:{}", trimmed_h, p))
            }
        } else {
            let trimmed_h = host_port.trim_end_matches('.');
            if trimmed_h.len() == host_port.len() {
                std::borrow::Cow::Borrowed(host_port)
            } else {
                std::borrow::Cow::Owned(trimmed_h.to_string())
            }
        };
        if matches!(normalized_hp, std::borrow::Cow::Borrowed(_)) {
            std::borrow::Cow::Borrowed(url)
        } else {
            let auth = match userinfo {
                Some(u) => format!("{}@{}", u, normalized_hp),
                None => normalized_hp.into_owned(),
            };
            std::borrow::Cow::Owned(format!("{}://{}{}", scheme, auth, suffix))
        }
    } else {
        std::borrow::Cow::Borrowed(url)
    };
    if !bare_host.is_empty() && bare_host.parse::<std::net::IpAddr>().is_err() {
        if let Some(ip) = resolved_ips.first() {
            let ip_str = match ip {
                std::net::IpAddr::V4(v4) => v4.to_string(),
                std::net::IpAddr::V6(v6) => format!("[{}]", v6),
            };
            cmd.arg("--resolve")
                .arg(format!("{}:{}:{}", bare_host, parsed.port, ip_str));
        }
    }
    cmd.arg("--").arg(target_url.as_ref());
    cmd
}

fn extract_display_host(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(trimmed);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .find(']')
            .map(|end| &host_port[..=end])
            .unwrap_or(host_port)
    } else {
        host_port.split_once(':').map(|(h, _)| h).unwrap_or(host_port)
    };
    let stripped = if host.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("www.")) {
        &host[4..]
    } else {
        host
    };
    stripped.to_ascii_lowercase()
}

fn normalize_history_domain(raw: &str) -> String {
    let host = extract_display_host(raw);
    let trimmed = host.trim_matches('.');
    if trimmed.len() == host.len() {
        host
    } else {
        trimmed.to_string()
    }
}

pub(super) use crate::common::host_matches_domain_ci as host_matches_domain;

pub(crate) fn normalize_vault_domain(raw: &str) -> Option<String> {
    crate::server::normalize_safe_domain(raw, false)
}

/// Checks whether `domain` (normalized via [`normalize_vault_domain`]) is opted out via
/// `password_never_save_domains` (matching exact normalized domain, `www.` variants,
/// trailing-dot FQDNs, and subdomains of an opted-out domain).
pub(crate) fn vault_domain_matches_never_save(domain: &str, never_list: &[String]) -> bool {
    let Some(norm_dom) = normalize_vault_domain(domain) else {
        return false;
    };
    never_list.iter().any(|entry| {
        let Some(entry_norm) = normalize_vault_domain(entry) else {
            return entry.trim().eq_ignore_ascii_case(&norm_dom);
        };
        host_matches_domain(&norm_dom, &entry_norm)
    })
}

fn generate_v3_cred_id() -> String {
    let mut rnd = [0u8; 16];
    OsRng.fill_bytes(&mut rnd);
    format!("cred-{}", hex::encode(rnd))
}

#[derive(serde::Serialize)]
struct RecentLinkDto {
    title: String,
    url: String,
    host: String,
    visit_count: u32,
    is_bookmark: bool,
    favicon: Option<String>,
}

/// Zero-allocation case-insensitive subsequence pre-filter matching `omnibox.rs`'s exact
/// fuzzy subsequence semantics so non-matching bookmarks and `profile.history` entries are
/// rejected before cloning strings or allocating `OmniboxBookmarkCandidate` structs.
struct OmniboxSubseqFilter {
    ascii: Option<Vec<u8>>,
    chars: Vec<char>,
}

impl OmniboxSubseqFilter {
    fn new(pattern: &str) -> Self {
        let trimmed = pattern.trim();
        if trimmed.is_ascii() {
            let ascii = trimmed.bytes().map(|b| b.to_ascii_lowercase()).collect();
            Self {
                ascii: Some(ascii),
                chars: Vec::new(),
            }
        } else {
            let chars = trimmed.chars().flat_map(|c| c.to_lowercase()).collect();
            Self { ascii: None, chars }
        }
    }

    fn matches(&self, text: &str) -> bool {
        if let Some(ref pat) = self.ascii {
            if pat.is_empty() {
                return true;
            }
            if text.is_ascii() {
                let mut pi = 0usize;
                for &b in text.as_bytes() {
                    if b.to_ascii_lowercase() == pat[pi] {
                        pi += 1;
                        if pi == pat.len() {
                            return true;
                        }
                    }
                }
                return false;
            }
            let mut pi = 0usize;
            for ch in text.chars() {
                for lc in ch.to_lowercase() {
                    if lc as u32 == pat[pi] as u32 {
                        pi += 1;
                        if pi == pat.len() {
                            return true;
                        }
                    }
                }
            }
            return false;
        }
        if self.chars.is_empty() {
            return true;
        }
        let mut pi = 0usize;
        for ch in text.chars() {
            for lc in ch.to_lowercase() {
                if lc == self.chars[pi] {
                    pi += 1;
                    if pi == self.chars.len() {
                        return true;
                    }
                }
            }
        }
        false
    }
}

/// Zero-allocation host slice extractor for fast pre-filtering of URL hostnames.
fn extract_raw_host_slice(raw_url: &str) -> &str {
    let trimmed = raw_url.trim();
    let rest = match trimmed.find("://") {
        Some(idx) => &trimmed[idx + 3..],
        None => trimmed,
    };
    let after_auth = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(rest);
    let host_port = after_auth.rsplit('@').next().unwrap_or(after_auth);
    let host = if host_port.starts_with('[') {
        host_port
            .find(']')
            .map(|end| &host_port[..=end])
            .unwrap_or(host_port)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    host.trim_end_matches('.')
}

#[allow(clippy::too_many_arguments)]
fn query_omnibox_from_mirror(
    mirror: &OmniboxReadMirror,
    q: &str,
    effective_q: &str,
    active_scope: Option<crate::omnibox::OmniboxScope>,
    subseq_filter: Option<&OmniboxSubseqFilter>,
    max_results: usize,
    exclude_tabs: bool,
    include_recent_links: bool,
) -> (crate::omnibox::OmniboxResponse, HashMap<String, u32>) {
    let open_tabs: Vec<OmniboxOpenTab> = if exclude_tabs
        || active_scope.is_some_and(|s| s != crate::omnibox::OmniboxScope::Tabs)
    {
        Vec::new()
    } else {
        mirror.saved_tabs.clone()
    };

    let mut visit_count_by_canon: HashMap<String, u32> = if include_recent_links {
        HashMap::with_capacity(64)
    } else {
        HashMap::new()
    };

    let history: Vec<OmniboxHistoryCandidate> = if active_scope
        .is_some_and(|s| s != crate::omnibox::OmniboxScope::History)
    {
        Vec::new()
    } else {
        let eff_lower = effective_q.to_ascii_lowercase();
        let mut raw_items: Vec<&OmniboxMirrorHistoryItem> = mirror
            .history_items
            .iter()
            .filter(|h| {
                eff_lower.is_empty()
                    || h.title.to_ascii_lowercase().contains(&eff_lower)
                    || h.url.to_ascii_lowercase().contains(&eff_lower)
            })
            .take(128)
            .collect();
        raw_items.sort_by_key(|b| std::cmp::Reverse(b.last_visit_unix));
        let will_merge_profile_hist = raw_items.is_empty() || effective_q.is_empty();
        let mut seen_hist_canon: HashSet<String> = if will_merge_profile_hist {
            HashSet::with_capacity(raw_items.len())
        } else {
            HashSet::new()
        };
        let mut history = Vec::with_capacity(raw_items.len() + mirror.profile_history.len());
        for h in raw_items {
            if will_merge_profile_hist || include_recent_links {
                let canon = crate::bookmarks_store::canonicalize_bookmark_url(&h.url);
                if !canon.is_empty() {
                    if include_recent_links {
                        visit_count_by_canon
                            .entry(canon.clone())
                            .and_modify(|v| *v = v.saturating_add(h.visit_count))
                            .or_insert(h.visit_count);
                    }
                    if will_merge_profile_hist {
                        seen_hist_canon.insert(canon);
                    }
                }
            }
            history.push(OmniboxHistoryCandidate {
                url: h.url.clone(),
                title: h.title.clone(),
                visit_count: h.visit_count,
                typed_count: h.typed_count,
                last_visit_unix: h.last_visit_unix,
                favicon_url: h.favicon_url.clone(),
            });
        }
        if will_merge_profile_hist {
            for (url, title, visited_unix) in &mirror.profile_history {
                if let Some(f) = subseq_filter {
                    if !f.matches(title) && !f.matches(url) {
                        continue;
                    }
                }
                let canon = crate::bookmarks_store::canonicalize_bookmark_url(url);
                if canon.is_empty() || !seen_hist_canon.insert(canon.clone()) {
                    continue;
                }
                if include_recent_links {
                    visit_count_by_canon
                        .entry(canon)
                        .and_modify(|v| *v = v.saturating_add(1))
                        .or_insert(1);
                }
                history.push(OmniboxHistoryCandidate {
                    url: url.clone(),
                    title: title.clone(),
                    visit_count: 1,
                    typed_count: 0,
                    last_visit_unix: *visited_unix,
                    favicon_url: None,
                });
            }
        }
        history
    };

    let bookmarks: Vec<OmniboxBookmarkCandidate> = if active_scope
        .is_some_and(|s| s != crate::omnibox::OmniboxScope::Bookmarks)
    {
        Vec::new()
    } else {
        let has_profile_bms = !mirror.profile_bookmarks.is_empty();
        let mut preserve_store_bm_canons: HashSet<String> = HashSet::new();
        let mut preserve_store_bm_hosts: Vec<String> = Vec::new();
        let mut preserve_prof_bm_canons: HashSet<String> = HashSet::new();
        if subseq_filter.is_some() && active_scope.is_none() {
            for url in history
                .iter()
                .map(|h| h.url.as_str())
                .chain(open_tabs.iter().map(|t| t.url.as_str()))
            {
                let canon = crate::bookmarks_store::canonicalize_bookmark_url(url);
                if !canon.is_empty() {
                    if mirror.store_bookmark_canons.contains(&canon) {
                        if preserve_store_bm_canons.insert(canon) {
                            let host = extract_raw_host_slice(url);
                            if !host.is_empty()
                                && !preserve_store_bm_hosts
                                    .iter()
                                    .any(|h| h.eq_ignore_ascii_case(host))
                            {
                                preserve_store_bm_hosts.push(host.to_ascii_lowercase());
                            }
                        }
                    } else if has_profile_bms {
                        preserve_prof_bm_canons.insert(canon);
                    }
                }
            }
        }
        let mut bookmarks = Vec::with_capacity(if subseq_filter.is_some() {
            32
        } else {
            mirror.store_bookmarks.len() + mirror.profile_bookmarks.len()
        });
        for b in &mirror.store_bookmarks {
            if let Some(f) = subseq_filter {
                let nickname_exact = b
                    .nickname
                    .as_deref()
                    .is_some_and(|n| !n.is_empty() && n.eq_ignore_ascii_case(effective_q));
                let matched_query = nickname_exact || f.matches(&b.title) || f.matches(&b.url);
                if !matched_query {
                    let keep_for_is_bookmark = !preserve_store_bm_canons.is_empty()
                        && preserve_store_bm_hosts
                            .iter()
                            .any(|h| h == &b.host_lower)
                        && preserve_store_bm_canons.contains(&b.canon);
                    if !keep_for_is_bookmark {
                        continue;
                    }
                }
            }
            if include_recent_links && !b.canon.is_empty() {
                visit_count_by_canon
                    .entry(b.canon.clone())
                    .and_modify(|v| *v = (*v).max(b.visit_count))
                    .or_insert(b.visit_count);
            }
            bookmarks.push(OmniboxBookmarkCandidate {
                id: b.id.clone(),
                url: b.url.clone(),
                title: b.title.clone(),
                nickname: b.nickname.clone(),
                tags: Vec::new(),
                visit_count: b.visit_count,
                last_visited_unix: b.last_visited_unix,
            });
        }
        if has_profile_bms {
            let mut seen_prof_bm: HashSet<&str> = HashSet::new();
            for (id, url, title, canon) in &mirror.profile_bookmarks {
                if let Some(f) = subseq_filter {
                    let matched_query = f.matches(title) || f.matches(url);
                    if !matched_query
                        && (preserve_prof_bm_canons.is_empty()
                            || !preserve_prof_bm_canons.contains(canon))
                    {
                        continue;
                    }
                }
                if mirror.store_bookmark_canons.contains(canon) || canon.is_empty() {
                    continue;
                }
                if !seen_prof_bm.insert(canon.as_str()) {
                    continue;
                }
                if include_recent_links {
                    visit_count_by_canon.entry(canon.clone()).or_insert(0);
                }
                bookmarks.push(OmniboxBookmarkCandidate {
                    id: id.clone(),
                    url: url.clone(),
                    title: title.clone(),
                    nickname: None,
                    tags: Vec::new(),
                    visit_count: 0,
                    last_visited_unix: None,
                });
            }
        }
        bookmarks
    };

    let ctx = OmniboxQueryContext {
        open_tabs,
        history,
        bookmarks,
        settings: Vec::new(),
        extensions: Vec::new(),
        remote_suggestions: Vec::new(),
        is_private: mirror.is_private,
        now_unix: unix_now(),
        max_results,
    };
    let result = mirror.engine.query(q, &ctx);
    (result, visit_count_by_canon)
}

fn build_omnibox_mirror_snapshot(
    shell: &SingularityBrowserShell,
    generation: u64,
) -> OmniboxReadMirror {
    let saved_tabs = shell
        .roaming
        .profile
        .saved_tabs
        .iter()
        .enumerate()
        .map(|(idx, t)| OmniboxOpenTab {
            tab_id: (idx + 1).to_string(),
            title: t.title.clone(),
            url: t.url.clone(),
            favicon_url: t.favicon_url.clone(),
        })
        .collect();
    let history_items = shell
        .history_store
        .query(&HistoryQueryParams {
            query: String::new(),
            limit: 1024,
            deduplicate_urls: true,
            ..Default::default()
        })
        .items
        .into_iter()
        .map(|h| OmniboxMirrorHistoryItem {
            url: h.url,
            title: h.title,
            visit_count: h.visit_count,
            typed_count: h.typed_count,
            last_visit_unix: h.visit_time_unix,
            favicon_url: h.favicon_url,
        })
        .collect();
    let profile_history = shell
        .roaming
        .profile
        .history
        .iter()
        .map(|h| (h.url.clone(), h.title.clone(), h.visited_unix))
        .collect();
    let mut store_bookmark_canons = HashSet::new();
    let store_bookmarks = shell
        .bookmarks_store
        .search("")
        .into_iter()
        .filter_map(|b| {
            let u = b.url.as_ref()?;
            let canon = crate::bookmarks_store::canonicalize_bookmark_url(u);
            if !canon.is_empty() {
                store_bookmark_canons.insert(canon.clone());
            }
            Some(OmniboxMirrorBookmarkItem {
                id: b.id.clone(),
                url: u.clone(),
                title: b.title.clone(),
                nickname: b.nickname.clone(),
                visit_count: b.visit_count,
                last_visited_unix: b.last_visited_unix,
                canon,
                host_lower: extract_raw_host_slice(u).to_ascii_lowercase(),
            })
        })
        .collect();
    let profile_bookmarks = shell
        .roaming
        .profile
        .bookmarks
        .iter()
        .map(|b| {
            let canon = crate::bookmarks_store::canonicalize_bookmark_url(&b.url);
            (b.id.clone(), b.url.clone(), b.title.clone(), canon)
        })
        .collect();
    OmniboxReadMirror {
        root_dir: shell.roaming.root_dir().to_path_buf(),
        generation,
        is_private: shell.private_browsing_active,
        engine: shell.omnibox.clone(),
        saved_tabs,
        history_items,
        profile_history,
        store_bookmarks,
        store_bookmark_canons,
        profile_bookmarks,
    }
}

fn build_omnibox_response_and_recent_links(
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    q: &str,
    max_results: usize,
    exclude_tabs: bool,
    include_recent_links: bool,
) -> (crate::omnibox::OmniboxResponse, Vec<RecentLinkDto>) {
    let trimmed_q = q.trim();
    let parsed_scope = crate::omnibox::parse_scope_prefix(q);
    let active_scope = parsed_scope.as_ref().map(|(s, _)| *s);
    let effective_q_cow: std::borrow::Cow<'_, str> = match parsed_scope {
        Some((_, rest)) => std::borrow::Cow::Owned(rest),
        None => std::borrow::Cow::Borrowed(trimmed_q),
    };
    let effective_q = effective_q_cow.as_ref().trim();
    let subseq_filter = if !effective_q.is_empty() {
        Some(OmniboxSubseqFilter::new(effective_q))
    } else {
        None
    };

    let needs_live_shell = active_scope == Some(crate::omnibox::OmniboxScope::Settings)
        || trimmed_q.starts_with('>')
        || active_scope == Some(crate::omnibox::OmniboxScope::Extensions);

    let (result, visit_count_by_canon) = if !needs_live_shell {
        let (root_dir, is_private) = {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            (
                shell.roaming.root_dir().to_path_buf(),
                shell.private_browsing_active,
            )
        };
        let gen = OMNIBOX_MIRROR_GEN.load(Ordering::Acquire);
        let mirror_lock = omnibox_read_mirror();
        let fast_hit = {
            let guard = mirror_lock.read().unwrap_or_else(|e| e.into_inner());
            guard
                .as_ref()
                .filter(|m| {
                    m.generation == gen && m.root_dir == root_dir && m.is_private == is_private
                })
                .map(|m| {
                    query_omnibox_from_mirror(
                        m,
                        q,
                        effective_q,
                        active_scope,
                        subseq_filter.as_ref(),
                        max_results,
                        exclude_tabs,
                        include_recent_links,
                    )
                })
        };
        if let Some(hit) = fast_hit {
            hit
        } else {
            let snap = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let cur_gen = OMNIBOX_MIRROR_GEN.load(Ordering::Acquire);
                build_omnibox_mirror_snapshot(&shell, cur_gen)
            };
            let res = query_omnibox_from_mirror(
                &snap,
                q,
                effective_q,
                active_scope,
                subseq_filter.as_ref(),
                max_results,
                exclude_tabs,
                include_recent_links,
            );
            let mut guard = mirror_lock.write().unwrap_or_else(|e| e.into_inner());
            if OMNIBOX_MIRROR_GEN.load(Ordering::Acquire) == snap.generation
                && guard.as_ref().is_none_or(|m| m.generation <= snap.generation)
            {
                *guard = Some(snap);
            }
            res
        }
    } else {
        let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());

        let open_tabs: Vec<OmniboxOpenTab> = if exclude_tabs
            || active_scope.is_some_and(|s| s != crate::omnibox::OmniboxScope::Tabs)
        {
            Vec::new()
        } else {
            let saved = &shell.roaming.profile.saved_tabs;
            let mut out = Vec::with_capacity(saved.len());
            for (idx, t) in saved.iter().enumerate() {
                out.push(OmniboxOpenTab {
                    tab_id: (idx + 1).to_string(),
                    title: t.title.clone(),
                    url: t.url.clone(),
                    favicon_url: t.favicon_url.clone(),
                });
            }
            out
        };

        let mut visit_count_by_canon: HashMap<String, u32> = if include_recent_links {
            HashMap::with_capacity(64)
        } else {
            HashMap::new()
        };

        let history: Vec<OmniboxHistoryCandidate> = if active_scope
            .is_some_and(|s| s != crate::omnibox::OmniboxScope::History)
        {
            Vec::new()
        } else {
            let raw_items = shell
                .history_store
                .query(&HistoryQueryParams {
                    query: effective_q.to_string(),
                    limit: 128,
                    deduplicate_urls: true,
                    ..Default::default()
                })
                .items;
            let will_merge_profile_hist = raw_items.is_empty() || effective_q.is_empty();
            let mut seen_hist_canon: std::collections::HashSet<String> = if will_merge_profile_hist
            {
                std::collections::HashSet::with_capacity(raw_items.len())
            } else {
                std::collections::HashSet::new()
            };
            let mut history = Vec::with_capacity(
                raw_items.len()
                    + if will_merge_profile_hist && subseq_filter.is_none() {
                        shell.roaming.profile.history.len()
                    } else {
                        0
                    },
            );
            for h in raw_items {
                if will_merge_profile_hist || include_recent_links {
                    let canon = crate::bookmarks_store::canonicalize_bookmark_url(&h.url);
                    if !canon.is_empty() {
                        if will_merge_profile_hist && include_recent_links {
                            visit_count_by_canon
                                .entry(canon.clone())
                                .and_modify(|v| *v = v.saturating_add(h.visit_count))
                                .or_insert(h.visit_count);
                            seen_hist_canon.insert(canon);
                        } else if include_recent_links {
                            visit_count_by_canon
                                .entry(canon)
                                .and_modify(|v| *v = v.saturating_add(h.visit_count))
                                .or_insert(h.visit_count);
                        } else if will_merge_profile_hist {
                            seen_hist_canon.insert(canon);
                        }
                    }
                }
                history.push(OmniboxHistoryCandidate {
                    url: h.url,
                    title: h.title,
                    visit_count: h.visit_count,
                    typed_count: h.typed_count,
                    last_visit_unix: h.visit_time_unix,
                    favicon_url: h.favicon_url,
                });
            }

            if will_merge_profile_hist {
                for h in &shell.roaming.profile.history {
                    if let Some(ref f) = subseq_filter {
                        if !f.matches(&h.title) && !f.matches(&h.url) {
                            continue;
                        }
                    }
                    let canon = crate::bookmarks_store::canonicalize_bookmark_url(&h.url);
                    if canon.is_empty() || !seen_hist_canon.insert(canon.clone()) {
                        continue;
                    }
                    if include_recent_links {
                        visit_count_by_canon
                            .entry(canon)
                            .and_modify(|v| *v = v.saturating_add(1))
                            .or_insert(1);
                    }
                    history.push(OmniboxHistoryCandidate {
                        url: h.url.clone(),
                        title: h.title.clone(),
                        visit_count: 1,
                        typed_count: 0,
                        last_visit_unix: h.visited_unix,
                        favicon_url: None,
                    });
                }
            }
            history
        };

        let bookmarks: Vec<OmniboxBookmarkCandidate> = if active_scope
            .is_some_and(|s| s != crate::omnibox::OmniboxScope::Bookmarks)
        {
            Vec::new()
        } else {
            let has_profile_bms = !shell.roaming.profile.bookmarks.is_empty();

            // When `effective_q` is non-empty in global scope, collect the canonical URLs of the
            // <=128 history items and open tabs that are bookmarked so `is_bookmark` stays 100%
            // accurate even when a history/tab matched on title while its bookmark has another title.
            let mut preserve_store_bm_canons: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            let mut preserve_store_bm_hosts: Vec<String> = Vec::new();
            let mut preserve_prof_bm_canons: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            if subseq_filter.is_some() && active_scope.is_none() {
                for url in history
                    .iter()
                    .map(|h| h.url.as_str())
                    .chain(open_tabs.iter().map(|t| t.url.as_str()))
                {
                    if shell.bookmarks_store.has_canonical_url(url) {
                        let canon = crate::bookmarks_store::canonicalize_bookmark_url(url);
                        if !canon.is_empty() && preserve_store_bm_canons.insert(canon) {
                            let host = extract_raw_host_slice(url);
                            if !host.is_empty()
                                && !preserve_store_bm_hosts
                                    .iter()
                                    .any(|h| h.eq_ignore_ascii_case(host))
                            {
                                preserve_store_bm_hosts.push(host.to_ascii_lowercase());
                            }
                        }
                    } else if has_profile_bms {
                        let canon = crate::bookmarks_store::canonicalize_bookmark_url(url);
                        if !canon.is_empty() {
                            preserve_prof_bm_canons.insert(canon);
                        }
                    }
                }
            }

            let store_nodes = shell.bookmarks_store.search("");
            let mut bookmarks = Vec::with_capacity(if subseq_filter.is_some() {
                32
            } else {
                store_nodes.len() + shell.roaming.profile.bookmarks.len()
            });

            for b in store_nodes {
                let Some(u) = b.url.as_ref() else {
                    continue;
                };
                if let Some(ref f) = subseq_filter {
                    let nickname_exact = b
                        .nickname
                        .as_deref()
                        .is_some_and(|n| !n.is_empty() && n.eq_ignore_ascii_case(effective_q));
                    let matched_query = nickname_exact || f.matches(&b.title) || f.matches(u);
                    if !matched_query {
                        let keep_for_is_bookmark = !preserve_store_bm_canons.is_empty() && {
                            let host = extract_raw_host_slice(u);
                            preserve_store_bm_hosts
                                .iter()
                                .any(|h| h.eq_ignore_ascii_case(host))
                                && preserve_store_bm_canons
                                    .contains(&crate::bookmarks_store::canonicalize_bookmark_url(u))
                        };
                        if !keep_for_is_bookmark {
                            continue;
                        }
                    }
                }
                if include_recent_links {
                    let canon = crate::bookmarks_store::canonicalize_bookmark_url(u);
                    if !canon.is_empty() {
                        visit_count_by_canon
                            .entry(canon)
                            .and_modify(|v| *v = (*v).max(b.visit_count))
                            .or_insert(b.visit_count);
                    }
                }
                bookmarks.push(OmniboxBookmarkCandidate {
                    id: b.id.clone(),
                    url: u.clone(),
                    title: b.title.clone(),
                    nickname: b.nickname.clone(),
                    tags: Vec::new(),
                    visit_count: b.visit_count,
                    last_visited_unix: b.last_visited_unix,
                });
            }

            // Inverted deduplication: query `bookmarks_store.has_canonical_url` in O(1) for each
            // residual roaming profile bookmark instead of hashing all `store_nodes` upfront.
            if has_profile_bms {
                let mut seen_prof_bm: std::collections::HashSet<String> =
                    if shell.roaming.profile.bookmarks.len() > 1 {
                        std::collections::HashSet::with_capacity(
                            shell.roaming.profile.bookmarks.len(),
                        )
                    } else {
                        std::collections::HashSet::new()
                    };
                for b in &shell.roaming.profile.bookmarks {
                    if let Some(ref f) = subseq_filter {
                        let matched_query = f.matches(&b.title) || f.matches(&b.url);
                        if !matched_query {
                            let keep_for_is_bookmark = !preserve_prof_bm_canons.is_empty()
                                && preserve_prof_bm_canons.contains(
                                    &crate::bookmarks_store::canonicalize_bookmark_url(&b.url),
                                );
                            if !keep_for_is_bookmark {
                                continue;
                            }
                        }
                    }
                    if shell.bookmarks_store.has_canonical_url(&b.url) {
                        continue;
                    }
                    let canon = crate::bookmarks_store::canonicalize_bookmark_url(&b.url);
                    if canon.is_empty() {
                        continue;
                    }
                    if shell.roaming.profile.bookmarks.len() > 1
                        && !seen_prof_bm.insert(canon.clone())
                    {
                        continue;
                    }
                    if include_recent_links {
                        visit_count_by_canon.entry(canon).or_insert(0);
                    }
                    bookmarks.push(OmniboxBookmarkCandidate {
                        id: b.id.clone(),
                        url: b.url.clone(),
                        title: b.title.clone(),
                        nickname: None,
                        tags: Vec::new(),
                        visit_count: 0,
                        last_visited_unix: None,
                    });
                }
            }
            bookmarks
        };

        // Only scan the 2,500+ settings registry when the user explicitly targets Settings (`@settings` / `>`).
        let settings: Vec<OmniboxSettingCandidate> =
            if active_scope == Some(crate::omnibox::OmniboxScope::Settings)
                || trimmed_q.starts_with('>')
            {
                let settings_q = effective_q.strip_prefix('>').unwrap_or(effective_q).trim();
                shell
                    .core
                    .settings
                    .query_virtualized(None, settings_q, 0, 400, 50)
                    .visible_slice
                    .into_iter()
                    .take(8)
                    .map(|s| OmniboxSettingCandidate {
                        key: s.key.clone(),
                        label: s.description.clone(),
                        category: s.category.display_name().to_string(),
                    })
                    .collect()
            } else {
                Vec::new()
            };

        // Only load extensions when the user explicitly targets `@extensions` scope.
        let extensions: Vec<OmniboxExtensionCandidate> =
            if active_scope == Some(crate::omnibox::OmniboxScope::Extensions) {
                crate::extensions::list_extensions_cached(
                    shell.roaming.root_dir(),
                    &shell.roaming.profile.pinned_extensions,
                )
                .into_iter()
                .map(|e| OmniboxExtensionCandidate {
                    id: e.id,
                    name: e.name,
                    description: e.description,
                    enabled: e.enabled,
                })
                .collect()
            } else {
                Vec::new()
            };

        let ctx = OmniboxQueryContext {
            open_tabs,
            history,
            bookmarks,
            settings,
            extensions,
            remote_suggestions: Vec::new(),
            is_private: shell.private_browsing_active,
            now_unix: unix_now(),
            max_results,
        };
        let result = shell.omnibox.query(q, &ctx);
        (result, visit_count_by_canon)
    };

    // Build `recent_links` outside `shell_mutex` to minimize lock hold time.
    let recent_links: Vec<RecentLinkDto> = if include_recent_links {
        let mut links = Vec::with_capacity(result.items.len());
        for it in &result.items {
            if !matches!(
                it.kind,
                crate::omnibox::OmniboxItemKind::Bookmark
                    | crate::omnibox::OmniboxItemKind::History
                    | crate::omnibox::OmniboxItemKind::SwitchToTab
            ) {
                continue;
            }
            let Some(url) = it.url.as_deref() else {
                continue;
            };
            let canon = crate::bookmarks_store::canonicalize_bookmark_url(url);
            let visits = visit_count_by_canon.get(&canon).copied().unwrap_or(0);
            links.push(RecentLinkDto {
                title: it.title.clone(),
                url: url.to_string(),
                host: extract_display_host(url),
                visit_count: visits,
                is_bookmark: it.is_bookmark,
                favicon: it.favicon_url.clone(),
            });
        }
        links
    } else {
        Vec::new()
    };

    (result, recent_links)
}


fn enforce_v3_vault_auto_lock(shell: &mut SingularityBrowserShell, cfg: Option<&ServerConfig>) {
    if let Some(c) = cfg {
        crate::server::enforce_vault_auto_lock_and_sync(shell, c);
    } else {
        shell.enforce_vault_auto_lock();
    }
}

fn filter_safe_bookmark_tree_nodes(
    nodes: Vec<BookmarkTreeNode>,
    valid_urls: &mut usize,
    rejected_urls: &mut usize,
) -> Vec<BookmarkTreeNode> {
    let mut out = Vec::with_capacity(nodes.len());
    for mut node in nodes {
        match node.kind {
            BookmarkNodeKind::Url => {
                let Some(raw_url) = node.url.as_deref().map(str::trim) else {
                    *rejected_urls += 1;
                    continue;
                };
                if crate::server::parse_http_url_authority(raw_url).is_err() {
                    *rejected_urls += 1;
                    continue;
                }
                *valid_urls += 1;
                node.url = Some(raw_url.to_string());
                node.children.clear();
                out.push(node);
            }
            BookmarkNodeKind::Folder => {
                node.url = None;
                node.children =
                    filter_safe_bookmark_tree_nodes(node.children, valid_urls, rejected_urls);
                out.push(node);
            }
            BookmarkNodeKind::Separator => {
                node.url = None;
                node.children.clear();
                out.push(node);
            }
        }
    }
    out
}

/// Persists the unlocked vault to disk in V2 DEK-slot format without ever downgrading to V1.
/// Fast path: when an active `MasterPassword` slot is already present, seals directly with the
/// in-memory DEK (XChaCha20-Poly1305, no Argon2id). Otherwise automatically promotes the vault to
/// V2 (creating an active `MasterPassword` slot using `kdf_cfg`) — off `shell_mutex` when no
/// existing DEK slots or attachments bind the current DEK, or in-place via
/// `export_encrypted_vault_v2` to preserve existing slots (e.g. `RecoveryKey256`) and attachments.
/// Caller must hold `vault_op_lock` (if `cfg` is present) and must NOT hold `shell_mutex`.
pub(crate) fn persist_unlocked_vault_off_lock(
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    cfg: Option<&ServerConfig>,
    now_unix: u64,
) -> Result<(), String> {
    let cached_master = cfg.and_then(|c| c.cached_vault_master());
    enum SealPlan {
        SealedEnv(singularity_vault::EncryptedSingularityVaultEnvelopeV2),
        AlreadySealedV2(String),
        PromoteV2OffLock {
            payload: singularity_vault::VaultPlaintextPayloadV2,
            vault_id: String,
            master: Zeroizing<Vec<u8>>,
            kdf_cfg: singularity_vault::Argon2idConfig,
        },
    }

    let (vault_path, plan) = {
        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
        if shell.vault.is_locked() {
            return Err("Vault is locked.".to_string());
        }
        let vault_path = shell.roaming.vault_file_path();
        let has_active_master_slot = shell.vault.dek_slots().iter().any(|s| {
            matches!(s.kind, singularity_vault::DekSlotKind::MasterPassword { .. })
                && !s.is_destroyed()
        });
        let plan = if has_active_master_slot {
            // Fast path: DEK is already wrapped by an active MasterPassword slot — seal with
            // in-memory XChaCha20-Poly1305 directly without re-running Argon2id under lock,
            // and serialize JSON + fsync completely off `shell_mutex`.
            let env = shell
                .vault
                .seal_v2_envelope(now_unix)
                .map_err(|e| e.to_string())?;
            shell.touch_vault_activity();
            SealPlan::SealedEnv(env)
        } else {
            let master = cached_master
                .or_else(|| {
                    shell
                        .verified_vault_master_bytes()
                        .map(|b| Zeroizing::new(b.to_vec()))
                })
                .ok_or_else(|| {
                    "Vault is locked or master key is absent from the session".to_string()
                })?;
            let kdf_cfg = crate::server::extract_vault_kdf_config(&shell);
            let has_other_slots = !shell.vault.dek_slots().is_empty();
            let has_attachments = shell
                .vault
                .v2_payload()
                .map(|p| !p.attachments.is_empty())
                .unwrap_or(false);
            if has_other_slots || has_attachments {
                // Preserve the active DEK so existing non-master slots (e.g. RecoveryKey256)
                // and STREAM attachments remain decryptable, while binding an active
                // MasterPassword slot before sealing the V2 envelope.
                shell.vault.set_kdf_config(kdf_cfg);
                let sealed = shell
                    .vault
                    .export_encrypted_vault_v2(master.as_slice(), now_unix)
                    .map_err(|e| e.to_string())?;
                shell.touch_vault_activity();
                SealPlan::AlreadySealedV2(sealed)
            } else {
                // Promote a legacy V1 unlocked vault (empty dek_slots, no attachments) to V2
                // outside `shell_mutex` so Argon2id never stalls the UI event loop.
                let payload = shell.vault.v2_payload()?.clone();
                let vault_id = shell.vault.vault_id().to_string();
                SealPlan::PromoteV2OffLock {
                    payload,
                    vault_id,
                    master,
                    kdf_cfg,
                }
            }
        };
        (vault_path, plan)
    };

    let (sealed, promoted_vault) = match plan {
        SealPlan::SealedEnv(env) => (env.to_json_pretty().map_err(|e| e.to_string())?, None),
        SealPlan::AlreadySealedV2(s) => (s, None),
        SealPlan::PromoteV2OffLock {
            payload,
            vault_id,
            master,
            kdf_cfg,
        } => {
            let (env, _dek) =
                singularity_vault::EncryptedSingularityVaultEnvelopeV2::seal_with_master_password(
                    &payload,
                    master.as_slice(),
                    kdf_cfg,
                    vault_id,
                    now_unix,
                )
                .map_err(|e| e.to_string())?;
            let sealed = env.to_json_pretty().map_err(|e| e.to_string())?;
            let mut promoted = singularity_vault::SingularityVault::new_locked(kdf_cfg);
            promoted
                .unlock_v2_envelope_with_master_password(&env, master.as_slice())
                .map_err(|e| e.to_string())?;
            (sealed, Some(promoted))
        }
    };

    // If off-lock Argon2id ran, verify the vault was not locked while KDF executed before writing.
    if promoted_vault.is_some() {
        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
        if shell.vault.is_locked() {
            return Err("Vault was locked before save completed.".to_string());
        }
        shell.touch_vault_activity();
    }

    // Perform atomic disk write + fsync completely OFF `shell_mutex` (still serialized under caller's `vault_op_lock`).
    crate::roaming_store::write_vault_envelope_at_path(&vault_path, &sealed)?;

    // Envelope is already durably committed on disk: never return Err if the vault was locked
    // concurrently post-write, otherwise callers would roll back in-memory state out of sync
    // with the persisted envelope.
    let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
    if !shell.vault.is_locked() {
        if let Some(promoted) = promoted_vault {
            shell.vault = promoted;
            shell.sync_runtime_from_settings();
        }
        shell.touch_vault_activity();
    }
    Ok(())
}

fn resolve_stage_review_allowed_roots_for(roaming_root: &Path) -> Vec<PathBuf> {
    let mut candidates = vec![
        crate::server::resolve_downloads_dir(),
        roaming_root.join("downloads"),
        crate::extensions::enabled_extensions_dir(roaming_root),
        crate::extensions::disabled_extensions_dir(roaming_root),
        roaming_root.join("extensions-staging"),
    ];
    #[cfg(target_os = "windows")]
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let trimmed = profile.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed).join("Desktop"));
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(xdg_desktop) = std::env::var("XDG_DESKTOP_DIR") {
            let trimmed = xdg_desktop.trim();
            if !trimmed.is_empty() {
                candidates.push(PathBuf::from(trimmed));
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                candidates.push(PathBuf::from(trimmed).join("Desktop"));
            }
        }
    }

    let mut allowed = Vec::with_capacity(candidates.len());
    for dir in candidates {
        if let Ok(canon) = std::fs::canonicalize(&dir) {
            if !is_unc_canonical_path(&canon) && !allowed.contains(&canon) {
                allowed.push(canon);
            }
        }
    }
    allowed
}

/// Reconciles `shell.roaming.profile.bookmarks` with the active (non-trashed) URL nodes
/// in `shell.bookmarks_store` across Bookmark Bar, Other Bookmarks, and Mobile Bookmarks.
/// Preserves deduplication (by canonical URL, capped at 2,000 entries) and schedules a
/// profile save only when the projected list actually changes.
pub(crate) fn sync_roaming_bookmarks_from_store(shell: &mut SingularityBrowserShell) {
    fn collect_urls_recursive(
        store: &crate::bookmarks_store::BookmarksStore,
        parent_id: &str,
        depth: usize,
        seen_canons: &mut HashSet<String>,
        out: &mut Vec<crate::roaming_store::BookmarkEntry>,
    ) {
        if depth > 64 || out.len() >= 2000 {
            return;
        }
        for node in store.children_of(parent_id) {
            if out.len() >= 2000 {
                break;
            }
            match node.kind {
                BookmarkNodeKind::Folder => {
                    collect_urls_recursive(store, &node.id, depth + 1, seen_canons, out);
                }
                BookmarkNodeKind::Url => {
                    if let Some(ref url) = node.url {
                        let trimmed = url.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let canon = crate::bookmarks_store::canonicalize_bookmark_url(trimmed);
                        let key = if canon.is_empty() {
                            trimmed.to_string()
                        } else {
                            canon
                        };
                        if seen_canons.insert(key) {
                            out.push(crate::roaming_store::BookmarkEntry {
                                id: node.id.clone(),
                                title: node.title.clone(),
                                url: trimmed.to_string(),
                            });
                        }
                    }
                }
                BookmarkNodeKind::Separator => {}
            }
        }
    }

    let cap = shell.roaming.profile.bookmarks.len().min(2000);
    let mut seen = HashSet::with_capacity(cap);
    let mut projected = Vec::with_capacity(cap);
    for root in [ROOT_BOOKMARK_BAR, ROOT_OTHER_BOOKMARKS, ROOT_MOBILE_BOOKMARKS] {
        collect_urls_recursive(&shell.bookmarks_store, root, 0, &mut seen, &mut projected);
    }

    let changed = shell.roaming.profile.bookmarks.len() != projected.len()
        || shell
            .roaming
            .profile
            .bookmarks
            .iter()
            .zip(projected.iter())
            .any(|(a, b)| a.id != b.id || a.title != b.title || a.url != b.url);
    if changed {
        shell.roaming.profile.bookmarks = projected;
        shell.roaming.schedule_save_profile();
    }
}

/// Dispatches all v3.0 API routes across all 10 domains (test-only 3-arg convenience wrapper).
/// Production callers MUST use [`try_handle_v3_route_with_config`] with `Some(cfg)`.
#[cfg(test)]
pub(crate) fn try_handle_v3_route(
    req: &ParsedHttpRequest,
    params: &HashMap<String, String>,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> Option<HttpResponse> {
    match req.path.as_str() {
        "/api/bookmarks/add" => return Some(crate::server::handle_bookmarks_add(req, shell_mutex)),
        "/api/bookmarks/delete" => {
            return Some(crate::server::handle_bookmarks_delete(req, shell_mutex));
        }
        _ => {}
    }
    try_handle_v3_route_with_config(req, params, shell_mutex, None)
}

/// Declarative registry of all API v3 domain route modules.
///
/// Adding a new API v3 endpoint group requires only implementing [`ApiRouteModule`] and
/// appending an entry here — zero changes to the dispatcher loop.
pub(crate) const API_V3_MODULES: &[&dyn ApiRouteModule] = &[
    &routes_internal::InternalRoutes,
    &routes_browsing::BrowsingRoutes,
    &routes_tools_privacy::ToolsPrivacyRoutes,
    &routes_vault::VaultRoutes,
    &routes_downloads_media::DownloadsMediaRoutes,
    &routes_extensions_perf::ExtensionsPerfRoutes,
    &routes_workspace_sync::WorkspaceSyncRoutes,
];

/// Dispatches `ctx` across `modules`, using each module's [`ApiRouteModule::prefixes`] as a fast
/// pre-filter before entering its match table.
pub(crate) fn dispatch_v3_route(
    ctx: &RouteContext<'_>,
    modules: &[&dyn ApiRouteModule],
) -> Option<HttpResponse> {
    for module in modules {
        let prefixes = module.prefixes();
        if prefixes.is_empty() || prefixes.iter().any(|p| ctx.path.starts_with(p)) {
            if let Some(resp) = module.handle(ctx) {
                return Some(resp);
            }
        }
    }
    None
}

/// Dispatches all v3.0 API routes with optional `ServerConfig` so every `/api/vault/*` route
/// enforces auto-lock synchronization, activity touch, and `vault_op_lock` serialization
/// matching `server.rs`'s strict lock hierarchy (`vault_op_lock -> shell_mutex -> vault_session_cache`).
///
/// Decomposed into 7 domain-specific [`ApiRouteModule`] implementations registered in
/// [`API_V3_MODULES`] so LLVM compiles & optimizes each domain in parallel across codegen units
/// while new endpoint groups can be plugged in declaratively.
pub(crate) fn try_handle_v3_route_with_config(
    req: &ParsedHttpRequest,
    params: &HashMap<String, String>,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    cfg: Option<&ServerConfig>,
) -> Option<HttpResponse> {
    let ctx = RouteContext::new(req, params, shell_mutex, cfg);
    dispatch_v3_route(&ctx, API_V3_MODULES)
}
