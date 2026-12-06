//! Unified HTTP API v3.0 & Internal Pages (`browser://`) Router for Singularity Browser.
//!
//! Covers all 10 functional parity domains behind `server.rs`'s existing
//! constant-time `X-Singularity-Token`, `Host`, `Origin`, and `Sec-Fetch-Site` guards.

use crate::bookmarks_store::{
    parse_netscape_html_tree_with_stats, BookmarkNodeKind, BookmarkNodeUpdate, BookmarkTreeNode,
    NewBookmarkNode, ROOT_BOOKMARK_BAR, ROOT_MOBILE_BOOKMARKS, ROOT_OTHER_BOOKMARKS,
};
use crate::crash_guard::{delete_crash_report, list_crash_reports, purge_all_crash_reports};
use crate::drm_webview::inspect_widevine_status;
use crate::extensions::{
    clear_extension_errors, describe_extension_permissions, get_extension_errors,
    parse_edge_addons_id, set_extension_action_badge, set_extension_command_shortcut,
    set_extension_privacy_flags, set_extension_site_access, stage_extension_for_review,
    SiteAccessMode,
};
use crate::history_store::{HistoryQueryParams, VisitTransitionType};
use crate::internal_pages::{
    find_internal_page, render_internal_page_html, ComponentEntry, CrashReportEntry, FlagEntry,
    InternalPageContext, PolicyEntry, ProcessEntry, PwaSummaryEntry, SettingDiffEntry,
    UserscriptSummaryEntry, INTERNAL_PAGE_REGISTRY,
};
use crate::keybinds::{CommandChain, KeymapPreset};
use crate::omnibox::{
    generate_qr_svg, OmniboxBookmarkCandidate, OmniboxExtensionCandidate, OmniboxHistoryCandidate,
    OmniboxOpenTab, OmniboxQueryContext, OmniboxSettingCandidate, SearchEngineEntry,
};
use crate::page_tools::{
    build_text_fragment_url, compute_line_diff, evaluate_jsonpath, evaluate_xpath_simple,
    extract_rss_feeds_from_html, format_smart_copy, parse_xml_tree, render_safe_markdown_html,
    CollectionItemKind, ReaderModeExtractor, ReaderRenderOptions, ReaderTheme, SmartCopyFormat,
};
use crate::profiles::{
    ContainerTabProfile, CustomThemeManifest, PermissionDecision, PermissionKind, PermissionScope,
    SiteBoostRule, SitePermissionsStore, WebPanelConfig, WorkspaceRecord,
};
use crate::roaming_store::{is_valid_theme_id, unix_now};
use crate::server::{HttpResponse, ParsedHttpRequest, ServerConfig};
use crate::shell::SingularityBrowserShell;
use singularity_cast::CastPlaybackCommand;
use singularity_core::{
    classify_download_danger, classify_download_danger_for_paths, is_blocked_open_download_path,
    is_safe_auto_open_filename, verify_file_sha256, AdblockLevel, CookieBlockingLevel,
    DnsProviderPreset, DownloadCategory, DownloadDangerLevel, DownloadRoutingRule,
    DownloadSegmentPlan, DownloadState, EnergySaverActivationPolicy, FingerprintProtectionLevel,
    PerformanceProfilePreset, ResourceLimiterConfig, SiteShieldsPolicy, SystemMemorySnapshot,
    TabLifecycleState, UBlockNetworkEngine,
};
use singularity_media::{
    format_as_webvtt, parse_ass, parse_srt, parse_vtt, probe_platform_capabilities,
    EqualizerPreset, LiveCaptionsConfig, MediaControlAction, TabMediaSession, TtsConfig,
};
use singularity_net_mullvad::{
    MullvadDnsContentBlocker, ObfuscationMode, ProxyProfileConfig, RelayFilterCriteria,
    SplitTunnelRule,
};
use singularity_settings_registry::schema::SettingCategory;
use singularity_sync::{SingularitySyncEngine, SyncCollectionKind};
use singularity_translate::TranslationPrefs;
use singularity_vault::{
    serialize_cxf_json, ConflictResolution, PasskeyAlgorithm, PassphraseConfig,
    PasswordGeneratorConfig, SendPayloadType, SingularitySendEnvelope, StoredPasskeyCredential,
    VaultFolder, VaultItem, WordCapitalization, WordlistLanguage,
};
use rand_core::{OsRng, RngCore};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;


mod internal_pages;
mod routes_browsing;
mod routes_downloads_media;
mod routes_extensions_perf;
mod routes_internal;
mod routes_tools_privacy;
mod routes_vault;
mod routes_workspace_sync;
#[cfg(test)]
mod tests;

pub(crate) use internal_pages::handle_browser_internal_page;
pub use routes_vault::{
    build_vault_autofill_script, classify_password_form_submission, is_safe_autofill_origin,
    PasswordPromptCheck,
};
pub use routes_tools_privacy::{
    apply_permission_prompt_decision, evaluate_site_permissions, evaluate_site_permissions_at,
    map_cef_media_permissions_mask, map_cef_prompt_permissions_mask, normalize_permission_origin,
    parse_permission_kind, permission_kind_to_str, PermissionEvalOutcome,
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
}

static CEF_COOKIE_CONTROL_HOOK: OnceLock<std::sync::RwLock<Option<Arc<dyn CefCookieControlHook>>>> =
    OnceLock::new();

/// Registers the live CEF cookie & cache control hook. Called by `windows_loop.rs` on Windows startup.
pub fn register_cef_cookie_control_hook(hook: Arc<dyn CefCookieControlHook>) {
    let lock = CEF_COOKIE_CONTROL_HOOK.get_or_init(|| std::sync::RwLock::new(None));
    if let Ok(mut guard) = lock.write() {
        *guard = Some(hook);
    }
}

pub(crate) fn get_cef_cookie_control_hook() -> Option<Arc<dyn CefCookieControlHook>> {
    let lock = CEF_COOKIE_CONTROL_HOOK.get()?;
    lock.read().ok().and_then(|g| g.clone())
}

#[cfg(test)]
pub(crate) fn clear_cef_cookie_control_hook() {
    if let Some(lock) = CEF_COOKIE_CONTROL_HOOK.get() {
        if let Ok(mut guard) = lock.write() {
            *guard = None;
        }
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
    if canon
        .to_string_lossy()
        .to_ascii_uppercase()
        .starts_with("\\\\?\\UNC\\")
    {
        return Err("UNC network paths are not permitted.".to_string());
    }
    Ok(canon)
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

#[cfg(target_os = "macos")]
fn resolve_verified_os_opener() -> Result<&'static Path, String> {
    let cand = Path::new("/usr/bin/open");
    if std::fs::metadata(cand).map(|m| m.is_file()).unwrap_or(false) {
        Ok(cand)
    } else {
        Err("Verified macOS opener (/usr/bin/open) is not available.".to_string())
    }
}

#[cfg(target_os = "linux")]
fn resolve_verified_os_opener() -> Result<&'static Path, String> {
    for candidate in ["/usr/bin/xdg-open", "/usr/local/bin/xdg-open"] {
        let cand = Path::new(candidate);
        if std::fs::metadata(cand).map(|m| m.is_file()).unwrap_or(false) {
            return Ok(cand);
        }
    }
    Err("Verified Linux opener (/usr/bin/xdg-open or /usr/local/bin/xdg-open) is not available.".to_string())
}

fn invoke_open_download_file(
    path: &str,
    allowed_dirs: &[String],
    tracked_paths: &[String],
) -> Result<(), String> {
    if is_blocked_open_download_path(path) {
        return Err(
            "Opening executable or potentially dangerous file types directly is blocked; use Show in Folder instead."
                .to_string(),
        );
    }
    if let Some(hook) = DOWNLOAD_OPEN_HOOK.get() {
        return hook(path, allowed_dirs, tracked_paths);
    }
    let canon = validate_fallback_download_target(path, tracked_paths)?;
    let canon_str = canon.to_string_lossy();
    if is_blocked_open_download_path(&canon_str) {
        return Err(
            "Opening executable or potentially dangerous file types directly is blocked; use Show in Folder instead."
                .to_string(),
        );
    }
    #[cfg(target_os = "macos")]
    {
        let opener = resolve_verified_os_opener()?;
        std::process::Command::new(opener)
            .arg(&canon)
            .spawn()
            .map_err(|e| format!("Failed to open file: {}", e))?;
        Ok(())
    }
    #[cfg(target_os = "linux")]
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
    let dir_str = fallback_dir.to_string_lossy().into_owned();
    let canon = verify_safe_local_path(&dir_str, false, None, None)?;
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

fn is_dangerous_auto_open_filename(filename: &str) -> bool {
    !is_safe_auto_open_filename(filename)
}

fn is_unc_or_device_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.is_empty()
        || trimmed.bytes().any(|b| b <= 0x1f || b == 0x7f)
        || trimmed.starts_with("\\\\")
        || trimmed.starts_with("//")
        || trimmed.starts_with("\\\\?\\")
        || trimmed.starts_with("\\\\.\\")
        || trimmed.starts_with("//?/")
        || trimmed.starts_with("//./")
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

fn parse_body(req: &ParsedHttpRequest) -> serde_json::Value {
    if req.body.is_empty() {
        return serde_json::Value::Object(serde_json::Map::new());
    }
    serde_json::from_slice(&req.body)
        .unwrap_or_else(|_| serde_json::Value::Object(serde_json::Map::new()))
}

pub(super) fn require_post(req: &ParsedHttpRequest) -> Result<serde_json::Value, HttpResponse> {
    if req.method != "POST" {
        return Err(HttpResponse::json_bytes(
            "405 Method Not Allowed",
            b"{\"error\":\"POST method required.\"}",
        ));
    }
    Ok(parse_body(req))
}

#[inline]
pub(super) fn ok_true() -> HttpResponse {
    HttpResponse::json_ok_true()
}

#[inline]
pub(super) fn ok_flag(ok: bool) -> HttpResponse {
    HttpResponse::json_ok_flag(ok)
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
    let lower = host.to_ascii_lowercase();
    lower.strip_prefix("www.").unwrap_or(&lower).to_string()
}

fn normalize_history_domain(raw: &str) -> String {
    extract_display_host(raw).trim_matches('.').to_string()
}

fn host_matches_domain(host: &str, target_domain: &str) -> bool {
    let h = host.trim().trim_matches('.');
    let t = target_domain.trim().trim_matches('.');
    if h.is_empty() || t.is_empty() {
        return false;
    }
    if h.eq_ignore_ascii_case(t) {
        return true;
    }
    let Some(prefix_len) = h.len().checked_sub(t.len() + 1) else {
        return false;
    };
    h.as_bytes()[prefix_len] == b'.'
        && h.is_char_boundary(prefix_len + 1)
        && h[prefix_len + 1..].eq_ignore_ascii_case(t)
}

pub(crate) fn normalize_vault_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || trimmed.contains('*')
    {
        return None;
    }
    let without_scheme = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return None;
        }
        rest
    } else if trimmed.contains("://") {
        return None;
    } else {
        trimmed
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme)
        .trim();
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('[')
        || authority.contains(']')
    {
        return None;
    }
    let host_part = if let Some((h, port)) = authority.split_once(':') {
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().ok().filter(|&p| p > 0).is_none()
        {
            return None;
        }
        h
    } else {
        authority
    };
    let mut host = host_part.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.contains("..") {
        return None;
    }
    if let Some(stripped) = host.strip_prefix("www.") {
        if stripped.contains('.') {
            host = stripped.to_string();
        }
    }
    if host == "localhost" {
        return Some(host);
    }
    if !host.contains('.') {
        return None;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return None;
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    Some(host)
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
        norm_dom == entry_norm || norm_dom.ends_with(&format!(".{}", entry_norm))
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

    let (result, visit_count_by_canon) = {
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

    let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
    if shell.vault.is_locked() {
        return Err("Vault was locked before save completed.".to_string());
    }
    if let Some(promoted) = promoted_vault {
        shell.vault = promoted;
        shell.sync_runtime_from_settings();
    }
    shell.touch_vault_activity();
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

    let mut allowed = Vec::new();
    for dir in candidates {
        if let Ok(canon) = std::fs::canonicalize(&dir) {
            if !canon
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("\\\\?\\UNC\\")
                && !allowed.contains(&canon)
            {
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
        seen_canons: &mut std::collections::HashSet<String>,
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

    let mut seen = std::collections::HashSet::new();
    let mut projected = Vec::new();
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

/// Dispatches all v3.0 API routes with optional `ServerConfig` so every `/api/vault/*` route
/// enforces auto-lock synchronization, activity touch, and `vault_op_lock` serialization
/// matching `server.rs`'s strict lock hierarchy (`vault_op_lock -> shell_mutex -> vault_session_cache`).
///
/// Dispatches all v3.0 API routes across all 10 domains with optional [`ServerConfig`] so
/// vault-mutating routes can persist the encrypted vault off-lock and sync the unlocked hint.
///
/// Decomposed into 7 domain-specific sub-dispatchers so LLVM compiles & optimizes each domain
/// in parallel across codegen units without super-linear monolithic CFG overhead.
pub(crate) fn try_handle_v3_route_with_config(
    req: &ParsedHttpRequest,
    params: &HashMap<String, String>,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    cfg: Option<&ServerConfig>,
) -> Option<HttpResponse> {
    let path = req.path.as_str();
    if let Some(resp) = routes_internal::handle(path, req, params, shell_mutex, cfg) {
        return Some(resp);
    }
    if let Some(resp) = routes_browsing::handle(path, req, params, shell_mutex, cfg) {
        return Some(resp);
    }
    if let Some(resp) = routes_tools_privacy::handle(path, req, params, shell_mutex, cfg) {
        return Some(resp);
    }
    if let Some(resp) = routes_vault::handle(path, req, params, shell_mutex, cfg) {
        return Some(resp);
    }
    if let Some(resp) = routes_downloads_media::handle(path, req, params, shell_mutex, cfg) {
        return Some(resp);
    }
    if let Some(resp) = routes_extensions_perf::handle(path, req, params, shell_mutex, cfg) {
        return Some(resp);
    }
    routes_workspace_sync::handle(path, req, params, shell_mutex, cfg)
}
