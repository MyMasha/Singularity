//! Unified HTTP API v3.0 & Internal Pages (`browser://`) Router for Singularity Browser.
//!
//! Covers all 10 functional parity domains behind `server.rs`'s existing
//! constant-time `X-Singularity-Token`, `Host`, `Origin`, and `Sec-Fetch-Site` guards.

use crate::bookmarks_store::{
    parse_netscape_html_tree_with_stats, BookmarkNodeKind, BookmarkNodeUpdate, BookmarkTreeNode,
    ROOT_BOOKMARK_BAR,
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
    SiteBoostRule, WebPanelConfig, WorkspaceRecord,
};
use crate::roaming_store::unix_now;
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

const MAX_STAGE_REVIEW_CRX_BYTES: u64 = 32 * 1024 * 1024;

type CefDownloadControlHook = Arc<dyn Fn(u32, &str) + Send + Sync>;
type DownloadFsHook = Arc<dyn Fn(&str, &[String], &[String]) -> Result<(), String> + Send + Sync>;

static CEF_DOWNLOAD_CONTROL_HOOK: OnceLock<CefDownloadControlHook> = OnceLock::new();
static DOWNLOAD_OPEN_HOOK: OnceLock<DownloadFsHook> = OnceLock::new();
static DOWNLOAD_REVEAL_HOOK: OnceLock<DownloadFsHook> = OnceLock::new();

/// Registers the live CEF download control callback (`(cef_download_id, action)` where `action`
/// is `"pause" | "resume" | "cancel"`). Called by `windows_loop.rs` on Windows startup.
pub fn register_cef_download_control_hook(cb: Arc<dyn Fn(u32, &str) + Send + Sync>) {
    let _ = CEF_DOWNLOAD_CONTROL_HOOK.set(cb);
}

/// Registers the native OS open/reveal hooks (backed by `win32_native` on Windows).
#[cfg(target_os = "windows")]
pub(crate) fn register_download_fs_hooks(open_fn: DownloadFsHook, reveal_fn: DownloadFsHook) {
    let _ = DOWNLOAD_OPEN_HOOK.set(open_fn);
    let _ = DOWNLOAD_REVEAL_HOOK.set(reveal_fn);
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
            Component::Normal(seg) => {
                if seg.to_string_lossy().contains(':') {
                    return Err("Alternate data streams are not permitted.".to_string());
                }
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
    if is_symlink_or_reparse_meta(&meta) || !expected_kind_ok {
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
        if is_symlink_or_reparse_meta(&ameta) {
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
    if is_blocked_open_download_path(path) || is_dangerous_auto_open_filename(path) {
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
    if is_blocked_open_download_path(&canon_str) || is_dangerous_auto_open_filename(&canon_str) {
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
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let opener = resolve_verified_os_opener()?;
        std::process::Command::new(opener)
            .arg(&canon)
            .spawn()
            .map_err(|e| format!("Failed to open file: {}", e))?;
        return Ok(());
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
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let opener = resolve_verified_os_opener()?;
        let parent = canon.parent().unwrap_or(&canon);
        std::process::Command::new(opener)
            .arg(parent)
            .spawn()
            .map_err(|e| format!("Failed to reveal file: {}", e))?;
        return Ok(());
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = canon;
        Err("Native download reveal hook not registered.".to_string())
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

fn is_symlink_or_reparse_meta(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn parse_body(req: &ParsedHttpRequest) -> serde_json::Value {
    if req.body.is_empty() {
        return serde_json::Value::Object(serde_json::Map::new());
    }
    serde_json::from_slice(&req.body)
        .unwrap_or_else(|_| serde_json::Value::Object(serde_json::Map::new()))
}

fn require_post(req: &ParsedHttpRequest) -> Result<serde_json::Value, HttpResponse> {
    if req.method != "POST" {
        return Err(HttpResponse::json(
            "405 Method Not Allowed",
            &serde_json::json!({ "error": "POST method required." }),
        ));
    }
    Ok(parse_body(req))
}

fn ok_json<T: serde::Serialize>(val: &T) -> HttpResponse {
    match serde_json::to_vec(val) {
        Ok(bytes) => HttpResponse::new("200 OK", "application/json; charset=utf-8", bytes),
        Err(e) => HttpResponse::json(
            "500 Internal Server Error",
            &serde_json::json!({ "error": e.to_string() }),
        ),
    }
}

fn err_json(status: &'static str, msg: impl Into<String>) -> HttpResponse {
    HttpResponse::json(status, &serde_json::json!({ "error": msg.into() }))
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
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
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

fn is_renderable_internal_page_slug(canonical: &str) -> bool {
    matches!(
        canonical,
        "urls"
            | "version"
            | "flags"
            | "gpu"
            | "process-manager"
            | "net-internals"
            | "crashes"
            | "components"
            | "sandbox"
            | "media-internals"
            | "policy"
            | "tracing"
            | "histograms"
            | "discards"
            | "system"
            | "credits"
            | "omnibox"
            | "inspect"
            | "performance"
            | "logger"
            | "diff"
            | "apps"
            | "userscripts"
            | "history"
            | "downloads"
            | "cert-error"
            | "https-warning"
    )
}

fn populate_internal_flags(shell: &SingularityBrowserShell, ctx: &mut InternalPageContext) {
    ctx.flags = shell
        .flags
        .all_flags()
        .iter()
        .map(|f| FlagEntry {
            id: f.id.clone(),
            name: f.title.clone(),
            description: f.description.clone(),
            enabled: f.current_index != 0,
            default_enabled: f.default_index != 0,
            category: f.origin.label().to_string(),
        })
        .collect();
}

fn populate_internal_processes(shell: &SingularityBrowserShell, ctx: &mut InternalPageContext) {
    ctx.processes = shell
        .core
        .tab_manager
        .tabs()
        .iter()
        .map(|t| {
            let mem_mb = match &t.lifecycle {
                TabLifecycleState::FrozenZeroCpu { rss_bytes, .. } => {
                    (*rss_bytes as f64) / (1024.0 * 1024.0)
                }
                TabLifecycleState::SuspendedFrozen { .. } => 0.5,
                _ => 48.0,
            };
            ProcessEntry {
                pid: t.tab_id as u32,
                kind: "Tab".to_string(),
                title: t.title.clone(),
                cpu_percent: 0.0,
                memory_mb: mem_mb,
                gpu_mb: 0.0,
                hibernated: matches!(
                    t.lifecycle,
                    TabLifecycleState::SuspendedFrozen { .. }
                        | TabLifecycleState::FrozenZeroCpu { .. }
                ),
            }
        })
        .collect();
}

fn populate_internal_policies(shell: &SingularityBrowserShell, ctx: &mut InternalPageContext) {
    let policies = shell.policy.list_policies();
    ctx.policies.reserve(policies.len());
    for entry in policies {
        ctx.policies.push(PolicyEntry {
            key: entry.key.clone(),
            value: format!("{:?}", entry.value),
            source: format!("{:?}", entry.source),
            mandatory: entry.enforcement
                == singularity_settings_registry::PolicyEnforcement::Mandatory,
        });
    }
}

fn populate_internal_diff_entries(shell: &SingularityBrowserShell, ctx: &mut InternalPageContext) {
    ctx.diff_entries = shell
        .core
        .settings
        .diff_modified_settings()
        .into_iter()
        .map(|d| SettingDiffEntry {
            key: d.key,
            default_value: format!("{:?}", d.default_value),
            current_value: format!("{:?}", d.current_value),
        })
        .collect();
}

fn populate_internal_pwa_apps(shell: &SingularityBrowserShell, ctx: &mut InternalPageContext) {
    ctx.pwa_apps = shell
        .pwas
        .list()
        .into_iter()
        .map(|p| PwaSummaryEntry {
            id: p.id.clone(),
            name: p.manifest.display_title().to_string(),
            start_url: p.manifest.start_url.clone(),
            scope: p.manifest.scope.clone(),
            open_in_window: p.open_in_window,
            is_synthetic: p.is_synthetic,
        })
        .collect();
}

fn populate_internal_userscripts(shell: &SingularityBrowserShell, ctx: &mut InternalPageContext) {
    ctx.userscripts = shell
        .userscripts
        .list()
        .into_iter()
        .map(|u| UserscriptSummaryEntry {
            id: u.id.clone(),
            name: u.meta.name.clone(),
            version: u
                .meta
                .version
                .clone()
                .unwrap_or_else(|| "1.0.0".to_string()),
            enabled: u.enabled,
            matches: u.meta.matches.clone(),
            risk_level: if u.meta.grants.iter().any(|g| g.contains("xmlhttpRequest")) {
                "Elevated".to_string()
            } else {
                "Standard".to_string()
            },
        })
        .collect();
}

fn populate_internal_crashes_from_disk(ctx: &mut InternalPageContext, roaming_root: &Path) {
    ctx.crashes = list_crash_reports(roaming_root)
        .into_iter()
        .map(|c| CrashReportEntry {
            id: c.id,
            timestamp: c.timestamp_unix.to_string(),
            process_kind: c.kind,
            reason: c.summary,
            recovered_tabs: 0,
        })
        .collect();
}

fn populate_internal_components_from_disk(ctx: &mut InternalPageContext, cef_profile_dir: &Path) {
    let wv = inspect_widevine_status(cef_profile_dir);
    ctx.components.push(ComponentEntry {
        id: "widevine-cdm".to_string(),
        name: "Widevine Content Decryption Module".to_string(),
        version: wv
            .detected_version
            .unwrap_or_else(|| "bundled/pending".to_string()),
        status: if wv.cef_widevine_ready {
            "Ready".to_string()
        } else {
            "Not seeded".to_string()
        },
        signature_verified: wv.cef_widevine_ready,
    });
}

#[allow(dead_code)]
fn build_internal_page_context_in_memory(
    shell: &SingularityBrowserShell,
    api_token: &str,
) -> (InternalPageContext, PathBuf, PathBuf) {
    let mut ctx = InternalPageContext::default();
    let roaming_root = shell.roaming.root_dir().to_path_buf();
    let cef_profile_dir = shell.roaming.chromium_profile_dir();
    ctx.language = shell.roaming.profile.language.clone();
    ctx.api_token = api_token.to_string();
    ctx.profile_path = roaming_root.to_string_lossy().to_string();
    populate_internal_flags(shell, &mut ctx);
    populate_internal_processes(shell, &mut ctx);
    populate_internal_policies(shell, &mut ctx);
    populate_internal_diff_entries(shell, &mut ctx);
    populate_internal_pwa_apps(shell, &mut ctx);
    populate_internal_userscripts(shell, &mut ctx);
    (ctx, roaming_root, cef_profile_dir)
}

#[allow(dead_code)]
fn populate_internal_page_disk_fields(
    ctx: &mut InternalPageContext,
    roaming_root: &Path,
    cef_profile_dir: &Path,
) {
    ctx.executable_path = std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "singularity".to_string());
    populate_internal_crashes_from_disk(ctx, roaming_root);
    populate_internal_components_from_disk(ctx, cef_profile_dir);
}

/// Builds a live [`InternalPageContext`] snapshot from `shell` for `browser://*` OLED HTML pages.
#[allow(dead_code)]
pub(crate) fn build_internal_page_context(
    shell: &SingularityBrowserShell,
    api_token: &str,
) -> InternalPageContext {
    let (mut ctx, roaming_root, cef_profile_dir) =
        build_internal_page_context_in_memory(shell, api_token);
    populate_internal_page_disk_fields(&mut ctx, &roaming_root, &cef_profile_dir);
    ctx
}

/// Serves `GET /browser/<slug>` OLED internal pages cleanly (session cookie or IPC token required).
pub(crate) fn handle_browser_internal_page(
    slug: &str,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    _api_token: &str,
) -> HttpResponse {
    // Resolve and validate the slug BEFORE acquiring `shell_mutex` or performing any disk I/O
    // so unknown/non-renderable routes return 404 in O(1) with zero lock or filesystem work.
    let normalized_slug = slug.trim().trim_start_matches('/').to_ascii_lowercase();
    let target = if normalized_slug.is_empty() {
        "urls"
    } else {
        normalized_slug.as_str()
    };
    let Some(spec) = find_internal_page(target) else {
        return HttpResponse::text("404 Not Found", "Unknown browser:// internal page");
    };
    let canonical = spec.slug;
    if !is_renderable_internal_page_slug(canonical) {
        return HttpResponse::text("404 Not Found", "Unknown browser:// internal page");
    }

    let mut ctx = InternalPageContext::default();
    let mut roaming_root_opt: Option<PathBuf> = None;
    let mut cef_profile_dir_opt: Option<PathBuf> = None;
    {
        let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
        ctx.language = shell.roaming.profile.language.clone();
        match canonical {
            "version" => {
                ctx.profile_path = shell.roaming.root_dir().to_string_lossy().to_string();
            }
            "flags" => populate_internal_flags(&shell, &mut ctx),
            "process-manager" => populate_internal_processes(&shell, &mut ctx),
            "policy" => populate_internal_policies(&shell, &mut ctx),
            "diff" => populate_internal_diff_entries(&shell, &mut ctx),
            "apps" => populate_internal_pwa_apps(&shell, &mut ctx),
            "userscripts" => populate_internal_userscripts(&shell, &mut ctx),
            "crashes" => {
                roaming_root_opt = Some(shell.roaming.root_dir().to_path_buf());
            }
            "components" => {
                cef_profile_dir_opt = Some(shell.roaming.chromium_profile_dir());
            }
            _ => {}
        }
    }

    if canonical == "version" {
        ctx.executable_path = std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| "singularity".to_string());
    }
    if let Some(ref roaming_root) = roaming_root_opt {
        populate_internal_crashes_from_disk(&mut ctx, roaming_root);
    }
    if let Some(ref cef_profile_dir) = cef_profile_dir_opt {
        populate_internal_components_from_disk(&mut ctx, cef_profile_dir);
    }

    let mut csp_nonce_raw = [0u8; 16];
    OsRng.fill_bytes(&mut csp_nonce_raw);
    let csp_nonce = hex::encode(csp_nonce_raw);
    ctx.sandboxed_iframe_relay = true;
    ctx.api_token.clear();
    ctx.csp_nonce = Some(csp_nonce.clone());
    match render_internal_page_html(canonical, &ctx) {
        Some(html) => {
            let csp_header = format!(
                "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'nonce-{}'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'self';",
                csp_nonce
            );
            HttpResponse::new("200 OK", "text/html; charset=utf-8", html.into_bytes())
                .with_header("Content-Security-Policy", csp_header)
                .with_header("X-Frame-Options", "SAMEORIGIN")
        }
        None => HttpResponse::text("404 Not Found", "Unknown browser:// internal page"),
    }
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
pub(crate) fn try_handle_v3_route_with_config(
    req: &ParsedHttpRequest,
    params: &HashMap<String, String>,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    cfg: Option<&ServerConfig>,
) -> Option<HttpResponse> {
    let path = req.path.as_str();
    let resp = match path {
        // ====================================================================
        // DOMAIN 8: INTERNAL PAGES, FLAGS, CRASHES, POLICY, SETTINGS DIFF/JSON
        // ====================================================================
        "/api/internal/urls" => ok_json(&serde_json::json!({
            "pages": INTERNAL_PAGE_REGISTRY.iter().map(|p| serde_json::json!({
                "slug": p.slug,
                "url": format!("browser://{}", p.slug),
                "category": p.category.label_en(),
                "category_fr": p.category.label_fr(),
                "title_en": p.title_en,
                "title_fr": p.title_fr,
                "aliases": p.aliases,
            })).collect::<Vec<_>>()
        })),
        "/api/internal/version" => {
            let (settings_count, flags_count, profile_dir) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                (
                    shell.core.settings.len(),
                    shell.flags.len(),
                    shell.roaming.root_dir().to_string_lossy().into_owned(),
                )
            };
            ok_json(&serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "settings_count": settings_count,
                "flags_count": flags_count,
                "profile_dir": profile_dir,
                "telemetry_enabled": false,
                "engine": "Pure Rust + Chromium CEF 150.2.1",
            }))
        }
        "/api/internal/flags" => {
            let q = params.get("q").map(String::as_str).unwrap_or("");
            let modified_only = params
                .get("modified_only")
                .is_some_and(|v| v == "1" || v == "true");
            let (flags_val, total, modified_count, pending_restart, ef, df, sw) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let flags = shell.flags.list_filtered(q, modified_only);
                let (ef, df, sw) = shell.flags.compile_chromium_args();
                (
                    serde_json::to_value(&flags).unwrap_or(serde_json::Value::Array(Vec::new())),
                    shell.flags.len(),
                    shell.flags.modified_count(),
                    shell.flags.has_pending_restart(),
                    ef,
                    df,
                    sw,
                )
            };
            ok_json(&serde_json::json!({
                "flags": flags_val,
                "total": total,
                "modified_count": modified_count,
                "pending_restart": pending_restart,
                "compiled_args": { "enable_features": ef, "disable_features": df, "switches": sw }
            }))
        }
        "/api/flags/set" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let idx = body
                .get("option_index")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            let res = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                match shell.flags.set_flag(id, idx) {
                    Ok(()) => {
                        let _ = shell.save_flags();
                        Ok((
                            shell.flags.has_pending_restart(),
                            shell.flags.modified_count(),
                        ))
                    }
                    Err(e) => Err(e),
                }
            };
            match res {
                Ok((pending_restart, modified_count)) => ok_json(&serde_json::json!({
                    "ok": true,
                    "pending_restart": pending_restart,
                    "modified_count": modified_count
                })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/flags/reset_all" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let count = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let count = shell.flags.reset_all();
                let _ = shell.save_flags();
                count
            };
            ok_json(&serde_json::json!({ "ok": true, "reset_count": count }))
        }
        "/api/internal/crashes" => {
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            let list = list_crash_reports(&root);
            ok_json(&serde_json::json!({ "crashes": list }))
        }
        "/api/crashes/delete" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            let removed = delete_crash_report(&root, id);
            ok_json(&serde_json::json!({ "ok": removed }))
        }
        "/api/crashes/purge" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            let removed = purge_all_crash_reports(&root);
            ok_json(&serde_json::json!({ "ok": true, "removed": removed }))
        }
        "/api/internal/process-manager" => {
            let mem = SystemMemorySnapshot::capture();
            let (tasks, reclaimed_ram_bytes, cache_bytes) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let (_, _, cache_bytes) = shell.core.asset_cache.stats();
                let tabs = shell.core.tab_manager.tabs();
                let mut tasks = Vec::with_capacity(tabs.len());
                for t in tabs {
                    tasks.push(serde_json::json!({
                        "tab_id": t.tab_id,
                        "title": t.title,
                        "url": t.url,
                        "origin": t.first_party_etld,
                        "ram_bytes": match &t.lifecycle {
                            TabLifecycleState::FrozenZeroCpu { rss_bytes, .. } => *rss_bytes,
                            TabLifecycleState::SuspendedFrozen { .. } => 512 * 1024,
                            _ => 48 * 1024 * 1024,
                        },
                        "state": format!("{:?}", t.lifecycle),
                        "pinned": t.pinned,
                        "audible": t.playing_audio,
                    }));
                }
                (
                    tasks,
                    shell.core.tab_manager.total_reclaimed_ram_bytes(),
                    cache_bytes,
                )
            };
            ok_json(&serde_json::json!({
                "tasks": tasks,
                "system_memory": mem,
                "reclaimed_ram_bytes": reclaimed_ram_bytes,
                "ram_cache_bytes": cache_bytes,
            }))
        }
        "/api/internal/net-internals" => {
            let (dns_cache, preconnect_sessions, mullvad_dns_ip) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                (
                    shell.core.dns_resolver.snapshot_cache_entries(),
                    shell.core.preconnect_pool.snapshot_sessions(),
                    shell.core.mullvad_vpn.effective_in_tunnel_dns_ipv4(),
                )
            };
            ok_json(&serde_json::json!({
                "dns_cache": dns_cache,
                "preconnect_sessions": preconnect_sessions,
                "mullvad_dns_ip": mullvad_dns_ip,
            }))
        }
        "/api/internal/policy" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "sources": shell.policy.loaded_sources(),
                "entries": shell.policy.list_policies()
            }))
        }
        "/api/internal/histograms" => {
            let items: Vec<_> = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell
                    .core
                    .histograms
                    .metric_names()
                    .into_iter()
                    .filter_map(|m| shell.core.histograms.summary(&m))
                    .collect()
            };
            ok_json(&serde_json::json!({ "histograms": items }))
        }
        "/api/internal/components" => {
            let (cef_profile_dir, filter_lists, threat_signatures, translate_engine) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                (
                    shell.roaming.chromium_profile_dir(),
                    serde_json::to_value(shell.core.adblocker.subscriptions())
                        .unwrap_or(serde_json::Value::Array(Vec::new())),
                    shell.core.threat_guard.signature_count(),
                    Arc::clone(&shell.translate_engine),
                )
            };
            let translate_pairs = {
                let engine = translate_engine.read().unwrap_or_else(|e| e.into_inner());
                serde_json::to_value(engine.available_pairs())
                    .unwrap_or(serde_json::Value::Array(Vec::new()))
            };
            let wv = inspect_widevine_status(&cef_profile_dir);
            ok_json(&serde_json::json!({
                "widevine": wv,
                "filter_lists": filter_lists,
                "threat_signatures": threat_signatures,
                "translate_pairs": translate_pairs,
            }))
        }
        "/api/settings/diff" => {
            let rows = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.core.settings.diff_modified_settings()
            };
            ok_json(&serde_json::json!({ "modified": rows, "count": rows.len() }))
        }
        "/api/settings/reset_key" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let res = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                match shell.core.settings.reset_to_default(key) {
                    Ok(_) => {
                        shell.sync_runtime_from_settings();
                        if let Ok(toml) = shell.core.settings.export_toml(true) {
                            shell.roaming.schedule_save_settings_toml(toml);
                        }
                        Ok(())
                    }
                    Err(e) => Err(e.to_string()),
                }
            };
            match res {
                Ok(()) => ok_json(&serde_json::json!({ "ok": true })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/settings/reset_category" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let cat_str = body.get("category").and_then(|v| v.as_str()).unwrap_or("");
            let cat = serde_json::from_value::<SettingCategory>(serde_json::Value::String(
                cat_str.to_string(),
            ));
            let Ok(category) = cat else {
                return Some(err_json("400 Bad Request", "Unknown settings category"));
            };
            let count = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let count = shell.core.settings.reset_category(category);
                shell.sync_runtime_from_settings();
                if let Ok(toml) = shell.core.settings.export_toml(true) {
                    shell.roaming.schedule_save_settings_toml(toml);
                }
                count
            };
            ok_json(&serde_json::json!({ "ok": true, "reset_count": count }))
        }
        "/api/settings/export_json" => {
            let modified_only = params
                .get("modified_only")
                .is_some_and(|v| v == "1" || v == "true");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.core.settings.export_json(modified_only) {
                Ok(json) => HttpResponse::new(
                    "200 OK",
                    "application/json; charset=utf-8",
                    json.into_bytes(),
                ),
                Err(e) => err_json("500 Internal Server Error", e),
            }
        }
        "/api/settings/import_json" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw = body.get("json").and_then(|v| v.as_str()).unwrap_or("");
            let res = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                match shell.core.settings.import_json(raw) {
                    Ok(applied) => {
                        shell.sync_runtime_from_settings();
                        if let Ok(toml) = shell.core.settings.export_toml(true) {
                            shell.roaming.schedule_save_settings_toml(toml);
                        }
                        Ok(applied)
                    }
                    Err(e) => Err(e),
                }
            };
            match res {
                Ok(applied) => ok_json(&serde_json::json!({ "ok": true, "applied": applied })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }

        // ====================================================================
        // DOMAIN 2: OMNIBOX, SEARCH ENGINES, QR CODE & HISTORY
        // ====================================================================
        "/api/omnibox/suggest" => {
            let q = params.get("q").map(String::as_str).unwrap_or("");
            let max_results = params
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(10)
                .clamp(1, 30);
            let exclude_tabs = params
                .get("exclude_tabs")
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                || params
                    .get("mode")
                    .is_some_and(|v| v.eq_ignore_ascii_case("ntp"));
            let include_recent = q.trim().is_empty() || exclude_tabs;
            let (result, recent_links) = build_omnibox_response_and_recent_links(
                shell_mutex,
                q,
                max_results,
                exclude_tabs,
                include_recent,
            );
            if include_recent {
                #[derive(serde::Serialize)]
                struct OmniboxSuggestWithRecent<'a> {
                    #[serde(flatten)]
                    result: &'a crate::omnibox::OmniboxResponse,
                    recent_links: &'a [RecentLinkDto],
                }
                ok_json(&OmniboxSuggestWithRecent {
                    result: &result,
                    recent_links: &recent_links,
                })
            } else {
                ok_json(&result)
            }
        }
        "/api/ntp/recent" => {
            let max_results = params
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(8)
                .clamp(1, 30);
            let (result, recent_links) =
                build_omnibox_response_and_recent_links(shell_mutex, "", max_results, true, true);
            #[derive(serde::Serialize)]
            struct NtpRecentResp<'a, I: serde::Serialize> {
                ok: bool,
                recent_links: &'a [RecentLinkDto],
                items: &'a I,
            }
            ok_json(&NtpRecentResp {
                ok: true,
                recent_links: &recent_links,
                items: &result.items,
            })
        }
        "/api/omnibox/qr" => {
            let data = params.get("data").map(String::as_str).unwrap_or("");
            if data.is_empty() || data.len() > 2048 {
                return Some(err_json("400 Bad Request", "QR data must be 1..=2048 bytes"));
            }
            let svg = generate_qr_svg(data);
            ok_json(&serde_json::json!({ "ok": true, "svg": svg }))
        }
        "/api/search_engines/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "engines": shell.omnibox.search_engines.engines,
                "default_normal": shell.omnibox.search_engines.default_engine(false),
                "default_private": shell.omnibox.search_engines.default_engine(true),
            }))
        }
        "/api/search_engines/upsert" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(entry) = serde_json::from_value::<SearchEngineEntry>(body) else {
                return Some(err_json("400 Bad Request", "Invalid SearchEngineEntry JSON"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let _ = shell.omnibox.search_engines.remove_engine(&entry.id);
            match shell.omnibox.search_engines.add_engine(entry) {
                Ok(()) => ok_json(&serde_json::json!({ "ok": true })),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/search_engines/delete" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.omnibox.search_engines.remove_engine(id) {
                Ok(_) => ok_json(&serde_json::json!({ "ok": true })),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/search_engines/set_default" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let is_private = body
                .get("private")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.omnibox.search_engines.set_default_engine(id, is_private) {
                Ok(()) => ok_json(&serde_json::json!({ "ok": true })),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/history/query" => {
            let qp = HistoryQueryParams {
                query: params.get("q").cloned().unwrap_or_default(),
                offset: params.get("offset").and_then(|v| v.parse().ok()).unwrap_or(0),
                limit: params
                    .get("limit")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(50)
                    .clamp(1, 200),
                since_unix: params.get("since").and_then(|v| v.parse().ok()),
                until_unix: params.get("until").and_then(|v| v.parse().ok()),
                domain: params.get("domain").cloned(),
                ..Default::default()
            };
            let page = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.history_store.query(&qp)
            };
            ok_json(&page)
        }
        "/api/history/journeys" => {
            let max = params.get("limit").and_then(|v| v.parse().ok()).unwrap_or(20);
            let journeys = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.history_store.build_history_journeys(max)
            };
            ok_json(&serde_json::json!({ "journeys": journeys }))
        }
        "/api/history/stats" => {
            let days = params.get("days").and_then(|v| v.parse().ok()).unwrap_or(30);
            let stats = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.history_store.compute_visit_stats(days)
            };
            ok_json(&stats)
        }
        "/api/history/record" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let title = body.get("title").and_then(|v| v.as_str()).unwrap_or(url);
            let typed = body.get("typed").and_then(|v| v.as_bool()).unwrap_or(false);
            let source = body.get("source").and_then(|v| v.as_str()).unwrap_or("link");
            let visit_opt = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                if shell.private_browsing_active {
                    return Some(ok_json(&serde_json::json!({
                        "ok": true,
                        "skipped_private": true
                    })));
                }
                let transition = if source.eq_ignore_ascii_case("bookmark") {
                    VisitTransitionType::Bookmark
                } else if typed
                    || source.eq_ignore_ascii_case("typed")
                    || source.eq_ignore_ascii_case("autocomplete")
                {
                    VisitTransitionType::Typed
                } else {
                    VisitTransitionType::Link
                };
                let now = unix_now();
                let res = shell.history_store.record_visit(
                    url,
                    title,
                    transition,
                    None,
                    None,
                    None,
                    now,
                );
                if res.is_some() {
                    // Coalesced off-lock persistence (cancelled automatically before synchronous
                    // `/api/history/delete*` writes and drained cleanly on shutdown).
                    shell.schedule_save_history_store();
                    if shell.bookmarks_store.record_visit_by_url(url, now) {
                        shell.schedule_save_bookmarks_store();
                    }
                    shell.roaming.record_history_in_memory(title, url);
                    shell.roaming.schedule_save_profile();
                }
                res
            };
            match visit_opt {
                Some(vid) => ok_json(&serde_json::json!({ "ok": true, "visit_id": vid })),
                None => err_json("400 Bad Request", "Invalid URL or excluded domain"),
            }
        }
        "/api/history/delete" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let prof_before = shell.roaming.profile.history.len();
            let removed = if let Some(dom) = body.get("domain").and_then(|v| v.as_str()) {
                let norm = normalize_history_domain(dom);
                if norm.is_empty() {
                    0
                } else {
                    let n = shell.history_store.delete_domain(&norm);
                    shell.roaming.profile.history.retain(|h| {
                        let host = normalize_history_domain(&h.url);
                        !host_matches_domain(&host, &norm)
                    });
                    n
                }
            } else if let (Some(s), Some(u)) = (
                body.get("since_unix").and_then(|v| v.as_u64()),
                body.get("until_unix").and_then(|v| v.as_u64()),
            ) {
                let lo = s.min(u);
                let hi = s.max(u);
                let n = shell.history_store.delete_time_range(lo, hi);
                shell
                    .roaming
                    .profile
                    .history
                    .retain(|h| h.visited_unix < lo || h.visited_unix > hi);
                n
            } else if let Some(ids) = body.get("visit_ids").and_then(|v| v.as_array()) {
                let list: Vec<u64> = ids.iter().filter_map(|x| x.as_u64()).collect();
                let n = shell.history_store.delete_visits(&list);
                if n > 0 {
                    let remaining_urls: std::collections::HashSet<String> = shell
                        .history_store
                        .all_url_records()
                        .into_iter()
                        .map(|u| u.url.clone())
                        .collect();
                    shell
                        .roaming
                        .profile
                        .history
                        .retain(|h| remaining_urls.contains(h.url.trim()));
                }
                n
            } else {
                0
            };
            let _ = shell.save_history_store();
            if shell.roaming.profile.history.len() < prof_before {
                let _ = shell.roaming.save_profile();
            }
            ok_json(&serde_json::json!({ "ok": true, "removed": removed }))
        }
        "/api/history/delete_range" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Some(minutes) = body.get("minutes").and_then(|v| v.as_u64()) else {
                return Some(err_json(
                    "400 Bad Request",
                    "Missing or invalid 'minutes' field (expected positive integer such as 5 or 15).",
                ));
            };
            if minutes == 0 || minutes > 525_600 {
                return Some(err_json(
                    "400 Bad Request",
                    "Invalid 'minutes' value (must be between 1 and 525600).",
                ));
            }
            let now = unix_now();
            let cutoff = now.saturating_sub(minutes.saturating_mul(60));
            let removed = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let removed = shell.history_store.delete_since(cutoff);
                let _ = shell.save_history_store();
                let prof_before = shell.roaming.profile.history.len();
                shell
                    .roaming
                    .profile
                    .history
                    .retain(|h| h.visited_unix < cutoff);
                if shell.roaming.profile.history.len() < prof_before {
                    let _ = shell.roaming.save_profile();
                }
                removed
            };
            ok_json(&serde_json::json!({
                "ok": true,
                "minutes": minutes,
                "since_unix": cutoff,
                "removed": removed
            }))
        }
        "/api/history/delete_batch" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Some(arr) = body.get("urls").and_then(|v| v.as_array()) else {
                return Some(err_json("400 Bad Request", "Missing 'urls' array."));
            };
            let urls: Vec<String> = arr
                .iter()
                .take(5_000)
                .filter_map(|v| v.as_str().map(str::trim))
                .filter(|s| !s.is_empty() && s.len() <= 4096)
                .map(String::from)
                .collect();
            let requested = urls.len();
            let removed = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let removed = shell.history_store.delete_by_urls(&urls);
                let _ = shell.save_history_store();
                if !urls.is_empty() {
                    let url_set: std::collections::HashSet<&str> =
                        urls.iter().map(String::as_str).collect();
                    let prof_before = shell.roaming.profile.history.len();
                    shell
                        .roaming
                        .profile
                        .history
                        .retain(|h| !url_set.contains(h.url.as_str()));
                    if shell.roaming.profile.history.len() < prof_before {
                        let _ = shell.roaming.save_profile();
                    }
                }
                removed
            };
            ok_json(&serde_json::json!({
                "ok": true,
                "removed": removed,
                "requested": requested
            }))
        }
        "/api/history/export" => {
            let fmt = params.get("format").map(String::as_str).unwrap_or("json");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if fmt.eq_ignore_ascii_case("csv") {
                HttpResponse::new(
                    "200 OK",
                    "text/csv; charset=utf-8",
                    shell.history_store.export_csv().into_bytes(),
                )
            } else {
                match shell.history_store.export_json() {
                    Ok(j) => HttpResponse::new(
                        "200 OK",
                        "application/json; charset=utf-8",
                        j.into_bytes(),
                    ),
                    Err(e) => err_json("500 Internal Server Error", e.to_string()),
                }
            }
        }

        // ====================================================================
        // DOMAIN 3: BOOKMARKS TREE, COLLECTIONS, NOTES, READING LIST, READER & PAGE TOOLS
        // ====================================================================
        "/api/bookmarks/tree" => {
            let parent = params
                .get("parent_id")
                .map(String::as_str)
                .unwrap_or(ROOT_BOOKMARK_BAR);
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "parent_id": parent,
                "children": shell.bookmarks_store.children_of(parent),
                "total_nodes": shell.bookmarks_store.node_count(),
                "can_undo": shell.bookmarks_store.can_undo(),
                "can_redo": shell.bookmarks_store.can_redo(),
            }))
        }
        "/api/bookmarks/search" => {
            let q = params.get("q").map(String::as_str).unwrap_or("");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({ "items": shell.bookmarks_store.search(q) }))
        }
        "/api/bookmarks/update" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let Ok(mut update) = serde_json::from_value::<BookmarkNodeUpdate>(body.clone()) else {
                return Some(err_json("400 Bad Request", "Invalid bookmark update payload"));
            };
            if let Some(Some(ref raw_url)) = update.url {
                let trimmed_url = raw_url.trim();
                if crate::server::parse_http_url_authority(trimmed_url).is_err() {
                    return Some(err_json(
                        "400 Bad Request",
                        "Invalid bookmark URL: only http:// and https:// URLs are allowed",
                    ));
                }
                update.url = Some(Some(trimmed_url.to_string()));
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.bookmarks_store.update_node(id, update, unix_now()) {
                Ok(()) => {
                    let _ = shell.save_bookmarks_store();
                    ok_json(&serde_json::json!({ "ok": true }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/bookmarks/move" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let new_parent = body
                .get("parent_id")
                .and_then(|v| v.as_str())
                .unwrap_or(ROOT_BOOKMARK_BAR);
            let pos = body.get("position").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell
                .bookmarks_store
                .move_node(id, new_parent, pos, unix_now())
            {
                Ok(()) => {
                    let _ = shell.save_bookmarks_store();
                    ok_json(&serde_json::json!({ "ok": true }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/bookmarks/undo" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let ok = shell.bookmarks_store.undo();
            let _ = shell.save_bookmarks_store();
            ok_json(&serde_json::json!({ "ok": ok }))
        }
        "/api/bookmarks/redo" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let ok = shell.bookmarks_store.redo();
            let _ = shell.save_bookmarks_store();
            ok_json(&serde_json::json!({ "ok": ok }))
        }
        "/api/bookmarks/duplicates" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "groups": shell.bookmarks_store.find_duplicate_groups()
            }))
        }
        "/api/bookmarks/merge_duplicates" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let merged = shell.bookmarks_store.merge_duplicates(unix_now());
            let _ = shell.save_bookmarks_store();
            ok_json(&serde_json::json!({ "ok": true, "merged": merged }))
        }
        "/api/bookmarks/bookmark_all_tabs" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let folder_name = body
                .get("folder_name")
                .and_then(|v| v.as_str())
                .unwrap_or("Saved Session");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let tabs: Vec<(String, String)> = shell
                .roaming
                .profile
                .saved_tabs
                .iter()
                .map(|t| (t.title.clone(), t.url.clone()))
                .collect();
            match shell
                .bookmarks_store
                .bookmark_all_tabs(folder_name, ROOT_BOOKMARK_BAR, &tabs, unix_now())
            {
                Ok(fid) => {
                    let _ = shell.save_bookmarks_store();
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "folder_id": fid,
                        "count": tabs.len()
                    }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/bookmarks/export_netscape" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            HttpResponse::new(
                "200 OK",
                "text/html; charset=utf-8",
                shell
                    .bookmarks_store
                    .export_netscape_html_tree()
                    .into_bytes(),
            )
        }
        "/api/bookmarks/import_netscape" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let html = body.get("html").and_then(|v| v.as_str()).unwrap_or("");
            let (parsed_trees, parser_rejected) = match parse_netscape_html_tree_with_stats(html) {
                Ok(res) => res,
                Err(e) => return Some(err_json("400 Bad Request", e.to_string())),
            };
            let mut valid_urls = 0usize;
            let mut rejected_urls = parser_rejected;
            let filtered =
                filter_safe_bookmark_tree_nodes(parsed_trees, &mut valid_urls, &mut rejected_urls);
            if rejected_urls > 0 && valid_urls == 0 {
                return Some(err_json(
                    "400 Bad Request",
                    "Disallowed bookmark URL scheme: only http:// and https:// URLs are allowed",
                ));
            }
            let mut routed = Vec::new();
            for node in filtered {
                if node.is_bookmark_bar && node.kind == BookmarkNodeKind::Folder {
                    routed.extend(node.children);
                } else {
                    routed.push(node);
                }
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell
                .bookmarks_store
                .import_tree_nodes(&routed, ROOT_BOOKMARK_BAR, unix_now())
            {
                Ok(count) => {
                    let _ = shell.save_bookmarks_store();
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "imported": count,
                        "rejected_urls": rejected_urls
                    }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/collections/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({ "collections": shell.collections.collections }))
        }
        "/api/collections/create" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let title = body
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("Collection");
            let desc = body
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let color = body.get("color").and_then(|v| v.as_str());
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let id = shell
                .collections
                .create_collection(title, desc, color, unix_now());
            let _ = shell.save_collections();
            ok_json(&serde_json::json!({ "ok": true, "id": id }))
        }
        "/api/collections/add_item" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let col_id = body
                .get("collection_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let kind = match body.get("kind").and_then(|v| v.as_str()).unwrap_or("page_link") {
                "note" => CollectionItemKind::Note {
                    markdown: body
                        .get("content")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                },
                "text_excerpt" => CollectionItemKind::TextExcerpt {
                    text: body
                        .get("content")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    source_url: body.get("url").and_then(|v| v.as_str()).map(String::from),
                    source_title: body.get("title").and_then(|v| v.as_str()).map(String::from),
                },
                _ => CollectionItemKind::PageLink {
                    url: body
                        .get("url")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    title: body
                        .get("title")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    favicon_url: None,
                },
            };
            let color_tag = body
                .get("color_tag")
                .and_then(|v| v.as_str())
                .map(String::from);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell
                .collections
                .add_item(col_id, kind, color_tag, unix_now())
            {
                Ok(item_id) => {
                    let _ = shell.save_collections();
                    ok_json(&serde_json::json!({ "ok": true, "id": item_id }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/notes/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let notes: Vec<_> = shell
                .notes
                .notes
                .iter()
                .filter(|n| n.trashed_unix.is_none())
                .collect();
            ok_json(&serde_json::json!({ "notes": notes }))
        }
        "/api/notes/create" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let title = body
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("Untitled Note");
            let md = body.get("markdown").and_then(|v| v.as_str()).unwrap_or("");
            let source_url = body
                .get("source_url")
                .and_then(|v| v.as_str())
                .map(String::from);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let id = shell
                .notes
                .create_note(title, md, None, source_url, Vec::new(), unix_now());
            let _ = shell.save_notes();
            ok_json(&serde_json::json!({ "ok": true, "id": id }))
        }
        "/api/notes/render_markdown" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let md = body.get("markdown").and_then(|v| v.as_str()).unwrap_or("");
            ok_json(&serde_json::json!({ "html": render_safe_markdown_html(md) }))
        }
        "/api/reading_list/list" => {
            let only_unread = params
                .get("unread")
                .is_some_and(|v| v == "1" || v == "true");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({ "items": shell.reading_list.list(only_unread) }))
        }
        "/api/reading_list/add" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let title = body.get("title").and_then(|v| v.as_str()).unwrap_or(url);
            let html = body.get("html").and_then(|v| v.as_str());
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let id = shell.reading_list.add_or_update(url, title, html, unix_now());
            let _ = shell.save_reading_list();
            ok_json(&serde_json::json!({ "ok": true, "id": id }))
        }
        "/api/reader/extract" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let url = body
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("https://example.com");
            let html = body.get("html").and_then(|v| v.as_str()).unwrap_or("");
            let theme = match body.get("theme").and_then(|v| v.as_str()).unwrap_or("oled") {
                "sepia" => ReaderTheme::Sepia,
                "slate" => ReaderTheme::Slate,
                "light" => ReaderTheme::Light,
                "wcag_aaa" => ReaderTheme::WcagAaa,
                _ => ReaderTheme::OledBlack,
            };
            let opts = ReaderRenderOptions {
                theme,
                use_open_dyslexic: body
                    .get("dyslexic")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                font_size_px: body
                    .get("font_size_px")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(18) as u8,
                line_focus_lines: body
                    .get("line_focus")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as u8),
                ..Default::default()
            };
            let article = ReaderModeExtractor::extract_article(url, html);
            let rendered = ReaderModeExtractor::render_reader_page_html(&article, &opts);
            ok_json(&serde_json::json!({ "article": article, "html": rendered }))
        }
        "/api/page_tools/text_fragment" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let page_url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let page_text = body.get("page_text").and_then(|v| v.as_str()).unwrap_or("");
            let selected = body.get("selected").and_then(|v| v.as_str()).unwrap_or("");
            match build_text_fragment_url(page_url, page_text, selected) {
                Some(frag_url) => ok_json(&serde_json::json!({ "ok": true, "url": frag_url })),
                None => err_json("400 Bad Request", "Unable to build text fragment"),
            }
        }
        "/api/page_tools/smart_copy" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let title = body.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let fmt = match body
                .get("format")
                .and_then(|v| v.as_str())
                .unwrap_or("markdown")
            {
                "plain" => SmartCopyFormat::Plain,
                "clean" => SmartCopyFormat::Clean,
                "html" => SmartCopyFormat::HtmlRich,
                _ => SmartCopyFormat::Markdown,
            };
            ok_json(&serde_json::json!({ "output": format_smart_copy(title, url, fmt) }))
        }
        "/api/page_tools/diff" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let left = body.get("left").and_then(|v| v.as_str()).unwrap_or("");
            let right = body.get("right").and_then(|v| v.as_str()).unwrap_or("");
            ok_json(&serde_json::json!({ "lines": compute_line_diff(left, right) }))
        }
        "/api/page_tools/jsonpath" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let data = body.get("data").cloned().unwrap_or(serde_json::Value::Null);
            let expr = body.get("expr").and_then(|v| v.as_str()).unwrap_or("$");
            let matches = evaluate_jsonpath(&data, expr);
            ok_json(&serde_json::json!({ "matches": matches }))
        }
        "/api/page_tools/xml" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let xml = body.get("xml").and_then(|v| v.as_str()).unwrap_or("");
            let xpath = body.get("xpath").and_then(|v| v.as_str()).unwrap_or("");
            match parse_xml_tree(xml) {
                Ok(root) => {
                    let nodes = if xpath.is_empty() {
                        Vec::new()
                    } else {
                        evaluate_xpath_simple(&root, xpath)
                    };
                    ok_json(&serde_json::json!({ "root": root, "xpath_matches": nodes }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/page_tools/rss" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let html = body.get("html").and_then(|v| v.as_str()).unwrap_or("");
            ok_json(&serde_json::json!({ "feeds": extract_rss_feeds_from_html(html) }))
        }

        // ====================================================================
        // DOMAIN 4: PRIVACY SHIELDS, THREAT GUARD, PERMISSIONS, DNS & HSTS
        // ====================================================================
        "/api/shields/site_policy" => {
            if req.method == "POST" {
                let body = parse_body(req);
                let site = body.get("site").and_then(|v| v.as_str()).unwrap_or("");
                if site.is_empty() {
                    return Some(err_json("400 Bad Request", "Missing site"));
                }
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let mut pol = shell.core.adblocker.get_site_policy(site);
                if let Some(v) = body.get("enabled").and_then(|x| x.as_bool()) {
                    pol.enabled = v;
                }
                if let Some(lvl) = body.get("adblock_level").and_then(|x| x.as_str()) {
                    pol.adblock_level = match lvl {
                        "disabled" | "off" => AdblockLevel::Off,
                        "aggressive" => AdblockLevel::Aggressive,
                        _ => AdblockLevel::Standard,
                    };
                }
                if let Some(lvl) = body.get("fingerprint_level").and_then(|x| x.as_str()) {
                    pol.fingerprint_level = match lvl {
                        "disabled" | "off" => FingerprintProtectionLevel::Off,
                        "strict" => FingerprintProtectionLevel::Strict,
                        _ => FingerprintProtectionLevel::Standard,
                    };
                }
                if let Some(lvl) = body.get("cookie_level").and_then(|x| x.as_str()) {
                    pol.cookie_level = match lvl {
                        "allow_all" => CookieBlockingLevel::AllowAll,
                        "block_all" => CookieBlockingLevel::BlockAll,
                        _ => CookieBlockingLevel::BlockThirdParty,
                    };
                }
                if let Some(v) = body.get("block_all_scripts").and_then(|x| x.as_bool()) {
                    pol.block_all_scripts = v;
                }
                if let Some(v) = body.get("forgetful_browsing").and_then(|x| x.as_bool()) {
                    pol.forgetful_browsing = v;
                }
                shell.core.adblocker.set_site_policy(site, pol.clone());
                ok_json(&serde_json::json!({ "ok": true, "policy": pol }))
            } else {
                let site = params.get("site").map(String::as_str).unwrap_or("");
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let pol: SiteShieldsPolicy = shell.core.adblocker.get_site_policy(site);
                ok_json(&serde_json::json!({
                    "site": site,
                    "policy": pol,
                    "total_blocked": shell.core.adblocker.total_blocked_requests(),
                }))
            }
        }
        "/api/shields/filter_lists" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({ "lists": shell.core.adblocker.subscriptions() }))
        }
        "/api/shields/cosmetic" => {
            let host = params.get("host").map(String::as_str).unwrap_or("");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&shell.core.adblocker.cosmetic_resources_for_host(host))
        }
        "/api/shields/logger" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "enabled": shell.core.adblocker.is_logger_enabled(),
                "events": shell.core.adblocker.recent_log_events(),
            }))
        }
        "/api/shields/logger_toggle" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let enabled = body
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.adblocker.set_logger_enabled(enabled);
            if body.get("clear").and_then(|v| v.as_bool()).unwrap_or(false) {
                shell.core.adblocker.clear_log();
            }
            ok_json(&serde_json::json!({ "ok": true, "enabled": enabled }))
        }
        "/api/shields/threat_check" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let verdict = shell.core.threat_guard.evaluate_url(url);
            let debounced = UBlockNetworkEngine::debounce_tracking_redirect(url);
            ok_json(&serde_json::json!({
                "verdict": verdict,
                "is_safe": verdict.is_safe(),
                "debounced_url": debounced,
            }))
        }
        "/api/permissions/list" => {
            let origin = params.get("origin").map(String::as_str).unwrap_or("");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "origin": origin,
                "grants": shell.permissions.list_for_origin(origin),
            }))
        }
        "/api/permissions/set" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let origin = body.get("origin").and_then(|v| v.as_str()).unwrap_or("");
            let Ok(kind) = serde_json::from_value::<PermissionKind>(
                body.get("kind").cloned().unwrap_or(serde_json::Value::Null),
            ) else {
                return Some(err_json("400 Bad Request", "Invalid PermissionKind"));
            };
            let Ok(decision) = serde_json::from_value::<PermissionDecision>(
                body.get("decision")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            ) else {
                return Some(err_json("400 Bad Request", "Invalid PermissionDecision"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.permissions.set_permission(
                origin,
                kind,
                decision,
                PermissionScope::Permanent,
                unix_now(),
            );
            let _ = shell.save_permissions();
            ok_json(&serde_json::json!({ "ok": true }))
        }
        "/api/permissions/reset_site" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let origin = body.get("origin").and_then(|v| v.as_str()).unwrap_or("");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let removed = shell.permissions.reset_origin(origin);
            let _ = shell.save_permissions();
            ok_json(&serde_json::json!({ "ok": true, "removed": removed }))
        }
        "/api/dns/presets" => ok_json(&serde_json::json!({
            "presets": DnsProviderPreset::all_presets()
        })),
        "/api/dns/cache" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "entries": shell.core.dns_resolver.snapshot_cache_entries()
            }))
        }
        "/api/dns/clear_cache" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let cleared = shell.core.dns_resolver.clear_cache();
            ok_json(&serde_json::json!({ "ok": true, "cleared": cleared }))
        }
        "/api/privacy/shred_site" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw_domain = body
                .get("domain")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let norm = normalize_history_domain(raw_domain);
            if norm.is_empty() {
                return Some(err_json("400 Bad Request", "Missing domain"));
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let hist_removed = shell.history_store.delete_domain(&norm);
            let prof_before = shell.roaming.profile.history.len();
            shell.roaming.profile.history.retain(|h| {
                let host = normalize_history_domain(&h.url);
                !host_matches_domain(&host, &norm)
            });
            let mut perm_removed = shell
                .permissions
                .reset_origin(&format!("https://{}", norm));
            perm_removed += shell
                .permissions
                .reset_origin(&format!("http://{}", norm));
            if !norm.starts_with("www.") {
                perm_removed += shell
                    .permissions
                    .reset_origin(&format!("https://www.{}", norm));
                perm_removed += shell
                    .permissions
                    .reset_origin(&format!("http://www.{}", norm));
            }
            shell.core.hsts_store.purge_partition(&norm);
            shell.core.adblocker.remove_site_policy(&norm);
            let _ = shell.save_history_store();
            let _ = shell.save_permissions();
            if shell.roaming.profile.history.len() < prof_before {
                let _ = shell.roaming.save_profile();
            }
            ok_json(&serde_json::json!({
                "ok": true,
                "domain": norm,
                "history_removed": hist_removed,
                "permissions_removed": perm_removed,
            }))
        }

        // ====================================================================
        // DOMAIN 5: VAULT V2, GENERATOR, HEALTH, PASSKEYS, TOTP, IMPORT/EXPORT, CXF, SEND
        // ====================================================================
        "/api/vault/prompt_reveal" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let prompt_id = body
                .get("prompt_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let Some((_, _, _, secret_pw)) = peek_pending_password_prompt(prompt_id) else {
                return Some(err_json(
                    "404 Not Found",
                    "Pending password prompt expired or not found.",
                ));
            };
            ok_json(&serde_json::json!({
                "ok": true,
                "password": secret_pw.as_str()
            }))
        }
        "/api/vault/save_prompt_decision" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let prompt_id = body
                .get("prompt_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let pending_entry = if !prompt_id.is_empty() {
                peek_pending_password_prompt(prompt_id)
            } else {
                None
            };
            let raw_domain = body.get("domain").and_then(|v| v.as_str()).unwrap_or("");
            let raw_url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let username = {
                let supplied = body
                    .get("username")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                if !supplied.is_empty() {
                    supplied.to_string()
                } else {
                    pending_entry
                        .as_ref()
                        .map(|(_, _, u, _)| u.clone())
                        .unwrap_or_default()
                }
            };
            let password = {
                let supplied = body
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !supplied.is_empty() {
                    Zeroizing::new(supplied.to_string())
                } else if let Some((_, _, _, ref stored_pw)) = pending_entry {
                    stored_pw.clone()
                } else {
                    Zeroizing::new(String::new())
                }
            };
            let decision = body
                .get("decision")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();

            let norm_domain = if !raw_domain.trim().is_empty() {
                normalize_vault_domain(raw_domain)
            } else if !raw_url.trim().is_empty() {
                normalize_vault_domain(raw_url)
            } else {
                pending_entry
                    .as_ref()
                    .and_then(|(d, _, _, _)| normalize_vault_domain(d))
            };
            let Some(norm_domain) = norm_domain else {
                if !prompt_id.is_empty() {
                    let _ = take_pending_password_prompt(prompt_id);
                }
                return Some(err_json("400 Bad Request", "Missing or invalid domain."));
            };

            match decision.as_str() {
                "never" => {
                    if !prompt_id.is_empty() {
                        let _ = take_pending_password_prompt(prompt_id);
                    }
                    let (private_browsing, never_domains) = {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        if shell.private_browsing_active {
                            (true, Vec::new())
                        } else {
                            let already = vault_domain_matches_never_save(
                                &norm_domain,
                                &shell.roaming.profile.password_never_save_domains,
                            );
                            if !already
                                && shell.roaming.profile.password_never_save_domains.len() < 512
                            {
                                shell
                                    .roaming
                                    .profile
                                    .password_never_save_domains
                                    .push(norm_domain.clone());
                            }
                            shell
                                .roaming
                                .profile
                                .password_dismiss_counts
                                .remove(&norm_domain);
                            shell.roaming.schedule_save_profile();
                            (
                                false,
                                shell.roaming.profile.password_never_save_domains.clone(),
                            )
                        }
                    };
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "never": !private_browsing,
                        "private_browsing": private_browsing,
                        "domain": norm_domain,
                        "password_never_save_domains": never_domains
                    }))
                }
                "dismiss" => {
                    if !prompt_id.is_empty() {
                        let _ = take_pending_password_prompt(prompt_id);
                    }
                    let (private_browsing, dismiss_count, suggest_never) = {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        if shell.private_browsing_active {
                            (true, 0u32, false)
                        } else {
                            let entry = shell
                                .roaming
                                .profile
                                .password_dismiss_counts
                                .entry(norm_domain.clone())
                                .or_insert(0);
                            *entry = entry.saturating_add(1);
                            let count = *entry;
                            shell.roaming.schedule_save_profile();
                            (false, count, count >= 6)
                        }
                    };
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "private_browsing": private_browsing,
                        "domain": norm_domain,
                        "dismiss_count": dismiss_count,
                        "suggest_never": suggest_never
                    }))
                }
                "save" => {
                    if password.is_empty() {
                        return Some(err_json(
                            "400 Bad Request",
                            "Password is required to save credentials.",
                        ));
                    }
                    let origin_url = {
                        let trimmed_url = raw_url.trim();
                        if !trimmed_url.is_empty()
                            && crate::server::parse_http_url_authority(trimmed_url).is_ok()
                        {
                            trimmed_url.to_string()
                        } else {
                            format!("https://{}", norm_domain)
                        }
                    };
                    let now = unix_now();
                    let _vault_op =
                        cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                    let (cred_id, existing_entry, was_existing) = {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        enforce_v3_vault_auto_lock(&mut shell, cfg);
                        if shell.vault.is_locked() {
                            return Some(ok_json(&serde_json::json!({
                                "ok": false,
                                "locked": true,
                                "domain": norm_domain
                            })));
                        }
                        let existing = shell.vault.credentials().ok().and_then(|creds| {
                            creds
                                .iter()
                                .find(|c| {
                                    extract_display_host(&c.origin_url)
                                        .eq_ignore_ascii_case(&norm_domain)
                                        && c.username.eq_ignore_ascii_case(&username)
                                })
                                .cloned()
                        });
                        let was_existing = existing.is_some();
                        let cred_id = existing
                            .as_ref()
                            .map(|c| c.id.clone())
                            .unwrap_or_else(generate_v3_cred_id);
                        let entry = singularity_vault::VaultCredentialEntry {
                            id: cred_id.clone(),
                            origin_url,
                            username: username.clone(),
                            password_secret: (*password).clone(),
                            totp_secret_base32: existing
                                .as_ref()
                                .and_then(|c| c.totp_secret_base32.clone()),
                            totp_algorithm: existing
                                .as_ref()
                                .map(|c| c.totp_algorithm)
                                .unwrap_or(singularity_vault::TotpAlgorithm::Sha1),
                            totp_digits: existing.as_ref().map(|c| c.totp_digits).unwrap_or(6),
                            totp_period_sec: existing
                                .as_ref()
                                .map(|c| c.totp_period_sec)
                                .unwrap_or(30),
                            notes: existing
                                .as_ref()
                                .map(|c| c.notes.clone())
                                .unwrap_or_default(),
                        };
                        if let Err(e) = shell.vault.add_credential(entry) {
                            return Some(err_json("400 Bad Request", e));
                        }
                        shell.touch_vault_activity();
                        (cred_id, existing, was_existing)
                    };
                    if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(prev) = existing_entry {
                            let _ = shell.vault.add_credential(prev);
                        } else {
                            let _ = shell.vault.remove_credential(&cred_id);
                        }
                        return Some(err_json(
                            "500 Internal Server Error",
                            format!("Failed to persist vault to disk: {}", e),
                        ));
                    }
                    if !prompt_id.is_empty() {
                        let _ = take_pending_password_prompt(prompt_id);
                    }
                    {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        shell
                            .roaming
                            .profile
                            .password_dismiss_counts
                            .remove(&norm_domain);
                        shell
                            .roaming
                            .profile
                            .password_never_save_domains
                            .retain(|d| {
                                normalize_vault_domain(d).as_deref() != Some(norm_domain.as_str())
                                    && !d.eq_ignore_ascii_case(&norm_domain)
                            });
                        shell.roaming.schedule_save_profile();
                    }
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "saved": true,
                        "id": cred_id,
                        "domain": norm_domain,
                        "updated": was_existing
                    }))
                }
                _ => err_json(
                    "400 Bad Request",
                    "Invalid decision. Expected 'save', 'dismiss', or 'never'.",
                ),
            }
        }
        "/api/vault/never_save_remove" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw_domain = body.get("domain").and_then(|v| v.as_str()).unwrap_or("");
            let norm_domain = normalize_vault_domain(raw_domain).unwrap_or_else(|| {
                raw_domain
                    .trim()
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            });
            if norm_domain.is_empty() {
                return Some(err_json("400 Bad Request", "Missing domain."));
            }
            let (removed, remaining) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let before = shell.roaming.profile.password_never_save_domains.len();
                shell
                    .roaming
                    .profile
                    .password_never_save_domains
                    .retain(|d| !d.eq_ignore_ascii_case(&norm_domain));
                let removed = shell.roaming.profile.password_never_save_domains.len() < before;
                if removed {
                    shell.roaming.schedule_save_profile();
                }
                (
                    removed,
                    shell.roaming.profile.password_never_save_domains.clone(),
                )
            };
            ok_json(&serde_json::json!({
                "ok": true,
                "domain": norm_domain,
                "removed": removed,
                "password_never_save_domains": remaining
            }))
        }
        "/api/vault/items" => {
            let q = params.get("q").map(String::as_str).unwrap_or("");
            let (items, trashed) = {
                let _vault_op =
                    cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                shell.touch_vault_activity();
                let items = if q.is_empty() {
                    match shell.vault.active_items() {
                        Ok(list) => list.into_iter().cloned().collect::<Vec<_>>(),
                        Err(e) => return Some(err_json("423 Locked", e)),
                    }
                } else {
                    match shell.vault.search_items(q, false) {
                        Ok(hits) => hits.into_iter().take(50).map(|h| h.item.clone()).collect(),
                        Err(e) => return Some(err_json("423 Locked", e)),
                    }
                };
                let trashed = shell.vault.trashed_items().map(|v| v.len()).unwrap_or(0);
                (items, trashed)
            };
            #[derive(serde::Serialize)]
            struct VaultItemsResp {
                items: Vec<VaultItem>,
                trashed_count: usize,
            }
            ok_json(&VaultItemsResp {
                items,
                trashed_count: trashed,
            })
        }
        "/api/vault/items/upsert" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(item) = serde_json::from_value::<VaultItem>(body) else {
                return Some(err_json("400 Bad Request", "Invalid VaultItem JSON"));
            };
            let item_id = item.id.clone();
            let now = unix_now();
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let prev_item = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                let prev = shell.vault.get_item(&item_id).ok().flatten().cloned();
                match shell.vault.upsert_item(item, now) {
                    Ok(()) => {
                        shell.touch_vault_activity();
                        prev
                    }
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                }
            };
            if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(old) = prev_item {
                    let _ = shell.vault.upsert_item(old, now);
                } else {
                    let _ = shell.vault.delete_item_permanently(&item_id, now);
                }
                return Some(err_json(
                    "500 Internal Server Error",
                    format!("Failed to persist vault to disk: {}", e),
                ));
            }
            ok_json(&serde_json::json!({ "ok": true }))
        }
        "/api/vault/items/trash" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let now = unix_now();
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let (trashed, was_already_trashed) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                let already = shell
                    .vault
                    .get_item(id)
                    .ok()
                    .flatten()
                    .map(|i| i.is_trashed())
                    .unwrap_or(true);
                match shell.vault.trash_item(id, now) {
                    Ok(ok) => {
                        shell.touch_vault_activity();
                        (ok, already)
                    }
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                }
            };
            if trashed && !was_already_trashed {
                if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                    let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = shell.vault.restore_item(id, now);
                    return Some(err_json(
                        "500 Internal Server Error",
                        format!("Failed to persist vault to disk: {}", e),
                    ));
                }
            }
            ok_json(&serde_json::json!({ "ok": trashed }))
        }
        "/api/vault/items/restore" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let now = unix_now();
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let (restored, prev_trashed_at) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                let prev_ts = shell
                    .vault
                    .get_item(id)
                    .ok()
                    .flatten()
                    .and_then(|i| i.trashed_at);
                match shell.vault.restore_item(id, now) {
                    Ok(ok) => {
                        shell.touch_vault_activity();
                        (ok, prev_ts)
                    }
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                }
            };
            if restored && prev_trashed_at.is_some() {
                if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                    if let Some(ts) = prev_trashed_at {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        let _ = shell.vault.trash_item(id, ts);
                    }
                    return Some(err_json(
                        "500 Internal Server Error",
                        format!("Failed to persist vault to disk: {}", e),
                    ));
                }
            }
            ok_json(&serde_json::json!({ "ok": restored }))
        }
        "/api/vault/folders" => {
            let folders: Vec<VaultFolder> = {
                let _vault_op =
                    cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                shell.touch_vault_activity();
                match shell.vault.folders() {
                    Ok(f) => f.to_vec(),
                    Err(e) => return Some(err_json("423 Locked", e)),
                }
            };
            #[derive(serde::Serialize)]
            struct VaultFoldersResp {
                folders: Vec<VaultFolder>,
            }
            ok_json(&VaultFoldersResp { folders })
        }
        "/api/vault/folders/upsert" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(folder) = serde_json::from_value::<VaultFolder>(body) else {
                return Some(err_json("400 Bad Request", "Invalid VaultFolder JSON"));
            };
            let folder_id = folder.id.clone();
            let now = unix_now();
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let prev_folder = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                let prev = shell
                    .vault
                    .folders()
                    .ok()
                    .and_then(|fs| fs.iter().find(|f| f.id == folder_id).cloned());
                match shell.vault.upsert_folder(folder, now) {
                    Ok(()) => {
                        shell.touch_vault_activity();
                        prev
                    }
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                }
            };
            if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(old) = prev_folder {
                    let _ = shell.vault.upsert_folder(old, now);
                } else {
                    let _ = shell.vault.remove_folder(&folder_id, now);
                }
                return Some(err_json(
                    "500 Internal Server Error",
                    format!("Failed to persist vault to disk: {}", e),
                ));
            }
            ok_json(&serde_json::json!({ "ok": true }))
        }
        "/api/vault/generate" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let mode = body
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("password");
            let origin = body
                .get("origin")
                .and_then(|v| v.as_str())
                .map(String::from);
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            enforce_v3_vault_auto_lock(&mut shell, cfg);
            if mode == "passphrase" {
                let pp_cfg = PassphraseConfig {
                    word_count: body.get("words").and_then(|v| v.as_u64()).unwrap_or(5) as usize,
                    separator: body
                        .get("separator")
                        .and_then(|v| v.as_str())
                        .unwrap_or("-")
                        .to_string(),
                    capitalization: match body
                        .get("capitalization")
                        .and_then(|v| v.as_str())
                        .unwrap_or("title")
                    {
                        "lower" => WordCapitalization::Lowercase,
                        "upper" => WordCapitalization::Uppercase,
                        _ => WordCapitalization::TitleCase,
                    },
                    include_number: body
                        .get("include_number")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true),
                    language: if body.get("language").and_then(|v| v.as_str()) == Some("fr") {
                        WordlistLanguage::French
                    } else {
                        WordlistLanguage::English
                    },
                };
                let res = if !shell.vault.is_locked() {
                    shell.touch_vault_activity();
                    shell
                        .vault
                        .generate_and_record_passphrase(&pp_cfg, origin, unix_now())
                } else {
                    singularity_vault::generate_passphrase(&pp_cfg).map_err(|e| e.to_string())
                };
                match res {
                    Ok(g) => ok_json(&serde_json::json!({
                        "secret": g.value,
                        "entropy_bits": g.entropy_bits,
                    })),
                    Err(e) => err_json("400 Bad Request", e),
                }
            } else {
                let mut pw_cfg = PasswordGeneratorConfig::default();
                if let Some(len) = body.get("length").and_then(|v| v.as_u64()) {
                    pw_cfg.length = len.clamp(8, 128) as usize;
                }
                if let Some(v) = body.get("exclude_ambiguous").and_then(|v| v.as_bool()) {
                    pw_cfg.exclude_ambiguous = v;
                }
                if let Some(v) = body.get("include_symbols").and_then(|v| v.as_bool()) {
                    pw_cfg.symbols = v;
                }
                let res = if !shell.vault.is_locked() {
                    shell.touch_vault_activity();
                    shell
                        .vault
                        .generate_and_record_password(&pw_cfg, origin, unix_now())
                } else {
                    singularity_vault::generate_password(&pw_cfg).map_err(|e| e.to_string())
                };
                match res {
                    Ok(g) => ok_json(&serde_json::json!({
                        "secret": g.value,
                        "entropy_bits": g.entropy_bits,
                    })),
                    Err(e) => err_json("400 Bad Request", e),
                }
            }
        }
        "/api/vault/generator_history" => {
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            enforce_v3_vault_auto_lock(&mut shell, cfg);
            if shell.vault.is_locked() {
                return Some(err_json("423 Locked", "Vault is locked"));
            }
            shell.touch_vault_activity();
            match shell.vault.generator_history() {
                Ok(h) => ok_json(&serde_json::json!({ "history": h })),
                Err(e) => err_json("423 Locked", e),
            }
        }
        "/api/vault/health" => {
            let report = {
                let _vault_op =
                    cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                shell.touch_vault_activity();
                match shell.vault.generate_health_report(unix_now()) {
                    Ok(report) => report,
                    Err(e) => return Some(err_json("423 Locked", e)),
                }
            };
            ok_json(&report)
        }
        "/api/vault/passkeys" => {
            let passkeys: Vec<StoredPasskeyCredential> = {
                let _vault_op =
                    cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                shell.touch_vault_activity();
                match shell.vault.passkeys() {
                    Ok(list) => list.to_vec(),
                    Err(e) => return Some(err_json("423 Locked", e)),
                }
            };
            #[derive(serde::Serialize)]
            struct VaultPasskeysResp {
                passkeys: Vec<StoredPasskeyCredential>,
            }
            ok_json(&VaultPasskeysResp { passkeys })
        }
        "/api/vault/passkeys/enroll" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let rp_id = body.get("rp_id").and_then(|v| v.as_str()).unwrap_or("");
            let rp_name = body.get("rp_name").and_then(|v| v.as_str()).unwrap_or(rp_id);
            let user_name = body.get("user_name").and_then(|v| v.as_str()).unwrap_or("");
            let display_name = body
                .get("display_name")
                .and_then(|v| v.as_str())
                .unwrap_or(user_name);
            let now = unix_now();
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let cred = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                match shell.vault.enroll_passkey_v2(
                    rp_id,
                    rp_name,
                    user_name,
                    display_name,
                    PasskeyAlgorithm::Ed25519,
                    None,
                    now,
                ) {
                    Ok(cred) => {
                        shell.touch_vault_activity();
                        cred
                    }
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                }
            };
            if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let _ = shell.vault.signal_unknown_credential(
                    &cred.rp_id,
                    &cred.credential_id_hex,
                    now,
                );
                return Some(err_json(
                    "500 Internal Server Error",
                    format!("Failed to persist vault to disk: {}", e),
                ));
            }
            ok_json(&serde_json::json!({ "ok": true, "passkey": cred }))
        }
        "/api/vault/totp_live" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            {
                let _vault_op =
                    cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if !shell.vault.is_locked() {
                    shell.touch_vault_activity();
                }
            }
            let secret = Zeroizing::new(
                body.get("secret")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let digits = body.get("digits").and_then(|v| v.as_u64()).unwrap_or(6) as u32;
            let period = body.get("period").and_then(|v| v.as_u64()).unwrap_or(30);
            match singularity_vault::generate_totp_with_next(
                secret.as_str(),
                unix_now(),
                period,
                digits,
                singularity_vault::TotpAlgorithm::Sha1,
            ) {
                Ok((current, next, remaining)) => ok_json(&serde_json::json!({
                    "code": current,
                    "next_code": next,
                    "remaining_seconds": remaining,
                })),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/vault/recovery_key" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let now = unix_now();
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let has_cached_master = cfg.and_then(|c| c.cached_vault_master()).is_some();
            let key_zero = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                if !has_cached_master && shell.verified_vault_master_bytes().is_none() {
                    return Some(err_json(
                        "500 Internal Server Error",
                        "Vault master key is absent from the session",
                    ));
                }
                match shell.vault.generate_and_bind_recovery_key(now) {
                    Ok(key_str) => Zeroizing::new(key_str),
                    Err(e) => return Some(err_json("400 Bad Request", e.to_string())),
                }
            };
            if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                return Some(err_json(
                    "500 Internal Server Error",
                    format!("Failed to persist recovery key to disk: {}", e),
                ));
            }
            #[derive(serde::Serialize)]
            struct RecoveryKeyResp<'a> {
                ok: bool,
                recovery_key: &'a str,
            }
            let json_bytes = serde_json::to_vec(&RecoveryKeyResp {
                ok: true,
                recovery_key: key_zero.as_str(),
            })
            .unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
            HttpResponse::new("200 OK", "application/json; charset=utf-8", json_bytes)
        }
        "/api/vault/import_preview" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw = Zeroizing::new(
                body.get("data")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            enforce_v3_vault_auto_lock(&mut shell, cfg);
            if shell.vault.is_locked() {
                return Some(err_json("423 Locked", "Vault is locked"));
            }
            shell.touch_vault_activity();
            match shell.vault.preview_import(raw.as_str(), None, unix_now()) {
                Ok(prev) => ok_json(&prev),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/vault/import_commit" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw = Zeroizing::new(
                body.get("data")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let strategy = match body
                .get("strategy")
                .and_then(|v| v.as_str())
                .unwrap_or("skip")
            {
                "overwrite" => ConflictResolution::Overwrite,
                "keep_both" => ConflictResolution::KeepBoth,
                _ => ConflictResolution::Skip,
            };
            let now = unix_now();
            let _vault_op = cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
            let (res, prev_items, prev_folders) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                let prev_items = shell.vault.items().map(|s| s.to_vec()).unwrap_or_default();
                let prev_folders = shell.vault.folders().map(|s| s.to_vec()).unwrap_or_default();
                let preview = match shell.vault.preview_import(raw.as_str(), None, now) {
                    Ok(p) => p,
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                };
                match shell.vault.apply_import(preview, strategy, now) {
                    Ok(res) => {
                        shell.touch_vault_activity();
                        (res, prev_items, prev_folders)
                    }
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                }
            };
            if let Err(e) = persist_unlocked_vault_off_lock(shell_mutex, cfg, now) {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let prev_item_ids: std::collections::HashSet<String> =
                    prev_items.iter().map(|i| i.id.clone()).collect();
                let added_item_ids: Vec<String> = shell
                    .vault
                    .items()
                    .map(|items| {
                        items
                            .iter()
                            .filter(|i| !prev_item_ids.contains(&i.id))
                            .map(|i| i.id.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                for id in added_item_ids {
                    let _ = shell.vault.delete_item_permanently(&id, now);
                }
                for old_item in prev_items {
                    let _ = shell.vault.upsert_item(old_item, now);
                }
                let prev_folder_ids: std::collections::HashSet<String> =
                    prev_folders.iter().map(|f| f.id.clone()).collect();
                let added_folder_ids: Vec<String> = shell
                    .vault
                    .folders()
                    .map(|folders| {
                        folders
                            .iter()
                            .filter(|f| !prev_folder_ids.contains(&f.id))
                            .map(|f| f.id.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                for id in added_folder_ids {
                    let _ = shell.vault.remove_folder(&id, now);
                }
                for old_folder in prev_folders {
                    let _ = shell.vault.upsert_folder(old_folder, now);
                }
                return Some(err_json(
                    "500 Internal Server Error",
                    format!("Failed to persist vault to disk: {}", e),
                ));
            }
            ok_json(&res)
        }
        "/api/vault/export_format" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let fmt = body
                .get("format")
                .and_then(|v| v.as_str())
                .or_else(|| params.get("format").map(String::as_str))
                .unwrap_or("json");
            let res = {
                let _vault_op =
                    cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(err_json("423 Locked", "Vault is locked"));
                }
                shell.touch_vault_activity();
                match fmt {
                    "csv" => shell.vault.export_csv().map(Zeroizing::new),
                    "cxf" => shell
                        .vault
                        .export_cxf("local@singularity.browser", unix_now())
                        .and_then(|doc| serialize_cxf_json(&doc).map_err(|e| e.to_string()))
                        .map(Zeroizing::new),
                    _ => shell.vault.export_plain_json().map(Zeroizing::new),
                }
            };
            match res {
                Ok(data) => {
                    #[derive(serde::Serialize)]
                    struct VaultExportFormatResp<'a> {
                        ok: bool,
                        format: &'a str,
                        data: &'a str,
                    }
                    match serde_json::to_vec(&VaultExportFormatResp {
                        ok: true,
                        format: fmt,
                        data: data.as_str(),
                    }) {
                        Ok(bytes) => {
                            HttpResponse::new("200 OK", "application/json; charset=utf-8", bytes)
                        }
                        Err(e) => err_json("500 Internal Server Error", e.to_string()),
                    }
                }
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/vault/send_create" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            {
                let _vault_op =
                    cfg.map(|c| c.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner()));
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_v3_vault_auto_lock(&mut shell, cfg);
                if !shell.vault.is_locked() {
                    shell.touch_vault_activity();
                }
            }
            let text = Zeroizing::new(
                body.get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let password = Zeroizing::new(
                body.get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let ttl_secs = body
                .get("ttl_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(3600)
                .max(60);
            let max_views = body
                .get("max_views")
                .and_then(|v| v.as_u64())
                .unwrap_or(1)
                .max(1) as u32;
            let now = unix_now();
            match SingularitySendEnvelope::seal_with_password(
                format!("send-{}", now),
                text.as_bytes(),
                SendPayloadType::Text,
                password.as_bytes(),
                crate::shell::DESKTOP_VAULT_KDF,
                now,
                ttl_secs,
                max_views,
            ) {
                Ok(env) => ok_json(&env),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }

        // ====================================================================
        // DOMAIN 6: DOWNLOADS, GLOBAL MEDIA CONTROLS, DSP EQ 600%, TTS, CAPTIONS, CAST
        // ====================================================================
        "/api/downloads/list" => {
            let (raw_records, active_count, queued_count, max_concurrent, rules) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                (
                    shell.core.download_manager.records().to_vec(),
                    shell.core.download_manager.active_count(),
                    shell.core.download_manager.queued_count(),
                    shell.core.download_manager.max_concurrent(),
                    shell.core.download_manager.routing_rules().to_vec(),
                )
            };
            #[derive(serde::Serialize)]
            struct EnrichedDownloadRecord<'a> {
                id: u64,
                url: &'a str,
                referring_page_url: Option<&'a str>,
                filename: &'a str,
                destination_path: &'a str,
                mime_type: Option<&'a str>,
                category: &'a DownloadCategory,
                danger_level: &'a DownloadDangerLevel,
                state: &'a DownloadState,
                total_bytes: Option<u64>,
                received_bytes: u64,
                bytes_downloaded: u64,
                expected_sha256: Option<&'a str>,
                segments: &'a [DownloadSegmentPlan],
                created_at_unix: u64,
                started_at_unix: u64,
                updated_at_unix: u64,
                retry_count: u32,
                cef_download_id: Option<u32>,
                speed_bps: u64,
                percent: i32,
                auto_open: bool,
                file_exists: bool,
            }
            #[derive(serde::Serialize)]
            struct DownloadsListResp<'a> {
                records: Vec<EnrichedDownloadRecord<'a>>,
                active_count: usize,
                queued_count: usize,
                max_concurrent: usize,
                rules: &'a [DownloadRoutingRule],
            }
            let enriched: Vec<EnrichedDownloadRecord<'_>> = raw_records
                .iter()
                .map(|r| EnrichedDownloadRecord {
                    id: r.id,
                    url: &r.url,
                    referring_page_url: r.referring_page_url.as_deref(),
                    filename: &r.filename,
                    destination_path: &r.destination_path,
                    mime_type: r.mime_type.as_deref(),
                    category: &r.category,
                    danger_level: &r.danger_level,
                    state: &r.state,
                    total_bytes: r.total_bytes,
                    received_bytes: r.received_bytes,
                    bytes_downloaded: r.received_bytes,
                    expected_sha256: r.expected_sha256.as_deref(),
                    segments: &r.segments,
                    created_at_unix: r.created_at_unix,
                    started_at_unix: r.created_at_unix,
                    updated_at_unix: r.updated_at_unix,
                    retry_count: r.retry_count,
                    cef_download_id: r.cef_download_id,
                    speed_bps: r.speed_bps,
                    percent: r.percent,
                    auto_open: r.auto_open,
                    file_exists: cached_download_file_exists(&r.destination_path),
                })
                .collect();
            ok_json(&DownloadsListResp {
                records: enriched,
                active_count,
                queued_count,
                max_concurrent,
                rules: &rules,
            })
        }
        "/api/downloads/enqueue" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let filename = body
                .get("filename")
                .and_then(|v| v.as_str())
                .unwrap_or("download.bin");
            let referrer = body.get("referrer").and_then(|v| v.as_str());
            let mime = body.get("mime").and_then(|v| v.as_str());
            let total = body.get("total_bytes").and_then(|v| v.as_u64());
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let core = &mut shell.core;
            let danger = classify_download_danger(
                filename,
                url,
                referrer,
                Some(&core.threat_guard),
            );
            let id = core.download_manager.enqueue_download(
                url,
                filename,
                referrer,
                mime,
                total,
                false,
                Some(&core.threat_guard),
                unix_now(),
            );
            let rec = core.download_manager.get(id).cloned();
            ok_json(&serde_json::json!({ "ok": true, "id": id, "record": rec, "danger": danger }))
        }
        "/api/downloads/action" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
            let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("");
            let explicit_path = body.get("path").and_then(|v| v.as_str()).map(str::to_string);

            match action {
                "open" | "reveal" => {
                    let (target_path, allowed_dirs, tracked_paths) = {
                        let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        let from_rec = if id != 0 {
                            shell
                                .core
                                .download_manager
                                .get(id)
                                .map(|r| r.destination_path.clone())
                        } else {
                            None
                        };
                        if id != 0 && from_rec.is_none() {
                            return Some(err_json("404 Not Found", "Download record not found."));
                        }
                        let resolved = if action == "open" {
                            // Never allow opening an untracked arbitrary path; if `id` was omitted,
                            // `explicit_path` is still strictly matched against `tracked_paths` below.
                            from_rec.or(explicit_path).unwrap_or_default()
                        } else {
                            from_rec.or(explicit_path).unwrap_or_default()
                        };
                        let mut dirs = Vec::with_capacity(3);
                        dirs.push(
                            crate::server::resolve_downloads_dir()
                                .to_string_lossy()
                                .into_owned(),
                        );
                        dirs.push(
                            shell
                                .roaming
                                .root_dir()
                                .join("downloads")
                                .to_string_lossy()
                                .into_owned(),
                        );
                        if let Some(ref custom) = shell.roaming.profile.download_dir {
                            if !custom.trim().is_empty() {
                                dirs.push(custom.trim().to_string());
                            }
                        }
                        let tracked = shell.core.download_manager.tracked_destination_paths();
                        (resolved, dirs, tracked)
                    };
                    if target_path.trim().is_empty() {
                        return Some(err_json("400 Bad Request", "Missing download path or ID."));
                    }
                    let res = if action == "open" {
                        invoke_open_download_file(&target_path, &allowed_dirs, &tracked_paths)
                    } else {
                        invoke_reveal_download_file(&target_path, &allowed_dirs, &tracked_paths)
                    };
                    match res {
                        Ok(()) => ok_json(&serde_json::json!({ "ok": true })),
                        Err(e) => err_json("400 Bad Request", e),
                    }
                }
                "remove" => {
                    let ok = {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        let removed = shell.core.download_manager.remove_record(id);
                        if removed {
                            shell
                                .roaming
                                .schedule_save_downloads_history(shell.core.download_manager.records());
                        }
                        removed
                    };
                    ok_json(&serde_json::json!({ "ok": ok }))
                }
                "clear_completed" => {
                    let cleared = {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        let n = shell.core.download_manager.clear_completed();
                        shell
                            .roaming
                            .schedule_save_downloads_history(shell.core.download_manager.records());
                        n
                    };
                    ok_json(&serde_json::json!({ "ok": true, "cleared": cleared }))
                }
                "toggle_auto_open" => {
                    let desired_opt = body.get("auto_open").and_then(|v| v.as_bool());
                    let res = {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        let Some(rec) = shell.core.download_manager.get(id).cloned() else {
                            return Some(err_json("404 Not Found", "Download record not found."));
                        };
                        let next = desired_opt.unwrap_or(!rec.auto_open);
                        if next {
                            let danger = classify_download_danger_for_paths(
                                &rec.filename,
                                &rec.destination_path,
                                &rec.url,
                                rec.referring_page_url.as_deref(),
                                Some(&shell.core.threat_guard),
                            );
                            let dest_unsafe = !rec.destination_path.trim().is_empty()
                                && is_dangerous_auto_open_filename(&rec.destination_path);
                            if !rec.danger_level.is_safe()
                                || !danger.is_safe()
                                || is_dangerous_auto_open_filename(&rec.filename)
                                || dest_unsafe
                            {
                                return Some(err_json(
                                    "403 Forbidden",
                                    "Auto-open is blocked for potentially dangerous or non-allowlisted file extensions.",
                                ));
                            }
                        }
                        let ok = shell.core.download_manager.set_auto_open(id, next);
                        if ok {
                            shell
                                .roaming
                                .schedule_save_downloads_history(shell.core.download_manager.records());
                        }
                        (ok, next)
                    };
                    ok_json(&serde_json::json!({ "ok": res.0, "auto_open": res.1 }))
                }
                "pause" | "resume" | "cancel" | "retry" => {
                    let (ok, cef_id) = {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        let cef_id = shell
                            .core
                            .download_manager
                            .get(id)
                            .and_then(|r| r.cef_download_id);
                        let now = unix_now();
                        let ok = match action {
                            "pause" => shell.core.download_manager.pause(id, now),
                            "resume" => shell.core.download_manager.resume(id, now),
                            "cancel" => shell.core.download_manager.cancel(id, now),
                            "retry" => shell.core.download_manager.retry(id, now),
                            _ => false,
                        };
                        if ok {
                            shell
                                .roaming
                                .schedule_save_downloads_history(shell.core.download_manager.records());
                        }
                        (ok, cef_id)
                    };
                    let mut cef_dispatched = false;
                    if matches!(action, "pause" | "resume" | "cancel") {
                        if let (Some(cid), Some(hook)) =
                            (cef_id, CEF_DOWNLOAD_CONTROL_HOOK.get())
                        {
                            hook(cid, action);
                            cef_dispatched = true;
                        }
                    }
                    ok_json(&serde_json::json!({
                        "ok": ok,
                        "cef_dispatched": cef_dispatched
                    }))
                }
                _ => ok_json(&serde_json::json!({ "ok": false })),
            }
        }
        "/api/downloads/verify_sha256" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw_path = body.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let expected = body
                .get("expected_sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let canon_target = match verify_safe_local_path(raw_path, true, None, None) {
                Ok(c) => c,
                Err(e) => return Some(err_json("400 Bad Request", e)),
            };
            let mut allowed_roots = Vec::with_capacity(3);
            if let Ok(canon_dl) = std::fs::canonicalize(crate::server::resolve_downloads_dir()) {
                if !canon_dl
                    .to_string_lossy()
                    .to_ascii_uppercase()
                    .starts_with("\\\\?\\UNC\\")
                {
                    allowed_roots.push(canon_dl);
                }
            }
            let (profile_dl, custom_dl_dir) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                (
                    shell.roaming.root_dir().join("downloads"),
                    shell.roaming.profile.download_dir.clone(),
                )
            };
            if let Ok(canon_pdl) = std::fs::canonicalize(profile_dl) {
                if !canon_pdl
                    .to_string_lossy()
                    .to_ascii_uppercase()
                    .starts_with("\\\\?\\UNC\\")
                {
                    allowed_roots.push(canon_pdl);
                }
            }
            if let Some(ref custom) = custom_dl_dir {
                let trimmed_dir = custom.trim();
                if !trimmed_dir.is_empty()
                    && !is_unc_or_device_path(trimmed_dir)
                    && !has_parent_dir_component(trimmed_dir)
                {
                    if let Ok(canon_custom) = std::fs::canonicalize(trimmed_dir) {
                        if !canon_custom
                            .to_string_lossy()
                            .to_ascii_uppercase()
                            .starts_with("\\\\?\\UNC\\")
                        {
                            allowed_roots.push(canon_custom);
                        }
                    }
                }
            }
            if !allowed_roots
                .iter()
                .any(|root| canon_target.starts_with(root))
            {
                return Some(err_json(
                    "403 Forbidden",
                    "File path must reside inside the configured downloads directory",
                ));
            }
            match verify_file_sha256(&canon_target, expected) {
                Ok(matched) => ok_json(&serde_json::json!({ "ok": true, "matched": matched })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/downloads/rules" => {
            if req.method == "POST" {
                let body = parse_body(req);
                let Ok(rule) = serde_json::from_value::<DownloadRoutingRule>(body) else {
                    return Some(err_json("400 Bad Request", "Invalid DownloadRoutingRule"));
                };
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.core.download_manager.add_routing_rule(rule);
                ok_json(&serde_json::json!({ "ok": true }))
            } else {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                ok_json(&serde_json::json!({
                    "rules": shell.core.download_manager.routing_rules()
                }))
            }
        }
        "/api/media/sessions" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "sessions": shell.media_sessions.sessions(),
                "os_transport": shell.media_sessions.os_transport_metadata(shell.private_browsing_active),
            }))
        }
        "/api/media/session_upsert" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(session) = serde_json::from_value::<TabMediaSession>(body) else {
                return Some(err_json("400 Bad Request", "Invalid TabMediaSession"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.media_sessions.register_or_update(session);
            ok_json(&serde_json::json!({ "ok": true }))
        }
        "/api/media/control" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let tab_id = body.get("tab_id").and_then(|v| v.as_u64());
            let Ok(action) = serde_json::from_value::<MediaControlAction>(
                body.get("action")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            ) else {
                return Some(err_json("400 Bad Request", "Invalid MediaControlAction"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let applied = shell.media_sessions.dispatch_action(tab_id, action);
            ok_json(&serde_json::json!({ "ok": applied.is_some(), "session": applied }))
        }
        "/api/media/capabilities" => ok_json(&probe_platform_capabilities()),
        "/api/media/equalizer" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(boost) = body.get("volume_boost_percent").and_then(|v| v.as_f64()) {
                shell.equalizer.set_volume_boost_percent(boost);
            }
            if let Some(preset_str) = body.get("preset").and_then(|v| v.as_str()) {
                let preset = match preset_str {
                    "event_horizon" | "sub_bass" => EqualizerPreset::EventHorizonSubBass,
                    "harman" => EqualizerPreset::HarmanOverEar2018,
                    "vocal" | "podcast" => EqualizerPreset::VocalPodcast,
                    "cinema" => EqualizerPreset::Cinema,
                    "gaming" => EqualizerPreset::Gaming,
                    _ => EqualizerPreset::Flat,
                };
                shell.equalizer.apply_preset(preset);
            }
            if let Some(gains) = body.get("bands_db").and_then(|v| v.as_array()) {
                for (i, g) in gains.iter().take(10).enumerate() {
                    if let Some(db) = g.as_f64() {
                        shell.equalizer.set_band_gain_db(i, db, 1.41);
                    }
                }
            }
            ok_json(&serde_json::json!({
                "ok": true,
                "volume_boost_percent": shell.equalizer.volume_boost_percent(),
                "bands_db": shell.equalizer.bands().iter().map(|b| b.gain_db).collect::<Vec<_>>(),
            }))
        }
        "/api/media/subtitles_convert" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw = body.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let fmt = body.get("format").and_then(|v| v.as_str()).unwrap_or("srt");
            let offset_ms = body.get("offset_ms").and_then(|v| v.as_i64()).unwrap_or(0);
            let cues = match fmt {
                "ass" | "ssa" => parse_ass(raw),
                "vtt" => parse_vtt(raw),
                _ => parse_srt(raw),
            };
            ok_json(&serde_json::json!({
                "cue_count": cues.len(),
                "webvtt": format_as_webvtt(&cues, offset_ms),
            }))
        }
        "/api/media/tts/state" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "state": shell.tts_session.state(),
                "progress": shell.tts_session.progress(),
                "current_segment": shell.tts_session.current_segment(),
                "config": shell.tts_session.config(),
            }))
        }
        "/api/media/tts/control" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match action {
                "load" => {
                    let text = body.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    shell.tts_session.load_text(text);
                }
                "play" => {
                    let _ = shell.tts_session.play();
                }
                "pause" => shell.tts_session.pause(),
                "stop" => shell.tts_session.stop(),
                "next" => {
                    let _ = shell.tts_session.next_sentence();
                }
                "prev" => {
                    let _ = shell.tts_session.prev_sentence();
                }
                "config" => {
                    if let Ok(cfg) = serde_json::from_value::<TtsConfig>(
                        body.get("config")
                            .cloned()
                            .unwrap_or(serde_json::Value::Null),
                    ) {
                        *shell.tts_session.config_mut() = cfg.sanitized();
                    }
                }
                _ => {}
            }
            ok_json(&serde_json::json!({
                "ok": true,
                "state": shell.tts_session.state(),
                "progress": shell.tts_session.progress(),
                "current_segment": shell.tts_session.current_segment(),
            }))
        }
        "/api/media/captions/state" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "config": shell.live_captions.config,
                "visible_lines": shell.live_captions.visible_lines(),
            }))
        }
        "/api/media/captions/config" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(cfg) = serde_json::from_value::<LiveCaptionsConfig>(body) else {
                return Some(err_json("400 Bad Request", "Invalid LiveCaptionsConfig"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.live_captions.config = cfg;
            ok_json(&serde_json::json!({ "ok": true }))
        }
        "/api/media/captions/export" => {
            let fmt = params.get("format").map(String::as_str).unwrap_or("srt");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let out = if fmt == "txt" {
                shell.live_captions.export_txt()
            } else {
                shell.live_captions.export_srt()
            };
            HttpResponse::text("200 OK", &out)
        }
        "/api/cast/status" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "discovery_active": shell.cast_controller.is_discovery_active(),
                "active_sockets": shell.cast_controller.active_socket_count(),
                "devices": shell.cast_controller.discovered_devices(),
                "session": shell.cast_controller.session_state(),
                "mullvad_lan_exception": shell.cast_controller.mullvad_lan_exception_target(),
            }))
        }
        "/api/cast/discover_start" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let res = shell
                .cast_controller
                .begin_user_discovery_session(unix_now().saturating_mul(1000));
            ok_json(&serde_json::json!({
                "ok": res.is_ok(),
                "discovery_active": shell.cast_controller.is_discovery_active(),
            }))
        }
        "/api/cast/discover_stop" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.cast_controller.end_discovery_session();
            ok_json(&serde_json::json!({
                "ok": true,
                "discovery_active": shell.cast_controller.is_discovery_active(),
                "active_sockets": shell.cast_controller.active_socket_count(),
            }))
        }
        "/api/cast/command" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(cmd) = serde_json::from_value::<CastPlaybackCommand>(body) else {
                return Some(err_json("400 Bad Request", "Invalid CastPlaybackCommand"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.cast_controller.send_command(cmd) {
                Ok(wire) => ok_json(&serde_json::json!({
                    "ok": true,
                    "wire_bytes": wire.payload.len(),
                    "endpoint": wire.endpoint_hint
                })),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }

        // ====================================================================
        // DOMAIN 7: GRANULAR EXTENSIONS, USERSCRIPTS & PWA
        // ====================================================================
        "/api/extensions/site_access" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let mode = match body
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("on_all_sites")
            {
                "on_click" => SiteAccessMode::OnClick,
                "on_specific_sites" => SiteAccessMode::OnSpecificSites,
                _ => SiteAccessMode::OnAllSites,
            };
            let sites: Vec<String> = body
                .get("allowed_sites")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            match set_extension_site_access(&root, id, mode, sites) {
                Ok(()) => ok_json(&serde_json::json!({ "ok": true })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/extensions/privacy_flags" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            match set_extension_privacy_flags(
                &root,
                id,
                body.get("allow_in_incognito").and_then(|v| v.as_bool()),
                body.get("allow_file_urls").and_then(|v| v.as_bool()),
                body.get("allow_user_scripts").and_then(|v| v.as_bool()),
            ) {
                Ok(()) => ok_json(&serde_json::json!({ "ok": true })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/extensions/shortcut" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let cmd_name = body.get("command").and_then(|v| v.as_str()).unwrap_or("");
            let shortcut = body
                .get("shortcut")
                .and_then(|v| v.as_str())
                .map(String::from);
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            match set_extension_command_shortcut(&root, id, cmd_name, shortcut) {
                Ok(()) => ok_json(&serde_json::json!({ "ok": true })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/extensions/errors" => {
            let id = params.get("id").map(String::as_str).unwrap_or("");
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            ok_json(&serde_json::json!({
                "errors": get_extension_errors(&root, id)
            }))
        }
        "/api/extensions/errors_clear" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            match clear_extension_errors(&root, id) {
                Ok(()) => ok_json(&serde_json::json!({ "ok": true })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/extensions/badge" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let text = body
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let bg = body
                .get("bg_color")
                .and_then(|v| v.as_str())
                .map(String::from);
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            match set_extension_action_badge(&root, id, text, bg) {
                Ok(()) => ok_json(&serde_json::json!({ "ok": true })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/extensions/stage_review" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            if let Some(p) = body.get("path").and_then(|v| v.as_str()) {
                let canon_target = match verify_safe_local_path(
                    p,
                    true,
                    Some(1024),
                    Some(MAX_STAGE_REVIEW_CRX_BYTES),
                ) {
                    Ok(c) => c,
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                };
                let roaming_root = {
                    let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    shell.roaming.root_dir().to_path_buf()
                };
                let allowed_roots = resolve_stage_review_allowed_roots_for(&roaming_root);
                if !allowed_roots
                    .iter()
                    .any(|root| canon_target.starts_with(root))
                {
                    return Some(err_json(
                        "403 Forbidden",
                        "Extension package path must reside inside an allowed user directory",
                    ));
                }
                match stage_extension_for_review(&canon_target) {
                    Ok(mut rev) => {
                        rev.staged_path = canon_target
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("staged_ext")
                            .to_string();
                        ok_json(&rev)
                    }
                    Err(_) => err_json(
                        "400 Bad Request",
                        "Invalid or unreadable extension package",
                    ),
                }
            } else {
                let perms: Vec<String> = body
                    .get("permissions")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let hosts: Vec<String> = body
                    .get("host_permissions")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                ok_json(&serde_json::json!({
                    "warnings": describe_extension_permissions(&perms, &hosts)
                }))
            }
        }
        "/api/extensions/parse_edge_id" => {
            let input = params.get("input").map(String::as_str).unwrap_or("");
            ok_json(&serde_json::json!({ "id": parse_edge_addons_id(input) }))
        }
        "/api/userscripts/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({ "scripts": shell.userscripts.list() }))
        }
        "/api/userscripts/install" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let source = body.get("source").and_then(|v| v.as_str()).unwrap_or("");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.userscripts.install_source(source) {
                Ok(rec) => ok_json(&serde_json::json!({ "ok": true, "script": rec })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/userscripts/toggle" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let enabled = body
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.userscripts.set_enabled(id, enabled) {
                Ok(()) => ok_json(&serde_json::json!({ "ok": true })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/userscripts/delete" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.userscripts.remove(id) {
                Ok(removed) => ok_json(&serde_json::json!({ "ok": removed })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/pwa/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({ "apps": shell.pwas.list() }))
        }
        "/api/pwa/install" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let title = body
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("Singularity App");
            let theme_color = body.get("theme_color").and_then(|v| v.as_str());
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.pwas.install_site_as_app(url, title, theme_color) {
                Ok(app) => ok_json(&serde_json::json!({ "ok": true, "app": app })),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/pwa/uninstall" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.pwas.uninstall(id) {
                Ok(removed) => ok_json(&serde_json::json!({ "ok": removed })),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/pwa/launch" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body
                .get("id")
                .or_else(|| body.get("app_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.pwas.get(id) {
                Some(app) => ok_json(&serde_json::json!({
                    "ok": true,
                    "app": app,
                    "start_url": app.manifest.start_url,
                })),
                None => err_json("404 Not Found", "Installed PWA not found"),
            }
        }
        "/api/process/action" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let pid = body.get("pid").and_then(|v| v.as_u64()).unwrap_or(0);
            let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let core = &mut shell.core;
            let ok = match action {
                "hibernate" => core.tab_manager.freeze_tab_soft(
                    pid,
                    unix_now(),
                    48 * 1024 * 1024,
                    &core.chromium_bridge,
                ),
                "terminate" => core.tab_manager.close_tab(pid).is_some(),
                _ => return Some(err_json("400 Bad Request", "Unsupported process action")),
            };
            ok_json(&serde_json::json!({ "ok": ok, "pid": pid, "action": action }))
        }
        "/api/tabs/discard" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let tab_id = body
                .get("tab_id")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .unwrap_or(0);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let core = &mut shell.core;
            let discarded = core.tab_manager.discard_tab_with_reclaimed_ram(
                tab_id,
                48 * 1024 * 1024,
                &core.chromium_bridge,
            );
            ok_json(&serde_json::json!({ "ok": discarded, "tab_id": tab_id }))
        }
        "/api/tracing/toggle" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let active = body
                .get("active")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            ok_json(&serde_json::json!({ "ok": true, "active": active }))
        }
        "/api/devtools/inspect" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let target_id = body
                .get("target_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if target_id.is_empty() {
                return Some(err_json("400 Bad Request", "Missing target_id"));
            }
            ok_json(&serde_json::json!({ "ok": true, "target_id": target_id }))
        }
        "/api/security/cert_bypass" | "/api/security/allow_http_once" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let host = body
                .get("host")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let url = body
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let indicator = if !url.is_empty() { url } else { host };
            if indicator.is_empty() {
                return Some(err_json("400 Bad Request", "Missing host or url"));
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.threat_guard.add_session_exception(indicator);
            ok_json(&serde_json::json!({
                "ok": true,
                "scope": "session",
                "host": host,
                "url": url,
            }))
        }

        // ====================================================================
        // DOMAIN 1 & 9: TABS ORGANIZER, PERFORMANCE, LIMITERS, POWER, MULLVAD
        // ====================================================================
        "/api/tabs/organize_suggest" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let tabs = shell.core.tab_manager.tabs();
            let suggested = singularity_core::suggest_domain_groups(tabs, 2);
            let duplicates = singularity_core::find_duplicate_tabs(tabs);
            ok_json(&serde_json::json!({
                "suggested_groups": suggested,
                "duplicates": duplicates
            }))
        }
        "/api/performance/status" => {
            let mem = SystemMemorySnapshot::capture();
            let (limiter, power, health, reclaimed_ram_bytes, cache_bytes) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let power = shell.core.power_orchestrator.refresh_and_evaluate();
                let health = shell.core.health_detector.evaluate_health();
                let (_, _, cache_bytes) = shell.core.asset_cache.stats();
                (
                    shell.core.resource_limiter.config().clone(),
                    power,
                    health,
                    shell.core.tab_manager.total_reclaimed_ram_bytes(),
                    cache_bytes,
                )
            };
            ok_json(&serde_json::json!({
                "limiter": limiter,
                "power": power,
                "memory": mem,
                "health": health,
                "reclaimed_ram_bytes": reclaimed_ram_bytes,
                "cache_bytes": cache_bytes,
            }))
        }
        "/api/performance/profile" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let preset = match body
                .get("preset")
                .and_then(|v| v.as_str())
                .unwrap_or("balanced")
            {
                "eco" | "battery" => PerformanceProfilePreset::EcoEfficiency,
                "gaming" => PerformanceProfilePreset::GamingMode,
                "ultra" | "max" => PerformanceProfilePreset::MaxPerformance200Hz,
                _ => PerformanceProfilePreset::Balanced,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.resource_limiter.apply_preset(preset);
            ok_json(&serde_json::json!({
                "ok": true,
                "limiter": shell.core.resource_limiter.config(),
            }))
        }
        "/api/performance/limiter" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(cfg) = serde_json::from_value::<ResourceLimiterConfig>(body) else {
                return Some(err_json("400 Bad Request", "Invalid ResourceLimiterConfig"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.core.resource_limiter.set_config(cfg) {
                Ok(()) => ok_json(&serde_json::json!({ "ok": true })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/performance/power_policy" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let pol = match body
                .get("policy")
                .and_then(|v| v.as_str())
                .unwrap_or("unplugged")
            {
                "always" => EnergySaverActivationPolicy::AlwaysOn,
                "never" | "off" => EnergySaverActivationPolicy::Off,
                "threshold" => EnergySaverActivationPolicy::BelowBatteryPercent(
                    body.get("percent").and_then(|v| v.as_u64()).unwrap_or(20) as u8,
                ),
                "follow_os" => EnergySaverActivationPolicy::FollowOsBatterySaver,
                _ => EnergySaverActivationPolicy::OnBatteryOnly,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.power_orchestrator.set_policy(pol);
            let decision = shell.core.power_orchestrator.refresh_and_evaluate();
            ok_json(&serde_json::json!({ "ok": true, "decision": decision }))
        }
        "/api/mullvad/relays_filtered" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let criteria = RelayFilterCriteria {
                country_code: params.get("country").cloned(),
                city: params.get("city").cloned(),
                owned_only: params
                    .get("owned")
                    .is_some_and(|v| v == "1" || v == "true"),
                daita_only: params
                    .get("daita")
                    .is_some_and(|v| v == "1" || v == "true"),
                pq_only: params.get("pq").is_some_and(|v| v == "1" || v == "true"),
                min_speed_gbps: params.get("min_speed").and_then(|v| v.parse().ok()),
                search_query: params.get("q").cloned(),
                obfuscation_mode: None,
            };
            ok_json(&serde_json::json!({
                "relays": shell.core.mullvad_vpn.filtered_relays(&criteria),
                "dns_ip": shell.core.mullvad_vpn.effective_in_tunnel_dns_ipv4(),
            }))
        }
        "/api/mullvad/dns_blocker" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(blocker) = serde_json::from_value::<MullvadDnsContentBlocker>(body) else {
                return Some(err_json("400 Bad Request", "Invalid MullvadDnsContentBlocker"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.mullvad_vpn.set_dns_blocker(blocker);
            ok_json(&serde_json::json!({
                "ok": true,
                "dns_ip": shell.core.mullvad_vpn.effective_in_tunnel_dns_ipv4(),
            }))
        }
        "/api/mullvad/obfuscation" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let mode = match body.get("mode").and_then(|v| v.as_str()).unwrap_or("auto") {
                "off" => ObfuscationMode::Off,
                "udp2tcp" => ObfuscationMode::Udp2Tcp443,
                "shadowsocks" => ObfuscationMode::Shadowsocks,
                _ => ObfuscationMode::Auto,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.mullvad_vpn.set_obfuscation_mode(mode);
            ok_json(&serde_json::json!({ "ok": true, "mode": mode }))
        }
        "/api/mullvad/split_tunnel" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(mut rule) = serde_json::from_value::<SplitTunnelRule>(body) else {
                return Some(err_json("400 Bad Request", "Invalid SplitTunnelRule"));
            };
            let Some(norm_pattern) = crate::server::normalize_safe_domain(&rule.pattern, true)
            else {
                return Some(err_json(
                    "400 Bad Request",
                    "Invalid split-tunnel pattern (wildcards, IP/CIDR literals, localhost, .onion, and local TLDs are disallowed).",
                ));
            };
            rule.pattern = norm_pattern;
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if shell.core.mullvad_vpn.split_tunnel_domain_rules().len() >= 256 {
                return Some(err_json(
                    "400 Bad Request",
                    "Maximum of 256 split-tunnel rules reached.",
                ));
            }
            shell.core.mullvad_vpn.add_split_tunnel_domain_rule(rule);
            ok_json(&serde_json::json!({ "ok": true }))
        }
        "/api/mullvad/proxy_config" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let profile_id = body
                .get("profile_id")
                .and_then(|v| v.as_str())
                .unwrap_or("default")
                .trim()
                .to_string();
            if profile_id.is_empty()
                || profile_id.len() > 64
                || !profile_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Some(err_json("400 Bad Request", "Invalid proxy profile_id"));
            }
            let Ok(cfg) = serde_json::from_value::<ProxyProfileConfig>(
                body.get("config")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            ) else {
                return Some(err_json("400 Bad Request", "Invalid ProxyProfileConfig"));
            };
            if cfg.bypass_list.len() > 256
                || cfg.bypass_list.iter().any(|e| e.trim() == "*")
            {
                return Some(err_json(
                    "400 Bad Request",
                    "Invalid proxy bypass_list (max 256 entries; wildcard '*' disallowed).",
                ));
            }
            if let Err(err) = cfg.validate() {
                return Some(err_json("400 Bad Request", err));
            }
            let cef_pref = match cfg.try_to_cef_proxy_pref_json() {
                Ok(pref) => pref,
                Err(err) => return Some(err_json("400 Bad Request", err)),
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.mullvad_vpn.set_proxy_config(profile_id, cfg);
            ok_json(&serde_json::json!({ "ok": true, "cef_proxy_pref": cef_pref }))
        }

        // ====================================================================
        // DOMAIN 10: PROFILES, CONTAINERS, WORKSPACES, PALETTE, KEYBINDS, CHAINS,
        // GESTURES, CUSTOMIZATION, OFFLINE TRANSLATE & ZERO-KNOWLEDGE P2P SYNC
        // ====================================================================
        "/api/profiles/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&shell.profiles)
        }
        "/api/profiles/create" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str());
            let name = body
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("Profile");
            let avatar = body
                .get("avatar")
                .and_then(|v| v.as_str())
                .unwrap_or("cosmic-orb");
            let color = body
                .get("color")
                .and_then(|v| v.as_str())
                .unwrap_or("#7C3AED");
            let theme = body
                .get("theme_id")
                .and_then(|v| v.as_str())
                .unwrap_or("trou-noir");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.profiles.create_profile(id, name, avatar, color, theme) {
                Ok(prof) => {
                    let _ = shell.save_profiles();
                    ok_json(&serde_json::json!({ "ok": true, "profile": prof }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/profiles/switch" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("default");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.profiles.switch_profile(id).cloned() {
                Ok(prof) => {
                    let _ = shell.save_profiles();
                    ok_json(&serde_json::json!({ "ok": true, "profile": prof }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/containers/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&shell.containers)
        }
        "/api/containers/upsert" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(container) = serde_json::from_value::<ContainerTabProfile>(body) else {
                return Some(err_json("400 Bad Request", "Invalid ContainerTabProfile"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.containers.add_custom(container) {
                Ok(()) => {
                    let _ = shell.save_containers();
                    ok_json(&serde_json::json!({ "ok": true }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/workspaces/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&shell.workspaces)
        }
        "/api/workspaces/upsert" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(ws) = serde_json::from_value::<WorkspaceRecord>(body) else {
                return Some(err_json("400 Bad Request", "Invalid WorkspaceRecord"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.workspaces.upsert_workspace(ws) {
                Ok(()) => {
                    let _ = shell.save_workspaces();
                    ok_json(&serde_json::json!({ "ok": true }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/workspaces/closed_stack" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "entries": shell.workspaces.closed_stack.as_slice()
            }))
        }
        "/api/palette/query" => {
            let q = params.get("q").map(String::as_str).unwrap_or("");
            let limit = params.get("limit").and_then(|v| v.parse().ok()).unwrap_or(20);
            let cmds: Vec<_> = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell
                    .commands
                    .search_commands(q)
                    .into_iter()
                    .take(limit)
                    .map(|hit| {
                        let c = &hit.command;
                        let shortcut = shell
                            .keybinds
                            .binding_for(&c.id)
                            .map(|s| s.to_canonical_string());
                        serde_json::json!({
                            "id": c.id,
                            "category": c.category,
                            "label_en": c.title_en,
                            "label_fr": c.title_fr,
                            "score": hit.score,
                            "shortcut": shortcut,
                        })
                    })
                    .collect()
            };
            ok_json(&serde_json::json!({ "commands": cmds }))
        }
        "/api/keybinds/list" => {
            let (preset, bindings, commands, overrides, conflicts) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let effective = shell.keybinds.effective_bindings();
                let mut bindings: HashMap<String, String> = effective
                    .iter()
                    .map(|(k, v)| (k.clone(), v.to_canonical_string()))
                    .collect();

                // Extra desktop actions supported by the UI shell alongside CommandRegistry builtins
                let extra_defs: [(&str, &str, &str, &str, &str, &str, Option<&str>); 6] = [
                    (
                        "move_tab_left",
                        "Move Tab Left",
                        "Déplacer l'onglet à gauche",
                        "tabs",
                        "Tabs",
                        "Onglets",
                        Some("Ctrl+Shift+PageUp"),
                    ),
                    (
                        "move_tab_right",
                        "Move Tab Right",
                        "Déplacer l'onglet à droite",
                        "tabs",
                        "Tabs",
                        "Onglets",
                        Some("Ctrl+Shift+PageDown"),
                    ),
                    (
                        "toggle_split_view",
                        "Toggle Split View",
                        "Activer / Quitter la vue scindée",
                        "split_view",
                        "Split View",
                        "Vue Scindée",
                        Some("Ctrl+Alt+V"),
                    ),
                    (
                        "toggle_power_saver",
                        "Toggle Power Saver Mode",
                        "Activer / Désactiver l'économiseur d'énergie",
                        "window",
                        "Window & Layout",
                        "Fenêtre & Affichage",
                        Some("Alt+Shift+E"),
                    ),
                    (
                        "open_downloads",
                        "Open Downloads",
                        "Ouvrir les téléchargements",
                        "sidebar",
                        "Sidebar",
                        "Barre latérale",
                        Some("Ctrl+J"),
                    ),
                    (
                        "open_private_window",
                        "New Private Window",
                        "Nouvelle fenêtre privée",
                        "window",
                        "Window & Layout",
                        "Fenêtre & Affichage",
                        Some("Ctrl+Shift+N"),
                    ),
                ];

                let mut seen_ids = std::collections::HashSet::with_capacity(shell.commands.len() + 8);
                let mut commands = Vec::with_capacity(shell.commands.len() + extra_defs.len());

                for cmd in shell.commands.all() {
                    seen_ids.insert(cmd.id.clone());
                    let is_overridden = shell.keybinds.user_overrides.contains_key(&cmd.id);
                    let current = if let Some(ov) = shell.keybinds.user_overrides.get(&cmd.id) {
                        ov.as_ref().map(|s| s.to_canonical_string())
                    } else if let Some(b) = bindings.get(&cmd.id) {
                        Some(b.clone())
                    } else {
                        cmd.default_shortcut.clone()
                    };
                    if let Some(ref cur) = current {
                        bindings.entry(cmd.id.clone()).or_insert_with(|| cur.clone());
                    }
                    commands.push(serde_json::json!({
                        "id": cmd.id,
                        "title_en": cmd.title_en,
                        "title_fr": cmd.title_fr,
                        "category": cmd.category,
                        "category_en": cmd.category.label_en(),
                        "category_fr": cmd.category.label_fr(),
                        "default_shortcut": cmd.default_shortcut,
                        "shortcut": current,
                        "is_overridden": is_overridden,
                        "icon": cmd.icon,
                    }));
                }

                for (id, title_en, title_fr, cat_slug, cat_en, cat_fr, def_sc) in extra_defs {
                    if !seen_ids.insert(id.to_string()) {
                        continue;
                    }
                    let is_overridden = shell.keybinds.user_overrides.contains_key(id);
                    let current = if let Some(ov) = shell.keybinds.user_overrides.get(id) {
                        ov.as_ref().map(|s| s.to_canonical_string())
                    } else if let Some(b) = bindings.get(id) {
                        Some(b.clone())
                    } else {
                        def_sc.map(String::from)
                    };
                    if let Some(ref cur) = current {
                        bindings.entry(id.to_string()).or_insert_with(|| cur.clone());
                    }
                    commands.push(serde_json::json!({
                        "id": id,
                        "title_en": title_en,
                        "title_fr": title_fr,
                        "category": cat_slug,
                        "category_en": cat_en,
                        "category_fr": cat_fr,
                        "default_shortcut": def_sc,
                        "shortcut": current,
                        "is_overridden": is_overridden,
                        "icon": "keyboard",
                    }));
                }

                let overrides: HashMap<String, Option<String>> = shell
                    .keybinds
                    .user_overrides
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_ref().map(|s| s.to_canonical_string())))
                    .collect();

                (
                    shell.keybinds.preset,
                    bindings,
                    commands,
                    overrides,
                    shell.keybinds.find_conflicts(),
                )
            };
            ok_json(&serde_json::json!({
                "preset": preset,
                "bindings": bindings,
                "commands": commands,
                "user_overrides": overrides,
                "conflicts": conflicts,
            }))
        }
        "/api/keybinds/set" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let cmd_id = body
                .get("command_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if cmd_id.is_empty()
                || cmd_id.len() > 80
                || !cmd_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Some(err_json("400 Bad Request", "Invalid command_id."));
            }
            let reset_flag = body.get("reset").and_then(|v| v.as_bool()).unwrap_or(false);
            let seq = body
                .get("sequence")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let res = if reset_flag {
                shell.keybinds.reset_override(cmd_id);
                Ok(())
            } else if seq.is_empty() {
                shell.keybinds.unbind(cmd_id);
                Ok(())
            } else {
                shell.keybinds.bind_override_str(cmd_id, seq)
            };
            match res {
                Ok(()) => {
                    let _ = shell.save_keybinds();
                    let bindings: HashMap<String, String> = shell
                        .keybinds
                        .effective_bindings()
                        .into_iter()
                        .map(|(k, v)| (k, v.to_canonical_string()))
                        .collect();
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "command_id": cmd_id,
                        "sequence": bindings.get(cmd_id).cloned(),
                        "bindings": bindings,
                        "conflicts": shell.keybinds.find_conflicts(),
                    }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/keybinds/reset" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let cmd_id = body
                .get("command_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let reset_all = body.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if reset_all || cmd_id.is_none() {
                shell.keybinds.reset_all_overrides();
            } else if let Some(cid) = cmd_id {
                shell.keybinds.reset_override(cid);
            }
            let _ = shell.save_keybinds();
            let bindings: HashMap<String, String> = shell
                .keybinds
                .effective_bindings()
                .into_iter()
                .map(|(k, v)| (k, v.to_canonical_string()))
                .collect();
            ok_json(&serde_json::json!({
                "ok": true,
                "preset": shell.keybinds.preset,
                "bindings": bindings,
                "conflicts": shell.keybinds.find_conflicts(),
            }))
        }
        "/api/keybinds/preset" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let preset = match body
                .get("preset")
                .and_then(|v| v.as_str())
                .unwrap_or("chrome_edge")
            {
                "vivaldi" => KeymapPreset::Vivaldi,
                "arc" => KeymapPreset::Arc,
                "vim" => KeymapPreset::VimModal,
                _ => KeymapPreset::ChromeEdge,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.keybinds = crate::keybinds::KeymapTable::from_preset(preset);
            let _ = shell.save_keybinds();
            ok_json(&serde_json::json!({ "ok": true, "preset": preset }))
        }
        "/api/command_chains/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({ "chains": shell.command_chains.list() }))
        }
        "/api/command_chains/upsert" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(chain) = serde_json::from_value::<CommandChain>(body) else {
                return Some(err_json("400 Bad Request", "Invalid CommandChain"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.command_chains.upsert(chain) {
                Ok(()) => {
                    let _ = shell.save_command_chains();
                    ok_json(&serde_json::json!({ "ok": true }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/gestures/recognize" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let pts: Vec<(f64, f64)> = body
                .get("points")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|p| {
                            let x = p.get(0).and_then(|n| n.as_f64())?;
                            let y = p.get(1).and_then(|n| n.as_f64())?;
                            Some((x, y))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let code = shell.gestures.gesture_code_from_points(&pts);
            let cmd = shell.gestures.recognize(&pts);
            ok_json(&serde_json::json!({ "code": code, "command_id": cmd }))
        }
        "/api/customization/state" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&shell.customization)
        }
        "/api/customization/theme" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(theme) = serde_json::from_value::<CustomThemeManifest>(body) else {
                return Some(err_json("400 Bad Request", "Invalid CustomThemeManifest"));
            };
            let contrast = theme.primary_text_contrast();
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.customization.saved_themes.retain(|t| t.id != theme.id);
            shell.customization.saved_themes.push(theme);
            let _ = shell.save_customization();
            ok_json(&serde_json::json!({ "ok": true, "primary_contrast_ratio": contrast }))
        }
        "/api/customization/boost" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(rule) = serde_json::from_value::<SiteBoostRule>(body) else {
                return Some(err_json("400 Bad Request", "Invalid SiteBoostRule"));
            };
            let compiled = rule.compile_css();
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.customization.site_boosts.retain(|r| r.id != rule.id);
            shell.customization.site_boosts.push(rule);
            let _ = shell.save_customization();
            ok_json(&serde_json::json!({ "ok": true, "compiled_css": compiled }))
        }
        "/api/customization/web_panel" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(panel) = serde_json::from_value::<WebPanelConfig>(body) else {
                return Some(err_json("400 Bad Request", "Invalid WebPanelConfig"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.customization.web_panels.retain(|p| p.id != panel.id);
            shell.customization.web_panels.push(panel);
            let _ = shell.save_customization();
            ok_json(&serde_json::json!({ "ok": true }))
        }
        "/api/customization/zoom" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let origin = body.get("origin").and_then(|v| v.as_str()).unwrap_or("");
            let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("get");
            let factor = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let (factor, mutated) = match action {
                    "in" => (shell.customization.zoom.zoom_in(origin), true),
                    "out" => (shell.customization.zoom.zoom_out(origin), true),
                    "reset" => (shell.customization.zoom.reset(origin), true),
                    "set" => {
                        let f = body.get("factor").and_then(|v| v.as_f64()).unwrap_or(1.0);
                        (shell.customization.zoom.set(origin, f), true)
                    }
                    _ => (shell.customization.zoom.get(origin), false),
                };
                if mutated {
                    shell.schedule_save_customization();
                }
                factor
            };
            ok_json(&serde_json::json!({ "ok": true, "origin": origin, "factor": factor }))
        }
        "/api/translate/detect" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let text = body.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let translate_engine = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                Arc::clone(&shell.translate_engine)
            };
            let detected = translate_engine
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .detect_language(text);
            ok_json(&detected)
        }
        "/api/translate/batch" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let source = body
                .get("source_lang")
                .and_then(|v| v.as_str())
                .unwrap_or("en");
            let target = body
                .get("target_lang")
                .and_then(|v| v.as_str())
                .unwrap_or("fr");
            let segments: Vec<String> = body
                .get("segments")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let translate_engine = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                Arc::clone(&shell.translate_engine)
            };
            let translated_res = translate_engine
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .translate_batch(source, target, &segments);
            match translated_res {
                Ok(translated) => {
                    ok_json(&serde_json::json!({ "ok": true, "segments": translated }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/translate/prefs" => {
            let translate_engine = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                Arc::clone(&shell.translate_engine)
            };
            if req.method == "POST" {
                let body = parse_body(req);
                let Ok(prefs) = serde_json::from_value::<TranslationPrefs>(body) else {
                    return Some(err_json("400 Bad Request", "Invalid TranslationPrefs"));
                };
                *translate_engine
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .prefs_mut() = prefs;
                ok_json(&serde_json::json!({ "ok": true }))
            } else {
                let engine = translate_engine.read().unwrap_or_else(|e| e.into_inner());
                ok_json(&serde_json::json!({
                    "prefs": engine.prefs(),
                    "available_pairs": engine.available_pairs(),
                    "installed_packs": engine.installed_packs(),
                }))
            }
        }
        "/api/sync/status" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref sync) = shell.sync_engine {
                // Never expose the secret 25-word daily sync phrase on GET (use POST /api/sync/daily_phrase).
                ok_json(&serde_json::json!({
                    "linked": true,
                    "chain_id": sync.chain_id(),
                    "device_id": sync.local_device_id(),
                    "daily_25_word_phrase": serde_json::Value::Null,
                    "transport": sync.transport_config(),
                    "devices": sync.device_registry().all_devices(),
                }))
            } else {
                ok_json(&serde_json::json!({ "linked": false }))
            }
        }
        "/api/sync/daily_phrase" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let phrase = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let Some(ref sync) = shell.sync_engine else {
                    return Some(err_json("400 Bad Request", "Sync chain not initialized"));
                };
                Zeroizing::new(sync.current_25_word_phrase(unix_now()))
            };
            #[derive(serde::Serialize)]
            struct DailySyncPhraseResp<'a> {
                ok: bool,
                daily_25_word_phrase: &'a str,
            }
            match serde_json::to_vec(&DailySyncPhraseResp {
                ok: true,
                daily_25_word_phrase: phrase.as_str(),
            }) {
                Ok(bytes) => {
                    HttpResponse::new("200 OK", "application/json; charset=utf-8", bytes)
                }
                Err(e) => err_json("500 Internal Server Error", e.to_string()),
            }
        }
        "/api/sync/create_chain" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let device_name = body
                .get("device_name")
                .and_then(|v| v.as_str())
                .unwrap_or("Singularity Desktop");
            let now = unix_now();
            let (engine, permanent_24, daily_25) =
                SingularitySyncEngine::create_new_chain(device_name, std::env::consts::OS, now);
            let chain_id = engine.chain_id().to_string();
            let device_id = engine.local_device_id().to_string();
            {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.sync_engine = Some(engine);
            }
            ok_json(&serde_json::json!({
                "ok": true,
                "chain_id": chain_id,
                "device_id": device_id,
                "permanent_24_words": permanent_24,
                "daily_25_words": daily_25,
            }))
        }
        "/api/sync/join_chain" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let phrase = body.get("phrase").and_then(|v| v.as_str()).unwrap_or("");
            let device_name = body
                .get("device_name")
                .and_then(|v| v.as_str())
                .unwrap_or("Singularity Desktop");
            let now = unix_now();
            let word_count = phrase.split_whitespace().count();
            let res = if word_count == 25 {
                SingularitySyncEngine::join_from_25_words(
                    phrase,
                    now,
                    device_name,
                    std::env::consts::OS,
                )
            } else {
                SingularitySyncEngine::join_from_24_words(
                    phrase,
                    now,
                    device_name,
                    std::env::consts::OS,
                )
            };
            match res {
                Ok(engine) => {
                    let chain_id = engine.chain_id().to_string();
                    let device_id = engine.local_device_id().to_string();
                    let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    shell.sync_engine = Some(engine);
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "chain_id": chain_id,
                        "device_id": device_id,
                    }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/sync/leave_chain" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.sync_engine = None;
            ok_json(&serde_json::json!({ "ok": true, "linked": false }))
        }
        "/api/sync/types" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(kind) = serde_json::from_value::<SyncCollectionKind>(
                body.get("collection")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            ) else {
                return Some(err_json("400 Bad Request", "Invalid SyncCollectionKind"));
            };
            let enabled = body
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ref mut sync) = shell.sync_engine else {
                return Some(err_json("400 Bad Request", "Sync chain not initialized"));
            };
            sync.set_collection_enabled(kind, enabled);
            ok_json(&serde_json::json!({
                "ok": true,
                "enabled": sync.is_collection_enabled(kind)
            }))
        }
        "/api/sync/send_tab" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let title = body.get("title").and_then(|v| v.as_str()).unwrap_or(url);
            let target_device_id = body
                .get("target_device_id")
                .and_then(|v| v.as_str())
                .unwrap_or("*");
            let media_time_sec = body.get("media_time_sec").and_then(|v| v.as_f64());
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ref mut sync) = shell.sync_engine else {
                return Some(err_json("400 Bad Request", "Sync chain not initialized"));
            };
            match sync.create_send_tab_envelope(
                url,
                title,
                media_time_sec,
                target_device_id,
                unix_now().saturating_mul(1000),
            ) {
                Ok(env) => ok_json(&serde_json::json!({ "ok": true, "envelope": env })),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        _ => return None,
    };
    Some(resp)
}

#[cfg(test)]
mod u1_api_v3_security_tests {
    use super::*;
    use singularity_vault::{
        EncryptedSingularityVaultEnvelopeV2, LoginPayload, SingularityVault, VaultItemKind,
    };

    fn make_post(path: &str, payload: serde_json::Value) -> ParsedHttpRequest {
        ParsedHttpRequest {
            method: "POST".to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body: Zeroizing::new(serde_json::to_vec(&payload).expect("serialize")),
        }
    }

    fn temp_shell(prefix: &str) -> (Arc<Mutex<SingularityBrowserShell>>, PathBuf) {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "singularity-{}-{}-{}",
            prefix,
            std::process::id(),
            hex::encode(rnd)
        ));
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));
        (shell, dir)
    }

    #[test]
    fn test_bookmarks_update_and_import_netscape_reject_unsafe_schemes() {
        let (shell, dir) = temp_shell("u1-bm");

        // Production router no longer holds dead duplicate /api/bookmarks/add or /delete branches
        let add_req = make_post(
            "/api/bookmarks/add",
            serde_json::json!({ "title": "Safe", "url": "https://example.org/safe", "tags": ["t"] }),
        );
        assert!(
            try_handle_v3_route_with_config(&add_req, &HashMap::new(), &shell, None).is_none()
        );

        // Test wrapper delegates to canonical routes.rs handler
        let add_resp = try_handle_v3_route(&add_req, &HashMap::new(), &shell).expect("add routed");
        assert_eq!(add_resp.status, "200 OK");
        let add_json: serde_json::Value = serde_json::from_slice(&add_resp.body).unwrap();
        let bm_id = add_json["id"].as_str().expect("bookmark id").to_string();

        // /api/bookmarks/update rejects dangerous schemes
        for bad_url in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,<script>alert(1)</script>",
        ] {
            let upd = make_post(
                "/api/bookmarks/update",
                serde_json::json!({ "id": bm_id, "url": bad_url }),
            );
            let resp = try_handle_v3_route(&upd, &HashMap::new(), &shell).expect("update routed");
            assert_eq!(resp.status, "400 Bad Request", "must reject {}", bad_url);
        }

        // Valid https:// update succeeds
        let good_upd = make_post(
            "/api/bookmarks/update",
            serde_json::json!({ "id": bm_id, "url": "https://example.org/updated" }),
        );
        let good_resp =
            try_handle_v3_route(&good_upd, &HashMap::new(), &shell).expect("update routed");
        assert_eq!(good_resp.status, "200 OK");

        // /api/bookmarks/import_netscape rejects all-malicious payload
        let evil_html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p><DT><A HREF="javascript:alert(1)">XSS</A></DL><p>"#;
        let evil_req = make_post(
            "/api/bookmarks/import_netscape",
            serde_json::json!({ "html": evil_html }),
        );
        let evil_resp =
            try_handle_v3_route(&evil_req, &HashMap::new(), &shell).expect("import routed");
        assert_eq!(evil_resp.status, "400 Bad Request");

        // Mixed Netscape import keeps only valid http(s) URLs and drops dangerous schemes
        let mixed_html = concat!(
            "<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p>",
            "<DT><A HREF=\"javascript:alert(2)\">Evil</A>",
            "<DT><A HREF=\"https://rust-lang.org/\">Rust</A>",
            "</DL><p>"
        );
        let mixed_req = make_post(
            "/api/bookmarks/import_netscape",
            serde_json::json!({ "html": mixed_html }),
        );
        let mixed_resp =
            try_handle_v3_route(&mixed_req, &HashMap::new(), &shell).expect("import routed");
        assert_eq!(mixed_resp.status, "200 OK");
        let mixed_json: serde_json::Value = serde_json::from_slice(&mixed_resp.body).unwrap();
        assert_eq!(mixed_json["rejected_urls"], 1);
        assert!(shell
            .lock()
            .unwrap()
            .bookmarks_store
            .search("javascript:")
            .is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_vault_recovery_key_persists_and_upsert_rolls_back_on_persist_error() {
        let (shell, dir) = temp_shell("u1-vault");

        // 1. Unlock vault without master key -> persist must fail (500) and rollback in-memory upsert
        {
            let mut s = shell.lock().unwrap();
            s.vault.reset_unlocked_empty();
        }
        let item = VaultItem::new(
            "rollback-item-1",
            "Rollback Test",
            VaultItemKind::Login(LoginPayload::default()),
            unix_now(),
        );
        let upsert_req = make_post(
            "/api/vault/items/upsert",
            serde_json::to_value(&item).unwrap(),
        );
        let resp =
            try_handle_v3_route(&upsert_req, &HashMap::new(), &shell).expect("upsert routed");
        assert_eq!(resp.status, "500 Internal Server Error");
        assert!(
            shell
                .lock()
                .unwrap()
                .vault
                .get_item("rollback-item-1")
                .unwrap()
                .is_none(),
            "failed disk persistence must rollback in-memory item"
        );

        // 2. With verified master key, /api/vault/recovery_key persists V2 envelope to disk
        {
            let mut s = shell.lock().unwrap();
            s.vault.set_kdf_config(singularity_vault::Argon2idConfig {
                memory_kib: 4096,
                iterations: 1,
                parallelism: 1,
            });
            s.set_verified_vault_master(b"S1ngularity!Recovery#2026".to_vec());
        }
        let rk_req = make_post("/api/vault/recovery_key", serde_json::json!({}));
        let rk_resp = try_handle_v3_route(&rk_req, &HashMap::new(), &shell).expect("rk routed");
        assert_eq!(rk_resp.status, "200 OK");
        let rk_json: serde_json::Value = serde_json::from_slice(&rk_resp.body).unwrap();
        let recovery_key = rk_json["recovery_key"].as_str().expect("recovery_key");

        let vault_file = shell.lock().unwrap().roaming.vault_file_path();
        let disk_raw = std::fs::read_to_string(&vault_file).expect("persisted vault on disk");
        let env = EncryptedSingularityVaultEnvelopeV2::from_json(&disk_raw)
            .expect("persisted vault must be a valid V2 envelope");
        let mut fresh_vault = SingularityVault::new_locked(singularity_vault::Argon2idConfig {
            memory_kib: 4096,
            iterations: 1,
            parallelism: 1,
        });
        assert!(
            fresh_vault
                .unlock_v2_envelope_with_recovery_key(&env, recovery_key)
                .is_ok(),
            "persisted recovery key must unlock vault after reload"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_stage_review_confines_directory_and_rejects_ads() {
        let (shell, dir) = temp_shell("u1-stage");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let outside_file = dir.join("unconfined.crx");
        std::fs::write(&outside_file, b"PK\x03\x04dummy").expect("write dummy");

        // File outside allowed user directories (Downloads / Desktop / profile extensions) -> 403
        let req_outside = make_post(
            "/api/extensions/stage_review",
            serde_json::json!({ "path": outside_file.to_string_lossy() }),
        );
        let resp_outside =
            try_handle_v3_route(&req_outside, &HashMap::new(), &shell).expect("stage routed");
        assert_eq!(resp_outside.status, "403 Forbidden");

        // ADS and relative paths -> 400
        let req_ads = make_post(
            "/api/extensions/stage_review",
            serde_json::json!({ "path": format!("{}:hidden", outside_file.to_string_lossy()) }),
        );
        let resp_ads =
            try_handle_v3_route(&req_ads, &HashMap::new(), &shell).expect("stage routed");
        assert_eq!(resp_ads.status, "400 Bad Request");

        let req_rel = make_post(
            "/api/extensions/stage_review",
            serde_json::json!({ "path": "relative.crx" }),
        );
        let resp_rel =
            try_handle_v3_route(&req_rel, &HashMap::new(), &shell).expect("stage routed");
        assert_eq!(resp_rel.status, "400 Bad Request");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_s2_vault_domain_never_save_normalization_private_browsing_and_opaque_prompt_id() {
        assert!(vault_domain_matches_never_save(
            "www.github.com",
            &["github.com".to_string()]
        ));
        assert!(vault_domain_matches_never_save(
            "github.com.",
            &["github.com".to_string()]
        ));
        assert!(vault_domain_matches_never_save(
            "auth.github.com",
            &["www.github.com.".to_string()]
        ));
        assert!(!vault_domain_matches_never_save(
            "evil-github.com",
            &["github.com".to_string()]
        ));

        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "singularity-s2-vault-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("shell"),
        ));

        // 1. Opaque prompt_id reveal & consumption
        let pid = register_pending_password_prompt(
            "github.com".into(),
            "https://www.github.com".into(),
            "alice@example.com".into(),
            Zeroizing::new("s3cr3t-pw!".into()),
        );
        let rev_req = make_post("/api/vault/prompt_reveal", serde_json::json!({ "prompt_id": pid }));
        let rev_resp = try_handle_v3_route(&rev_req, &HashMap::new(), &shell).expect("reveal routed");
        assert_eq!(rev_resp.status, "200 OK");
        let rev_json: serde_json::Value = serde_json::from_slice(&rev_resp.body).unwrap();
        assert_eq!(rev_json["password"], "s3cr3t-pw!");

        // 2. Private browsing mode must NOT persist dismiss/never domains to disk
        shell.lock().unwrap().private_browsing_active = true;
        let priv_req = make_post(
            "/api/vault/save_prompt_decision",
            serde_json::json!({
                "prompt_id": pid,
                "domain": "www.secret-bank.example",
                "decision": "never"
            }),
        );
        let priv_resp = try_handle_v3_route(&priv_req, &HashMap::new(), &shell).expect("decision routed");
        assert_eq!(priv_resp.status, "200 OK");
        let priv_json: serde_json::Value = serde_json::from_slice(&priv_resp.body).unwrap();
        assert_eq!(priv_json["private_browsing"], true);
        assert!(shell
            .lock()
            .unwrap()
            .roaming
            .profile
            .password_never_save_domains
            .is_empty());
        // prompt_id must have been consumed & zeroized
        let rev_after = try_handle_v3_route(&rev_req, &HashMap::new(), &shell).expect("reveal routed");
        assert_eq!(rev_after.status, "404 Not Found");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_s3_mullvad_split_tunnel_and_proxy_config_strict_validation() {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "singularity-s3-mullvad-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("shell"),
        ));

        for bad_pattern in [
            "*",
            "*.example.com",
            "0x7f.0x0.0x0.0x1",
            "127.0.0.0x1",
            "10.0.0.0x1",
            "192.168.1.0x1",
            "192.168.0.0/16",
            "localhost",
            "ip6-localhost",
            "secret.onion",
            "router.local",
        ] {
            let req = make_post(
                "/api/mullvad/split_tunnel",
                serde_json::json!({
                    "pattern": bad_pattern,
                    "target": "BypassDirect",
                    "enabled": true
                }),
            );
            let resp = try_handle_v3_route(&req, &HashMap::new(), &shell).expect("split routed");
            assert_eq!(
                resp.status, "400 Bad Request",
                "split_tunnel must reject unsafe pattern '{}'",
                bad_pattern
            );
        }

        let good_req = make_post(
            "/api/mullvad/split_tunnel",
            serde_json::json!({
                "pattern": "www.netflix.com",
                "target": "BypassDirect",
                "enabled": true
            }),
        );
        let good_resp = try_handle_v3_route(&good_req, &HashMap::new(), &shell).expect("split routed");
        assert_eq!(good_resp.status, "200 OK");

        // Invalid manual proxy (port 0) and wildcard bypass_list must be rejected
        let bad_proxy_port = make_post(
            "/api/mullvad/proxy_config",
            serde_json::json!({
                "profile_id": "default",
                "config": {
                    "mode": {
                        "Manual": {
                            "scheme": "Socks5h",
                            "host": "10.64.0.1",
                            "port": 0,
                            "username": null,
                            "password": null,
                            "remote_dns": true
                        }
                    },
                    "bypass_list": []
                }
            }),
        );
        let resp_bad_port =
            try_handle_v3_route(&bad_proxy_port, &HashMap::new(), &shell).expect("proxy routed");
        assert_eq!(resp_bad_port.status, "400 Bad Request");

        let bad_proxy_wildcard = make_post(
            "/api/mullvad/proxy_config",
            serde_json::json!({
                "profile_id": "default",
                "config": {
                    "mode": "Direct",
                    "bypass_list": ["*"]
                }
            }),
        );
        let resp_bad_wc = try_handle_v3_route(&bad_proxy_wildcard, &HashMap::new(), &shell)
            .expect("proxy routed");
        assert_eq!(resp_bad_wc.status, "400 Bad Request");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod fix04_security_tests {
    use super::*;
    use crate::roaming_store::HistoryItem;

    fn make_post_json(path: &str, body: serde_json::Value) -> ParsedHttpRequest {
        ParsedHttpRequest {
            method: "POST".to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body: Zeroizing::new(serde_json::to_vec(&body).expect("serialize test json")),
        }
    }

    fn temp_test_dir(prefix: &str) -> PathBuf {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        std::env::temp_dir().join(format!(
            "singularity-{}-{}-{}",
            prefix,
            std::process::id(),
            hex::encode(rnd)
        ))
    }

    #[test]
    fn test_fix04_browser_internal_page_omits_ipc_token_and_uses_ctx_csp_nonce() {
        let dir = temp_test_dir("fix04-browser-page");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));
        let ipc_token = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567";

        let resp = handle_browser_internal_page("flags", &shell, ipc_token);
        assert_eq!(resp.status, "200 OK");

        let body = String::from_utf8_lossy(&resp.body);
        assert!(
            !body.contains(ipc_token),
            "GET /browser/flags must never leak the 256-bit X-Singularity-Token"
        );
        assert!(
            body.contains("const SG_TOKEN = \"\";"),
            "Sandboxed internal page must embed an empty SG_TOKEN and use postMessage relay"
        );
        assert!(
            !body.contains("__CSP_NONCE__"),
            "No unreplaced __CSP_NONCE__ marker may remain in rendered HTML"
        );
        assert!(
            body.contains("<script nonce=\""),
            "Inline script must carry a CSP nonce attribute"
        );

        let csp = resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-security-policy"))
            .map(|(_, v)| v.as_str())
            .expect("CSP header present");
        let nonce_start = csp
            .find("script-src 'self' 'nonce-")
            .expect("CSP header must include script-src nonce")
            + "script-src 'self' 'nonce-".len();
        let nonce_end = csp[nonce_start..].find('\'').expect("closing quote");
        let header_nonce = &csp[nonce_start..nonce_start + nonce_end];
        assert_eq!(header_nonce.len(), 32, "16-byte CSPRNG hex nonce expected");
        assert!(
            body.contains(&format!("<script nonce=\"{}\">", header_nonce)),
            "HTML script nonce must match Content-Security-Policy header nonce"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn test_fix04_download_open_reveal_fail_closed_and_block_dangerous_exts() {
        let dir = temp_test_dir("fix04-dl-guard");
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let dir_str = dir.to_string_lossy().into_owned();

        let untracked_pdf = dir.join("untracked.pdf");
        std::fs::write(&untracked_pdf, b"%PDF-1.4\n").expect("write pdf");
        let untracked_pdf_str = untracked_pdf.to_string_lossy().into_owned();

        // Fail-closed when tracked_paths is empty (both open and reveal)
        assert!(
            invoke_open_download_file(&untracked_pdf_str, &[dir_str.clone()], &[]).is_err(),
            "invoke_open_download_file must fail closed when tracked_paths is empty"
        );
        assert!(
            invoke_reveal_download_file(&untracked_pdf_str, &[dir_str.clone()], &[]).is_err(),
            "invoke_reveal_download_file must fail closed when tracked_paths is empty"
        );

        // Dangerous extensions must be blocked even when explicitly present in tracked_paths
        for dangerous_name in [
            "payload.sh",
            "launcher.desktop",
            "run.command",
            "bundle.app",
            "tool.jar",
            "script.py",
            "installer.exe",
        ] {
            let p = dir.join(dangerous_name);
            std::fs::write(&p, b"#!/bin/sh\necho nope\n").expect("write dangerous file");
            let p_str = p.to_string_lossy().into_owned();

            // Also verify untracked_pdf is still rejected when tracked_paths is non-empty
            assert!(
                invoke_open_download_file(&untracked_pdf_str, &[dir_str.clone()], &[p_str.clone()])
                    .is_err(),
                "untracked PDF must be rejected even when tracked_paths is non-empty"
            );
            assert!(
                invoke_reveal_download_file(
                    &untracked_pdf_str,
                    &[dir_str.clone()],
                    &[p_str.clone()]
                )
                .is_err(),
                "untracked PDF reveal must be rejected when not in tracked_paths"
            );

            assert!(
                invoke_open_download_file(&p_str, &[dir_str.clone()], &[p_str.clone()]).is_err(),
                "dangerous file '{}' must be blocked by invoke_open_download_file even when tracked",
                dangerous_name
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_fix04_history_delete_and_shred_site_purge_roaming_profile_no_resurrection() {
        // 1. /api/history/delete (domain, visit_ids, time range) purges roaming.profile.history
        let dir_a = temp_test_dir("fix04-hist-del");
        {
            let shell = Arc::new(Mutex::new(
                SingularityBrowserShell::launch_at_dir(dir_a.clone()).expect("launch shell A"),
            ));
            let rec1 = make_post_json(
                "/api/history/record",
                serde_json::json!({
                    "url": "https://secret.example.com/private",
                    "title": "Secret Page"
                }),
            );
            assert_eq!(
                try_handle_v3_route(&rec1, &HashMap::new(), &shell)
                    .expect("record1")
                    .status,
                "200 OK"
            );
            let rec2 = make_post_json(
                "/api/history/record",
                serde_json::json!({
                    "url": "https://sub.secret.example.com/nested",
                    "title": "Sub Secret"
                }),
            );
            assert_eq!(
                try_handle_v3_route(&rec2, &HashMap::new(), &shell)
                    .expect("record2")
                    .status,
                "200 OK"
            );
            let rec3 = make_post_json(
                "/api/history/record",
                serde_json::json!({
                    "url": "https://keep.example.org/home",
                    "title": "Keep Me"
                }),
            );
            let rec3_resp = try_handle_v3_route(&rec3, &HashMap::new(), &shell).expect("record3");
            assert_eq!(rec3_resp.status, "200 OK");
            let rec3_json: serde_json::Value =
                serde_json::from_slice(&rec3_resp.body).expect("json");
            let keep_visit_id = rec3_json["visit_id"].as_u64().expect("visit_id");

            // Ensure profile is flushed to disk before deletion
            shell.lock().unwrap().roaming.save_profile().expect("save");

            // Delete secret.example.com by domain
            let del_dom = make_post_json(
                "/api/history/delete",
                serde_json::json!({ "domain": "SECRET.EXAMPLE.COM" }),
            );
            let del_dom_resp =
                try_handle_v3_route(&del_dom, &HashMap::new(), &shell).expect("delete domain");
            assert_eq!(del_dom_resp.status, "200 OK");
            {
                let s = shell.lock().unwrap();
                assert_eq!(s.roaming.profile.history.len(), 1);
                assert_eq!(s.roaming.profile.history[0].url, "https://keep.example.org/home");
            }

            // Delete remaining visit by visit_ids -> history_store reaches 0 URLs
            let del_vid = make_post_json(
                "/api/history/delete",
                serde_json::json!({ "visit_ids": [keep_visit_id] }),
            );
            let del_vid_resp =
                try_handle_v3_route(&del_vid, &HashMap::new(), &shell).expect("delete visit_ids");
            assert_eq!(del_vid_resp.status, "200 OK");
            {
                let s = shell.lock().unwrap();
                assert_eq!(s.history_store.url_count(), 0);
                assert!(s.roaming.profile.history.is_empty());
            }
        }
        // Restart shell and verify zero resurrection from profile.json
        {
            let restarted =
                SingularityBrowserShell::launch_at_dir(dir_a.clone()).expect("relaunch shell A");
            assert_eq!(restarted.history_store.url_count(), 0);
            assert!(restarted.roaming.profile.history.is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir_a);

        // 2. /api/history/delete with since_unix/until_unix purges roaming.profile.history in range
        let dir_b = temp_test_dir("fix04-hist-range");
        {
            let shell = Arc::new(Mutex::new(
                SingularityBrowserShell::launch_at_dir(dir_b.clone()).expect("launch shell B"),
            ));
            {
                let mut s = shell.lock().unwrap();
                s.history_store.record_visit(
                    "https://old.example.net/a",
                    "Old",
                    VisitTransitionType::Link,
                    None,
                    None,
                    None,
                    1_700_000_100,
                );
                s.history_store.record_visit(
                    "https://new.example.net/b",
                    "New",
                    VisitTransitionType::Link,
                    None,
                    None,
                    None,
                    1_700_000_900,
                );
                s.roaming.profile.history.push(HistoryItem {
                    title: "Old".into(),
                    url: "https://old.example.net/a".into(),
                    visited_unix: 1_700_000_100,
                });
                s.roaming.profile.history.push(HistoryItem {
                    title: "New".into(),
                    url: "https://new.example.net/b".into(),
                    visited_unix: 1_700_000_900,
                });
                let _ = s.save_history_store();
                let _ = s.roaming.save_profile();
            }
            let del_range = make_post_json(
                "/api/history/delete",
                serde_json::json!({
                    "since_unix": 1_700_000_000u64,
                    "until_unix": 1_700_000_500u64
                }),
            );
            let resp =
                try_handle_v3_route(&del_range, &HashMap::new(), &shell).expect("delete range");
            assert_eq!(resp.status, "200 OK");
            let s = shell.lock().unwrap();
            assert_eq!(s.roaming.profile.history.len(), 1);
            assert_eq!(s.roaming.profile.history[0].url, "https://new.example.net/b");
        }
        let _ = std::fs::remove_dir_all(&dir_b);

        // 3. /api/privacy/shred_site normalizes URL/case, resets http+https permissions, and prevents resurrection
        let dir_c = temp_test_dir("fix04-shred-site");
        {
            let shell = Arc::new(Mutex::new(
                SingularityBrowserShell::launch_at_dir(dir_c.clone()).expect("launch shell C"),
            ));
            let rec = make_post_json(
                "/api/history/record",
                serde_json::json!({
                    "url": "https://secret.example.com/vault",
                    "title": "Top Secret"
                }),
            );
            assert_eq!(
                try_handle_v3_route(&rec, &HashMap::new(), &shell)
                    .expect("record")
                    .status,
                "200 OK"
            );
            {
                let mut s = shell.lock().unwrap();
                let now = unix_now();
                s.permissions.set_permission(
                    "https://secret.example.com",
                    PermissionKind::Camera,
                    PermissionDecision::Allow,
                    PermissionScope::Permanent,
                    now,
                );
                s.permissions.set_permission(
                    "http://secret.example.com",
                    PermissionKind::Microphone,
                    PermissionDecision::Allow,
                    PermissionScope::Permanent,
                    now,
                );
                let _ = s.save_permissions();
                let _ = s.roaming.save_profile();
            }

            let shred = make_post_json(
                "/api/privacy/shred_site",
                serde_json::json!({ "domain": "https://SECRET.EXAMPLE.COM:443/path" }),
            );
            let shred_resp =
                try_handle_v3_route(&shred, &HashMap::new(), &shell).expect("shred_site");
            assert_eq!(shred_resp.status, "200 OK");
            let shred_json: serde_json::Value =
                serde_json::from_slice(&shred_resp.body).expect("shred json");
            assert_eq!(shred_json["ok"], true);
            assert_eq!(shred_json["domain"], "secret.example.com");
            assert!(shred_json["history_removed"].as_u64().unwrap_or(0) >= 1);
            assert!(shred_json["permissions_removed"].as_u64().unwrap_or(0) >= 2);
            {
                let s = shell.lock().unwrap();
                assert_eq!(s.history_store.url_count(), 0);
                assert!(s.roaming.profile.history.is_empty());
                assert!(s
                    .permissions
                    .list_for_origin("https://secret.example.com")
                    .is_empty());
                assert!(s
                    .permissions
                    .list_for_origin("http://secret.example.com")
                    .is_empty());
            }
        }
        // Relaunch and confirm shredded URL does NOT resurrect
        {
            let restarted =
                SingularityBrowserShell::launch_at_dir(dir_c.clone()).expect("relaunch shell C");
            assert_eq!(restarted.history_store.url_count(), 0);
            assert!(restarted.roaming.profile.history.is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir_c);
    }

    #[test]
    fn test_fix04_downloads_verify_sha256_allows_profile_download_dir() {
        let profile_dir = temp_test_dir("fix04-sha256-prof");
        let custom_dir = temp_test_dir("fix04-sha256-custom");
        std::fs::create_dir_all(&custom_dir).expect("create custom download dir");

        let target_file = custom_dir.join("verified.bin");
        std::fs::write(&target_file, b"abc").expect("write verified.bin");
        let expected_sha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(profile_dir.clone()).expect("launch shell"),
        ));

        let req = make_post_json(
            "/api/downloads/verify_sha256",
            serde_json::json!({
                "path": target_file.to_string_lossy(),
                "expected_sha256": expected_sha256,
            }),
        );

        // Before configuring profile.download_dir -> 403 Forbidden
        let before = try_handle_v3_route(&req, &HashMap::new(), &shell).expect("verify routed");
        assert_eq!(before.status, "403 Forbidden");

        // Configure shell.roaming.profile.download_dir -> 200 OK with matched: true
        shell.lock().unwrap().roaming.profile.download_dir =
            Some(custom_dir.to_string_lossy().into_owned());
        let after = try_handle_v3_route(&req, &HashMap::new(), &shell).expect("verify routed");
        assert_eq!(after.status, "200 OK");
        let json: serde_json::Value = serde_json::from_slice(&after.body).expect("verify json");
        assert_eq!(json["ok"], true);
        assert_eq!(json["matched"], true);

        let _ = std::fs::remove_dir_all(&profile_dir);
        let _ = std::fs::remove_dir_all(&custom_dir);
    }

    #[test]
    fn test_opt08_customization_zoom_get_zero_writes_and_set_flushes() {
        let dir = temp_test_dir("opt08-zoom-get");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));
        let custom_path = dir.join("customization.json");
        assert!(!custom_path.exists());

        // action == "get" must perform ZERO disk writes
        let get_req = make_post_json(
            "/api/customization/zoom",
            serde_json::json!({ "origin": "https://example.com", "action": "get" }),
        );
        let get_resp = try_handle_v3_route(&get_req, &HashMap::new(), &shell).expect("zoom get");
        assert_eq!(get_resp.status, "200 OK");
        let get_json: serde_json::Value = serde_json::from_slice(&get_resp.body).unwrap();
        assert_eq!(get_json["ok"], true);
        assert_eq!(get_json["factor"], 1.0);
        shell.lock().unwrap().roaming.flush_async_persistence();
        assert!(
            !custom_path.exists(),
            "zoom get must not create or write customization.json"
        );

        // action == "set" must persist asynchronously and flush cleanly
        let set_req = make_post_json(
            "/api/customization/zoom",
            serde_json::json!({ "origin": "https://example.com", "action": "set", "factor": 1.25 }),
        );
        let set_resp = try_handle_v3_route(&set_req, &HashMap::new(), &shell).expect("zoom set");
        assert_eq!(set_resp.status, "200 OK");
        let set_json: serde_json::Value = serde_json::from_slice(&set_resp.body).unwrap();
        assert_eq!(set_json["factor"], 1.25);
        shell.lock().unwrap().roaming.flush_async_persistence();
        assert!(
            custom_path.is_file(),
            "zoom set must persist customization.json after flush"
        );

        let restarted = SingularityBrowserShell::launch_at_dir(dir.clone()).expect("relaunch");
        assert_eq!(restarted.customization.zoom.get("https://example.com"), 1.25);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt08_history_record_coalesced_flush_and_delete_barrier() {
        let dir = temp_test_dir("opt08-hist-flush");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));

        for (url, title) in [
            ("https://rust-lang.org/", "Rust Programming Language"),
            ("https://crates.io/crates/serde", "serde crate"),
        ] {
            let rec = make_post_json(
                "/api/history/record",
                serde_json::json!({ "url": url, "title": title, "typed": true }),
            );
            let resp = try_handle_v3_route(&rec, &HashMap::new(), &shell).expect("record routed");
            assert_eq!(resp.status, "200 OK");
        }
        shell.lock().unwrap().roaming.flush_async_persistence();

        // Relaunch and verify coalesced writes persisted both history_store and roaming profile
        {
            let restarted = SingularityBrowserShell::launch_at_dir(dir.clone()).expect("relaunch");
            assert!(restarted.history_store.url_count() >= 2);
            assert!(restarted
                .roaming
                .profile
                .history
                .iter()
                .any(|h| h.url == "https://rust-lang.org/"));
            assert!(restarted
                .roaming
                .profile
                .history
                .iter()
                .any(|h| h.url == "https://crates.io/crates/serde"));
        }

        // Queue an async record and immediately delete the domain synchronously -> must not resurrect
        let rec3 = make_post_json(
            "/api/history/record",
            serde_json::json!({ "url": "https://ephemeral.example.org/a", "title": "Ephemeral" }),
        );
        let resp3 = try_handle_v3_route(&rec3, &HashMap::new(), &shell).expect("record 3");
        assert_eq!(resp3.status, "200 OK");
        let del = make_post_json(
            "/api/history/delete",
            serde_json::json!({ "domain": "ephemeral.example.org" }),
        );
        let del_resp = try_handle_v3_route(&del, &HashMap::new(), &shell).expect("delete");
        assert_eq!(del_resp.status, "200 OK");
        shell.lock().unwrap().roaming.flush_async_persistence();

        let restarted2 = SingularityBrowserShell::launch_at_dir(dir.clone()).expect("relaunch 2");
        assert!(
            !restarted2
                .roaming
                .profile
                .history
                .iter()
                .any(|h| h.url.contains("ephemeral.example.org")),
            "deleted history URL must not resurrect after async flush"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt08_omnibox_2000_bookmarks_prefilter_and_is_bookmark_parity() {
        let dir = temp_test_dir("opt08-omnibox-2000");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));
        let now = unix_now();
        {
            let mut s = shell.lock().unwrap();
            for i in 0..2000usize {
                let input = crate::bookmarks_store::NewBookmarkNode {
                    parent_id: ROOT_BOOKMARK_BAR.to_string(),
                    position: None,
                    kind: BookmarkNodeKind::Url,
                    title: format!("Bookmark Entry #{i}"),
                    url: Some(format!("https://site-{i}.example.test/page/{i}")),
                    nickname: if i == 1337 {
                        Some("rsdoc".to_string())
                    } else {
                        None
                    },
                    description: None,
                    tags: vec!["bulk".to_string(), format!("tag-{i}")],
                    icon_only: false,
                    custom_icon: None,
                };
                let _ = s.bookmarks_store.add_node(input, now);
            }
            // Bookmark with unrelated title whose URL is also in history with a searchable title
            let bm_special = crate::bookmarks_store::NewBookmarkNode {
                parent_id: ROOT_BOOKMARK_BAR.to_string(),
                position: None,
                kind: BookmarkNodeKind::Url,
                title: "Saved Reading".to_string(),
                url: Some("https://lab.example.test/paper-42".to_string()),
                nickname: None,
                description: None,
                tags: Vec::new(),
                icon_only: false,
                custom_icon: None,
            };
            let _ = s.bookmarks_store.add_node(bm_special, now);
            let _ = s.history_store.record_visit(
                "https://lab.example.test/paper-42",
                "Quantum Entanglement Primer",
                VisitTransitionType::Typed,
                None,
                None,
                None,
                now,
            );
            // Residual roaming profile bookmark not present in bookmarks_store
            s.roaming.profile.bookmarks.push(crate::roaming_store::BookmarkEntry {
                id: "prof-bm-1".to_string(),
                title: "Residual Profile Star".to_string(),
                url: "https://residual-profile.example.test/".to_string(),
            });
        }

        // 1. Pre-filtered query matches bookmark #1999 cleanly across 2,000 bookmarks
        let mut params = HashMap::new();
        params.insert("q".to_string(), "site-1999".to_string());
        params.insert("limit".to_string(), "10".to_string());
        let req1 = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/omnibox/suggest".to_string(),
            query: "q=site-1999&limit=10".to_string(),
            headers: HashMap::new(),
            body: Zeroizing::new(Vec::new()),
        };
        let resp1 = try_handle_v3_route(&req1, &params, &shell).expect("omnibox 1999");
        assert_eq!(resp1.status, "200 OK");
        let j1: serde_json::Value = serde_json::from_slice(&resp1.body).unwrap();
        let items1 = j1["items"].as_array().expect("items array");
        assert!(
            items1.iter().any(|it| it["url"]
                .as_str()
                .is_some_and(|u| u.contains("site-1999.example.test"))),
            "omnibox must find bookmark #1999 among 2,000 bookmarks"
        );

        // 2. Exact nickname match works with pre-filtering
        let mut p_nick = HashMap::new();
        p_nick.insert("q".to_string(), "rsdoc".to_string());
        let req_nick = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/omnibox/suggest".to_string(),
            query: "q=rsdoc".to_string(),
            headers: HashMap::new(),
            body: Zeroizing::new(Vec::new()),
        };
        let resp_nick = try_handle_v3_route(&req_nick, &p_nick, &shell).expect("omnibox nick");
        let j_nick: serde_json::Value = serde_json::from_slice(&resp_nick.body).unwrap();
        assert!(j_nick["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|it| it["url"]
                .as_str()
                .is_some_and(|u| u.contains("site-1337.example.test"))));

        // 3. History match preserves `is_bookmark: true` even when bookmark title differs
        let mut p_hist = HashMap::new();
        p_hist.insert("q".to_string(), "quantum".to_string());
        let req_hist = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/omnibox/suggest".to_string(),
            query: "q=quantum".to_string(),
            headers: HashMap::new(),
            body: Zeroizing::new(Vec::new()),
        };
        let resp_hist = try_handle_v3_route(&req_hist, &p_hist, &shell).expect("omnibox hist");
        let j_hist: serde_json::Value = serde_json::from_slice(&resp_hist.body).unwrap();
        let q_hit = j_hist["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|it| {
                it["url"]
                    .as_str()
                    .is_some_and(|u| u.contains("lab.example.test/paper-42"))
            })
            .expect("quantum history item must be returned");
        assert_eq!(
            q_hit["is_bookmark"], true,
            "history item whose URL is bookmarked must retain is_bookmark=true"
        );

        // 4. Residual roaming profile bookmark is surfaced via inverted dedup
        let mut p_prof = HashMap::new();
        p_prof.insert("q".to_string(), "residual".to_string());
        let req_prof = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/omnibox/suggest".to_string(),
            query: "q=residual".to_string(),
            headers: HashMap::new(),
            body: Zeroizing::new(Vec::new()),
        };
        let resp_prof = try_handle_v3_route(&req_prof, &p_prof, &shell).expect("omnibox prof");
        let j_prof: serde_json::Value = serde_json::from_slice(&resp_prof.body).unwrap();
        assert!(j_prof["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|it| it["url"]
                .as_str()
                .is_some_and(|u| u.contains("residual-profile.example.test"))));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt08_downloads_list_23_field_schema_and_file_exists_cache() {
        let dir = temp_test_dir("opt08-dl-schema");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));
        let sample_file = dir.join("archive.zip");
        std::fs::write(&sample_file, b"PK\x03\x04payload").expect("write sample file");

        {
            let mut s = shell.lock().unwrap();
            let now = unix_now();
            let id = s.core.download_manager.enqueue_download(
                "https://cdn.example.test/archive.zip",
                "archive.zip",
                Some("https://example.test/downloads"),
                Some("application/zip"),
                Some(128),
                false,
                None,
                now,
            );
            let mut rec = s
                .core
                .download_manager
                .get(id)
                .cloned()
                .expect("enqueued download");
            rec.destination_path = sample_file.to_string_lossy().into_owned();
            rec.received_bytes = 64;
            rec.speed_bps = 1024;
            rec.percent = 50;
            s.core.download_manager.remove_record(id);
            s.core.download_manager.import_records(vec![rec]);
        }

        let req = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/downloads/list".to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body: Zeroizing::new(Vec::new()),
        };
        let resp = try_handle_v3_route(&req, &HashMap::new(), &shell).expect("downloads list");
        assert_eq!(resp.status, "200 OK");
        let json: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let records = json["records"].as_array().expect("records array");
        assert_eq!(records.len(), 1);
        let obj = records[0].as_object().expect("record object");

        const EXPECTED_23_FIELDS: &[&str] = &[
            "id",
            "url",
            "referring_page_url",
            "filename",
            "destination_path",
            "mime_type",
            "category",
            "danger_level",
            "state",
            "total_bytes",
            "received_bytes",
            "bytes_downloaded",
            "expected_sha256",
            "segments",
            "created_at_unix",
            "started_at_unix",
            "updated_at_unix",
            "retry_count",
            "cef_download_id",
            "speed_bps",
            "percent",
            "auto_open",
            "file_exists",
        ];
        assert_eq!(
            obj.len(),
            EXPECTED_23_FIELDS.len(),
            "EnrichedDownloadRecord must emit strictly 23 JSON fields"
        );
        for key in EXPECTED_23_FIELDS {
            assert!(
                obj.contains_key(*key),
                "missing expected download schema key: {}",
                key
            );
        }
        assert_eq!(obj["file_exists"], true);
        assert_eq!(obj["bytes_downloaded"], obj["received_bytes"]);
        assert_eq!(obj["started_at_unix"], obj["created_at_unix"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt08_translate_batch_concurrent_off_shell_mutex() {
        let dir = temp_test_dir("opt08-translate-conc");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));

        // 1. Run 4 parallel /api/translate/batch requests concurrently
        let mut handles = Vec::new();
        for idx in 0..4usize {
            let shell_clone = Arc::clone(&shell);
            handles.push(std::thread::spawn(move || {
                let req = make_post_json(
                    "/api/translate/batch",
                    serde_json::json!({
                        "source_lang": "en",
                        "target_lang": "fr",
                        "segments": [format!("Hello world {idx}"), "Settings"],
                    }),
                );
                let resp = try_handle_v3_route(&req, &HashMap::new(), &shell_clone)
                    .expect("translate batch routed");
                assert_eq!(resp.status, "200 OK");
                let json: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
                assert_eq!(json["ok"], true);
                assert_eq!(json["segments"].as_array().unwrap().len(), 2);
            }));
        }
        for h in handles {
            h.join().expect("translate worker thread");
        }

        // 2. Verify translate_engine RwLock is independent of shell_mutex
        let engine_arc = {
            let s = shell.lock().unwrap();
            Arc::clone(&s.translate_engine)
        };
        let _shell_hold = shell.lock().unwrap();
        let translated = engine_arc
            .read()
            .unwrap()
            .translate_batch("en", "fr", &["Hello".to_string()])
            .expect("translate_batch must execute while shell_mutex is held");
        assert_eq!(translated.len(), 1);
        drop(_shell_hold);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt08_browser_internal_page_slugs_and_fast_404() {
        let dir = temp_test_dir("opt08-browser-slugs");
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell"),
        ));

        // 1. Valid canonical slugs & aliases render 200 OK with CSP nonce and zero token leak
        for slug in [
            "",
            "urls",
            "about",
            "version",
            "flags",
            "task-manager",
            "crashes",
            "components",
            "diff",
            "downloads",
            "history",
        ] {
            let resp = handle_browser_internal_page(slug, &shell, "secret-token-never-in-html");
            assert_eq!(resp.status, "200 OK", "slug '{}' must return 200 OK", slug);
            let body = String::from_utf8_lossy(&resp.body);
            assert!(
                !body.contains("secret-token-never-in-html"),
                "slug '{}' must never embed API token in HTML",
                slug
            );
            let has_csp_nonce = resp
                .extra_headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("Content-Security-Policy") && v.contains("'nonce-"));
            assert!(has_csp_nonce, "slug '{}' must emit CSP nonce header", slug);
        }

        // 2. Unknown and non-renderable slugs return 404 WITHOUT even acquiring `shell_mutex`!
        let _hold_shell_mutex = shell.lock().unwrap();
        for bad_slug in ["nonexistent-opt08-page", "settings", "../../etc/passwd"] {
            let resp = handle_browser_internal_page(bad_slug, &shell, "secret-token");
            assert_eq!(
                resp.status, "404 Not Found",
                "unknown/non-renderable slug '{}' must return 404 without locking shell_mutex",
                bad_slug
            );
        }
        drop(_hold_shell_mutex);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

