//! Multi-threaded Rust Loopback IPC Server & Frameless Native Dual-WebView Desktop Shell.
//!
//! Security hardening:
//! - Binds strictly to an ephemeral loopback port (`127.0.0.1:0`) with a per-launch 256-bit CSPRNG
//!   `X-Singularity-Token` verified in constant time (`subtle::ConstantTimeEq`).
//! - Strict `Host`, `Origin`, and `Sec-Fetch-Site` validation (blocks DNS rebinding & cross-origin CSRF;
//!   zero `Access-Control-Allow-Origin: *`).
//! - All mutating and secret-handling endpoints require `POST` with JSON bodies (never query strings),
//!   bounded request sizes (`<= 512 KiB`), zeroized request buffers, and bounded concurrency (`<= 96`).
//! - Server-side web proxy enforces strict URL authority parsing, DNS-validated SSRF/kill-switch checks
//!   (native WinHTTP on Windows with zero console spawns; `curl --resolve` on Unix), manual hop-by-hop
//!   redirect validation, opaque `sandbox` CSP isolation, UTF-8-safe `<head>` injection, and HTML escaping.

use crate::browser_import;
#[cfg(target_os = "windows")]
use crate::cef_runtime::{
    self, ActiveTabMeta, CefBrowserHandle, CefCallbackEvent, CefDownloadResolver, CefEventSink,
    CefRuntimeGuard,
};
use crate::extensions;
#[cfg(target_os = "windows")]
use crate::roaming_store::{
    canonical_tab_metadata_key, is_placeholder_tab_title, normalize_url_without_media_time,
};
use crate::roaming_store::{
    is_valid_language, is_valid_theme_id, is_valid_window_id, unix_now, BookmarkEntry,
    EncryptedAuthTokenRecord, SavedTabEntry, SavedTabGroup, TabHandoffPayload, WindowGeometry,
};
use crate::shell::SingularityBrowserShell;
use rand_core::{OsRng, RngCore};
#[cfg(target_os = "windows")]
use serde::Deserialize;
use serde::Serialize;
use sha2::{Digest, Sha256};
use singularity_core::{
    FilterDecision, HoverIntentSignal, NetworkResourceType, UBlockNetworkEngine,
};
use singularity_settings_registry::schema::{SettingCategory, SettingValue};
use singularity_vault::{
    generate_totp_code, Argon2idConfig, EncryptedSingularityVaultEnvelope, SingularityVault,
    TotpAlgorithm, VaultCredentialEntry, VaultPlaintextPayload,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};


pub(crate) mod favicon;
mod http;
mod local_media;
mod proxy;
mod routes;
#[cfg(target_os = "windows")]
mod win32_native;
#[cfg(target_os = "windows")]
pub(crate) use win32_native::boost_extension_processes;
#[cfg(target_os = "windows")]
mod windows_loop;
#[cfg(target_os = "windows")]
mod windows_state;
#[cfg(target_os = "windows")]
mod windows_tabs;
#[cfg(test)]
mod tests;

use favicon::*;
pub use http::{
    cef_zoom_to_pct, classify_external_protocol_url, classify_url_security,
    extract_protocol_request_origin, is_external_protocol_allowed_for_origin,
    is_nonempty_http_url_prefix, parse_http_url_authority, pct_to_cef_zoom,
    remember_external_protocol_for_origin, sanitize_suggested_filename, url_decode,
    validate_safe_save_output_path, ExternalProtocolVerdict,
};
pub(crate) use http::{require_post_json, HttpResponse, ParsedHttpRequest};
#[cfg(test)]
use http::read_http_request;
use http::{extract_origin_base, generate_unique_cred_id, parse_query_params, HttpThreadPool};
use local_media::*;
pub use proxy::{escape_html_str, find_ascii_case_insensitive};
use proxy::*;
pub(crate) use routes::normalize_safe_domain;
use routes::dispatch_http_request;
#[cfg(test)]
pub(crate) use routes::{handle_bookmarks_add, handle_bookmarks_delete};
#[cfg(target_os = "windows")]
use windows_loop::run_windows_frameless_browser;

const BRAND_LOGO_128_PNG: &[u8] = include_bytes!("../../assets/logo_128.png");
const MAX_CONCURRENT_CONNECTIONS: usize = 96;
const HTTP_WORKER_THREADS: usize = 32;
const SLOW_IO_WORKER_THREADS: usize = 16;
const MAX_SLOW_IO_QUEUE: usize = 64;
const MAX_KEEPALIVE_REQUESTS_PER_CONN: usize = 64;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_UNAUTH_HTTP_BODY_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 512 * 1024;
const MAX_BOOKMARK_IMPORT_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_HTTP_REQUEST_READ_DURATION: Duration = Duration::from_secs(5);
const MAX_WINDOW_SESSIONS: usize = 64;
const MAX_STATE_JSON_CACHE_ENTRIES: usize = 8;
const MAX_PROXY_REDIRECTS: usize = 5;
const MAX_PROXY_BODY_BYTES: usize = 5 * 1024 * 1024;
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
const MAX_LOCAL_IMAGE_BYTES: usize = 50 * 1024 * 1024;
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
const MAX_LOCAL_SVG_BYTES: usize = 8 * 1024 * 1024;
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
const MAX_LOCAL_MEDIA_ENTRIES: usize = 16;
#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
const MAX_LOCAL_MEDIA_TOTAL_BYTES: usize = 128 * 1024 * 1024;

static STATE_REVISION: AtomicU64 = AtomicU64::new(1);

fn bump_state_revision() -> u64 {
    STATE_REVISION.fetch_add(1, Ordering::AcqRel) + 1
}

fn random_hex<const N: usize>() -> String {
    let mut raw = [0u8; N];
    OsRng.fill_bytes(&mut raw);
    hex::encode(raw)
}

#[inline]
fn ct_eq_bytes(expected: &[u8], actual: &[u8]) -> bool {
    expected.len() == actual.len() && bool::from(expected.ct_eq(actual))
}

#[inline]
pub(super) fn lock_recover<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(target_os = "windows")]
const WINDOW_ICON_64_RGBA: &[u8] = include_bytes!("../../assets/icon_64.rgba");
#[cfg(target_os = "windows")]
const APPLE_BAR_LOGICAL_HEIGHT: f64 = 80.0;

type AdoptTabCallback = Arc<Mutex<Option<Box<dyn Fn(TabHandoffPayload) + Send + Sync>>>>;
type PrivateModeCallback = Arc<Mutex<Option<Box<dyn Fn(bool) + Send + Sync>>>>;

/// Cached verified master secret for performing Argon2id vault sealing outside `shell_mutex`.
/// Live credentials and passkeys are always snapshotted atomically from `shell.vault` under
/// `shell_mutex` (serialized via `vault_op_lock`) so passkeys enrolled via v3 routes are never
/// lost. Immediately cleared and zeroized on manual lock or auto-lock.
struct VaultSessionCache {
    master: Zeroizing<Vec<u8>>,
}

/// Progressive exponential backoff and temporary lockout protecting `/api/vault/unlock` against brute force.
#[derive(Default)]
struct VaultUnlockRateLimiter {
    consecutive_failures: u32,
    locked_until: Option<Instant>,
}

impl VaultUnlockRateLimiter {
    fn check_locked(&mut self) -> Option<u64> {
        if let Some(until) = self.locked_until {
            let now = Instant::now();
            if now < until {
                return Some(until.duration_since(now).as_secs().max(1));
            }
            self.locked_until = None;
        }
        None
    }

    fn record_failure(&mut self) -> u64 {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let delay_secs: u64 = if self.consecutive_failures < 3 {
            0
        } else if self.consecutive_failures >= 10 {
            300
        } else {
            let exp = self.consecutive_failures - 2;
            1u64.checked_shl(exp).unwrap_or(300).min(300)
        };
        if delay_secs > 0 {
            self.locked_until = Some(Instant::now() + Duration::from_secs(delay_secs));
        }
        delay_secs
    }

    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.locked_until = None;
    }
}

/// Per-window session state stored inside our single low-RAM Chromium (CEF) browser process so
/// multiple open Singularity windows each keep independent tabs, tab groups, active tab, and
/// screen geometry without spawning duplicate Chromium browser/GPU/network trees.
#[derive(Clone, Default)]
struct WindowTabSession {
    saved_tabs: Vec<SavedTabEntry>,
    saved_tab_groups: Vec<SavedTabGroup>,
    active_tab_index: usize,
    geometry: WindowGeometry,
    is_detached_handoff: bool,
    is_secondary_live_window: bool,
    restored_windows_count: usize,
}

#[derive(Clone)]
pub(super) struct CachedStateJson {
    pub(super) rev: u64,
    pub(super) sessions_rev: u64,
    pub(super) wid: Option<String>,
    pub(super) lite: bool,
    pub(super) vault_has_file: bool,
    pub(super) vault_locked: bool,
    pub(super) mullvad_pc_detected: bool,
    pub(super) mullvad_pc_path: Option<String>,
    pub(super) bytes: Arc<[u8]>,
}

#[derive(Clone)]
pub(super) struct ExtensionsQueryHint {
    pub(super) root: PathBuf,
    pub(super) lang: String,
}

#[derive(Clone)]
pub(crate) struct ServerConfig {
    allowed_hosts: Arc<[String; 2]>,
    allowed_origins: Arc<[String; 2]>,
    ipc_token: Arc<String>,
    session_cookie: Arc<String>,
    transfer_token: Arc<String>,
    bootstrap_nonce: Arc<String>,
    bootstrap_consumed: Arc<AtomicBool>,
    bootstrap_file_path: Arc<Mutex<Option<PathBuf>>>,
    extra_bootstrap_nonces: Arc<Mutex<VecDeque<String>>>,
    window_sessions: Arc<Mutex<HashMap<String, WindowTabSession>>>,
    window_sessions_rev: Arc<AtomicU64>,
    #[cfg_attr(debug_assertions, allow(dead_code))]
    rendered_html_template: Arc<String>,
    adopt_tab_tx: AdoptTabCallback,
    private_mode_tx: PrivateModeCallback,
    private_browsing_hint: Arc<AtomicBool>,
    root_dir_cache: Arc<OnceLock<PathBuf>>,
    kill_switch_cache: Arc<OnceLock<Arc<singularity_net_mullvad::AtomicSocketKillSwitch>>>,
    favicons_dir_cache: Arc<OnceLock<PathBuf>>,
    vault_file_path_cache: Arc<OnceLock<PathBuf>>,
    vault_has_file_cache: Arc<AtomicU8>,
    pub(crate) vault_op_lock: Arc<Mutex<()>>,
    vault_session_cache: Arc<Mutex<Option<VaultSessionCache>>>,
    vault_unlocked_hint: Arc<AtomicBool>,
    vault_last_activity_unix: Arc<AtomicU64>,
    vault_autolock_deadline_unix: Arc<AtomicU64>,
    vault_rate_limiter: Arc<Mutex<VaultUnlockRateLimiter>>,
    session_persist_lock: Arc<Mutex<()>>,
    /// Windows closed during this run: their late `save_tabs` calls are ignored.
    closed_window_sessions: Arc<Mutex<HashSet<String>>>,
    local_media_store: Arc<Mutex<LocalMediaStore>>,
    state_json_cache: Arc<Mutex<Vec<CachedStateJson>>>,
    ext_query_hint: Arc<Mutex<Option<ExtensionsQueryHint>>>,
}

impl ServerConfig {
    fn new(bind_port: u16) -> Self {
        let token = random_hex::<32>();
        let session_cookie = random_hex::<32>();
        let transfer_token = random_hex::<32>();
        let bootstrap_nonce = random_hex::<24>();
        let quoted_token = Zeroizing::new(format!("\"{}\"", token));
        let rendered_html_template = crate::ui_app::load_ui_shell_html()
            .replace("\"__SINGULARITY_IPC_TOKEN__\"", &quoted_token);
        let allowed_hosts = Arc::new([
            format!("127.0.0.1:{}", bind_port),
            format!("localhost:{}", bind_port),
        ]);
        let allowed_origins = Arc::new([
            format!("http://127.0.0.1:{}", bind_port),
            format!("http://localhost:{}", bind_port),
        ]);
        Self {
            allowed_hosts,
            allowed_origins,
            ipc_token: Arc::new(token),
            session_cookie: Arc::new(session_cookie),
            transfer_token: Arc::new(transfer_token),
            bootstrap_nonce: Arc::new(bootstrap_nonce),
            bootstrap_consumed: Arc::new(AtomicBool::new(false)),
            bootstrap_file_path: Arc::new(Mutex::new(None)),
            extra_bootstrap_nonces: Arc::new(Mutex::new(VecDeque::new())),
            window_sessions: Arc::new(Mutex::new(HashMap::new())),
            window_sessions_rev: Arc::new(AtomicU64::new(1)),
            rendered_html_template: Arc::new(rendered_html_template),
            adopt_tab_tx: Arc::new(Mutex::new(None)),
            private_mode_tx: Arc::new(Mutex::new(None)),
            private_browsing_hint: Arc::new(AtomicBool::new(false)),
            root_dir_cache: Arc::new(OnceLock::new()),
            kill_switch_cache: Arc::new(OnceLock::new()),
            favicons_dir_cache: Arc::new(OnceLock::new()),
            vault_file_path_cache: Arc::new(OnceLock::new()),
            vault_has_file_cache: Arc::new(AtomicU8::new(0)),
            vault_op_lock: Arc::new(Mutex::new(())),
            vault_session_cache: Arc::new(Mutex::new(None)),
            vault_unlocked_hint: Arc::new(AtomicBool::new(false)),
            vault_last_activity_unix: Arc::new(AtomicU64::new(0)),
            vault_autolock_deadline_unix: Arc::new(AtomicU64::new(0)),
            vault_rate_limiter: Arc::new(Mutex::new(VaultUnlockRateLimiter::default())),
            session_persist_lock: Arc::new(Mutex::new(())),
            closed_window_sessions: Arc::default(),
            local_media_store: Arc::new(Mutex::new(LocalMediaStore::default())),
            state_json_cache: Arc::new(Mutex::new(Vec::new())),
            ext_query_hint: Arc::new(Mutex::new(None)),
        }
    }

    fn set_bootstrap_file_path(&self, path: PathBuf) {
        *lock_recover(&self.bootstrap_file_path) = Some(path);
    }

    fn cleanup_bootstrap_file(&self) {
        let path = lock_recover(&self.bootstrap_file_path).take();
        if let Some(p) = path {
            let _ = std::fs::remove_file(p);
        }
    }

    fn clear_vault_session_cache(&self) {
        *lock_recover(&self.vault_session_cache) = None;
    }

    pub(super) fn set_vault_has_file_cache(&self, has_file: bool) {
        self.vault_has_file_cache
            .store(if has_file { 2 } else { 1 }, Ordering::Release);
    }

    pub(super) fn cached_vault_has_file(&self) -> Option<bool> {
        match self.vault_has_file_cache.load(Ordering::Acquire) {
            1 => Some(false),
            2 => Some(true),
            _ => None,
        }
    }

    pub(super) fn resolve_vault_has_file(&self, vault_path: &Path) -> bool {
        if let Some(cached) = self.cached_vault_has_file() {
            return cached;
        }
        let exists = vault_path.is_file();
        self.set_vault_has_file_cache(exists);
        exists
    }

    pub(super) fn cached_root_dir(&self, shell_mutex: &Arc<Mutex<SingularityBrowserShell>>) -> PathBuf {
        if let Some(dir) = self.root_dir_cache.get() {
            return dir.clone();
        }
        let dir = lock_recover(shell_mutex).roaming.root_dir().to_path_buf();
        let _ = self.root_dir_cache.set(dir.clone());
        dir
    }

    pub(super) fn cached_kill_switch(
        &self,
        shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    ) -> Arc<singularity_net_mullvad::AtomicSocketKillSwitch> {
        if let Some(ks) = self.kill_switch_cache.get() {
            return Arc::clone(ks);
        }
        let ks = Arc::clone(lock_recover(shell_mutex).core.mullvad_vpn.kill_switch());
        let _ = self.kill_switch_cache.set(Arc::clone(&ks));
        ks
    }

    pub(super) fn set_private_browsing_hint(&self, active: bool) {
        self.private_browsing_hint.store(active, Ordering::Release);
    }

    /// Centralized private-mode setter: updates `shell.private_browsing_active` and the lock-free
    /// atomic hint while the caller holds exclusive `&mut SingularityBrowserShell` access so no
    /// writer can leave the hint stale across lock release.
    pub(super) fn set_private_browsing_active(
        &self,
        shell: &mut SingularityBrowserShell,
        active: bool,
    ) {
        shell.private_browsing_active = active;
        self.set_private_browsing_hint(active);
    }

    pub(super) fn is_private_browsing_hint(&self) -> bool {
        self.private_browsing_hint.load(Ordering::Acquire)
    }

    fn set_vault_unlocked_hint(&self, unlocked: bool) {
        self.vault_unlocked_hint.store(unlocked, Ordering::Release);
    }

    fn is_vault_unlocked_hint(&self) -> bool {
        self.vault_unlocked_hint.load(Ordering::Acquire)
    }

    pub(super) fn vault_autolock_deadline_unix(&self) -> u64 {
        self.vault_autolock_deadline_unix.load(Ordering::Acquire)
    }

    pub(super) fn note_vault_activity(&self, timeout_secs: u64) {
        let now = unix_now();
        self.vault_last_activity_unix.store(now, Ordering::Release);
        let deadline = if timeout_secs == 0 {
            u64::MAX
        } else {
            now.saturating_add(timeout_secs)
        };
        self.vault_autolock_deadline_unix
            .store(deadline, Ordering::Release);
    }

    pub(super) fn note_vault_activity_and_unlock(&self, shell: &SingularityBrowserShell) {
        self.note_vault_activity(shell.vault_auto_lock_secs);
        self.set_vault_unlocked_hint(true);
    }

    pub(super) fn mark_vault_locked(&self) {
        self.vault_last_activity_unix.store(0, Ordering::Release);
        self.vault_autolock_deadline_unix.store(0, Ordering::Release);
        self.set_vault_unlocked_hint(false);
    }

    pub(super) fn sync_vault_hints_from_shell(&self, shell: &SingularityBrowserShell) {
        self.set_private_browsing_hint(shell.private_browsing_active);
        if shell.vault.is_locked() {
            self.mark_vault_locked();
        } else {
            let timeout = shell.vault_auto_lock_secs;
            let deadline = if timeout == 0 {
                u64::MAX
            } else {
                let last = self.vault_last_activity_unix.load(Ordering::Acquire);
                if last == 0 {
                    0
                } else {
                    last.saturating_add(timeout)
                }
            };
            self.vault_autolock_deadline_unix
                .store(deadline, Ordering::Release);
            self.set_vault_unlocked_hint(true);
        }
    }

    pub(super) fn window_sessions_rev(&self) -> u64 {
        self.window_sessions_rev.load(Ordering::Acquire)
    }

    pub(super) fn bump_window_sessions_rev(&self) -> u64 {
        self.window_sessions_rev.fetch_add(1, Ordering::AcqRel) + 1
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn get_cached_state_json(
        &self,
        rev: u64,
        sessions_rev: u64,
        wid: Option<&str>,
        lite: bool,
        vault_has_file: bool,
        vault_locked: bool,
        mullvad_pc_detected: bool,
        mullvad_pc_path: Option<&str>,
    ) -> Option<Arc<[u8]>> {
        let guard = lock_recover(&self.state_json_cache);
        guard
            .iter()
            .find(|e| {
                e.rev == rev
                    && e.sessions_rev == sessions_rev
                    && e.wid.as_deref() == wid
                    && e.lite == lite
                    && e.vault_has_file == vault_has_file
                    && e.vault_locked == vault_locked
                    && e.mullvad_pc_detected == mullvad_pc_detected
                    && e.mullvad_pc_path.as_deref() == mullvad_pc_path
            })
            .map(|e| Arc::clone(&e.bytes))
    }

    pub(super) fn put_cached_state_json(&self, entry: CachedStateJson) {
        let mut guard = lock_recover(&self.state_json_cache);
        guard.retain(|e| {
            e.rev == entry.rev
                && e.sessions_rev == entry.sessions_rev
                && (e.wid != entry.wid || e.lite != entry.lite)
        });
        if guard.len() >= MAX_STATE_JSON_CACHE_ENTRIES {
            guard.remove(0);
        }
        guard.push(entry);
    }

    pub(crate) fn cached_vault_master(&self) -> Option<Zeroizing<Vec<u8>>> {
        lock_recover(&self.vault_session_cache)
            .as_ref()
            .map(|c| Zeroizing::new(c.master.as_slice().to_vec()))
    }

    fn render_index_html_with_nonce(&self, csp_nonce: &str) -> Vec<u8> {
        #[cfg(debug_assertions)]
        {
            let quoted_token = Zeroizing::new(format!("\"{}\"", self.ipc_token));
            let raw = crate::ui_app::load_ui_shell_html();
            let with_tok = raw.replace("\"__SINGULARITY_IPC_TOKEN__\"", &quoted_token);
            inject_csp_nonce(&with_tok, csp_nonce).into_bytes()
        }
        #[cfg(not(debug_assertions))]
        {
            inject_csp_nonce(&self.rendered_html_template, csp_nonce).into_bytes()
        }
    }

    fn render_popover_html_with_nonce(&self, csp_nonce: &str) -> Vec<u8> {
        let quoted_token = Zeroizing::new(format!("\"{}\"", self.ipc_token));
        let raw = crate::ui_app::load_ui_popover_html();
        let with_tok = raw.replace("\"__SINGULARITY_IPC_TOKEN__\"", &quoted_token);
        inject_csp_nonce(&with_tok, csp_nonce).into_bytes()
    }

    #[cfg(target_os = "windows")]
    fn mint_bootstrap_nonce(&self) -> String {
        let fresh = random_hex::<24>();
        let mut guard = lock_recover(&self.extra_bootstrap_nonces);
        while guard.len() >= 64 {
            guard.pop_front();
        }
        guard.push_back(fresh.clone());
        fresh
    }

    #[cfg(target_os = "windows")]
    fn set_adopt_tab_handler<F>(&self, handler: F)
    where
        F: Fn(TabHandoffPayload) + Send + Sync + 'static,
    {
        *lock_recover(&self.adopt_tab_tx) = Some(Box::new(handler));
    }

    #[cfg(any(target_os = "windows", test))]
    fn mark_window_session_closed(&self, window_id: &str) {
        lock_recover(&self.closed_window_sessions).insert(window_id.to_string());
    }

    fn is_window_session_closed(&self, window_id: &str) -> bool {
        lock_recover(&self.closed_window_sessions).contains(window_id)
    }

    fn dispatch_adopt_tab(&self, payload: TabHandoffPayload) -> bool {
        let guard = lock_recover(&self.adopt_tab_tx);
        if let Some(ref f) = *guard {
            f(payload);
            return true;
        }
        false
    }

    #[cfg(target_os = "windows")]
    fn set_private_mode_handler<F>(&self, handler: F)
    where
        F: Fn(bool) + Send + Sync + 'static,
    {
        *lock_recover(&self.private_mode_tx) = Some(Box::new(handler));
    }

    fn dispatch_private_mode(&self, enabled: bool) {
        self.set_private_browsing_hint(enabled);
        let guard = lock_recover(&self.private_mode_tx);
        if let Some(ref f) = *guard {
            f(enabled);
        }
    }

    fn consume_bootstrap_nonce(&self, provided: Option<&str>) -> bool {
        let Some(nonce) = provided else {
            return false;
        };
        let actual = nonce.trim().as_bytes();
        if ct_eq_bytes(self.bootstrap_nonce.as_bytes(), actual) {
            let ok = !self.bootstrap_consumed.swap(true, Ordering::AcqRel);
            if ok {
                self.cleanup_bootstrap_file();
            }
            return ok;
        }
        let matched_extra = {
            let mut guard = lock_recover(&self.extra_bootstrap_nonces);
            let mut matched_idx: Option<usize> = None;
            for (idx, candidate) in guard.iter().enumerate() {
                if ct_eq_bytes(candidate.as_bytes(), actual) {
                    matched_idx = Some(idx);
                }
            }
            if let Some(idx) = matched_idx {
                guard.remove(idx).is_some()
            } else {
                false
            }
        };
        if matched_extra {
            self.cleanup_bootstrap_file();
            return true;
        }
        false
    }

    fn is_valid_host(&self, host_header: &str) -> bool {
        let h = host_header.trim();
        h.eq_ignore_ascii_case(&self.allowed_hosts[0])
            || h.eq_ignore_ascii_case(&self.allowed_hosts[1])
    }

    fn is_valid_origin(&self, origin_header: &str) -> bool {
        let o = origin_header.trim();
        o.eq_ignore_ascii_case(&self.allowed_origins[0])
            || o.eq_ignore_ascii_case(&self.allowed_origins[1])
    }

    fn verify_token(&self, provided: Option<&str>) -> bool {
        provided.is_some_and(|tok| ct_eq_bytes(self.ipc_token.as_bytes(), tok.trim().as_bytes()))
    }

    fn verify_session_cookie(&self, cookie_header: Option<&str>) -> bool {
        let Some(raw) = cookie_header else {
            return false;
        };
        let expected = self.session_cookie.as_bytes();
        raw.split(';').any(|part| {
            part.split_once('=')
                .is_some_and(|(k, v)| k.trim() == "singularity_sid" && ct_eq_bytes(expected, v.trim().as_bytes()))
        })
    }

    fn verify_token_or_session_cookie(&self, req: &ParsedHttpRequest) -> bool {
        self.verify_token(req.headers.get("x-singularity-token").map(String::as_str))
            || self.verify_session_cookie(req.headers.get("cookie").map(String::as_str))
    }

    fn verify_transfer_token(&self, provided: Option<&str>) -> bool {
        provided.is_some_and(|tok| ct_eq_bytes(self.transfer_token.as_bytes(), tok.trim().as_bytes()))
    }
}

/// Configuration for `--smoke-test-cef` end-to-end Windows Pure Chromium verification.
#[derive(Debug, Clone)]
pub struct CefSmokeTestOptions {
    pub log_path: std::path::PathBuf,
    pub cef_log_path: std::path::PathBuf,
    pub profile_dir: std::path::PathBuf,
    pub timeout_secs: u64,
}

/// Boots the Singularity Rust IPC server on an ephemeral loopback port and opens the desktop shell.
pub fn run_interactive_browser_app(shell: SingularityBrowserShell) -> Result<(), String> {
    run_interactive_browser_app_with_smoke(shell, None)
}

/// Boots a headless Singularity Rust HTTP/1.1 IPC server on an ephemeral loopback port without
/// launching a GUI window or OS event loop, returning `(bind_port, bootstrap_nonce)`.
pub fn spawn_headless_ipc_server(shell: SingularityBrowserShell) -> Result<(u16, String), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed to bind local IPC server: {}", e))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let cfg = ServerConfig::new(port);
    let initial_private = shell.private_browsing_active;
    cfg.set_private_browsing_hint(initial_private);
    let _ = cfg.root_dir_cache.set(shell.roaming.root_dir().to_path_buf());
    let _ = cfg
        .kill_switch_cache
        .set(Arc::clone(shell.core.mullvad_vpn.kill_switch()));
    let _ = cfg.favicons_dir_cache.set(shell.roaming.favicons_dir());
    let vault_path = shell.roaming.vault_file_path();
    cfg.set_vault_has_file_cache(vault_path.is_file());
    let _ = cfg.vault_file_path_cache.set(vault_path);
    cfg.sync_vault_hints_from_shell(&shell);
    let bootstrap_nonce = (*cfg.bootstrap_nonce).clone();
    let shared_shell = Arc::new(Mutex::new(shell));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let pool = HttpThreadPool::new(
        HTTP_WORKER_THREADS,
        Arc::clone(&shared_shell),
        cfg,
        Arc::clone(&active_conns),
    );
    std::thread::Builder::new()
        .name("singularity-headless-http".into())
        .spawn(move || {
            for stream in listener.incoming().flatten() {
                pool.submit(stream, &active_conns);
            }
        })
        .map_err(|e| format!("Failed spawning headless HTTP accept thread: {}", e))?;
    Ok((port, bootstrap_nonce))
}

/// Boots the Singularity Rust IPC server and optional real-window CEF smoke-test verifier.
pub fn run_interactive_browser_app_with_smoke(
    shell: SingularityBrowserShell,
    smoke: Option<CefSmokeTestOptions>,
) -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed to bind local IPC server: {}", e))?;

    let local_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let cfg = ServerConfig::new(local_addr.port());
    let initial_private = shell.private_browsing_active
        || (smoke.is_none()
            && std::env::args()
                .skip(1)
                .take_while(|a| a != "--")
                .any(|a| a == "--private" || a == "--incognito"));
    cfg.set_private_browsing_hint(initial_private);
    let _ = cfg.root_dir_cache.set(shell.roaming.root_dir().to_path_buf());
    let _ = cfg
        .kill_switch_cache
        .set(Arc::clone(shell.core.mullvad_vpn.kill_switch()));
    let _ = cfg.favicons_dir_cache.set(shell.roaming.favicons_dir());
    let vault_path = shell.roaming.vault_file_path();
    cfg.set_vault_has_file_cache(vault_path.is_file());
    let _ = cfg.vault_file_path_cache.set(vault_path);
    cfg.sync_vault_hints_from_shell(&shell);
    if initial_private {
        cfg.set_private_browsing_hint(true);
    }
    let shared_shell = Arc::new(Mutex::new(shell));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let pool = HttpThreadPool::new(
        HTTP_WORKER_THREADS,
        Arc::clone(&shared_shell),
        cfg.clone(),
        Arc::clone(&active_conns),
    );

    // Lightweight background watchdog: enforces vault auto-lock in RAM every 15s even with zero HTTP traffic.
    // Lock-free fast-path: skip acquiring `shared_shell` completely when the vault is already locked
    // or has no finite auto-lock deadline (zero background mutex contention or wakeups at idle).
    {
        let guard_shell = Arc::clone(&shared_shell);
        let guard_cfg = cfg.clone();
        let _ = std::thread::Builder::new()
            .name("singularity-vault-autolock".into())
            .stack_size(512 * 1024)
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(15));
                let deadline = guard_cfg.vault_autolock_deadline_unix();
                if deadline == 0 || deadline == u64::MAX || !guard_cfg.is_vault_unlocked_hint() {
                    continue;
                }
                if unix_now() < deadline {
                    continue;
                }
                let mut shell = lock_recover(&guard_shell);
                enforce_vault_auto_lock_and_sync(&mut shell, &guard_cfg);
            });
    }

    #[cfg(target_os = "windows")]
    {
        let accept_conns = Arc::clone(&active_conns);
        std::thread::Builder::new()
            .name("singularity-http-accept".into())
            .spawn(move || {
                for stream in listener.incoming().flatten() {
                    pool.submit(stream, &accept_conns);
                }
            })
            .map_err(|e| format!("Failed spawning HTTP accept thread: {}", e))?;

        let is_smoke = smoke.is_some();
        if let Err(err) = run_windows_frameless_browser(
            local_addr.port(),
            &cfg,
            Arc::clone(&shared_shell),
            smoke,
        ) {
            eprintln!("Singularity Chromium CEF error: {}", err);
            if is_smoke {
                return Err(err);
            }
            if let Some(mut child) = launch_bootstrap_chromium_window(local_addr.port(), &cfg) {
                let _ = child.wait();
                return Ok(());
            }
            return Err(format!(
                "{} (fallback browser could not be tracked; refusing to leave idle IPC server running)",
                err
            ));
        }
        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = smoke;
        let _ = launch_bootstrap_chromium_window(local_addr.port(), &cfg);
        for stream in listener.incoming().flatten() {
            pool.submit(stream, &active_conns);
        }
        Ok(())
    }
}


/// Returns `true` if the filename stem (before the first `.`) matches a reserved Windows DOS device name.
pub(super) fn is_windows_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim();
    let b = stem.as_bytes();
    if b.len() < 3 || b.len() > 4 || !stem.is_ascii() {
        return false;
    }
    let mut upper_buf = [0u8; 4];
    for (dst, &src) in upper_buf.iter_mut().zip(b.iter()) {
        *dst = src.to_ascii_uppercase();
    }
    let upper = std::str::from_utf8(&upper_buf[..b.len()]).unwrap_or("");
    matches!(
        upper,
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

/// Resolves the user's configured OS Downloads directory (Windows Known Folder / `$HOME/Downloads`).
/// Cached in a `OnceLock` so hot routes like `/api/state` avoid repeated COM + `create_dir_all` calls.
pub(crate) fn resolve_downloads_dir() -> PathBuf {
    static DOWNLOADS_DIR_CACHE: OnceLock<PathBuf> = OnceLock::new();
    DOWNLOADS_DIR_CACHE
        .get_or_init(|| {
            #[cfg(target_os = "windows")]
            {
                #[repr(C)]
                struct Guid {
                    data1: u32,
                    data2: u16,
                    data3: u16,
                    data4: [u8; 8],
                }
                const FOLDERID_DOWNLOADS: Guid = Guid {
                    data1: 0x374D_E290,
                    data2: 0x123F,
                    data3: 0x4565,
                    data4: [0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46, 0x7B],
                };
                #[link(name = "shell32")]
                extern "system" {
                    fn SHGetKnownFolderPath(
                        rfid: *const Guid,
                        dw_flags: u32,
                        h_token: *mut core::ffi::c_void,
                        ppsz_path: *mut *mut u16,
                    ) -> i32;
                }
                #[link(name = "ole32")]
                extern "system" {
                    fn CoTaskMemFree(pv: *mut core::ffi::c_void);
                }
                unsafe {
                    let mut ptr: *mut u16 = core::ptr::null_mut();
                    let hr = SHGetKnownFolderPath(
                        &FOLDERID_DOWNLOADS,
                        0,
                        core::ptr::null_mut(),
                        &mut ptr,
                    );
                    if !ptr.is_null() {
                        let s = if hr == 0 {
                            let mut len = 0usize;
                            while *ptr.add(len) != 0 && len < 4096 {
                                len += 1;
                            }
                            let slice = core::slice::from_raw_parts(ptr, len);
                            Some(String::from_utf16_lossy(slice))
                        } else {
                            None
                        };
                        CoTaskMemFree(ptr as *mut core::ffi::c_void);
                        if let Some(s) = s {
                            if !s.trim().is_empty() {
                                let p = PathBuf::from(s.trim());
                                let _ = std::fs::create_dir_all(&p);
                                return p;
                            }
                        }
                    }
                }
                let fallback = std::env::var("USERPROFILE")
                    .map(|u| PathBuf::from(u).join("Downloads"))
                    .unwrap_or_else(|_| std::env::temp_dir());
                let _ = std::fs::create_dir_all(&fallback);
                fallback
            }
            #[cfg(not(target_os = "windows"))]
            {
                let fallback = std::env::var("XDG_DOWNLOAD_DIR")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
                    .or_else(|| {
                        std::env::var("HOME")
                            .ok()
                            .map(|h| PathBuf::from(h).join("Downloads"))
                    })
                    .unwrap_or_else(std::env::temp_dir);
                let _ = std::fs::create_dir_all(&fallback);
                fallback
            }
        })
        .clone()
}

#[derive(Clone, Copy)]
pub(super) enum LocalPathTarget {
    /// Target path must exist; every ancestor (including target) is verified symlink/reparse-free, then canonicalized.
    ExistingAny,
    /// Target directory may not exist yet; existing ancestors must be symlink/reparse-free (and target if existing must be a dir), creates if needed, then canonicalizes.
    DirCreateIfMissing,
    /// Target file may not exist yet; parent and all its ancestors must exist, be directories, and be symlink/reparse-free; target if existing must not be a symlink/reparse/dir; returns `canon(parent).join(file_name)`.
    #[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
    OutputFile,
}

#[derive(Clone, Copy)]
pub(super) struct LocalPathPolicy {
    pub(super) trim_whitespace: bool,
    pub(super) strip_quotes: bool,
    pub(super) reject_win_wildcards: bool,
    pub(super) check_file_uri_host: bool,
    pub(super) target: LocalPathTarget,
}

pub(super) fn is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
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

#[inline]
fn is_canonical_unc_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"\\\\?\\UNC\\"))
}

/// Shared cross-platform local filesystem path validator rejecting control characters, UNC shares,
/// Windows device namespaces (`\\?\`, `\\.\`), relative/`..` traversal, non-disk prefixes,
/// Alternate Data Streams (`:`), symlinks, Windows reparse points, and canonicalized UNC targets.
pub(super) fn validate_safe_local_path(
    raw: &str,
    policy: LocalPathPolicy,
) -> Result<PathBuf, &'static str> {
    let trimmed = if policy.strip_quotes {
        raw.trim().trim_matches(|c| c == '"' || c == '\'').trim()
    } else if policy.trim_whitespace {
        raw.trim()
    } else {
        raw
    };
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed.bytes().any(|b| {
            b <= 0x1f
                || b == 0x7f
                || (policy.reject_win_wildcards
                    && matches!(b, b'"' | b'*' | b'?' | b'<' | b'>' | b'|'))
        })
        || trimmed.starts_with("\\\\")
        || trimmed.starts_with("//")
    {
        return Err("Invalid or disallowed local path.");
    }
    if policy.check_file_uri_host {
        let tb = trimmed.as_bytes();
        if tb.get(..7).is_some_and(|p| p.eq_ignore_ascii_case(b"file://"))
            && (!tb.get(..8).is_some_and(|p| p.eq_ignore_ascii_case(b"file:///"))
                || tb.get(..9).is_some_and(|p| p.eq_ignore_ascii_case(b"file:////"))
                || tb.get(8) == Some(&b'\\'))
        {
            return Err("Remote file:// hosts are not permitted.");
        }
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return Err("Path traversal is not permitted.");
    }
    let candidate = Path::new(trimmed);
    if !candidate.is_absolute() {
        return Err("Path must be an absolute local path.");
    }
    for comp in candidate.components() {
        match comp {
            std::path::Component::ParentDir => return Err("Path traversal is not permitted."),
            std::path::Component::Prefix(pref) => {
                if !matches!(pref.kind(), std::path::Prefix::Disk(_)) {
                    return Err("Only local drive paths are permitted.");
                }
            }
            std::path::Component::Normal(seg) if seg.to_string_lossy().contains(':') => {
                return Err("Alternate data streams are not permitted.");
            }
            _ => {}
        }
    }

    match policy.target {
        LocalPathTarget::ExistingAny => {
            for anc in candidate.ancestors() {
                if anc.as_os_str().is_empty() || anc.parent().is_none() {
                    break;
                }
                let meta = std::fs::symlink_metadata(anc).map_err(|_| "Local path not found.")?;
                if is_symlink_or_reparse_point(&meta) {
                    return Err("Symbolic links and reparse points are not permitted.");
                }
            }
            let canon =
                std::fs::canonicalize(candidate).map_err(|_| "Unable to resolve local path.")?;
            if is_canonical_unc_path(&canon) {
                return Err("UNC network paths are not permitted.");
            }
            Ok(canon)
        }
        LocalPathTarget::DirCreateIfMissing => {
            for anc in candidate.ancestors() {
                if anc.as_os_str().is_empty() || anc.parent().is_none() {
                    break;
                }
                if let Ok(meta) = std::fs::symlink_metadata(anc) {
                    if is_symlink_or_reparse_point(&meta) {
                        return Err("Symbolic links and reparse points are not permitted.");
                    }
                    if !meta.is_dir() {
                        return Err("Target path exists and is not a directory.");
                    }
                }
            }
            if !candidate.exists() {
                std::fs::create_dir_all(candidate)
                    .map_err(|_| "Unable to create target directory.")?;
            }
            let canon = std::fs::canonicalize(candidate)
                .map_err(|_| "Unable to resolve target directory.")?;
            if is_canonical_unc_path(&canon) {
                return Err("UNC network paths are not permitted.");
            }
            Ok(canon)
        }
        LocalPathTarget::OutputFile => {
            let file_name = candidate
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty())
                .ok_or("Missing output filename.")?;
            let parent = candidate
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or("Missing parent directory.")?;
            for anc in parent.ancestors() {
                if anc.as_os_str().is_empty() || anc.parent().is_none() {
                    break;
                }
                let ameta =
                    std::fs::symlink_metadata(anc).map_err(|_| "Parent directory not found.")?;
                if is_symlink_or_reparse_point(&ameta) || !ameta.is_dir() {
                    return Err("Parent directory is invalid or a symbolic link.");
                }
            }
            let canon_parent = std::fs::canonicalize(parent)
                .map_err(|_| "Unable to resolve parent directory.")?;
            if is_canonical_unc_path(&canon_parent) {
                return Err("UNC network paths are not permitted.");
            }
            let canon_str = canon_parent.to_string_lossy();
            let normalized_parent = if let Some(rest) = canon_str.strip_prefix("\\\\?\\") {
                let rb = rest.as_bytes();
                if rb.len() >= 2 && rb[0].is_ascii_alphabetic() && rb[1] == b':' {
                    PathBuf::from(rest)
                } else {
                    return Err("Only local drive paths are permitted.");
                }
            } else {
                canon_parent
            };
            let final_path = normalized_parent.join(file_name);
            if let Ok(meta) = std::fs::symlink_metadata(&final_path) {
                if is_symlink_or_reparse_point(&meta) || meta.is_dir() {
                    return Err("Target file is a symbolic link or directory.");
                }
            }
            Ok(final_path)
        }
    }
}

/// Atomically writes `bytes` to `target` using an exclusive random temporary file (`0o600` on Unix)
/// + `sync_all` + rename, allowing off-lock session & checkpoint persistence without holding `shell_mutex`.
pub(super) use crate::common::atomic_write_file_safe;

/// Validates a PDF output path supplied by `UiIpcCmd::PrintPage`, delegating to the shared
/// cross-platform `validate_safe_save_output_path` helper.
#[cfg(any(target_os = "windows", test))]
fn validate_safe_pdf_output_path(raw: &str) -> Option<PathBuf> {
    validate_safe_save_output_path(raw, &["pdf"]).ok()
}

/// Fail-closed check for global Mullvad Kill-Switch / Emergency Lockdown state.
#[cfg(target_os = "windows")]
fn check_killswitch_global_block(
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> Option<String> {
    let Ok(shell) = shell_mutex.lock() else {
        return Some("Navigation blocked: security policy state unavailable.".to_string());
    };
    let ks = shell.core.mullvad_vpn.kill_switch();
    if ks.is_emergency_lockdown() {
        return Some("Navigation blocked: Emergency Lockdown is active.".to_string());
    }
    if ks.is_strict_enabled() && !ks.is_tunnel_established() {
        return Some(
            "Navigation blocked: Mullvad strict kill-switch active with no tunnel.".to_string(),
        );
    }
    None
}

/// Lock-free navigation & subresource policy gate using a pre-cloned `AtomicSocketKillSwitch`
/// and the `RwLock`-mirrored `adblock_cache::evaluate_request` with the real `NetworkResourceType`.
/// Never acquires `shell_mutex` in steady state (safe on the WebView2 STA/UI thread).
pub(crate) fn check_navigation_policy_lockfree(
    raw_url: &str,
    first_party_host: Option<&str>,
    resource_type: NetworkResourceType,
    kill_switch: &singularity_net_mullvad::AtomicSocketKillSwitch,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> Result<String, String> {
    let trimmed = raw_url.trim();
    if crate::common::starts_with_ignore_ascii_case(trimmed, "file:///")
        && crate::default_browser::is_authorized_local_file_document_url(trimmed)
    {
        return Ok(trimmed.to_string());
    }
    let scrubbed_url = UBlockNetworkEngine::scrub_tracking_query_params(raw_url);
    let (host, _port) =
        parse_http_url_authority(&scrubbed_url).map_err(|reason| reason.to_string())?;
    if let Err(ks_err) = kill_switch.authorize_outbound_packet(&host) {
        return Err(ks_err.to_string());
    }
    let fp_host = first_party_host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(host.as_str());
    let decision = crate::adblock_cache::evaluate_request(
        shell_mutex,
        &scrubbed_url,
        &host,
        fp_host,
        resource_type,
    );
    match decision {
        FilterDecision::Allow | FilterDecision::AllowByExceptionRule(_) => Ok(scrubbed_url),
        FilterDecision::BlockedByDomainRule(rule) | FilterDecision::BlockedByPatternRule(rule) => {
            Err(format!(
                "Ad/tracker domain blocked by Singularity Shield ({})",
                rule
            ))
        }
        FilterDecision::BlockedBeaconOrPing => {
            Err("Tracking beacon/ping blocked by Singularity Shield".to_string())
        }
    }
}

/// Server-side fail-closed navigation gate enforcing URL syntax, Mullvad Kill-Switch,
/// Emergency Lockdown, and Singularity Shield ad/tracker filtering. Returns the scrubbed URL.
#[cfg(target_os = "windows")]
fn check_navigation_policy(
    raw_url: &str,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> Result<String, String> {
    let kill_switch = {
        let shell = shell_mutex
            .lock()
            .map_err(|_| "Navigation blocked: security policy state unavailable.".to_string())?;
        Arc::clone(shell.core.mullvad_vpn.kill_switch())
    };
    check_navigation_policy_lockfree(
        raw_url,
        None,
        NetworkResourceType::MainFrameDocument,
        &kill_switch,
        shell_mutex,
    )
}

pub(super) fn check_navigation_policy_with_cfg(
    raw_url: &str,
    cfg: &ServerConfig,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> Result<String, String> {
    let kill_switch = cfg.cached_kill_switch(shell_mutex);
    check_navigation_policy_lockfree(
        raw_url,
        None,
        NetworkResourceType::MainFrameDocument,
        &kill_switch,
        shell_mutex,
    )
}

/// Evaluates smart [`singularity_core::DownloadRoutingRule`] rules (matching category, file
/// extension glob, and source domain glob) before falling back to `base_dir`.
/// Safely validates target subdirectories against traversal, UNC shares, ADS, and symlinks.
pub fn resolve_download_routing_target(
    base_dir: &Path,
    rules: &[singularity_core::DownloadRoutingRule],
    suggested: &str,
    uri: &str,
) -> (PathBuf, String) {
    if rules.is_empty() {
        return (base_dir.to_path_buf(), suggested.to_string());
    }

    let raw_name = if !suggested.trim().is_empty() {
        suggested.trim().to_string()
    } else {
        uri.split(['?', '#'])
            .next()
            .and_then(|base| base.rsplit('/').next())
            .filter(|s| !s.trim().is_empty())
            .map(url_decode)
            .unwrap_or_else(|| "download.bin".to_string())
    };
    let safe_name = singularity_core::sanitize_filename_component(&raw_name);
    let category = singularity_core::classify_category(&safe_name, None);
    let (_, ext_with_dot) = singularity_core::split_compound_filename(&safe_name);
    let ext = ext_with_dot.trim_start_matches('.');
    let source_host = parse_http_url_authority(uri)
        .map(|(h, _)| h)
        .unwrap_or_default();

    let Some(rule) = rules
        .iter()
        .find(|r| r.matches(category, ext, &source_host))
    else {
        return (base_dir.to_path_buf(), suggested.to_string());
    };

    let target_trimmed = rule.target_dir.trim();
    let mut routed_dir = base_dir.to_path_buf();
    if !target_trimmed.is_empty()
        && !target_trimmed.chars().any(|c| c.is_control() || c == '"')
        && !target_trimmed.starts_with("\\\\")
        && !target_trimmed.starts_with("//")
        && !target_trimmed.split(['/', '\\']).any(|seg| seg.trim() == "..")
    {
        let raw_target = Path::new(target_trimmed);
        let candidate = if raw_target.is_relative() {
            // Reject drive-relative (`C:foo`) or colon/ADS segments before joining onto `base_dir`.
            if target_trimmed.contains(':') {
                PathBuf::new()
            } else {
                base_dir.join(raw_target)
            }
        } else if raw_target.starts_with(base_dir) || raw_target.is_dir() {
            raw_target.to_path_buf()
        } else {
            PathBuf::new()
        };

        if !candidate.as_os_str().is_empty()
            && singularity_core::is_safe_download_destination_path(&candidate.to_string_lossy())
        {
            let cand_lossy = candidate.to_string_lossy();
            let normalized_cand = cand_lossy
                .strip_prefix(r"\\?\")
                .filter(|rest| {
                    let b = rest.as_bytes();
                    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
                })
                .unwrap_or(&cand_lossy);
            let policy = LocalPathPolicy {
                trim_whitespace: true,
                strip_quotes: false,
                reject_win_wildcards: true,
                check_file_uri_host: false,
                target: LocalPathTarget::DirCreateIfMissing,
            };
            if let Ok(canon) = validate_safe_local_path(normalized_cand, policy) {
                let within_base_ok = if raw_target.is_relative() {
                    std::fs::canonicalize(base_dir)
                        .ok()
                        .is_some_and(|canon_base| canon.starts_with(&canon_base))
                } else {
                    true
                };
                if within_base_ok && canon.is_dir() {
                    let stripped = canon
                        .to_string_lossy()
                        .strip_prefix(r"\\?\")
                        .filter(|rest| {
                            let b = rest.as_bytes();
                            b.len() >= 3
                                && b[0].is_ascii_alphabetic()
                                && b[1] == b':'
                                && b[2] == b'\\'
                        })
                        .map(PathBuf::from);
                    routed_dir = stripped.unwrap_or(canon);
                }
            }
        }
    }

    let mut effective_suggested = suggested.to_string();
    if let Some(ref tpl) = rule.filename_template {
        let trimmed_tpl = tpl.trim();
        if !trimmed_tpl.is_empty() {
            let secs = unix_now();
            // Lightweight YYYY-MM-DD formatting (Howard Hinnant civil-from-days algorithm)
            let z = (secs / 86_400) as i64 + 719_468;
            let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
            let doe = (z - era * 146_097) as u64;
            let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
            let y = yoe as i64 + era * 400;
            let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
            let mp = (5 * doy + 2) / 153;
            let d = doy - (153 * mp + 2) / 5 + 1;
            let m = if mp < 10 { mp + 3 } else { mp - 9 };
            let year = if m <= 2 { y + 1 } else { y };
            let date_ymd = format!("{:04}-{:02}-{:02}", year, m, d);
            let rendered = singularity_core::render_filename_template(
                trimmed_tpl,
                &safe_name,
                &source_host,
                &date_ymd,
                category,
            );
            let orig_safe = singularity_core::classify_filename_danger(&safe_name).is_safe();
            let rendered_safe = singularity_core::classify_filename_danger(&rendered).is_safe();
            if !rendered.is_empty() && (!orig_safe || rendered_safe) {
                effective_suggested = rendered;
            }
        }
    }

    (routed_dir, effective_suggested)
}

/// Strictly validates the optional `X-Singularity-Window` header using `roaming_store::is_valid_window_id`.
fn extract_validated_window_id(req: &ParsedHttpRequest) -> Result<Option<String>, HttpResponse> {
    let Some(raw) = req.headers.get("x-singularity-window") else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !is_valid_window_id(trimmed) {
        return Err(HttpResponse::json(
            "400 Bad Request",
            &serde_json::json!({ "error": "Invalid X-Singularity-Window identifier." }),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

pub(crate) fn extract_vault_kdf_config(shell: &SingularityBrowserShell) -> Argon2idConfig {
    shell.effective_vault_kdf_config()
}

/// Enforces vault inactivity auto-lock, bumps `STATE_REVISION` on transition to locked,
/// and immediately wipes any cached master key copy in `ServerConfig`.
pub(crate) fn enforce_vault_auto_lock_and_sync(
    shell: &mut SingularityBrowserShell,
    cfg: &ServerConfig,
) {
    let was_locked = shell.vault.is_locked();
    shell.enforce_vault_auto_lock();
    if shell.vault.is_locked() {
        cfg.clear_vault_session_cache();
        if !was_locked {
            bump_state_revision();
        }
        cfg.mark_vault_locked();
        cfg.set_private_browsing_hint(shell.private_browsing_active);
    } else {
        cfg.sync_vault_hints_from_shell(shell);
    }
}

/// Replaces `__CSP_NONCE__` placeholders and automatically injects `nonce="<csp_nonce>"` into
/// top-level `<script>` (and `<style>`) opening tags without altering text inside `<script>` bodies.
pub(crate) fn inject_csp_nonce(html: &str, csp_nonce: &str) -> String {
    let replaced: std::borrow::Cow<'_, str> = if html.contains("__CSP_NONCE__") {
        std::borrow::Cow::Owned(html.replace("__CSP_NONCE__", csp_nonce))
    } else {
        std::borrow::Cow::Borrowed(html)
    };
    let bytes = replaced.as_bytes();
    let mut out = String::with_capacity(replaced.len() + 64);
    let mut i = 0usize;
    let mut in_script = false;

    while i < bytes.len() {
        let Some(rel) = bytes[i..].iter().position(|&b| b == b'<') else {
            out.push_str(&replaced[i..]);
            break;
        };
        if rel > 0 {
            out.push_str(&replaced[i..i + rel]);
            i += rel;
        }

        if in_script {
            if i + 9 <= bytes.len()
                && bytes[i..i + 8].eq_ignore_ascii_case(b"</script")
                && (bytes[i + 8] == b'>' || bytes[i + 8].is_ascii_whitespace())
            {
                in_script = false;
            }
            out.push('<');
            i += 1;
            continue;
        }

        if i + 7 < bytes.len()
            && bytes[i..i + 7].eq_ignore_ascii_case(b"<script")
            && matches!(bytes[i + 7], b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')
        {
            if let Some(rel_end) = replaced[i..].find('>') {
                let tag = &replaced[i..=i + rel_end];
                if find_ascii_case_insensitive(tag, "nonce=").is_some() {
                    out.push_str(tag);
                } else {
                    out.push_str(&tag[..7]);
                    out.push_str(" nonce=\"");
                    out.push_str(csp_nonce);
                    out.push('"');
                    out.push_str(&tag[7..]);
                }
                if !tag.ends_with("/>") {
                    in_script = true;
                }
                i += rel_end + 1;
                continue;
            }
        }

        out.push('<');
        i += 1;
    }
    out
}

/// Clears the OS system clipboard natively so vault secret auto-clear works even when unfocused.
fn clear_system_clipboard() -> bool {
    #[cfg(target_os = "windows")]
    {
        crate::common::clear_windows_clipboard()
    }

    #[cfg(target_os = "macos")]
    {
        use std::process::Stdio;
        let Ok(mut child) = Command::new("pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        drop(child.stdin.take());
        child.wait().map(|s| s.success()).unwrap_or(false)
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::process::Stdio;
        if Command::new("wl-copy")
            .arg("--clear")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return true;
        }
        if let Ok(mut child) = Command::new("xclip")
            .args(["-selection", "clipboard", "-in"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            drop(child.stdin.take());
            if child.wait().map(|s| s.success()).unwrap_or(false) {
                return true;
            }
        }
        Command::new("xsel")
            .args(["--clipboard", "--clear"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

/// Validates that a URL is safe to pass to an external browser launcher (strict `http(s)://`,
/// valid authority, zero whitespace/control/shell metacharacters, and never contains `?boot=` secrets).
pub fn is_safe_launch_url(url: &str) -> bool {
    if parse_http_url_authority(url).is_err() {
        return false;
    }
    if url
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'"' | b'\'' | b'<' | b'>' | b'|' | b'^' | b'`'))
    {
        return false;
    }
    if let Some((_, query)) = url.split_once('?') {
        let q_no_frag = query.split('#').next().unwrap_or(query);
        for pair in q_no_frag.split('&') {
            let key = pair.split('=').next().unwrap_or(pair);
            if key.eq_ignore_ascii_case("boot") {
                return false;
            }
        }
    }
    true
}

fn path_to_file_uri(path: &Path) -> String {
    use std::fmt::Write as _;
    let raw = path.to_string_lossy();
    let starts_slash = matches!(raw.as_bytes().first(), Some(b'/' | b'\\'));
    let prefix = if starts_slash { "file://" } else { "file:///" };
    let mut encoded = String::with_capacity(prefix.len() + raw.len() + 16);
    encoded.push_str(prefix);
    for &b in raw.as_bytes() {
        match b {
            b'\\' => encoded.push('/'),
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' | b':' => {
                encoded.push(b as char);
            }
            other => {
                let _ = write!(encoded, "%{:02X}", other);
            }
        }
    }
    encoded
}

/// Creates a private `0600` ephemeral HTML file inside the user's roaming profile directory that
/// auto-submits the bootstrap nonce via POST to `http://127.0.0.1:<port>/` so `/proc/<pid>/cmdline`
/// never exposes `?boot=<nonce>` to other local processes.
fn create_ephemeral_bootstrap_file(
    bind_port: u16,
    bootstrap_nonce: &str,
) -> Result<PathBuf, String> {
    let boot_dir = crate::roaming_store::resolve_roaming_singularity_dir().join("bootstrap");
    std::fs::create_dir_all(&boot_dir)
        .map_err(|e| format!("Failed creating bootstrap directory: {}", e))?;
    let boot_meta = std::fs::symlink_metadata(&boot_dir)
        .map_err(|e| format!("Failed inspecting bootstrap directory: {}", e))?;
    if is_symlink_or_reparse_point(&boot_meta) || !boot_meta.is_dir() {
        return Err("Refusing symlink or non-directory bootstrap path.".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&boot_dir, std::fs::Permissions::from_mode(0o700));
    }

    let html_path = boot_dir.join(format!("boot-{}.html", random_hex::<16>()));
    let safe_nonce = escape_html_str(bootstrap_nonce);
    let mut html_content = Zeroizing::new(format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Singularity</title></head>\
         <body style=\"background:#000;color:#fff;font-family:sans-serif\">\
         <form id=\"b\" method=\"POST\" action=\"http://127.0.0.1:{}/\">\
         <input type=\"hidden\" name=\"boot\" value=\"{}\">\
         <noscript><button type=\"submit\">Launch Singularity</button></noscript>\
         </form><script>document.getElementById('b').submit();</script></body></html>",
        bind_port, safe_nonce
    ));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&html_path)
        .map_err(|e| format!("Failed creating bootstrap file: {}", e))?;
    if let Err(e) = file.write_all(html_content.as_bytes()) {
        let _ = std::fs::remove_file(&html_path);
        return Err(format!("Failed writing bootstrap file: {}", e));
    }
    let _ = file.flush();
    html_content.zeroize();
    Ok(html_path)
}

/// Launches the external browser shell via a `0600` ephemeral HTML redirector file (never passing
/// `?boot=<nonce>` on the command line) and deletes the file upon consumption or short timeout.
fn launch_bootstrap_chromium_window(
    bind_port: u16,
    cfg: &ServerConfig,
) -> Option<std::process::Child> {
    let html_path = create_ephemeral_bootstrap_file(bind_port, &cfg.bootstrap_nonce).ok()?;
    cfg.set_bootstrap_file_path(html_path.clone());

    let cleanup_cfg = cfg.clone();
    let cleanup_path = html_path.clone();
    let _ = std::thread::Builder::new()
        .name("singularity-boot-cleanup".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            std::thread::sleep(Duration::from_secs(15));
            cleanup_cfg.cleanup_bootstrap_file();
            let _ = std::fs::remove_file(cleanup_path);
        });

    let file_uri = path_to_file_uri(&html_path);
    launch_external_chromium_target(&file_uri, Some(&html_path))
}

fn launch_external_chromium_target(
    app_target: &str,
    local_html_path: Option<&Path>,
) -> Option<std::process::Child> {
    let profile_dir = crate::roaming_store::resolve_roaming_singularity_dir().join("chromium-profile");
    let default_dir = profile_dir.join("Default");
    let _ = std::fs::create_dir_all(&default_dir);

    let prefs_file = default_dir.join("Preferences");
    if !prefs_file.exists() {
        let prefs_json = r#"{
            "browser": {
                "has_seen_welcome_page": true,
                "custom_chrome_frame": false
            },
            "extensions": {
                "theme": { "system_theme": 2 }
            },
            "webkit": {
                "webprefs": { "preferred_color_scheme": 0 }
            }
        }"#;
        let _ = std::fs::write(&prefs_file, prefs_json);
    }

    let profile_arg = format!("--user-data-dir={}", profile_dir.display());
    let app_arg = format!("--app={}", app_target);
    let chromium_flags = [
        app_arg.as_str(),
        profile_arg.as_str(),
        "--window-size=1440,880",
        "--force-dark-mode",
        "--enable-features=WebUIDarkMode",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-sync",
        "--disable-background-networking",
    ];

    #[cfg(target_os = "windows")]
    {
        let win_candidates = [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
        ];
        for exe in win_candidates {
            if std::path::Path::new(exe).exists() {
                if let Ok(child) = Command::new(exe).args(chromium_flags).spawn() {
                    return Some(child);
                }
            }
        }
        // Safe Win32 ShellExecuteW fallback — NEVER invoke `cmd.exe /C start` (prevents command injection).
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: *mut core::ffi::c_void,
                lpOperation: *const u16,
                lpFile: *const u16,
                lpParameters: *const u16,
                lpDirectory: *const u16,
                nShowCmd: i32,
            ) -> isize;
        }
        let op: Vec<u16> = std::ffi::OsStr::new("open")
            .encode_wide()
            .chain(Some(0))
            .collect();
        let target_os: &std::ffi::OsStr = local_html_path
            .map(Path::as_os_str)
            .unwrap_or_else(|| std::ffi::OsStr::new(app_target));
        let target: Vec<u16> = target_os.encode_wide().chain(Some(0)).collect();
        unsafe {
            let _ = ShellExecuteW(
                core::ptr::null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                1,
            );
        }
        None
    }

    #[cfg(target_os = "macos")]
    {
        let target_arg: std::ffi::OsString = local_html_path
            .map(|p| p.as_os_str().to_os_string())
            .unwrap_or_else(|| std::ffi::OsString::from(app_target));
        if let Ok(opener) = crate::common::resolve_verified_os_opener() {
            return Command::new(opener).arg("--").arg(target_arg).spawn().ok();
        }
        None
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for bin in [
            "chromium",
            "chromium-browser",
            "brave-browser",
            "google-chrome",
        ] {
            if let Ok(child) = Command::new(bin).args(chromium_flags).spawn() {
                return Some(child);
            }
        }
        let target_arg: std::ffi::OsString = local_html_path
            .map(|p| p.as_os_str().to_os_string())
            .unwrap_or_else(|| std::ffi::OsString::from(app_target));
        #[cfg(target_os = "linux")]
        {
            if let Ok(opener) = crate::common::resolve_verified_os_opener() {
                return Command::new(opener).arg(target_arg).spawn().ok();
            }
            None
        }
        #[cfg(not(target_os = "linux"))]
        {
            Command::new("xdg-open").arg(target_arg).spawn().ok()
        }
    }
}

/// Fallback browser launcher when native CEF runtime is unavailable or on non-Windows OSes.
pub fn launch_native_chromium_window(app_url: &str) {
    if !is_safe_launch_url(app_url) {
        return;
    }
    let _ = launch_external_chromium_target(app_url, None);
}

