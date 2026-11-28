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
    self, CefBrowserHandle, CefCallbackEvent, CefDownloadResolver, CefEventSink, CefRuntimeGuard,
};
use crate::extensions;
#[cfg(target_os = "windows")]
use crate::roaming_store::{apply_media_timestamp_to_url, normalize_url_without_media_time};
use crate::roaming_store::{
    is_valid_language, is_valid_theme_id, is_valid_window_id, unix_now, BookmarkEntry,
    EncryptedAuthTokenRecord, SavedTabEntry, SavedTabGroup, TabHandoffPayload, WindowGeometry,
};
use crate::shell::{SingularityBrowserShell, DESKTOP_VAULT_KDF};
use crate::ui_app::SINGULARITY_UI_HTML;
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
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const BRAND_LOGO_128_PNG: &[u8] = include_bytes!("../assets/logo_128.png");
const MAX_CONCURRENT_CONNECTIONS: usize = 96;
const HTTP_WORKER_THREADS: usize = 32;
const MAX_KEEPALIVE_REQUESTS_PER_CONN: usize = 64;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_UNAUTH_HTTP_BODY_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 512 * 1024;
const MAX_BOOKMARK_IMPORT_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_HTTP_REQUEST_READ_DURATION: Duration = Duration::from_secs(5);
const MAX_WINDOW_SESSIONS: usize = 64;
const MAX_PROXY_REDIRECTS: usize = 5;
const MAX_PROXY_BODY_BYTES: usize = 5 * 1024 * 1024;
const MAX_LOCAL_IMAGE_BYTES: usize = 50 * 1024 * 1024;
const MAX_LOCAL_SVG_BYTES: usize = 8 * 1024 * 1024;
const MAX_LOCAL_MEDIA_ENTRIES: usize = 16;
const MAX_LOCAL_MEDIA_TOTAL_BYTES: usize = 128 * 1024 * 1024;

struct LocalMediaEntry {
    bytes: Vec<u8>,
    mime: &'static str,
    #[allow(dead_code)]
    name: String,
}

/// Bounded in-memory LRU store for OS-verified local/data images served over `GET /api/local_media`.
/// Never touches disk and never exposes `file://` URLs to Chromium renderers.
#[derive(Default)]
struct LocalMediaStore {
    entries: VecDeque<(String, LocalMediaEntry)>,
    total_bytes: usize,
}

impl LocalMediaStore {
    fn insert(&mut self, bytes: Vec<u8>, mime: &'static str, name: String) -> Option<String> {
        let len = bytes.len();
        if len == 0 || len > MAX_LOCAL_IMAGE_BYTES {
            return None;
        }
        while self.entries.len() >= MAX_LOCAL_MEDIA_ENTRIES
            || self.total_bytes.saturating_add(len) > MAX_LOCAL_MEDIA_TOTAL_BYTES
        {
            let Some((_, evicted)) = self.entries.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(evicted.bytes.len());
        }
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let id = hex::encode(raw);
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.entries
            .push_back((id.clone(), LocalMediaEntry { bytes, mime, name }));
        Some(id)
    }

    fn get(&mut self, id: &str) -> Option<(Vec<u8>, &'static str)> {
        let pos = self.entries.iter().position(|(k, _)| k == id)?;
        let (k, entry) = self.entries.remove(pos)?;
        let out = (entry.bytes.clone(), entry.mime);
        self.entries.push_back((k, entry));
        Some(out)
    }

    #[allow(dead_code)]
    fn remove(&mut self, id: &str) -> bool {
        let Some(pos) = self.entries.iter().position(|(k, _)| k == id) else {
            return false;
        };
        if let Some((_, removed)) = self.entries.remove(pos) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
            true
        } else {
            false
        }
    }
}

fn is_valid_local_media_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

static STATE_REVISION: AtomicU64 = AtomicU64::new(1);

fn bump_state_revision() -> u64 {
    STATE_REVISION.fetch_add(1, Ordering::AcqRel) + 1
}

#[cfg(target_os = "windows")]
const WINDOW_ICON_64_RGBA: &[u8] = include_bytes!("../assets/icon_64.rgba");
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
pub(crate) struct ServerConfig {
    bind_port: u16,
    ipc_token: Arc<String>,
    session_cookie: Arc<String>,
    transfer_token: Arc<String>,
    bootstrap_nonce: Arc<String>,
    bootstrap_consumed: Arc<AtomicBool>,
    bootstrap_file_path: Arc<Mutex<Option<PathBuf>>>,
    extra_bootstrap_nonces: Arc<Mutex<HashSet<String>>>,
    window_sessions: Arc<Mutex<HashMap<String, WindowTabSession>>>,
    rendered_html_template: Arc<String>,
    adopt_tab_tx: AdoptTabCallback,
    private_mode_tx: PrivateModeCallback,
    pub(crate) vault_op_lock: Arc<Mutex<()>>,
    vault_session_cache: Arc<Mutex<Option<VaultSessionCache>>>,
    vault_rate_limiter: Arc<Mutex<VaultUnlockRateLimiter>>,
    local_media_store: Arc<Mutex<LocalMediaStore>>,
}

impl ServerConfig {
    fn new(bind_port: u16) -> Self {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let token = hex::encode(raw);
        let mut cookie_raw = [0u8; 32];
        OsRng.fill_bytes(&mut cookie_raw);
        let session_cookie = hex::encode(cookie_raw);
        let mut xfer_raw = [0u8; 32];
        OsRng.fill_bytes(&mut xfer_raw);
        let transfer_token = hex::encode(xfer_raw);
        let mut boot_raw = [0u8; 24];
        OsRng.fill_bytes(&mut boot_raw);
        let bootstrap_nonce = hex::encode(boot_raw);
        let rendered_html_template =
            SINGULARITY_UI_HTML.replace("__SINGULARITY_IPC_TOKEN__", &token);
        Self {
            bind_port,
            ipc_token: Arc::new(token),
            session_cookie: Arc::new(session_cookie),
            transfer_token: Arc::new(transfer_token),
            bootstrap_nonce: Arc::new(bootstrap_nonce),
            bootstrap_consumed: Arc::new(AtomicBool::new(false)),
            bootstrap_file_path: Arc::new(Mutex::new(None)),
            extra_bootstrap_nonces: Arc::new(Mutex::new(HashSet::new())),
            window_sessions: Arc::new(Mutex::new(HashMap::new())),
            rendered_html_template: Arc::new(rendered_html_template),
            adopt_tab_tx: Arc::new(Mutex::new(None)),
            private_mode_tx: Arc::new(Mutex::new(None)),
            vault_op_lock: Arc::new(Mutex::new(())),
            vault_session_cache: Arc::new(Mutex::new(None)),
            vault_rate_limiter: Arc::new(Mutex::new(VaultUnlockRateLimiter::default())),
            local_media_store: Arc::new(Mutex::new(LocalMediaStore::default())),
        }
    }

    fn set_bootstrap_file_path(&self, path: PathBuf) {
        if let Ok(mut guard) = self.bootstrap_file_path.lock() {
            *guard = Some(path);
        }
    }

    fn cleanup_bootstrap_file(&self) {
        if let Ok(mut guard) = self.bootstrap_file_path.lock() {
            if let Some(p) = guard.take() {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    fn clear_vault_session_cache(&self) {
        if let Ok(mut guard) = self.vault_session_cache.lock() {
            *guard = None;
        }
    }

    fn render_index_html_with_nonce(&self, csp_nonce: &str) -> Vec<u8> {
        inject_csp_nonce(&self.rendered_html_template, csp_nonce).into_bytes()
    }

    #[cfg(target_os = "windows")]
    fn mint_bootstrap_nonce(&self) -> String {
        let mut boot_raw = [0u8; 24];
        OsRng.fill_bytes(&mut boot_raw);
        let fresh = hex::encode(boot_raw);
        if let Ok(mut guard) = self.extra_bootstrap_nonces.lock() {
            if guard.len() > 64 {
                guard.clear();
            }
            guard.insert(fresh.clone());
        }
        fresh
    }

    #[cfg(target_os = "windows")]
    fn set_adopt_tab_handler<F>(&self, handler: F)
    where
        F: Fn(TabHandoffPayload) + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.adopt_tab_tx.lock() {
            *guard = Some(Box::new(handler));
        }
    }

    fn dispatch_adopt_tab(&self, payload: TabHandoffPayload) -> bool {
        if let Ok(guard) = self.adopt_tab_tx.lock() {
            if let Some(ref f) = *guard {
                f(payload);
                return true;
            }
        }
        false
    }

    #[cfg(target_os = "windows")]
    fn set_private_mode_handler<F>(&self, handler: F)
    where
        F: Fn(bool) + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.private_mode_tx.lock() {
            *guard = Some(Box::new(handler));
        }
    }

    fn dispatch_private_mode(&self, enabled: bool) {
        if let Ok(guard) = self.private_mode_tx.lock() {
            if let Some(ref f) = *guard {
                f(enabled);
            }
        }
    }

    fn consume_bootstrap_nonce(&self, provided: Option<&str>) -> bool {
        let Some(nonce) = provided else {
            return false;
        };
        let trimmed = nonce.trim();
        let actual = trimmed.as_bytes();
        let expected = self.bootstrap_nonce.as_bytes();
        if expected.len() == actual.len() && bool::from(expected.ct_eq(actual)) {
            let ok = !self.bootstrap_consumed.swap(true, Ordering::AcqRel);
            if ok {
                self.cleanup_bootstrap_file();
            }
            return ok;
        }
        if let Ok(mut guard) = self.extra_bootstrap_nonces.lock() {
            if let Some(found) = guard
                .iter()
                .find(|n| n.len() == actual.len() && bool::from(n.as_bytes().ct_eq(actual)))
                .cloned()
            {
                guard.remove(&found);
                self.cleanup_bootstrap_file();
                return true;
            }
        }
        false
    }

    fn is_valid_host(&self, host_header: &str) -> bool {
        let h = host_header.trim().to_ascii_lowercase();
        h == format!("127.0.0.1:{}", self.bind_port) || h == format!("localhost:{}", self.bind_port)
    }

    fn is_valid_origin(&self, origin_header: &str) -> bool {
        let o = origin_header.trim().to_ascii_lowercase();
        o == format!("http://127.0.0.1:{}", self.bind_port)
            || o == format!("http://localhost:{}", self.bind_port)
    }

    fn verify_token(&self, provided: Option<&str>) -> bool {
        let Some(tok) = provided else {
            return false;
        };
        let expected = self.ipc_token.as_bytes();
        let actual = tok.trim().as_bytes();
        expected.len() == actual.len() && bool::from(expected.ct_eq(actual))
    }

    fn verify_session_cookie(&self, cookie_header: Option<&str>) -> bool {
        let Some(raw) = cookie_header else {
            return false;
        };
        let expected = self.session_cookie.as_bytes();
        for part in raw.split(';') {
            if let Some((k, v)) = part.split_once('=') {
                if k.trim() == "singularity_sid" {
                    let actual = v.trim().as_bytes();
                    if expected.len() == actual.len() && bool::from(expected.ct_eq(actual)) {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn verify_token_or_session_cookie(&self, req: &ParsedHttpRequest) -> bool {
        self.verify_token(req.headers.get("x-singularity-token").map(String::as_str))
            || self.verify_session_cookie(req.headers.get("cookie").map(String::as_str))
    }

    fn verify_transfer_token(&self, provided: Option<&str>) -> bool {
        let Some(tok) = provided else {
            return false;
        };
        let expected = self.transfer_token.as_bytes();
        let actual = tok.trim().as_bytes();
        expected.len() == actual.len() && bool::from(expected.ct_eq(actual))
    }
}

struct ConnGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Fixed-size warm Rust worker pool for loopback HTTP/IPC requests — eliminates per-request
/// Windows OS thread creation overhead (`CreateThread` + DLL_THREAD_ATTACH) while providing
/// a safe 2 MiB stack for JSON, TLS, and crypto operations.
struct HttpThreadPool {
    queue: Arc<(Mutex<VecDeque<TcpStream>>, Condvar)>,
}

impl HttpThreadPool {
    fn new(
        workers: usize,
        shell: Arc<Mutex<SingularityBrowserShell>>,
        cfg: ServerConfig,
        active_conns: Arc<AtomicUsize>,
    ) -> Self {
        let queue: Arc<(Mutex<VecDeque<TcpStream>>, Condvar)> =
            Arc::new((Mutex::new(VecDeque::with_capacity(MAX_CONCURRENT_CONNECTIONS)), Condvar::new()));
        for idx in 0..workers.max(2) {
            let q = Arc::clone(&queue);
            let s = Arc::clone(&shell);
            let c = cfg.clone();
            let conns = Arc::clone(&active_conns);
            let _ = std::thread::Builder::new()
                .name(format!("singularity-http-{}", idx))
                .stack_size(2 * 1024 * 1024)
                .spawn(move || loop {
                    let stream = {
                        let (lock, cvar) = &*q;
                        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                        while guard.is_empty() {
                            guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                        }
                        guard.pop_front()
                    };
                    if let Some(stream) = stream {
                        let _guard = ConnGuard {
                            counter: Arc::clone(&conns),
                        };
                        let _ = handle_ipc_connection(stream, Arc::clone(&s), &c, &conns);
                    }
                });
        }
        Self { queue }
    }

    fn submit(&self, stream: TcpStream, active_conns: &Arc<AtomicUsize>) {
        let _ = stream.set_nodelay(true);
        let prev = active_conns.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONCURRENT_CONNECTIONS {
            active_conns.fetch_sub(1, Ordering::AcqRel);
            let mut s = stream;
            let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
            let _ = write_http_response(
                &mut s,
                &HttpResponse::text("503 Service Unavailable", "Too many concurrent requests"),
                false,
            );
            return;
        }
        let (lock, cvar) = &*self.queue;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.push_back(stream);
        cvar.notify_one();
    }
}

pub(crate) struct ParsedHttpRequest {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) query: String,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body: Zeroizing<Vec<u8>>,
}

pub(crate) struct HttpResponse {
    pub(crate) status: &'static str,
    pub(crate) content_type: &'static str,
    pub(crate) extra_headers: Vec<(&'static str, String)>,
    pub(crate) body: Zeroizing<Vec<u8>>,
}

impl HttpResponse {
    pub(crate) fn new(status: &'static str, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            extra_headers: Vec::new(),
            body: Zeroizing::new(body),
        }
    }

    pub(crate) fn json(status: &'static str, val: &serde_json::Value) -> Self {
        Self::new(
            status,
            "application/json; charset=utf-8",
            serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec()),
        )
    }

    pub(crate) fn json_bytes(status: &'static str, bytes: &[u8]) -> Self {
        Self::new(status, "application/json; charset=utf-8", bytes.to_vec())
    }

    pub(crate) fn text(status: &'static str, text: &str) -> Self {
        Self::new(status, "text/plain; charset=utf-8", text.as_bytes().to_vec())
    }

    pub(crate) fn with_header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.extra_headers.push((name, value.into()));
        self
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

/// Boots the Singularity Rust IPC server and optional real-window CEF smoke-test verifier.
pub fn run_interactive_browser_app_with_smoke(
    shell: SingularityBrowserShell,
    smoke: Option<CefSmokeTestOptions>,
) -> Result<(), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed to bind local IPC server: {}", e))?;

    let local_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let cfg = ServerConfig::new(local_addr.port());
    let shared_shell = Arc::new(Mutex::new(shell));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let pool = HttpThreadPool::new(
        HTTP_WORKER_THREADS,
        Arc::clone(&shared_shell),
        cfg.clone(),
        Arc::clone(&active_conns),
    );

    // Lightweight background watchdog: enforces vault auto-lock in RAM every 15s even with zero HTTP traffic.
    {
        let guard_shell = Arc::clone(&shared_shell);
        let guard_cfg = cfg.clone();
        let _ = std::thread::Builder::new()
            .name("singularity-vault-autolock".into())
            .stack_size(512 * 1024)
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(15));
                if let Ok(mut shell) = guard_shell.lock() {
                    enforce_vault_auto_lock_and_sync(&mut shell, &guard_cfg);
                }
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
            launch_bootstrap_chromium_window(local_addr.port(), &cfg);
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        return Ok(());
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = smoke;
        launch_bootstrap_chromium_window(local_addr.port(), &cfg);
        for stream in listener.incoming().flatten() {
            pool.submit(stream, &active_conns);
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn run_windows_frameless_browser(
    bind_port: u16,
    server_cfg: &ServerConfig,
    shared_shell: Arc<Mutex<SingularityBrowserShell>>,
    smoke_opt: Option<CefSmokeTestOptions>,
) -> Result<(), String> {
    use tao::dpi::{
        LogicalSize, PhysicalPosition as TaoPhysicalPosition, PhysicalSize as TaoPhysicalSize, Size,
    };
    use tao::event::{ElementState, Event, MouseButton, StartCause, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy, EventLoopWindowTarget};
    use tao::platform::windows::{WindowBuilderExtWindows, WindowExtWindows};
    use tao::window::{Fullscreen, Icon, ResizeDirection, Window, WindowBuilder, WindowId};

    #[derive(Debug)]
    enum WinEvent {
        CefPump(i64),
        CefCallback(WindowId, CefCallbackEvent),
        OpenNewWindowInProcess,
        AdoptExternalTab(TabHandoffPayload),
        ApplyPrivateMode(bool),
        UiStartupWatchdog(WindowId),
        SmokeCheckPixels(WindowId),
        SmokeFinalize(WindowId),
        SmokeTimeout,
        CookieHygieneDone {
            win_id: WindowId,
            mode: &'static str,
            trackers: usize,
            ads: usize,
            malicious: usize,
            synced: usize,
        },
        LocalExtensionPicked {
            win_id: WindowId,
            path: String,
        },
    }

    #[derive(Debug, Deserialize)]
    struct CtxGroupItem {
        id: String,
        title: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(tag = "cmd", rename_all = "snake_case")]
    enum UiIpcCmd {
        UiReady,
        CopyText {
            text: String,
        },
        SmokeProbe {
            #[serde(default)]
            bar_h: i32,
            #[serde(default)]
            bar_w: i32,
            #[serde(default)]
            body_w: i32,
            #[serde(default)]
            body_h: i32,
            #[serde(default)]
            has_url_input: bool,
            #[serde(default)]
            tab_count: i32,
            #[serde(default)]
            codecs: String,
            #[serde(default)]
            h264_ok: bool,
            #[serde(default)]
            aac_ok: bool,
            #[serde(default)]
            mp4_avc_aac_ok: bool,
            #[serde(default)]
            mse_avc_aac_ok: bool,
            #[serde(default)]
            ua: String,
            #[serde(default)]
            webdriver: bool,
        },
        DragWindow,
        DragResize {
            direction: String,
        },
        Minimize,
        ToggleMaximize,
        ToggleFullscreen,
        Close,
        NavigateWeb {
            #[serde(default)]
            tab_id: u64,
            url: String,
            #[serde(default)]
            overlay_open: bool,
        },
        ActivateTab {
            tab_id: u64,
            #[serde(default)]
            url: String,
            #[serde(default)]
            web_visible: bool,
            #[serde(default)]
            overlay_open: bool,
            #[serde(default)]
            resume_time_sec: Option<u64>,
            #[serde(default)]
            resume_scroll_y: Option<u32>,
            #[serde(default)]
            start_paused: bool,
        },
        FocusActiveWeb {
            #[serde(default)]
            toggle_media_play: bool,
        },
        CloseTab {
            tab_id: u64,
        },
        UnloadTab {
            tab_id: u64,
        },
        ToggleTabDrm {
            #[serde(default)]
            tab_id: u64,
        },
        SyncTabUrl {
            tab_id: u64,
        },
        ReloadExtensions,
        PickLocalExtensionPath {
            #[serde(default)]
            mode: String,
        },
        RestartBrowser,
        ToggleExtensionPopup {
            ext_id: String,
            #[serde(default)]
            anchor_x: Option<f64>,
            #[serde(default)]
            open_options: bool,
        },
        ShowExtensionContextMenu {
            ext_id: String,
            #[serde(default)]
            has_popup: bool,
            #[serde(default)]
            has_options: bool,
            #[serde(default)]
            lang: Option<String>,
        },
        SetViewMode {
            web_visible: bool,
            #[serde(default)]
            overlay_open: bool,
        },
        SetOverlay {
            open: bool,
        },
        SetPrivateMode {
            enabled: bool,
        },
        WebBack,
        WebForward,
        WebZoom {
            action: String,
        },
        WebReload,
        SyncTokens,
        PurgeProviderTokens {
            target: String,
        },
        ClearBrowsingData {
            #[serde(default)]
            clear_tokens: bool,
        },
        RevealDownload {
            path: String,
        },
        OpenNewWindow,
        DetachTab {
            tab_id: u64,
            #[serde(default)]
            url: String,
            #[serde(default)]
            title: String,
            #[serde(default)]
            favicon_url: Option<String>,
            #[serde(default)]
            media_time_sec: Option<u64>,
            #[serde(default)]
            scroll_y: Option<u32>,
            #[serde(default)]
            force_new_window: bool,
            #[serde(default)]
            target_window_id: Option<String>,
            #[serde(default)]
            is_only_tab: bool,
        },
        ShowTabContextMenu {
            kind: String,
            #[serde(default)]
            tab_id: Option<u64>,
            #[serde(default)]
            group_id: Option<String>,
            #[serde(default)]
            tab_in_group: bool,
            #[serde(default)]
            can_reopen: bool,
            #[serde(default)]
            is_unloaded: bool,
            #[serde(default)]
            group_collapsed: bool,
            #[serde(default)]
            groups: Vec<CtxGroupItem>,
            #[serde(default)]
            lang: Option<String>,
        },
        DevToolsAction {
            #[serde(default)]
            action: String,
            #[serde(default)]
            dock_width_px: u32,
        },
        FindInPage {
            #[serde(default)]
            text: String,
            #[serde(default = "default_true_ipc")]
            forward: bool,
            #[serde(default)]
            match_case: bool,
            #[serde(default)]
            find_next: bool,
            #[serde(default)]
            stop: bool,
        },
        PrintPage {
            #[serde(default)]
            pdf_path: Option<String>,
        },
        ViewSource,
        HardReload,
        StopLoad,
        SetTabAudioMuted {
            #[serde(default)]
            tab_id: u64,
            muted: bool,
        },
        SetSplitLayout {
            #[serde(default)]
            tab_ids: Vec<u64>,
            #[serde(default)]
            orientation: String,
            #[serde(default)]
            ratio: f32,
        },
        SetChromeLayout {
            #[serde(default)]
            top_bar_extra_px: u32,
            #[serde(default)]
            left_sidebar_px: u32,
            #[serde(default)]
            right_sidebar_px: u32,
            #[serde(default)]
            bottom_bar_px: u32,
        },
        ReleaseLocalMedia {
            id: String,
        },
    }

    fn default_true_ipc() -> bool {
        true
    }

    #[derive(Default)]
    struct WebViewLayoutCache {
        ui_visible: Option<bool>,
        ui_bounds: Option<(i32, i32, u32, u32)>,
        tab_visible: HashMap<u64, bool>,
        tab_bounds: HashMap<u64, (i32, i32, u32, u32)>,
    }

    impl WebViewLayoutCache {
        fn invalidate_ui(&mut self) {
            self.ui_visible = None;
            self.ui_bounds = None;
        }

        fn invalidate_tab(&mut self, tab_id: Option<u64>) {
            if let Some(tid) = tab_id {
                self.tab_visible.remove(&tid);
                self.tab_bounds.remove(&tid);
            } else {
                self.tab_visible.clear();
                self.tab_bounds.clear();
            }
        }
    }

    #[derive(Debug, Clone)]
    struct BgLinkIntent {
        kind: String,
        href: String,
        title: String,
        at: std::time::Instant,
    }

    #[derive(Debug, Clone)]
    struct TabNavHistory {
        entries: Vec<String>,
        index: usize,
        cef_can_go_back: bool,
        cef_can_go_forward: bool,
        pending_traversal_at: Option<std::time::Instant>,
    }

    impl TabNavHistory {
        fn new_with_home() -> Self {
            Self {
                entries: vec![String::new()],
                index: 0,
                cef_can_go_back: false,
                cef_can_go_forward: false,
                pending_traversal_at: None,
            }
        }

        fn new_with_url(url: &str) -> Self {
            Self {
                entries: vec![url.to_string()],
                index: 0,
                cef_can_go_back: false,
                cef_can_go_forward: false,
                pending_traversal_at: None,
            }
        }

        fn record_url(&mut self, url: &str) {
            if url.is_empty() {
                return;
            }
            if self.entries.is_empty() {
                self.entries.push(url.to_string());
                self.index = 0;
                return;
            }
            if self.entries.get(self.index).map(String::as_str) == Some(url) {
                return;
            }
            let in_traversal = self
                .pending_traversal_at
                .map(|t| t.elapsed() < Duration::from_millis(1600))
                .unwrap_or(false);
            if in_traversal {
                if self.index > 0 && self.entries.get(self.index - 1).map(String::as_str) == Some(url)
                {
                    self.index -= 1;
                    return;
                }
                if self.index + 1 < self.entries.len()
                    && self.entries.get(self.index + 1).map(String::as_str) == Some(url)
                {
                    self.index += 1;
                    return;
                }
            }
            self.pending_traversal_at = None;
            self.entries.truncate(self.index + 1);
            self.entries.push(url.to_string());
            if self.entries.len() > 50 {
                let overflow = self.entries.len() - 50;
                self.entries.drain(0..overflow);
            }
            self.index = self.entries.len().saturating_sub(1);
        }

        fn can_go_back(&self) -> bool {
            self.cef_can_go_back || self.index > 0
        }

        fn can_go_forward(&self) -> bool {
            self.cef_can_go_forward || self.index + 1 < self.entries.len()
        }
    }

    struct ExtPopupState {
        ext_id: String,
        window_id: WindowId,
        auto_dismiss: bool,
        opened_at: std::time::Instant,
        // Drop order: close & release child CEF browser BEFORE destroying parent popup Window!
        browser: CefBrowserHandle,
        window: Window,
    }

    enum TabBrowser {
        Cef(CefBrowserHandle),
        Drm(crate::drm_webview::DrmWebViewHandle),
    }

    impl TabBrowser {
        fn is_drm(&self) -> bool {
            matches!(self, Self::Drm(_))
        }

        fn cache_hwnd(&self, hwnd: isize) {
            if let Self::Cef(b) = self {
                b.cache_hwnd(hwnd);
            }
        }

        fn set_bounds(&self, x: i32, y: i32, w: u32, h: u32) -> bool {
            match self {
                Self::Cef(b) => b.set_bounds(x, y, w, h),
                Self::Drm(d) => d.set_bounds(x, y, w, h),
            }
        }

        fn set_visible(&self, vis: bool) -> bool {
            match self {
                Self::Cef(b) => b.set_visible(vis),
                Self::Drm(d) => d.set_visible(vis),
            }
        }

        fn focus(&self) {
            match self {
                Self::Cef(b) => b.focus(),
                Self::Drm(d) => d.focus(),
            }
        }

        fn load_url(&self, url: &str) {
            match self {
                Self::Cef(b) => b.load_url(url),
                Self::Drm(d) => d.load_url(url),
            }
        }

        fn url(&self) -> Option<String> {
            match self {
                Self::Cef(b) => b.url(),
                Self::Drm(d) => d.url(),
            }
        }

        fn evaluate_script(&self, js: &str) {
            match self {
                Self::Cef(b) => b.evaluate_script(js),
                Self::Drm(d) => d.evaluate_script(js),
            }
        }

        fn reload(&self) {
            match self {
                Self::Cef(b) => b.reload(),
                Self::Drm(d) => d.reload(),
            }
        }

        fn can_go_back(&self) -> bool {
            match self {
                Self::Cef(b) => b.can_go_back(),
                Self::Drm(d) => d.can_go_back(),
            }
        }

        fn can_go_forward(&self) -> bool {
            match self {
                Self::Cef(b) => b.can_go_forward(),
                Self::Drm(d) => d.can_go_forward(),
            }
        }

        fn go_back(&self) -> bool {
            match self {
                Self::Cef(b) => b.go_back(),
                Self::Drm(d) => d.go_back(),
            }
        }

        fn go_forward(&self) -> bool {
            match self {
                Self::Cef(b) => b.go_forward(),
                Self::Drm(d) => d.go_forward(),
            }
        }

        fn zoom_step(&self, delta: f64) -> i32 {
            match self {
                Self::Cef(b) => b.zoom_step(delta),
                Self::Drm(d) => d.zoom_step(delta),
            }
        }

        fn zoom_reset(&self) -> i32 {
            match self {
                Self::Cef(b) => b.zoom_reset(),
                Self::Drm(d) => d.zoom_reset(),
            }
        }

        fn set_audio_muted(&self, muted: bool) {
            match self {
                Self::Cef(b) => b.set_audio_muted(muted),
                Self::Drm(d) => {
                    let _ = d.set_audio_muted(muted);
                }
            }
        }

        fn is_audio_muted(&self) -> bool {
            match self {
                Self::Cef(b) => b.is_audio_muted(),
                Self::Drm(d) => d.is_audio_muted(),
            }
        }

        fn open_devtools(&self, parent_hwnd: Option<isize>, rect: Option<(i32, i32, u32, u32)>) {
            match self {
                Self::Cef(b) => b.show_dev_tools(parent_hwnd, rect, None),
                Self::Drm(d) => d.open_devtools(),
            }
        }

        fn close_devtools(&self) {
            if let Self::Cef(b) = self {
                b.close_dev_tools();
            }
        }

        fn has_devtools(&self) -> bool {
            match self {
                Self::Cef(b) => b.has_dev_tools(),
                Self::Drm(_) => false,
            }
        }

        fn find(&self, text: &str, forward: bool, match_case: bool, find_next: bool) {
            if let Self::Cef(b) = self {
                b.find(text, forward, match_case, find_next);
            }
        }

        fn stop_finding(&self, clear_selection: bool) {
            if let Self::Cef(b) = self {
                b.stop_finding(clear_selection);
            }
        }

        fn print(&self) {
            match self {
                Self::Cef(b) => b.print(),
                Self::Drm(d) => d.evaluate_script("window.print()"),
            }
        }

        fn print_to_pdf(&self, path: &std::path::Path) {
            if let Self::Cef(b) = self {
                b.print_to_pdf(path);
            }
        }

        fn view_source(&self) {
            if let Self::Cef(b) = self {
                b.view_source();
            }
        }

        fn reload_ignore_cache(&self) {
            match self {
                Self::Cef(b) => b.reload_ignore_cache(),
                Self::Drm(d) => d.reload(),
            }
        }

        fn stop_load(&self) {
            if let Self::Cef(b) = self {
                b.stop_load();
            }
        }

        fn close_force(&self) {
            match self {
                Self::Cef(b) => b.close_force(),
                Self::Drm(d) => d.close_force(),
            }
        }
    }

    struct BrowserWindowState {
        session_id: String,
        // Drop order matters on Windows: child browsers (`ui_browser`, `tab_browsers`,
        // `ext_popup`) MUST be closed and released BEFORE the parent `tao::Window` destroys
        // the top-level HWND, preventing use-after-destroy crashes inside Chromium teardown!
        ext_popup: Option<ExtPopupState>,
        tab_browsers: HashMap<u64, TabBrowser>,
        ui_browser: CefBrowserHandle,
        window: Window,
        tab_drm_pinned: HashSet<u64>,
        tab_drm_opted_out: HashSet<u64>,
        tab_last_urls: HashMap<u64, String>,
        tab_nav_history: HashMap<u64, TabNavHistory>,
        tab_media_times: HashMap<u64, u64>,
        tab_scroll_ys: HashMap<u64, u32>,
        tab_bg_intents: HashMap<u64, BgLinkIntent>,
        last_favicon_at: HashMap<u64, std::time::Instant>,
        tab_crash_recoveries: HashMap<u64, u8>,
        layout_cache: WebViewLayoutCache,
        active_tab_id: u64,
        web_visible: bool,
        overlay_open: bool,
        html_fullscreen: bool,
        user_f11_fullscreen: bool,
        was_maximized_before_fs: bool,
        last_maximized: Option<bool>,
        ui_ready_received: bool,
        ui_recovery_attempts: u8,
        was_minimized: bool,
        last_ext_popup_closed: Option<(String, std::time::Instant)>,
        last_nav_at: Option<std::time::Instant>,
        top_bar_extra_logical_px: u32,
        left_sidebar_logical_px: u32,
        right_sidebar_logical_px: u32,
        bottom_bar_logical_px: u32,
        split_layout: Option<singularity_core::SplitLayoutTree>,
    }

    impl BrowserWindowState {
        fn close_ext_popup(&mut self) {
            if let Some(p) = self.ext_popup.take() {
                self.last_ext_popup_closed = Some((p.ext_id, std::time::Instant::now()));
                drop(p.browser);
                drop(p.window);
            }
        }

        /// Hides the top-level window immediately for instant perceived responsiveness, then
        /// cleanly closes all child browsers before destroying the parent Win32 HWND.
        fn close_cleanly(mut self) {
            self.close_ext_popup();
            self.window.set_visible(false);
            for (_, b) in self.tab_browsers.drain() {
                b.close_force();
                drop(b);
            }
            self.ui_browser.close_force();
            cef_runtime::pump_cef_message_loop();
            drop(self);
        }

        fn sync_layout(&mut self) {
            // Re-enforce WS_CLIPCHILDREN on tao's parent HWND (tao's WindowFlags::apply_diff
            // strips it on set_visible / set_maximized / set_fullscreen, causing WM_ERASEBKGND
            // to paint solid black directly over child Chromium HWNDs!).
            ensure_win32_clip_children(self.window.hwnd() as *mut core::ffi::c_void);

            let phys = self.window.inner_size();
            if phys.width == 0 || phys.height == 0 {
                return;
            }
            let w = phys.width;
            let h = phys.height;
            let scale = self.window.scale_factor();
            let top_logical = APPLE_BAR_LOGICAL_HEIGHT + (self.top_bar_extra_logical_px as f64);
            let bar_h = ((top_logical * scale).round() as u32).min(h);
            let left_w = ((self.left_sidebar_logical_px as f64 * scale).round() as u32)
                .min(w.saturating_sub(200));
            let right_w = ((self.right_sidebar_logical_px as f64 * scale).round() as u32)
                .min(w.saturating_sub(left_w + 200));
            let bottom_h = ((self.bottom_bar_logical_px as f64 * scale).round() as u32)
                .min(h.saturating_sub(bar_h + 100));
            let content_x = left_w as i32;
            let content_y = bar_h as i32;
            let content_w = w.saturating_sub(left_w + right_w).max(1);
            let content_h = h.saturating_sub(bar_h + bottom_h).max(1);
            let in_fs = self.html_fullscreen || self.user_f11_fullscreen;
            let show_active_web = self.web_visible
                && !self.overlay_open
                && self.tab_browsers.contains_key(&self.active_tab_id);

            self.layout_cache
                .tab_visible
                .retain(|tid, _| self.tab_browsers.contains_key(tid));
            self.layout_cache
                .tab_bounds
                .retain(|tid, _| self.tab_browsers.contains_key(tid));

            fn apply_ui(
                cache: &mut WebViewLayoutCache,
                ui_b: &CefBrowserHandle,
                vis: bool,
                rect: Option<(i32, i32, u32, u32)>,
            ) {
                if let Some(r) = rect {
                    if cache.ui_bounds != Some(r) && ui_b.set_bounds(r.0, r.1, r.2, r.3) {
                        cache.ui_bounds = Some(r);
                    }
                }
                if cache.ui_visible != Some(vis) && ui_b.set_visible(vis) {
                    cache.ui_visible = Some(vis);
                }
            }

            fn apply_tab(
                cache: &mut WebViewLayoutCache,
                tid: u64,
                b: &TabBrowser,
                vis: bool,
                rect: Option<(i32, i32, u32, u32)>,
            ) {
                if let Some(r) = rect {
                    if cache.tab_bounds.get(&tid).copied() != Some(r)
                        && b.set_bounds(r.0, r.1, r.2, r.3)
                    {
                        cache.tab_bounds.insert(tid, r);
                    }
                }
                if cache.tab_visible.get(&tid).copied() != Some(vis) && b.set_visible(vis) {
                    cache.tab_visible.insert(tid, vis);
                }
            }

            if show_active_web && in_fs {
                for (&tid, b) in &self.tab_browsers {
                    if tid == self.active_tab_id {
                        apply_tab(&mut self.layout_cache, tid, b, true, Some((0, 0, w, h)));
                    } else {
                        apply_tab(&mut self.layout_cache, tid, b, false, None);
                    }
                }
                apply_ui(&mut self.layout_cache, &self.ui_browser, false, None);
            } else if show_active_web {
                // Keep UI shell covering full chrome frame when sidebars/status bar are open,
                // or strictly top bar when no side/bottom insets exist.
                let ui_rect = if left_w > 0 || right_w > 0 || bottom_h > 0 {
                    (0, 0, w, h)
                } else {
                    (0, 0, w, bar_h.max(1))
                };
                apply_ui(&mut self.layout_cache, &self.ui_browser, true, Some(ui_rect));

                // Multi-pane Split View support via `singularity_core::SplitLayoutTree`
                let split_rects: Option<HashMap<u64, (i32, i32, u32, u32)>> =
                    self.split_layout.as_ref().and_then(|tree| {
                        let panes = tree.compute_pane_rects(
                            content_x as f32,
                            content_y as f32,
                            content_w as f32,
                            content_h as f32,
                            4.0,
                        );
                        if panes.len() >= 2
                            && panes.iter().any(|(tid, _, _, _, _)| *tid == self.active_tab_id)
                        {
                            Some(
                                panes
                                    .into_iter()
                                    .map(|(tid, rx, ry, rw, rh)| {
                                        (
                                            tid,
                                            (
                                                rx.round() as i32,
                                                ry.round() as i32,
                                                rw.round().max(1.0) as u32,
                                                rh.round().max(1.0) as u32,
                                            ),
                                        )
                                    })
                                    .collect(),
                            )
                        } else {
                            None
                        }
                    });

                for (&tid, b) in &self.tab_browsers {
                    if let Some(ref map) = split_rects {
                        if let Some(&rect) = map.get(&tid) {
                            apply_tab(&mut self.layout_cache, tid, b, true, Some(rect));
                        } else {
                            apply_tab(&mut self.layout_cache, tid, b, false, None);
                        }
                    } else if tid == self.active_tab_id {
                        apply_tab(
                            &mut self.layout_cache,
                            tid,
                            b,
                            true,
                            Some((content_x, content_y, content_w, content_h)),
                        );
                    } else {
                        apply_tab(&mut self.layout_cache, tid, b, false, None);
                    }
                }
            } else {
                // Show & expand dark OLED UI browser BEFORE hiding content tabs (zero white flash).
                apply_ui(&mut self.layout_cache, &self.ui_browser, true, Some((0, 0, w, h)));
                for (&tid, b) in &self.tab_browsers {
                    apply_tab(&mut self.layout_cache, tid, b, false, None);
                }
                self.ui_browser.focus();
            }
        }

        fn sync_maximized(&mut self, force: bool) {
            let is_max = self.window.is_maximized() || self.window.fullscreen().is_some();
            if force || self.last_maximized != Some(is_max) {
                self.last_maximized = Some(is_max);
                emit_ui_sync(&self.ui_browser, &serde_json::json!({ "maximized": is_max }));
            }
        }

        fn apply_fullscreen(&mut self, prev_fs: bool, next_fs: bool) {
            if !prev_fs && next_fs {
                self.was_maximized_before_fs = self.window.is_maximized();
                self.window.set_fullscreen(Some(Fullscreen::Borderless(None)));
            } else if prev_fs && !next_fs {
                self.window.set_fullscreen(None);
                if self.was_maximized_before_fs {
                    self.window.set_maximized(true);
                }
            }
            ensure_win32_clip_children(self.window.hwnd() as *mut core::ffi::c_void);
            self.layout_cache.invalidate_ui();
            self.sync_layout();
            self.sync_maximized(false);
            emit_ui_sync(&self.ui_browser, &serde_json::json!({ "fullscreen": next_fs }));
        }

        fn capture_geometry(
            &self,
            server_cfg: &ServerConfig,
            shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
        ) {
            if self.window.fullscreen().is_some() {
                return;
            }
            let phys = self.window.inner_size();
            if phys.width == 0 || phys.height == 0 {
                return;
            }
            let is_max = self.window.is_maximized();
            let pos = self.window.outer_position().ok();

            if let Ok(mut map) = server_cfg.window_sessions.lock() {
                if let Some(sess) = map.get_mut(&self.session_id) {
                    sess.geometry.maximized = is_max;
                    if !is_max {
                        if let Some(p) = pos {
                            sess.geometry.pos_x = Some(p.x);
                            sess.geometry.pos_y = Some(p.y);
                        }
                        sess.geometry.width = Some(phys.width.max(480));
                        sess.geometry.height = Some(phys.height.max(360));
                    }
                }
            }
            if let Ok(mut shell) = shared_shell.lock() {
                if shell.roaming.window_id() == self.session_id {
                    shell.roaming.window_geometry.maximized = is_max;
                    if !is_max {
                        if let Some(p) = pos {
                            shell.roaming.window_geometry.pos_x = Some(p.x);
                            shell.roaming.window_geometry.pos_y = Some(p.y);
                        }
                        shell.roaming.window_geometry.width = Some(phys.width.max(480));
                        shell.roaming.window_geometry.height = Some(phys.height.max(360));
                    }
                }
            }
        }
    }

    fn emit_ui_sync(ui_b: &CefBrowserHandle, payload: &serde_json::Value) {
        ui_b.evaluate_script(&format!(
            "window.__singularitySyncWeb && window.__singularitySyncWeb({});",
            payload
        ));
    }

    fn read_live_http_url(b: &TabBrowser) -> Option<String> {
        let u = b.url()?;
        if u.starts_with("https://") || u.starts_with("http://") {
            Some(u)
        } else {
            None
        }
    }

    #[repr(C)]
    struct WinPoint {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetAsyncKeyState(vkey: i32) -> i16;
        fn CreatePopupMenu() -> *mut core::ffi::c_void;
        fn AppendMenuW(
            hmenu: *mut core::ffi::c_void,
            uflags: u32,
            uid_new_item: usize,
            lp_new_item: *const u16,
        ) -> i32;
        fn TrackPopupMenuEx(
            hmenu: *mut core::ffi::c_void,
            fu_flags: u32,
            x: i32,
            y: i32,
            hwnd: *mut core::ffi::c_void,
            lptpm: *mut core::ffi::c_void,
        ) -> i32;
        fn DestroyMenu(hmenu: *mut core::ffi::c_void) -> i32;
        fn GetCursorPos(lp_point: *mut WinPoint) -> i32;
        fn SetForegroundWindow(hwnd: *mut core::ffi::c_void) -> i32;
        fn PostMessageW(
            hwnd: *mut core::ffi::c_void,
            msg: u32,
            wparam: usize,
            lparam: isize,
        ) -> i32;
        fn GetWindowRect(hwnd: *mut core::ffi::c_void, lp_rect: *mut WinRect) -> i32;
        fn IsWindow(hwnd: *mut core::ffi::c_void) -> i32;
        fn IsWindowVisible(hwnd: *mut core::ffi::c_void) -> i32;
        fn IsIconic(hwnd: *mut core::ffi::c_void) -> i32;
        fn ShowWindow(hwnd: *mut core::ffi::c_void, n_cmd_show: i32) -> i32;
        fn WindowFromPoint(pt: WinPoint) -> *mut core::ffi::c_void;
        fn GetAncestor(hwnd: *mut core::ffi::c_void, ga_flags: u32) -> *mut core::ffi::c_void;
    }

    fn enable_win32_dark_menus() {
        #[repr(C)]
        struct RtlOsVersionInfoW {
            dw_os_version_info_size: u32,
            dw_major_version: u32,
            dw_minor_version: u32,
            dw_build_number: u32,
            dw_platform_id: u32,
            sz_csd_version: [u16; 128],
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn LoadLibraryExW(
                lp_lib_file_name: *const u16,
                hfile: *mut core::ffi::c_void,
                dw_flags: u32,
            ) -> *mut core::ffi::c_void;
            fn GetProcAddress(
                hmodule: *mut core::ffi::c_void,
                lp_proc_name: *const u8,
            ) -> *mut core::ffi::c_void;
        }
        const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
        const MIN_WIN10_1903_BUILD: u32 = 18362;
        let ntdll_name: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let lib_name: Vec<u16> = "uxtheme.dll\0".encode_utf16().collect();
        unsafe {
            // Ordinals 135 (SetPreferredAppMode) and 136 (FlushMenuThemes) changed ABI on
            // Windows 10 1903 (build 18362). Guard strictly via RtlGetVersion before calling.
            let h_ntdll = LoadLibraryExW(
                ntdll_name.as_ptr(),
                core::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            if h_ntdll.is_null() {
                return;
            }
            let p_rtl = GetProcAddress(h_ntdll, b"RtlGetVersion\0".as_ptr());
            if p_rtl.is_null() {
                return;
            }
            let rtl_get_version: unsafe extern "system" fn(*mut RtlOsVersionInfoW) -> i32 =
                core::mem::transmute(p_rtl);
            let mut info = RtlOsVersionInfoW {
                dw_os_version_info_size: core::mem::size_of::<RtlOsVersionInfoW>() as u32,
                dw_major_version: 0,
                dw_minor_version: 0,
                dw_build_number: 0,
                dw_platform_id: 0,
                sz_csd_version: [0u16; 128],
            };
            if rtl_get_version(&mut info) != 0
                || info.dw_major_version < 10
                || (info.dw_major_version == 10 && info.dw_build_number < MIN_WIN10_1903_BUILD)
            {
                return;
            }

            let hmod = LoadLibraryExW(
                lib_name.as_ptr(),
                core::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            if hmod.is_null() {
                return;
            }
            let p135 = GetProcAddress(hmod, 135usize as *const u8);
            if !p135.is_null() {
                let set_mode: extern "system" fn(i32) -> i32 = core::mem::transmute(p135);
                let _ = set_mode(2);
            }
            let p136 = GetProcAddress(hmod, 136usize as *const u8);
            if !p136.is_null() {
                let flush: extern "system" fn() = core::mem::transmute(p136);
                flush();
            }
        }
    }

    fn apply_win32_black_class_brush(hwnd: *mut core::ffi::c_void) {
        if hwnd.is_null() {
            return;
        }
        #[link(name = "gdi32")]
        extern "system" {
            fn GetStockObject(i: i32) -> *mut core::ffi::c_void;
        }
        #[link(name = "user32")]
        extern "system" {
            fn SetClassLongPtrW(
                hwnd: *mut core::ffi::c_void,
                n_index: i32,
                dw_new_long: isize,
            ) -> usize;
        }
        const BLACK_BRUSH: i32 = 4;
        const GCLP_HBRBACKGROUND: i32 = -10;
        unsafe {
            let black = GetStockObject(BLACK_BRUSH);
            if !black.is_null() {
                let _ = SetClassLongPtrW(hwnd, GCLP_HBRBACKGROUND, black as isize);
            }
        }
    }

    fn ensure_win32_clip_children(hwnd: *mut core::ffi::c_void) {
        if hwnd.is_null() {
            return;
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetWindowLongPtrW(hwnd: *mut core::ffi::c_void, n_index: i32) -> isize;
            fn SetWindowLongPtrW(
                hwnd: *mut core::ffi::c_void,
                n_index: i32,
                dw_new_long: isize,
            ) -> isize;
            fn SetWindowPos(
                hwnd: *mut core::ffi::c_void,
                hwnd_insert_after: *mut core::ffi::c_void,
                x: i32,
                y: i32,
                cx: i32,
                cy: i32,
                uflags: u32,
            ) -> i32;
        }
        const GWL_STYLE: i32 = -16;
        const WS_CLIPCHILDREN: isize = 0x0200_0000;
        const WS_CLIPSIBLINGS: isize = 0x0400_0000;
        const SWP_NOSIZE: u32 = 0x0001;
        const SWP_NOMOVE: u32 = 0x0002;
        const SWP_NOZORDER: u32 = 0x0004;
        const SWP_NOACTIVATE: u32 = 0x0010;
        const SWP_FRAMECHANGED: u32 = 0x0020;
        unsafe {
            let cur = GetWindowLongPtrW(hwnd, GWL_STYLE);
            let want = cur | WS_CLIPCHILDREN | WS_CLIPSIBLINGS;
            if want != cur {
                let _ = SetWindowLongPtrW(hwnd, GWL_STYLE, want);
                let _ = SetWindowPos(
                    hwnd,
                    core::ptr::null_mut(),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                );
            }
        }
    }

    fn has_win32_clip_children(hwnd: *mut core::ffi::c_void) -> bool {
        if hwnd.is_null() {
            return false;
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetWindowLongPtrW(hwnd: *mut core::ffi::c_void, n_index: i32) -> isize;
        }
        const GWL_STYLE: i32 = -16;
        const WS_CLIPCHILDREN: isize = 0x0200_0000;
        unsafe { (GetWindowLongPtrW(hwnd, GWL_STYLE) & WS_CLIPCHILDREN) != 0 }
    }

    /// Safely destroys ONLY an embedded `WS_CHILD` CEF browser HWND on the main UI thread so
    /// closing a single tab frees 100% of Chromium resources without ever posting `WM_CLOSE` to
    /// the top-level parent `tao` browser window.
    fn destroy_cef_child_hwnd(hwnd_isize: isize) {
        if hwnd_isize == 0 {
            return;
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetWindowLongPtrW(hwnd: *mut core::ffi::c_void, n_index: i32) -> isize;
            fn DestroyWindow(hwnd: *mut core::ffi::c_void) -> i32;
        }
        const GWL_STYLE: i32 = -16;
        const WS_CHILD: isize = 0x4000_0000;
        let hwnd = hwnd_isize as *mut core::ffi::c_void;
        unsafe {
            if IsWindow(hwnd) != 0 && (GetWindowLongPtrW(hwnd, GWL_STYLE) & WS_CHILD) != 0 {
                let _ = DestroyWindow(hwnd);
            }
        }
    }

    /// Captures rendered pixels of a Win32 window via `PrintWindow(PW_RENDERFULLCONTENT)` and
    /// returns `(capture_ok, width, height, bar_non_black_pixels, total_non_black_pixels, max_luma)`.
    fn capture_window_non_black_pixels(
        hwnd: *mut core::ffi::c_void,
    ) -> (bool, i32, i32, usize, usize, u8) {
        if hwnd.is_null() {
            return (false, 0, 0, 0, 0, 0);
        }
        #[repr(C)]
        struct BitmapInfoHeader {
            bi_size: u32,
            bi_width: i32,
            bi_height: i32,
            bi_planes: u16,
            bi_bit_count: u16,
            bi_compression: u32,
            bi_size_image: u32,
            bi_x_pels_per_meter: i32,
            bi_y_pels_per_meter: i32,
            bi_clr_used: u32,
            bi_clr_important: u32,
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetDC(hwnd: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
            fn ReleaseDC(hwnd: *mut core::ffi::c_void, hdc: *mut core::ffi::c_void) -> i32;
            fn PrintWindow(
                hwnd: *mut core::ffi::c_void,
                hdc_blt: *mut core::ffi::c_void,
                n_flags: u32,
            ) -> i32;
        }
        #[link(name = "gdi32")]
        extern "system" {
            fn CreateCompatibleDC(hdc: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
            fn CreateCompatibleBitmap(
                hdc: *mut core::ffi::c_void,
                cx: i32,
                cy: i32,
            ) -> *mut core::ffi::c_void;
            fn SelectObject(
                hdc: *mut core::ffi::c_void,
                h: *mut core::ffi::c_void,
            ) -> *mut core::ffi::c_void;
            fn DeleteObject(ho: *mut core::ffi::c_void) -> i32;
            fn DeleteDC(hdc: *mut core::ffi::c_void) -> i32;
            fn GetDIBits(
                hdc: *mut core::ffi::c_void,
                hbm: *mut core::ffi::c_void,
                start: u32,
                c_lines: u32,
                lpv_bits: *mut core::ffi::c_void,
                lpbmi: *mut BitmapInfoHeader,
                usage: u32,
            ) -> i32;
        }
        const PW_RENDERFULLCONTENT: u32 = 0x0000_0002;
        const BI_RGB: u32 = 0;
        const DIB_RGB_COLORS: u32 = 0;

        let mut rc = WinRect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        unsafe {
            if GetWindowRect(hwnd, &mut rc) == 0 {
                return (false, 0, 0, 0, 0, 0);
            }
            let w = (rc.right - rc.left).clamp(0, 4096);
            let h = (rc.bottom - rc.top).clamp(0, 4096);
            if w <= 0 || h <= 0 {
                return (false, w, h, 0, 0, 0);
            }
            let wnd_dc = GetDC(hwnd);
            if wnd_dc.is_null() {
                return (false, w, h, 0, 0, 0);
            }
            let mem_dc = CreateCompatibleDC(wnd_dc);
            if mem_dc.is_null() {
                let _ = ReleaseDC(hwnd, wnd_dc);
                return (false, w, h, 0, 0, 0);
            }
            let bmp = CreateCompatibleBitmap(wnd_dc, w, h);
            if bmp.is_null() {
                let _ = DeleteDC(mem_dc);
                let _ = ReleaseDC(hwnd, wnd_dc);
                return (false, w, h, 0, 0, 0);
            }
            let old = SelectObject(mem_dc, bmp);
            let pw_ok = PrintWindow(hwnd, mem_dc, PW_RENDERFULLCONTENT) != 0;
            let mut buf = vec![0u8; (w as usize) * (h as usize) * 4];
            let mut bmi = BitmapInfoHeader {
                bi_size: core::mem::size_of::<BitmapInfoHeader>() as u32,
                bi_width: w,
                bi_height: -h, // top-down DIB
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: BI_RGB,
                bi_size_image: 0,
                bi_x_pels_per_meter: 0,
                bi_y_pels_per_meter: 0,
                bi_clr_used: 0,
                bi_clr_important: 0,
            };
            let dib_ok = pw_ok
                && GetDIBits(
                    mem_dc,
                    bmp,
                    0,
                    h as u32,
                    buf.as_mut_ptr() as *mut core::ffi::c_void,
                    &mut bmi,
                    DIB_RGB_COLORS,
                ) > 0;
            let _ = SelectObject(mem_dc, old);
            let _ = DeleteObject(bmp);
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(hwnd, wnd_dc);

            if !dib_ok {
                return (false, w, h, 0, 0, 0);
            }
            let bar_rows = (64i32).min(h) as usize;
            let mut bar_non_black = 0usize;
            let mut total_non_black = 0usize;
            let mut max_luma = 0u8;
            for y in 0..(h as usize) {
                let row_off = y * (w as usize) * 4;
                for x in 0..(w as usize) {
                    let i = row_off + x * 4;
                    let b = buf[i];
                    let g = buf[i + 1];
                    let r = buf[i + 2];
                    let luma = r.max(g).max(b);
                    if luma > max_luma {
                        max_luma = luma;
                    }
                    if luma > 8 {
                        total_non_black += 1;
                        if y < bar_rows {
                            bar_non_black += 1;
                        }
                    }
                }
            }
            (true, w, h, bar_non_black, total_non_black, max_luma)
        }
    }

    fn enable_win32_immersive_dark_window(hwnd: *mut core::ffi::c_void) {
        apply_win32_black_class_brush(hwnd);
        ensure_win32_clip_children(hwnd);
        if hwnd.is_null() {
            return;
        }
        #[link(name = "dwmapi")]
        extern "system" {
            fn DwmSetWindowAttribute(
                hwnd: *mut core::ffi::c_void,
                dw_attribute: u32,
                pv_attribute: *const core::ffi::c_void,
                cb_attribute: u32,
            ) -> i32;
        }
        const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
        const DWMWA_BORDER_COLOR: u32 = 34;
        const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;
        let dark: u32 = 1;
        let no_border: u32 = DWMWA_COLOR_NONE;
        unsafe {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                &dark as *const u32 as *const core::ffi::c_void,
                core::mem::size_of::<u32>() as u32,
            );
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_BORDER_COLOR,
                &no_border as *const u32 as *const core::ffi::c_void,
                core::mem::size_of::<u32>() as u32,
            );
        }
    }

    fn resolve_user_downloads_dir() -> std::path::PathBuf {
        resolve_downloads_dir()
    }

    fn choose_unique_download_path(
        downloads_dir: &Path,
        suggested_name: &str,
        uri: &str,
    ) -> (std::path::PathBuf, String) {
        let raw_name = if !suggested_name.trim().is_empty() {
            suggested_name.trim().to_string()
        } else {
            uri.split(['?', '#'])
                .next()
                .and_then(|base| base.rsplit('/').next())
                .filter(|s| !s.trim().is_empty())
                .map(url_decode)
                .unwrap_or_else(|| "download.bin".to_string())
        };

        let clean: String = raw_name
            .chars()
            .filter(|c| {
                !c.is_control()
                    && !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
            })
            .take(180)
            .collect();
        let trimmed = clean.trim_matches(|c: char| c.is_whitespace() || c == '.');
        let safe_base = if trimmed.is_empty() {
            "download.bin".to_string()
        } else if is_windows_reserved_device_name(trimmed) {
            format!("_{}", trimmed)
        } else {
            trimmed.to_string()
        };

        let candidate = downloads_dir.join(&safe_base);
        if !candidate.exists() {
            return (candidate, safe_base);
        }

        let (stem, ext) = match safe_base.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() && e.len() <= 16 => (s.to_string(), format!(".{}", e)),
            _ => (safe_base.clone(), String::new()),
        };
        for i in 1..=999u32 {
            let numbered = format!("{} ({}){}", stem, i, ext);
            let p = downloads_dir.join(&numbered);
            if !p.exists() {
                return (p, numbered);
            }
        }
        (candidate, safe_base)
    }

    fn reveal_download_in_explorer(raw_path: &str) {
        let trimmed = raw_path.trim();
        if trimmed.is_empty()
            || trimmed.bytes().any(|b| b <= 0x1f || b == 0x7f || b == b'"')
            || trimmed.starts_with("\\\\")
            || trimmed.starts_with("//")
        {
            return;
        }
        let downloads_dir = resolve_user_downloads_dir();
        let Ok(canon_downloads) = std::fs::canonicalize(&downloads_dir) else {
            return;
        };
        let target = std::path::Path::new(trimmed);
        let Ok(canon_target) = std::fs::canonicalize(target) else {
            return;
        };
        if !canon_target.starts_with(&canon_downloads) {
            return;
        }
        let canon_str = canon_target.to_string_lossy();
        if canon_str.to_ascii_uppercase().starts_with("\\\\?\\UNC\\") {
            return;
        }
        let explorer_path = canon_str.strip_prefix("\\\\?\\").unwrap_or(&canon_str);
        if explorer_path.is_empty()
            || explorer_path.starts_with("\\\\")
            || explorer_path.starts_with("//")
            || explorer_path
                .bytes()
                .any(|b| b <= 0x1f || b == 0x7f || b == b'"')
        {
            return;
        }

        use std::os::windows::ffi::OsStrExt;
        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: *mut core::ffi::c_void,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }
        let op: Vec<u16> = std::ffi::OsStr::new("open")
            .encode_wide()
            .chain(Some(0))
            .collect();
        let exe: Vec<u16> = std::ffi::OsStr::new("explorer.exe")
            .encode_wide()
            .chain(Some(0))
            .collect();
        let params_str = format!("/select,\"{}\"", explorer_path);
        let params: Vec<u16> = std::ffi::OsStr::new(&params_str)
            .encode_wide()
            .chain(Some(0))
            .collect();
        unsafe {
            let _ = ShellExecuteW(
                core::ptr::null_mut(),
                op.as_ptr(),
                exe.as_ptr(),
                params.as_ptr(),
                core::ptr::null(),
                1,
            );
        }
    }

    fn get_win32_cursor_pos() -> (i32, i32) {
        let mut pt = WinPoint { x: 0, y: 0 };
        unsafe {
            let _ = GetCursorPos(&mut pt);
        }
        (pt.x, pt.y)
    }

    fn bring_win32_window_to_front(hwnd: isize) {
        if hwnd == 0 {
            return;
        }
        const SW_RESTORE: i32 = 9;
        let ptr = hwnd as *mut core::ffi::c_void;
        unsafe {
            if IsIconic(ptr) != 0 {
                let _ = ShowWindow(ptr, SW_RESTORE);
            }
            let _ = SetForegroundWindow(ptr);
        }
    }

    fn get_win32_foreground_hwnd() -> *mut core::ffi::c_void {
        #[link(name = "user32")]
        extern "system" {
            fn GetForegroundWindow() -> *mut core::ffi::c_void;
        }
        unsafe { GetForegroundWindow() }
    }

    /// Returns `true` when Win32 foreground, active window, or keyboard focus belongs to
    /// `popup_hwnd`, any of its embedded child CEF HWNDs (`Chrome_WidgetWin_0` /
    /// `Chrome_RenderWidgetHostHWND`), or an owned dropdown/dialog window.
    fn is_win32_focus_inside_popup(popup_hwnd: *mut core::ffi::c_void) -> bool {
        if popup_hwnd.is_null() {
            return false;
        }
        #[link(name = "user32")]
        extern "system" {
            fn GetForegroundWindow() -> *mut core::ffi::c_void;
            fn GetFocus() -> *mut core::ffi::c_void;
            fn GetActiveWindow() -> *mut core::ffi::c_void;
            fn IsChild(
                parent: *mut core::ffi::c_void,
                child: *mut core::ffi::c_void,
            ) -> i32;
            fn GetAncestor(
                hwnd: *mut core::ffi::c_void,
                ga_flags: u32,
            ) -> *mut core::ffi::c_void;
            fn GetWindow(
                hwnd: *mut core::ffi::c_void,
                u_cmd: u32,
            ) -> *mut core::ffi::c_void;
        }
        const GA_ROOT: u32 = 2;
        const GA_ROOTOWNER: u32 = 3;
        const GW_OWNER: u32 = 4;
        unsafe {
            let belongs = |h: *mut core::ffi::c_void| -> bool {
                if h.is_null() {
                    return false;
                }
                h == popup_hwnd
                    || IsChild(popup_hwnd, h) != 0
                    || GetAncestor(h, GA_ROOT) == popup_hwnd
                    || GetAncestor(h, GA_ROOTOWNER) == popup_hwnd
                    || GetWindow(h, GW_OWNER) == popup_hwnd
            };
            belongs(GetForegroundWindow())
                || belongs(GetFocus())
                || belongs(GetActiveWindow())
        }
    }

    /// Opens the native Windows file chooser filtered for `manifest.json`, `.crx`, and `.zip`.
    /// Runs with a null owner HWND on a worker thread to avoid cross-thread modal input deadlocks.
    fn pick_win32_extension_file() -> Option<String> {
        #[repr(C)]
        struct OpenFileNameW {
            l_struct_size: u32,
            hwnd_owner: *mut core::ffi::c_void,
            h_instance: *mut core::ffi::c_void,
            lpstr_filter: *const u16,
            lpstr_custom_filter: *mut u16,
            n_max_cust_filter: u32,
            n_filter_index: u32,
            lpstr_file: *mut u16,
            n_max_file: u32,
            lpstr_file_title: *mut u16,
            n_max_file_title: u32,
            lpstr_initial_dir: *const u16,
            lpstr_title: *const u16,
            flags: u32,
            n_file_offset: u16,
            n_file_extension: u16,
            lpstr_def_ext: *const u16,
            l_cust_data: isize,
            lpfn_hook: *const core::ffi::c_void,
            lp_template_name: *const u16,
            pv_reserved: *mut core::ffi::c_void,
            dw_reserved: u32,
            flags_ex: u32,
        }
        #[link(name = "comdlg32")]
        extern "system" {
            fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
        }
        const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
        const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
        const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
        const OFN_EXPLORER: u32 = 0x0008_0000;

        let filter: Vec<u16> =
            "Chrome Extension (manifest.json, *.crx, *.zip)\0manifest.json;*.json;*.crx;*.zip\0Extension Manifest (manifest.json, *.json)\0manifest.json;*.json\0All Files (*.*)\0*.*\0\0"
                .encode_utf16()
                .collect();
        let title: Vec<u16> =
            "Select Chrome Extension (manifest.json, .crx, or .zip)\0"
                .encode_utf16()
                .collect();
        let mut file_buf = vec![0u16; 4096];

        let mut ofn = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: std::ptr::null_mut(),
            h_instance: std::ptr::null_mut(),
            lpstr_filter: filter.as_ptr(),
            lpstr_custom_filter: std::ptr::null_mut(),
            n_max_cust_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: std::ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: std::ptr::null(),
            lpstr_title: title.as_ptr(),
            flags: OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: std::ptr::null(),
            l_cust_data: 0,
            lpfn_hook: std::ptr::null(),
            lp_template_name: std::ptr::null(),
            pv_reserved: std::ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };

        let ok = unsafe { GetOpenFileNameW(&mut ofn) };
        if ok == 0 {
            return None;
        }
        let len = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
        if len == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&file_buf[..len]))
    }

    /// Opens the native Windows folder chooser for an unpacked Chrome extension directory.
    fn pick_win32_extension_folder() -> Option<String> {
        #[repr(C)]
        struct BrowseInfoW {
            hwnd_owner: *mut core::ffi::c_void,
            pidl_root: *const core::ffi::c_void,
            psz_display_name: *mut u16,
            lpsz_title: *const u16,
            ul_flags: u32,
            lpfn: *const core::ffi::c_void,
            lparam: isize,
            i_image: i32,
        }
        #[link(name = "ole32")]
        extern "system" {
            fn CoInitializeEx(pv_reserved: *mut core::ffi::c_void, dw_co_init: u32) -> i32;
            fn CoTaskMemFree(pv: *mut core::ffi::c_void);
            fn CoUninitialize();
        }
        #[link(name = "shell32")]
        extern "system" {
            fn SHBrowseForFolderW(lpbi: *mut BrowseInfoW) -> *mut core::ffi::c_void;
            fn SHGetPathFromIDListW(
                pidl: *const core::ffi::c_void,
                psz_path: *mut u16,
            ) -> i32;
        }
        const COINIT_APARTMENTTHREADED: u32 = 0x2;
        const BIF_RETURNONLYFSDIRS: u32 = 0x0001;
        const BIF_NEWDIALOGSTYLE: u32 = 0x0040;
        const BIF_NONEWFOLDERBUTTON: u32 = 0x0200;

        let hr = unsafe { CoInitializeEx(std::ptr::null_mut(), COINIT_APARTMENTTHREADED) };
        let com_inited = hr == 0 || hr == 1;

        let title: Vec<u16> =
            "Select Unpacked Chrome Extension Folder (containing manifest.json)\0"
                .encode_utf16()
                .collect();
        let mut display_buf = [0u16; 260];
        let mut bi = BrowseInfoW {
            hwnd_owner: std::ptr::null_mut(),
            pidl_root: std::ptr::null(),
            psz_display_name: display_buf.as_mut_ptr(),
            lpsz_title: title.as_ptr(),
            ul_flags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_NONEWFOLDERBUTTON,
            lpfn: std::ptr::null(),
            lparam: 0,
            i_image: 0,
        };

        let result = unsafe {
            let pidl = SHBrowseForFolderW(&mut bi);
            if pidl.is_null() {
                None
            } else {
                let mut path_buf = vec![0u16; 1024];
                let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr());
                CoTaskMemFree(pidl);
                if ok != 0 {
                    let len = path_buf
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(path_buf.len());
                    if len > 0 {
                        Some(String::from_utf16_lossy(&path_buf[..len]))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        };

        if com_inited {
            unsafe {
                CoUninitialize();
            }
        }
        result
    }

    fn is_cursor_clicking_top_bar(window: &Window) -> bool {
        const VK_LBUTTON: i32 = 0x01;
        let lbutton_down = unsafe { ((GetAsyncKeyState(VK_LBUTTON) as u16) & 0x8000) != 0 };
        if !lbutton_down {
            return false;
        }
        let Ok(inner_pos) = window.inner_position() else {
            return false;
        };
        let size = window.inner_size();
        let scale = window.scale_factor();
        let bar_h = ((APPLE_BAR_LOGICAL_HEIGHT * scale).round() as i32).max(1);
        let (cx, cy) = get_win32_cursor_pos();
        cx >= inner_pos.x
            && cx <= inner_pos.x + size.width as i32
            && cy >= inner_pos.y
            && cy < inner_pos.y + bar_h
    }

    /// Detects whether screen point `(px, py)` lands on another visible in-process Singularity window.
    fn find_peer_in_process_window(
        windows: &HashMap<WindowId, BrowserWindowState>,
        exclude: WindowId,
        px: i32,
        py: i32,
    ) -> Option<WindowId> {
        const GA_ROOT: u32 = 2;
        let hit_root = unsafe {
            let raw = WindowFromPoint(WinPoint { x: px, y: py });
            if raw.is_null() {
                0isize
            } else {
                let root = GetAncestor(raw, GA_ROOT);
                (if root.is_null() { raw } else { root }) as isize
            }
        };
        if hit_root != 0 {
            for (&wid, st) in windows {
                if wid != exclude && st.window.hwnd() == hit_root {
                    return Some(wid);
                }
            }
        }
        for (&wid, st) in windows {
            if wid == exclude {
                continue;
            }
            let ptr = st.window.hwnd() as *mut core::ffi::c_void;
            let mut r = WinRect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            let ok = unsafe {
                IsWindowVisible(ptr) != 0
                    && IsIconic(ptr) == 0
                    && GetWindowRect(ptr, &mut r) != 0
            };
            if ok && px >= r.left - 8 && px <= r.right + 8 && py >= r.top - 28 && py <= r.bottom + 8
            {
                return Some(wid);
            }
        }
        None
    }

    fn encode_menu_wide(label: &str) -> Vec<u16> {
        let clean: String = label
            .chars()
            .filter(|&c| c != '\0' && (!c.is_control() || c == '\t'))
            .take(80)
            .collect();
        clean.encode_utf16().chain(Some(0)).collect()
    }

    fn escape_menu_ampersand(s: &str, is_fr: bool) -> String {
        let clean: String = s
            .chars()
            .filter(|c| !c.is_control())
            .take(40)
            .collect();
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            if is_fr {
                "Groupe sans nom".to_string()
            } else {
                "Unnamed group".to_string()
            }
        } else {
            trimmed.replace('&', "&&")
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn show_native_tab_context_menu(
        hwnd: *mut core::ffi::c_void,
        kind: &str,
        tab_in_group: bool,
        can_reopen: bool,
        is_unloaded: bool,
        group_collapsed: bool,
        groups: &[CtxGroupItem],
        other_window_ids: &[String],
        is_fr: bool,
    ) -> Option<(&'static str, Option<String>)> {
        const MF_STRING: u32 = 0x0000;
        const MF_GRAYED: u32 = 0x0001;
        const MF_POPUP: u32 = 0x0010;
        const MF_SEPARATOR: u32 = 0x0800;
        const TPM_LEFTALIGN: u32 = 0x0000;
        const TPM_TOPALIGN: u32 = 0x0000;
        const TPM_RIGHTBUTTON: u32 = 0x0002;
        const TPM_RETURNCMD: u32 = 0x0100;
        const WM_NULL: u32 = 0x0000;

        let t = |en: &'static str, fr: &'static str| if is_fr { fr } else { en };

        unsafe {
            let hmenu = CreatePopupMenu();
            if hmenu.is_null() {
                return None;
            }
            let add_item = |m: *mut core::ffi::c_void, id: usize, label: &str, disabled: bool| {
                let wide = encode_menu_wide(label);
                let flags = if disabled {
                    MF_STRING | MF_GRAYED
                } else {
                    MF_STRING
                };
                AppendMenuW(m, flags, id, wide.as_ptr());
            };
            let add_sep = |m: *mut core::ffi::c_void| {
                AppendMenuW(m, MF_SEPARATOR, 0, core::ptr::null());
            };

            let mut group_id_map: Vec<(usize, String)> = Vec::new();
            let mut win_id_map: Vec<(usize, String)> = Vec::new();

            match kind {
                "tab" => {
                    add_item(hmenu, 101, t("New tab to the right", "Nouvel onglet à droite"), false);
                    add_item(hmenu, 102, t("Duplicate tab", "Dupliquer l'onglet"), false);
                    add_item(hmenu, 103, t("Reload\tCtrl+R", "Recharger\tCtrl+R"), false);
                    add_item(
                        hmenu,
                        104,
                        if is_unloaded {
                            t("Wake tab", "Réveiller l'onglet")
                        } else {
                            t("Put to sleep (free RAM)", "Mettre en veille (libérer RAM)")
                        },
                        false,
                    );
                    add_sep(hmenu);
                    add_item(
                        hmenu,
                        109,
                        t("Move tab to new window", "Déplacer dans une nouvelle fenêtre"),
                        false,
                    );
                    if !other_window_ids.is_empty() {
                        let wsub = CreatePopupMenu();
                        if !wsub.is_null() {
                            for (idx, wid_str) in other_window_ids.iter().take(12).enumerate() {
                                let cmd_id = 601 + idx;
                                let label = if is_fr {
                                    format!("Fenêtre Singularity #{}", idx + 1)
                                } else {
                                    format!("Singularity Window #{}", idx + 1)
                                };
                                add_item(wsub, cmd_id, &label, false);
                                win_id_map.push((cmd_id, wid_str.clone()));
                            }
                            let wsub_label = encode_menu_wide(t(
                                "Move tab to another window",
                                "Déplacer vers une autre fenêtre",
                            ));
                            AppendMenuW(hmenu, MF_POPUP, wsub as usize, wsub_label.as_ptr());
                        }
                    }

                    let sub = CreatePopupMenu();
                    if !sub.is_null() {
                        add_item(sub, 200, t("+ New group...", "+ Nouveau groupe..."), false);
                        if !groups.is_empty() {
                            add_sep(sub);
                            for (idx, g) in groups.iter().take(24).enumerate() {
                                let cmd_id = 201 + idx;
                                let safe_title = escape_menu_ampersand(&g.title, is_fr);
                                add_item(sub, cmd_id, &safe_title, false);
                                group_id_map.push((cmd_id, g.id.clone()));
                            }
                        }
                        if tab_in_group {
                            add_sep(sub);
                            add_item(sub, 299, t("Remove from group", "Retirer du groupe"), false);
                        }
                        let sub_label = encode_menu_wide(t("Add tab to group", "Ajouter à un groupe"));
                        AppendMenuW(hmenu, MF_POPUP, sub as usize, sub_label.as_ptr());
                    }

                    add_sep(hmenu);
                    add_item(
                        hmenu,
                        105,
                        t("Reopen closed tab\tCtrl+Shift+T", "Rouvrir l'onglet fermé\tCtrl+Shift+T"),
                        !can_reopen,
                    );
                    add_sep(hmenu);
                    add_item(hmenu, 106, t("Close tab\tCtrl+W", "Fermer l'onglet\tCtrl+W"), false);
                    add_item(hmenu, 107, t("Close other tabs", "Fermer les autres onglets"), false);
                    add_item(hmenu, 108, t("Close tabs to the right", "Fermer les onglets à droite"), false);
                }
                "group" => {
                    add_item(hmenu, 301, t("Rename / Group color...", "Renommer / Couleur du groupe..."), false);
                    add_item(hmenu, 302, t("New tab in group", "Nouvel onglet dans ce groupe"), false);
                    add_item(
                        hmenu,
                        303,
                        if group_collapsed {
                            t("Expand group", "Déplier le groupe")
                        } else {
                            t("Collapse group", "Réduire le groupe")
                        },
                        false,
                    );
                    add_sep(hmenu);
                    add_item(hmenu, 304, t("Ungroup", "Dissocier le groupe"), false);
                    add_item(hmenu, 305, t("Close group", "Fermer le groupe"), false);
                }
                _ => {
                    add_item(hmenu, 401, t("New tab\tCtrl+T", "Nouvel onglet\tCtrl+T"), false);
                    add_item(hmenu, 406, t("New window\tCtrl+N", "Nouvelle fenêtre\tCtrl+N"), false);
                    add_item(
                        hmenu,
                        402,
                        t("Reopen closed tab\tCtrl+Shift+T", "Rouvrir l'onglet fermé\tCtrl+Shift+T"),
                        !can_reopen,
                    );
                    add_sep(hmenu);
                    add_item(hmenu, 403, t("Create new group", "Créer un nouveau groupe"), false);
                    add_item(hmenu, 404, t("Sleep inactive tabs", "Mettre en veille les onglets inactifs"), false);
                    add_sep(hmenu);
                    add_item(hmenu, 405, t("Singularity Settings\tCtrl+,", "Paramètres Singularity\tCtrl+,"), false);
                }
            }

            let mut pt = WinPoint { x: 0, y: 0 };
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(hwnd);
            let selected = TrackPopupMenuEx(
                hmenu,
                TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
                pt.x,
                pt.y,
                hwnd,
                core::ptr::null_mut(),
            ) as usize;
            let _ = PostMessageW(hwnd, WM_NULL, 0, 0);
            let _ = DestroyMenu(hmenu);

            if selected == 0 {
                return None;
            }
            if let Some((_, gid)) = group_id_map.into_iter().find(|(id, _)| *id == selected) {
                return Some(("add_to_group", Some(gid)));
            }
            if let Some((_, wid)) = win_id_map.into_iter().find(|(id, _)| *id == selected) {
                return Some(("move_tab_to_window", Some(wid)));
            }
            let action = match selected {
                101 => "new_tab_right",
                102 => "duplicate_tab",
                103 => "reload_tab",
                104 => "unload_tab",
                105 => "reopen_closed_tab",
                106 => "close_tab",
                107 => "close_other_tabs",
                108 => "close_tabs_right",
                109 => "move_tab_new_window",
                200 => "add_to_new_group",
                299 => "remove_from_group",
                301 => "edit_group",
                302 => "new_tab_in_group",
                303 => "toggle_group_collapse",
                304 => "ungroup",
                305 => "close_group",
                401 => "new_tab",
                402 => "reopen_closed_tab",
                403 => "new_group_empty",
                404 => "unload_inactive",
                405 => "open_settings",
                406 => "new_window",
                _ => return None,
            };
            Some((action, None))
        }
    }

    fn show_native_extension_context_menu(
        hwnd: *mut core::ffi::c_void,
        has_popup: bool,
        has_options: bool,
        is_fr: bool,
    ) -> Option<&'static str> {
        const MF_STRING: u32 = 0x0000;
        const MF_GRAYED: u32 = 0x0001;
        const MF_SEPARATOR: u32 = 0x0800;
        const TPM_LEFTALIGN: u32 = 0x0000;
        const TPM_TOPALIGN: u32 = 0x0000;
        const TPM_RIGHTBUTTON: u32 = 0x0002;
        const TPM_RETURNCMD: u32 = 0x0100;
        const WM_NULL: u32 = 0x0000;

        let t = |en: &'static str, fr: &'static str| if is_fr { fr } else { en };

        unsafe {
            let hmenu = CreatePopupMenu();
            if hmenu.is_null() {
                return None;
            }
            let add_item = |m: *mut core::ffi::c_void, id: usize, label: &str, disabled: bool| {
                let wide = encode_menu_wide(label);
                let flags = if disabled {
                    MF_STRING | MF_GRAYED
                } else {
                    MF_STRING
                };
                AppendMenuW(m, flags, id, wide.as_ptr());
            };
            let add_sep = |m: *mut core::ffi::c_void| {
                AppendMenuW(m, MF_SEPARATOR, 0, core::ptr::null());
            };

            add_item(
                hmenu,
                501,
                t("Open extension popup", "Ouvrir le menu de l'extension"),
                !has_popup && !has_options,
            );
            if has_options {
                add_item(hmenu, 502, t("Extension options", "Options de l'extension"), false);
            }
            add_item(
                hmenu,
                506,
                t("Reload extension", "Actualiser l'extension"),
                false,
            );
            add_sep(hmenu);
            add_item(hmenu, 503, t("Unpin from toolbar", "Détacher de la barre d'outils"), false);
            add_item(hmenu, 504, t("Disable extension", "Désactiver l'extension"), false);
            add_sep(hmenu);
            add_item(hmenu, 505, t("Manage extensions...", "Gérer les extensions..."), false);

            let mut pt = WinPoint { x: 0, y: 0 };
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(hwnd);
            let selected = TrackPopupMenuEx(
                hmenu,
                TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
                pt.x,
                pt.y,
                hwnd,
                core::ptr::null_mut(),
            ) as usize;
            let _ = PostMessageW(hwnd, WM_NULL, 0, 0);
            let _ = DestroyMenu(hmenu);

            match selected {
                501 => Some("open_popup"),
                502 => Some("open_options"),
                503 => Some("unpin_ext"),
                504 => Some("disable_ext"),
                505 => Some("manage_ext"),
                506 => Some("reload_ext"),
                _ => None,
            }
        }
    }

    // Extension popup Escape dismissal, web keyboard shortcuts, and mouse back/forward buttons
    // are handled natively in the trusted browser process (`SingularityKeyboardHandler` +
    // `MouseButton::Other` / `VK_XBUTTON1`/`VK_XBUTTON2`), so no dead JS bridge script is injected
    // into untrusted web frames or extension popups on `on_context_created`.

    const TOGGLE_ACTIVE_MEDIA_SCRIPT: &str = r##"(function(){
  try {
    const ae = document.activeElement;
    const tag = ae && ae.tagName ? ae.tagName.toUpperCase() : "";
    if (ae && (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || ae.isContentEditable || (ae.closest && ae.closest("input,textarea,select,[contenteditable='true'],[contenteditable=''],[role='textbox']")))) return;
    if (typeof window.__singularityUnlockStartPaused === "function") {
      try { window.__singularityUnlockStartPaused(); } catch (_) {}
    }
    const player = document.getElementById("movie_player") || document.querySelector(".html5-video-player");
    const video = (player && player.querySelector("video")) || document.querySelector("video");
    if (!video || !isFinite(video.duration) || video.duration <= 0) return;
    if (player) { try { player.focus({ preventScroll: true }); } catch (_) {} }
    if (video.paused) {
      if (player && typeof player.playVideo === "function") { try { player.playVideo(); } catch (_) {} }
      if (video.paused) { try { const p = video.play(); if (p && p.catch) p.catch(function(){}); } catch (_) {} }
    } else {
      if (player && typeof player.pauseVideo === "function") { try { player.pauseVideo(); } catch (_) {} }
      if (!video.paused) { try { video.pause(); } catch (_) {} }
    }
  } catch (_) {}
})();"##;

    fn build_resume_init_script(
        target_url: &str,
        resume_time_sec: Option<u64>,
        resume_scroll_y: Option<u32>,
        start_paused: bool,
    ) -> Option<String> {
        let target_sec = resume_time_sec.unwrap_or(0).min(864_000);
        let target_scroll = resume_scroll_y.unwrap_or(0).min(10_000_000);
        if !start_paused && target_sec < 3 && target_scroll < 40 {
            return None;
        }
        let expected_norm = normalize_url_without_media_time(target_url);
        let expected_json = serde_json::to_string(&expected_norm).ok()?;
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let nonce_key = format!("__singularity_resumed_{}", hex::encode(rnd));
        let nonce_json = serde_json::to_string(&nonce_key).ok()?;
        let start_paused_js = if start_paused { "true" } else { "false" };
        Some(format!(
            r##"(function(){{
  if (window.top !== window) return;
  const expectedNorm = {expected_json};
  const nonceKey = {nonce_json};
  const targetSec = {target_sec};
  const targetScroll = {target_scroll};
  const startPaused = {start_paused_js};
  function normUrl(raw) {{
    try {{
      const u = new URL(raw);
      u.searchParams.delete("t");
      u.searchParams.delete("time_continue");
      u.searchParams.delete("start");
      u.hash = "";
      return u.toString();
    }} catch (_) {{ return String(raw || ""); }}
  }}
  function matchesTargetPage() {{
    const cur = String(location.href || "");
    if (!cur || !expectedNorm) return false;
    if (normUrl(cur) === expectedNorm) return true;
    try {{
      const a = new URL(expectedNorm);
      const b = new URL(cur);
      if (a.origin !== b.origin || a.pathname !== b.pathname) return false;
      const av = a.searchParams.get("v");
      if (av !== null) return av === b.searchParams.get("v");
      return true;
    }} catch (_) {{ return false; }}
  }}
  if (!matchesTargetPage()) return;
  try {{
    if (window.sessionStorage && sessionStorage.getItem(nonceKey) === "1") return;
    if (window.sessionStorage) sessionStorage.setItem(nonceKey, "1");
  }} catch (_) {{}}
  let mediaDone = targetSec < 3;
  let scrollDone = targetScroll < 40;
  let userPlayIntent = !startPaused;
  let origMediaPlay = null;
  let attempts = 0;

  function restoreOrigPlay() {{
    if (origMediaPlay && typeof HTMLMediaElement !== "undefined" && HTMLMediaElement.prototype) {{
      try {{ HTMLMediaElement.prototype.play = origMediaPlay; }} catch (_) {{}}
      origMediaPlay = null;
    }}
  }}

  function isAdShowing() {{
    return !!document.querySelector(".html5-video-player.ad-showing, .html5-video-player.ad-interrupting");
  }}

  function tryApplyMedia() {{
    if (mediaDone) return;
    if (!matchesTargetPage()) {{ mediaDone = true; return; }}
    if (isAdShowing()) return;
    const list = document.querySelectorAll("video, audio");
    for (let i = 0; i < list.length; i++) {{
      const m = list[i];
      if (!m || !isFinite(m.duration) || m.duration < 15) continue;
      if (targetSec < m.duration - 2) {{
        if (Math.abs(m.currentTime - targetSec) > 2) {{
          try {{ m.currentTime = targetSec; }} catch (_) {{}}
        }}
        mediaDone = true;
        return;
      }}
    }}
  }}

  function tryApplyScroll() {{
    if (scrollDone) return;
    if (!matchesTargetPage()) {{ scrollDone = true; return; }}
    if (window.scrollY < 40 && document.documentElement.scrollHeight > targetScroll + 80) {{
      window.scrollTo(0, targetScroll);
      scrollDone = true;
    }}
  }}

  function pauseAllMediaAndYt() {{
    if (userPlayIntent) return;
    if (!matchesTargetPage()) {{ unlockStartPaused(); return; }}
    const yp = document.getElementById("movie_player") || document.querySelector(".html5-video-player");
    if (yp && typeof yp.pauseVideo === "function") {{
      try {{ yp.pauseVideo(); }} catch (_) {{}}
    }}
    const list = document.querySelectorAll("video, audio");
    for (let i = 0; i < list.length; i++) {{
      const m = list[i];
      if (m && !m.paused) {{
        try {{ m.pause(); }} catch (_) {{}}
      }}
    }}
    tryApplyMedia();
  }}

  function onMediaPlayEvent(e) {{
    if (userPlayIntent) return;
    if (!matchesTargetPage()) {{ unlockStartPaused(); return; }}
    const m = e && e.target;
    if (m && typeof m.pause === "function") {{
      try {{ m.pause(); }} catch (_) {{}}
    }}
    pauseAllMediaAndYt();
  }}

  function onUserKeyUnlock(e) {{
    if (userPlayIntent || !e || e.isTrusted === false) return;
    const k = String(e.key || "").toLowerCase();
    const code = String(e.code || "");
    if (code === "Space" || e.key === " " || k === "k" || e.key === "Enter" || e.key === "MediaPlayPause" || e.key === "MediaPlay") {{
      unlockStartPaused();
    }}
  }}

  function onUserPointerUnlock(e) {{
    if (userPlayIntent || !e || e.isTrusted === false) return;
    if (!matchesTargetPage()) {{ unlockStartPaused(); return; }}
    const tgt = e.target;
    if (!tgt || !tgt.closest) return;
    const anchor = tgt.closest("a[href]");
    if (anchor && anchor.href && normUrl(anchor.href) !== expectedNorm) {{
      unlockStartPaused();
      return;
    }}
    if (tgt.closest("video,audio,#movie_player,.html5-video-player,button,[role='button'],[class*='player'],[id*='player'],[class*='play'],[id*='play'],[aria-label*='Play' i],[aria-label*='Lire' i],[aria-label*='Lecture' i]")) {{
      unlockStartPaused();
    }}
  }}

  function unlockStartPaused() {{
    if (userPlayIntent) return;
    userPlayIntent = true;
    window.__singularityStartPausedLock = false;
    restoreOrigPlay();
    document.removeEventListener("play", onMediaPlayEvent, true);
    document.removeEventListener("playing", onMediaPlayEvent, true);
    window.removeEventListener("keydown", onUserKeyUnlock, true);
    window.removeEventListener("pointerdown", onUserPointerUnlock, true);
    window.removeEventListener("mousedown", onUserPointerUnlock, true);
    window.removeEventListener("touchstart", onUserPointerUnlock, true);
    window.removeEventListener("click", onUserPointerUnlock, true);
    if (!mediaDone) tryApplyMedia();
  }}

  if (startPaused) {{
    window.__singularityStartPausedLock = true;
    window.__singularityUnlockStartPaused = unlockStartPaused;
    if (typeof HTMLMediaElement !== "undefined" && HTMLMediaElement.prototype && typeof HTMLMediaElement.prototype.play === "function") {{
      origMediaPlay = HTMLMediaElement.prototype.play;
      HTMLMediaElement.prototype.play = function() {{
        if (!userPlayIntent && matchesTargetPage()) {{
          try {{ this.pause(); }} catch (_) {{}}
          setTimeout(pauseAllMediaAndYt, 0);
          return Promise.reject(new DOMException("Singularity restored tab starts paused until user plays", "NotAllowedError"));
        }}
        return origMediaPlay.apply(this, arguments);
      }};
    }}
    document.addEventListener("play", onMediaPlayEvent, true);
    document.addEventListener("playing", onMediaPlayEvent, true);
    window.addEventListener("keydown", onUserKeyUnlock, true);
    window.addEventListener("pointerdown", onUserPointerUnlock, true);
    window.addEventListener("mousedown", onUserPointerUnlock, true);
    window.addEventListener("touchstart", onUserPointerUnlock, true);
    window.addEventListener("click", onUserPointerUnlock, true);
  }}

  document.addEventListener("loadedmetadata", function() {{ tryApplyMedia(); if (startPaused && !userPlayIntent) pauseAllMediaAndYt(); }}, true);
  document.addEventListener("loadeddata", function() {{ tryApplyMedia(); if (startPaused && !userPlayIntent) pauseAllMediaAndYt(); }}, true);
  document.addEventListener("canplay", function() {{ tryApplyMedia(); if (startPaused && !userPlayIntent) pauseAllMediaAndYt(); }}, true);
  document.addEventListener("playing", tryApplyMedia, true);
  window.addEventListener("load", function() {{
    tryApplyMedia();
    if (startPaused && !userPlayIntent) pauseAllMediaAndYt();
    setTimeout(tryApplyScroll, 350);
  }}, {{ once: true }});
  const timer = setInterval(function() {{
    attempts++;
    tryApplyMedia();
    tryApplyScroll();
    if (startPaused && !userPlayIntent) pauseAllMediaAndYt();
    if ((mediaDone && scrollDone && (!startPaused || userPlayIntent)) || attempts >= 30) {{
      clearInterval(timer);
    }}
  }}, 500);
}})();"##
        ))
    }

    enable_win32_dark_menus();

    let event_loop = EventLoopBuilder::<WinEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let adopt_proxy = proxy.clone();
    server_cfg.set_adopt_tab_handler(move |payload| {
        let _ = adopt_proxy.send_event(WinEvent::AdoptExternalTab(payload));
    });

    let pm_proxy = proxy.clone();
    server_cfg.set_private_mode_handler(move |enabled| {
        let _ = pm_proxy.send_event(WinEvent::ApplyPrivateMode(enabled));
    });

    // 1. Initialize ONE single Pure Chromium (CEF) runtime shared across ALL windows & tabs!
    let (cef_profile_dir, extensions_dir, root_dir, primary_session_id, primary_session, pending_restore_ids, startup_pos) = {
        let mut shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
        let detach_pos = shell
            .roaming
            .startup_handoff
            .as_ref()
            .and_then(|h| match (h.pos_x, h.pos_y) {
                (Some(x), Some(y)) => Some((x, y)),
                _ => None,
            });
        let p_sess = WindowTabSession {
            saved_tabs: shell.roaming.profile.saved_tabs.clone(),
            saved_tab_groups: shell.roaming.profile.saved_tab_groups.clone(),
            active_tab_index: shell.roaming.profile.active_tab_index,
            geometry: shell.roaming.window_geometry,
            is_detached_handoff: shell.roaming.startup_handoff.is_some(),
            is_secondary_live_window: shell.roaming.is_secondary_live_window,
            restored_windows_count: shell.roaming.restored_windows_count,
        };
        let restore_ids = std::mem::take(&mut shell.roaming.pending_restore_window_ids);
        (
            shell.roaming.chromium_profile_dir(),
            shell.roaming.extensions_dir(),
            shell.roaming.root_dir().to_path_buf(),
            shell.roaming.window_id().to_string(),
            p_sess,
            restore_ids,
            detach_pos,
        )
    };
    let (cef_profile_dir, cef_log_override, cef_verbose) = if let Some(ref sm) = smoke_opt {
        (sm.profile_dir.clone(), Some(sm.cef_log_path.clone()), true)
    } else {
        (
            cef_profile_dir,
            None,
            std::env::var_os("SINGULARITY_CEF_VERBOSE").is_some(),
        )
    };
    let _ = std::fs::create_dir_all(&cef_profile_dir);
    let _ = std::fs::create_dir_all(&extensions_dir);

    struct SmokeTracker {
        opts: CefSmokeTestOptions,
        started_at: std::time::Instant,
        context_initialized: bool,
        browser_created: bool,
        ui_http_status: Option<i32>,
        ui_ready: bool,
        probe_ok: bool,
        probe_summary: String,
        codecs_summary: String,
        pixel_fail_reasons: Vec<String>,
        close_requested_count: usize,
        smoke_tab_created: bool,
        smoke_tab_closed: bool,
        fatal_error: Option<String>,
        finished: bool,
    }
    impl SmokeTracker {
        fn new(opts: CefSmokeTestOptions) -> Self {
            if let Some(p) = opts.log_path.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            let _ = std::fs::write(&opts.log_path, "");
            Self {
                opts,
                started_at: std::time::Instant::now(),
                context_initialized: false,
                browser_created: false,
                ui_http_status: None,
                ui_ready: false,
                probe_ok: false,
                probe_summary: String::new(),
                codecs_summary: String::new(),
                pixel_fail_reasons: Vec::new(),
                close_requested_count: 0,
                smoke_tab_created: false,
                smoke_tab_closed: false,
                fatal_error: None,
                finished: false,
            }
        }
        fn log(&self, msg: &str) {
            let line = format!("[SMOKE +{:>5}ms] {}\n", self.started_at.elapsed().as_millis(), msg);
            eprint!("{}", line);
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.opts.log_path)
            {
                let _ = f.write_all(line.as_bytes());
                let _ = f.flush();
            }
        }
    }

    let mut smoke_tracker = smoke_opt.clone().map(SmokeTracker::new);
    if let Some(ref sm) = smoke_tracker {
        sm.log(&format!(
            "Starting Singularity v{} CEF smoke test (bind_port={}, profile={}, cef_log={})",
            env!("CARGO_PKG_VERSION"),
            bind_port,
            cef_profile_dir.display(),
            sm.opts.cef_log_path.display()
        ));
    }

    // Capture previous session's `cef.log` tail BEFORE `CefRuntimeGuard::initialize()` opens and
    // truncates `cef.log`, so any real crash report preserves the dead session's actual error lines!
    let prev_cef_log_tail = if smoke_opt.is_none() {
        crate::crash_guard::read_cef_log_tail(&root_dir, 40)
    } else {
        String::new()
    };

    let enable_widevine_drm = {
        let env_disabled = std::env::var("SINGULARITY_DISABLE_WIDEVINE")
            .map(|v| v.trim() == "1")
            .unwrap_or(false);
        if env_disabled {
            false
        } else {
            shared_shell
                .lock()
                .ok()
                .and_then(|s| {
                    s.core
                        .settings
                        .get("media.drm.widevine_cdm_opt_in")
                        .and_then(|e| e.current_value.as_bool())
                })
                .unwrap_or(true)
        }
    };

    let pump_proxy = proxy.clone();
    let relaunch_proxy = proxy.clone();
    let cef_guard_res = CefRuntimeGuard::initialize(
        &cef_profile_dir,
        &extensions_dir,
        cef_log_override.as_deref(),
        cef_verbose,
        enable_widevine_drm,
        Arc::new(move |delay_ms| {
            let _ = pump_proxy.send_event(WinEvent::CefPump(delay_ms));
        }),
        Arc::new(move || {
            let _ = relaunch_proxy.send_event(WinEvent::OpenNewWindowInProcess);
        }),
    );
    let cef_guard = match cef_guard_res {
        Ok(g) => g,
        Err(e) => {
            if let Some(ref sm) = smoke_tracker {
                sm.log(&format!("FAIL: CefRuntimeGuard::initialize failed: {}", e));
            }
            if smoke_opt.is_none() {
                // If another Singularity instance already owns the CEF profile, CEF forwarded our
                // relaunch via `on_already_running_app_relaunch` (opening a new window in-process).
                let has_other_live = shared_shell
                    .lock()
                    .map(|s| !s.roaming.list_other_live_windows().is_empty())
                    .unwrap_or(false);
                if has_other_live {
                    return Ok(());
                }
            }
            return Err(e);
        }
    };

    // Detect any previous crash (panic, Win32 SEH, or stale dead-PID lock) and arm `running.lock`
    // ONLY after acquiring ownership of the single Chromium profile so relaunches never clobber it.
    let mut pending_crash_report: Option<crate::crash_guard::CrashReport> = if smoke_opt.is_none() {
        crate::crash_guard::detect_previous_crash_and_mark_running_with_cef_log(
            &root_dir,
            &prev_cef_log_tail,
        )
    } else {
        // Also arm `running.lock` inside the isolated smoke profile so CI verifies clean removal!
        let _ = crate::crash_guard::detect_previous_crash_and_mark_running(&cef_profile_dir);
        None
    };

    // Register a hidden top-level Win32 WM_QUERYENDSESSION/WM_ENDSESSION sentinel AFTER CEF init
    // so Windows OS shutdown/restart clears `running.lock` and arms `planned_restart.flag`
    // immediately before Chromium/tao teardown can stall or exit.
    let mut shutdown_sentinel = if smoke_opt.is_none() {
        Some(crate::crash_guard::Win32ShutdownSentinel::install(&root_dir))
    } else {
        None
    };

    let ctx_ready = cef_guard.wait_for_context_initialized(Duration::from_secs(5));
    if let Some(ref mut sm) = smoke_tracker {
        sm.context_initialized = ctx_ready;
        sm.log(&format!(
            "CEF initialized (log={}), on_context_initialized={}",
            cef_guard.log_path().display(),
            ctx_ready
        ));
    }

    // Reconcile installed Chrome extensions live via Chromium's private anonymous CDP pipe
    // so extensions can be loaded, reloaded, enabled, disabled, and removed with ZERO restart!
    let ext_sync_root = smoke_opt
        .as_ref()
        .map(|o| o.profile_dir.as_path())
        .unwrap_or(root_dir.as_path());
    let dyn_ext_active = cef_runtime::init_and_sync_dynamic_extensions_cef(ext_sync_root);
    if let Some(ref mut sm) = smoke_tracker {
        sm.log(&format!(
            "Dynamic zero-restart extensions CDP pipe active={}",
            dyn_ext_active
        ));
    }

    // Synchronously warm Chromium's persistent SQLite CookieStore AND hydrate any missing encrypted
    // Roaming auth cookies BEFORE initial restored tabs navigate — preventing the "appeared logged
    // out until manual F5 refresh" startup race!
    if smoke_opt.is_none() {
        let _hydrated = cef_runtime::hydrate_cookies_from_roaming_cef_sync(
            &shared_shell,
            Duration::from_millis(1500),
        );
    }

    let download_resolver: CefDownloadResolver = Arc::new(|suggested: &str, uri: &str| {
        let dir = resolve_user_downloads_dir();
        choose_unique_download_path(&dir, suggested, uri)
    });

    let mut incognito_ctx: Option<cef::RequestContext> = None;
    let mut drm_web_context: Option<crate::drm_webview::DrmWebContext> = None;

    #[allow(clippy::too_many_arguments)]
    fn create_browser_window(
        elwt: &EventLoopWindowTarget<WinEvent>,
        bind_port: u16,
        server_cfg: &ServerConfig,
        shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
        proxy: &EventLoopProxy<WinEvent>,
        download_resolver: &CefDownloadResolver,
        session_id: String,
        session: WindowTabSession,
        override_pos: Option<(i32, i32)>,
    ) -> Result<(WindowId, BrowserWindowState), String> {
        let saved_geom = session.geometry;
        if is_valid_window_id(&session_id) {
            if let Ok(mut map) = server_cfg.window_sessions.lock() {
                if map.contains_key(&session_id) || map.len() < MAX_WINDOW_SESSIONS {
                    map.insert(session_id.clone(), session);
                }
            }
        }

        let effective_pos = override_pos.or_else(|| match (saved_geom.pos_x, saved_geom.pos_y) {
            (Some(x), Some(y)) if !saved_geom.maximized => Some((x, y)),
            _ => None,
        });
        let initial_size = if override_pos.is_none() {
            match (saved_geom.width, saved_geom.height) {
                (Some(w), Some(h)) if w >= 480 && h >= 360 => {
                    Size::Physical(TaoPhysicalSize::new(w.min(7680), h.min(4320)))
                }
                _ => Size::Logical(LogicalSize::new(1440.0, 880.0)),
            }
        } else {
            Size::Logical(LogicalSize::new(1440.0, 880.0))
        };

        let win_icon = Icon::from_rgba(WINDOW_ICON_64_RGBA.to_vec(), 64, 64).ok();
        let mut win_builder = WindowBuilder::new()
            .with_title("Singularity")
            .with_window_icon(win_icon)
            .with_visible(false)
            .with_decorations(false)
            .with_undecorated_shadow(true)
            .with_background_color((0, 0, 0, 255))
            .with_inner_size(initial_size)
            .with_min_inner_size(Size::Logical(LogicalSize::new(480.0, 360.0)));
        if let Some((px, py)) = effective_pos {
            win_builder = win_builder.with_position(TaoPhysicalPosition::new(
                px.max(-32000),
                py.max(-32000),
            ));
        }
        let window = win_builder
            .build(elwt)
            .map_err(|e| format!("Window creation error: {}", e))?;
        let win_id = window.id();
        enable_win32_immersive_dark_window(window.hwnd() as *mut core::ffi::c_void);

        if let (Some((px, py)), Some(mon)) = (effective_pos, window.current_monitor()) {
            let mpos = mon.position();
            let msize = mon.size();
            let wsize = window.outer_size();
            let max_x = (mpos.x + msize.width as i32 - 360).max(mpos.x);
            let max_y = (mpos.y + msize.height as i32 - 200).max(mpos.y);
            let cx = px.clamp(mpos.x - (wsize.width as i32 / 3), max_x);
            let cy = py.clamp(mpos.y, max_y);
            window.set_outer_position(TaoPhysicalPosition::new(cx, cy));
        }

        let phys = window.inner_size();
        let nonce = server_cfg.mint_bootstrap_nonce();
        let ui_url = format!(
            "http://127.0.0.1:{}/?boot={}&win={}",
            bind_port, nonce, session_id
        );
        let ui_proxy = proxy.clone();
        let ui_sink: CefEventSink = Arc::new(move |evt| {
            let _ = ui_proxy.send_event(WinEvent::CefCallback(win_id, evt));
        });
        let ui_browser = cef_runtime::spawn_cef_child_browser(
            window.hwnd(),
            0,
            0,
            phys.width.max(1),
            phys.height.max(1),
            &ui_url,
            true,
            false,
            0,
            bind_port,
            None,
            None,
            None,
            ui_sink,
            Arc::clone(shared_shell),
            Arc::clone(download_resolver),
        )?;

        window.set_visible(true);
        if override_pos.is_none() && saved_geom.maximized {
            window.set_maximized(true);
        }
        // CRITICAL: tao's set_visible() / set_maximized() rewrites GWL_STYLE without
        // WS_CLIPCHILDREN — restore WS_CLIPCHILDREN immediately so tao's WM_ERASEBKGND
        // never paints solid black over the child Chromium HWND!
        ensure_win32_clip_children(window.hwnd() as *mut core::ffi::c_void);
        let _ = ui_browser.set_visible(true);
        ui_browser.focus();

        // One-shot startup watchdog per window
        let wd_proxy = proxy.clone();
        let _ = std::thread::Builder::new()
            .name("singularity-ui-watchdog".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                std::thread::sleep(Duration::from_secs(4));
                let _ = wd_proxy.send_event(WinEvent::UiStartupWatchdog(win_id));
            });

        let mut st = BrowserWindowState {
            session_id,
            window,
            ui_browser,
            tab_browsers: HashMap::new(),
            tab_drm_pinned: HashSet::new(),
            tab_drm_opted_out: HashSet::new(),
            tab_last_urls: HashMap::new(),
            tab_nav_history: HashMap::new(),
            tab_media_times: HashMap::new(),
            tab_scroll_ys: HashMap::new(),
            tab_bg_intents: HashMap::new(),
            last_favicon_at: HashMap::new(),
            tab_crash_recoveries: HashMap::new(),
            layout_cache: WebViewLayoutCache::default(),
            active_tab_id: 1,
            web_visible: false,
            overlay_open: false,
            html_fullscreen: false,
            user_f11_fullscreen: false,
            was_maximized_before_fs: false,
            last_maximized: None,
            ui_ready_received: false,
            ui_recovery_attempts: 0,
            was_minimized: false,
            ext_popup: None,
            last_ext_popup_closed: None,
            last_nav_at: None,
            top_bar_extra_logical_px: 0,
            left_sidebar_logical_px: 0,
            right_sidebar_logical_px: 0,
            bottom_bar_logical_px: 0,
            split_layout: None,
        };
        st.capture_geometry(server_cfg, shared_shell);
        st.sync_layout();
        cef_runtime::pump_cef_message_loop();
        Ok((win_id, st))
    }

    let mut windows: HashMap<WindowId, BrowserWindowState> = HashMap::new();

    // Create Primary Window #1 inside our single Chromium CEF process
    let (primary_win_id, primary_state) = create_browser_window(
        &event_loop,
        bind_port,
        server_cfg,
        &shared_shell,
        &proxy,
        &download_resolver,
        primary_session_id,
        primary_session,
        startup_pos,
    )?;
    if let Some(ref sm) = smoke_tracker {
        let p_hwnd = primary_state.window.hwnd() as *mut core::ffi::c_void;
        let ui_hwnd = primary_state.ui_browser.hwnd();
        let phys = primary_state.window.inner_size();
        sm.log(&format!(
            "Primary window created (inner={}x{}, parent_ws_clipchildren={}, ui_hwnd=0x{:x}, ui_visible={})",
            phys.width,
            phys.height,
            has_win32_clip_children(p_hwnd),
            ui_hwnd as usize,
            if ui_hwnd.is_null() { 0 } else { unsafe { IsWindowVisible(ui_hwnd) } }
        ));
    }
    if smoke_opt.is_none() {
        let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
        shell.roaming.register_live_window(
            bind_port,
            primary_state.window.hwnd(),
            &server_cfg.transfer_token,
        );
    }
    windows.insert(primary_win_id, primary_state);

    // Multi-window restart: open EVERY restored sibling window separately right inside this
    // SAME single low-RAM Chromium process (zero duplicate Chromium Browser/GPU/Network trees!)
    if smoke_opt.is_none() {
        for rid in pending_restore_ids {
            if let Some(rp) =
                crate::roaming_store::RoamingSingularityStore::consume_window_restore_handoff(
                    &root_dir, &rid,
                )
            {
                let sid = crate::roaming_store::RoamingSingularityStore::new_window_session_id();
                let sess = WindowTabSession {
                    saved_tabs: rp.tabs,
                    saved_tab_groups: rp.tab_groups,
                    active_tab_index: rp.active_tab_index,
                    geometry: rp.geometry,
                    is_detached_handoff: false,
                    is_secondary_live_window: true,
                    restored_windows_count: 1,
                };
                if let Ok((swid, sst)) = create_browser_window(
                    &event_loop,
                    bind_port,
                    server_cfg,
                    &shared_shell,
                    &proxy,
                    &download_resolver,
                    sid,
                    sess,
                    None,
                ) {
                    windows.insert(swid, sst);
                }
            }
        }
    }

    if let Some(ref sm_opts) = smoke_opt {
        let timeout_proxy = proxy.clone();
        let secs = sm_opts.timeout_secs.max(5);
        let _ = std::thread::Builder::new()
            .name("singularity-smoke-timeout".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                std::thread::sleep(Duration::from_secs(secs));
                let _ = timeout_proxy.send_event(WinEvent::SmokeTimeout);
            });
    }

    let cfg_clone = server_cfg.clone();
    let mut cef_guard = Some(cef_guard);
    let mut next_cef_pump: std::time::Instant =
        std::time::Instant::now() + Duration::from_millis(8);
    let mut last_media_disk_flush = std::time::Instant::now()
        .checked_sub(Duration::from_secs(10))
        .unwrap_or_else(std::time::Instant::now);
    let mut last_history_disk_flush = std::time::Instant::now();
    let mut history_dirty = false;
    let mut last_cookie_hygiene_at: Option<std::time::Instant> = None;
    let mut last_shortcut_at = std::time::Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(std::time::Instant::now);

    let persist_window_on_close = |st: &BrowserWindowState,
                                   other_windows_alive: bool,
                                   cfg: &ServerConfig,
                                   shared: &Arc<Mutex<SingularityBrowserShell>>| {
        st.capture_geometry(cfg, shared);
        let sess_opt = cfg
            .window_sessions
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&st.session_id));
        let mut shell = shared.lock().unwrap_or_else(|e| e.into_inner());
        if shell.private_browsing_active || !shell.roaming.profile.restore_session {
            return;
        }
        if let Some(mut sess) = sess_opt {
            // Apply latest in-memory media timestamps & scroll offsets before writing close snapshot
            for (&tid, u) in &st.tab_last_urls {
                let t = st.tab_media_times.get(&tid).copied().unwrap_or(0);
                let sy = st.tab_scroll_ys.get(&tid).copied().unwrap_or(0);
                if t >= 2 || sy > 0 {
                    let norm_u = normalize_url_without_media_time(u);
                    for entry in &mut sess.saved_tabs {
                        if normalize_url_without_media_time(&entry.url) == norm_u {
                            if t >= 2 {
                                entry.media_time_sec = Some(t);
                            }
                            if sy > 0 {
                                entry.scroll_y = Some(sy);
                            }
                        }
                    }
                }
            }
            if sess.saved_tabs.is_empty() {
                shell.roaming.delete_window_session_for(&st.session_id);
            } else {
                let _ = shell.roaming.save_window_session_for(
                    &st.session_id,
                    &sess.saved_tabs,
                    &sess.saved_tab_groups,
                    sess.active_tab_index,
                    sess.geometry,
                    other_windows_alive,
                    true,
                );
                if shell.roaming.window_id() == st.session_id {
                    shell.roaming.profile.saved_tabs = sess.saved_tabs;
                    shell.roaming.profile.saved_tab_groups = sess.saved_tab_groups;
                    shell.roaming.profile.active_tab_index = sess.active_tab_index;
                    shell.roaming.window_geometry = sess.geometry;
                    let _ = shell.roaming.save_profile();
                }
            }
        }
    };

    let flush_live_crash_checkpoint = |wins: &HashMap<WindowId, BrowserWindowState>,
                                       cfg: &ServerConfig,
                                       shared: &Arc<Mutex<SingularityBrowserShell>>| {
        let mut live_files: Vec<crate::roaming_store::WindowSessionFile> = Vec::new();
        let pid = std::process::id();
        let now_ts = crate::roaming_store::unix_now();
        if let Ok(mut map) = cfg.window_sessions.lock() {
            for st in wins.values() {
                if let Some(sess) = map.get_mut(&st.session_id) {
                    for (&tid, u) in &st.tab_last_urls {
                        let t = st.tab_media_times.get(&tid).copied().unwrap_or(0);
                        let sy = st.tab_scroll_ys.get(&tid).copied().unwrap_or(0);
                        if t >= 2 || sy > 0 {
                            let norm_u = normalize_url_without_media_time(u);
                            for entry in &mut sess.saved_tabs {
                                if normalize_url_without_media_time(&entry.url) == norm_u {
                                    if t >= 2 {
                                        entry.media_time_sec = Some(t);
                                    }
                                    if sy > 0 {
                                        entry.scroll_y = Some(sy);
                                    }
                                }
                            }
                        }
                    }
                    if !sess.saved_tabs.is_empty() {
                        live_files.push(crate::roaming_store::WindowSessionFile {
                            window_id: st.session_id.clone(),
                            pid,
                            updated_unix: now_ts,
                            active_tab_index: sess.active_tab_index,
                            tabs: sess.saved_tabs.clone(),
                            tab_groups: sess.saved_tab_groups.clone(),
                            geometry: sess.geometry,
                            closed_while_other_live: false,
                        });
                    }
                }
            }
        }
        if !live_files.is_empty() {
            if let Ok(shell) = shared.lock() {
                if !shell.private_browsing_active && shell.roaming.profile.restore_session {
                    shell.roaming.save_crash_checkpoint(&live_files);
                }
            }
        }
    };

    if smoke_opt.is_none() {
        flush_live_crash_checkpoint(&windows, &cfg_clone, &shared_shell);
    }

    fn should_tab_use_drm(
        st: &BrowserWindowState,
        tab_id: u64,
        url: &str,
        enable_widevine_drm: bool,
    ) -> bool {
        if tab_id == 9999 {
            return false;
        }
        enable_widevine_drm
            && !st.tab_drm_opted_out.contains(&tab_id)
            && crate::drm_webview::should_use_drm_engine(url, st.tab_drm_pinned.contains(&tab_id))
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_content_tab(
        win_id: WindowId,
        st: &mut BrowserWindowState,
        tab_id: u64,
        url: &str,
        bind_port: u16,
        is_private: bool,
        enable_widevine_drm: bool,
        root_dir: &Path,
        incognito_ctx: &mut Option<cef::RequestContext>,
        drm_web_context: &mut Option<crate::drm_webview::DrmWebContext>,
        resume_time_sec: Option<u64>,
        resume_scroll_y: Option<u32>,
        start_paused: bool,
        proxy: &EventLoopProxy<WinEvent>,
        shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
        download_resolver: &CefDownloadResolver,
    ) {
        let phys = st.window.inner_size();
        let scale = st.window.scale_factor();
        let bar_h = (((APPLE_BAR_LOGICAL_HEIGHT + st.top_bar_extra_logical_px as f64) * scale)
            .round() as u32)
            .min(phys.height.max(1));
        let effective_url = resume_time_sec
            .filter(|&t| t >= 3)
            .map(|t| apply_media_timestamp_to_url(url, t))
            .unwrap_or_else(|| url.to_string());

        let want_drm = should_tab_use_drm(st, tab_id, &effective_url, enable_widevine_drm);
        let mut drm_fallback = false;
        if want_drm {
            let web_ctx = drm_web_context
                .get_or_insert_with(|| crate::drm_webview::create_drm_web_context(root_dir));
            let tab_proxy = proxy.clone();
            let drm_sink: CefEventSink = Arc::new(move |evt| {
                let _ = tab_proxy.send_event(WinEvent::CefCallback(win_id, evt));
            });
            let policy_shell = Arc::clone(shared_shell);
            let nav_policy: crate::drm_webview::DrmNavigationPolicyFn =
                Arc::new(move |u: &str| check_navigation_policy(u, &policy_shell).is_ok());

            match crate::drm_webview::DrmWebViewHandle::spawn(
                &st.window,
                web_ctx,
                0,
                bar_h as i32,
                phys.width.max(1),
                phys.height.saturating_sub(bar_h).max(1),
                &effective_url,
                tab_id,
                bind_port,
                is_private,
                drm_sink,
                nav_policy,
            ) {
                Ok(handle) => {
                    st.tab_browsers.insert(tab_id, TabBrowser::Drm(handle));
                    emit_ui_sync(
                        &st.ui_browser,
                        &serde_json::json!({
                            "tab_id": tab_id,
                            "drm_engine": true,
                            "drm_service": crate::drm_webview::drm_service_label(&effective_url)
                        }),
                    );
                    return;
                }
                Err(err) => {
                    eprintln!(
                        "[singularity-drm] Falling back to Chromium CEF for tab {}: {}",
                        tab_id, err
                    );
                    st.tab_drm_pinned.remove(&tab_id);
                    st.tab_drm_opted_out.insert(tab_id);
                    drm_fallback = true;
                }
            }
        }

        let resume_script =
            build_resume_init_script(url, resume_time_sec, resume_scroll_y, start_paused);

        let req_ctx = if is_private {
            if incognito_ctx.is_none() {
                *incognito_ctx = cef_runtime::create_incognito_request_context();
            }
            incognito_ctx.clone()
        } else {
            None
        };

        let tab_proxy = proxy.clone();
        let sink: CefEventSink = Arc::new(move |evt| {
            let _ = tab_proxy.send_event(WinEvent::CefCallback(win_id, evt));
        });

        if let Ok(browser_handle) = cef_runtime::spawn_cef_child_browser(
            st.window.hwnd(),
            0,
            bar_h as i32,
            phys.width.max(1),
            phys.height.saturating_sub(bar_h).max(1),
            &effective_url,
            false,
            false,
            tab_id,
            bind_port,
            None,
            resume_script.as_deref(),
            req_ctx,
            sink,
            Arc::clone(shared_shell),
            Arc::clone(download_resolver),
        ) {
            st.tab_browsers.insert(tab_id, TabBrowser::Cef(browser_handle));
            if tab_id != 9999 {
                if drm_fallback {
                    emit_ui_sync(
                        &st.ui_browser,
                        &serde_json::json!({
                            "tab_id": tab_id,
                            "drm_engine": false,
                            "drm_fallback": true
                        }),
                    );
                } else {
                    emit_ui_sync(
                        &st.ui_browser,
                        &serde_json::json!({
                            "tab_id": tab_id,
                            "drm_engine": false,
                            "drm_service": serde_json::Value::Null
                        }),
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn maybe_upgrade_tab_to_drm(
        win_id: WindowId,
        st: &mut BrowserWindowState,
        tab_id: u64,
        url: &str,
        bind_port: u16,
        enable_widevine_drm: bool,
        root_dir: &Path,
        incognito_ctx: &mut Option<cef::RequestContext>,
        drm_web_context: &mut Option<crate::drm_webview::DrmWebContext>,
        proxy: &EventLoopProxy<WinEvent>,
        shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
        download_resolver: &CefDownloadResolver,
    ) {
        if tab_id == 9999 || !enable_widevine_drm || st.tab_drm_opted_out.contains(&tab_id) {
            return;
        }
        let currently_cef = st
            .tab_browsers
            .get(&tab_id)
            .map(|b| !b.is_drm())
            .unwrap_or(false);
        if !currently_cef || !crate::drm_webview::requires_vmp_drm_engine(url) {
            return;
        }
        let Ok(scrubbed_url) = check_navigation_policy(url, shared_shell) else {
            return;
        };
        let is_private = shared_shell
            .lock()
            .map(|s| s.private_browsing_active)
            .unwrap_or(false);
        if let Some(old) = st.tab_browsers.remove(&tab_id) {
            drop(old);
        }
        st.layout_cache.invalidate_tab(Some(tab_id));
        spawn_content_tab(
            win_id,
            st,
            tab_id,
            &scrubbed_url,
            bind_port,
            is_private,
            enable_widevine_drm,
            root_dir,
            incognito_ctx,
            drm_web_context,
            None,
            None,
            false,
            proxy,
            shared_shell,
            download_resolver,
        );
        st.sync_layout();
        if tab_id == st.active_tab_id && st.web_visible && !st.overlay_open {
            if let Some(b) = st.tab_browsers.get(&tab_id) {
                b.focus();
            }
        }
    }

    fn emit_tab_nav_state(st: &BrowserWindowState, tab_id: u64) {
        let cef_back = st
            .tab_browsers
            .get(&tab_id)
            .map(|b| st.web_visible && b.can_go_back())
            .unwrap_or(false);
        let cef_fwd = st
            .tab_browsers
            .get(&tab_id)
            .map(|b| st.web_visible && b.can_go_forward())
            .unwrap_or(false);
        let (can_back, can_fwd) = st
            .tab_nav_history
            .get(&tab_id)
            .map(|h| (h.can_go_back() || cef_back, h.can_go_forward() || cef_fwd))
            .unwrap_or((cef_back, cef_fwd));
        emit_ui_sync(
            &st.ui_browser,
            &serde_json::json!({
                "tab_id": tab_id,
                "can_go_back": can_back,
                "can_go_forward": can_fwd
            }),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn perform_tab_go_back(
        win_id: WindowId,
        st: &mut BrowserWindowState,
        bind_port: u16,
        is_private: bool,
        enable_widevine_drm: bool,
        root_dir: &Path,
        incognito_ctx: &mut Option<cef::RequestContext>,
        drm_web_context: &mut Option<crate::drm_webview::DrmWebContext>,
        proxy: &EventLoopProxy<WinEvent>,
        shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
        download_resolver: &CefDownloadResolver,
    ) {
        let now = std::time::Instant::now();
        if st
            .last_nav_at
            .map(|t| now.duration_since(t) < Duration::from_millis(120))
            .unwrap_or(false)
        {
            return;
        }
        st.last_nav_at = Some(now);
        st.close_ext_popup();

        let tid = st.active_tab_id;
        if let Some(reason) = check_killswitch_global_block(shared_shell) {
            emit_ui_sync(
                &st.ui_browser,
                &serde_json::json!({
                    "tab_id": tid,
                    "nav_blocked": true,
                    "reason": reason
                }),
            );
            return;
        }
        if st.web_visible {
            if let Some(b) = st.tab_browsers.get(&tid) {
                if b.go_back() {
                    if let Some(nav) = st.tab_nav_history.get_mut(&tid) {
                        nav.pending_traversal_at = Some(now);
                        if nav.index > 0 {
                            nav.index -= 1;
                        }
                    }
                    emit_tab_nav_state(st, tid);
                    return;
                }
            }
        }

        // Fallback via per-tab URL history stack (handles returning to New Tab, RAM-unloaded
        // tabs whose Chromium NavigationController reset, and restored sessions).
        let peek_target = st.tab_nav_history.get(&tid).and_then(|nav| {
            if nav.index > 0 {
                nav.entries.get(nav.index - 1).cloned()
            } else {
                None
            }
        });

        if let Some(target_url) = peek_target {
            if target_url.is_empty() {
                if let Some(nav) = st.tab_nav_history.get_mut(&tid) {
                    if nav.index > 0 {
                        nav.index -= 1;
                        nav.pending_traversal_at = Some(now);
                    }
                }
                // Smoothly step back to the New Tab page while preserving forward history!
                if let Some(old) = st.tab_browsers.remove(&tid) {
                    if old.is_drm() {
                        old.close_force();
                    }
                    drop(old);
                }
                st.layout_cache.invalidate_tab(Some(tid));
                st.web_visible = false;
                st.sync_layout();
                let (can_back, can_fwd) = st
                    .tab_nav_history
                    .get(&tid)
                    .map(|h| (h.can_go_back(), h.can_go_forward()))
                    .unwrap_or((false, true));
                emit_ui_sync(
                    &st.ui_browser,
                    &serde_json::json!({
                        "tab_id": tid,
                        "nav_to_home": true,
                        "drm_engine": false,
                        "drm_service": serde_json::Value::Null,
                        "can_go_back": can_back,
                        "can_go_forward": can_fwd,
                        "ram_active_count": st.tab_browsers.len()
                    }),
                );
            } else {
                let scrubbed_target = match check_navigation_policy(&target_url, shared_shell) {
                    Ok(u) => u,
                    Err(reason) => {
                        emit_ui_sync(
                            &st.ui_browser,
                            &serde_json::json!({
                                "tab_id": tid,
                                "nav_blocked": true,
                                "url": target_url,
                                "reason": reason
                            }),
                        );
                        return;
                    }
                };
                if let Some(nav) = st.tab_nav_history.get_mut(&tid) {
                    if nav.index > 0 {
                        nav.index -= 1;
                        nav.pending_traversal_at = Some(now);
                    }
                }
                st.web_visible = true;
                st.tab_last_urls.insert(tid, scrubbed_target.clone());
                let want_drm =
                    should_tab_use_drm(st, tid, &scrubbed_target, enable_widevine_drm);
                let needs_swap = st
                    .tab_browsers
                    .get(&tid)
                    .map(|existing| existing.is_drm() != want_drm)
                    .unwrap_or(false);
                if needs_swap {
                    if let Some(old) = st.tab_browsers.remove(&tid) {
                        if old.is_drm() {
                            old.close_force();
                        }
                        drop(old);
                    }
                    st.layout_cache.invalidate_tab(Some(tid));
                }
                if let Some(existing) = st.tab_browsers.get(&tid) {
                    existing.load_url(&scrubbed_target);
                    emit_ui_sync(
                        &st.ui_browser,
                        &serde_json::json!({
                            "tab_id": tid,
                            "drm_engine": existing.is_drm(),
                            "drm_service": if existing.is_drm() {
                                crate::drm_webview::drm_service_label(&scrubbed_target)
                            } else {
                                None
                            }
                        }),
                    );
                } else {
                    spawn_content_tab(
                        win_id,
                        st,
                        tid,
                        &scrubbed_target,
                        bind_port,
                        is_private,
                        enable_widevine_drm,
                        root_dir,
                        incognito_ctx,
                        drm_web_context,
                        None,
                        None,
                        false,
                        proxy,
                        shared_shell,
                        download_resolver,
                    );
                }
                st.sync_layout();
                if !st.overlay_open {
                    if let Some(b) = st.tab_browsers.get(&tid) {
                        b.focus();
                    }
                }
                emit_ui_sync(
                    &st.ui_browser,
                    &serde_json::json!({
                        "tab_id": tid,
                        "url": scrubbed_target,
                        "nav_restore_web": true,
                        "ram_active_count": st.tab_browsers.len()
                    }),
                );
                emit_tab_nav_state(st, tid);
            }
            return;
        }

        // Last-resort SPA safety net for client-side hash/pushState history
        if st.web_visible {
            if let Some(b) = st.tab_browsers.get(&tid) {
                b.evaluate_script("if (window.history && window.history.length > 1) window.history.back();");
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn perform_tab_go_forward(
        win_id: WindowId,
        st: &mut BrowserWindowState,
        bind_port: u16,
        is_private: bool,
        enable_widevine_drm: bool,
        root_dir: &Path,
        incognito_ctx: &mut Option<cef::RequestContext>,
        drm_web_context: &mut Option<crate::drm_webview::DrmWebContext>,
        proxy: &EventLoopProxy<WinEvent>,
        shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
        download_resolver: &CefDownloadResolver,
    ) {
        let now = std::time::Instant::now();
        if st
            .last_nav_at
            .map(|t| now.duration_since(t) < Duration::from_millis(120))
            .unwrap_or(false)
        {
            return;
        }
        st.last_nav_at = Some(now);
        st.close_ext_popup();

        let tid = st.active_tab_id;
        if let Some(reason) = check_killswitch_global_block(shared_shell) {
            emit_ui_sync(
                &st.ui_browser,
                &serde_json::json!({
                    "tab_id": tid,
                    "nav_blocked": true,
                    "reason": reason
                }),
            );
            return;
        }
        if st.web_visible {
            if let Some(b) = st.tab_browsers.get(&tid) {
                if b.go_forward() {
                    if let Some(nav) = st.tab_nav_history.get_mut(&tid) {
                        nav.pending_traversal_at = Some(now);
                        if nav.index + 1 < nav.entries.len() {
                            nav.index += 1;
                        }
                    }
                    emit_tab_nav_state(st, tid);
                    return;
                }
            }
        }

        let peek_target = st.tab_nav_history.get(&tid).and_then(|nav| {
            if nav.index + 1 < nav.entries.len() {
                nav.entries.get(nav.index + 1).cloned()
            } else {
                None
            }
        });

        if let Some(target_url) = peek_target {
            if !target_url.is_empty() {
                let scrubbed_target = match check_navigation_policy(&target_url, shared_shell) {
                    Ok(u) => u,
                    Err(reason) => {
                        emit_ui_sync(
                            &st.ui_browser,
                            &serde_json::json!({
                                "tab_id": tid,
                                "nav_blocked": true,
                                "url": target_url,
                                "reason": reason
                            }),
                        );
                        return;
                    }
                };
                if let Some(nav) = st.tab_nav_history.get_mut(&tid) {
                    if nav.index + 1 < nav.entries.len() {
                        nav.index += 1;
                        nav.pending_traversal_at = Some(now);
                    }
                }
                st.web_visible = true;
                st.tab_last_urls.insert(tid, scrubbed_target.clone());
                let want_drm =
                    should_tab_use_drm(st, tid, &scrubbed_target, enable_widevine_drm);
                let needs_swap = st
                    .tab_browsers
                    .get(&tid)
                    .map(|existing| existing.is_drm() != want_drm)
                    .unwrap_or(false);
                if needs_swap {
                    if let Some(old) = st.tab_browsers.remove(&tid) {
                        if old.is_drm() {
                            old.close_force();
                        }
                        drop(old);
                    }
                    st.layout_cache.invalidate_tab(Some(tid));
                }
                if let Some(existing) = st.tab_browsers.get(&tid) {
                    existing.load_url(&scrubbed_target);
                    emit_ui_sync(
                        &st.ui_browser,
                        &serde_json::json!({
                            "tab_id": tid,
                            "drm_engine": existing.is_drm(),
                            "drm_service": if existing.is_drm() {
                                crate::drm_webview::drm_service_label(&scrubbed_target)
                            } else {
                                None
                            }
                        }),
                    );
                } else {
                    spawn_content_tab(
                        win_id,
                        st,
                        tid,
                        &scrubbed_target,
                        bind_port,
                        is_private,
                        enable_widevine_drm,
                        root_dir,
                        incognito_ctx,
                        drm_web_context,
                        None,
                        None,
                        false,
                        proxy,
                        shared_shell,
                        download_resolver,
                    );
                }
                st.sync_layout();
                if !st.overlay_open {
                    if let Some(b) = st.tab_browsers.get(&tid) {
                        b.focus();
                    }
                }
                emit_ui_sync(
                    &st.ui_browser,
                    &serde_json::json!({
                        "tab_id": tid,
                        "url": scrubbed_target,
                        "nav_restore_web": true,
                        "ram_active_count": st.tab_browsers.len()
                    }),
                );
                emit_tab_nav_state(st, tid);
            }
            return;
        }

        if st.web_visible {
            if let Some(b) = st.tab_browsers.get(&tid) {
                b.evaluate_script("if (window.history && window.history.length > 1) window.history.forward();");
            }
        }
    }

    fn perform_tab_zoom(st: &BrowserWindowState, action: &str) {
        if !st.web_visible || st.overlay_open {
            return;
        }
        if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
            let pct = match action {
                "zoom_in" => b.zoom_step(0.5),
                "zoom_out" => b.zoom_step(-0.5),
                "zoom_reset" => b.zoom_reset(),
                _ => return,
            };
            emit_ui_sync(&st.ui_browser, &serde_json::json!({ "zoom_pct": pct }));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_private_mode_all_windows(
        enabled: bool,
        cef_private_mode_applied: &mut bool,
        windows: &mut HashMap<WindowId, BrowserWindowState>,
        bind_port: u16,
        enable_widevine_drm: bool,
        root_dir: &Path,
        incognito_ctx: &mut Option<cef::RequestContext>,
        drm_web_context: &mut Option<crate::drm_webview::DrmWebContext>,
        proxy: &EventLoopProxy<WinEvent>,
        shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
        download_resolver: &CefDownloadResolver,
    ) {
        if *cef_private_mode_applied == enabled {
            return;
        }
        *cef_private_mode_applied = enabled;
        if enabled {
            cef_runtime::run_cookie_hygiene_cef(shared_shell, false, true, None);
        }
        {
            let mut shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
            shell.private_browsing_active = enabled;
        }
        bump_state_revision();
        if !enabled {
            *incognito_ctx = None;
        }
        let all_wids: Vec<WindowId> = windows.keys().copied().collect();
        for cur_wid in all_wids {
            if let Some(st) = windows.get_mut(&cur_wid) {
                st.close_ext_popup();
                let active_url = st.tab_last_urls.get(&st.active_tab_id).cloned();
                let active_sec = st.tab_media_times.get(&st.active_tab_id).copied();
                let active_sy = st.tab_scroll_ys.get(&st.active_tab_id).copied();
                let active_tid = st.active_tab_id;
                for (_, old) in st.tab_browsers.drain() {
                    if old.is_drm() {
                        old.close_force();
                    }
                    drop(old);
                }
                st.layout_cache.invalidate_tab(None);
                if st.web_visible {
                    if let Some(u) = active_url {
                        match check_navigation_policy(&u, shared_shell) {
                            Ok(scrubbed) => {
                                spawn_content_tab(
                                    cur_wid,
                                    st,
                                    active_tid,
                                    &scrubbed,
                                    bind_port,
                                    enabled,
                                    enable_widevine_drm,
                                    root_dir,
                                    incognito_ctx,
                                    drm_web_context,
                                    active_sec,
                                    active_sy,
                                    false,
                                    proxy,
                                    shared_shell,
                                    download_resolver,
                                );
                            }
                            Err(reason) => {
                                st.web_visible = false;
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &serde_json::json!({
                                        "tab_id": active_tid,
                                        "nav_blocked": true,
                                        "url": u,
                                        "reason": reason
                                    }),
                                );
                            }
                        }
                    }
                }
                st.sync_layout();
                emit_ui_sync(
                    &st.ui_browser,
                    &serde_json::json!({
                        "private_browsing": enabled,
                        "ram_active_count": st.tab_browsers.len()
                    }),
                );
            }
        }
    }

    let mut cef_private_mode_applied = shared_shell
        .lock()
        .map(|s| s.private_browsing_active)
        .unwrap_or(false);
    let mut prev_xbtn1_down = false;
    let mut prev_xbtn2_down = false;

    event_loop.run(move |event, elwt, control_flow| {
        let fallback_pump_ms: u64 = if windows.values().all(|st| st.was_minimized) {
            100
        } else {
            16
        };
        let now_tick = std::time::Instant::now();
        let max_deadline = now_tick + Duration::from_millis(fallback_pump_ms);
        if next_cef_pump > max_deadline {
            next_cef_pump = max_deadline;
        }
        *control_flow = if cef_guard.is_some() {
            ControlFlow::WaitUntil(next_cef_pump)
        } else {
            ControlFlow::Exit
        };

        match event {
            Event::NewEvents(StartCause::ResumeTimeReached { .. }) => {
                cef_runtime::pump_cef_message_loop();
                next_cef_pump = std::time::Instant::now() + Duration::from_millis(fallback_pump_ms);
            }
            Event::MainEventsCleared => {
                let now = std::time::Instant::now();
                if now >= next_cef_pump {
                    cef_runtime::pump_cef_message_loop();
                    next_cef_pump =
                        std::time::Instant::now() + Duration::from_millis(fallback_pump_ms);

                    // Edge-triggered mouse side-button (XBUTTON1 = Back, XBUTTON2 = Forward)
                    // fallback when Singularity is foreground so mouse shortcuts also work over
                    // PDFs, loading pages, and sandboxed cross-origin iframes (debounced with DOM).
                    const VK_XBUTTON1: i32 = 0x05;
                    const VK_XBUTTON2: i32 = 0x06;
                    let x1_down = unsafe { ((GetAsyncKeyState(VK_XBUTTON1) as u16) & 0x8000) != 0 };
                    let x2_down = unsafe { ((GetAsyncKeyState(VK_XBUTTON2) as u16) & 0x8000) != 0 };
                    let x1_edge = x1_down && !prev_xbtn1_down;
                    let x2_edge = x2_down && !prev_xbtn2_down;
                    prev_xbtn1_down = x1_down;
                    prev_xbtn2_down = x2_down;
                    if x1_edge || x2_edge {
                        let fg = get_win32_foreground_hwnd();
                        if !fg.is_null() {
                            let fg_wid = windows
                                .iter()
                                .find(|(_, w)| {
                                    let wh = w.window.hwnd() as *mut core::ffi::c_void;
                                    wh == fg || is_win32_focus_inside_popup(wh)
                                })
                                .map(|(id, _)| *id);
                            if let Some(target_wid) = fg_wid {
                                if let Some(st) = windows.get_mut(&target_wid) {
                                    if !st.overlay_open {
                                        let is_private = shared_shell
                                            .lock()
                                            .map(|s| s.private_browsing_active)
                                            .unwrap_or(false);
                                        if x1_edge {
                                            perform_tab_go_back(
                                                target_wid,
                                                st,
                                                bind_port,
                                                is_private,
                                                enable_widevine_drm,
                                                &root_dir,
                                                &mut incognito_ctx,
                                                &mut drm_web_context,
                                                &proxy,
                                                &shared_shell,
                                                &download_resolver,
                                            );
                                        } else if x2_edge {
                                            perform_tab_go_forward(
                                                target_wid,
                                                st,
                                                bind_port,
                                                is_private,
                                                enable_widevine_drm,
                                                &root_dir,
                                                &mut incognito_ctx,
                                                &mut drm_web_context,
                                                &proxy,
                                                &shared_shell,
                                                &download_resolver,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                *control_flow = if cef_guard.is_some() {
                    ControlFlow::WaitUntil(next_cef_pump)
                } else {
                    ControlFlow::Exit
                };
            }
            Event::WindowEvent {
                window_id,
                event:
                    WindowEvent::MouseInput {
                        state: ElementState::Pressed,
                        button: MouseButton::Other(xbtn),
                        ..
                    },
                ..
            } => {
                if let Some(st) = windows.get_mut(&window_id) {
                    if !st.overlay_open && (xbtn == 1 || xbtn == 2) {
                        let is_private = shared_shell
                            .lock()
                            .map(|s| s.private_browsing_active)
                            .unwrap_or(false);
                        if xbtn == 1 {
                            perform_tab_go_back(
                                window_id,
                                st,
                                bind_port,
                                is_private,
                                enable_widevine_drm,
                                &root_dir,
                                &mut incognito_ctx,
                                &mut drm_web_context,
                                &proxy,
                                &shared_shell,
                                &download_resolver,
                            );
                        } else {
                            perform_tab_go_forward(
                                window_id,
                                st,
                                bind_port,
                                is_private,
                                enable_widevine_drm,
                                &root_dir,
                                &mut incognito_ctx,
                                &mut drm_web_context,
                                &proxy,
                                &shared_shell,
                                &download_resolver,
                            );
                        }
                    }
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::CloseRequested,
                ..
            } => {
                if let Some(ref mut sm) = smoke_tracker {
                    if windows.contains_key(&window_id) {
                        sm.close_requested_count += 1;
                        sm.log(&format!(
                            "ERROR: Unexpected CloseRequested fired on primary window (count={})!",
                            sm.close_requested_count
                        ));
                    }
                }
                if let Some(mut st) = windows.remove(&window_id) {
                    st.close_ext_popup();
                    let others_alive = !windows.is_empty();
                    persist_window_on_close(&st, others_alive, &cfg_clone, &shared_shell);
                    st.close_cleanly();
                    if windows.is_empty() {
                        if history_dirty {
                            let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                            let _ = shell.roaming.save_profile();
                            history_dirty = false;
                        }
                        cef_runtime::run_cookie_hygiene_cef(&shared_shell, true, true, None);
                        for _ in 0..8 {
                            cef_runtime::pump_cef_message_loop();
                            std::thread::sleep(Duration::from_millis(8));
                        }
                        cef_runtime::flush_cookie_store_cef_sync(Duration::from_millis(800));
                        {
                            let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                            shell.roaming.flush_async_persistence();
                            shell.roaming.unregister_live_window();
                        }
                        if smoke_tracker.is_none() {
                            crate::crash_guard::mark_clean_shutdown(&root_dir);
                        }
                        let _ = cef_runtime::drain_browsers_before_shutdown(
                            Duration::from_millis(1200),
                        );
                        drop(drm_web_context.take());
                        drop(incognito_ctx.take());
                        drop(cef_guard.take());
                        *control_flow = ControlFlow::Exit;
                    }
                } else {
                    for st in windows.values_mut() {
                        if st
                            .ext_popup
                            .as_ref()
                            .map(|p| p.window_id == window_id)
                            .unwrap_or(false)
                        {
                            st.close_ext_popup();
                            break;
                        }
                    }
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Focused(true),
                ..
            } => {
                if let Some(st) = windows.get_mut(&window_id) {
                    if let Some(ref p) = st.ext_popup {
                        let inside_popup =
                            is_win32_focus_inside_popup(p.window.hwnd() as *mut core::ffi::c_void);
                        if p.opened_at.elapsed() < Duration::from_millis(500) || inside_popup {
                            return;
                        }
                        if p.auto_dismiss {
                            st.close_ext_popup();
                        }
                    }
                    if st.web_visible
                        && !st.overlay_open
                        && !is_cursor_clicking_top_bar(&st.window)
                    {
                        if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                            b.focus();
                        }
                    }
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Focused(false),
                ..
            } => {
                if !windows.contains_key(&window_id) {
                    for st in windows.values_mut() {
                        let should_close = st
                            .ext_popup
                            .as_ref()
                            .map(|p| {
                                p.window_id == window_id
                                    && p.auto_dismiss
                                    && p.opened_at.elapsed() >= Duration::from_millis(500)
                                    && !is_win32_focus_inside_popup(
                                        p.window.hwnd() as *mut core::ffi::c_void,
                                    )
                            })
                            .unwrap_or(false);
                        if should_close {
                            st.close_ext_popup();
                            break;
                        }
                    }
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Resized(new_size),
                ..
            } => {
                if let Some(st) = windows.get_mut(&window_id) {
                    if new_size.width == 0 || new_size.height == 0 {
                        st.was_minimized = true;
                        let _ = st.ui_browser.set_visible(false);
                        st.layout_cache.ui_visible = Some(false);
                        if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                            let _ = b.set_visible(false);
                            st.layout_cache.tab_visible.insert(st.active_tab_id, false);
                        }
                        cef_runtime::trim_process_working_set();
                        return;
                    }
                    if st.was_minimized {
                        st.was_minimized = false;
                        st.layout_cache.invalidate_ui();
                        st.layout_cache.invalidate_tab(None);
                    }
                    st.capture_geometry(&cfg_clone, &shared_shell);
                    st.sync_layout();
                    st.sync_maximized(false);
                } else {
                    for st in windows.values() {
                        if let Some(ref p) = st.ext_popup {
                            if p.window_id == window_id {
                                let _ = p.browser.set_bounds(
                                    0,
                                    0,
                                    new_size.width.max(1),
                                    new_size.height.max(1),
                                );
                                break;
                            }
                        }
                    }
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::ScaleFactorChanged { .. },
                ..
            } => {
                if let Some(st) = windows.get_mut(&window_id) {
                    st.layout_cache.invalidate_ui();
                    st.layout_cache.invalidate_tab(None);
                    st.capture_geometry(&cfg_clone, &shared_shell);
                    st.sync_layout();
                    st.sync_maximized(false);
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Moved(_),
                ..
            } => {
                if let Some(st) = windows.get_mut(&window_id) {
                    let should_close = st
                        .ext_popup
                        .as_ref()
                        .map(|p| {
                            p.auto_dismiss && p.opened_at.elapsed() >= Duration::from_millis(500)
                        })
                        .unwrap_or(false);
                    if should_close {
                        st.close_ext_popup();
                    }
                    st.capture_geometry(&cfg_clone, &shared_shell);
                    st.sync_maximized(false);
                }
            }
            Event::UserEvent(win_evt) => match win_evt {
                WinEvent::CefPump(delay_ms) => {
                    if delay_ms <= 0 {
                        cef_runtime::pump_cef_message_loop();
                        next_cef_pump =
                            std::time::Instant::now() + Duration::from_millis(fallback_pump_ms);
                        // Auto-dismiss an open extension popup cleanly if the user clicked directly
                        // back onto a main Singularity web tab (where child HWND activation may not
                        // resend WM_SETFOCUS to the top-level parent window).
                        let has_auto_popup = windows.values().any(|w| {
                            w.ext_popup
                                .as_ref()
                                .map(|p| {
                                    p.auto_dismiss
                                        && p.opened_at.elapsed() >= Duration::from_millis(500)
                                })
                                .unwrap_or(false)
                        });
                        if has_auto_popup {
                            let fg = get_win32_foreground_hwnd();
                            let fg_is_main_win = !fg.is_null()
                                && windows
                                    .values()
                                    .any(|w| (w.window.hwnd() as *mut core::ffi::c_void) == fg);
                            if fg_is_main_win {
                                for st in windows.values_mut() {
                                    let should_close = st
                                        .ext_popup
                                        .as_ref()
                                        .map(|p| {
                                            p.auto_dismiss
                                                && p.opened_at.elapsed()
                                                    >= Duration::from_millis(500)
                                                && !is_win32_focus_inside_popup(
                                                    p.window.hwnd() as *mut core::ffi::c_void,
                                                )
                                        })
                                        .unwrap_or(false);
                                    if should_close {
                                        st.close_ext_popup();
                                    }
                                }
                            }
                        }
                    } else {
                        let target = std::time::Instant::now()
                            + Duration::from_millis((delay_ms as u64).min(fallback_pump_ms));
                        if target < next_cef_pump {
                            next_cef_pump = target;
                        }
                    }
                }
                WinEvent::OpenNewWindowInProcess => {
                    let sid = crate::roaming_store::RoamingSingularityStore::new_window_session_id();
                    let sess = WindowTabSession {
                        is_secondary_live_window: true,
                        ..Default::default()
                    };
                    if let Ok((nwid, nst)) = create_browser_window(
                        elwt,
                        bind_port,
                        &cfg_clone,
                        &shared_shell,
                        &proxy,
                        &download_resolver,
                        sid,
                        sess,
                        None,
                    ) {
                        bring_win32_window_to_front(nst.window.hwnd());
                        windows.insert(nwid, nst);
                    }
                }
                WinEvent::AdoptExternalTab(handoff) => {
                    if let Some(st) = windows.values().next() {
                        bring_win32_window_to_front(st.window.hwnd());
                        emit_ui_sync(
                            &st.ui_browser,
                            &serde_json::json!({
                                "adopt_external_tab": {
                                    "url": handoff.url,
                                    "title": handoff.title,
                                    "favicon_url": handoff.favicon_url,
                                    "media_time_sec": handoff.media_time_sec,
                                    "scroll_y": handoff.scroll_y
                                }
                            }),
                        );
                    }
                }
                WinEvent::ApplyPrivateMode(enabled) => {
                    apply_private_mode_all_windows(
                        enabled,
                        &mut cef_private_mode_applied,
                        &mut windows,
                        bind_port,
                        enable_widevine_drm,
                        &root_dir,
                        &mut incognito_ctx,
                        &mut drm_web_context,
                        &proxy,
                        &shared_shell,
                        &download_resolver,
                    );
                }
                WinEvent::UiStartupWatchdog(wid) => {
                    if let Some(st) = windows.get_mut(&wid) {
                        if !st.ui_ready_received {
                            if let Some(ref sm) = smoke_tracker {
                                sm.log("UiStartupWatchdog fired (ui_ready not received yet) — reloading UI with fresh nonce");
                            }
                            let fresh_nonce = cfg_clone.mint_bootstrap_nonce();
                            let fresh_url = format!(
                                "http://127.0.0.1:{}/?boot={}&win={}",
                                bind_port, fresh_nonce, st.session_id
                            );
                            st.ui_browser.load_url(&fresh_url);
                            st.layout_cache.invalidate_ui();
                            st.sync_layout();
                            st.ui_browser.focus();
                        }
                    }
                }
                WinEvent::SmokeCheckPixels(wid) => {
                    if let Some(ref mut sm) = smoke_tracker {
                        if sm.finished {
                            return;
                        }
                        let mut fail_reasons: Vec<String> = Vec::new();
                        if !sm.context_initialized {
                            fail_reasons.push("on_context_initialized did not fire".to_string());
                        }
                        if sm.ui_http_status != Some(200) {
                            fail_reasons.push(format!(
                                "ui_browser HTTP status was {:?} (expected Some(200))",
                                sm.ui_http_status
                            ));
                        }
                        if !sm.ui_ready {
                            fail_reasons.push("ui_ready IPC never arrived".to_string());
                        }
                        if !sm.probe_ok {
                            fail_reasons.push(format!(
                                "DOM smoke_probe failed ({})",
                                sm.probe_summary
                            ));
                        }
                        if let Some(ref err) = sm.fatal_error {
                            fail_reasons.push(format!("fatal CEF error: {}", err));
                        }
                        if let Some(st) = windows.get(&wid) {
                            let p_hwnd = st.window.hwnd() as *mut core::ffi::c_void;
                            let ui_hwnd = st.ui_browser.hwnd();
                            let has_clip = has_win32_clip_children(p_hwnd);
                            let ui_vis = !ui_hwnd.is_null() && unsafe { IsWindowVisible(ui_hwnd) } != 0;
                            let mut ui_rc = WinRect {
                                left: 0,
                                top: 0,
                                right: 0,
                                bottom: 0,
                            };
                            let has_rc = !ui_hwnd.is_null()
                                && unsafe { GetWindowRect(ui_hwnd, &mut ui_rc) } != 0;
                            let rc_w = if has_rc { ui_rc.right - ui_rc.left } else { 0 };
                            let rc_h = if has_rc { ui_rc.bottom - ui_rc.top } else { 0 };
                            if !has_clip {
                                fail_reasons.push("parent HWND missing WS_CLIPCHILDREN".to_string());
                            }
                            if ui_hwnd.is_null() || !ui_vis || rc_w < 400 || rc_h < 300 {
                                fail_reasons.push(format!(
                                    "invalid child CEF HWND state (hwnd=0x{:x}, visible={}, rect={}x{})",
                                    ui_hwnd as usize, ui_vis, rc_w, rc_h
                                ));
                            }
                            let (mut pw_ok, mut cw, mut ch, mut bar_px, mut tot_px, mut max_luma) =
                                capture_window_non_black_pixels(p_hwnd);
                            if !pw_ok || tot_px == 0 {
                                let (u_ok, uw, uh, u_bar, u_tot, u_luma) =
                                    capture_window_non_black_pixels(ui_hwnd);
                                if u_ok && u_tot > tot_px {
                                    pw_ok = u_ok;
                                    cw = uw;
                                    ch = uh;
                                    bar_px = u_bar;
                                    tot_px = u_tot;
                                    max_luma = u_luma;
                                }
                            }
                            sm.log(&format!(
                                "Window & pixel check: ws_clipchildren={}, ui_hwnd=0x{:x}, ui_visible={}, ui_rect={}x{}, print_window_ok={}, cap={}x{}, bar_non_black={}, total_non_black={}, max_luma={}, codecs=[{}]",
                                has_clip,
                                ui_hwnd as usize,
                                ui_vis,
                                rc_w,
                                rc_h,
                                pw_ok,
                                cw,
                                ch,
                                bar_px,
                                tot_px,
                                max_luma,
                                sm.codecs_summary
                            ));
                            if pw_ok && tot_px < 50 {
                                fail_reasons.push(format!(
                                    "BLACK SCREEN DETECTED: PrintWindow succeeded ({}x{}) but total_non_black={} (max_luma={})",
                                    cw, ch, tot_px, max_luma
                                ));
                            }
                        } else {
                            fail_reasons.push("primary window missing during pixel check".to_string());
                        }
                        sm.pixel_fail_reasons = fail_reasons;

                        // Phase 2 of CEF smoke test: spawn a real child content tab (9999) and
                        // close ONLY that tab to prove `do_close() == 1` + `DestroyWindow(child)`
                        // NEVER triggers `WM_CLOSE` on the top-level parent `tao` window!
                        if let Some(st) = windows.get_mut(&wid) {
                            let smoke_tab_url = format!("http://127.0.0.1:{}/api/logo.png", bind_port);
                            sm.log("Phase 2: Spawning real content tab 9999 to verify closing 1 tab keeps parent window alive");
                            spawn_content_tab(
                                wid,
                                st,
                                9999,
                                &smoke_tab_url,
                                bind_port,
                                false,
                                enable_widevine_drm,
                                &root_dir,
                                &mut incognito_ctx,
                                &mut drm_web_context,
                                None,
                                None,
                                false,
                                &proxy,
                                &shared_shell,
                                &download_resolver,
                            );
                        } else {
                            let _ = proxy.send_event(WinEvent::SmokeFinalize(wid));
                        }
                    }
                }
                WinEvent::SmokeFinalize(wid) => {
                    if let Some(ref mut sm) = smoke_tracker {
                        if sm.finished {
                            return;
                        }
                        sm.finished = true;
                        let mut fail_reasons = std::mem::take(&mut sm.pixel_fail_reasons);
                        if !sm.smoke_tab_created || !sm.smoke_tab_closed {
                            fail_reasons.push(format!(
                                "smoke content tab lifecycle incomplete (created={}, closed={})",
                                sm.smoke_tab_created, sm.smoke_tab_closed
                            ));
                        }
                        if sm.close_requested_count > 0 {
                            fail_reasons.push(format!(
                                "CLOSING 1 TAB KILLED PARENT WINDOW: CloseRequested fired {} time(s)!",
                                sm.close_requested_count
                            ));
                        }
                        let parent_alive = windows
                            .get(&wid)
                            .map(|st| {
                                let p_hwnd = st.window.hwnd() as *mut core::ffi::c_void;
                                unsafe { IsWindow(p_hwnd) != 0 && IsWindowVisible(p_hwnd) != 0 }
                            })
                            .unwrap_or(false);
                        if !parent_alive {
                            fail_reasons.push(
                                "parent window disappeared or became invisible after closing single content tab"
                                    .to_string(),
                            );
                        }
                        sm.log(&format!(
                            "Tab-close resilience check: tab_created={}, tab_closed={}, close_requested_count={}, parent_still_alive={}",
                            sm.smoke_tab_created,
                            sm.smoke_tab_closed,
                            sm.close_requested_count,
                            parent_alive
                        ));

                        // Live Zero-Restart Dynamic Extensions Smoke Check on real CEF 150:
                        let smoke_ext_dir = sm
                            .opts
                            .profile_dir
                            .join("extensions")
                            .join("smoke_dyn_ext");
                        let _ = std::fs::create_dir_all(&smoke_ext_dir);
                        let _ = std::fs::write(
                            smoke_ext_dir.join("manifest.json"),
                            r#"{"manifest_version":3,"name":"Singularity Smoke Ext","version":"1.0.0","description":"Live zero-restart smoke check"}"#,
                        );
                        let dynamic_ext_ok = if cef_runtime::is_dynamic_extensions_active() {
                            match cef_runtime::dynamic_load_extension_cef(
                                &sm.opts.profile_dir,
                                "smoke_dyn_ext",
                                &smoke_ext_dir,
                                true,
                            ) {
                                Ok(rt_id_1) if extensions::is_chrome_store_id(&rt_id_1) => {
                                    let _ = std::fs::write(
                                        smoke_ext_dir.join("manifest.json"),
                                        r#"{"manifest_version":3,"name":"Singularity Smoke Ext","version":"1.0.1","description":"Live zero-restart smoke check reloaded"}"#,
                                    );
                                    match cef_runtime::dynamic_reload_extension_cef(
                                        &sm.opts.profile_dir,
                                        "smoke_dyn_ext",
                                        &smoke_ext_dir,
                                        true,
                                    ) {
                                        Ok(rt_id_2) if extensions::is_chrome_store_id(&rt_id_2) => {
                                            match cef_runtime::dynamic_unload_extension_cef(
                                                &sm.opts.profile_dir,
                                                "smoke_dyn_ext",
                                                &smoke_ext_dir,
                                                true,
                                            ) {
                                                Ok(()) => {
                                                    sm.log(&format!(
                                                        "Dynamic extensions smoke check: PASS (load={}, reload={}, uninstall=ok)",
                                                        rt_id_1, rt_id_2
                                                    ));
                                                    true
                                                }
                                                Err(e) => {
                                                    fail_reasons.push(format!(
                                                        "dynamic extension uninstall failed: {}",
                                                        e
                                                    ));
                                                    false
                                                }
                                            }
                                        }
                                        Ok(bad) => {
                                            fail_reasons.push(format!(
                                                "dynamic extension reload returned invalid id '{}'",
                                                bad
                                            ));
                                            false
                                        }
                                        Err(e) => {
                                            fail_reasons.push(format!(
                                                "dynamic extension reload failed: {}",
                                                e
                                            ));
                                            false
                                        }
                                    }
                                }
                                Ok(bad) => {
                                    fail_reasons.push(format!(
                                        "dynamic extension loadUnpacked returned invalid id '{}'",
                                        bad
                                    ));
                                    false
                                }
                                Err(e) => {
                                    fail_reasons.push(format!(
                                        "dynamic extension loadUnpacked failed: {}",
                                        e
                                    ));
                                    false
                                }
                            }
                        } else {
                            fail_reasons.push(
                                "dynamic extensions CDP pipe bridge was not active after CEF init"
                                    .to_string(),
                            );
                            false
                        };
                        let _ = std::fs::remove_dir_all(&smoke_ext_dir);
                        sm.log(&format!("Dynamic extensions live check: dynamic_ext_ok={}", dynamic_ext_ok));

                        let exit_code = if fail_reasons.is_empty() && dynamic_ext_ok {
                            sm.log("RESULT=PASS (Pure Chromium CEF UI rendered cleanly, zero-restart dynamic extensions verified & single-tab close kept parent window alive!)");
                            0
                        } else {
                            sm.log(&format!("RESULT=FAIL: {}", fail_reasons.join(" | ")));
                            1
                        };
                        let drained_wins: Vec<BrowserWindowState> =
                            windows.drain().map(|(_, st)| st).collect();
                        for st in drained_wins {
                            st.close_cleanly();
                        }
                        let remaining_browsers = cef_runtime::drain_browsers_before_shutdown(
                            Duration::from_millis(1200),
                        );
                        sm.log(&format!(
                            "Phase 3 clean shutdown: open_browsers_after_drain={}",
                            remaining_browsers
                        ));
                        if exit_code == 0 {
                            crate::crash_guard::mark_clean_shutdown(&sm.opts.profile_dir);
                        }
                        drop(drm_web_context.take());
                        drop(incognito_ctx.take());
                        drop(cef_guard.take());
                        std::process::exit(exit_code);
                    }
                }
                WinEvent::SmokeTimeout => {
                    if let Some(ref mut sm) = smoke_tracker {
                        if sm.finished {
                            return;
                        }
                        sm.finished = true;
                        sm.log(&format!(
                            "RESULT=FAIL: Timeout ({}s) — ctx_init={}, browser_created={}, http={:?}, ui_ready={}, probe_ok={}, tab_created={}, tab_closed={}, close_req={}, fatal={:?}",
                            sm.opts.timeout_secs,
                            sm.context_initialized,
                            sm.browser_created,
                            sm.ui_http_status,
                            sm.ui_ready,
                            sm.probe_ok,
                            sm.smoke_tab_created,
                            sm.smoke_tab_closed,
                            sm.close_requested_count,
                            sm.fatal_error
                        ));
                        windows.clear();
                        for _ in 0..4 {
                            cef_runtime::pump_cef_message_loop();
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        drop(drm_web_context.take());
                        drop(incognito_ctx.take());
                        drop(cef_guard.take());
                        std::process::exit(1);
                    }
                }
                WinEvent::CookieHygieneDone {
                    win_id,
                    mode,
                    trackers,
                    ads,
                    malicious,
                    synced,
                } => {
                    if synced > 0 {
                        bump_state_revision();
                    }
                    if let Some(st) = windows.get(&win_id) {
                        if mode == "sync_tokens" {
                            emit_ui_sync(
                                &st.ui_browser,
                                &serde_json::json!({ "tokens_synced": synced }),
                            );
                        } else if mode == "trackers_only" {
                            emit_ui_sync(
                                &st.ui_browser,
                                &serde_json::json!({
                                    "browsing_cleared": true,
                                    "mode": "trackers_only",
                                    "trackers_removed": trackers,
                                    "ads_removed": ads,
                                    "malicious_removed": malicious
                                }),
                            );
                        } else if synced > 0 {
                            emit_ui_sync(
                                &st.ui_browser,
                                &serde_json::json!({ "tokens_synced": synced }),
                            );
                        }
                    }
                }
                WinEvent::LocalExtensionPicked { win_id, path } => {
                    if let Some(st) = windows.get(&win_id) {
                        bring_win32_window_to_front(st.window.hwnd());
                        emit_ui_sync(
                            &st.ui_browser,
                            &serde_json::json!({ "picked_local_ext_path": path }),
                        );
                    }
                }
                WinEvent::CefCallback(wid, cb_evt) => match cb_evt {
                    CefCallbackEvent::DestroyChildHwnd { hwnd } => {
                        destroy_cef_child_hwnd(hwnd);
                    }
                    CefCallbackEvent::BrowserCreated { tab_id, is_ui, hwnd } => {
                        if let Some(st) = windows.get_mut(&wid) {
                            if is_ui {
                                st.ui_browser.cache_hwnd(hwnd);
                                st.layout_cache.invalidate_ui();
                                if let Some(ref mut sm) = smoke_tracker {
                                    sm.browser_created = true;
                                    sm.log(&format!("BrowserCreated (ui_browser, hwnd=0x{:x})", hwnd as usize));
                                }
                            } else if tab_id == 0 {
                                if let Some(ref popup) = st.ext_popup {
                                    popup.browser.cache_hwnd(hwnd);
                                    ensure_win32_clip_children(
                                        popup.window.hwnd() as *mut core::ffi::c_void,
                                    );
                                    let psize = popup.window.inner_size();
                                    let _ = popup.browser.set_bounds(
                                        0,
                                        0,
                                        psize.width.max(1),
                                        psize.height.max(1),
                                    );
                                    let _ = popup.browser.set_visible(true);
                                }
                                return;
                            } else if let Some(b) = st.tab_browsers.get(&tab_id) {
                                b.cache_hwnd(hwnd);
                                st.layout_cache.invalidate_tab(Some(tab_id));
                                if tab_id == 9999 {
                                    if let Some(ref mut sm) = smoke_tracker {
                                        if !sm.smoke_tab_closed {
                                            sm.smoke_tab_created = true;
                                            sm.smoke_tab_closed = true;
                                            sm.log(&format!(
                                                "Smoke content tab 9999 created (hwnd=0x{:x}) — closing ONLY tab 9999 now",
                                                hwnd as usize
                                            ));
                                            if let Some(tab_handle) = st.tab_browsers.remove(&9999) {
                                                drop(tab_handle);
                                            }
                                            st.layout_cache.invalidate_tab(Some(9999));
                                            let fin_proxy = proxy.clone();
                                            let _ = std::thread::Builder::new()
                                                .name("singularity-smoke-finalize".into())
                                                .stack_size(128 * 1024)
                                                .spawn(move || {
                                                    std::thread::sleep(Duration::from_millis(550));
                                                    let _ = fin_proxy.send_event(WinEvent::SmokeFinalize(wid));
                                                });
                                            return;
                                        }
                                    }
                                }
                            }
                            st.sync_layout();
                        }
                    }
                    CefCallbackEvent::LoadError {
                        tab_id,
                        is_ui,
                        error_code,
                        error_text,
                        failed_url,
                    } => {
                        eprintln!(
                            "Singularity CEF LoadError (is_ui={}, tab={}, code={}, text={}, url={})",
                            is_ui, tab_id, error_code, error_text, failed_url
                        );
                        if let Some(ref mut sm) = smoke_tracker {
                            let msg = format!(
                                "LoadError(is_ui={}, code={}, text={}, url={})",
                                is_ui, error_code, error_text, failed_url
                            );
                            sm.log(&msg);
                            if is_ui && sm.fatal_error.is_none() {
                                sm.fatal_error = Some(msg);
                            }
                        }
                        if is_ui {
                            if let Some(st) = windows.get_mut(&wid) {
                                if !st.ui_ready_received && st.ui_recovery_attempts < 2 {
                                    st.ui_recovery_attempts += 1;
                                    let fresh_nonce = cfg_clone.mint_bootstrap_nonce();
                                    let fresh_url = format!(
                                        "http://127.0.0.1:{}/?boot={}&win={}",
                                        bind_port, fresh_nonce, st.session_id
                                    );
                                    st.ui_browser.load_url(&fresh_url);
                                    st.layout_cache.invalidate_ui();
                                    st.sync_layout();
                                }
                            }
                        }
                    }
                    CefCallbackEvent::RenderProcessTerminated {
                        tab_id,
                        is_ui,
                        status,
                        error_code,
                        error_string,
                    } => {
                        eprintln!(
                            "Singularity CEF RenderProcessTerminated (is_ui={}, tab={}, status={}, code={}, err={})",
                            is_ui, tab_id, status, error_code, error_string
                        );
                        // Ignore late teardown notifications for web tabs that were already closed.
                        let live_tab = is_ui
                            || windows
                                .get(&wid)
                                .is_some_and(|st| st.tab_browsers.contains_key(&tab_id));
                        if !live_tab {
                            return;
                        }
                        if let Some(ref mut sm) = smoke_tracker {
                            let msg = format!(
                                "RenderProcessTerminated(is_ui={}, status={}, code={}, err={})",
                                is_ui, status, error_code, error_string
                            );
                            sm.log(&msg);
                            if is_ui && sm.fatal_error.is_none() {
                                sm.fatal_error = Some(msg);
                            }
                        } else {
                            let tab_url = windows
                                .get(&wid)
                                .and_then(|st| st.tab_last_urls.get(&tab_id).cloned())
                                .unwrap_or_default();
                            let kind = if is_ui {
                                "cef_ui_renderer_crash"
                            } else {
                                "cef_tab_renderer_crash"
                            };
                            let summary = format!(
                                "Chromium renderer terminated (is_ui={}, tab={}, status={}, code={})",
                                is_ui, tab_id, status, error_code
                            );
                            let details = format!(
                                "Component  : {}\nTab ID     : {}\nURL        : {}\nStatus     : {}\nError Code : {}\nError Text : {}",
                                if is_ui { "Browser UI Shell" } else { "Web Tab Renderer" },
                                tab_id,
                                if tab_url.is_empty() { "<none>" } else { &tab_url },
                                status,
                                error_code,
                                if error_string.is_empty() { "<none>" } else { &error_string }
                            );
                            let rep = crate::crash_guard::record_runtime_error_report(
                                &root_dir, kind, &summary, &details,
                            );
                            if is_ui {
                                pending_crash_report = Some(rep);
                            } else if let Some(st) = windows.get(&wid) {
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &serde_json::json!({
                                        "crash_report": {
                                            "kind": rep.kind,
                                            "summary": rep.summary,
                                            "text": rep.format_copyable_text()
                                        }
                                    }),
                                );
                            }
                        }
                        if is_ui {
                            if let Some(st) = windows.get_mut(&wid) {
                                if st.ui_recovery_attempts < 2 {
                                    st.ui_recovery_attempts += 1;
                                    let fresh_nonce = cfg_clone.mint_bootstrap_nonce();
                                    let fresh_url = format!(
                                        "http://127.0.0.1:{}/?boot={}&win={}",
                                        bind_port, fresh_nonce, st.session_id
                                    );
                                    st.ui_browser.load_url(&fresh_url);
                                    st.layout_cache.invalidate_ui();
                                    st.sync_layout();
                                }
                            }
                        } else if let Some(st) = windows.get_mut(&wid) {
                            // Single-shot automatic recovery for a crashed live web tab so the tab
                            // does not stay stuck on a blank dead renderer surface.
                            let attempts = st.tab_crash_recoveries.entry(tab_id).or_insert(0);
                            if *attempts < 1 {
                                *attempts += 1;
                                let last_url = st.tab_last_urls.get(&tab_id).cloned().unwrap_or_default();
                                if let Some(tab_b) = st.tab_browsers.get(&tab_id) {
                                    if last_url.starts_with("https://") || last_url.starts_with("http://") {
                                        tab_b.load_url(&last_url);
                                    } else {
                                        tab_b.reload();
                                    }
                                }
                            }
                        }
                    }
                    CefCallbackEvent::CloseExtensionPopup => {
                        if let Some(st) = windows.get_mut(&wid) {
                            st.close_ext_popup();
                        }
                    }
                    CefCallbackEvent::NavigationStateChanged {
                        tab_id,
                        can_go_back,
                        can_go_forward,
                    } => {
                        if tab_id == 0 {
                            return;
                        }
                        if let Some(st) = windows.get_mut(&wid) {
                            let nav = st
                                .tab_nav_history
                                .entry(tab_id)
                                .or_insert_with(TabNavHistory::new_with_home);
                            nav.cef_can_go_back = can_go_back;
                            nav.cef_can_go_forward = can_go_forward;
                            if tab_id == st.active_tab_id {
                                emit_tab_nav_state(st, tab_id);
                            }
                        }
                    }
                    CefCallbackEvent::NativeShortcut { tab_id, action } => {
                        let now = std::time::Instant::now();
                        if now.duration_since(last_shortcut_at) < Duration::from_millis(60) {
                            return;
                        }
                        last_shortcut_at = now;
                        if let Some(st) = windows.get_mut(&wid) {
                            if tab_id != 0 && tab_id != st.active_tab_id {
                                return;
                            }
                            if st.overlay_open {
                                return;
                            }
                            let action_str: &str = action.as_ref();
                            match action_str {
                                "web_back" => {
                                    let is_private = shared_shell
                                        .lock()
                                        .map(|s| s.private_browsing_active)
                                        .unwrap_or(false);
                                    perform_tab_go_back(
                                        wid,
                                        st,
                                        bind_port,
                                        is_private,
                                        enable_widevine_drm,
                                        &root_dir,
                                        &mut incognito_ctx,
                                        &mut drm_web_context,
                                        &proxy,
                                        &shared_shell,
                                        &download_resolver,
                                    );
                                }
                                "web_forward" => {
                                    let is_private = shared_shell
                                        .lock()
                                        .map(|s| s.private_browsing_active)
                                        .unwrap_or(false);
                                    perform_tab_go_forward(
                                        wid,
                                        st,
                                        bind_port,
                                        is_private,
                                        enable_widevine_drm,
                                        &root_dir,
                                        &mut incognito_ctx,
                                        &mut drm_web_context,
                                        &proxy,
                                        &shared_shell,
                                        &download_resolver,
                                    );
                                }
                                "zoom_in" | "zoom_out" | "zoom_reset" => {
                                    perform_tab_zoom(st, action_str);
                                }
                                "devtools_toggle" | "devtools_inspect" | "devtools_console" => {
                                    if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                        if action_str == "devtools_toggle" && b.has_devtools() {
                                            b.close_devtools();
                                        } else {
                                            b.open_devtools(None, None);
                                        }
                                    }
                                }
                                "print_page" => {
                                    if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                        b.print();
                                    }
                                }
                                "view_source" => {
                                    if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                        b.view_source();
                                    }
                                }
                                "toggle_mute_tab" => {
                                    if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                        let next_muted = !b.is_audio_muted();
                                        b.set_audio_muted(next_muted);
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &serde_json::json!({
                                                "tab_id": st.active_tab_id,
                                                "audio_muted": next_muted
                                            }),
                                        );
                                    }
                                }
                                other if other.starts_with("ui_shortcut:") => {
                                    if let Some(json_str) = other.strip_prefix("ui_shortcut:") {
                                        if let Ok(val) =
                                            serde_json::from_str::<serde_json::Value>(json_str)
                                        {
                                            if val.get("shortcut").is_some() {
                                                emit_ui_sync(&st.ui_browser, &val);
                                            } else if val.get("k").and_then(|v| v.as_str())
                                                == Some("shortcut")
                                            {
                                                if let Some(act) =
                                                    val.get("a").and_then(|v| v.as_str())
                                                {
                                                    let idx = val
                                                        .get("n")
                                                        .and_then(|v| v.as_u64())
                                                        .unwrap_or(0);
                                                    emit_ui_sync(
                                                        &st.ui_browser,
                                                        &serde_json::json!({
                                                            "shortcut": act,
                                                            "shortcut_index": idx
                                                        }),
                                                    );
                                                }
                                            } else if val.is_object() {
                                                emit_ui_sync(&st.ui_browser, &val);
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    CefCallbackEvent::StatusMessage { tab_id, value } => {
                        if let Some(st) = windows.get(&wid) {
                            if tab_id == st.active_tab_id {
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &serde_json::json!({
                                        "tab_id": tab_id,
                                        "status_message": value
                                    }),
                                );
                            }
                        }
                    }
                    CefCallbackEvent::LoadingProgress { tab_id, progress } => {
                        if let Some(st) = windows.get(&wid) {
                            if tab_id == st.active_tab_id {
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &serde_json::json!({
                                        "tab_id": tab_id,
                                        "loading_progress": progress
                                    }),
                                );
                            }
                        }
                    }
                    CefCallbackEvent::PageStarted { tab_id, url } => {
                        if tab_id == 0 {
                            if let Some(ref sm) = smoke_tracker {
                                sm.log(&format!("UI PageStarted: {}", url));
                            }
                            if !cef_runtime::is_exact_local_ui_origin(&url, bind_port)
                                && !url.trim().eq_ignore_ascii_case("about:blank")
                            {
                                eprintln!(
                                    "[singularity-ui] Self-healing ui_browser: unexpected main-frame navigation '{}' -> reloading local UI shell",
                                    url
                                );
                                if let Some(st) = windows.get_mut(&wid) {
                                    let fresh_nonce = cfg_clone.mint_bootstrap_nonce();
                                    let fresh_url = format!(
                                        "http://127.0.0.1:{}/?boot={}&win={}",
                                        bind_port, fresh_nonce, st.session_id
                                    );
                                    st.ui_browser.load_url(&fresh_url);
                                    st.layout_cache.invalidate_ui();
                                    st.sync_layout();
                                }
                            }
                            return;
                        }
                        if let Some(st) = windows.get_mut(&wid) {
                            if st
                                .tab_last_urls
                                .get(&tab_id)
                                .map(|prev| {
                                    normalize_url_without_media_time(prev)
                                        != normalize_url_without_media_time(&url)
                                })
                                .unwrap_or(false)
                            {
                                st.tab_media_times.remove(&tab_id);
                                st.tab_scroll_ys.remove(&tab_id);
                            }
                            st.tab_last_urls.insert(tab_id, url.clone());
                            st.tab_nav_history
                                .entry(tab_id)
                                .or_insert_with(TabNavHistory::new_with_home)
                                .record_url(&url);
                            let mut payload = serde_json::json!({ "tab_id": tab_id, "url": url });
                            if st
                                .tab_browsers
                                .get(&tab_id)
                                .map(|b| b.is_drm())
                                .unwrap_or(false)
                            {
                                if let Some(svc) = crate::drm_webview::drm_service_label(&url) {
                                    payload["drm_service"] =
                                        serde_json::Value::String(svc.to_string());
                                }
                            }
                            emit_ui_sync(&st.ui_browser, &payload);
                            if tab_id == st.active_tab_id {
                                emit_tab_nav_state(st, tab_id);
                            }
                            maybe_upgrade_tab_to_drm(
                                wid,
                                st,
                                tab_id,
                                &url,
                                bind_port,
                                enable_widevine_drm,
                                &root_dir,
                                &mut incognito_ctx,
                                &mut drm_web_context,
                                &proxy,
                                &shared_shell,
                                &download_resolver,
                            );
                        }
                    }
                    CefCallbackEvent::AddressChanged { tab_id, url } => {
                        if let Some(st) = windows.get_mut(&wid) {
                            if tab_id == 0 {
                                return;
                            }
                            let changed = st
                                .tab_last_urls
                                .get(&tab_id)
                                .map(|p| p != &url)
                                .unwrap_or(true);
                            if changed {
                                if st
                                    .tab_last_urls
                                    .get(&tab_id)
                                    .map(|prev| {
                                        normalize_url_without_media_time(prev)
                                            != normalize_url_without_media_time(&url)
                                    })
                                    .unwrap_or(false)
                                {
                                    st.tab_media_times.remove(&tab_id);
                                    st.tab_scroll_ys.remove(&tab_id);
                                }
                                st.tab_last_urls.insert(tab_id, url.clone());
                                st.tab_nav_history
                                    .entry(tab_id)
                                    .or_insert_with(TabNavHistory::new_with_home)
                                    .record_url(&url);
                                let mut payload =
                                    serde_json::json!({ "tab_id": tab_id, "url": url });
                                if st
                                    .tab_browsers
                                    .get(&tab_id)
                                    .map(|b| b.is_drm())
                                    .unwrap_or(false)
                                {
                                    if let Some(svc) = crate::drm_webview::drm_service_label(&url) {
                                        payload["drm_service"] =
                                            serde_json::Value::String(svc.to_string());
                                    }
                                }
                                emit_ui_sync(&st.ui_browser, &payload);
                                if tab_id == st.active_tab_id {
                                    emit_tab_nav_state(st, tab_id);
                                }
                            }
                            maybe_upgrade_tab_to_drm(
                                wid,
                                st,
                                tab_id,
                                &url,
                                bind_port,
                                enable_widevine_drm,
                                &root_dir,
                                &mut incognito_ctx,
                                &mut drm_web_context,
                                &proxy,
                                &shared_shell,
                                &download_resolver,
                            );
                        }
                    }
                    CefCallbackEvent::PageFinished {
                        tab_id,
                        url,
                        http_status,
                    } => {
                        if tab_id == 0 {
                            if let Some(ref mut sm) = smoke_tracker {
                                sm.ui_http_status = Some(http_status);
                                sm.log(&format!(
                                    "UI PageFinished (http_status={}, url={})",
                                    http_status, url
                                ));
                            }
                            return;
                        }
                        if let Some(st) = windows.get_mut(&wid) {
                            let final_url = st
                                .tab_browsers
                                .get(&tab_id)
                                .and_then(read_live_http_url)
                                .unwrap_or(url);
                            st.tab_last_urls.insert(tab_id, final_url.clone());
                            if (200..400).contains(&http_status) {
                                st.tab_crash_recoveries.remove(&tab_id);
                            }
                            let is_private = shared_shell
                                .lock()
                                .map(|s| s.private_browsing_active)
                                .unwrap_or(false);
                            let cookie_hygiene_due = last_cookie_hygiene_at
                                .map(|t| t.elapsed() >= Duration::from_secs(90))
                                .unwrap_or(true);
                            if cookie_hygiene_due {
                                last_cookie_hygiene_at = Some(std::time::Instant::now());
                                let done_proxy = proxy.clone();
                                cef_runtime::run_cookie_hygiene_cef(
                                    &shared_shell,
                                    true,
                                    !is_private,
                                    Some(Arc::new(move |tr, ad, mal, synced| {
                                        let _ = done_proxy.send_event(WinEvent::CookieHygieneDone {
                                            win_id: wid,
                                            mode: "auto",
                                            trackers: tr,
                                            ads: ad,
                                            malicious: mal,
                                            synced,
                                        });
                                    })),
                                );
                            }
                            if !is_private {
                                let mut shell =
                                    shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                                shell.roaming.record_history_in_memory("", &final_url);
                                history_dirty = true;
                                if last_history_disk_flush.elapsed() >= Duration::from_secs(10) {
                                    shell.roaming.schedule_save_profile();
                                    history_dirty = false;
                                    last_history_disk_flush = std::time::Instant::now();
                                }
                            }
                            emit_ui_sync(
                                &st.ui_browser,
                                &serde_json::json!({
                                    "tab_id": tab_id,
                                    "url": final_url
                                }),
                            );
                        }
                    }
                    CefCallbackEvent::TitleChanged { tab_id, title } => {
                        if let Some(st) = windows.get_mut(&wid) {
                            if tab_id == 0 {
                                return;
                            }
                            let live_url = st
                                .tab_browsers
                                .get(&tab_id)
                                .and_then(read_live_http_url)
                                .or_else(|| st.tab_last_urls.get(&tab_id).cloned());
                            if let Some(ref u) = live_url {
                                st.tab_last_urls.insert(tab_id, u.clone());
                                let mut shell =
                                    shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                                if !shell.private_browsing_active {
                                    shell.roaming.record_history_in_memory(&title, u);
                                    history_dirty = true;
                                    if last_history_disk_flush.elapsed() >= Duration::from_secs(10)
                                    {
                                        shell.roaming.schedule_save_profile();
                                        history_dirty = false;
                                        last_history_disk_flush = std::time::Instant::now();
                                    }
                                }
                            }
                            let mut payload = serde_json::json!({
                                "tab_id": tab_id,
                                "title": title
                            });
                            if let Some(u) = live_url {
                                payload["url"] = serde_json::Value::String(u);
                            }
                            emit_ui_sync(&st.ui_browser, &payload);
                        }
                    }
                    CefCallbackEvent::FaviconChanged {
                        tab_id,
                        favicon_url,
                    } => {
                        if let Some(st) = windows.get_mut(&wid) {
                            if tab_id == 0 {
                                return;
                            }
                            let now = std::time::Instant::now();
                            if let Some(prev) = st.last_favicon_at.get(&tab_id) {
                                if now.duration_since(*prev) < Duration::from_millis(1000) {
                                    return;
                                }
                            }
                            st.last_favicon_at.insert(tab_id, now);
                            emit_ui_sync(
                                &st.ui_browser,
                                &serde_json::json!({
                                    "tab_id": tab_id,
                                    "favicon_url": favicon_url
                                }),
                            );
                        }
                    }
                    CefCallbackEvent::FullscreenChanged { tab_id, enabled } => {
                        if let Some(st) = windows.get_mut(&wid) {
                            if enabled
                                && (tab_id != st.active_tab_id
                                    || !st.web_visible
                                    || st.overlay_open)
                            {
                                return;
                            }
                            if enabled {
                                st.close_ext_popup();
                            }
                            let prev_fs = st.html_fullscreen || st.user_f11_fullscreen;
                            st.html_fullscreen = enabled;
                            let next_fs = st.html_fullscreen || st.user_f11_fullscreen;
                            st.apply_fullscreen(prev_fs, next_fs);
                        }
                    }
                    CefCallbackEvent::OpenNewTab {
                        url,
                        background,
                        from_ui,
                    } => {
                        let scrubbed_url = match check_navigation_policy(&url, &shared_shell) {
                            Ok(u) => u,
                            Err(reason) => {
                                if let Some(st) = windows.get(&wid) {
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({
                                            "nav_blocked": true,
                                            "url": url,
                                            "reason": reason
                                        }),
                                    );
                                }
                                return;
                            }
                        };
                        if let Some(st) = windows.get_mut(&wid) {
                            let mut bg = background;
                            let mut title: Option<String> = None;
                            if !from_ui {
                                if let Some(intent) = st.tab_bg_intents.remove(&st.active_tab_id) {
                                    let age = intent.at.elapsed();
                                    if intent.kind == "bg_click" && age <= Duration::from_millis(1800) {
                                        bg = true;
                                        if !intent.title.is_empty() {
                                            title = Some(intent.title);
                                        }
                                    } else if intent.kind == "context_link"
                                        && age <= Duration::from_secs(15)
                                        && intent.href == url
                                    {
                                        bg = true;
                                        if !intent.title.is_empty() {
                                            title = Some(intent.title);
                                        }
                                    }
                                }
                            }
                            let mut payload = serde_json::json!({
                                "new_tab_url": scrubbed_url,
                                "new_tab_background": bg
                            });
                            if let Some(t) = title {
                                payload["new_tab_title"] = serde_json::Value::String(t);
                            }
                            emit_ui_sync(&st.ui_browser, &payload);
                        }
                    }
                    CefCallbackEvent::OpenDroppedLocalImage { tab_id, path } => {
                        if let Some(st) = windows.get(&wid) {
                            match ingest_dropped_local_image(&path, &cfg_clone.local_media_store) {
                                Ok((id, name, mime, size)) => {
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({
                                            "open_local_image": {
                                                "id": id,
                                                "name": name,
                                                "mime": mime,
                                                "size": size,
                                                "target_tab_id": tab_id
                                            }
                                        }),
                                    );
                                }
                                Err(reason) => {
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({
                                            "open_local_image_error": reason
                                        }),
                                    );
                                }
                            }
                        }
                    }
                    CefCallbackEvent::OpenDroppedDataImage { tab_id, data_url } => {
                        if let Some(st) = windows.get(&wid) {
                            match ingest_dropped_data_image(&data_url, &cfg_clone.local_media_store)
                            {
                                Ok((id, name, mime, size)) => {
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({
                                            "open_local_image": {
                                                "id": id,
                                                "name": name,
                                                "mime": mime,
                                                "size": size,
                                                "target_tab_id": tab_id
                                            }
                                        }),
                                    );
                                }
                                Err(reason) => {
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({
                                            "open_local_image_error": reason
                                        }),
                                    );
                                }
                            }
                        }
                    }
                    CefCallbackEvent::DownloadStarted { filename, path, .. } => {
                        if let Some(st) = windows.get(&wid) {
                            emit_ui_sync(
                                &st.ui_browser,
                                &serde_json::json!({
                                    "download_started": { "filename": filename, "path": path }
                                }),
                            );
                        }
                    }
                    CefCallbackEvent::DownloadCompleted {
                        filename,
                        path,
                        success,
                        ..
                    } => {
                        if let Some(st) = windows.get(&wid) {
                            emit_ui_sync(
                                &st.ui_browser,
                                &serde_json::json!({
                                    "download_completed": {
                                        "filename": filename,
                                        "path": path,
                                        "success": success
                                    }
                                }),
                            );
                        }
                    }
                    CefCallbackEvent::ContentIpc { tab_id, body } => {
                        // ContentIpc originates from untrusted web renderers: NEVER permit any
                        // privileged browser action (new_window, close_active_tab, toggle_bookmark,
                        // open_history, open_settings, toggle_private, fullscreen/toggle_fullscreen,
                        // favicon spoofing, or synthetic shortcuts). Only strictly validated benign
                        // events from the currently active content tab are accepted.
                        if body.len() > 2048 || tab_id == 0 {
                            return;
                        }
                        let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) else {
                            return;
                        };
                        let Some(kind) = v.get("k").and_then(|x| x.as_str()) else {
                            return;
                        };
                        let Some(st) = windows.get_mut(&wid) else {
                            return;
                        };
                        if tab_id != st.active_tab_id || !st.tab_browsers.contains_key(&tab_id) {
                            return;
                        }
                        match kind {
                            "media_state" => {
                                let time_sec = v
                                    .get("s")
                                    .and_then(|x| x.as_u64())
                                    .unwrap_or(0)
                                    .min(864_000);
                                let scroll_y = v
                                    .get("sy")
                                    .and_then(|x| x.as_u64())
                                    .unwrap_or(0)
                                    .min(10_000_000) as u32;
                                let Some(trusted_url) = st
                                    .tab_browsers
                                    .get(&tab_id)
                                    .and_then(read_live_http_url)
                                    .or_else(|| st.tab_last_urls.get(&tab_id).cloned())
                                else {
                                    return;
                                };
                                if time_sec >= 2 {
                                    st.tab_media_times.insert(tab_id, time_sec);
                                }
                                if scroll_y > 0 {
                                    st.tab_scroll_ys.insert(tab_id, scroll_y);
                                }
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &serde_json::json!({
                                        "tab_id": tab_id,
                                        "media_time_sec": time_sec,
                                        "scroll_y": scroll_y
                                    }),
                                );
                                let mut should_flush_checkpoint = false;
                                if last_media_disk_flush.elapsed() >= Duration::from_secs(6) {
                                    should_flush_checkpoint = true;
                                    let mut shell = shared_shell
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    if !shell.private_browsing_active
                                        && shell.roaming.profile.restore_session
                                        && shell.roaming.update_saved_tab_media_progress(
                                            &trusted_url,
                                            time_sec,
                                            scroll_y,
                                        )
                                    {
                                        shell.roaming.schedule_save_profile();
                                        history_dirty = false;
                                        last_history_disk_flush = std::time::Instant::now();
                                    }
                                    last_media_disk_flush = std::time::Instant::now();
                                }
                                if should_flush_checkpoint && smoke_tracker.is_none() {
                                    let _ = st;
                                    flush_live_crash_checkpoint(&windows, &cfg_clone, &shared_shell);
                                }
                            }
                            "bg_click" | "context_link" => {
                                if !st.web_visible || st.overlay_open {
                                    return;
                                }
                                let Some(href) = v.get("u").and_then(|x| x.as_str()) else {
                                    return;
                                };
                                if href.len() > 2048 || parse_http_url_authority(href).is_err() {
                                    return;
                                }
                                let title: String = v
                                    .get("t")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("")
                                    .chars()
                                    .filter(|c| !c.is_control())
                                    .take(120)
                                    .collect::<String>()
                                    .trim()
                                    .to_string();
                                st.tab_bg_intents.insert(
                                    tab_id,
                                    BgLinkIntent {
                                        kind: kind.to_string(),
                                        href: href.to_string(),
                                        title,
                                        at: std::time::Instant::now(),
                                    },
                                );
                            }
                            _ => {}
                        }
                    }
                    CefCallbackEvent::UiIpc(raw) => {
                        let Ok(cmd) = serde_json::from_str::<UiIpcCmd>(&raw) else {
                            return;
                        };
                        match cmd {
                            UiIpcCmd::UiReady => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.ui_ready_received = true;
                                    st.layout_cache.invalidate_ui();
                                    st.sync_layout();
                                    st.sync_maximized(true);
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({ "ram_active_count": st.tab_browsers.len() }),
                                    );
                                    if smoke_tracker.is_none() {
                                        if let Some(rep) = pending_crash_report.take() {
                                            emit_ui_sync(
                                                &st.ui_browser,
                                                &serde_json::json!({
                                                    "crash_report": {
                                                        "kind": rep.kind,
                                                        "summary": rep.summary,
                                                        "text": rep.format_copyable_text()
                                                    }
                                                }),
                                            );
                                        }
                                    }
                                    if let Some(ref mut sm) = smoke_tracker {
                                        if !sm.ui_ready {
                                            sm.ui_ready = true;
                                            sm.log("UiReady received via native V8 window.ipc.postMessage — running DOM & rAF compositor probe");
                                            st.ui_browser.evaluate_script(
                                                r#"(function(){
                                                    requestAnimationFrame(function(){
                                                        requestAnimationFrame(function(){
                                                            var bar = document.getElementById('apple-titlebar') || document.querySelector('.apple-bar');
                                                            var url = document.querySelector('.omnibar-input') || document.querySelector('input');
                                                            var br = bar ? bar.getBoundingClientRect() : {width:0,height:0};
                                                            var tabs = document.querySelectorAll('.tab-pill').length;
                                                            var vid = document.createElement('video');
                                                            var h264 = vid.canPlayType('video/mp4; codecs="avc1.42E01E"') || 'no';
                                                            var aac = vid.canPlayType('audio/mp4; codecs="mp4a.40.2"') || 'no';
                                                            var mp4AvcAac = vid.canPlayType('video/mp4; codecs="avc1.42E01E, mp4a.40.2"') || 'no';
                                                            var mseAvcAac = (typeof MediaSource !== 'undefined' && typeof MediaSource.isTypeSupported === 'function')
                                                                ? !!MediaSource.isTypeSupported('video/mp4; codecs="avc1.42E01E, mp4a.40.2"')
                                                                : false;
                                                            var vp9 = vid.canPlayType('video/webm; codecs="vp9"') || 'no';
                                                            var av1 = vid.canPlayType('video/mp4; codecs="av01.0.04M.08"') || 'no';
                                                            var hevc = vid.canPlayType('video/mp4; codecs="hvc1.1.6.L93.B0"') || 'no';
                                                            var codecs = 'h264=' + h264
                                                                + ',aac=' + aac
                                                                + ',mp4_avc_aac=' + mp4AvcAac
                                                                + ',mse_avc_aac=' + mseAvcAac
                                                                + ',vp9=' + vp9
                                                                + ',av1=' + av1
                                                                + ',hevc=' + hevc;
                                                            if (window.ipc && window.ipc.postMessage) {
                                                                window.ipc.postMessage(JSON.stringify({
                                                                    cmd: 'smoke_probe',
                                                                    bar_h: Math.round(br.height || 0),
                                                                    bar_w: Math.round(br.width || 0),
                                                                    body_w: Math.round(window.innerWidth || 0),
                                                                    body_h: Math.round(window.innerHeight || 0),
                                                                    has_url_input: !!url,
                                                                    tab_count: tabs,
                                                                    codecs: codecs,
                                                                    h264_ok: h264 !== 'no',
                                                                    aac_ok: aac !== 'no',
                                                                    mp4_avc_aac_ok: mp4AvcAac !== 'no',
                                                                    mse_avc_aac_ok: mseAvcAac,
                                                                    ua: String(navigator.userAgent || ''),
                                                                    webdriver: !!navigator.webdriver
                                                                }));
                                                            }
                                                        });
                                                    });
                                                })();"#,
                                            );
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::CopyText { text } => {
                                let _ = crate::crash_guard::copy_text_to_windows_clipboard(&text);
                            }
                            UiIpcCmd::SmokeProbe {
                                bar_h,
                                bar_w,
                                body_w,
                                body_h,
                                has_url_input,
                                tab_count,
                                codecs,
                                h264_ok,
                                aac_ok,
                                mp4_avc_aac_ok,
                                mse_avc_aac_ok,
                                ua,
                                webdriver,
                            } => {
                                if let Some(ref mut sm) = smoke_tracker {
                                    sm.codecs_summary = codecs.clone();
                                    let summary = format!(
                                        "bar={}x{}, viewport={}x{}, has_url_input={}, tab_count={}, webdriver={}, codecs=[{}], ua=\"{}\"",
                                        bar_w, bar_h, body_w, body_h, has_url_input, tab_count, webdriver, codecs, ua
                                    );
                                    sm.probe_summary = summary.clone();
                                    sm.probe_ok = bar_h >= 40
                                        && bar_w >= 400
                                        && body_w >= 400
                                        && body_h >= 300
                                        && has_url_input
                                        && tab_count >= 1
                                        && h264_ok
                                        && aac_ok
                                        && mp4_avc_aac_ok
                                        && mse_avc_aac_ok
                                        && !webdriver;
                                    sm.log(&format!(
                                        "SmokeProbe (2x rAF completed): ok={}, {}",
                                        sm.probe_ok, summary
                                    ));
                                    let px_proxy = proxy.clone();
                                    let _ = std::thread::Builder::new()
                                        .name("singularity-smoke-pixels".into())
                                        .stack_size(128 * 1024)
                                        .spawn(move || {
                                            std::thread::sleep(Duration::from_millis(450));
                                            let _ = px_proxy.send_event(WinEvent::SmokeCheckPixels(wid));
                                        });
                                }
                            }
                            UiIpcCmd::DragWindow => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.close_ext_popup();
                                    cef_runtime::set_cef_nestable_tasks_allowed(true);
                                    let _ = st.window.drag_window();
                                    cef_runtime::set_cef_nestable_tasks_allowed(false);
                                }
                            }
                            UiIpcCmd::DragResize { direction } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    if st.window.is_maximized() || st.window.fullscreen().is_some()
                                    {
                                        st.sync_maximized(true);
                                    } else {
                                        let dir = match direction.as_str() {
                                            "North" => Some(ResizeDirection::North),
                                            "South" => Some(ResizeDirection::South),
                                            "East" => Some(ResizeDirection::East),
                                            "West" => Some(ResizeDirection::West),
                                            "NorthEast" => Some(ResizeDirection::NorthEast),
                                            "NorthWest" => Some(ResizeDirection::NorthWest),
                                            "SouthEast" => Some(ResizeDirection::SouthEast),
                                            "SouthWest" => Some(ResizeDirection::SouthWest),
                                            _ => None,
                                        };
                                        if let Some(d) = dir {
                                            cef_runtime::set_cef_nestable_tasks_allowed(true);
                                            let _ = st.window.drag_resize_window(d);
                                            cef_runtime::set_cef_nestable_tasks_allowed(false);
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::Minimize => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.close_ext_popup();
                                    st.window.set_minimized(true);
                                }
                            }
                            UiIpcCmd::ToggleMaximize => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    let prev_fs = st.html_fullscreen || st.user_f11_fullscreen;
                                    if prev_fs || st.window.fullscreen().is_some() {
                                        st.html_fullscreen = false;
                                        st.user_f11_fullscreen = false;
                                        if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                            b.evaluate_script("document.fullscreenElement && document.exitFullscreen && document.exitFullscreen().catch(()=>{});");
                                        }
                                        st.apply_fullscreen(true, false);
                                    } else {
                                        st.window.set_maximized(!st.window.is_maximized());
                                        ensure_win32_clip_children(
                                            st.window.hwnd() as *mut core::ffi::c_void,
                                        );
                                        st.capture_geometry(&cfg_clone, &shared_shell);
                                        st.sync_layout();
                                        st.sync_maximized(false);
                                    }
                                }
                            }
                            UiIpcCmd::ToggleFullscreen => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.close_ext_popup();
                                    let prev_fs = st.html_fullscreen || st.user_f11_fullscreen;
                                    if prev_fs {
                                        st.html_fullscreen = false;
                                        st.user_f11_fullscreen = false;
                                        if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                            b.evaluate_script("document.fullscreenElement && document.exitFullscreen && document.exitFullscreen().catch(()=>{});");
                                        }
                                    } else {
                                        st.user_f11_fullscreen = true;
                                    }
                                    let next_fs = st.html_fullscreen || st.user_f11_fullscreen;
                                    st.apply_fullscreen(prev_fs, next_fs);
                                }
                            }
                            UiIpcCmd::Close => {
                                if let Some(mut st) = windows.remove(&wid) {
                                    st.close_ext_popup();
                                    let others_alive = !windows.is_empty();
                                    persist_window_on_close(
                                        &st,
                                        others_alive,
                                        &cfg_clone,
                                        &shared_shell,
                                    );
                                    st.close_cleanly();
                                    if windows.is_empty() {
                                        if history_dirty {
                                            let shell = shared_shell
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            let _ = shell.roaming.save_profile();
                                            history_dirty = false;
                                        }
                                        cef_runtime::run_cookie_hygiene_cef(
                                            &shared_shell,
                                            true,
                                            true,
                                            None,
                                        );
                                        for _ in 0..8 {
                                            cef_runtime::pump_cef_message_loop();
                                            std::thread::sleep(Duration::from_millis(8));
                                        }
                                        cef_runtime::flush_cookie_store_cef_sync(
                                            Duration::from_millis(800),
                                        );
                                        {
                                            let shell = shared_shell
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            shell.roaming.flush_async_persistence();
                                            shell.roaming.unregister_live_window();
                                        }
                                        if smoke_tracker.is_none() {
                                            crate::crash_guard::mark_clean_shutdown(&root_dir);
                                        }
                                        let _ = cef_runtime::drain_browsers_before_shutdown(
                                            Duration::from_millis(1200),
                                        );
                                        drop(drm_web_context.take());
                                        drop(incognito_ctx.take());
                                        drop(cef_guard.take());
                                        *control_flow = ControlFlow::Exit;
                                    }
                                }
                            }
                            UiIpcCmd::NavigateWeb {
                                tab_id,
                                url,
                                overlay_open: ov,
                            } => {
                                let scrubbed_url = match check_navigation_policy(&url, &shared_shell) {
                                    Ok(u) => u,
                                    Err(reason) => {
                                        if let Some(st) = windows.get(&wid) {
                                            let tid =
                                                if tab_id == 0 { st.active_tab_id } else { tab_id };
                                            emit_ui_sync(
                                                &st.ui_browser,
                                                &serde_json::json!({
                                                    "tab_id": tid,
                                                    "nav_blocked": true,
                                                    "url": url,
                                                    "reason": reason
                                                }),
                                            );
                                        }
                                        return;
                                    }
                                };
                                let is_private = shared_shell
                                    .lock()
                                    .map(|s| s.private_browsing_active)
                                    .unwrap_or(false);
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.close_ext_popup();
                                    let tid = if tab_id == 0 { st.active_tab_id } else { tab_id };
                                    if st.html_fullscreen {
                                        st.html_fullscreen = false;
                                        if !st.user_f11_fullscreen {
                                            st.apply_fullscreen(true, false);
                                        }
                                    }
                                    if tid != st.active_tab_id {
                                        if let Some(prev_b) = st.tab_browsers.get(&st.active_tab_id)
                                        {
                                            if let Some(live_url) = read_live_http_url(prev_b) {
                                                st.tab_last_urls
                                                    .insert(st.active_tab_id, live_url.clone());
                                                emit_ui_sync(
                                                    &st.ui_browser,
                                                    &serde_json::json!({
                                                        "tab_id": st.active_tab_id,
                                                        "url": live_url
                                                    }),
                                                );
                                            }
                                        }
                                    }
                                    if st
                                        .tab_last_urls
                                        .get(&tid)
                                        .map(|prev| {
                                            normalize_url_without_media_time(prev)
                                                != normalize_url_without_media_time(&scrubbed_url)
                                        })
                                        .unwrap_or(true)
                                    {
                                        st.tab_media_times.remove(&tid);
                                        st.tab_scroll_ys.remove(&tid);
                                    }
                                    st.active_tab_id = tid;
                                    st.web_visible = true;
                                    st.overlay_open = ov;
                                    st.tab_last_urls.insert(tid, scrubbed_url.clone());
                                    st.tab_nav_history
                                        .entry(tid)
                                        .or_insert_with(TabNavHistory::new_with_home)
                                        .record_url(&scrubbed_url);

                                    let want_drm = should_tab_use_drm(
                                        st,
                                        tid,
                                        &scrubbed_url,
                                        enable_widevine_drm,
                                    );
                                    let needs_swap = st
                                        .tab_browsers
                                        .get(&tid)
                                        .map(|existing| existing.is_drm() != want_drm)
                                        .unwrap_or(false);
                                    if needs_swap {
                                        if let Some(old) = st.tab_browsers.remove(&tid) {
                                            if old.is_drm() {
                                                old.close_force();
                                            }
                                            drop(old);
                                        }
                                        st.layout_cache.invalidate_tab(Some(tid));
                                    }
                                    if let Some(existing) = st.tab_browsers.get(&tid) {
                                        existing.load_url(&scrubbed_url);
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &serde_json::json!({
                                                "tab_id": tid,
                                                "drm_engine": existing.is_drm(),
                                                "drm_service": if existing.is_drm() {
                                                    crate::drm_webview::drm_service_label(&scrubbed_url)
                                                } else {
                                                    None
                                                }
                                            }),
                                        );
                                    } else {
                                        spawn_content_tab(
                                            wid,
                                            st,
                                            tid,
                                            &scrubbed_url,
                                            bind_port,
                                            is_private,
                                            enable_widevine_drm,
                                            &root_dir,
                                            &mut incognito_ctx,
                                            &mut drm_web_context,
                                            None,
                                            None,
                                            false,
                                            &proxy,
                                            &shared_shell,
                                            &download_resolver,
                                        );
                                    }
                                    st.sync_layout();
                                    if st.web_visible && !st.overlay_open {
                                        if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                            b.focus();
                                        }
                                    }
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({
                                            "tab_id": tid,
                                            "unloaded": false,
                                            "ram_active_count": st.tab_browsers.len()
                                        }),
                                    );
                                    emit_tab_nav_state(st, tid);
                                }
                            }
                            UiIpcCmd::ActivateTab {
                                tab_id,
                                url,
                                web_visible: wv_vis,
                                overlay_open: ov,
                                resume_time_sec,
                                resume_scroll_y,
                                start_paused,
                            } => {
                                let is_private = shared_shell
                                    .lock()
                                    .map(|s| s.private_browsing_active)
                                    .unwrap_or(false);
                                if let Some(st) = windows.get_mut(&wid) {
                                    if tab_id != st.active_tab_id {
                                        if st.html_fullscreen {
                                            st.html_fullscreen = false;
                                            if !st.user_f11_fullscreen {
                                                st.apply_fullscreen(true, false);
                                            }
                                        }
                                        if let Some(prev_b) = st.tab_browsers.get(&st.active_tab_id)
                                        {
                                            if let Some(live_url) = read_live_http_url(prev_b) {
                                                st.tab_last_urls
                                                    .insert(st.active_tab_id, live_url.clone());
                                                emit_ui_sync(
                                                    &st.ui_browser,
                                                    &serde_json::json!({
                                                        "tab_id": st.active_tab_id,
                                                        "url": live_url
                                                    }),
                                                );
                                            }
                                        }
                                    }
                                    st.active_tab_id = tab_id;
                                    st.web_visible = wv_vis;
                                    st.overlay_open = ov;

                                    if st.web_visible {
                                        if let Some(existing) = st.tab_browsers.get(&tab_id) {
                                            let is_drm = existing.is_drm();
                                            if let Some(live_url) = read_live_http_url(existing) {
                                                st.tab_last_urls.insert(tab_id, live_url.clone());
                                                st.tab_nav_history
                                                    .entry(tab_id)
                                                    .or_insert_with(|| {
                                                        TabNavHistory::new_with_url(&live_url)
                                                    });
                                                emit_ui_sync(
                                                    &st.ui_browser,
                                                    &serde_json::json!({
                                                        "tab_id": tab_id,
                                                        "url": live_url,
                                                        "drm_engine": is_drm,
                                                        "drm_service": if is_drm {
                                                            crate::drm_webview::drm_service_label(&live_url)
                                                        } else {
                                                            None
                                                        },
                                                        "unloaded": false,
                                                        "ram_active_count": st.tab_browsers.len()
                                                    }),
                                                );
                                            } else {
                                                let fallback_url = st
                                                    .tab_last_urls
                                                    .get(&tab_id)
                                                    .map(String::as_str)
                                                    .unwrap_or(url.as_str());
                                                emit_ui_sync(
                                                    &st.ui_browser,
                                                    &serde_json::json!({
                                                        "tab_id": tab_id,
                                                        "drm_engine": is_drm,
                                                        "drm_service": if is_drm {
                                                            crate::drm_webview::drm_service_label(fallback_url)
                                                        } else {
                                                            None
                                                        },
                                                        "unloaded": false,
                                                        "ram_active_count": st.tab_browsers.len()
                                                    }),
                                                );
                                            }
                                        } else if !url.trim().is_empty() {
                                            match check_navigation_policy(&url, &shared_shell) {
                                                Ok(scrubbed_url) => {
                                                    let target_sec = resume_time_sec
                                                        .filter(|&t| t >= 3)
                                                        .or_else(|| {
                                                            st.tab_media_times
                                                                .get(&tab_id)
                                                                .copied()
                                                                .filter(|&t| t >= 3)
                                                        });
                                                    let target_scroll = resume_scroll_y
                                                        .filter(|&sy| sy >= 40)
                                                        .or_else(|| {
                                                            st.tab_scroll_ys
                                                                .get(&tab_id)
                                                                .copied()
                                                                .filter(|&sy| sy >= 40)
                                                        });
                                                    st.tab_last_urls
                                                        .insert(tab_id, scrubbed_url.clone());
                                                    st.tab_nav_history
                                                        .entry(tab_id)
                                                        .or_insert_with(|| {
                                                            TabNavHistory::new_with_url(
                                                                &scrubbed_url,
                                                            )
                                                        });
                                                    if let Some(t) = target_sec {
                                                        st.tab_media_times.insert(tab_id, t);
                                                    }
                                                    if let Some(sy) = target_scroll {
                                                        st.tab_scroll_ys.insert(tab_id, sy);
                                                    }
                                                    spawn_content_tab(
                                                        wid,
                                                        st,
                                                        tab_id,
                                                        &scrubbed_url,
                                                        bind_port,
                                                        is_private,
                                                        enable_widevine_drm,
                                                        &root_dir,
                                                        &mut incognito_ctx,
                                                        &mut drm_web_context,
                                                        target_sec,
                                                        target_scroll,
                                                        start_paused,
                                                        &proxy,
                                                        &shared_shell,
                                                        &download_resolver,
                                                    );
                                                    emit_ui_sync(
                                                        &st.ui_browser,
                                                        &serde_json::json!({
                                                            "tab_id": tab_id,
                                                            "unloaded": false,
                                                            "ram_active_count": st.tab_browsers.len()
                                                        }),
                                                    );
                                                }
                                                Err(reason) => {
                                                    st.web_visible = false;
                                                    emit_ui_sync(
                                                        &st.ui_browser,
                                                        &serde_json::json!({
                                                            "tab_id": tab_id,
                                                            "nav_blocked": true,
                                                            "url": url,
                                                            "reason": reason
                                                        }),
                                                    );
                                                }
                                            }
                                        }
                                    } else {
                                        st.tab_nav_history
                                            .entry(tab_id)
                                            .or_insert_with(TabNavHistory::new_with_home);
                                    }
                                    st.sync_layout();
                                    emit_tab_nav_state(st, tab_id);
                                    if st.web_visible && !st.overlay_open {
                                        if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                            b.focus();
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::FocusActiveWeb { toggle_media_play } => {
                                if let Some(st) = windows.get(&wid) {
                                    if st.web_visible && !st.overlay_open {
                                        if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                            b.focus();
                                            if toggle_media_play {
                                                b.evaluate_script(TOGGLE_ACTIVE_MEDIA_SCRIPT);
                                            }
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::CloseTab { tab_id } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    if tab_id == st.active_tab_id && st.html_fullscreen {
                                        st.html_fullscreen = false;
                                        if !st.user_f11_fullscreen {
                                            st.apply_fullscreen(true, false);
                                        }
                                    }
                                    if let Some(old) = st.tab_browsers.remove(&tab_id) {
                                        if old.is_drm() {
                                            old.close_force();
                                        }
                                        drop(old);
                                    }
                                    st.layout_cache.invalidate_tab(Some(tab_id));
                                    st.tab_last_urls.remove(&tab_id);
                                    st.tab_nav_history.remove(&tab_id);
                                    st.tab_media_times.remove(&tab_id);
                                    st.tab_scroll_ys.remove(&tab_id);
                                    st.tab_bg_intents.remove(&tab_id);
                                    st.last_favicon_at.remove(&tab_id);
                                    st.tab_crash_recoveries.remove(&tab_id);
                                    st.tab_drm_pinned.remove(&tab_id);
                                    st.tab_drm_opted_out.remove(&tab_id);
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({ "ram_active_count": st.tab_browsers.len() }),
                                    );
                                }
                            }
                            UiIpcCmd::UnloadTab { tab_id } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    if tab_id == st.active_tab_id
                                        && st.web_visible
                                        && !st.overlay_open
                                    {
                                        return;
                                    }
                                    if let Some(b) = st.tab_browsers.remove(&tab_id) {
                                        let exact_url = read_live_http_url(&b)
                                            .or_else(|| st.tab_last_urls.get(&tab_id).cloned());
                                        if b.is_drm() {
                                            b.close_force();
                                        }
                                        drop(b); // Force-closes tab browser & reclaims 100% renderer RAM!
                                        st.layout_cache.invalidate_tab(Some(tab_id));
                                        let mut payload = serde_json::json!({
                                            "tab_id": tab_id,
                                            "unloaded": true,
                                            "ram_active_count": st.tab_browsers.len()
                                        });
                                        if let Some(u) = exact_url {
                                            st.tab_last_urls.insert(tab_id, u.clone());
                                            payload["url"] = serde_json::Value::String(u);
                                        }
                                        if let Some(&t) = st.tab_media_times.get(&tab_id) {
                                            payload["media_time_sec"] = serde_json::Value::from(t);
                                        }
                                        emit_ui_sync(&st.ui_browser, &payload);
                                    }
                                }
                            }
                            UiIpcCmd::ToggleTabDrm { tab_id } => {
                                let is_private = shared_shell
                                    .lock()
                                    .map(|s| s.private_browsing_active)
                                    .unwrap_or(false);
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.close_ext_popup();
                                    let tid = if tab_id == 0 { st.active_tab_id } else { tab_id };
                                    if tid == 9999 {
                                        return;
                                    }
                                    let current_url = st
                                        .tab_browsers
                                        .get(&tid)
                                        .and_then(read_live_http_url)
                                        .or_else(|| st.tab_last_urls.get(&tid).cloned());
                                    let Some(raw_url) = current_url else {
                                        return;
                                    };
                                    let scrubbed_url =
                                        match check_navigation_policy(&raw_url, &shared_shell) {
                                            Ok(u) => u,
                                            Err(reason) => {
                                                emit_ui_sync(
                                                    &st.ui_browser,
                                                    &serde_json::json!({
                                                        "tab_id": tid,
                                                        "nav_blocked": true,
                                                        "url": raw_url,
                                                        "reason": reason
                                                    }),
                                                );
                                                return;
                                            }
                                        };
                                    let is_currently_drm = st
                                        .tab_browsers
                                        .get(&tid)
                                        .map(|b| b.is_drm())
                                        .unwrap_or(false);
                                    if is_currently_drm {
                                        st.tab_drm_pinned.remove(&tid);
                                        st.tab_drm_opted_out.insert(tid);
                                    } else {
                                        st.tab_drm_opted_out.remove(&tid);
                                        st.tab_drm_pinned.insert(tid);
                                    }
                                    if tid == st.active_tab_id && st.html_fullscreen {
                                        st.html_fullscreen = false;
                                        if !st.user_f11_fullscreen {
                                            st.apply_fullscreen(true, false);
                                        }
                                    }
                                    if let Some(old) = st.tab_browsers.remove(&tid) {
                                        if old.is_drm() {
                                            old.close_force();
                                        }
                                        drop(old);
                                    }
                                    st.layout_cache.invalidate_tab(Some(tid));
                                    st.tab_last_urls.insert(tid, scrubbed_url.clone());
                                    let resume_sec = st
                                        .tab_media_times
                                        .get(&tid)
                                        .copied()
                                        .filter(|&t| t >= 3);
                                    let resume_sy = st
                                        .tab_scroll_ys
                                        .get(&tid)
                                        .copied()
                                        .filter(|&sy| sy >= 40);
                                    spawn_content_tab(
                                        wid,
                                        st,
                                        tid,
                                        &scrubbed_url,
                                        bind_port,
                                        is_private,
                                        enable_widevine_drm,
                                        &root_dir,
                                        &mut incognito_ctx,
                                        &mut drm_web_context,
                                        resume_sec,
                                        resume_sy,
                                        false,
                                        &proxy,
                                        &shared_shell,
                                        &download_resolver,
                                    );
                                    st.sync_layout();
                                    if tid == st.active_tab_id && st.web_visible && !st.overlay_open
                                    {
                                        if let Some(b) = st.tab_browsers.get(&tid) {
                                            b.focus();
                                        }
                                    }
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({
                                            "tab_id": tid,
                                            "url": scrubbed_url,
                                            "ram_active_count": st.tab_browsers.len()
                                        }),
                                    );
                                    emit_tab_nav_state(st, tid);
                                }
                            }
                            UiIpcCmd::SyncTabUrl { tab_id } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    if let Some(b) = st.tab_browsers.get(&tab_id) {
                                        if let Some(live_url) = read_live_http_url(b) {
                                            let changed = st
                                                .tab_last_urls
                                                .get(&tab_id)
                                                .map(|prev| prev != &live_url)
                                                .unwrap_or(true);
                                            if changed {
                                                st.tab_last_urls.insert(tab_id, live_url.clone());
                                                emit_ui_sync(
                                                    &st.ui_browser,
                                                    &serde_json::json!({
                                                        "tab_id": tab_id,
                                                        "url": live_url
                                                    }),
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::ReloadExtensions => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.close_ext_popup();
                                    if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                        b.reload();
                                    }
                                }
                            }
                            UiIpcCmd::PickLocalExtensionPath { mode } => {
                                static EXT_PICKER_BUSY: std::sync::atomic::AtomicBool =
                                    std::sync::atomic::AtomicBool::new(false);
                                if EXT_PICKER_BUSY
                                    .compare_exchange(
                                        false,
                                        true,
                                        std::sync::atomic::Ordering::AcqRel,
                                        std::sync::atomic::Ordering::Acquire,
                                    )
                                    .is_err()
                                {
                                    return;
                                }
                                let pick_proxy = proxy.clone();
                                let pick_folder = mode.eq_ignore_ascii_case("folder");
                                if std::thread::Builder::new()
                                    .name("singularity-ext-picker".into())
                                    .spawn(move || {
                                        let picked = if pick_folder {
                                            pick_win32_extension_folder()
                                        } else {
                                            pick_win32_extension_file()
                                        };
                                        EXT_PICKER_BUSY
                                            .store(false, std::sync::atomic::Ordering::Release);
                                        if let Some(path) = picked {
                                            let _ = pick_proxy.send_event(
                                                WinEvent::LocalExtensionPicked { win_id: wid, path },
                                            );
                                        }
                                    })
                                    .is_err()
                                {
                                    EXT_PICKER_BUSY
                                        .store(false, std::sync::atomic::Ordering::Release);
                                }
                            }
                            UiIpcCmd::RestartBrowser => {
                                if smoke_tracker.is_none() {
                                    flush_live_crash_checkpoint(
                                        &windows,
                                        &cfg_clone,
                                        &shared_shell,
                                    );
                                    cef_runtime::flush_cookie_store_cef_sync(
                                        Duration::from_millis(500),
                                    );
                                    if let Ok(shell) = shared_shell.lock() {
                                        let _ = shell.roaming.save_profile();
                                        shell.roaming.flush_async_persistence();
                                    }
                                    crate::crash_guard::mark_planned_restart(&root_dir);
                                    if let Ok(exe) = std::env::current_exe() {
                                        use std::os::windows::process::CommandExt;
                                        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                                        let _ = Command::new(exe)
                                            .arg("--wait-pid")
                                            .arg(std::process::id().to_string())
                                            .creation_flags(CREATE_NO_WINDOW)
                                            .spawn();
                                    }
                                }
                                for (_, st) in windows.drain() {
                                    st.close_cleanly();
                                }
                                let _ = cef_runtime::drain_browsers_before_shutdown(
                                    Duration::from_millis(1200),
                                );
                                crate::crash_guard::mark_clean_shutdown(&root_dir);
                                drop(drm_web_context.take());
                                drop(incognito_ctx.take());
                                drop(cef_guard.take());
                                *control_flow = ControlFlow::Exit;
                            }
                            UiIpcCmd::ToggleExtensionPopup {
                                ext_id,
                                anchor_x,
                                open_options,
                            } => {
                                if !extensions::is_valid_extension_dir_id(&ext_id) {
                                    return;
                                }
                                let Some(st) = windows.get_mut(&wid) else {
                                    return;
                                };
                                if let Some(open_popup) = st.ext_popup.take() {
                                    let was_same = open_popup.ext_id == ext_id;
                                    drop(open_popup.browser);
                                    drop(open_popup.window);
                                    if was_same && !open_options {
                                        st.last_ext_popup_closed = None;
                                        return;
                                    }
                                }
                                if !open_options {
                                    if let Some((ref prev_id, at)) = st.last_ext_popup_closed {
                                        if prev_id == &ext_id && at.elapsed() < Duration::from_millis(350)
                                        {
                                            st.last_ext_popup_closed = None;
                                            return;
                                        }
                                    }
                                }
                                st.last_ext_popup_closed = None;

                                let Some((popup_url, ext_name)) =
                                    extensions::resolve_extension_runtime_url(
                                        &root_dir,
                                        &ext_id,
                                        open_options,
                                    )
                                else {
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({ "ext_popup_fallback": ext_id }),
                                    );
                                    return;
                                };

                                let (pop_w, pop_h) = if open_options {
                                    (740.0_f64, 580.0_f64)
                                } else {
                                    (400.0_f64, 540.0_f64)
                                };
                                let scale = st.window.scale_factor();
                                let win_pos = st
                                    .window
                                    .outer_position()
                                    .unwrap_or(TaoPhysicalPosition::new(80, 80));
                                let win_size = st.window.inner_size();
                                let pop_phys_w = (pop_w * scale).round() as i32;
                                let pop_phys_h = (pop_h * scale).round() as i32;
                                let bar_phys_h = (APPLE_BAR_LOGICAL_HEIGHT * scale).round() as i32;
                                let margin = (8.0 * scale).round() as i32;
                                let anchor_phys_x = anchor_x
                                    .map(|ax| (ax * scale).round() as i32)
                                    .unwrap_or(
                                        (win_size.width as i32) - (16.0 * scale).round() as i32,
                                    );
                                let raw_x = win_pos.x + anchor_phys_x - pop_phys_w;
                                let min_x = win_pos.x + margin;
                                let max_x =
                                    (win_pos.x + win_size.width as i32 - pop_phys_w - margin)
                                        .max(min_x);
                                let mut px = raw_x.clamp(min_x, max_x);
                                let mut py = win_pos.y + bar_phys_h + (4.0 * scale).round() as i32;
                                if let Some(mon) = st.window.current_monitor() {
                                    let mpos = mon.position();
                                    let msize = mon.size();
                                    let mon_max_x =
                                        (mpos.x + msize.width as i32 - pop_phys_w - margin)
                                            .max(mpos.x + margin);
                                    let mon_max_y =
                                        (mpos.y + msize.height as i32 - pop_phys_h - margin)
                                            .max(mpos.y + margin);
                                    px = px.clamp(mpos.x + margin, mon_max_x);
                                    py = py.clamp(mpos.y + margin, mon_max_y);
                                }

                                let popup_title = format!("{} — Singularity", ext_name);
                                let Ok(popup_win) = WindowBuilder::new()
                                    .with_title(&popup_title)
                                    .with_owner_window(st.window.hwnd())
                                    .with_decorations(open_options)
                                    .with_undecorated_shadow(true)
                                    .with_skip_taskbar(true)
                                    .with_resizable(true)
                                    .with_background_color((16, 17, 22, 255))
                                    .with_inner_size(Size::Logical(LogicalSize::new(pop_w, pop_h)))
                                    .with_position(TaoPhysicalPosition::new(px, py))
                                    .build(elwt)
                                else {
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({ "ext_popup_fallback": ext_id }),
                                    );
                                    return;
                                };
                                enable_win32_immersive_dark_window(
                                    popup_win.hwnd() as *mut core::ffi::c_void,
                                );
                                ensure_win32_clip_children(
                                    popup_win.hwnd() as *mut core::ffi::c_void,
                                );
                                let pphys = popup_win.inner_size();
                                let pop_proxy = proxy.clone();
                                let pop_sink: CefEventSink = Arc::new(move |evt| {
                                    let _ = pop_proxy.send_event(WinEvent::CefCallback(wid, evt));
                                });
                                if let Ok(popup_b) = cef_runtime::spawn_cef_child_browser(
                                    popup_win.hwnd(),
                                    0,
                                    0,
                                    pphys.width.max(1),
                                    pphys.height.max(1),
                                    &popup_url,
                                    false,
                                    true,
                                    0,
                                    bind_port,
                                    None,
                                    None,
                                    None,
                                    pop_sink,
                                    Arc::clone(&shared_shell),
                                    Arc::clone(&download_resolver),
                                ) {
                                    bring_win32_window_to_front(popup_win.hwnd());
                                    popup_b.focus();
                                    let pid = popup_win.id();
                                    st.ext_popup = Some(ExtPopupState {
                                        ext_id,
                                        window_id: pid,
                                        auto_dismiss: !open_options,
                                        opened_at: std::time::Instant::now(),
                                        browser: popup_b,
                                        window: popup_win,
                                    });
                                } else {
                                    drop(popup_win);
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({ "ext_popup_fallback": ext_id }),
                                    );
                                }
                            }
                            UiIpcCmd::ShowExtensionContextMenu {
                                ext_id,
                                has_popup,
                                has_options,
                                lang,
                            } => {
                                if !extensions::is_valid_extension_dir_id(&ext_id) {
                                    return;
                                }
                                let is_fr = lang.as_deref().map(|l| l == "fr").unwrap_or_else(|| {
                                    shared_shell
                                        .lock()
                                        .map(|s| s.roaming.profile.language == "fr")
                                        .unwrap_or(false)
                                });
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.close_ext_popup();
                                    let hwnd = st.window.hwnd() as *mut core::ffi::c_void;
                                    if let Some(action) = show_native_extension_context_menu(
                                        hwnd,
                                        has_popup,
                                        has_options,
                                        is_fr,
                                    ) {
                                        if action == "manage_ext" {
                                            st.ui_browser.focus();
                                        }
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &serde_json::json!({
                                                "ext_ctx_action": action,
                                                "ext_ctx_id": ext_id
                                            }),
                                        );
                                    }
                                }
                            }
                            UiIpcCmd::SetViewMode {
                                web_visible: wv_vis,
                                overlay_open: ov,
                            } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.web_visible = wv_vis;
                                    st.overlay_open = ov;
                                    if (!st.web_visible || st.overlay_open) && st.html_fullscreen {
                                        st.html_fullscreen = false;
                                        if !st.user_f11_fullscreen {
                                            st.apply_fullscreen(true, false);
                                        }
                                    }
                                    st.sync_layout();
                                    if st.web_visible && !st.overlay_open {
                                        if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                            b.focus();
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::SetOverlay { open } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.overlay_open = open;
                                    if st.overlay_open {
                                        st.close_ext_popup();
                                    }
                                    if st.overlay_open && st.html_fullscreen {
                                        st.html_fullscreen = false;
                                        if !st.user_f11_fullscreen {
                                            st.apply_fullscreen(true, false);
                                        }
                                    }
                                    st.sync_layout();
                                    if st.web_visible && !st.overlay_open {
                                        if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                            b.focus();
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::SetPrivateMode { enabled } => {
                                apply_private_mode_all_windows(
                                    enabled,
                                    &mut cef_private_mode_applied,
                                    &mut windows,
                                    bind_port,
                                    enable_widevine_drm,
                                    &root_dir,
                                    &mut incognito_ctx,
                                    &mut drm_web_context,
                                    &proxy,
                                    &shared_shell,
                                    &download_resolver,
                                );
                            }
                            UiIpcCmd::WebBack => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    let is_private = shared_shell
                                        .lock()
                                        .map(|s| s.private_browsing_active)
                                        .unwrap_or(false);
                                    perform_tab_go_back(
                                        wid,
                                        st,
                                        bind_port,
                                        is_private,
                                        enable_widevine_drm,
                                        &root_dir,
                                        &mut incognito_ctx,
                                        &mut drm_web_context,
                                        &proxy,
                                        &shared_shell,
                                        &download_resolver,
                                    );
                                }
                            }
                            UiIpcCmd::WebForward => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    let is_private = shared_shell
                                        .lock()
                                        .map(|s| s.private_browsing_active)
                                        .unwrap_or(false);
                                    perform_tab_go_forward(
                                        wid,
                                        st,
                                        bind_port,
                                        is_private,
                                        enable_widevine_drm,
                                        &root_dir,
                                        &mut incognito_ctx,
                                        &mut drm_web_context,
                                        &proxy,
                                        &shared_shell,
                                        &download_resolver,
                                    );
                                }
                            }
                            UiIpcCmd::WebZoom { action } => {
                                if let Some(st) = windows.get(&wid) {
                                    perform_tab_zoom(st, action.as_str());
                                }
                            }
                            UiIpcCmd::WebReload => {
                                if let Some(st) = windows.get(&wid) {
                                    if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                        let cur_url = read_live_http_url(b).or_else(|| {
                                            st.tab_last_urls.get(&st.active_tab_id).cloned()
                                        });
                                        let policy_err = match cur_url {
                                            Some(ref u) => {
                                                check_navigation_policy(u, &shared_shell).err()
                                            }
                                            None => check_killswitch_global_block(&shared_shell),
                                        };
                                        if let Some(reason) = policy_err {
                                            emit_ui_sync(
                                                &st.ui_browser,
                                                &serde_json::json!({
                                                    "tab_id": st.active_tab_id,
                                                    "nav_blocked": true,
                                                    "url": cur_url.unwrap_or_default(),
                                                    "reason": reason
                                                }),
                                            );
                                        } else {
                                            b.reload();
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::SyncTokens => {
                                let done_proxy = proxy.clone();
                                cef_runtime::run_cookie_hygiene_cef(
                                    &shared_shell,
                                    false,
                                    true,
                                    Some(Arc::new(move |tr, ad, mal, synced| {
                                        let _ = done_proxy.send_event(WinEvent::CookieHygieneDone {
                                            win_id: wid,
                                            mode: "sync_tokens",
                                            trackers: tr,
                                            ads: ad,
                                            malicious: mal,
                                            synced,
                                        });
                                    })),
                                );
                            }
                            UiIpcCmd::PurgeProviderTokens { target } => {
                                cef_runtime::purge_provider_cookies_cef(&target);
                                {
                                    let mut shell =
                                        shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                                    let _ = shell.roaming.remove_tokens_by_provider_or_id(&target);
                                }
                                bump_state_revision();
                                if let Some(st) = windows.get(&wid) {
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({ "tokens_purged": true }),
                                    );
                                }
                            }
                            UiIpcCmd::ClearBrowsingData { clear_tokens } => {
                                if clear_tokens {
                                    cef_runtime::clear_all_cookies_cef();
                                    let mut closed_any_drm = false;
                                    for st in windows.values_mut() {
                                        let drm_tids: Vec<u64> = st
                                            .tab_browsers
                                            .iter()
                                            .filter_map(|(&tid, b)| b.is_drm().then_some(tid))
                                            .collect();
                                        if !drm_tids.is_empty() {
                                            closed_any_drm = true;
                                            for tid in drm_tids {
                                                if let Some(old) = st.tab_browsers.remove(&tid) {
                                                    old.close_force();
                                                    drop(old);
                                                }
                                                st.layout_cache.invalidate_tab(Some(tid));
                                                emit_ui_sync(
                                                    &st.ui_browser,
                                                    &serde_json::json!({
                                                        "tab_id": tid,
                                                        "unloaded": true,
                                                        "drm_engine": false,
                                                        "drm_service": serde_json::Value::Null,
                                                        "ram_active_count": st.tab_browsers.len()
                                                    }),
                                                );
                                            }
                                            st.sync_layout();
                                        }
                                    }
                                    drop(drm_web_context.take());
                                    if closed_any_drm {
                                        cef_runtime::pump_cef_message_loop();
                                    }
                                    crate::drm_webview::clear_drm_webview_storage(&root_dir);
                                    {
                                        let mut shell =
                                            shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                                        shell.roaming.profile.history.clear();
                                        let _ = shell.roaming.save_profile();
                                        let _ = shell.roaming.clear_all_tokens();
                                    }
                                    history_dirty = false;
                                    last_history_disk_flush = std::time::Instant::now();
                                    bump_state_revision();
                                    if let Some(st) = windows.get(&wid) {
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &serde_json::json!({
                                                "browsing_cleared": true,
                                                "mode": "full_reset"
                                            }),
                                        );
                                    }
                                } else {
                                    let done_proxy = proxy.clone();
                                    cef_runtime::run_cookie_hygiene_cef(
                                        &shared_shell,
                                        true,
                                        false,
                                        Some(Arc::new(move |tr, ad, mal, synced| {
                                            let _ = done_proxy.send_event(
                                                WinEvent::CookieHygieneDone {
                                                    win_id: wid,
                                                    mode: "trackers_only",
                                                    trackers: tr,
                                                    ads: ad,
                                                    malicious: mal,
                                                    synced,
                                                },
                                            );
                                        })),
                                    );
                                }
                            }
                            UiIpcCmd::RevealDownload { path } => {
                                reveal_download_in_explorer(&path);
                            }
                            UiIpcCmd::OpenNewWindow => {
                                let sid = crate::roaming_store::RoamingSingularityStore::new_window_session_id();
                                let sess = WindowTabSession {
                                    is_secondary_live_window: true,
                                    ..Default::default()
                                };
                                if let Ok((nwid, nst)) = create_browser_window(
                                    elwt,
                                    bind_port,
                                    &cfg_clone,
                                    &shared_shell,
                                    &proxy,
                                    &download_resolver,
                                    sid,
                                    sess,
                                    None,
                                ) {
                                    bring_win32_window_to_front(nst.window.hwnd());
                                    windows.insert(nwid, nst);
                                }
                            }
                            UiIpcCmd::DetachTab {
                                tab_id,
                                url,
                                title,
                                favicon_url,
                                media_time_sec,
                                scroll_y,
                                force_new_window,
                                target_window_id,
                                is_only_tab,
                            } => {
                                let Some((live_url, live_sec, live_sy, clean_favicon, win_outer)) =
                                    windows.get_mut(&wid).map(|st| {
                                        st.close_ext_popup();
                                        let lu = st
                                            .tab_browsers
                                            .get(&tab_id)
                                            .and_then(read_live_http_url)
                                            .or_else(|| {
                                                let trimmed = url.trim();
                                                let is_settings = trimmed
                                                    == "singularity://settings"
                                                    || (trimmed
                                                        .starts_with("singularity://settings/")
                                                        && trimmed.len() <= 64
                                                        && trimmed["singularity://settings/".len()..]
                                                            .bytes()
                                                            .all(|b| {
                                                                b.is_ascii_alphanumeric()
                                                                    || b == b'-'
                                                                    || b == b'_'
                                                            }));
                                                if parse_http_url_authority(trimmed).is_ok()
                                                    || is_settings
                                                {
                                                    Some(trimmed.to_string())
                                                } else {
                                                    None
                                                }
                                            })
                                            .unwrap_or_default();
                                        let ls = st
                                            .tab_media_times
                                            .get(&tab_id)
                                            .copied()
                                            .or(media_time_sec)
                                            .filter(|&s| s >= 2);
                                        let lsy = st
                                            .tab_scroll_ys
                                            .get(&tab_id)
                                            .copied()
                                            .or(scroll_y)
                                            .filter(|&y| y > 0);
                                        let cf = favicon_url.and_then(|u| {
                                            let t = u.trim();
                                            if t.len() <= 512 && parse_http_url_authority(t).is_ok()
                                            {
                                                Some(t.to_string())
                                            } else {
                                                None
                                            }
                                        });
                                        let outer = st.window.outer_position().ok();
                                        (lu, ls, lsy, cf, outer)
                                    })
                                else {
                                    return;
                                };

                                let (cur_x, cur_y) = get_win32_cursor_pos();
                                let target_wid = if let Some(ref wanted_sid) = target_window_id {
                                    windows
                                        .iter()
                                        .find(|(&id, s)| id != wid && &s.session_id == wanted_sid)
                                        .map(|(&id, _)| id)
                                } else if !force_new_window {
                                    find_peer_in_process_window(&windows, wid, cur_x, cur_y)
                                } else {
                                    None
                                };

                                let mut transferred = false;
                                if let Some(twid) = target_wid {
                                    if let Some(target_st) = windows.get(&twid) {
                                        bring_win32_window_to_front(target_st.window.hwnd());
                                        emit_ui_sync(
                                            &target_st.ui_browser,
                                            &serde_json::json!({
                                                "adopt_external_tab": {
                                                    "url": live_url,
                                                    "title": title.chars().take(180).collect::<String>(),
                                                    "favicon_url": clean_favicon,
                                                    "media_time_sec": live_sec,
                                                    "scroll_y": live_sy
                                                }
                                            }),
                                        );
                                        transferred = true;
                                    }
                                } else if is_only_tab && !force_new_window {
                                    if let Some(st) = windows.get(&wid) {
                                        if st.window.is_maximized() {
                                            st.window.set_maximized(false);
                                        }
                                        st.window.set_outer_position(TaoPhysicalPosition::new(
                                            cur_x.saturating_sub(180),
                                            cur_y.saturating_sub(24).max(0),
                                        ));
                                    }
                                } else {
                                    // Instant in-process torn-off window (zero new OS process!)
                                    let drop_pos = if force_new_window {
                                        win_outer.map(|p| (p.x + 36, p.y + 36))
                                    } else {
                                        Some((
                                            cur_x.saturating_sub(180),
                                            cur_y.saturating_sub(24).max(0),
                                        ))
                                    };
                                    let mut detached_tabs = Vec::new();
                                    if !live_url.is_empty() {
                                        detached_tabs.push(SavedTabEntry {
                                            title: if title.trim().is_empty() {
                                                live_url.clone()
                                            } else {
                                                title.trim().chars().take(180).collect()
                                            },
                                            url: live_url,
                                            media_time_sec: live_sec,
                                            scroll_y: live_sy,
                                            group_id: None,
                                            favicon_url: clean_favicon,
                                        });
                                    }
                                    let new_sid = crate::roaming_store::RoamingSingularityStore::new_window_session_id();
                                    let new_sess = WindowTabSession {
                                        saved_tabs: detached_tabs,
                                        saved_tab_groups: Vec::new(),
                                        active_tab_index: 0,
                                        geometry: WindowGeometry::default(),
                                        is_detached_handoff: true,
                                        is_secondary_live_window: true,
                                        restored_windows_count: 0,
                                    };
                                    if let Ok((nwid, nst)) = create_browser_window(
                                        elwt,
                                        bind_port,
                                        &cfg_clone,
                                        &shared_shell,
                                        &proxy,
                                        &download_resolver,
                                        new_sid,
                                        new_sess,
                                        drop_pos,
                                    ) {
                                        bring_win32_window_to_front(nst.window.hwnd());
                                        windows.insert(nwid, nst);
                                        transferred = true;
                                    }
                                }

                                if transferred {
                                    if is_only_tab {
                                        if let Some(st) = windows.remove(&wid) {
                                            if let Ok(mut map) = cfg_clone.window_sessions.lock() {
                                                map.remove(&st.session_id);
                                            }
                                            {
                                                let shell = shared_shell
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner());
                                                shell.roaming.flush_async_persistence();
                                                shell
                                                    .roaming
                                                    .delete_window_session_for(&st.session_id);
                                            }
                                            st.close_cleanly();
                                        }
                                        if windows.is_empty() {
                                            cef_runtime::flush_cookie_store_cef_sync(
                                                Duration::from_millis(800),
                                            );
                                            if smoke_tracker.is_none() {
                                                crate::crash_guard::mark_clean_shutdown(&root_dir);
                                            }
                                            let _ = cef_runtime::drain_browsers_before_shutdown(
                                                Duration::from_millis(1200),
                                            );
                                            drop(drm_web_context.take());
                                            drop(incognito_ctx.take());
                                            drop(cef_guard.take());
                                            *control_flow = ControlFlow::Exit;
                                        }
                                    } else if let Some(st) = windows.get_mut(&wid) {
                                        if let Some(old) = st.tab_browsers.remove(&tab_id) {
                                            if old.is_drm() {
                                                old.close_force();
                                            }
                                            drop(old);
                                        }
                                        st.layout_cache.invalidate_tab(Some(tab_id));
                                        st.tab_last_urls.remove(&tab_id);
                                        st.tab_media_times.remove(&tab_id);
                                        st.tab_scroll_ys.remove(&tab_id);
                                        st.tab_bg_intents.remove(&tab_id);
                                        st.last_favicon_at.remove(&tab_id);
                                        st.tab_crash_recoveries.remove(&tab_id);
                                        st.tab_drm_pinned.remove(&tab_id);
                                        st.tab_drm_opted_out.remove(&tab_id);
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &serde_json::json!({
                                                "tab_detached": tab_id,
                                                "ram_active_count": st.tab_browsers.len()
                                            }),
                                        );
                                    }
                                }
                            }
                            UiIpcCmd::ShowTabContextMenu {
                                kind,
                                tab_id,
                                group_id,
                                tab_in_group,
                                can_reopen,
                                is_unloaded,
                                group_collapsed,
                                groups,
                                lang,
                            } => {
                                let is_fr = lang.as_deref().map(|l| l == "fr").unwrap_or_else(|| {
                                    shared_shell
                                        .lock()
                                        .map(|s| s.roaming.profile.language == "fr")
                                        .unwrap_or(false)
                                });
                                let other_window_ids: Vec<String> = if kind == "tab" {
                                    windows
                                        .iter()
                                        .filter(|(&id, _)| id != wid)
                                        .map(|(_, s)| s.session_id.clone())
                                        .collect()
                                } else {
                                    Vec::new()
                                };
                                let menu_result = windows.get_mut(&wid).and_then(|st| {
                                    st.close_ext_popup();
                                    let hwnd = st.window.hwnd() as *mut core::ffi::c_void;
                                    show_native_tab_context_menu(
                                        hwnd,
                                        &kind,
                                        tab_in_group,
                                        can_reopen,
                                        is_unloaded,
                                        group_collapsed,
                                        &groups,
                                        &other_window_ids,
                                        is_fr,
                                    )
                                });
                                if let Some((action, target_id)) = menu_result {
                                    if action == "new_window" {
                                        let _ = proxy.send_event(WinEvent::OpenNewWindowInProcess);
                                        return;
                                    }
                                    if let Some(st) = windows.get(&wid) {
                                        if matches!(
                                            action,
                                            "edit_group"
                                                | "add_to_new_group"
                                                | "new_group_empty"
                                                | "new_tab"
                                                | "new_tab_right"
                                                | "new_tab_in_group"
                                                | "open_settings"
                                        ) {
                                            st.ui_browser.focus();
                                        }
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &serde_json::json!({
                                                "ctx_action": action,
                                                "ctx_tab_id": tab_id,
                                                "ctx_group_id": group_id,
                                                "ctx_target_group_id": if action == "add_to_group" { target_id.as_deref() } else { None },
                                                "ctx_target_window_id": if action == "move_tab_to_window" { target_id.as_deref() } else { None }
                                            }),
                                        );
                                    }
                                }
                            }
                            UiIpcCmd::DevToolsAction {
                                action,
                                dock_width_px,
                            } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                        match action.as_str() {
                                            "close" => b.close_devtools(),
                                            "toggle" => {
                                                if b.has_devtools() {
                                                    b.close_devtools();
                                                } else {
                                                    b.open_devtools(None, None);
                                                }
                                            }
                                            _ => {
                                                let _ = dock_width_px;
                                                b.open_devtools(None, None);
                                            }
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::FindInPage {
                                text,
                                forward,
                                match_case,
                                find_next,
                                stop,
                            } => {
                                if let Some(st) = windows.get(&wid) {
                                    if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                        if stop || text.is_empty() {
                                            b.stop_finding(true);
                                        } else {
                                            b.find(&text, forward, match_case, find_next);
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::PrintPage { pdf_path } => {
                                if let Some(st) = windows.get(&wid) {
                                    if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                        if let Some(p) = pdf_path.filter(|s| !s.trim().is_empty()) {
                                            if let Some(safe_pdf) = validate_safe_pdf_output_path(&p)
                                            {
                                                b.print_to_pdf(&safe_pdf);
                                            }
                                        } else {
                                            b.print();
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::ViewSource => {
                                if let Some(st) = windows.get(&wid) {
                                    if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                        b.view_source();
                                    }
                                }
                            }
                            UiIpcCmd::HardReload => {
                                if let Some(st) = windows.get(&wid) {
                                    if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                        b.reload_ignore_cache();
                                    }
                                }
                            }
                            UiIpcCmd::StopLoad => {
                                if let Some(st) = windows.get(&wid) {
                                    if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                        b.stop_load();
                                    }
                                }
                            }
                            UiIpcCmd::SetTabAudioMuted { tab_id, muted } => {
                                if let Some(st) = windows.get(&wid) {
                                    let tid = if tab_id == 0 { st.active_tab_id } else { tab_id };
                                    if let Some(b) = st.tab_browsers.get(&tid) {
                                        b.set_audio_muted(muted);
                                    }
                                }
                            }
                            UiIpcCmd::SetSplitLayout {
                                tab_ids,
                                orientation,
                                ratio,
                            } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    if tab_ids.len() < 2 {
                                        st.split_layout = None;
                                    } else {
                                        let ori = if orientation.eq_ignore_ascii_case("vertical") {
                                            singularity_core::SplitOrientation::Vertical
                                        } else {
                                            singularity_core::SplitOrientation::Horizontal
                                        };
                                        let r = if ratio > 0.15 && ratio < 0.85 {
                                            singularity_core::snap_split_ratio(ratio)
                                        } else {
                                            0.5
                                        };
                                        let mut tree = singularity_core::SplitLayoutTree::Split {
                                            orientation: ori,
                                            ratio: r,
                                            first: Box::new(singularity_core::SplitLayoutTree::leaf(
                                                tab_ids[0],
                                            )),
                                            second: Box::new(singularity_core::SplitLayoutTree::leaf(
                                                tab_ids[1],
                                            )),
                                        };
                                        for &extra_tid in tab_ids.iter().skip(2).take(2) {
                                            tree = singularity_core::SplitLayoutTree::Split {
                                                orientation: ori,
                                                ratio: 0.5,
                                                first: Box::new(tree),
                                                second: Box::new(
                                                    singularity_core::SplitLayoutTree::leaf(extra_tid),
                                                ),
                                            };
                                        }
                                        st.split_layout = Some(tree);
                                    }
                                    st.sync_layout();
                                }
                            }
                            UiIpcCmd::SetChromeLayout {
                                top_bar_extra_px,
                                left_sidebar_px,
                                right_sidebar_px,
                                bottom_bar_px,
                            } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.top_bar_extra_logical_px = top_bar_extra_px.min(200);
                                    st.left_sidebar_logical_px = left_sidebar_px.min(480);
                                    st.right_sidebar_logical_px = right_sidebar_px.min(600);
                                    st.bottom_bar_logical_px = bottom_bar_px.min(80);
                                    st.sync_layout();
                                }
                            }
                            UiIpcCmd::ReleaseLocalMedia { id } => {
                                if is_valid_local_media_id(&id) {
                                    if let Ok(mut store) = cfg_clone.local_media_store.lock() {
                                        store.remove(&id);
                                    }
                                }
                            }
                        }
                    }
                },
            },
            Event::LoopDestroyed => {
                // On Windows Shutdown / Restart / Logoff (`WM_ENDSESSION`), `tao` fires
                // `Event::LoopDestroyed` and immediately calls `exit(0)` without firing
                // `CloseRequested`. CRITICAL: persist the live checkpoint AND clear `running.lock`
                // (`mark_planned_restart` / `mark_clean_shutdown`) FIRST — BEFORE slow/blocking
                // CEF/COM teardown (`close_cleanly`, `flush_cookie_store_cef_sync`, `drm_web_context`),
                // so Windows terminating the process mid-teardown NEVER causes a false Crash Report!
                let had_open_windows = !windows.is_empty();
                if had_open_windows {
                    flush_live_crash_checkpoint(&windows, &cfg_clone, &shared_shell);
                }
                if smoke_tracker.is_none() {
                    if had_open_windows {
                        crate::crash_guard::mark_planned_restart(&root_dir);
                    } else {
                        crate::crash_guard::mark_clean_shutdown(&root_dir);
                    }
                }
                if had_open_windows {
                    let drained: Vec<BrowserWindowState> =
                        windows.drain().map(|(_, st)| st).collect();
                    for mut st in drained {
                        st.close_ext_popup();
                        persist_window_on_close(&st, false, &cfg_clone, &shared_shell);
                        st.close_cleanly();
                    }
                    if history_dirty {
                        let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                        let _ = shell.roaming.save_profile();
                        history_dirty = false;
                    }
                    cef_runtime::flush_cookie_store_cef_sync(Duration::from_millis(350));
                    {
                        let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                        shell.roaming.flush_async_persistence();
                        shell.roaming.unregister_live_window();
                    }
                }
                drop(shutdown_sentinel.take());
                drop(drm_web_context.take());
            }
            _ => {}
        }
    });
}

/// Returns `true` if the filename stem (before the first `.`) matches a reserved Windows DOS device name.
#[allow(dead_code)]
fn is_windows_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim();
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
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
pub(crate) fn resolve_downloads_dir() -> PathBuf {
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
            let hr = SHGetKnownFolderPath(&FOLDERID_DOWNLOADS, 0, core::ptr::null_mut(), &mut ptr);
            if hr == 0 && !ptr.is_null() {
                let mut len = 0usize;
                while *ptr.add(len) != 0 && len < 4096 {
                    len += 1;
                }
                let slice = core::slice::from_raw_parts(ptr, len);
                let s = String::from_utf16_lossy(slice);
                CoTaskMemFree(ptr as *mut core::ffi::c_void);
                if !s.trim().is_empty() {
                    let p = PathBuf::from(s.trim());
                    let _ = std::fs::create_dir_all(&p);
                    return p;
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
            .or_else(|| std::env::var("HOME").ok().map(|h| PathBuf::from(h).join("Downloads")))
            .unwrap_or_else(std::env::temp_dir);
        let _ = std::fs::create_dir_all(&fallback);
        fallback
    }
}

/// Validates a PDF output path supplied by `UiIpcCmd::PrintPage`, rejecting UNC shares,
/// Windows device namespaces (`\\.\`, `\\?\`), parent directory traversal (`..`),
/// control characters, reserved DOS device names, and symlink targets.
#[allow(dead_code)]
fn validate_safe_pdf_output_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed.bytes().any(|b| {
            b <= 0x1f
                || b == 0x7f
                || matches!(b, b'"' | b'*' | b'?' | b'<' | b'>' | b'|')
        })
        || trimmed.starts_with("\\\\")
        || trimmed.starts_with("//")
        || trimmed.starts_with("\\\\?\\")
        || trimmed.starts_with("\\\\.\\")
        || trimmed.starts_with("//?/")
        || trimmed.starts_with("//./")
    {
        return None;
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return None;
    }
    let path = Path::new(trimmed);
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir => return None,
            std::path::Component::Prefix(prefix) => {
                if !matches!(prefix.kind(), std::path::Prefix::Disk(_)) {
                    return None;
                }
            }
            _ => {}
        }
    }
    let file_name = path.file_name()?.to_str()?;
    if file_name.is_empty() || is_windows_reserved_device_name(file_name) {
        return None;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return None;
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return None;
            }
        }
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(pmeta) = std::fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
                return None;
            }
        }
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            if canon_parent
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("\\\\?\\UNC\\")
            {
                return None;
            }
        }
    }
    Some(path.to_path_buf())
}

/// Fail-closed check for global Mullvad Kill-Switch / Emergency Lockdown state.
#[allow(dead_code)]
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

/// Server-side fail-closed navigation gate enforcing URL syntax, Mullvad Kill-Switch,
/// Emergency Lockdown, and Singularity Shield ad/tracker filtering. Returns the scrubbed URL.
fn check_navigation_policy(
    raw_url: &str,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> Result<String, String> {
    let scrubbed_url = UBlockNetworkEngine::scrub_tracking_query_params(raw_url);
    let (host, _port) =
        parse_http_url_authority(&scrubbed_url).map_err(|reason| reason.to_string())?;
    let shell = shell_mutex
        .lock()
        .map_err(|_| "Navigation blocked: security policy state unavailable.".to_string())?;
    if let Err(ks_err) = shell
        .core
        .mullvad_vpn
        .kill_switch()
        .authorize_outbound_packet(&host)
    {
        return Err(ks_err.to_string());
    }
    let decision = shell.core.adblocker.evaluate_request(
        &scrubbed_url,
        &host,
        &host,
        NetworkResourceType::MainFrameDocument,
    );
    if let FilterDecision::BlockedByDomainRule(rule) | FilterDecision::BlockedByPatternRule(rule) =
        decision
    {
        return Err(format!(
            "Ad/tracker domain blocked by Singularity Shield ({})",
            rule
        ));
    }
    Ok(scrubbed_url)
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

fn extract_vault_kdf_config(shell: &SingularityBrowserShell) -> Argon2idConfig {
    if let Some(mem) = shell
        .core
        .settings
        .get("vault.kdf.argon2id_memory_kib")
        .and_then(|e| e.current_value.as_int())
    {
        let iters = shell
            .core
            .settings
            .get("vault.kdf.argon2id_iterations")
            .and_then(|e| e.current_value.as_int())
            .unwrap_or(DESKTOP_VAULT_KDF.iterations as i64);
        let par = shell
            .core
            .settings
            .get("vault.kdf.argon2id_parallelism")
            .and_then(|e| e.current_value.as_int())
            .unwrap_or(DESKTOP_VAULT_KDF.parallelism as i64);
        Argon2idConfig {
            memory_kib: mem.clamp(4_096, 1_048_576) as u32,
            iterations: iters.clamp(1, 64) as u32,
            parallelism: par.clamp(1, 16) as u32,
        }
    } else {
        DESKTOP_VAULT_KDF
    }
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
    }
}

/// Replaces `__CSP_NONCE__` placeholders and automatically injects `nonce="<csp_nonce>"` into
/// top-level `<script>` (and `<style>`) opening tags without altering text inside `<script>` bodies.
pub(crate) fn inject_csp_nonce(html: &str, csp_nonce: &str) -> String {
    let replaced = html.replace("__CSP_NONCE__", csp_nonce);
    let bytes = replaced.as_bytes();
    let mut out = String::with_capacity(replaced.len() + 64);
    let mut i = 0usize;
    let mut in_script = false;

    while i < bytes.len() {
        if in_script {
            if bytes[i] == b'<'
                && i + 9 <= bytes.len()
                && bytes[i..i + 8].eq_ignore_ascii_case(b"</script")
                && (bytes[i + 8] == b'>' || bytes[i + 8].is_ascii_whitespace())
            {
                in_script = false;
            }
            let ch = replaced[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if bytes[i] == b'<'
            && i + 7 < bytes.len()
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

        let ch = replaced[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Clears the OS system clipboard natively so vault secret auto-clear works even when unfocused.
fn clear_system_clipboard() -> bool {
    #[cfg(target_os = "windows")]
    {
        #[link(name = "user32")]
        extern "system" {
            fn OpenClipboard(hwnd_new_owner: *mut core::ffi::c_void) -> i32;
            fn EmptyClipboard() -> i32;
            fn CloseClipboard() -> i32;
        }
        for attempt in 0..5 {
            unsafe {
                if OpenClipboard(core::ptr::null_mut()) != 0 {
                    let emptied = EmptyClipboard() != 0;
                    let _ = CloseClipboard();
                    return emptied;
                }
            }
            if attempt < 4 {
                std::thread::sleep(Duration::from_millis(15));
            }
        }
        false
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
    let raw = path.to_string_lossy().replace('\\', "/");
    let mut encoded = String::with_capacity(raw.len() + 16);
    for b in raw.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' | b':' => {
                encoded.push(*b as char);
            }
            other => {
                use std::fmt::Write as _;
                let _ = write!(encoded, "%{:02X}", other);
            }
        }
    }
    if encoded.starts_with('/') {
        format!("file://{}", encoded)
    } else {
        format!("file:///{}", encoded)
    }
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&boot_dir, std::fs::Permissions::from_mode(0o700));
    }

    let mut rnd = [0u8; 16];
    OsRng.fill_bytes(&mut rnd);
    let html_path = boot_dir.join(format!("boot-{}.html", hex::encode(rnd)));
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
    file.write_all(html_content.as_bytes())
        .map_err(|e| format!("Failed writing bootstrap file: {}", e))?;
    let _ = file.flush();
    html_content.zeroize();
    Ok(html_path)
}

/// Launches the external browser shell via a `0600` ephemeral HTML redirector file (never passing
/// `?boot=<nonce>` on the command line) and deletes the file upon consumption or short timeout.
fn launch_bootstrap_chromium_window(bind_port: u16, cfg: &ServerConfig) {
    let Ok(html_path) = create_ephemeral_bootstrap_file(bind_port, &cfg.bootstrap_nonce) else {
        return;
    };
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
    launch_external_chromium_target(&file_uri, Some(&html_path));
}

fn launch_external_chromium_target(app_target: &str, local_html_path: Option<&Path>) {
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
            if std::path::Path::new(exe).exists()
                && Command::new(exe).args(chromium_flags).spawn().is_ok()
            {
                return;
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
    }

    #[cfg(target_os = "macos")]
    {
        let target_arg: std::ffi::OsString = local_html_path
            .map(|p| p.as_os_str().to_os_string())
            .unwrap_or_else(|| std::ffi::OsString::from(app_target));
        let _ = Command::new("open").arg("--").arg(target_arg).spawn();
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for bin in [
            "chromium",
            "chromium-browser",
            "brave-browser",
            "google-chrome",
        ] {
            if Command::new(bin).args(chromium_flags).spawn().is_ok() {
                return;
            }
        }
        let target_arg: std::ffi::OsString = local_html_path
            .map(|p| p.as_os_str().to_os_string())
            .unwrap_or_else(|| std::ffi::OsString::from(app_target));
        let _ = Command::new("xdg-open").arg(target_arg).spawn();
    }
}

/// Fallback browser launcher when native CEF runtime is unavailable or on non-Windows OSes.
pub fn launch_native_chromium_window(app_url: &str) {
    if !is_safe_launch_url(app_url) {
        return;
    }
    launch_external_chromium_target(app_url, None);
}

fn read_http_request(
    stream: &mut TcpStream,
    idle_timeout: Duration,
    cfg: &ServerConfig,
    residual: &mut Zeroizing<Vec<u8>>,
) -> Result<Option<ParsedHttpRequest>, HttpResponse> {
    let _ = stream.set_read_timeout(Some(idle_timeout));
    let mut raw = Zeroizing::new(Vec::with_capacity(4096.max(residual.len())));
    let mut chunk = Zeroizing::new([0u8; 4096]);
    let mut header_end: Option<usize> = None;
    let mut request_deadline: Option<Instant> = None;

    if !residual.is_empty() {
        raw.extend_from_slice(residual);
        residual.clear();
        request_deadline = Some(Instant::now() + MAX_HTTP_REQUEST_READ_DURATION);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos + 4);
        } else if raw.len() > MAX_HTTP_HEADER_BYTES {
            return Err(HttpResponse::text(
                "431 Request Header Fields Too Large",
                "HTTP headers exceed maximum size",
            ));
        }
    }

    while header_end.is_none() {
        if let Some(dl) = request_deadline {
            let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                return Err(HttpResponse::text(
                    "408 Request Timeout",
                    "HTTP request timed out",
                ));
            };
            if rem.is_zero() {
                return Err(HttpResponse::text(
                    "408 Request Timeout",
                    "HTTP request timed out",
                ));
            }
            let _ = stream.set_read_timeout(Some(rem));
        }
        let n = match stream.read(&mut chunk[..]) {
            Ok(0) => {
                if raw.is_empty() {
                    return Ok(None);
                }
                break;
            }
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                if raw.is_empty() {
                    return Ok(None);
                }
                return Err(HttpResponse::text(
                    "408 Request Timeout",
                    "HTTP request timed out",
                ));
            }
            Err(_) => {
                if raw.is_empty() {
                    return Ok(None);
                }
                return Err(HttpResponse::text("400 Bad Request", "Malformed HTTP request"));
            }
        };
        if request_deadline.is_none() {
            request_deadline = Some(Instant::now() + MAX_HTTP_REQUEST_READ_DURATION);
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos + 4);
            break;
        }
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            return Err(HttpResponse::text(
                "431 Request Header Fields Too Large",
                "HTTP headers exceed maximum size",
            ));
        }
    }

    let Some(hdr_end) = header_end else {
        return Err(HttpResponse::text("400 Bad Request", "Incomplete HTTP headers"));
    };

    let header_str = String::from_utf8_lossy(&raw[..hdr_end - 4]);
    let mut lines = header_str.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let full_target = parts.next().unwrap_or("");
    if method.is_empty() || !full_target.starts_with('/') {
        return Err(HttpResponse::text("400 Bad Request", "Invalid HTTP request line"));
    }

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" && headers.contains_key("content-length") {
                return Err(HttpResponse::text(
                    "400 Bad Request",
                    "Duplicate Content-Length header",
                ));
            }
            if key == "cookie" {
                headers
                    .entry(key)
                    .and_modify(|existing: &mut String| {
                        existing.push_str("; ");
                        existing.push_str(&val);
                    })
                    .or_insert(val);
            } else {
                headers.insert(key, val);
            }
        }
    }

    // Reject Transfer-Encoding (e.g. chunked) to prevent request smuggling and unbounded streaming.
    if headers.contains_key("transfer-encoding") {
        return Err(HttpResponse::text(
            "501 Not Implemented",
            "Transfer-Encoding is not supported",
        ));
    }

    // Cap request body size strictly BEFORE full auth (64 KiB max unauthenticated; 512 KiB / 8 MiB authenticated).
    let has_valid_auth = cfg.verify_token(headers.get("x-singularity-token").map(String::as_str))
        || cfg.verify_transfer_token(headers.get("x-singularity-transfer").map(String::as_str))
        || cfg.verify_session_cookie(headers.get("cookie").map(String::as_str));
    let max_body_bytes = if !has_valid_auth {
        MAX_UNAUTH_HTTP_BODY_BYTES
    } else if full_target == "/api/bookmarks/import-file"
        || full_target.starts_with("/api/bookmarks/import-file?")
    {
        MAX_BOOKMARK_IMPORT_BODY_BYTES
    } else {
        MAX_HTTP_BODY_BYTES
    };
    let content_length: usize = match headers.get("content-length") {
        Some(v) => match v.parse::<usize>() {
            Ok(len) if len <= max_body_bytes => len,
            Ok(_) => {
                return Err(HttpResponse::text(
                    "413 Payload Too Large",
                    "Request body exceeds maximum allowed size",
                ));
            }
            Err(_) => {
                return Err(HttpResponse::text("400 Bad Request", "Invalid Content-Length"));
            }
        },
        None => 0,
    };

    let mut body = Zeroizing::new(Vec::with_capacity(content_length.min(64 * 1024)));
    body.extend_from_slice(&raw[hdr_end..]);
    let body_deadline = request_deadline.unwrap_or_else(|| Instant::now() + MAX_HTTP_REQUEST_READ_DURATION);
    while body.len() < content_length {
        let Some(rem) = body_deadline.checked_duration_since(Instant::now()) else {
            return Err(HttpResponse::text(
                "408 Request Timeout",
                "HTTP request body timed out",
            ));
        };
        if rem.is_zero() {
            return Err(HttpResponse::text(
                "408 Request Timeout",
                "HTTP request body timed out",
            ));
        }
        let _ = stream.set_read_timeout(Some(rem));
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => {
                return Err(HttpResponse::text(
                    "400 Bad Request",
                    "Truncated request body",
                ));
            }
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(HttpResponse::text(
                    "408 Request Timeout",
                    "HTTP request body timed out",
                ));
            }
            Err(_) => {
                return Err(HttpResponse::text(
                    "400 Bad Request",
                    "Truncated request body",
                ));
            }
        }
    }
    if body.len() < content_length {
        return Err(HttpResponse::text(
            "400 Bad Request",
            "Truncated request body",
        ));
    }
    if body.len() > content_length {
        residual.extend_from_slice(&body[content_length..]);
        body.truncate(content_length);
    }

    let (path, query) = match full_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (full_target.to_string(), String::new()),
    };

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn handle_ipc_connection(
    mut stream: TcpStream,
    shell_mutex: Arc<Mutex<SingularityBrowserShell>>,
    cfg: &ServerConfig,
    active_conns: &AtomicUsize,
) -> std::io::Result<()> {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut residual = Zeroizing::new(Vec::new());
    for req_idx in 0..MAX_KEEPALIVE_REQUESTS_PER_CONN {
        let timeout = if req_idx == 0 {
            Duration::from_secs(3)
        } else {
            Duration::from_millis(350)
        };
        match read_http_request(&mut stream, timeout, cfg, &mut residual) {
            Ok(Some(req)) => {
                let client_wants_close = req
                    .headers
                    .get("connection")
                    .map(|c| c.to_ascii_lowercase().contains("close"))
                    .unwrap_or(false);
                let pool_has_headroom =
                    active_conns.load(Ordering::Acquire) < (HTTP_WORKER_THREADS / 2);
                let keep_alive = !client_wants_close
                    && pool_has_headroom
                    && (req_idx + 1 < MAX_KEEPALIVE_REQUESTS_PER_CONN);
                let resp = dispatch_http_request(&req, cfg, &shell_mutex);
                write_http_response(&mut stream, &resp, keep_alive)?;
                if !keep_alive {
                    break;
                }
            }
            Ok(None) => break,
            Err(err_resp) => {
                let _ = write_http_response(&mut stream, &err_resp, false);
                break;
            }
        }
    }
    Ok(())
}

fn parse_json_body(req: &ParsedHttpRequest) -> serde_json::Value {
    if req.body.is_empty() {
        return serde_json::Value::Object(serde_json::Map::new());
    }
    serde_json::from_slice(&req.body)
        .unwrap_or_else(|_| serde_json::Value::Object(serde_json::Map::new()))
}

fn generate_unique_cred_id() -> String {
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    format!("cred-{}-{}", unix_now(), hex::encode(rnd))
}

fn dispatch_http_request(
    req: &ParsedHttpRequest,
    cfg: &ServerConfig,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> HttpResponse {
    // 1. Strict Host header verification (blocks DNS rebinding attacks)
    let Some(host_hdr) = req.headers.get("host") else {
        return HttpResponse::text("400 Bad Request", "Missing Host header");
    };
    if !cfg.is_valid_host(host_hdr) {
        return HttpResponse::text("403 Forbidden", "Invalid Host header");
    }

    // 2. Reject cross-origin requests and non-same-origin fetches (blocks CSRF & localhost cross-port exfiltration).
    // Local `file://` ephemeral bootstrap forms on `/` send `Origin: null` and `Sec-Fetch-Site: cross-site`,
    // which are strictly gated by the one-time 192-bit CSPRNG bootstrap nonce below.
    let is_root_bootstrap = matches!(req.path.as_str(), "/" | "/index.html");
    if let Some(origin) = req.headers.get("origin") {
        let allow_null_bootstrap = is_root_bootstrap && origin.trim().eq_ignore_ascii_case("null");
        if !allow_null_bootstrap && !cfg.is_valid_origin(origin) {
            return HttpResponse::text("403 Forbidden", "Cross-origin request denied");
        }
    }
    if let Some(sfs) = req.headers.get("sec-fetch-site") {
        let s = sfs.trim();
        let allow_file_nav = is_root_bootstrap && s.eq_ignore_ascii_case("cross-site");
        if !allow_file_nav
            && !s.eq_ignore_ascii_case("same-origin")
            && !s.eq_ignore_ascii_case("none")
        {
            return HttpResponse::text("403 Forbidden", "Cross-site or cross-port fetch denied");
        }
    }

    // 3. Static shell HTML, icons, cross-window tab transfer & sandboxed web proxy
    match req.path.as_str() {
        "/" | "/index.html" => {
            if req.method != "GET" && req.method != "POST" {
                return HttpResponse::text("405 Method Not Allowed", "Method Not Allowed");
            }
            // Require the one-time CSPRNG bootstrap nonce (query string for in-process CEF, or
            // POST form body from the private `0600` ephemeral bootstrap HTML file).
            let boot_param = if req.method == "POST" {
                let form_str = Zeroizing::new(String::from_utf8_lossy(&req.body).into_owned());
                let form = parse_query_params(&form_str);
                form.get("boot").cloned()
            } else {
                let q = parse_query_params(&req.query);
                q.get("boot").cloned()
            };
            if !cfg.consume_bootstrap_nonce(boot_param.as_deref()) {
                return HttpResponse::text(
                    "403 Forbidden",
                    "Missing, invalid, or already-consumed Singularity bootstrap nonce.",
                );
            }
            let mut csp_nonce_raw = [0u8; 16];
            OsRng.fill_bytes(&mut csp_nonce_raw);
            let csp_nonce = hex::encode(csp_nonce_raw);
            let csp_header = format!(
                "default-src 'self'; script-src 'self' 'nonce-{}'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';",
                csp_nonce
            );
            let session_cookie_hdr = format!(
                "singularity_sid={}; HttpOnly; SameSite=Strict; Path=/",
                cfg.session_cookie
            );
            return HttpResponse::new(
                "200 OK",
                "text/html; charset=utf-8",
                cfg.render_index_html_with_nonce(&csp_nonce),
            )
            .with_header("X-Frame-Options", "DENY")
            .with_header("Set-Cookie", session_cookie_hdr)
            .with_header("Content-Security-Policy", csp_header);
        }
        "/api/logo.png" => {
            if req.method != "GET" {
                return HttpResponse::text("405 Method Not Allowed", "Method Not Allowed");
            }
            return HttpResponse::new("200 OK", "image/png", BRAND_LOGO_128_PNG.to_vec())
                .with_header("Cache-Control", "private, max-age=86400");
        }
        "/api/favicon" => {
            if req.method != "GET" {
                return HttpResponse::text("405 Method Not Allowed", "Method Not Allowed");
            }
            if !cfg.verify_token_or_session_cookie(req) {
                return HttpResponse::text("401 Unauthorized", "Authentication required");
            }
            return handle_favicon_request(req, shell_mutex);
        }
        "/api/extensions/icon" => {
            if req.method != "GET" {
                return HttpResponse::text("405 Method Not Allowed", "Method Not Allowed");
            }
            if !cfg.verify_token_or_session_cookie(req) {
                return HttpResponse::text("401 Unauthorized", "Authentication required");
            }
            let q = parse_query_params(&req.query);
            let ext_id = q.get("id").map(String::as_str).unwrap_or("");
            if !extensions::is_valid_extension_dir_id(ext_id) {
                return HttpResponse::text("400 Bad Request", "Invalid extension ID");
            }
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            if let Some((bytes, mime)) = extensions::read_extension_icon(&root, ext_id) {
                return HttpResponse::new("200 OK", mime, bytes)
                    .with_header("Cache-Control", "private, max-age=86400")
                    .with_header(
                        "Content-Security-Policy",
                        "default-src 'none'; style-src 'unsafe-inline'; sandbox",
                    );
            }
            return HttpResponse::text("404 Not Found", "Extension icon not found");
        }
        "/api/local_media" => {
            if req.method != "GET" {
                return HttpResponse::text("405 Method Not Allowed", "Method Not Allowed");
            }
            if !cfg.verify_token_or_session_cookie(req) {
                return HttpResponse::text("401 Unauthorized", "Authentication required");
            }
            let q = parse_query_params(&req.query);
            let media_id = q.get("id").map(String::as_str).unwrap_or("");
            if !is_valid_local_media_id(media_id) {
                return HttpResponse::text("400 Bad Request", "Invalid local media ID");
            }
            let entry = cfg
                .local_media_store
                .lock()
                .ok()
                .and_then(|mut store| store.get(media_id));
            if let Some((bytes, mime)) = entry {
                return HttpResponse::new("200 OK", mime, bytes)
                    .with_header("Cache-Control", "private, no-store")
                    .with_header("Content-Security-Policy", "default-src 'none'; sandbox")
                    .with_header("X-Content-Type-Options", "nosniff");
            }
            return HttpResponse::text("404 Not Found", "Local media not found");
        }
        "/api/web_proxy" => {
            if req.method != "GET" {
                return HttpResponse::text("405 Method Not Allowed", "Method Not Allowed");
            }
            if !cfg.verify_token_or_session_cookie(req) {
                return HttpResponse::text("401 Unauthorized", "Authentication required");
            }
            return handle_web_proxy(req, shell_mutex);
        }
        p if p == "/browser" || p.starts_with("/browser/") => {
            if req.method != "GET" {
                return HttpResponse::text("405 Method Not Allowed", "Method Not Allowed");
            }
            if !cfg.verify_token_or_session_cookie(req) {
                return HttpResponse::text("401 Unauthorized", "Authentication required");
            }
            let slug = p.strip_prefix("/browser/").unwrap_or("urls");
            return crate::api_v3::handle_browser_internal_page(
                slug,
                shell_mutex,
                &cfg.ipc_token,
            );
        }
        "/api/window/adopt_tab" => {
            if req.method != "POST" {
                return HttpResponse::text("405 Method Not Allowed", "POST required");
            }
            // Dedicated least-privilege 256-bit CSPRNG transfer token (separate from ipc_token)
            if !cfg.verify_transfer_token(
                req.headers
                    .get("x-singularity-transfer")
                    .map(String::as_str),
            ) {
                return HttpResponse::json(
                    "403 Forbidden",
                    &serde_json::json!({ "error": "Invalid cross-window transfer token." }),
                );
            }
            let Ok(mut payload) = serde_json::from_slice::<TabHandoffPayload>(&req.body) else {
                return HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "error": "Invalid tab handoff payload." }),
                );
            };
            let trimmed_url = payload.url.trim().to_string();
            let is_valid_settings = trimmed_url == "singularity://settings"
                || (trimmed_url.starts_with("singularity://settings/")
                    && trimmed_url.len() <= 64
                    && trimmed_url["singularity://settings/".len()..]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
            if !trimmed_url.is_empty()
                && parse_http_url_authority(&trimmed_url).is_err()
                && !is_valid_settings
            {
                return HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "error": "Unsupported URL scheme." }),
                );
            }
            payload.url = trimmed_url;
            payload.title = payload.title.chars().take(180).collect();
            payload.favicon_url = payload.favicon_url.and_then(|u| {
                let t = u.trim();
                if t.len() <= 512 && parse_http_url_authority(t).is_ok() {
                    Some(t.to_string())
                } else {
                    None
                }
            });
            payload.media_time_sec = payload.media_time_sec.filter(|&s| s >= 2).map(|s| s.min(864_000));
            payload.scroll_y = payload.scroll_y.filter(|&y| y > 0).map(|y| y.min(10_000_000));
            if cfg.dispatch_adopt_tab(payload) {
                return HttpResponse::json_bytes("200 OK", b"{\"ok\":true}");
            }
            return HttpResponse::json(
                "503 Service Unavailable",
                &serde_json::json!({ "error": "Window event loop unavailable." }),
            );
        }
        _ => {}
    }

    // 4. All remaining `/api/*` endpoints REQUIRE the per-session constant-time IPC token
    if !cfg.verify_token(req.headers.get("x-singularity-token").map(String::as_str)) {
        return HttpResponse::json(
            "403 Forbidden",
            &serde_json::json!({ "error": "Missing or invalid Singularity IPC token." }),
        );
    }

    let params = parse_query_params(&req.query);

    // Automatically invalidate cached extension list & bump state rev on mutating POSTs
    if req.method == "POST" {
        if req.path.starts_with("/api/extensions/") {
            extensions::invalidate_extensions_cache();
        }
        if req.path != "/api/profile/save_tabs"
            && req.path != "/api/preconnect"
            && req.path != "/api/clipboard/clear"
        {
            bump_state_revision();
        }
    }

    // Helper for strict POST enforcement on mutating / secret-handling endpoints
    let require_post = || -> Result<serde_json::Value, HttpResponse> {
        if req.method != "POST" {
            return Err(HttpResponse::json(
                "405 Method Not Allowed",
                &serde_json::json!({ "error": "POST method required." }),
            ));
        }
        Ok(parse_json_body(req))
    };

    match req.path.as_str() {
        "/api/state" => {
            let validated_wid = match extract_validated_window_id(req) {
                Ok(w) => w,
                Err(resp) => return resp,
            };
            {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_vault_auto_lock_and_sync(&mut shell, cfg);
            }
            let cur_rev = STATE_REVISION.load(Ordering::Acquire);
            if let Some(client_rev) = params.get("rev").and_then(|s| s.parse::<u64>().ok()) {
                if client_rev == cur_rev {
                    return HttpResponse::json(
                        "200 OK",
                        &serde_json::json!({ "unchanged": true, "rev": cur_rev }),
                    );
                }
            }
            let (ext_root, ext_pinned) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                (
                    shell.roaming.root_dir().to_path_buf(),
                    shell.roaming.profile.pinned_extensions.clone(),
                )
            };
            let installed_exts = extensions::list_extensions_cached(&ext_root, &ext_pinned);

            let win_sess = validated_wid.as_deref().and_then(|wid| {
                cfg.window_sessions
                    .lock()
                    .ok()
                    .and_then(|m| m.get(wid).cloned())
            });
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            enforce_vault_auto_lock_and_sync(&mut shell, cfg);
            let ks = shell.core.mullvad_vpn.kill_switch();
            let mv_connected = shell.core.mullvad_vpn.is_tunnel_connected();
            let mv_real_tunnel = shell.core.mullvad_vpn.is_real_os_tunnel_active();
            let ks_blocked = ks.is_emergency_lockdown()
                || (ks.is_strict_enabled() && !ks.is_tunnel_established());

            let mut provider_counts: HashMap<String, usize> = HashMap::new();
            for s in &shell.roaming.tokens.sessions {
                *provider_counts.entry(s.provider.clone()).or_insert(0) += 1;
            }
            let (
                saved_tabs,
                saved_tab_groups,
                active_tab_index,
                restored_windows_count,
                is_secondary_live_window,
                is_detached_handoff,
            ) = if let Some(sess) = win_sess {
                (
                    sess.saved_tabs,
                    sess.saved_tab_groups,
                    sess.active_tab_index,
                    sess.restored_windows_count,
                    sess.is_secondary_live_window,
                    sess.is_detached_handoff,
                )
            } else {
                (
                    shell.roaming.profile.saved_tabs.clone(),
                    shell.roaming.profile.saved_tab_groups.clone(),
                    shell.roaming.profile.active_tab_index,
                    shell.roaming.restored_windows_count,
                    shell.roaming.is_secondary_live_window,
                    shell.roaming.startup_handoff.is_some(),
                )
            };

            let dto = serde_json::json!({
                "rev": cur_rev,
                "version": env!("CARGO_PKG_VERSION"),
                "roaming_dir": shell.roaming.root_dir().to_string_lossy(),
                "onboarding_completed": shell.roaming.profile.onboarding_completed,
                "tutorial_v1_completed": shell.roaming.profile.tutorial_v1_completed,
                "language": shell.roaming.profile.language,
                "theme_id": shell.roaming.profile.theme_id,
                "default_search_engine": shell.roaming.profile.default_search_engine,
                "restore_session": shell.roaming.profile.restore_session,
                "tab_unload_mode": shell.roaming.profile.tab_unload_mode,
                "tab_unload_custom_minutes": shell.roaming.profile.tab_unload_custom_minutes,
                "tab_unload_effective_seconds": shell.roaming.effective_tab_unload_seconds(),
                "extensions": installed_exts,
                "saved_tabs": saved_tabs,
                "saved_tab_groups": saved_tab_groups,
                "merged_windows_count": shell.roaming.merged_windows_count,
                "restored_windows_count": restored_windows_count,
                "is_secondary_live_window": is_secondary_live_window,
                "is_detached_handoff": is_detached_handoff,
                "active_tab_index": active_tab_index,
                "private_browsing": shell.private_browsing_active,
                "bookmarks": shell.roaming.profile.bookmarks,
                "mullvad_authenticated": shell.core.mullvad_vpn.is_authenticated(),
                "mullvad_connected": mv_connected,
                "mullvad_real_tunnel": mv_real_tunnel,
                "mullvad_route": shell.core.mullvad_vpn.active_route().toolbar_badge_label(),
                "strict_killswitch": ks.is_strict_enabled(),
                "killswitch_blocked": ks_blocked,
                "blocked_requests": shell.core.adblocker.total_blocked_requests(),
                "dropped_packets": ks.dropped_packets(),
                "encrypted_tokens_count": shell.roaming.tokens.sessions.len(),
                "encrypted_providers": provider_counts,
                "vault_has_file": shell.roaming.has_encrypted_vault_on_disk(),
                "vault_locked": shell.vault.is_locked(),
            });
            HttpResponse::json("200 OK", &dto)
        }
        "/api/profile/complete_onboarding" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(lang) = body.get("language").and_then(|v| v.as_str()) {
                if is_valid_language(lang) {
                    shell.roaming.profile.language = lang.to_string();
                }
            }
            if let Some(eng) = body.get("engine").and_then(|v| v.as_str()) {
                if !eng.trim().is_empty() {
                    shell.roaming.profile.default_search_engine = eng.trim().to_string();
                }
            }
            if let Some(theme) = body.get("theme_id").and_then(|v| v.as_str()) {
                if is_valid_theme_id(theme) {
                    shell.roaming.profile.theme_id = theme.to_string();
                }
            }
            if let Some(mode) = body.get("tab_unload_mode").and_then(|v| v.as_str()) {
                if matches!(mode, "low" | "medium" | "hard" | "custom") {
                    shell.roaming.profile.tab_unload_mode = mode.to_string();
                }
            }
            if let Some(mins) = body.get("tab_unload_custom_minutes").and_then(|v| v.as_u64()) {
                shell.roaming.profile.tab_unload_custom_minutes = mins.clamp(1, 43_200);
            }
            let eff_sec = shell.roaming.effective_tab_unload_seconds();
            shell.core.tab_manager.set_freeze_timeout_seconds(eff_sec);
            shell.roaming.profile.onboarding_completed = true;
            shell.roaming.profile.tutorial_v1_completed = true;
            let _ = shell.roaming.save_profile();
            HttpResponse::json(
                "200 OK",
                &serde_json::json!({
                    "ok": true,
                    "language": shell.roaming.profile.language,
                    "theme_id": shell.roaming.profile.theme_id
                }),
            )
        }
        "/api/profile/update_prefs" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let private_mode_update = body.get("private_browsing").and_then(|v| v.as_bool());
            let out = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(lang) = body.get("language").and_then(|v| v.as_str()) {
                    if is_valid_language(lang) {
                        shell.roaming.profile.language = lang.to_string();
                    }
                }
                if let Some(eng) = body.get("engine").and_then(|v| v.as_str()) {
                    if !eng.trim().is_empty() {
                        shell.roaming.profile.default_search_engine = eng.trim().to_string();
                    }
                }
                if let Some(theme) = body.get("theme_id").and_then(|v| v.as_str()) {
                    if is_valid_theme_id(theme) {
                        shell.roaming.profile.theme_id = theme.to_string();
                    }
                }
                if let Some(tut) = body.get("tutorial_v1_completed").and_then(|v| v.as_bool()) {
                    shell.roaming.profile.tutorial_v1_completed = tut;
                }
                if let Some(rs) = body.get("restore_session").and_then(|v| v.as_bool()) {
                    shell.roaming.profile.restore_session = rs;
                }
                if let Some(pb) = private_mode_update {
                    shell.private_browsing_active = pb;
                }
                if let Some(mode) = body.get("tab_unload_mode").and_then(|v| v.as_str()) {
                    if matches!(mode, "low" | "medium" | "hard" | "custom") {
                        shell.roaming.profile.tab_unload_mode = mode.to_string();
                    }
                }
                if let Some(mins) = body.get("tab_unload_custom_minutes").and_then(|v| v.as_u64()) {
                    shell.roaming.profile.tab_unload_custom_minutes = mins.clamp(1, 43_200);
                }
                let eff_sec = shell.roaming.effective_tab_unload_seconds();
                shell.core.tab_manager.set_freeze_timeout_seconds(eff_sec);
                let _ = shell.roaming.save_profile();
                serde_json::json!({
                    "ok": true,
                    "language": shell.roaming.profile.language,
                    "theme_id": shell.roaming.profile.theme_id,
                    "tab_unload_mode": shell.roaming.profile.tab_unload_mode,
                    "tab_unload_custom_minutes": shell.roaming.profile.tab_unload_custom_minutes,
                    "tab_unload_effective_seconds": eff_sec
                })
            };
            if let Some(pb) = private_mode_update {
                cfg.dispatch_private_mode(pb);
            }
            HttpResponse::json("200 OK", &out)
        }
        "/api/import/browsers" => {
            let browsers = browser_import::scan_installed_browsers();
            HttpResponse::json("200 OK", &serde_json::json!({ "browsers": browsers }))
        }
        "/api/import/execute" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let browser_ids: Vec<String> = body
                .get("browser_ids")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty() && s.len() <= 32)
                        .take(16)
                        .collect()
                })
                .unwrap_or_default();
            let import_tabs = body
                .get("import_tabs")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let import_bookmarks = body
                .get("import_bookmarks")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);

            let extracted = browser_import::extract_from_browser_ids(&browser_ids);

            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let mut imported_tabs_out: Vec<SavedTabEntry> = Vec::new();
            let mut imported_bm_count = 0usize;

            if import_tabs {
                let mut existing_urls: std::collections::HashSet<String> = shell
                    .roaming
                    .profile
                    .saved_tabs
                    .iter()
                    .map(|t| t.url.clone())
                    .collect();
                for t in extracted.tabs {
                    if shell.roaming.profile.saved_tabs.len() >= 150 {
                        break;
                    }
                    if parse_http_url_authority(&t.url).is_err() {
                        continue;
                    }
                    let entry = SavedTabEntry {
                        title: t.title,
                        url: t.url.clone(),
                        media_time_sec: None,
                        scroll_y: None,
                        group_id: None,
                        favicon_url: None,
                    };
                    if existing_urls.insert(t.url) {
                        shell.roaming.profile.saved_tabs.push(entry.clone());
                    }
                    imported_tabs_out.push(entry);
                }
            }

            if import_bookmarks {
                let mut existing_bms: std::collections::HashSet<String> = shell
                    .roaming
                    .profile
                    .bookmarks
                    .iter()
                    .map(|b| b.url.clone())
                    .collect();
                let ts = unix_now();
                for (i, bm) in extracted.bookmarks.into_iter().enumerate() {
                    if shell.roaming.profile.bookmarks.len() >= 2000 {
                        break;
                    }
                    if parse_http_url_authority(&bm.url).is_err() {
                        continue;
                    }
                    if existing_bms.insert(bm.url.clone()) {
                        shell.roaming.profile.bookmarks.push(BookmarkEntry {
                            id: format!("bm-imp-{}-{}", ts, i),
                            title: bm.title,
                            url: bm.url,
                        });
                        imported_bm_count += 1;
                    }
                }
            }

            let _ = shell.roaming.save_profile();
            let out = serde_json::json!({
                "ok": true,
                "imported_tabs": imported_tabs_out,
                "imported_tabs_count": imported_tabs_out.len(),
                "imported_bookmarks_count": imported_bm_count,
                "bookmarks": shell.roaming.profile.bookmarks
            });
            HttpResponse::json("200 OK", &out)
        }
        "/api/extensions/list" => {
            let (root, pinned) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                (
                    shell.roaming.root_dir().to_path_buf(),
                    shell.roaming.profile.pinned_extensions.clone(),
                )
            };
            let installed = extensions::list_extensions(&root, &pinned);
            let detected = extensions::scan_installed_browsers_extensions();
            #[cfg(target_os = "windows")]
            let dynamic_supported = cef_runtime::is_dynamic_extensions_active();
            #[cfg(not(target_os = "windows"))]
            let dynamic_supported = false;
            let out = serde_json::json!({
                "extensions_dir": extensions::enabled_extensions_dir(&root).to_string_lossy(),
                "installed": installed,
                "catalog": extensions::curated_catalog(),
                "detected_browsers": detected,
                "dynamic_supported": dynamic_supported
            });
            HttpResponse::json("200 OK", &out)
        }
        "/api/extensions/install_store" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let input = body.get("input").and_then(|v| v.as_str()).unwrap_or("");
            let (root, pinned) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                (
                    shell.roaming.root_dir().to_path_buf(),
                    shell.roaming.profile.pinned_extensions.clone(),
                )
            };
            #[cfg(target_os = "windows")]
            if let Some(store_id) = extensions::parse_chrome_web_store_id(input) {
                let existing = extensions::enabled_extensions_dir(&root).join(&store_id);
                if existing.is_dir() && cef_runtime::is_dynamic_extensions_active() {
                    let _ = cef_runtime::dynamic_unload_extension_cef(&root, &store_id, &existing, false);
                }
            }
            match extensions::install_from_chrome_web_store(&root, input, &pinned) {
                Ok(mut info) => {
                    #[cfg(target_os = "windows")]
                    let (dynamic, dyn_err) = if cef_runtime::is_dynamic_extensions_active() {
                        match cef_runtime::dynamic_load_extension_cef(
                            &root,
                            &info.id,
                            std::path::Path::new(&info.install_path),
                            false,
                        ) {
                            Ok(rt_id) => {
                                info.runtime_id = Some(rt_id);
                                (true, None)
                            }
                            Err(e) => (false, Some(e)),
                        }
                    } else {
                        (false, None)
                    };
                    #[cfg(not(target_os = "windows"))]
                    let (dynamic, dyn_err): (bool, Option<String>) = (false, None);

                    extensions::invalidate_extensions_cache();
                    let updated_pinned = {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        if !shell.roaming.profile.pinned_extensions.contains(&info.id) {
                            shell.roaming.profile.pinned_extensions.push(info.id.clone());
                            let _ = shell.roaming.save_profile();
                        }
                        shell.roaming.profile.pinned_extensions.clone()
                    };
                    info.pinned = true;
                    let all = extensions::list_extensions(&root, &updated_pinned);
                    HttpResponse::json(
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "dynamic": dynamic,
                            "dynamic_error": dyn_err,
                            "extension": info,
                            "installed": all
                        }),
                    )
                }
                Err(e) => HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "ok": false, "error": e }),
                ),
            }
        }
        "/api/extensions/install_local" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let path_str = body.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let explicit_id = body.get("id").and_then(|v| v.as_str());
            if let Some(eid) = explicit_id {
                if !extensions::is_valid_extension_dir_id(eid) {
                    return HttpResponse::json(
                        "400 Bad Request",
                        &serde_json::json!({ "ok": false, "error": "Invalid extension ID." }),
                    );
                }
            }
            let (root, pinned) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                (
                    shell.roaming.root_dir().to_path_buf(),
                    shell.roaming.profile.pinned_extensions.clone(),
                )
            };
            #[cfg(target_os = "windows")]
            if let Some(eid) = explicit_id {
                if let Some((existing, true)) = extensions::locate_extension_dir(&root, eid) {
                    if cef_runtime::is_dynamic_extensions_active() {
                        let _ = cef_runtime::dynamic_unload_extension_cef(&root, eid, &existing, false);
                    }
                }
            }
            match extensions::install_from_local_path(&root, path_str, explicit_id, &pinned) {
                Ok(mut info) => {
                    #[cfg(target_os = "windows")]
                    let (dynamic, dyn_err) = if cef_runtime::is_dynamic_extensions_active() {
                        match cef_runtime::dynamic_reload_extension_cef(
                            &root,
                            &info.id,
                            std::path::Path::new(&info.install_path),
                            false,
                        ) {
                            Ok(rt_id) => {
                                info.runtime_id = Some(rt_id);
                                (true, None)
                            }
                            Err(e) => (false, Some(e)),
                        }
                    } else {
                        (false, None)
                    };
                    #[cfg(not(target_os = "windows"))]
                    let (dynamic, dyn_err): (bool, Option<String>) = (false, None);

                    extensions::invalidate_extensions_cache();
                    let updated_pinned = {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        if !shell.roaming.profile.pinned_extensions.contains(&info.id) {
                            shell.roaming.profile.pinned_extensions.push(info.id.clone());
                            let _ = shell.roaming.save_profile();
                        }
                        shell.roaming.profile.pinned_extensions.clone()
                    };
                    info.pinned = true;
                    let all = extensions::list_extensions(&root, &updated_pinned);
                    HttpResponse::json(
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "dynamic": dynamic,
                            "dynamic_error": dyn_err,
                            "extension": info,
                            "installed": all
                        }),
                    )
                }
                Err(e) => HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "ok": false, "error": e }),
                ),
            }
        }
        "/api/extensions/reload" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if !extensions::is_valid_extension_dir_id(id) {
                return HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "ok": false, "error": "Invalid extension ID." }),
                );
            }
            let (root, pinned) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                (
                    shell.roaming.root_dir().to_path_buf(),
                    shell.roaming.profile.pinned_extensions.clone(),
                )
            };
            // Unload from Chromium BEFORE refreshing files on disk to avoid Windows file locks.
            #[cfg(target_os = "windows")]
            if let Some((existing_dir, true)) = extensions::locate_extension_dir(&root, id) {
                if cef_runtime::is_dynamic_extensions_active() {
                    let _ = cef_runtime::dynamic_unload_extension_cef(&root, id, &existing_dir, false);
                }
            }
            match extensions::refresh_installed_extension(&root, id, &pinned) {
                #[allow(unused_mut)]
                Ok(mut info) => {
                    #[cfg(target_os = "windows")]
                    let (dynamic, dyn_err) = if cef_runtime::is_dynamic_extensions_active() {
                        if info.enabled {
                            match cef_runtime::dynamic_load_extension_cef(
                                &root,
                                &info.id,
                                std::path::Path::new(&info.install_path),
                                false,
                            ) {
                                Ok(rt_id) => {
                                    info.runtime_id = Some(rt_id);
                                    (true, None)
                                }
                                Err(e) => (false, Some(e)),
                            }
                        } else {
                            (true, None)
                        }
                    } else {
                        (false, None)
                    };
                    #[cfg(not(target_os = "windows"))]
                    let (dynamic, dyn_err): (bool, Option<String>) = (false, None);

                    extensions::invalidate_extensions_cache();
                    let all = extensions::list_extensions(&root, &pinned);
                    HttpResponse::json(
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "dynamic": dynamic,
                            "dynamic_error": dyn_err,
                            "extension": info,
                            "installed": all
                        }),
                    )
                }
                Err(e) => HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "ok": false, "error": e }),
                ),
            }
        }
        "/api/extensions/toggle" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let enabled = body.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
            if !extensions::is_valid_extension_dir_id(id) {
                return HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "ok": false, "error": "Invalid extension ID." }),
                );
            }
            let (root, pinned) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                (
                    shell.roaming.root_dir().to_path_buf(),
                    shell.roaming.profile.pinned_extensions.clone(),
                )
            };

            #[cfg(target_os = "windows")]
            let mut dynamic = false;
            #[cfg(target_os = "windows")]
            let mut dyn_err: Option<String> = None;
            #[cfg(not(target_os = "windows"))]
            let (dynamic, dyn_err): (bool, Option<String>) = (false, None);

            // When disabling: unload from Chromium FIRST so directory rename has zero open locks.
            #[cfg(target_os = "windows")]
            if !enabled && cef_runtime::is_dynamic_extensions_active() {
                let enabled_path = extensions::enabled_extensions_dir(&root).join(id);
                if enabled_path.is_dir() {
                    match cef_runtime::dynamic_unload_extension_cef(&root, id, &enabled_path, false)
                    {
                        Ok(()) => dynamic = true,
                        Err(e) => dyn_err = Some(e),
                    }
                } else {
                    dynamic = true;
                }
            }

            match extensions::set_extension_enabled(&root, id, enabled) {
                Ok(()) => {
                    // When enabling: load into Chromium live right after moving to `extensions/`.
                    #[cfg(target_os = "windows")]
                    if enabled && cef_runtime::is_dynamic_extensions_active() {
                        let enabled_path = extensions::enabled_extensions_dir(&root).join(id);
                        match cef_runtime::dynamic_load_extension_cef(&root, id, &enabled_path, false)
                        {
                            Ok(_) => dynamic = true,
                            Err(e) => dyn_err = Some(e),
                        }
                    }
                    extensions::invalidate_extensions_cache();
                    let all = extensions::list_extensions(&root, &pinned);
                    HttpResponse::json(
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "dynamic": dynamic,
                            "dynamic_error": dyn_err,
                            "installed": all
                        }),
                    )
                }
                Err(e) => HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "ok": false, "error": e }),
                ),
            }
        }
        "/api/extensions/pin" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let pinned = body.get("pinned").and_then(|v| v.as_bool()).unwrap_or(true);
            if !extensions::is_valid_extension_dir_id(id) {
                return HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "ok": false, "error": "Invalid extension ID." }),
                );
            }
            let (root, updated_pinned) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                if pinned {
                    if !shell.roaming.profile.pinned_extensions.iter().any(|p| p == id) {
                        shell.roaming.profile.pinned_extensions.push(id.to_string());
                    }
                } else {
                    shell.roaming.profile.pinned_extensions.retain(|p| p != id);
                }
                let _ = shell.roaming.save_profile();
                (
                    shell.roaming.root_dir().to_path_buf(),
                    shell.roaming.profile.pinned_extensions.clone(),
                )
            };
            let all = extensions::list_extensions(&root, &updated_pinned);
            HttpResponse::json(
                "200 OK",
                &serde_json::json!({ "ok": true, "installed": all }),
            )
        }
        "/api/extensions/remove" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if !extensions::is_valid_extension_dir_id(id) {
                return HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "ok": false, "error": "Invalid extension ID." }),
                );
            }
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };

            // Unload from Chromium BEFORE deleting files on disk.
            #[cfg(target_os = "windows")]
            let (dynamic, dyn_err) = if cef_runtime::is_dynamic_extensions_active() {
                let enabled_path = extensions::enabled_extensions_dir(&root).join(id);
                if enabled_path.is_dir() {
                    match cef_runtime::dynamic_unload_extension_cef(&root, id, &enabled_path, false)
                    {
                        Ok(()) => (true, None),
                        Err(e) => (false, Some(e)),
                    }
                } else {
                    (true, None)
                }
            } else {
                (false, None)
            };
            #[cfg(not(target_os = "windows"))]
            let (dynamic, dyn_err): (bool, Option<String>) = (false, None);

            match extensions::remove_extension(&root, id) {
                Ok(()) => {
                    extensions::invalidate_extensions_cache();
                    let updated_pinned = {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        shell.roaming.profile.pinned_extensions.retain(|p| p != id);
                        let _ = shell.roaming.save_profile();
                        shell.roaming.profile.pinned_extensions.clone()
                    };
                    let all = extensions::list_extensions(&root, &updated_pinned);
                    HttpResponse::json(
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "dynamic": dynamic,
                            "dynamic_error": dyn_err,
                            "installed": all
                        }),
                    )
                }
                Err(e) => HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "ok": false, "error": e }),
                ),
            }
        }
        "/api/profile/save_tabs" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let req_win_id = match extract_validated_window_id(req) {
                Ok(w) => w,
                Err(resp) => return resp,
            };
            if let Some(tabs_val) = body.get("tabs") {
                if let Ok(tabs) = serde_json::from_value::<Vec<SavedTabEntry>>(tabs_val.clone()) {
                    let clean_groups: Vec<SavedTabGroup> = body
                        .get("tab_groups")
                        .and_then(|v| serde_json::from_value::<Vec<SavedTabGroup>>(v.clone()).ok())
                        .unwrap_or_default()
                        .into_iter()
                        .take(32)
                        .filter_map(|mut g| {
                            g.id = g
                                .id
                                .chars()
                                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                                .take(48)
                                .collect();
                            if g.id.is_empty() {
                                return None;
                            }
                            g.title = g
                                .title
                                .chars()
                                .filter(|c| !c.is_control())
                                .take(40)
                                .collect::<String>()
                                .trim()
                                .to_string();
                            if !is_valid_hex_color(&g.color) {
                                g.color = "#f0b254".to_string();
                            }
                            Some(g)
                        })
                        .collect();
                    let valid_group_ids: std::collections::HashSet<String> =
                        clean_groups.iter().map(|g| g.id.clone()).collect();

                    let clean_tabs: Vec<SavedTabEntry> = tabs
                        .into_iter()
                        .filter(|t| parse_http_url_authority(&t.url).is_ok())
                        .take(128)
                        .map(|mut t| {
                            t.media_time_sec = t
                                .media_time_sec
                                .filter(|&s| s >= 2)
                                .map(|s| s.min(864_000));
                            t.scroll_y = t
                                .scroll_y
                                .filter(|&y| y > 0)
                                .map(|y| y.min(10_000_000));
                            t.group_id = t
                                .group_id
                                .and_then(|gid| {
                                    if valid_group_ids.contains(&gid) {
                                        Some(gid)
                                    } else {
                                        None
                                    }
                                });
                            t.favicon_url = t.favicon_url.and_then(|u| {
                                let trimmed = u.trim();
                                if trimmed.len() <= 512 && parse_http_url_authority(trimmed).is_ok()
                                {
                                    Some(trimmed.to_string())
                                } else {
                                    None
                                }
                            });
                            t
                        })
                        .collect();
                    let active_idx = body
                        .get("active_index")
                        .and_then(|v| v.as_u64())
                        .map(|i| i as usize)
                        .unwrap_or(0)
                        .min(clean_tabs.len().saturating_sub(1));
                    let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(wid) = req_win_id {
                        if !shell.private_browsing_active && shell.roaming.profile.restore_session {
                            let (geom, all_live_sessions) = match cfg.window_sessions.lock() {
                                Ok(mut map) => {
                                    if !map.contains_key(&wid) && map.len() >= MAX_WINDOW_SESSIONS {
                                        return HttpResponse::json(
                                            "400 Bad Request",
                                            &serde_json::json!({
                                                "error": "Maximum tracked window sessions exceeded."
                                            }),
                                        );
                                    }
                                    let entry = map.entry(wid.clone()).or_default();
                                    entry.saved_tabs = clean_tabs.clone();
                                    entry.saved_tab_groups = clean_groups.clone();
                                    entry.active_tab_index = active_idx;
                                    let g = entry.geometry;
                                    let pid = std::process::id();
                                    let now_ts = crate::roaming_store::unix_now();
                                    let snap: Vec<crate::roaming_store::WindowSessionFile> = map
                                        .iter()
                                        .filter(|(_, s)| !s.saved_tabs.is_empty())
                                        .map(|(id, s)| crate::roaming_store::WindowSessionFile {
                                            window_id: id.clone(),
                                            pid,
                                            updated_unix: now_ts,
                                            active_tab_index: s.active_tab_index,
                                            tabs: s.saved_tabs.clone(),
                                            tab_groups: s.saved_tab_groups.clone(),
                                            geometry: s.geometry,
                                            closed_while_other_live: false,
                                        })
                                        .collect();
                                    (g, snap)
                                }
                                Err(_) => (WindowGeometry::default(), Vec::new()),
                            };
                            let _ = shell.roaming.save_window_session_for(
                                &wid,
                                &clean_tabs,
                                &clean_groups,
                                active_idx,
                                geom,
                                false,
                                true,
                            );
                            if !all_live_sessions.is_empty() {
                                shell.roaming.save_crash_checkpoint(&all_live_sessions);
                            }
                            if shell.roaming.window_id() == wid {
                                shell.roaming.profile.saved_tabs = clean_tabs;
                                shell.roaming.profile.saved_tab_groups = clean_groups;
                                shell.roaming.profile.active_tab_index = active_idx;
                                shell.roaming.schedule_save_profile();
                            }
                        }
                    } else if !shell.private_browsing_active && shell.roaming.profile.restore_session
                    {
                        shell.roaming.profile.saved_tabs = clean_tabs;
                        shell.roaming.profile.saved_tab_groups = clean_groups;
                        shell.roaming.profile.active_tab_index = active_idx;
                        shell.roaming.schedule_save_profile();
                    }
                }
            }
            HttpResponse::json_bytes("200 OK", b"{\"ok\":true}")
        }
        "/api/bookmarks/toggle" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();
            let title = body.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let added = shell.roaming.toggle_bookmark(title, url);
            if added {
                let already_in_store = shell
                    .bookmarks_store
                    .search(url)
                    .iter()
                    .any(|n| n.url.as_deref() == Some(url));
                if !already_in_store && !url.is_empty() {
                    let display_title = if title.trim().is_empty() {
                        url.to_string()
                    } else {
                        title.trim().to_string()
                    };
                    let _ = shell.bookmarks_store.add_node(
                        crate::bookmarks_store::NewBookmarkNode {
                            parent_id: crate::bookmarks_store::ROOT_BOOKMARK_BAR.to_string(),
                            position: None,
                            kind: crate::bookmarks_store::BookmarkNodeKind::Url,
                            title: display_title,
                            url: Some(url.to_string()),
                            nickname: None,
                            description: None,
                            tags: Vec::new(),
                            icon_only: false,
                            custom_icon: None,
                        },
                        unix_now(),
                    );
                    let _ = shell.save_bookmarks_store();
                }
            } else if !url.is_empty() {
                let matching_ids: Vec<String> = shell
                    .bookmarks_store
                    .search(url)
                    .into_iter()
                    .filter(|n| n.url.as_deref() == Some(url))
                    .map(|n| n.id.clone())
                    .collect();
                if !matching_ids.is_empty() {
                    let now = unix_now();
                    for nid in matching_ids {
                        let _ = shell.bookmarks_store.soft_delete(&nid, now);
                    }
                    let _ = shell.save_bookmarks_store();
                }
            }
            let out = serde_json::json!({
                "added": added,
                "bookmarks": shell.roaming.profile.bookmarks
            });
            HttpResponse::json("200 OK", &out)
        }
        "/api/bookmarks/add" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let kind = match body.get("kind").and_then(|v| v.as_str()).unwrap_or("url") {
                "folder" => crate::bookmarks_store::BookmarkNodeKind::Folder,
                "separator" => crate::bookmarks_store::BookmarkNodeKind::Separator,
                _ => crate::bookmarks_store::BookmarkNodeKind::Url,
            };
            let has_v3_fields = body.get("parent_id").is_some()
                || body.get("folder_id").is_some()
                || body.get("tags").is_some()
                || body.get("kind").is_some()
                || body.get("nickname").is_some()
                || body.get("description").is_some()
                || body.get("position").is_some();
            let parent_id = body
                .get("parent_id")
                .or_else(|| body.get("folder_id"))
                .and_then(|v| v.as_str())
                .unwrap_or(crate::bookmarks_store::ROOT_BOOKMARK_BAR)
                .to_string();
            let raw_title = body.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let mut url = body
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if kind == crate::bookmarks_store::BookmarkNodeKind::Url
                && !url.is_empty()
                && !(url.len() >= 7 && url.as_bytes()[..7].eq_ignore_ascii_case(b"http://"))
                && !(url.len() >= 8 && url.as_bytes()[..8].eq_ignore_ascii_case(b"https://"))
            {
                url = format!("https://{}", url);
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if kind == crate::bookmarks_store::BookmarkNodeKind::Url
                && parse_http_url_authority(&url).is_err()
            {
                if has_v3_fields {
                    return HttpResponse::json(
                        "400 Bad Request",
                        &serde_json::json!({ "ok": false, "error": "Invalid bookmark URL" }),
                    );
                }
                let out = serde_json::json!({ "ok": false, "bookmarks": shell.roaming.profile.bookmarks });
                return HttpResponse::json("200 OK", &out);
            }
            let display_title = if raw_title.trim().is_empty() && !url.is_empty() {
                url.clone()
            } else {
                raw_title.trim().to_string()
            };
            let input = crate::bookmarks_store::NewBookmarkNode {
                parent_id,
                position: body
                    .get("position")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize),
                kind,
                title: display_title.clone(),
                url: if kind == crate::bookmarks_store::BookmarkNodeKind::Url {
                    Some(url.clone())
                } else {
                    None
                },
                nickname: body
                    .get("nickname")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                description: body
                    .get("description")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                tags: body
                    .get("tags")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default(),
                icon_only: body
                    .get("icon_only")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                custom_icon: body
                    .get("custom_icon")
                    .and_then(|v| v.as_str())
                    .map(String::from),
            };
            match shell.bookmarks_store.add_node(input, unix_now()) {
                Ok(node_id) => {
                    let _ = shell.save_bookmarks_store();
                    if kind == crate::bookmarks_store::BookmarkNodeKind::Url
                        && !shell.roaming.profile.bookmarks.iter().any(|b| b.url == url)
                    {
                        shell.roaming.profile.bookmarks.push(BookmarkEntry {
                            id: node_id.clone(),
                            title: display_title,
                            url,
                        });
                        let _ = shell.roaming.save_profile();
                    }
                    let out = serde_json::json!({
                        "ok": true,
                        "id": node_id,
                        "bookmarks": shell.roaming.profile.bookmarks
                    });
                    HttpResponse::json("200 OK", &out)
                }
                Err(e) => HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "ok": false, "error": e.to_string() }),
                ),
            }
        }
        "/api/bookmarks/delete" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let store_url = shell
                .bookmarks_store
                .get_node(id)
                .and_then(|n| n.url.clone());
            let prof_url = shell
                .roaming
                .profile
                .bookmarks
                .iter()
                .find(|b| b.id == id)
                .map(|b| b.url.clone());
            let now = unix_now();
            if shell.bookmarks_store.soft_delete(id, now).is_ok() {
                let _ = shell.save_bookmarks_store();
            } else if let Some(ref u) = prof_url {
                let matching_ids: Vec<String> = shell
                    .bookmarks_store
                    .search(u)
                    .into_iter()
                    .filter(|n| n.url.as_deref() == Some(u.as_str()))
                    .map(|n| n.id.clone())
                    .collect();
                if !matching_ids.is_empty() {
                    for nid in matching_ids {
                        let _ = shell.bookmarks_store.soft_delete(&nid, now);
                    }
                    let _ = shell.save_bookmarks_store();
                }
            }
            shell.roaming.profile.bookmarks.retain(|b| {
                b.id != id && store_url.as_deref() != Some(b.url.as_str())
            });
            let _ = shell.roaming.save_profile();
            let out = serde_json::json!({
                "ok": true,
                "bookmarks": shell.roaming.profile.bookmarks
            });
            HttpResponse::json("200 OK", &out)
        }
        "/api/bookmarks/import-file" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let filename = body
                .get("filename")
                .and_then(|v| v.as_str())
                .unwrap_or("bookmarks.html");
            let content = body
                .get("content")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if content.trim().is_empty() {
                return HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "error": "Bookmark file content is empty." }),
                );
            }
            let parsed = browser_import::parse_exported_bookmarks_file(filename, content);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let mut existing_bms: HashSet<String> = shell
                .roaming
                .profile
                .bookmarks
                .iter()
                .map(|b| b.url.clone())
                .collect();
            let ts = unix_now();
            let mut imported_count = 0usize;
            let mut skipped_duplicates = 0usize;
            for (i, bm) in parsed.into_iter().enumerate() {
                if shell.roaming.profile.bookmarks.len() >= 2000 {
                    break;
                }
                if parse_http_url_authority(&bm.url).is_err() {
                    continue;
                }
                if existing_bms.insert(bm.url.clone()) {
                    shell.roaming.profile.bookmarks.push(BookmarkEntry {
                        id: format!("bm-file-{}-{}", ts, i),
                        title: bm.title,
                        url: bm.url,
                    });
                    imported_count += 1;
                } else {
                    skipped_duplicates += 1;
                }
            }
            let _ = shell.roaming.save_profile();
            let out = serde_json::json!({
                "ok": true,
                "imported_count": imported_count,
                "skipped_duplicates": skipped_duplicates,
                "total_count": shell.roaming.profile.bookmarks.len(),
                "bookmarks": shell.roaming.profile.bookmarks
            });
            HttpResponse::json("200 OK", &out)
        }
        "/api/bookmarks/export-html" => {
            if req.method != "GET" {
                return HttpResponse::text("405 Method Not Allowed", "Method Not Allowed");
            }
            let pairs: Vec<(String, String)> = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell
                    .roaming
                    .profile
                    .bookmarks
                    .iter()
                    .map(|b| (b.title.clone(), b.url.clone()))
                    .collect()
            };
            let html = browser_import::format_netscape_bookmarks_html(&pairs);
            HttpResponse::new("200 OK", "text/html; charset=utf-8", html.into_bytes())
                .with_header(
                    "Content-Disposition",
                    "attachment; filename=\"singularity-bookmarks.html\"",
                )
        }
        "/api/history/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let body = serde_json::to_vec(&shell.roaming.profile.history).unwrap_or_default();
            HttpResponse::new("200 OK", "application/json; charset=utf-8", body)
        }
        "/api/history/clear" => {
            if let Err(r) = require_post() {
                return r;
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.roaming.profile.history.clear();
            let _ = shell.roaming.save_profile();
            HttpResponse::json_bytes("200 OK", b"{\"ok\":true}")
        }
        "/api/tokens/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            #[derive(Serialize)]
            struct TokenSummaryDto {
                id: String,
                provider: String,
                domain: String,
                token_name: String,
                masked_preview: String,
                http_only: bool,
                secure: bool,
                updated_unix: u64,
                kind: String,
            }
            let items: Vec<TokenSummaryDto> = shell
                .roaming
                .tokens
                .sessions
                .iter()
                .map(|t| TokenSummaryDto {
                    id: t.id.clone(),
                    provider: t.provider.clone(),
                    domain: t.domain.clone(),
                    token_name: t.token_name.clone(),
                    masked_preview: t.masked_preview(),
                    http_only: t.http_only,
                    secure: t.secure,
                    updated_unix: t.updated_unix,
                    kind: t.kind.clone(),
                })
                .collect();
            let out = serde_json::json!({
                "roaming_tokens_file": shell.roaming.tokens_file_path().to_string_lossy(),
                "cipher": if cfg!(target_os = "windows") {
                    "XChaCha20-Poly1305 AEAD + Windows DPAPI (CryptProtectData)"
                } else {
                    "XChaCha20-Poly1305 AEAD (OS Keyring / User-Bound Master Key)"
                },
                "items": items
            });
            HttpResponse::json("200 OK", &out)
        }
        "/api/tokens/add_manual" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let provider = body
                .get("provider")
                .and_then(|v| v.as_str())
                .unwrap_or("OAuth")
                .trim()
                .to_string();
            let domain = body
                .get("domain")
                .and_then(|v| v.as_str())
                .unwrap_or("local.token")
                .trim()
                .to_string();
            let name = body
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("access_token")
                .trim()
                .to_string();
            let secret = body
                .get("secret")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if secret.trim().is_empty() {
                return HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "error": "Token value cannot be empty." }),
                );
            }
            let same_site = body
                .get("same_site")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| matches!(s.as_str(), "strict" | "lax" | "none"))
                .or_else(|| Some("lax".to_string()));
            let host_only = body
                .get("host_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let rec = EncryptedAuthTokenRecord {
                id: format!("{}::{}::{}", provider, domain, name),
                provider,
                domain,
                path: "/".to_string(),
                token_name: name,
                secret_value: secret,
                http_only: true,
                secure: true,
                same_site,
                host_only,
                expires_unix: None,
                updated_unix: unix_now(),
                kind: "oauth_token".to_string(),
            };
            match shell.roaming.upsert_token(rec) {
                Ok(_) => HttpResponse::json_bytes("200 OK", b"{\"ok\":true}"),
                Err(e) => HttpResponse::json("500 Internal Server Error", &serde_json::json!({ "error": e })),
            }
        }
        "/api/tokens/delete" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let target = body.get("target").and_then(|v| v.as_str()).unwrap_or("");
            match shell.roaming.remove_tokens_by_provider_or_id(target) {
                Ok(removed) => {
                    HttpResponse::json("200 OK", &serde_json::json!({ "ok": true, "removed": removed }))
                }
                Err(e) => HttpResponse::json(
                    "500 Internal Server Error",
                    &serde_json::json!({ "ok": false, "error": e }),
                ),
            }
        }
        "/api/tokens/clear_all" => {
            if let Err(r) = require_post() {
                return r;
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.roaming.clear_all_tokens() {
                Ok(()) => HttpResponse::json_bytes("200 OK", b"{\"ok\":true}"),
                Err(e) => HttpResponse::json(
                    "500 Internal Server Error",
                    &serde_json::json!({ "ok": false, "error": e }),
                ),
            }
        }
        "/api/settings/categories" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            #[derive(Serialize)]
            struct CatDto {
                slug: String,
                name: String,
                count: usize,
            }
            let cats: Vec<CatDto> = shell
                .core
                .settings
                .category_counts()
                .into_iter()
                .map(|(c, count)| CatDto {
                    slug: c.slug().to_string(),
                    name: c.display_name().to_string(),
                    count,
                })
                .collect();
            let body = serde_json::to_vec(&cats).unwrap_or_default();
            HttpResponse::new("200 OK", "application/json; charset=utf-8", body)
        }
        "/api/settings/query" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let cat_slug = params.get("cat").map(|s| s.as_str()).unwrap_or("");
            let q = params.get("q").map(|s| s.as_str()).unwrap_or("");
            let scroll: usize = params
                .get("scroll")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let height: usize = params
                .get("height")
                .and_then(|s| s.parse().ok())
                .unwrap_or(800);
            let row_h: usize = params
                .get("row_h")
                .and_then(|s| s.parse().ok())
                .unwrap_or(56);

            let cat_filter = SettingCategory::ALL
                .into_iter()
                .find(|c| c.slug() == cat_slug);

            let vp = shell
                .core
                .settings
                .query_virtualized(cat_filter, q, scroll, height, row_h);

            #[derive(Serialize)]
            struct RowDto {
                id: usize,
                key: String,
                title: String,
                description: String,
                val_type: String,
                val_raw: String,
                is_modified: bool,
            }
            #[derive(Serialize)]
            struct VpDto {
                total_matching: usize,
                top_spacer_px: usize,
                bottom_spacer_px: usize,
                rows: Vec<RowDto>,
            }

            let rows = vp
                .visible_slice
                .into_iter()
                .map(|e| {
                    let (vt, vr) = match &e.current_value {
                        SettingValue::Bool(b) => ("Bool", b.to_string()),
                        SettingValue::Int(i) => ("Int", i.to_string()),
                        SettingValue::Float(f) => ("Float", format!("{:.2}", f)),
                        SettingValue::Text(s) => ("Text", s.clone()),
                        SettingValue::ColorHex(c) => ("ColorHex", c.clone()),
                    };
                    RowDto {
                        id: e.id,
                        key: e.key.clone(),
                        title: e.title.clone(),
                        description: e.description.clone(),
                        val_type: vt.into(),
                        val_raw: vr,
                        is_modified: e.is_modified(),
                    }
                })
                .collect();

            let out = VpDto {
                total_matching: vp.total_matching_items,
                top_spacer_px: vp.top_spacer_height_px,
                bottom_spacer_px: vp.bottom_spacer_height_px,
                rows,
            };
            let body = serde_json::to_vec(&out).unwrap_or_default();
            HttpResponse::new("200 OK", "application/json; charset=utf-8", body)
        }
        "/api/settings/set" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let vtype = body.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let val = body
                .get("val")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            let parsed_val = match vtype {
                "Bool" => match val.as_str() {
                    "true" => Some(SettingValue::Bool(true)),
                    "false" => Some(SettingValue::Bool(false)),
                    _ => None,
                },
                "Int" => val.parse::<i64>().ok().map(SettingValue::Int),
                "Float" => val
                    .parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite())
                    .map(SettingValue::Float),
                "ColorHex" => Some(SettingValue::ColorHex(val)),
                _ => Some(SettingValue::Text(val)),
            };
            let Some(sv) = parsed_val else {
                return HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "ok": false, "error": "Invalid setting value." }),
                );
            };
            match shell.core.settings.set(key, sv) {
                Ok(_) => {
                    shell.sync_runtime_from_settings();
                    if let Ok(toml_str) = shell.core.settings.export_toml(true) {
                        let _ = shell.roaming.save_settings_toml(&toml_str);
                    }
                    HttpResponse::json_bytes("200 OK", b"{\"ok\":true}")
                }
                Err(e) => HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "ok": false, "error": e.to_string() }),
                ),
            }
        }
        "/api/settings/reset_all" => {
            if let Err(r) = require_post() {
                return r;
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let count = shell.core.settings.reset_all_to_defaults();
            shell.sync_runtime_from_settings();
            if let Ok(toml_str) = shell.core.settings.export_toml(true) {
                let _ = shell.roaming.save_settings_toml(&toml_str);
            }
            HttpResponse::json(
                "200 OK",
                &serde_json::json!({ "ok": true, "reset_count": count }),
            )
        }
        "/api/settings/export_toml" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let toml_str = shell
                .core
                .settings
                .export_toml(false)
                .unwrap_or_else(|e| e.to_string());
            HttpResponse::text("200 OK", &toml_str)
        }
        "/api/mullvad/status" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let route = shell.core.mullvad_vpn.active_route();
            let entry_label = format!(
                "{} ({})",
                route.entry_relay.country_code.to_uppercase(),
                route.entry_relay.hostname
            );
            let exit_label = format!(
                "{} ({})",
                route.exit_relay.country_code.to_uppercase(),
                route.exit_relay.hostname
            );
            let ks = shell.core.mullvad_vpn.kill_switch();
            let assign = shell.core.mullvad_vpn.device_assignment();
            let body = serde_json::json!({
                "authenticated": shell.core.mullvad_vpn.is_authenticated(),
                "connected": shell.core.mullvad_vpn.is_tunnel_connected(),
                "real_tunnel": shell.core.mullvad_vpn.is_real_os_tunnel_active(),
                "masked_account": shell.core.mullvad_vpn.masked_account().unwrap_or_else(|| "Not configured".into()),
                "pubkey": shell.core.mullvad_vpn.local_public_key_base64(),
                "ipv4": assign.map(|a| a.ipv4_address.as_str()).unwrap_or("Direct (Singularity Shield)"),
                "dns": assign.map(|a| a.in_tunnel_dns_v4.as_str()).unwrap_or("DoH / Local Anti-Tracking"),
                "route_badge": route.toolbar_badge_label(),
                "entry_hostname": route.entry_relay.hostname,
                "exit_hostname": route.exit_relay.hostname,
                "multihop": route.multihop_enabled,
                "entry_label": entry_label,
                "exit_label": exit_label,
                "strict_killswitch": ks.is_strict_enabled(),
                "emergency_lockdown": ks.is_emergency_lockdown(),
                "relays": shell.core.mullvad_vpn.available_relays(),
            });
            HttpResponse::json("200 OK", &body)
        }
        "/api/mullvad/auth" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let acc = body
                .get("account")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let remember = body
                .get("remember")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            match shell.core.mullvad_vpn.authenticate_16_digit_account(&acc) {
                Ok(_) => {
                    let _ = shell.core.mullvad_vpn.connect_tunnel(true, true);
                    if remember {
                        shell.roaming.tokens.saved_mullvad_account = Some(acc);
                        shell.roaming.profile.mullvad_auto_connect = true;
                    } else {
                        shell.roaming.tokens.saved_mullvad_account = None;
                        shell.roaming.profile.mullvad_auto_connect = false;
                    }
                    let _ = shell.roaming.save_tokens();
                    let _ = shell.roaming.save_profile();
                    HttpResponse::json(
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "real_tunnel": shell.core.mullvad_vpn.is_real_os_tunnel_active()
                        }),
                    )
                }
                Err(e) => HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "error": e.to_string() }),
                ),
            }
        }
        "/api/mullvad/disconnect" => {
            if let Err(r) = require_post() {
                return r;
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.mullvad_vpn.disconnect_and_engage_killswitch();
            shell.roaming.profile.mullvad_auto_connect = false;
            let _ = shell.roaming.save_profile();
            HttpResponse::json_bytes("200 OK", b"{\"ok\":true}")
        }
        "/api/mullvad/logout" => {
            if let Err(r) = require_post() {
                return r;
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.mullvad_vpn.logout();
            shell.core.mullvad_vpn.kill_switch().set_strict_enabled(false);
            shell.core.mullvad_vpn.kill_switch().set_block_lan_rfc1918(false);
            shell.roaming.tokens.saved_mullvad_account = None;
            shell.roaming.profile.mullvad_auto_connect = false;
            shell.roaming.profile.strict_mullvad_killswitch = false;
            let _ = shell.roaming.save_tokens();
            let _ = shell.roaming.save_profile();
            HttpResponse::json_bytes("200 OK", b"{\"ok\":true}")
        }
        "/api/mullvad/switch" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let entry = body
                .get("entry")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let exit = body
                .get("exit")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let multihop = body
                .get("multihop")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if shell
                .core
                .mullvad_vpn
                .switch_relay_route(&entry, &exit, multihop)
                .is_ok()
            {
                shell.roaming.profile.mullvad_entry_relay = entry;
                shell.roaming.profile.mullvad_exit_relay = exit;
                shell.roaming.profile.mullvad_multihop = multihop;
                let _ = shell.roaming.save_profile();
            }
            HttpResponse::json_bytes("200 OK", b"{\"ok\":true}")
        }
        "/api/mullvad/set_strict_ks" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let strict = body
                .get("strict")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            shell.core.mullvad_vpn.kill_switch().set_strict_enabled(strict);
            shell.core.mullvad_vpn.kill_switch().set_block_lan_rfc1918(strict);
            shell.roaming.profile.strict_mullvad_killswitch = strict;
            let _ = shell.roaming.save_profile();
            HttpResponse::json_bytes("200 OK", b"{\"ok\":true}")
        }
        "/api/mullvad/toggle_killswitch" => {
            if let Err(r) = require_post() {
                return r;
            }
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let ks = shell.core.mullvad_vpn.kill_switch();
            let next = !ks.is_emergency_lockdown();
            ks.set_emergency_lockdown(next);
            HttpResponse::json("200 OK", &serde_json::json!({ "lockdown": next }))
        }
        "/api/mullvad/test_packet" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let sample_http3 =
                b"GET / HTTP/3\r\nHost: am.i.mullvad.net\r\nUser-Agent: Singularity/1.0\r\n\r\n";
            match shell
                .core
                .mullvad_vpn
                .transmit_browser_packet("am.i.mullvad.net", sample_http3)
            {
                Ok(wg_pkt) => {
                    let hex_preview: String = wg_pkt
                        .iter()
                        .take(96)
                        .map(|b| format!("{:02x}", b))
                        .collect::<Vec<_>>()
                        .join(" ");
                    let msg = format!(
                        "WireGuard Type-4 frame encrypted in Rust (local cryptographic simulation — no OS TUN tunnel active)\n\
                         • HTTP/3 payload     : {} bytes\n\
                         • DAITA padded block : 1360 bytes\n\
                         • WireGuard frame    : {} bytes (16B header + 1360B ciphertext + 16B Poly1305 tag)\n\
                         • Preview (96 bytes) : {} ...",
                        sample_http3.len(),
                        wg_pkt.len(),
                        hex_preview
                    );
                    HttpResponse::text("200 OK", &msg)
                }
                Err(e) => HttpResponse::text("200 OK", &e),
            }
        }
        "/api/vault/status" => {
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            enforce_vault_auto_lock_and_sync(&mut shell, cfg);
            let count = shell.vault.credentials().map(|c| c.len()).unwrap_or(0);
            let out = serde_json::json!({
                "has_file": shell.roaming.has_encrypted_vault_on_disk(),
                "vault_path": shell.roaming.vault_file_path().to_string_lossy(),
                "locked": shell.vault.is_locked(),
                "count": count
            });
            HttpResponse::json("200 OK", &out)
        }
        "/api/vault/unlock" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let _vault_op = cfg.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner());

            if let Some(retry_secs) = cfg
                .vault_rate_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_locked()
            {
                return HttpResponse::json(
                    "429 Too Many Requests",
                    &serde_json::json!({
                        "error": format!(
                            "Too many failed unlock attempts. Please wait {} seconds.",
                            retry_secs
                        ),
                        "retry_after_secs": retry_secs
                    }),
                )
                .with_header("Retry-After", retry_secs.to_string());
            }

            let master = Zeroizing::new(
                body.get("master")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );

            // Snapshot vault path & KDF config under a short lock, then drop `shell_mutex`
            // before disk I/O and Argon2id key derivation so the UI loop never freezes.
            let (has_file, vault_path, kdf_cfg) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_vault_auto_lock_and_sync(&mut shell, cfg);
                (
                    shell.roaming.has_encrypted_vault_on_disk(),
                    shell.roaming.vault_file_path(),
                    extract_vault_kdf_config(&shell),
                )
            };

            if has_file {
                if master.chars().count() < 4 {
                    return HttpResponse::json(
                        "400 Bad Request",
                        &serde_json::json!({
                            "error": "Master password must be at least 4 characters long."
                        }),
                    );
                }

                let env_str = match std::fs::read_to_string(&vault_path) {
                    Ok(s) => s,
                    Err(e) => {
                        return HttpResponse::json(
                            "500 Internal Server Error",
                            &serde_json::json!({
                                "error": format!("Impossible de lire le coffre-fort: {}", e)
                            }),
                        );
                    }
                };

                match EncryptedSingularityVaultEnvelope::unseal(&env_str, master.as_bytes()) {
                    Ok(payload) => {
                        let count = payload.credentials.len() + payload.passkeys.len();
                        let mut candidate = SingularityVault::new_locked(kdf_cfg);
                        if payload.passkeys.is_empty() {
                            candidate.reset_unlocked_empty();
                            for cred in payload.credentials {
                                let _ = candidate.add_credential(cred);
                            }
                        } else if candidate
                            .import_and_unlock_vault(&env_str, master.as_bytes())
                            .is_err()
                        {
                            return HttpResponse::json(
                                "500 Internal Server Error",
                                &serde_json::json!({
                                    "error": "Failed to load unlocked vault payload."
                                }),
                            );
                        }

                        cfg.vault_rate_limiter
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .record_success();

                        {
                            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                            shell.vault = candidate;
                            shell.sync_runtime_from_settings();
                            shell.set_verified_vault_master(master.as_bytes().to_vec());
                        }
                        if let Ok(mut cache) = cfg.vault_session_cache.lock() {
                            *cache = Some(VaultSessionCache {
                                master: Zeroizing::new(master.as_bytes().to_vec()),
                            });
                        }
                        bump_state_revision();
                        HttpResponse::json(
                            "200 OK",
                            &serde_json::json!({ "ok": true, "count": count }),
                        )
                    }
                    Err(_) => {
                        let wait_secs = cfg
                            .vault_rate_limiter
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .record_failure();
                        let mut resp = HttpResponse::json(
                            "401 Unauthorized",
                            &serde_json::json!({
                                "error": "Incorrect master password (AEAD authentication failed).",
                                "retry_after_secs": wait_secs
                            }),
                        );
                        if wait_secs > 0 {
                            resp = resp.with_header("Retry-After", wait_secs.to_string());
                        }
                        resp
                    }
                }
            } else {
                // Require at least 8 Unicode characters when creating a brand-new vault.
                if master.chars().count() < 8 {
                    return HttpResponse::json(
                        "400 Bad Request",
                        &serde_json::json!({
                            "error": "Master password must be at least 8 characters long."
                        }),
                    );
                }

                let empty_payload = VaultPlaintextPayload::default();
                let sealed = match EncryptedSingularityVaultEnvelope::seal(
                    &empty_payload,
                    master.as_bytes(),
                    kdf_cfg,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        return HttpResponse::json(
                            "500 Internal Server Error",
                            &serde_json::json!({ "error": e.to_string() }),
                        );
                    }
                };

                let write_res = {
                    let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    if shell.roaming.has_encrypted_vault_on_disk() {
                        Err("Vault already exists on disk; please unlock it.".to_string())
                    } else {
                        match shell.roaming.write_vault_envelope_to_disk(&sealed) {
                            Ok(()) => {
                                shell.vault.reset_unlocked_empty();
                                shell.sync_runtime_from_settings();
                                shell.set_verified_vault_master(master.as_bytes().to_vec());
                                Ok(())
                            }
                            Err(e) => {
                                shell.lock_vault();
                                Err(e)
                            }
                        }
                    }
                };

                match write_res {
                    Ok(()) => {
                        cfg.vault_rate_limiter
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .record_success();
                        if let Ok(mut cache) = cfg.vault_session_cache.lock() {
                            *cache = Some(VaultSessionCache {
                                master: Zeroizing::new(master.as_bytes().to_vec()),
                            });
                        }
                        bump_state_revision();
                        HttpResponse::json_bytes("200 OK", b"{\"ok\":true,\"created\":true}")
                    }
                    Err(e) => {
                        cfg.clear_vault_session_cache();
                        HttpResponse::json(
                            "500 Internal Server Error",
                            &serde_json::json!({ "error": e }),
                        )
                    }
                }
            }
        }
        "/api/vault/lock" => {
            if let Err(r) = require_post() {
                return r;
            }
            let _vault_op = cfg.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner());
            {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.lock_vault();
            }
            cfg.clear_vault_session_cache();
            bump_state_revision();
            HttpResponse::json_bytes("200 OK", b"{\"ok\":true}")
        }
        "/api/vault/list" => {
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            enforce_vault_auto_lock_and_sync(&mut shell, cfg);
            let now_sec = unix_now();

            let Ok(creds) = shell.vault.credentials() else {
                return HttpResponse::json_bytes("200 OK", b"[]");
            };

            let items: Vec<serde_json::Value> = creds
                .iter()
                .map(|c| {
                    let totp_res = c
                        .totp_secret_base32
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .and_then(|sec| {
                            generate_totp_code(
                                sec,
                                now_sec,
                                c.totp_period_sec,
                                c.totp_digits,
                                c.totp_algorithm,
                            )
                            .ok()
                        });
                    let (totp_code, totp_rem) = match totp_res {
                        Some((code, rem)) => (Some(code), rem),
                        None => (None, c.totp_period_sec.max(1)),
                    };
                    serde_json::json!({
                        "id": c.id,
                        "origin": c.origin_url,
                        "username": c.username,
                        "totp_code": totp_code,
                        "totp_rem": totp_rem,
                    })
                })
                .collect();

            let body = serde_json::to_vec(&items).unwrap_or_else(|_| b"[]".to_vec());
            HttpResponse::new("200 OK", "application/json; charset=utf-8", body)
        }
        "/api/vault/secret" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            enforce_vault_auto_lock_and_sync(&mut shell, cfg);
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let found_secret = shell.vault.credentials().ok().and_then(|creds| {
                creds
                    .iter()
                    .find(|c| c.id == id)
                    .map(|c| Zeroizing::new(c.password_secret.clone()))
            });
            if let Some(secret) = found_secret {
                shell.touch_vault_activity();
                #[derive(Serialize)]
                struct VaultSecretResp<'a> {
                    ok: bool,
                    secret: &'a str,
                }
                let json_bytes = serde_json::to_vec(&VaultSecretResp {
                    ok: true,
                    secret: secret.as_str(),
                })
                .unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
                return HttpResponse::new("200 OK", "application/json; charset=utf-8", json_bytes);
            }
            HttpResponse::json_bytes("200 OK", b"{\"ok\":false}")
        }
        "/api/vault/add" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let _vault_op = cfg.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner());

            let origin = body
                .get("origin")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let user = body
                .get("user")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let pass = Zeroizing::new(
                body.get("pass")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let totp = body
                .get("totp")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);

            if origin.is_empty() || pass.is_empty() {
                return HttpResponse::json(
                    "400 Bad Request",
                    &serde_json::json!({ "error": "Site and password are required." }),
                );
            }

            let id = generate_unique_cred_id();
            let (creds_snapshot, passkeys_snapshot, kdf_cfg) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_vault_auto_lock_and_sync(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return HttpResponse::json(
                        "401 Unauthorized",
                        &serde_json::json!({ "error": "Vault is locked." }),
                    );
                }
                if let Err(e) = shell.vault.add_credential(VaultCredentialEntry {
                    id: id.clone(),
                    origin_url: origin,
                    username: user,
                    password_secret: (*pass).clone(),
                    totp_secret_base32: totp,
                    totp_algorithm: TotpAlgorithm::Sha1,
                    totp_digits: 6,
                    totp_period_sec: 30,
                    notes: String::new(),
                }) {
                    return HttpResponse::json(
                        "400 Bad Request",
                        &serde_json::json!({ "error": e }),
                    );
                }
                shell.touch_vault_activity();
                let creds = shell
                    .vault
                    .credentials()
                    .map(|c| c.to_vec())
                    .unwrap_or_default();
                let passkeys = shell
                    .vault
                    .passkeys()
                    .map(|p| p.to_vec())
                    .unwrap_or_default();
                let kdf = extract_vault_kdf_config(&shell);
                (creds, passkeys, kdf)
            };

            // Run Argon2id sealing outside `shell_mutex` whenever cached session key is available.
            let cached_master = cfg
                .vault_session_cache
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|c| Zeroizing::new(c.master.as_slice().to_vec())));

            let persist_res: Result<(), String> = if let Some(master) = cached_master {
                let payload = VaultPlaintextPayload {
                    credentials: creds_snapshot,
                    passkeys: passkeys_snapshot,
                };
                match EncryptedSingularityVaultEnvelope::seal(&payload, master.as_slice(), kdf_cfg)
                {
                    Ok(sealed) => {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        if shell.vault.is_locked() {
                            Err("Vault was locked before save completed.".to_string())
                        } else {
                            shell
                                .roaming
                                .write_vault_envelope_to_disk(&sealed)
                                .map(|()| shell.touch_vault_activity())
                        }
                    }
                    Err(e) => Err(e.to_string()),
                }
            } else {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.persist_unlocked_vault_to_disk()
            };

            if let Err(e) = persist_res {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let _ = shell.vault.remove_credential(&id);
                return HttpResponse::json(
                    "500 Internal Server Error",
                    &serde_json::json!({ "error": format!("Failed to save vault to disk: {}", e) }),
                );
            }
            HttpResponse::json_bytes("200 OK", b"{\"ok\":true}")
        }
        "/api/vault/delete" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let _vault_op = cfg.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner());
            let id = body
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            let (removed_entry, creds_snapshot, passkeys_snapshot, kdf_cfg) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_vault_auto_lock_and_sync(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return HttpResponse::json(
                        "401 Unauthorized",
                        &serde_json::json!({ "error": "Vault is locked." }),
                    );
                }
                let removed = shell
                    .vault
                    .credentials()
                    .ok()
                    .and_then(|creds| creds.iter().find(|c| c.id == id).cloned());
                let _ = shell.vault.remove_credential(&id);
                shell.touch_vault_activity();
                let creds = shell
                    .vault
                    .credentials()
                    .map(|c| c.to_vec())
                    .unwrap_or_default();
                let passkeys = shell
                    .vault
                    .passkeys()
                    .map(|p| p.to_vec())
                    .unwrap_or_default();
                let kdf = extract_vault_kdf_config(&shell);
                (removed, creds, passkeys, kdf)
            };

            // Seal outside `shell_mutex` and restore the deleted entry in memory on any error.
            let cached_master = cfg
                .vault_session_cache
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|c| Zeroizing::new(c.master.as_slice().to_vec())));

            let persist_res: Result<(), String> = if let Some(master) = cached_master {
                let payload = VaultPlaintextPayload {
                    credentials: creds_snapshot,
                    passkeys: passkeys_snapshot,
                };
                match EncryptedSingularityVaultEnvelope::seal(&payload, master.as_slice(), kdf_cfg)
                {
                    Ok(sealed) => {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        if shell.vault.is_locked() {
                            Err("Vault was locked before save completed.".to_string())
                        } else {
                            shell
                                .roaming
                                .write_vault_envelope_to_disk(&sealed)
                                .map(|()| shell.touch_vault_activity())
                        }
                    }
                    Err(e) => Err(e.to_string()),
                }
            } else {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.persist_unlocked_vault_to_disk()
            };

            if let Err(e) = persist_res {
                if let Some(entry) = removed_entry {
                    let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = shell.vault.add_credential(entry);
                }
                return HttpResponse::json(
                    "500 Internal Server Error",
                    &serde_json::json!({ "error": format!("Failed to save vault to disk: {}", e) }),
                );
            }
            HttpResponse::json_bytes("200 OK", b"{\"ok\":true}")
        }
        "/api/vault/audit" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let pw = Zeroizing::new(
                body.get("pw")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let (breached, entropy) = shell.vault.audit_password_security(&pw);
            HttpResponse::json(
                "200 OK",
                &serde_json::json!({ "breached": breached, "entropy": entropy }),
            )
        }
        "/api/vault/export" => {
            if let Err(r) = require_post() {
                return r;
            }
            let _vault_op = cfg.vault_op_lock.lock().unwrap_or_else(|e| e.into_inner());
            let (creds_snapshot, passkeys_snapshot, kdf_cfg) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                enforce_vault_auto_lock_and_sync(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return HttpResponse::text("400 Bad Request", "Vault is locked");
                }
                shell.touch_vault_activity();
                let creds = shell
                    .vault
                    .credentials()
                    .map(|c| c.to_vec())
                    .unwrap_or_default();
                let passkeys = shell
                    .vault
                    .passkeys()
                    .map(|p| p.to_vec())
                    .unwrap_or_default();
                let kdf = extract_vault_kdf_config(&shell);
                (creds, passkeys, kdf)
            };

            let cached_master = cfg
                .vault_session_cache
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|c| Zeroizing::new(c.master.as_slice().to_vec())));

            let export_res = if let Some(master) = cached_master {
                let payload = VaultPlaintextPayload {
                    credentials: creds_snapshot,
                    passkeys: passkeys_snapshot,
                };
                EncryptedSingularityVaultEnvelope::seal(&payload, master.as_slice(), kdf_cfg)
                    .map(Zeroizing::new)
                    .map_err(|e| e.to_string())
            } else {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.export_verified_vault().map(Zeroizing::new)
            };

            match export_res {
                Ok(exported) => HttpResponse::new(
                    "200 OK",
                    "text/plain; charset=utf-8",
                    exported.as_bytes().to_vec(),
                ),
                Err(e) => HttpResponse::text("400 Bad Request", &e),
            }
        }
        "/api/clipboard/clear" => {
            if let Err(r) = require_post() {
                return r;
            }
            let cleared = clear_system_clipboard();
            HttpResponse::json("200 OK", &serde_json::json!({ "ok": cleared }))
        }
        "/api/preconnect" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let Ok(scrubbed_url) = check_navigation_policy(url, shell_mutex) else {
                return HttpResponse::json(
                    "403 Forbidden",
                    &serde_json::json!({
                        "ok": false,
                        "error": "Preconnect blocked by navigation security policy."
                    }),
                );
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let _ = shell.core.preconnect_pool.evaluate_link_intent(
                &scrubbed_url,
                HoverIntentSignal::MouseOver {
                    dwell_ms: 80,
                    velocity_px_per_sec: 50.0,
                },
            );
            HttpResponse::json_bytes("200 OK", b"{\"ok\":true}")
        }
        "/api/open_isolated_window" => {
            let body = match require_post() {
                Ok(b) => b,
                Err(r) => return r,
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            match check_navigation_policy(url, shell_mutex) {
                Ok(scrubbed_url) => {
                    if !is_safe_launch_url(&scrubbed_url) {
                        return HttpResponse::json(
                            "400 Bad Request",
                            &serde_json::json!({
                                "ok": false,
                                "error": "Refused unsafe isolated window URL."
                            }),
                        );
                    }
                    launch_native_chromium_window(&scrubbed_url);
                    HttpResponse::json_bytes("200 OK", b"{\"ok\":true}")
                }
                Err(reason) => HttpResponse::json(
                    "403 Forbidden",
                    &serde_json::json!({ "ok": false, "error": reason }),
                ),
            }
        }
        "/api/navigate_check" => {
            let raw_url = params.get("url").cloned().unwrap_or_default();
            let scrubbed_url = UBlockNetworkEngine::scrub_tracking_query_params(&raw_url);
            match check_navigation_policy(&raw_url, shell_mutex) {
                Ok(allowed_url) => HttpResponse::json(
                    "200 OK",
                    &serde_json::json!({
                        "allowed": true,
                        "scrubbed_url": allowed_url,
                    }),
                ),
                Err(reason) => HttpResponse::json(
                    "200 OK",
                    &serde_json::json!({
                        "allowed": false,
                        "reason": reason,
                        "scrubbed_url": scrubbed_url,
                    }),
                ),
            }
        }
        "/api/updater/check" => match crate::updater::check_for_updates() {
            Ok(info) => {
                let body = serde_json::to_vec(&info).unwrap_or_default();
                HttpResponse::new("200 OK", "application/json; charset=utf-8", body)
            }
            Err(err) => HttpResponse::json(
                "200 OK",
                &serde_json::json!({ "error": err, "current_version": env!("CARGO_PKG_VERSION") }),
            ),
        },
        "/api/updater/progress" => {
            let snap = crate::updater::get_update_progress();
            let body = serde_json::to_vec(&snap).unwrap_or_default();
            HttpResponse::new("200 OK", "application/json; charset=utf-8", body)
        }
        "/api/updater/run" => {
            if let Err(r) = require_post() {
                return r;
            }
            let snap = crate::updater::start_self_update_async();
            HttpResponse::json(
                "200 OK",
                &serde_json::json!({
                    "status": "started",
                    "progress": snap
                }),
            )
        }
        _ => crate::api_v3::try_handle_v3_route_with_config(req, &params, shell_mutex, Some(cfg))
            .unwrap_or_else(|| HttpResponse::text("404 Not Found", "Not Found")),
    }
}

fn handle_web_proxy(
    req: &ParsedHttpRequest,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> HttpResponse {
    const PROXY_SANDBOX_CSP: &str =
        "sandbox allow-scripts allow-forms allow-popups; base-uri https: http:;";
    const PROXY_NON_HTML_CSP: &str =
        "default-src 'none'; img-src 'self'; style-src 'none'; script-src 'none'; sandbox";

    let params = parse_query_params(&req.query);
    let raw_url = params
        .get("url")
        .cloned()
        .unwrap_or_else(|| "https://example.com".into());
    let scrubbed_url =
        strip_trailing_dot_from_url_host(&UBlockNetworkEngine::scrub_tracking_query_params(&raw_url));

    let (host, port) = match parse_http_url_authority(&scrubbed_url) {
        Ok(hp) => hp,
        Err(reason) => {
            let blocked_html = render_proxy_error_page(&scrubbed_url, "INVALID URL", reason);
            return HttpResponse::new("200 OK", "text/html; charset=utf-8", blocked_html.into_bytes())
                .with_header("Content-Security-Policy", PROXY_SANDBOX_CSP);
        }
    };

    // Clone the lock-free Arc<AtomicSocketKillSwitch> and DROP `shell_mutex` before running
    // blocking DNS so slow DNS never stalls the main UI event loop!
    let kill_switch = {
        let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
        shell.core.mullvad_vpn.kill_switch().clone()
    };
    let initial_ips = match kill_switch.authorize_outbound_host_and_dns(&host, port) {
        Ok(ips) => ips,
        Err(ks_err) => {
            let blocked_html = render_proxy_error_page(
                &scrubbed_url,
                "SSRF / NETWORK KILL-SWITCH ACTIVE",
                &ks_err.to_string(),
            );
            return HttpResponse::new(
                "200 OK",
                "text/html; charset=utf-8",
                blocked_html.into_bytes(),
            )
            .with_header("Content-Security-Policy", PROXY_SANDBOX_CSP);
        }
    };

    {
        let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
        let decision = shell.core.adblocker.evaluate_request(
            &scrubbed_url,
            &host,
            &host,
            NetworkResourceType::MainFrameDocument,
        );
        if let FilterDecision::BlockedByDomainRule(rule)
        | FilterDecision::BlockedByPatternRule(rule) = decision
        {
            let blocked_html = render_proxy_error_page(
                &scrubbed_url,
                "SINGULARITY SHIELD — TRACKER BLOCKED",
                &format!("Filter rule: {}", rule),
            );
            return HttpResponse::new(
                "200 OK",
                "text/html; charset=utf-8",
                blocked_html.into_bytes(),
            )
            .with_header("Content-Security-Policy", PROXY_SANDBOX_CSP);
        }
        // NOTE: Never mutate persistent browsing history on a `GET /api/web_proxy` request.
    }

    let (body_bytes, content_type, is_html) =
        fetch_and_rewrite_external_page(&scrubbed_url, initial_ips, shell_mutex);
    let csp = if is_html {
        PROXY_SANDBOX_CSP
    } else {
        PROXY_NON_HTML_CSP
    };
    HttpResponse::new("200 OK", content_type, body_bytes)
        .with_header("Content-Security-Policy", csp)
}

/// Strips trailing DNS root dots (e.g. `example.com.`) from the authority host of an HTTP(S) URL
/// so `curl` requests and `--resolve` pinning always target the exact same normalized hostname.
fn strip_trailing_dot_from_url_host(url: &str) -> String {
    let trimmed = url.trim();
    let Some(scheme_idx) = trimmed.find("://") else {
        return trimmed.to_string();
    };
    let scheme_prefix = &trimmed[..scheme_idx + 3];
    let after_scheme = &trimmed[scheme_idx + 3..];
    let auth_end = after_scheme
        .find(&['/', '?', '#'][..])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    let rest = &after_scheme[auth_end..];
    if authority.is_empty() || authority.starts_with('[') || authority.contains('@') {
        return trimmed.to_string();
    }
    let (host, port_part) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, Some(p)),
        _ => (authority, None),
    };
    let normalized_host = host.trim_end_matches('.');
    if normalized_host.len() == host.len() || normalized_host.is_empty() {
        return trimmed.to_string();
    }
    match port_part {
        Some(p) => format!("{}{}:{}{}", scheme_prefix, normalized_host, p, rest),
        None => format!("{}{}{}", scheme_prefix, normalized_host, rest),
    }
}

#[cfg(target_os = "windows")]
fn is_allowed_public_ip(ip: IpAddr) -> bool {
    !singularity_net_mullvad::killswitch::is_non_global_ip(ip)
        && crate::winhttp_client::is_public_routable_ip(ip)
}

/// Spawns `curl` on non-Windows platforms. On Windows, Singularity uses native `winhttp.dll`
/// (`crate::winhttp_client`) so ZERO `curl.exe` child processes are ever spawned at runtime.
#[cfg(not(target_os = "windows"))]
fn system_curl_command() -> Command {
    Command::new("curl")
}

/// Executes `curl` and streams `ChildStdout` with a strict byte ceiling (`max_total_bytes`).
/// Kills the child process immediately if the stream exceeds `max_total_bytes`, preventing OOM
/// from gzip bombs or unbounded chunked streams.
#[cfg(not(target_os = "windows"))]
fn run_curl_bounded(mut cmd: Command, max_total_bytes: usize) -> Option<Vec<u8>> {
    use std::process::Stdio;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let mut stdout = child.stdout.take()?;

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
            Err(_) => {
                drop(stdout);
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }

    drop(stdout);
    if exceeded {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }

    let status = child.wait().ok()?;
    if !status.success() || out.is_empty() {
        return None;
    }
    Some(out)
}

fn rewrite_duckduckgo_proxy_url(url: &str) -> String {
    let is_ddg_host = parse_http_url_authority(url)
        .ok()
        .map(|(h, _)| {
            let is_ddg = h == "duckduckgo.com" || h.ends_with(".duckduckgo.com");
            is_ddg && h != "html.duckduckgo.com"
        })
        .unwrap_or(false);
    let has_query_q = url
        .split_once('?')
        .map(|(_, q)| q.split('&').any(|kv| kv.starts_with("q=")))
        .unwrap_or(false);
    if is_ddg_host && has_query_q {
        let query_part = url.split_once('?').map(|(_, q)| q).unwrap_or("");
        format!("https://html.duckduckgo.com/html/?{}", query_part)
    } else {
        url.to_string()
    }
}

fn fetch_and_rewrite_external_page(
    url: &str,
    initial_ips: Vec<IpAddr>,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> (Vec<u8>, &'static str, bool) {
    let mut current_url = rewrite_duckduckgo_proxy_url(url);
    current_url = strip_trailing_dot_from_url_host(&current_url);

    let uniform_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    let mut pinned_ips = if current_url == url {
        Some(initial_ips)
    } else {
        None
    };

    for _hop in 0..=MAX_PROXY_REDIRECTS {
        current_url = strip_trailing_dot_from_url_host(&current_url);
        let (host, port) = match parse_http_url_authority(&current_url) {
            Ok(hp) => hp,
            Err(reason) => {
                let err_html = render_proxy_error_page(&current_url, "REDIRECT BLOCKED", reason);
                return (err_html.into_bytes(), "text/html; charset=utf-8", true);
            }
        };

        let resolved_ips = match pinned_ips.take() {
            Some(ips) if !ips.is_empty() => ips,
            _ => {
                // Drop `shell_mutex` BEFORE DNS resolution to avoid stalling the UI thread!
                let ks = {
                    let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    shell.core.mullvad_vpn.kill_switch().clone()
                };
                let ips = match ks.authorize_outbound_host_and_dns(&host, port) {
                    Ok(ips) => ips,
                    Err(e) => {
                        let err_html = render_proxy_error_page(
                            &current_url,
                            "SSRF / KILL-SWITCH REDIRECT BLOCKED",
                            &e.to_string(),
                        );
                        return (err_html.into_bytes(), "text/html; charset=utf-8", true);
                    }
                };
                let decision = {
                    let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    shell.core.adblocker.evaluate_request(
                        &current_url,
                        &host,
                        &host,
                        NetworkResourceType::MainFrameDocument,
                    )
                };
                if let FilterDecision::BlockedByDomainRule(rule)
                | FilterDecision::BlockedByPatternRule(rule) = decision
                {
                    let err_html = render_proxy_error_page(
                        &current_url,
                        "SINGULARITY SHIELD — TRACKER BLOCKED",
                        &format!("Filter rule: {}", rule),
                    );
                    return (err_html.into_bytes(), "text/html; charset=utf-8", true);
                }
                ips
            }
        };

        #[cfg(target_os = "windows")]
        let (status_code, location, raw_content_type, body_vec): (
            u16,
            Option<String>,
            Option<String>,
            Vec<u8>,
        ) = {
            let Ok(resp) = crate::winhttp_client::winhttp_get_no_redirect_pinned(
                &current_url,
                MAX_PROXY_BODY_BYTES,
                uniform_ua,
                10_000,
                resolved_ips.first().copied(),
                Some(is_allowed_public_ip),
            ) else {
                break;
            };
            (resp.status_code, resp.location, resp.content_type, resp.body)
        };

        #[cfg(not(target_os = "windows"))]
        let (status_code, location, raw_content_type, body_vec): (
            u16,
            Option<String>,
            Option<String>,
            Vec<u8>,
        ) = {
            let mut cmd = system_curl_command();
            cmd.args([
                "-sS",
                "-i",
                "-g",
                "--proto",
                "=http,https",
                "--proto-redir",
                "=http,https",
                "--max-filesize",
                &MAX_PROXY_BODY_BYTES.to_string(),
                "--connect-timeout",
                "6",
                "--max-time",
                "10",
                "-A",
                uniform_ua,
                "-H",
                "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "-H",
                "Accept-Language: en-US,en;q=0.9",
            ]);

            // Pin curl to the already-validated global IP to defeat TOCTOU DNS rebinding.
            // Both `current_url` and `--resolve` use the dot-stripped hostname.
            let bare_host = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.');
            if !bare_host.is_empty() && bare_host.parse::<IpAddr>().is_err() {
                if let Some(ip) = resolved_ips.first() {
                    let ip_str = match ip {
                        IpAddr::V4(v4) => v4.to_string(),
                        IpAddr::V6(v6) => format!("[{}]", v6),
                    };
                    cmd.arg("--resolve")
                        .arg(format!("{}:{}:{}", bare_host, port, ip_str));
                }
            }
            cmd.arg("--").arg(&current_url);

            let Some(raw_stdout) = run_curl_bounded(cmd, MAX_PROXY_BODY_BYTES + 32 * 1024) else {
                break;
            };
            let Some((code, loc, ct, body_slice)) = parse_curl_http_response(&raw_stdout) else {
                break;
            };
            (code, loc, ct, body_slice.to_vec())
        };

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let Some(loc) = location else {
                break;
            };
            let Some(next_url) = resolve_redirect_url(&current_url, &loc) else {
                let err_html = render_proxy_error_page(
                    &current_url,
                    "INVALID REDIRECT",
                    "The redirect target uses a disallowed scheme or invalid syntax.",
                );
                return (err_html.into_bytes(), "text/html; charset=utf-8", true);
            };
            current_url = strip_trailing_dot_from_url_host(
                &UBlockNetworkEngine::scrub_tracking_query_params(&next_url),
            );
            continue;
        }

        let capped = &body_vec[..body_vec.len().min(MAX_PROXY_BODY_BYTES)];
        let (safe_ct, is_html) =
            classify_safe_proxy_content_type(raw_content_type.as_deref(), capped);

        if !is_html {
            return (capped.to_vec(), safe_ct, false);
        }

        let raw_html = String::from_utf8_lossy(capped).into_owned();
        let origin_base = escape_html_str(&extract_origin_base(&current_url));

        let base_injection = format!(
            "<base href=\"{}\" target=\"_self\">\
             <style>\
               html {{ color-scheme: dark; }}\
               ::-webkit-scrollbar {{ width: 8px; height: 8px; }}\
               ::-webkit-scrollbar-track {{ background: #050508; }}\
               ::-webkit-scrollbar-thumb {{ background: #262632; border-radius: 4px; }}\
               ::-webkit-scrollbar-thumb:hover {{ background: #f0b254; }}\
             </style>",
            origin_base
        );

        // UTF-8-safe ASCII case-insensitive search (never slices using lowercased byte indices!)
        if let Some(idx) = find_ascii_case_insensitive(&raw_html, "<head>") {
            let insert_pos = idx + 6;
            let mut rewritten = String::with_capacity(raw_html.len() + base_injection.len() + 16);
            rewritten.push_str(&raw_html[..insert_pos]);
            rewritten.push_str(&base_injection);
            rewritten.push_str(&raw_html[insert_pos..]);
            return (rewritten.into_bytes(), safe_ct, true);
        }
        return (
            format!("{}{}", base_injection, raw_html).into_bytes(),
            safe_ct,
            true,
        );
    }

    let err_html = render_proxy_error_page(
        &current_url,
        "ISOLATED CONNECTION REQUIRED",
        "The remote site restricts proxy access or exceeded the redirect limit.",
    );
    (err_html.into_bytes(), "text/html; charset=utf-8", true)
}

/// Validates and maps an upstream `Content-Type` (plus byte sniffing fallback) to a safe
/// allowlisted MIME type and `is_html` flag, preventing non-HTML payloads from being coerced
/// into `text/html` and blocking active SVG/XML/JS payloads.
fn classify_safe_proxy_content_type(raw_ct: Option<&str>, body: &[u8]) -> (&'static str, bool) {
    let media = raw_ct
        .and_then(|s| s.split(';').next())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if let Some(ref m) = media {
        return match m.as_str() {
            "text/html" | "application/xhtml+xml" => {
                if detect_image_magic_mime(body).is_some() || body.starts_with(b"%PDF-") {
                    ("application/octet-stream", false)
                } else {
                    ("text/html; charset=utf-8", true)
                }
            }
            "text/plain" => ("text/plain; charset=utf-8", false),
            "text/css" => ("text/css; charset=utf-8", false),
            "application/json" => ("application/json; charset=utf-8", false),
            s if s.ends_with("+json") => ("application/json; charset=utf-8", false),
            "image/png" => match detect_image_magic_mime(body) {
                Some("image/png") => ("image/png", false),
                _ => ("application/octet-stream", false),
            },
            "image/jpeg" | "image/jpg" => match detect_image_magic_mime(body) {
                Some("image/jpeg") => ("image/jpeg", false),
                _ => ("application/octet-stream", false),
            },
            "image/gif" => match detect_image_magic_mime(body) {
                Some("image/gif") => ("image/gif", false),
                _ => ("application/octet-stream", false),
            },
            "image/webp" => match detect_image_magic_mime(body) {
                Some("image/webp") => ("image/webp", false),
                _ => ("application/octet-stream", false),
            },
            "image/x-icon" | "image/vnd.microsoft.icon" => match detect_image_magic_mime(body) {
                Some("image/x-icon") => ("image/x-icon", false),
                _ => ("application/octet-stream", false),
            },
            "image/svg+xml" => {
                if std::str::from_utf8(body).map(is_safe_svg).unwrap_or(false) {
                    ("image/svg+xml", false)
                } else {
                    ("text/plain; charset=utf-8", false)
                }
            }
            "application/pdf" if body.starts_with(b"%PDF-") => ("application/pdf", false),
            "application/xml" | "text/xml" => ("text/plain; charset=utf-8", false),
            _ => ("application/octet-stream", false),
        };
    }

    if let Some(img_mime) = detect_image_magic_mime(body) {
        return (img_mime, false);
    }
    if body.starts_with(b"%PDF-") {
        return ("application/pdf", false);
    }
    if let Ok(txt) = std::str::from_utf8(body) {
        let trimmed = txt.trim_start_matches('\u{feff}').trim_start();
        if trimmed.len() >= 4 && trimmed.as_bytes()[..4].eq_ignore_ascii_case(b"<svg") {
            return if is_safe_svg(txt) {
                ("image/svg+xml", false)
            } else {
                ("text/plain; charset=utf-8", false)
            };
        }
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && serde_json::from_slice::<serde_json::Value>(body).is_ok()
        {
            return ("application/json; charset=utf-8", false);
        }
        let probe_len = trimmed.len().min(2048);
        let mut probe_end = probe_len;
        while probe_end > 0 && !trimmed.is_char_boundary(probe_end) {
            probe_end -= 1;
        }
        let probe = &trimmed[..probe_end];
        if find_ascii_case_insensitive(probe, "<!doctype html").is_some()
            || find_ascii_case_insensitive(probe, "<html").is_some()
            || find_ascii_case_insensitive(probe, "<head").is_some()
            || find_ascii_case_insensitive(probe, "<body").is_some()
            || find_ascii_case_insensitive(probe, "<title").is_some()
        {
            return ("text/html; charset=utf-8", true);
        }
        return ("text/plain; charset=utf-8", false);
    }
    ("application/octet-stream", false)
}

/// Parses `curl -i` output (skipping intermediate `1xx` / proxy `CONNECT` headers)
/// into `(status_code, optional Location header, optional Content-Type header, body_slice)`.
#[cfg(not(target_os = "windows"))]
fn parse_curl_http_response(
    raw: &[u8],
) -> Option<(u16, Option<String>, Option<String>, &[u8])> {
    let mut slice = raw;
    loop {
        let sep = slice.windows(4).position(|w| w == b"\r\n\r\n")?;
        let header_block = std::str::from_utf8(&slice[..sep]).ok()?;
        let body = &slice[sep + 4..];

        let mut lines = header_block.split("\r\n");
        let status_line = lines.next()?;
        let mut status_parts = status_line.split_whitespace();
        let _http_ver = status_parts.next()?;
        let code: u16 = status_parts.next()?.parse().ok()?;

        // Skip intermediate `100 Continue` or HTTP proxy `200 Connection established` tunnels
        if (100..200).contains(&code)
            || (code == 200
                && status_line
                    .to_ascii_lowercase()
                    .contains("connection established"))
        {
            slice = body;
            continue;
        }

        let mut location = None;
        let mut content_type = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                if key.eq_ignore_ascii_case("location") {
                    location = Some(v.trim().to_string());
                } else if key.eq_ignore_ascii_case("content-type") {
                    content_type = Some(v.trim().to_string());
                }
            }
        }
        return Some((code, location, content_type, body));
    }
}

fn resolve_redirect_url(base_url: &str, location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.is_empty() {
        return None;
    }
    if loc.len() >= 8 && loc.as_bytes()[..8].eq_ignore_ascii_case(b"https://") {
        return Some(format!("https://{}", &loc[8..]));
    }
    if loc.len() >= 7 && loc.as_bytes()[..7].eq_ignore_ascii_case(b"http://") {
        return Some(format!("http://{}", &loc[7..]));
    }
    if loc.starts_with("//") {
        let scheme = if base_url.len() >= 7
            && base_url.as_bytes()[..7].eq_ignore_ascii_case(b"http://")
        {
            "http:"
        } else {
            "https:"
        };
        return Some(format!("{}{}", scheme, loc));
    }
    if loc.starts_with('/') {
        let scheme_idx = base_url.find("://")?;
        let after = &base_url[scheme_idx + 3..];
        let auth_end = after.find(&['/', '?', '#'][..]).unwrap_or(after.len());
        let origin = &base_url[..scheme_idx + 3 + auth_end];
        return Some(format!("{}{}", origin, loc));
    }
    if loc.contains(':') {
        // Reject non-HTTP schemes like `javascript:`, `file:`, `data:`
        return None;
    }
    Some(format!("{}{}", extract_origin_base(base_url), loc))
}

/// ASCII case-insensitive byte search that always returns a valid UTF-8 char boundary in `haystack`
/// for any pure-ASCII `needle` (avoids panics on characters like Turkish `'İ'` whose lowercase
/// representation changes UTF-8 byte length).
pub fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w.eq_ignore_ascii_case(n))
}

/// Escapes all HTML-significant characters (`&`, `<`, `>`, `"`, `'`) to prevent XSS.
pub fn escape_html_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_proxy_error_page(url: &str, title: &str, detail: &str) -> String {
    let safe_title = escape_html_str(title);
    let safe_detail = escape_html_str(detail);
    let safe_url = escape_html_str(url);
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  *, *::before, *::after {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 48px 24px; background: #000000; color: #f5f3ee;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    display: flex; align-items: center; justify-content: center; min-height: 80vh;
  }}
  .card {{
    max-width: 580px; width: 100%; background: rgba(12, 14, 20, 0.9);
    border: 1px solid rgba(255, 255, 255, 0.09); border-radius: 14px; padding: 26px;
  }}
  .badge {{
    display: inline-block; padding: 3px 9px; border-radius: 6px; font-size: 10.5px;
    font-weight: 600; background: rgba(240, 178, 84, 0.14); color: #ffdf9e;
    border: 1px solid rgba(240, 178, 84, 0.34); margin-bottom: 12px; font-family: monospace;
  }}
  h2 {{ margin: 0 0 8px 0; font-size: 17px; }}
  p {{ color: rgba(226, 224, 218, 0.66); font-size: 12.5px; line-height: 1.6; margin: 0 0 16px 0; }}
  .url-box {{
    background: #05060a; border: 1px solid rgba(255, 255, 255, 0.07); padding: 9px 12px;
    border-radius: 7px; font-family: monospace; font-size: 11.5px; color: #ffdf9e;
    word-break: break-all; margin-bottom: 14px;
  }}
  .hint {{ color: rgba(226, 224, 218, 0.48); font-size: 11.5px; }}
</style>
</head>
<body>
  <div class="card">
    <div class="badge">SINGULARITY • NETWORK PROTECTION</div>
    <h2>{}</h2>
    <p>{}</p>
    <div class="url-box">{}</div>
    <div class="hint">This page is isolated inside a sandbox with no access to the Singularity browser shell.</div>
  </div>
</body>
</html>"#,
        safe_title, safe_detail, safe_url
    )
}

fn is_valid_hex_color(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 7 && b[0] == b'#' && b[1..].iter().all(|c| c.is_ascii_hexdigit())
}

fn detect_image_magic_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 4 {
        return None;
    }
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some("image/png");
    }
    if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) || bytes.starts_with(&[0x00, 0x00, 0x02, 0x00])
    {
        return Some("image/x-icon");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.len() >= 14 && bytes.starts_with(b"BM") {
        return Some("image/bmp");
    }
    if bytes.len() >= 12
        && &bytes[4..8] == b"ftyp"
        && matches!(&bytes[8..12], b"avif" | b"avis")
    {
        return Some("image/avif");
    }
    None
}

/// Validates dropped local image bytes via magic bytes (PNG/JPEG/WEBP/GIF/ICO/BMP/AVIF)
/// or active-content-free SVG inspection (`is_safe_svg`). Rejects spoofed HTML/PE/ZIP files.
#[allow(dead_code)]
fn validate_local_image_bytes(bytes: &[u8]) -> Option<&'static str> {
    if bytes.is_empty() || bytes.len() > MAX_LOCAL_IMAGE_BYTES {
        return None;
    }
    if let Some(mime) = detect_image_magic_mime(bytes) {
        return Some(mime);
    }
    if bytes.len() <= MAX_LOCAL_SVG_BYTES {
        if let Ok(txt) = std::str::from_utf8(bytes) {
            if is_safe_svg(txt) {
                return Some("image/svg+xml");
            }
        }
    }
    None
}

#[allow(dead_code)]
fn is_allowed_local_image_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "ico" | "avif" | "svg"
            )
        })
}

/// Safely reads and validates an OS-dropped local image file into the bounded in-memory
/// `LocalMediaStore`. Rejects UNC shares, relative/`..` traversal, Windows reserved device names,
/// symlinks/reparse points, oversized files, and non-image or unsafe SVG payloads.
#[allow(dead_code)]
fn ingest_dropped_local_image(
    path: &Path,
    store: &Arc<Mutex<LocalMediaStore>>,
) -> Result<(String, String, &'static str, usize), String> {
    let raw = path.to_string_lossy();
    if raw.is_empty()
        || raw.len() > 1024
        || raw.bytes().any(|b| b < 0x20 || b == 0x7F)
        || raw.starts_with("\\\\")
        || raw.starts_with("//")
        || !path.is_absolute()
    {
        return Err("Invalid local image path".to_string());
    }
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir => {
                return Err("Path traversal is not permitted".to_string());
            }
            std::path::Component::Prefix(pref) => {
                if !matches!(pref.kind(), std::path::Prefix::Disk(_)) {
                    return Err("Only local drive paths are supported".to_string());
                }
            }
            _ => {}
        }
    }
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .ok_or_else(|| "Missing image filename".to_string())?
        .to_string();
    if is_windows_reserved_device_name(&filename) || !is_allowed_local_image_extension(path) {
        return Err("Unsupported image file type".to_string());
    }
    let meta = std::fs::symlink_metadata(path)
        .map_err(|_| "Unable to read dropped image metadata".to_string())?;
    if meta.file_type().is_symlink() {
        return Err("Symbolic links are not permitted".to_string());
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err("Reparse points are not permitted".to_string());
        }
    }
    if !meta.is_file() {
        return Err("Dropped item is not a regular file".to_string());
    }
    if meta.len() == 0 || meta.len() > MAX_LOCAL_IMAGE_BYTES as u64 {
        return Err("Image file is empty or exceeds the 50 MB limit".to_string());
    }
    let file =
        std::fs::File::open(path).map_err(|_| "Unable to open dropped image file".to_string())?;
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(4 * 1024 * 1024));
    file.take((MAX_LOCAL_IMAGE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "Failed to read dropped image file".to_string())?;
    if bytes.is_empty() || bytes.len() > MAX_LOCAL_IMAGE_BYTES {
        return Err("Image file exceeds the 50 MB limit".to_string());
    }
    let mime = validate_local_image_bytes(&bytes)
        .ok_or_else(|| "File content is not a valid or safe image".to_string())?;
    let size = bytes.len();
    let id = store
        .lock()
        .map_err(|_| "Media store unavailable".to_string())?
        .insert(bytes, mime, filename.clone())
        .ok_or_else(|| "Unable to store image in viewer cache".to_string())?;
    Ok((id, filename, mime, size))
}

/// Decodes and validates a raster `data:image/...;base64,...` payload dropped onto a web tab
/// (strictly rejects SVG data URLs and spoofed non-image bytes).
#[allow(dead_code)]
fn ingest_dropped_data_image(
    data_url: &str,
    store: &Arc<Mutex<LocalMediaStore>>,
) -> Result<(String, String, &'static str, usize), String> {
    let trimmed = data_url.trim();
    if trimmed.len() < 22 || !trimmed[..11].eq_ignore_ascii_case("data:image/") {
        return Err("Unsupported data URL".to_string());
    }
    let Some((header, b64_raw)) = trimmed.split_once(',') else {
        return Err("Malformed data URL".to_string());
    };
    let header_lower = header.to_ascii_lowercase();
    if !header_lower.ends_with(";base64") || header_lower.contains("svg") {
        return Err("Only base64 raster images are allowed".to_string());
    }
    let clean_b64: String = b64_raw
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| b as char)
        .collect();
    // Upper bound on base64 length for 50 MB raw image
    if clean_b64.is_empty() || clean_b64.len() > ((MAX_LOCAL_IMAGE_BYTES / 3 + 2) * 4) {
        return Err("Image data exceeds the 50 MB limit".to_string());
    }
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(clean_b64.as_bytes())
        .map_err(|_| "Invalid base64 image payload".to_string())?;
    if bytes.is_empty() || bytes.len() > MAX_LOCAL_IMAGE_BYTES {
        return Err("Image data exceeds the 50 MB limit".to_string());
    }
    // Raster magic-bytes ONLY for web data URLs (never SVG)
    let mime = detect_image_magic_mime(&bytes)
        .ok_or_else(|| "Dropped data URL is not a valid raster image".to_string())?;
    let ext = match mime {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        "image/gif" => "gif",
        "image/bmp" => "bmp",
        "image/avif" => "avif",
        "image/x-icon" => "ico",
        _ => "img",
    };
    let name = format!("image.{ext}");
    let size = bytes.len();
    let id = store
        .lock()
        .map_err(|_| "Media store unavailable".to_string())?
        .insert(bytes, mime, name.clone())
        .ok_or_else(|| "Unable to store image in viewer cache".to_string())?;
    Ok((id, name, mime, size))
}

fn decode_html_entities_for_scan(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'#' {
                let is_hex = matches!(bytes[i + 2], b'x' | b'X');
                let start = if is_hex { i + 3 } else { i + 2 };
                let mut end = start;
                while end < bytes.len() && end - start < 7 {
                    let b = bytes[end];
                    let ok = if is_hex {
                        b.is_ascii_hexdigit()
                    } else {
                        b.is_ascii_digit()
                    };
                    if !ok {
                        break;
                    }
                    end += 1;
                }
                if end > start {
                    let digits = &input[start..end];
                    let radix = if is_hex { 16 } else { 10 };
                    if let Ok(code) = u32::from_str_radix(digits, radix) {
                        if code != 0 {
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                                i = if end < bytes.len() && bytes[end] == b';' {
                                    end + 1
                                } else {
                                    end
                                };
                                continue;
                            }
                        }
                    }
                }
            } else {
                let max_end = (i + 12).min(bytes.len());
                if let Some(semi_rel) = bytes[i + 1..max_end].iter().position(|&b| b == b';') {
                    let name = &input[i + 1..i + 1 + semi_rel];
                    let mapped = if name.eq_ignore_ascii_case("colon") {
                        Some(':')
                    } else if name.eq_ignore_ascii_case("tab") {
                        Some('\t')
                    } else if name.eq_ignore_ascii_case("newline") {
                        Some('\n')
                    } else if name.eq_ignore_ascii_case("lt") {
                        Some('<')
                    } else if name.eq_ignore_ascii_case("gt") {
                        Some('>')
                    } else if name.eq_ignore_ascii_case("quot") {
                        Some('"')
                    } else if name.eq_ignore_ascii_case("apos") {
                        Some('\'')
                    } else if name.eq_ignore_ascii_case("amp") {
                        Some('&')
                    } else {
                        None
                    };
                    if let Some(ch) = mapped {
                        out.push(ch);
                        i = i + 1 + semi_rel + 1;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn compact_ascii_lower(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii() {
            let b = ch as u8;
            if b > 0x20 && b != 0x7f {
                out.push((b as char).to_ascii_lowercase());
            }
        } else if !ch.is_control() && !ch.is_whitespace() {
            out.push(ch);
        }
    }
    out
}

fn contains_forbidden_svg_uri(raw_val: &str, is_xmlns_attr: bool) -> bool {
    if raw_val.contains('<') {
        return true;
    }
    let decoded_once = decode_html_entities_for_scan(raw_val);
    let decoded_twice = decode_html_entities_for_scan(&decoded_once);
    let compact = compact_ascii_lower(&decoded_twice);

    if compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("livescript:")
        || compact.contains("data:")
        || compact.contains("file:")
        || compact.contains("blob:")
        || compact.contains('<')
        || compact.contains('\\')
    {
        return true;
    }

    if is_xmlns_attr {
        let allowed_ns = compact == "http://www.w3.org/2000/svg"
            || compact == "http://www.w3.org/1999/xlink"
            || compact == "http://www.w3.org/xml/1998/namespace"
            || compact == "http://www.w3.org/2000/xmlns/"
            || compact == "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
            || compact == "http://purl.org/dc/elements/1.1/"
            || compact == "http://creativecommons.org/ns#"
            || compact == "http://www.inkscape.org/namespaces/inkscape"
            || compact == "http://sodipodi.sourceforge.net/dtd/sodipodi-0.dtd"
            || compact == "http://www.bohemiancoding.com/sketch/ns"
            || compact == "https://vecta.io/nano"
            || compact.starts_with("http://ns.adobe.com/")
            || compact.starts_with("http://www.serif.com/");
        return !allowed_ns;
    }

    compact.contains("http:") || compact.contains("https:") || compact.contains("//")
}

fn is_safe_svg_css(raw_css: &str) -> bool {
    let decoded = decode_html_entities_for_scan(&decode_html_entities_for_scan(raw_css));
    // Reject CSS backslash escapes used to obfuscate `@import`, `expression(`, or `javascript:`
    if decoded.contains('\\') || decoded.contains('<') {
        return false;
    }
    // Strip CSS `/* ... */` comments; reject unclosed comments
    let mut no_comments = String::with_capacity(decoded.len());
    let bytes = decoded.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            if let Some(end_rel) = bytes[i + 2..].windows(2).position(|w| w == b"*/") {
                i = i + 2 + end_rel + 2;
                continue;
            }
            return false;
        }
        let ch = decoded[i..].chars().next().unwrap();
        no_comments.push(ch);
        i += ch.len_utf8();
    }

    let compact = compact_ascii_lower(&no_comments);
    if compact.contains("@import")
        || compact.contains("expression(")
        || compact.contains("javascript:")
        || compact.contains("vbscript:")
        || compact.contains("data:")
        || compact.contains("behavior:")
        || compact.contains("-moz-binding")
        || compact.contains("http:")
        || compact.contains("https:")
        || compact.contains("//")
    {
        return false;
    }

    // Only permit internal `#fragment` references inside `url(...)`
    let mut rest = compact.as_str();
    while let Some(pos) = rest.find("url(") {
        let after = &rest[pos + 4..];
        let trimmed = after.trim_start_matches(&['"', '\''][..]);
        if !trimmed.starts_with('#') {
            return false;
        }
        rest = after;
    }
    true
}

/// Strict SVG active-content validator rejecting DTD/ENTITY/CDATA/XSLT, `<script>` / `<*:script>`,
/// `<foreignObject>`, SMIL animation elements (`<set>`, `<animate*>`, `<discard>`, `<mpath>`),
/// embedded active elements, all `on*` event handler attributes (including namespaced `ev:onload`),
/// dangerous URIs (`javascript:`, `vbscript:`, `data:`, external URLs), and unsafe CSS.
fn is_safe_svg(svg: &str) -> bool {
    if svg.is_empty() || svg.len() > MAX_PROXY_BODY_BYTES || svg.contains('\0') {
        return false;
    }
    let trimmed = svg.trim_start_matches('\u{feff}').trim_start();
    let starts_svg = trimmed.len() >= 4 && trimmed.as_bytes()[..4].eq_ignore_ascii_case(b"<svg");
    let starts_xml = trimmed.len() >= 5 && trimmed.as_bytes()[..5].eq_ignore_ascii_case(b"<?xml");
    if !starts_svg && !starts_xml {
        return false;
    }

    // Reject DTD, entity expansion, CDATA script smuggling, and XSLT processing instructions
    if find_ascii_case_insensitive(trimmed, "<!doctype").is_some()
        || find_ascii_case_insensitive(trimmed, "<!entity").is_some()
        || find_ascii_case_insensitive(trimmed, "<![cdata[").is_some()
        || find_ascii_case_insensitive(trimmed, "<?xml-stylesheet").is_some()
    {
        return false;
    }

    let is_forbidden_tag = |local: &str| -> bool {
        matches!(
            local,
            "script"
                | "foreignobject"
                | "iframe"
                | "object"
                | "embed"
                | "applet"
                | "frame"
                | "frameset"
                | "meta"
                | "base"
                | "link"
                | "handler"
                | "listener"
                | "set"
                | "animate"
                | "animatemotion"
                | "animatetransform"
                | "animatecolor"
                | "discard"
                | "mpath"
                | "feimage"
                | "a"
                | "audio"
                | "video"
                | "canvas"
                | "form"
                | "input"
                | "button"
                | "textarea"
                | "select"
        )
    };

    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut saw_svg_root = false;

    while i < bytes.len() {
        let Some(lt_rel) = bytes[i..].iter().position(|&b| b == b'<') else {
            break;
        };
        i += lt_rel;
        if i + 1 >= bytes.len() {
            return false;
        }

        // XML comment `<!-- ... -->`
        if bytes[i..].starts_with(b"<!--") {
            let Some(end_rel) = bytes[i + 4..].windows(3).position(|w| w == b"-->") else {
                return false;
            };
            i = i + 4 + end_rel + 3;
            continue;
        }

        // Processing instruction `<?xml ... ?>` only
        if bytes[i + 1] == b'?' {
            let Some(end_rel) = bytes[i + 2..].windows(2).position(|w| w == b"?>") else {
                return false;
            };
            let pi_body = &trimmed[i + 2..i + 2 + end_rel];
            let pi_name = pi_body
                .split(|c: char| c.is_ascii_whitespace())
                .next()
                .unwrap_or("");
            if !pi_name.eq_ignore_ascii_case("xml") {
                return false;
            }
            i = i + 2 + end_rel + 2;
            continue;
        }

        // Any other `<!...>` declaration (DOCTYPE, ENTITY, CDATA, etc.) is rejected
        if bytes[i + 1] == b'!' {
            return false;
        }

        // Closing tag `</...>`
        if bytes[i + 1] == b'/' {
            let Some(gt_rel) = bytes[i + 2..].iter().position(|&b| b == b'>') else {
                return false;
            };
            let close_name = trimmed[i + 2..i + 2 + gt_rel].trim();
            let local = close_name
                .rsplit_once(':')
                .map(|(_, l)| l)
                .unwrap_or(close_name)
                .to_ascii_lowercase();
            if is_forbidden_tag(&local) {
                return false;
            }
            i = i + 2 + gt_rel + 1;
            continue;
        }

        // Opening tag `<tag ...>`
        let tag_start = i + 1;
        let mut p = tag_start;
        while p < bytes.len()
            && !bytes[p].is_ascii_whitespace()
            && bytes[p] != b'>'
            && bytes[p] != b'/'
        {
            p += 1;
        }
        if p == tag_start || p >= bytes.len() {
            return false;
        }
        let raw_tag = &trimmed[tag_start..p];
        let local_tag = raw_tag
            .rsplit_once(':')
            .map(|(_, l)| l)
            .unwrap_or(raw_tag)
            .to_ascii_lowercase();
        if is_forbidden_tag(&local_tag) {
            return false;
        }
        if local_tag == "svg" {
            saw_svg_root = true;
        }

        let mut self_closing = false;
        loop {
            while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            if p >= bytes.len() {
                return false;
            }
            if bytes[p] == b'>' {
                p += 1;
                break;
            }
            if bytes[p] == b'/' {
                if p + 1 < bytes.len() && bytes[p + 1] == b'>' {
                    self_closing = true;
                    p += 2;
                    break;
                }
                return false;
            }

            let attr_start = p;
            while p < bytes.len()
                && !bytes[p].is_ascii_whitespace()
                && !matches!(bytes[p], b'=' | b'>' | b'/')
            {
                p += 1;
            }
            if p == attr_start {
                return false;
            }
            let attr_raw = &trimmed[attr_start..p];
            let attr_lower = attr_raw.to_ascii_lowercase();
            let local_attr = attr_lower
                .rsplit_once(':')
                .map(|(_, l)| l)
                .unwrap_or(&attr_lower);

            // Reject all `on*` event handlers (including namespaced `ev:onload`) and active attrs
            if local_attr.starts_with("on")
                || attr_lower.starts_with("on")
                || matches!(local_attr, "srcdoc" | "formaction")
            {
                return false;
            }

            while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            let attr_val = if p < bytes.len() && bytes[p] == b'=' {
                p += 1;
                while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if p >= bytes.len() {
                    return false;
                }
                if bytes[p] == b'"' || bytes[p] == b'\'' {
                    let quote = bytes[p];
                    p += 1;
                    let val_start = p;
                    while p < bytes.len() && bytes[p] != quote {
                        p += 1;
                    }
                    if p >= bytes.len() {
                        return false;
                    }
                    let v = &trimmed[val_start..p];
                    p += 1;
                    v
                } else {
                    let val_start = p;
                    while p < bytes.len()
                        && !bytes[p].is_ascii_whitespace()
                        && !matches!(bytes[p], b'>' | b'/')
                    {
                        p += 1;
                    }
                    &trimmed[val_start..p]
                }
            } else {
                ""
            };

            let is_xmlns = attr_lower == "xmlns" || attr_lower.starts_with("xmlns:");
            if contains_forbidden_svg_uri(attr_val, is_xmlns) {
                return false;
            }
            if local_attr == "style" && !is_safe_svg_css(attr_val) {
                return false;
            }
        }

        i = p;

        if local_tag == "style" && !self_closing {
            let Some(close_rel) = find_ascii_case_insensitive(&trimmed[i..], "</") else {
                return false;
            };
            let css_body = &trimmed[i..i + close_rel];
            if !is_safe_svg_css(css_body) {
                return false;
            }
            let close_start = i + close_rel;
            let Some(gt_rel) = bytes[close_start + 2..].iter().position(|&b| b == b'>') else {
                return false;
            };
            let close_tag = trimmed[close_start + 2..close_start + 2 + gt_rel].trim();
            let close_local = close_tag
                .rsplit_once(':')
                .map(|(_, l)| l)
                .unwrap_or(close_tag);
            if !close_local.eq_ignore_ascii_case("style") {
                return false;
            }
            i = close_start + 2 + gt_rel + 1;
        }
    }

    saw_svg_root
}

fn detect_favicon_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 4 || bytes.len() > 131_072 {
        return None;
    }
    if let Some(mime) = detect_image_magic_mime(bytes) {
        return Some(mime);
    }
    if let Ok(txt) = std::str::from_utf8(bytes) {
        if is_safe_svg(txt) {
            return Some("image/svg+xml");
        }
    }
    None
}

fn is_valid_favicon_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn favicon_ram_cache() -> &'static Mutex<HashMap<String, (Vec<u8>, &'static str)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (Vec<u8>, &'static str)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

static ACTIVE_FAVICON_FETCHES: AtomicUsize = AtomicUsize::new(0);
const MAX_CONCURRENT_FAVICON_FETCHES: usize = 6;

struct FaviconFetchGuard;
impl Drop for FaviconFetchGuard {
    fn drop(&mut self) {
        ACTIVE_FAVICON_FETCHES.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_favicon_fetch_slot() -> Option<FaviconFetchGuard> {
    for attempt in 0..8 {
        let cur = ACTIVE_FAVICON_FETCHES.load(Ordering::Acquire);
        if cur < MAX_CONCURRENT_FAVICON_FETCHES
            && ACTIVE_FAVICON_FETCHES
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            return Some(FaviconFetchGuard);
        }
        if attempt < 7 {
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    None
}

fn fetch_favicon_bytes_safe(
    start_url: &str,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> Option<(Vec<u8>, &'static str)> {
    const MAX_FAVICON_BYTES: usize = 131_072;
    let uniform_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    let mut current_url = strip_trailing_dot_from_url_host(start_url);

    for _hop in 0..=3 {
        current_url = strip_trailing_dot_from_url_host(&current_url);
        let (host, port) = parse_http_url_authority(&current_url).ok()?;
        // Lock `shell_mutex` ONLY for fast in-memory adblocker + Arc<KillSwitch> clone,
        // then DROP it BEFORE blocking DNS so slow DNS never freezes the UI thread!
        let kill_switch = {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let decision = shell.core.adblocker.evaluate_request(
                &current_url,
                &host,
                &host,
                NetworkResourceType::Image,
            );
            if matches!(
                decision,
                FilterDecision::BlockedByDomainRule(_) | FilterDecision::BlockedByPatternRule(_)
            ) {
                return None;
            }
            shell.core.mullvad_vpn.kill_switch().clone()
        };
        let resolved_ips = kill_switch
            .authorize_outbound_host_and_dns(&host, port)
            .ok()?;

        #[cfg(target_os = "windows")]
        let (status_code, location, body_vec) = {
            let resp = crate::winhttp_client::winhttp_get_no_redirect_pinned(
                &current_url,
                MAX_FAVICON_BYTES,
                uniform_ua,
                2_500,
                resolved_ips.first().copied(),
                Some(is_allowed_public_ip),
            )
            .ok()?;
            (resp.status_code, resp.location, resp.body)
        };

        #[cfg(not(target_os = "windows"))]
        let (status_code, location, body_vec) = {
            let mut cmd = system_curl_command();
            cmd.args([
                "-sS",
                "-i",
                "-g",
                "--proto",
                "=http,https",
                "--proto-redir",
                "=http,https",
                "--max-filesize",
                &MAX_FAVICON_BYTES.to_string(),
                "--connect-timeout",
                "2",
                "--max-time",
                "4",
                "-A",
                uniform_ua,
                "-H",
                "Accept: image/avif,image/webp,image/png,image/svg+xml,image/x-icon,image/*;q=0.8,*/*;q=0.5",
            ]);
            let bare_host = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.');
            if !bare_host.is_empty() && bare_host.parse::<IpAddr>().is_err() {
                if let Some(ip) = resolved_ips.first() {
                    let ip_str = match ip {
                        IpAddr::V4(v4) => v4.to_string(),
                        IpAddr::V6(v6) => format!("[{}]", v6),
                    };
                    cmd.arg("--resolve")
                        .arg(format!("{}:{}:{}", bare_host, port, ip_str));
                }
            }
            cmd.arg("--").arg(&current_url);

            let raw_stdout = run_curl_bounded(cmd, MAX_FAVICON_BYTES + 16 * 1024)?;
            let (code, loc, _ct, body_slice) = parse_curl_http_response(&raw_stdout)?;
            (code, loc, body_slice.to_vec())
        };

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let loc = location?;
            current_url = strip_trailing_dot_from_url_host(&resolve_redirect_url(&current_url, &loc)?);
            continue;
        }
        if status_code != 200 || body_vec.is_empty() || body_vec.len() > MAX_FAVICON_BYTES {
            return None;
        }
        let mime = detect_favicon_mime(&body_vec)?;
        return Some((body_vec, mime));
    }
    None
}

fn prune_favicon_cache_if_needed(favicons_dir: &std::path::Path) {
    const MAX_CACHED_FAVICONS: usize = 400;
    let Ok(rd) = std::fs::read_dir(favicons_dir) else {
        return;
    };
    let mut entries: Vec<(std::time::SystemTime, std::path::PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("bin") {
            let mtime = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            entries.push((mtime, p));
        }
    }
    if entries.len() < MAX_CACHED_FAVICONS {
        return;
    }
    entries.sort_by_key(|(t, _)| *t);
    let to_remove = entries.len().saturating_sub(MAX_CACHED_FAVICONS - 40);
    for (_, p) in entries.into_iter().take(to_remove) {
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(p.with_extension("mime"));
        let _ = std::fs::remove_file(p.with_extension("miss"));
    }
}

fn cache_favicon_in_ram(key: &str, bytes: &[u8], mime: &'static str) {
    if let Ok(mut ram) = favicon_ram_cache().lock() {
        if ram.len() >= 400 {
            ram.clear();
        }
        ram.insert(key.to_string(), (bytes.to_vec(), mime));
    }
}

fn favicon_cache_key(url: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(url.as_bytes());
    let key_full = hex::encode(hasher.finalize());
    key_full[..32].to_string()
}

fn is_fresh_favicon_miss(miss_path: &Path) -> bool {
    if let Ok(meta) = std::fs::metadata(miss_path) {
        if let Ok(modified) = meta.modified() {
            return modified.elapsed().map(|d| d.as_secs() < 1800).unwrap_or(false);
        }
    }
    false
}

fn handle_favicon_request(
    req: &ParsedHttpRequest,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> HttpResponse {
    const FAVICON_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

    let q = parse_query_params(&req.query);
    let host_raw = q
        .get("host")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let icon_raw = q.get("icon").map(|s| s.trim().to_string()).unwrap_or_default();

    let mut candidates: Vec<String> = Vec::new();
    if !icon_raw.is_empty() && icon_raw.len() <= 512 && parse_http_url_authority(&icon_raw).is_ok() {
        candidates.push(strip_trailing_dot_from_url_host(&icon_raw));
    }
    if is_valid_favicon_host(&host_raw) {
        let root_ico = format!("https://{}/favicon.ico", host_raw);
        if !candidates.contains(&root_ico) {
            candidates.push(root_ico);
        }
    }
    if candidates.is_empty() {
        return HttpResponse::text("400 Bad Request", "Invalid favicon target");
    }

    let (is_private, favicons_dir) = {
        let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
        (shell.private_browsing_active, shell.roaming.favicons_dir())
    };

    // Private browsing mode: NEVER touch disk (`favicons/`) or shared RAM cache.
    if is_private {
        let Some(_slot_guard) = try_acquire_favicon_fetch_slot() else {
            return HttpResponse::text("503 Service Unavailable", "Favicon fetcher busy")
                .with_header("Cache-Control", "no-store");
        };
        for cand in &candidates {
            if let Some((bytes, mime)) = fetch_favicon_bytes_safe(cand, shell_mutex) {
                return HttpResponse::new("200 OK", mime, bytes)
                    .with_header("Cache-Control", "no-store")
                    .with_header("Content-Security-Policy", FAVICON_CSP);
            }
        }
        return HttpResponse::text("404 Not Found", "Favicon not found")
            .with_header("Cache-Control", "no-store");
    }

    let cand_keys: Vec<(&String, String)> = candidates
        .iter()
        .map(|c| (c, favicon_cache_key(c)))
        .collect();

    // Fast path 1: zero-disk, zero-lock-on-shell RAM cache hit keyed per candidate URL
    if let Ok(ram) = favicon_ram_cache().lock() {
        for (_, key) in &cand_keys {
            if let Some((bytes, ct)) = ram.get(key) {
                return HttpResponse::new("200 OK", ct, bytes.clone())
                    .with_header("Cache-Control", "private, max-age=86400")
                    .with_header("Content-Security-Policy", FAVICON_CSP);
            }
        }
    }

    // Fast path 2: disk cache lookup keyed strictly by each candidate's own URL hash
    for (_, key) in &cand_keys {
        let bin_path = favicons_dir.join(format!("{}.bin", key));
        let mime_path = favicons_dir.join(format!("{}.mime", key));
        if let (Ok(bytes), Ok(mime_str)) =
            (std::fs::read(&bin_path), std::fs::read_to_string(&mime_path))
        {
            if let Some(verified_mime) = detect_favicon_mime(&bytes) {
                let ct = match mime_str.trim() {
                    "image/png" => "image/png",
                    "image/x-icon" => "image/x-icon",
                    "image/gif" => "image/gif",
                    "image/jpeg" => "image/jpeg",
                    "image/webp" => "image/webp",
                    "image/svg+xml" => "image/svg+xml",
                    _ => verified_mime,
                };
                cache_favicon_in_ram(key, &bytes, ct);
                return HttpResponse::new("200 OK", ct, bytes)
                    .with_header("Cache-Control", "private, max-age=86400")
                    .with_header("Content-Security-Policy", FAVICON_CSP);
            }
        }
    }

    if cand_keys
        .iter()
        .all(|(_, key)| is_fresh_favicon_miss(&favicons_dir.join(format!("{}.miss", key))))
    {
        return HttpResponse::text("404 Not Found", "Favicon unavailable")
            .with_header("Cache-Control", "private, max-age=600");
    }

    let Some(_slot_guard) = try_acquire_favicon_fetch_slot() else {
        return HttpResponse::text("503 Service Unavailable", "Favicon fetcher busy")
            .with_header("Cache-Control", "no-store");
    };

    for (cand, key) in &cand_keys {
        let miss_path = favicons_dir.join(format!("{}.miss", key));
        if is_fresh_favicon_miss(&miss_path) {
            continue;
        }
        if let Some((bytes, mime)) = fetch_favicon_bytes_safe(cand, shell_mutex) {
            let now_private = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.private_browsing_active
            };
            if !now_private {
                let _ = std::fs::create_dir_all(&favicons_dir);
                prune_favicon_cache_if_needed(&favicons_dir);
                let bin_path = favicons_dir.join(format!("{}.bin", key));
                let mime_path = favicons_dir.join(format!("{}.mime", key));
                let _ = std::fs::write(&bin_path, &bytes);
                let _ = std::fs::write(&mime_path, mime);
                let _ = std::fs::remove_file(&miss_path);
                cache_favicon_in_ram(key, &bytes, mime);
            }
            let cache_ctrl = if now_private {
                "no-store"
            } else {
                "private, max-age=86400"
            };
            return HttpResponse::new("200 OK", mime, bytes)
                .with_header("Cache-Control", cache_ctrl)
                .with_header("Content-Security-Policy", FAVICON_CSP);
        } else {
            let now_private = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.private_browsing_active
            };
            if !now_private {
                let _ = std::fs::create_dir_all(&favicons_dir);
                let _ = std::fs::write(&miss_path, b"0");
            }
        }
    }

    HttpResponse::text("404 Not Found", "Favicon not found")
        .with_header("Cache-Control", "private, max-age=600")
}

fn write_http_response(
    stream: &mut TcpStream,
    resp: &HttpResponse,
    keep_alive: bool,
) -> std::io::Result<()> {
    let has_cache_ctrl = resp
        .extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("cache-control"));
    let has_nosniff = resp
        .extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("x-content-type-options"));
    let conn_hdr = if keep_alive {
        "Connection: keep-alive\r\nKeep-Alive: timeout=2, max=64\r\n"
    } else {
        "Connection: close\r\n"
    };
    let mut header = Zeroizing::new(String::with_capacity(256 + resp.extra_headers.len() * 48));
    use std::fmt::Write as _;
    let _ = write!(
        &mut *header,
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
        resp.status,
        resp.content_type,
        resp.body.len()
    );
    if !has_cache_ctrl {
        header.push_str("Cache-Control: no-store\r\n");
    }
    if !has_nosniff {
        header.push_str("X-Content-Type-Options: nosniff\r\n");
    }
    header.push_str("Referrer-Policy: no-referrer\r\n");
    header.push_str(conn_hdr);
    for (k, v) in &resp.extra_headers {
        header.push_str(k);
        header.push_str(": ");
        header.push_str(v);
        header.push_str("\r\n");
    }
    header.push_str("\r\n");

    // Single contiguous write avoids Nagle / Delayed-ACK 200ms stalls on Windows loopback,
    // and zeroizes the complete wire buffer immediately after writing so vault/token secrets
    // do not linger in allocator memory.
    let mut wire = Zeroizing::new(Vec::with_capacity(header.len() + resp.body.len()));
    wire.extend_from_slice(header.as_bytes());
    wire.extend_from_slice(&resp.body);
    let write_res = stream.write_all(wire.as_slice());
    wire.zeroize();
    header.zeroize();
    write_res
}

fn parse_query_params(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        map.insert(url_decode(k), url_decode(v));
    }
    map
}

/// Safe RFC 3986 / form URL decoder that preserves malformed `%` sequences instead of
/// dropping trailing bytes or fabricating NUL (`\0`) bytes.
pub fn url_decode(input: &str) -> String {
    let raw = input.as_bytes();
    let mut bytes = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'+' => {
                bytes.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < raw.len() => {
                let hex_pair = &raw[i + 1..i + 3];
                if let Ok(s) = std::str::from_utf8(hex_pair) {
                    if let Ok(val) = u8::from_str_radix(s, 16) {
                        if val != 0 {
                            bytes.push(val);
                        }
                        i += 3;
                        continue;
                    }
                }
                bytes.push(b'%');
                i += 1;
            }
            b => {
                if b != 0 {
                    bytes.push(b);
                }
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Strictly parses an HTTP(S) URL authority into `(host, port)`.
/// Rejects non-HTTP(S) schemes, embedded credentials (`user@host`), backslashes, whitespace,
/// control characters, empty hosts, and invalid ports, while properly supporting IPv6 literals `[::1]`.
pub fn parse_http_url_authority(url: &str) -> Result<(String, u16), &'static str> {
    let trimmed = url.trim();
    let (default_port, after_scheme) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (443u16, rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        (80u16, rest)
    } else {
        return Err("Only HTTP and HTTPS protocols are allowed.");
    };

    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("URL contains invalid control characters or whitespace.");
    }

    let authority_end = after_scheme
        .find(&['/', '?', '#'][..])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() {
        return Err("Missing hostname in URL.");
    }
    if authority.contains('@') || authority.contains('\\') {
        return Err("Embedded credentials (@) and backslashes in the host are rejected.");
    }

    if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or("Malformed IPv6 address in URL.")?;
        let ipv6_inner = &authority[1..close];
        if ipv6_inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("Invalid IPv6 address literal in URL.");
        }
        let host = authority[..=close].to_ascii_lowercase();
        let rest = &authority[close + 1..];
        let port = if rest.is_empty() {
            default_port
        } else if let Some(port_str) = rest.strip_prefix(':') {
            let p: u16 = port_str.parse().map_err(|_| "Invalid network port.")?;
            if p == 0 {
                return Err("Invalid network port.");
            }
            p
        } else {
            return Err("Invalid IPv6 authority.");
        };
        return Ok((host, port));
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p_str)) => {
            if h.contains(':') {
                return Err("Unbracketed IPv6 address.");
            }
            let p: u16 = p_str.parse().map_err(|_| "Invalid network port.")?;
            if p == 0 {
                return Err("Invalid network port.");
            }
            (h, p)
        }
        None => (authority, default_port),
    };

    let normalized_host = host.trim_end_matches('.');
    if normalized_host.is_empty()
        || !normalized_host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err("Hostname contains disallowed characters.");
    }

    Ok((normalized_host.to_ascii_lowercase(), port))
}

fn extract_origin_base(url: &str) -> String {
    if let Some(scheme_idx) = url.find("://") {
        let after_scheme = &url[scheme_idx + 3..];
        let auth_end = after_scheme
            .find(&['/', '?', '#'][..])
            .unwrap_or(after_scheme.len());
        return format!("{}/", &url[..scheme_idx + 3 + auth_end]);
    }
    url.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_req(
        method: &str,
        path: &str,
        query: &str,
        host: &str,
        token: Option<&str>,
        origin: Option<&str>,
        body: &str,
    ) -> ParsedHttpRequest {
        let mut headers = HashMap::new();
        headers.insert("host".into(), host.into());
        if let Some(t) = token {
            headers.insert("x-singularity-token".into(), t.into());
        }
        if let Some(o) = origin {
            headers.insert("origin".into(), o.into());
        }
        ParsedHttpRequest {
            method: method.into(),
            path: path.into(),
            query: query.into(),
            headers,
            body: Zeroizing::new(body.as_bytes().to_vec()),
        }
    }

    #[test]
    fn test_ipc_auth_and_dns_rebinding_protection() {
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch().expect("Launch shell"),
        ));
        let cfg = ServerConfig::new(54321);

        // 1. Reject DNS rebinding Host header
        let bad_host = make_req(
            "GET",
            "/api/state",
            "",
            "evil.attacker.com:54321",
            Some(&cfg.ipc_token),
            None,
            "",
        );
        let resp = dispatch_http_request(&bad_host, &cfg, &shell);
        assert_eq!(resp.status, "403 Forbidden");

        // 2. Reject missing IPC token
        let no_tok = make_req("GET", "/api/state", "", "127.0.0.1:54321", None, None, "");
        let resp = dispatch_http_request(&no_tok, &cfg, &shell);
        assert_eq!(resp.status, "403 Forbidden");

        // 3. Reject cross-origin Origin header
        let bad_origin = make_req(
            "GET",
            "/api/state",
            "",
            "127.0.0.1:54321",
            Some(&cfg.ipc_token),
            Some("https://evil.com"),
            "",
        );
        let resp = dispatch_http_request(&bad_origin, &cfg, &shell);
        assert_eq!(resp.status, "403 Forbidden");

        // 4. Reject GET on POST-only secret/mutating endpoints
        let get_vault = make_req(
            "GET",
            "/api/vault/unlock",
            "master=secret123",
            "127.0.0.1:54321",
            Some(&cfg.ipc_token),
            None,
            "",
        );
        let resp = dispatch_http_request(&get_vault, &cfg, &shell);
        assert_eq!(resp.status, "405 Method Not Allowed");

        // 5. Accept valid same-origin request with token
        let ok_req = make_req(
            "GET",
            "/api/state",
            "",
            "127.0.0.1:54321",
            Some(&cfg.ipc_token),
            Some("http://127.0.0.1:54321"),
            "",
        );
        let resp = dispatch_http_request(&ok_req, &cfg, &shell);
        assert_eq!(resp.status, "200 OK");
    }

    #[test]
    fn test_authority_parser_blocks_userinfo_and_handles_ipv6() {
        assert!(parse_http_url_authority("https://example.com@127.0.0.1/").is_err());
        assert!(parse_http_url_authority("https://evil.com\\@127.0.0.1/").is_err());
        assert!(parse_http_url_authority("file:///etc/passwd").is_err());
        assert!(parse_http_url_authority("javascript:alert(1)").is_err());

        assert_eq!(
            parse_http_url_authority("http://[::1]:8080/test"),
            Ok(("[::1]".to_string(), 8080))
        );
        assert_eq!(
            parse_http_url_authority("https://Example.COM/path"),
            Ok(("example.com".to_string(), 443))
        );
    }

    #[test]
    fn test_unicode_safe_head_search_and_error_page_xss_escaping() {
        // Turkish capital 'İ' (U+0130, 2 UTF-8 bytes) expands to 3 bytes when lowercased (`i\u{307}`).
        // `to_lowercase().find("<head>")` used to panic on slicing the original string!
        let turkish_html = "<!DOCTYPE html><html><!-- İİİİİ --><HeAd><title>OK</title></head></html>";
        let idx = find_ascii_case_insensitive(turkish_html, "<head>").expect("find head");
        assert_eq!(&turkish_html[idx..idx + 6], "<HeAd>");

        let xss_url = "https://x.test/'><script>alert(1)</script>";
        let page = render_proxy_error_page(xss_url, "<b>Title</b>", "Detail 'quote'");
        assert!(!page.contains("<script>"));
        assert!(!page.contains("onclick="));
        assert!(page.contains("&lt;script&gt;"));
        assert!(page.contains("&#39;"));
    }

    #[test]
    fn test_url_decode_preserves_malformed_percent_without_nul() {
        assert_eq!(url_decode("100%"), "100%");
        assert_eq!(url_decode("a%2b+c%20d"), "a+ c d");
        assert_eq!(url_decode("bad%ZZok"), "bad%ZZok");
        assert_eq!(url_decode("no%00nul"), "nonul");
    }

    #[test]
    fn test_bootstrap_nonce_and_sec_fetch_site_lockdown() {
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch().expect("Launch shell"),
        ));
        let cfg = ServerConfig::new(54322);

        // 1. GET / without ?boot= must be rejected so local processes cannot steal IPC token
        let no_boot = make_req("GET", "/", "", "127.0.0.1:54322", None, None, "");
        assert_eq!(dispatch_http_request(&no_boot, &cfg, &shell).status, "403 Forbidden");

        // 2. GET / with wrong ?boot= must be rejected
        let bad_boot = make_req("GET", "/", "boot=deadbeef", "127.0.0.1:54322", None, None, "");
        assert_eq!(dispatch_http_request(&bad_boot, &cfg, &shell).status, "403 Forbidden");

        // 3. GET / with valid ?boot= succeeds ONCE and injects the IPC token
        let good_query = format!("boot={}", cfg.bootstrap_nonce);
        let ok_boot = make_req("GET", "/", &good_query, "127.0.0.1:54322", None, None, "");
        let ok_resp = dispatch_http_request(&ok_boot, &cfg, &shell);
        assert_eq!(ok_resp.status, "200 OK");
        assert!(String::from_utf8_lossy(&ok_resp.body).contains(cfg.ipc_token.as_str()));

        // 4. Replaying the same ?boot= nonce must be rejected (one-time use)
        let replay = make_req("GET", "/", &good_query, "127.0.0.1:54322", None, None, "");
        assert_eq!(dispatch_http_request(&replay, &cfg, &shell).status, "403 Forbidden");

        // 5. Sec-Fetch-Site: same-site (another localhost port) must be rejected
        let mut same_site = make_req(
            "GET",
            "/api/state",
            "",
            "127.0.0.1:54322",
            Some(&cfg.ipc_token),
            None,
            "",
        );
        same_site.headers.insert("sec-fetch-site".into(), "same-site".into());
        assert_eq!(dispatch_http_request(&same_site, &cfg, &shell).status, "403 Forbidden");

        // 6. Sec-Fetch-Site: same-origin must be accepted
        let mut same_origin = make_req(
            "GET",
            "/api/state",
            "",
            "127.0.0.1:54322",
            Some(&cfg.ipc_token),
            None,
            "",
        );
        same_origin.headers.insert("sec-fetch-site".into(), "same-origin".into());
        assert_eq!(dispatch_http_request(&same_origin, &cfg, &shell).status, "200 OK");

        // 7. Bootstrap response uses CSP nonce without `'unsafe-inline'` in script-src and sets HttpOnly cookie
        let csp = ok_resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-security-policy"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        assert!(csp.contains("script-src 'self' 'nonce-"));
        assert!(!csp.contains("script-src 'self' 'unsafe-inline'"));
        let set_cookie = ok_resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        assert!(set_cookie.contains("singularity_sid="));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
    }

    #[test]
    fn test_svg_sanitizer_blocks_active_payloads_and_allows_clean_svg() {
        let clean = r##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <defs><linearGradient id="g"><stop offset="0" stop-color="#fff"/></linearGradient></defs>
  <style>.c { fill: url(#g); }</style>
  <circle class="c" cx="16" cy="16" r="14"/>
</svg>"##;
        assert!(is_safe_svg(clean));

        let malicious_cases = [
            r#"<svg onload="alert(1)"></svg>"#,
            r#"<svg ev:onload="alert(1)"></svg>"#,
            r#"<svg><script>alert(1)</script></svg>"#,
            r#"<svg xmlns:x="http://www.w3.org/2000/svg"><x:script>alert(1)</x:script></svg>"#,
            r#"<svg><foreignObject><body onload="alert(1)"/></foreignObject></svg>"#,
            r#"<svg><set attributeName="href" to="javascript:alert(1)"/></svg>"#,
            r#"<svg><animate onbegin="alert(1)"/></svg>"#,
            r#"<svg><a xlink:href="&#x6a;avascript:alert(1)">x</a></svg>"#,
            r#"<svg><image href="javascript:alert(1)"/></svg>"#,
            r#"<svg><style>@import url("https://evil.test/x.css");</style></svg>"#,
            r#"<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg>&xxe;</svg>"#,
            r#"<svg><![CDATA[<script>alert(1)</script>]]></svg>"#,
        ];
        for payload in malicious_cases {
            assert!(!is_safe_svg(payload), "Expected SVG payload to be rejected: {}", payload);
        }
    }

    #[test]
    fn test_origin_base_fqdn_normalization_and_reserved_names() {
        assert_eq!(
            extract_origin_base("https://example.com?redirect=https://evil.com/path"),
            "https://example.com/"
        );
        assert_eq!(
            extract_origin_base("https://example.com#frag/with/slash"),
            "https://example.com/"
        );
        assert_eq!(
            extract_origin_base("https://example.com/a/b/c?x=1"),
            "https://example.com/"
        );
        assert_eq!(
            strip_trailing_dot_from_url_host("https://example.com.:8443/path?a=1"),
            "https://example.com:8443/path?a=1"
        );
        assert_eq!(
            parse_http_url_authority("https://Example.COM./test"),
            Ok(("example.com".to_string(), 443))
        );
        assert!(parse_http_url_authority("https://./test").is_err());

        assert!(is_windows_reserved_device_name("CON"));
        assert!(is_windows_reserved_device_name("nul.txt"));
        assert!(is_windows_reserved_device_name("COM9.pdf"));
        assert!(is_windows_reserved_device_name("lpt1.tar.gz"));
        assert!(!is_windows_reserved_device_name("console.txt"));
        assert!(!is_windows_reserved_device_name("report.pdf"));

        assert_eq!(
            classify_safe_proxy_content_type(Some("application/json; charset=utf-8"), b"{\"a\":1}"),
            ("application/json; charset=utf-8", false)
        );
        assert_eq!(
            classify_safe_proxy_content_type(Some("text/plain"), b"hello"),
            ("text/plain; charset=utf-8", false)
        );
        assert_eq!(
            classify_safe_proxy_content_type(
                Some("image/svg+xml"),
                b"<svg onload=alert(1)></svg>"
            ),
            ("text/plain; charset=utf-8", false)
        );
        assert_eq!(
            classify_safe_proxy_content_type(Some("text/html"), b"<html><body>ok</body></html>"),
            ("text/html; charset=utf-8", true)
        );
    }

    #[test]
    fn test_auth_on_proxy_favicon_icon_window_id_and_strict_bool() {
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch().expect("Launch shell"),
        ));
        let cfg = ServerConfig::new(54323);

        // Unauthenticated requests to proxy, favicon, and extension icon must get 401
        for path in ["/api/web_proxy", "/api/favicon", "/api/extensions/icon"] {
            let unauth = make_req("GET", path, "", "127.0.0.1:54323", None, None, "");
            assert_eq!(
                dispatch_http_request(&unauth, &cfg, &shell).status,
                "401 Unauthorized",
                "Expected 401 on unauthenticated {}",
                path
            );
        }

        // Session cookie authenticates /api/favicon and /api/extensions/icon
        let mut with_cookie = make_req(
            "GET",
            "/api/extensions/icon",
            "id=../escape",
            "127.0.0.1:54323",
            None,
            None,
            "",
        );
        with_cookie
            .headers
            .insert("cookie".into(), format!("singularity_sid={}", cfg.session_cookie));
        assert_eq!(
            dispatch_http_request(&with_cookie, &cfg, &shell).status,
            "400 Bad Request"
        );

        // Invalid X-Singularity-Window header must be rejected with 400
        let mut bad_wid = make_req(
            "POST",
            "/api/profile/save_tabs",
            "",
            "127.0.0.1:54323",
            Some(&cfg.ipc_token),
            None,
            r#"{"tabs":[],"active_index":0}"#,
        );
        bad_wid
            .headers
            .insert("x-singularity-window".into(), "../../evil".into());
        assert_eq!(
            dispatch_http_request(&bad_wid, &cfg, &shell).status,
            "400 Bad Request"
        );

        // Invalid boolean value in /api/settings/set must be rejected with 400
        let bad_bool = make_req(
            "POST",
            "/api/settings/set",
            "",
            "127.0.0.1:54323",
            Some(&cfg.ipc_token),
            None,
            r#"{"key":"security.site_isolation.strict_origin_keyed_processes","type":"Bool","val":"maybe"}"#,
        );
        assert_eq!(
            dispatch_http_request(&bad_bool, &cfg, &shell).status,
            "400 Bad Request"
        );

        // GET /api/clipboard/clear must be rejected with 405 (POST-only authenticated route)
        let get_clip = make_req(
            "GET",
            "/api/clipboard/clear",
            "",
            "127.0.0.1:54323",
            Some(&cfg.ipc_token),
            None,
            "",
        );
        assert_eq!(
            dispatch_http_request(&get_clip, &cfg, &shell).status,
            "405 Method Not Allowed"
        );

        // Vault unlock rate limiter applies exponential backoff starting at 3rd failure
        let mut rl = VaultUnlockRateLimiter::default();
        assert_eq!(rl.record_failure(), 0);
        assert_eq!(rl.record_failure(), 0);
        assert!(rl.record_failure() >= 2);
        assert!(rl.check_locked().is_some());
        rl.record_success();
        assert!(rl.check_locked().is_none());

        // CSP nonce injection adds nonce to <script> tags without corrupting JS body
        let html = "<html><head><script>const s = '<script>';</script></head></html>";
        let injected = inject_csp_nonce(html, "abc123");
        assert!(injected.contains("<script nonce=\"abc123\">const s = '<script>';</script>"));
    }

    #[test]
    fn test_v3_vault_security_passkey_persistence_sync_redaction_and_mime_guard() {
        // 1. Upstream text/plain and text/xml containing HTML tags must never be promoted to text/html
        assert_eq!(
            classify_safe_proxy_content_type(
                Some("text/plain; charset=utf-8"),
                b"<!doctype html><html><body><script>alert(1)</script></body></html>"
            ),
            ("text/plain; charset=utf-8", false)
        );
        assert_eq!(
            classify_safe_proxy_content_type(
                Some("text/xml"),
                b"<html><head><title>x</title></head></html>"
            ),
            ("text/plain; charset=utf-8", false)
        );

        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let tmp_dir = std::env::temp_dir().join(format!(
            "singularity-fix1-sec-{}",
            hex::encode(rnd)
        ));
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(tmp_dir.clone()).expect("Launch isolated shell"),
        ));
        let cfg = ServerConfig::new(54329);
        let host = "127.0.0.1:54329";
        let tok = Some(cfg.ipc_token.as_str());

        // 2. /api/vault/export_format rejects GET (405) and rejects POST while locked (423)
        let get_exp = make_req("GET", "/api/vault/export_format", "format=json", host, tok, None, "");
        assert_eq!(
            dispatch_http_request(&get_exp, &cfg, &shell).status,
            "405 Method Not Allowed"
        );
        let locked_exp = make_req(
            "POST",
            "/api/vault/export_format",
            "",
            host,
            tok,
            None,
            r#"{"format":"json"}"#,
        );
        assert_eq!(
            dispatch_http_request(&locked_exp, &cfg, &shell).status,
            "423 Locked"
        );

        // 3. Create & unlock vault, enroll passkey via v3, then add + delete a credential via v1
        let unlock_body = r#"{"master":"S1ngularity!Master#2026"}"#;
        let unlock_req = make_req("POST", "/api/vault/unlock", "", host, tok, None, unlock_body);
        assert_eq!(dispatch_http_request(&unlock_req, &cfg, &shell).status, "200 OK");

        let enroll_req = make_req(
            "POST",
            "/api/vault/passkeys/enroll",
            "",
            host,
            tok,
            None,
            r#"{"rp_id":"example.com","user_name":"alice"}"#,
        );
        assert_eq!(dispatch_http_request(&enroll_req, &cfg, &shell).status, "200 OK");

        let add_req = make_req(
            "POST",
            "/api/vault/add",
            "",
            host,
            tok,
            None,
            r#"{"origin":"https://example.com","user":"alice","pass":"SuperSecret!99"}"#,
        );
        assert_eq!(dispatch_http_request(&add_req, &cfg, &shell).status, "200 OK");

        let list_req = make_req("GET", "/api/vault/list", "", host, tok, None, "");
        let list_resp = dispatch_http_request(&list_req, &cfg, &shell);
        assert_eq!(list_resp.status, "200 OK");
        let list_json: serde_json::Value =
            serde_json::from_slice(&list_resp.body).expect("parse vault list");
        let cred_id = list_json[0]["id"].as_str().expect("cred id").to_string();

        let del_body = serde_json::json!({ "id": cred_id }).to_string();
        let del_req = make_req("POST", "/api/vault/delete", "", host, tok, None, &del_body);
        assert_eq!(dispatch_http_request(&del_req, &cfg, &shell).status, "200 OK");

        // 4. Encrypted export AND disk persistence MUST still retain the enrolled passkey
        let exp_v1 = make_req("POST", "/api/vault/export", "", host, tok, None, "{}");
        let exp_v1_resp = dispatch_http_request(&exp_v1, &cfg, &shell);
        assert_eq!(exp_v1_resp.status, "200 OK");
        let exported_str = String::from_utf8_lossy(&exp_v1_resp.body);
        let unsealed = EncryptedSingularityVaultEnvelope::unseal(
            &exported_str,
            b"S1ngularity!Master#2026",
        )
        .expect("unseal exported vault");
        assert_eq!(unsealed.passkeys.len(), 1);
        assert_eq!(unsealed.passkeys[0].rp_id, "example.com");

        // POST /api/vault/export_format succeeds while unlocked
        let ok_exp = make_req(
            "POST",
            "/api/vault/export_format",
            "",
            host,
            tok,
            None,
            r#"{"format":"json"}"#,
        );
        assert_eq!(dispatch_http_request(&ok_exp, &cfg, &shell).status, "200 OK");

        // Lock & re-unlock from disk: enrolled passkey survives reload
        let lock_req = make_req("POST", "/api/vault/lock", "", host, tok, None, "{}");
        assert_eq!(dispatch_http_request(&lock_req, &cfg, &shell).status, "200 OK");
        let locked_items = make_req("GET", "/api/vault/items", "", host, tok, None, "");
        assert_eq!(dispatch_http_request(&locked_items, &cfg, &shell).status, "423 Locked");

        let relock_open = make_req("POST", "/api/vault/unlock", "", host, tok, None, unlock_body);
        assert_eq!(dispatch_http_request(&relock_open, &cfg, &shell).status, "200 OK");
        let pk_req = make_req("GET", "/api/vault/passkeys", "", host, tok, None, "");
        let pk_resp = dispatch_http_request(&pk_req, &cfg, &shell);
        assert_eq!(pk_resp.status, "200 OK");
        let pk_json: serde_json::Value =
            serde_json::from_slice(&pk_resp.body).expect("parse passkeys");
        assert_eq!(pk_json["passkeys"].as_array().unwrap().len(), 1);

        // 5. Auto-lock is enforced on v3 vault routes and clears VaultSessionCache
        {
            let mut s = shell.lock().unwrap();
            s.vault_auto_lock_secs = 1;
        }
        std::thread::sleep(Duration::from_millis(1100));
        let expired_items = make_req("GET", "/api/vault/items", "", host, tok, None, "");
        assert_eq!(
            dispatch_http_request(&expired_items, &cfg, &shell).status,
            "423 Locked"
        );
        assert!(cfg.vault_session_cache.lock().unwrap().is_none());

        // 6. GET /api/sync/status redacts daily_25_word_phrase; POST /api/sync/daily_phrase reveals it
        let sync_create = make_req(
            "POST",
            "/api/sync/create_chain",
            "",
            host,
            tok,
            None,
            r#"{"device_name":"TestNode"}"#,
        );
        assert_eq!(dispatch_http_request(&sync_create, &cfg, &shell).status, "200 OK");

        let sync_status = make_req("GET", "/api/sync/status", "", host, tok, None, "");
        let sync_status_resp = dispatch_http_request(&sync_status, &cfg, &shell);
        assert_eq!(sync_status_resp.status, "200 OK");
        let sync_json: serde_json::Value =
            serde_json::from_slice(&sync_status_resp.body).expect("parse sync status");
        assert_eq!(sync_json["linked"], true);
        assert!(sync_json["daily_25_word_phrase"].is_null());

        let get_phrase = make_req("GET", "/api/sync/daily_phrase", "", host, tok, None, "");
        assert_eq!(
            dispatch_http_request(&get_phrase, &cfg, &shell).status,
            "405 Method Not Allowed"
        );
        let post_phrase = make_req("POST", "/api/sync/daily_phrase", "", host, tok, None, "{}");
        let post_phrase_resp = dispatch_http_request(&post_phrase, &cfg, &shell);
        assert_eq!(post_phrase_resp.status, "200 OK");
        let phrase_json: serde_json::Value =
            serde_json::from_slice(&post_phrase_resp.body).expect("parse daily phrase");
        assert_eq!(
            phrase_json["daily_25_word_phrase"]
                .as_str()
                .unwrap()
                .split_whitespace()
                .count(),
            25
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_remediation_paths_pipelining_csp_bookmarks_and_url_hardening() {
        // 1. Safe PDF output path rejects UNC, device namespaces, traversal, and reserved DOS names
        assert!(validate_safe_pdf_output_path(r"\\attacker\share\out.pdf").is_none());
        assert!(validate_safe_pdf_output_path("//attacker/share/out.pdf").is_none());
        assert!(validate_safe_pdf_output_path(r"\\?\C:\Temp\out.pdf").is_none());
        assert!(validate_safe_pdf_output_path(r"\\.\PhysicalDrive0").is_none());
        assert!(validate_safe_pdf_output_path("../escape/out.pdf").is_none());
        assert!(validate_safe_pdf_output_path("C:\\Users\\test\\..\\out.pdf").is_none());
        assert!(validate_safe_pdf_output_path("CON.pdf").is_none());
        let safe_pdf = std::env::temp_dir().join("singularity_safe_print.pdf");
        assert!(validate_safe_pdf_output_path(&safe_pdf.to_string_lossy()).is_some());

        // 2. IPv6 validation, DuckDuckGo exact host check, and case-insensitive redirect resolution
        assert!(parse_http_url_authority("http://[evil.com]:8080/").is_err());
        assert!(parse_http_url_authority("http://[]/").is_err());
        assert!(parse_http_url_authority("http://[not:an:ipv6]/").is_err());
        assert_eq!(
            parse_http_url_authority("https://[2001:DB8::1]:8443/ok"),
            Ok(("[2001:db8::1]".to_string(), 8443))
        );

        assert_eq!(
            rewrite_duckduckgo_proxy_url("https://duckduckgo.com/?q=rust"),
            "https://html.duckduckgo.com/html/?q=rust"
        );
        assert_eq!(
            rewrite_duckduckgo_proxy_url("https://www.duckduckgo.com/?q=rust"),
            "https://html.duckduckgo.com/html/?q=rust"
        );
        assert_eq!(
            rewrite_duckduckgo_proxy_url("https://evil.com/?r=duckduckgo.com&q=rust"),
            "https://evil.com/?r=duckduckgo.com&q=rust"
        );
        assert_eq!(
            rewrite_duckduckgo_proxy_url("https://notduckduckgo.com/?q=rust"),
            "https://notduckduckgo.com/?q=rust"
        );

        assert_eq!(
            resolve_redirect_url("https://example.com/a", "HTTPS://Other.Test/path"),
            Some("https://Other.Test/path".to_string())
        );
        assert_eq!(
            resolve_redirect_url("HTTP://example.com/a", "//cdn.example.com/x"),
            Some("http://cdn.example.com/x".to_string())
        );
        assert_eq!(resolve_redirect_url("https://example.com/", "javascript:alert(1)"), None);

        // 3. Keep-Alive pipelined requests preserve residual bytes without desynchronization
        let cfg = ServerConfig::new(54331);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let client_handle = std::thread::spawn(move || {
            let mut client = TcpStream::connect(addr).expect("connect");
            let pipelined = concat!(
                "POST /api/one HTTP/1.1\r\nHost: 127.0.0.1:54331\r\nContent-Length: 2\r\n\r\n{}",
                "GET /api/two HTTP/1.1\r\nHost: 127.0.0.1:54331\r\nConnection: close\r\n\r\n"
            );
            client.write_all(pipelined.as_bytes()).expect("write pipelined");
            client
        });
        let (mut server_stream, _) = listener.accept().expect("accept");
        let mut residual = Zeroizing::new(Vec::new());
        let r1 = read_http_request(&mut server_stream, Duration::from_secs(2), &cfg, &mut residual)
            .map_err(|resp| resp.status)
            .expect("req1 ok")
            .expect("req1 some");
        assert_eq!(r1.path, "/api/one");
        assert_eq!(r1.body.as_slice(), b"{}");
        assert!(!residual.is_empty());
        let r2 = read_http_request(&mut server_stream, Duration::from_secs(2), &cfg, &mut residual)
            .map_err(|resp| resp.status)
            .expect("req2 ok")
            .expect("req2 some");
        assert_eq!(r2.path, "/api/two");
        assert!(residual.is_empty());
        let _ = client_handle.join();

        // 4. /browser/<slug> CSP nonce (no unsafe-inline in script-src), path confinement, unified bookmarks
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let tmp_dir = std::env::temp_dir().join(format!("singularity-rem1-{}", hex::encode(rnd)));
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(tmp_dir.clone()).expect("Launch isolated shell"),
        ));
        let host = "127.0.0.1:54331";
        let tok = Some(cfg.ipc_token.as_str());

        let page_req = make_req("GET", "/browser/flags", "", host, tok, None, "");
        let page_resp = dispatch_http_request(&page_req, &cfg, &shell);
        assert_eq!(page_resp.status, "200 OK");
        let csp = page_resp
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-security-policy"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        assert!(csp.contains("script-src 'self' 'nonce-"));
        assert!(!csp.contains("script-src 'unsafe-inline'"));
        assert!(csp.contains("connect-src 'self'"));
        assert!(csp.contains("frame-ancestors 'self'"));
        let page_body = String::from_utf8_lossy(&page_resp.body);
        assert!(!page_body.contains("__CSP_NONCE__"));
        assert!(page_body.contains("<script nonce=\""));

        // Verify UNC / unconfined path rejection on downloads & extension review
        let bad_sha = make_req(
            "POST",
            "/api/downloads/verify_sha256",
            "",
            host,
            tok,
            None,
            r#"{"path":"\\\\attacker\\share\\a.bin","expected_sha256":"00"}"#,
        );
        assert_eq!(dispatch_http_request(&bad_sha, &cfg, &shell).status, "400 Bad Request");
        let bad_ext = make_req(
            "POST",
            "/api/extensions/stage_review",
            "",
            host,
            tok,
            None,
            r#"{"path":"\\\\.\\PhysicalDrive0"}"#,
        );
        assert_eq!(dispatch_http_request(&bad_ext, &cfg, &shell).status, "400 Bad Request");

        // Unified /api/bookmarks/add & /api/bookmarks/delete synchronize bookmarks_store + profile.bookmarks
        let bm_add = make_req(
            "POST",
            "/api/bookmarks/add",
            "",
            host,
            tok,
            None,
            r#"{"title":"Unified BM","url":"https://example.org/unified","tags":["dev"]}"#,
        );
        let bm_add_resp = dispatch_http_request(&bm_add, &cfg, &shell);
        assert_eq!(bm_add_resp.status, "200 OK");
        let bm_add_json: serde_json::Value = serde_json::from_slice(&bm_add_resp.body).unwrap();
        assert_eq!(bm_add_json["ok"], true);
        let bm_id = bm_add_json["id"].as_str().expect("bookmark id").to_string();
        assert!(bm_add_json["bookmarks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["url"] == "https://example.org/unified"));
        let bm_tree = make_req("GET", "/api/bookmarks/tree", "", host, tok, None, "");
        let bm_tree_resp = dispatch_http_request(&bm_tree, &cfg, &shell);
        assert!(String::from_utf8_lossy(&bm_tree_resp.body).contains("https://example.org/unified"));

        let bm_del = make_req(
            "POST",
            "/api/bookmarks/delete",
            "",
            host,
            tok,
            None,
            &serde_json::json!({ "id": bm_id }).to_string(),
        );
        let bm_del_resp = dispatch_http_request(&bm_del, &cfg, &shell);
        assert_eq!(bm_del_resp.status, "200 OK");
        let bm_del_json: serde_json::Value = serde_json::from_slice(&bm_del_resp.body).unwrap();
        assert!(bm_del_json["bookmarks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b["url"] != "https://example.org/unified"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_local_media_magic_bytes_svg_lru_ingest_and_http_route() {
        // 1. Magic byte detection (PNG, JPEG, WEBP, GIF, ICO, BMP, AVIF) & spoofing rejection
        let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01".to_vec();
        let jpg_bytes = b"\xFF\xD8\xFF\xE0\x00\x10JFIF".to_vec();
        let webp_bytes = b"RIFF\x18\x00\x00\x00WEBPVP8 ".to_vec();
        let gif_bytes = b"GIF89a\x01\x00\x01\x00".to_vec();
        let ico_bytes = b"\x00\x00\x01\x00\x01\x00\x10\x10".to_vec();
        let bmp_bytes = b"BM\x36\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00".to_vec();
        let avif_bytes = b"\x00\x00\x00\x1cftypavif\x00\x00\x00\x00".to_vec();

        assert_eq!(detect_image_magic_mime(&png_bytes), Some("image/png"));
        assert_eq!(detect_image_magic_mime(&jpg_bytes), Some("image/jpeg"));
        assert_eq!(detect_image_magic_mime(&webp_bytes), Some("image/webp"));
        assert_eq!(detect_image_magic_mime(&gif_bytes), Some("image/gif"));
        assert_eq!(detect_image_magic_mime(&ico_bytes), Some("image/x-icon"));
        assert_eq!(detect_image_magic_mime(&bmp_bytes), Some("image/bmp"));
        assert_eq!(detect_image_magic_mime(&avif_bytes), Some("image/avif"));
        assert_eq!(detect_image_magic_mime(b"<html><body>xss</body></html>"), None);
        assert_eq!(detect_image_magic_mime(b"MZ\x90\x00\x03\x00\x00\x00"), None);
        assert_eq!(detect_image_magic_mime(b"PK\x03\x04\x14\x00\x00\x00"), None);

        // 2. Safe SVG vs unsafe SVG (<script>, on*, <foreignObject>)
        let safe_svg = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6" fill="#f0b254"/></svg>"##;
        assert_eq!(validate_local_image_bytes(safe_svg), Some("image/svg+xml"));
        assert_eq!(
            validate_local_image_bytes(br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#),
            None
        );
        assert_eq!(
            validate_local_image_bytes(br#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><rect width="10" height="10"/></svg>"#),
            None
        );
        assert_eq!(
            validate_local_image_bytes(br#"<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><body xmlns="http://www.w3.org/1999/xhtml">x</body></foreignObject></svg>"#),
            None
        );

        // 3. Bounded LRU eviction in LocalMediaStore
        let mut lru = LocalMediaStore::default();
        let mut ids = Vec::new();
        for i in 0..(MAX_LOCAL_MEDIA_ENTRIES + 2) {
            let id = lru
                .insert(png_bytes.clone(), "image/png", format!("img_{i}.png"))
                .expect("insert");
            ids.push(id);
        }
        assert_eq!(lru.entries.len(), MAX_LOCAL_MEDIA_ENTRIES);
        assert!(lru.get(&ids[0]).is_none(), "oldest entry must be evicted");
        assert!(lru.get(&ids[1]).is_none(), "second oldest must be evicted");
        assert!(lru.get(ids.last().unwrap()).is_some(), "newest entry present");
        assert!(lru.remove(ids.last().unwrap()));
        assert!(lru.get(ids.last().unwrap()).is_none());

        // 4. Local file ingestion: valid image, spoofed .png, traversal/UNC rejected
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let tmp_dir = std::env::temp_dir().join(format!("singularity-media-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&tmp_dir).expect("mkdir");
        let valid_png_path = tmp_dir.join("sample.png");
        let spoofed_png_path = tmp_dir.join("spoof.png");
        std::fs::write(&valid_png_path, &png_bytes).expect("write png");
        std::fs::write(&spoofed_png_path, b"<html>not a png</html>").expect("write spoof");

        let cfg = ServerConfig::new(54339);
        let (stored_id, stored_name, stored_mime, stored_size) =
            ingest_dropped_local_image(&valid_png_path, &cfg.local_media_store)
                .expect("valid png ingest");
        assert!(is_valid_local_media_id(&stored_id));
        assert_eq!(stored_name, "sample.png");
        assert_eq!(stored_mime, "image/png");
        assert_eq!(stored_size, png_bytes.len());

        assert!(ingest_dropped_local_image(&spoofed_png_path, &cfg.local_media_store).is_err());
        assert!(ingest_dropped_local_image(Path::new(r"\\evil\share\a.png"), &cfg.local_media_store).is_err());
        assert!(ingest_dropped_local_image(Path::new("relative.png"), &cfg.local_media_store).is_err());

        // 5. Data-URL ingestion (allows raster base64, rejects SVG data URL)
        use base64::Engine as _;
        let data_png = format!(
            "data:image/png;base64,{}",
            base64::engine::general_purpose::STANDARD.encode(&png_bytes)
        );
        let (data_id, _, data_mime, _) =
            ingest_dropped_data_image(&data_png, &cfg.local_media_store).expect("data png");
        assert!(is_valid_local_media_id(&data_id));
        assert_eq!(data_mime, "image/png");
        let data_svg = format!(
            "data:image/svg+xml;base64,{}",
            base64::engine::general_purpose::STANDARD.encode(safe_svg)
        );
        assert!(ingest_dropped_data_image(&data_svg, &cfg.local_media_store).is_err());

        // 6. Hardened HTTP route `GET /api/local_media`
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(tmp_dir.join("profile")).expect("shell"),
        ));
        let host = "127.0.0.1:54339";
        let q = format!("id={stored_id}");

        // 405 on POST
        let post_req = make_req("POST", "/api/local_media", &q, host, Some(&cfg.ipc_token), None, "");
        assert_eq!(dispatch_http_request(&post_req, &cfg, &shell).status, "405 Method Not Allowed");

        // 401 unauthenticated
        let unauth_req = make_req("GET", "/api/local_media", &q, host, None, None, "");
        assert_eq!(dispatch_http_request(&unauth_req, &cfg, &shell).status, "401 Unauthorized");

        // 403 bad Host
        let bad_host = make_req("GET", "/api/local_media", &q, "evil.example:54339", Some(&cfg.ipc_token), None, "");
        assert_eq!(dispatch_http_request(&bad_host, &cfg, &shell).status, "403 Forbidden");

        // 403 cross-site Sec-Fetch-Site
        let mut cross_site = make_req("GET", "/api/local_media", &q, host, Some(&cfg.ipc_token), None, "");
        cross_site.headers.insert("sec-fetch-site".to_string(), "cross-site".to_string());
        assert_eq!(dispatch_http_request(&cross_site, &cfg, &shell).status, "403 Forbidden");

        // 400 malformed ID
        let bad_id = make_req("GET", "/api/local_media", "id=../etc/passwd", host, Some(&cfg.ipc_token), None, "");
        assert_eq!(dispatch_http_request(&bad_id, &cfg, &shell).status, "400 Bad Request");

        // 404 unknown valid-format ID
        let missing = make_req("GET", "/api/local_media", "id=00000000000000000000000000000000", host, Some(&cfg.ipc_token), None, "");
        assert_eq!(dispatch_http_request(&missing, &cfg, &shell).status, "404 Not Found");

        // 200 OK with HttpOnly `singularity_sid` session cookie + strict sandbox headers
        let mut cookie_req = make_req("GET", "/api/local_media", &q, host, None, None, "");
        cookie_req.headers.insert(
            "cookie".to_string(),
            format!("singularity_sid={}", cfg.session_cookie),
        );
        let ok_resp = dispatch_http_request(&cookie_req, &cfg, &shell);
        assert_eq!(ok_resp.status, "200 OK");
        assert_eq!(ok_resp.content_type, "image/png");
        assert_eq!(ok_resp.body.as_slice(), png_bytes.as_slice());
        let find_hdr = |name: &str| -> Option<&str> {
            ok_resp
                .extra_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(
            find_hdr("content-security-policy"),
            Some("default-src 'none'; sandbox")
        );
        assert_eq!(find_hdr("x-content-type-options"), Some("nosniff"));
        assert_eq!(find_hdr("cache-control"), Some("private, no-store"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
