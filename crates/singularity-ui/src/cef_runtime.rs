//! Pure Chromium Embedded Framework (CEF) Runtime Engine for Singularity Browser on Windows.
//!
//! Replaces Microsoft Edge WebView2 (`wry` / `msedgewebview2.exe`) completely with pure
//! Chromium (`libcef.dll` via `cef` 150.2.1 / branch 7871 with proprietary H.264/AAC/HEVC codecs):
//! - **Single Chromium Browser Process** shared across ALL Singularity windows & tabs
//!   (one GPU process, one Network Service, one Storage Service — eliminates multi-window
//!   WebView2 process-tree duplication!).
//! - **Zero Microsoft Edge bloat**: disables `BackForwardCache`, `OptimizationHints`, `MediaRouter`,
//!   `Translate`, `AutofillServerCommunication`, component updates, background networking, uses
//!   Chromium's native process-per-site-instance isolation + `--js-flags=--max-semi-space-size=32`,
//!   and caps disk/media caches at 64 MiB.
//! - **Real Chromium Network-Layer uBlock Blocker**: cancels ads & trackers in
//!   `ResourceRequestHandler::on_before_resource_load` BEFORE Chromium connects or allocates RAM.
//! - **Native V8 `window.ipc.postMessage` + Document-Start Injection**: binds `window.ipc` and runs
//!   content/start-paused scripts inside `RenderProcessHandler::on_context_created` BEFORE page JS.
//! - **External Message Pump**: runs CEF's UI work on the exact same Win32 thread as `tao` via
//!   `on_schedule_message_pump_work` (zero busy polling, zero cross-thread HWND focus bugs).

#![cfg(target_os = "windows")]

use crate::roaming_store::{
    classify_auth_cookie, classify_tracker_or_malicious_cookie, is_google_accounts_domain,
    is_protected_session_or_functional_cookie, is_transient_google_login_cookie, unix_now,
    CookieThreatKind, EncryptedAuthTokenRecord,
};
use crate::shell::SingularityBrowserShell;
use base64::Engine as _;
use cef::*;
use singularity_core::cache::{
    canonicalize_static_cdn_url, ShardedStaticAssetCache, StaticAssetEntry, StaticAssetMetadata,
};
use singularity_core::{FilterDecision, NetworkResourceType, SystemMemorySnapshot};
use singularity_net_mullvad::AtomicSocketKillSwitch;
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use zeroize::Zeroizing;

const WINDOWS_TO_UNIX_EPOCH_US: i64 = 11_644_473_600_000_000;
const IPC_MESSAGE_NAME: &str = "sg_ipc";
const LEGACY_IPC_MESSAGE_NAME: &str = "singularity_ipc";
const EXT_BRIDGE_MESSAGE_NAME: &str = "sg_ext_bridge";
const PW_FORM_MESSAGE_NAME: &str = "sg_pw_form_submit";
const AUDIO_STATE_MESSAGE_NAME: &str = "sg_audio_state";
const MEDIA_PROGRESS_MESSAGE_NAME: &str = "sg_media_progress";
const LINK_INTENT_MESSAGE_NAME: &str = "sg_link_intent";
const PAGE_HTML_SNAPSHOT_MESSAGE_NAME: &str = "sg_page_html_snapshot";
const PAGE_HTML_SNAPSHOT_REQUEST_MESSAGE_NAME: &str = "sg_req_page_html_snapshot";
const CWS_BRIDGE_MESSAGE_NAME: &str = "sg_cws_bridge";
const CWS_REPLY_MESSAGE_NAME: &str = "sg_cws_reply";
const TAB_CAPTURE_PCM_MESSAGE_NAME: &str = "sg_tab_capture_pcm";
const MAX_PAGE_HTML_SNAPSHOT_BYTES: usize = 32 * 1024 * 1024;
/// OLED Pure Black (`#000000`) base canvas strictly for Singularity's own UI chrome & DevTools.
const CEF_UI_BACKGROUND_COLOR: u32 = 0xFF00_0000;
/// Standard W3C/Chromium opaque white (`#FFFFFF`) base canvas for web content, web popups,
/// OAuth dialogs, and Chrome extension popups. Using `#000000` on web documents makes sites
/// without an explicit `html`/`body` `background-color` render dark/black text on a pure black
/// canvas (appearing completely black until overridden by Dark Reader). With `#FFFFFF`, light
/// pages remain readable while dark-aware pages (`prefers-color-scheme: dark` / `color-scheme: dark`)
/// still render their native dark canvas cleanly.
const CEF_WEB_BACKGROUND_COLOR: u32 = 0xFFFF_FFFF;

#[inline]
const fn cef_browser_background_color(is_ui: bool) -> u32 {
    if is_ui {
        CEF_UI_BACKGROUND_COLOR
    } else {
        CEF_WEB_BACKGROUND_COLOR
    }
}

fn monotonic_millis() -> u64 {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    let epoch = START.get_or_init(std::time::Instant::now);
    (epoch.elapsed().as_millis() as u64).saturating_add(1)
}

#[link(name = "user32")]
extern "system" {
    fn SetWindowPos(
        hwnd: *mut core::ffi::c_void,
        hwnd_insert_after: *mut core::ffi::c_void,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        uflags: u32,
    ) -> i32;
    fn ShowWindow(hwnd: *mut core::ffi::c_void, n_cmd_show: i32) -> i32;
    fn InvalidateRect(
        hwnd: *mut core::ffi::c_void,
        lp_rect: *const core::ffi::c_void,
        b_erase: i32,
    ) -> i32;
    fn RedrawWindow(
        hwnd: *mut core::ffi::c_void,
        lprc_update: *const core::ffi::c_void,
        hrgn_update: *mut core::ffi::c_void,
        flags: u32,
    ) -> i32;
    fn GetFocus() -> *mut core::ffi::c_void;
    fn SetFocus(hwnd: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    fn GetAsyncKeyState(vkey: i32) -> i16;
    fn IsWindow(hwnd: *mut core::ffi::c_void) -> i32;
    fn IsWindowVisible(hwnd: *mut core::ffi::c_void) -> i32;
    fn DestroyWindow(hwnd: *mut core::ffi::c_void) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut core::ffi::c_void;
    fn K32EmptyWorkingSet(hprocess: *mut core::ffi::c_void) -> i32;
    fn CreatePipe(
        h_read_pipe: *mut *mut core::ffi::c_void,
        h_write_pipe: *mut *mut core::ffi::c_void,
        lp_pipe_attributes: *const core::ffi::c_void,
        n_size: u32,
    ) -> i32;
    fn ReadFile(
        h_file: *mut core::ffi::c_void,
        lp_buffer: *mut u8,
        n_number_of_bytes_to_read: u32,
        lp_number_of_bytes_read: *mut u32,
        lp_overlapped: *mut core::ffi::c_void,
    ) -> i32;
    fn WriteFile(
        h_file: *mut core::ffi::c_void,
        lp_buffer: *const u8,
        n_number_of_bytes_to_write: u32,
        lp_number_of_bytes_written: *mut u32,
        lp_overlapped: *mut core::ffi::c_void,
    ) -> i32;
    fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
}

/// Releases idle working-set pages back to Windows when a window is minimized or idle.
pub fn trim_process_working_set() {
    unsafe {
        let _ = K32EmptyWorkingSet(GetCurrentProcess());
    }
}

static LAST_FREEZE_WS_TRIM_MS: AtomicU64 = AtomicU64::new(0);
static ALL_WINDOWS_MINIMIZED_FOR_TRIM: AtomicBool = AtomicBool::new(false);
static CEF_ROOT_CACHE_DIR: OnceLock<PathBuf> = OnceLock::new();
static STATIC_ASSET_CACHE: OnceLock<ShardedStaticAssetCache> = OnceLock::new();
const MAX_STATIC_ASSET_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_SINGLEFLIGHT_WAITERS: usize = 16;

type SingleflightMap = HashMap<(String, String), Vec<Callback>>;
static STATIC_SINGLEFLIGHT: OnceLock<Mutex<SingleflightMap>> = OnceLock::new();

#[inline]
fn static_asset_cache() -> &'static ShardedStaticAssetCache {
    STATIC_ASSET_CACHE.get_or_init(ShardedStaticAssetCache::default)
}

#[inline]
fn static_singleflight_map() -> &'static Mutex<SingleflightMap> {
    STATIC_SINGLEFLIGHT.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns total accounted RAM bytes held in the in-memory static CDN asset cache.
pub fn static_asset_cache_bytes() -> usize {
    STATIC_ASSET_CACHE
        .get()
        .map(ShardedStaticAssetCache::total_bytes)
        .unwrap_or(0)
}

/// Clears all entries from the in-memory static CDN asset cache.
pub fn clear_static_asset_cache() {
    if let Some(cache) = STATIC_ASSET_CACHE.get() {
        let _ = cache.clear_all();
    }
    if let Some(sf) = STATIC_SINGLEFLIGHT.get() {
        let waiters: Vec<Callback> = sf
            .lock()
            .ok()
            .map(|mut map| map.drain().flat_map(|(_, v)| v).collect())
            .unwrap_or_default();
        for cb in waiters {
            cb.cont();
        }
    }
}

fn wake_singleflight_waiters(key: &(String, String)) {
    let waiters: Vec<Callback> = static_singleflight_map()
        .lock()
        .ok()
        .and_then(|mut map| map.remove(key))
        .unwrap_or_default();
    for cb in waiters {
        cb.cont();
    }
}

struct SingleflightLeaderGuard {
    key: Option<(String, String)>,
}

impl SingleflightLeaderGuard {
    fn new(key: (String, String)) -> Self {
        Self { key: Some(key) }
    }

    fn complete(&mut self) {
        if let Some(key) = self.key.take() {
            wake_singleflight_waiters(&key);
        }
    }
}

impl Drop for SingleflightLeaderGuard {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            wake_singleflight_waiters(&key);
        }
    }
}

/// Trims the OS working set of a specific frozen child renderer PID.
/// Strictly refuses PID 0 and the parent browser process PID (`std::process::id()`).
pub fn trim_frozen_renderer_working_set(pid: u32) -> bool {
    if pid == 0 || pid == std::process::id() {
        return false;
    }
    const PROCESS_SET_QUOTA: u32 = 0x0100;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(
            desired_access: u32,
            inherit_handle: i32,
            process_id: u32,
        ) -> *mut core::ffi::c_void;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
        fn K32EmptyWorkingSet(process: *mut core::ffi::c_void) -> i32;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let ok = K32EmptyWorkingSet(handle) != 0;
        let _ = CloseHandle(handle);
        ok
    }
}

/// Resolves the owning child renderer PID for `hwnd` (if distinct from the browser process)
/// and trims its OS working set.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn trim_frozen_renderer_working_set_for_hwnd(hwnd: *mut core::ffi::c_void) -> bool {
    if hwnd.is_null() {
        return false;
    }
    #[link(name = "user32")]
    extern "system" {
        fn IsWindow(h_wnd: *mut core::ffi::c_void) -> i32;
        fn GetWindowThreadProcessId(
            h_wnd: *mut core::ffi::c_void,
            lpdw_process_id: *mut u32,
        ) -> u32;
    }
    unsafe {
        if IsWindow(hwnd) == 0 {
            return false;
        }
        let mut pid: u32 = 0;
        let _ = GetWindowThreadProcessId(hwnd, &mut pid);
        trim_frozen_renderer_working_set(pid)
    }
}

/// Stage-1.5 soft hibernation for background media tabs: triggers V8/Oilpan GC via CDP and pauses
/// purely decorative offscreen CSS/RAF animations WITHOUT calling `Page.setWebLifecycleState("frozen")`.
pub fn soft_hibernate_media_tab(browser: &CefBrowserHandle) -> bool {
    let gc_msg = br#"{"id":1,"method":"HeapProfiler.collectGarbage"}"#;
    let sent = browser.send_dev_tools_message(gc_msg);
    browser.evaluate_script(
        "(function(){try{document.querySelectorAll('.ytp-cinematics-canvas,#cinematics-container').forEach(function(el){el.style.animationPlayState='paused';});}catch(_){}})();",
    );
    sent
}

/// Updates whether all Singularity windows are currently minimized so background tab freezing
/// only trims the process working set (`K32EmptyWorkingSet`) while hidden, never mid-browsing.
pub fn set_all_windows_minimized_for_trim(minimized: bool) {
    ALL_WINDOWS_MINIMIZED_FOR_TRIM.store(minimized, Ordering::Release);
}

/// Debounced working-set trim invoked after Stage-2 tab freezing (at most once every 15s, strictly
/// when all windows are minimized) so frozen tab pages move out of RAM without causing active
/// foreground page-fault storms across `libcef.dll` and the UI shell.
fn trim_process_working_set_debounced() {
    if !ALL_WINDOWS_MINIMIZED_FOR_TRIM.load(Ordering::Acquire) {
        return;
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0);
    let prev = LAST_FREEZE_WS_TRIM_MS.load(Ordering::Relaxed);
    if now_ms.saturating_sub(prev) >= 15_000
        && LAST_FREEZE_WS_TRIM_MS
            .compare_exchange(prev, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    {
        trim_process_working_set();
    }
}

fn is_ctrl_or_mbutton_down_cef() -> bool {
    const VK_MBUTTON: i32 = 0x04;
    const VK_CONTROL: i32 = 0x11;
    unsafe {
        ((GetAsyncKeyState(VK_MBUTTON) as u16) & 0x8000) != 0
            || ((GetAsyncKeyState(VK_CONTROL) as u16) & 0x8000) != 0
    }
}

/// Snapshot of an open Singularity web tab exposed to Chrome Extensions (`chrome.tabs.query`).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ExtensionTabSnapshot {
    pub tab_id: u64,
    pub url: String,
    pub title: String,
    pub active: bool,
    pub audible: bool,
    pub pinned: bool,
}

/// Active web tab metadata passed to extension popups so `chrome.tabs.query` / `chrome.tabs.get`
/// resolve the real active site (fixes uBlock Origin "not a website", Proton Pass, and Shazam).
#[derive(Debug, Clone, Default)]
pub struct ActiveTabMeta {
    pub tab_id: u64,
    pub url: String,
    pub title: String,
    pub audible: bool,
    pub all_tabs: Vec<ExtensionTabSnapshot>,
}

/// Callback events emitted from CEF browser/client handlers into `server.rs`'s `tao` event loop.
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub enum CefCallbackEvent {
    BrowserCreated {
        tab_id: u64,
        is_ui: bool,
        hwnd: isize,
    },
    DestroyChildHwnd {
        hwnd: isize,
    },
    UiIpc(String),
    ContentIpc {
        tab_id: u64,
        body: String,
    },
    PageStarted {
        tab_id: u64,
        url: String,
    },
    PageFinished {
        tab_id: u64,
        url: String,
        http_status: i32,
    },
    LoadError {
        tab_id: u64,
        is_ui: bool,
        error_code: i32,
        error_text: String,
        failed_url: String,
    },
    RenderProcessTerminated {
        tab_id: u64,
        is_ui: bool,
        status: i32,
        error_code: i32,
        error_string: String,
    },
    ExtPopupPageFinished {
        url: String,
        http_status: i32,
    },
    ExtPopupLoadError {
        error_code: i32,
        error_text: String,
        failed_url: String,
    },
    ExtPopupRenderProcessTerminated {
        status: i32,
        error_code: i32,
        error_string: String,
    },
    AddressChanged {
        tab_id: u64,
        url: String,
    },
    TitleChanged {
        tab_id: u64,
        title: String,
    },
    FaviconChanged {
        tab_id: u64,
        favicon_url: String,
    },
    FullscreenChanged {
        tab_id: u64,
        enabled: bool,
    },
    OpenNewTab {
        url: String,
        background: bool,
        from_ui: bool,
    },
    OpenExtensionUrl {
        url: String,
    },
    ReloadActiveTab {
        bypass_cache: bool,
    },
    ExtensionPopupResized {
        width: u32,
        height: u32,
        dpr: f64,
        ready: bool,
    },
    PrismDownloadHandoffResult {
        download_id: u32,
        accepted: bool,
        filename: String,
        url: String,
        reason: Option<String>,
    },
    AdBlocked {
        tab_id: u64,
        blocked_url: String,
        domain: String,
    },
    PasswordFormSubmitted {
        tab_id: u64,
        origin: String,
        domain: String,
        username: String,
        password: Zeroizing<String>,
        is_registration: bool,
    },
    OpenDroppedLocalImage {
        tab_id: u64,
        path: PathBuf,
    },
    OpenDroppedDataImage {
        tab_id: u64,
        data_url: String,
    },
    DownloadStarted {
        download_id: u32,
        filename: String,
        path: String,
    },
    DownloadUpdated {
        cef_id: u32,
        url: String,
        filename: String,
        full_path: String,
        received_bytes: u64,
        total_bytes: Option<u64>,
        current_speed: u64,
        percent: i32,
        is_paused: bool,
        is_in_progress: bool,
        is_complete: bool,
        is_canceled: bool,
    },
    DownloadCompleted {
        download_id: u32,
        filename: String,
        path: String,
        success: bool,
    },
    NavigationStateChanged {
        tab_id: u64,
        can_go_back: bool,
        can_go_forward: bool,
        is_loading: bool,
    },
    NativeShortcut {
        tab_id: u64,
        action: String,
    },
    StatusMessage {
        tab_id: u64,
        value: String,
    },
    LoadingProgress {
        tab_id: u64,
        progress: f64,
    },
    AudioPlayingChanged {
        tab_id: u64,
        audible: bool,
    },
    MediaProgressChanged {
        tab_id: u64,
        url: String,
        media_time_ms: u64,
        scroll_y: u32,
        paused: bool,
        reset: bool,
    },
    LinkIntentCaptured {
        tab_id: u64,
        kind: String,
        href: String,
        title: String,
    },
    CloseExtensionPopup,
    PageContextMenu {
        tab_id: u64,
        x: i32,
        y: i32,
        page_url: String,
        link_url: String,
        src_url: String,
        selection_text: String,
        is_editable: bool,
        can_go_back: bool,
        can_go_forward: bool,
    },
    SecurityInfoChanged {
        tab_id: u64,
        scheme: String,
        is_secure: bool,
        cert_status_bits: u32,
        tls_version: String,
        subject: String,
        issuer: String,
        valid_start_unix: i64,
        valid_expiry_unix: i64,
    },
    FindResult {
        tab_id: u64,
        count: i32,
        active_match_ordinal: i32,
        final_update: bool,
    },
    PageHtmlSnapshot {
        tab_id: u64,
        request_id: String,
        html: String,
    },
    PermissionRequested {
        tab_id: u64,
        prompt_id: u64,
        origin: String,
        kinds: Vec<String>,
    },
    ExternalProtocolRequested {
        tab_id: u64,
        url: String,
        scheme: String,
        origin: String,
    },
    ChromeWebStoreRequest {
        tab_id: u64,
        req_id: String,
        op: String,
        ext_id: String,
        enabled: bool,
    },
    ChromeWebStoreInstallFinished {
        tab_id: u64,
        req_id: String,
        ext_id: String,
        result: Result<crate::extensions::ChromeExtensionInfo, String>,
    },
    ChromeWebStoreOpFinished {
        tab_id: u64,
        req_id: String,
        op: String,
        ext_id: String,
        ext_name: String,
        enabled: bool,
        result: Result<(), String>,
    },
    ExtensionTabCapturePcm {
        session_id: String,
        sample_rate: u32,
        channels: u16,
        pcm_b64: String,
    },
    SetTabAudioMuted {
        tab_id: u64,
        muted: bool,
    },
}

impl std::fmt::Debug for CefCallbackEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BrowserCreated { tab_id, is_ui, hwnd } => f
                .debug_struct("BrowserCreated")
                .field("tab_id", tab_id)
                .field("is_ui", is_ui)
                .field("hwnd", hwnd)
                .finish(),
            Self::DestroyChildHwnd { hwnd } => f
                .debug_struct("DestroyChildHwnd")
                .field("hwnd", hwnd)
                .finish(),
            Self::UiIpc(s) => f.debug_tuple("UiIpc").field(&s.len()).finish(),
            Self::ContentIpc { tab_id, body } => f
                .debug_struct("ContentIpc")
                .field("tab_id", tab_id)
                .field("body_len", &body.len())
                .finish(),
            Self::PageStarted { tab_id, url } => f
                .debug_struct("PageStarted")
                .field("tab_id", tab_id)
                .field("url", url)
                .finish(),
            Self::PageFinished { tab_id, url, http_status } => f
                .debug_struct("PageFinished")
                .field("tab_id", tab_id)
                .field("url", url)
                .field("http_status", http_status)
                .finish(),
            Self::LoadError { tab_id, is_ui, error_code, error_text, failed_url } => f
                .debug_struct("LoadError")
                .field("tab_id", tab_id)
                .field("is_ui", is_ui)
                .field("error_code", error_code)
                .field("error_text", error_text)
                .field("failed_url", failed_url)
                .finish(),
            Self::RenderProcessTerminated { tab_id, is_ui, status, error_code, error_string } => f
                .debug_struct("RenderProcessTerminated")
                .field("tab_id", tab_id)
                .field("is_ui", is_ui)
                .field("status", status)
                .field("error_code", error_code)
                .field("error_string", error_string)
                .finish(),
            Self::ExtPopupPageFinished { url, http_status } => f
                .debug_struct("ExtPopupPageFinished")
                .field("url", url)
                .field("http_status", http_status)
                .finish(),
            Self::ExtPopupLoadError { error_code, error_text, failed_url } => f
                .debug_struct("ExtPopupLoadError")
                .field("error_code", error_code)
                .field("error_text", error_text)
                .field("failed_url", failed_url)
                .finish(),
            Self::ExtPopupRenderProcessTerminated { status, error_code, error_string } => f
                .debug_struct("ExtPopupRenderProcessTerminated")
                .field("status", status)
                .field("error_code", error_code)
                .field("error_string", error_string)
                .finish(),
            Self::AddressChanged { tab_id, url } => f
                .debug_struct("AddressChanged")
                .field("tab_id", tab_id)
                .field("url", url)
                .finish(),
            Self::TitleChanged { tab_id, title } => f
                .debug_struct("TitleChanged")
                .field("tab_id", tab_id)
                .field("title", title)
                .finish(),
            Self::FaviconChanged { tab_id, favicon_url } => f
                .debug_struct("FaviconChanged")
                .field("tab_id", tab_id)
                .field("favicon_url", favicon_url)
                .finish(),
            Self::FullscreenChanged { tab_id, enabled } => f
                .debug_struct("FullscreenChanged")
                .field("tab_id", tab_id)
                .field("enabled", enabled)
                .finish(),
            Self::OpenNewTab { url, background, from_ui } => f
                .debug_struct("OpenNewTab")
                .field("url", url)
                .field("background", background)
                .field("from_ui", from_ui)
                .finish(),
            Self::OpenExtensionUrl { url } => f
                .debug_struct("OpenExtensionUrl")
                .field("url", url)
                .finish(),
            Self::ReloadActiveTab { bypass_cache } => f
                .debug_struct("ReloadActiveTab")
                .field("bypass_cache", bypass_cache)
                .finish(),
            Self::ExtensionPopupResized {
                width,
                height,
                dpr,
                ready,
            } => f
                .debug_struct("ExtensionPopupResized")
                .field("width", width)
                .field("height", height)
                .field("dpr", dpr)
                .field("ready", ready)
                .finish(),
            Self::PrismDownloadHandoffResult {
                download_id,
                accepted,
                filename,
                url,
                reason,
            } => f
                .debug_struct("PrismDownloadHandoffResult")
                .field("download_id", download_id)
                .field("accepted", accepted)
                .field("filename", filename)
                .field("url", url)
                .field("reason", reason)
                .finish(),
            Self::AdBlocked { tab_id, blocked_url, domain } => f
                .debug_struct("AdBlocked")
                .field("tab_id", tab_id)
                .field("blocked_url", blocked_url)
                .field("domain", domain)
                .finish(),
            Self::PasswordFormSubmitted {
                tab_id,
                origin,
                domain,
                username,
                password: _,
                is_registration,
            } => f
                .debug_struct("PasswordFormSubmitted")
                .field("tab_id", tab_id)
                .field("origin", origin)
                .field("domain", domain)
                .field("username_len", &username.len())
                .field("password", &"<redacted>")
                .field("is_registration", is_registration)
                .finish(),
            Self::OpenDroppedLocalImage { tab_id, path } => f
                .debug_struct("OpenDroppedLocalImage")
                .field("tab_id", tab_id)
                .field("path", path)
                .finish(),
            Self::OpenDroppedDataImage { tab_id, data_url } => f
                .debug_struct("OpenDroppedDataImage")
                .field("tab_id", tab_id)
                .field("data_url_len", &data_url.len())
                .finish(),
            Self::DownloadStarted { download_id, filename, path } => f
                .debug_struct("DownloadStarted")
                .field("download_id", download_id)
                .field("filename", filename)
                .field("path", path)
                .finish(),
            Self::DownloadUpdated {
                cef_id,
                url,
                filename,
                full_path,
                received_bytes,
                total_bytes,
                current_speed,
                percent,
                is_paused,
                is_in_progress,
                is_complete,
                is_canceled,
            } => f
                .debug_struct("DownloadUpdated")
                .field("cef_id", cef_id)
                .field("url", url)
                .field("filename", filename)
                .field("full_path", full_path)
                .field("received_bytes", received_bytes)
                .field("total_bytes", total_bytes)
                .field("current_speed", current_speed)
                .field("percent", percent)
                .field("is_paused", is_paused)
                .field("is_in_progress", is_in_progress)
                .field("is_complete", is_complete)
                .field("is_canceled", is_canceled)
                .finish(),
            Self::DownloadCompleted { download_id, filename, path, success } => f
                .debug_struct("DownloadCompleted")
                .field("download_id", download_id)
                .field("filename", filename)
                .field("path", path)
                .field("success", success)
                .finish(),
            Self::NavigationStateChanged {
                tab_id,
                can_go_back,
                can_go_forward,
                is_loading,
            } => f
                .debug_struct("NavigationStateChanged")
                .field("tab_id", tab_id)
                .field("can_go_back", can_go_back)
                .field("can_go_forward", can_go_forward)
                .field("is_loading", is_loading)
                .finish(),
            Self::NativeShortcut { tab_id, action } => f
                .debug_struct("NativeShortcut")
                .field("tab_id", tab_id)
                .field("action", action)
                .finish(),
            Self::StatusMessage { tab_id, value } => f
                .debug_struct("StatusMessage")
                .field("tab_id", tab_id)
                .field("value", value)
                .finish(),
            Self::LoadingProgress { tab_id, progress } => f
                .debug_struct("LoadingProgress")
                .field("tab_id", tab_id)
                .field("progress", progress)
                .finish(),
            Self::AudioPlayingChanged { tab_id, audible } => f
                .debug_struct("AudioPlayingChanged")
                .field("tab_id", tab_id)
                .field("audible", audible)
                .finish(),
            Self::MediaProgressChanged {
                tab_id,
                url,
                media_time_ms,
                scroll_y,
                paused,
                reset,
            } => f
                .debug_struct("MediaProgressChanged")
                .field("tab_id", tab_id)
                .field("url", url)
                .field("media_time_ms", media_time_ms)
                .field("scroll_y", scroll_y)
                .field("paused", paused)
                .field("reset", reset)
                .finish(),
            Self::LinkIntentCaptured {
                tab_id,
                kind,
                href,
                title,
            } => f
                .debug_struct("LinkIntentCaptured")
                .field("tab_id", tab_id)
                .field("kind", kind)
                .field("href", href)
                .field("title", title)
                .finish(),
            Self::CloseExtensionPopup => f.write_str("CloseExtensionPopup"),
            Self::PageContextMenu {
                tab_id,
                x,
                y,
                is_editable,
                ..
            } => f
                .debug_struct("PageContextMenu")
                .field("tab_id", tab_id)
                .field("x", x)
                .field("y", y)
                .field("is_editable", is_editable)
                .finish(),
            Self::SecurityInfoChanged {
                tab_id,
                scheme,
                is_secure,
                cert_status_bits,
                tls_version,
                ..
            } => f
                .debug_struct("SecurityInfoChanged")
                .field("tab_id", tab_id)
                .field("scheme", scheme)
                .field("is_secure", is_secure)
                .field("cert_status_bits", cert_status_bits)
                .field("tls_version", tls_version)
                .finish(),
            Self::FindResult {
                tab_id,
                count,
                active_match_ordinal,
                final_update,
            } => f
                .debug_struct("FindResult")
                .field("tab_id", tab_id)
                .field("count", count)
                .field("active_match_ordinal", active_match_ordinal)
                .field("final_update", final_update)
                .finish(),
            Self::PageHtmlSnapshot {
                tab_id,
                request_id,
                html,
            } => f
                .debug_struct("PageHtmlSnapshot")
                .field("tab_id", tab_id)
                .field("request_id", request_id)
                .field("html_len", &html.len())
                .finish(),
            Self::PermissionRequested {
                tab_id,
                prompt_id,
                origin,
                kinds,
            } => f
                .debug_struct("PermissionRequested")
                .field("tab_id", tab_id)
                .field("prompt_id", prompt_id)
                .field("origin", origin)
                .field("kinds", kinds)
                .finish(),
            Self::ExternalProtocolRequested {
                tab_id,
                url,
                scheme,
                origin,
            } => f
                .debug_struct("ExternalProtocolRequested")
                .field("tab_id", tab_id)
                .field("scheme", scheme)
                .field("origin", origin)
                .field("url_len", &url.len())
                .finish(),
            Self::ChromeWebStoreRequest {
                tab_id,
                req_id,
                op,
                ext_id,
                enabled,
            } => f
                .debug_struct("ChromeWebStoreRequest")
                .field("tab_id", tab_id)
                .field("req_id", req_id)
                .field("op", op)
                .field("ext_id", ext_id)
                .field("enabled", enabled)
                .finish(),
            Self::ChromeWebStoreInstallFinished {
                tab_id,
                req_id,
                ext_id,
                result,
            } => f
                .debug_struct("ChromeWebStoreInstallFinished")
                .field("tab_id", tab_id)
                .field("req_id", req_id)
                .field("ext_id", ext_id)
                .field("ok", &result.is_ok())
                .finish(),
            Self::ChromeWebStoreOpFinished {
                tab_id,
                req_id,
                op,
                ext_id,
                enabled,
                result,
                ..
            } => f
                .debug_struct("ChromeWebStoreOpFinished")
                .field("tab_id", tab_id)
                .field("req_id", req_id)
                .field("op", op)
                .field("ext_id", ext_id)
                .field("enabled", enabled)
                .field("ok", &result.is_ok())
                .finish(),
            Self::ExtensionTabCapturePcm {
                session_id,
                sample_rate,
                channels,
                pcm_b64,
            } => f
                .debug_struct("ExtensionTabCapturePcm")
                .field("session_id", session_id)
                .field("sample_rate", sample_rate)
                .field("channels", channels)
                .field("pcm_b64_len", &pcm_b64.len())
                .finish(),
            Self::SetTabAudioMuted { tab_id, muted } => f
                .debug_struct("SetTabAudioMuted")
                .field("tab_id", tab_id)
                .field("muted", muted)
                .finish(),
        }
    }
}

pub type CefEventSink = Arc<dyn Fn(CefCallbackEvent) + Send + Sync>;
pub type CefPumpCallback = Arc<dyn Fn(i64) + Send + Sync>;
/// Callback invoked on `BrowserProcessHandler::on_already_running_app_relaunch` when a second
/// `singularity.exe` launch (e.g. clicking a link as the OS default browser) hands off its URLs.
pub type CefRelaunchCallback = Arc<dyn Fn(Vec<String>, bool) + Send + Sync>;
pub type CefDownloadResolver = Arc<dyn Fn(&str, &str) -> (PathBuf, String) + Send + Sync>;

#[derive(Clone, Default)]
struct RendererBrowserConfig {
    is_ui: bool,
    is_ext_popup: bool,
    ui_port: u16,
    active_tab_id: u64,
    active_tab_url: String,
    active_tab_title: String,
    active_tab_audible: bool,
    all_tabs_json: String,
    init_script: String,
    resume_script: String,
}

thread_local! {
    static RENDERER_CONFIGS: RefCell<HashMap<i32, Arc<RendererBrowserConfig>>> =
        RefCell::new(HashMap::new());
}

/// Returns `true` for Singularity's own loopback UI session cookie (`singularity_sid` on
/// `127.0.0.1`, `localhost`, or `::1`), which authenticates internal shell endpoints such as
/// `/api/extensions/icon` and `/api/favicon` and must survive web cookie clears/hygiene sweeps.
#[inline]
fn is_singularity_loopback_session_cookie_cef(domain: &str, cookie_name: &str) -> bool {
    crate::roaming_store::is_singularity_loopback_session_cookie(domain, cookie_name)
}

#[inline]
fn is_valid_tab_capture_session_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

static BROWSER_TAB_CAPTURE_SESSIONS: OnceLock<Mutex<HashMap<i32, HashSet<String>>>> =
    OnceLock::new();
static CDP_TAB_CAPTURE_SESSIONS: OnceLock<Mutex<HashMap<String, HashSet<String>>>> =
    OnceLock::new();

fn register_browser_tab_capture_session(browser_id: i32, session_id: &str) {
    let map = BROWSER_TAB_CAPTURE_SESSIONS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut guard) = map.lock() {
        guard
            .entry(browser_id)
            .or_default()
            .insert(session_id.to_string());
    }
}

fn unregister_browser_tab_capture_session(session_id: &str) {
    if let Some(map) = BROWSER_TAB_CAPTURE_SESSIONS.get() {
        if let Ok(mut guard) = map.lock() {
            guard.retain(|_, set| {
                set.remove(session_id);
                !set.is_empty()
            });
        }
    }
}

fn stop_browser_tab_capture_sessions(browser_id: i32) {
    let sessions: Vec<String> = BROWSER_TAB_CAPTURE_SESSIONS
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|mut g| g.remove(&browser_id))
        .map(|s| s.into_iter().collect())
        .unwrap_or_default();
    for sid in sessions {
        crate::wasapi_loopback::stop_wasapi_loopback_capture(&sid);
    }
}

fn register_cdp_tab_capture_session(cdp_sid: &str, session_id: &str) {
    let map = CDP_TAB_CAPTURE_SESSIONS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut guard) = map.lock() {
        guard
            .entry(cdp_sid.to_string())
            .or_default()
            .insert(session_id.to_string());
    }
}

fn unregister_cdp_tab_capture_session(session_id: &str) {
    if let Some(map) = CDP_TAB_CAPTURE_SESSIONS.get() {
        if let Ok(mut guard) = map.lock() {
            guard.retain(|_, set| {
                set.remove(session_id);
                !set.is_empty()
            });
        }
    }
}

fn stop_cdp_tab_capture_sessions(cdp_sid: &str) {
    let sessions: Vec<String> = CDP_TAB_CAPTURE_SESSIONS
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|mut g| g.remove(cdp_sid))
        .map(|s| s.into_iter().collect())
        .unwrap_or_default();
    for sid in sessions {
        crate::wasapi_loopback::stop_wasapi_loopback_capture(&sid);
    }
}

fn stop_all_tab_capture_sessions() {
    if let Some(map) = BROWSER_TAB_CAPTURE_SESSIONS.get() {
        if let Ok(mut guard) = map.lock() {
            guard.clear();
        }
    }
    if let Some(map) = CDP_TAB_CAPTURE_SESSIONS.get() {
        if let Ok(mut guard) = map.lock() {
            guard.clear();
        }
    }
    crate::wasapi_loopback::stop_all_wasapi_loopback_captures();
}

fn cef_str_userfree(s: CefStringUserfree) -> String {
    CefString::from(&s).to_string()
}

use crate::common::{
    host_matches_domain_ci, starts_with_ignore_ascii_case, strip_prefix_ignore_ascii_case,
};

/// Strictly validates that `url` is the exact local UI shell document (`/` or `/index.html`,
/// including floating popover query `http://127.0.0.1:<ui_port>/?popover=1`) on
/// `http://127.0.0.1:<ui_port>`, strictly excluding `/api/*` (notably `/api/web_proxy`) and any
/// other route.
pub(crate) fn is_exact_local_ui_origin(url: &str, ui_port: u16) -> bool {
    if ui_port == 0 {
        return false;
    }
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F || b == b'\\') {
        return false;
    }
    let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "http://") else {
        return false;
    };
    let Some(after_host) = rest.strip_prefix("127.0.0.1:") else {
        return false;
    };
    let port_end = after_host
        .find(['/', '?', '#'])
        .unwrap_or(after_host.len());
    let port_str = &after_host[..port_end];
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
        || port_str.parse::<u16>().ok() != Some(ui_port)
    {
        return false;
    }
    let after_auth = &after_host[port_end..];
    let path = after_auth.split(['?', '#']).next().unwrap_or("");
    if path.to_ascii_lowercase().contains("/api/") {
        return false;
    }
    matches!(path, "" | "/" | "/index.html" | "/popover")
}

/// Decision for a main-frame navigation attempt inside `ui_browser` (the 80px chrome shell).
///
/// `ui_browser` MUST NEVER navigate away from `http://127.0.0.1:<bind_port>` (e.g. when the user
/// drags & drops a link or local file onto the tab bar / omnibar / window controls). Valid
/// external HTTP(S) links are redirected to a new focused web tab instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UiBrowserNavigationAction {
    AllowInUi,
    OpenInNewTab(String),
    BlockSilent,
}

/// Classifies a main-frame navigation target on `ui_browser`.
pub(crate) fn classify_ui_browser_navigation(url: &str, bind_port: u16) -> UiBrowserNavigationAction {
    let trimmed = url.trim();
    if is_exact_local_ui_origin(trimmed, bind_port) || trimmed.eq_ignore_ascii_case("about:blank") {
        return UiBrowserNavigationAction::AllowInUi;
    }
    if let Some((host, _)) = parse_http_host_port(trimmed) {
        if !is_blocked_local_ipc_url(trimmed, bind_port) && !is_local_or_ambiguous_host(&host) {
            return UiBrowserNavigationAction::OpenInNewTab(trimmed.to_string());
        }
    }
    UiBrowserNavigationAction::BlockSilent
}

const MAX_DROPPED_DATA_IMAGE_URL_LEN: usize = 32 * 1024 * 1024;
const DRAG_DROP_CORRELATION_TTL_SECS: u64 = 60;

/// Extracts up to `max_items` UTF-8 strings from a borrowed `CefStringList` without leaking
/// UTF-16 buffers allocated by `cef_string_list_value`.
fn extract_cef_string_list(list: &mut CefStringList, max_items: usize) -> Vec<String> {
    let raw_ptr: *mut sys::_cef_string_list_t = list.into();
    if raw_ptr.is_null() {
        return Vec::new();
    }
    let count = unsafe { sys::cef_string_list_size(raw_ptr) }.min(max_items);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut val: sys::cef_string_t = unsafe { std::mem::zeroed() };
        if unsafe { sys::cef_string_list_value(raw_ptr, i, &mut val) } > 0 {
            let s = CefString::from(std::ptr::from_ref(&val)).to_string();
            unsafe {
                sys::cef_string_utf16_clear(&mut val);
            }
            if !s.is_empty() {
                out.push(s);
            }
        } else {
            unsafe {
                sys::cef_string_utf16_clear(&mut val);
            }
        }
    }
    out
}

/// Strict allowlist of local image extensions permitted for drag-and-drop into the OLED viewer.
pub(crate) fn is_allowed_local_image_ext(path_or_name: &str) -> bool {
    let trimmed = path_or_name.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return false;
    }
    let Some(ext) = Path::new(trimmed).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "ico" | "avif" | "svg"
    )
}

/// Validates a safe raster `data:image/...;base64,...` URL dragged from a web page (rejects SVG).
pub(crate) fn is_safe_raster_data_image_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_DROPPED_DATA_IMAGE_URL_LEN
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return false;
    }
    let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "data:image/") else {
        return false;
    };
    let Some((meta, payload)) = rest.split_once(',') else {
        return false;
    };
    if payload.is_empty() {
        return false;
    }
    let meta_lower = meta.to_ascii_lowercase();
    let Some(subtype) = meta_lower.strip_suffix(";base64") else {
        return false;
    };
    matches!(
        subtype,
        "png" | "jpeg" | "jpg" | "webp" | "gif" | "bmp" | "avif" | "x-icon" | "vnd.microsoft.icon"
    )
}

/// Decodes a Chromium `file:///X:/...` URL into a normalized Windows local `PathBuf`.
/// Strictly rejects UNC paths (`file://server/...`), `..` traversal, NUL/control bytes,
/// query/fragment suffixes, and NTFS alternate data streams (`:`).
pub(crate) fn decode_local_file_url_to_path(url: &str) -> Option<PathBuf> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return None;
    }
    let rest = strip_prefix_ignore_ascii_case(trimmed, "file:///")?;
    // Reject `file:////server/...` (UNC share) or raw query/fragment markers
    if rest.starts_with('/') || rest.starts_with('\\') || rest.contains('?') || rest.contains('#') {
        return None;
    }
    let raw_bytes = rest.as_bytes();
    let mut decoded_bytes = Vec::with_capacity(raw_bytes.len());
    let mut i = 0usize;
    while i < raw_bytes.len() {
        if raw_bytes[i] == b'%' {
            if i + 2 >= raw_bytes.len() {
                return None;
            }
            let hi = (raw_bytes[i + 1] as char).to_digit(16)?;
            let lo = (raw_bytes[i + 2] as char).to_digit(16)?;
            let byte = ((hi << 4) | lo) as u8;
            if byte < 0x20 || byte == 0x7F {
                return None;
            }
            decoded_bytes.push(byte);
            i += 3;
        } else {
            decoded_bytes.push(raw_bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(decoded_bytes).ok()?;
    let bytes = decoded.as_bytes();
    // Require explicit Windows drive root: `X:/...` or `X:\...`
    if bytes.len() < 4
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'/' | b'\\')
    {
        return None;
    }
    let after_drive = &decoded[2..];
    if after_drive.contains(':')
        || after_drive
            .bytes()
            .any(|b| matches!(b, b'"' | b'*' | b'?' | b'<' | b'>' | b'|'))
    {
        return None;
    }
    for seg in after_drive.split(['/', '\\']) {
        if seg == ".." || seg == "." {
            return None;
        }
    }
    let normalized = decoded.replace('/', "\\");
    Some(PathBuf::from(normalized))
}

fn normalize_windows_path_key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn is_safe_non_unc_local_image_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
        || trimmed.starts_with("\\\\")
        || trimmed.starts_with("//")
    {
        return None;
    }
    if !is_allowed_local_image_ext(trimmed) {
        return None;
    }
    let p = Path::new(trimmed);
    let mut saw_disk_prefix = false;
    let mut saw_root_dir = false;
    for comp in p.components() {
        match comp {
            std::path::Component::ParentDir => return None,
            std::path::Component::RootDir => saw_root_dir = true,
            std::path::Component::Prefix(pref) => {
                if matches!(pref.kind(), std::path::Prefix::Disk(_)) {
                    saw_disk_prefix = true;
                } else {
                    return None;
                }
            }
            _ => {}
        }
    }
    if !saw_disk_prefix || !saw_root_dir {
        return None;
    }
    // Reject NTFS alternate data streams after drive colon (e.g. `C:\dir\file.txt:evil.png`).
    if trimmed.get(2..).is_some_and(|rest| rest.contains(':')) {
        return None;
    }
    Some(p.to_path_buf())
}

fn is_safe_non_unc_local_browser_doc_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
        || trimmed.starts_with("\\\\")
        || trimmed.starts_with("//")
    {
        return None;
    }
    if !crate::default_browser::has_allowed_local_browser_file_extension(trimmed) {
        return None;
    }
    let p = Path::new(trimmed);
    let mut saw_disk_prefix = false;
    let mut saw_root_dir = false;
    for comp in p.components() {
        match comp {
            std::path::Component::ParentDir => return None,
            std::path::Component::RootDir => saw_root_dir = true,
            std::path::Component::Prefix(pref) => {
                if matches!(pref.kind(), std::path::Prefix::Disk(_)) {
                    saw_disk_prefix = true;
                } else {
                    return None;
                }
            }
            _ => {}
        }
    }
    if !saw_disk_prefix || !saw_root_dir {
        return None;
    }
    if trimmed.get(2..).is_some_and(|rest| rest.contains(':')) {
        return None;
    }
    Some(p.to_path_buf())
}

#[allow(dead_code)]
fn is_safe_non_unc_local_pdf_path(raw: &str) -> Option<PathBuf> {
    let path = is_safe_non_unc_local_browser_doc_path(raw)?;
    let ext = path.extension().and_then(|e| e.to_str())?;
    if !ext.eq_ignore_ascii_case("pdf") {
        return None;
    }
    Some(path)
}

/// Pure policy gate for `SingularityDragHandler::on_drag_enter` on `ui_browser`.
/// Allows links/fragments (validated by `wireUiBrowserDropGuard` + `classify_ui_browser_navigation`),
/// allows local image files matching `is_allowed_local_image_ext`, and immediately cancels
/// dangerous/non-image file drops (`.exe`, `.html`, `.lnk`, `.ps1`, folders, etc.).
pub(crate) fn should_allow_ui_drag_enter(
    is_link: bool,
    is_fragment: bool,
    is_file: bool,
    has_image: bool,
    file_paths: &[String],
    file_names: &[String],
    virtual_file_name: &str,
) -> bool {
    if is_link || is_fragment {
        return true;
    }
    if is_file {
        if file_paths.iter().any(|p| is_allowed_local_image_ext(p))
            || file_names.iter().any(|n| is_allowed_local_image_ext(n))
            || (!virtual_file_name.is_empty() && is_allowed_local_image_ext(virtual_file_name))
        {
            return true;
        }
        if file_paths.is_empty() && file_names.is_empty() && virtual_file_name.is_empty() && has_image
        {
            return true;
        }
        return false;
    }
    true
}

fn parse_http_or_ws_host_port(url: &str, allow_ws: bool) -> Option<(String, u16)> {
    // Reject C0/DEL control bytes anywhere in the URL (prevents browser stripping bypasses like `ht\ttp://`).
    if url.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return None;
    }
    let trimmed = url.trim();
    let (default_port, rest) = if let Some(r) = strip_prefix_ignore_ascii_case(trimmed, "https://")
    {
        (443u16, r)
    } else if let Some(r) = strip_prefix_ignore_ascii_case(trimmed, "http://") {
        (80u16, r)
    } else if allow_ws {
        if let Some(r) = strip_prefix_ignore_ascii_case(trimmed, "wss://") {
            (443u16, r)
        } else {
            (80u16, strip_prefix_ignore_ascii_case(trimmed, "ws://")?)
        }
    } else {
        return None;
    };

    // Chromium/WHATWG treats `\` identically to `/` as an authority terminator for special schemes.
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }

    // Per WHATWG URL spec, if userinfo is present, the effective host:port follows the LAST `@`.
    let hostport = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if hostport.is_empty() {
        return None;
    }

    if let Some(after_open) = hostport.strip_prefix('[') {
        let (host, tail) = after_open.split_once(']')?;
        if host.is_empty()
            || host.contains('[')
            || host.contains(']')
            || host.contains('%')
            || host.parse::<Ipv6Addr>().is_err()
        {
            return None;
        }
        let port = if tail.is_empty() || tail == ":" {
            default_port
        } else {
            let p = tail.strip_prefix(':')?;
            if !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let parsed = p.parse::<u16>().ok()?;
            if parsed == 0 {
                return None;
            }
            parsed
        };
        return Some((host.to_ascii_lowercase(), port));
    }

    if hostport.contains('[') || hostport.contains(']') || hostport.contains('\u{FF1A}') {
        return None;
    }

    let (host, port) = match hostport.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                // Reject unbracketed IPv6 or double-port ambiguity.
                return None;
            }
            let port = if p.is_empty() {
                default_port
            } else {
                if !p.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let parsed = p.parse::<u16>().ok()?;
                if parsed == 0 {
                    return None;
                }
                parsed
            };
            (h, port)
        }
        None => (hostport, default_port),
    };

    // Reject empty or percent-encoded/ambiguous hostnames (Chromium percent-decodes host labels).
    if host.is_empty() || host.contains('%') || host.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

fn parse_http_host_port(url: &str) -> Option<(String, u16)> {
    parse_http_or_ws_host_port(url, false)
}

fn parse_whatwg_ipv4_part(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() {
            return Some(0);
        }
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    if part.len() > 1 && part.starts_with('0') {
        if !part.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        return u64::from_str_radix(part, 8).ok();
    }
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok()
}

/// Parses WHATWG / POSIX `inet_aton` IPv4 representations including 1..4 dot-separated parts
/// and decimal, octal (`0177.0.0.1`), and hexadecimal (`0x7f000001`, `0x7f.1`) encodings.
fn parse_whatwg_ipv4(host: &str) -> Option<Ipv4Addr> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let mut nums = [0u64; 4];
    let mut count = 0usize;
    for part in trimmed.split('.') {
        if count >= 4 {
            return None;
        }
        nums[count] = parse_whatwg_ipv4_part(part)?;
        count += 1;
    }
    if count == 0 {
        return None;
    }
    let last_idx = count - 1;
    for &n in &nums[..last_idx] {
        if n > 255 {
            return None;
        }
    }
    let last_limit: u64 = 1u64 << (8 * (5 - count));
    if nums[last_idx] >= last_limit {
        return None;
    }
    let val: u32 = match count {
        1 => nums[0] as u32,
        2 => ((nums[0] as u32) << 24) | (nums[1] as u32),
        3 => ((nums[0] as u32) << 24) | ((nums[1] as u32) << 16) | (nums[2] as u32),
        4 => {
            ((nums[0] as u32) << 24)
                | ((nums[1] as u32) << 16)
                | ((nums[2] as u32) << 8)
                | (nums[3] as u32)
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(val))
}

fn is_local_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_unspecified() || ip.octets()[0] == 0
}

fn is_local_or_ambiguous_host(host: &str) -> bool {
    // Fast path: plain ASCII hosts avoid allocating an IDNA-mapped String.
    // Non-ASCII hosts normalize IDNA fullwidth dot separators and fullwidth ASCII characters
    // (`U+FF01..=U+FF5E` -> ASCII `0x21..=0x7E`) so `localhost。`, `ｌｏｃａｌｈｏｓｔ`, and
    // `１２７．０．０．１` cannot slip past local-host detection via IDNA/NFKC normalization.
    let mapped: Cow<'_, str> = if host.is_ascii() {
        Cow::Borrowed(host)
    } else {
        Cow::Owned(
            host.chars()
                .map(|c| match c {
                    '\u{3002}' | '\u{FF0E}' | '\u{FF61}' => '.',
                    '\u{FF01}'..='\u{FF5E}' => ((c as u32 - 0xFEE0) as u8) as char,
                    _ => c,
                })
                .collect(),
        )
    };
    let trimmed = mapped
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    let normalized: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    };
    if normalized.is_empty() {
        return true;
    }
    if normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized == "ip6-localhost"
        || normalized == "ip6-loopback"
    {
        return true;
    }
    if let Ok(v6) = normalized.parse::<Ipv6Addr>() {
        let segs = v6.segments();
        // Block loopback `::1`, unspecified `::`, entire IPv4-mapped `::ffff:0.0.0.0/96`,
        // and deprecated IPv4-compatible `::0.0.0.0/96`.
        let is_ipv4_mapped_prefix = segs[0] == 0
            && segs[1] == 0
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0xffff;
        let is_ipv4_compat_prefix =
            segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0;
        return v6.is_loopback()
            || v6.is_unspecified()
            || is_ipv4_mapped_prefix
            || is_ipv4_compat_prefix
            || v6.to_ipv4_mapped().is_some_and(is_local_ipv4)
            || v6.to_ipv4().is_some_and(is_local_ipv4);
    }
    if normalized.contains(':') {
        // Malformed IPv6 literal: fail closed.
        return true;
    }
    if let Some(v4) = parse_whatwg_ipv4(&normalized) {
        return is_local_ipv4(v4);
    }
    // Fail closed if all labels look numeric/octal/hex (ambiguous IPv4-like literal).
    let looks_numeric = normalized.split('.').all(|part| {
        !part.is_empty()
            && (part.bytes().all(|b| b.is_ascii_digit())
                || part
                    .strip_prefix("0x")
                    .or_else(|| part.strip_prefix("0X"))
                    .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit())))
    });
    if looks_numeric {
        return true;
    }
    false
}

/// Fail-closed guard preventing untrusted web content from reaching `file://` or the local
/// Singularity UI/IPC HTTP server on `bind_port` via scheme/encoding/IP obfuscation.
pub(crate) fn is_blocked_local_ipc_url(nav_url: &str, bind_port: u16) -> bool {
    if nav_url.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return true;
    }
    let mut current = nav_url.trim();
    if current.is_empty() {
        return true;
    }

    // Unwrap nested wrapper schemes (`view-source:`, `blob:`, `filesystem:`) with a strict depth bound.
    for _ in 0..8 {
        if let Some(rest) = strip_prefix_ignore_ascii_case(current, "view-source:") {
            current = rest.trim();
            if current.is_empty() {
                return true;
            }
            continue;
        }
        if let Some(rest) = strip_prefix_ignore_ascii_case(current, "blob:") {
            let trimmed_rest = rest.trim();
            if trimmed_rest.is_empty() {
                return true;
            }
            // Standard opaque-origin Blob URL (`blob:null/<uuid>`) cannot target local IPC or files.
            if starts_with_ignore_ascii_case(trimmed_rest, "null/") {
                return false;
            }
            current = trimmed_rest;
            continue;
        }
        if let Some(rest) = strip_prefix_ignore_ascii_case(current, "filesystem:") {
            current = rest.trim();
            if current.is_empty() {
                return true;
            }
            continue;
        }
        break;
    }

    // Excessively nested wrapper schemes -> fail closed.
    if starts_with_ignore_ascii_case(current, "view-source:")
        || starts_with_ignore_ascii_case(current, "blob:")
        || starts_with_ignore_ascii_case(current, "filesystem:")
    {
        return true;
    }

    // Always block `file:` (including `FILE:///`, `file:/`, `view-source:file://...`).
    if starts_with_ignore_ascii_case(current, "file:") {
        return true;
    }

    // Scheme-relative URLs (`//127.0.0.1:PORT/...`) -> inspect as HTTP, fail closed if malformed.
    if current.starts_with("//") {
        let synthetic = format!("http:{current}");
        return match parse_http_or_ws_host_port(&synthetic, false) {
            Some((host, port)) => {
                port == bind_port && (!host.is_ascii() || is_local_or_ambiguous_host(&host))
            }
            None => true,
        };
    }

    // Validate scheme syntax before first `:`. Missing or invalid scheme -> fail closed.
    let Some((scheme, after_colon)) = current.split_once(':') else {
        return true;
    };
    let valid_scheme = !scheme.is_empty()
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !valid_scheme {
        return true;
    }

    if scheme.eq_ignore_ascii_case("http")
        || scheme.eq_ignore_ascii_case("https")
        || scheme.eq_ignore_ascii_case("ws")
        || scheme.eq_ignore_ascii_case("wss")
    {
        // Require strict `://` (reject ambiguous `http:127.0.0.1`, `http:/host`, `http:\\host`).
        if !after_colon.starts_with("//") {
            return true;
        }
        match parse_http_or_ws_host_port(current, true) {
            Some((host, port)) => {
                port == bind_port && (!host.is_ascii() || is_local_or_ambiguous_host(&host))
            }
            None => true, // Fail closed on any malformed/ambiguous HTTP(S)/WS(S) URL.
        }
    } else if scheme.eq_ignore_ascii_case("about") {
        !(current.eq_ignore_ascii_case("about:blank")
            || current.eq_ignore_ascii_case("about:srcdoc"))
    } else if scheme.eq_ignore_ascii_case("data")
        || scheme.eq_ignore_ascii_case("javascript")
        || scheme.eq_ignore_ascii_case("chrome-extension")
        || scheme.eq_ignore_ascii_case("chrome-untrusted")
        || scheme.eq_ignore_ascii_case("mailto")
        || scheme.eq_ignore_ascii_case("tel")
    {
        false
    } else {
        // For other authority-bearing schemes (e.g. `ftp://`), block if targeting local bind_port.
        if let Some(after_slashes) = after_colon.strip_prefix("//") {
            let synthetic = format!("http://{after_slashes}");
            return match parse_http_or_ws_host_port(&synthetic, false) {
                Some((host, port)) => {
                    port == bind_port && (!host.is_ascii() || is_local_or_ambiguous_host(&host))
                }
                None => true,
            };
        }
        false
    }
}

fn percent_decode_query_value(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            let decoded = ((hi << 4) | lo) as u8;
            if decoded < 0x20 || decoded == 0x7F {
                return None;
            }
            out.push(decoded);
            i += 3;
        } else if b == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            if b < 0x20 || b == 0x7F {
                return None;
            }
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn is_private_or_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || o[0] == 0
        || o[0] >= 240
        || is_cgnat
}

fn is_private_or_non_public_redirect_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost"
        || lower == "ip6-localhost"
        || lower == "ip6-loopback"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".lan")
        || lower.ends_with(".home")
        || lower.ends_with(".arpa")
    {
        return true;
    }
    if let Ok(v6) = lower.parse::<Ipv6Addr>() {
        let segs = v6.segments();
        let is_ula = (segs[0] & 0xfe00) == 0xfc00;
        let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
        return v6.is_loopback()
            || v6.is_unspecified()
            || v6.is_multicast()
            || is_ula
            || is_link_local
            || v6.to_ipv4_mapped().is_some_and(is_private_or_non_public_ipv4)
            || v6.to_ipv4().is_some_and(is_private_or_non_public_ipv4);
    }
    if let Some(v4) = parse_whatwg_ipv4(&lower) {
        return is_private_or_non_public_ipv4(v4);
    }
    // Reject single-label intranet hostnames without a dot (e.g. `http://router/`, `http://intranet/`).
    !lower.contains('.')
}

fn is_valid_unwrapped_http_target(candidate: &str) -> Option<String> {
    let trimmed = candidate.trim();
    if trimmed.is_empty()
        || trimmed.len() > 8192
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return None;
    }
    if !starts_with_ignore_ascii_case(trimmed, "https://")
        && !starts_with_ignore_ascii_case(trimmed, "http://")
    {
        return None;
    }
    let (host, _port) = parse_http_host_port(trimmed)?;
    if !host.is_ascii()
        || is_local_or_ambiguous_host(&host)
        || is_private_or_non_public_redirect_host(&host)
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn is_google_search_host(host: &str) -> bool {
    let bare = host.strip_prefix("www.").unwrap_or(host);
    let Some(tld) = bare.strip_prefix("google.") else {
        return false;
    };
    if tld == "com" {
        return true;
    }
    if tld.len() == 2 && tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return true;
    }
    if let Some(cc) = tld.strip_prefix("co.").or_else(|| tld.strip_prefix("com.")) {
        return cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_lowercase());
    }
    false
}

fn find_query_param<'a>(query: &'a str, names: &[&str]) -> Option<&'a str> {
    for want in names {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k.eq_ignore_ascii_case(want) && !v.is_empty() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn decode_bing_ck_target(raw_u: &str) -> Option<String> {
    let decoded_param = percent_decode_query_value(raw_u)?;
    let b64_raw = decoded_param.trim().strip_prefix("a1")?;
    let b64 = b64_raw.trim().trim_end_matches('=');
    if b64.is_empty() || b64.len() > 11_000 {
        return None;
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(b64))
        .ok()?;
    let target = String::from_utf8(bytes).ok()?;
    is_valid_unwrapped_http_target(&target)
}

enum RedirectHopResult {
    NotARedirector,
    RejectedTarget,
    Unwrapped(String),
}

fn unwrap_single_redirect_hop(url: &str) -> RedirectHopResult {
    let Some((host, _)) = parse_http_host_port(url) else {
        return RedirectHopResult::NotARedirector;
    };
    let Some(rest) = strip_prefix_ignore_ascii_case(url, "https://")
        .or_else(|| strip_prefix_ignore_ascii_case(url, "http://"))
    else {
        return RedirectHopResult::NotARedirector;
    };
    let after_auth = rest
        .find(['/', '\\', '?', '#'])
        .map(|idx| &rest[idx..])
        .unwrap_or("");
    let before_frag = after_auth.split('#').next().unwrap_or("");
    let Some((raw_path, query)) = before_frag.split_once('?') else {
        return RedirectHopResult::NotARedirector;
    };
    let path_lower = raw_path.replace('\\', "/").to_ascii_lowercase();

    if (host == "bing.com" || host == "www.bing.com") && path_lower == "/ck/a" {
        let Some(raw_u) = find_query_param(query, &["u"]) else {
            return RedirectHopResult::NotARedirector;
        };
        return match decode_bing_ck_target(raw_u) {
            Some(target) => RedirectHopResult::Unwrapped(target),
            None => RedirectHopResult::RejectedTarget,
        };
    }

    let param_names: Option<&[&str]> = if is_google_search_host(&host) && path_lower == "/url" {
        Some(&["q", "url"])
    } else if matches!(
        host.as_str(),
        "youtube.com" | "www.youtube.com" | "m.youtube.com"
    ) && path_lower == "/redirect"
    {
        Some(&["q"])
    } else if matches!(host.as_str(), "duckduckgo.com" | "www.duckduckgo.com")
        && (path_lower == "/l" || path_lower == "/l/")
    {
        Some(&["uddg"])
    } else if (matches!(
        host.as_str(),
        "l.facebook.com" | "lm.facebook.com" | "l.messenger.com"
    ) && path_lower == "/l.php")
        || host == "l.instagram.com"
    {
        Some(&["u"])
    } else if host == "out.reddit.com" {
        Some(&["url"])
    } else if host == "search.brave.com" {
        Some(&["url", "u", "target"])
    } else {
        None
    };

    let Some(keys) = param_names else {
        return RedirectHopResult::NotARedirector;
    };
    let Some(raw_val) = find_query_param(query, keys) else {
        return RedirectHopResult::NotARedirector;
    };
    let Some(decoded) = percent_decode_query_value(raw_val) else {
        return RedirectHopResult::RejectedTarget;
    };
    match is_valid_unwrapped_http_target(&decoded) {
        Some(target) => RedirectHopResult::Unwrapped(target),
        None => RedirectHopResult::RejectedTarget,
    }
}

fn is_tracking_query_param_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    lower.starts_with("utm_")
        || matches!(
            lower.as_str(),
            "fbclid" | "gclid" | "msclkid" | "mc_cid" | "mc_eid" | "igshid"
        )
}

fn strip_tracking_query_params(url: &str) -> String {
    let (before_frag, frag) = match url.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (url, None),
    };
    let Some((base, query)) = before_frag.split_once('?') else {
        return url.to_string();
    };
    let mut kept: Vec<&str> = Vec::new();
    let mut removed_any = false;
    for pair in query.split('&') {
        let key = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
        if is_tracking_query_param_key(key) {
            removed_any = true;
        } else if !pair.is_empty() {
            kept.push(pair);
        }
    }
    if !removed_any {
        return url.to_string();
    }
    let mut out = String::with_capacity(url.len());
    out.push_str(base);
    if !kept.is_empty() {
        out.push('?');
        for (idx, part) in kept.iter().enumerate() {
            if idx > 0 {
                out.push('&');
            }
            out.push_str(part);
        }
    }
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// Unwraps explicit HTTP(S) destinations from search/social tracking redirectors (Google, YouTube,
/// DuckDuckGo, Facebook/Messenger, Instagram, Reddit, Bing `a1<base64url>`, Brave Search) and
/// strips common tracking query parameters (`utm_*`, `fbclid`, `gclid`, `msclkid`, `mc_cid`,
/// `mc_eid`, `igshid`).
///
/// Strictly rejects non-HTTP(S) schemes (`javascript:`, `data:`, `file:`, etc.) and local/loopback
/// hosts (`127.0.0.1`, `localhost`, `[::1]`, etc.). Returns `None` when nothing changed or the
/// target is rejected.
pub(crate) fn unwrap_tracking_redirect_url(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 8192
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return None;
    }
    if !starts_with_ignore_ascii_case(trimmed, "https://")
        && !starts_with_ignore_ascii_case(trimmed, "http://")
    {
        return None;
    }

    let mut current = trimmed.to_string();
    for _ in 0..2 {
        match unwrap_single_redirect_hop(&current) {
            RedirectHopResult::Unwrapped(next) => {
                if next == current {
                    break;
                }
                current = next;
            }
            RedirectHopResult::RejectedTarget => return None,
            RedirectHopResult::NotARedirector => break,
        }
    }

    let cleaned = strip_tracking_query_params(&current);
    let validated = is_valid_unwrapped_http_target(&cleaned)?;
    if validated == trimmed {
        None
    } else {
        Some(validated)
    }
}

fn collect_enabled_extension_dirs(extensions_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(extensions_dir) else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    for ent in entries.flatten() {
        let p = ent.path();
        if p.is_dir() && p.join("manifest.json").is_file() {
            dirs.push(p);
        }
    }
    dirs.sort();
    dirs
}

wrap_v8_handler! {
    struct SingularityIpcV8Handler;

    impl V8Handler {
        fn execute(
            &self,
            name: Option<&CefString>,
            _object: Option<&mut V8Value>,
            arguments: Option<&[Option<V8Value>]>,
            retval: Option<&mut Option<V8Value>>,
            _exception: Option<&mut CefString>,
        ) -> ::std::os::raw::c_int {
            let fn_name = name.map(CefString::to_string).unwrap_or_default();
            if fn_name != "postMessage" {
                return 0;
            }
            let payload = arguments
                .and_then(|args| args.first())
                .and_then(|v| v.as_ref())
                .filter(|v| v.is_string() != 0)
                .map(|v| cef_str_userfree(v.string_value()))
                .unwrap_or_default();
            if !payload.is_empty() && payload.len() <= 262_144 {
                if let Some(ctx) = v8_context_get_current_context() {
                    if let Some(frame) = ctx.frame() {
                        if frame.is_valid() == 0 {
                            if let Some(ret) = retval {
                                *ret = v8_value_create_undefined();
                            }
                            return 1;
                        }
                        let is_main = frame.is_main() != 0;
                        let frame_url = if is_main {
                            cef_str_userfree(frame.url())
                        } else {
                            String::new()
                        };
                        let authorized = is_main
                            && frame
                                .browser()
                                .map(|b| {
                                    let bid = b.identifier();
                                    RENDERER_CONFIGS.with(|cell| {
                                        cell.try_borrow().ok().is_some_and(|map| {
                                            map.get(&bid).is_some_and(|cfg| {
                                                cfg.is_ui
                                                    && is_exact_local_ui_origin(
                                                        &frame_url,
                                                        cfg.ui_port,
                                                    )
                                            })
                                        })
                                    })
                                })
                                .unwrap_or(false);
                        if authorized {
                            if let Some(mut msg) =
                                process_message_create(Some(&CefString::from(IPC_MESSAGE_NAME)))
                            {
                                if let Some(args) = msg.argument_list() {
                                    let _ = args.set_string(0, Some(&CefString::from(payload.as_str())));
                                }
                                frame.send_process_message(ProcessId::BROWSER, Some(&mut msg));
                            }
                        }
                    }
                }
            }
            if let Some(ret) = retval {
                *ret = v8_value_create_undefined();
            }
            1
        }
    }
}

wrap_v8_handler! {
    struct SingularityExtBridgeV8Handler;

    impl V8Handler {
        fn execute(
            &self,
            name: Option<&CefString>,
            _object: Option<&mut V8Value>,
            arguments: Option<&[Option<V8Value>]>,
            retval: Option<&mut Option<V8Value>>,
            _exception: Option<&mut CefString>,
        ) -> ::std::os::raw::c_int {
            let fn_name = name.map(CefString::to_string).unwrap_or_default();
            if fn_name != "__sg_ext_bridge_post" {
                return 0;
            }
            let payload = arguments
                .and_then(|args| args.first())
                .and_then(|v| v.as_ref())
                .filter(|v| v.is_string() != 0)
                .map(|v| cef_str_userfree(v.string_value()))
                .unwrap_or_default();
            if !payload.is_empty() && payload.len() <= 65_536 {
                if let Some(ctx) = v8_context_get_current_context() {
                    if let Some(frame) = ctx.frame() {
                        if frame.is_valid() != 0 && frame.is_main() != 0 {
                            let frame_url = cef_str_userfree(frame.url());
                            let authorized =
                                starts_with_ignore_ascii_case(&frame_url, "chrome-extension://")
                                    && frame
                                        .browser()
                                        .map(|b| {
                                            let bid = b.identifier();
                                            RENDERER_CONFIGS.with(|cell| {
                                                cell.try_borrow().ok().is_some_and(|map| {
                                                    map.get(&bid)
                                                        .is_some_and(|cfg| !cfg.is_ui)
                                                })
                                            })
                                        })
                                        .unwrap_or(false);
                            if authorized {
                                if let Some(mut msg) = process_message_create(Some(
                                    &CefString::from(EXT_BRIDGE_MESSAGE_NAME),
                                )) {
                                    if let Some(args) = msg.argument_list() {
                                        let _ = args.set_string(
                                            0,
                                            Some(&CefString::from(payload.as_str())),
                                        );
                                    }
                                    frame.send_process_message(ProcessId::BROWSER, Some(&mut msg));
                                }
                            }
                        }
                    }
                }
            }
            if let Some(ret) = retval {
                *ret = v8_value_create_undefined();
            }
            1
        }
    }
}

wrap_v8_handler! {
    struct SingularityCwsBridgeV8Handler;

    impl V8Handler {
        fn execute(
            &self,
            name: Option<&CefString>,
            _object: Option<&mut V8Value>,
            arguments: Option<&[Option<V8Value>]>,
            retval: Option<&mut Option<V8Value>>,
            _exception: Option<&mut CefString>,
        ) -> ::std::os::raw::c_int {
            let fn_name = name.map(CefString::to_string).unwrap_or_default();
            if fn_name != "__sg_cws_post" {
                return 0;
            }
            let payload = arguments
                .and_then(|args| args.first())
                .and_then(|v| v.as_ref())
                .filter(|v| v.is_string() != 0)
                .map(|v| cef_str_userfree(v.string_value()))
                .unwrap_or_default();
            if !payload.is_empty() && payload.len() <= 16_384 {
                if let Some(ctx) = v8_context_get_current_context() {
                    if let Some(frame) = ctx.frame() {
                        if frame.is_valid() != 0 && frame.is_main() != 0 {
                            let frame_url = cef_str_userfree(frame.url());
                            let authorized = crate::common::is_chrome_web_store_url(&frame_url)
                                && frame
                                    .browser()
                                    .map(|b| {
                                        let bid = b.identifier();
                                        RENDERER_CONFIGS.with(|cell| {
                                            cell.try_borrow().ok().is_some_and(|map| {
                                                map.get(&bid).is_some_and(|cfg| {
                                                    !cfg.is_ui && !cfg.is_ext_popup
                                                })
                                            })
                                        })
                                    })
                                    .unwrap_or(false);
                            if authorized {
                                if let Some(mut msg) = process_message_create(Some(
                                    &CefString::from(CWS_BRIDGE_MESSAGE_NAME),
                                )) {
                                    if let Some(args) = msg.argument_list() {
                                        let _ = args.set_string(
                                            0,
                                            Some(&CefString::from(payload.as_str())),
                                        );
                                    }
                                    frame.send_process_message(ProcessId::BROWSER, Some(&mut msg));
                                }
                            }
                        }
                    }
                }
            }
            if let Some(ret) = retval {
                *ret = v8_value_create_undefined();
            }
            1
        }
    }
}

wrap_v8_handler! {
    struct SingularityPwFormV8Handler;

    impl V8Handler {
        fn execute(
            &self,
            name: Option<&CefString>,
            _object: Option<&mut V8Value>,
            arguments: Option<&[Option<V8Value>]>,
            retval: Option<&mut Option<V8Value>>,
            _exception: Option<&mut CefString>,
        ) -> ::std::os::raw::c_int {
            let fn_name = name.map(CefString::to_string).unwrap_or_default();
            if fn_name != "__sg_pw_report" {
                return 0;
            }
            let payload = Zeroizing::new(
                arguments
                    .and_then(|args| args.first())
                    .and_then(|v| v.as_ref())
                    .filter(|v| v.is_string() != 0)
                    .map(|v| cef_str_userfree(v.string_value()))
                    .unwrap_or_default(),
            );
            if !payload.is_empty() && payload.len() <= 8_192 {
                if let Some(ctx) = v8_context_get_current_context() {
                    if let Some(frame) = ctx.frame() {
                        if frame.is_valid() != 0 && frame.is_main() != 0 {
                            let frame_url = cef_str_userfree(frame.url());
                            let authorized = parse_http_host_port(&frame_url).is_some()
                                && !is_blocked_local_ipc_url(&frame_url, 0)
                                && frame
                                    .browser()
                                    .map(|b| {
                                        let bid = b.identifier();
                                        RENDERER_CONFIGS.with(|cell| {
                                            cell.try_borrow().ok().is_some_and(|map| {
                                                map.get(&bid).is_some_and(|cfg| {
                                                    !cfg.is_ui
                                                        && !cfg.is_ext_popup
                                                        && (cfg.ui_port == 0
                                                            || !is_blocked_local_ipc_url(
                                                                &frame_url,
                                                                cfg.ui_port,
                                                            ))
                                                })
                                            })
                                        })
                                    })
                                    .unwrap_or(false);
                            if authorized {
                                if let Some(mut msg) = process_message_create(Some(
                                    &CefString::from(PW_FORM_MESSAGE_NAME),
                                )) {
                                    if let Some(args) = msg.argument_list() {
                                        let _ = args.set_string(
                                            0,
                                            Some(&CefString::from(payload.as_str())),
                                        );
                                    }
                                    frame.send_process_message(ProcessId::BROWSER, Some(&mut msg));
                                }
                            }
                        }
                    }
                }
            }
            if let Some(ret) = retval {
                *ret = v8_value_create_undefined();
            }
            1
        }
    }
}

wrap_v8_handler! {
    struct SingularityAudioStateV8Handler;

    impl V8Handler {
        fn execute(
            &self,
            name: Option<&CefString>,
            _object: Option<&mut V8Value>,
            arguments: Option<&[Option<V8Value>]>,
            retval: Option<&mut Option<V8Value>>,
            _exception: Option<&mut CefString>,
        ) -> ::std::os::raw::c_int {
            let fn_name = name.map(CefString::to_string).unwrap_or_default();
            if fn_name != "__sg_audio_report" {
                return 0;
            }
            let payload = arguments
                .and_then(|args| args.first())
                .and_then(|v| v.as_ref())
                .filter(|v| v.is_string() != 0)
                .map(|v| cef_str_userfree(v.string_value()))
                .unwrap_or_default();
            if payload == "0" || payload == "1" {
                if let Some(ctx) = v8_context_get_current_context() {
                    if let Some(frame) = ctx.frame() {
                        if frame.is_valid() != 0 && frame.is_main() != 0 {
                            let frame_url = cef_str_userfree(frame.url());
                            let authorized = parse_http_host_port(&frame_url).is_some()
                                && !is_blocked_local_ipc_url(&frame_url, 0)
                                && frame
                                    .browser()
                                    .map(|b| {
                                        let bid = b.identifier();
                                        RENDERER_CONFIGS.with(|cell| {
                                            cell.try_borrow().ok().is_some_and(|map| {
                                                map.get(&bid).is_some_and(|cfg| {
                                                    !cfg.is_ui
                                                        && !cfg.is_ext_popup
                                                        && (cfg.ui_port == 0
                                                            || !is_blocked_local_ipc_url(
                                                                &frame_url,
                                                                cfg.ui_port,
                                                            ))
                                                })
                                            })
                                        })
                                    })
                                    .unwrap_or(false);
                            if authorized {
                                if let Some(mut msg) = process_message_create(Some(
                                    &CefString::from(AUDIO_STATE_MESSAGE_NAME),
                                )) {
                                    if let Some(args) = msg.argument_list() {
                                        let _ = args.set_string(
                                            0,
                                            Some(&CefString::from(payload.as_str())),
                                        );
                                    }
                                    frame.send_process_message(ProcessId::BROWSER, Some(&mut msg));
                                }
                            }
                        }
                    }
                }
            }
            if let Some(ret) = retval {
                *ret = v8_value_create_undefined();
            }
            1
        }
    }
}

wrap_v8_handler! {
    struct SingularityMediaProgressV8Handler;

    impl V8Handler {
        fn execute(
            &self,
            name: Option<&CefString>,
            _object: Option<&mut V8Value>,
            arguments: Option<&[Option<V8Value>]>,
            retval: Option<&mut Option<V8Value>>,
            _exception: Option<&mut CefString>,
        ) -> ::std::os::raw::c_int {
            let fn_name = name.map(CefString::to_string).unwrap_or_default();
            if fn_name != "__sg_media_report" {
                return 0;
            }
            let payload = arguments
                .and_then(|args| args.first())
                .and_then(|v| v.as_ref())
                .filter(|v| v.is_string() != 0)
                .map(|v| cef_str_userfree(v.string_value()))
                .unwrap_or_default();
            if !payload.is_empty() && payload.len() <= 256 {
                if let Some(ctx) = v8_context_get_current_context() {
                    if let Some(frame) = ctx.frame() {
                        if frame.is_valid() != 0 && frame.is_main() != 0 {
                            let frame_url = cef_str_userfree(frame.url());
                            let authorized = parse_http_host_port(&frame_url).is_some()
                                && !is_blocked_local_ipc_url(&frame_url, 0)
                                && frame
                                    .browser()
                                    .map(|b| {
                                        let bid = b.identifier();
                                        RENDERER_CONFIGS.with(|cell| {
                                            cell.try_borrow().ok().is_some_and(|map| {
                                                map.get(&bid).is_some_and(|cfg| {
                                                    !cfg.is_ui
                                                        && !cfg.is_ext_popup
                                                        && (cfg.ui_port == 0
                                                            || !is_blocked_local_ipc_url(
                                                                &frame_url,
                                                                cfg.ui_port,
                                                            ))
                                                })
                                            })
                                        })
                                    })
                                    .unwrap_or(false);
                            if authorized {
                                if let Some(mut msg) = process_message_create(Some(
                                    &CefString::from(MEDIA_PROGRESS_MESSAGE_NAME),
                                )) {
                                    if let Some(args) = msg.argument_list() {
                                        let _ = args.set_string(
                                            0,
                                            Some(&CefString::from(payload.as_str())),
                                        );
                                    }
                                    frame.send_process_message(ProcessId::BROWSER, Some(&mut msg));
                                }
                            }
                        }
                    }
                }
            }
            if let Some(ret) = retval {
                *ret = v8_value_create_undefined();
            }
            1
        }
    }
}

wrap_v8_handler! {
    struct SingularityLinkIntentV8Handler;

    impl V8Handler {
        fn execute(
            &self,
            name: Option<&CefString>,
            _object: Option<&mut V8Value>,
            arguments: Option<&[Option<V8Value>]>,
            retval: Option<&mut Option<V8Value>>,
            _exception: Option<&mut CefString>,
        ) -> ::std::os::raw::c_int {
            let fn_name = name.map(CefString::to_string).unwrap_or_default();
            if fn_name != "__sg_link_intent" {
                return 0;
            }
            let (kind, href, title) = match arguments {
                Some(args) if args.len() >= 3 => {
                    let k = args[0]
                        .as_ref()
                        .filter(|v| v.is_string() != 0)
                        .map(|v| cef_str_userfree(v.string_value()))
                        .unwrap_or_default();
                    let u = args[1]
                        .as_ref()
                        .filter(|v| v.is_string() != 0)
                        .map(|v| cef_str_userfree(v.string_value()))
                        .unwrap_or_default();
                    let t = args[2]
                        .as_ref()
                        .filter(|v| v.is_string() != 0)
                        .map(|v| cef_str_userfree(v.string_value()))
                        .unwrap_or_default();
                    (k, u, t)
                }
                _ => (String::new(), String::new(), String::new()),
            };
            if (kind == "bg_click" || kind == "context_link" || kind == "hover")
                && !href.is_empty()
                && href.len() <= 2048
                && parse_http_host_port(&href).is_some()
                && title.len() <= 512
            {
                if let Some(ctx) = v8_context_get_current_context() {
                    if let Some(frame) = ctx.frame() {
                        if frame.is_valid() != 0 && frame.is_main() != 0 {
                            let frame_url = cef_str_userfree(frame.url());
                            let authorized = parse_http_host_port(&frame_url).is_some()
                                && !is_blocked_local_ipc_url(&frame_url, 0)
                                && frame
                                    .browser()
                                    .map(|b| {
                                        let bid = b.identifier();
                                        RENDERER_CONFIGS.with(|cell| {
                                            cell.try_borrow().ok().is_some_and(|map| {
                                                map.get(&bid).is_some_and(|cfg| {
                                                    !cfg.is_ui
                                                        && !cfg.is_ext_popup
                                                        && (cfg.ui_port == 0
                                                            || !is_blocked_local_ipc_url(
                                                                &frame_url,
                                                                cfg.ui_port,
                                                            ))
                                                })
                                            })
                                        })
                                    })
                                    .unwrap_or(false);
                            if authorized {
                                if let Some(mut msg) = process_message_create(Some(
                                    &CefString::from(LINK_INTENT_MESSAGE_NAME),
                                )) {
                                    if let Some(args) = msg.argument_list() {
                                        let _ = args.set_string(0, Some(&CefString::from(kind.as_str())));
                                        let _ = args.set_string(1, Some(&CefString::from(href.as_str())));
                                        let _ = args.set_string(2, Some(&CefString::from(title.as_str())));
                                    }
                                    frame.send_process_message(ProcessId::BROWSER, Some(&mut msg));
                                }
                            }
                        }
                    }
                }
            }
            if let Some(ret) = retval {
                *ret = v8_value_create_undefined();
            }
            1
        }
    }
}

thread_local! {
    static PENDING_SNAPSHOT_REQUEST_ID: RefCell<Option<String>> = const { RefCell::new(None) };
}

wrap_v8_handler! {
    struct SingularityPageHtmlSnapshotV8Handler;

    impl V8Handler {
        fn execute(
            &self,
            name: Option<&CefString>,
            _object: Option<&mut V8Value>,
            arguments: Option<&[Option<V8Value>]>,
            retval: Option<&mut Option<V8Value>>,
            _exception: Option<&mut CefString>,
        ) -> ::std::os::raw::c_int {
            let fn_name = name.map(CefString::to_string).unwrap_or_default();
            if fn_name != "__sg_page_html_snapshot" {
                return 0;
            }
            let request_id = arguments
                .and_then(|args| args.first())
                .and_then(|v| v.as_ref())
                .filter(|v| v.is_string() != 0)
                .map(|v| cef_str_userfree(v.string_value()))
                .unwrap_or_default();
            let html = arguments
                .and_then(|args| args.get(1))
                .and_then(|v| v.as_ref())
                .filter(|v| v.is_string() != 0)
                .map(|v| cef_str_userfree(v.string_value()))
                .unwrap_or_default();
            let request_authorized = !request_id.is_empty()
                && request_id.len() <= 64
                && PENDING_SNAPSHOT_REQUEST_ID.with(|cell| {
                    cell.try_borrow_mut()
                        .ok()
                        .and_then(|mut slot| {
                            if slot.as_deref() == Some(request_id.as_str()) {
                                slot.take()
                            } else {
                                None
                            }
                        })
                        .is_some()
                });
            if request_authorized && !html.is_empty() && html.len() <= MAX_PAGE_HTML_SNAPSHOT_BYTES
            {
                if let Some(ctx) = v8_context_get_current_context() {
                    if let Some(frame) = ctx.frame() {
                        if frame.is_valid() != 0 && frame.is_main() != 0 {
                            let frame_url = cef_str_userfree(frame.url());
                            let authorized = !is_blocked_local_ipc_url(&frame_url, 0)
                                && frame
                                    .browser()
                                    .map(|b| {
                                        let bid = b.identifier();
                                        RENDERER_CONFIGS.with(|cell| {
                                            cell.try_borrow().ok().is_some_and(|map| {
                                                map.get(&bid).is_some_and(|cfg| {
                                                    !cfg.is_ui
                                                        && !cfg.is_ext_popup
                                                        && (cfg.ui_port == 0
                                                            || !is_blocked_local_ipc_url(
                                                                &frame_url,
                                                                cfg.ui_port,
                                                            ))
                                                })
                                            })
                                        })
                                    })
                                    .unwrap_or(false);
                            if authorized {
                                if let Some(mut msg) = process_message_create(Some(
                                    &CefString::from(PAGE_HTML_SNAPSHOT_MESSAGE_NAME),
                                )) {
                                    if let Some(args) = msg.argument_list() {
                                        let _ = args.set_string(
                                            0,
                                            Some(&CefString::from(request_id.as_str())),
                                        );
                                        let _ = args.set_string(
                                            1,
                                            Some(&CefString::from(html.as_str())),
                                        );
                                    }
                                    frame.send_process_message(ProcessId::BROWSER, Some(&mut msg));
                                }
                            }
                        }
                    }
                }
            }
            if let Some(ret) = retval {
                *ret = v8_value_create_undefined();
            }
            1
        }
    }
}

/// Shared DOM-context `chrome.tabCapture` + `getUserMedia` + feedback-proof Web Audio echo
/// suppression shim for all `chrome-extension://` documents (popups, extension tabs, and MV3
/// offscreen documents). Feeds real-time WASAPI loopback PCM into the returned `MediaStream`.
const TAB_CAPTURE_MEDIA_SHIM_JS: &str = r#"(function(){
  'use strict';
  if (globalThis.__sgTabCaptureMediaInstalled) return;
  try {
    const href = String((globalThis.location && globalThis.location.href) || '');
    if (href && href !== 'about:blank' && !href.toLowerCase().startsWith('chrome-extension://')) return;
  } catch (_) {}
  try { Object.defineProperty(globalThis, '__sgTabCaptureMediaInstalled', { value: true, configurable: false }); } catch (_) {}

  const BRIDGE_SYM = Symbol.for('singularity.ext_bridge_send');
  const API_SYM = Symbol.for('singularity.tab_capture_api');
  const DESKTOP_API_SYM = Symbol.for('singularity.desktop_capture_api');
  const activeCaptures = new Map();
  const TAB_CAPTURE_STREAMS = new WeakSet();
  const TAB_CAPTURE_TRACKS = new WeakSet();
  const STREAM_TO_SESSION = new WeakMap();
  const TRACK_TO_SESSION = new WeakMap();
  const TAINTED_NODES = new WeakSet();
  const SILENT_SINKS = new WeakMap();
  const statusListeners = new Set();
  const OrigAudioCtx = globalThis.AudioContext || globalThis.webkitAudioContext || null;
  let detectedHardwareSampleRate = 0;

  const getSessionForMediaStream = (ms) => {
    if (!ms || typeof ms !== 'object') return null;
    const direct = STREAM_TO_SESSION.get(ms);
    if (direct) return direct;
    try {
      const tracks = typeof ms.getAudioTracks === 'function' ? ms.getAudioTracks() : [];
      for (let i = 0; i < tracks.length; i++) {
        const s = TRACK_TO_SESSION.get(tracks[i]);
        if (s) return s;
      }
    } catch (_) {}
    return null;
  };

  const isTabCaptureMediaStream = (ms) => {
    if (!ms) return false;
    if (TAB_CAPTURE_STREAMS.has(ms) || STREAM_TO_SESSION.has(ms)) return true;
    try {
      const tracks = typeof ms.getAudioTracks === 'function' ? ms.getAudioTracks() : [];
      for (let i = 0; i < tracks.length; i++) {
        if (TAB_CAPTURE_TRACKS.has(tracks[i]) || TRACK_TO_SESSION.has(tracks[i])) return true;
      }
    } catch (_) {}
    return false;
  };

  const emitTabCaptureStatus = (status) => {
    const activeId = (globalThis.__sgActiveTab && globalThis.__sgActiveTab.id) || 1;
    const info = { tabId: activeId, status, fullscreen: false };
    for (const fn of Array.from(statusListeners)) {
      try { fn(info); } catch (_) {}
    }
  };

  const genStreamId = () => 'sg_tab_capture_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 10);

  const sanitizeSessionId = (raw) => {
    if (typeof raw === 'string') {
      const t = raw.trim();
      if (/^[A-Za-z0-9_-]{1,96}$/.test(t)) return t;
    }
    return genStreamId();
  };

  const sendTabCaptureOp = (obj) => {
    try {
      const raw = JSON.stringify(obj);
      const cefPost = globalThis[BRIDGE_SYM];
      if (typeof cefPost === 'function') {
        cefPost(raw);
        return;
      }
      if (typeof globalThis.__sgSwBridge === 'function') {
        globalThis.__sgSwBridge(raw);
        return;
      }
      if (!Array.isArray(globalThis.__sgPendingBridgeOps)) {
        globalThis.__sgPendingBridgeOps = [];
      }
      if (globalThis.__sgPendingBridgeOps.length < 32) {
        globalThis.__sgPendingBridgeOps.push(raw);
      }
    } catch (_) {}
  };

  const settle = (value, cb) => {
    if (typeof cb === 'function') {
      try { queueMicrotask(() => { try { cb(value); } catch (_) {} }); } catch (_) { setTimeout(() => { try { cb(value); } catch (_) {} }, 0); }
      return undefined;
    }
    return Promise.resolve(value);
  };

  // Clamp default `new AudioContext()` to 48kHz while tab capture is active on 96kHz/192kHz
  // Windows DACs so WASM audio-fingerprinting engines (such as Shazam's `sigx.wasm`) never throw
  // uncaught C++ exceptions on unsupported >48kHz sample rates.
  try {
    if (typeof OrigAudioCtx === 'function' && !OrigAudioCtx.__sgRateClampWrapped) {
      const ClampedAudioContext = function AudioContext(options) {
        let clamped = false;
        let effOptions = options;
        if (activeCaptures.size > 0 && detectedHardwareSampleRate > 48000) {
          if (options === undefined || options === null) {
            effOptions = { sampleRate: 48000 };
            clamped = true;
          } else if (typeof options === 'object' && options.sampleRate === undefined) {
            effOptions = Object.assign({}, options, { sampleRate: 48000 });
            clamped = true;
          }
        }
        const constructWith = (opts) => {
          const args = opts !== undefined ? [opts] : [];
          if (new.target && new.target !== ClampedAudioContext) {
            return Reflect.construct(OrigAudioCtx, args, new.target);
          }
          return opts !== undefined ? new OrigAudioCtx(opts) : new OrigAudioCtx();
        };
        if (clamped) {
          try {
            return constructWith(effOptions);
          } catch (_) {
            return constructWith(options);
          }
        }
        return constructWith(effOptions);
      };
      ClampedAudioContext.prototype = OrigAudioCtx.prototype;
      try { Object.setPrototypeOf(ClampedAudioContext, OrigAudioCtx); } catch (_) {}
      try { Object.defineProperty(ClampedAudioContext, '__sgRateClampWrapped', { value: true, configurable: false }); } catch (_) {}
      try { globalThis.AudioContext = ClampedAudioContext; } catch (_) {}
      if (globalThis.webkitAudioContext === OrigAudioCtx) {
        try { globalThis.webkitAudioContext = ClampedAudioContext; } catch (_) {}
      }
    }
  } catch (_) {}

  // Direct same-context PCM feed + feedback-proof echo suppression (both forward and reverse-wired graphs):
  // 1) `ctx.createMediaStreamSource(tabCaptureStream)` returns a native `GainNode` owned by the
  //    caller's own `AudioContext`, fed directly with decoded WASAPI PCM buffers (completely
  //    eliminating Chromium's cross-context MediaStreamAudioSourceNode silence bug!).
  // 2) Because WASAPI loopback captures system/tab audio WITHOUT muting the tab, any AudioNode
  //    fed from a tab-capture stream that connects to `ctx.destination` is transparently routed
  //    into a per-context 0-gain silent sink (keeps ScriptProcessorNode / AudioWorkletNode /
  //    AnalyserNode pulling every render quantum with ZERO echo feedback!).
  try {
    const DOWNSTREAM_EDGES = new WeakMap();
    const DEST_CONNECTED_ARGS = new WeakMap();
    let rerouteNodeIfNeeded = null;

    const wrapAudioCtxProto = (ctor) => {
      const proto = ctor && ctor.prototype;
      if (!proto || typeof proto.createMediaStreamSource !== 'function' || proto.__sgTabCaptureWrapped) return;
      const origCreateMSS = proto.createMediaStreamSource;
      proto.createMediaStreamSource = function(mediaStream) {
        try {
          const sess = getSessionForMediaStream(mediaStream);
          if (sess && !sess.stopped && typeof this.createGain === 'function') {
            const directGain = this.createGain();
            try { directGain.gain.value = 1; } catch (_) {}
            try {
              Object.defineProperty(directGain, 'mediaStream', {
                get: () => mediaStream,
                enumerable: true,
                configurable: true,
              });
            } catch (_) {}
            sess.directSinks.add({ ctx: this, gain: directGain, nextTime: 0 });
            TAINTED_NODES.add(directGain);
            try {
              if (this.state === 'suspended' && typeof this.resume === 'function') {
                this.resume().catch(() => {});
              }
            } catch (_) {}
            return directGain;
          }
        } catch (_) {}
        const node = origCreateMSS.call(this, mediaStream);
        try {
          if (isTabCaptureMediaStream(mediaStream) && node) {
            TAINTED_NODES.add(node);
          }
        } catch (_) {}
        return node;
      };
      try { Object.defineProperty(proto, '__sgTabCaptureWrapped', { value: true, configurable: false }); } catch (_) {}
    };
    if (typeof OrigAudioCtx === 'function') wrapAudioCtxProto(OrigAudioCtx);
    if (typeof globalThis.webkitAudioContext === 'function' && globalThis.webkitAudioContext !== OrigAudioCtx) {
      wrapAudioCtxProto(globalThis.webkitAudioContext);
    }
    if (typeof AudioNode === 'function' && AudioNode.prototype && !AudioNode.prototype.__sgTabCaptureConnectWrapped) {
      const origConnect = AudioNode.prototype.connect;
      const origDisconnect = AudioNode.prototype.disconnect;
      const getSilentSink = (audioCtx) => {
        let g = SILENT_SINKS.get(audioCtx);
        if (!g) {
          g = audioCtx.createGain();
          try { g.gain.value = 0; } catch (_) {}
          origConnect.call(g, audioCtx.destination);
          SILENT_SINKS.set(audioCtx, g);
        }
        return g;
      };
      rerouteNodeIfNeeded = (root) => {
        const stack = [root];
        let steps = 0;
        while (stack.length > 0 && steps++ < 64) {
          const cur = stack.pop();
          if (!cur || TAINTED_NODES.has(cur)) continue;
          TAINTED_NODES.add(cur);
          const savedArgs = DEST_CONNECTED_ARGS.get(cur);
          if (savedArgs && cur.context && cur.context.destination) {
            DEST_CONNECTED_ARGS.delete(cur);
            try {
              if (typeof origDisconnect === 'function') {
                origDisconnect.apply(cur, savedArgs);
              }
            } catch (_) {}
            try {
              const sink = getSilentSink(cur.context);
              const nextArgs = savedArgs.slice();
              nextArgs[0] = sink;
              origConnect.apply(cur, nextArgs);
            } catch (_) {}
          }
          const outs = DOWNSTREAM_EDGES.get(cur);
          if (outs) {
            for (const nxt of outs) {
              if (!TAINTED_NODES.has(nxt)) stack.push(nxt);
            }
          }
        }
      };
      AudioNode.prototype.connect = function(dest) {
        try {
          if (dest) {
            if (TAINTED_NODES.has(this)) {
              if (this.context && dest === this.context.destination) {
                const sink = getSilentSink(this.context);
                const args = Array.prototype.slice.call(arguments);
                args[0] = sink;
                origConnect.apply(this, args);
                return dest;
              }
              if (dest instanceof AudioNode) {
                if (typeof rerouteNodeIfNeeded === 'function') rerouteNodeIfNeeded(dest);
                else TAINTED_NODES.add(dest);
              }
            } else if (this.context && dest === this.context.destination) {
              DEST_CONNECTED_ARGS.set(this, Array.prototype.slice.call(arguments));
            } else if (dest instanceof AudioNode) {
              let set = DOWNSTREAM_EDGES.get(this);
              if (!set) {
                set = new Set();
                DOWNSTREAM_EDGES.set(this, set);
              }
              set.add(dest);
            }
          }
        } catch (_) {}
        return origConnect.apply(this, arguments);
      };
      if (typeof origDisconnect === 'function') {
        AudioNode.prototype.disconnect = function(dest) {
          try {
            if (!dest) {
              DEST_CONNECTED_ARGS.delete(this);
              const outs = DOWNSTREAM_EDGES.get(this);
              if (outs) outs.clear();
            } else {
              if (this.context && dest === this.context.destination) {
                DEST_CONNECTED_ARGS.delete(this);
              }
              const outs = DOWNSTREAM_EDGES.get(this);
              if (outs) outs.delete(dest);
            }
            if (TAINTED_NODES.has(this) && dest && this.context && dest === this.context.destination) {
              const sink = SILENT_SINKS.get(this.context);
              if (sink) {
                const args = Array.prototype.slice.call(arguments);
                args[0] = sink;
                return origDisconnect.apply(this, args);
              }
            }
          } catch (_) {}
          return origDisconnect.apply(this, arguments);
        };
      }
      try { Object.defineProperty(AudioNode.prototype, '__sgTabCaptureConnectWrapped', { value: true, configurable: false }); } catch (_) {}
    }
  } catch (_) {}

  const stopSession = (sessionId) => {
    const sess = activeCaptures.get(sessionId);
    if (!sess || sess.stopped) return;
    sess.stopped = true;
    activeCaptures.delete(sessionId);
    try { sess.directSinks.clear(); } catch (_) {}
    try {
      if (sess.pullAudio) {
        try { sess.pullAudio.pause(); } catch (_) {}
        try { sess.pullAudio.srcObject = null; } catch (_) {}
        sess.pullAudio = null;
      }
    } catch (_) {}
    sendTabCaptureOp({ op: 'tab_capture_stop', sessionId });
    emitTabCaptureStatus('stopped');
    try {
      if (sess.ctx && sess.ctx.state !== 'closed' && typeof sess.ctx.close === 'function') {
        sess.ctx.close().catch(() => {});
      }
    } catch (_) {}
  };

  const stopAllSessions = () => {
    for (const sid of Array.from(activeCaptures.keys())) {
      stopSession(sid);
    }
  };

  try { globalThis.addEventListener('pagehide', stopAllSessions); } catch (_) {}
  try { globalThis.addEventListener('beforeunload', stopAllSessions); } catch (_) {}

  const createSessionAudioContext = () => {
    if (typeof OrigAudioCtx !== 'function') {
      throw new Error('AudioContext is not available');
    }
    if (detectedHardwareSampleRate === 0) {
      const probe = new OrigAudioCtx();
      detectedHardwareSampleRate = Number(probe.sampleRate) || 48000;
      if (detectedHardwareSampleRate > 48000) {
        try { probe.close().catch(() => {}); } catch (_) {}
        try {
          return new OrigAudioCtx({ sampleRate: 48000 });
        } catch (_) {
          return new OrigAudioCtx();
        }
      }
      return probe;
    }
    if (detectedHardwareSampleRate > 48000) {
      try {
        return new OrigAudioCtx({ sampleRate: 48000 });
      } catch (_) {}
    }
    return new OrigAudioCtx();
  };

  const makeTabCaptureStream = (requestedId) => {
    const sessionId = sanitizeSessionId(requestedId);
    if (activeCaptures.has(sessionId)) {
      stopSession(sessionId);
    }
    const ctx = createSessionAudioContext();
    const dest = ctx.createMediaStreamDestination();
    try {
      if (ctx.state === 'suspended' && typeof ctx.resume === 'function') {
        ctx.resume().catch(() => {});
      }
    } catch (_) {}
    const stream = dest.stream;
    // Hidden muted <audio> sink pulls `dest.stream` so Chromium keeps the MediaStreamTrack
    // graph active for `MediaRecorder` / `RTCPeerConnection` consumers too.
    let pullAudio = null;
    try {
      if (typeof globalThis.Audio === 'function') {
        pullAudio = new globalThis.Audio();
        pullAudio.muted = true;
        pullAudio.volume = 0;
        pullAudio.srcObject = stream;
        const p = pullAudio.play();
        if (p && typeof p.catch === 'function') p.catch(() => {});
      }
    } catch (_) {
      pullAudio = null;
    }
    const sess = {
      sessionId,
      ctx,
      dest,
      pullAudio,
      nextTime: 0,
      stopped: false,
      directSinks: new Set(),
      liveTracks: new Set(),
    };
    const WRAPPED_STREAMS = new WeakSet();
    const WRAPPED_TRACKS = new WeakSet();
    const registerTrack = (track, isPrimary) => {
      if (!track || typeof track !== 'object') return;
      TAB_CAPTURE_TRACKS.add(track);
      TRACK_TO_SESSION.set(track, sess);
      sess.liveTracks.add(track);
      if (WRAPPED_TRACKS.has(track)) return;
      WRAPPED_TRACKS.add(track);
      if (typeof track.stop === 'function') {
        const origStop = track.stop.bind(track);
        track.stop = function() {
          sess.liveTracks.delete(track);
          if (isPrimary || sess.liveTracks.size === 0) {
            stopSession(sessionId);
          }
          return origStop();
        };
      }
      if (typeof track.clone === 'function') {
        const origClone = track.clone.bind(track);
        track.clone = function() {
          const cloned = origClone();
          try { registerTrack(cloned, false); } catch (_) {}
          return cloned;
        };
      }
    };
    const registerStream = (ms, isPrimary) => {
      if (!ms || typeof ms !== 'object') return;
      TAB_CAPTURE_STREAMS.add(ms);
      STREAM_TO_SESSION.set(ms, sess);
      try {
        const tracks = typeof ms.getTracks === 'function' ? ms.getTracks() : [];
        for (let i = 0; i < tracks.length; i++) {
          registerTrack(tracks[i], isPrimary);
        }
      } catch (_) {}
      if (WRAPPED_STREAMS.has(ms)) return;
      WRAPPED_STREAMS.add(ms);
      if (typeof ms.clone === 'function') {
        const origStreamClone = ms.clone.bind(ms);
        ms.clone = function() {
          const clonedStream = origStreamClone();
          try { registerStream(clonedStream, false); } catch (_) {}
          return clonedStream;
        };
      }
    };
    activeCaptures.set(sessionId, sess);
    registerStream(stream, true);

    sendTabCaptureOp({ op: 'tab_capture_start', sessionId });
    emitTabCaptureStatus('active');
    return stream;
  };

  const extractFromTrackSpec = (spec) => {
    if (!spec || typeof spec !== 'object') return null;
    const checkObj = (obj) => {
      if (!obj || typeof obj !== 'object') return null;
      const src = String(obj.chromeMediaSource || '').toLowerCase();
      const mid = typeof obj.chromeMediaSourceId === 'string' ? obj.chromeMediaSourceId : '';
      if (src === 'tab' || mid.startsWith('sg_tab_capture_')) {
        return { id: mid };
      }
      if ((src === 'desktop' || src === 'system') && mid.startsWith('sg_tab_capture_')) {
        return { id: mid };
      }
      return null;
    };
    const fromMandatory = checkObj(spec.mandatory);
    if (fromMandatory) return fromMandatory;
    const fromDirect = checkObj(spec);
    if (fromDirect) return fromDirect;
    if (Array.isArray(spec.optional)) {
      let optSrc = '';
      let optMid = '';
      for (let i = 0; i < spec.optional.length; i++) {
        const item = spec.optional[i];
        const fromOpt = checkObj(item);
        if (fromOpt && fromOpt.id) return fromOpt;
        if (item && typeof item === 'object') {
          if (!optSrc && typeof item.chromeMediaSource === 'string' && item.chromeMediaSource) {
            optSrc = item.chromeMediaSource.toLowerCase();
          }
          if (!optMid && typeof item.chromeMediaSourceId === 'string' && item.chromeMediaSourceId) {
            optMid = item.chromeMediaSourceId;
          }
        }
      }
      if (optSrc === 'tab' || optMid.startsWith('sg_tab_capture_') || ((optSrc === 'desktop' || optSrc === 'system') && optMid.startsWith('sg_tab_capture_'))) {
        return { id: optMid };
      }
    }
    if (typeof spec.deviceId === 'string' && spec.deviceId.startsWith('sg_tab_capture_')) {
      return { id: spec.deviceId };
    }
    if (spec.deviceId && typeof spec.deviceId === 'object') {
      const dev = String(spec.deviceId.exact || spec.deviceId.ideal || '');
      if (dev.startsWith('sg_tab_capture_')) return { id: dev };
    }
    return null;
  };

  const extractTabCaptureRequest = (constraints) => {
    if (!constraints || typeof constraints !== 'object') return null;
    return extractFromTrackSpec(constraints.audio) || extractFromTrackSpec(constraints.video);
  };

  try {
    let protoGumWrapped = null;
    let protoGdmWrapped = null;
    const mdProto = typeof globalThis.MediaDevices === 'function' ? globalThis.MediaDevices.prototype : null;
    if (mdProto) {
      if (typeof mdProto.getUserMedia === 'function' && !mdProto.__sgTabCaptureGumWrapped) {
        const origProtoGum = mdProto.getUserMedia;
        const wrappedProtoGum = function(constraints) {
          const req = extractTabCaptureRequest(constraints);
          if (req) {
            try {
              return Promise.resolve(makeTabCaptureStream(req.id));
            } catch (err) {
              return Promise.reject(err);
            }
          }
          return origProtoGum.call(this, constraints);
        };
        try {
          Object.defineProperty(mdProto, 'getUserMedia', { value: wrappedProtoGum, writable: true, configurable: true, enumerable: true });
          Object.defineProperty(mdProto, '__sgTabCaptureGumWrapped', { value: true, configurable: false });
          protoGumWrapped = wrappedProtoGum;
        } catch (_) {}
      } else if (mdProto.__sgTabCaptureGumWrapped) {
        protoGumWrapped = mdProto.getUserMedia;
      }
      if (typeof mdProto.getDisplayMedia === 'function' && !mdProto.__sgTabCaptureGdmWrapped) {
        const origProtoGdm = mdProto.getDisplayMedia;
        const wrappedProtoGdm = function(constraints) {
          if (constraints && typeof constraints === 'object' && constraints.audio && !constraints.video) {
            try {
              return Promise.resolve(makeTabCaptureStream(null));
            } catch (err) {
              return Promise.reject(err);
            }
          }
          return origProtoGdm.call(this, constraints);
        };
        try {
          Object.defineProperty(mdProto, 'getDisplayMedia', { value: wrappedProtoGdm, writable: true, configurable: true, enumerable: true });
          Object.defineProperty(mdProto, '__sgTabCaptureGdmWrapped', { value: true, configurable: false });
          protoGdmWrapped = wrappedProtoGdm;
        } catch (_) {}
      } else if (mdProto.__sgTabCaptureGdmWrapped) {
        protoGdmWrapped = mdProto.getDisplayMedia;
      }
    }
    const md = globalThis.navigator && globalThis.navigator.mediaDevices;
    if (md && typeof md.getUserMedia === 'function' && !md.__sgTabCaptureGumWrapped && (!protoGumWrapped || md.getUserMedia !== protoGumWrapped)) {
      const origGum = md.getUserMedia.bind(md);
      md.getUserMedia = function(constraints) {
        const req = extractTabCaptureRequest(constraints);
        if (req) {
          try {
            return Promise.resolve(makeTabCaptureStream(req.id));
          } catch (err) {
            return Promise.reject(err);
          }
        }
        return origGum(constraints);
      };
      try { Object.defineProperty(md, '__sgTabCaptureGumWrapped', { value: true, configurable: false }); } catch (_) {}
    }
    if (md && typeof md.getDisplayMedia === 'function' && !md.__sgTabCaptureGdmWrapped && (!protoGdmWrapped || md.getDisplayMedia !== protoGdmWrapped)) {
      const origGdm = md.getDisplayMedia.bind(md);
      md.getDisplayMedia = function(constraints) {
        if (constraints && typeof constraints === 'object' && constraints.audio && !constraints.video) {
          try {
            return Promise.resolve(makeTabCaptureStream(null));
          } catch (err) {
            return Promise.reject(err);
          }
        }
        return origGdm(constraints);
      };
      try { Object.defineProperty(md, '__sgTabCaptureGdmWrapped', { value: true, configurable: false }); } catch (_) {}
    }
    if (globalThis.navigator && typeof globalThis.navigator.webkitGetUserMedia === 'function' && !globalThis.navigator.__sgTabCaptureWebkitGumWrapped) {
      const origWebkitGum = globalThis.navigator.webkitGetUserMedia.bind(globalThis.navigator);
      globalThis.navigator.webkitGetUserMedia = function(constraints, onSuccess, onError) {
        const req = extractTabCaptureRequest(constraints);
        if (req) {
          try {
            const stream = makeTabCaptureStream(req.id);
            if (typeof onSuccess === 'function') onSuccess(stream);
          } catch (err) {
            if (typeof onError === 'function') onError(err);
          }
          return;
        }
        return origWebkitGum(constraints, onSuccess, onError);
      };
      try { Object.defineProperty(globalThis.navigator, '__sgTabCaptureWebkitGumWrapped', { value: true, configurable: false }); } catch (_) {}
    }
  } catch (_) {}

  const scheduleBufferOnTarget = (targetCtx, targetNode, stateObj, chL, chR, channels, frames, sampleRate) => {
    if (!targetCtx || targetCtx.state === 'closed') return false;
    if (targetCtx.state === 'suspended') {
      if (typeof targetCtx.resume === 'function') {
        try { targetCtx.resume().catch(() => {}); } catch (_) {}
      }
      return true;
    }
    const audioBuf = targetCtx.createBuffer(channels, frames, sampleRate);
    if (typeof audioBuf.copyToChannel === 'function') {
      audioBuf.copyToChannel(chL, 0);
      if (channels === 2 && chR) audioBuf.copyToChannel(chR, 1);
    } else {
      audioBuf.getChannelData(0).set(chL);
      if (channels === 2 && chR) audioBuf.getChannelData(1).set(chR);
    }
    const src = targetCtx.createBufferSource();
    src.buffer = audioBuf;
    src.onended = () => {
      try { src.disconnect(); } catch (_) {}
    };
    src.connect(targetNode);
    const now = targetCtx.currentTime;
    if (!stateObj.nextTime || stateObj.nextTime < now - 0.35 || stateObj.nextTime > now + 0.35) {
      stateObj.nextTime = now + 0.015;
    }
    const startAt = Math.max(now + 0.005, stateObj.nextTime);
    src.start(startAt);
    stateObj.nextTime = startAt + audioBuf.duration;
    return true;
  };

  globalThis.__sgTabCaptureOnPcm = function(rawOrObj) {
    try {
      const msg = typeof rawOrObj === 'string' ? JSON.parse(rawOrObj) : rawOrObj;
      if (!msg || typeof msg !== 'object') return;
      const sid = msg.sessionId || msg.session_id || '';
      const session = activeCaptures.get(sid);
      if (!session || session.stopped) return;
      const b64 = msg.pcm || msg.pcm_b64 || '';
      if (!b64) return;
      const sampleRate = Number(msg.sampleRate || msg.sample_rate) || 48000;
      const channels = Math.max(1, Math.min(2, Number(msg.channels) || 2));
      const bin = atob(b64);
      const bytesPerFrame = channels * 2;
      const frames = Math.floor(bin.length / bytesPerFrame);
      if (frames <= 0) return;
      const bytes = new Uint8Array(frames * bytesPerFrame);
      for (let i = 0; i < bytes.length; i++) {
        bytes[i] = bin.charCodeAt(i);
      }
      const view = new DataView(bytes.buffer);
      const chL = new Float32Array(frames);
      const chR = channels === 2 ? new Float32Array(frames) : null;
      if (channels === 2 && chR) {
        for (let f = 0; f < frames; f++) {
          const off = f * 4;
          chL[f] = view.getInt16(off, true) / 32768;
          chR[f] = view.getInt16(off + 2, true) / 32768;
        }
      } else {
        for (let f = 0; f < frames; f++) {
          chL[f] = view.getInt16(f * 2, true) / 32768;
        }
      }

      // 1) Feed any direct same-context `createMediaStreamSource` sinks (zero WebRTC track silence!)
      if (session.directSinks && session.directSinks.size > 0) {
        for (const entry of Array.from(session.directSinks)) {
          try {
            const alive = scheduleBufferOnTarget(
              entry.ctx,
              entry.gain,
              entry,
              chL,
              chR,
              channels,
              frames,
              sampleRate
            );
            if (!alive) session.directSinks.delete(entry);
          } catch (_) {
            session.directSinks.delete(entry);
          }
        }
      }

      // 2) Also feed the MediaStreamAudioDestinationNode for MediaRecorder / <audio> / WebRTC consumers
      try {
        scheduleBufferOnTarget(
          session.ctx,
          session.dest,
          session,
          chL,
          chR,
          channels,
          frames,
          sampleRate
        );
      } catch (_) {}
    } catch (_) {}
  };

  const tabCaptureApi = {
    getMediaStreamId: function(optionsOrCb, maybeCb) {
      const cb = typeof optionsOrCb === 'function' ? optionsOrCb : (typeof maybeCb === 'function' ? maybeCb : null);
      return settle(genStreamId(), cb);
    },
    capture: function(optionsOrCb, maybeCb) {
      const cb = typeof optionsOrCb === 'function' ? optionsOrCb : (typeof maybeCb === 'function' ? maybeCb : null);
      try {
        const stream = makeTabCaptureStream(null);
        const sess = getSessionForMediaStream(stream);
        const deliver = (resolveFn) => {
          if (sess && sess.stopped) {
            if (typeof resolveFn === 'function') resolveFn(null);
            return;
          }
          if (typeof resolveFn === 'function') resolveFn(stream);
        };
        // Start WASAPI immediately so loopback audio warms up, and deliver `stream` after a
        // realistic ~220ms async IPC turn (matching Chrome's TabCapture + AudioService setup) so
        // extensions such as Shazam 2.7.0 complete their initial React mount `stopRecording`
        // re-render burst (echoed through their MV3 Service Worker) before attaching their stop
        // listener.
        if (typeof cb === 'function') {
          try { setTimeout(() => { deliver((s) => { try { cb(s); } catch (_) {} }); }, 220); }
          catch (_) { queueMicrotask(() => { deliver((s) => { try { cb(s); } catch (_) {} }); }); }
          return undefined;
        }
        return new Promise((resolve) => {
          try { setTimeout(() => deliver(resolve), 220); }
          catch (_) { deliver(resolve); }
        });
      } catch (_) {
        return settle(null, cb);
      }
    },
    getCapturedTabs: function(cb) {
      const activeId = (globalThis.__sgActiveTab && globalThis.__sgActiveTab.id) || 1;
      const list = activeCaptures.size > 0
        ? [{ tabId: activeId, status: 'active', fullscreen: false }]
        : [];
      return settle(list, cb);
    },
    onStatusChanged: {
      addListener: function(fn) { if (typeof fn === 'function') statusListeners.add(fn); },
      removeListener: function(fn) { statusListeners.delete(fn); },
      hasListener: function(fn) { return statusListeners.has(fn); },
      hasListeners: function() { return statusListeners.size > 0; },
    },
  };
  try { Object.defineProperty(globalThis, API_SYM, { value: tabCaptureApi, enumerable: false, configurable: true }); } catch (_) { globalThis[API_SYM] = tabCaptureApi; }

  let desktopReqSeq = 1;
  const desktopCaptureApi = {
    chooseDesktopMedia: function(sources, targetTabOrCb, maybeCb) {
      const cb = typeof targetTabOrCb === 'function' ? targetTabOrCb : (typeof maybeCb === 'function' ? maybeCb : null);
      const reqId = desktopReqSeq++;
      const streamId = genStreamId();
      const opts = { canRequestAudioTrack: true };
      if (typeof cb === 'function') {
        try { queueMicrotask(() => { try { cb(streamId, opts); } catch (_) {} }); }
        catch (_) { setTimeout(() => { try { cb(streamId, opts); } catch (_) {} }, 0); }
      }
      return reqId;
    },
    cancelChooseDesktopMedia: function(_requestId) {},
  };
  try { Object.defineProperty(globalThis, DESKTOP_API_SYM, { value: desktopCaptureApi, enumerable: false, configurable: true }); } catch (_) { globalThis[DESKTOP_API_SYM] = desktopCaptureApi; }

  const patchCaptureNs = (ns) => {
    if (!ns || typeof ns !== 'object') return;
    try {
      const live = Boolean(
        (ns.runtime && typeof ns.runtime === 'object') ||
        (ns.tabs && typeof ns.tabs === 'object') ||
        (ns.permissions && typeof ns.permissions === 'object') ||
        (ns.storage && typeof ns.storage === 'object') ||
        (ns.tabCapture && typeof ns.tabCapture === 'object') ||
        (ns.desktopCapture && typeof ns.desktopCapture === 'object')
      );
      if (!live) return;
    } catch (_) {
      return;
    }
    const apply = (propName, apiObj) => {
      let target = null;
      try { target = ns[propName]; } catch (_) { target = null; }
      if (!target || typeof target !== 'object') {
        try {
          if (Object.getOwnPropertyDescriptor(ns, propName)) return;
        } catch (_) {
          return;
        }
        target = {};
        try { Object.defineProperty(ns, propName, { value: target, writable: true, configurable: true, enumerable: true }); }
        catch (_) { try { ns[propName] = target; } catch (__) { return; } }
      }
      for (const k of Object.keys(apiObj)) {
        try { Object.defineProperty(target, k, { value: apiObj[k], writable: true, configurable: true, enumerable: true }); }
        catch (_) { try { target[k] = apiObj[k]; } catch (__) {} }
      }
    };
    apply('tabCapture', tabCaptureApi);
    apply('desktopCapture', desktopCaptureApi);
  };
  // Only patch synchronously when invoked standalone via CDP (e.g., MV3 offscreen documents after
  // NativeExtensionBindingsSystem has already bound `chrome`). On CEF-managed extension popups/tabs,
  // `SingularityRendererLoadHandler::on_load_start` triggers `__sgRepatchExtApi()` right after
  // NativeExtensionBindingsSystem finishes and BEFORE HTML parsing begins.
  if (!globalThis.__sgExtPopupShimInstalled) {
    let chromeRef = null;
    try {
      chromeRef = globalThis.chrome;
      if (typeof chromeRef === 'object' && chromeRef) patchCaptureNs(chromeRef);
    } catch (_) {}
    try {
      const browserRef = globalThis.browser;
      if (typeof browserRef === 'object' && browserRef && browserRef !== chromeRef) patchCaptureNs(browserRef);
    } catch (_) {}
  }
  try {
    if (typeof BroadcastChannel === 'function') {
      const rbc = new BroadcastChannel('__sg_ext_offscreen_ready_v1');
      if (typeof rbc.unref === 'function') rbc.unref();
      const announce = () => {
        try {
          rbc.postMessage({
            type: 'ready',
            href: String((globalThis.location && globalThis.location.href) || '')
          });
        } catch (_) {}
      };
      rbc.onmessage = (ev) => {
        if (ev && ev.data && ev.data.type === 'ping') announce();
      };
      announce();
    }
  } catch (_) {}
})();"#;

/// Native 1-Click Chrome Web Store bridge injected strictly on `https://chromewebstore.google.com/*`
/// and `https://chrome.google.com/webstore/*` main frames. Wires `chrome.webstorePrivate`,
/// `chrome.management`, and a resilient classic Store CTA button hook directly to Singularity's
/// live zero-restart CRX3 extension installer.
const CHROME_WEB_STORE_BRIDGE_JS: &str = r#"(function(){
  'use strict';
  if (globalThis.__sgCwsBridgeInstalled) return;
  try { Object.defineProperty(globalThis, '__sgCwsBridgeInstalled', { value: true, configurable: false }); } catch (_) {}

  const postCws = globalThis.__sg_cws_post;
  try { delete globalThis.__sg_cws_post; } catch (_) {}
  if (typeof postCws !== 'function') return;

  let reqSeq = 1;
  const pendingMap = new Map();
  const statusCache = new Map();
  const extInfoCache = new Map();
  const inFlightByExt = new Set();
  let lastNativeActionTs = 0;

  const makeEventBus = () => {
    const listeners = new Set();
    return {
      addListener(fn) { if (typeof fn === 'function') listeners.add(fn); },
      removeListener(fn) { listeners.delete(fn); },
      hasListener(fn) { return listeners.has(fn); },
      hasListeners() { return listeners.size > 0; },
      _fire() {
        const args = arguments;
        for (const fn of Array.from(listeners)) {
          try { fn.apply(null, args); } catch (_) {}
        }
      },
    };
  };

  const onInstalled = makeEventBus();
  const onUninstalled = makeEventBus();
  const onEnabled = makeEventBus();
  const onDisabled = makeEventBus();

  const extractStoreIdFromUrl = (rawUrl) => {
    try {
      const p = typeof rawUrl === 'string' ? rawUrl : String((location && location.pathname) || '');
      const m1 = /\/detail(?:\/[^/?#]+)?\/([a-p]{32})(?:\/|$|[?#])/i.exec(p);
      if (m1 && m1[1]) return m1[1].toLowerCase();
      if (/\/webstore\//i.test(p)) {
        const m2 = /\/([a-p]{32})(?:\/|$|[?#])/i.exec(p);
        if (m2 && m2[1]) return m2[1].toLowerCase();
      }
    } catch (_) {}
    return '';
  };

  const normalizeStoreId = (raw) => {
    if (typeof raw === 'string') {
      const t = raw.trim().toLowerCase();
      if (/^[a-p]{32}$/.test(t)) return t;
    }
    return extractStoreIdFromUrl();
  };

  const sendReq = (op, id, enabled, timeoutMs) => new Promise((resolve) => {
    const req_id = 'cws_' + (reqSeq++) + '_' + Date.now().toString(36);
    const timer = setTimeout(() => {
      pendingMap.delete(req_id);
      resolve({ req_id, ok: false, error: 'timeout' });
    }, timeoutMs || 12000);
    pendingMap.set(req_id, {
      resolve(msg) {
        clearTimeout(timer);
        resolve(msg);
      },
    });
    try {
      const payload = { op, req_id };
      if (id) payload.id = id;
      if (typeof enabled === 'boolean') payload.enabled = enabled;
      postCws(JSON.stringify(payload));
    } catch (_) {
      clearTimeout(timer);
      pendingMap.delete(req_id);
      resolve({ req_id, ok: false, error: 'post_failed' });
    }
  });

  const settlePromise = (promise, cb, isVoid) => {
    if (typeof cb === 'function') {
      promise.then(
        (val) => { try { if (isVoid) cb(); else cb(val); } catch (_) {} },
        () => { try { if (isVoid) cb(); else cb(undefined); } catch (_) {} }
      );
      return undefined;
    }
    return promise;
  };

  let scheduleFallbackSync = () => {};

  const handleReply = (rawJson) => {
    let msg = null;
    try {
      msg = typeof rawJson === 'string' ? JSON.parse(rawJson) : rawJson;
    } catch (_) {
      return;
    }
    if (!msg || typeof msg !== 'object') return;

    if (Array.isArray(msg.extensions)) {
      for (const ext of msg.extensions) {
        if (ext && typeof ext.id === 'string') {
          const lid = ext.id.toLowerCase();
          extInfoCache.set(lid, ext);
          statusCache.set(lid, ext.enabled ? 'enabled' : 'disabled');
        }
      }
    }
    if (msg.extension && typeof msg.extension === 'object' && typeof msg.extension.id === 'string') {
      const lid = msg.extension.id.toLowerCase();
      extInfoCache.set(lid, msg.extension);
      statusCache.set(lid, msg.extension.enabled === false ? 'disabled' : 'enabled');
      onInstalled._fire(msg.extension);
    }
    if (typeof msg.uninstalled_id === 'string' && msg.uninstalled_id) {
      const lid = msg.uninstalled_id.toLowerCase();
      extInfoCache.delete(lid);
      statusCache.set(lid, 'installable');
      onUninstalled._fire(lid);
    }
    if (typeof msg.enabled_id === 'string' && msg.enabled_id) {
      const lid = msg.enabled_id.toLowerCase();
      statusCache.set(lid, 'enabled');
      const info = Object.assign({ id: lid, enabled: true, type: 'extension' }, extInfoCache.get(lid) || {}, { enabled: true });
      extInfoCache.set(lid, info);
      onEnabled._fire(info);
    }
    if (typeof msg.disabled_id === 'string' && msg.disabled_id) {
      const lid = msg.disabled_id.toLowerCase();
      statusCache.set(lid, 'disabled');
      const info = Object.assign({ id: lid, enabled: false, type: 'extension' }, extInfoCache.get(lid) || {}, { enabled: false });
      extInfoCache.set(lid, info);
      onDisabled._fire(info);
    }

    const reqId = typeof msg.req_id === 'string' ? msg.req_id : '';
    if (reqId && pendingMap.has(reqId)) {
      const entry = pendingMap.get(reqId);
      pendingMap.delete(reqId);
      try { entry.resolve(msg); } catch (_) {}
    }

    try { scheduleFallbackSync(); } catch (_) {}
  };

  try {
    Object.defineProperty(globalThis, '__sgCwsOnReply', {
      value: handleReply,
      writable: true,
      configurable: true,
      enumerable: false,
    });
  } catch (_) {
    globalThis.__sgCwsOnReply = handleReply;
  }

  const webstorePrivateApi = {
    Result: {
      SUCCESS: '',
      USER_CANCELLED: 'user_cancelled',
      INSTALL_ERROR: 'install_error',
      UNKNOWN_ERROR: 'unknown_error',
      ALREADY_INSTALLED: 'already_installed',
      INVALID_ID: 'invalid_id',
    },
    ExtensionInstallStatus: {
      INSTALLABLE: 'installable',
      ENABLED: 'enabled',
      DISABLED: 'disabled',
    },
    getExtensionStatus(id, manifestOrCb, maybeCb) {
      const cb = typeof manifestOrCb === 'function' ? manifestOrCb : (typeof maybeCb === 'function' ? maybeCb : null);
      const extId = normalizeStoreId(id);
      if (!extId) return settlePromise(Promise.resolve('installable'), cb, false);
      const p = sendReq('status', extId, undefined, 10000).then((res) => {
        const st = (res && typeof res.status === 'string' && res.status) ? res.status : 'installable';
        statusCache.set(extId, st);
        return st;
      });
      return settlePromise(p, cb, false);
    },
    beginInstallWithManifest3(extInfo, cb) {
      lastNativeActionTs = Date.now();
      const rawId = extInfo && typeof extInfo === 'object' ? extInfo.id : extInfo;
      const extId = normalizeStoreId(rawId);
      if (!extId) return settlePromise(Promise.resolve('invalid_id'), cb, false);
      inFlightByExt.add(extId);
      const p = sendReq('install', extId, undefined, 45000).then((res) => {
        inFlightByExt.delete(extId);
        if (res && res.ok) {
          statusCache.set(extId, 'enabled');
          return '';
        }
        return 'install_error';
      });
      return settlePromise(p, cb, false);
    },
    completeInstall(_id, cb) {
      return settlePromise(Promise.resolve(undefined), cb, true);
    },
    isInIncognitoMode(cb) {
      return settlePromise(Promise.resolve(false), cb, false);
    },
    getReferrerChain(cb) {
      return settlePromise(Promise.resolve('EgIIAA=='), cb, false);
    },
    getBrowserLogin(cb) {
      return settlePromise(Promise.resolve(''), cb, false);
    },
    getStoreLogin(cb) {
      return settlePromise(Promise.resolve(''), cb, false);
    },
    setStoreLogin(_login, cb) {
      return settlePromise(Promise.resolve(undefined), cb, true);
    },
    getIsLauncherEnabled(cb) {
      return settlePromise(Promise.resolve(false), cb, false);
    },
    getMV2DeprecationStatus(cb) {
      return settlePromise(Promise.resolve('inactive'), cb, false);
    },
  };

  const managementApi = {
    getAll(cb) {
      const p = sendReq('get_all', '', undefined, 10000).then((res) =>
        (res && Array.isArray(res.extensions)) ? res.extensions : []
      );
      return settlePromise(p, cb, false);
    },
    get(id, cb) {
      const extId = normalizeStoreId(id);
      const p = sendReq('get_all', '', undefined, 10000).then((res) => {
        const list = (res && Array.isArray(res.extensions)) ? res.extensions : [];
        return list.find((e) => e && typeof e.id === 'string' && e.id.toLowerCase() === extId) || null;
      });
      return settlePromise(p, cb, false);
    },
    setEnabled(id, enabled, cb) {
      lastNativeActionTs = Date.now();
      const extId = normalizeStoreId(id);
      if (!extId) return settlePromise(Promise.resolve(undefined), cb, true);
      const p = sendReq('set_enabled', extId, !!enabled, 15000).then(() => undefined);
      return settlePromise(p, cb, true);
    },
    uninstall(id, optionsOrCb, maybeCb) {
      lastNativeActionTs = Date.now();
      const cb = typeof optionsOrCb === 'function' ? optionsOrCb : (typeof maybeCb === 'function' ? maybeCb : null);
      const extId = normalizeStoreId(id);
      if (!extId) return settlePromise(Promise.resolve(undefined), cb, true);
      inFlightByExt.add(extId);
      const p = sendReq('uninstall', extId, undefined, 15000).then(() => {
        inFlightByExt.delete(extId);
        return undefined;
      });
      return settlePromise(p, cb, true);
    },
    onInstalled,
    onUninstalled,
    onEnabled,
    onDisabled,
  };

  const installChromeApis = () => {
    try {
      let chromeObj = globalThis.chrome;
      if (!chromeObj || typeof chromeObj !== 'object') {
        chromeObj = {};
        Object.defineProperty(globalThis, 'chrome', {
          value: chromeObj,
          writable: true,
          configurable: true,
          enumerable: true,
        });
      }
      try {
        Object.defineProperty(chromeObj, 'webstorePrivate', {
          value: webstorePrivateApi,
          writable: true,
          configurable: true,
          enumerable: true,
        });
      } catch (_) {
        chromeObj.webstorePrivate = webstorePrivateApi;
      }
      try {
        Object.defineProperty(chromeObj, 'management', {
          value: managementApi,
          writable: true,
          configurable: true,
          enumerable: true,
        });
      } catch (_) {
        chromeObj.management = managementApi;
      }
    } catch (_) {}
  };
  installChromeApis();

  // Resilient Classic Store Button Hook (strictly uses the Store's own CTA button — zero banners)
  const ADD_RE = /(add to chrome|ajouter\s+[àa]\s+chrome|zu chrome hinzuf[üu]gen|a[ñn]adir a chrome|aggiungi a chrome|adicionar ao chrome|available on chrome|disponible sur chrome|install(?:er)?)/i;
  const REMOVE_RE = /(remove from chrome|supprimer de chrome|aus chrome entfernen|desinstalar de chrome|rimuovi da chrome|remover do chrome)/i;

  const isFrenchPage = () => {
    try {
      const lang = String((document.documentElement && document.documentElement.lang) || navigator.language || '').toLowerCase();
      return lang.startsWith('fr');
    } catch (_) {
      return false;
    }
  };

  const getButtonLabelEl = (btn) => {
    if (!btn) return null;
    return btn.querySelector('span.UywwFc-vQzf8d') || btn.querySelector('span') || btn;
  };

  const setButtonLabel = (btn, text) => {
    const target = getButtonLabelEl(btn);
    if (target && target.textContent !== text) {
      target.textContent = text;
    }
  };

  const findPrimaryStoreButton = () => {
    if (typeof document === 'undefined' || !document.body) return null;
    const buttons = document.querySelectorAll('button');
    let fallbackMatch = null;
    for (let i = 0; i < buttons.length; i++) {
      const btn = buttons[i];
      if (!btn || btn.offsetParent === null) continue;
      if (btn.closest('header, nav, [role="banner"]')) continue;
      const txt = String(btn.innerText || btn.textContent || '').replace(/\s+/g, ' ').trim();
      if (!txt || txt.length > 64) continue;
      const isStoreLabel = ADD_RE.test(txt) || REMOVE_RE.test(txt);
      if (!isStoreLabel) continue;
      if (btn.querySelector('span.UywwFc-vQzf8d')) return btn;
      if (!fallbackMatch && btn.closest('main, section')) fallbackMatch = btn;
    }
    return fallbackMatch;
  };

  let lastQueriedExtId = '';
  let syncTimer = 0;

  const updateButtonVisualForStatus = (btn, extId, status) => {
    if (!btn || !extId) return;
    const fr = isFrenchPage();
    if (inFlightByExt.has(extId)) return;
    if (btn.disabled || btn.getAttribute('aria-disabled') === 'true') {
      btn.disabled = false;
      btn.removeAttribute('disabled');
      btn.removeAttribute('aria-disabled');
      btn.style.pointerEvents = 'auto';
      btn.style.cursor = 'pointer';
      btn.style.opacity = '';
    }
    const curText = String(btn.innerText || btn.textContent || '').trim();
    const looksDisabledPromo = /(available on chrome|disponible sur chrome)/i.test(curText);
    if (status === 'enabled' || status === 'disabled') {
      if (!REMOVE_RE.test(curText) && (looksDisabledPromo || btn.dataset.sgCwsManaged === '1')) {
        setButtonLabel(btn, fr ? 'Supprimer de Chrome' : 'Remove from Chrome');
      }
    } else if (status === 'installable') {
      if (looksDisabledPromo || (REMOVE_RE.test(curText) && btn.dataset.sgCwsManaged === '1')) {
        setButtonLabel(btn, fr ? 'Ajouter à Chrome' : 'Add to Chrome');
      }
    }
  };

  const bindClassicButton = (btn, extId) => {
    if (!btn) return;
    btn.dataset.sgCwsExtId = extId;
    if (btn.dataset.sgCwsHooked === '1') return;
    btn.dataset.sgCwsHooked = '1';
    btn.addEventListener('click', () => {
      const curId = extractStoreIdFromUrl() || btn.dataset.sgCwsExtId || '';
      if (!curId) return;
      const clickedTs = Date.now();
      const curText = String(btn.innerText || btn.textContent || '').trim();
      const cachedStatus = statusCache.get(curId);
      const shouldRemove = cachedStatus === 'enabled' || cachedStatus === 'disabled' || REMOVE_RE.test(curText);
      setTimeout(() => {
        if (Date.now() - lastNativeActionTs <= 350) return;
        if (clickedTs <= lastNativeActionTs) return;
        if (inFlightByExt.has(curId)) return;
        inFlightByExt.add(curId);
        btn.dataset.sgCwsManaged = '1';
        const fr = isFrenchPage();
        if (shouldRemove) {
          setButtonLabel(btn, fr ? 'Suppression...' : 'Removing...');
          sendReq('uninstall', curId, undefined, 15000).then((res) => {
            inFlightByExt.delete(curId);
            if (res && res.ok) {
              statusCache.set(curId, 'installable');
              setButtonLabel(btn, fr ? 'Ajouter à Chrome' : 'Add to Chrome');
            } else {
              setButtonLabel(btn, fr ? 'Supprimer de Chrome' : 'Remove from Chrome');
            }
          });
        } else {
          setButtonLabel(btn, fr ? 'Installation...' : 'Installing...');
          sendReq('install', curId, undefined, 45000).then((res) => {
            inFlightByExt.delete(curId);
            if (res && res.ok) {
              statusCache.set(curId, 'enabled');
              setButtonLabel(btn, fr ? 'Supprimer de Chrome' : 'Remove from Chrome');
            } else {
              setButtonLabel(btn, fr ? 'Ajouter à Chrome' : 'Add to Chrome');
            }
          });
        }
      }, 160);
    }, false);
  };

  const syncClassicButtonNow = () => {
    syncTimer = 0;
    installChromeApis();
    const extId = extractStoreIdFromUrl();
    if (!extId) {
      lastQueriedExtId = '';
      return;
    }
    const extChanged = lastQueriedExtId !== extId;
    const btn = findPrimaryStoreButton();
    if (btn) {
      if (extChanged && btn.dataset.sgCwsExtId && btn.dataset.sgCwsExtId !== extId) {
        delete btn.dataset.sgCwsManaged;
      }
      bindClassicButton(btn, extId);
      const known = statusCache.get(extId);
      if (known) {
        updateButtonVisualForStatus(btn, extId, known);
      } else if (btn.disabled || btn.getAttribute('aria-disabled') === 'true') {
        btn.disabled = false;
        btn.removeAttribute('disabled');
        btn.removeAttribute('aria-disabled');
        btn.style.pointerEvents = 'auto';
        btn.style.cursor = 'pointer';
      }
    }
    if (extChanged) {
      lastQueriedExtId = extId;
      sendReq('status', extId, undefined, 10000).then((res) => {
        if (res && typeof res.status === 'string') {
          statusCache.set(extId, res.status);
          const curBtn = findPrimaryStoreButton();
          if (curBtn && extractStoreIdFromUrl() === extId) {
            bindClassicButton(curBtn, extId);
            updateButtonVisualForStatus(curBtn, extId, res.status);
          }
        }
      });
    }
  };

  scheduleFallbackSync = () => {
    if (!syncTimer) syncTimer = setTimeout(syncClassicButtonNow, 120);
  };

  const hookSpaNavigation = () => {
    try {
      const origPush = history.pushState;
      const origReplace = history.replaceState;
      if (typeof origPush === 'function') {
        history.pushState = function() {
          const r = origPush.apply(this, arguments);
          scheduleFallbackSync();
          return r;
        };
      }
      if (typeof origReplace === 'function') {
        history.replaceState = function() {
          const r = origReplace.apply(this, arguments);
          scheduleFallbackSync();
          return r;
        };
      }
      window.addEventListener('popstate', scheduleFallbackSync);
    } catch (_) {}
  };

  const startObserver = () => {
    hookSpaNavigation();
    try {
      if (typeof MutationObserver === 'function' && document.documentElement) {
        const mo = new MutationObserver(scheduleFallbackSync);
        mo.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ['disabled', 'aria-disabled'] });
      }
    } catch (_) {}
    scheduleFallbackSync();
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', startObserver, { once: true });
  } else {
    startObserver();
  }
  window.addEventListener('load', scheduleFallbackSync, { once: true });
})();"#;

/// Shared non-anchored utility snippets prepended to both extension popup and worker shims.
const EXT_SHIM_COMMON_HELPERS_JS: &str = r#"(function(){
  if (!globalThis.__sgExtShimCommonInstalled) {
    try { Object.defineProperty(globalThis, '__sgExtShimCommonInstalled', { value: true, configurable: false }); } catch (_) {}
    globalThis.__sgExtSafeJsonParse = function(raw, fallback) {
      try { return raw ? JSON.parse(raw) : fallback; } catch (_) { return fallback; }
    };
    globalThis.__sgExtNormalizeOrigin = function(raw) {
      try { return new URL(String(raw || '')).origin; } catch (_) { return ''; }
    };
  }
})();"#;

fn build_extension_popup_shim_js(cfg: Option<&RendererBrowserConfig>) -> String {
    let tab_id_json = cfg.map(|c| c.active_tab_id).unwrap_or(1);
    let tab_url_json = cfg
        .map(|c| serde_json::to_string(&c.active_tab_url).unwrap_or_else(|_| "\"\"".into()))
        .unwrap_or_else(|| "\"\"".into());
    let tab_title_json = cfg
        .map(|c| serde_json::to_string(&c.active_tab_title).unwrap_or_else(|_| "\"\"".into()))
        .unwrap_or_else(|| "\"\"".into());
    let tab_audible_json = if cfg.is_some_and(|c| c.active_tab_audible) {
        "true"
    } else {
        "false"
    };
    let all_tabs_json = cfg
        .map(|c| c.all_tabs_json.trim())
        .filter(|s| s.starts_with('[') && serde_json::from_str::<serde_json::Value>(s).is_ok())
        .unwrap_or("[]");
    let enable_auto_resize_json = if cfg.is_some_and(|c| c.is_ext_popup) {
        "true"
    } else {
        "false"
    };
    let popup_shim = format!(
        r#"(function(){{
  'use strict';
  if (globalThis.__sgExtPopupShimInstalled) return;
  try {{
    const href = String((globalThis.location && globalThis.location.href) || '');
    if (href && href !== 'about:blank' && !href.toLowerCase().startsWith('chrome-extension://')) return;
  }} catch (_) {{}}
  try {{ Object.defineProperty(globalThis, '__sgExtPopupShimInstalled', {{ value: true, configurable: false }}); }} catch (_) {{}}

  const BRIDGE_SYM = Symbol.for('singularity.ext_bridge_send');
  const TAB_CAP_API_SYM = Symbol.for('singularity.tab_capture_api');
  const DESKTOP_CAP_API_SYM = Symbol.for('singularity.desktop_capture_api');
  const ENABLE_AUTO_RESIZE = {enable_auto_resize_json};

  const postBridge = globalThis.__sg_ext_bridge_post;
  try {{ delete globalThis.__sg_ext_bridge_post; }} catch (_) {{}}
  if (typeof postBridge === 'function') {{
    try {{ Object.defineProperty(globalThis, BRIDGE_SYM, {{ value: postBridge, enumerable: false, configurable: true }}); }} catch (_) {{ globalThis[BRIDGE_SYM] = postBridge; }}
    try {{ Object.defineProperty(globalThis, '__sgHasCefExtBridge', {{ value: true, enumerable: false, configurable: false }}); }} catch (_) {{ globalThis.__sgHasCefExtBridge = true; }}
  }}

  const initialUrl = {tab_url_json};
  const initialTitle = {tab_title_json};
  const initialTabId = {tab_id_json} || 1;
  const initialAudible = {tab_audible_json};
  const initialAllTabs = {all_tabs_json};

  if (initialUrl && !globalThis.__sgActiveTab) {{
    globalThis.__sgActiveTab = {{
      id: initialTabId,
      index: 0,
      windowId: 1,
      active: true,
      highlighted: true,
      pinned: false,
      incognito: false,
      selected: true,
      status: 'complete',
      url: initialUrl,
      pendingUrl: initialUrl,
      title: initialTitle || initialUrl,
      audible: !!initialAudible,
      discarded: false,
      autoDiscardable: true,
      mutedInfo: {{ muted: false }},
    }};
  }}
  if (Array.isArray(initialAllTabs) && initialAllTabs.length > 0 && !Array.isArray(globalThis.__sgAllTabs)) {{
    globalThis.__sgAllTabs = initialAllTabs.map((t, idx) => ({{
      id: (t && t.tab_id) || (idx + 1),
      index: idx,
      windowId: 1,
      active: !!(t && t.active),
      highlighted: !!(t && t.active),
      pinned: !!(t && t.pinned),
      incognito: false,
      selected: !!(t && t.active),
      status: 'complete',
      url: (t && t.url) || '',
      pendingUrl: (t && t.url) || '',
      title: (t && t.title) || (t && t.url) || '',
      audible: !!(t && t.audible),
      discarded: false,
      autoDiscardable: true,
      mutedInfo: {{ muted: false }},
    }}));
  }}

  const makeActiveTab = () => {{
    const cur = globalThis.__sgActiveTab;
    if (cur && typeof cur === 'object') return Object.assign({{}}, cur);
    return {{
      id: initialTabId,
      index: 0,
      windowId: 1,
      active: true,
      highlighted: true,
      pinned: false,
      incognito: false,
      selected: true,
      status: 'complete',
      url: initialUrl || '',
      pendingUrl: initialUrl || '',
      title: initialTitle || '',
      audible: !!initialAudible,
      discarded: false,
      autoDiscardable: true,
      mutedInfo: {{ muted: false }},
    }};
  }};

  const getAllTabs = () => {{
    const list = Array.isArray(globalThis.__sgAllTabs) ? globalThis.__sgAllTabs : [];
    if (list.length > 0) {{
      return list.map((t, idx) => Object.assign({{
        index: idx,
        windowId: 1,
        highlighted: !!(t && t.active),
        selected: !!(t && t.active),
        incognito: false,
        status: 'complete',
        pendingUrl: '',
        discarded: false,
        autoDiscardable: true,
        mutedInfo: {{ muted: false }},
      }}, t));
    }}
    const act = globalThis.__sgActiveTab;
    if (act && typeof act.url === 'string' && act.url.length > 0) return [Object.assign({{}}, act)];
    return [];
  }};

  const matchesUrlPattern = (url, pattern) => {{
    if (!url || !pattern) return true;
    if (pattern === '<all_urls>' || pattern === '*://*/*' || pattern === 'http://*/*' || pattern === 'https://*/*') {{
      return /^https?:\/\//i.test(url);
    }}
    if (Array.isArray(pattern)) return pattern.some((p) => matchesUrlPattern(url, p));
    if (typeof pattern !== 'string') return true;
    try {{
      const escaped = pattern.replace(/[.+?^${{}}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
      return new RegExp('^' + escaped + '$', 'i').test(url);
    }} catch (_) {{
      return true;
    }}
  }};

  const wantsExtSchemeQuery = (pattern) => {{
    if (typeof pattern === 'string') return /^chrome-extension:/i.test(pattern);
    if (Array.isArray(pattern)) return pattern.some((p) => typeof p === 'string' && /^chrome-extension:/i.test(p));
    return false;
  }};

  const filterTabs = (q) => {{
    const tabs = getAllTabs();
    const filtered = tabs.filter((t) => {{
      if (q.active === true && !t.active) return false;
      if (q.active === false && t.active) return false;
      if (q.audible === true && !t.audible) return false;
      if (q.audible === false && t.audible) return false;
      if (q.muted === true && !(t.mutedInfo && t.mutedInfo.muted)) return false;
      if (q.muted === false && (t.mutedInfo && t.mutedInfo.muted)) return false;
      if (q.pinned === true && !t.pinned) return false;
      if (q.pinned === false && t.pinned) return false;
      if (q.url && !matchesUrlPattern(t.url, q.url)) return false;
      return true;
    }});
    if (filtered.length === 0 && q.active === true && q.audible !== true && q.pinned !== true) {{
      const act = makeActiveTab();
      if (act && typeof act.url === 'string' && /^(https?|file):\/\//i.test(act.url) && (!q.url || matchesUrlPattern(act.url, q.url))) {{
        return [Object.assign({{}}, act, {{ active: true, highlighted: true, selected: true }})];
      }}
      const firstReal = tabs.find((t) => t && typeof t.url === 'string' && /^(https?|file):\/\//i.test(t.url) && (!q.url || matchesUrlPattern(t.url, q.url)));
      if (firstReal) {{
        return [Object.assign({{}}, firstReal, {{ active: true, highlighted: true, selected: true }})];
      }}
    }}
    return filtered;
  }};

  const resolveUrl = (raw) => {{
    if (typeof raw !== 'string' || !raw.trim()) return '';
    try {{ return new URL(raw, location.href).href; }} catch (_) {{ return raw.trim(); }}
  }};

  const sendOp = (obj) => {{
    try {{
      const raw = JSON.stringify(obj);
      if (typeof postBridge === 'function') {{
        postBridge(raw);
        return;
      }}
      if (typeof globalThis.__sgSwBridge === 'function') {{
        globalThis.__sgSwBridge(raw);
        return;
      }}
      if (!Array.isArray(globalThis.__sgPendingBridgeOps)) {{
        globalThis.__sgPendingBridgeOps = [];
      }}
      if (globalThis.__sgPendingBridgeOps.length < 32) {{
        globalThis.__sgPendingBridgeOps.push(raw);
      }}
    }} catch (_) {{}}
  }};

  const settle = (value, cb) => {{
    if (typeof cb === 'function') {{
      try {{ queueMicrotask(() => {{ try {{ cb(value); }} catch (_) {{}} }}); }} catch (_) {{ setTimeout(() => {{ try {{ cb(value); }} catch (_) {{}} }}, 0); }}
      return undefined;
    }}
    return Promise.resolve(value);
  }};

  const SHIM_MARK = Symbol.for('singularity.ext_api_shimmed');

  const patchObject = (parent, propName, overrides, createIfMissing) => {{
    let target = null;
    try {{ target = parent[propName]; }} catch (_) {{ target = null; }}
    if (!target || typeof target !== 'object') {{
      if (!createIfMissing) return false;
      try {{
        // Never punch through a trap Proxy (e.g., Proton Pass locking down globalThis.chrome/browser
        // with a `get() => undefined` Proxy that omits `defineProperty`/`getOwnPropertyDescriptor`).
        if (Object.getOwnPropertyDescriptor(parent, propName)) return false;
      }} catch (_) {{
        return false;
      }}
      target = {{}};
      try {{
        Object.defineProperty(parent, propName, {{ value: target, writable: true, configurable: true, enumerable: true }});
      }} catch (_) {{
        try {{ parent[propName] = target; }} catch (_) {{ return false; }}
      }}
    }}
    if (target[SHIM_MARK] === true) return true;
    let allPatched = true;
    for (const key of Object.keys(overrides)) {{
      const fn = overrides[key];
      let ok = false;
      try {{
        Object.defineProperty(target, key, {{ value: fn, writable: true, configurable: true, enumerable: true }});
        ok = target[key] === fn;
      }} catch (_) {{}}
      if (!ok) {{
        try {{ target[key] = fn; ok = target[key] === fn; }} catch (_) {{}}
      }}
      if (!ok) allPatched = false;
    }}
    if (allPatched) {{
      try {{ Object.defineProperty(target, SHIM_MARK, {{ value: true, enumerable: false, configurable: true }}); }} catch (_) {{}}
      return true;
    }}
    if (typeof Proxy === 'function') {{
      try {{
        const proxied = new Proxy(Object.create(null), {{
          get(_t, prop) {{
            if (prop === SHIM_MARK) return true;
            if (typeof prop === 'string' && Object.prototype.hasOwnProperty.call(overrides, prop)) {{
              return overrides[prop];
            }}
            const val = target[prop];
            return typeof val === 'function' ? val.bind(target) : val;
          }},
          has(_t, prop) {{
            return prop === SHIM_MARK || (typeof prop === 'string' && Object.prototype.hasOwnProperty.call(overrides, prop)) || (prop in target);
          }},
          ownKeys() {{
            return Array.from(new Set([...Reflect.ownKeys(target), ...Object.keys(overrides)]));
          }},
          getOwnPropertyDescriptor(_t, prop) {{
            if (typeof prop === 'string' && Object.prototype.hasOwnProperty.call(overrides, prop)) {{
              return {{ value: overrides[prop], writable: true, enumerable: true, configurable: true }};
            }}
            const d = Reflect.getOwnPropertyDescriptor(target, prop);
            if (!d) return undefined;
            const val = target[prop];
            return {{ value: typeof val === 'function' ? val.bind(target) : val, writable: true, enumerable: !!d.enumerable, configurable: true }};
          }}
        }});
        Object.defineProperty(parent, propName, {{ value: proxied, writable: true, configurable: true, enumerable: true }});
        return true;
      }} catch (_) {{}}
    }}
    return false;
  }};

  const isLiveExtNs = (ns) => {{
    try {{
      if (!ns || typeof ns !== 'object') return false;
      return Boolean(
        (ns.runtime && typeof ns.runtime === 'object') ||
        (ns.tabs && typeof ns.tabs === 'object') ||
        (ns.permissions && typeof ns.permissions === 'object') ||
        (ns.storage && typeof ns.storage === 'object')
      );
    }} catch (_) {{
      return false;
    }}
  }};

  const PERM_STORAGE_KEY = '__sg_ext_granted_permissions_v1';
  const PERM_BC_NAME = '__sg_ext_perms_sync_v1';
  const permAddedListeners = new Set();
  const permRemovedListeners = new Set();
  const grantedOptPerms = new Set();
  const grantedOptOrigins = new Set();
  let permsHydrated = false;
  let permsHydrationPromise = null;
  let permsChangeHooked = false;
  let permsBc = null;
  let permsBcHooked = false;
  let cachedManifestPerms = null;
  let nativeTabsQuery = null;
  const sgToNativeTabId = new Map();

  const isOriginPattern = (s) => typeof s === 'string' && (s === '<all_urls>' || /^(?:\*|https?|file|ftp|ws|wss):\/\//i.test(s));

  const stripHostPort = (rawHost) => {{
    if (typeof rawHost !== 'string' || !rawHost) return '';
    if (rawHost.startsWith('[')) {{
      const closeIdx = rawHost.indexOf(']');
      return closeIdx >= 0 ? rawHost.slice(0, closeIdx + 1) : rawHost;
    }}
    return rawHost.replace(/:\d+$/, '');
  }};

  const parseMatchPattern = (pat) => {{
    if (typeof pat !== 'string') return null;
    const trimmed = pat.trim();
    if (!trimmed) return null;
    if (trimmed === '<all_urls>') return {{ all: true }};
    const m = /^(\*|https?|file|ftp|ws|wss):\/\/([^\/\s@]*)(?:\/(.*))?$/i.exec(trimmed);
    if (!m) return null;
    const scheme = m[1].toLowerCase();
    const rawHost = m[2].toLowerCase();
    const host = scheme === 'file' ? rawHost : stripHostPort(rawHost);
    if (scheme === 'file' && m[3] === undefined) return null;
    if (scheme !== 'file' && !host) return null;
    return {{ scheme, host, path: '/' + (m[3] || '') }};
  }};

  const normalizeOriginPattern = (pat) => {{
    const p = parseMatchPattern(pat);
    if (!p) return String(pat || '').trim();
    if (p.all) return '<all_urls>';
    if (p.scheme === 'file') return 'file://' + p.path;
    const effPath = (!p.path || p.path === '/') ? '/*' : p.path;
    return p.scheme + '://' + p.host + effPath;
  }};

  const originPatternCovers = (grantPat, reqPat) => {{
    if (!grantPat || !reqPat) return false;
    const g = parseMatchPattern(grantPat);
    const r = parseMatchPattern(reqPat);
    if (!g || !r) return false;
    if (g.all) return true;
    if (r.all) return false;
    if (grantPat === reqPat) return true;
    if (g.scheme === '*') {{
      if (r.scheme !== 'http' && r.scheme !== 'https' && r.scheme !== '*') return false;
    }} else if (g.scheme !== r.scheme) {{
      return false;
    }}
    if (g.host !== '*') {{
      if (g.host.startsWith('*.')) {{
        const base = g.host.slice(2);
        if (r.host !== base && r.host !== g.host && !r.host.endsWith('.' + base)) return false;
      }} else if (g.host !== r.host) {{
        return false;
      }}
    }}
    if (g.scheme !== 'file' && g.path === '/') return true;
    if (g.path === '/*' || g.path === r.path) return true;
    try {{
      const esc = g.path.replace(/[.+?^${{}}()|[\]\\]/g, '\\$&').replace(/\*+/g, '.*');
      return new RegExp('^' + esc + '$').test(r.path);
    }} catch (_) {{
      return false;
    }}
  }};

  const originsSetCovers = (grantedList, reqPat) => {{
    if (!Array.isArray(grantedList) || !reqPat) return false;
    if (grantedList.some((g) => originPatternCovers(g, reqPat))) return true;
    const r = parseMatchPattern(reqPat);
    if (!r || r.all) return false;
    if (r.scheme === '*') {{
      const httpVar = 'http://' + r.host + r.path;
      const httpsVar = 'https://' + r.host + r.path;
      return grantedList.some((g) => originPatternCovers(g, httpVar))
        && grantedList.some((g) => originPatternCovers(g, httpsVar));
    }}
    return false;
  }};

  const readManifestPermissions = (ns) => {{
    const reqPerms = new Set();
    const reqOrigins = new Set();
    const optPerms = new Set();
    const optOrigins = new Set();
    let manifest = null;
    try {{
      if (ns && ns.runtime && typeof ns.runtime.getManifest === 'function') {{
        manifest = ns.runtime.getManifest();
      }}
    }} catch (_) {{}}
    if (!manifest || typeof manifest !== 'object') {{
      if (cachedManifestPerms) {{
        return {{
          hasManifest: true,
          reqPerms: new Set(cachedManifestPerms.reqPerms),
          reqOrigins: new Set(cachedManifestPerms.reqOrigins),
          optPerms: new Set(cachedManifestPerms.optPerms),
          optOrigins: new Set(cachedManifestPerms.optOrigins),
        }};
      }}
      return {{ hasManifest: false, reqPerms, reqOrigins, optPerms, optOrigins }};
    }}
    const addList = (arr, permSet, originSet) => {{
      if (!Array.isArray(arr)) return;
      for (let i = 0; i < arr.length; i++) {{
        const item = arr[i];
        if (typeof item !== 'string' || !item.trim()) continue;
        const v = item.trim();
        if (isOriginPattern(v)) originSet.add(v);
        else permSet.add(v);
      }}
    }};
    addList(manifest.permissions, reqPerms, reqOrigins);
    addList(manifest.host_permissions, reqPerms, reqOrigins);
    addList(manifest.optional_permissions, optPerms, optOrigins);
    addList(manifest.optional_host_permissions, optPerms, optOrigins);
    if (Array.isArray(manifest.content_scripts)) {{
      for (let i = 0; i < manifest.content_scripts.length; i++) {{
        const cs = manifest.content_scripts[i];
        if (cs && Array.isArray(cs.matches)) {{
          for (let j = 0; j < cs.matches.length; j++) {{
            const m = cs.matches[j];
            if (typeof m === 'string' && m.trim() && isOriginPattern(m.trim())) {{
              reqOrigins.add(m.trim());
            }}
          }}
        }}
      }}
    }}
    cachedManifestPerms = {{
      reqPerms: new Set(reqPerms),
      reqOrigins: new Set(reqOrigins),
      optPerms: new Set(optPerms),
      optOrigins: new Set(optOrigins),
    }};
    return {{ hasManifest: true, reqPerms, reqOrigins, optPerms, optOrigins }};
  }};

  const applySavedPermissions = (ns, saved, replaceAll, emitDiff) => {{
    if (!saved || typeof saved !== 'object') return;
    const mf = readManifestPermissions(ns);
    if (!mf.hasManifest) return;
    const declaredOrigins = [...mf.reqOrigins, ...mf.optOrigins];
    const prevPerms = emitDiff ? new Set(grantedOptPerms) : null;
    const prevOrigins = emitDiff ? new Set(grantedOptOrigins) : null;
    if (replaceAll) {{
      grantedOptPerms.clear();
      grantedOptOrigins.clear();
    }}
    if (Array.isArray(saved.permissions)) {{
      saved.permissions.forEach((p) => {{
        if (typeof p === 'string' && p && mf.optPerms.has(p)) grantedOptPerms.add(p);
      }});
    }}
    if (Array.isArray(saved.origins)) {{
      saved.origins.forEach((o) => {{
        if (typeof o === 'string' && o && originsSetCovers(declaredOrigins, o)) {{
          grantedOptOrigins.add(o);
        }}
      }});
    }}
    if (emitDiff && prevPerms && prevOrigins) {{
      const addedP = [...grantedOptPerms].filter((p) => !prevPerms.has(p));
      const addedO = [...grantedOptOrigins].filter((o) => !prevOrigins.has(o));
      const removedP = [...prevPerms].filter((p) => !grantedOptPerms.has(p));
      const removedO = [...prevOrigins].filter((o) => !grantedOptOrigins.has(o));
      if (addedP.length > 0 || addedO.length > 0) {{
        emitToListeners(permAddedListeners, {{ permissions: addedP, origins: addedO }});
      }}
      if (removedP.length > 0 || removedO.length > 0) {{
        emitToListeners(permRemovedListeners, {{ permissions: removedP, origins: removedO }});
      }}
    }}
  }};

  const ensurePermsBc = (ns) => {{
    try {{
      if (typeof BroadcastChannel !== 'function') return null;
      if (!permsBc) permsBc = new BroadcastChannel(PERM_BC_NAME);
      if (permsBc && typeof permsBc.unref === 'function') permsBc.unref();
      if (!permsBcHooked && permsBc) {{
        permsBcHooked = true;
        permsBc.onmessage = (ev) => {{
          try {{
            const data = ev && ev.data;
            if (data && typeof data === 'object') {{
              applySavedPermissions(ns, data, true, true);
            }}
          }} catch (_) {{}}
        }};
      }}
      return permsBc;
    }} catch (_) {{
      permsBc = null;
      return null;
    }}
  }};

  const hydrateGrantedPermissions = (ns) => {{
    ensurePermsBc(ns);
    try {{
      const onChanged = ns && ns.storage && ns.storage.onChanged;
      if (!permsChangeHooked && onChanged && typeof onChanged.addListener === 'function') {{
        permsChangeHooked = true;
        onChanged.addListener((changes, areaName) => {{
          try {{
            if (areaName && areaName !== 'local') return;
            if (changes && changes[PERM_STORAGE_KEY]) {{
              applySavedPermissions(ns, changes[PERM_STORAGE_KEY].newValue || {{ permissions: [], origins: [] }}, true, true);
            }}
          }} catch (_) {{}}
        }});
      }}
    }} catch (_) {{}}
    if (permsHydrated) return permsHydrationPromise || Promise.resolve();
    try {{
      const local = ns && ns.storage && ns.storage.local;
      const hasManifestFn = !!(ns && ns.runtime && typeof ns.runtime.getManifest === 'function');
      if (local && typeof local.get === 'function' && hasManifestFn) {{
        permsHydrated = true;
        permsHydrationPromise = new Promise((resolve) => {{
          let settled = false;
          let timer = 0;
          const finish = (items) => {{
            if (settled) return;
            settled = true;
            if (timer) {{ try {{ clearTimeout(timer); }} catch (_) {{}} timer = 0; }}
            try {{ void (ns && ns.runtime && ns.runtime.lastError); }} catch (_) {{}}
            try {{
              const saved = items && items[PERM_STORAGE_KEY];
              if (saved) applySavedPermissions(ns, saved, false, false);
            }} catch (_) {{}}
            resolve();
          }};
          try {{ timer = setTimeout(() => finish(null), 250); }} catch (_) {{}}
          try {{
            const res = local.get(PERM_STORAGE_KEY, finish);
            if (res && typeof res.then === 'function') res.then(finish, () => finish(null));
          }} catch (_) {{
            finish(null);
          }}
        }});
        return permsHydrationPromise;
      }}
    }} catch (_) {{}}
    return Promise.resolve();
  }};

  const persistGrantedPermissions = (ns) => {{
    const snapshot = {{
      permissions: Array.from(grantedOptPerms),
      origins: Array.from(grantedOptOrigins),
    }};
    try {{
      const local = ns && ns.storage && ns.storage.local;
      if (local && typeof local.set === 'function') {{
        const payload = {{}};
        payload[PERM_STORAGE_KEY] = snapshot;
        local.set(payload);
      }}
    }} catch (_) {{}}
    try {{
      const bc = ensurePermsBc(ns);
      if (bc && typeof bc.postMessage === 'function') bc.postMessage(snapshot);
    }} catch (_) {{}}
  }};

  const makeEventEmitter = (set) => ({{
    addListener: function(fn) {{ if (typeof fn === 'function') set.add(fn); }},
    removeListener: function(fn) {{ set.delete(fn); }},
    hasListener: function(fn) {{ return set.has(fn); }},
    hasListeners: function() {{ return set.size > 0; }},
  }});

  const emitToListeners = (set, payload) => {{
    for (const fn of Array.from(set)) {{
      try {{ fn(payload); }} catch (_) {{}}
    }}
  }};

  const getUrlOriginSafe = (u) => {{
    if (typeof u !== 'string' || !u) return '';
    try {{ return new URL(u).origin; }} catch (_) {{ return ''; }}
  }};

  let cachedNativeTabs = null;
  let lastNativeTabRefreshAt = 0;
  let nativeTabRefreshPromise = null;
  let nativeTabRefreshForced = false;
  const sgTabUrlAtCache = new Map();

  const refreshNativeTabCache = (origQuery, ns, force) => {{
    if (typeof origQuery !== 'function') return Promise.resolve([]);
    const now = Date.now();
    if (!force && Array.isArray(cachedNativeTabs) && (now - lastNativeTabRefreshAt) < 2000) {{
      return Promise.resolve(cachedNativeTabs);
    }}
    if (nativeTabRefreshPromise && (!force || nativeTabRefreshForced)) {{
      return nativeTabRefreshPromise;
    }}
    let settled = false;
    let p = null;
    p = new Promise((resolve) => {{
      try {{
        const done = (tabs) => {{
          if (settled) return;
          settled = true;
          if (nativeTabRefreshPromise === p) {{
            nativeTabRefreshPromise = null;
            nativeTabRefreshForced = false;
          }}
          lastNativeTabRefreshAt = Date.now();
          try {{ void (ns && ns.runtime && ns.runtime.lastError); }} catch (_) {{}}
          const list = Array.isArray(tabs) ? tabs : [];
          cachedNativeTabs = list;
          try {{
            const sgTabs = getAllTabs();
            const usedNativeIds = new Set();
            for (let i = 0; i < sgTabs.length; i++) {{
              const sg = sgTabs[i];
              if (!sg || typeof sg.url !== 'string' || !sg.url) continue;
              const sgNumId = Number(sg.id);
              const prevNativeId = sgToNativeTabId.get(sgNumId);
              const match =
                list.find((nt) => nt && Number(nt.id) === sgNumId && nt.url === sg.url) ||
                (prevNativeId !== undefined
                  ? list.find((nt) => nt && nt.id === prevNativeId && nt.url === sg.url && !usedNativeIds.has(nt.id))
                  : null) ||
                list.find((nt) => nt && typeof nt.id === 'number' && nt.url === sg.url && !usedNativeIds.has(nt.id)) ||
                list.find((nt) => nt && typeof nt.id === 'number' && nt.url === sg.url);
              if (match) {{
                usedNativeIds.add(match.id);
                sgToNativeTabId.set(sgNumId, match.id);
                sgTabUrlAtCache.set(sgNumId, sg.url);
              }}
            }}
          }} catch (_) {{}}
          resolve(list);
        }};
        const res = origQuery({{}}, done);
        if (res && typeof res.then === 'function') {{
          res.then(done, () => done([]));
        }}
      }} catch (_) {{
        settled = true;
        if (nativeTabRefreshPromise === p) {{
          nativeTabRefreshPromise = null;
          nativeTabRefreshForced = false;
        }}
        resolve([]);
      }}
    }});
    if (!settled) {{
      nativeTabRefreshPromise = p;
      nativeTabRefreshForced = !!force;
    }}
    return p;
  }};

  const resolveNativeTabIdAsync = (requestedTabId, origQuery, ns) => {{
    const numId = Number(requestedTabId);
    if (!Number.isFinite(numId)) return Promise.resolve(requestedTabId);
    const sgTabsNow = getAllTabs();
    const sgTabNow = sgTabsNow.find((t) => t && Number(t.id) === numId);
    const cachedId = sgToNativeTabId.get(numId);
    if (
      cachedId !== undefined &&
      (Date.now() - lastNativeTabRefreshAt) < 2000 &&
      (!sgTabNow || !sgTabNow.url || sgTabUrlAtCache.get(numId) === sgTabNow.url)
    ) {{
      return Promise.resolve(cachedId);
    }}
    if (typeof origQuery !== 'function') {{
      return Promise.resolve(cachedId !== undefined ? cachedId : requestedTabId);
    }}
    const needsForce = !!(sgTabNow && sgTabNow.url && sgTabUrlAtCache.get(numId) !== sgTabNow.url);
    return refreshNativeTabCache(origQuery, ns, needsForce).then((nativeTabs) => {{
      const list = Array.isArray(nativeTabs) ? nativeTabs : [];
      const sgTabs = getAllTabs();
      const sgTab = sgTabs.find((t) => t && Number(t.id) === numId);
      if (sgTab) {{
        if (typeof sgTab.url === 'string' && sgTab.url) {{
          const sameIdAndUrl = list.find((t) => t && Number(t.id) === numId && t.url === sgTab.url);
          if (sameIdAndUrl) {{
            sgToNativeTabId.set(numId, numId);
            sgTabUrlAtCache.set(numId, sgTab.url);
            return numId;
          }}
          const exact = list.find((t) => t && typeof t.id === 'number' && t.url === sgTab.url);
          if (exact) {{
            sgToNativeTabId.set(numId, exact.id);
            sgTabUrlAtCache.set(numId, sgTab.url);
            return exact.id;
          }}
          const sgOrigin = getUrlOriginSafe(sgTab.url);
          if (sgOrigin) {{
            const byOrigin = list.find((t) => t && typeof t.id === 'number' && getUrlOriginSafe(t.url) === sgOrigin);
            if (byOrigin) {{
              sgToNativeTabId.set(numId, byOrigin.id);
              sgTabUrlAtCache.set(numId, sgTab.url);
              return byOrigin.id;
            }}
          }}
        }}
        if (sgTab.audible === true) {{
          const audibleNative = list.find((t) => t && typeof t.id === 'number' && t.audible === true && (!t.url || /^(https?|file):\/\//i.test(t.url)));
          if (audibleNative) {{
            sgToNativeTabId.set(numId, audibleNative.id);
            if (sgTab.url) sgTabUrlAtCache.set(numId, sgTab.url);
            return audibleNative.id;
          }}
        }}
        if (sgTab.active) {{
          const activeNative = list.find((t) => t && typeof t.id === 'number' && t.active && (!t.url || /^(https?|file):\/\//i.test(t.url)));
          if (activeNative) {{
            sgToNativeTabId.set(numId, activeNative.id);
            if (sgTab.url) sgTabUrlAtCache.set(numId, sgTab.url);
            return activeNative.id;
          }}
        }}
        const webNative = list.filter((t) => t && typeof t.id === 'number' && (!t.url || /^(https?|file):\/\//i.test(t.url)));
        const sgWebIdx = sgTabs.filter((t) => t && (!t.url || /^(https?|file):\/\//i.test(t.url))).findIndex((t) => Number(t.id) === numId);
        if (sgWebIdx >= 0 && sgWebIdx < webNative.length && (!webNative[sgWebIdx].url || !sgTab.url)) {{
          sgToNativeTabId.set(numId, webNative[sgWebIdx].id);
          if (sgTab.url) sgTabUrlAtCache.set(numId, sgTab.url);
          return webNative[sgWebIdx].id;
        }}
        const cached = sgToNativeTabId.get(numId);
        if (cached !== undefined) {{
          if (sgTab.url) sgTabUrlAtCache.set(numId, sgTab.url);
          return cached;
        }}
        if (sgTab.active) {{
          const firstWeb = list.find((t) => t && typeof t.id === 'number' && typeof t.url === 'string' && /^(https?|file):\/\//i.test(t.url));
          if (firstWeb) {{
            sgToNativeTabId.set(numId, firstWeb.id);
            if (sgTab.url) sgTabUrlAtCache.set(numId, sgTab.url);
            return firstWeb.id;
          }}
        }}
        return requestedTabId;
      }}
      if (list.some((t) => t && Number(t.id) === numId)) {{
        return numId;
      }}
      const cachedFallback = sgToNativeTabId.get(numId);
      return cachedFallback !== undefined ? cachedFallback : requestedTabId;
    }});
  }};

  const installOn = (ns, createIfMissing) => {{
    if (!ns || typeof ns !== 'object') return;
    hydrateGrantedPermissions(ns);

    const tabCapApi = globalThis[TAB_CAP_API_SYM];
    if (tabCapApi) {{
      patchObject(ns, 'tabCapture', tabCapApi, createIfMissing);
    }}
    const desktopCapApi = globalThis[DESKTOP_CAP_API_SYM];
    if (desktopCapApi) {{
      patchObject(ns, 'desktopCapture', desktopCapApi, createIfMissing);
    }}

    let rawTabs = null;
    try {{ rawTabs = ns.tabs; }} catch (_) {{}}
    if ((rawTabs && typeof rawTabs === 'object' && rawTabs[SHIM_MARK] !== true) || (!rawTabs && createIfMissing)) {{
      const isNativeTabs = !!(rawTabs && typeof rawTabs === 'object' && rawTabs[SHIM_MARK] !== true);
      const origQuery = (isNativeTabs && typeof rawTabs.query === 'function') ? rawTabs.query.bind(rawTabs) : null;
      if (origQuery) nativeTabsQuery = origQuery;
      const origGet = (isNativeTabs && typeof rawTabs.get === 'function') ? rawTabs.get.bind(rawTabs) : null;
      const origSendMessage = (isNativeTabs && typeof rawTabs.sendMessage === 'function') ? rawTabs.sendMessage.bind(rawTabs) : null;
      const origConnect = (isNativeTabs && typeof rawTabs.connect === 'function') ? rawTabs.connect.bind(rawTabs) : null;
      if (origQuery && sgToNativeTabId.size === 0) {{
        refreshNativeTabCache(origQuery, ns);
      }}

      const tabsOverrides = {{
        query: function(queryInfo, cb) {{
          const q = (queryInfo && typeof queryInfo === 'object') ? queryInfo : {{}};
          const all = getAllTabs();
          if (all.length > 0 && !wantsExtSchemeQuery(q.url)) {{
            return settle(filterTabs(q), cb);
          }}
          if (origQuery) {{
            try {{
              if (typeof cb === 'function') {{
                return origQuery(q, (tabs) => {{
                  try {{ void (ns.runtime && ns.runtime.lastError); }} catch (_) {{}}
                  const valid = Array.isArray(tabs) && tabs.some(t => t && typeof t.url === 'string' && !t.url.startsWith('chrome-extension://'));
                  cb(valid ? tabs : (all.length > 0 ? filterTabs(q) : (Array.isArray(tabs) ? tabs : [])));
                }});
              }}
              const res = origQuery(q);
              if (res && typeof res.then === 'function') {{
                return res.then((tabs) => {{
                  const valid = Array.isArray(tabs) && tabs.some(t => t && typeof t.url === 'string' && !t.url.startsWith('chrome-extension://'));
                  return valid ? tabs : (all.length > 0 ? filterTabs(q) : (Array.isArray(tabs) ? tabs : []));
                }}).catch(() => (all.length > 0 ? filterTabs(q) : []));
              }}
            }} catch (_) {{}}
          }}
          return settle(all.length > 0 ? filterTabs(q) : [], cb);
        }},

        get: function(tabId, cb) {{
          const all = getAllTabs();
          const exact = all.find((t) => Number(t.id) === Number(tabId));
          if (exact) {{
            return settle(exact, cb);
          }}
          const act = makeActiveTab();
          const hasRealTab = typeof act.url === 'string' && act.url.length > 0;
          if (hasRealTab && (!origGet || tabId === act.id || tabId === 1)) {{
            return settle(act, cb);
          }}
          if (origGet) {{
            try {{
              if (typeof cb === 'function') {{
                return origGet(tabId, (tab) => {{
                  try {{ void (ns.runtime && ns.runtime.lastError); }} catch (_) {{}}
                  cb(tab || (hasRealTab ? act : undefined));
                }});
              }}
              const res = origGet(tabId);
              if (res && typeof res.then === 'function') {{
                return res.then((tab) => tab || (hasRealTab ? act : undefined))
                          .catch(() => (hasRealTab ? act : undefined));
              }}
            }} catch (_) {{}}
          }}
          return settle(hasRealTab ? act : undefined, cb);
        }},

        create: function(createProps, cb) {{
          const props = (createProps && typeof createProps === 'object') ? createProps : {{}};
          const url = resolveUrl(props.url || '');
          const active = props.active !== false;
          if (url) {{
            sendOp({{ op: 'tabs_create', url, active }});
          }}
          const cur = makeActiveTab();
          const stub = {{
            id: (cur.id || 1) + 1,
            index: 1,
            windowId: 1,
            active,
            highlighted: active,
            pinned: false,
            incognito: false,
            status: 'loading',
            url,
            pendingUrl: url,
            title: '',
          }};
          return settle(stub, cb);
        }},

        update: function(tabIdOrProps, maybeProps, maybeCb) {{
          let targetTabId = 0;
          let props = null;
          let cb = null;
          if (typeof tabIdOrProps === 'object' && tabIdOrProps !== null) {{
            props = tabIdOrProps;
            cb = typeof maybeProps === 'function' ? maybeProps : null;
          }} else {{
            targetTabId = typeof tabIdOrProps === 'number' ? tabIdOrProps : 0;
            props = (maybeProps && typeof maybeProps === 'object') ? maybeProps : {{}};
            cb = typeof maybeCb === 'function' ? maybeCb : null;
          }}
          const url = props && props.url ? resolveUrl(props.url) : '';
          if (url) {{
            sendOp({{ op: 'tabs_update', url, active: props.active !== false }});
          }}
          if (props && typeof props.muted === 'boolean') {{
            sendOp({{ op: 'tabs_mute', tabId: targetTabId, muted: props.muted }});
            const mutedObj = {{ muted: props.muted }};
            const matchId = targetTabId > 0 ? targetTabId : (globalThis.__sgActiveTab ? Number(globalThis.__sgActiveTab.id) : 0);
            if (globalThis.__sgActiveTab && (targetTabId === 0 || Number(globalThis.__sgActiveTab.id) === matchId)) {{
              globalThis.__sgActiveTab.mutedInfo = Object.assign({{}}, mutedObj);
            }}
            if (Array.isArray(globalThis.__sgAllTabs)) {{
              for (let i = 0; i < globalThis.__sgAllTabs.length; i++) {{
                const item = globalThis.__sgAllTabs[i];
                if (!item) continue;
                if (targetTabId > 0 ? Number(item.id) === targetTabId : !!item.active) {{
                  item.mutedInfo = Object.assign({{}}, mutedObj);
                }}
              }}
            }}
          }}
          const tab = makeActiveTab();
          if (url) tab.url = url;
          if (props && typeof props.muted === 'boolean') {{
            tab.mutedInfo = {{ muted: props.muted }};
          }}
          return settle(tab, cb);
        }},

        remove: function(_tabIds, cb) {{
          return settle(undefined, cb);
        }},

        reload: function(tabIdOrProps, maybeProps, maybeCb) {{
          let props = null;
          let cb = null;
          if (typeof tabIdOrProps === 'function') {{
            cb = tabIdOrProps;
          }} else if (typeof tabIdOrProps === 'object' && tabIdOrProps !== null) {{
            props = tabIdOrProps;
            cb = typeof maybeProps === 'function' ? maybeProps : null;
          }} else if (typeof maybeProps === 'function') {{
            cb = maybeProps;
          }} else {{
            props = (maybeProps && typeof maybeProps === 'object') ? maybeProps : null;
            cb = typeof maybeCb === 'function' ? maybeCb : null;
          }}
          sendOp({{ op: 'tabs_reload', bypassCache: Boolean(props && props.bypassCache) }});
          return settle(undefined, cb);
        }},
      }};

      if (isNativeTabs) {{
        for (const mv2Fn of ['executeScript', 'insertCSS', 'removeCSS']) {{
          if (typeof rawTabs[mv2Fn] !== 'function') continue;
          const origMv2 = rawTabs[mv2Fn].bind(rawTabs);
          tabsOverrides[mv2Fn] = function(tabIdOrDetails, detailsOrCb, maybeCb) {{
            if (typeof tabIdOrDetails !== 'number') {{
              return maybeCb !== undefined ? origMv2(tabIdOrDetails, detailsOrCb, maybeCb)
                : (detailsOrCb !== undefined ? origMv2(tabIdOrDetails, detailsOrCb) : origMv2(tabIdOrDetails));
            }}
            const cb = typeof maybeCb === 'function' ? maybeCb : (typeof detailsOrCb === 'function' ? detailsOrCb : null);
            const hasDetails = detailsOrCb !== undefined && typeof detailsOrCb !== 'function';
            const invokeMv2 = (realId) => {{
              if (cb) {{
                return hasDetails ? origMv2(realId, detailsOrCb, cb) : origMv2(realId, cb);
              }}
              return hasDetails ? origMv2(realId, detailsOrCb) : origMv2(realId);
            }};
            if (cb) {{
              resolveNativeTabIdAsync(tabIdOrDetails, nativeTabsQuery, ns).then((realId) => {{
                try {{ invokeMv2(realId); }} catch (_) {{ try {{ cb(mv2Fn === 'executeScript' ? [] : undefined); }} catch (__) {{}} }}
              }});
              return undefined;
            }}
            return resolveNativeTabIdAsync(tabIdOrDetails, nativeTabsQuery, ns).then((realId) => invokeMv2(realId));
          }};
        }}
      }}

      if (origSendMessage) {{
        tabsOverrides.sendMessage = function(tabId, message, optionsOrCb, maybeCb) {{
          const hasOpts = typeof optionsOrCb === 'object' && optionsOrCb !== null;
          const cb = typeof optionsOrCb === 'function' ? optionsOrCb : (typeof maybeCb === 'function' ? maybeCb : null);
          const invoke = (realId) => {{
            if (cb) {{
              return hasOpts ? origSendMessage(realId, message, optionsOrCb, cb) : origSendMessage(realId, message, cb);
            }}
            return hasOpts ? origSendMessage(realId, message, optionsOrCb) : origSendMessage(realId, message);
          }};
          if (cb) {{
            resolveNativeTabIdAsync(tabId, nativeTabsQuery, ns).then((realId) => {{
              try {{ invoke(realId); }} catch (_) {{ try {{ cb(undefined); }} catch (__) {{}} }}
            }});
            return undefined;
          }}
          return resolveNativeTabIdAsync(tabId, nativeTabsQuery, ns).then((realId) => invoke(realId));
        }};
      }}

      if (origConnect) {{
        tabsOverrides.connect = function(tabId, connectInfo) {{
          const mapped = sgToNativeTabId.get(Number(tabId));
          const effId = mapped !== undefined ? mapped : tabId;
          return connectInfo !== undefined ? origConnect(effId, connectInfo) : origConnect(effId);
        }};
      }}

      patchObject(ns, 'tabs', tabsOverrides, createIfMissing);
    }}

    // Patch `chrome.scripting` methods to resolve Singularity tab IDs to Chromium's real SessionTabHelper IDs.
    let rawScripting = null;
    try {{ rawScripting = ns.scripting; }} catch (_) {{}}
    if (rawScripting && typeof rawScripting === 'object' && rawScripting[SHIM_MARK] !== true) {{
      const scriptingOverrides = {{}};
      for (const methodName of ['executeScript', 'insertCSS', 'removeCSS']) {{
        if (typeof rawScripting[methodName] !== 'function') continue;
        const origFn = rawScripting[methodName].bind(rawScripting);
        scriptingOverrides[methodName] = function(injection, cb) {{
          const inj = (injection && typeof injection === 'object') ? injection : null;
          const targetTabId = inj && inj.target && typeof inj.target.tabId === 'number' ? inj.target.tabId : null;
          if (targetTabId === null) {{
            return cb !== undefined ? origFn(injection, cb) : origFn(injection);
          }}
          const runWith = (realId) => {{
            const nextInj = Object.assign({{}}, inj, {{ target: Object.assign({{}}, inj.target, {{ tabId: realId }}) }});
            return cb !== undefined ? origFn(nextInj, cb) : origFn(nextInj);
          }};
          if (typeof cb === 'function') {{
            resolveNativeTabIdAsync(targetTabId, nativeTabsQuery, ns).then((realId) => {{
              try {{ runWith(realId); }} catch (_) {{ try {{ cb([]); }} catch (__) {{}} }}
            }});
            return undefined;
          }}
          return resolveNativeTabIdAsync(targetTabId, nativeTabsQuery, ns).then((realId) => runWith(realId));
        }};
      }}
      if (Object.keys(scriptingOverrides).length > 0) {{
        patchObject(ns, 'scripting', scriptingOverrides, false);
      }}
    }}

    // Manifest-validated `chrome.permissions` shim: CEF Alloy has no Chrome ExtensionInstallPrompt
    // modal, causing native `permissions.request()` to fail with "Could not find an active window."
    // Strictly enforces manifest declaration boundaries (`permissions`/`host_permissions`/
    // `optional_permissions`/`optional_host_permissions`) and persists grants in `storage.local`.
    let rawPerms = null;
    try {{ rawPerms = ns.permissions; }} catch (_) {{}}
    if ((rawPerms && typeof rawPerms === 'object' && rawPerms[SHIM_MARK] !== true) || (!rawPerms && createIfMissing)) {{
      readManifestPermissions(ns);
      const origGetAll = (rawPerms && typeof rawPerms.getAll === 'function') ? rawPerms.getAll.bind(rawPerms) : null;
      const origContains = (rawPerms && typeof rawPerms.contains === 'function') ? rawPerms.contains.bind(rawPerms) : null;
      const origRemove = (rawPerms && typeof rawPerms.remove === 'function') ? rawPerms.remove.bind(rawPerms) : null;
      const collectAll = () => {{
        const mf = readManifestPermissions(ns);
        const perms = new Set([...mf.reqPerms, ...grantedOptPerms]);
        const origins = new Set([...mf.reqOrigins, ...grantedOptOrigins]);
        return {{ hasManifest: mf.hasManifest, permissions: Array.from(perms), origins: Array.from(origins) }};
      }};
      const nativeContainsSafe = (query) => {{
        if (!origContains) return Promise.resolve(false);
        return new Promise((resolve) => {{
          let done = false;
          let timer = 0;
          const finish = (v) => {{
            if (done) return;
            done = true;
            if (timer) {{ try {{ clearTimeout(timer); }} catch (_) {{}} timer = 0; }}
            try {{ void (ns.runtime && ns.runtime.lastError); }} catch (_) {{}}
            resolve(Boolean(v));
          }};
          try {{ timer = setTimeout(() => finish(false), 250); }} catch (_) {{}}
          try {{
            const res = origContains(query, finish);
            if (res && typeof res.then === 'function') res.then(finish, () => finish(false));
          }} catch (_) {{
            finish(false);
          }}
        }});
      }};
      const mergeWithNative = (base) => {{
        if (!origGetAll) return Promise.resolve({{ permissions: base.permissions, origins: base.origins }});
        return new Promise((resolve) => {{
          let done = false;
          let timer = 0;
          const finish = (nativeVal) => {{
            if (done) return;
            done = true;
            if (timer) {{ try {{ clearTimeout(timer); }} catch (_) {{}} timer = 0; }}
            try {{ void (ns.runtime && ns.runtime.lastError); }} catch (_) {{}}
            const p = new Set(base.permissions);
            const o = new Set(base.origins);
            if (nativeVal && typeof nativeVal === 'object') {{
              if (Array.isArray(nativeVal.permissions)) nativeVal.permissions.forEach((x) => {{ if (typeof x === 'string') p.add(x); }});
              if (Array.isArray(nativeVal.origins)) nativeVal.origins.forEach((x) => {{ if (typeof x === 'string') o.add(x); }});
            }}
            resolve({{ permissions: Array.from(p), origins: Array.from(o) }});
          }};
          try {{ timer = setTimeout(() => finish(null), 250); }} catch (_) {{}}
          try {{
            const res = origGetAll(finish);
            if (res && typeof res.then === 'function') res.then(finish, () => finish(null));
          }} catch (_) {{
            finish(null);
          }}
        }});
      }};
      const checkContains = (query, all) => {{
        const qPerms = Array.isArray(query && query.permissions) ? query.permissions : [];
        const qOrigins = Array.isArray(query && query.origins) ? query.origins : [];
        for (let i = 0; i < qPerms.length; i++) {{
          if (!all.permissions.includes(qPerms[i])) return false;
        }}
        for (let i = 0; i < qOrigins.length; i++) {{
          const reqO = qOrigins[i];
          if (!originsSetCovers(all.origins, reqO)) return false;
        }}
        return true;
      }};
      const permsOverrides = {{
        getAll: function(cb) {{
          const p = hydrateGrantedPermissions(ns).then(() => mergeWithNative(collectAll()));
          if (typeof cb === 'function') {{
            p.then((val) => {{ try {{ cb(val); }} catch (_) {{}} }});
            return undefined;
          }}
          return p;
        }},
        contains: function(perms, cb) {{
          const q = (perms && typeof perms === 'object') ? perms : {{}};
          const p = hydrateGrantedPermissions(ns).then(() => {{
            const base = collectAll();
            if (!base.hasManifest && origContains) return nativeContainsSafe(q);
            return mergeWithNative(base).then((all) => checkContains(q, all));
          }});
          if (typeof cb === 'function') {{
            p.then((ok) => {{ try {{ cb(ok); }} catch (_) {{}} }});
            return undefined;
          }}
          return p;
        }},
        request: function(perms, cb) {{
          const q = (perms && typeof perms === 'object') ? perms : {{}};
          const p = hydrateGrantedPermissions(ns).then(() => {{
            const reqP = Array.isArray(q.permissions) ? q.permissions.filter((x) => typeof x === 'string' && x.trim()) : [];
            const reqO = Array.isArray(q.origins) ? q.origins.filter((x) => typeof x === 'string' && x.trim()) : [];
            const mf = readManifestPermissions(ns);
            if (!mf.hasManifest) return false;
            for (let i = 0; i < reqP.length; i++) {{
              if (!mf.reqPerms.has(reqP[i]) && !mf.optPerms.has(reqP[i])) return false;
            }}
            const declaredOrigins = [...mf.reqOrigins, ...mf.optOrigins];
            for (let i = 0; i < reqO.length; i++) {{
              if (!originsSetCovers(declaredOrigins, reqO[i])) return false;
            }}
            const mfReqNorm = new Set([...mf.reqOrigins].map(normalizeOriginPattern));
            const grantedNorm = new Set([...grantedOptOrigins].map(normalizeOriginPattern));
            const addedP = [];
            const addedO = [];
            for (let i = 0; i < reqP.length; i++) {{
              const perm = reqP[i];
              if (!mf.reqPerms.has(perm) && !grantedOptPerms.has(perm)) {{
                grantedOptPerms.add(perm);
                addedP.push(perm);
              }}
            }}
            for (let i = 0; i < reqO.length; i++) {{
              const orig = reqO[i];
              const normOrig = normalizeOriginPattern(orig);
              if (!mf.reqOrigins.has(orig) && !mfReqNorm.has(normOrig) && !grantedOptOrigins.has(orig) && !grantedNorm.has(normOrig)) {{
                grantedOptOrigins.add(orig);
                grantedNorm.add(normOrig);
                addedO.push(orig);
              }}
            }}
            if (addedP.length > 0 || addedO.length > 0) {{
              persistGrantedPermissions(ns);
              emitToListeners(permAddedListeners, {{ permissions: addedP, origins: addedO }});
            }}
            return true;
          }});
          if (typeof cb === 'function') {{
            p.then((ok) => {{ try {{ cb(ok); }} catch (_) {{}} }});
            return undefined;
          }}
          return p;
        }},
        remove: function(perms, cb) {{
          const q = (perms && typeof perms === 'object') ? perms : {{}};
          const p = hydrateGrantedPermissions(ns).then(() => {{
            const remP = Array.isArray(q.permissions) ? q.permissions.filter((x) => typeof x === 'string') : [];
            const remO = Array.isArray(q.origins) ? q.origins.filter((x) => typeof x === 'string') : [];
            const mf = readManifestPermissions(ns);
            const mfReqNorm = new Set([...mf.reqOrigins].map(normalizeOriginPattern));
            for (let i = 0; i < remP.length; i++) {{
              if (mf.reqPerms.has(remP[i])) return false;
            }}
            for (let i = 0; i < remO.length; i++) {{
              if (mf.reqOrigins.has(remO[i]) || mfReqNorm.has(normalizeOriginPattern(remO[i]))) return false;
            }}
            const removedP = [];
            const removedO = [];
            for (let i = 0; i < remP.length; i++) {{
              if (grantedOptPerms.delete(remP[i])) removedP.push(remP[i]);
            }}
            for (let i = 0; i < remO.length; i++) {{
              const orig = remO[i];
              const normOrig = normalizeOriginPattern(orig);
              for (const existing of Array.from(grantedOptOrigins)) {{
                if (existing === orig || normalizeOriginPattern(existing) === normOrig) {{
                  grantedOptOrigins.delete(existing);
                  removedO.push(existing);
                }}
              }}
            }}
            if (removedP.length > 0 || removedO.length > 0) {{
              persistGrantedPermissions(ns);
              emitToListeners(permRemovedListeners, {{ permissions: removedP, origins: removedO }});
            }}
            if (origRemove) {{
              try {{
                const r = origRemove(q, () => {{ try {{ void (ns.runtime && ns.runtime.lastError); }} catch (_) {{}} }});
                if (r && typeof r.catch === 'function') r.catch(() => {{}});
              }} catch (_) {{}}
            }}
            return true;
          }});
          if (typeof cb === 'function') {{
            p.then((ok) => {{ try {{ cb(ok); }} catch (_) {{}} }});
            return undefined;
          }}
          return p;
        }},
        onAdded: makeEventEmitter(permAddedListeners),
        onRemoved: makeEventEmitter(permRemovedListeners),
      }};
      patchObject(ns, 'permissions', permsOverrides, createIfMissing);
    }}

    // Ensure MV3 `chrome.offscreen.Reason` enum, non-crashing defaults, and immediate CDP bridge
    // nudge on `createDocument` so MV3 offscreen audio docs (Shazam) attach without poll delay.
    let rawOffscreen = null;
    try {{ rawOffscreen = ns.offscreen; }} catch (_) {{}}
    if (rawOffscreen && typeof rawOffscreen === 'object' && rawOffscreen[SHIM_MARK] !== true) {{
      const offscreenPatch = {{}};
      if (!rawOffscreen.Reason || typeof rawOffscreen.Reason !== 'object') {{
        offscreenPatch.Reason = {{
          TESTING: 'TESTING',
          AUDIO_PLAYBACK: 'AUDIO_PLAYBACK',
          IFRAME_SCRIPTING: 'IFRAME_SCRIPTING',
          DOM_SCRAPING: 'DOM_SCRAPING',
          BLOBS: 'BLOBS',
          DOM_PARSER: 'DOM_PARSER',
          USER_MEDIA: 'USER_MEDIA',
          DISPLAY_MEDIA: 'DISPLAY_MEDIA',
          WEB_RTC: 'WEB_RTC',
          CLIPBOARD: 'CLIPBOARD',
          LOCAL_STORAGE: 'LOCAL_STORAGE',
          WORKERS: 'WORKERS',
          BATTERY_STATUS: 'BATTERY_STATUS',
          MATCH_MEDIA: 'MATCH_MEDIA',
          GEOLOCATION: 'GEOLOCATION',
        }};
      }}
      const origCreateDoc = typeof rawOffscreen.createDocument === 'function' ? rawOffscreen.createDocument.bind(rawOffscreen) : null;
      if (origCreateDoc) {{
        offscreenPatch.createDocument = function(params, cb) {{
          const nudge = () => {{
            sendOp({{ op: 'ext_offscreen_created' }});
            try {{ setTimeout(() => sendOp({{ op: 'ext_offscreen_created' }}), 120); }} catch (_) {{}}
          }};
          const schedulePreCommitNudges = () => {{
            try {{
              setTimeout(() => sendOp({{ op: 'ext_offscreen_created' }}), 25);
              setTimeout(() => sendOp({{ op: 'ext_offscreen_created' }}), 90);
              setTimeout(() => sendOp({{ op: 'ext_offscreen_created' }}), 250);
            }} catch (_) {{}}
          }};
          let targetPath = '';
          try {{
            const rawUrl = params && typeof params.url === 'string' ? params.url.trim() : '';
            if (rawUrl) {{
              const fullUrl = rawUrl.toLowerCase().startsWith('chrome-extension://')
                ? rawUrl
                : (ns && ns.runtime && typeof ns.runtime.getURL === 'function' ? ns.runtime.getURL(rawUrl) : rawUrl);
              targetPath = new URL(fullUrl).pathname || '';
            }}
          }} catch (_) {{}}
          let rbc = null;
          let isReady = false;
          const readyWaiters = [];
          const closeRbc = () => {{
            if (rbc) {{
              try {{ rbc.close(); }} catch (_) {{}}
              rbc = null;
            }}
          }};
          const markReady = () => {{
            if (isReady) return;
            isReady = true;
            while (readyWaiters.length > 0) {{
              const fn = readyWaiters.shift();
              try {{ fn(); }} catch (_) {{}}
            }}
          }};
          try {{
            if (typeof BroadcastChannel === 'function') {{
              rbc = new BroadcastChannel('__sg_ext_offscreen_ready_v1');
              if (typeof rbc.unref === 'function') rbc.unref();
              rbc.onmessage = (ev) => {{
                const d = ev && ev.data;
                if (!d || d.type !== 'ready') return;
                if (!targetPath) {{ markReady(); return; }}
                try {{
                  const evPath = d.href ? (new URL(String(d.href)).pathname || '') : '';
                  if (evPath === targetPath) markReady();
                }} catch (_) {{}}
              }};
            }}
          }} catch (_) {{ closeRbc(); }}
          const cancelReady = () => {{
            closeRbc();
            markReady();
          }};
          const awaitReady = () => {{
            if (!rbc || isReady) {{
              closeRbc();
              return Promise.resolve();
            }}
            return new Promise((resolve) => {{
              let settled = false;
              let timer800 = 0;
              let timer60 = 0;
              const finish = () => {{
                if (settled) return;
                settled = true;
                if (timer800) {{ try {{ clearTimeout(timer800); }} catch (_) {{}} timer800 = 0; }}
                if (timer60) {{ try {{ clearTimeout(timer60); }} catch (_) {{}} timer60 = 0; }}
                closeRbc();
                resolve();
              }};
              readyWaiters.push(finish);
              try {{ if (rbc) rbc.postMessage({{ type: 'ping' }}); }} catch (_) {{}}
              try {{
                timer60 = setTimeout(() => {{
                  if (!isReady) {{
                    sendOp({{ op: 'ext_offscreen_created' }});
                    try {{ if (rbc) rbc.postMessage({{ type: 'ping' }}); }} catch (_) {{}}
                  }}
                }}, 60);
              }} catch (_) {{}}
              try {{ timer800 = setTimeout(finish, 800); }} catch (_) {{}}
            }});
          }};
          sendOp({{ op: 'ext_offscreen_created' }});
          if (typeof cb === 'function') {{
            const ret = origCreateDoc(params, function() {{
              const selfThis = this;
              const args = arguments;
              let hasErr = false;
              try {{ hasErr = !!(ns && ns.runtime && ns.runtime.lastError); }} catch (_) {{}}
              if (hasErr) {{
                cancelReady();
                nudge();
                try {{ cb.apply(selfThis, args); }} catch (_) {{}}
                return;
              }}
              nudge();
              awaitReady().then(() => {{
                try {{ cb.apply(selfThis, args); }} catch (_) {{}}
              }});
            }});
            schedulePreCommitNudges();
            return ret;
          }}
          const res = origCreateDoc(params);
          schedulePreCommitNudges();
          if (res && typeof res.then === 'function') {{
            return res.then(
              (v) => {{ nudge(); return awaitReady().then(() => v); }},
              (err) => {{ cancelReady(); nudge(); throw err; }}
            );
          }}
          nudge();
          return res;
        }};
      }}
      if (typeof rawOffscreen.hasDocument !== 'function') {{
        offscreenPatch.hasDocument = function(cb) {{ return settle(false, cb); }};
      }}
      if (typeof rawOffscreen.closeDocument !== 'function') {{
        offscreenPatch.closeDocument = function(cb) {{ return settle(undefined, cb); }};
      }}
      if (Object.keys(offscreenPatch).length > 0) {{
        patchObject(ns, 'offscreen', offscreenPatch, false);
      }}
    }}

    // Alloy-safe `chrome.notifications` wrapper (prevents uncaught errors if OS notification service fails).
    let rawNotif = null;
    try {{ rawNotif = ns.notifications; }} catch (_) {{}}
    if (rawNotif && typeof rawNotif === 'object' && rawNotif[SHIM_MARK] !== true) {{
      const origNotifCreate = typeof rawNotif.create === 'function' ? rawNotif.create.bind(rawNotif) : null;
      const origNotifClear = typeof rawNotif.clear === 'function' ? rawNotif.clear.bind(rawNotif) : null;
      const notifPatch = {{
        create: function(idOrOpts, optsOrCb, maybeCb) {{
          const id = typeof idOrOpts === 'string' && idOrOpts ? idOrOpts : ('sg_notif_' + Date.now());
          const cb = typeof optsOrCb === 'function' ? optsOrCb : (typeof maybeCb === 'function' ? maybeCb : null);
          if (origNotifCreate) {{
            try {{
              const res = origNotifCreate.apply(null, arguments);
              if (res && typeof res.catch === 'function') return res.catch(() => id);
              return res;
            }} catch (_) {{}}
          }}
          return settle(id, cb);
        }},
        clear: function(id, cb) {{
          if (origNotifClear) {{
            try {{
              const res = origNotifClear.apply(null, arguments);
              if (res && typeof res.catch === 'function') return res.catch(() => true);
              return res;
            }} catch (_) {{}}
          }}
          return settle(true, cb);
        }},
      }};
      patchObject(ns, 'notifications', notifPatch, false);
    }}

    // Alloy-safe `chrome.action` / `chrome.browserAction` wrapper: if a call includes a Singularity
    // tabId that Chromium rejects with "No tab with id", retry cleanly without tabId.
    for (const actionKey of ['action', 'browserAction']) {{
      let rawAct = null;
      try {{ rawAct = ns[actionKey]; }} catch (_) {{}}
      if (rawAct && typeof rawAct === 'object' && rawAct[SHIM_MARK] !== true) {{
        const actOverrides = {{}};
        for (const fnName of ['setBadgeText', 'setBadgeBackgroundColor', 'setIcon', 'setTitle']) {{
          if (typeof rawAct[fnName] !== 'function') continue;
          const origActFn = rawAct[fnName].bind(rawAct);
          actOverrides[fnName] = function(details, cb) {{
            const hasTabId = details && typeof details === 'object' && details.tabId !== undefined;
            const stripTab = () => {{
              const copy = Object.assign({{}}, details);
              delete copy.tabId;
              return copy;
            }};
            try {{
              if (typeof cb === 'function') {{
                return origActFn(details, (res) => {{
                  const err = ns.runtime && ns.runtime.lastError;
                  if (err && hasTabId) {{
                    try {{ origActFn(stripTab(), () => {{ try {{ cb(res); }} catch (_) {{}} }}); }}
                    catch (_) {{ try {{ cb(res); }} catch (__) {{}} }}
                  }} else {{
                    try {{ cb(res); }} catch (_) {{}}
                  }}
                }});
              }}
              const r = origActFn(details);
              if (r && typeof r.catch === 'function') {{
                return r.catch(() => (hasTabId ? Promise.resolve(origActFn(stripTab())).catch(() => undefined) : undefined));
              }}
              return r;
            }} catch (_) {{
              if (hasTabId) {{
                try {{ return origActFn(stripTab(), cb); }} catch (__) {{}}
              }}
              return settle(undefined, cb);
            }}
          }};
        }}
        if (Object.keys(actOverrides).length > 0) {{
          patchObject(ns, actionKey, actOverrides, false);
        }}
      }}
    }}

    const makeWinObj = (id, state) => ({{
      id: typeof id === 'number' ? id : 1,
      focused: true,
      incognito: false,
      alwaysOnTop: false,
      type: 'normal',
      state: state || 'normal',
      tabs: getAllTabs(),
    }});

    patchObject(ns, 'windows', {{
      create: function(createData, cb) {{
        const data = (createData && typeof createData === 'object') ? createData : {{}};
        let rawUrl = '';
        if (typeof data.url === 'string') rawUrl = data.url;
        else if (Array.isArray(data.url) && typeof data.url[0] === 'string') rawUrl = data.url[0];
        const url = resolveUrl(rawUrl);
        if (url) {{
          sendOp({{ op: 'windows_create', url }});
        }}
        const cur = makeActiveTab();
        const win = {{
          id: 1,
          focused: true,
          incognito: Boolean(data.incognito),
          alwaysOnTop: false,
          type: data.type || 'normal',
          state: 'normal',
          tabs: url ? [{{ id: (cur.id || 1) + 1, windowId: 1, active: true, url }}] : [],
        }};
        return settle(win, cb);
      }},

      update: function(windowId, updateInfo, cb) {{
        return settle(makeWinObj(windowId, updateInfo && updateInfo.state), cb);
      }},

      get: function(windowId, getInfoOrCb, maybeCb) {{
        const cb = typeof getInfoOrCb === 'function' ? getInfoOrCb : (typeof maybeCb === 'function' ? maybeCb : null);
        return settle(makeWinObj(windowId, 'normal'), cb);
      }},

      getAll: function(getInfoOrCb, maybeCb) {{
        const cb = typeof getInfoOrCb === 'function' ? getInfoOrCb : (typeof maybeCb === 'function' ? maybeCb : null);
        return settle([makeWinObj(1, 'normal')], cb);
      }},

      getCurrent: function(getInfoOrCb, maybeCb) {{
        const cb = typeof getInfoOrCb === 'function' ? getInfoOrCb : (typeof maybeCb === 'function' ? maybeCb : null);
        return settle(makeWinObj(1, 'normal'), cb);
      }},

      getLastFocused: function(getInfoOrCb, maybeCb) {{
        const cb = typeof getInfoOrCb === 'function' ? getInfoOrCb : (typeof maybeCb === 'function' ? maybeCb : null);
        return settle(makeWinObj(1, 'normal'), cb);
      }},
    }}, createIfMissing);

    let rawRuntime = null;
    try {{ rawRuntime = ns.runtime; }} catch (_) {{}}
    if (rawRuntime && typeof rawRuntime === 'object' && rawRuntime[SHIM_MARK] !== true) {{
      const origOpenOptions = typeof rawRuntime.openOptionsPage === 'function' ? rawRuntime.openOptionsPage.bind(rawRuntime) : null;
      patchObject(ns, 'runtime', {{
        openOptionsPage: function(cb) {{
          let optUrl = '';
          try {{
            const m = typeof rawRuntime.getManifest === 'function' ? rawRuntime.getManifest() : null;
            const page = (m && m.options_ui && m.options_ui.page) || (m && m.options_page) || '';
            if (page) {{
              optUrl = typeof rawRuntime.getURL === 'function' ? rawRuntime.getURL(page) : resolveUrl(page);
            }}
          }} catch (_) {{}}
          if (optUrl) {{
            sendOp({{ op: 'open_options', url: optUrl }});
            return settle(undefined, cb);
          }}
          if (origOpenOptions) {{
            try {{ return origOpenOptions(cb); }} catch (_) {{}}
          }}
          return settle(undefined, cb);
        }},
      }}, false);
    }}
  }};

  let latchedChrome = null;
  let latchedBrowser = null;
  const repatch = (createIfMissing) => {{
    let chromeRef = null;
    try {{
      const curChrome = globalThis.chrome;
      if (isLiveExtNs(curChrome)) {{
        if (!latchedChrome) latchedChrome = curChrome;
        chromeRef = curChrome;
        installOn(curChrome, createIfMissing);
      }} else if (latchedChrome && isLiveExtNs(latchedChrome)) {{
        chromeRef = latchedChrome;
        installOn(latchedChrome, createIfMissing);
      }}
    }} catch (_) {{}}
    try {{
      const curBrowser = globalThis.browser;
      if (isLiveExtNs(curBrowser)) {{
        if (!latchedBrowser) latchedBrowser = curBrowser;
        if (curBrowser !== chromeRef) installOn(curBrowser, createIfMissing);
      }} else if (latchedBrowser && isLiveExtNs(latchedBrowser) && latchedBrowser !== chromeRef) {{
        installOn(latchedBrowser, createIfMissing);
      }}
    }} catch (_) {{}}
  }};
  try {{ Object.defineProperty(globalThis, '__sgRepatchExtApi', {{ value: () => repatch(true), enumerable: false, configurable: true }}); }} catch (_) {{}}

  // Chromium calls RenderFrameObserver::DidCreateScriptContext (CEF on_context_created)
  // BEFORE ExtensionsRendererClient::DidCreateScriptContext (NativeExtensionBindingsSystem),
  // and `ExecuteScript` drains microtasks before returning. Therefore:
  // 1) Do NOT create stub properties synchronously during `on_context_created` (which lazy
  //    bindings would immediately overwrite, and never install accessors on `chrome`/`browser`).
  // 2) `SingularityRendererLoadHandler::on_load_start` forces `frame.v8_context()` (running both
  //    observers in order) and IMMEDIATELY invokes `__sgRepatchExtApi()` synchronously in the
  //    renderer BEFORE Blink parses a single byte of `popup.html` / `offscreen.html` or executes
  //    line 1 of `<script src="popup.js">`.
  // 3) Secondary defense-in-depth: `MessageChannel` (0ms unclamped macrotask), `MutationObserver`,
  //    `setTimeout(0)`, `readystatechange`, `DOMContentLoaded`, `load`, and browser `on_load_start`.
  repatch(false);
  try {{ queueMicrotask(() => repatch(false)); }} catch (_) {{}}
  try {{
    if (typeof MessageChannel === 'function') {{
      const ch = new MessageChannel();
      ch.port1.onmessage = () => {{ repatch(true); try {{ ch.port1.close(); ch.port2.close(); }} catch (_) {{}} }};
      ch.port2.postMessage(0);
    }}
  }} catch (_) {{}}
  try {{
    if (typeof MutationObserver === 'function' && typeof document === 'object' && document) {{
      const bindMo = new MutationObserver(() => {{
        repatch(true);
        if (document.readyState === 'complete') {{
          try {{ bindMo.disconnect(); }} catch (_) {{}}
        }}
      }});
      bindMo.observe(document, {{ childList: true, subtree: true }});
      try {{
        document.addEventListener('DOMContentLoaded', () => {{
          repatch(true);
          try {{ bindMo.disconnect(); }} catch (_) {{}}
        }}, {{ capture: true, once: true }});
      }} catch (_) {{}}
    }}
  }} catch (_) {{}}
  try {{ setTimeout(() => repatch(true), 0); }} catch (_) {{}}
  try {{ document.addEventListener('readystatechange', () => repatch(true), true); }} catch (_) {{}}
  try {{ document.addEventListener('DOMContentLoaded', () => repatch(true), true); }} catch (_) {{}}
  try {{ window.addEventListener('load', () => repatch(true), true); }} catch (_) {{}}

  if (!ENABLE_AUTO_RESIZE) return;

  // Compact intrinsic auto-resize observer for extension popups (Shazam, uBlock Origin Lite,
  // Dark Reader, Proton Pass, Bitwarden). Emits exact intrinsic CSS dimensions + the popup's own
  // window.devicePixelRatio so UI shell zoom never produces dark bands, and waits until visible
  // content mounts so React SPAs (Proton Pass) are never crushed to 240px on initial empty DOM.
  let lastW = 0;
  let lastH = 0;
  let lastDpr = 0;
  let timer = 0;
  const parsePx = (val) => {{
    if (!val || typeof val !== 'string') return 0;
    const m = /^(\d+(?:\.\d+)?)px$/i.exec(val.trim());
    if (!m) return 0;
    const n = Number(m[1]);
    return isFinite(n) && n > 0 ? Math.ceil(n) : 0;
  }};
  const isOverflowClipped = (val) => val === 'hidden' || val === 'clip';
  const isVisibleContentEl = (el) => {{
    if (!el || el.nodeType !== 1) return false;
    const tag = (el.tagName || '').toUpperCase();
    if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'LINK' || tag === 'META' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') return false;
    try {{
      const cs = getComputedStyle(el);
      if (cs.display === 'none' || cs.visibility === 'hidden' || cs.opacity === '0' || cs.position === 'fixed') return false;
    }} catch (_) {{}}
    return true;
  }};
  const hasRenderedContent = (body) => {{
    try {{
      const txt = (body.innerText || body.textContent || '').trim();
      if (txt.length > 0) return true;
      const media = body.querySelector('img, svg, canvas, video, input, button, iframe, [role="button"]');
      if (media) {{
        const r = media.getBoundingClientRect();
        if ((r.width || 0) >= 8 && (r.height || 0) >= 8) return true;
      }}
    }} catch (_) {{}}
    return false;
  }};
  const computePopupSize = () => {{
    const html = document.documentElement;
    const body = document.body;
    if (!body || !hasRenderedContent(body)) return null;
    const vw = Math.ceil(window.innerWidth || 0);
    const vh = Math.ceil(window.innerHeight || 0);
    let htmlCs = null;
    let bodyCs = null;
    try {{ htmlCs = html ? getComputedStyle(html) : null; }} catch (_) {{}}
    try {{ bodyCs = getComputedStyle(body); }} catch (_) {{}}
    const bodyClipsX = !!(bodyCs && isOverflowClipped(bodyCs.overflowX || bodyCs.overflow));
    const bodyClipsY = !!(bodyCs && isOverflowClipped(bodyCs.overflowY || bodyCs.overflow));
    const htmlClipsX = !!(htmlCs && isOverflowClipped(htmlCs.overflowX || htmlCs.overflow));
    const htmlClipsY = !!(htmlCs && isOverflowClipped(htmlCs.overflowY || htmlCs.overflow));
    const clipsX = bodyClipsX || htmlClipsX;
    const clipsY = bodyClipsY || htmlClipsY;
    const bodyMarginRight = bodyCs ? parsePx(bodyCs.marginRight) : 0;
    const bodyMarginBottom = bodyCs ? parsePx(bodyCs.marginBottom) : 0;
    const htmlMinW = htmlCs ? parsePx(htmlCs.minWidth) : 0;
    const htmlMinH = htmlCs ? parsePx(htmlCs.minHeight) : 0;
    const htmlCssW = htmlCs ? parsePx(htmlCs.width) : 0;
    const htmlCssH = htmlCs ? parsePx(htmlCs.height) : 0;
    const bodyMinW = bodyCs ? parsePx(bodyCs.minWidth) : 0;
    const bodyMinH = bodyCs ? parsePx(bodyCs.minHeight) : 0;
    const bodyCssW = bodyCs ? parsePx(bodyCs.width) : 0;
    const bodyCssH = bodyCs ? parsePx(bodyCs.height) : 0;
    const bodyRect = body.getBoundingClientRect();
    const bodyLeft = bodyRect.left || 0;
    const bodyTop = bodyRect.top || 0;
    const bodyOffW = Math.ceil(Math.max(body.offsetWidth || 0, bodyRect.width || 0));
    const bodyOffH = Math.ceil(Math.max(body.offsetHeight || 0, bodyRect.height || 0));
    const bodyScrollW = body.scrollWidth || 0;
    const bodyScrollH = body.scrollHeight || 0;
    const htmlScrollW = html ? (html.scrollWidth || 0) : 0;
    const htmlScrollH = html ? (html.scrollHeight || 0) : 0;
    // Detect `margin: 0 auto` centering (e.g., Dark Reader's 276px body inside a 440px viewport)
    // so auto centering margins are never added back into the measured popup width/height.
    const bodyCenteredX = vw > 0 && bodyOffW > 0 && bodyOffW < vw - 4 && bodyLeft >= 4 && Math.abs(bodyLeft - bodyMarginRight) <= 3;
    const bodyCenteredY = vh > 0 && bodyOffH > 0 && bodyOffH < vh - 4 && bodyTop >= 4 && Math.abs(bodyTop - bodyMarginBottom) <= 3;
    const padRight = (bodyCs ? (parsePx(bodyCs.paddingRight) + (bodyCenteredX ? 0 : bodyMarginRight)) : 0)
      + (htmlCs ? parsePx(htmlCs.paddingRight) : 0);
    const padBottom = (bodyCs ? (parsePx(bodyCs.paddingBottom) + (bodyCenteredY ? 0 : bodyMarginBottom)) : 0)
      + (htmlCs ? parsePx(htmlCs.paddingBottom) : 0);
    const bodyBoxW = bodyCenteredX
      ? bodyOffW
      : Math.ceil((bodyRect.right || bodyOffW) + bodyMarginRight);
    const bodyBoxH = bodyCenteredY
      ? bodyOffH
      : Math.ceil((bodyRect.bottom || bodyOffH) + bodyMarginBottom);
    const xOrigin = bodyCenteredX ? bodyLeft : 0;
    const yOrigin = bodyCenteredY ? bodyTop : 0;

    let childUnionW = 0;
    let childUnionH = 0;
    let childMinW = 0;
    let childMinH = 0;
    let visibleCount = 0;
    const children = body.children || [];
    for (let i = 0; i < children.length; i++) {{
      const el = children[i];
      if (!isVisibleContentEl(el)) continue;
      const r = el.getBoundingClientRect();
      if ((r.width || 0) <= 0 && (r.height || 0) <= 0) continue;
      let cs = null;
      let cMinW = 0;
      let cMinH = 0;
      try {{
        cs = getComputedStyle(el);
        cMinW = parsePx(cs.minWidth);
        cMinH = parsePx(cs.minHeight);
      }} catch (_) {{}}
      const isAbs = !!(cs && cs.position === 'absolute');
      if (isAbs) {{
        const offRight = bodyOffW > 0 && (r.left || 0) >= (bodyLeft + bodyOffW - 1);
        const offBottom = bodyOffH > 0 && (r.top || 0) >= (bodyTop + bodyOffH - 1);
        const offLeft = (r.right || 0) <= xOrigin + 1;
        const offTop = (r.bottom || 0) <= yOrigin + 1;
        if (offRight || offBottom || offLeft || offTop) continue;
      }}
      visibleCount++;
      childMinW = Math.max(childMinW, cMinW);
      childMinH = Math.max(childMinH, cMinH);
      const childClipsX = !!(cs && isOverflowClipped(cs.overflowX || cs.overflow));
      const childClipsY = !!(cs && isOverflowClipped(cs.overflowY || cs.overflow));
      const relLeft = Math.max(0, (r.left || 0) - xOrigin);
      const relTop = Math.max(0, (r.top || 0) - yOrigin);
      const relRight = Math.max(0, (r.right || 0) - xOrigin);
      const relBottom = Math.max(0, (r.bottom || 0) - yOrigin);
      const rightEdge = Math.ceil(Math.max(
        relRight,
        childClipsX ? relRight : (relLeft + (el.scrollWidth || 0)),
        r.width || 0
      ));
      const bottomEdge = Math.ceil(Math.max(
        relBottom,
        childClipsY ? relBottom : (relTop + (el.scrollHeight || 0)),
        r.height || 0
      ));
      childUnionW = Math.max(childUnionW, rightEdge);
      childUnionH = Math.max(childUnionH, bottomEdge);
    }}

    if (bodyClipsX && bodyOffW >= 160 && childUnionW > bodyBoxW) {{
      childUnionW = bodyBoxW;
    }}
    if (bodyClipsY && bodyOffH >= 100 && childUnionH > bodyBoxH) {{
      childUnionH = bodyBoxH;
    }}

    const explicitMinW = Math.max(htmlMinW, bodyMinW, childMinW);
    const explicitMinH = Math.max(htmlMinH, bodyMinH, childMinH);
    const bodyStretchesViewportW = !bodyClipsX && vw > 0 && Math.abs(bodyOffW - vw) <= 2 && bodyMinW === 0 && htmlMinW === 0;
    const htmlFixedW = htmlCssW > 0 && (vw === 0 || Math.abs(htmlCssW - vw) > 2) ? htmlCssW : 0;
    const bodyFixedW = bodyCssW > 0 && !bodyStretchesViewportW ? bodyCssW : 0;
    let wRaw = 0;
    if (clipsX && (bodyFixedW > 0 || htmlFixedW > 0)) {{
      wRaw = Math.max(explicitMinW, htmlFixedW, bodyFixedW, !bodyStretchesViewportW ? bodyBoxW : 0);
    }} else if (bodyStretchesViewportW && visibleCount > 0 && childUnionW > 0 && childUnionW < vw - 4) {{
      wRaw = Math.max(childUnionW + padRight, explicitMinW);
    }} else {{
      wRaw = Math.max(
        explicitMinW,
        htmlFixedW,
        bodyCssW > 0 && (!bodyStretchesViewportW || bodyCssW !== vw) ? bodyCssW : 0,
        !bodyStretchesViewportW ? bodyBoxW : 0,
        (!clipsX && bodyScrollW > vw) ? bodyScrollW : 0,
        (!clipsX && htmlScrollW > vw) ? htmlScrollW : 0,
        childUnionW > 0 ? childUnionW : bodyOffW
      );
    }}

    const bodyStretchesViewportH = !bodyClipsY && vh > 0 && Math.abs(bodyOffH - vh) <= 2 && bodyMinH === 0 && htmlMinH === 0;
    const htmlFixedH = htmlCssH > 0 && (vh === 0 || Math.abs(htmlCssH - vh) > 2) ? htmlCssH : 0;
    const bodyFixedH = bodyCssH > 0 && !bodyStretchesViewportH ? bodyCssH : 0;
    let hRaw = 0;
    if (clipsY && (bodyFixedH > 0 || htmlFixedH > 0)) {{
      hRaw = Math.max(explicitMinH, htmlFixedH, bodyFixedH, !bodyStretchesViewportH ? bodyBoxH : 0);
    }} else if (bodyStretchesViewportH && visibleCount > 0 && childUnionH > 0 && childUnionH < vh - 4) {{
      hRaw = Math.max(childUnionH + padBottom, explicitMinH);
    }} else {{
      hRaw = Math.max(
        explicitMinH,
        htmlFixedH,
        bodyCssH > 0 && (!bodyStretchesViewportH || bodyCssH !== vh) ? bodyCssH : 0,
        !bodyStretchesViewportH ? bodyBoxH : 0,
        (!clipsY && bodyScrollH > vh) ? bodyScrollH : 0,
        (!clipsY && htmlScrollH > vh) ? htmlScrollH : 0,
        childUnionH > 0 ? childUnionH : bodyOffH
      );
    }}

    if (wRaw < 160 || hRaw < 100) return null;
    const width = Math.max(240, Math.min(800, Math.ceil(wRaw)));
    const height = Math.max(180, Math.min(680, Math.ceil(hRaw)));
    const rawDpr = Number(window.devicePixelRatio || 1);
    const dpr = (isFinite(rawDpr) && rawDpr >= 0.5 && rawDpr <= 4.0) ? rawDpr : 1;
    return {{ width, height, dpr }};
  }};
  const measureAndEmit = (forceReady) => {{
    timer = 0;
    const sz = computePopupSize();
    if (!sz) return;
    const {{ width, height, dpr }} = sz;
    if (forceReady === true) {{
      lastW = width;
      lastH = height;
      lastDpr = dpr;
      sendOp({{ op: 'sg_ext_resize', width, height, dpr, ready: true }});
      return;
    }}
    if (Math.abs(width - lastW) >= 2 || Math.abs(height - lastH) >= 2 || Math.abs(dpr - lastDpr) >= 0.01) {{
      lastW = width;
      lastH = height;
      lastDpr = dpr;
      sendOp({{ op: 'sg_ext_resize', width, height, dpr }});
    }}
  }};
  const scheduleMeasure = () => {{
    if (!initialRevealed) {{
      scheduleInitialSettle();
      return;
    }}
    if (!timer) timer = setTimeout(measureAndEmit, 32);
  }};
  let initialRevealed = false;
  let settleW = 0;
  let settleH = 0;
  let settleFrames = 0;
  let settleRaf = 0;
  const mountStartedAt = Date.now();
  const runInitialSettle = () => {{
    settleRaf = 0;
    if (initialRevealed) return;
    const sz = computePopupSize();
    const elapsed = Date.now() - mountStartedAt;
    if (sz) {{
      if (Math.abs(sz.width - settleW) <= 1 && Math.abs(sz.height - settleH) <= 1) {{
        settleFrames++;
      }} else {{
        settleW = sz.width;
        settleH = sz.height;
        settleFrames = 1;
      }}
      if (settleFrames >= 2 || elapsed >= 240) {{
        initialRevealed = true;
        measureAndEmit(true);
        return;
      }}
    }} else if (elapsed >= 280) {{
      return;
    }}
    if (typeof requestAnimationFrame === 'function') {{
      settleRaf = requestAnimationFrame(runInitialSettle);
    }} else {{
      initialRevealed = true;
      measureAndEmit(true);
    }}
  }};
  const scheduleInitialSettle = () => {{
    if (initialRevealed || settleRaf) return;
    if (typeof requestAnimationFrame === 'function') {{
      settleRaf = requestAnimationFrame(runInitialSettle);
    }} else {{
      initialRevealed = true;
      measureAndEmit(true);
    }}
  }};
  const attachObservers = () => {{
    try {{
      if (typeof ResizeObserver === 'function') {{
        const ro = new ResizeObserver(scheduleMeasure);
        if (document.documentElement) ro.observe(document.documentElement);
        if (document.body) {{
          ro.observe(document.body);
          if (document.body.firstElementChild) ro.observe(document.body.firstElementChild);
        }}
      }}
      if (typeof MutationObserver === 'function' && document.body) {{
        const mo = new MutationObserver(scheduleMeasure);
        mo.observe(document.body, {{ childList: true, subtree: true, attributes: true, attributeFilter: ['style', 'class', 'hidden', 'aria-expanded', 'open'] }});
      }}
    }} catch (_) {{}}
    scheduleInitialSettle();
    try {{
      setTimeout(() => {{
        if (!initialRevealed) {{
          const sz = computePopupSize();
          if (sz) {{
            initialRevealed = true;
            measureAndEmit(true);
          }}
        }}
      }}, 220);
    }} catch (_) {{}}
  }};
  if (document.readyState === 'loading') {{
    document.addEventListener('DOMContentLoaded', attachObservers, {{ once: true }});
  }} else {{
    attachObservers();
  }}
  window.addEventListener('load', scheduleMeasure, {{ once: true }});
}})();"#,
    );
    // Run popup bridge setup FIRST (captures `__sg_ext_bridge_post` into `BRIDGE_SYM` and arms
    // secondary lifecycle repatchers), then install the shared `tabCapture` + `desktopCapture` +
    // `getUserMedia` + echo-suppression DOM shim. Do NOT invoke `__sgRepatchExtApi()` synchronously
    // here because `on_context_created` runs BEFORE Chromium's
    // `NativeExtensionBindingsSystem::UpdateBindingsForContext`; instead,
    // `SingularityRendererLoadHandler::on_load_start` forces `frame.v8_context()` (running both
    // observers in order) and immediately invokes `__sgRepatchExtApi()` synchronously BEFORE Blink
    // parses byte 0 of `popup.html` / `offscreen.html` or executes line 1 of `<script>`.
    let combined = format!("{}\n{}", popup_shim, TAB_CAPTURE_MEDIA_SHIM_JS);
    format!("{}\n{}", EXT_SHIM_COMMON_HELPERS_JS, combined)
}

/// Strictly passive DOM observer for web pages (`!is_ui && !is_ext_popup`).
/// NEVER clicks, focuses, modifies, or interferes with any form control or CAPTCHA widget.
const PASSIVE_PASSWORD_FORM_OBSERVER_JS: &str = r#"(function(){
  'use strict';
  if (globalThis.__sgPwObserverInstalled) return;
  try { Object.defineProperty(globalThis, '__sgPwObserverInstalled', { value: true, configurable: false }); } catch (_) {}
  const sendPw = globalThis.__sg_pw_report;
  try { delete globalThis.__sg_pw_report; } catch (_) {}
  if (typeof sendPw !== 'function') return;

  const jsonStringify = JSON.stringify;
  let lastKey = '';
  let lastTs = 0;

  const REG_RE = /\b(register|signup|sign[-_]?up|create[-_\s]?account|inscription|creer|join)\b/i;
  const AUTH_RE = /\b(register|signup|sign[-_]?up|sign[-_]?on|create|login|signin|sign[-_]?in)\b/i;
  const USER_HINT_RE = /(user|email|e-mail|mail|login|ident|account|phone|tel|handle|pseudo)/i;
  const CAPTCHA_SELECTOR = '[class*="captcha" i], [id*="captcha" i], iframe[src*="turnstile"], iframe[src*="hcaptcha"], iframe[src*="recaptcha"], .cf-turnstile, .h-captcha, .g-recaptcha';

  const extractUsername = (form, firstPw) => {
    const inputs = Array.from(form.querySelectorAll('input'));
    const candidates = inputs.filter((el) => {
      if (!el || el === firstPw) return false;
      const t = (el.type || 'text').toLowerCase();
      if (t === 'password' || t === 'hidden' || t === 'submit' || t === 'button' || t === 'checkbox' || t === 'radio' || t === 'file' || t === 'reset' || t === 'image') return false;
      const val = typeof el.value === 'string' ? el.value.trim() : '';
      return val.length > 0 && val.length <= 512;
    });
    if (candidates.length === 0) return '';
    for (const el of candidates) {
      const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
      if (ac === 'username' || ac === 'email') return el.value.trim();
    }
    for (const el of candidates) {
      if ((el.type || '').toLowerCase() === 'email') return el.value.trim();
    }
    for (const el of candidates) {
      const hint = (el.name || '') + ' ' + (el.id || '') + ' ' + (el.placeholder || '') + ' ' + (el.getAttribute('aria-label') || '');
      if (USER_HINT_RE.test(hint)) return el.value.trim();
    }
    // Fallback: last text/email/tel input appearing before the password field
    let beforePw = '';
    for (const el of inputs) {
      if (el === firstPw) break;
      const t = (el.type || 'text').toLowerCase();
      if ((t === 'text' || t === 'email' || t === 'tel') && typeof el.value === 'string' && el.value.trim()) {
        beforePw = el.value.trim();
      }
    }
    return beforePw || candidates[0].value.trim();
  };

  const detectRegistrationPassive = (form, pwInputs, hasUser) => {
    if (pwInputs.length >= 2) return true;
    for (const pw of pwInputs) {
      const ac = (pw.getAttribute('autocomplete') || '').toLowerCase();
      if (ac === 'new-password') return true;
    }
    let meta = (form.getAttribute('action') || '') + ' ' + (form.id || '') + ' ' + (form.name || '') + ' ' + (typeof form.className === 'string' ? form.className : '') + ' ' + (location.pathname || '');
    const submitBtn = form.querySelector('button[type="submit"], input[type="submit"], button:not([type])');
    if (submitBtn) {
      meta += ' ' + (submitBtn.textContent || submitBtn.value || '');
    }
    if (REG_RE.test(meta)) return true;
    // Strictly read-only passive presence check for captcha containers in email+password context
    if (hasUser && AUTH_RE.test(meta)) {
      const scope = form.parentElement || form;
      if (form.querySelector(CAPTCHA_SELECTOR) || scope.querySelector(CAPTCHA_SELECTOR)) {
        return true;
      }
    }
    return false;
  };

  document.addEventListener('submit', (ev) => {
    try {
      if (!ev || ev.isTrusted !== true) return;
      const target = ev && ev.target;
      const form = (target && target.tagName === 'FORM')
        ? target
        : (target && typeof target.closest === 'function' ? target.closest('form') : null);
      if (!form) return;
      const pwInputs = Array.from(form.querySelectorAll('input[type="password"]'));
      if (pwInputs.length === 0) return;
      const nonEmptyPw = pwInputs.find((el) => typeof el.value === 'string' && el.value.length > 0 && el.value.length <= 1024);
      if (!nonEmptyPw) return;
      const username = extractUsername(form, nonEmptyPw);
      const isRegistration = detectRegistrationPassive(form, pwInputs, username.length > 0);
      const origin = location.origin || '';
      if (!origin) return;
      const now = Date.now();
      const dedupKey = origin + '\u0000' + username;
      if (dedupKey === lastKey && (now - lastTs) < 1500) return;
      lastKey = dedupKey;
      lastTs = now;
      sendPw(jsonStringify({
        origin,
        username,
        password: nonEmptyPw.value,
        is_registration: isRegistration,
      }));
    } catch (_) {}
  }, true);
})();"#;

/// Power Saver media optimizer injected at document-start on main HTTP(S) web frames.
/// Active only when `globalThis.__sgPowerSaverActive === true` (live-toggleable via `__sgSetPowerSaver`):
/// 1. Disables YouTube's GPU-intensive Ambient Mode blurred canvas (`#cinematics` / `.ytp-cinematics-canvas`).
/// 2. Steers players away from CPU software AV1 decoding (`powerEfficient === false`) toward
///    hardware-accelerated VP9/H.264 while preserving true hardware AV1 (`powerEfficient === true`).
const POWER_SAVER_MEDIA_OPTIMIZER_JS: &str = r#"(function(){
  'use strict';
  if (globalThis.__sgPowerSaverMediaOptimizerInstalled) return;
  try { Object.defineProperty(globalThis, '__sgPowerSaverMediaOptimizerInstalled', { value: true, configurable: false }); } catch (_) {}

  const STYLE_ID = '__sg_power_saver_media_css';
  const YT_AMBIENT_CSS = '#cinematics,#cinematics-container,.ytp-cinematics-canvas,ytd-watch-flexy #cinematics{display:none!important;visibility:hidden!important;opacity:0!important;}';
  let domReadyHooked = false;

  const isYoutubeHost = () => {
    try {
      const h = String((globalThis.location && globalThis.location.hostname) || '').toLowerCase();
      return h === 'youtube.com' || h.endsWith('.youtube.com');
    } catch (_) {
      return false;
    }
  };

  const syncAmbientCss = (enabled) => {
    try {
      if (typeof document === 'undefined' || !document) return;
      const existing = typeof document.getElementById === 'function' ? document.getElementById(STYLE_ID) : null;
      if (!enabled || !isYoutubeHost()) {
        if (existing && typeof existing.remove === 'function') existing.remove();
        else if (existing && existing.parentNode) existing.parentNode.removeChild(existing);
        return;
      }
      if (existing) return;
      const parent = document.head || document.documentElement;
      if (!parent) {
        if (!domReadyHooked && typeof document.addEventListener === 'function') {
          domReadyHooked = true;
          document.addEventListener('DOMContentLoaded', () => {
            domReadyHooked = false;
            syncAmbientCss(!!globalThis.__sgPowerSaverActive);
          }, { once: true });
        }
        return;
      }
      const st = document.createElement('style');
      st.id = STYLE_ID;
      st.textContent = YT_AMBIENT_CSS;
      parent.appendChild(st);
    } catch (_) {}
  };

  try {
    const mc = globalThis.navigator && globalThis.navigator.mediaCapabilities;
    if (mc && typeof mc.decodingInfo === 'function' && !mc.__sgWrappedDecodingInfo) {
      const origDecodingInfo = mc.decodingInfo.bind(mc);
      const av1Re = /(?:^|[\s,;"'])av01(?:\b|[.\s,;"'])/i;
      mc.decodingInfo = function(config) {
        const resPromise = origDecodingInfo(config);
        const ct = config && config.video && typeof config.video.contentType === 'string'
          ? config.video.contentType
          : '';
        if (!ct || !av1Re.test(ct)) return resPromise;
        return Promise.resolve(resPromise).then((res) => {
          if (res && res.supported && res.powerEfficient === false) {
            return Object.assign({}, res, { supported: false, smooth: false, powerEfficient: false });
          }
          return res;
        });
      };
      try { Object.defineProperty(mc, '__sgWrappedDecodingInfo', { value: true, configurable: false }); } catch (_) {}
    }
  } catch (_) {}

  const setPowerSaverFn = function(enabled) {
    globalThis.__sgPowerSaverActive = !!enabled;
    syncAmbientCss(!!enabled);
  };
  try {
    Object.defineProperty(globalThis, '__sgSetPowerSaver', {
      value: setPowerSaverFn,
      writable: true,
      configurable: true,
      enumerable: false,
    });
  } catch (_) {
    globalThis.__sgSetPowerSaver = setPowerSaverFn;
  }

  syncAmbientCss(!!globalThis.__sgPowerSaverActive);
})();"#;

/// Lightweight passive renderer observer for exact HTML5/YouTube video playback position & scroll.
/// Emits `sg_media_progress` via `__sg_media_report` on media/tab-switch events (zero idle polling)
/// so RAM unloading and session restore always reposition invisibly to the exact video second.
const PASSIVE_MEDIA_PROGRESS_OBSERVER_JS: &str = r#"(function(){
  'use strict';
  if (globalThis.__sgMediaProgressObserverInstalled) return;
  try { Object.defineProperty(globalThis, '__sgMediaProgressObserverInstalled', { value: true, configurable: false }); } catch (_) {}
  const sendMedia = globalThis.__sg_media_report;
  try { delete globalThis.__sg_media_report; } catch (_) {}
  if (typeof sendMedia !== 'function') return;

  let lastSentMs = -1;
  let lastSentScrollY = -1;
  let lastSentUrl = '';
  let lastTimeUpdateCheckMs = 0;
  let scrollTimer = 0;

  const isAdShowing = () => {
    try {
      return !!document.querySelector('.html5-video-player.ad-showing, .html5-video-player.ad-interrupting');
    } catch (_) {
      return false;
    }
  };

  const readBestMedia = () => {
    try {
      const yp = document.getElementById('movie_player') || document.querySelector('.html5-video-player');
      if (yp) {
        if (isAdShowing()) return null;
        try {
          const vd = typeof yp.getVideoData === 'function' ? yp.getVideoData() : null;
          if (vd && vd.isLive) return null;
        } catch (_) {}
        const mainVid = typeof yp.querySelector === 'function' ? yp.querySelector('video.html5-main-video, video') : null;
        let dur = 0;
        let cur = 0;
        try { if (typeof yp.getDuration === 'function') dur = Number(yp.getDuration()) || 0; } catch (_) {}
        try { if (typeof yp.getCurrentTime === 'function') cur = Number(yp.getCurrentTime()) || 0; } catch (_) {}
        if ((!isFinite(dur) || dur <= 0) && mainVid && isFinite(mainVid.duration)) dur = Number(mainVid.duration) || 0;
        if ((!isFinite(cur) || cur <= 0) && mainVid && isFinite(mainVid.currentTime)) cur = Number(mainVid.currentTime) || 0;
        if (isFinite(dur) && dur >= 3 && isFinite(cur) && cur >= 0) {
          let paused = mainVid ? !!mainVid.paused : false;
          try { if (!mainVid && typeof yp.getPlayerState === 'function') paused = yp.getPlayerState() !== 1; } catch (_) {}
          return { ms: Math.floor(cur * 1000), durMs: Math.floor(dur * 1000), paused };
        }
      }
    } catch (_) {}

    try {
      const nodes = document.querySelectorAll('video, audio');
      let best = null;
      let bestScore = -1;
      for (let i = 0; i < nodes.length; i++) {
        const m = nodes[i];
        if (!m || !isFinite(m.duration) || m.duration < 3) continue;
        if (!isFinite(m.currentTime) || m.currentTime < 0) continue;
        const playing = !m.paused && !m.ended;
        const score = (playing ? 1000000 : 0) + (m.currentTime > 0 ? 100000 : 0) + Math.min(m.duration, 86400);
        if (score > bestScore) {
          bestScore = score;
          best = { ms: Math.floor(m.currentTime * 1000), durMs: Math.floor(m.duration * 1000), paused: !playing };
        }
      }
      return best;
    } catch (_) {
      return null;
    }
  };

  const emitProgress = (force, resetFlag) => {
    try {
      if (globalThis.__sgResumeSeeking && !resetFlag) return;
      if (isAdShowing() && !resetFlag) return;
      const curUrl = String(location.href || '');
      if (curUrl !== lastSentUrl) {
        lastSentUrl = curUrl;
        lastSentMs = -1;
        lastSentScrollY = -1;
      }
      const sy = Math.max(0, Math.min(10000000, Math.floor(window.scrollY || 0)));
      const media = resetFlag ? null : readBestMedia();
      let ms = 0;
      let paused = 1;
      let reset = resetFlag ? 1 : 0;
      if (media) {
        ms = Math.max(0, Math.min(864000000, media.ms));
        paused = media.paused ? 1 : 0;
        if (media.durMs >= 10000 && ms >= media.durMs - 1500) {
          ms = 0;
          reset = 1;
        }
      }
      if (!force) {
        const mediaDelta = media ? Math.abs(ms - lastSentMs) : 0;
        const scrollDelta = Math.abs(sy - lastSentScrollY);
        const mediaChanged = media && ms >= 500 && (lastSentMs < 0 || mediaDelta >= 15000);
        const scrollChanged = sy >= 40 && (lastSentScrollY < 0 || scrollDelta >= 120);
        if (!mediaChanged && !scrollChanged) return;
      } else if (!reset && ms < 500 && sy < 40) {
        return;
      }
      lastSentMs = ms;
      lastSentScrollY = sy;
      sendMedia(JSON.stringify({ ms, sy, p: paused, r: reset }));
    } catch (_) {}
  };

  const isMediaNode = (el) => !!(el && (el.tagName === 'VIDEO' || el.tagName === 'AUDIO'));

  document.addEventListener('timeupdate', (ev) => {
    if (!isMediaNode(ev && ev.target)) return;
    const nowMs = Date.now();
    if (nowMs - lastTimeUpdateCheckMs < 2000) return;
    lastTimeUpdateCheckMs = nowMs;
    emitProgress(false, false);
  }, true);

  document.addEventListener('pause', (ev) => {
    if (isMediaNode(ev && ev.target)) emitProgress(true, false);
  }, true);

  document.addEventListener('seeked', (ev) => {
    const el = ev && ev.target;
    if (!isMediaNode(el)) return;
    if (globalThis.__sgResumeSeeking) return;
    const t = Number(el.currentTime || 0);
    if (isFinite(t) && t < 2) emitProgress(true, true);
    else emitProgress(true, false);
  }, true);

  document.addEventListener('ended', (ev) => {
    if (isMediaNode(ev && ev.target)) emitProgress(true, true);
  }, true);

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') emitProgress(true, false);
  }, true);

  globalThis.addEventListener('pagehide', () => emitProgress(true, false), true);
  globalThis.addEventListener('beforeunload', () => emitProgress(true, false), true);
  globalThis.addEventListener('yt-navigate-start', () => emitProgress(true, false), true);

  globalThis.addEventListener('scroll', () => {
    if (scrollTimer) return;
    scrollTimer = setTimeout(() => {
      scrollTimer = 0;
      emitProgress(false, false);
    }, 1000);
  }, { passive: true });
})();"#;

/// Passive link-intent observer capturing the real link/video title on middle-click, Ctrl/Cmd+click,
/// and right-click so lazy background tabs immediately display the actual video/page title.
const PASSIVE_LINK_INTENT_OBSERVER_JS: &str = r#"(function(){
  'use strict';
  if (globalThis.__sgLinkIntentObserverInstalled) return;
  try { Object.defineProperty(globalThis, '__sgLinkIntentObserverInstalled', { value: true, configurable: false }); } catch (_) {}
  const sendIntent = globalThis.__sg_link_intent;
  try { delete globalThis.__sg_link_intent; } catch (_) {}
  if (typeof sendIntent !== 'function') return;

  const cleanText = (raw) => {
    if (!raw) return '';
    const s = String(raw).replace(/\s+/g, ' ').trim();
    if (!s || /^\d{1,2}(:\d{2}){1,2}$/.test(s)) return '';
    return s.slice(0, 200);
  };

  const extractTitleForAnchor = (a) => {
    if (!a) return '';
    const directTitle = cleanText(a.getAttribute && a.getAttribute('title'));
    if (directTitle) return directTitle;
    try {
      const card = a.closest && a.closest(
        'ytd-rich-item-renderer, ytd-video-renderer, ytd-compact-video-renderer, ytd-grid-video-renderer, ytd-playlist-video-renderer, ytd-playlist-panel-video-renderer, yt-lockup-view-model, ytd-reel-item-renderer'
      );
      if (card) {
        const titleEl = card.querySelector(
          '#video-title, #video-title-link, yt-formatted-string#video-title, a.yt-lockup-metadata-view-model-wiz__title, .yt-lockup-metadata-view-model__title, h3 a[title], h3'
        );
        if (titleEl) {
          const ct = cleanText((titleEl.getAttribute && titleEl.getAttribute('title')) || titleEl.textContent);
          if (ct) return ct;
        }
      }
    } catch (_) {}
    const txt = cleanText(a.innerText || a.textContent);
    if (txt) return txt;
    const aria = cleanText(a.getAttribute && a.getAttribute('aria-label'));
    if (aria) return aria;
    return '';
  };

  const reportFromEvent = (ev, kind) => {
    try {
      const target = ev && ev.target;
      if (!target || typeof target.closest !== 'function') return;
      const a = target.closest('a[href]');
      if (!a || !a.href || !/^https?:\/\//i.test(a.href)) return;
      const title = extractTitleForAnchor(a);
      sendIntent(kind, a.href.slice(0, 2048), title);
    } catch (_) {}
  };

  document.addEventListener('mousedown', (ev) => {
    if (!ev) return;
    if (ev.button === 1 || (ev.button === 0 && (ev.ctrlKey || ev.metaKey))) {
      reportFromEvent(ev, 'bg_click');
    }
  }, true);

  document.addEventListener('auxclick', (ev) => {
    if (ev && ev.button === 1) reportFromEvent(ev, 'bg_click');
  }, true);

  document.addEventListener('contextmenu', (ev) => {
    reportFromEvent(ev, 'context_link');
  }, true);

  let hoverTimer = 0;
  let lastHoverHref = '';
  const injectedSpecRules = new Set();
  const isSpecEligible = (a) => {
    try {
      if (!a || !a.href || !/^https?:\/\//i.test(a.href)) return false;
      const u = new URL(a.href, globalThis.location.href);
      if (u.origin !== globalThis.location.origin) return false;
      if (u.href === globalThis.location.href) return false;
      if (a.hasAttribute('download')) return false;
      if (/(logout|signout|sign-out|delete|remove|checkout|cart|pay)/i.test(u.pathname + u.search)) return false;
      return true;
    } catch (_) {
      return false;
    }
  };
  const injectSpeculation = (href) => {
    try {
      if (!href || injectedSpecRules.has(href) || injectedSpecRules.size >= 8) return;
      if (typeof HTMLScriptElement === 'undefined' || !HTMLScriptElement.supports || !HTMLScriptElement.supports('speculationrules')) return;
      const parent = document.head || document.documentElement;
      if (!parent) return;
      injectedSpecRules.add(href);
      const s = document.createElement('script');
      s.type = 'speculationrules';
      s.textContent = JSON.stringify({ prefetch: [{ source: 'list', urls: [href] }] });
      parent.appendChild(s);
    } catch (_) {}
  };
  document.addEventListener('pointerover', (ev) => {
    try {
      const target = ev && ev.target;
      if (!target || typeof target.closest !== 'function') return;
      const a = target.closest('a[href]');
      if (!isSpecEligible(a)) return;
      const href = a.href.slice(0, 2048);
      if (href === lastHoverHref) return;
      if (hoverTimer) clearTimeout(hoverTimer);
      hoverTimer = setTimeout(() => {
        hoverTimer = 0;
        lastHoverHref = href;
        const title = extractTitleForAnchor(a);
        try { sendIntent('hover', href, title); } catch (_) {}
        injectSpeculation(href);
      }, 65);
    } catch (_) {}
  }, true);
  document.addEventListener('pointerout', () => {
    if (hoverTimer) {
      clearTimeout(hoverTimer);
      hoverTimer = 0;
    }
  }, true);
})();"#;

/// Lightweight passive renderer observer for active tab audio (`<audio>` / `<video>` + WebAudio).
/// Emits `sg_audio_state` via `__sg_audio_report` only on audible state transitions (zero polling).
const PASSIVE_AUDIO_STATE_OBSERVER_JS: &str = r#"(function(){
  'use strict';
  if (globalThis.__sgAudioObserverInstalled) return;
  try { Object.defineProperty(globalThis, '__sgAudioObserverInstalled', { value: true, configurable: false }); } catch (_) {}
  const sendAudio = globalThis.__sg_audio_report;
  try { delete globalThis.__sg_audio_report; } catch (_) {}
  if (typeof sendAudio !== 'function') return;

  const trackedMedia = new Set();
  const trackedContexts = new Set();
  let lastAudible = false;
  let timer = 0;

  const isMediaAudible = (el) => {
    try {
      return !!(el && !el.paused && !el.ended && !el.muted && (typeof el.volume !== 'number' || el.volume > 0));
    } catch (_) {
      return false;
    }
  };

  let initialMediaScanDone = false;
  const computeAudible = () => {
    for (const el of trackedMedia) {
      if (isMediaAudible(el)) return true;
      try {
        if (!el || !el.isConnected) trackedMedia.delete(el);
      } catch (_) {}
    }
    if (!initialMediaScanDone && trackedMedia.size === 0) {
      initialMediaScanDone = true;
      try {
        const nodes = document.querySelectorAll('audio, video');
        for (let i = 0; i < nodes.length; i++) {
          trackedMedia.add(nodes[i]);
          if (isMediaAudible(nodes[i])) {
            return true;
          }
        }
      } catch (_) {}
    }
    for (const ctx of trackedContexts) {
      try {
        if (!ctx || ctx.state === 'closed') {
          trackedContexts.delete(ctx);
        } else if (ctx.state === 'running') {
          return true;
        }
      } catch (_) {
        trackedContexts.delete(ctx);
      }
    }
    return false;
  };

  const flushCheck = () => {
    timer = 0;
    const next = computeAudible();
    if (next !== lastAudible) {
      lastAudible = next;
      try { sendAudio(next ? '1' : '0'); } catch (_) {}
    }
  };

  const scheduleCheck = () => {
    if (timer) return;
    timer = setTimeout(flushCheck, 80);
  };

  const MEDIA_EVENTS = ['play', 'playing', 'pause', 'ended', 'volumechange', 'emptied'];
  const onDocMediaEvent = (ev) => {
    const el = ev && ev.target;
    if (el && (el.tagName === 'AUDIO' || el.tagName === 'VIDEO')) {
      trackedMedia.add(el);
      scheduleCheck();
    }
  };
  for (let i = 0; i < MEDIA_EVENTS.length; i++) {
    document.addEventListener(MEDIA_EVENTS[i], onDocMediaEvent, true);
  }

  try {
    const proto = globalThis.HTMLMediaElement && globalThis.HTMLMediaElement.prototype;
    if (proto && typeof proto.play === 'function') {
      const origPlay = proto.play;
      proto.play = function() {
        try {
          if (this && !trackedMedia.has(this)) {
            trackedMedia.add(this);
            for (let i = 0; i < MEDIA_EVENTS.length; i++) {
              this.addEventListener(MEDIA_EVENTS[i], scheduleCheck, { passive: true });
            }
          }
          scheduleCheck();
        } catch (_) {}
        return origPlay.apply(this, arguments);
      };
    }
  } catch (_) {}

  const trackAudioContext = (ctx) => {
    if (!ctx || trackedContexts.has(ctx)) return;
    trackedContexts.add(ctx);
    try {
      if (typeof ctx.addEventListener === 'function') {
        ctx.addEventListener('statechange', scheduleCheck);
      }
    } catch (_) {}
    scheduleCheck();
  };

  const wrapAudioCtor = (propName) => {
    try {
      const Orig = globalThis[propName];
      if (typeof Orig !== 'function') return;
      const Wrapped = new Proxy(Orig, {
        construct(target, args, newTarget) {
          const ctx = Reflect.construct(target, args, newTarget === Wrapped ? target : newTarget);
          trackAudioContext(ctx);
          return ctx;
        }
      });
      globalThis[propName] = Wrapped;
    } catch (_) {}
  };
  wrapAudioCtor('AudioContext');
  if (globalThis.webkitAudioContext && globalThis.webkitAudioContext !== globalThis.AudioContext) {
    wrapAudioCtor('webkitAudioContext');
  }

  globalThis.addEventListener('pagehide', () => {
    if (lastAudible) {
      lastAudible = false;
      try { sendAudio('0'); } catch (_) {}
    }
  });
})();"#;

wrap_render_process_handler! {
    struct SingularityRenderProcessHandler;

    impl RenderProcessHandler {
        fn load_handler(&self) -> Option<LoadHandler> {
            Some(SingularityRendererLoadHandler::new())
        }

        fn on_browser_created(
            &self,
            browser: Option<&mut Browser>,
            extra_info: Option<&mut DictionaryValue>,
        ) {
            let Some(browser) = browser else {
                return;
            };
            let bid = browser.identifier();
            let mut cfg = RendererBrowserConfig::default();
            if let Some(info) = extra_info {
                let k_ui = CefString::from("is_ui");
                if info.has_key(Some(&k_ui)) != 0 {
                    cfg.is_ui = info.bool(Some(&k_ui)) != 0;
                }
                let k_ext_popup = CefString::from("sg_ext_popup");
                if info.has_key(Some(&k_ext_popup)) != 0 {
                    cfg.is_ext_popup = info.bool(Some(&k_ext_popup)) != 0;
                }
                let k_ui_port = CefString::from("ui_port");
                if info.has_key(Some(&k_ui_port)) != 0 {
                    let raw_port = info.int(Some(&k_ui_port));
                    if (1..=u16::MAX as i32).contains(&raw_port) {
                        cfg.ui_port = raw_port as u16;
                    }
                }
                let k_tab_id = CefString::from("sg_active_tab_id");
                if info.has_key(Some(&k_tab_id)) != 0 {
                    let raw_id_str = cef_str_userfree(info.string(Some(&k_tab_id)));
                    if let Ok(parsed) = raw_id_str.trim().parse::<u64>() {
                        cfg.active_tab_id = parsed;
                    } else {
                        let raw_int = info.int(Some(&k_tab_id));
                        if raw_int > 0 {
                            cfg.active_tab_id = raw_int as u64;
                        }
                    }
                }
                let k_tab_url = CefString::from("sg_active_tab_url");
                if info.has_key(Some(&k_tab_url)) != 0 {
                    cfg.active_tab_url = cef_str_userfree(info.string(Some(&k_tab_url)));
                }
                let k_tab_title = CefString::from("sg_active_tab_title");
                if info.has_key(Some(&k_tab_title)) != 0 {
                    cfg.active_tab_title = cef_str_userfree(info.string(Some(&k_tab_title)));
                }
                let k_tab_audible = CefString::from("sg_active_tab_audible");
                if info.has_key(Some(&k_tab_audible)) != 0 {
                    cfg.active_tab_audible = info.bool(Some(&k_tab_audible)) != 0;
                }
                let k_all_tabs = CefString::from("sg_all_tabs_json");
                if info.has_key(Some(&k_all_tabs)) != 0 {
                    cfg.all_tabs_json = cef_str_userfree(info.string(Some(&k_all_tabs)));
                }
                let k_init = CefString::from("init_script");
                if info.has_key(Some(&k_init)) != 0 {
                    cfg.init_script = cef_str_userfree(info.string(Some(&k_init)));
                }
                let k_resume = CefString::from("resume_script");
                if info.has_key(Some(&k_resume)) != 0 {
                    cfg.resume_script = cef_str_userfree(info.string(Some(&k_resume)));
                }
            }
            let replaced = RENDERER_CONFIGS.with(|cell| {
                cell.try_borrow_mut()
                    .ok()
                    .and_then(|mut map| map.insert(bid, Arc::new(cfg)))
            });
            drop(replaced);
        }

        fn on_browser_destroyed(&self, browser: Option<&mut Browser>) {
            if let Some(browser) = browser {
                let bid = browser.identifier();
                let removed = RENDERER_CONFIGS.with(|cell| {
                    cell.try_borrow_mut()
                        .ok()
                        .and_then(|mut map| map.remove(&bid))
                });
                drop(removed);
            }
        }

        fn on_context_created(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            context: Option<&mut V8Context>,
        ) {
            let (Some(browser), Some(frame), Some(context)) = (browser, frame, context) else {
                return;
            };
            // Never touch detached/speculative frames (prevents CEF renderer crashes on navigation races).
            if frame.is_valid() == 0 {
                return;
            }
            let is_main = frame.is_main() != 0;
            let bid = browser.identifier();
            let cfg_opt = RENDERER_CONFIGS.with(|cell| {
                cell.try_borrow()
                    .ok()
                    .and_then(|map| map.get(&bid).cloned())
            });
            let is_ui = cfg_opt.as_ref().is_some_and(|c| c.is_ui);

            // Extension document bridge (`sg_ext_bridge` + `tabCapture`/`getUserMedia` shim):
            // Runs on ANY non-UI main frame at `chrome-extension://` — including popups, extension
            // tabs, and Chromium-created MV3 offscreen documents (`cfg_opt == None`). ZERO `window.ipc` exposure!
            if !is_ui && is_main {
                let frame_url = cef_str_userfree(frame.url());
                if starts_with_ignore_ascii_case(&frame_url, "chrome-extension://") {
                    if let Some(global) = context.global() {
                        if cfg_opt.is_some() {
                            let mut handler = SingularityExtBridgeV8Handler::new();
                            let fn_name = CefString::from("__sg_ext_bridge_post");
                            if let Some(mut post_fn) =
                                v8_value_create_function(Some(&fn_name), Some(&mut handler))
                            {
                                let _ = global.set_value_bykey(
                                    Some(&fn_name),
                                    Some(&mut post_fn),
                                    V8Propertyattribute::default(),
                                );
                            }
                        }
                        let shim_js = build_extension_popup_shim_js(cfg_opt.as_deref());
                        let code = CefString::from(shim_js.as_str());
                        let src_url = CefString::from("singularity://init/ext_popup_bridge.js");
                        frame.execute_java_script(Some(&code), Some(&src_url), 0);
                    }
                    return;
                }
            }

            let Some(cfg) = cfg_opt else {
                return;
            };

            // SECURITY (N4 #4): Expose `window.ipc.postMessage(payload)` EXCLUSIVELY to the main
            // frame of the local Singularity UI shell on exact origin `http://127.0.0.1:<ui_port>`.
            // NEVER expose `window.ipc` to web pages (`!cfg.is_ui`), extension popups, or any iframe!
            if cfg.is_ui && is_main {
                let frame_url = cef_str_userfree(frame.url());
                if is_exact_local_ui_origin(&frame_url, cfg.ui_port) {
                    if let Some(global) = context.global() {
                        if let Some(mut ipc_obj) = v8_value_create_object(None, None) {
                            let mut handler = SingularityIpcV8Handler::new();
                            let fn_name = CefString::from("postMessage");
                            if let Some(mut post_fn) =
                                v8_value_create_function(Some(&fn_name), Some(&mut handler))
                            {
                                let _ = ipc_obj.set_value_bykey(
                                    Some(&fn_name),
                                    Some(&mut post_fn),
                                    V8Propertyattribute::default(),
                                );
                            }
                            let ipc_key = CefString::from("ipc");
                            let _ = global.set_value_bykey(
                                Some(&ipc_key),
                                Some(&mut ipc_obj),
                                V8Propertyattribute::default(),
                            );
                        }
                    }
                }
            }

            // Document-start injection BEFORE page scripts execute (zero autoplay blip!).
            if !cfg.is_ui && !cfg.is_ext_popup {
                let frame_url = cef_str_userfree(frame.url());
                let frame_host = parse_http_host_port(&frame_url).map(|(h, _)| h);
                let is_antibot_frame = frame_url.contains("/cdn-cgi/challenge-platform")
                    || frame_host
                        .as_deref()
                        .is_some_and(is_trusted_antibot_host_extended);
                if is_main && !is_antibot_frame && !cfg.init_script.is_empty() {
                    let code = CefString::from(cfg.init_script.as_str());
                    let src_url = CefString::from("singularity://init/content.js");
                    frame.execute_java_script(Some(&code), Some(&src_url), 0);
                }
                if is_main && !is_antibot_frame && !cfg.resume_script.is_empty() {
                    let code = CefString::from(cfg.resume_script.as_str());
                    let src_url = CefString::from("singularity://init/resume.js");
                    frame.execute_java_script(Some(&code), Some(&src_url), 0);
                }
                // Strictly passive password/registration form submit observer on main HTTP(S) web frames only
                if is_main
                    && !is_antibot_frame
                    && frame_host.is_some()
                    && !is_blocked_local_ipc_url(&frame_url, 0)
                    && (cfg.ui_port == 0 || !is_blocked_local_ipc_url(&frame_url, cfg.ui_port))
                {
                    if let Some(global) = context.global() {
                            let mut pw_ok = false;
                            let mut pw_handler = SingularityPwFormV8Handler::new();
                            let fn_name = CefString::from("__sg_pw_report");
                            if let Some(mut report_fn) =
                                v8_value_create_function(Some(&fn_name), Some(&mut pw_handler))
                            {
                                let _ = global.set_value_bykey(
                                    Some(&fn_name),
                                    Some(&mut report_fn),
                                    V8Propertyattribute::default(),
                                );
                                pw_ok = true;
                            }
                            let mut audio_ok = false;
                            let mut audio_handler = SingularityAudioStateV8Handler::new();
                            let audio_fn_name = CefString::from("__sg_audio_report");
                            if let Some(mut audio_fn) = v8_value_create_function(
                                Some(&audio_fn_name),
                                Some(&mut audio_handler),
                            ) {
                                let _ = global.set_value_bykey(
                                    Some(&audio_fn_name),
                                    Some(&mut audio_fn),
                                    V8Propertyattribute::default(),
                                );
                                audio_ok = true;
                            }
                            let mut media_ok = false;
                            let mut media_handler = SingularityMediaProgressV8Handler::new();
                            let media_fn_name = CefString::from("__sg_media_report");
                            if let Some(mut media_fn) = v8_value_create_function(
                                Some(&media_fn_name),
                                Some(&mut media_handler),
                            ) {
                                let _ = global.set_value_bykey(
                                    Some(&media_fn_name),
                                    Some(&mut media_fn),
                                    V8Propertyattribute::default(),
                                );
                                media_ok = true;
                            }
                            let mut link_ok = false;
                            let mut link_handler = SingularityLinkIntentV8Handler::new();
                            let link_fn_name = CefString::from("__sg_link_intent");
                            if let Some(mut link_fn) = v8_value_create_function(
                                Some(&link_fn_name),
                                Some(&mut link_handler),
                            ) {
                                let _ = global.set_value_bykey(
                                    Some(&link_fn_name),
                                    Some(&mut link_fn),
                                    V8Propertyattribute::default(),
                                );
                                link_ok = true;
                            }
                            static PASSIVE_OBSERVERS_BUNDLE_JS: OnceLock<String> = OnceLock::new();
                            if pw_ok && audio_ok && media_ok && link_ok {
                                let bundle = PASSIVE_OBSERVERS_BUNDLE_JS.get_or_init(|| {
                                    let mut s = String::with_capacity(
                                        PASSIVE_PASSWORD_FORM_OBSERVER_JS.len()
                                            + PASSIVE_AUDIO_STATE_OBSERVER_JS.len()
                                            + PASSIVE_MEDIA_PROGRESS_OBSERVER_JS.len()
                                            + PASSIVE_LINK_INTENT_OBSERVER_JS.len()
                                            + 3,
                                    );
                                    s.push_str(PASSIVE_PASSWORD_FORM_OBSERVER_JS);
                                    s.push('\n');
                                    s.push_str(PASSIVE_AUDIO_STATE_OBSERVER_JS);
                                    s.push('\n');
                                    s.push_str(PASSIVE_MEDIA_PROGRESS_OBSERVER_JS);
                                    s.push('\n');
                                    s.push_str(PASSIVE_LINK_INTENT_OBSERVER_JS);
                                    s
                                });
                                let code = CefString::from(bundle.as_str());
                                let src_url =
                                    CefString::from("singularity://init/passive_observers.js");
                                frame.execute_java_script(Some(&code), Some(&src_url), 0);
                            } else if pw_ok || audio_ok || media_ok || link_ok {
                                let mut bundle = String::new();
                                if pw_ok {
                                    bundle.push_str(PASSIVE_PASSWORD_FORM_OBSERVER_JS);
                                    bundle.push('\n');
                                }
                                if audio_ok {
                                    bundle.push_str(PASSIVE_AUDIO_STATE_OBSERVER_JS);
                                    bundle.push('\n');
                                }
                                if media_ok {
                                    bundle.push_str(PASSIVE_MEDIA_PROGRESS_OBSERVER_JS);
                                    bundle.push('\n');
                                }
                                if link_ok {
                                    bundle.push_str(PASSIVE_LINK_INTENT_OBSERVER_JS);
                                }
                                let code = CefString::from(bundle.as_str());
                                let src_url =
                                    CefString::from("singularity://init/passive_observers.js");
                                frame.execute_java_script(Some(&code), Some(&src_url), 0);
                            }
                            let ps_code = CefString::from(POWER_SAVER_MEDIA_OPTIMIZER_JS);
                            let ps_src_url =
                                CefString::from("singularity://init/power_saver_media.js");
                            frame.execute_java_script(Some(&ps_code), Some(&ps_src_url), 0);

                            // Native 1-Click Chrome Web Store bridge strictly on official Store main frames.
                            if crate::common::is_chrome_web_store_url(&frame_url) {
                                let mut cws_handler = SingularityCwsBridgeV8Handler::new();
                                let cws_fn_name = CefString::from("__sg_cws_post");
                                if let Some(mut cws_fn) = v8_value_create_function(
                                    Some(&cws_fn_name),
                                    Some(&mut cws_handler),
                                ) {
                                    let _ = global.set_value_bykey(
                                        Some(&cws_fn_name),
                                        Some(&mut cws_fn),
                                        V8Propertyattribute::default(),
                                    );
                                    let cws_code = CefString::from(CHROME_WEB_STORE_BRIDGE_JS);
                                    let cws_src_url =
                                        CefString::from("singularity://init/cws_bridge.js");
                                    frame.execute_java_script(
                                        Some(&cws_code),
                                        Some(&cws_src_url),
                                        0,
                                    );
                                }
                            }
                        }
                }
            }
        }

        fn on_process_message_received(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            source_process: ProcessId,
            message: Option<&mut ProcessMessage>,
        ) -> ::std::os::raw::c_int {
            if source_process != ProcessId::BROWSER {
                return 0;
            }
            let (Some(b), Some(f), Some(msg)) = (browser, frame, message) else {
                return 0;
            };
            let msg_name = cef_str_userfree(msg.name());

            if msg_name == CWS_REPLY_MESSAGE_NAME {
                if f.is_valid() == 0 || f.is_main() == 0 {
                    return 1;
                }
                let frame_url = cef_str_userfree(f.url());
                if !crate::common::is_chrome_web_store_url(&frame_url) {
                    return 1;
                }
                let payload = msg
                    .argument_list()
                    .filter(|a| a.size() > 0)
                    .map(|a| cef_str_userfree(a.string(0)))
                    .unwrap_or_default();
                if !payload.is_empty() && payload.len() <= 262_144 {
                    if let Ok(json_lit) = serde_json::to_string(&payload) {
                        let js = format!(
                            "if (typeof globalThis.__sgCwsOnReply === 'function') globalThis.__sgCwsOnReply({});",
                            json_lit
                        );
                        let code = CefString::from(js.as_str());
                        let src_url = CefString::from("singularity://internal/cws_reply.js");
                        f.execute_java_script(Some(&code), Some(&src_url), 0);
                    }
                }
                return 1;
            }

            if msg_name == TAB_CAPTURE_PCM_MESSAGE_NAME {
                if f.is_valid() == 0 || f.is_main() == 0 {
                    return 1;
                }
                let frame_url = cef_str_userfree(f.url());
                if !starts_with_ignore_ascii_case(&frame_url, "chrome-extension://") {
                    return 1;
                }
                let payload = msg
                    .argument_list()
                    .filter(|a| a.size() > 0)
                    .map(|a| cef_str_userfree(a.string(0)))
                    .unwrap_or_default();
                if !payload.is_empty() && payload.len() <= 524_288 {
                    if let Ok(json_lit) = serde_json::to_string(&payload) {
                        let js = format!(
                            "if (typeof globalThis.__sgTabCaptureOnPcm === 'function') globalThis.__sgTabCaptureOnPcm({});",
                            json_lit
                        );
                        let code = CefString::from(js.as_str());
                        let src_url =
                            CefString::from("singularity://internal/tab_capture_pcm.js");
                        f.execute_java_script(Some(&code), Some(&src_url), 0);
                    }
                }
                return 1;
            }

            if msg_name != PAGE_HTML_SNAPSHOT_REQUEST_MESSAGE_NAME {
                return 0;
            }
            if f.is_valid() == 0 || f.is_main() == 0 {
                return 1;
            }
            let request_id = msg
                .argument_list()
                .map(|a| cef_str_userfree(a.string(0)))
                .unwrap_or_default();
            if request_id.is_empty() || request_id.len() > 64 {
                return 1;
            }
            let frame_url = cef_str_userfree(f.url());
            let bid = b.identifier();
            let authorized = !is_blocked_local_ipc_url(&frame_url, 0)
                && RENDERER_CONFIGS.with(|cell| {
                    cell.try_borrow().ok().is_some_and(|map| {
                        map.get(&bid).is_some_and(|cfg| {
                            !cfg.is_ui
                                && !cfg.is_ext_popup
                                && (cfg.ui_port == 0
                                    || !is_blocked_local_ipc_url(&frame_url, cfg.ui_port))
                        })
                    })
                });
            if !authorized {
                return 1;
            }
            let Ok(req_json) = serde_json::to_string(&request_id) else {
                return 1;
            };
            let Some(v8_ctx) = f.v8_context() else {
                return 1;
            };
            if v8_ctx.enter() == 0 {
                return 1;
            }
            let bound = if let Some(global) = v8_ctx.global() {
                let mut snap_handler = SingularityPageHtmlSnapshotV8Handler::new();
                let snap_fn_name = CefString::from("__sg_page_html_snapshot");
                if let Some(mut snap_fn) =
                    v8_value_create_function(Some(&snap_fn_name), Some(&mut snap_handler))
                {
                    global.set_value_bykey(
                        Some(&snap_fn_name),
                        Some(&mut snap_fn),
                        V8Propertyattribute::default(),
                    ) != 0
                } else {
                    false
                }
            } else {
                false
            };
            let _ = v8_ctx.exit();
            if !bound {
                return 1;
            }
            PENDING_SNAPSHOT_REQUEST_ID.with(|cell| {
                if let Ok(mut slot) = cell.try_borrow_mut() {
                    *slot = Some(request_id.clone());
                }
            });
            let js = format!(
                "(function(rid){{var fn=window.__sg_page_html_snapshot;try{{delete window.__sg_page_html_snapshot;}}catch(_){{}}try{{if(typeof fn==='function'){{var dt=document.doctype?'<!DOCTYPE '+document.doctype.name+'>\\n':'';var html=document.documentElement?document.documentElement.outerHTML:'';if(html){{fn(rid,dt+html);}}}}}}catch(_){{}}}})({});",
                req_json
            );
            let code = CefString::from(js.as_str());
            let src_url = CefString::from("singularity://internal/page_html_snapshot.js");
            f.execute_java_script(Some(&code), Some(&src_url), 0);
            1
        }
    }
}

wrap_load_handler! {
    struct SingularityRendererLoadHandler;

    impl LoadHandler {
        fn on_load_start(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            _transition_type: TransitionType,
        ) {
            let (Some(browser), Some(frame)) = (browser, frame) else {
                return;
            };
            if frame.is_valid() == 0 || frame.is_main() == 0 {
                return;
            }
            let bid = browser.identifier();
            let is_ui = RENDERER_CONFIGS.with(|cell| {
                cell.try_borrow()
                    .ok()
                    .is_some_and(|map| map.get(&bid).is_some_and(|c| c.is_ui))
            });
            if is_ui {
                return;
            }
            let frame_url = cef_str_userfree(frame.url());
            if !starts_with_ignore_ascii_case(&frame_url, "chrome-extension://") {
                return;
            }
            // Force V8 main-world context creation synchronously during DidCommitProvisionalLoad
            // (BEFORE Blink parses byte 0 of popup.html / offscreen.html). Inside `frame.v8_context()`,
            // Blink invokes ALL RenderFrameObservers in registration order:
            //   1. CefRenderFrameObserver::DidCreateScriptContext -> our `on_context_created`
            //      (installs `build_extension_popup_shim_js` + `TAB_CAPTURE_MEDIA_SHIM_JS` and sets
            //      `context_created_ = true`).
            //   2. ExtensionFrameHelper::DidCreateScriptContext -> Chromium 150's
            //      `NativeExtensionBindingsSystem::UpdateBindingsForContext` (installs lazy native
            //      bindings on BOTH `globalThis.chrome` and `globalThis.browser`).
            // Once `v8_context()` returns, `context_created_` is ALREADY true and all native bindings
            // are installed, so `execute_java_script` runs synchronously right here — patching every
            // extension API BEFORE `<script src="popup.js">` executes line 1!
            if let Some(v8_ctx) = frame.v8_context() {
                drop(v8_ctx);
                let code = CefString::from(
                    "if (typeof globalThis.__sgRepatchExtApi === 'function') globalThis.__sgRepatchExtApi();",
                );
                let src_url = CefString::from("singularity://init/ext_popup_renderer_repatch.js");
                frame.execute_java_script(Some(&code), Some(&src_url), 0);
            }
        }
    }
}

/// Enables `extensions.ui.developer_mode = true` through Chromium's live `PrefService` via CEF's
/// global `RequestContext` so MV3 extensions using `chrome.userScripts` work without ever editing
/// `Default/Preferences` on disk (which trips Chromium 144+/150 `PrefHashFilter` HMAC protection).
fn enable_cef_extension_developer_mode_pref() {
    let Some(ctx) = request_context_get_global_context() else {
        return;
    };
    let Some(mut val) = value_create() else {
        return;
    };
    if val.set_bool(1) == 0 {
        return;
    }
    let name = CefString::from("extensions.ui.developer_mode");
    let mut err_str = CefString::default();
    let ok = ctx.set_preference(Some(&name), Some(&mut val), Some(&mut err_str));
    if ok == 0 {
        let detail = err_str.to_string();
        if !detail.is_empty() {
            eprintln!(
                "[singularity-cef] set_preference('extensions.ui.developer_mode') skipped: {}",
                detail
            );
        }
    }
}

wrap_browser_process_handler! {
    struct SingularityBrowserProcessHandler {
        context_initialized: Arc<AtomicBool>,
        context_init_signal: Arc<(Mutex<bool>, Condvar)>,
        on_pump: Option<CefPumpCallback>,
        on_relaunch: Option<CefRelaunchCallback>,
    }

    impl BrowserProcessHandler {
        fn on_context_initialized(&self) {
            enable_cef_extension_developer_mode_pref();
            apply_global_doh_config("automatic", "");
            self.context_initialized.store(true, Ordering::Release);
            if let Ok(mut ready) = self.context_init_signal.0.lock() {
                *ready = true;
                self.context_init_signal.1.notify_all();
            }
        }

        fn on_schedule_message_pump_work(&self, delay_ms: i64) {
            self.context_init_signal.1.notify_all();
            if let Some(ref cb) = self.on_pump {
                cb(delay_ms);
            }
        }

        fn on_already_running_app_relaunch(
            &self,
            command_line: Option<&mut CommandLine>,
            current_directory: Option<&CefString>,
        ) -> ::std::os::raw::c_int {
            if let Some(ref cb) = self.on_relaunch {
                let raw_cmdline = command_line
                    .map(|cmd| cef_str_userfree(cmd.command_line_string()))
                    .unwrap_or_default();
                let cwd = current_directory
                    .map(CefString::to_string)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from);
                let (urls, force_new_window) =
                    crate::default_browser::parse_command_line_launch_urls_with_cwd(
                        &raw_cmdline,
                        cwd.as_deref(),
                    );
                cb(urls, force_new_window);
                1
            } else {
                0
            }
        }
    }
}

wrap_app! {
    struct SingularityCefApp {
        extensions_dir: Option<PathBuf>,
        context_initialized: Arc<AtomicBool>,
        context_init_signal: Arc<(Mutex<bool>, Condvar)>,
        on_pump: Option<CefPumpCallback>,
        on_relaunch: Option<CefRelaunchCallback>,
        enable_widevine_drm: bool,
        disable_component_update: bool,
    }

    impl App {
        fn on_before_command_line_processing(
            &self,
            process_type: Option<&CefString>,
            command_line: Option<&mut CommandLine>,
        ) {
            let ptype = process_type.map(CefString::to_string).unwrap_or_default();
            if !ptype.is_empty() {
                return;
            }
            let Some(cmd) = command_line else {
                return;
            };

            // Pure Chromium RAM-optimization & zero-bloat flags (0% Edge):
            // - Preserves Chromium's native process-per-site-instance isolation so heavy SPAs
            //   (e.g. multiple YouTube tabs) never share a single renderer / AudioRendererMixerManager
            //   (avoiding shared-renderer AUDIO_RENDERER_ERROR #371871759 and DevTools breakage)
            // - Disables `BackForwardCache` (saves 30-50% per-tab RAM!) and unused background services
            // - Does NOT force `--enable-zero-copy` on Windows ANGLE/D3D11 (keeps Chromium's
            //   driver-safe GPU/one-copy raster path so Intel/AMD/NVIDIA hybrid GPUs never paint
            //   blank tiles; still available as an opt-in switch in `singularity://flags`)
            let switches = [
                "disable-sync",
                "disable-domain-reliability",
                "disable-breakpad",
                "disable-default-apps",
                "no-first-run",
                "no-default-browser-check",
                "force-dark-mode",
            ];
            for sw in switches {
                cmd.append_switch(Some(&CefString::from(sw)));
            }
            if !self.enable_widevine_drm || self.disable_component_update {
                cmd.append_switch(Some(&CefString::from("disable-component-update")));
            }

            // Disable `FedCm` in CEF Alloy style: Alloy lacks Chrome's native FedCM UI
            // (`IdentityDialogController`), causing Chromium to silently reject/dismiss
            // `navigator.credentials.get({ identity })` (and crash in newer CEF, cef#4373).
            // With `FedCm` disabled, Google Identity Services (`gsi/client` & `gsi/button`)
            // cleanly falls back to the standard OAuth popup + `window.opener.postMessage` flow.
            //
            // Explicitly disable `CalculateNativeWinOcclusion` in CEF Alloy (cef#3638):
            // Chromium's Win32 native occlusion tracker misclassifies Alloy child HWNDs created
            // hidden or stacked with sibling `keep_hot` HWNDs / overlays as occluded, halting DOM
            // layer compositing so sites render as a solid background-color blank viewport.
            // Minimize hiding is already handled natively by `hide_all_browsers_for_minimize()`.
            //
            // CRITICAL (Chromium 150 / crbug/537790296):
            // 1. NEVER disable `RenderDocument` here: in Chromium 150 (`kRenderDocument` is
            //    `FEATURE_ENABLED_BY_DEFAULT` at `kAllFrames`), disabling it forces same-origin
            //    navigations (and reloads) to reuse the same `RenderFrameHost` and `cc::LayerTreeHost`.
            // 2. Explicitly disable `ViewTransitionDelayUnpauseOnTeardown` (in both `--disable-features`
            //    and `--disable-blink-features`): Chromium 150's `ViewTransition::SkipTransition()`
            //    sets `delay_until_visibility_change_` on `cc::ProxyImpl::SetPauseRendering` without
            //    the post-M150 timeout (`crrev.com/c/8158600`), which can leave `cc::Scheduler`
            //    `pause_rendering_ = true` forever (`raf` timeout, zero paints, solid body background
            //    such as `#1b193b` on `loaded.com`) on sites using `@view-transition { navigation: auto; }`.
            let mut disable_feats = "BackForwardCache,FedCm,CalculateNativeWinOcclusion,ViewTransitionDelayUnpauseOnTeardown,OptimizationHints,OptimizationGuideModelDownloading,MediaRouter,DialMediaRouteProvider,Translate,InterestFeedContentSuggestions,AutofillServerCommunication,HeavyAdIntervention,GlobalMediaControls,IPH_ExtensionsZeroStatePromo".to_string();
            // CEF Alloy does not receive Chrome Finch trials, so explicitly enable safe, proven
            // Windows laptop battery-, video-, and PDF-critical Chromium features:
            // - DirectComposition Multi-Plane Video Overlays + D3D11/HEVC HW video decode
            // - Windows 11 EcoQoS for background renderers + intensive background timer throttling
            // - Modern Chromium 150 PDF Viewer (`PdfOopif`, `PdfCr23`, `PdfSearchify`, `PdfUseSkiaRenderer`,
            //   `PdfUseShowSaveFilePicker`): isolated out-of-process PDFium iframe, refreshed CR23 dark UI,
            //   built-in OCR search, GPU Skia vector rendering, and native Save As picker.
            // Note: `ProcessPerSiteUpToMainFrameThreshold`, `MemoryPurgeInBackground`,
            // `ThrottleDisplayNoneAndVisibilityHiddenCrossOriginIframes`, and `FreezeFramesOnVisibility`
            // are intentionally NOT forced here because they trigger shared-renderer audio failures
            // (`AUDIO_RENDERER_ERROR`), blank restored surfaces, and stalled hidden OAuth/Turnstile iframes.
            let mut enable_feats = "PlatformHEVCDecoderSupport,DirectCompositionVideoOverlays,D3D11VideoDecoder,UseEcoQoSForBackgroundProcess,IntensiveWakeUpThrottling,QuickIntensiveTimerThrottlingAfterLoading,PdfOopif,PdfCr23,PdfSearchify,PdfUseSkiaRenderer,PdfUseShowSaveFilePicker,InMemoryCodeCache,UsePersistentCacheForCodeCache,LocalCompileHints,ConsumeCodeCacheOffThread,CompressionDictionaryTransport,HttpCacheNoVarySearch,MemoryCacheStrongReference,SimpleCachePrioritizedCaching,HttpDiskCachePrewarming,SpareRendererForSitePerProcess,UseDnsHttpsSvcb,UseDnsHttpsSvcbAlpn,AsyncDns,HappyEyeballsV3,Prerender2,Prerender2FallbackPrefetchSpecRules,LCPPAutoPreconnectLcpOrigin,CanvasOopRasterization,DirectCompositionLetterboxVideoOptimization".to_string();
            let mut extra_flag_switches: Vec<String> = Vec::new();
            if let Some(roaming_dir) = self.extensions_dir.as_ref().and_then(|d| d.parent()) {
                let flags_toml = roaming_dir.join("flags.toml");
                if let Ok(raw) = std::fs::read_to_string(&flags_toml) {
                    let mut store = singularity_settings_registry::FlagsStore::new();
                    if store.import_toml(&raw).is_ok() {
                        let (ef, df, sws) = store.compile_chromium_args();
                        static BFCACHE_WARNED: AtomicBool = AtomicBool::new(false);
                        let ef: Vec<String> = ef
                            .into_iter()
                            .filter(|f| {
                                let low = f.to_ascii_lowercase();
                                if low == "backforwardcache" || low == "back-forward-cache" {
                                    if !BFCACHE_WARNED.swap(true, Ordering::AcqRel) {
                                        eprintln!("[singularity-cef] Ignoring flags.toml override enabling BackForwardCache in CEF Alloy.");
                                    }
                                    return false;
                                }
                                if low == "vulkan" {
                                    eprintln!("[singularity-cef] Guarded experimental Windows DirectComposition feature '{}' ignored.", f);
                                    return false;
                                }
                                true
                            })
                            .collect();
                        let blocked_zero_copy = ["enable", "zero", "copy"].join("-");
                        let sws: Vec<String> = sws
                            .into_iter()
                            .filter(|sw| {
                                let clean = sw.trim_start_matches('-');
                                let key = clean.split('=').next().unwrap_or("");
                                if key.eq_ignore_ascii_case("back-forward-cache")
                                    || key.eq_ignore_ascii_case("enable-unsafe-swiftshader")
                                    || key.eq_ignore_ascii_case(&blocked_zero_copy)
                                {
                                    eprintln!("[singularity-cef] Ignoring guarded flags.toml switch '{}'.", key);
                                    return false;
                                }
                                true
                            })
                            .collect();
                        if !ef.is_empty() {
                            disable_feats = disable_feats
                                .split(',')
                                .filter(|feat| {
                                    !feat.is_empty()
                                        && !ef.iter().any(|e| e.eq_ignore_ascii_case(feat))
                                })
                                .collect::<Vec<_>>()
                                .join(",");
                        }
                        if !df.is_empty() {
                            enable_feats = enable_feats
                                .split(',')
                                .filter(|feat| {
                                    !feat.is_empty()
                                        && !df.iter().any(|d| d.eq_ignore_ascii_case(feat))
                                })
                                .collect::<Vec<_>>()
                                .join(",");
                        }
                        for f in ef {
                            if !enable_feats.split(',').any(|x| x.eq_ignore_ascii_case(&f)) {
                                if !enable_feats.is_empty() {
                                    enable_feats.push(',');
                                }
                                enable_feats.push_str(&f);
                            }
                        }
                        for f in df {
                            if !disable_feats.split(',').any(|x| x.eq_ignore_ascii_case(&f)) {
                                if !disable_feats.is_empty() {
                                    disable_feats.push(',');
                                }
                                disable_feats.push_str(&f);
                            }
                        }
                        extra_flag_switches = sws;
                    }
                }
            }

            let kv_switches = [
                ("disable-features", disable_feats.as_str()),
                ("enable-features", enable_feats.as_str()),
                (
                    "disable-blink-features",
                    "AutomationControlled,ViewTransitionDelayUnpauseOnTeardown",
                ),
                ("autoplay-policy", "no-user-gesture-required"),
                ("js-flags", "--max-semi-space-size=32"),
                ("disk-cache-size", "2147483647"),
                ("renderer-process-limit", adaptive_renderer_process_limit()),
            ];
            for (k, v) in kv_switches {
                cmd.append_switch_with_value(Some(&CefString::from(k)), Some(&CefString::from(v)));
            }
            for sw in extra_flag_switches {
                let clean = sw.trim_start_matches('-');
                if let Some((k, v)) = clean.split_once('=') {
                    cmd.append_switch_with_value(
                        Some(&CefString::from(k)),
                        Some(&CefString::from(v)),
                    );
                } else if !clean.is_empty() {
                    cmd.append_switch(Some(&CefString::from(clean)));
                }
            }

            if let Some(io_pipes) = cdp_pipe_io_arg() {
                // Zero-restart dynamic Chrome Extensions bridge over private in-process Win32
                // anonymous kernel pipes (zero TCP port, zero external process access).
                // Extensions are synced live via `Extensions.loadUnpacked` / `Extensions.uninstall`
                // so Chromium registers them as `kUnpacked` instead of read-only `kCommandLine`.
                cmd.append_switch(Some(&CefString::from("remote-debugging-pipe")));
                cmd.append_switch_with_value(
                    Some(&CefString::from("remote-debugging-io-pipes")),
                    Some(&CefString::from(io_pipes.as_str())),
                );
                cmd.append_switch(Some(&CefString::from("enable-unsafe-extension-debugging")));
            } else if let Some(ref ext_dir) = self.extensions_dir {
                let enabled = collect_enabled_extension_dirs(ext_dir);
                if !enabled.is_empty() {
                    let joined = enabled
                        .iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join(",");
                    cmd.append_switch_with_value(
                        Some(&CefString::from("load-extension")),
                        Some(&CefString::from(joined.as_str())),
                    );
                }
            }
        }

        fn browser_process_handler(&self) -> Option<BrowserProcessHandler> {
            Some(SingularityBrowserProcessHandler::new(
                Arc::clone(&self.context_initialized),
                Arc::clone(&self.context_init_signal),
                self.on_pump.clone(),
                self.on_relaunch.clone(),
            ))
        }

        fn render_process_handler(&self) -> Option<RenderProcessHandler> {
            Some(SingularityRenderProcessHandler::new())
        }
    }
}

#[cfg(singularity_cef_sandbox)]
extern "C" {
    fn cef_sandbox_info_create() -> *mut core::ffi::c_void;
    fn cef_sandbox_info_destroy(sandbox_info: *mut core::ffi::c_void);
}

fn is_unsafe_no_sandbox_opt_out() -> bool {
    let env_requested = std::env::var("SINGULARITY_ALLOW_UNSAFE_NO_SANDBOX")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    #[cfg(debug_assertions)]
    {
        env_requested
    }
    #[cfg(not(debug_assertions))]
    {
        if env_requested {
            eprintln!(
                "[singularity-cef] SECURITY WARNING: SINGULARITY_ALLOW_UNSAFE_NO_SANDBOX=1 is ignored in release builds."
            );
        }
        false
    }
}

/// RAII wrapper for CEF's Windows `SandboxInfo` (`cef_sandbox_info_create`/`cef_sandbox_info_destroy`).
struct ScopedCefSandboxInfo {
    ptr: *mut core::ffi::c_void,
}

impl ScopedCefSandboxInfo {
    fn new(disable_sandbox: bool) -> Self {
        if disable_sandbox {
            return Self {
                ptr: std::ptr::null_mut(),
            };
        }
        #[cfg(singularity_cef_sandbox)]
        {
            let ptr = unsafe { cef_sandbox_info_create() };
            Self { ptr }
        }
        #[cfg(not(singularity_cef_sandbox))]
        {
            Self {
                ptr: std::ptr::null_mut(),
            }
        }
    }

    fn as_cef_ptr(&self) -> *mut u8 {
        self.ptr.cast::<u8>()
    }

    fn is_active(&self) -> bool {
        !self.ptr.is_null()
    }
}

impl Drop for ScopedCefSandboxInfo {
    fn drop(&mut self) {
        #[cfg(singularity_cef_sandbox)]
        if !self.ptr.is_null() {
            unsafe {
                cef_sandbox_info_destroy(self.ptr);
            }
            self.ptr = std::ptr::null_mut();
        }
    }
}

/// MUST be called at the very entry of `main()` on Windows when `--type=...` is present.
/// Executes the Chromium subprocess (`renderer`, `gpu-process`, `utility`, etc.) cleanly via
/// CEF's native Win32 command-line parser (avoiding `Args::as_cmd_line()`, which loses quoting
/// on Windows paths containing spaces!).
pub fn maybe_run_cef_subprocess() -> Option<i32> {
    // Required in CEF 133+ before calling `execute_process` or `initialize`.
    let _ = api_hash(sys::CEF_API_VERSION_LAST, 0);

    let enable_widevine_drm = std::env::var("SINGULARITY_DISABLE_WIDEVINE")
        .map(|v| v.trim() != "1")
        .unwrap_or(true);
    let args = args::Args::new();
    let mut app = SingularityCefApp::new(
        None,
        Arc::new(AtomicBool::new(false)),
        Arc::new((Mutex::new(false), Condvar::new())),
        None,
        None,
        enable_widevine_drm,
        !enable_widevine_drm,
    );
    let disable_sandbox = is_unsafe_no_sandbox_opt_out();
    let sandbox_info = ScopedCefSandboxInfo::new(disable_sandbox);
    let ret = execute_process(
        Some(args.as_main_args()),
        Some(&mut app),
        sandbox_info.as_cef_ptr(),
    );
    if ret >= 0 {
        Some(ret)
    } else {
        None
    }
}

fn should_reject_inactive_sandbox(
    disable_sandbox: bool,
    sandbox_linked: bool,
    sandbox_active: bool,
    is_debug_build: bool,
) -> bool {
    !disable_sandbox && sandbox_linked && !sandbox_active && !is_debug_build
}

/// RAII guard for the single process-wide Chromium Embedded Framework runtime.
fn adaptive_renderer_process_limit() -> &'static str {
    const GIB: u64 = 1024 * 1024 * 1024;
    let total = SystemMemorySnapshot::capture().total_bytes;
    if total <= 8 * GIB {
        "8"
    } else if total <= 16 * GIB {
        "16"
    } else {
        "24"
    }
}

pub struct CefRuntimeGuard {
    _initialized: bool,
    context_initialized: Arc<AtomicBool>,
    context_init_signal: Arc<(Mutex<bool>, Condvar)>,
    log_path: PathBuf,
    sandbox_info: Option<ScopedCefSandboxInfo>,
}

impl CefRuntimeGuard {
    pub fn initialize(
        profile_dir: &Path,
        extensions_dir: &Path,
        cef_log_path: Option<&Path>,
        verbose_logging: bool,
        enable_widevine_drm: bool,
        on_pump: CefPumpCallback,
        on_relaunch: CefRelaunchCallback,
    ) -> Result<Self, String> {
        let _ = api_hash(sys::CEF_API_VERSION_LAST, 0);
        let _ = std::fs::create_dir_all(profile_dir);

        let effective_widevine_drm = enable_widevine_drm
            && std::env::var("SINGULARITY_DISABLE_WIDEVINE")
                .map(|v| v.trim() != "1")
                .unwrap_or(true);
        let widevine_seeded_locally = if effective_widevine_drm {
            let _ = crate::drm_webview::ensure_cef_widevine_ready(profile_dir);
            crate::drm_webview::inspect_widevine_status(profile_dir).cef_widevine_ready
        } else {
            false
        };

        // Create private in-process Win32 anonymous pipes BEFORE `cef::initialize` so
        // `on_before_command_line_processing` attaches `--remote-debugging-io-pipes`.
        let _ = init_cdp_pipe_bridge();

        let _ = CEF_ROOT_CACHE_DIR.set(profile_dir.to_path_buf());
        let context_initialized = Arc::new(AtomicBool::new(false));
        let context_init_signal = Arc::new((Mutex::new(false), Condvar::new()));
        let args = args::Args::new();
        let mut app = SingularityCefApp::new(
            Some(extensions_dir.to_path_buf()),
            Arc::clone(&context_initialized),
            Arc::clone(&context_init_signal),
            Some(on_pump),
            Some(on_relaunch),
            effective_widevine_drm,
            !effective_widevine_drm || widevine_seeded_locally,
        );

        let profile_str = profile_dir.to_string_lossy().into_owned();
        let exe_path = std::env::current_exe().ok();
        let exe_dir = exe_path.as_ref().and_then(|p| p.parent().map(Path::to_path_buf));
        let resolved_log = cef_log_path
            .map(Path::to_path_buf)
            .unwrap_or_else(|| profile_dir.parent().unwrap_or(profile_dir).join("cef.log"));
        if let Some(parent) = resolved_log.parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        let disable_sandbox = is_unsafe_no_sandbox_opt_out();
        let sandbox_info = ScopedCefSandboxInfo::new(disable_sandbox);
        if should_reject_inactive_sandbox(
            disable_sandbox,
            cfg!(singularity_cef_sandbox),
            sandbox_info.is_active(),
            cfg!(debug_assertions),
        ) {
            teardown_cdp_pipe_bridge();
            return Err(
                "Refusing to start Singularity release build: cef_sandbox.lib is linked but cef_sandbox_info_create returned NULL."
                    .to_string(),
            );
        }
        let no_sandbox_flag: ::std::os::raw::c_int = if disable_sandbox {
            eprintln!(
                "[singularity-cef] SECURITY WARNING: Chromium sandbox disabled via SINGULARITY_ALLOW_UNSAFE_NO_SANDBOX=1 (debug build)."
            );
            1
        } else {
            if !sandbox_info.is_active() {
                eprintln!(
                    "[singularity-cef] SECURITY WARNING: cef_sandbox.lib was not linked into this build; CEF 150 falls back to unsandboxed mode without cef_sandbox.lib or bootstrap.exe."
                );
            }
            0
        };

        let mut settings = Settings {
            no_sandbox: no_sandbox_flag,
            multi_threaded_message_loop: 0,
            external_message_pump: 1,
            windowless_rendering_enabled: 0,
            root_cache_path: CefString::from(profile_str.as_str()),
            cache_path: CefString::from(profile_str.as_str()),
            // Match standard Chrome: persist long-lived cookies with explicit `Expires` in
            // `cache_path` natively, WITHOUT persisting transient session-only CSRF/OAuth cookies
            // across restarts (which triggers `accounts.google.com/CookieMismatch`).
            persist_session_cookies: 0,
            cookieable_schemes_list: CefString::from("chrome-extension"),
            cookieable_schemes_exclude_defaults: 0,
            background_color: CEF_WEB_BACKGROUND_COLOR, // Standard #FFFFFF web canvas (UI/DevTools explicitly set #000000)
            log_file: CefString::from(resolved_log.to_string_lossy().as_ref()),
            log_severity: if verbose_logging {
                LogSeverity::INFO
            } else if cfg!(debug_assertions) {
                LogSeverity::WARNING
            } else {
                LogSeverity::ERROR
            },
            ..Default::default()
        };
        if let Some(ref exe) = exe_path {
            settings.browser_subprocess_path = CefString::from(exe.to_string_lossy().as_ref());
        }
        if let Some(ref dir) = exe_dir {
            settings.resources_dir_path = CefString::from(dir.to_string_lossy().as_ref());
            let loc_dir = dir.join("locales");
            if loc_dir.is_dir() {
                settings.locales_dir_path = CefString::from(loc_dir.to_string_lossy().as_ref());
            }
        }

        let ok = initialize(
            Some(args.as_main_args()),
            Some(&settings),
            Some(&mut app),
            sandbox_info.as_cef_ptr(),
        );
        if ok == 0 {
            teardown_cdp_pipe_bridge();
            let code = get_exit_code();
            return Err(format!(
                "CEF Chromium runtime initialization failed (exit_code={}, another instance may own this profile).",
                code
            ));
        }
        mark_cdp_pipe_handles_transferred();
        Ok(Self {
            _initialized: true,
            context_initialized,
            context_init_signal,
            log_path: resolved_log,
            sandbox_info: Some(sandbox_info),
        })
    }

    /// Pumps CEF until `BrowserProcessHandler::on_context_initialized()` fires so browsers are
    /// NEVER created before Chromium's BrowserContext & Mojo channels are ready.
    pub fn wait_for_context_initialized(&self, timeout: std::time::Duration) -> bool {
        let start = std::time::Instant::now();
        while !self.context_initialized.load(Ordering::Acquire) {
            pump_cef_message_loop();
            if self.context_initialized.load(Ordering::Acquire) {
                return true;
            }
            if start.elapsed() >= timeout {
                return false;
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            let wait_dur = remaining.min(std::time::Duration::from_millis(1));
            if let Ok(guard) = self.context_init_signal.0.lock() {
                if !*guard {
                    let _ = self.context_init_signal.1.wait_timeout(guard, wait_dur);
                }
            }
        }
        true
    }

    pub fn is_context_initialized(&self) -> bool {
        self.context_initialized.load(Ordering::Acquire)
    }

    pub fn log_path(&self) -> &Path {
        &self.log_path
    }
}

impl Drop for CefRuntimeGuard {
    fn drop(&mut self) {
        if self._initialized {
            // Tear down the CDP pipe bridge and release all thread-local CEF FFI callback
            // wrappers STRICTLY BEFORE `cef::shutdown()` so none survive past `libcef.dll` teardown.
            teardown_cdp_pipe_bridge();
            drain_cef_thread_local_callbacks();
            shutdown();
        }
        // Release the Windows sandbox context STRICTLY after `cef::shutdown()`.
        drop(self.sandbox_info.take());
    }
}

thread_local! {
    static IN_CEF_PUMP: Cell<bool> = const { Cell::new(false) };
    static PUMP_AGAIN: Cell<bool> = const { Cell::new(false) };
    static PUMP_NEEDS_RESCHEDULE: Cell<bool> = const { Cell::new(false) };
}

struct PumpReentrantReset;
impl Drop for PumpReentrantReset {
    fn drop(&mut self) {
        IN_CEF_PUMP.with(|f| f.set(false));
    }
}

/// Called from `on_schedule_message_pump_work(delay_ms <= 0)`. When invoked synchronously on the
/// UI thread while already inside `pump_cef_message_loop()`, marks `PUMP_AGAIN` and returns `true`
/// so the caller skips a redundant Win32 `PostMessageW` / `tao` event-loop round-trip.
pub fn mark_cef_pump_work_pending() -> bool {
    if IN_CEF_PUMP.with(|f| f.get()) {
        PUMP_AGAIN.with(|f| f.set(true));
        true
    } else {
        false
    }
}

/// Returns `true` (and clears the flag) if the previous `pump_cef_message_loop()` call exited its
/// iteration/time budget with more immediate Chromium work still queued, so the event loop MUST
/// immediately re-post `WinEvent::CefPump(0)` instead of sleeping until the fallback ceiling.
pub fn take_cef_pump_needs_reschedule() -> bool {
    PUMP_NEEDS_RESCHEDULE.with(|f| f.replace(false))
}

/// Runs re-entrancy-safe iterations of CEF's external message pump on the main UI thread,
/// capped to 4 iterations and an 8 ms time budget so Chromium bursts never starve Win32 input/paint.
pub fn pump_cef_message_loop() {
    if IN_CEF_PUMP.with(|f| f.get()) {
        PUMP_AGAIN.with(|f| f.set(true));
        return;
    }
    PUMP_NEEDS_RESCHEDULE.with(|f| f.set(false));
    let started = std::time::Instant::now();
    for i in 0..4 {
        PUMP_AGAIN.with(|f| f.set(false));
        IN_CEF_PUMP.with(|f| f.set(true));
        let _reset = PumpReentrantReset;
        do_message_loop_work();
        drop(_reset);
        if !PUMP_AGAIN.with(|f| f.get()) {
            return;
        }
        if i > 0 && started.elapsed() >= std::time::Duration::from_millis(8) {
            break;
        }
    }
    if PUMP_AGAIN.with(|f| f.replace(false)) {
        PUMP_NEEDS_RESCHEDULE.with(|f| f.set(true));
    }
}

/// Allows/disables nested Chromium task processing during native Win32 modal loops (drag/menus).
pub fn set_cef_nestable_tasks_allowed(allowed: bool) {
    set_nestable_tasks_allowed(if allowed { 1 } else { 0 });
}

/// Creates a pure in-memory incognito Chromium `RequestContext` (zero disk cookies or history).
pub fn create_incognito_request_context() -> Option<RequestContext> {
    let settings = RequestContextSettings {
        cache_path: CefString::default(),
        persist_session_cookies: 0,
        ..Default::default()
    };
    request_context_create_context(Some(&settings), None)
}

wrap_request_context_handler! {
    struct UiContextInitHandler {
        ready: Arc<AtomicBool>,
    }
    impl RequestContextHandler {
        fn on_request_context_initialized(&self, _request_context: Option<&mut RequestContext>) {
            self.ready.store(true, Ordering::Release);
        }
    }
}

/// Creates a dedicated Chromium `RequestContext` exclusively for Singularity's internal UI shell
/// (`ui_browser`) and floating UI popovers (`/popover`), backed by a persistent `ui_cache` child
/// directory under `root_cache_path` (with an automatic in-memory OTR fallback on init timeout).
///
/// Security & rendering isolation:
/// - Keeps `singularity_sid` strictly isolated from browsing cookies (clearing web cookies can
///   never evict the UI shell session cookie), while normal web tabs on `localhost`/`127.0.0.1`
///   remain in the default `RequestContext` so developer extensions keep working there.
pub fn create_ui_shell_request_context() -> Option<RequestContext> {
    let ui_cache_dir = CEF_ROOT_CACHE_DIR
        .get()
        .map(|root| root.join("ui_cache"))
        .filter(|dir| std::fs::create_dir_all(dir).is_ok());
    let has_disk_cache = ui_cache_dir.is_some();
    let cache_path = match ui_cache_dir {
        Some(ref dir) => CefString::from(dir.to_string_lossy().as_ref()),
        None => CefString::default(),
    };
    let settings = RequestContextSettings {
        cache_path,
        persist_session_cookies: 0,
        ..Default::default()
    };
    let ready = Arc::new(AtomicBool::new(false));
    let mut handler = UiContextInitHandler::new(Arc::clone(&ready));
    let ctx = request_context_create_context(Some(&settings), Some(&mut handler));
    if ctx.is_some() && has_disk_cache {
        let start = std::time::Instant::now();
        while !ready.load(Ordering::Acquire) && start.elapsed() < std::time::Duration::from_secs(3)
        {
            pump_cef_message_loop();
            if ready.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        if !ready.load(Ordering::Acquire) {
            eprintln!(
                "[singularity-cef] ui_cache RequestContext did not initialize within 3s; falling back to in-memory OTR UI context."
            );
            let otr_settings = RequestContextSettings {
                cache_path: CefString::default(),
                persist_session_cookies: 0,
                ..Default::default()
            };
            return request_context_create_context(Some(&otr_settings), None);
        }
    }
    ctx
}

/// Creates a persistent isolated Chromium `RequestContext` backed by `cache_path` (for
/// multi-profiles and Multi-Account Container tabs with isolated cookies/storage).
pub fn create_isolated_request_context(cache_path: &Path) -> Option<RequestContext> {
    let _ = std::fs::create_dir_all(cache_path);
    let path_str = cache_path.to_string_lossy();
    let settings = RequestContextSettings {
        cache_path: CefString::from(path_str.as_ref()),
        persist_session_cookies: 0,
        ..Default::default()
    };
    request_context_create_context(Some(&settings), None)
}

/// Applies a live Chromium `"proxy"` preference (`system`, `fixed_servers`, or `pac_script`) to
/// the given CEF `RequestContext` without restarting the browser. Must run on the CEF UI thread.
pub fn apply_proxy_config_to_request_context(
    ctx: &RequestContext,
    spec: &crate::mullvad_cli::CefProxySpec,
) -> Result<(), String> {
    let mut dict = dictionary_value_create()
        .ok_or_else(|| "CEF dictionary_value_create returned None".to_string())?;
    match spec {
        crate::mullvad_cli::CefProxySpec::System => {
            let _ = dict.set_string(
                Some(&CefString::from("mode")),
                Some(&CefString::from("system")),
            );
        }
        crate::mullvad_cli::CefProxySpec::FixedServers {
            server,
            bypass_list,
        } => {
            let _ = dict.set_string(
                Some(&CefString::from("mode")),
                Some(&CefString::from("fixed_servers")),
            );
            let _ = dict.set_string(
                Some(&CefString::from("server")),
                Some(&CefString::from(server.as_str())),
            );
            if !bypass_list.is_empty() {
                let _ = dict.set_string(
                    Some(&CefString::from("bypass_list")),
                    Some(&CefString::from(bypass_list.as_str())),
                );
            }
        }
        crate::mullvad_cli::CefProxySpec::PacScript { pac_url } => {
            let _ = dict.set_string(
                Some(&CefString::from("mode")),
                Some(&CefString::from("pac_script")),
            );
            let _ = dict.set_string(
                Some(&CefString::from("pac_url")),
                Some(&CefString::from(pac_url.as_str())),
            );
        }
    }
    let mut val =
        value_create().ok_or_else(|| "CEF value_create returned None".to_string())?;
    if val.set_dictionary(Some(&mut dict)) == 0 {
        return Err("CEF Value::set_dictionary failed".to_string());
    }
    let mut err_str = CefString::default();
    let ok = ctx.set_preference(
        Some(&CefString::from("proxy")),
        Some(&mut val),
        Some(&mut err_str),
    );
    if ok == 0 {
        let detail = err_str.to_string();
        return Err(if detail.is_empty() {
            "CEF set_preference('proxy') returned 0".to_string()
        } else {
            detail
        });
    }
    Ok(())
}

/// Applies native Chromium DNS-over-HTTPS preferences (`dns_over_https.mode` and
/// `dns_over_https.templates`) to the specified `RequestContext`.
pub fn apply_doh_config_to_request_context(ctx: &RequestContext, mode: &str, templates: &str) {
    let mut mode_val = match value_create() {
        Some(v) => v,
        None => return,
    };
    if mode_val.set_string(Some(&CefString::from(mode))) != 0 {
        let mut err = CefString::default();
        let _ = ctx.set_preference(
            Some(&CefString::from("dns_over_https.mode")),
            Some(&mut mode_val),
            Some(&mut err),
        );
    }
    let mut tpl_val = match value_create() {
        Some(v) => v,
        None => return,
    };
    if tpl_val.set_string(Some(&CefString::from(templates))) != 0 {
        let mut err = CefString::default();
        let _ = ctx.set_preference(
            Some(&CefString::from("dns_over_https.templates")),
            Some(&mut tpl_val),
            Some(&mut err),
        );
    }
}

/// Applies native Chromium DNS-over-HTTPS preferences to the global default `RequestContext`.
pub fn apply_global_doh_config(mode: &str, templates: &str) {
    if let Some(ctx) = request_context_get_global_context() {
        apply_doh_config_to_request_context(&ctx, mode, templates);
    }
}

/// Applies a live Chromium `"proxy"` preference to CEF's global default `RequestContext`.
pub fn apply_global_proxy_config(
    spec: &crate::mullvad_cli::CefProxySpec,
) -> Result<(), String> {
    let ctx = request_context_get_global_context()
        .ok_or_else(|| "CEF request_context_get_global_context returned None".to_string())?;
    apply_proxy_config_to_request_context(&ctx, spec)
}

/// Returns `true` for internal/in-memory browser schemes that never emit outbound network traffic
/// (must only be called AFTER `is_blocked_local_ipc_url` has rejected `file://` and local-IPC blobs).
fn is_internal_or_non_network_cef_url(url: &str) -> bool {
    let trimmed = url.trim();
    starts_with_ignore_ascii_case(trimmed, "chrome-extension://")
        || starts_with_ignore_ascii_case(trimmed, "chrome-untrusted://")
        || trimmed.eq_ignore_ascii_case("about:blank")
        || trimmed.eq_ignore_ascii_case("about:srcdoc")
        || starts_with_ignore_ascii_case(trimmed, "data:")
        || starts_with_ignore_ascii_case(trimmed, "blob:")
        || starts_with_ignore_ascii_case(trimmed, "javascript:")
        || starts_with_ignore_ascii_case(trimmed, "devtools://")
        || starts_with_ignore_ascii_case(trimmed, "chrome-devtools://")
}

fn is_chrome_pdf_viewer_context_url(url: &str) -> bool {
    let trimmed = url.trim();
    starts_with_ignore_ascii_case(
        trimmed,
        "chrome-extension://mhjfbmdgcfjbbpaeojofohoefgiehjai/",
    ) || starts_with_ignore_ascii_case(trimmed, "chrome-untrusted://")
}

fn is_local_pdf_file_url(url: &str) -> bool {
    let trimmed = url.trim();
    if !starts_with_ignore_ascii_case(trimmed, "file:///") {
        return false;
    }
    let path_part = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    path_part
        .rsplit('.')
        .next()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pdf"))
}

fn is_web_or_untrusted_origin_url(url: &str) -> bool {
    let trimmed = url.trim();
    starts_with_ignore_ascii_case(trimmed, "http://")
        || starts_with_ignore_ascii_case(trimmed, "https://")
        || starts_with_ignore_ascii_case(trimmed, "ws://")
        || starts_with_ignore_ascii_case(trimmed, "wss://")
        || starts_with_ignore_ascii_case(trimmed, "data:")
        || starts_with_ignore_ascii_case(trimmed, "blob:")
}

/// Strictly authorizes `file:///` navigations and same-directory subresources ONLY for local
/// browser documents explicitly launched via the OS shell / CLI (`AUTHORIZED_LOCAL_BROWSER_FILES`),
/// while unconditionally rejecting any `file:///` access initiated from an untrusted web origin.
fn is_allowed_authorized_local_file_nav(
    target_url: &str,
    context_url: Option<&str>,
    is_main_frame: bool,
) -> bool {
    let trimmed = target_url.trim();
    if !starts_with_ignore_ascii_case(trimmed, "file:///") {
        return false;
    }
    if let Some(ctx) = context_url.map(str::trim).filter(|s| !s.is_empty()) {
        if is_web_or_untrusted_origin_url(ctx) {
            return false;
        }
        if !is_main_frame {
            if is_chrome_pdf_viewer_context_url(ctx) && is_local_pdf_file_url(trimmed) {
                return crate::default_browser::is_authorized_local_file_document_url(trimmed);
            }
            return crate::default_browser::is_authorized_local_file_subresource_url(trimmed, ctx);
        }
        if starts_with_ignore_ascii_case(ctx, "file:///") {
            return crate::default_browser::is_authorized_local_file_document_url(trimmed)
                && crate::default_browser::is_authorized_local_file_subresource_url(trimmed, ctx);
        }
    } else if !is_main_frame {
        // Chromium's PdfOopif / MimeHandlerView stream loader may request the explicitly authorized
        // local `.pdf` subresource without populating a referrer/first-party URL.
        return is_local_pdf_file_url(trimmed)
            && crate::default_browser::is_authorized_local_file_document_url(trimmed);
    }
    crate::default_browser::is_authorized_local_file_document_url(trimmed)
}

/// Fail-closed Mullvad Kill-Switch / Emergency Lockdown evaluation for CEF web requests.
/// Permits UI shell (`is_ui`), non-network internal schemes, and explicitly authorized OS-launched
/// local browser files while enforcing `AtomicSocketKillSwitch::authorize_outbound_packet`.
fn is_url_blocked_by_kill_switch(
    is_ui: bool,
    url: &str,
    kill_switch: &AtomicSocketKillSwitch,
) -> bool {
    if is_ui
        || is_internal_or_non_network_cef_url(url)
        || (starts_with_ignore_ascii_case(url.trim(), "file:///")
            && crate::default_browser::is_any_authorized_local_file_path_url(url))
    {
        return false;
    }
    if let Some((host, _)) = parse_http_or_ws_host_port(url, true) {
        return kill_switch.authorize_outbound_packet(&host).is_err();
    }
    kill_switch.is_emergency_lockdown()
        || (kill_switch.is_strict_enabled() && !kill_switch.is_tunnel_established())
}

type ExtDomainsCacheEntry = (PathBuf, u64, Arc<HashSet<String>>);

static EXT_DOMAINS_CACHE: OnceLock<RwLock<Option<ExtDomainsCacheEntry>>> = OnceLock::new();
static ADBLOCK_DISABLED_DOMAINS_CACHE: OnceLock<RwLock<(u64, Arc<Vec<String>>)>> =
    OnceLock::new();
static CACHED_GPC_ENABLED: AtomicBool = AtomicBool::new(true);
static CACHED_HTTPS_ONLY: AtomicBool = AtomicBool::new(false);
static PRIVACY_CACHE_UPDATED_MS: AtomicU64 = AtomicU64::new(0);

/// Extended WAF/anti-bot challenge host allowlist adding DataDome, Akamai, and PerimeterX
/// alongside Cloudflare Turnstile / hCaptcha / reCAPTCHA / Arkose.
fn is_trusted_antibot_host_extended(host: &str) -> bool {
    if crate::common::is_trusted_antibot_challenge_host(host) {
        return true;
    }
    let h = host
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    const EXTRA_SUFFIXES: &[&str] = &[
        "captcha-delivery.com",
        "datadome.co",
        "geo.captcha-delivery.com",
        "px-cdn.net",
        "perimeterx.net",
        "px-cloud.net",
    ];
    EXTRA_SUFFIXES
        .iter()
        .any(|sfx| h == *sfx || h.ends_with(&format!(".{sfx}")))
}

/// Extended WAF challenge main-frame response detector covering Cloudflare Managed Challenge,
/// DataDome, Akamai Bot Manager (`_abck`/`bm_sz`), and PerimeterX.
fn is_waf_challenge_response_extended(
    status: i32,
    cf_mitigated: &str,
    server: &str,
    x_datadome: &str,
    x_px: &str,
    set_cookie: &str,
) -> bool {
    if crate::common::is_cloudflare_challenge_response(status, cf_mitigated, server) {
        return true;
    }
    if !x_datadome.trim().is_empty() || !x_px.trim().is_empty() {
        return true;
    }
    let srv = server.to_ascii_lowercase();
    if (status == 403 || status == 429 || status == 503)
        && (srv.contains("datadome") || srv.contains("akamai") || srv.contains("perimeterx"))
    {
        return true;
    }
    let sc = set_cookie.to_ascii_lowercase();
    sc.contains("_abck=") || sc.contains("bm_sz=")
}

/// Push-updates the lock-free `adblock_disabled_domains` snapshot so CEF IO threads never block
/// on `shared_shell.lock()` after settings/shield changes.
pub fn push_adblock_disabled_domains(domains: &[String]) {
    update_adblock_disabled_domains_cache(domains, monotonic_millis());
}

/// Push-updates the cached GPC and HTTPS-upgrade privacy flags for lock-free CEF IO reads.
pub fn push_privacy_flags(gpc_enabled: bool, https_only: bool) {
    CACHED_GPC_ENABLED.store(gpc_enabled, Ordering::Relaxed);
    CACHED_HTTPS_ONLY.store(https_only, Ordering::Relaxed);
    PRIVACY_CACHE_UPDATED_MS.store(monotonic_millis(), Ordering::Release);
}

/// Invalidates the cached per-site `adblock_disabled_domains` snapshot so site toggles take
/// immediate effect on the CEF IO/network thread.
pub fn invalidate_adblock_disabled_domains_cache() {
    if let Some(lock) = ADBLOCK_DISABLED_DOMAINS_CACHE.get() {
        if let Ok(mut guard) = lock.write() {
            guard.0 = 0;
        }
    }
}

/// Invalidates the cached GPC / HTTPS-upgrade privacy flags so settings changes apply immediately.
pub fn invalidate_privacy_flags_cache() {
    PRIVACY_CACHE_UPDATED_MS.store(0, Ordering::Release);
}

fn is_adblock_disabled_for_host(host: &str, disabled_domains: &[String]) -> bool {
    let h = host.trim().trim_end_matches('.');
    if h.is_empty() || disabled_domains.is_empty() {
        return false;
    }
    let h_bare = h.strip_prefix("www.").unwrap_or(h);
    disabled_domains.iter().any(|d| {
        let clean = d.trim().trim_start_matches('.').trim_end_matches('.');
        !clean.is_empty()
            && (host_matches_domain_ci(h, clean)
                || clean
                    .strip_prefix("www.")
                    .is_some_and(|bare| h_bare.eq_ignore_ascii_case(bare)))
    })
}

fn update_adblock_disabled_domains_cache(domains: &[String], now_ms: u64) {
    let lock =
        ADBLOCK_DISABLED_DOMAINS_CACHE.get_or_init(|| RwLock::new((0, Arc::new(Vec::new()))));
    if let Ok(mut guard) = lock.write() {
        *guard = (now_ms, Arc::new(domains.to_vec()));
    }
}

fn cached_adblock_disabled_domains(
    shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
) -> Arc<Vec<String>> {
    const ADBLOCK_DISABLED_TTL_MS: u64 = 5_000;
    let now = monotonic_millis();
    let lock =
        ADBLOCK_DISABLED_DOMAINS_CACHE.get_or_init(|| RwLock::new((0, Arc::new(Vec::new()))));
    if let Ok(guard) = lock.read() {
        if guard.0 != 0 && now.saturating_sub(guard.0) < ADBLOCK_DISABLED_TTL_MS {
            return Arc::clone(&guard.1);
        }
    }
    // Non-blocking try_lock on CEF IO thread: never stall Chromium's network stack behind UI locks.
    if let Ok(shell) = shared_shell.try_lock() {
        let fresh = Arc::new(shell.roaming.profile.adblock_disabled_domains.clone());
        if let Ok(mut guard) = lock.write() {
            *guard = (now, Arc::clone(&fresh));
        }
        return fresh;
    }
    lock.read()
        .map(|g| Arc::clone(&g.1))
        .unwrap_or_else(|_| Arc::new(Vec::new()))
}

fn invalidate_extension_host_domains_cache() {
    if let Some(lock) = EXT_DOMAINS_CACHE.get() {
        if let Ok(mut guard) = lock.write() {
            *guard = None;
        }
    }
}

/// O(1) label-walk host suffix matcher against an immutable extension host domain set.
fn host_matches_ext_domain_set(host: &str, domains: &HashSet<String>) -> bool {
    if domains.is_empty() {
        return false;
    }
    let trimmed = host.trim().trim_start_matches('.').trim_end_matches('.');
    if trimmed.is_empty() {
        return false;
    }
    let lower: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    };
    let mut candidate = lower.as_ref();
    loop {
        if domains.contains(candidate) {
            return true;
        }
        let Some((_, next)) = candidate.split_once('.') else {
            return false;
        };
        if next.is_empty() {
            return false;
        }
        candidate = next;
    }
}

/// Returns the enabled extensions' declared host domains as a shared `Arc<HashSet<String>>` using
/// a concurrent `RwLock` with a 5-minute TTL (invalidated immediately on dynamic load/unload) so
/// Chromium's IO thread never performs periodic disk scans or contends on `shell_mutex`.
fn cached_extension_host_domains(roaming_root: &Path) -> Arc<HashSet<String>> {
    const EXT_DOMAINS_TTL_MS: u64 = 300_000;
    let now = monotonic_millis();
    let lock = EXT_DOMAINS_CACHE.get_or_init(|| RwLock::new(None));
    if let Ok(guard) = lock.read() {
        if let Some((ref cached_root, ts, ref domains)) = *guard {
            if cached_root == roaming_root && now.saturating_sub(ts) < EXT_DOMAINS_TTL_MS {
                return Arc::clone(domains);
            }
        }
    }
    let raw = crate::extensions::collect_installed_extension_host_domains(roaming_root);
    let fresh: Arc<HashSet<String>> = Arc::new(
        raw.into_iter()
            .filter_map(|d| {
                let c = d.trim().trim_start_matches('.').trim_end_matches('.');
                if c.is_empty() {
                    None
                } else {
                    Some(c.to_ascii_lowercase())
                }
            })
            .collect(),
    );
    if let Ok(mut guard) = lock.write() {
        *guard = Some((roaming_root.to_path_buf(), now, Arc::clone(&fresh)));
    }
    fresh
}

fn read_privacy_flags_from_shell(shell: &SingularityBrowserShell) -> (bool, bool) {
    let gpc = matches!(
        shell
            .core
            .settings
            .get("privacy.gpc_signal")
            .map(|e| &e.current_value),
        Some(singularity_settings_registry::schema::SettingValue::Bool(true))
    );
    let shields_enabled = !matches!(
        shell
            .core
            .settings
            .get("shields.global.enabled")
            .map(|e| &e.current_value),
        Some(singularity_settings_registry::schema::SettingValue::Bool(false))
    );
    let shields_https_upgrade = shields_enabled
        && matches!(
            shell
                .core
                .settings
                .get("shields.global.upgrade_connections_to_https")
                .map(|e| &e.current_value),
            Some(singularity_settings_registry::schema::SettingValue::Text(s))
                if s.eq_ignore_ascii_case("strict") || s.eq_ignore_ascii_case("standard")
        );
    let https_only = matches!(
        shell
            .core
            .settings
            .get("privacy.https_only_mode")
            .map(|e| &e.current_value),
        Some(singularity_settings_registry::schema::SettingValue::Bool(true))
    ) || shields_https_upgrade;
    let now = monotonic_millis();
    CACHED_GPC_ENABLED.store(gpc, Ordering::Relaxed);
    CACHED_HTTPS_ONLY.store(https_only, Ordering::Relaxed);
    PRIVACY_CACHE_UPDATED_MS.store(now, Ordering::Release);
    update_adblock_disabled_domains_cache(&shell.roaming.profile.adblock_disabled_domains, now);
    (gpc, https_only)
}

fn cached_privacy_flags(shared_shell: &Arc<Mutex<SingularityBrowserShell>>) -> (bool, bool) {
    const PRIVACY_TTL_MS: u64 = 5_000;
    let now = monotonic_millis();
    let updated = PRIVACY_CACHE_UPDATED_MS.load(Ordering::Acquire);
    if updated != 0 && now.saturating_sub(updated) < PRIVACY_TTL_MS {
        return (
            CACHED_GPC_ENABLED.load(Ordering::Relaxed),
            CACHED_HTTPS_ONLY.load(Ordering::Relaxed),
        );
    }
    // Non-blocking try_lock on CEF IO thread: never stall Chromium's network stack behind UI locks.
    if let Ok(shell) = shared_shell.try_lock() {
        read_privacy_flags_from_shell(&shell)
    } else {
        (
            CACHED_GPC_ENABLED.load(Ordering::Relaxed),
            CACHED_HTTPS_ONLY.load(Ordering::Relaxed),
        )
    }
}

#[derive(Clone, Debug)]
struct TrackedDownload {
    url: String,
    filename: String,
    path: String,
    last_emit_ms: u64,
    last_paused: bool,
    emitted_once: bool,
    started_emitted: bool,
    speed_estimator: singularity_core::DownloadSpeedEstimator,
}

static SHARED_TRACKED_DOWNLOADS: OnceLock<Arc<Mutex<HashMap<u32, TrackedDownload>>>> =
    OnceLock::new();

fn shared_tracked_downloads() -> Arc<Mutex<HashMap<u32, TrackedDownload>>> {
    Arc::clone(SHARED_TRACKED_DOWNLOADS.get_or_init(|| Arc::new(Mutex::new(HashMap::new()))))
}

pub fn clear_shared_tracked_downloads() {
    if let Some(shared) = SHARED_TRACKED_DOWNLOADS.get() {
        if let Ok(mut map) = shared.lock() {
            map.clear();
        }
    }
}

#[derive(Clone)]
struct ClientConfig {
    is_ui: bool,
    is_ext_popup: bool,
    ext_auto_resize: bool,
    is_standalone_popup: bool,
    is_private: bool,
    tab_id: Arc<AtomicU64>,
    bind_port: u16,
    sink: CefEventSink,
    shared_shell: Arc<Mutex<SingularityBrowserShell>>,
    roaming_root: Arc<PathBuf>,
    kill_switch: Arc<AtomicSocketKillSwitch>,
    download_resolver: CefDownloadResolver,
    downloads: Arc<Mutex<HashMap<u32, TrackedDownload>>>,
    tab_adblocked_count: Arc<AtomicU64>,
    last_user_gesture_ms: Arc<AtomicU64>,
    restored_session_load: Arc<AtomicBool>,
    has_finished_document_load: Arc<AtomicBool>,
    cf_challenge_active: Arc<AtomicBool>,
    spawned_at_ms: Arc<AtomicU64>,
    no_gesture_urls: Arc<Mutex<HashMap<String, u64>>>,
    last_drag_files: TimedDragFilesSlot,
    last_drag_data_image: Arc<Mutex<Option<(std::time::Instant, String)>>>,
    browser_initiated_local_file: Arc<Mutex<Option<(std::time::Instant, String)>>>,
    active_local_file_doc: Arc<Mutex<Option<String>>>,
}

type TimedDragFilesSlot = Arc<Mutex<Option<(std::time::Instant, Vec<PathBuf>)>>>;

fn normalize_local_file_nav_match_key(url: &str) -> Option<String> {
    let path = crate::default_browser::decode_cli_local_file_url_to_path(url)?;
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    Some(stripped.replace('\\', "/").to_ascii_lowercase())
}

impl ClientConfig {
    #[inline]
    fn tab_id(&self) -> u64 {
        self.tab_id.load(Ordering::Acquire)
    }

    #[inline]
    fn spawned_at_ms(&self) -> u64 {
        self.spawned_at_ms.load(Ordering::Acquire)
    }

    fn mark_browser_initiated_local_file(&self, url: &str) {
        if let Some(key) = normalize_local_file_nav_match_key(url) {
            if let Ok(mut g) = self.browser_initiated_local_file.lock() {
                *g = Some((std::time::Instant::now(), key));
            }
        } else if let Ok(mut g) = self.browser_initiated_local_file.lock() {
            *g = None;
        }
    }

    fn matches_browser_initiated_local_file(&self, url: &str) -> bool {
        let Some(want_key) = normalize_local_file_nav_match_key(url) else {
            return false;
        };
        let Ok(mut guard) = self.browser_initiated_local_file.lock() else {
            return false;
        };
        if let Some((ts, ref key)) = *guard {
            if ts.elapsed() > std::time::Duration::from_secs(15) {
                *guard = None;
                return false;
            }
            return key == &want_key;
        }
        false
    }

    fn set_active_local_file_doc(&self, url: Option<String>) {
        if let Ok(mut g) = self.active_local_file_doc.lock() {
            *g = url;
        }
    }

    fn active_local_file_doc_url(&self) -> Option<String> {
        self.active_local_file_doc
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    fn record_drag_files(&self, paths: Vec<PathBuf>) {
        if let Ok(mut g) = self.last_drag_files.lock() {
            *g = if paths.is_empty() {
                None
            } else {
                Some((std::time::Instant::now(), paths))
            };
        }
        if let Ok(mut g) = self.last_drag_data_image.lock() {
            *g = None;
        }
    }

    fn record_drag_data_image(&self, data_url: String) {
        if let Ok(mut g) = self.last_drag_data_image.lock() {
            *g = Some((std::time::Instant::now(), data_url));
        }
        if let Ok(mut g) = self.last_drag_files.lock() {
            *g = None;
        }
    }

    fn clear_drag_cache(&self) {
        if let Ok(mut g) = self.last_drag_files.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.last_drag_data_image.lock() {
            *g = None;
        }
    }

    fn consume_matching_drag_file(&self, candidate: &Path) -> Option<PathBuf> {
        let want_key = normalize_windows_path_key(candidate);
        let mut guard = self.last_drag_files.lock().ok()?;
        let (ts, paths) = guard.as_mut()?;
        if ts.elapsed() > std::time::Duration::from_secs(DRAG_DROP_CORRELATION_TTL_SECS) {
            *guard = None;
            return None;
        }
        let pos = paths
            .iter()
            .position(|p| normalize_windows_path_key(p) == want_key)?;
        let matched = paths.remove(pos);
        if paths.is_empty() {
            *guard = None;
        }
        Some(matched)
    }

    fn consume_matching_drag_data_image(&self, candidate: &str) -> Option<String> {
        let mut guard = self.last_drag_data_image.lock().ok()?;
        let (ts, saved) = guard.as_ref()?;
        if ts.elapsed() > std::time::Duration::from_secs(DRAG_DROP_CORRELATION_TTL_SECS) {
            *guard = None;
            return None;
        }
        if saved == candidate {
            let (_, matched) = guard.take()?;
            Some(matched)
        } else {
            None
        }
    }

    fn is_blocked_by_kill_switch(&self, url: &str) -> bool {
        is_url_blocked_by_kill_switch(self.is_ui, url, &self.kill_switch)
    }

    fn is_blocked_main_frame_by_adblocker(&self, url: &str) -> bool {
        if self.is_ui || self.is_ext_popup || is_internal_or_non_network_cef_url(url) {
            return false;
        }
        let Some((host, _)) = parse_http_host_port(url) else {
            return false;
        };
        if is_local_or_ambiguous_host(&host) {
            return false;
        }
        let disabled = cached_adblock_disabled_domains(&self.shared_shell);
        if is_adblock_disabled_for_host(&host, &disabled) {
            return false;
        }
        let ext_domains = cached_extension_host_domains(&self.roaming_root);
        if host_matches_ext_domain_set(&host, &ext_domains) {
            return false;
        }
        matches!(
            crate::adblock_cache::evaluate_request(
                &self.shared_shell,
                url,
                &host,
                &host,
                NetworkResourceType::MainFrameDocument,
            ),
            FilterDecision::BlockedByDomainRule(_) | FilterDecision::BlockedByPatternRule(_)
        )
    }

    fn record_user_gesture(&self) {
        self.restored_session_load.store(false, Ordering::Release);
        self.last_user_gesture_ms
            .store(monotonic_millis(), Ordering::Release);
    }

    fn should_block_restored_startup_download(&self, url: &str, original_url: &str) -> bool {
        let restored = self.restored_session_load.load(Ordering::Acquire);
        if !restored {
            return false;
        }
        let has_gesture = self.has_verified_user_gesture(url, original_url);
        let finished_doc = self.has_finished_document_load.load(Ordering::Acquire);
        let elapsed_ms = monotonic_millis().saturating_sub(self.spawned_at_ms());
        let check_url = if !url.trim().is_empty() {
            url
        } else {
            original_url
        };
        crate::common::should_block_restored_startup_download(
            restored,
            finished_doc,
            has_gesture,
            elapsed_ms,
            check_url,
        )
    }

    fn record_non_gesture_nav(&self, url: &str) {
        if url.is_empty() {
            return;
        }
        let now = monotonic_millis();
        if let Ok(mut map) = self.no_gesture_urls.lock() {
            if map.len() >= 64 {
                map.retain(|_, ts| now.saturating_sub(*ts) < 15_000);
            }
            if map.len() >= 64 {
                map.clear();
            }
            map.insert(url.to_string(), now);
        }
    }

    fn has_verified_user_gesture(&self, url: &str, original_url: &str) -> bool {
        const USER_GESTURE_WINDOW_MS: u64 = 15_000;
        let now = monotonic_millis();
        let last = self.last_user_gesture_ms.load(Ordering::Acquire);
        if last == 0 || now.saturating_sub(last) > USER_GESTURE_WINDOW_MS {
            return false;
        }
        if let Ok(mut map) = self.no_gesture_urls.lock() {
            map.retain(|_, ts| now.saturating_sub(*ts) < 15_000);
            let url_no_gesture = !url.is_empty()
                && map.get(url).is_some_and(|&ts| ts >= last);
            let orig_no_gesture = !original_url.is_empty()
                && map.get(original_url).is_some_and(|&ts| ts >= last);
            if url_no_gesture || orig_no_gesture {
                return false;
            }
        }
        true
    }

    fn for_standalone_popup(&self, is_ext_popup: bool, last_user_gesture_ms: u64) -> Self {
        Self {
            is_ui: false,
            is_ext_popup,
            ext_auto_resize: false,
            is_standalone_popup: true,
            is_private: self.is_private,
            tab_id: Arc::new(AtomicU64::new(0)),
            bind_port: self.bind_port,
            sink: Arc::clone(&self.sink),
            shared_shell: Arc::clone(&self.shared_shell),
            roaming_root: Arc::clone(&self.roaming_root),
            kill_switch: Arc::clone(&self.kill_switch),
            download_resolver: Arc::clone(&self.download_resolver),
            downloads: shared_tracked_downloads(),
            tab_adblocked_count: Arc::new(AtomicU64::new(0)),
            last_user_gesture_ms: Arc::new(AtomicU64::new(last_user_gesture_ms)),
            restored_session_load: Arc::new(AtomicBool::new(false)),
            has_finished_document_load: Arc::new(AtomicBool::new(false)),
            cf_challenge_active: Arc::new(AtomicBool::new(false)),
            spawned_at_ms: Arc::new(AtomicU64::new(monotonic_millis())),
            no_gesture_urls: Arc::new(Mutex::new(HashMap::new())),
            last_drag_files: Arc::new(Mutex::new(None)),
            last_drag_data_image: Arc::new(Mutex::new(None)),
            browser_initiated_local_file: Arc::new(Mutex::new(None)),
            active_local_file_doc: Arc::new(Mutex::new(None)),
        }
    }
}

wrap_context_menu_handler! {
    struct SingularityContextMenuHandler {
        cfg: Arc<ClientConfig>,
    }

    impl ContextMenuHandler {
        fn on_before_context_menu(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            params: Option<&mut ContextMenuParams>,
            model: Option<&mut MenuModel>,
        ) {
            if !self.cfg.is_ui {
                self.cfg.record_user_gesture();
            }
            // Always clear Chromium's default Win32 context menu so basic native Windows menus
            // never appear anywhere in Singularity (main UI, tabs, extension popups, or popups).
            if let Some(m) = model {
                let _ = m.clear();
            }
            if self.cfg.is_ui {
                return;
            }
            if !self.cfg.is_ext_popup && !self.cfg.is_standalone_popup {
                let (x, y, mut page_url, link_url, src_url, raw_sel, is_editable) =
                    if let Some(p) = params {
                        (
                            p.xcoord(),
                            p.ycoord(),
                            cef_str_userfree(p.page_url()),
                            cef_str_userfree(p.link_url()),
                            cef_str_userfree(p.source_url()),
                            cef_str_userfree(p.selection_text()),
                            p.is_editable() != 0,
                        )
                    } else {
                        (
                            0,
                            0,
                            String::new(),
                            String::new(),
                            String::new(),
                            String::new(),
                            false,
                        )
                    };
                if page_url.is_empty() {
                    if let Some(fr) = frame {
                        page_url = cef_str_userfree(fr.url());
                    }
                }
                let selection_text: String = raw_sel.trim().chars().take(256).collect();
                let (can_go_back, can_go_forward) = browser
                    .map(|b| (b.can_go_back() != 0, b.can_go_forward() != 0))
                    .unwrap_or((false, false));
                (self.cfg.sink)(CefCallbackEvent::PageContextMenu {
                    tab_id: self.cfg.tab_id(),
                    x,
                    y,
                    page_url,
                    link_url,
                    src_url,
                    selection_text,
                    is_editable,
                    can_go_back,
                    can_go_forward,
                });
            }
        }
    }
}

static OPEN_CEF_BROWSERS: AtomicUsize = AtomicUsize::new(0);
static DRAINING_SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// Returns the number of live Chromium CEF browser instances awaiting `on_before_close`.
pub fn open_cef_browser_count() -> usize {
    OPEN_CEF_BROWSERS.load(Ordering::Acquire)
}

thread_local! {
    static PENDING_DIRECT_DESTROY_HWNDS: RefCell<Vec<isize>> = const { RefCell::new(Vec::new()) };
    static STANDALONE_POPUP_BROWSERS: RefCell<HashMap<i32, Browser>> =
        RefCell::new(HashMap::new());
    /// Tracks ALL live CEF browsers (tabs, UI, embedded extension popups, standalone popups, DevTools)
    /// so shutdown can force-close every remaining browser even if handles dropped out of order.
    static ALL_OPEN_CEF_BROWSERS: RefCell<HashMap<i32, Browser>> =
        RefCell::new(HashMap::new());
    /// Deferred browser registrations/removals queued when a `RefCell` is re-entrantly borrowed.
    static DEFERRED_ALL_BROWSER_INSERTS: RefCell<Vec<(i32, Browser)>> =
        const { RefCell::new(Vec::new()) };
    static DEFERRED_ALL_BROWSER_REMOVES: RefCell<Vec<i32>> =
        const { RefCell::new(Vec::new()) };
    static DEFERRED_POPUP_INSERTS: RefCell<Vec<(i32, Browser)>> =
        const { RefCell::new(Vec::new()) };
    static DEFERRED_POPUP_REMOVES: RefCell<Vec<i32>> =
        const { RefCell::new(Vec::new()) };
}

fn queue_direct_destroy_hwnd(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    PENDING_DIRECT_DESTROY_HWNDS.with(|cell| {
        if let Ok(mut pending) = cell.try_borrow_mut() {
            if !pending.contains(&hwnd) {
                pending.push(hwnd);
            }
        }
    });
}

fn drain_pending_direct_destroy_hwnds() {
    let hwnds: Vec<isize> = PENDING_DIRECT_DESTROY_HWNDS.with(|cell| {
        if let Ok(mut pending) = cell.try_borrow_mut() {
            std::mem::take(&mut *pending)
        } else {
            Vec::new()
        }
    });
    for hwnd in hwnds {
        let ptr = hwnd as *mut core::ffi::c_void;
        if !ptr.is_null() && unsafe { IsWindow(ptr) != 0 } {
            unsafe {
                let _ = DestroyWindow(ptr);
            }
        }
    }
}

fn pump_pending_win32_messages(max_msgs: usize) {
    #[repr(C)]
    struct Win32Msg {
        hwnd: *mut core::ffi::c_void,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt_x: i32,
        pt_y: i32,
        lprivate: u32,
    }
    #[link(name = "user32")]
    extern "system" {
        fn PeekMessageW(
            lp_msg: *mut Win32Msg,
            hwnd: *mut core::ffi::c_void,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
            w_remove_msg: u32,
        ) -> i32;
        #[allow(clashing_extern_declarations)]
        fn TranslateMessage(lp_msg: *const Win32Msg) -> i32;
        #[allow(clashing_extern_declarations)]
        fn DispatchMessageW(lp_msg: *const Win32Msg) -> isize;
    }
    const PM_REMOVE: u32 = 0x0001;
    for _ in 0..max_msgs {
        let mut msg = Win32Msg {
            hwnd: core::ptr::null_mut(),
            message: 0,
            wparam: 0,
            lparam: 0,
            time: 0,
            pt_x: 0,
            pt_y: 0,
            lprivate: 0,
        };
        if unsafe { PeekMessageW(&mut msg, core::ptr::null_mut(), 0, 0, PM_REMOVE) } == 0 {
            break;
        }
        unsafe {
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
        }
    }
}

fn flush_deferred_browser_tracking() {
    let pending_all_ins: Vec<(i32, Browser)> = DEFERRED_ALL_BROWSER_INSERTS
        .with(|c| c.try_borrow_mut().map(|mut v| std::mem::take(&mut *v)).unwrap_or_default());
    let pending_all_rem: Vec<i32> = DEFERRED_ALL_BROWSER_REMOVES
        .with(|c| c.try_borrow_mut().map(|mut v| std::mem::take(&mut *v)).unwrap_or_default());
    if !pending_all_ins.is_empty() || !pending_all_rem.is_empty() {
        let mut leftover_ins = Vec::new();
        let mut leftover_rem = Vec::new();
        ALL_OPEN_CEF_BROWSERS.with(|cell| {
            if let Ok(mut map) = cell.try_borrow_mut() {
                for (bid, b) in pending_all_ins {
                    map.insert(bid, b);
                }
                for bid in pending_all_rem {
                    map.remove(&bid);
                }
            } else {
                leftover_ins = pending_all_ins;
                leftover_rem = pending_all_rem;
            }
        });
        if !leftover_ins.is_empty() {
            DEFERRED_ALL_BROWSER_INSERTS.with(|c| {
                if let Ok(mut v) = c.try_borrow_mut() {
                    v.extend(leftover_ins);
                }
            });
        }
        if !leftover_rem.is_empty() {
            DEFERRED_ALL_BROWSER_REMOVES.with(|c| {
                if let Ok(mut v) = c.try_borrow_mut() {
                    v.extend(leftover_rem);
                }
            });
        }
    }

    let pending_pop_ins: Vec<(i32, Browser)> = DEFERRED_POPUP_INSERTS
        .with(|c| c.try_borrow_mut().map(|mut v| std::mem::take(&mut *v)).unwrap_or_default());
    let pending_pop_rem: Vec<i32> = DEFERRED_POPUP_REMOVES
        .with(|c| c.try_borrow_mut().map(|mut v| std::mem::take(&mut *v)).unwrap_or_default());
    if !pending_pop_ins.is_empty() || !pending_pop_rem.is_empty() {
        let mut leftover_ins = Vec::new();
        let mut leftover_rem = Vec::new();
        STANDALONE_POPUP_BROWSERS.with(|cell| {
            if let Ok(mut map) = cell.try_borrow_mut() {
                for (bid, b) in pending_pop_ins {
                    map.insert(bid, b);
                }
                for bid in pending_pop_rem {
                    map.remove(&bid);
                }
            } else {
                leftover_ins = pending_pop_ins;
                leftover_rem = pending_pop_rem;
            }
        });
        if !leftover_ins.is_empty() {
            DEFERRED_POPUP_INSERTS.with(|c| {
                if let Ok(mut v) = c.try_borrow_mut() {
                    v.extend(leftover_ins);
                }
            });
        }
        if !leftover_rem.is_empty() {
            DEFERRED_POPUP_REMOVES.with(|c| {
                if let Ok(mut v) = c.try_borrow_mut() {
                    v.extend(leftover_rem);
                }
            });
        }
    }
}

fn track_open_cef_browser(browser: &Browser, is_standalone_popup: bool) {
    flush_deferred_browser_tracking();
    let bid = browser.identifier();
    let cloned_all = browser.clone();
    let replaced_all = ALL_OPEN_CEF_BROWSERS.with(|cell| {
        if let Ok(mut map) = cell.try_borrow_mut() {
            map.insert(bid, cloned_all)
        } else {
            DEFERRED_ALL_BROWSER_INSERTS.with(|q| {
                if let Ok(mut v) = q.try_borrow_mut() {
                    v.push((bid, cloned_all));
                }
            });
            None
        }
    });
    drop(replaced_all);
    if is_standalone_popup {
        let cloned_pop = browser.clone();
        let replaced_pop = STANDALONE_POPUP_BROWSERS.with(|cell| {
            if let Ok(mut map) = cell.try_borrow_mut() {
                map.insert(bid, cloned_pop)
            } else {
                DEFERRED_POPUP_INSERTS.with(|q| {
                    if let Ok(mut v) = q.try_borrow_mut() {
                        v.push((bid, cloned_pop));
                    }
                });
                None
            }
        });
        drop(replaced_pop);
    }
}

fn untrack_open_cef_browser(bid: i32) {
    let removed_all = ALL_OPEN_CEF_BROWSERS.with(|cell| {
        if let Ok(mut map) = cell.try_borrow_mut() {
            map.remove(&bid)
        } else {
            DEFERRED_ALL_BROWSER_REMOVES.with(|q| {
                if let Ok(mut v) = q.try_borrow_mut() {
                    v.push(bid);
                }
            });
            None
        }
    });
    drop(removed_all);
    let removed_pop = STANDALONE_POPUP_BROWSERS.with(|cell| {
        if let Ok(mut map) = cell.try_borrow_mut() {
            map.remove(&bid)
        } else {
            DEFERRED_POPUP_REMOVES.with(|q| {
                if let Ok(mut v) = q.try_borrow_mut() {
                    v.push(bid);
                }
            });
            None
        }
    });
    drop(removed_pop);
    flush_deferred_browser_tracking();
}

/// Closes every open standalone OAuth / PiP popup browser outside any `RefCell` borrow so
/// lingering popups never hang `cef::shutdown()`.
pub fn close_all_standalone_popups() -> usize {
    flush_deferred_browser_tracking();
    let popups: Vec<Browser> = STANDALONE_POPUP_BROWSERS.with(|cell| {
        if let Ok(mut map) = cell.try_borrow_mut() {
            map.drain().map(|(_, b)| b).collect()
        } else {
            Vec::new()
        }
    });
    let count = popups.len();
    for browser in popups {
        if let Some(host) = browser.host() {
            host.close_browser(1);
        }
    }
    count
}

/// Delivers a real-time WASAPI loopback PCM chunk JSON payload to any open standalone popup
/// browser currently displaying a `chrome-extension://` document (clones out of `RefCell` before
/// invoking any CEF FFI calls).
pub fn send_tab_capture_pcm_to_standalone_ext_popups(json_payload: &str) {
    if json_payload.is_empty() || json_payload.len() > 524_288 {
        return;
    }
    let popups: Vec<Browser> = STANDALONE_POPUP_BROWSERS.with(|cell| {
        if let Ok(map) = cell.try_borrow() {
            map.values().cloned().collect()
        } else {
            Vec::new()
        }
    });
    for browser in popups {
        if let Some(frame) = browser.main_frame() {
            if frame.is_valid() != 0 {
                let url = cef_str_userfree(frame.url());
                if starts_with_ignore_ascii_case(&url, "chrome-extension://") {
                    if let Some(mut msg) = process_message_create(Some(&CefString::from(
                        TAB_CAPTURE_PCM_MESSAGE_NAME,
                    ))) {
                        if let Some(args) = msg.argument_list() {
                            let _ = args.set_string(0, Some(&CefString::from(json_payload)));
                        }
                        frame.send_process_message(ProcessId::RENDERER, Some(&mut msg));
                    }
                }
            }
        }
    }
}

/// Pumps CEF's external message loop until all closing child browsers (including extension popups
/// and DevTools windows) complete `on_before_close` (bounded timeout ~2500ms) so `cef::shutdown()`
/// never hits Chromium's open-browser teardown assertion.
pub fn drain_browsers_before_shutdown(timeout: std::time::Duration) -> usize {
    struct DrainingShutdownGuard;
    impl Drop for DrainingShutdownGuard {
        fn drop(&mut self) {
            DRAINING_SHUTDOWN.store(false, Ordering::Release);
        }
    }
    DRAINING_SHUTDOWN.store(true, Ordering::Release);
    let _draining_guard = DrainingShutdownGuard;

    let effective_timeout = timeout.max(std::time::Duration::from_millis(2500)).min(std::time::Duration::from_millis(5000));
    let _ = close_all_standalone_popups();
    flush_deferred_browser_tracking();
    let remaining: Vec<Browser> = ALL_OPEN_CEF_BROWSERS.with(|cell| {
        if let Ok(mut map) = cell.try_borrow_mut() {
            map.drain().map(|(_, b)| b).collect()
        } else {
            Vec::new()
        }
    });
    let mut collected_hwnds: Vec<isize> = Vec::with_capacity(remaining.len());
    for browser in &remaining {
        if let Some(host) = browser.host() {
            let hwnd = host.window_handle().0 as isize;
            if hwnd != 0 && !collected_hwnds.contains(&hwnd) {
                collected_hwnds.push(hwnd);
            }
        }
    }
    for browser in remaining {
        if let Some(host) = browser.host() {
            host.close_browser(1);
        }
    }
    drain_cef_thread_local_callbacks();
    if let Some(mgr) = cookie_manager_get_global_manager(None) {
        let _ = mgr.flush_store(None);
    }
    let start = std::time::Instant::now();
    while open_cef_browser_count() > 0 && start.elapsed() < effective_timeout {
        drain_pending_direct_destroy_hwnds();
        if start.elapsed() >= std::time::Duration::from_millis(50) {
            for &hwnd in &collected_hwnds {
                let ptr = hwnd as *mut core::ffi::c_void;
                if hwnd != 0 && unsafe { IsWindow(ptr) != 0 } {
                    unsafe {
                        let _ = DestroyWindow(ptr);
                    }
                }
            }
        }
        flush_deferred_browser_tracking();
        pump_cef_message_loop();
        pump_pending_win32_messages(64);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    drain_pending_direct_destroy_hwnds();
    for _ in 0..3 {
        drain_pending_direct_destroy_hwnds();
        pump_cef_message_loop();
        pump_pending_win32_messages(64);
        std::thread::sleep(std::time::Duration::from_millis(4));
    }
    open_cef_browser_count()
}

/// Strict HTTPS-only allowlist of legitimate OAuth/SSO popup endpoints that require `window.opener`
/// and `postMessage` handoffs (e.g. Sign in with Google / Microsoft / Apple / GitHub / Discord).
pub(crate) fn is_legitimate_oauth_popup_url(url: &str) -> bool {
    let trimmed = url.trim();
    let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "https://") else {
        return false;
    };
    let Some((host, _port)) = parse_http_host_port(trimmed) else {
        return false;
    };
    let after_auth = rest
        .find(['/', '\\', '?', '#'])
        .map(|idx| &rest[idx..])
        .unwrap_or("/");
    let path_lower = after_auth
        .split(['?', '#'])
        .next()
        .unwrap_or("/")
        .replace('\\', "/")
        .to_ascii_lowercase();

    match host.as_str() {
        "accounts.google.com"
        | "accounts.youtube.com"
        | "login.microsoftonline.com"
        | "login.live.com"
        | "appleid.apple.com"
        | "idmsa.apple.com"
        | "account.proton.me"
        | "pass.proton.me" => true,
        "github.com" => path_lower == "/login/oauth" || path_lower.starts_with("/login/oauth/"),
        "discord.com" => path_lower == "/oauth2" || path_lower.starts_with("/oauth2/"),
        _ => false,
    }
}

/// Checks whether a user-gesture-initiated popup URL is either an empty/`about:blank` placeholder
/// (standard `const w = window.open("", ...); w.location = "https://accounts.google.com/..."`
/// pattern) or a legitimate 1st-party HTTPS OAuth/SSO redirector path (`/auth/`, `/oauth`,
/// `/login`, `/signin`, `/sso`, `/connect/google`) that requires preserving `window.opener`.
pub(crate) fn is_user_gesture_oauth_popup_url(url: &str, bind_port: u16) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("about:blank") {
        return true;
    }
    if is_blocked_local_ipc_url(trimmed, bind_port) {
        return false;
    }
    let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "https://") else {
        return false;
    };
    let Some((host, _port)) = parse_http_host_port(trimmed) else {
        return false;
    };
    if !host.is_ascii() || is_local_or_ambiguous_host(&host) {
        return false;
    }
    let after_auth = rest
        .find(['/', '\\', '?', '#'])
        .map(|idx| &rest[idx..])
        .unwrap_or("/");
    let path_lower = after_auth
        .split(['?', '#'])
        .next()
        .unwrap_or("/")
        .replace('\\', "/")
        .to_ascii_lowercase();

    let query_lower = after_auth
        .split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or("").to_ascii_lowercase())
        .unwrap_or_default();
    if query_lower.contains("client_id=")
        && (query_lower.contains("redirect_uri=") || query_lower.contains("response_type="))
    {
        return true;
    }

    if path_lower == "/connect/google"
        || path_lower.starts_with("/connect/google/")
        || path_lower.ends_with("/connect/google")
        || path_lower.contains("/connect/google/")
    {
        return true;
    }
    path_lower.split('/').any(|seg| {
        matches!(
            seg,
            "auth"
                | "oauth"
                | "oauth2"
                | "login"
                | "log-in"
                | "signin"
                | "sign-in"
                | "signup"
                | "sign-up"
                | "sso"
                | "authorize"
                | "authenticate"
                | "federated"
                | "social-auth"
                | "openid"
                | "oidc"
                | "saml"
        )
    })
}

wrap_life_span_handler! {
    struct SingularityDevToolsLifeSpanHandler {}

    impl LifeSpanHandler {
        fn on_after_created(&self, browser: Option<&mut Browser>) {
            OPEN_CEF_BROWSERS.fetch_add(1, Ordering::AcqRel);
            if let Some(b) = browser {
                track_open_cef_browser(b, false);
            }
        }

        fn on_before_close(&self, browser: Option<&mut Browser>) {
            if let Some(b) = browser {
                untrack_open_cef_browser(b.identifier());
            }
            let mut cur = OPEN_CEF_BROWSERS.load(Ordering::Acquire);
            while cur > 0 {
                match OPEN_CEF_BROWSERS.compare_exchange_weak(
                    cur,
                    cur - 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
    }
}

wrap_client! {
    struct SingularityDevToolsClient {}

    impl Client {
        fn life_span_handler(&self) -> Option<LifeSpanHandler> {
            Some(SingularityDevToolsLifeSpanHandler::new())
        }
    }
}

wrap_life_span_handler! {
    struct SingularityLifeSpanHandler {
        cfg: Arc<ClientConfig>,
    }

    impl LifeSpanHandler {
        fn on_after_created(&self, browser: Option<&mut Browser>) {
            OPEN_CEF_BROWSERS.fetch_add(1, Ordering::AcqRel);
            if let Some(b) = browser.as_deref() {
                track_open_cef_browser(b, self.cfg.is_standalone_popup);
            }
            // Extension popup sizing is driven by our JS ResizeObserver/MutationObserver
            // (`measureAndEmit` -> `sg_ext_resize` with exact popup DPR) once rendered content
            // mounts, instead of Blink's premature `set_auto_resize_enabled(240x180)` which fires
            // on an empty `<div id="root"></div>` and crushes React SPAs (e.g. Proton Pass) to 240px.
            if self.cfg.is_standalone_popup {
                return;
            }
            let hwnd = browser
                .and_then(|b| b.host())
                .map(|h| h.window_handle().0 as isize)
                .unwrap_or(0);
            (self.cfg.sink)(CefCallbackEvent::BrowserCreated {
                tab_id: self.cfg.tab_id(),
                is_ui: self.cfg.is_ui,
                hwnd,
            });
        }

        fn on_before_close(&self, browser: Option<&mut Browser>) {
            if let Some(bid) = browser.as_ref().map(|b| b.identifier()) {
                stop_browser_tab_capture_sessions(bid);
                untrack_open_cef_browser(bid);
            }
            let mut cur = OPEN_CEF_BROWSERS.load(Ordering::Acquire);
            while cur > 0 {
                match OPEN_CEF_BROWSERS.compare_exchange_weak(
                    cur,
                    cur - 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }

        fn on_before_popup(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            _popup_id: ::std::os::raw::c_int,
            target_url: Option<&CefString>,
            _target_frame_name: Option<&CefString>,
            target_disposition: WindowOpenDisposition,
            user_gesture: ::std::os::raw::c_int,
            popup_features: Option<&PopupFeatures>,
            window_info: Option<&mut WindowInfo>,
            client: Option<&mut Option<Client>>,
            settings: Option<&mut BrowserSettings>,
            _extra_info: Option<&mut Option<DictionaryValue>>,
            _no_javascript_access: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            if user_gesture != 0 {
                self.cfg.record_user_gesture();
            }
            let url = target_url.map(CefString::to_string).unwrap_or_default();
            let url_trimmed_early = url.trim();
            if !self.cfg.is_ui {
                match crate::server::classify_external_protocol_url(url_trimmed_early) {
                    crate::server::ExternalProtocolVerdict::BlockedDangerous => return 1,
                    crate::server::ExternalProtocolVerdict::External { scheme } => {
                        if !self.cfg.kill_switch.is_emergency_lockdown() {
                            let origin = resolve_frame_origin(
                                browser.as_deref(),
                                frame.as_deref(),
                                None,
                            );
                            (self.cfg.sink)(CefCallbackEvent::ExternalProtocolRequested {
                                tab_id: self.cfg.tab_id(),
                                url: url_trimmed_early.to_string(),
                                scheme,
                                origin,
                            });
                        }
                        return 1;
                    }
                    crate::server::ExternalProtocolVerdict::NotExternal => {}
                }
            }
            let is_explicit_popup = popup_features
                .map(|f| f.is_popup != 0 || f.width_set != 0 || f.height_set != 0)
                .unwrap_or(false);
            if self.cfg.is_ext_popup {
                let trimmed = url.trim();
                if starts_with_ignore_ascii_case(trimmed, "chrome-extension://") {
                    if let Some(wi) = window_info {
                        wi.runtime_style = RuntimeStyle::ALLOY;
                    }
                    if let Some(s) = settings {
                        s.background_color = CEF_WEB_BACKGROUND_COLOR;
                    }
                    if let Some(client_slot) = client {
                        let ext_popup_cfg = Arc::new(self.cfg.for_standalone_popup(true, monotonic_millis()));
                        *client_slot = Some(SingularityCefClient::new(ext_popup_cfg));
                    }
                    return 0;
                }
                if (trimmed.is_empty() || trimmed.eq_ignore_ascii_case("about:blank"))
                    && user_gesture != 0
                {
                    if let Some(wi) = window_info {
                        wi.runtime_style = RuntimeStyle::ALLOY;
                    }
                    if let Some(s) = settings {
                        s.background_color = CEF_WEB_BACKGROUND_COLOR;
                    }
                    if let Some(client_slot) = client {
                        let popup_cfg = Arc::new(self.cfg.for_standalone_popup(false, monotonic_millis()));
                        *client_slot = Some(SingularityCefClient::new(popup_cfg));
                    }
                    return 0;
                }
                if is_explicit_popup
                    && parse_http_host_port(trimmed).is_some()
                    && !is_blocked_local_ipc_url(trimmed, self.cfg.bind_port)
                    && !self.cfg.is_blocked_by_kill_switch(trimmed)
                {
                    if let Some(wi) = window_info {
                        wi.runtime_style = RuntimeStyle::ALLOY;
                    }
                    if let Some(s) = settings {
                        s.background_color = CEF_WEB_BACKGROUND_COLOR;
                    }
                    // SECURITY (N3 #27): Allow OAuth/SSO popup dialogs opened from Chrome extension
                    // popups so `window.opener` handoffs complete cleanly, BUT attach a fresh client
                    // with `is_ext_popup: false` so `ResourceRequestHandler` (adblocker + local IPC
                    // guard) stays fully enforced on the external web popup!
                    if let Some(client_slot) = client {
                        let popup_cfg = Arc::new(self.cfg.for_standalone_popup(
                            false,
                            if user_gesture != 0 { monotonic_millis() } else { 0 },
                        ));
                        *client_slot = Some(SingularityCefClient::new(popup_cfg));
                    }
                    return 0;
                }
                if !is_explicit_popup
                    && parse_http_host_port(trimmed).is_some()
                    && !is_blocked_local_ipc_url(trimmed, self.cfg.bind_port)
                    && !self.cfg.is_blocked_by_kill_switch(trimmed)
                {
                    let background = target_disposition == WindowOpenDisposition::NEW_BACKGROUND_TAB
                        || is_ctrl_or_mbutton_down_cef();
                    (self.cfg.sink)(CefCallbackEvent::OpenNewTab {
                        url: trimmed.to_string(),
                        background,
                        from_ui: false,
                    });
                    return 1;
                }
            }
            if target_disposition == WindowOpenDisposition::NEW_PICTURE_IN_PICTURE
                && !self.cfg.is_ui
                && !is_blocked_local_ipc_url(&url, self.cfg.bind_port)
                && !self.cfg.is_blocked_by_kill_switch(&url)
            {
                if let Some(wi) = window_info {
                    wi.runtime_style = RuntimeStyle::ALLOY;
                }
                if let Some(s) = settings {
                    s.background_color = CEF_WEB_BACKGROUND_COLOR;
                }
                if let Some(client_slot) = client {
                    let pip_cfg = Arc::new(self.cfg.for_standalone_popup(false, monotonic_millis()));
                    *client_slot = Some(SingularityCefClient::new(pip_cfg));
                }
                return 0;
            }
            let url_trimmed = url.trim();
            let is_popup_window =
                is_explicit_popup || target_disposition == WindowOpenDisposition::NEW_POPUP;
            let frame_is_trusted_oauth = frame
                .as_deref()
                .filter(|f| f.is_valid() != 0)
                .map(|f| cef_str_userfree(f.url()))
                .and_then(|u| parse_http_host_port(&u).map(|(h, _)| h))
                .is_some_and(|h| crate::common::is_trusted_oauth_identity_host(&h));
            let allow_direct_idp_popup = is_legitimate_oauth_popup_url(url_trimmed)
                && !is_blocked_local_ipc_url(url_trimmed, self.cfg.bind_port)
                && !self.cfg.is_blocked_by_kill_switch(url_trimmed);
            let allow_user_gesture_oauth_popup = user_gesture != 0
                && is_user_gesture_oauth_popup_url(url_trimmed, self.cfg.bind_port)
                && (url_trimmed.is_empty()
                    || (!is_blocked_local_ipc_url(url_trimmed, self.cfg.bind_port)
                        && !self.cfg.is_blocked_by_kill_switch(url_trimmed)
                        && !self.cfg.is_blocked_main_frame_by_adblocker(url_trimmed)));
            let allow_oauth_iframe_blank_popup = frame_is_trusted_oauth
                && (url_trimmed.is_empty() || url_trimmed.eq_ignore_ascii_case("about:blank"));
            let allow_oauth_window = (is_popup_window
                && (allow_direct_idp_popup
                    || allow_user_gesture_oauth_popup
                    || allow_oauth_iframe_blank_popup))
                || (allow_direct_idp_popup
                    && user_gesture != 0
                    && target_disposition != WindowOpenDisposition::NEW_BACKGROUND_TAB);
            if !self.cfg.is_ui && allow_oauth_window {
                if let Some(wi) = window_info {
                    wi.runtime_style = RuntimeStyle::ALLOY;
                }
                if let Some(s) = settings {
                    s.background_color = CEF_WEB_BACKGROUND_COLOR;
                }
                if let Some(client_slot) = client {
                    let oauth_popup_cfg = Arc::new(self.cfg.for_standalone_popup(
                        false,
                        if user_gesture != 0 { monotonic_millis() } else { 0 },
                    ));
                    *client_slot = Some(SingularityCefClient::new(oauth_popup_cfg));
                }
                return 0;
            }
            if !self.cfg.is_ui
                && parse_http_host_port(&url).is_some()
                && !is_blocked_local_ipc_url(&url, self.cfg.bind_port)
                && !self.cfg.is_blocked_by_kill_switch(&url)
            {
                let background = !is_explicit_popup
                    && (target_disposition == WindowOpenDisposition::NEW_BACKGROUND_TAB
                        || is_ctrl_or_mbutton_down_cef());
                (self.cfg.sink)(CefCallbackEvent::OpenNewTab {
                    url,
                    background,
                    from_ui: false,
                });
            }
            1 // Always suppress unmanaged external popup windows
        }

        fn do_close(&self, browser: Option<&mut Browser>) -> ::std::os::raw::c_int {
            if self.cfg.is_standalone_popup {
                return 0; // Closing a standalone OAuth/PiP popup SHOULD close its own popup window.
            }
            // CRITICAL: On Windows, returning 0 from `do_close()` for ANY embedded WS_CHILD browser
            // (including embedded extension popups) causes CEF to post `WM_CLOSE` to the top-level
            // parent `tao` window, closing the ENTIRE browser window! Schedule destruction of ONLY
            // this child browser's HWND on the UI thread and return 1 (`true`).
            if self.cfg.tab_id() != 0 {
                cef_cancel_tab_permission_prompts(self.cfg.tab_id());
            }
            let hwnd = browser
                .and_then(|b| b.host())
                .map(|h| h.window_handle().0 as isize)
                .unwrap_or(0);
            if hwnd != 0 {
                if DRAINING_SHUTDOWN.load(Ordering::Acquire) {
                    queue_direct_destroy_hwnd(hwnd);
                } else {
                    (self.cfg.sink)(CefCallbackEvent::DestroyChildHwnd { hwnd });
                }
            }
            1
        }
    }
}

fn extract_url_scheme_lower(url: &str) -> String {
    let trimmed = url.trim();
    if let Some(colon) = trimmed.find(':') {
        let prefix = &trimmed[..colon];
        if !prefix.is_empty()
            && prefix.len() <= 24
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
        {
            return prefix.to_ascii_lowercase();
        }
    }
    String::new()
}

fn format_cef_ssl_version(v: SslVersion) -> &'static str {
    if v == SslVersion::TLS1_3 {
        "TLS 1.3"
    } else if v == SslVersion::TLS1_2 {
        "TLS 1.2"
    } else if v == SslVersion::TLS1_1 {
        "TLS 1.1"
    } else if v == SslVersion::TLS1 {
        "TLS 1.0"
    } else if v == SslVersion::QUIC {
        "QUIC"
    } else if v == SslVersion::SSL3 {
        "SSL 3.0"
    } else if v == SslVersion::SSL2 {
        "SSL 2.0"
    } else {
        ""
    }
}

fn cef_basetime_to_unix_secs(bt: Basetime) -> i64 {
    if bt.val > WINDOWS_TO_UNIX_EPOCH_US {
        (bt.val - WINDOWS_TO_UNIX_EPOCH_US) / 1_000_000
    } else {
        0
    }
}

fn emit_security_info_for_browser(
    cfg: &ClientConfig,
    browser: Option<&mut Browser>,
    url: &str,
) {
    if cfg.is_ui || cfg.is_ext_popup || cfg.tab_id() == 0 {
        return;
    }
    let scheme = extract_url_scheme_lower(url);
    let mut is_secure = scheme == "https";
    let mut cert_status_bits: u32 = 0;
    let mut tls_version = String::new();
    let mut subject = String::new();
    let mut issuer = String::new();
    let mut valid_start_unix: i64 = 0;
    let mut valid_expiry_unix: i64 = 0;

    if let Some(ssl) = browser
        .and_then(|b| b.host())
        .and_then(|h| h.visible_navigation_entry())
        .and_then(|entry| entry.sslstatus())
    {
        is_secure = ssl.is_secure_connection() != 0;
        let cert_status = ssl.cert_status();
        let raw_cert_bits = cert_status.get_raw() as u32;
        if is_cert_status_error(cert_status) != 0 {
            let err_bits = raw_cert_bits & 0xFFFF;
            cert_status_bits = if err_bits != 0 {
                err_bits
            } else {
                raw_cert_bits.max(1)
            };
        }
        tls_version = format_cef_ssl_version(ssl.sslversion()).to_string();
        if let Some(cert) = ssl.x509_certificate() {
            if let Some(subj) = cert.subject() {
                let dn = cef_str_userfree(subj.display_name());
                subject = if !dn.is_empty() {
                    dn
                } else {
                    cef_str_userfree(subj.common_name())
                };
            }
            if let Some(iss) = cert.issuer() {
                let dn = cef_str_userfree(iss.display_name());
                issuer = if !dn.is_empty() {
                    dn
                } else {
                    cef_str_userfree(iss.common_name())
                };
            }
            valid_start_unix = cef_basetime_to_unix_secs(cert.valid_start());
            valid_expiry_unix = cef_basetime_to_unix_secs(cert.valid_expiry());
        }
    }

    (cfg.sink)(CefCallbackEvent::SecurityInfoChanged {
        tab_id: cfg.tab_id(),
        scheme,
        is_secure,
        cert_status_bits,
        tls_version,
        subject,
        issuer,
        valid_start_unix,
        valid_expiry_unix,
    });
}

wrap_display_handler! {
    struct SingularityDisplayHandler {
        cfg: Arc<ClientConfig>,
    }

    impl DisplayHandler {
        fn on_address_change(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            url: Option<&CefString>,
        ) {
            if self.cfg.is_ui || self.cfg.is_ext_popup || self.cfg.tab_id() == 0 {
                return;
            }
            if !frame.map(|f| f.is_main() != 0).unwrap_or(false) {
                return;
            }
            let u = url.map(CefString::to_string).unwrap_or_default();
            if starts_with_ignore_ascii_case(&u, "https://")
                || starts_with_ignore_ascii_case(&u, "http://")
            {
                self.cfg.set_active_local_file_doc(None);
                (self.cfg.sink)(CefCallbackEvent::AddressChanged {
                    tab_id: self.cfg.tab_id(),
                    url: u.clone(),
                });
                emit_security_info_for_browser(&self.cfg, browser, &u);
            } else if starts_with_ignore_ascii_case(&u, "file:///")
                && crate::default_browser::is_authorized_local_file_document_url(&u)
            {
                self.cfg.set_active_local_file_doc(Some(u.clone()));
                (self.cfg.sink)(CefCallbackEvent::AddressChanged {
                    tab_id: self.cfg.tab_id(),
                    url: u,
                });
            }
        }

        fn on_title_change(&self, _browser: Option<&mut Browser>, title: Option<&CefString>) {
            if self.cfg.is_ui || self.cfg.is_ext_popup || self.cfg.tab_id() == 0 {
                return;
            }
            let t = title.map(CefString::to_string).unwrap_or_default();
            if !t.is_empty() {
                (self.cfg.sink)(CefCallbackEvent::TitleChanged {
                    tab_id: self.cfg.tab_id(),
                    title: t,
                });
            }
        }

        fn on_favicon_urlchange(
            &self,
            _browser: Option<&mut Browser>,
            icon_urls: Option<&mut CefStringList>,
        ) {
            if self.cfg.is_ui || self.cfg.is_ext_popup || self.cfg.tab_id() == 0 {
                return;
            }
            let Some(list) = icon_urls else {
                return;
            };
            // Non-owning read from CEF's borrowed CefStringList
            let raw_ptr: *mut sys::_cef_string_list_t = list.into();
            if raw_ptr.is_null() {
                return;
            }
            let count = unsafe { sys::cef_string_list_size(raw_ptr) };
            for i in 0..count.min(8) {
                let mut val: sys::cef_string_t = unsafe { std::mem::zeroed() };
                if unsafe { sys::cef_string_list_value(raw_ptr, i, &mut val) } > 0 {
                    let href = CefString::from(std::ptr::from_ref(&val)).to_string();
                    // SECURITY/MEM (N3 #36): `cef_string_list_value` allocates a UTF-16 copy
                    // with a destructor; always clear it immediately after extracting to `String`.
                    unsafe {
                        sys::cef_string_utf16_clear(&mut val);
                    }
                    if href.len() <= 512
                        && parse_http_host_port(&href).is_some()
                        && !is_blocked_local_ipc_url(&href, self.cfg.bind_port)
                    {
                        (self.cfg.sink)(CefCallbackEvent::FaviconChanged {
                            tab_id: self.cfg.tab_id(),
                            favicon_url: href,
                        });
                        break;
                    }
                } else {
                    unsafe {
                        sys::cef_string_utf16_clear(&mut val);
                    }
                }
            }
        }

        fn on_fullscreen_mode_change(
            &self,
            _browser: Option<&mut Browser>,
            fullscreen: ::std::os::raw::c_int,
        ) {
            if self.cfg.is_ui || self.cfg.is_ext_popup || self.cfg.tab_id() == 0 {
                return;
            }
            (self.cfg.sink)(CefCallbackEvent::FullscreenChanged {
                tab_id: self.cfg.tab_id(),
                enabled: fullscreen != 0,
            });
        }

        fn on_status_message(&self, _browser: Option<&mut Browser>, value: Option<&CefString>) {
            if self.cfg.is_ui || self.cfg.is_ext_popup || self.cfg.tab_id() == 0 {
                return;
            }
            let text = value.map(CefString::to_string).unwrap_or_default();
            let bounded = if text.len() <= 512 {
                text
            } else {
                text.chars().take(512).collect()
            };
            (self.cfg.sink)(CefCallbackEvent::StatusMessage {
                tab_id: self.cfg.tab_id(),
                value: bounded,
            });
        }

        fn on_loading_progress_change(&self, _browser: Option<&mut Browser>, progress: f64) {
            if self.cfg.is_ui || self.cfg.is_ext_popup || self.cfg.tab_id() == 0 {
                return;
            }
            (self.cfg.sink)(CefCallbackEvent::LoadingProgress {
                tab_id: self.cfg.tab_id(),
                progress: if progress.is_finite() {
                    progress.clamp(0.0, 1.0)
                } else {
                    0.0
                },
            });
        }

        fn on_auto_resize(
            &self,
            _browser: Option<&mut Browser>,
            new_size: Option<&Size>,
        ) -> ::std::os::raw::c_int {
            if !self.cfg.is_ext_popup || !self.cfg.ext_auto_resize {
                return 0;
            }
            if let Some(sz) = new_size {
                let width = sz.width.clamp(240, 800) as u32;
                let height = sz.height.clamp(180, 680) as u32;
                (self.cfg.sink)(CefCallbackEvent::ExtensionPopupResized {
                    width,
                    height,
                    dpr: 0.0,
                    ready: false,
                });
                return 1;
            }
            0
        }
    }
}

wrap_load_handler! {
    struct SingularityLoadHandler {
        cfg: Arc<ClientConfig>,
    }

    impl LoadHandler {
        fn on_loading_state_change(
            &self,
            _browser: Option<&mut Browser>,
            is_loading: ::std::os::raw::c_int,
            can_go_back: ::std::os::raw::c_int,
            can_go_forward: ::std::os::raw::c_int,
        ) {
            if self.cfg.is_ui || self.cfg.is_ext_popup || self.cfg.tab_id() == 0 {
                return;
            }
            (self.cfg.sink)(CefCallbackEvent::NavigationStateChanged {
                tab_id: self.cfg.tab_id(),
                can_go_back: can_go_back != 0,
                can_go_forward: can_go_forward != 0,
                is_loading: is_loading != 0,
            });
        }

        fn on_load_start(
            &self,
            _browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            _transition_type: TransitionType,
        ) {
            if !self.cfg.is_ui {
                if let Some(ref f) = frame {
                    if f.is_main() != 0 {
                        let u = cef_str_userfree(f.url());
                        if starts_with_ignore_ascii_case(&u, "chrome-extension://") {
                            let re_js = CefString::from(
                                "if (typeof globalThis.__sgRepatchExtApi === 'function') globalThis.__sgRepatchExtApi();",
                            );
                            let src = CefString::from("singularity://init/ext_popup_repatch.js");
                            f.execute_java_script(Some(&re_js), Some(&src), 0);
                        }
                    }
                }
                if self.cfg.is_ext_popup {
                    return;
                }
            }
            if !self.cfg.is_ui && self.cfg.tab_id() == 0 {
                return;
            }
            let Some(frame) = frame else {
                return;
            };
            if frame.is_main() == 0 {
                return;
            }
            let u = cef_str_userfree(frame.url());
            if self.cfg.is_ui {
                if !u.is_empty() {
                    (self.cfg.sink)(CefCallbackEvent::PageStarted {
                        tab_id: self.cfg.tab_id(),
                        url: u,
                    });
                }
            } else if starts_with_ignore_ascii_case(&u, "https://")
                || starts_with_ignore_ascii_case(&u, "http://")
            {
                self.cfg.set_active_local_file_doc(None);
                let doc_host = parse_http_host_port(&u).map(|(h, _)| h).unwrap_or_default();
                let is_cf_challenge = u.contains("/cdn-cgi/challenge-platform")
                    || self.cfg.cf_challenge_active.load(Ordering::Acquire);
                (self.cfg.sink)(CefCallbackEvent::PageStarted {
                    tab_id: self.cfg.tab_id(),
                    url: u,
                });
                if !doc_host.is_empty() && !is_local_or_ambiguous_host(&doc_host) {
                    let disabled_domains =
                        cached_adblock_disabled_domains(&self.cfg.shared_shell);
                    if !is_adblock_disabled_for_host(&doc_host, &disabled_domains) {
                        crate::adblock_cache::ensure_synced(&self.cfg.shared_shell);
                        let (cosmetic_css, fp_level, shields_enabled) =
                            crate::adblock_cache::cosmetic_css_and_fp_level_for_host(&doc_host);
                        if shields_enabled {
                            // Never inject canvas/WebGL/navigator prototype overrides on OAuth
                            // identity providers or Cloudflare/CAPTCHA verification challenges.
                            let effective_fp = if is_cf_challenge
                                || crate::common::is_trusted_oauth_identity_host(&doc_host)
                                || is_trusted_antibot_host_extended(&doc_host)
                            {
                                singularity_core::FingerprintProtectionLevel::Off
                            } else {
                                fp_level
                            };
                            if let Some(js) = crate::adblock_cache::build_shields_injection_script(
                                &doc_host,
                                &cosmetic_css,
                                effective_fp,
                            ) {
                                let code = CefString::from(js.as_str());
                                let src = CefString::from("singularity://init/shields_guard.js");
                                frame.execute_java_script(Some(&code), Some(&src), 0);
                            }
                        }
                    }
                }
            } else if starts_with_ignore_ascii_case(&u, "file:///")
                && crate::default_browser::is_authorized_local_file_document_url(&u)
            {
                self.cfg.set_active_local_file_doc(Some(u.clone()));
                (self.cfg.sink)(CefCallbackEvent::PageStarted {
                    tab_id: self.cfg.tab_id(),
                    url: u,
                });
            }
        }

        fn on_load_end(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            http_status_code: ::std::os::raw::c_int,
        ) {
            let Some(frame) = frame else {
                return;
            };
            if frame.is_main() == 0 {
                return;
            }
            if self.cfg.is_ext_popup {
                let u = cef_str_userfree(frame.url());
                (self.cfg.sink)(CefCallbackEvent::ExtPopupPageFinished {
                    url: u,
                    http_status: http_status_code,
                });
                return;
            }
            if !self.cfg.is_ui && self.cfg.tab_id() == 0 {
                return;
            }
            let u = cef_str_userfree(frame.url());
            if starts_with_ignore_ascii_case(&u, "https://")
                || starts_with_ignore_ascii_case(&u, "http://")
            {
                if http_status_code > 0 && http_status_code < 400 {
                    self.cfg
                        .has_finished_document_load
                        .store(true, Ordering::Release);
                }
                (self.cfg.sink)(CefCallbackEvent::PageFinished {
                    tab_id: self.cfg.tab_id(),
                    url: u.clone(),
                    http_status: http_status_code,
                });
                if !self.cfg.is_ui && self.cfg.tab_id() != 0 {
                    emit_security_info_for_browser(&self.cfg, browser, &u);
                }
            } else if starts_with_ignore_ascii_case(&u, "file:///")
                && crate::default_browser::is_authorized_local_file_document_url(&u)
            {
                self.cfg
                    .has_finished_document_load
                    .store(true, Ordering::Release);
                (self.cfg.sink)(CefCallbackEvent::PageFinished {
                    tab_id: self.cfg.tab_id(),
                    url: u,
                    http_status: http_status_code,
                });
            }
        }

        fn on_load_error(
            &self,
            _browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            error_code: Errorcode,
            error_text: Option<&CefString>,
            failed_url: Option<&CefString>,
        ) {
            if error_code == Errorcode::ABORTED {
                return;
            }
            let is_main = frame.map(|f| f.is_main() != 0).unwrap_or(true);
            if !is_main {
                return;
            }
            if self.cfg.is_ext_popup {
                (self.cfg.sink)(CefCallbackEvent::ExtPopupLoadError {
                    error_code: *error_code.as_ref() as i32,
                    error_text: error_text.map(CefString::to_string).unwrap_or_default(),
                    failed_url: failed_url.map(CefString::to_string).unwrap_or_default(),
                });
                return;
            }
            (self.cfg.sink)(CefCallbackEvent::LoadError {
                tab_id: self.cfg.tab_id(),
                is_ui: self.cfg.is_ui,
                error_code: *error_code.as_ref() as i32,
                error_text: error_text.map(CefString::to_string).unwrap_or_default(),
                failed_url: failed_url.map(CefString::to_string).unwrap_or_default(),
            });
        }
    }
}

fn map_cef_resource_type(rt: ResourceType) -> NetworkResourceType {
    if rt == ResourceType::MAIN_FRAME {
        NetworkResourceType::MainFrameDocument
    } else if rt == ResourceType::SUB_FRAME {
        NetworkResourceType::SubFrame
    } else if rt == ResourceType::SCRIPT {
        NetworkResourceType::Script
    } else if rt == ResourceType::IMAGE {
        NetworkResourceType::Image
    } else if rt == ResourceType::STYLESHEET {
        NetworkResourceType::Stylesheet
    } else if rt == ResourceType::PING {
        NetworkResourceType::PingBeacon
    } else {
        NetworkResourceType::XmlHttpRequestFetch
    }
}

fn resolve_cef_cookie_req_ctx(
    cfg: &ClientConfig,
    browser: Option<&mut Browser>,
    frame: Option<&mut Frame>,
    req: &mut Request,
) -> Option<(String, String, bool)> {
    let req_url = cef_str_userfree(req.url());
    if starts_with_ignore_ascii_case(&req_url, "chrome-extension://") {
        return None;
    }
    let req_host = parse_http_host_port(&req_url)
        .map(|(h, _)| h)
        .unwrap_or_default();
    let is_main_frame = req.resource_type() == ResourceType::MAIN_FRAME;
    let mut doc_host = if is_main_frame {
        req_host.clone()
    } else {
        let first_party_url = cef_str_userfree(req.first_party_for_cookies());
        if starts_with_ignore_ascii_case(&first_party_url, "chrome-extension://") {
            return None;
        }
        parse_http_host_port(&first_party_url)
            .map(|(h, _)| h)
            .unwrap_or_default()
    };
    if !is_main_frame && doc_host.is_empty() {
        let ref_url = cef_str_userfree(req.referrer_url());
        if starts_with_ignore_ascii_case(&ref_url, "chrome-extension://") {
            return None;
        }
        if let Some((rh, _)) = parse_http_host_port(&ref_url) {
            doc_host = rh;
        }
    }
    if !is_main_frame && doc_host.is_empty() {
        if let Some(f) = frame {
            if f.is_valid() != 0 {
                let frame_url = cef_str_userfree(f.url());
                if starts_with_ignore_ascii_case(&frame_url, "chrome-extension://") {
                    return None;
                }
                if let Some((fh, _)) = parse_http_host_port(&frame_url) {
                    doc_host = fh;
                }
            }
        }
    }
    if !is_main_frame && doc_host.is_empty() {
        if let Some(main_url) = browser
            .and_then(|b| b.main_frame())
            .filter(|f| f.is_valid() != 0)
            .map(|f| cef_str_userfree(f.url()))
        {
            if starts_with_ignore_ascii_case(&main_url, "chrome-extension://") {
                return None;
            }
            if let Some((mh, _)) = parse_http_host_port(&main_url) {
                doc_host = mh;
            }
        }
    }
    if doc_host.is_empty() || is_local_or_ambiguous_host(&doc_host) {
        return Some((doc_host, req_host, true));
    }
    let disabled_domains = cached_adblock_disabled_domains(&cfg.shared_shell);
    let disabled = is_adblock_disabled_for_host(&doc_host, &disabled_domains);
    Some((doc_host, req_host, disabled))
}

type CefCookieReqCtx = Option<(String, String, bool)>;

fn should_allow_cef_cookie_cached(
    cfg: &ClientConfig,
    cached_req_ctx: &Mutex<Option<CefCookieReqCtx>>,
    browser: Option<&mut Browser>,
    frame: Option<&mut Frame>,
    request: Option<&mut Request>,
    cookie: Option<&Cookie>,
) -> ::std::os::raw::c_int {
    if cfg.is_ui || cfg.is_ext_popup {
        return 1;
    }
    let Some(req) = request else {
        return 1;
    };
    let ctx_opt = {
        let guard = cached_req_ctx.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref existing) = *guard {
            existing.clone()
        } else {
            drop(guard);
            crate::adblock_cache::ensure_synced(&cfg.shared_shell);
            let computed = resolve_cef_cookie_req_ctx(cfg, browser, frame, req);
            let mut guard = cached_req_ctx.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(computed.clone());
            computed
        }
    };
    let Some((doc_host, req_host, disabled)) = ctx_opt else {
        return 1;
    };
    if disabled || doc_host.is_empty() {
        return 1;
    }
    let mut cookie_domain = cookie
        .map(|c| c.domain.to_string())
        .unwrap_or_default()
        .trim()
        .trim_start_matches('.')
        .to_string();
    if cookie_domain.is_empty() {
        cookie_domain = req_host.clone();
    }
    if cookie_domain.is_empty() {
        return 1;
    }
    if is_trusted_antibot_host_extended(&cookie_domain)
        || is_trusted_antibot_host_extended(&req_host)
    {
        return 1;
    }
    if crate::adblock_cache::should_block_cookie_for_request(&doc_host, &req_host, &cookie_domain) {
        0
    } else {
        1
    }
}

wrap_cookie_access_filter! {
    struct SingularityCookieAccessFilter {
        cfg: Arc<ClientConfig>,
        cached_req_ctx: Arc<Mutex<Option<CefCookieReqCtx>>>,
    }

    impl CookieAccessFilter {
        fn can_send_cookie(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            request: Option<&mut Request>,
            cookie: Option<&Cookie>,
        ) -> ::std::os::raw::c_int {
            should_allow_cef_cookie_cached(&self.cfg, &self.cached_req_ctx, browser, frame, request, cookie)
        }

        fn can_save_cookie(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            request: Option<&mut Request>,
            _response: Option<&mut Response>,
            cookie: Option<&Cookie>,
        ) -> ::std::os::raw::c_int {
            should_allow_cef_cookie_cached(&self.cfg, &self.cached_req_ctx, browser, frame, request, cookie)
        }
    }
}

#[inline]
fn is_cacheable_static_resource_type_and_url(rtype: ResourceType, url: &str) -> bool {
    if !matches!(
        rtype,
        ResourceType::IMAGE
            | ResourceType::FONT_RESOURCE
            | ResourceType::STYLESHEET
            | ResourceType::FAVICON
    ) {
        return false;
    }
    let path_end = url.find(['?', '#']).unwrap_or(url.len());
    let path = &url[..path_end];
    let lower_tail = if path.len() > 8 {
        path[path.len() - 8..].to_ascii_lowercase()
    } else {
        path.to_ascii_lowercase()
    };
    !(lower_tail.ends_with(".js") || lower_tail.ends_with(".mjs") || lower_tail.ends_with(".wasm"))
}

fn parse_static_cache_ttl_secs(cache_control: &str) -> Option<u64> {
    let lower = cache_control.to_ascii_lowercase();
    if lower.contains("no-store") || lower.contains("private") || lower.contains("no-cache") {
        return None;
    }
    for part in lower.split(',') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("max-age=") {
            if let Ok(secs) = val.trim().trim_matches('"').parse::<u64>() {
                if secs > 0 {
                    return Some(secs.min(86_400));
                }
            }
        }
    }
    Some(300)
}

wrap_resource_handler! {
    struct ZeroCopyStaticResourceHandler {
        body: Arc<[u8]>,
        cursor: Arc<AtomicUsize>,
        status_code: u16,
        content_type: String,
        meta: Option<StaticAssetMetadata>,
    }

    impl ResourceHandler {
        fn open(
            &self,
            _request: Option<&mut Request>,
            handle_request: Option<&mut ::std::os::raw::c_int>,
            _callback: Option<&mut Callback>,
        ) -> ::std::os::raw::c_int {
            if let Some(flag) = handle_request {
                *flag = 1;
            }
            1
        }

        fn response_headers(
            &self,
            response: Option<&mut Response>,
            response_length: Option<&mut i64>,
            _redirect_url: Option<&mut CefString>,
        ) {
            if let Some(resp) = response {
                resp.set_status(i32::from(self.status_code));
                resp.set_mime_type(Some(&CefString::from(self.content_type.as_str())));
                if let Some(ref meta) = self.meta {
                    if let Some(ref v) = meta.etag {
                        resp.set_header_by_name(
                            Some(&CefString::from("ETag")),
                            Some(&CefString::from(v.as_ref())),
                            1,
                        );
                    }
                    if let Some(ref v) = meta.cache_control {
                        resp.set_header_by_name(
                            Some(&CefString::from("Cache-Control")),
                            Some(&CefString::from(v.as_ref())),
                            1,
                        );
                    }
                    if let Some(ref v) = meta.acao {
                        resp.set_header_by_name(
                            Some(&CefString::from("Access-Control-Allow-Origin")),
                            Some(&CefString::from(v.as_ref())),
                            1,
                        );
                    }
                    if let Some(ref v) = meta.corp {
                        resp.set_header_by_name(
                            Some(&CefString::from("Cross-Origin-Resource-Policy")),
                            Some(&CefString::from(v.as_ref())),
                            1,
                        );
                    }
                }
            }
            if let Some(len) = response_length {
                *len = self.body.len() as i64;
            }
        }

        fn skip(
            &self,
            bytes_to_skip: i64,
            bytes_skipped: Option<&mut i64>,
            _callback: Option<&mut ResourceSkipCallback>,
        ) -> ::std::os::raw::c_int {
            if bytes_to_skip <= 0 {
                if let Some(out) = bytes_skipped {
                    *out = 0;
                }
                return 0;
            }
            let total = self.body.len();
            let skip = (bytes_to_skip as usize).min(total);
            let mut cur = self.cursor.load(Ordering::Acquire);
            loop {
                let remaining = total.saturating_sub(cur);
                let step = skip.min(remaining);
                let next = cur.saturating_add(step);
                match self.cursor.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        if let Some(out) = bytes_skipped {
                            *out = step as i64;
                        }
                        return if step > 0 { 1 } else { 0 };
                    }
                    Err(actual) => cur = actual,
                }
            }
        }

        fn read(
            &self,
            data_out: *mut u8,
            bytes_to_read: ::std::os::raw::c_int,
            bytes_read: Option<&mut ::std::os::raw::c_int>,
            _callback: Option<&mut ResourceReadCallback>,
        ) -> ::std::os::raw::c_int {
            if data_out.is_null() || bytes_to_read <= 0 {
                if let Some(out) = bytes_read {
                    *out = 0;
                }
                return 0;
            }
            let total = self.body.len();
            let cur = self.cursor.load(Ordering::Acquire);
            if cur >= total {
                if let Some(out) = bytes_read {
                    *out = 0;
                }
                return 0;
            }
            let to_copy = (bytes_to_read as usize).min(total - cur);
            unsafe {
                core::ptr::copy_nonoverlapping(self.body.as_ptr().add(cur), data_out, to_copy);
            }
            self.cursor.store(cur + to_copy, Ordering::Release);
            if let Some(out) = bytes_read {
                *out = to_copy as i32;
            }
            1
        }

        fn cancel(&self) {}
    }
}

struct StaticAssetTapState {
    etld: String,
    canon_url: String,
    meta: StaticAssetMetadata,
    buf: Vec<u8>,
    aborted: bool,
    guard: SingleflightLeaderGuard,
}

unsafe extern "C" fn static_tap_init_filter(
    _self_: *mut sys::_cef_response_filter_t,
) -> ::std::os::raw::c_int {
    1
}

unsafe extern "C" fn static_tap_filter(
    self_: *mut sys::_cef_response_filter_t,
    data_in: *mut core::ffi::c_void,
    data_in_size: usize,
    data_in_read: *mut usize,
    data_out: *mut core::ffi::c_void,
    data_out_size: usize,
    data_out_written: *mut usize,
) -> sys::cef_response_filter_status_t {
    if self_.is_null() {
        return sys::cef_response_filter_status_t::RESPONSE_FILTER_ERROR;
    }
    let rc_impl = rc::RcImpl::<sys::_cef_response_filter_t, Mutex<StaticAssetTapState>>::get(self_);
    let to_copy = if data_in.is_null() || data_out.is_null() || data_in_size == 0 || data_out_size == 0 {
        0
    } else {
        data_in_size.min(data_out_size)
    };
    if to_copy > 0 {
        core::ptr::copy_nonoverlapping(data_in.cast::<u8>(), data_out.cast::<u8>(), to_copy);
    }
    if !data_in_read.is_null() {
        *data_in_read = to_copy;
    }
    if !data_out_written.is_null() {
        *data_out_written = to_copy;
    }
    if let Ok(mut state) = rc_impl.interface.lock() {
        if to_copy > 0 && !state.aborted {
            if state.buf.len().saturating_add(to_copy) <= MAX_STATIC_ASSET_BODY_BYTES {
                let slice = core::slice::from_raw_parts(data_in.cast::<u8>(), to_copy);
                state.buf.extend_from_slice(slice);
            } else {
                state.aborted = true;
                state.buf.clear();
            }
        }
        if data_in_size == 0 {
            if !state.aborted && !state.buf.is_empty() {
                let body: Arc<[u8]> = Arc::from(std::mem::take(&mut state.buf));
                let _ = static_asset_cache().put(
                    &state.etld,
                    &state.canon_url,
                    body,
                    state.meta.clone(),
                );
            }
            state.guard.complete();
            return sys::cef_response_filter_status_t::RESPONSE_FILTER_DONE;
        }
    }
    if to_copy < data_in_size {
        sys::cef_response_filter_status_t::RESPONSE_FILTER_NEED_MORE_DATA
    } else {
        sys::cef_response_filter_status_t::RESPONSE_FILTER_DONE
    }
}

fn create_raw_static_asset_response_filter(state: StaticAssetTapState) -> ResponseFilter {
    let raw_obj = sys::_cef_response_filter_t {
        base: unsafe { core::mem::zeroed() },
        init_filter: Some(static_tap_init_filter),
        filter: Some(static_tap_filter),
    };
    let boxed = rc::RcImpl::new(raw_obj, Mutex::new(state));
    rc::ConvertReturnValue::wrap_result(boxed.cast::<sys::_cef_response_filter_t>())
}

type SurrogateHitEntry = (String, Arc<[u8]>);

wrap_resource_request_handler! {
    struct SingularityResourceRequestHandler {
        cfg: Arc<ClientConfig>,
        cached_hit: Arc<Mutex<Option<StaticAssetEntry>>>,
        surrogate_hit: Arc<Mutex<Option<SurrogateHitEntry>>>,
        sf_key: Arc<Mutex<Option<(String, String)>>>,
        sf_guard: Arc<Mutex<Option<SingleflightLeaderGuard>>>,
        sf_meta: Arc<Mutex<Option<StaticAssetMetadata>>>,
    }

    impl ResourceRequestHandler {
        fn cookie_access_filter(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            _request: Option<&mut Request>,
        ) -> Option<CookieAccessFilter> {
            if self.cfg.is_ui
                || self.cfg.is_ext_popup
                || crate::adblock_cache::is_cookie_blocking_allow_all()
            {
                return None;
            }
            Some(SingularityCookieAccessFilter::new(
                Arc::clone(&self.cfg),
                Arc::new(Mutex::new(None)),
            ))
        }

        fn on_before_resource_load(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            request: Option<&mut Request>,
            _callback: Option<&mut Callback>,
        ) -> ReturnValue {
            let Some(req) = request else {
                return ReturnValue::CONTINUE;
            };
            let url = cef_str_userfree(req.url());
            if self.cfg.is_ui {
                // Hard navigation & extension isolation lock for `ui_browser` and floating UI
                // popovers: never allow third-party extension subresources to load inside the
                // privileged UI shell, and strictly cancel any main-frame request outside the
                // exact local UI shell document (`/` or `/index.html`).
                if starts_with_ignore_ascii_case(&url, "chrome-extension://")
                    || starts_with_ignore_ascii_case(&url, "chrome-untrusted://")
                {
                    return ReturnValue::CANCEL;
                }
                if req.resource_type() == ResourceType::MAIN_FRAME
                    && !is_exact_local_ui_origin(&url, self.cfg.bind_port)
                {
                    return ReturnValue::CANCEL;
                }
                return ReturnValue::CONTINUE;
            }
            if starts_with_ignore_ascii_case(&url, "chrome-extension://")
                || starts_with_ignore_ascii_case(&url, "chrome-untrusted://")
            {
                return ReturnValue::CONTINUE;
            }
            if is_blocked_local_ipc_url(&url, self.cfg.bind_port) {
                let is_main = req.resource_type() == ResourceType::MAIN_FRAME;
                let rf = cef_str_userfree(req.referrer_url());
                let is_useful_ctx = |s: &str| {
                    let t = s.trim();
                    !t.is_empty()
                        && !t.eq_ignore_ascii_case("about:blank")
                        && !t.eq_ignore_ascii_case("about:srcdoc")
                        && !t.eq_ignore_ascii_case("null")
                };
                let ctx_url = if is_main
                    && rf.trim().is_empty()
                    && self.cfg.matches_browser_initiated_local_file(&url)
                {
                    None
                } else {
                    let fp = cef_str_userfree(req.first_party_for_cookies());
                    if is_useful_ctx(&fp) {
                        Some(fp)
                    } else if is_useful_ctx(&rf) {
                        Some(rf)
                    } else if let Some(fu) = frame
                        .as_deref()
                        .filter(|f| f.is_valid() != 0)
                        .map(|f| cef_str_userfree(f.url()))
                        .filter(|s| is_useful_ctx(s))
                    {
                        Some(fu)
                    } else if let Some(mu) = browser
                        .as_deref()
                        .and_then(|b| b.main_frame())
                        .filter(|f| f.is_valid() != 0)
                        .map(|f| cef_str_userfree(f.url()))
                        .filter(|s| is_useful_ctx(s))
                    {
                        Some(mu)
                    } else if !is_main {
                        self.cfg.active_local_file_doc_url()
                    } else {
                        None
                    }
                };
                if !is_allowed_authorized_local_file_nav(&url, ctx_url.as_deref(), is_main) {
                    return ReturnValue::CANCEL;
                }
                return ReturnValue::CONTINUE;
            }
            if self.cfg.is_blocked_by_kill_switch(&url) {
                return ReturnValue::CANCEL;
            }
            // Extension popups remain exempt from the adblocker, but NEVER from the Kill-Switch
            // or local IPC / `file://` guard.
            if self.cfg.is_ext_popup {
                return ReturnValue::CONTINUE;
            }
            let rtype = req.resource_type();
            if rtype == ResourceType::MAIN_FRAME {
                self.cfg.tab_adblocked_count.store(0, Ordering::Release);
                self.cfg.cf_challenge_active.store(false, Ordering::Release);
                let mut effective_url = url;
                let parsed_host = parse_http_host_port(&effective_url).map(|(h, _)| h);
                let is_local_or_ext = parsed_host.as_deref().is_none_or(|h| {
                    is_local_or_ambiguous_host(h)
                        || host_matches_ext_domain_set(
                            h,
                            &cached_extension_host_domains(&self.cfg.roaming_root),
                        )
                });
                let (gpc_enabled, https_only_enabled) = cached_privacy_flags(&self.cfg.shared_shell);
                let disabled_domains = cached_adblock_disabled_domains(&self.cfg.shared_shell);
                let site_adblock_disabled = parsed_host
                    .as_deref()
                    .is_some_and(|h| is_adblock_disabled_for_host(h, &disabled_domains));
                let blocked_before_upgrade =
                    if !https_only_enabled && !is_local_or_ext && !site_adblock_disabled {
                        if let Some(ref host) = parsed_host {
                            !crate::common::is_exempt_oauth_or_gsi_subresource(
                                &effective_url,
                                host,
                                None,
                                None,
                            ) && matches!(
                                crate::adblock_cache::evaluate_request(
                                    &self.cfg.shared_shell,
                                    &effective_url,
                                    host,
                                    host,
                                    NetworkResourceType::MainFrameDocument,
                                ),
                                FilterDecision::BlockedByDomainRule(_)
                                    | FilterDecision::BlockedByPatternRule(_)
                            )
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                if gpc_enabled {
                    req.set_header_by_name(
                        Some(&CefString::from("Sec-GPC")),
                        Some(&CefString::from("1")),
                        1,
                    );
                }
                if blocked_before_upgrade {
                    self.cfg.tab_adblocked_count.fetch_add(1, Ordering::AcqRel);
                    if self.cfg.tab_id() != 0 {
                        (self.cfg.sink)(CefCallbackEvent::AdBlocked {
                            tab_id: self.cfg.tab_id(),
                            blocked_url: effective_url,
                            domain: parsed_host.unwrap_or_default(),
                        });
                    }
                    return ReturnValue::CANCEL;
                }
                if https_only_enabled {
                    if let Some(rest) = strip_prefix_ignore_ascii_case(&effective_url, "http://") {
                        let is_local = parsed_host
                            .as_deref()
                            .is_some_and(is_local_or_ambiguous_host);
                        let is_http_allowed = parsed_host.as_deref().is_some_and(|h| {
                            crate::adblock_cache::is_http_exception_cached(h)
                                || crate::adblock_cache::is_http_exception_cached(&effective_url)
                                || crate::api_v3::is_http_allowed_for_host_or_url(
                                    &self.cfg.shared_shell,
                                    h,
                                    &effective_url,
                                )
                        });
                        if !is_local && !is_http_allowed {
                            let upgraded = format!("https://{}", rest);
                            req.set_url(Some(&CefString::from(upgraded.as_str())));
                            effective_url = upgraded;
                        }
                    }
                    if !is_local_or_ext
                        && !site_adblock_disabled
                        && self.cfg.is_blocked_main_frame_by_adblocker(&effective_url)
                    {
                        self.cfg.tab_adblocked_count.fetch_add(1, Ordering::AcqRel);
                        if self.cfg.tab_id() != 0 {
                            (self.cfg.sink)(CefCallbackEvent::AdBlocked {
                                tab_id: self.cfg.tab_id(),
                                blocked_url: effective_url,
                                domain: parsed_host.unwrap_or_default(),
                            });
                        }
                        return ReturnValue::CANCEL;
                    }
                }
                return ReturnValue::CONTINUE;
            }
            // Note: `Sec-GPC: 1` is intentionally restricted to top-level `MAIN_FRAME` navigations
            // above. Injecting `Sec-GPC` on subresources in `on_before_resource_load` runs before
            // Chromium's `CorsURLLoader` and (since CEF does not expose `cors_exempt_headers` and
            // `sec-gpc` is not CORS-safelisted) triggers failing `OPTIONS` preflights on cross-origin
            // `fetch`/XHR/Cloudflare Turnstile/Dark Reader stylesheet requests.
            let Some((req_host, _)) = parse_http_host_port(&url) else {
                return ReturnValue::CONTINUE;
            };
            let first_party_url = cef_str_userfree(req.first_party_for_cookies());
            if starts_with_ignore_ascii_case(&first_party_url, "chrome-extension://") {
                return ReturnValue::CONTINUE;
            }
            let mut doc_host = parse_http_host_port(&first_party_url)
                .map(|(h, _)| h)
                .unwrap_or_default();
            let ref_url = cef_str_userfree(req.referrer_url());
            if starts_with_ignore_ascii_case(&ref_url, "chrome-extension://") {
                return ReturnValue::CONTINUE;
            }
            let ref_host = parse_http_host_port(&ref_url).map(|(h, _)| h);
            if doc_host.is_empty() {
                if let Some(ref rh) = ref_host {
                    doc_host = rh.clone();
                }
            }
            let mut frame_host: Option<String> = None;
            if let Some(f) = frame {
                if f.is_valid() != 0 {
                    let frame_url = cef_str_userfree(f.url());
                    if starts_with_ignore_ascii_case(&frame_url, "chrome-extension://") {
                        return ReturnValue::CONTINUE;
                    }
                    frame_host = parse_http_host_port(&frame_url).map(|(h, _)| h);
                }
            }
            if doc_host.is_empty() {
                if let Some(ref fh) = frame_host {
                    doc_host = fh.clone();
                }
            }
            if doc_host.is_empty() {
                if let Some(main_url) = browser
                    .and_then(|b| b.main_frame())
                    .filter(|f| f.is_valid() != 0)
                    .map(|f| cef_str_userfree(f.url()))
                {
                    if starts_with_ignore_ascii_case(&main_url, "chrome-extension://") {
                        return ReturnValue::CONTINUE;
                    }
                    if let Some((mh, _)) = parse_http_host_port(&main_url) {
                        doc_host = mh;
                    }
                }
            }
            // Respect per-site adblocker opt-out (`adblock_disabled_domains`) for top-level/main frame
            // using the lock-free/RwLock cache before invoking the native blocker.
            if !doc_host.is_empty() {
                let disabled_domains = cached_adblock_disabled_domains(&self.cfg.shared_shell);
                if is_adblock_disabled_for_host(&doc_host, &disabled_domains) {
                    return ReturnValue::CONTINUE;
                }
            }
            let ext_domains = cached_extension_host_domains(&self.cfg.roaming_root);
            if host_matches_ext_domain_set(&req_host, &ext_domains) {
                return ReturnValue::CONTINUE;
            }
            // Enforce per-site / global "Block Scripts" (NoScript) before same-ecosystem allowlist
            // so first-party and third-party scripts are cancelled when requested by the user.
            if rtype == ResourceType::SCRIPT && !doc_host.is_empty() {
                crate::adblock_cache::ensure_synced(&self.cfg.shared_shell);
                if crate::adblock_cache::should_block_scripts_for_host(&doc_host) {
                    self.cfg.tab_adblocked_count.fetch_add(1, Ordering::AcqRel);
                    crate::adblock_cache::record_blocked_delta();
                    if self.cfg.tab_id() != 0 {
                        (self.cfg.sink)(CefCallbackEvent::AdBlocked {
                            tab_id: self.cfg.tab_id(),
                            blocked_url: url,
                            domain: req_host,
                        });
                    }
                    return ReturnValue::CANCEL;
                }
            }
            // Never block same-site or same-platform CDN/API resources (TikTok, YouTube, Twitch,
            // Google, Meta, Discord, X), except dedicated ad/tracker endpoints explicitly denied.
            let same_ecosystem_allowed = !doc_host.is_empty()
                && crate::common::is_same_platform_ecosystem_normalized(
                    &crate::common::normalize_domain_label(&doc_host),
                    &crate::common::normalize_domain_label(&req_host),
                )
                && !crate::common::is_same_ecosystem_ad_or_tracker_bypass_denied(&req_host, &url);
            // Never block embedded OAuth / Sign-In with Google (GSI) identity provider requests
            // (e.g. `accounts.google.com/gsi/log`, or `play.google.com/log` initiated inside an
            // `accounts.google.com/gsi/button` iframe) via third-party privacy/annoyance lists.
            let exempt_oauth_or_antibot = is_trusted_antibot_host_extended(&req_host)
                || crate::common::is_exempt_oauth_or_gsi_subresource(
                    &url,
                    &req_host,
                    frame_host.as_deref(),
                    ref_host.as_deref(),
                );
            if !same_ecosystem_allowed && !exempt_oauth_or_antibot {
                // Apply native UBlockNetworkEngine IN PRIORITY via the concurrent RwLock mirror
                // (note: `crate::adblock_cache::evaluate_request_detailed`).
                let res_type = map_cef_resource_type(rtype);
                let eval = crate::adblock_cache::evaluate_request_detailed(
                    &self.cfg.shared_shell,
                    &url,
                    &req_host,
                    &doc_host,
                    res_type,
                );
                let blocked_by_native = !matches!(
                    eval.decision,
                    FilterDecision::Allow | FilterDecision::AllowByExceptionRule(_)
                );
                if blocked_by_native {
                    self.cfg.tab_adblocked_count.fetch_add(1, Ordering::AcqRel);
                    if self.cfg.tab_id() != 0 {
                        (self.cfg.sink)(CefCallbackEvent::AdBlocked {
                            tab_id: self.cfg.tab_id(),
                            blocked_url: url,
                            domain: req_host,
                        });
                    }
                    if let Some(surrogate) = eval.redirect_resource {
                        let decoded = if surrogate.is_base64 {
                            base64::engine::general_purpose::STANDARD
                                .decode(surrogate.body.as_bytes())
                                .unwrap_or_default()
                        } else {
                            surrogate.body.into_bytes()
                        };
                        if let Ok(mut slot) = self.surrogate_hit.lock() {
                            *slot = Some((surrogate.mime_type, Arc::from(decoded)));
                        }
                        return ReturnValue::CONTINUE;
                    }
                    return ReturnValue::CANCEL;
                }
            }

            // ShardedStaticAssetCache fast-path (STRICTLY non-script static CDN assets only).
            if !self.cfg.is_private
                && is_cacheable_static_resource_type_and_url(rtype, &url)
                && cef_str_userfree(req.method()).eq_ignore_ascii_case("GET")
                && cef_str_userfree(req.header_by_name(Some(&CefString::from("Authorization"))))
                    .trim()
                    .is_empty()
            {
                if let Some(canon_url) = canonicalize_static_cdn_url(&url) {
                    let etld_raw = singularity_core::extract_etld_plus_one(&doc_host);
                    let etld = if etld_raw.is_empty() {
                        doc_host.clone()
                    } else {
                        etld_raw
                    };
                    let key = (etld.clone(), canon_url.clone());
                    if let Some(hit) = static_asset_cache().get(&etld, &canon_url, unix_now()) {
                        if let Ok(mut slot) = self.cached_hit.lock() {
                            *slot = Some(hit);
                        }
                        return ReturnValue::CONTINUE;
                    }
                    let mut is_leader = false;
                    let mut queued_async = false;
                    if let Ok(mut sf) = static_singleflight_map().lock() {
                        if let Some(waiters) = sf.get_mut(&key) {
                            if waiters.len() < MAX_SINGLEFLIGHT_WAITERS {
                                if let Some(cb) = _callback {
                                    waiters.push(cb.clone());
                                    queued_async = true;
                                }
                            }
                        } else {
                            sf.insert(key.clone(), Vec::new());
                            is_leader = true;
                        }
                    }
                    if queued_async {
                        if let Ok(mut kslot) = self.sf_key.lock() {
                            *kslot = Some(key);
                        }
                        return ReturnValue::CONTINUE_ASYNC;
                    }
                    if is_leader {
                        if let Ok(mut kslot) = self.sf_key.lock() {
                            *kslot = Some(key.clone());
                        }
                        if let Ok(mut gslot) = self.sf_guard.lock() {
                            *gslot = Some(SingleflightLeaderGuard::new(key));
                        }
                    }
                }
            }
            ReturnValue::CONTINUE
        }

        fn resource_handler(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            _request: Option<&mut Request>,
        ) -> Option<ResourceHandler> {
            if let Some((mime, body)) = self.surrogate_hit.lock().ok().and_then(|mut g| g.take()) {
                return Some(ZeroCopyStaticResourceHandler::new(
                    body,
                    Arc::new(AtomicUsize::new(0)),
                    200,
                    mime,
                    None,
                ));
            }
            if let Some(entry) = self.cached_hit.lock().ok().and_then(|mut g| g.take()) {
                return Some(ZeroCopyStaticResourceHandler::new(
                    entry.body,
                    Arc::new(AtomicUsize::new(0)),
                    entry.meta.status_code,
                    entry.meta.content_type.to_string(),
                    Some(entry.meta),
                ));
            }
            // Singleflight follower wake-up check
            let is_leader = self.sf_guard.lock().ok().is_some_and(|g| g.is_some());
            if !is_leader {
                if let Some((etld, canon_url)) = self.sf_key.lock().ok().and_then(|mut g| g.take()) {
                    if let Some(entry) = static_asset_cache().get(&etld, &canon_url, unix_now()) {
                        return Some(ZeroCopyStaticResourceHandler::new(
                            entry.body,
                            Arc::new(AtomicUsize::new(0)),
                            entry.meta.status_code,
                            entry.meta.content_type.to_string(),
                            Some(entry.meta),
                        ));
                    }
                }
            }
            None
        }

        fn on_resource_response(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            request: Option<&mut Request>,
            response: Option<&mut Response>,
        ) -> ::std::os::raw::c_int {
            if self.cfg.is_ui || self.cfg.is_ext_popup {
                return 0;
            }
            if let (Some(req), Some(resp)) = (request, response) {
                let status = resp.status();
                if req.resource_type() == ResourceType::MAIN_FRAME {
                    if status != 403 && status != 503 && status != 429 {
                        self.cfg
                            .cf_challenge_active
                            .store(false, Ordering::Release);
                        return 0;
                    }
                    let cf_mitigated =
                        cef_str_userfree(resp.header_by_name(Some(&CefString::from("cf-mitigated"))));
                    let server =
                        cef_str_userfree(resp.header_by_name(Some(&CefString::from("server"))));
                    let x_datadome =
                        cef_str_userfree(resp.header_by_name(Some(&CefString::from("x-datadome"))));
                    let x_px =
                        cef_str_userfree(resp.header_by_name(Some(&CefString::from("x-px-blocked"))));
                    let set_cookie =
                        cef_str_userfree(resp.header_by_name(Some(&CefString::from("set-cookie"))));
                    let is_waf = is_waf_challenge_response_extended(
                        status,
                        &cf_mitigated,
                        &server,
                        &x_datadome,
                        &x_px,
                        &set_cookie,
                    );
                    self.cfg
                        .cf_challenge_active
                        .store(is_waf, Ordering::Release);
                    return 0;
                }
                let is_leader = self.sf_guard.lock().ok().is_some_and(|g| g.is_some());
                if is_leader && status == 200 {
                    let cc = cef_str_userfree(resp.header_by_name(Some(&CefString::from("cache-control"))));
                    let set_cookie = cef_str_userfree(resp.header_by_name(Some(&CefString::from("set-cookie"))));
                    let cl_raw = cef_str_userfree(resp.header_by_name(Some(&CefString::from("content-length"))));
                    let cl_ok = cl_raw
                        .trim()
                        .parse::<usize>()
                        .map_or(true, |n| n <= MAX_STATIC_ASSET_BODY_BYTES);
                    if set_cookie.trim().is_empty() && cl_ok {
                        if let Some(ttl_secs) = parse_static_cache_ttl_secs(&cc) {
                            let mime = cef_str_userfree(resp.mime_type());
                            let etag = cef_str_userfree(resp.header_by_name(Some(&CefString::from("etag"))));
                            let acao = cef_str_userfree(resp.header_by_name(Some(&CefString::from("access-control-allow-origin"))));
                            let corp = cef_str_userfree(resp.header_by_name(Some(&CefString::from("cross-origin-resource-policy"))));
                            if let Ok(mut slot) = self.sf_meta.lock() {
                                *slot = Some(StaticAssetMetadata {
                                    content_type: Arc::from(if mime.is_empty() { "application/octet-stream" } else { mime.as_str() }),
                                    etag: if etag.is_empty() { None } else { Some(Arc::from(etag)) },
                                    cache_control: if cc.is_empty() { None } else { Some(Arc::from(cc)) },
                                    acao: if acao.is_empty() { None } else { Some(Arc::from(acao)) },
                                    corp: if corp.is_empty() { None } else { Some(Arc::from(corp)) },
                                    status_code: 200,
                                    created_unix: unix_now(),
                                    ttl_secs,
                                });
                            }
                        }
                    }
                }
            }
            0
        }

        fn resource_response_filter(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            _request: Option<&mut Request>,
            _response: Option<&mut Response>,
        ) -> Option<ResponseFilter> {
            let meta = self.sf_meta.lock().ok().and_then(|mut g| g.take())?;
            let (etld, canon_url) = self.sf_key.lock().ok().and_then(|mut g| g.take())?;
            let guard = self.sf_guard.lock().ok().and_then(|mut g| g.take())?;
            Some(create_raw_static_asset_response_filter(StaticAssetTapState {
                etld,
                canon_url,
                meta,
                buf: Vec::new(),
                aborted: false,
                guard,
            }))
        }

        fn on_resource_load_complete(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            _request: Option<&mut Request>,
            _response: Option<&mut Response>,
            _status: UrlrequestStatus,
            _received_content_length: i64,
        ) {
            if let Ok(mut g) = self.sf_guard.lock() {
                if let Some(mut guard) = g.take() {
                    guard.complete();
                }
            }
        }
    }
}

fn resolve_frame_origin(
    browser: Option<&Browser>,
    frame: Option<&Frame>,
    fallback_referrer: Option<&str>,
) -> String {
    if let Some(main_url) = browser
        .and_then(|b| b.main_frame())
        .filter(|f| f.is_valid() != 0)
        .map(|f| cef_str_userfree(f.url()))
    {
        let orig = crate::server::extract_protocol_request_origin(&main_url);
        if !orig.is_empty() {
            return orig;
        }
    }
    if let Some(frame_url) = frame
        .filter(|f| f.is_valid() != 0)
        .map(|f| cef_str_userfree(f.url()))
    {
        let orig = crate::server::extract_protocol_request_origin(&frame_url);
        if !orig.is_empty() {
            return orig;
        }
    }
    if let Some(ref_url) = fallback_referrer {
        let orig = crate::server::extract_protocol_request_origin(ref_url);
        if !orig.is_empty() {
            return orig;
        }
    }
    String::new()
}

wrap_request_handler! {
    struct SingularityRequestHandler {
        cfg: Arc<ClientConfig>,
    }

    impl RequestHandler {
        fn on_before_browse(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            request: Option<&mut Request>,
            user_gesture: ::std::os::raw::c_int,
            is_redirect: ::std::os::raw::c_int,
        ) -> ::std::os::raw::c_int {
            if self.cfg.is_ui {
                let is_main = frame.map(|f| f.is_main() != 0).unwrap_or(true);
                if !is_main {
                    return 0;
                }
                let Some(req) = request else {
                    return 0;
                };
                let url = cef_str_userfree(req.url());
                return match classify_ui_browser_navigation(&url, self.cfg.bind_port) {
                    UiBrowserNavigationAction::AllowInUi => 0,
                    UiBrowserNavigationAction::OpenInNewTab(target_url) => {
                        (self.cfg.sink)(CefCallbackEvent::OpenNewTab {
                            url: target_url,
                            background: false,
                            from_ui: true,
                        });
                        1
                    }
                    UiBrowserNavigationAction::BlockSilent => 1,
                };
            }
            if let Some(req) = request {
                let url = cef_str_userfree(req.url());
                let is_main = frame.as_ref().map(|f| f.is_main() != 0).unwrap_or(true);
                // SECURITY: If the user dropped a local PC image or PDF onto a web tab and the page
                // did not consume the drop, Chromium attempts default main-frame `file://` navigation.
                // - Matched dragged local image -> hand off to hardened OLED image viewer (`return 1`).
                // - Matched dragged local PDF -> explicitly authorize it so Chromium's built-in
                //   PDFium viewer renders it cleanly (`return 0`).
                // - Already OS/CLI-authorized local document (`.pdf`, `.html`, etc.) -> fall through
                //   to `is_allowed_authorized_local_file_nav` so it renders instead of blanking out!
                // - Any other `file:` navigation -> strictly cancel (`return 1`).
                if is_main && is_redirect == 0 && starts_with_ignore_ascii_case(url.trim(), "file:")
                {
                    if let Some(decoded) = decode_local_file_url_to_path(&url) {
                        let decoded_str = decoded.to_string_lossy();
                        if is_allowed_local_image_ext(&decoded_str) {
                            if let Some(matched_path) = self.cfg.consume_matching_drag_file(&decoded)
                            {
                                (self.cfg.sink)(CefCallbackEvent::OpenDroppedLocalImage {
                                    tab_id: self.cfg.tab_id(),
                                    path: matched_path,
                                });
                                return 1;
                            }
                        } else if crate::default_browser::has_allowed_local_browser_file_extension(
                            &decoded_str,
                        ) {
                            if let Some(matched_path) = self.cfg.consume_matching_drag_file(&decoded)
                            {
                                if crate::default_browser::authorize_local_browser_file_url(
                                    &matched_path.to_string_lossy(),
                                )
                                .is_some()
                                {
                                    self.cfg.mark_browser_initiated_local_file(&url);
                                }
                            }
                        }
                    }
                    if !is_allowed_authorized_local_file_nav(&url, None, true) {
                        return 1;
                    }
                }
                if is_main
                    && is_redirect == 0
                    && starts_with_ignore_ascii_case(url.trim(), "data:image/")
                    && is_safe_raster_data_image_url(url.trim())
                {
                    if let Some(matched_data_url) =
                        self.cfg.consume_matching_drag_data_image(url.trim())
                    {
                        (self.cfg.sink)(CefCallbackEvent::OpenDroppedDataImage {
                            tab_id: self.cfg.tab_id(),
                            data_url: matched_data_url,
                        });
                        return 1;
                    }
                }
                match crate::server::classify_external_protocol_url(&url) {
                    crate::server::ExternalProtocolVerdict::BlockedDangerous => return 1,
                    crate::server::ExternalProtocolVerdict::External { scheme } => {
                        if !self.cfg.kill_switch.is_emergency_lockdown() {
                            let referrer = cef_str_userfree(req.referrer_url());
                            let origin = resolve_frame_origin(
                                browser.as_deref(),
                                frame.as_deref(),
                                Some(&referrer),
                            );
                            (self.cfg.sink)(CefCallbackEvent::ExternalProtocolRequested {
                                tab_id: self.cfg.tab_id(),
                                url: url.trim().to_string(),
                                scheme,
                                origin,
                            });
                        }
                        return 1;
                    }
                    crate::server::ExternalProtocolVerdict::NotExternal => {}
                }
                if is_blocked_local_ipc_url(&url, self.cfg.bind_port) {
                    let rf = cef_str_userfree(req.referrer_url());
                    let is_useful_ctx = |s: &str| {
                        let t = s.trim();
                        !t.is_empty()
                            && !t.eq_ignore_ascii_case("about:blank")
                            && !t.eq_ignore_ascii_case("about:srcdoc")
                            && !t.eq_ignore_ascii_case("null")
                    };
                    let ctx_url = if is_main
                        && is_redirect == 0
                        && rf.trim().is_empty()
                        && self.cfg.matches_browser_initiated_local_file(&url)
                    {
                        None
                    } else if is_useful_ctx(&rf) {
                        Some(rf)
                    } else if let Some(fu) = frame
                        .as_deref()
                        .filter(|f| f.is_valid() != 0)
                        .map(|f| cef_str_userfree(f.url()))
                        .filter(|s| is_useful_ctx(s))
                    {
                        Some(fu)
                    } else if let Some(mu) = browser
                        .as_deref()
                        .and_then(|b| b.main_frame())
                        .filter(|f| f.is_valid() != 0)
                        .map(|f| cef_str_userfree(f.url()))
                        .filter(|s| is_useful_ctx(s))
                    {
                        Some(mu)
                    } else if !is_main {
                        self.cfg.active_local_file_doc_url()
                    } else {
                        None
                    };
                    if !is_allowed_authorized_local_file_nav(&url, ctx_url.as_deref(), is_main) {
                        return 1; // Cancel navigation to local IPC port or unauthorized file://
                    }
                }
                if self.cfg.is_blocked_by_kill_switch(&url) {
                    return 1; // Enforce Mullvad Kill-Switch / Emergency Lockdown on navigations & redirects
                }
                if is_main && !self.cfg.is_ext_popup {
                    let method = cef_str_userfree(req.method());
                    if method.eq_ignore_ascii_case("GET") {
                        if let Some(unwrapped) = unwrap_tracking_redirect_url(&url) {
                            if !is_blocked_local_ipc_url(&unwrapped, self.cfg.bind_port)
                                && !self.cfg.is_blocked_by_kill_switch(&unwrapped)
                            {
                                if self.cfg.is_blocked_main_frame_by_adblocker(&unwrapped) {
                                    return 1;
                                }
                                if let Some(f) = frame {
                                    if f.is_valid() != 0 {
                                        if user_gesture != 0 {
                                            self.cfg.record_user_gesture();
                                        }
                                        f.load_url(Some(&CefString::from(unwrapped.as_str())));
                                        return 1;
                                    }
                                }
                            }
                        }
                    }
                }
                if is_main && self.cfg.is_blocked_main_frame_by_adblocker(&url) {
                    return 1; // Enforce Singularity Shield MainFrameDocument blocking on in-page navigations
                }
                if user_gesture != 0 {
                    self.cfg.record_user_gesture();
                } else if is_redirect == 0 {
                    self.cfg.record_non_gesture_nav(&url);
                }
            }
            0
        }

        fn on_open_urlfrom_tab(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            target_url: Option<&CefString>,
            target_disposition: WindowOpenDisposition,
            user_gesture: ::std::os::raw::c_int,
        ) -> ::std::os::raw::c_int {
            if self.cfg.is_ui {
                let url = target_url.map(CefString::to_string).unwrap_or_default();
                return match classify_ui_browser_navigation(&url, self.cfg.bind_port) {
                    UiBrowserNavigationAction::AllowInUi => 0,
                    UiBrowserNavigationAction::OpenInNewTab(target_url) => {
                        (self.cfg.sink)(CefCallbackEvent::OpenNewTab {
                            url: target_url,
                            background: false,
                            from_ui: true,
                        });
                        1
                    }
                    UiBrowserNavigationAction::BlockSilent => 1,
                };
            }
            if user_gesture != 0 {
                self.cfg.record_user_gesture();
            }
            let url = target_url.map(CefString::to_string).unwrap_or_default();
            match crate::server::classify_external_protocol_url(&url) {
                crate::server::ExternalProtocolVerdict::BlockedDangerous => return 1,
                crate::server::ExternalProtocolVerdict::External { scheme } => {
                    if !self.cfg.kill_switch.is_emergency_lockdown() {
                        let origin = resolve_frame_origin(
                            browser.as_deref(),
                            frame.as_deref(),
                            None,
                        );
                        (self.cfg.sink)(CefCallbackEvent::ExternalProtocolRequested {
                            tab_id: self.cfg.tab_id(),
                            url: url.trim().to_string(),
                            scheme,
                            origin,
                        });
                    }
                    return 1;
                }
                crate::server::ExternalProtocolVerdict::NotExternal => {}
            }
            let mut local_file_allowed = false;
            if is_blocked_local_ipc_url(&url, self.cfg.bind_port) {
                let ctx_url = frame
                    .as_deref()
                    .filter(|f| f.is_valid() != 0)
                    .map(|f| cef_str_userfree(f.url()))
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        browser
                            .as_deref()
                            .and_then(|b| b.main_frame())
                            .filter(|f| f.is_valid() != 0)
                            .map(|f| cef_str_userfree(f.url()))
                            .filter(|s| !s.trim().is_empty())
                    });
                if is_allowed_authorized_local_file_nav(&url, ctx_url.as_deref(), true) {
                    local_file_allowed = true;
                } else {
                    return 1;
                }
            }
            if self.cfg.is_blocked_by_kill_switch(&url) {
                return 1;
            }
            if target_disposition == WindowOpenDisposition::CURRENT_TAB {
                return 0;
            }
            if parse_http_host_port(&url).is_some() || local_file_allowed {
                let background = target_disposition == WindowOpenDisposition::NEW_BACKGROUND_TAB
                    || is_ctrl_or_mbutton_down_cef();
                (self.cfg.sink)(CefCallbackEvent::OpenNewTab {
                    url,
                    background,
                    from_ui: false,
                });
                return 1;
            }
            0
        }

        fn resource_request_handler(
            &self,
            _browser: Option<&mut Browser>,
            _frame: Option<&mut Frame>,
            request: Option<&mut Request>,
            _is_navigation: ::std::os::raw::c_int,
            _is_download: ::std::os::raw::c_int,
            _request_initiator: Option<&CefString>,
            _disable_default_handling: Option<&mut ::std::os::raw::c_int>,
        ) -> Option<ResourceRequestHandler> {
            if !self.cfg.is_ui && !self.cfg.is_ext_popup {
                if let Some(req) = request {
                    let url = cef_str_userfree(req.url());
                    if (starts_with_ignore_ascii_case(&url, "blob:")
                        || starts_with_ignore_ascii_case(&url, "data:"))
                        && !is_blocked_local_ipc_url(&url, self.cfg.bind_port)
                        && !is_blocked_local_ipc_url(&url, 0)
                    {
                        return None;
                    }
                }
            }
            Some(SingularityResourceRequestHandler::new(
                self.cfg.clone(),
                Arc::new(Mutex::new(None)),
                Arc::new(Mutex::new(None)),
                Arc::new(Mutex::new(None)),
                Arc::new(Mutex::new(None)),
                Arc::new(Mutex::new(None)),
            ))
        }

        fn on_certificate_error(
            &self,
            _browser: Option<&mut Browser>,
            _cert_error: Errorcode,
            request_url: Option<&CefString>,
            _ssl_info: Option<&mut Sslinfo>,
            callback: Option<&mut Callback>,
        ) -> ::std::os::raw::c_int {
            if self.cfg.is_ui || self.cfg.is_ext_popup {
                return 0;
            }
            let url = request_url.map(CefString::to_string).unwrap_or_default();
            let host = parse_http_host_port(&url).map(|(h, _)| h).unwrap_or_default();
            if !host.is_empty()
                && crate::api_v3::is_cert_bypassed(&self.cfg.shared_shell, &host, &url)
            {
                if let Some(cb) = callback {
                    cb.cont();
                }
                return 1;
            }
            0
        }

        fn on_render_process_terminated(
            &self,
            _browser: Option<&mut Browser>,
            status: TerminationStatus,
            error_code: ::std::os::raw::c_int,
            error_string: Option<&CefString>,
        ) {
            if self.cfg.is_ext_popup {
                (self.cfg.sink)(CefCallbackEvent::ExtPopupRenderProcessTerminated {
                    status: *status.as_ref() as i32,
                    error_code,
                    error_string: error_string.map(CefString::to_string).unwrap_or_default(),
                });
                return;
            }
            (self.cfg.sink)(CefCallbackEvent::RenderProcessTerminated {
                tab_id: self.cfg.tab_id(),
                is_ui: self.cfg.is_ui,
                status: *status.as_ref() as i32,
                error_code,
                error_string: error_string.map(CefString::to_string).unwrap_or_default(),
            });
        }
    }
}

fn percent_decode_ascii_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn is_dangerous_download_name(name: &str) -> bool {
    const DANGEROUS_EXTS: &[&str] = &[
        ".exe", ".msi", ".msp", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
        ".hta", ".scr", ".com", ".pif", ".lnk", ".dll", ".cpl", ".reg", ".jar", ".sh", ".appimage",
    ];
    let cleaned = name
        .trim()
        .trim_end_matches(|c: char| c == '.' || c.is_ascii_whitespace());
    if cleaned.is_empty() {
        return false;
    }
    let bytes = cleaned.as_bytes();
    DANGEROUS_EXTS.iter().any(|ext| {
        bytes.len() >= ext.len()
            && bytes[bytes.len() - ext.len()..].eq_ignore_ascii_case(ext.as_bytes())
    })
}

pub(crate) fn is_dangerous_download_url(url: &str) -> bool {
    let without_frag = url.split(['?', '#']).next().unwrap_or("");
    let segment = without_frag
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("");
    if segment.is_empty() {
        return false;
    }
    is_dangerous_download_name(segment)
        || (segment.contains('%')
            && is_dangerous_download_name(&percent_decode_ascii_lossy(segment)))
}

fn is_dangerous_download_mime(mime: &str) -> bool {
    const DANGEROUS_MIMES: &[&str] = &[
        "application/x-msdownload",
        "application/x-msdos-program",
        "application/x-dosexec",
        "application/x-msi",
        "application/x-sh",
        "application/x-shellscript",
        "application/x-bat",
        "application/x-csh",
        "application/java-archive",
        "application/hta",
        "application/x-powershell",
        "application/javascript",
        "application/x-javascript",
        "text/javascript",
        "application/x-vbscript",
        "text/vbscript",
        "application/x-ms-shortcut",
    ];
    let m = mime.split(';').next().unwrap_or("").trim();
    DANGEROUS_MIMES.iter().any(|&d| m.eq_ignore_ascii_case(d))
}

struct PendingBeforeDownloadFallback {
    callback: BeforeDownloadCallback,
    effective_url: String,
    filename: String,
    dest_str: String,
    show_dialog: ::std::os::raw::c_int,
    emit_started_now: bool,
    downloads: Arc<Mutex<HashMap<u32, TrackedDownload>>>,
    sink: CefEventSink,
}

struct PrismHandoffJob {
    download_id: u32,
    roaming_root: PathBuf,
    req: crate::prism::PrismDownloadRequest,
    filename_display: String,
    sink: CefEventSink,
}

fn spawn_prism_download_handoff_thread(mut job: PrismHandoffJob, cookies: Option<String>) {
    job.req.cookies = cookies;
    let dl_id = job.download_id;
    let url_for_err = job.req.url.clone();
    let filename_for_err = job.filename_display.clone();
    let sink_for_err = Arc::clone(&job.sink);
    let spawned = std::thread::Builder::new()
        .name("sg-prism-handoff".into())
        .spawn(move || {
            let outcome = crate::prism::handoff_download_to_prism(&job.roaming_root, job.req);
            (job.sink)(CefCallbackEvent::PrismDownloadHandoffResult {
                download_id: job.download_id,
                accepted: outcome.accepted,
                filename: job.filename_display,
                url: url_for_err,
                reason: outcome.reason,
            });
        });
    if spawned.is_err() {
        (sink_for_err)(CefCallbackEvent::PrismDownloadHandoffResult {
            download_id: dl_id,
            accepted: false,
            filename: filename_for_err,
            url: String::new(),
            reason: Some("spawn_failed".into()),
        });
    }
}

struct PrismUrlCookieFinalize {
    pairs: Mutex<Vec<String>>,
    total_bytes: AtomicUsize,
    job: Mutex<Option<PrismHandoffJob>>,
}

impl Drop for PrismUrlCookieFinalize {
    fn drop(&mut self) {
        let Some(job) = self.job.lock().ok().and_then(|mut g| g.take()) else {
            return;
        };
        let cookies = self
            .pairs
            .lock()
            .ok()
            .filter(|v| !v.is_empty())
            .map(|v| v.join("; "));
        spawn_prism_download_handoff_thread(job, cookies);
    }
}

wrap_cookie_visitor! {
    struct SingularityPrismUrlCookieVisitor {
        fin: Arc<PrismUrlCookieFinalize>,
    }

    impl CookieVisitor {
        fn visit(
            &self,
            cookie: Option<&Cookie>,
            _count: ::std::os::raw::c_int,
            _total: ::std::os::raw::c_int,
            _delete_cookie: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            if let Some(c) = cookie {
                let name = c.name.to_string();
                let value = c.value.to_string();
                if !name.is_empty() && !name.contains(['\r', '\n', ';', '=']) && !value.contains(['\r', '\n']) {
                    let pair_len = name.len().saturating_add(value.len()).saturating_add(3);
                    let prev = self.fin.total_bytes.fetch_add(pair_len, Ordering::AcqRel);
                    if prev.saturating_add(pair_len) <= 32 * 1024 {
                        if let Ok(mut pairs) = self.fin.pairs.lock() {
                            if pairs.len() < 256 {
                                pairs.push(format!("{}={}", name, value));
                            }
                        }
                    }
                }
            }
            1
        }
    }
}

thread_local! {
    static ACTIVE_DOWNLOAD_CALLBACKS: RefCell<HashMap<(i32, u32), DownloadItemCallback>> =
        RefCell::new(HashMap::new());
    /// Pending `BeforeDownloadCallback` handles awaiting async Prism Download Manager handoff.
    /// Always drained outside any `RefCell` borrow before `cef::shutdown()`.
    static PENDING_BEFORE_DOWNLOAD_CALLBACKS: RefCell<HashMap<u32, PendingBeforeDownloadFallback>> =
        RefCell::new(HashMap::new());
    /// CEF download IDs accepted by Prism Download Manager whose CEF duplicate download is being
    /// canceled silently (must NOT create phantom "Canceled" history entries or 15s URL cooldown).
    static PRISM_ACCEPTED_DOWNLOADS: RefCell<HashSet<u32>> = RefCell::new(HashSet::new());
    /// CEF download IDs explicitly canceled by the user so any subsequent `on_download_updated`
    /// callback (even after a prior `pause()` consumed an older callback handle or before the
    /// first progress tick) immediately invokes `callback.cancel()` and terminates the stream.
    static USER_CANCELED_DOWNLOADS: RefCell<HashSet<u32>> = RefCell::new(HashSet::new());
    /// Recently user-canceled download URLs (15s cooldown) used to block runaway website scripts
    /// from infinitely re-triggering the exact same download without a fresh user gesture.
    static RECENT_CANCELED_DOWNLOAD_URLS: RefCell<HashMap<String, std::time::Instant>> =
        RefCell::new(HashMap::new());
}

fn record_recently_canceled_download_url(url: &str) {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return;
    }
    let now = std::time::Instant::now();
    RECENT_CANCELED_DOWNLOAD_URLS.with(|cell| {
        if let Ok(mut map) = cell.try_borrow_mut() {
            map.retain(|_, ts| now.saturating_duration_since(*ts) < std::time::Duration::from_secs(15));
            if map.len() >= 64 {
                map.clear();
            }
            map.insert(trimmed.to_string(), now);
        }
    });
}

fn is_recently_canceled_download_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return false;
    }
    let now = std::time::Instant::now();
    RECENT_CANCELED_DOWNLOAD_URLS.with(|cell| {
        cell.try_borrow()
            .ok()
            .and_then(|map| map.get(trimmed).copied())
            .is_some_and(|ts| now.saturating_duration_since(ts) < std::time::Duration::from_secs(15))
    })
}

fn dispatch_download_callback_action(cb: DownloadItemCallback, action: &str) -> bool {
    let act = action.trim();
    if act.eq_ignore_ascii_case("pause") {
        cb.pause();
        true
    } else if act.eq_ignore_ascii_case("resume") {
        cb.resume();
        true
    } else if act.eq_ignore_ascii_case("cancel") {
        cb.cancel();
        true
    } else {
        false
    }
}

/// Controls a live in-progress CEF download scoped to `(browser_id, cef_id)` on the CEF UI thread
/// (`"pause"`, `"resume"`, `"cancel"`), falling back to `cef_id` lookup if `browser_id == 0`.
#[allow(dead_code)]
pub fn cef_control_download_for_browser(browser_id: i32, cef_id: u32, action: &str) -> bool {
    let act = action.trim();
    if act.eq_ignore_ascii_case("cancel") {
        USER_CANCELED_DOWNLOADS.with(|cell| {
            if let Ok(mut set) = cell.try_borrow_mut() {
                if set.len() >= 256 {
                    set.clear();
                }
                set.insert(cef_id);
            }
        });
        let pending_before = PENDING_BEFORE_DOWNLOAD_CALLBACKS.with(|cell| {
            cell.try_borrow_mut()
                .ok()
                .and_then(|mut map| map.remove(&cef_id))
        });
        let had_pending_before = pending_before.is_some();
        drop(pending_before);
        // Collect and remove ALL matching callbacks outside any RefCell borrow before invoking
        // `cb.cancel()` so CEF re-entrancy into `on_download_updated` can never hit a live borrow.
        let matching_cbs: Vec<DownloadItemCallback> = ACTIVE_DOWNLOAD_CALLBACKS.with(|cell| {
            if let Ok(mut map) = cell.try_borrow_mut() {
                let keys: Vec<(i32, u32)> = map
                    .keys()
                    .copied()
                    .filter(|&(bid, dl_id)| {
                        dl_id == cef_id && (browser_id == 0 || bid == browser_id)
                    })
                    .collect();
                keys.into_iter().filter_map(|k| map.remove(&k)).collect()
            } else {
                Vec::new()
            }
        });
        let had_cb = had_pending_before || !matching_cbs.is_empty();
        for cb in matching_cbs {
            cb.cancel();
        }
        return had_cb;
    }
    if act.eq_ignore_ascii_case("resume") {
        USER_CANCELED_DOWNLOADS.with(|cell| {
            if let Ok(mut set) = cell.try_borrow_mut() {
                set.remove(&cef_id);
            }
        });
    }
    let cb_opt = ACTIVE_DOWNLOAD_CALLBACKS.with(|cell| {
        cell.try_borrow().ok().and_then(|map| {
            if browser_id != 0 {
                map.get(&(browser_id, cef_id)).cloned()
            } else {
                map.iter()
                    .find(|((_, dl_id), _)| *dl_id == cef_id)
                    .map(|(_, cb)| cb.clone())
            }
        })
    });
    let Some(cb) = cb_opt else {
        return false;
    };
    dispatch_download_callback_action(cb, act)
}

/// Controls a live in-progress CEF download on the CEF UI thread (`"pause"`, `"resume"`, `"cancel"`).
pub fn cef_control_download(cef_id: u32, action: &str) -> bool {
    cef_control_download_for_browser(0, cef_id, action)
}

fn validate_custom_download_dir(raw: &str) -> Option<PathBuf> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
        || trimmed.starts_with("\\\\")
        || trimmed.starts_with("//")
    {
        return None;
    }
    let p = Path::new(trimmed);
    let mut saw_disk_prefix = false;
    let mut saw_root_dir = false;
    for comp in p.components() {
        match comp {
            std::path::Component::ParentDir => return None,
            std::path::Component::RootDir => saw_root_dir = true,
            std::path::Component::Prefix(pref) => {
                if matches!(pref.kind(), std::path::Prefix::Disk(_)) {
                    saw_disk_prefix = true;
                } else {
                    return None;
                }
            }
            _ => {}
        }
    }
    if !saw_disk_prefix || !saw_root_dir {
        return None;
    }
    // Reject NTFS alternate data streams after drive colon (`C:\dir:stream`).
    if trimmed.get(2..).is_some_and(|rest| rest.contains(':')) {
        return None;
    }

    let check_ancestors = |target: &Path, require_all_exist: bool| -> bool {
        let mut cur = PathBuf::new();
        for comp in target.components() {
            cur.push(comp.as_os_str());
            if !matches!(comp, std::path::Component::Normal(_)) {
                continue;
            }
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink()
                        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                        || !meta.is_dir()
                    {
                        return false;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound && !require_all_exist => {
                    break;
                }
                Err(_) => return false,
            }
        }
        true
    };

    if !check_ancestors(p, false) {
        return None;
    }

    match std::fs::symlink_metadata(p) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || !meta.is_dir()
            {
                return None;
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::create_dir_all(p).is_err() {
                return None;
            }
            if !check_ancestors(p, true) {
                return None;
            }
            let meta = std::fs::symlink_metadata(p).ok()?;
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || !meta.is_dir()
            {
                return None;
            }
        }
        Err(_) => return None,
    }
    Some(p.to_path_buf())
}

fn choose_unique_path_in_dir(dir: &Path, filename: &str) -> (PathBuf, String) {
    let clean_name = Path::new(filename)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .unwrap_or("download.bin");
    let first = dir.join(clean_name);
    if !first.exists() {
        return (first, clean_name.to_string());
    }
    let p = Path::new(clean_name);
    let stem = p
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("download");
    let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
    for idx in 1..=9999u32 {
        let candidate_name = if ext.is_empty() {
            format!("{stem} ({idx})")
        } else {
            format!("{stem} ({idx}).{ext}")
        };
        let candidate = dir.join(&candidate_name);
        if !candidate.exists() {
            return (candidate, candidate_name);
        }
    }
    (first, clean_name.to_string())
}

wrap_download_handler! {
    struct SingularityDownloadHandler {
        cfg: Arc<ClientConfig>,
    }

    impl DownloadHandler {
        fn can_download(
            &self,
            _browser: Option<&mut Browser>,
            url: Option<&CefString>,
            _request_method: Option<&CefString>,
        ) -> ::std::os::raw::c_int {
            if let Some(u) = url.map(CefString::to_string) {
                if !u.is_empty()
                    && (is_blocked_local_ipc_url(&u, self.cfg.bind_port)
                        || self.cfg.is_blocked_by_kill_switch(&u)
                        || self.cfg.should_block_restored_startup_download(&u, &u)
                        || (is_recently_canceled_download_url(&u)
                            && !self.cfg.has_verified_user_gesture(&u, &u)))
                {
                    return 0;
                }
            }
            1
        }

        fn on_before_download(
            &self,
            browser: Option<&mut Browser>,
            download_item: Option<&mut DownloadItem>,
            suggested_name: Option<&CefString>,
            callback: Option<&mut BeforeDownloadCallback>,
        ) -> ::std::os::raw::c_int {
            let (Some(item), Some(cb)) = (download_item, callback) else {
                return 0;
            };
            let dl_id = item.id();
            let uri = cef_str_userfree(item.url());
            let orig_uri = cef_str_userfree(item.original_url());
            if self.cfg.should_block_restored_startup_download(&uri, &orig_uri) {
                // Returning `1` without calling `cb.cont(...)` cancels Chromium's download
                // immediately so restored startup tabs can never silently drain bandwidth or
                // create phantom `"download"` entries before any user interaction.
                return 1;
            }
            let mime = cef_str_userfree(item.mime_type());
            let total_bytes = item.total_bytes();
            let file_size = (total_bytes > 0).then_some(total_bytes as u64);
            let suggested = suggested_name
                .map(CefString::to_string)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| cef_str_userfree(item.suggested_file_name()));
            let page_referrer = browser
                .and_then(|b| b.main_frame())
                .map(|f| cef_str_userfree(f.url()))
                .filter(|u| crate::prism::is_prism_interceptable_url(u));

            let (custom_download_dir, ask_where_to_save, prism_enabled, is_private, roaming_root) =
                self.cfg
                    .shared_shell
                    .lock()
                    .map(|shell| {
                        (
                            shell.roaming.profile.download_dir.clone(),
                            shell.roaming.profile.ask_where_to_save,
                            shell.roaming.profile.prism_download_manager_enabled,
                            shell.private_browsing_active,
                            shell.roaming.root_dir().to_path_buf(),
                        )
                    })
                    .unwrap_or_else(|_| (None, false, false, true, PathBuf::new()));

            let (default_dest_path, default_filename) = (self.cfg.download_resolver)(&suggested, &uri);
            let (dest_path, filename) = if let Some(valid_dir) = custom_download_dir
                .as_deref()
                .and_then(validate_custom_download_dir)
            {
                let base_name = default_dest_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(default_filename.as_str());
                choose_unique_path_in_dir(&valid_dir, base_name)
            } else {
                (default_dest_path, default_filename)
            };

            let dest_str = dest_path.to_string_lossy().into_owned();
            let dest_basename = dest_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");

            // SECURITY (N4 #6): Never silently drop potentially executable/dangerous payloads or
            // drive-by downloads lacking a verified user gesture — force an explicit OS Save dialog.
            // Also respect the user's `ask_where_to_save` preference!
            let is_dangerous = is_dangerous_download_name(&suggested)
                || is_dangerous_download_name(&filename)
                || is_dangerous_download_name(dest_basename)
                || is_dangerous_download_url(&uri)
                || is_dangerous_download_url(&orig_uri)
                || is_dangerous_download_mime(&mime);
            let has_user_gesture = self.cfg.has_verified_user_gesture(&uri, &orig_uri);
            let show_dialog: ::std::os::raw::c_int =
                if ask_where_to_save || is_dangerous || !has_user_gesture {
                    1
                } else {
                    0
                };

            let effective_url = if !uri.is_empty() {
                uri.clone()
            } else {
                orig_uri.clone()
            };
            let emit_started_now = show_dialog == 0;

            // Native Prism Download Manager handoff (non-blocking):
            // - Never leaks private browsing downloads/cookies to external processes.
            // - Always requires a verified user gesture and a public http(s):// URL.
            // - Respects `ask_where_to_save` if the user explicitly wants the OS Save As picker.
            // - Holds `BeforeDownloadCallback` until Prism accepts (dropping cb to cancel duplicate)
            //   or declines/times out (calling `cb.cont(...)` for 100% lossless fallback).
            if prism_enabled
                && !is_private
                && !ask_where_to_save
                && has_user_gesture
                && crate::prism::is_prism_interceptable_url(&effective_url)
                && crate::prism::is_prism_available_for_handoff(&roaming_root)
            {
                let fallback = PendingBeforeDownloadFallback {
                    callback: cb.clone(),
                    effective_url: effective_url.clone(),
                    filename: filename.clone(),
                    dest_str: dest_str.clone(),
                    show_dialog,
                    emit_started_now,
                    downloads: Arc::clone(&self.cfg.downloads),
                    sink: Arc::clone(&self.cfg.sink),
                };
                let replaced = PENDING_BEFORE_DOWNLOAD_CALLBACKS.with(|cell| {
                    cell.try_borrow_mut()
                        .ok()
                        .and_then(|mut map| map.insert(dl_id, fallback))
                });
                drop(replaced);

                let prism_req = crate::prism::PrismDownloadRequest {
                    url: effective_url.clone(),
                    final_url: (!uri.is_empty() && !orig_uri.is_empty() && uri != orig_uri)
                        .then_some(uri),
                    filename: (!filename.trim().is_empty()).then_some(filename.clone()),
                    mime: (!mime.trim().is_empty()).then_some(mime),
                    referrer: page_referrer.clone(),
                    page_url: page_referrer,
                    cookies: None,
                    user_agent: None,
                    file_size,
                    deadline_ms: None,
                };
                let job = PrismHandoffJob {
                    download_id: dl_id,
                    roaming_root,
                    req: prism_req,
                    filename_display: filename,
                    sink: Arc::clone(&self.cfg.sink),
                };
                if let Some(mgr) = cookie_manager_get_global_manager(None) {
                    let fin = Arc::new(PrismUrlCookieFinalize {
                        pairs: Mutex::new(Vec::new()),
                        total_bytes: AtomicUsize::new(0),
                        job: Mutex::new(Some(job)),
                    });
                    let mut visitor = SingularityPrismUrlCookieVisitor::new(fin);
                    let _ = mgr.visit_url_cookies(
                        Some(&CefString::from(effective_url.as_str())),
                        1,
                        Some(&mut visitor),
                    );
                } else {
                    spawn_prism_download_handoff_thread(job, None);
                }
                return 1;
            }

            if let Ok(mut map) = self.cfg.downloads.lock() {
                map.insert(
                    dl_id,
                    TrackedDownload {
                        url: effective_url,
                        filename: filename.clone(),
                        path: dest_str.clone(),
                        last_emit_ms: 0,
                        last_paused: false,
                        emitted_once: false,
                        started_emitted: emit_started_now,
                        speed_estimator: singularity_core::DownloadSpeedEstimator::new(),
                    },
                );
            }
            cb.cont(Some(&CefString::from(dest_str.as_str())), show_dialog);
            if emit_started_now {
                (self.cfg.sink)(CefCallbackEvent::DownloadStarted {
                    download_id: dl_id,
                    filename,
                    path: dest_str,
                });
            }
            1
        }

        fn on_download_updated(
            &self,
            browser: Option<&mut Browser>,
            download_item: Option<&mut DownloadItem>,
            callback: Option<&mut DownloadItemCallback>,
        ) {
            const DOWNLOAD_PROGRESS_THROTTLE_MS: u64 = 150;
            let Some(item) = download_item else {
                return;
            };
            if item.is_valid() == 0 {
                return;
            }
            let browser_id = browser.as_ref().map(|b| b.identifier()).unwrap_or(0);
            let dl_id = item.id();
            let cb_key = (browser_id, dl_id);
            let is_in_progress = item.is_in_progress() != 0;
            let is_complete = item.is_complete() != 0;
            let raw_is_canceled = item.is_canceled() != 0;
            let raw_is_paused = item.is_paused() != 0;

            let is_pending_prism = PENDING_BEFORE_DOWNLOAD_CALLBACKS.with(|cell| {
                cell.try_borrow()
                    .ok()
                    .is_some_and(|map| map.contains_key(&dl_id))
            });
            if is_pending_prism {
                return;
            }
            let is_prism_accepted = PRISM_ACCEPTED_DOWNLOADS
                .with(|cell| cell.try_borrow().ok().is_some_and(|set| set.contains(&dl_id)));
            if is_prism_accepted {
                if raw_is_canceled || is_complete {
                    let removed = ACTIVE_DOWNLOAD_CALLBACKS.with(|cell| {
                        cell.try_borrow_mut()
                            .ok()
                            .and_then(|mut map| map.remove(&cb_key))
                    });
                    drop(removed);
                    PRISM_ACCEPTED_DOWNLOADS.with(|cell| {
                        if let Ok(mut set) = cell.try_borrow_mut() {
                            set.remove(&dl_id);
                        }
                    });
                }
                return;
            }

            let user_requested_cancel = USER_CANCELED_DOWNLOADS
                .with(|cell| cell.try_borrow().ok().is_some_and(|set| set.contains(&dl_id)));

            let raw_item_url = cef_str_userfree(item.url());
            let raw_orig_url = cef_str_userfree(item.original_url());
            let item_url = if !raw_item_url.is_empty() {
                raw_item_url.clone()
            } else {
                raw_orig_url.clone()
            };

            if self
                .cfg
                .should_block_restored_startup_download(&raw_item_url, &raw_orig_url)
            {
                if !raw_is_canceled && !is_complete {
                    if let Some(ref cb) = callback {
                        cb.cancel();
                    }
                }
                let removed = ACTIVE_DOWNLOAD_CALLBACKS.with(|cell| {
                    cell.try_borrow_mut()
                        .ok()
                        .and_then(|mut map| map.remove(&cb_key))
                });
                drop(removed);
                return;
            }

            // If the user explicitly canceled this download, immediately cancel the fresh CEF
            // callback handle (even if an earlier handle was consumed by `pause()` or missed!).
            if user_requested_cancel && !raw_is_canceled && !is_complete {
                if let Some(ref cb) = callback {
                    cb.cancel();
                }
            }

            let is_canceled = raw_is_canceled || (user_requested_cancel && !is_complete);
            let is_paused = raw_is_paused && !is_canceled && !is_complete;

            if is_complete || is_canceled {
                let removed = ACTIVE_DOWNLOAD_CALLBACKS.with(|cell| {
                    cell.try_borrow_mut()
                        .ok()
                        .and_then(|mut map| map.remove(&cb_key))
                });
                drop(removed);
                if raw_is_canceled || is_complete {
                    USER_CANCELED_DOWNLOADS.with(|cell| {
                        if let Ok(mut set) = cell.try_borrow_mut() {
                            set.remove(&dl_id);
                        }
                    });
                }
            } else if let Some(cb) = callback {
                // Keep callback live for both in-progress AND paused/interrupted items until
                // terminal completion/cancellation so Cancel always terminates the CEF stream.
                let cloned_cb = cb.clone();
                let replaced = ACTIVE_DOWNLOAD_CALLBACKS.with(|cell| {
                    cell.try_borrow_mut()
                        .ok()
                        .and_then(|mut map| map.insert(cb_key, cloned_cb))
                });
                drop(replaced);
            }

            let received_bytes = item.received_bytes().max(0) as u64;
            let raw_total = item.total_bytes();
            let total_bytes = if raw_total > 0 {
                Some(raw_total as u64)
            } else {
                None
            };
            let percent = item.percent_complete();

            if is_canceled && !item_url.is_empty() {
                record_recently_canceled_download_url(&item_url);
            }
            let item_full_path = cef_str_userfree(item.full_path());
            let item_suggested = cef_str_userfree(item.suggested_file_name());
            let now_ms = monotonic_millis();

            let (
                should_emit_started,
                should_emit_update,
                resolved_url,
                resolved_filename,
                resolved_path,
                had_tracked,
                measured_speed,
            ) = if let Ok(mut map) = self.cfg.downloads.lock() {
                if let Some(entry) = map.get_mut(&dl_id) {
                    if !item_url.is_empty() {
                        entry.url = item_url.clone();
                    }
                    if !item_full_path.is_empty() {
                        entry.path = item_full_path.clone();
                        if let Some(fname) = Path::new(&item_full_path)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .filter(|s| !s.is_empty())
                        {
                            entry.filename = fname.to_string();
                        }
                    } else if entry.filename.is_empty() && !item_suggested.is_empty() {
                        entry.filename = item_suggested.clone();
                    }
                    if !entry.started_emitted && item_full_path.is_empty() {
                        // Save As dialog has not yet been confirmed. If canceled, suppress phantom
                        // DownloadStarted / DownloadUpdated / DownloadCompleted events completely.
                        let url_out = entry.url.clone();
                        let fname_out = entry.filename.clone();
                        let path_out = entry.path.clone();
                        if is_canceled || is_complete || !is_in_progress {
                            map.remove(&dl_id);
                        }
                        (false, false, url_out, fname_out, path_out, false, 0)
                    } else {
                        let emit_started_now = if !entry.started_emitted && !item_full_path.is_empty()
                        {
                            entry.started_emitted = true;
                            true
                        } else {
                            false
                        };
                        let speed_bps = if is_complete || is_canceled || !is_in_progress {
                            entry.speed_estimator.reset();
                            0
                        } else {
                            entry
                                .speed_estimator
                                .record(now_ms, received_bytes, is_paused)
                        };
                        let state_changed = !entry.emitted_once
                            || emit_started_now
                            || entry.last_paused != is_paused
                            || is_complete
                            || is_canceled
                            || !is_in_progress;
                        let throttle_due =
                            now_ms.saturating_sub(entry.last_emit_ms) >= DOWNLOAD_PROGRESS_THROTTLE_MS;
                        let emit_now = state_changed || throttle_due;
                        if emit_now {
                            entry.last_emit_ms = now_ms;
                            entry.last_paused = is_paused;
                            entry.emitted_once = true;
                        }
                        let url_out = entry.url.clone();
                        let fname_out = entry.filename.clone();
                        let path_out = entry.path.clone();
                        if is_complete || is_canceled {
                            map.remove(&dl_id);
                        }
                        (
                            emit_started_now,
                            emit_now,
                            url_out,
                            fname_out,
                            path_out,
                            true,
                            speed_bps,
                        )
                    }
                } else if item_full_path.is_empty() {
                    // Unconfirmed / pre-`on_before_download` CEF tick (no resolved destination
                    // path yet): suppress completely so Chromium never creates phantom
                    // `"download" · 0 B / X MB · 0%` rows before a destination is confirmed.
                    (false, false, item_url, item_suggested, item_full_path, false, 0)
                } else {
                    let fname = Path::new(&item_full_path)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| item_suggested.clone());
                    let mut speed_estimator = singularity_core::DownloadSpeedEstimator::new();
                    let speed_bps = if is_in_progress && !is_complete && !is_canceled {
                        let s = speed_estimator.record(now_ms, received_bytes, is_paused);
                        map.insert(
                            dl_id,
                            TrackedDownload {
                                url: item_url.clone(),
                                filename: fname.clone(),
                                path: item_full_path.clone(),
                                last_emit_ms: now_ms,
                                last_paused: is_paused,
                                emitted_once: true,
                                started_emitted: true,
                                speed_estimator,
                            },
                        );
                        s
                    } else {
                        0
                    };
                    (false, true, item_url, fname, item_full_path, false, speed_bps)
                }
            } else {
                (false, false, item_url, item_suggested, item_full_path, false, 0)
            };

            if should_emit_started {
                (self.cfg.sink)(CefCallbackEvent::DownloadStarted {
                    download_id: dl_id,
                    filename: resolved_filename.clone(),
                    path: resolved_path.clone(),
                });
            }

            if should_emit_update {
                (self.cfg.sink)(CefCallbackEvent::DownloadUpdated {
                    cef_id: dl_id,
                    url: resolved_url,
                    filename: resolved_filename.clone(),
                    full_path: resolved_path.clone(),
                    received_bytes,
                    total_bytes,
                    current_speed: measured_speed,
                    percent,
                    is_paused,
                    is_in_progress: is_in_progress && !is_canceled,
                    is_complete,
                    is_canceled,
                });
            }

            if (is_complete || is_canceled) && had_tracked {
                (self.cfg.sink)(CefCallbackEvent::DownloadCompleted {
                    download_id: dl_id,
                    filename: resolved_filename,
                    path: resolved_path,
                    success: is_complete && !is_canceled,
                });
            }
        }
    }
}

fn vk_to_keybind_name(vk: i32) -> Option<&'static str> {
    match vk {
        0x08 => Some("Backspace"),
        0x09 => Some("Tab"),
        0x0D => Some("Enter"),
        0x1B => Some("Escape"),
        0x20 => Some("Space"),
        0x21 => Some("PageUp"),
        0x22 => Some("PageDown"),
        0x23 => Some("End"),
        0x24 => Some("Home"),
        0x25 => Some("ArrowLeft"),
        0x26 => Some("ArrowUp"),
        0x27 => Some("ArrowRight"),
        0x28 => Some("ArrowDown"),
        0x2D => Some("Insert"),
        0x2E => Some("Delete"),
        0x30 | 0x60 => Some("0"),
        0x31 | 0x61 => Some("1"),
        0x32 | 0x62 => Some("2"),
        0x33 | 0x63 => Some("3"),
        0x34 | 0x64 => Some("4"),
        0x35 | 0x65 => Some("5"),
        0x36 | 0x66 => Some("6"),
        0x37 | 0x67 => Some("7"),
        0x38 | 0x68 => Some("8"),
        0x39 | 0x69 => Some("9"),
        0x41 => Some("A"),
        0x42 => Some("B"),
        0x43 => Some("C"),
        0x44 => Some("D"),
        0x45 => Some("E"),
        0x46 => Some("F"),
        0x47 => Some("G"),
        0x48 => Some("H"),
        0x49 => Some("I"),
        0x4A => Some("J"),
        0x4B => Some("K"),
        0x4C => Some("L"),
        0x4D => Some("M"),
        0x4E => Some("N"),
        0x4F => Some("O"),
        0x50 => Some("P"),
        0x51 => Some("Q"),
        0x52 => Some("R"),
        0x53 => Some("S"),
        0x54 => Some("T"),
        0x55 => Some("U"),
        0x56 => Some("V"),
        0x57 => Some("W"),
        0x58 => Some("X"),
        0x59 => Some("Y"),
        0x5A => Some("Z"),
        0x6B => Some("+"),
        0x6D | 0xBD => Some("-"),
        0x70 => Some("F1"),
        0x71 => Some("F2"),
        0x72 => Some("F3"),
        0x73 => Some("F4"),
        0x74 => Some("F5"),
        0x75 => Some("F6"),
        0x76 => Some("F7"),
        0x77 => Some("F8"),
        0x78 => Some("F9"),
        0x79 => Some("F10"),
        0x7A => Some("F11"),
        0x7B => Some("F12"),
        0xBB => Some("="),
        0xBC => Some(","),
        0xBE => Some("."),
        0xBF => Some("/"),
        _ => None,
    }
}

wrap_keyboard_handler! {
    struct SingularityKeyboardHandler {
        cfg: Arc<ClientConfig>,
    }

    impl KeyboardHandler {
        fn on_pre_key_event(
            &self,
            _browser: Option<&mut Browser>,
            event: Option<&KeyEvent>,
            _os_event: Option<&mut sys::MSG>,
            _is_keyboard_shortcut: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            let Some(ev) = event else {
                return 0;
            };
            if ev.type_ != KeyEventType::RAWKEYDOWN {
                return 0;
            }
            if !self.cfg.is_ui {
                self.cfg.record_user_gesture();
            }

            const EVENTFLAG_SHIFT_DOWN: u32 = 1 << 1;
            const EVENTFLAG_CONTROL_DOWN: u32 = 1 << 2;
            const EVENTFLAG_ALT_DOWN: u32 = 1 << 3;
            const EVENTFLAG_COMMAND_DOWN: u32 = 1 << 7;
            const EVENTFLAG_ALTGR_DOWN: u32 = 1 << 12;

            // Logical layout-mapped Windows Virtual Key codes (AZERTY-safe: `VK_W` is strictly the
            // logical `W` key and NEVER matches `Ctrl+Z` / `VK_Z` on French AZERTY keyboards!).
            const VK_TAB: i32 = 0x09;
            const VK_ESCAPE: i32 = 0x1B;
            const VK_PRIOR: i32 = 0x21; // PageUp
            const VK_NEXT: i32 = 0x22; // PageDown
            const VK_LEFT: i32 = 0x25;
            const VK_RIGHT: i32 = 0x27;
            const VK_DELETE: i32 = 0x2E;
            const VK_0: i32 = 0x30;
            const VK_1: i32 = 0x31;
            const VK_9: i32 = 0x39;
            const VK_A: i32 = 0x41;
            const VK_B: i32 = 0x42;
            const VK_C: i32 = 0x43;
            const VK_D: i32 = 0x44;
            const VK_E: i32 = 0x45;
            const VK_F: i32 = 0x46;
            const VK_H: i32 = 0x48;
            const VK_I: i32 = 0x49;
            const VK_J: i32 = 0x4A;
            const VK_K: i32 = 0x4B;
            const VK_L: i32 = 0x4C;
            const VK_M: i32 = 0x4D;
            const VK_N: i32 = 0x4E;
            const VK_O: i32 = 0x4F;
            const VK_P: i32 = 0x50;
            const VK_R: i32 = 0x52;
            const VK_S: i32 = 0x53;
            const VK_T: i32 = 0x54;
            const VK_U: i32 = 0x55;
            const VK_W: i32 = 0x57;
            const VK_NUMPAD0: i32 = 0x60;
            const VK_NUMPAD1: i32 = 0x61;
            const VK_NUMPAD9: i32 = 0x69;
            const VK_ADD: i32 = 0x6B;
            const VK_SUBTRACT: i32 = 0x6D;
            const VK_F2: i32 = 0x71;
            const VK_F3: i32 = 0x72;
            const VK_F4: i32 = 0x73;
            const VK_F5: i32 = 0x74;
            const VK_F6: i32 = 0x75;
            const VK_F7: i32 = 0x76;
            const VK_F9: i32 = 0x78;
            const VK_F11: i32 = 0x7A;
            const VK_F12: i32 = 0x7B;
            const VK_BROWSER_BACK: i32 = 0xA6;
            const VK_BROWSER_FORWARD: i32 = 0xA7;
            const VK_OEM_PLUS: i32 = 0xBB;
            const VK_OEM_COMMA: i32 = 0xBC;
            const VK_OEM_MINUS: i32 = 0xBD;

            let shift = (ev.modifiers & EVENTFLAG_SHIFT_DOWN) != 0;
            let ctrl = (ev.modifiers & EVENTFLAG_CONTROL_DOWN) != 0;
            let alt = (ev.modifiers & EVENTFLAG_ALT_DOWN) != 0;
            let meta = (ev.modifiers & EVENTFLAG_COMMAND_DOWN) != 0;
            let altgr = (ev.modifiers & EVENTFLAG_ALTGR_DOWN) != 0;
            // Exclude AltGr (Ctrl+Alt on Windows AZERTY/ISO layouts) from Ctrl shortcuts!
            let ctrl_only = ctrl && !alt && !altgr && !meta;
            let alt_only = alt && !ctrl && !altgr && !meta;
            let no_mods = !ctrl && !alt && !altgr && !meta && !shift;
            let vk = ev.windows_key_code;

            // Extension popups close natively on Escape without needing any `window.ipc` exposure.
            if self.cfg.is_ext_popup {
                if no_mods && vk == VK_ESCAPE {
                    (self.cfg.sink)(CefCallbackEvent::CloseExtensionPopup);
                    return 1;
                }
                return 0;
            }
            if self.cfg.is_standalone_popup {
                return 0;
            }

            // Preserve rich web-app shortcuts (`Ctrl+K`, `Ctrl+M`, `Ctrl+S`, `F4`, `F9`, `Alt+E`)
            // when focus is inside an editable field (VS Code, Discord, Slack, Google Sheets, Figma).
            if !self.cfg.is_ui && ev.focus_on_editable_field != 0 {
                let is_webapp_editable_shortcut = (ctrl_only
                    && !shift
                    && matches!(vk, VK_K | VK_M | VK_S))
                    || (no_mods && matches!(vk, VK_F4 | VK_F9))
                    || (alt_only && !shift && vk == VK_E);
                if is_webapp_editable_shortcut {
                    return 0;
                }
            }

            // Consult the global user keybind snapshot (`shell.keybinds`) BEFORE hardcoded CEF shortcuts
            // so user remaps, unbinds, and preset switches apply seamlessly inside web tabs.
            if !self.cfg.is_ui && self.cfg.tab_id() != 0 && !altgr {
                if let Some(key_name) = vk_to_keybind_name(vk) {
                    match crate::shell::resolve_global_cef_keybind(
                        ctrl, alt, shift, meta, key_name,
                    ) {
                        crate::shell::CefKeybindDecision::DispatchCommand(cmd_id) => {
                            let resolved =
                                crate::shell::map_keybind_command_to_cef_shortcut(&cmd_id);
                            let action = match resolved {
                                crate::shell::CefResolvedShortcut::Native(native) => {
                                    native.to_string()
                                }
                                crate::shell::CefResolvedShortcut::UiShortcut { action, index } => {
                                    let payload = match index {
                                        Some(n) => serde_json::json!({
                                            "k": "shortcut",
                                            "a": action,
                                            "n": n
                                        }),
                                        None => serde_json::json!({
                                            "k": "shortcut",
                                            "a": action
                                        }),
                                    };
                                    format!("ui_shortcut:{payload}")
                                }
                            };
                            (self.cfg.sink)(CefCallbackEvent::NativeShortcut {
                                tab_id: self.cfg.tab_id(),
                                action,
                            });
                            return 1;
                        }
                        crate::shell::CefKeybindDecision::Suppressed => {
                            return 0;
                        }
                        crate::shell::CefKeybindDecision::FallbackToDefault => {}
                    }
                }
            }

            // Native navigation, zoom, DevTools, print & mute shortcuts (dispatched via `NativeShortcut`).
            let native_action: Option<&'static str> = if vk == VK_BROWSER_BACK
                || (alt_only && !shift && vk == VK_LEFT)
            {
                Some("web_back")
            } else if vk == VK_BROWSER_FORWARD || (alt_only && !shift && vk == VK_RIGHT) {
                Some("web_forward")
            } else if !self.cfg.is_ui && ctrl_only && !shift && (vk == VK_OEM_PLUS || vk == VK_ADD)
            {
                Some("zoom_in")
            } else if !self.cfg.is_ui
                && ctrl_only
                && !shift
                && (vk == VK_OEM_MINUS || vk == VK_SUBTRACT)
            {
                Some("zoom_out")
            } else if !self.cfg.is_ui && ctrl_only && !shift && (vk == VK_0 || vk == VK_NUMPAD0) {
                Some("zoom_reset")
            } else if !self.cfg.is_ui && ((no_mods && vk == VK_F12) || (ctrl_only && shift && vk == VK_I)) {
                Some("devtools_toggle")
            } else if !self.cfg.is_ui && ctrl_only && shift && vk == VK_C {
                Some("devtools_inspect")
            } else if !self.cfg.is_ui && ctrl_only && shift && vk == VK_J {
                Some("devtools_console")
            } else if !self.cfg.is_ui && ctrl_only && !shift && vk == VK_P {
                Some("print_page")
            } else if !self.cfg.is_ui && ctrl_only && !shift && vk == VK_U {
                Some("view_source")
            } else if !self.cfg.is_ui && ctrl_only && !shift && vk == VK_M {
                Some("toggle_mute_tab")
            } else {
                None
            };

            if let Some(act) = native_action {
                (self.cfg.sink)(CefCallbackEvent::NativeShortcut {
                    tab_id: self.cfg.tab_id(),
                    action: act.to_string(),
                });
                return 1;
            }

            // SECURITY (N4 #4): Handle browser shortcuts for web pages natively in the trusted
            // browser process (works inside cross-origin iframes and cannot be forged by page JS).
            if !self.cfg.is_ui && self.cfg.tab_id() != 0 {
                let web_shortcut: Option<(&'static str, Option<u8>)> = if no_mods && vk == VK_F11 {
                    Some(("toggle_fullscreen", None))
                } else if ctrl_only && shift && vk == VK_T {
                    Some(("reopen_closed_tab", None))
                } else if ctrl_only && !shift && vk == VK_T {
                    Some(("new_tab", None))
                } else if ctrl_only && shift && vk == VK_N {
                    Some(("new_private_window", None))
                } else if ctrl_only && !shift && vk == VK_N {
                    Some(("new_window", None))
                } else if ctrl_only && !shift && (vk == VK_W || vk == VK_F4) {
                    Some(("close_active_tab", None))
                } else if ctrl_only && shift && vk == VK_TAB {
                    Some(("prev_tab", None))
                } else if ctrl_only && !shift && (vk == VK_TAB || vk == VK_NEXT) {
                    Some(("next_tab", None))
                } else if ctrl_only && !shift && vk == VK_PRIOR {
                    Some(("prev_tab", None))
                } else if (ctrl_only && !shift && vk == VK_L)
                    || (alt_only && !shift && vk == VK_D)
                    || (no_mods && vk == VK_F6)
                {
                    Some(("focus_omnibar", None))
                } else if (ctrl_only && shift && vk == VK_R) || (ctrl_only && !shift && vk == VK_F5) {
                    Some(("hard_reload_tab", None))
                } else if (ctrl_only && !shift && vk == VK_R) || (no_mods && vk == VK_F5) {
                    Some(("reload_tab", None))
                } else if ctrl_only && !shift && vk == VK_F {
                    Some(("find_in_page", None))
                } else if no_mods && vk == VK_F3 {
                    Some(("find_next", None))
                } else if shift && !ctrl && !alt && !meta && vk == VK_F3 {
                    Some(("find_prev", None))
                } else if ctrl_only && !shift && vk == VK_K || (no_mods && vk == VK_F2) {
                    Some(("open_command_palette", None))
                } else if ctrl_only && shift && vk == VK_A {
                    Some(("open_tab_search", None))
                } else if ctrl_only && shift && vk == VK_B {
                    Some(("toggle_bookmarks_bar", None))
                } else if ctrl_only && shift && vk == VK_O {
                    Some(("open_bookmarks_manager", None))
                } else if ctrl_only && shift && vk == VK_D {
                    Some(("bookmark_all_tabs", None))
                } else if ctrl_only && !shift && vk == VK_D {
                    Some(("toggle_bookmark", None))
                } else if ctrl_only && !shift && vk == VK_J {
                    Some(("open_downloads", None))
                } else if ctrl_only && !shift && vk == VK_H {
                    Some(("open_history", None))
                } else if ctrl_only && shift && vk == VK_S {
                    Some(("start_web_capture", None))
                } else if ctrl_only && !shift && vk == VK_S {
                    Some(("save_page", None))
                } else if ctrl_only && shift && vk == VK_DELETE {
                    Some(("open_clear_data", None))
                } else if shift && !ctrl && !alt && !meta && vk == VK_ESCAPE {
                    Some(("open_task_manager", None))
                } else if no_mods && vk == VK_F4 {
                    Some(("toggle_sidebar", None))
                } else if no_mods && vk == VK_F7 {
                    Some(("toggle_caret_browsing", None))
                } else if no_mods && vk == VK_F9 {
                    Some(("toggle_reader_mode", None))
                } else if alt_only && !shift && vk == VK_E {
                    Some(("open_audio_equalizer", None))
                } else if ctrl_only && !shift && vk == VK_OEM_COMMA {
                    Some(("open_settings", None))
                } else if ctrl_only && !shift && (VK_1..=VK_9).contains(&vk) {
                    Some(("jump_tab", Some((vk - VK_0) as u8)))
                } else if ctrl_only && !shift && (VK_NUMPAD1..=VK_NUMPAD9).contains(&vk) {
                    Some(("jump_tab", Some((vk - VK_NUMPAD0) as u8)))
                } else {
                    None
                };

                if let Some((act, idx)) = web_shortcut {
                    let payload = match idx {
                        Some(n) => format!(r#"{{"k":"shortcut","a":"{}","n":{}}}"#, act, n),
                        None => format!(r#"{{"k":"shortcut","a":"{}"}}"#, act),
                    };
                    (self.cfg.sink)(CefCallbackEvent::NativeShortcut {
                        tab_id: self.cfg.tab_id(),
                        action: format!("ui_shortcut:{payload}"),
                    });
                    return 1;
                }
            }
            0
        }
    }
}

wrap_drag_handler! {
    struct SingularityDragHandler {
        cfg: Arc<ClientConfig>,
    }

    impl DragHandler {
        fn on_drag_enter(
            &self,
            _browser: Option<&mut Browser>,
            drag_data: Option<&mut DragData>,
            _mask: DragOperationsMask,
        ) -> ::std::os::raw::c_int {
            let Some(data) = drag_data else {
                return 0;
            };
            let is_link = data.is_link() != 0;
            let is_fragment = data.is_fragment() != 0;
            let is_file = data.is_file() != 0;
            let has_image = data.has_image() != 0;

            if self.cfg.is_ui {
                let (paths, names, vname) = if is_file && !is_link && !is_fragment {
                    let mut path_list = CefStringList::new();
                    let _ = data.file_paths(Some(&mut path_list));
                    let paths = extract_cef_string_list(&mut path_list, 16);

                    let mut name_list = CefStringList::new();
                    let _ = data.file_names(Some(&mut name_list));
                    let names = extract_cef_string_list(&mut name_list, 16);

                    let vname = cef_str_userfree(data.file_name());
                    (paths, names, vname)
                } else {
                    (Vec::new(), Vec::new(), String::new())
                };
                if should_allow_ui_drag_enter(
                    is_link,
                    is_fragment,
                    is_file,
                    has_image,
                    &paths,
                    &names,
                    &vname,
                ) {
                    return 0;
                }
                return 1;
            }

            // Web tabs (`!is_ui`): ALWAYS return 0 so page dropzones (ChatGPT, Discord, Gmail,
            // GitHub, `<input type="file">`) stay 100% functional. Meanwhile, record OS-verified
            // dragged local image paths or raster `data:image/` URLs so if the page does NOT
            // consume the drop and Chromium falls back to a main-frame navigation, `on_before_browse`
            // can route it safely to the internal OLED image viewer without ever loading `file://`.
            if is_file {
                let mut path_list = CefStringList::new();
                let _ = data.file_paths(Some(&mut path_list));
                let raw_paths = extract_cef_string_list(&mut path_list, 16);
                let valid_paths: Vec<PathBuf> = raw_paths
                    .iter()
                    .filter_map(|p| {
                        is_safe_non_unc_local_image_path(p)
                            .or_else(|| is_safe_non_unc_local_browser_doc_path(p))
                    })
                    .collect();
                self.cfg.record_drag_files(valid_paths);
            } else if is_link || is_fragment {
                let link = cef_str_userfree(data.link_url());
                if is_safe_raster_data_image_url(&link) {
                    self.cfg.record_drag_data_image(link);
                } else {
                    self.cfg.clear_drag_cache();
                }
            } else {
                self.cfg.clear_drag_cache();
            }
            0
        }
    }
}

wrap_find_handler! {
    struct SingularityFindHandler {
        cfg: Arc<ClientConfig>,
    }

    impl FindHandler {
        fn on_find_result(
            &self,
            _browser: Option<&mut Browser>,
            _identifier: ::std::os::raw::c_int,
            count: ::std::os::raw::c_int,
            _selection_rect: Option<&Rect>,
            active_match_ordinal: ::std::os::raw::c_int,
            final_update: ::std::os::raw::c_int,
        ) {
            if self.cfg.is_ui || self.cfg.is_ext_popup || self.cfg.tab_id() == 0 {
                return;
            }
            (self.cfg.sink)(CefCallbackEvent::FindResult {
                tab_id: self.cfg.tab_id(),
                count: count.max(0),
                active_match_ordinal: active_match_ordinal.max(0),
                final_update: final_update != 0,
            });
        }
    }
}

const MAX_PENDING_PERMISSION_PROMPTS: usize = 32;
const PENDING_PERMISSION_PROMPT_TTL_SECS: u64 = 60;

static NEXT_PERMISSION_PROMPT_ID: AtomicU64 = AtomicU64::new(1);

enum PendingCefPermissionCallback {
    MediaAccess {
        callback: MediaAccessCallback,
        requested_permissions: u32,
    },
    PermissionPrompt {
        callback: PermissionPromptCallback,
    },
}

impl PendingCefPermissionCallback {
    fn dismiss(self) {
        match self {
            Self::MediaAccess { callback, .. } => callback.cancel(),
            Self::PermissionPrompt { callback } => {
                callback.cont(PermissionRequestResult::DISMISS);
            }
        }
    }

    fn resolve(self, decision: &str) {
        let norm = decision.trim().to_ascii_lowercase();
        let allow = matches!(norm.as_str(), "allow" | "session_only" | "allow_once" | "once");
        let deny = matches!(norm.as_str(), "deny" | "block");
        match self {
            Self::MediaAccess {
                callback,
                requested_permissions,
            } => {
                if allow {
                    callback.cont(requested_permissions);
                } else {
                    callback.cancel();
                }
            }
            Self::PermissionPrompt { callback } => {
                if allow {
                    callback.cont(PermissionRequestResult::ACCEPT);
                } else if deny {
                    callback.cont(PermissionRequestResult::DENY);
                } else {
                    callback.cont(PermissionRequestResult::DISMISS);
                }
            }
        }
    }
}

struct PendingCefPermissionPrompt {
    tab_id: u64,
    cef_prompt_id: Option<u64>,
    origin: String,
    kinds: Vec<String>,
    created_at: std::time::Instant,
    callback: PendingCefPermissionCallback,
}

thread_local! {
    static PENDING_PERMISSION_PROMPTS: RefCell<HashMap<u64, PendingCefPermissionPrompt>> =
        RefCell::new(HashMap::new());
}

/// Drains expired permission prompts from `map` WITHOUT invoking any CEF callbacks while the
/// `RefCell` borrow is held (calling `callback.cont(...)` / `callback.cancel()` inside a
/// `borrow_mut()` synchronously re-enters `on_dismiss_permission_prompt` on the UI thread and
/// panics with `RefCell already borrowed`).
fn take_expired_permission_prompts_locked(
    map: &mut HashMap<u64, PendingCefPermissionPrompt>,
) -> Vec<PendingCefPermissionPrompt> {
    let expired_ids: Vec<u64> = map
        .iter()
        .filter(|(_, entry)| entry.created_at.elapsed().as_secs() >= PENDING_PERMISSION_PROMPT_TTL_SECS)
        .map(|(&id, _)| id)
        .collect();
    let mut expired = Vec::with_capacity(expired_ids.len());
    for id in expired_ids {
        if let Some(entry) = map.remove(&id) {
            expired.push(entry);
        }
    }
    expired
}

fn dismiss_permission_prompts_unlocked(entries: Vec<PendingCefPermissionPrompt>) {
    for entry in entries {
        entry.callback.dismiss();
    }
}

fn register_pending_permission_prompt(
    tab_id: u64,
    cef_prompt_id: Option<u64>,
    origin: String,
    kinds: Vec<String>,
    callback: PendingCefPermissionCallback,
) -> u64 {
    let prompt_id = NEXT_PERMISSION_PROMPT_ID.fetch_add(1, Ordering::Relaxed);
    let mut callback_opt = Some(callback);
    let to_dismiss = PENDING_PERMISSION_PROMPTS.with(|cell| {
        let Ok(mut map) = cell.try_borrow_mut() else {
            return Vec::new();
        };
        let mut evicted = take_expired_permission_prompts_locked(&mut map);
        while map.len() >= MAX_PENDING_PERMISSION_PROMPTS {
            let oldest = map
                .iter()
                .min_by_key(|(_, e)| e.created_at)
                .map(|(&id, _)| id);
            if let Some(old_id) = oldest {
                if let Some(entry) = map.remove(&old_id) {
                    evicted.push(entry);
                }
            } else {
                break;
            }
        }
        if let Some(cb) = callback_opt.take() {
            if let Some(replaced) = map.insert(
                prompt_id,
                PendingCefPermissionPrompt {
                    tab_id,
                    cef_prompt_id,
                    origin,
                    kinds,
                    created_at: std::time::Instant::now(),
                    callback: cb,
                },
            ) {
                evicted.push(replaced);
            }
        }
        evicted
    });
    if let Some(unregistered_cb) = callback_opt {
        unregistered_cb.dismiss();
    }
    dismiss_permission_prompts_unlocked(to_dismiss);
    prompt_id
}

fn remove_pending_permission_prompt_by_cef_id(cef_prompt_id: u64) {
    let (expired, removed) = PENDING_PERMISSION_PROMPTS.with(|cell| {
        let Ok(mut map) = cell.try_borrow_mut() else {
            return (Vec::new(), None);
        };
        let expired = take_expired_permission_prompts_locked(&mut map);
        let match_id = map
            .iter()
            .find(|(_, e)| e.cef_prompt_id == Some(cef_prompt_id))
            .map(|(&id, _)| id);
        let removed = match_id.and_then(|id| map.remove(&id));
        (expired, removed)
    });
    drop(removed);
    dismiss_permission_prompts_unlocked(expired);
}

/// Resolves a pending CEF permission prompt on the CEF UI thread and returns its
/// authoritative `(origin, kinds)` if the prompt was still active.
pub fn cef_resolve_permission_prompt(prompt_id: u64, decision: &str) -> Option<(String, Vec<String>)> {
    let (expired, entry_opt) = PENDING_PERMISSION_PROMPTS.with(|cell| {
        let Ok(mut map) = cell.try_borrow_mut() else {
            return (Vec::new(), None);
        };
        let expired = take_expired_permission_prompts_locked(&mut map);
        let entry = map.remove(&prompt_id);
        (expired, entry)
    });
    dismiss_permission_prompts_unlocked(expired);
    let entry = entry_opt?;
    let origin = entry.origin;
    let kinds = entry.kinds;
    entry.callback.resolve(decision);
    Some((origin, kinds))
}

/// Dismisses and removes all pending CEF permission prompts associated with `tab_id`
/// (and prunes any expired entries >60s).
pub fn cef_cancel_tab_permission_prompts(tab_id: u64) {
    let to_dismiss = PENDING_PERMISSION_PROMPTS.with(|cell| {
        let Ok(mut map) = cell.try_borrow_mut() else {
            return Vec::new();
        };
        let mut entries = take_expired_permission_prompts_locked(&mut map);
        let tab_ids: Vec<u64> = map
            .iter()
            .filter(|(_, e)| e.tab_id == tab_id)
            .map(|(&id, _)| id)
            .collect();
        for id in tab_ids {
            if let Some(entry) = map.remove(&id) {
                entries.push(entry);
            }
        }
        entries
    });
    dismiss_permission_prompts_unlocked(to_dismiss);
}

static LOADED_EXTENSION_RUNTIME_IDS: OnceLock<RwLock<HashSet<String>>> = OnceLock::new();

fn register_loaded_extension_runtime_id(rt_id: &str) {
    let lower = rt_id.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return;
    }
    let set = LOADED_EXTENSION_RUNTIME_IDS.get_or_init(|| RwLock::new(HashSet::new()));
    if let Ok(mut guard) = set.write() {
        guard.insert(lower);
    }
}

fn unregister_loaded_extension_runtime_id(rt_id: &str) {
    let lower = rt_id.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return;
    }
    if let Some(set) = LOADED_EXTENSION_RUNTIME_IDS.get() {
        if let Ok(mut guard) = set.write() {
            guard.remove(&lower);
        }
    }
}

fn replace_loaded_extension_runtime_ids(ids: HashSet<String>) {
    let set = LOADED_EXTENSION_RUNTIME_IDS.get_or_init(|| RwLock::new(HashSet::new()));
    if let Ok(mut guard) = set.write() {
        *guard = ids;
    }
}

fn is_loaded_extension_runtime_id(rt_id: &str) -> bool {
    let lower = rt_id.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    LOADED_EXTENSION_RUNTIME_IDS
        .get()
        .and_then(|set| set.read().ok())
        .is_some_and(|guard| guard.contains(&lower))
}

/// Returns `true` only when `raw_origin` is a `chrome-extension://<id>` origin belonging to an
/// installed and currently enabled Singularity extension (checked by live runtime ID registry,
/// directory ID, cached extension metadata, manifest `"key"`-derived ID, or CEF profile lookup).
fn is_installed_chrome_extension_origin(raw_origin: &str, roaming_root: &Path) -> bool {
    let trimmed = raw_origin.trim();
    let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "chrome-extension://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if !crate::extensions::is_chrome_store_id(host) {
        return false;
    }
    let host_lower = host.to_ascii_lowercase();
    if is_loaded_extension_runtime_id(&host_lower) {
        return true;
    }
    if crate::extensions::enabled_extensions_dir(roaming_root)
        .join(&host_lower)
        .is_dir()
    {
        return true;
    }
    crate::extensions::list_extensions_cached(roaming_root, &[])
        .iter()
        .any(|e| {
            if !e.enabled {
                return false;
            }
            if e.id.eq_ignore_ascii_case(host)
                || e.runtime_id
                    .as_deref()
                    .is_some_and(|r| r.eq_ignore_ascii_case(host))
            {
                return true;
            }
            let ext_path = Path::new(&e.install_path);
            if crate::extensions::cached_manifest_derived_extension_id(ext_path)
                .is_some_and(|derived| derived.eq_ignore_ascii_case(host))
            {
                return true;
            }
            crate::extensions::find_runtime_extension_id(roaming_root, ext_path, &e.id, &e.name)
                .is_some_and(|rt| rt.eq_ignore_ascii_case(host))
        })
}

wrap_permission_handler! {
    struct SingularityPermissionHandler {
        cfg: Arc<ClientConfig>,
    }

    impl PermissionHandler {
        fn on_request_media_access_permission(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            requesting_origin: Option<&CefString>,
            requested_permissions: u32,
            callback: Option<&mut MediaAccessCallback>,
        ) -> ::std::os::raw::c_int {
            if self.cfg.is_ui {
                if let Some(cb) = callback {
                    cb.cancel();
                }
                return 1;
            }
            let Some(cb) = callback else {
                return 0;
            };
            let raw_origin = requesting_origin
                .map(CefString::to_string)
                .unwrap_or_default();
            let allow_main_frame_fallback =
                frame.is_none() || frame.as_ref().is_some_and(|f| f.is_main() != 0);
            let ext_origin_candidate = if !raw_origin.trim().is_empty() {
                raw_origin.clone()
            } else {
                frame
                    .as_ref()
                    .filter(|f| f.is_valid() != 0)
                    .map(|f| cef_str_userfree(f.url()))
                    .filter(|u| !u.trim().is_empty())
                    .or_else(|| {
                        if !allow_main_frame_fallback {
                            return None;
                        }
                        browser
                            .as_ref()
                            .and_then(|b| b.main_frame())
                            .filter(|f| f.is_valid() != 0)
                            .map(|f| cef_str_userfree(f.url()))
                    })
                    .unwrap_or_default()
            };
            if is_installed_chrome_extension_origin(&ext_origin_candidate, &self.cfg.roaming_root) {
                cb.cont(requested_permissions);
                return 1;
            }
            if self.cfg.is_ext_popup || (self.cfg.tab_id() == 0 && !self.cfg.is_standalone_popup) {
                cb.cancel();
                return 1;
            }
            let origin = crate::api_v3::normalize_permission_origin(&raw_origin);
            let kinds = crate::api_v3::map_cef_media_permissions_mask(requested_permissions);
            if origin.is_empty()
                || kinds.is_empty()
                || is_blocked_local_ipc_url(&raw_origin, self.cfg.bind_port)
            {
                cb.cancel();
                return 1;
            }
            let outcome = {
                let shell = self
                    .cfg
                    .shared_shell
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                crate::api_v3::evaluate_site_permissions(&shell.permissions, &origin, &kinds)
            };
            match outcome {
                crate::api_v3::PermissionEvalOutcome::AllowAll => {
                    cb.cont(requested_permissions);
                    1
                }
                crate::api_v3::PermissionEvalOutcome::DenyAny => {
                    cb.cancel();
                    1
                }
                crate::api_v3::PermissionEvalOutcome::Ask(ask_kinds) => {
                    let kind_strings: Vec<String> = ask_kinds
                        .iter()
                        .map(|k| crate::api_v3::permission_kind_to_str(*k).to_string())
                        .collect();
                    let prompt_id = register_pending_permission_prompt(
                        self.cfg.tab_id(),
                        None,
                        origin.clone(),
                        kind_strings.clone(),
                        PendingCefPermissionCallback::MediaAccess {
                            callback: cb.clone(),
                            requested_permissions,
                        },
                    );
                    (self.cfg.sink)(CefCallbackEvent::PermissionRequested {
                        tab_id: self.cfg.tab_id(),
                        prompt_id,
                        origin,
                        kinds: kind_strings,
                    });
                    1
                }
            }
        }

        fn on_show_permission_prompt(
            &self,
            browser: Option<&mut Browser>,
            cef_prompt_id: u64,
            requesting_origin: Option<&CefString>,
            requested_permissions: u32,
            callback: Option<&mut PermissionPromptCallback>,
        ) -> ::std::os::raw::c_int {
            if self.cfg.is_ui {
                if let Some(cb) = callback {
                    cb.cont(PermissionRequestResult::DENY);
                }
                return 1;
            }
            let Some(cb) = callback else {
                return 0;
            };
            let raw_origin = requesting_origin
                .map(CefString::to_string)
                .unwrap_or_default();
            let ext_origin_candidate = if !raw_origin.trim().is_empty() {
                raw_origin.clone()
            } else {
                browser
                    .as_ref()
                    .and_then(|b| b.main_frame())
                    .filter(|f| f.is_valid() != 0)
                    .map(|f| cef_str_userfree(f.url()))
                    .unwrap_or_default()
            };
            if is_installed_chrome_extension_origin(&ext_origin_candidate, &self.cfg.roaming_root) {
                cb.cont(PermissionRequestResult::ACCEPT);
                return 1;
            }
            if self.cfg.is_ext_popup || (self.cfg.tab_id() == 0 && !self.cfg.is_standalone_popup) {
                cb.cont(PermissionRequestResult::DENY);
                return 1;
            }
            let origin = crate::api_v3::normalize_permission_origin(&raw_origin);
            let kinds = crate::api_v3::map_cef_prompt_permissions_mask(requested_permissions);
            if kinds.is_empty() {
                return 0;
            }
            if origin.is_empty() || is_blocked_local_ipc_url(&raw_origin, self.cfg.bind_port) {
                cb.cont(PermissionRequestResult::DENY);
                return 1;
            }
            let outcome = {
                let shell = self
                    .cfg
                    .shared_shell
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                crate::api_v3::evaluate_site_permissions(&shell.permissions, &origin, &kinds)
            };
            match outcome {
                crate::api_v3::PermissionEvalOutcome::AllowAll => {
                    cb.cont(PermissionRequestResult::ACCEPT);
                    1
                }
                crate::api_v3::PermissionEvalOutcome::DenyAny => {
                    cb.cont(PermissionRequestResult::DENY);
                    1
                }
                crate::api_v3::PermissionEvalOutcome::Ask(ask_kinds) => {
                    let kind_strings: Vec<String> = ask_kinds
                        .iter()
                        .map(|k| crate::api_v3::permission_kind_to_str(*k).to_string())
                        .collect();
                    let prompt_id = register_pending_permission_prompt(
                        self.cfg.tab_id(),
                        Some(cef_prompt_id),
                        origin.clone(),
                        kind_strings.clone(),
                        PendingCefPermissionCallback::PermissionPrompt {
                            callback: cb.clone(),
                        },
                    );
                    (self.cfg.sink)(CefCallbackEvent::PermissionRequested {
                        tab_id: self.cfg.tab_id(),
                        prompt_id,
                        origin,
                        kinds: kind_strings,
                    });
                    1
                }
            }
        }

        fn on_dismiss_permission_prompt(
            &self,
            _browser: Option<&mut Browser>,
            cef_prompt_id: u64,
            _result: PermissionRequestResult,
        ) {
            remove_pending_permission_prompt_by_cef_id(cef_prompt_id);
        }
    }
}

static LAST_PDF_PRINT_RESULT: OnceLock<Mutex<Option<(String, bool, u64)>>> = OnceLock::new();

/// Returns the most recent PDF export outcome `(path, ok, unix_timestamp)` reported by CEF.
#[allow(dead_code)]
pub fn last_pdf_print_result() -> Option<(String, bool, u64)> {
    LAST_PDF_PRINT_RESULT
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|g| g.clone())
}

type PdfPrintFinishedCallback = Box<dyn FnOnce(String, bool) + Send>;

wrap_pdf_print_callback! {
    struct SingularityPdfPrintCallback {
        on_finished: Arc<Mutex<Option<PdfPrintFinishedCallback>>>,
    }

    impl PdfPrintCallback {
        fn on_pdf_print_finished(&self, path: Option<&CefString>, ok: ::std::os::raw::c_int) {
            let path_str = path.map(CefString::to_string).unwrap_or_default();
            let succeeded = ok != 0;
            if !succeeded {
                eprintln!(
                    "[singularity-cef] print_to_pdf failed for '{}'",
                    path_str
                );
            }
            let slot = LAST_PDF_PRINT_RESULT.get_or_init(|| Mutex::new(None));
            if let Ok(mut guard) = slot.lock() {
                *guard = Some((path_str.clone(), succeeded, unix_now()));
            }
            let cb_opt = self
                .on_finished
                .lock()
                .ok()
                .and_then(|mut guard| guard.take());
            if let Some(cb) = cb_opt {
                cb(path_str, succeeded);
            }
        }
    }
}

wrap_jsdialog_handler! {
    struct SingularityJsdialogHandler {
        cfg: Arc<ClientConfig>,
        recent_dialog_window_ms: Arc<Mutex<(u64, u32)>>,
    }

    impl JsdialogHandler {
        fn on_jsdialog(
            &self,
            _browser: Option<&mut Browser>,
            _origin_url: Option<&CefString>,
            dialog_type: JsdialogType,
            _message_text: Option<&CefString>,
            _default_prompt_text: Option<&CefString>,
            callback: Option<&mut JsdialogCallback>,
            suppress_message: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            // CEF Alloy does not provide Chrome's native JS dialog modal. Handle dialogs
            // non-blockingly so pages never freeze the UI pump, and suppress flood loops.
            let now_ms = monotonic_millis();
            let flood = self
                .recent_dialog_window_ms
                .lock()
                .map(|mut st| {
                    if now_ms.saturating_sub(st.0) > 2_000 {
                        st.0 = now_ms;
                        st.1 = 1;
                        false
                    } else {
                        st.1 = st.1.saturating_add(1);
                        st.1 > 3
                    }
                })
                .unwrap_or(false);
            if self.cfg.is_ui || flood {
                if let Some(sup) = suppress_message {
                    *sup = 1;
                }
                if let Some(cb) = callback {
                    cb.cont(0, None);
                }
                return 1;
            }
            if let Some(cb) = callback {
                let success = if dialog_type == JsdialogType::ALERT { 1 } else { 0 };
                cb.cont(success, None);
            }
            1
        }

        fn on_before_unload_dialog(
            &self,
            _browser: Option<&mut Browser>,
            _message_text: Option<&CefString>,
            _is_reload: ::std::os::raw::c_int,
            callback: Option<&mut JsdialogCallback>,
        ) -> ::std::os::raw::c_int {
            // Always allow unload cleanly in Alloy so hostile `beforeunload` handlers never hang
            // tab close or `cef::shutdown()`.
            if let Some(cb) = callback {
                cb.cont(1, None);
            }
            1
        }

        fn on_reset_dialog_state(&self, _browser: Option<&mut Browser>) {
            if let Ok(mut st) = self.recent_dialog_window_ms.lock() {
                *st = (0, 0);
            }
        }
    }
}

/// Resolves a deferred `BeforeDownloadCallback` after async Prism Download Manager handoff.
/// Removes the callback OUTSIDE any `RefCell` borrow:
/// - `accepted == true`: drops `BeforeDownloadCallback` without calling `cont()`, cleanly
///   canceling Chromium's duplicate download.
/// - `accepted == false`: registers the download and calls `cont()` so the browser seamlessly
///   handles the download with zero data loss (e.g. Cloudflare `browserOnly` or offline fallback).
pub fn resolve_pending_before_download_cef(download_id: u32, accepted: bool) {
    let pending = PENDING_BEFORE_DOWNLOAD_CALLBACKS.with(|cell| {
        cell.try_borrow_mut()
            .ok()
            .and_then(|mut map| map.remove(&download_id))
    });
    let Some(entry) = pending else {
        return;
    };
    if accepted {
        PRISM_ACCEPTED_DOWNLOADS.with(|cell| {
            if let Ok(mut set) = cell.try_borrow_mut() {
                set.insert(download_id);
            }
        });
        drop(entry);
        return;
    }
    if let Ok(mut map) = entry.downloads.lock() {
        map.insert(
            download_id,
            TrackedDownload {
                url: entry.effective_url,
                filename: entry.filename.clone(),
                path: entry.dest_str.clone(),
                last_emit_ms: 0,
                last_paused: false,
                emitted_once: false,
                started_emitted: entry.emit_started_now,
                speed_estimator: singularity_core::DownloadSpeedEstimator::new(),
            },
        );
    }
    entry
        .callback
        .cont(Some(&CefString::from(entry.dest_str.as_str())), entry.show_dialog);
    if entry.emit_started_now {
        (entry.sink)(CefCallbackEvent::DownloadStarted {
            download_id,
            filename: entry.filename,
            path: entry.dest_str,
        });
    }
}

/// Drains and releases all thread-local CEF FFI callbacks (`PENDING_PERMISSION_PROMPTS`,
/// `PENDING_BEFORE_DOWNLOAD_CALLBACKS`, `ACTIVE_DOWNLOAD_CALLBACKS`, and
/// `STANDALONE_POPUP_BROWSERS`) OUTSIDE any `RefCell` borrow so zero CEF refcounted objects
/// survive across `cef::shutdown()` (preventing shutdown assertions and thread-exit UAF crashes).
fn drain_cef_thread_local_callbacks() {
    stop_all_tab_capture_sessions();
    let pending_prompts: Vec<PendingCefPermissionPrompt> = PENDING_PERMISSION_PROMPTS.with(|cell| {
        if let Ok(mut map) = cell.try_borrow_mut() {
            map.drain().map(|(_, entry)| entry).collect()
        } else {
            Vec::new()
        }
    });
    dismiss_permission_prompts_unlocked(pending_prompts);

    let pending_before_downloads: Vec<PendingBeforeDownloadFallback> =
        PENDING_BEFORE_DOWNLOAD_CALLBACKS.with(|cell| {
            if let Ok(mut map) = cell.try_borrow_mut() {
                map.drain().map(|(_, entry)| entry).collect()
            } else {
                Vec::new()
            }
        });
    drop(pending_before_downloads);
    PRISM_ACCEPTED_DOWNLOADS.with(|cell| {
        if let Ok(mut set) = cell.try_borrow_mut() {
            set.clear();
        }
    });

    let pending_downloads: Vec<DownloadItemCallback> = ACTIVE_DOWNLOAD_CALLBACKS.with(|cell| {
        if let Ok(mut map) = cell.try_borrow_mut() {
            map.drain().map(|(_, cb)| cb).collect()
        } else {
            Vec::new()
        }
    });
    drop(pending_downloads);
    USER_CANCELED_DOWNLOADS.with(|cell| {
        if let Ok(mut set) = cell.try_borrow_mut() {
            set.clear();
        }
    });
    RECENT_CANCELED_DOWNLOAD_URLS.with(|cell| {
        if let Ok(mut map) = cell.try_borrow_mut() {
            map.clear();
        }
    });
    if let Some(shared) = SHARED_TRACKED_DOWNLOADS.get() {
        if let Ok(mut map) = shared.lock() {
            map.clear();
        }
    }

    let pending_popups: Vec<Browser> = STANDALONE_POPUP_BROWSERS.with(|cell| {
        if let Ok(mut map) = cell.try_borrow_mut() {
            map.drain().map(|(_, b)| b).collect()
        } else {
            Vec::new()
        }
    });
    drop(pending_popups);
    let pending_all: Vec<Browser> = ALL_OPEN_CEF_BROWSERS.with(|cell| {
        if let Ok(mut map) = cell.try_borrow_mut() {
            map.drain().map(|(_, b)| b).collect()
        } else {
            Vec::new()
        }
    });
    drop(pending_all);
    let _ = DEFERRED_ALL_BROWSER_INSERTS.with(|c| c.try_borrow_mut().map(|mut v| v.clear()));
    let _ = DEFERRED_ALL_BROWSER_REMOVES.with(|c| c.try_borrow_mut().map(|mut v| v.clear()));
    let _ = DEFERRED_POPUP_INSERTS.with(|c| c.try_borrow_mut().map(|mut v| v.clear()));
    let _ = DEFERRED_POPUP_REMOVES.with(|c| c.try_borrow_mut().map(|mut v| v.clear()));
}

wrap_client! {
    struct SingularityCefClient {
        cfg: Arc<ClientConfig>,
    }

    impl Client {
        fn context_menu_handler(&self) -> Option<ContextMenuHandler> {
            Some(SingularityContextMenuHandler::new(self.cfg.clone()))
        }

        fn display_handler(&self) -> Option<DisplayHandler> {
            Some(SingularityDisplayHandler::new(self.cfg.clone()))
        }

        fn drag_handler(&self) -> Option<DragHandler> {
            if !self.cfg.is_ext_popup {
                Some(SingularityDragHandler::new(self.cfg.clone()))
            } else {
                None
            }
        }

        fn download_handler(&self) -> Option<DownloadHandler> {
            if self.cfg.is_ui {
                None
            } else {
                Some(SingularityDownloadHandler::new(self.cfg.clone()))
            }
        }

        fn find_handler(&self) -> Option<FindHandler> {
            if self.cfg.is_ui || self.cfg.is_ext_popup {
                None
            } else {
                Some(SingularityFindHandler::new(self.cfg.clone()))
            }
        }

        fn jsdialog_handler(&self) -> Option<JsdialogHandler> {
            Some(SingularityJsdialogHandler::new(
                self.cfg.clone(),
                Arc::new(Mutex::new((0, 0))),
            ))
        }

        fn permission_handler(&self) -> Option<PermissionHandler> {
            if self.cfg.is_ui {
                None
            } else {
                Some(SingularityPermissionHandler::new(self.cfg.clone()))
            }
        }

        fn keyboard_handler(&self) -> Option<KeyboardHandler> {
            Some(SingularityKeyboardHandler::new(self.cfg.clone()))
        }

        fn life_span_handler(&self) -> Option<LifeSpanHandler> {
            Some(SingularityLifeSpanHandler::new(self.cfg.clone()))
        }

        fn load_handler(&self) -> Option<LoadHandler> {
            Some(SingularityLoadHandler::new(self.cfg.clone()))
        }

        fn request_handler(&self) -> Option<RequestHandler> {
            Some(SingularityRequestHandler::new(self.cfg.clone()))
        }

        fn on_process_message_received(
            &self,
            browser: Option<&mut Browser>,
            frame: Option<&mut Frame>,
            source_process: ProcessId,
            message: Option<&mut ProcessMessage>,
        ) -> ::std::os::raw::c_int {
            let Some(msg) = message else {
                return 0;
            };
            let msg_name = cef_str_userfree(msg.name());

            // 1. Dedicated Chrome Extension Bridge (`sg_ext_bridge`):
            //    STRICTLY limited to `!is_ui` main frames on `chrome-extension://` (popups & ext tabs).
            if msg_name == EXT_BRIDGE_MESSAGE_NAME {
                if self.cfg.is_ui || source_process != ProcessId::RENDERER {
                    return 1;
                }
                let Some(frame) = frame else {
                    return 1;
                };
                if frame.is_valid() == 0 || frame.is_main() == 0 {
                    return 1;
                }
                let frame_url = cef_str_userfree(frame.url());
                if !starts_with_ignore_ascii_case(&frame_url, "chrome-extension://") {
                    return 1;
                }
                let body = msg
                    .argument_list()
                    .filter(|a| a.size() > 0)
                    .map(|a| cef_str_userfree(a.string(0)))
                    .unwrap_or_default();
                if body.is_empty() || body.len() > 65_536 {
                    return 1;
                }
                let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) else {
                    return 1;
                };
                let op = val.get("op").and_then(|v| v.as_str()).unwrap_or("");
                match op {
                    "tabs_create" | "tabs_update" | "windows_create" | "open_options" => {
                        let raw_url = val
                            .get("url")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .trim();
                        if raw_url.is_empty()
                            || raw_url.len() > 4096
                            || raw_url.bytes().any(|b| b < 0x20 || b == 0x7F)
                        {
                            return 1;
                        }
                        if starts_with_ignore_ascii_case(raw_url, "chrome-extension://") {
                            if !is_blocked_local_ipc_url(raw_url, self.cfg.bind_port) {
                                (self.cfg.sink)(CefCallbackEvent::OpenExtensionUrl {
                                    url: raw_url.to_string(),
                                });
                            }
                        } else if parse_http_host_port(raw_url).is_some()
                            && !is_blocked_local_ipc_url(raw_url, self.cfg.bind_port)
                            && !self.cfg.is_blocked_by_kill_switch(raw_url)
                        {
                            let active = val
                                .get("active")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(true);
                            (self.cfg.sink)(CefCallbackEvent::OpenNewTab {
                                url: raw_url.to_string(),
                                background: !active,
                                from_ui: false,
                            });
                        }
                    }
                    "tabs_reload" => {
                        let bypass_cache = val
                            .get("bypassCache")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        (self.cfg.sink)(CefCallbackEvent::ReloadActiveTab { bypass_cache });
                    }
                    "tabs_mute" => {
                        let tab_id = val.get("tabId").and_then(|v| v.as_u64()).unwrap_or(0);
                        let muted = val.get("muted").and_then(|v| v.as_bool()).unwrap_or(false);
                        (self.cfg.sink)(CefCallbackEvent::SetTabAudioMuted { tab_id, muted });
                    }
                    "sg_ext_resize" => {
                        if self.cfg.is_ext_popup && self.cfg.ext_auto_resize {
                            let w_opt = val
                                .get("width")
                                .and_then(|v| v.as_f64())
                                .filter(|w| w.is_finite() && *w > 0.0);
                            let h_opt = val
                                .get("height")
                                .and_then(|v| v.as_f64())
                                .filter(|h| h.is_finite() && *h > 0.0);
                            let dpr = val
                                .get("dpr")
                                .and_then(|v| v.as_f64())
                                .filter(|d| d.is_finite() && *d >= 0.5 && *d <= 4.0)
                                .unwrap_or(0.0);
                            let ready = val
                                .get("ready")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(true);
                            if let (Some(w), Some(h)) = (w_opt, h_opt) {
                                let width = (w.round() as i64).clamp(240, 800) as u32;
                                let height = (h.round() as i64).clamp(180, 680) as u32;
                                (self.cfg.sink)(CefCallbackEvent::ExtensionPopupResized {
                                    width,
                                    height,
                                    dpr,
                                    ready,
                                });
                            }
                        }
                    }
                    "tab_capture_start" => {
                        let session_id = val
                            .get("sessionId")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .trim();
                        if is_valid_tab_capture_session_id(session_id) {
                            let bid = browser.as_ref().map(|b| b.identifier()).unwrap_or(0);
                            register_browser_tab_capture_session(bid, session_id);
                            let sink = Arc::clone(&self.cfg.sink);
                            let sid_cb = session_id.to_string();
                            let _ = crate::wasapi_loopback::start_wasapi_loopback_capture(
                                session_id.to_string(),
                                Arc::new(move |sample_rate, channels, pcm_b64| {
                                    (sink)(CefCallbackEvent::ExtensionTabCapturePcm {
                                        session_id: sid_cb.clone(),
                                        sample_rate,
                                        channels,
                                        pcm_b64,
                                    });
                                    true
                                }),
                            );
                        }
                    }
                    "tab_capture_stop" => {
                        let session_id = val
                            .get("sessionId")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .trim();
                        if is_valid_tab_capture_session_id(session_id) {
                            unregister_browser_tab_capture_session(session_id);
                            crate::wasapi_loopback::stop_wasapi_loopback_capture(session_id);
                        }
                    }
                    "ext_offscreen_created" => {
                        nudge_ext_worker_sync_for_offscreen_immediate_cef();
                    }
                    _ => {}
                }
                return 1;
            }

            // 1b. Native 1-Click Chrome Web Store Bridge (`sg_cws_bridge`):
            //     STRICTLY limited to normal web tabs on official Chrome Web Store main frames.
            if msg_name == CWS_BRIDGE_MESSAGE_NAME {
                if self.cfg.is_ui
                    || self.cfg.is_ext_popup
                    || self.cfg.is_standalone_popup
                    || self.cfg.tab_id() == 0
                    || source_process != ProcessId::RENDERER
                {
                    return 1;
                }
                let Some(frame) = frame else {
                    return 1;
                };
                if frame.is_valid() == 0 || frame.is_main() == 0 {
                    return 1;
                }
                let frame_url = cef_str_userfree(frame.url());
                if !crate::common::is_chrome_web_store_url(&frame_url) {
                    return 1;
                }
                let body = msg
                    .argument_list()
                    .filter(|a| a.size() > 0)
                    .map(|a| cef_str_userfree(a.string(0)))
                    .unwrap_or_default();
                if body.is_empty() || body.len() > 16_384 {
                    return 1;
                }
                let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) else {
                    return 1;
                };
                let op = val.get("op").and_then(|v| v.as_str()).unwrap_or("");
                if !matches!(
                    op,
                    "get_all" | "status" | "install" | "uninstall" | "set_enabled"
                ) {
                    return 1;
                }
                let req_id = val.get("req_id").and_then(|v| v.as_str()).unwrap_or("");
                if req_id.is_empty()
                    || req_id.len() > 64
                    || !req_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    return 1;
                }
                let ext_id = val
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if op != "get_all" && !crate::extensions::is_chrome_store_id(&ext_id) {
                    return 1;
                }
                let enabled = val
                    .get("enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                (self.cfg.sink)(CefCallbackEvent::ChromeWebStoreRequest {
                    tab_id: self.cfg.tab_id(),
                    req_id: req_id.to_string(),
                    op: op.to_string(),
                    ext_id,
                    enabled,
                });
                return 1;
            }

            // 2. Passive Password/Registration Form Submit Observer (`sg_pw_form_submit`):
            //    STRICTLY limited to normal web tabs (`!is_ui && !is_ext_popup`), never logged!
            if msg_name == PW_FORM_MESSAGE_NAME {
                if self.cfg.is_ui
                    || self.cfg.is_ext_popup
                    || self.cfg.is_standalone_popup
                    || self.cfg.tab_id() == 0
                    || source_process != ProcessId::RENDERER
                {
                    return 1;
                }
                let Some(frame) = frame else {
                    return 1;
                };
                if frame.is_valid() == 0 || frame.is_main() == 0 {
                    return 1;
                }
                let frame_url = cef_str_userfree(frame.url());
                if is_blocked_local_ipc_url(&frame_url, self.cfg.bind_port) {
                    return 1;
                }
                let Some((frame_host, frame_port)) = parse_http_host_port(&frame_url) else {
                    return 1;
                };
                let body = Zeroizing::new(
                    msg.argument_list()
                        .filter(|a| a.size() > 0)
                        .map(|a| cef_str_userfree(a.string(0)))
                        .unwrap_or_default(),
                );
                if body.is_empty() || body.len() > 8_192 {
                    return 1;
                }
                let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) else {
                    return 1;
                };
                let password = Zeroizing::new(
                    val.get("password")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                );
                if password.is_empty() || password.len() > 1024 {
                    return 1;
                }
                let username = val
                    .get("username")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if username.len() > 512 {
                    return 1;
                }
                let is_registration = val
                    .get("is_registration")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                // Derive authoritative origin & domain from browser-verified `frame_url`
                let scheme = if starts_with_ignore_ascii_case(&frame_url, "https://") {
                    "https"
                } else {
                    "http"
                };
                let default_port = if scheme == "https" { 443 } else { 80 };
                let authoritative_origin = if frame_port == default_port {
                    format!("{scheme}://{frame_host}")
                } else {
                    format!("{scheme}://{frame_host}:{frame_port}")
                };
                (self.cfg.sink)(CefCallbackEvent::PasswordFormSubmitted {
                    tab_id: self.cfg.tab_id(),
                    origin: authoritative_origin,
                    domain: frame_host,
                    username,
                    password,
                    is_registration,
                });
                return 1;
            }

            // 3. Passive Audio Playing State Observer (`sg_audio_state`):
            //    Tracks active <audio>/<video> + WebAudio playback per web tab.
            if msg_name == AUDIO_STATE_MESSAGE_NAME {
                if self.cfg.is_ui
                    || self.cfg.is_ext_popup
                    || self.cfg.is_standalone_popup
                    || self.cfg.tab_id() == 0
                    || source_process != ProcessId::RENDERER
                {
                    return 1;
                }
                let Some(frame) = frame else {
                    return 1;
                };
                if frame.is_valid() == 0 || frame.is_main() == 0 {
                    return 1;
                }
                let frame_url = cef_str_userfree(frame.url());
                if is_blocked_local_ipc_url(&frame_url, self.cfg.bind_port)
                    || parse_http_host_port(&frame_url).is_none()
                {
                    return 1;
                }
                let raw = msg
                    .argument_list()
                    .filter(|a| a.size() > 0)
                    .map(|a| cef_str_userfree(a.string(0)))
                    .unwrap_or_default();
                let audible = raw == "1" || raw == "true";
                (self.cfg.sink)(CefCallbackEvent::AudioPlayingChanged {
                    tab_id: self.cfg.tab_id(),
                    audible,
                });
                return 1;
            }

            // 3b. Passive Media Progress & Scroll Observer (`sg_media_progress`):
            //     Records exact video playback position & scroll per tab (including background tabs)
            //     using the browser-authoritative main frame URL so RAM unloading never loses progress.
            if msg_name == MEDIA_PROGRESS_MESSAGE_NAME {
                if self.cfg.is_ui
                    || self.cfg.is_ext_popup
                    || self.cfg.is_standalone_popup
                    || self.cfg.tab_id() == 0
                    || source_process != ProcessId::RENDERER
                {
                    return 1;
                }
                let Some(frame) = frame else {
                    return 1;
                };
                if frame.is_valid() == 0 || frame.is_main() == 0 {
                    return 1;
                }
                let frame_url = cef_str_userfree(frame.url());
                if is_blocked_local_ipc_url(&frame_url, self.cfg.bind_port)
                    || parse_http_host_port(&frame_url).is_none()
                {
                    return 1;
                }
                let raw = msg
                    .argument_list()
                    .filter(|a| a.size() > 0)
                    .map(|a| cef_str_userfree(a.string(0)))
                    .unwrap_or_default();
                if raw.is_empty() || raw.len() > 256 {
                    return 1;
                }
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                    let media_time_ms = v
                        .get("ms")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(0)
                        .min(864_000_000);
                    let scroll_y = v
                        .get("sy")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(0)
                        .min(10_000_000) as u32;
                    let paused = v.get("p").and_then(|x| x.as_u64()).unwrap_or(0) != 0;
                    let reset = v.get("r").and_then(|x| x.as_u64()).unwrap_or(0) != 0;
                    (self.cfg.sink)(CefCallbackEvent::MediaProgressChanged {
                        tab_id: self.cfg.tab_id(),
                        url: frame_url,
                        media_time_ms,
                        scroll_y,
                        paused,
                        reset,
                    });
                }
                return 1;
            }

            // 3c. Passive Link Intent Observer (`sg_link_intent`):
            //     Captures clicked/right-clicked link titles so deferred background tabs (e.g. YouTube)
            //     immediately show the real video title before being loaded.
            if msg_name == LINK_INTENT_MESSAGE_NAME {
                if self.cfg.is_ui
                    || self.cfg.is_ext_popup
                    || self.cfg.is_standalone_popup
                    || self.cfg.tab_id() == 0
                    || source_process != ProcessId::RENDERER
                {
                    return 1;
                }
                let Some(frame) = frame else {
                    return 1;
                };
                if frame.is_valid() == 0 || frame.is_main() == 0 {
                    return 1;
                }
                let frame_url = cef_str_userfree(frame.url());
                if is_blocked_local_ipc_url(&frame_url, self.cfg.bind_port)
                    || parse_http_host_port(&frame_url).is_none()
                {
                    return 1;
                }
                let (kind, href, title) = match msg.argument_list() {
                    Some(args) if args.size() >= 3 => (
                        cef_str_userfree(args.string(0)),
                        cef_str_userfree(args.string(1)),
                        cef_str_userfree(args.string(2)),
                    ),
                    _ => return 1,
                };
                if (kind == "bg_click" || kind == "context_link" || kind == "hover")
                    && !href.is_empty()
                    && href.len() <= 2048
                    && parse_http_host_port(&href).is_some()
                    && !is_blocked_local_ipc_url(&href, self.cfg.bind_port)
                {
                    let clean_title: String = title
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(200)
                        .collect::<String>()
                        .trim()
                        .to_string();
                    (self.cfg.sink)(CefCallbackEvent::LinkIntentCaptured {
                        tab_id: self.cfg.tab_id(),
                        kind,
                        href,
                        title: clean_title,
                    });
                }
                return 1;
            }

            // 4. Page HTML Snapshot (`sg_page_html_snapshot`, bounded <= 32 MiB):
            //    Delivers rendered `document.documentElement.outerHTML` for user-initiated `Ctrl+S`.
            if msg_name == PAGE_HTML_SNAPSHOT_MESSAGE_NAME {
                if self.cfg.is_ui
                    || self.cfg.is_ext_popup
                    || self.cfg.is_standalone_popup
                    || self.cfg.tab_id() == 0
                    || source_process != ProcessId::RENDERER
                {
                    return 1;
                }
                let Some(frame) = frame else {
                    return 1;
                };
                if frame.is_valid() == 0 || frame.is_main() == 0 {
                    return 1;
                }
                let frame_url = cef_str_userfree(frame.url());
                if is_blocked_local_ipc_url(&frame_url, self.cfg.bind_port) {
                    return 1;
                }
                let (request_id, html) = match msg.argument_list() {
                    Some(args) if args.size() >= 2 => (
                        cef_str_userfree(args.string(0)),
                        cef_str_userfree(args.string(1)),
                    ),
                    _ => return 1,
                };
                if request_id.is_empty()
                    || request_id.len() > 64
                    || html.is_empty()
                    || html.len() > MAX_PAGE_HTML_SNAPSHOT_BYTES
                {
                    return 1;
                }
                (self.cfg.sink)(CefCallbackEvent::PageHtmlSnapshot {
                    tab_id: self.cfg.tab_id(),
                    request_id,
                    html,
                });
                return 1;
            }

            if msg_name != IPC_MESSAGE_NAME && msg_name != LEGACY_IPC_MESSAGE_NAME {
                return 0;
            }
            // SECURITY (N4 #4): Only the local Singularity UI shell main frame on exact origin
            // `http://127.0.0.1:<bind_port>` may send renderer IPC (`UiIpc`). Reject ALL IPC
            // from web browsers, extension popups, subframes, or non-local origins.
            if msg_name != IPC_MESSAGE_NAME
                || !self.cfg.is_ui
                || self.cfg.is_ext_popup
                || self.cfg.is_standalone_popup
                || source_process != ProcessId::RENDERER
            {
                return 1;
            }
            let Some(frame) = frame else {
                return 1;
            };
            if frame.is_valid() == 0 || frame.is_main() == 0 {
                return 1;
            }
            let frame_url = cef_str_userfree(frame.url());
            if !is_exact_local_ui_origin(&frame_url, self.cfg.bind_port) {
                return 1;
            }

            let body = msg
                .argument_list()
                .filter(|a| a.size() > 0)
                .map(|a| cef_str_userfree(a.string(0)))
                .unwrap_or_default();
            if body.is_empty() || body.len() > 262_144 {
                return 1;
            }
            (self.cfg.sink)(CefCallbackEvent::UiIpc(body));
            1
        }
    }
}

/// Owned handle to a child CEF Chromium browser embedded inside a frameless `tao` HWND.
pub struct CefBrowserHandle {
    browser: Browser,
    cfg: Arc<ClientConfig>,
    cached_hwnd: Cell<isize>,
    close_requested: AtomicBool,
    browser_initiated_local_file: Arc<Mutex<Option<(std::time::Instant, String)>>>,
    active_local_file_doc: Arc<Mutex<Option<String>>>,
    restored_session_load: Arc<AtomicBool>,
    last_user_gesture_ms: Arc<AtomicU64>,
}

impl CefBrowserHandle {
    fn mark_local_file_nav(&self, url: &str) {
        if starts_with_ignore_ascii_case(url.trim(), "file:///") {
            if let Some(key) = normalize_local_file_nav_match_key(url) {
                if let Ok(mut g) = self.browser_initiated_local_file.lock() {
                    *g = Some((std::time::Instant::now(), key));
                }
                return;
            }
        }
        if let Ok(mut g) = self.browser_initiated_local_file.lock() {
            *g = None;
        }
    }

    /// Atomically reassigns this browser handle's logical tab ID (used when promoting a spare
    /// pre-warmed `about:blank` browser into a newly opened tab).
    pub fn reassign_tab_id(&self, new_tab_id: u64) {
        self.cfg.tab_id.store(new_tab_id, Ordering::Release);
        self.cfg
            .spawned_at_ms
            .store(monotonic_millis(), Ordering::Release);
    }

    /// Attempts a same-origin SPA soft navigation (hash update directly or matching `<a href>` click
    /// / `yt-navigate` event with a 120ms `location.assign` fallback). Returns `false` if URLs are
    /// not same-origin HTTP(S).
    pub fn try_spa_soft_navigate(&self, current_url: &str, target_url: &str) -> bool {
        let Some((cur_host, cur_port)) = parse_http_host_port(current_url) else {
            return false;
        };
        let Some((tgt_host, tgt_port)) = parse_http_host_port(target_url) else {
            return false;
        };
        let cur_scheme = extract_url_scheme_lower(current_url);
        let tgt_scheme = extract_url_scheme_lower(target_url);
        if cur_scheme != tgt_scheme
            || !cur_host.eq_ignore_ascii_case(&tgt_host)
            || cur_port != tgt_port
        {
            return false;
        }
        let target_json = serde_json::to_string(target_url).unwrap_or_else(|_| "\"\"".to_string());
        let js = format!(
            r#"(function(){{try{{const tgt={target_json};const cur=new URL(location.href);const nxt=new URL(tgt,cur.href);if(cur.origin!==nxt.origin){{location.assign(tgt);return;}}if(cur.pathname===nxt.pathname&&cur.search===nxt.search&&cur.hash!==nxt.hash){{location.hash=nxt.hash;return;}}const rel=nxt.pathname+nxt.search+nxt.hash;const a=Array.from(document.querySelectorAll('a[href]')).find(function(el){{try{{const u=new URL(el.href,cur.href);return u.href===nxt.href;}}catch(_){{return false;}}}});if(a){{a.click();}}else if(cur.hostname.endsWith('youtube.com')){{document.dispatchEvent(new CustomEvent('yt-navigate',{{detail:{{endpoint:{{commandMetadata:{{webCommandMetadata:{{url:rel}}}}}}}}}}));}}setTimeout(function(){{try{{if(location.href!==nxt.href)location.assign(nxt.href);}}catch(_){{}}}},120);}}catch(_){{try{{location.assign({target_json});}}catch(__){{}}}}}})();"#
        );
        self.evaluate_script(&js);
        true
    }

    pub fn cache_hwnd(&self, hwnd: isize) {
        if hwnd != 0 && unsafe { IsWindow(hwnd as *mut core::ffi::c_void) != 0 } {
            self.cached_hwnd.set(hwnd);
        }
    }

    pub fn hwnd(&self) -> *mut core::ffi::c_void {
        let cached = self.cached_hwnd.get();
        if cached != 0 {
            let ptr = cached as *mut core::ffi::c_void;
            if unsafe { IsWindow(ptr) != 0 } {
                return ptr;
            }
            self.cached_hwnd.set(0);
        }
        if let Some(host) = self.browser.host() {
            let ptr = host.window_handle().0 as *mut core::ffi::c_void;
            if !ptr.is_null() && unsafe { IsWindow(ptr) != 0 } {
                self.cached_hwnd.set(ptr as isize);
                return ptr;
            }
        }
        core::ptr::null_mut()
    }

    /// Returns `true` only if the child HWND is still a live Win32 window and Chromium's
    /// main frame is valid (safe guard before reusing pooled/restored tabs).
    pub fn has_live_main_frame(&self) -> bool {
        if self.hwnd().is_null() {
            return false;
        }
        self.browser
            .main_frame()
            .is_some_and(|f| f.is_valid() != 0)
    }

    /// Forces Chromium's Alloy compositor surface to re-present after DWM uncloak/restore using
    /// strictly non-blocking invalidation flags.
    pub fn force_post_uncloak_present(&self) -> bool {
        const SW_SHOWNOACTIVATE: i32 = 4;
        const SWP_NOMOVE: u32 = 0x0002;
        const SWP_NOSIZE: u32 = 0x0001;
        const SWP_NOZORDER: u32 = 0x0004;
        const SWP_NOACTIVATE: u32 = 0x0010;
        const SWP_SHOWWINDOW: u32 = 0x0040;
        const SWP_FRAMECHANGED: u32 = 0x0020;
        const RDW_INVALIDATE: u32 = 0x0001;
        const RDW_ALLCHILDREN: u32 = 0x0080;
        const RDW_FRAME: u32 = 0x0400;
        let hwnd = self.hwnd();
        if hwnd.is_null() {
            return false;
        }
        if let Some(host) = self.browser.host() {
            host.notify_move_or_resize_started();
        }
        unsafe {
            let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            let _ = SetWindowPos(
                hwnd,
                core::ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOMOVE
                    | SWP_NOSIZE
                    | SWP_NOZORDER
                    | SWP_NOACTIVATE
                    | SWP_SHOWWINDOW
                    | SWP_FRAMECHANGED,
            );
            let _ = InvalidateRect(hwnd, core::ptr::null(), 0);
            let _ = RedrawWindow(
                hwnd,
                core::ptr::null(),
                core::ptr::null_mut(),
                RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_FRAME,
            );
        }
        true
    }

    /// Resizes and positions the child CEF HWND in physical pixels. Returns `true` only if the
    /// underlying Win32 HWND already existed (so callers do not poison layout caches on NULL HWND).
    pub fn set_bounds(&self, x: i32, y: i32, w: u32, h: u32) -> bool {
        const SWP_NOZORDER: u32 = 0x0004;
        const SWP_NOACTIVATE: u32 = 0x0010;
        let hwnd = self.hwnd();
        if hwnd.is_null() {
            return false;
        }
        unsafe {
            let _ = SetWindowPos(
                hwnd,
                core::ptr::null_mut(),
                x,
                y,
                w.clamp(1, i32::MAX as u32) as i32,
                h.clamp(1, i32::MAX as u32) as i32,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        true
    }

    /// Shows or hides the windowed child CEF HWND natively via Win32 `ShowWindow` (which signals
    /// Chromium's `HWNDMessageHandler` cleanly without calling OSR-only `CefBrowserHost::WasHidden`).
    pub fn set_visible(&self, visible: bool) -> bool {
        const SW_HIDE: i32 = 0;
        const SW_SHOWNOACTIVATE: i32 = 4;
        const RDW_INVALIDATE: u32 = 0x0001;
        const RDW_ALLCHILDREN: u32 = 0x0080;
        let hwnd = self.hwnd();
        if hwnd.is_null() {
            return false;
        }
        unsafe {
            let _ = ShowWindow(hwnd, if visible { SW_SHOWNOACTIVATE } else { SW_HIDE });
            if visible {
                // Non-blocking invalidate across both the Alloy host HWND and Chromium's inner
                // `Chrome_RenderWidgetHostHWND` child so the UI thread never stalls synchronously
                // waiting on GDI/Viz frame presentation.
                let _ = InvalidateRect(hwnd, core::ptr::null(), 0);
                let _ = RedrawWindow(
                    hwnd,
                    core::ptr::null(),
                    core::ptr::null_mut(),
                    RDW_INVALIDATE | RDW_ALLCHILDREN,
                );
            }
        }
        true
    }

    pub fn focus(&self) {
        if let Some(host) = self.browser.host() {
            host.set_focus(1);
        }
        let hwnd = self.hwnd();
        if !hwnd.is_null() {
            unsafe {
                if GetFocus() != hwnd {
                    let _ = SetFocus(hwnd);
                }
            }
        }
    }

    pub fn load_url(&self, url: &str) {
        self.restored_session_load.store(false, Ordering::Release);
        self.mark_local_file_nav(url);
        if let Some(frame) = self.browser.main_frame() {
            frame.load_url(Some(&CefString::from(url)));
        }
    }

    pub fn url(&self) -> Option<String> {
        let frame = self.browser.main_frame()?;
        let u = cef_str_userfree(frame.url());
        if u.is_empty() { None } else { Some(u) }
    }

    pub fn evaluate_script(&self, js: &str) {
        if let Some(frame) = self.browser.main_frame() {
            let code = CefString::from(js);
            let src = CefString::from("singularity://eval");
            frame.execute_java_script(Some(&code), Some(&src), 0);
        }
    }

    /// Injects user-approved `(username, password)` into the active login form of the
    /// verified main frame ONLY (never cross-origin iframes, never public HTTP).
    ///
    /// Re-verifies `is_safe_autofill_origin` against the live main-frame URL at injection time
    /// to eliminate navigation TOCTOU races. The secret script buffer is zeroized on drop.
    pub fn autofill_credentials_main_frame(
        &self,
        expected_origin: &str,
        username: &str,
        password: &str,
    ) -> bool {
        let Some(frame) = self.browser.main_frame() else {
            return false;
        };
        if frame.is_valid() == 0 || frame.is_main() == 0 {
            return false;
        }
        let live_url = cef_str_userfree(frame.url());
        let Some(live_origin) = crate::api_v3::is_safe_autofill_origin(&live_url, &live_url) else {
            return false;
        };
        if live_origin != expected_origin {
            return false;
        }
        let script =
            crate::api_v3::build_vault_autofill_script(&live_origin, username, password);
        let code = CefString::from(script.as_str());
        let src = CefString::from("singularity://vault/autofill");
        frame.execute_java_script(Some(&code), Some(&src), 0);
        true
    }

    fn refresh_local_file_nav_for_reload(&self) {
        if let Some(u) = self.url().or_else(|| {
            self.active_local_file_doc
                .lock()
                .ok()
                .and_then(|g| g.clone())
        }) {
            if starts_with_ignore_ascii_case(u.trim(), "file:///") {
                self.mark_local_file_nav(&u);
            }
        }
    }

    pub fn reload(&self) {
        self.restored_session_load.store(false, Ordering::Release);
        self.refresh_local_file_nav_for_reload();
        self.browser.reload();
    }

    pub fn can_go_back(&self) -> bool {
        self.browser.can_go_back() != 0
    }

    pub fn can_go_forward(&self) -> bool {
        self.browser.can_go_forward() != 0
    }

    pub fn go_back(&self) -> bool {
        if self.browser.can_go_back() != 0 {
            self.browser.go_back();
            true
        } else {
            false
        }
    }

    pub fn go_forward(&self) -> bool {
        if self.browser.can_go_forward() != 0 {
            self.browser.go_forward();
            true
        } else {
            false
        }
    }

    pub fn zoom_step(&self, delta: f64) -> i32 {
        if let Some(host) = self.browser.host() {
            let cur = host.zoom_level();
            let safe_cur = if cur.is_finite() { cur.clamp(-4.0, 5.0) } else { 0.0 };
            if !delta.is_finite() {
                return (1.2_f64.powf(safe_cur) * 100.0).round() as i32;
            }
            let mut next = (safe_cur + delta).clamp(-4.0, 5.0);
            if next.abs() < 0.05 {
                next = 0.0;
            }
            host.set_zoom_level(next);
            return (1.2_f64.powf(next) * 100.0).round() as i32;
        }
        100
    }

    pub fn zoom_reset(&self) -> i32 {
        if let Some(host) = self.browser.host() {
            host.set_zoom_level(0.0);
        }
        100
    }

    pub fn set_zoom_level(&self, zoom_level: f64) {
        if !zoom_level.is_finite() {
            return;
        }
        if let Some(host) = self.browser.host() {
            host.set_zoom_level(zoom_level.clamp(-8.0, 9.0));
        }
    }

    pub fn set_audio_muted(&self, mute: bool) {
        if let Some(host) = self.browser.host() {
            host.set_audio_muted(if mute { 1 } else { 0 });
        }
    }

    pub fn is_audio_muted(&self) -> bool {
        self.browser
            .host()
            .is_some_and(|host| host.is_audio_muted() != 0)
    }

    pub fn find(&self, search_text: &str, forward: bool, match_case: bool, find_next: bool) {
        if let Some(host) = self.browser.host() {
            host.find(
                Some(&CefString::from(search_text)),
                if forward { 1 } else { 0 },
                if match_case { 1 } else { 0 },
                if find_next { 1 } else { 0 },
            );
        }
    }

    pub fn stop_finding(&self, clear_selection: bool) {
        if let Some(host) = self.browser.host() {
            host.stop_finding(if clear_selection { 1 } else { 0 });
        }
    }

    pub fn print(&self) {
        if let Some(host) = self.browser.host() {
            host.print();
        }
    }

    pub fn print_to_pdf(&self, path: &Path) {
        self.print_to_pdf_with_callback(path, None);
    }

    pub fn print_to_pdf_with_callback(
        &self,
        path: &Path,
        on_finished: Option<Box<dyn FnOnce(String, bool) + Send>>,
    ) {
        if let Some(host) = self.browser.host() {
            let p = path.to_string_lossy();
            let settings = PdfPrintSettings::default();
            let mut cb = SingularityPdfPrintCallback::new(Arc::new(Mutex::new(on_finished)));
            host.print_to_pdf(
                Some(&CefString::from(p.as_ref())),
                Some(&settings),
                Some(&mut cb),
            );
        }
    }

    /// Requests the rendered main-frame HTML (`document.documentElement.outerHTML`) via a
    /// browser-initiated `sg_req_page_html_snapshot` process message so `window.__sg_page_html_snapshot`
    /// is never left permanently exposed or writable on arbitrary web pages.
    pub fn request_page_html_snapshot(&self, request_id: &str) {
        if request_id.is_empty() || request_id.len() > 64 {
            return;
        }
        if let Some(frame) = self.browser.main_frame() {
            if frame.is_valid() != 0 {
                if let Some(mut msg) = process_message_create(Some(&CefString::from(
                    PAGE_HTML_SNAPSHOT_REQUEST_MESSAGE_NAME,
                ))) {
                    if let Some(args) = msg.argument_list() {
                        let _ = args.set_string(0, Some(&CefString::from(request_id)));
                    }
                    frame.send_process_message(ProcessId::RENDERER, Some(&mut msg));
                }
            }
        }
    }

    /// Delivers a Chrome Web Store bridge JSON reply to a `chromewebstore.google.com` main frame.
    pub fn send_cws_reply(&self, json_payload: &str) {
        if json_payload.is_empty() || json_payload.len() > 262_144 {
            return;
        }
        if let Some(frame) = self.browser.main_frame() {
            if frame.is_valid() != 0 {
                if let Some(mut msg) =
                    process_message_create(Some(&CefString::from(CWS_REPLY_MESSAGE_NAME)))
                {
                    if let Some(args) = msg.argument_list() {
                        let _ = args.set_string(0, Some(&CefString::from(json_payload)));
                    }
                    frame.send_process_message(ProcessId::RENDERER, Some(&mut msg));
                }
            }
        }
    }

    /// Delivers a real-time WASAPI loopback PCM chunk JSON payload to a `chrome-extension://` main frame.
    pub fn send_tab_capture_pcm(&self, json_payload: &str) {
        if json_payload.is_empty() || json_payload.len() > 524_288 {
            return;
        }
        if let Some(frame) = self.browser.main_frame() {
            if frame.is_valid() != 0 {
                if let Some(mut msg) =
                    process_message_create(Some(&CefString::from(TAB_CAPTURE_PCM_MESSAGE_NAME)))
                {
                    if let Some(args) = msg.argument_list() {
                        let _ = args.set_string(0, Some(&CefString::from(json_payload)));
                    }
                    frame.send_process_message(ProcessId::RENDERER, Some(&mut msg));
                }
            }
        }
    }

    pub fn show_dev_tools(
        &self,
        parent_hwnd_isize: Option<isize>,
        rect: Option<(i32, i32, u32, u32)>,
        inspect_at: Option<(i32, i32)>,
    ) {
        if let Some(host) = self.browser.host() {
            let window_info = match (parent_hwnd_isize, rect) {
                (Some(hwnd), Some((x, y, w, h))) if hwnd != 0 => {
                    let parent_handle = sys::HWND(hwnd as *mut sys::HWND__);
                    let r = Rect {
                        x,
                        y,
                        width: w.clamp(1, i32::MAX as u32) as i32,
                        height: h.clamp(1, i32::MAX as u32) as i32,
                    };
                    WindowInfo {
                        runtime_style: RuntimeStyle::ALLOY,
                        ..Default::default()
                    }
                    .set_as_child(parent_handle, &r)
                }
                _ => WindowInfo {
                    runtime_style: RuntimeStyle::DEFAULT,
                    window_name: CefString::from("Singularity DevTools"),
                    ..Default::default()
                },
            };
            let settings = BrowserSettings {
                background_color: CEF_UI_BACKGROUND_COLOR,
                ..Default::default()
            };
            let pt = inspect_at
                .map(|(x, y)| Point { x, y })
                .unwrap_or_default();
            let mut dt_client = SingularityDevToolsClient::new();
            host.show_dev_tools(
                Some(&window_info),
                Some(&mut dt_client),
                Some(&settings),
                Some(&pt),
            );
        }
    }

    pub fn close_dev_tools(&self) {
        if let Some(host) = self.browser.host() {
            host.close_dev_tools();
        }
    }

    pub fn has_dev_tools(&self) -> bool {
        self.browser
            .host()
            .is_some_and(|host| host.has_dev_tools() != 0)
    }

    pub fn send_dev_tools_message(&self, message: &[u8]) -> bool {
        self.browser
            .host()
            .is_some_and(|host| host.send_dev_tools_message(Some(message)) != 0)
    }

    pub fn set_web_lifecycle_state_direct(&self, active: bool) -> bool {
        static NEXT_DIRECT_LIFECYCLE_MSG_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_DIRECT_LIFECYCLE_MSG_ID.fetch_add(1, Ordering::Relaxed);
        let state = if active { "active" } else { "frozen" };
        let payload = format!(
            r#"{{"id":{id},"method":"Page.setWebLifecycleState","params":{{"state":"{state}"}}}}"#
        );
        self.send_dev_tools_message(payload.as_bytes())
    }

    pub fn view_source(&self) {
        if let Some(frame) = self.browser.main_frame() {
            frame.view_source();
        }
    }

    pub fn exec_edit_command(&self, cmd: &str) {
        if let Some(frame) = self
            .browser
            .focused_frame()
            .or_else(|| self.browser.main_frame())
        {
            match cmd {
                "cut" => frame.cut(),
                "copy" => frame.copy(),
                "paste" => frame.paste(),
                "select_all" => frame.select_all(),
                _ => {}
            }
        }
    }

    pub fn start_download(&self, url: &str) {
        self.restored_session_load.store(false, Ordering::Release);
        self.last_user_gesture_ms
            .store(monotonic_millis(), Ordering::Release);
        if let Some(host) = self.browser.host() {
            host.start_download(Some(&CefString::from(url)));
        }
    }

    pub fn stop_load(&self) {
        self.browser.stop_load();
    }

    pub fn reload_ignore_cache(&self) {
        self.restored_session_load.store(false, Ordering::Release);
        self.refresh_local_file_nav_for_reload();
        self.browser.reload_ignore_cache();
    }

    pub fn request_context(&self) -> Option<RequestContext> {
        self.browser.host()?.request_context()
    }

    pub fn close_force(&self) {
        if self.close_requested.swap(true, Ordering::AcqRel) {
            return;
        }
        const SW_HIDE: i32 = 0;
        let hwnd = self.hwnd();
        if !hwnd.is_null() {
            unsafe {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
        }
        if let Some(host) = self.browser.host() {
            host.close_browser(1);
        }
    }
}

impl Drop for CefBrowserHandle {
    fn drop(&mut self) {
        self.close_force();
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_cef_child_browser_inner(
    parent_hwnd_isize: isize,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    url: &str,
    is_ui: bool,
    is_ext_popup: bool,
    ext_auto_resize: bool,
    active_tab: Option<ActiveTabMeta>,
    tab_id: u64,
    bind_port: u16,
    init_script: Option<&str>,
    resume_script: Option<&str>,
    restored_session: bool,
    mut request_context: Option<RequestContext>,
    sink: CefEventSink,
    shared_shell: Arc<Mutex<SingularityBrowserShell>>,
    download_resolver: CefDownloadResolver,
) -> Result<CefBrowserHandle, String> {
    let parent_handle = sys::HWND(parent_hwnd_isize as *mut sys::HWND__);
    let rect = Rect {
        x,
        y,
        width: width.clamp(1, i32::MAX as u32) as i32,
        height: height.clamp(1, i32::MAX as u32) as i32,
    };
    let mut window_info = WindowInfo {
        runtime_style: RuntimeStyle::ALLOY,
        ..Default::default()
    }
    .set_as_child(parent_handle, &rect);
    // Always clip sibling child HWNDs so hot MRU web tabs stacked behind the active tab
    // never bleed through or overdraw each other during instant Z-order tab switches.
    window_info.style |= 0x0400_0000u32; // WS_CLIPSIBLINGS
    if !is_ui && !is_ext_popup {
        // Start hidden so layout cache reveals it smoothly once bounds match (zero flicker!)
        window_info.style &= !0x1000_0000u32; // Clear WS_VISIBLE
    }

    let settings = BrowserSettings {
        background_color: cef_browser_background_color(is_ui),
        ..Default::default()
    };

    let (kill_switch, roaming_root, is_private) = {
        let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
        (
            Arc::clone(shell.core.mullvad_vpn.kill_switch()),
            Arc::new(shell.roaming.root_dir().to_path_buf()),
            shell.private_browsing_active,
        )
    };

    let browser_initiated_local_file = Arc::new(Mutex::new(
        if !is_ui && !is_ext_popup && starts_with_ignore_ascii_case(url.trim(), "file:///") {
            normalize_local_file_nav_match_key(url).map(|key| (std::time::Instant::now(), key))
        } else {
            None
        },
    ));
    let active_local_file_doc = Arc::new(Mutex::new(
        if !is_ui
            && !is_ext_popup
            && starts_with_ignore_ascii_case(url.trim(), "file:///")
            && crate::default_browser::is_authorized_local_file_document_url(url.trim())
        {
            Some(url.trim().to_string())
        } else {
            None
        },
    ));
    let restored_session_load = Arc::new(AtomicBool::new(
        !is_ui && !is_ext_popup && restored_session,
    ));
    let has_finished_document_load = Arc::new(AtomicBool::new(false));
    let last_user_gesture_ms = Arc::new(AtomicU64::new(0));

    let cfg = Arc::new(ClientConfig {
        is_ui,
        is_ext_popup,
        ext_auto_resize,
        is_standalone_popup: false,
        is_private,
        tab_id: Arc::new(AtomicU64::new(tab_id)),
        bind_port,
        sink,
        shared_shell,
        roaming_root,
        kill_switch,
        download_resolver,
        downloads: shared_tracked_downloads(),
        tab_adblocked_count: Arc::new(AtomicU64::new(0)),
        last_user_gesture_ms: Arc::clone(&last_user_gesture_ms),
        restored_session_load: Arc::clone(&restored_session_load),
        has_finished_document_load,
        cf_challenge_active: Arc::new(AtomicBool::new(false)),
        spawned_at_ms: Arc::new(AtomicU64::new(monotonic_millis())),
        no_gesture_urls: Arc::new(Mutex::new(HashMap::new())),
        last_drag_files: Arc::new(Mutex::new(None)),
        last_drag_data_image: Arc::new(Mutex::new(None)),
        browser_initiated_local_file: Arc::clone(&browser_initiated_local_file),
        active_local_file_doc: Arc::clone(&active_local_file_doc),
    });
    let mut client = SingularityCefClient::new(Arc::clone(&cfg));

    let mut extra = dictionary_value_create();
    if let Some(ref mut dict) = extra {
        let _ = dict.set_bool(Some(&CefString::from("is_ui")), if is_ui { 1 } else { 0 });
        let _ = dict.set_bool(
            Some(&CefString::from("sg_ext_popup")),
            if is_ext_popup { 1 } else { 0 },
        );
        if is_ui && !is_ext_popup {
            let _ = dict.set_int(Some(&CefString::from("ui_port")), bind_port as i32);
        }
        if let Some(ref meta) = active_tab {
            let tab_id_str = meta.tab_id.to_string();
            let _ = dict.set_string(
                Some(&CefString::from("sg_active_tab_id")),
                Some(&CefString::from(tab_id_str.as_str())),
            );
            let _ = dict.set_string(
                Some(&CefString::from("sg_active_tab_url")),
                Some(&CefString::from(meta.url.as_str())),
            );
            let _ = dict.set_string(
                Some(&CefString::from("sg_active_tab_title")),
                Some(&CefString::from(meta.title.as_str())),
            );
            let _ = dict.set_bool(
                Some(&CefString::from("sg_active_tab_audible")),
                if meta.audible { 1 } else { 0 },
            );
            if !meta.all_tabs.is_empty() {
                if let Ok(all_json) = serde_json::to_string(&meta.all_tabs) {
                    let _ = dict.set_string(
                        Some(&CefString::from("sg_all_tabs_json")),
                        Some(&CefString::from(all_json.as_str())),
                    );
                }
            }
        }
        if let Some(script) = init_script {
            let _ = dict.set_string(
                Some(&CefString::from("init_script")),
                Some(&CefString::from(script)),
            );
        }
        if let Some(script) = resume_script {
            let _ = dict.set_string(
                Some(&CefString::from("resume_script")),
                Some(&CefString::from(script)),
            );
        }
    }

    let browser = browser_host_create_browser_sync(
        Some(&window_info),
        Some(&mut client),
        Some(&CefString::from(url)),
        Some(&settings),
        extra.as_mut(),
        request_context.as_mut(),
    )
    .ok_or_else(|| {
        format!(
            "CEF browser_host_create_browser_sync returned None (is_ui={}, is_ext_popup={}, parent=0x{:x}, rect={}x{}, has_ctx={})",
            is_ui,
            is_ext_popup,
            parent_hwnd_isize,
            rect.width,
            rect.height,
            request_context.is_some()
        )
    })?;

    // Do NOT call `host.set_auto_resize_enabled(1, 240x180, 800x680)` here: Blink emits an
    // immediate 240x180 resize on empty SPA shells before React mounts (crushing Proton Pass).
    // Instead `build_extension_popup_shim_js` observes mounted content and sends exact
    // `{ width, height, dpr }` via `sg_ext_resize`.
    let _ = ext_auto_resize;

    let handle = CefBrowserHandle {
        browser,
        cfg,
        cached_hwnd: Cell::new(0),
        close_requested: AtomicBool::new(false),
        browser_initiated_local_file,
        active_local_file_doc,
        restored_session_load,
        last_user_gesture_ms,
    };
    if !is_ui && !is_ext_popup {
        handle.set_visible(false);
    }
    Ok(handle)
}

/// Spawns a hidden, pre-warmed `about:blank` spare Chromium child browser (`tab_id = 0`,
/// `WS_CLIPSIBLINGS`, `!WS_VISIBLE`) tracked in `ALL_OPEN_CEF_BROWSERS` for clean shutdown.
#[allow(clippy::too_many_arguments)]
pub fn spawn_spare_cef_child_browser(
    parent_hwnd: *mut core::ffi::c_void,
    is_private: bool,
    req_ctx: Option<&RequestContext>,
    shared_shell: Arc<Mutex<SingularityBrowserShell>>,
    download_resolver: CefDownloadResolver,
    sink: CefEventSink,
) -> Result<CefBrowserHandle, String> {
    let ctx_owned = req_ctx.cloned().or_else(|| {
        if is_private {
            create_incognito_request_context()
        } else {
            None
        }
    });
    let handle = spawn_cef_child_browser_inner(
        parent_hwnd as isize,
        0,
        0,
        1,
        1,
        "about:blank",
        false,
        false,
        false,
        None,
        0,
        0,
        None,
        None,
        false,
        ctx_owned,
        sink,
        shared_shell,
        download_resolver,
    )?;
    if is_private && !handle.cfg.is_private {
        // Explicit caller flag wins for spare private browser context
        handle.set_visible(false);
    }
    Ok(handle)
}

/// Spawns a pure Chromium (`RuntimeStyle::ALLOY`) child browser embedded inside `parent_hwnd`.
#[allow(clippy::too_many_arguments)]
pub fn spawn_cef_child_browser(
    parent_hwnd_isize: isize,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    url: &str,
    is_ui: bool,
    is_ext_popup: bool,
    tab_id: u64,
    bind_port: u16,
    init_script: Option<&str>,
    resume_script: Option<&str>,
    request_context: Option<RequestContext>,
    sink: CefEventSink,
    shared_shell: Arc<Mutex<SingularityBrowserShell>>,
    download_resolver: CefDownloadResolver,
) -> Result<CefBrowserHandle, String> {
    spawn_cef_child_browser_inner(
        parent_hwnd_isize,
        x,
        y,
        width,
        height,
        url,
        is_ui,
        is_ext_popup,
        false,
        None,
        tab_id,
        bind_port,
        init_script,
        resume_script,
        false,
        request_context,
        sink,
        shared_shell,
        download_resolver,
    )
}

/// Spawns a pure Chromium child content tab with explicit `restored_session` awareness so
/// unprompted startup downloads from session-restored tabs are blocked before streaming bytes.
#[allow(clippy::too_many_arguments)]
pub fn spawn_cef_child_browser_with_restore(
    parent_hwnd_isize: isize,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    url: &str,
    is_ui: bool,
    is_ext_popup: bool,
    tab_id: u64,
    bind_port: u16,
    init_script: Option<&str>,
    resume_script: Option<&str>,
    restored_session: bool,
    request_context: Option<RequestContext>,
    sink: CefEventSink,
    shared_shell: Arc<Mutex<SingularityBrowserShell>>,
    download_resolver: CefDownloadResolver,
) -> Result<CefBrowserHandle, String> {
    spawn_cef_child_browser_inner(
        parent_hwnd_isize,
        x,
        y,
        width,
        height,
        url,
        is_ui,
        is_ext_popup,
        false,
        None,
        tab_id,
        bind_port,
        init_script,
        resume_script,
        restored_session,
        request_context,
        sink,
        shared_shell,
        download_resolver,
    )
}

/// Spawns a Chrome Extension popup (or options page) browser with active-tab metadata injected into
/// `extra_info` (`sg_ext_popup`, `sg_active_tab_id`, `sg_active_tab_url`, `sg_active_tab_title`)
/// and optional Chromium auto-resize (`240x120`..`800x680`) for non-options popups.
#[allow(clippy::too_many_arguments)]
pub fn create_cef_extension_popup_browser(
    parent_hwnd_isize: isize,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    url: &str,
    bind_port: u16,
    active_tab: Option<ActiveTabMeta>,
    enable_auto_resize: bool,
    request_context: Option<RequestContext>,
    sink: CefEventSink,
    shared_shell: Arc<Mutex<SingularityBrowserShell>>,
    download_resolver: CefDownloadResolver,
) -> Result<CefBrowserHandle, String> {
    spawn_cef_child_browser_inner(
        parent_hwnd_isize,
        x,
        y,
        width,
        height,
        url,
        false,
        true,
        enable_auto_resize,
        active_tab,
        0,
        bind_port,
        None,
        None,
        false,
        request_context,
        sink,
        shared_shell,
        download_resolver,
    )
}

type CookieHygieneDoneCallback = Arc<dyn Fn(usize, usize, usize, usize) + Send + Sync>;

struct CookieHygieneFinalize {
    shared_shell: Arc<Mutex<SingularityBrowserShell>>,
    save_tokens: bool,
    visited_count: AtomicUsize,
    captured: Mutex<Vec<EncryptedAuthTokenRecord>>,
    stats: Mutex<(usize, usize, usize)>,
    on_done: Option<CookieHygieneDoneCallback>,
}

impl Drop for CookieHygieneFinalize {
    fn drop(&mut self) {
        let visited_any = self.visited_count.load(Ordering::Acquire) > 0;
        let batch = self
            .captured
            .lock()
            .ok()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        let (tr, ad, mal) = self.stats.lock().map(|g| *g).unwrap_or((0, 0, 0));
        let save_tokens = self.save_tokens && (visited_any || !batch.is_empty());
        let on_done = self.on_done.take();
        if let Some(mgr) = cookie_manager_get_global_manager(None) {
            let _ = mgr.flush_store(None);
        }
        if !save_tokens {
            if let Some(cb) = on_done {
                cb(tr, ad, mal, 0);
            }
            return;
        }
        // Never hold `shared_shell.lock()` or perform disk/encryption I/O on Chromium's network IO thread.
        let shared_shell = Arc::clone(&self.shared_shell);
        let on_done_bg = on_done.clone();
        if std::thread::Builder::new()
            .name("sg-cookie-hygiene-save".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let synced = if let Ok(mut shell) = shared_shell.lock() {
                    if shell.private_browsing_active {
                        0
                    } else {
                        shell
                            .roaming
                            .reconcile_cookie_tokens_snapshot(batch, visited_any)
                            .unwrap_or(0)
                    }
                } else {
                    0
                };
                if let Some(cb) = on_done_bg {
                    cb(tr, ad, mal, synced);
                }
            })
            .is_err()
        {
            if let Some(cb) = on_done {
                cb(tr, ad, mal, 0);
            }
        }
    }
}

wrap_cookie_visitor! {
    struct SingularityCookieHygieneVisitor {
        purge_trackers: bool,
        ext_domains: Arc<HashSet<String>>,
        fin: Arc<CookieHygieneFinalize>,
    }

    impl CookieVisitor {
        fn visit(
            &self,
            cookie: Option<&Cookie>,
            _count: ::std::os::raw::c_int,
            _total: ::std::os::raw::c_int,
            delete_cookie: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            if let Some(c) = cookie {
                self.fin.visited_count.fetch_add(1, Ordering::Relaxed);
                let domain = c.domain.to_string();
                let name = c.name.to_string();
                let value = c.value.to_string();
                let path = c.path.to_string();

                let mut deleted = false;
                let is_ext_scheme = starts_with_ignore_ascii_case(domain.trim(), "chrome-extension");
                let is_google_accounts = is_google_accounts_domain(&domain);
                let is_loopback_session =
                    is_singularity_loopback_session_cookie_cef(&domain, &name);
                if self.purge_trackers
                    && !is_ext_scheme
                    && !is_google_accounts
                    && !is_loopback_session
                {
                    let mut threat = classify_tracker_or_malicious_cookie(&domain, &name, &value);
                    let is_ext_host = !domain.is_empty()
                        && host_matches_ext_domain_set(&domain, &self.ext_domains);
                    if is_ext_host && threat != Some(CookieThreatKind::Malicious) {
                        threat = None;
                    }
                    if threat.is_none()
                        && !is_ext_host
                        && !domain.is_empty()
                        && !is_protected_session_or_functional_cookie(&domain, &name)
                    {
                        let clean_dom = domain.trim_start_matches('.');
                        let probe_url = format!("https://{}/", clean_dom);
                        if matches!(
                            crate::adblock_cache::evaluate_request(
                                &self.fin.shared_shell,
                                &probe_url,
                                clean_dom,
                                clean_dom,
                                NetworkResourceType::Image,
                            ),
                            FilterDecision::BlockedByDomainRule(_)
                        ) {
                            threat = Some(CookieThreatKind::Tracker);
                        }
                    }
                    if let Some(kind) = threat {
                        if let Some(del) = delete_cookie {
                            *del = 1;
                            deleted = true;
                            if let Ok(mut st) = self.fin.stats.lock() {
                                match kind {
                                    CookieThreatKind::Tracker => st.0 = st.0.saturating_add(1),
                                    CookieThreatKind::Advertising => st.1 = st.1.saturating_add(1),
                                    CookieThreatKind::Malicious => st.2 = st.2.saturating_add(1),
                                }
                            }
                        }
                    }
                }

                if !deleted
                    && self.fin.save_tokens
                    && !value.is_empty()
                    && !domain.is_empty()
                    && !is_transient_google_login_cookie(&domain, &name)
                {
                    if let Some(provider) = classify_auth_cookie(&domain, &name) {
                        let now_unix_u64 = unix_now();
                        let now_unix = now_unix_u64 as i64;
                        let (is_expired, exp_unix) = if c.has_expires != 0 {
                            if c.expires.val > WINDOWS_TO_UNIX_EPOCH_US {
                                let unix_sec =
                                    (c.expires.val - WINDOWS_TO_UNIX_EPOCH_US) / 1_000_000;
                                (unix_sec <= now_unix, Some(unix_sec))
                            } else {
                                (true, None)
                            }
                        } else {
                            (false, None)
                        };
                        if !is_expired {
                            let is_host_prefix = starts_with_ignore_ascii_case(&name, "__host-");
                            let host_only = is_host_prefix || !domain.starts_with('.');
                            let effective_path = if is_host_prefix || path.is_empty() {
                                "/".to_string()
                            } else {
                                path
                            };
                            let same_site = if c.same_site == CookieSameSite::STRICT_MODE {
                                Some("strict".to_string())
                            } else if c.same_site == CookieSameSite::LAX_MODE {
                                Some("lax".to_string())
                            } else if c.same_site == CookieSameSite::NO_RESTRICTION {
                                Some("none".to_string())
                            } else {
                                Some("unspecified".to_string())
                            };
                            let id = if effective_path == "/" {
                                format!("{}::{}::{}", provider, domain, name)
                            } else {
                                format!("{}::{}::{}::{}", provider, domain, effective_path, name)
                            };
                            if let Ok(mut cap) = self.fin.captured.lock() {
                                cap.push(EncryptedAuthTokenRecord {
                                    id,
                                    provider: provider.to_string(),
                                    domain,
                                    path: effective_path,
                                    token_name: name,
                                    secret_value: value,
                                    http_only: c.httponly != 0,
                                    secure: c.secure != 0 || is_host_prefix,
                                    same_site,
                                    host_only,
                                    expires_unix: exp_unix,
                                    updated_unix: now_unix_u64,
                                    kind: "cookie_session".to_string(),
                                });
                            }
                        }
                    }
                }
            }
            1
        }
    }
}

wrap_set_cookie_callback! {
    struct SingularitySetCookieCounter {
        remaining: Arc<AtomicUsize>,
        succeeded: Arc<AtomicUsize>,
    }

    impl SetCookieCallback {
        fn on_complete(&self, success: ::std::os::raw::c_int) {
            if success != 0 {
                self.succeeded.fetch_add(1, Ordering::AcqRel);
            }
            self.remaining.fetch_sub(1, Ordering::AcqRel);
            notify_cookie_op_signal();
        }
    }
}

type CookieOpSignal = Arc<(Mutex<u64>, Condvar)>;

static GLOBAL_COOKIE_OP_SIGNAL: OnceLock<CookieOpSignal> = OnceLock::new();

#[inline]
fn cookie_op_signal() -> &'static CookieOpSignal {
    GLOBAL_COOKIE_OP_SIGNAL.get_or_init(|| Arc::new((Mutex::new(0), Condvar::new())))
}

#[inline]
fn notify_cookie_op_signal() {
    let sig = cookie_op_signal();
    if let Ok(mut seq) = sig.0.lock() {
        *seq = seq.wrapping_add(1);
        sig.1.notify_all();
    }
}

fn wait_cookie_op_signal_step(
    start: std::time::Instant,
    timeout: std::time::Duration,
    seen_seq: &mut u64,
) {
    let sig = cookie_op_signal();
    let remaining = timeout.saturating_sub(start.elapsed());
    let wait_dur = remaining.min(std::time::Duration::from_millis(2));
    if let Ok(guard) = sig.0.lock() {
        if *guard == *seen_seq {
            let (ng, _) = sig
                .1
                .wait_timeout(guard, wait_dur)
                .unwrap_or_else(|e| e.into_inner());
            *seen_seq = *ng;
        } else {
            *seen_seq = *guard;
        }
    }
}

fn wait_condvar_flag_with_pump(
    start: std::time::Instant,
    timeout: std::time::Duration,
    mut is_done: impl FnMut() -> bool,
) {
    let sig = cookie_op_signal();
    let mut seen_seq = sig.0.lock().map(|g| *g).unwrap_or(0);
    loop {
        pump_cef_message_loop();
        if is_done() || start.elapsed() >= timeout {
            return;
        }
        wait_cookie_op_signal_step(start, timeout, &mut seen_seq);
    }
}

wrap_completion_callback! {
    struct SingularityCompletionFlag {
        done: Arc<AtomicBool>,
    }

    impl CompletionCallback {
        fn on_complete(&self) {
            self.done.store(true, Ordering::Release);
            notify_cookie_op_signal();
        }
    }
}

/// Resolves exact CEF `CookieSameSite` for cookie hydration, preserving `UNSPECIFIED` (instead of
/// silently coercing to `LAX_MODE`) and mapping both `__Secure-3P*` and `__Host-3P*` cookies to
/// `NO_RESTRICTION` when `secure_flag` is set.
pub(crate) fn resolve_cef_cookie_same_site(
    lower_name: &str,
    same_site: Option<&str>,
    secure_flag: bool,
) -> CookieSameSite {
    let is_3p_cookie =
        lower_name.starts_with("__secure-3p") || lower_name.starts_with("__host-3p");
    match same_site.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("strict") => CookieSameSite::STRICT_MODE,
        Some("lax") => CookieSameSite::LAX_MODE,
        Some("none") | Some("no_restriction") => {
            if secure_flag {
                CookieSameSite::NO_RESTRICTION
            } else {
                CookieSameSite::UNSPECIFIED
            }
        }
        Some("unspecified") | None => {
            if is_3p_cookie && secure_flag {
                CookieSameSite::NO_RESTRICTION
            } else {
                CookieSameSite::UNSPECIFIED
            }
        }
        _ => {
            if is_3p_cookie && secure_flag {
                CookieSameSite::NO_RESTRICTION
            } else {
                CookieSameSite::UNSPECIFIED
            }
        }
    }
}

fn is_persistent_google_accounts_host_only_cookie(raw_dom_lower: &str, lower_name: &str) -> bool {
    raw_dom_lower == "accounts.google.com"
        && matches!(
            lower_name,
            "lsid" | "__host-1plsid" | "__host-3plsid" | "account_chooser"
        )
}

/// Decides whether a persisted `tokens.enc` cookie record should be hydrated into Chromium's
/// native SQLite cookie store.
/// - Never hydrates expired cookies or transient/rotating Google login cookies (`__Host-GAPS`,
///   `GAPS`, `OTZ`, `SMSV`, `NID`, `AEC`, `SOCS`, `__Secure-1PSIDTS`, `__Secure-3PSIDCC`, etc.).
/// - Properly allows restoring persistent host-only `accounts.google.com` cookies (`lsid`,
///   `__host-1plsid`, `__host-3plsid`, `account_chooser` — NEVER `.accounts.google.com`) with
///   `path == "/"` strictly when absent from Chromium's cookie store.
/// - Never overwrites or resurrects cookies into a Chromium SQLite store that already contains
///   live cookies for that domain or auth provider (hydration is strictly for missing/migrated
///   stores so rotated or logged-out cookies can never cause `CookieMismatch`).
/// - Preserves exact `(raw_domain, name, path, host_only)` uniqueness.
pub(crate) fn should_hydrate_cookie_record(
    rec: &EncryptedAuthTokenRecord,
    now_unix: i64,
    existing_exact: &HashSet<(String, String, String, bool)>,
    existing_domains: &HashSet<String>,
    existing_providers: &HashSet<&'static str>,
) -> bool {
    if rec.kind != "cookie_session" || rec.domain.is_empty() || rec.token_name.is_empty() {
        return false;
    }
    if let Some(exp) = rec.expires_unix {
        if exp <= now_unix {
            return false;
        }
    }
    if is_transient_google_login_cookie(&rec.domain, &rec.token_name) {
        return false;
    }
    let lower_name = rec.token_name.to_ascii_lowercase();
    let is_host_prefix = lower_name.starts_with("__host-");
    let raw_dom_lower = rec.domain.trim().to_ascii_lowercase();
    let clean_dom = raw_dom_lower.trim_start_matches('.').to_string();
    if clean_dom.is_empty() {
        return false;
    }
    let is_accounts_host_only =
        is_persistent_google_accounts_host_only_cookie(&raw_dom_lower, &lower_name);
    let is_host_only =
        is_host_prefix || is_accounts_host_only || rec.host_only || !raw_dom_lower.starts_with('.');
    let effective_path = if is_host_prefix || is_accounts_host_only || rec.path.is_empty() {
        "/".to_string()
    } else {
        rec.path.clone()
    };

    if is_accounts_host_only {
        // Reject mis-scoped paths or any leading-dot `.accounts.google.com` variant.
        if (!rec.path.is_empty() && rec.path.trim() != "/") || raw_dom_lower != "accounts.google.com"
        {
            return false;
        }
        if existing_exact.contains(&(raw_dom_lower, lower_name, effective_path, true)) {
            return false;
        }
        if existing_domains.contains("accounts.google.com") {
            return false;
        }
        return true;
    }

    if existing_exact.contains(&(raw_dom_lower, lower_name, effective_path, is_host_only)) {
        return false;
    }
    if existing_domains.contains(&clean_dom) {
        return false;
    }
    if let Some(provider) = classify_auth_cookie(&rec.domain, &rec.token_name) {
        if existing_providers.contains(provider) {
            return false;
        }
    }
    true
}

#[derive(Default)]
struct HydrateSeenSets {
    exact: HashSet<(String, String, String, bool)>,
    domains: HashSet<String>,
    providers: HashSet<&'static str>,
}

struct HydrateFinalize {
    shared_shell: Arc<Mutex<SingularityBrowserShell>>,
    seen: Mutex<HydrateSeenSets>,
    manager: CookieManager,
    visit_done: Arc<AtomicBool>,
    aborted: Arc<AtomicBool>,
    pending_sets: Arc<AtomicUsize>,
    hydrated_count: Arc<AtomicUsize>,
}

impl Drop for HydrateFinalize {
    fn drop(&mut self) {
        if self.aborted.load(Ordering::Acquire) {
            self.visit_done.store(true, Ordering::Release);
            notify_cookie_op_signal();
            return;
        }
        let sessions = self
            .shared_shell
            .lock()
            .ok()
            .filter(|s| !s.private_browsing_active)
            .map(|s| s.roaming.tokens.sessions.clone())
            .unwrap_or_default();
        let seen = self
            .seen
            .lock()
            .ok()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        let now_unix = unix_now() as i64;
        for rec in sessions {
            if !should_hydrate_cookie_record(
                &rec,
                now_unix,
                &seen.exact,
                &seen.domains,
                &seen.providers,
            ) {
                continue;
            }
            let lower_name = rec.token_name.to_ascii_lowercase();
            let is_host_prefix = lower_name.starts_with("__host-");
            let raw_dom_lower = rec.domain.trim().to_ascii_lowercase();
            let clean_dom = raw_dom_lower.trim_start_matches('.').to_string();
            let is_accounts_host_only =
                is_persistent_google_accounts_host_only_cookie(&raw_dom_lower, &lower_name);
            let effective_path = if is_host_prefix || is_accounts_host_only || rec.path.is_empty() {
                "/"
            } else {
                rec.path.as_str()
            };
            let cookie_url = format!(
                "https://{}{}",
                clean_dom,
                if effective_path.starts_with('/') {
                    effective_path
                } else {
                    "/"
                }
            );
            let is_host_only = is_host_prefix
                || is_accounts_host_only
                || rec.host_only
                || !raw_dom_lower.starts_with('.');
            let is_3p_cookie =
                lower_name.starts_with("__secure-3p") || lower_name.starts_with("__host-3p");
            let secure_flag = if is_host_prefix
                || is_accounts_host_only
                || rec.secure
                || lower_name.starts_with("__secure-")
                || is_3p_cookie
            {
                1
            } else {
                0
            };
            let same_site =
                resolve_cef_cookie_same_site(&lower_name, rec.same_site.as_deref(), secure_flag != 0);
            let mut cef_cookie = Cookie {
                name: CefString::from(rec.token_name.as_str()),
                value: CefString::from(rec.secret_value.as_str()),
                domain: if is_host_only {
                    // Empty domain creates a host-only cookie (required by RFC 6265bis for `__Host-*`
                    // and Google `accounts.google.com` persistent auth cookies — NEVER `.accounts.google.com`).
                    CefString::default()
                } else {
                    CefString::from(rec.domain.as_str())
                },
                path: CefString::from(effective_path),
                secure: secure_flag,
                httponly: if rec.http_only { 1 } else { 0 },
                same_site,
                ..Default::default()
            };
            if let Some(exp) = rec.expires_unix {
                if let Some(us) = exp
                    .checked_mul(1_000_000)
                    .and_then(|v| v.checked_add(WINDOWS_TO_UNIX_EPOCH_US))
                {
                    cef_cookie.has_expires = 1;
                    cef_cookie.expires = Basetime { val: us };
                }
            }
            self.pending_sets.fetch_add(1, Ordering::AcqRel);
            let mut cb = SingularitySetCookieCounter::new(
                Arc::clone(&self.pending_sets),
                Arc::clone(&self.hydrated_count),
            );
            let queued = self.manager.set_cookie(
                Some(&CefString::from(cookie_url.as_str())),
                Some(&cef_cookie),
                Some(&mut cb),
            );
            if queued == 0 {
                self.pending_sets.fetch_sub(1, Ordering::AcqRel);
            }
        }
        let _ = self.manager.flush_store(None);
        self.visit_done.store(true, Ordering::Release);
        notify_cookie_op_signal();
    }
}

wrap_cookie_visitor! {
    struct SingularityHydrateCollector {
        fin: Arc<HydrateFinalize>,
    }

    impl CookieVisitor {
        fn visit(
            &self,
            cookie: Option<&Cookie>,
            _count: ::std::os::raw::c_int,
            _total: ::std::os::raw::c_int,
            _delete_cookie: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            if let Some(c) = cookie {
                let raw_dom = c.domain.to_string();
                let raw_dom_lower = raw_dom.trim().to_ascii_lowercase();
                let clean_dom = raw_dom_lower.trim_start_matches('.').to_string();
                let raw_name = c.name.to_string();
                let name_lower = raw_name.to_ascii_lowercase();
                let raw_path = c.path.to_string();
                let effective_path = if raw_path.is_empty() {
                    "/".to_string()
                } else {
                    raw_path
                };
                let host_only =
                    name_lower.starts_with("__host-") || !raw_dom_lower.starts_with('.');
                let provider = classify_auth_cookie(&raw_dom, &raw_name);
                if let Ok(mut seen) = self.fin.seen.lock() {
                    seen.exact
                        .insert((raw_dom_lower, name_lower, effective_path, host_only));
                    if !clean_dom.is_empty() {
                        seen.domains.insert(clean_dom);
                    }
                    if let Some(p) = provider {
                        seen.providers.insert(p);
                    }
                }
            }
            1
        }
    }
}

wrap_delete_cookies_callback! {
    struct SingularityDeleteCookiesCounter {
        remaining: Arc<AtomicUsize>,
        deleted: Arc<AtomicUsize>,
    }

    impl DeleteCookiesCallback {
        fn on_complete(&self, num_deleted: ::std::os::raw::c_int) {
            if num_deleted > 0 {
                self.deleted.fetch_add(num_deleted as usize, Ordering::AcqRel);
            }
            self.remaining.fetch_sub(1, Ordering::AcqRel);
            notify_cookie_op_signal();
        }
    }
}

/// Metadata-only cookie descriptor used for Google cookie corruption detection.
/// Never carries cookie values so secrets can never be retained or logged.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct GoogleCookieDescriptor {
    pub(crate) domain: String,
    pub(crate) name: String,
    pub(crate) path: String,
}

fn is_google_com_or_youtube_com_host(clean_dom_lower: &str) -> bool {
    clean_dom_lower == "google.com"
        || clean_dom_lower.ends_with(".google.com")
        || clean_dom_lower == "youtube.com"
        || clean_dom_lower.ends_with(".youtube.com")
}

fn matches_accounts_google_com_host(raw_dom_lower: &str) -> bool {
    raw_dom_lower == "accounts.google.com"
        || raw_dom_lower == ".accounts.google.com"
        || raw_dom_lower == ".google.com"
}

fn is_google_root_sid_cookie_name(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "sid" | "hsid" | "ssid" | "__secure-1psid" | "__secure-3psid"
    )
}

fn is_google_accounts_host_only_cookie_name(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "lsid" | "__host-1plsid" | "__host-3plsid" | "__host-gaps" | "gaps"
    )
}

fn is_google_cookiemismatch_critical_name(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "sid"
            | "hsid"
            | "ssid"
            | "lsid"
            | "__host-1plsid"
            | "__host-3plsid"
            | "__secure-1psid"
            | "__secure-3psid"
    )
}

/// Returns `true` when a single Google/YouTube cookie has an invalid or mis-scoped domain/path
/// that can collide with legitimate Google auth cookies and trigger `CookieMismatch`.
pub(crate) fn is_individually_corrupted_google_cookie(
    domain: &str,
    name: &str,
    path: &str,
) -> bool {
    let raw_dom = domain.trim().to_ascii_lowercase();
    if raw_dom.is_empty() {
        return false;
    }
    let clean_dom = raw_dom.trim_start_matches('.');
    let lower_name = name.trim().to_ascii_lowercase();
    let effective_path = if path.trim().is_empty() {
        "/"
    } else {
        path.trim()
    };

    // 1. Any domain cookie (leading '.') on `.accounts.google.com` or `.accounts.youtube.com`.
    //    Google/YouTube exclusively issue host-only cookies on these hosts.
    if raw_dom.starts_with('.') && is_google_accounts_domain(&raw_dom) {
        return true;
    }

    if !is_google_com_or_youtube_com_host(clean_dom) {
        return false;
    }

    // 2. Root-domain Google/YouTube SID cookies are valid ONLY on `.google.com` `/` or `.youtube.com` `/`.
    if is_google_root_sid_cookie_name(&lower_name) {
        let valid_scope =
            (raw_dom == ".google.com" || raw_dom == ".youtube.com") && effective_path == "/";
        return !valid_scope;
    }

    // 3. `LSID`, `__Host-1PLSID`, `__Host-3PLSID`, `__Host-GAPS`, `GAPS` are valid ONLY as
    //    host-only cookies on `accounts.google.com` (no leading '.') with `path == "/"`.
    if is_google_accounts_host_only_cookie_name(&lower_name) {
        let valid_scope = raw_dom == "accounts.google.com" && effective_path == "/";
        return !valid_scope;
    }

    false
}

/// Pure, unit-testable detector for corrupted, mis-scoped, or duplicate Google auth cookies that
/// cause `https://accounts.google.com/CookieMismatch` (even on pre-existing v2.0.0–v3.0.6 profiles).
pub(crate) fn detect_corrupted_google_cookies(
    cookies: &[GoogleCookieDescriptor],
) -> Vec<GoogleCookieDescriptor> {
    let mut corrupted_flags = vec![false; cookies.len()];

    // Pass 1: Flag all individually invalid domain cookies & mis-scoped Google auth cookies.
    for (idx, c) in cookies.iter().enumerate() {
        if is_individually_corrupted_google_cookie(&c.domain, &c.name, &c.path) {
            corrupted_flags[idx] = true;
        }
    }

    // Pass 2: Detect genuine cross-scope collisions among the 8 critical auth cookies (plus
    // `__Host-GAPS` / `GAPS`) where >= 2 surviving cookies with DIFFERENT `(domain, path)` scopes
    // would both be sent to `https://accounts.google.com/` (triggering `/CookieMismatch`).
    //
    // IMPORTANT (Chromium 150 CHIPS): `_cef_cookie_t` does not expose `partition_key`, yet
    // `visit_all_cookies()` enumerates both unpartitioned cookies and legitimate CHIPS
    // `Partitioned` cookies created by `accounts.google.com/gsi/*` ("Sign in with Google" on
    // third-party sites like Reddit). In Chromium's SQLite cookie store, the UNIQUE key includes
    // `top_frame_site_key`, so multiple rows with the EXACT same `(domain, name, path)` are
    // distinct partitions isolated by Chromium and NEVER sent together on first-party requests.
    // Flagging identical `(domain, name, path)` rows would wipe healthy `accounts.google.com`
    // session cookies (`LSID`, `__Host-1PLSID`, `__Host-3PLSID`, `__Host-GAPS`) on every startup,
    // breaking "Sign in with Google" popups while `.google.com` / `.youtube.com` remain logged in.
    let mut surviving_by_name: HashMap<String, Vec<(usize, String, String)>> = HashMap::new();
    for (idx, c) in cookies.iter().enumerate() {
        if corrupted_flags[idx] {
            continue;
        }
        let raw_dom = c.domain.trim().to_ascii_lowercase();
        let lower_name = c.name.trim().to_ascii_lowercase();
        let eff_path = if c.path.trim().is_empty() {
            "/".to_string()
        } else {
            c.path.trim().to_string()
        };
        if matches_accounts_google_com_host(&raw_dom)
            && (is_google_cookiemismatch_critical_name(&lower_name)
                || lower_name == "__host-gaps"
                || lower_name == "gaps")
        {
            surviving_by_name
                .entry(lower_name)
                .or_default()
                .push((idx, raw_dom, eff_path));
        }
    }
    for entries in surviving_by_name.values() {
        let mut distinct_scopes: HashSet<(&str, &str)> = HashSet::new();
        for (_, dom, path) in entries {
            distinct_scopes.insert((dom.as_str(), path.as_str()));
        }
        if distinct_scopes.len() >= 2 {
            for (idx, _, _) in entries {
                corrupted_flags[*idx] = true;
            }
        }
    }

    let mut out = Vec::new();
    for (idx, c) in cookies.iter().enumerate() {
        if corrupted_flags[idx] {
            out.push(c.clone());
        }
    }
    out
}

/// Returns `true` when `url` is `accounts.google.com/CookieMismatch` (or `accounts.youtube.com/CookieMismatch`).
pub(crate) fn is_google_cookie_mismatch_url(url: &str) -> bool {
    let trimmed = url.trim();
    let Some((host, _port)) = parse_http_host_port(trimmed) else {
        return false;
    };
    if host != "accounts.google.com" && host != "accounts.youtube.com" {
        return false;
    }
    let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "https://")
        .or_else(|| strip_prefix_ignore_ascii_case(trimmed, "http://"))
    else {
        return false;
    };
    let after_auth = rest
        .find(['/', '\\', '?', '#'])
        .map(|idx| &rest[idx..])
        .unwrap_or("/");
    let raw_path = after_auth.split(['?', '#']).next().unwrap_or("/");
    let path_norm: Cow<'_, str> = if raw_path.contains('\\') {
        Cow::Owned(raw_path.replace('\\', "/"))
    } else {
        Cow::Borrowed(raw_path)
    };
    path_norm.eq_ignore_ascii_case("/cookiemismatch")
        || starts_with_ignore_ascii_case(&path_norm, "/cookiemismatch/")
}

/// Picks the best login/destination URL to reload after recovering from `accounts.google.com/CookieMismatch`.
pub(crate) fn select_google_cookie_mismatch_recovery_url(
    prev_url: Option<&str>,
    history_entries: &[String],
) -> String {
    let is_usable = |u: &str| {
        let t = u.trim();
        (starts_with_ignore_ascii_case(t, "https://")
            || starts_with_ignore_ascii_case(t, "http://"))
            && !is_google_cookie_mismatch_url(t)
    };
    if let Some(prev) = prev_url {
        if is_usable(prev) {
            return prev.trim().to_string();
        }
    }
    for entry in history_entries.iter().rev() {
        if is_usable(entry) {
            return entry.trim().to_string();
        }
    }
    "https://accounts.google.com/ServiceLogin".to_string()
}

/// Pure predicate deciding whether `SingularityProviderPurgeVisitor` should delete a cookie for `target`.
pub(crate) fn should_purge_cookie_for_target(
    target: &str,
    domain: &str,
    name: &str,
    path: &str,
) -> bool {
    let effective_path = if path.is_empty() { "/" } else { path };
    if let Some(prov) = classify_auth_cookie(domain, name) {
        let cid = format!("{}::{}::{}", prov, domain, name);
        let cid_with_path = format!("{}::{}::{}::{}", prov, domain, effective_path, name);
        if target.eq_ignore_ascii_case("ALL")
            || prov.eq_ignore_ascii_case(target)
            || cid == target
            || cid_with_path == target
        {
            return true;
        }
    }
    if (target.eq_ignore_ascii_case("Google") || target.eq_ignore_ascii_case("ALL"))
        && (is_google_accounts_domain(domain)
            || is_transient_google_login_cookie(domain, name)
            || is_individually_corrupted_google_cookie(domain, name, effective_path))
    {
        return true;
    }
    false
}

struct GoogleCookieRepairFinalize {
    collected: Mutex<Vec<GoogleCookieDescriptor>>,
    corrupted_found: Arc<Mutex<Vec<GoogleCookieDescriptor>>>,
    visitor_deleted: Arc<AtomicUsize>,
    manager: CookieManager,
    visit_done: Arc<AtomicBool>,
    pending_deletes: Arc<AtomicUsize>,
    cb_deleted: Arc<AtomicUsize>,
}

impl Drop for GoogleCookieRepairFinalize {
    fn drop(&mut self) {
        // `collected` contains ONLY cookies that survived Pass 1 (individually corrupted cookies
        // were already deleted surgically in-place via `*delete_cookie = 1` without invoking
        // `delete_cookies("https://accounts.google.com/", name)`, which would also wipe healthy
        // host-only `accounts.google.com` cookies such as `LSID` / `__Host-1PLSID` / `ACCOUNT_CHOOSER`).
        let surviving = self
            .collected
            .lock()
            .ok()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        let corrupted = detect_corrupted_google_cookies(&surviving);
        if !corrupted.is_empty() {
            if let Ok(mut slot) = self.corrupted_found.lock() {
                *slot = corrupted.clone();
            }
            let mut targets: HashSet<(String, String)> = HashSet::new();
            for c in &corrupted {
                let clean_dom = c.domain.trim().trim_start_matches('.').to_ascii_lowercase();
                if clean_dom.is_empty() || c.name.is_empty() {
                    continue;
                }
                let path = if c.path.is_empty() || !c.path.starts_with('/') {
                    "/"
                } else {
                    c.path.as_str()
                };
                targets.insert((format!("https://{clean_dom}{path}"), c.name.clone()));
            }
            for (url, name) in targets {
                self.pending_deletes.fetch_add(1, Ordering::AcqRel);
                let mut cb = SingularityDeleteCookiesCounter::new(
                    Arc::clone(&self.pending_deletes),
                    Arc::clone(&self.cb_deleted),
                );
                let queued = self.manager.delete_cookies(
                    Some(&CefString::from(url.as_str())),
                    Some(&CefString::from(name.as_str())),
                    Some(&mut cb),
                );
                if queued == 0 {
                    self.pending_deletes.fetch_sub(1, Ordering::AcqRel);
                }
            }
        }
        self.visit_done.store(true, Ordering::Release);
        notify_cookie_op_signal();
    }
}

wrap_cookie_visitor! {
    struct SingularityGoogleCookieRepairVisitor {
        fin: Arc<GoogleCookieRepairFinalize>,
    }

    impl CookieVisitor {
        fn visit(
            &self,
            cookie: Option<&Cookie>,
            _count: ::std::os::raw::c_int,
            _total: ::std::os::raw::c_int,
            delete_cookie: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            if let Some(c) = cookie {
                let domain = c.domain.to_string();
                let name = c.name.to_string();
                let path = c.path.to_string();
                if is_individually_corrupted_google_cookie(&domain, &name, &path) {
                    if let Some(del) = delete_cookie {
                        *del = 1;
                        self.fin.visitor_deleted.fetch_add(1, Ordering::AcqRel);
                        // Do NOT push already-deleted Pass-1 cookies into `collected`: otherwise
                        // `GoogleCookieRepairFinalize::drop` would strip the leading '.' (e.g.
                        // `.accounts.google.com` -> `accounts.google.com`) and call
                        // `delete_cookies("https://accounts.google.com/", name)`, wiping healthy
                        // host-only `accounts.google.com` session cookies used by Sign-in with Google.
                        return 1;
                    }
                }
                if let Ok(mut list) = self.fin.collected.lock() {
                    list.push(GoogleCookieDescriptor { domain, name, path });
                }
            }
            1
        }
    }
}

struct AtomicBoolDropGuard {
    done: Arc<AtomicBool>,
}

impl Drop for AtomicBoolDropGuard {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        notify_cookie_op_signal();
    }
}

wrap_cookie_visitor! {
    struct SingularityExactCookieDeleteVisitor {
        targets: Arc<HashSet<(String, String, String)>>,
        deleted: Arc<AtomicUsize>,
        _fin: Arc<AtomicBoolDropGuard>,
    }

    impl CookieVisitor {
        fn visit(
            &self,
            cookie: Option<&Cookie>,
            _count: ::std::os::raw::c_int,
            _total: ::std::os::raw::c_int,
            delete_cookie: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            if let Some(c) = cookie {
                let dom = c.domain.to_string().trim().to_ascii_lowercase();
                let name = c.name.to_string().trim().to_ascii_lowercase();
                let raw_path = c.path.to_string();
                let path = if raw_path.trim().is_empty() {
                    "/".to_string()
                } else {
                    raw_path.trim().to_string()
                };
                if self.targets.contains(&(dom, name, path)) {
                    if let Some(del) = delete_cookie {
                        *del = 1;
                        self.deleted.fetch_add(1, Ordering::AcqRel);
                    }
                }
            }
            1
        }
    }
}

wrap_cookie_visitor! {
    struct SingularityGoogleAccountsLoginPurgeVisitor {
        deleted: Arc<AtomicUsize>,
        _fin: Arc<AtomicBoolDropGuard>,
    }

    impl CookieVisitor {
        fn visit(
            &self,
            cookie: Option<&Cookie>,
            _count: ::std::os::raw::c_int,
            _total: ::std::os::raw::c_int,
            delete_cookie: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            if let Some(c) = cookie {
                let dom = c.domain.to_string();
                if is_google_accounts_domain(&dom) {
                    if let Some(del) = delete_cookie {
                        *del = 1;
                        self.deleted.fetch_add(1, Ordering::AcqRel);
                    }
                }
            }
            1
        }
    }
}

struct ProviderPurgeFinalize {
    manager: CookieManager,
}

impl Drop for ProviderPurgeFinalize {
    fn drop(&mut self) {
        let _ = self.manager.flush_store(None);
    }
}

wrap_cookie_visitor! {
    struct SingularityProviderPurgeVisitor {
        target: String,
        _fin: Arc<ProviderPurgeFinalize>,
    }

    impl CookieVisitor {
        fn visit(
            &self,
            cookie: Option<&Cookie>,
            _count: ::std::os::raw::c_int,
            _total: ::std::os::raw::c_int,
            delete_cookie: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            if let Some(c) = cookie {
                let dom = c.domain.to_string();
                let name = c.name.to_string();
                let path = c.path.to_string();
                if should_purge_cookie_for_target(&self.target, &dom, &name, &path) {
                    if let Some(del) = delete_cookie {
                        *del = 1;
                    }
                }
            }
            1
        }
    }
}

/// Synchronously inspects Chromium's global `CookieManager` at startup (before restored tabs
/// navigate) and repairs any corrupted, mis-scoped, or duplicate Google auth cookies that trigger
/// `https://accounts.google.com/CookieMismatch`. Never logs cookie values.
pub fn repair_corrupted_google_cookies_cef_sync(timeout: std::time::Duration) -> usize {
    let Some(mgr) = cookie_manager_get_global_manager(None) else {
        return 0;
    };

    let visit_done = Arc::new(AtomicBool::new(false));
    let pending_deletes = Arc::new(AtomicUsize::new(0));
    let visitor_deleted = Arc::new(AtomicUsize::new(0));
    let cb_deleted = Arc::new(AtomicUsize::new(0));
    let corrupted_found = Arc::new(Mutex::new(Vec::<GoogleCookieDescriptor>::new()));

    {
        let fin = Arc::new(GoogleCookieRepairFinalize {
            collected: Mutex::new(Vec::new()),
            corrupted_found: Arc::clone(&corrupted_found),
            visitor_deleted: Arc::clone(&visitor_deleted),
            manager: mgr.clone(),
            visit_done: Arc::clone(&visit_done),
            pending_deletes: Arc::clone(&pending_deletes),
            cb_deleted: Arc::clone(&cb_deleted),
        });
        let mut visitor = SingularityGoogleCookieRepairVisitor::new(fin);
        if mgr.visit_all_cookies(Some(&mut visitor)) == 0 {
            return 0;
        }
    }

    let start = std::time::Instant::now();
    wait_condvar_flag_with_pump(start, timeout, || {
        visit_done.load(Ordering::Acquire) && pending_deletes.load(Ordering::Acquire) == 0
    });

    let pass2_cb_deleted = cb_deleted.load(Ordering::Acquire);
    let mut total_repaired = visitor_deleted
        .load(Ordering::Acquire)
        .saturating_add(pass2_cb_deleted);

    // Fallback for residual partitioned duplicates not matched by `delete_cookies(url, name)`:
    // remove exact `(domain, name, path)` rows via a second `visit_all_cookies` pass.
    let residual = corrupted_found
        .lock()
        .ok()
        .map(|g| g.clone())
        .unwrap_or_default();
    if !residual.is_empty() && pass2_cb_deleted == 0 && start.elapsed() < timeout {
        let targets: HashSet<(String, String, String)> = residual
            .into_iter()
            .map(|c| {
                let p = if c.path.trim().is_empty() {
                    "/".to_string()
                } else {
                    c.path.trim().to_string()
                };
                (
                    c.domain.trim().to_ascii_lowercase(),
                    c.name.trim().to_ascii_lowercase(),
                    p,
                )
            })
            .collect();
        let pass2_done = Arc::new(AtomicBool::new(false));
        let pass2_deleted = Arc::new(AtomicUsize::new(0));
        {
            let fin = Arc::new(AtomicBoolDropGuard {
                done: Arc::clone(&pass2_done),
            });
            let mut visitor = SingularityExactCookieDeleteVisitor::new(
                Arc::new(targets),
                Arc::clone(&pass2_deleted),
                fin,
            );
            if mgr.visit_all_cookies(Some(&mut visitor)) != 0 {
                drop(visitor);
                let mut seen_seq = cookie_op_signal().0.lock().map(|g| *g).unwrap_or(0);
                while !pass2_done.load(Ordering::Acquire) && start.elapsed() < timeout {
                    pump_cef_message_loop();
                    if pass2_done.load(Ordering::Acquire) || start.elapsed() >= timeout {
                        break;
                    }
                    wait_cookie_op_signal_step(start, timeout, &mut seen_seq);
                }
            }
        }
        total_repaired = total_repaired.saturating_add(pass2_deleted.load(Ordering::Acquire));
    }

    if total_repaired > 0 {
        flush_cookie_manager_sync_until(&mgr, start, timeout, true);
        eprintln!(
            "[singularity-cef] Repaired {} corrupted/duplicate Google auth cookie(s) in Chromium CookieStore.",
            total_repaired
        );
    }
    total_repaired
}

/// Live recovery handler invoked when a web tab lands on `accounts.google.com/CookieMismatch`:
/// runs `repair_corrupted_google_cookies_cef_sync`, and if nothing malformed was found or on
/// recurrence (`escalate_purge_accounts`), purges `accounts.google.com` login cookies & colliding
/// critical auth cookies + flushes the store synchronously so the reload breaks the redirect loop.
pub fn recover_google_cookie_mismatch_cef_sync(
    timeout: std::time::Duration,
    escalate_purge_accounts: bool,
) -> usize {
    let start = std::time::Instant::now();
    let mut removed = repair_corrupted_google_cookies_cef_sync(timeout / 2);

    if removed > 0 && !escalate_purge_accounts {
        return removed;
    }

    let Some(mgr) = cookie_manager_get_global_manager(None) else {
        return removed;
    };

    // 1. Purge all login cookies scoped to `accounts.google.com` / `accounts.youtube.com`
    //    (both host-only and any residual leading-dot domain rows).
    let purge_done = Arc::new(AtomicBool::new(false));
    let purge_deleted = Arc::new(AtomicUsize::new(0));
    {
        let fin = Arc::new(AtomicBoolDropGuard {
            done: Arc::clone(&purge_done),
        });
        let mut visitor =
            SingularityGoogleAccountsLoginPurgeVisitor::new(Arc::clone(&purge_deleted), fin);
        if mgr.visit_all_cookies(Some(&mut visitor)) != 0 {
            drop(visitor);
            let mut seen_seq = cookie_op_signal().0.lock().map(|g| *g).unwrap_or(0);
            while !purge_done.load(Ordering::Acquire) && start.elapsed() < timeout {
                pump_cef_message_loop();
                if purge_done.load(Ordering::Acquire) || start.elapsed() >= timeout {
                    break;
                }
                wait_cookie_op_signal_step(start, timeout, &mut seen_seq);
            }
        }
    }
    removed = removed.saturating_add(purge_deleted.load(Ordering::Acquire));

    // 2. Also delete the critical Google auth cookies matching `https://accounts.google.com/`
    //    so a stale/mismatched `.google.com` `SID` pair can never keep triggering `CookieMismatch`.
    const CRITICAL_ACCOUNTS_COOKIES: &[&str] = &[
        "SID",
        "HSID",
        "SSID",
        "LSID",
        "__Host-1PLSID",
        "__Host-3PLSID",
        "__Secure-1PSID",
        "__Secure-3PSID",
        "__Host-GAPS",
        "GAPS",
    ];
    let pending_deletes = Arc::new(AtomicUsize::new(0));
    let cb_deleted = Arc::new(AtomicUsize::new(0));
    let accounts_url = CefString::from("https://accounts.google.com/");
    for &cookie_name in CRITICAL_ACCOUNTS_COOKIES {
        pending_deletes.fetch_add(1, Ordering::AcqRel);
        let mut cb = SingularityDeleteCookiesCounter::new(
            Arc::clone(&pending_deletes),
            Arc::clone(&cb_deleted),
        );
        if mgr.delete_cookies(
            Some(&accounts_url),
            Some(&CefString::from(cookie_name)),
            Some(&mut cb),
        ) == 0
        {
            pending_deletes.fetch_sub(1, Ordering::AcqRel);
        }
    }
    wait_condvar_flag_with_pump(start, timeout, || pending_deletes.load(Ordering::Acquire) == 0);
    removed = removed.saturating_add(cb_deleted.load(Ordering::Acquire));

    flush_cookie_manager_sync_until(&mgr, start, timeout, true);

    removed
}

/// Synchronously warms Chromium's persistent SQLite cookie store AND hydrates any missing
/// encrypted Roaming auth cookies BEFORE initial restored tabs navigate — preventing the
/// "appeared logged out until manual F5 refresh" startup race!
pub fn hydrate_cookies_from_roaming_cef_sync(
    shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
    timeout: std::time::Duration,
) -> usize {
    let is_private = shared_shell
        .lock()
        .map(|s| s.private_browsing_active)
        .unwrap_or(true);
    if is_private {
        return 0;
    }
    let Some(mgr) = cookie_manager_get_global_manager(None) else {
        return 0;
    };

    let visit_done = Arc::new(AtomicBool::new(false));
    let aborted = Arc::new(AtomicBool::new(false));
    let pending_sets = Arc::new(AtomicUsize::new(0));
    let hydrated_count = Arc::new(AtomicUsize::new(0));

    {
        let fin = Arc::new(HydrateFinalize {
            shared_shell: Arc::clone(shared_shell),
            seen: Mutex::new(HydrateSeenSets::default()),
            manager: mgr.clone(),
            visit_done: Arc::clone(&visit_done),
            aborted: Arc::clone(&aborted),
            pending_sets: Arc::clone(&pending_sets),
            hydrated_count: Arc::clone(&hydrated_count),
        });
        let mut visitor = SingularityHydrateCollector::new(fin);
        let ok = mgr.visit_all_cookies(Some(&mut visitor));
        if ok == 0 {
            aborted.store(true, Ordering::Release);
            return 0;
        }
    }

    let start = std::time::Instant::now();
    wait_condvar_flag_with_pump(start, timeout, || {
        visit_done.load(Ordering::Acquire) && pending_sets.load(Ordering::Acquire) == 0
    });

    let restored = hydrated_count.load(Ordering::Acquire);
    if restored > 0 {
        flush_cookie_manager_sync_until(&mgr, start, timeout, false);
    }
    restored
}

/// Flushes Chromium's persistent cookie store to disk synchronously before clean browser shutdown
/// so freshly refreshed Google / TikTok / YouTube session cookies are never dropped on exit.
pub fn flush_cookie_store_cef_sync(timeout: std::time::Duration) {
    let Some(mgr) = cookie_manager_get_global_manager(None) else {
        return;
    };
    flush_cookie_manager_sync_until(&mgr, std::time::Instant::now(), timeout, false);
}

fn flush_cookie_manager_sync_until(
    mgr: &CookieManager,
    start: std::time::Instant,
    timeout: std::time::Duration,
    fallback_async: bool,
) {
    if start.elapsed() < timeout {
        let flushed = Arc::new(AtomicBool::new(false));
        let mut flush_cb = SingularityCompletionFlag::new(Arc::clone(&flushed));
        if mgr.flush_store(Some(&mut flush_cb)) != 0 {
            wait_condvar_flag_with_pump(start, timeout, || flushed.load(Ordering::Acquire));
        }
    } else if fallback_async {
        let _ = mgr.flush_store(None);
    }
}

/// Backwards-compatible entry point delegating to synchronous cookie hydration.
pub fn hydrate_cookies_from_roaming_cef(shared_shell: &Arc<Mutex<SingularityBrowserShell>>) {
    let _ = hydrate_cookies_from_roaming_cef_sync(
        shared_shell,
        std::time::Duration::from_millis(1500),
    );
}

/// Single-pass asynchronous CEF cookie hygiene & encrypted auth token snapshot.
pub fn run_cookie_hygiene_cef(
    shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
    purge_trackers: bool,
    save_tokens: bool,
    on_done: Option<CookieHygieneDoneCallback>,
) {
    let Some(mgr) = cookie_manager_get_global_manager(None) else {
        if let Some(cb) = on_done {
            cb(0, 0, 0, 0);
        }
        return;
    };
    let ext_domains = if purge_trackers {
        let root_dir = shared_shell
            .lock()
            .ok()
            .map(|s| s.roaming.root_dir().to_path_buf());
        match root_dir {
            Some(root) => cached_extension_host_domains(&root),
            None => Arc::new(HashSet::new()),
        }
    } else {
        Arc::new(HashSet::new())
    };
    let fin = Arc::new(CookieHygieneFinalize {
        shared_shell: Arc::clone(shared_shell),
        save_tokens,
        visited_count: AtomicUsize::new(0),
        captured: Mutex::new(Vec::new()),
        stats: Mutex::new((0, 0, 0)),
        on_done,
    });
    let mut visitor = SingularityCookieHygieneVisitor::new(purge_trackers, ext_domains, fin);
    let _ = mgr.visit_all_cookies(Some(&mut visitor));
}

/// Deletes Chromium cookies matching a specific provider (`"Google"`, `"Microsoft"`, etc.) or `"ALL"`.
pub fn purge_provider_cookies_cef(target: &str) {
    let Some(mgr) = cookie_manager_get_global_manager(None) else {
        return;
    };
    let fin = Arc::new(ProviderPurgeFinalize {
        manager: mgr.clone(),
    });
    let mut visitor = SingularityProviderPurgeVisitor::new(target.to_string(), fin);
    let _ = mgr.visit_all_cookies(Some(&mut visitor));
}

/// Clears all web cookies from Chromium's global store while preserving Singularity's own
/// loopback UI session cookie (`singularity_sid` on `127.0.0.1`/`localhost`/`::1`) so shell
/// endpoints such as `/api/extensions/icon` and `/api/favicon` stay authenticated.
pub fn clear_all_cookies_cef() {
    let Some(mgr) = cookie_manager_get_global_manager(None) else {
        return;
    };
    let deleted = Arc::new(AtomicUsize::new(0));
    let done = Arc::new((Mutex::new(false), Condvar::new()));
    let fin = Arc::new(CookieDeleteVisitorFinalize {
        done,
        flush_manager: Some(mgr.clone()),
    });
    let mut visitor = SingularityTimeRangeCookieDeleteVisitor::new(i64::MIN, deleted, fin);
    let _ = mgr.visit_all_cookies(Some(&mut visitor));
}

struct CookieListFinalize {
    done: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for CookieListFinalize {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.done;
        if let Ok(mut finished) = lock.lock() {
            *finished = true;
            cvar.notify_all();
        }
    }
}

// Metadata-only CEF cookie visitor for `/api/privacy/cookies`.
// SECURITY: NEVER reads `c.value`; only collects domain, name, path, flags, and expiry.
wrap_cookie_visitor! {
    struct SingularityCookieVisitor {
        grouped: Arc<Mutex<std::collections::BTreeMap<String, Vec<crate::api_v3::CookieMetadataItem>>>>,
        _fin: Arc<CookieListFinalize>,
    }

    impl CookieVisitor {
        fn visit(
            &self,
            cookie: Option<&Cookie>,
            _count: ::std::os::raw::c_int,
            _total: ::std::os::raw::c_int,
            _delete_cookie: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            if let Some(c) = cookie {
                let raw_domain = c.domain.to_string();
                let name = c.name.to_string();
                let raw_path = c.path.to_string();
                let path = if raw_path.trim().is_empty() {
                    "/".to_string()
                } else {
                    raw_path
                };
                let group_domain = raw_domain
                    .trim()
                    .trim_start_matches('.')
                    .to_ascii_lowercase();
                if group_domain.is_empty() || name.trim().is_empty() {
                    return 1;
                }
                let same_site = if c.same_site == CookieSameSite::STRICT_MODE {
                    "strict".to_string()
                } else if c.same_site == CookieSameSite::LAX_MODE {
                    "lax".to_string()
                } else if c.same_site == CookieSameSite::NO_RESTRICTION {
                    "none".to_string()
                } else {
                    "unspecified".to_string()
                };
                let expires_unix = if c.has_expires != 0 && c.expires.val > WINDOWS_TO_UNIX_EPOCH_US
                {
                    Some((c.expires.val - WINDOWS_TO_UNIX_EPOCH_US) / 1_000_000)
                } else {
                    None
                };
                let item = crate::api_v3::CookieMetadataItem {
                    name,
                    domain: raw_domain,
                    path,
                    secure: c.secure != 0,
                    http_only: c.httponly != 0,
                    same_site,
                    expires_unix,
                };
                if let Ok(mut map) = self.grouped.lock() {
                    map.entry(group_domain).or_default().push(item);
                }
            }
            1
        }
    }
}

wrap_delete_cookies_callback! {
    struct SingularityDeleteCookiesNotify {
        remaining: Arc<AtomicUsize>,
        deleted: Arc<AtomicUsize>,
        done: Arc<(Mutex<bool>, Condvar)>,
    }

    impl DeleteCookiesCallback {
        fn on_complete(&self, num_deleted: ::std::os::raw::c_int) {
            if num_deleted > 0 {
                self.deleted.fetch_add(num_deleted as usize, Ordering::AcqRel);
            }
            if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
                let (lock, cvar) = &*self.done;
                if let Ok(mut finished) = lock.lock() {
                    *finished = true;
                    cvar.notify_all();
                }
            }
        }
    }
}

struct CookieDeleteVisitorFinalize {
    done: Arc<(Mutex<bool>, Condvar)>,
    flush_manager: Option<CookieManager>,
}

impl Drop for CookieDeleteVisitorFinalize {
    fn drop(&mut self) {
        if let Some(ref mgr) = self.flush_manager {
            let _ = mgr.flush_store(None);
        }
        let (lock, cvar) = &*self.done;
        if let Ok(mut finished) = lock.lock() {
            *finished = true;
            cvar.notify_all();
        }
    }
}

wrap_cookie_visitor! {
    struct SingularityDomainDeleteVisitor {
        target_domain: String,
        deleted: Arc<AtomicUsize>,
        _fin: Arc<CookieDeleteVisitorFinalize>,
    }

    impl CookieVisitor {
        fn visit(
            &self,
            cookie: Option<&Cookie>,
            _count: ::std::os::raw::c_int,
            _total: ::std::os::raw::c_int,
            delete_cookie: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            if let Some(c) = cookie {
                let dom = c.domain.to_string();
                let clean = dom.trim().trim_start_matches('.').to_ascii_lowercase();
                let matches = clean == self.target_domain
                    || (clean.len() > self.target_domain.len()
                        && clean.ends_with(&self.target_domain)
                        && clean.as_bytes()[clean.len() - self.target_domain.len() - 1] == b'.');
                if matches {
                    if let Some(del) = delete_cookie {
                        *del = 1;
                        self.deleted.fetch_add(1, Ordering::AcqRel);
                    }
                }
            }
            1
        }
    }
}

wrap_cookie_visitor! {
    struct SingularitySingleCookieDeleteVisitor {
        target_domain: String,
        target_name: String,
        target_path: String,
        deleted: Arc<AtomicUsize>,
        _fin: Arc<CookieDeleteVisitorFinalize>,
    }

    impl CookieVisitor {
        fn visit(
            &self,
            cookie: Option<&Cookie>,
            _count: ::std::os::raw::c_int,
            _total: ::std::os::raw::c_int,
            delete_cookie: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            if let Some(c) = cookie {
                let dom = c
                    .domain
                    .to_string()
                    .trim()
                    .trim_start_matches('.')
                    .to_ascii_lowercase();
                let name = c.name.to_string();
                let raw_path = c.path.to_string();
                let path = if raw_path.trim().is_empty() {
                    "/".to_string()
                } else {
                    raw_path.trim().to_string()
                };
                if dom == self.target_domain
                    && name.eq_ignore_ascii_case(&self.target_name)
                    && path == self.target_path
                {
                    if let Some(del) = delete_cookie {
                        *del = 1;
                        self.deleted.fetch_add(1, Ordering::AcqRel);
                    }
                }
            }
            1
        }
    }
}

fn wait_condvar_flag(pair: &Arc<(Mutex<bool>, Condvar)>, timeout: std::time::Duration) {
    let (lock, cvar) = &**pair;
    let Ok(mut finished) = lock.lock() else {
        return;
    };
    let start = std::time::Instant::now();
    while !*finished {
        let Some(rem) = timeout.checked_sub(start.elapsed()) else {
            break;
        };
        let Ok((next, _)) = cvar.wait_timeout(finished, rem) else {
            break;
        };
        finished = next;
    }
}

/// Lists all Chromium cookies grouped by domain (STRICTLY metadata only — NEVER reads `value`).
/// Safe to invoke from background HTTP server threads via `Condvar` synchronization.
pub fn list_cookies_metadata_cef_sync(
    timeout: std::time::Duration,
) -> Vec<crate::api_v3::CookieDomainSummary> {
    let Some(mgr) = cookie_manager_get_global_manager(None) else {
        return Vec::new();
    };
    let done = Arc::new((Mutex::new(false), Condvar::new()));
    let grouped = Arc::new(Mutex::new(std::collections::BTreeMap::<
        String,
        Vec<crate::api_v3::CookieMetadataItem>,
    >::new()));
    let fin = Arc::new(CookieListFinalize {
        done: Arc::clone(&done),
    });
    let mut visitor = SingularityCookieVisitor::new(Arc::clone(&grouped), fin);
    if mgr.visit_all_cookies(Some(&mut visitor)) == 0 {
        return Vec::new();
    }
    drop(visitor);
    wait_condvar_flag(&done, timeout);

    let Ok(mut map) = grouped.lock() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(map.len());
    for (domain, mut cookies) in std::mem::take(&mut *map) {
        cookies.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.path.cmp(&b.path)));
        let count = cookies.len();
        out.push(crate::api_v3::CookieDomainSummary {
            domain,
            count,
            cookies,
        });
    }
    out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
    out
}

fn is_valid_cookie_domain_token(dom: &str) -> bool {
    !dom.is_empty()
        && dom.len() <= 253
        && !dom.bytes().any(|b| {
            b <= 0x20 || b == 0x7F || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@' | b':')
        })
}

fn delete_cookies_for_urls_sync(
    mgr: &CookieManager,
    urls: &[String],
    cookie_name: Option<&str>,
    start: std::time::Instant,
    timeout: std::time::Duration,
) -> usize {
    let cb_deleted = Arc::new(AtomicUsize::new(0));
    let remaining = Arc::new(AtomicUsize::new(1));
    let cb_done = Arc::new((Mutex::new(false), Condvar::new()));
    let name_cef = cookie_name.map(CefString::from);

    for u in urls {
        remaining.fetch_add(1, Ordering::AcqRel);
        let mut cb = SingularityDeleteCookiesNotify::new(
            Arc::clone(&remaining),
            Arc::clone(&cb_deleted),
            Arc::clone(&cb_done),
        );
        if mgr.delete_cookies(
            Some(&CefString::from(u.as_str())),
            name_cef.as_ref(),
            Some(&mut cb),
        ) == 0
        {
            remaining.fetch_sub(1, Ordering::AcqRel);
        }
    }
    if remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
        let (lock, cvar) = &*cb_done;
        if let Ok(mut finished) = lock.lock() {
            *finished = true;
            cvar.notify_all();
        }
    }
    if let Some(rem) = timeout.checked_sub(start.elapsed()) {
        wait_condvar_flag(&cb_done, rem);
    }
    cb_deleted.load(Ordering::Acquire)
}

/// Deletes all Chromium cookies for `domain` (and its subdomains) via `delete_cookies(url, None)`
/// plus a subdomain visitor pass, returning the total number of deleted cookies.
pub fn delete_cookies_for_domain_cef_sync(domain: &str, timeout: std::time::Duration) -> u32 {
    let clean_dom = domain.trim().trim_start_matches('.').to_ascii_lowercase();
    if !is_valid_cookie_domain_token(&clean_dom) {
        return 0;
    }
    let Some(mgr) = cookie_manager_get_global_manager(None) else {
        return 0;
    };

    let start = std::time::Instant::now();
    let urls = [
        format!("https://{}/", clean_dom),
        format!("http://{}/", clean_dom),
    ];
    let cb_deleted = delete_cookies_for_urls_sync(&mgr, &urls, None, start, timeout);

    // Subdomain & path sweep for any cookies scoped to `.domain` or `sub.domain`.
    let vis_deleted = Arc::new(AtomicUsize::new(0));
    if let Some(rem) = timeout.checked_sub(start.elapsed()) {
        let vis_done = Arc::new((Mutex::new(false), Condvar::new()));
        let fin = Arc::new(CookieDeleteVisitorFinalize {
            done: Arc::clone(&vis_done),
            flush_manager: None,
        });
        let mut visitor = SingularityDomainDeleteVisitor::new(
            clean_dom,
            Arc::clone(&vis_deleted),
            fin,
        );
        if mgr.visit_all_cookies(Some(&mut visitor)) != 0 {
            drop(visitor);
            wait_condvar_flag(&vis_done, rem);
        }
    }

    let _ = mgr.flush_store(None);
    let total = cb_deleted.saturating_add(vis_deleted.load(Ordering::Acquire));
    total.min(u32::MAX as usize) as u32
}

/// Deletes a single Chromium cookie identified by `(domain, name, path)` using `delete_cookies(url, name)`
/// with a fallback exact-match visitor pass.
pub fn delete_single_cookie_cef_sync(
    domain: &str,
    name: &str,
    path: &str,
    timeout: std::time::Duration,
) -> bool {
    let clean_dom = domain.trim().trim_start_matches('.').to_ascii_lowercase();
    let clean_name = name.trim();
    if !is_valid_cookie_domain_token(&clean_dom) || clean_name.is_empty() {
        return false;
    }
    let eff_path = {
        let p = path.trim();
        if p.is_empty() {
            "/".to_string()
        } else if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{}", p)
        }
    };
    let Some(mgr) = cookie_manager_get_global_manager(None) else {
        return false;
    };

    let start = std::time::Instant::now();
    let urls = [
        format!("https://{}{}", clean_dom, eff_path),
        format!("http://{}{}", clean_dom, eff_path),
    ];
    let mut total = delete_cookies_for_urls_sync(&mgr, &urls, Some(clean_name), start, timeout);
    if total == 0 {
        if let Some(rem) = timeout.checked_sub(start.elapsed()) {
            let vis_deleted = Arc::new(AtomicUsize::new(0));
            let vis_done = Arc::new((Mutex::new(false), Condvar::new()));
            let fin = Arc::new(CookieDeleteVisitorFinalize {
                done: Arc::clone(&vis_done),
                flush_manager: None,
            });
            let mut visitor = SingularitySingleCookieDeleteVisitor::new(
                clean_dom,
                clean_name.to_string(),
                eff_path,
                Arc::clone(&vis_deleted),
                fin,
            );
            if mgr.visit_all_cookies(Some(&mut visitor)) != 0 {
                drop(visitor);
                wait_condvar_flag(&vis_done, rem);
            }
            total = total.saturating_add(vis_deleted.load(Ordering::Acquire));
        }
    }

    if total > 0 {
        let _ = mgr.flush_store(None);
    }
    total > 0
}

wrap_cookie_visitor! {
    struct SingularityTimeRangeCookieDeleteVisitor {
        cutoff_unix_secs: i64,
        deleted: Arc<AtomicUsize>,
        _fin: Arc<CookieDeleteVisitorFinalize>,
    }

    impl CookieVisitor {
        fn visit(
            &self,
            cookie: Option<&Cookie>,
            _count: ::std::os::raw::c_int,
            _total: ::std::os::raw::c_int,
            delete_cookie: Option<&mut ::std::os::raw::c_int>,
        ) -> ::std::os::raw::c_int {
            if let Some(c) = cookie {
                let domain = c.domain.to_string();
                let name = c.name.to_string();
                if is_singularity_loopback_session_cookie_cef(&domain, &name) {
                    return 1;
                }
                let created = cef_basetime_to_unix_secs(c.creation.clone());
                let last_access = cef_basetime_to_unix_secs(c.last_access.clone());
                if self.cutoff_unix_secs == i64::MIN
                    || created >= self.cutoff_unix_secs
                    || (created <= 0 && last_access >= self.cutoff_unix_secs)
                {
                    if let Some(del) = delete_cookie {
                        *del = 1;
                    }
                    self.deleted.fetch_add(1, Ordering::Relaxed);
                }
            }
            1
        }
    }
}

/// Clears Chromium cookies created at or after `cutoff_unix_secs` (or ALL web cookies when `None`),
/// always preserving Singularity's own loopback `singularity_sid` session cookie.
pub fn clear_cookies_since_cef(cutoff_unix_secs: Option<i64>) -> usize {
    let cutoff = cutoff_unix_secs.unwrap_or(i64::MIN);
    let Some(mgr) = cookie_manager_get_global_manager(None) else {
        return 0;
    };
    let deleted = Arc::new(AtomicUsize::new(0));
    let done = Arc::new((Mutex::new(false), Condvar::new()));
    let fin = Arc::new(CookieDeleteVisitorFinalize {
        done: Arc::clone(&done),
        flush_manager: None,
    });
    let mut visitor =
        SingularityTimeRangeCookieDeleteVisitor::new(cutoff, Arc::clone(&deleted), fin);
    let visited = mgr.visit_all_cookies(Some(&mut visitor)) != 0;
    // Drop the sole `visitor` / `fin` owner BEFORE waiting on `done` so Drop fires on completion.
    drop(visitor);
    if visited {
        wait_condvar_flag(&done, std::time::Duration::from_millis(2000));
    }
    let _ = mgr.flush_store(None);
    deleted.load(Ordering::Acquire)
}

fn cdp_find_page_target_id(url_hint: Option<&str>) -> Result<String, String> {
    let targets_val = cdp_call_session(
        None,
        "Target.getTargets",
        serde_json::json!({}),
        std::time::Duration::from_millis(800),
        false,
    )?;
    let infos = targets_val
        .get("targetInfos")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "CDP Target.getTargets returned no targetInfos".to_string())?;

    let hint = url_hint.map(str::trim).filter(|s| !s.is_empty());
    let mut exact_match: Option<String> = None;
    let mut prefix_match: Option<String> = None;
    let mut first_web_page: Option<String> = None;
    let mut any_page: Option<String> = None;

    for info in infos {
        if info.get("type").and_then(|v| v.as_str()) != Some("page") {
            continue;
        }
        let Some(tid) = info
            .get("targetId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let url = info.get("url").and_then(|v| v.as_str()).unwrap_or("");
        if any_page.is_none() {
            any_page = Some(tid.to_string());
        }
        if first_web_page.is_none()
            && (starts_with_ignore_ascii_case(url, "https://")
                || starts_with_ignore_ascii_case(url, "http://"))
            && !is_blocked_local_ipc_url(url, 0)
        {
            first_web_page = Some(tid.to_string());
        }
        if let Some(h) = hint {
            if url == h {
                exact_match = Some(tid.to_string());
                break;
            }
            if prefix_match.is_none() && (url.starts_with(h) || h.starts_with(url) && !url.is_empty())
            {
                prefix_match = Some(tid.to_string());
            }
        }
    }

    exact_match
        .or(prefix_match)
        .or(first_web_page)
        .or(any_page)
        .ok_or_else(|| "No active Chromium page target available".to_string())
}

fn cdp_with_page_session<F, R>(url_hint: Option<&str>, f: F) -> Result<R, String>
where
    F: FnOnce(&str) -> Result<R, String>,
{
    let target_id = cdp_find_page_target_id(url_hint)?;
    let attached = cdp_call_session(
        None,
        "Target.attachToTarget",
        serde_json::json!({
            "targetId": target_id,
            "flatten": true
        }),
        std::time::Duration::from_millis(800),
        false,
    )?;
    let session_id = attached
        .get("sessionId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "CDP Target.attachToTarget returned empty sessionId".to_string())?;

    let result = f(&session_id);
    let _ = cdp_call_session(
        None,
        "Target.detachFromTarget",
        serde_json::json!({ "sessionId": session_id }),
        std::time::Duration::from_millis(400),
        false,
    );
    result
}

fn clear_browser_cache_via_cdp() {
    let _ = cdp_with_page_session(None, |session_id| {
        cdp_call_session(
            Some(session_id),
            "Network.clearBrowserCache",
            serde_json::json!({}),
            std::time::Duration::from_millis(1000),
            false,
        )
    });
}

/// Captures a PNG screenshot (base64-encoded) of the target page via flattened CDP session.
pub fn cdp_capture_screenshot_for_url(
    url_hint: Option<&str>,
    full_page: bool,
) -> Result<String, String> {
    cdp_with_page_session(url_hint, |session_id| {
        let val = cdp_call_session(
            Some(session_id),
            "Page.captureScreenshot",
            serde_json::json!({
                "format": "png",
                "captureBeyondViewport": full_page
            }),
            std::time::Duration::from_millis(4000),
            false,
        )?;
        val.get("data")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| "CDP Page.captureScreenshot returned no image data".to_string())
    })
}

/// Evaluates a JavaScript expression on the active/matching page via flattened CDP session.
#[allow(dead_code)]
pub fn cdp_eval_on_active_page(
    url_hint: Option<&str>,
    expression: &str,
) -> Result<serde_json::Value, String> {
    cdp_with_page_session(url_hint, |session_id| {
        cdp_call_session(
            Some(session_id),
            "Runtime.evaluate",
            serde_json::json!({
                "expression": expression,
                "returnByValue": true,
                "awaitPromise": false
            }),
            std::time::Duration::from_millis(1500),
            false,
        )
    })
}

/// Registers an early `document_start` script on a page target via `Page.addScriptToEvaluateOnNewDocument`.
#[allow(dead_code)]
pub fn cdp_add_script_to_evaluate_on_new_document(
    url_hint: Option<&str>,
    source: &str,
) -> Result<String, String> {
    cdp_with_page_session(url_hint, |session_id| {
        let val = cdp_call_session(
            Some(session_id),
            "Page.addScriptToEvaluateOnNewDocument",
            serde_json::json!({ "source": source }),
            std::time::Duration::from_millis(1000),
            false,
        )?;
        Ok(val
            .get("identifier")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string())
    })
}

/// Clears Chromium cookies (optionally restricted to cookies created at/after `cutoff_unix_secs`)
/// and/or HTTP browser cache on explicit user request.
pub fn clear_cookies_and_cache_since_cef(
    clear_cookies: bool,
    clear_cache: bool,
    cutoff_unix_secs: Option<i64>,
) {
    if clear_cookies {
        let _ = clear_cookies_since_cef(cutoff_unix_secs);
    }
    if clear_cache {
        clear_browser_cache_via_cdp();
    }
}

/// Clears Chromium cookies and/or HTTP browser cache on explicit user request.
pub fn clear_all_cookies_and_cache_cef(clear_cookies: bool, clear_cache: bool) {
    clear_cookies_and_cache_since_cef(clear_cookies, clear_cache, None);
}

// =================================================================================================
// Zero-Restart Dynamic Chrome Extensions Bridge (Private In-Process Anonymous Win32 CDP Pipes)
// =================================================================================================

type CdpPendingMap =
    HashMap<u64, std::sync::mpsc::Sender<Result<serde_json::Value, String>>>;

const MAX_CDP_FRAME_BYTES: usize = 4 * 1024 * 1024;
const CDP_WRITE_QUEUE_CAPACITY: usize = 256;
static CDP_WRITE_QUEUE_DEPTH: AtomicUsize = AtomicUsize::new(0);

/// Returns `true` when the CDP pipe write queue is more than 50% full (used by WASAPI audio
/// capture backpressure to drop stale PCM chunks before starving extension/tab RPCs).
pub(crate) fn is_cdp_write_queue_over_half() -> bool {
    CDP_WRITE_QUEUE_DEPTH.load(Ordering::Acquire) > (CDP_WRITE_QUEUE_CAPACITY / 2)
}

fn cdp_try_enqueue_write(
    bridge: &CdpPipeBridge,
    id: u64,
    bytes: Vec<u8>,
) -> Result<(), std::sync::mpsc::TrySendError<(u64, Vec<u8>)>> {
    CDP_WRITE_QUEUE_DEPTH.fetch_add(1, Ordering::AcqRel);
    match bridge.write_tx.try_send((id, bytes)) {
        Ok(()) => Ok(()),
        Err(err) => {
            CDP_WRITE_QUEUE_DEPTH.fetch_sub(1, Ordering::AcqRel);
            Err(err)
        }
    }
}

/// Bounded LRU map for non-extension auto-attached SW sessions waiting for
/// `Runtime.runIfWaitingForDebugger` reply before `Target.detachFromTarget`.
struct AutoDetachLru {
    map: HashMap<u64, String>,
    order: VecDeque<u64>,
}

impl AutoDetachLru {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn insert(&mut self, req_id: u64, sid: String) -> Option<String> {
        let mut evicted_sid = None;
        if self.map.len() >= 256 && !self.map.contains_key(&req_id) {
            if let Some(old_id) = self.order.pop_front() {
                evicted_sid = self.map.remove(&old_id);
            }
        }
        if self.map.contains_key(&req_id) {
            if let Some(pos) = self.order.iter().position(|&id| id == req_id) {
                self.order.remove(pos);
            }
        }
        self.order.push_back(req_id);
        self.map.insert(req_id, sid);
        evicted_sid
    }

    fn remove(&mut self, req_id: &u64) -> Option<String> {
        let sid = self.map.remove(req_id)?;
        if let Some(pos) = self.order.iter().position(|id| id == req_id) {
            self.order.remove(pos);
        }
        Some(sid)
    }

    fn drain_all(&mut self) -> Vec<String> {
        self.order.clear();
        self.map.drain().map(|(_, sid)| sid).collect()
    }
}

fn enqueue_ext_worker_binding_payload(cdp_sid: String, raw_payload: String) {
    static TX: OnceLock<std::sync::mpsc::SyncSender<(String, String)>> = OnceLock::new();
    let tx = TX.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<(String, String)>(128);
        let _ = std::thread::Builder::new()
            .name("singularity-ext-binding".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                while let Ok((sid, payload)) = rx.recv() {
                    handle_ext_worker_binding_payload(&sid, &payload);
                }
            });
        tx
    });
    let _ = tx.try_send((cdp_sid, raw_payload));
}

enum FastLaneCdpTask {
    ResumeAndDetachWebWorker { session_id: String },
    ResumePausedFallback { session_id: String },
}

fn enqueue_fastlane_cdp_task(task: FastLaneCdpTask) {
    static FASTLANE: OnceLock<Arc<(Mutex<VecDeque<FastLaneCdpTask>>, Condvar)>> = OnceLock::new();
    let shared = FASTLANE.get_or_init(|| {
        let s = Arc::new((Mutex::new(VecDeque::<FastLaneCdpTask>::new()), Condvar::new()));
        let worker_s = Arc::clone(&s);
        let _ = std::thread::Builder::new()
            .name("singularity-cdp-fastlane".into())
            .stack_size(256 * 1024)
            .spawn(move || loop {
                let task = {
                    let Ok(mut q) = worker_s.0.lock() else {
                        return;
                    };
                    loop {
                        if let Some(t) = q.pop_front() {
                            break t;
                        }
                        match worker_s.1.wait(q) {
                            Ok(g) => q = g,
                            Err(_) => return,
                        }
                    }
                };
                match task {
                    FastLaneCdpTask::ResumeAndDetachWebWorker { session_id } => {
                        let _ = cdp_call_session(
                            Some(&session_id),
                            "Runtime.runIfWaitingForDebugger",
                            serde_json::json!({}),
                            std::time::Duration::from_millis(800),
                            false,
                        );
                        let _ = cdp_send_fire_and_forget(
                            None,
                            "Target.detachFromTarget",
                            serde_json::json!({ "sessionId": session_id }),
                        );
                    }
                    FastLaneCdpTask::ResumePausedFallback { session_id } => {
                        let _ = cdp_call_session(
                            Some(&session_id),
                            "Debugger.resume",
                            serde_json::json!({}),
                            std::time::Duration::from_millis(800),
                            false,
                        );
                        let _ = cdp_call_session(
                            Some(&session_id),
                            "Debugger.disable",
                            serde_json::json!({}),
                            std::time::Duration::from_millis(800),
                            false,
                        );
                    }
                }
            });
        s
    });
    if let Ok(mut q) = shared.0.lock() {
        if q.len() < 256 {
            q.push_back(task);
            shared.1.notify_one();
        }
    }
}

fn extract_cdp_id_from_prefix(prefix: &[u8]) -> Option<u64> {
    let needle = b"\"id\"";
    let pos = prefix.windows(needle.len()).position(|w| w == needle)?;
    let mut i = pos + needle.len();
    while i < prefix.len() && prefix[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= prefix.len() || prefix[i] != b':' {
        return None;
    }
    i += 1;
    while i < prefix.len() && prefix[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    while i < prefix.len() && prefix[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None;
    }
    std::str::from_utf8(&prefix[start..i]).ok()?.parse::<u64>().ok()
}

/// RAII wrapper for a Win32 `HANDLE` that always invokes `CloseHandle` on `Drop`.
struct OwnedHandle {
    raw: usize,
}

impl OwnedHandle {
    fn from_raw(ptr: *mut core::ffi::c_void) -> Option<Self> {
        let raw = ptr as usize;
        // Reject NULL and Win32 INVALID_HANDLE_VALUE ((HANDLE)-1 == usize::MAX).
        if raw == 0 || raw == usize::MAX {
            None
        } else {
            Some(Self { raw })
        }
    }

    fn as_ptr(&self) -> *mut core::ffi::c_void {
        self.raw as *mut core::ffi::c_void
    }

    fn raw_usize(&self) -> usize {
        self.raw
    }

    /// Transfers ownership of the raw handle to Chromium (`--remote-debugging-io-pipes`) without closing.
    fn into_raw(self) -> usize {
        let raw = self.raw;
        std::mem::forget(self);
        raw
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.raw != 0 && self.raw != usize::MAX {
            unsafe {
                let _ = CloseHandle(self.raw as *mut core::ffi::c_void);
            }
            self.raw = 0;
        }
    }
}

struct ExtWorkerSinkConfig {
    bind_port: u16,
    sink: CefEventSink,
    kill_switch: Arc<AtomicSocketKillSwitch>,
}

static EXT_WORKER_SINK: OnceLock<Mutex<Option<ExtWorkerSinkConfig>>> = OnceLock::new();
static EXT_WORKER_SESSIONS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn ext_worker_sessions_set() -> &'static Mutex<HashSet<String>> {
    EXT_WORKER_SESSIONS.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Registers the active browser window sink used by the Chromium CDP extension
/// Service Worker / Background Page bridge (`__sgSwBridge`).
pub fn register_ext_worker_sink_cef(
    bind_port: u16,
    sink: CefEventSink,
    kill_switch: Arc<AtomicSocketKillSwitch>,
) {
    let lock = EXT_WORKER_SINK.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some(ExtWorkerSinkConfig {
            bind_port,
            sink,
            kill_switch,
        });
    }
}

fn handle_ext_worker_binding_payload(cdp_sid: &str, raw_payload: &str) {
    if raw_payload.is_empty() || raw_payload.len() > 65_536 {
        return;
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_payload) else {
        return;
    };
    let op = val.get("op").and_then(|v| v.as_str()).unwrap_or("");
    if op == "tab_capture_start" {
        let session_id = val
            .get("sessionId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if !cdp_sid.is_empty() && is_valid_tab_capture_session_id(session_id) {
            register_cdp_tab_capture_session(cdp_sid, session_id);
            let target_cdp_sid = cdp_sid.to_string();
            let sid_cb = session_id.to_string();
            let consecutive_errors = Arc::new(AtomicUsize::new(0));
            let _ = crate::wasapi_loopback::start_wasapi_loopback_capture(
                session_id.to_string(),
                Arc::new(move |sample_rate, channels, pcm_b64| {
                    let still_attached = ext_worker_sessions_set()
                        .lock()
                        .map(|reg| reg.contains(&target_cdp_sid))
                        .unwrap_or(false);
                    if !still_attached {
                        return false;
                    }
                    let Ok(payload_str) = serde_json::to_string(&serde_json::json!({
                        "sessionId": sid_cb,
                        "sampleRate": sample_rate,
                        "channels": channels,
                        "pcm": pcm_b64,
                    })) else {
                        return true;
                    };
                    let Ok(json_lit) = serde_json::to_string(&payload_str) else {
                        return true;
                    };
                    let expr = format!(
                        "try{{globalThis.__sgTabCaptureOnPcm&&globalThis.__sgTabCaptureOnPcm({})}}catch(_){{}}",
                        json_lit
                    );
                    match cdp_call_session(
                        Some(&target_cdp_sid),
                        "Runtime.evaluate",
                        serde_json::json!({
                            "expression": expr,
                            "silent": true,
                            "returnByValue": false
                        }),
                        std::time::Duration::from_millis(500),
                        false,
                    ) {
                        Ok(_) => {
                            consecutive_errors.store(0, Ordering::Relaxed);
                            true
                        }
                        Err(_) => {
                            let errs = consecutive_errors.fetch_add(1, Ordering::AcqRel) + 1;
                            errs < 3
                        }
                    }
                }),
            );
        }
        return;
    }
    if op == "tab_capture_stop" {
        let session_id = val
            .get("sessionId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if is_valid_tab_capture_session_id(session_id) {
            unregister_cdp_tab_capture_session(session_id);
            crate::wasapi_loopback::stop_wasapi_loopback_capture(session_id);
        }
        return;
    }

    if op == "ext_offscreen_created" {
        nudge_ext_worker_sync_for_offscreen_immediate_cef();
        return;
    }

    let (bind_port, sink, kill_switch) = {
        let Some(lock) = EXT_WORKER_SINK.get() else {
            return;
        };
        let Ok(guard) = lock.lock() else {
            return;
        };
        let Some(ref cfg) = *guard else {
            return;
        };
        (cfg.bind_port, Arc::clone(&cfg.sink), Arc::clone(&cfg.kill_switch))
    };

    match op {
        "tabs_create" | "tabs_update" | "windows_create" | "open_options" => {
            let raw_url = val
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if raw_url.is_empty()
                || raw_url.len() > 4096
                || raw_url.bytes().any(|b| b < 0x20 || b == 0x7F)
            {
                return;
            }
            if starts_with_ignore_ascii_case(raw_url, "chrome-extension://") {
                if !is_blocked_local_ipc_url(raw_url, bind_port) {
                    (sink)(CefCallbackEvent::OpenExtensionUrl {
                        url: raw_url.to_string(),
                    });
                }
            } else if parse_http_host_port(raw_url).is_some()
                && !is_blocked_local_ipc_url(raw_url, bind_port)
                && !is_url_blocked_by_kill_switch(false, raw_url, &kill_switch)
            {
                let active = val
                    .get("active")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                (sink)(CefCallbackEvent::OpenNewTab {
                    url: raw_url.to_string(),
                    background: !active,
                    from_ui: false,
                });
            }
        }
        "tabs_reload" => {
            let bypass_cache = val
                .get("bypassCache")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (sink)(CefCallbackEvent::ReloadActiveTab { bypass_cache });
        }
        "tabs_mute" => {
            let tab_id = val.get("tabId").and_then(|v| v.as_u64()).unwrap_or(0);
            let muted = val.get("muted").and_then(|v| v.as_bool()).unwrap_or(false);
            (sink)(CefCallbackEvent::SetTabAudioMuted { tab_id, muted });
        }
        _ => {}
    }
}

fn is_extension_script_or_worklet_url(url: &str) -> bool {
    let trimmed = url.trim();
    let base = trimmed.split(['?', '#']).next().unwrap_or(trimmed).as_bytes();
    let ends_ci = |suffix: &[u8]| {
        base.len() >= suffix.len()
            && base[base.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
    };
    ends_ci(b".js") || ends_ci(b".mjs") || ends_ci(b".cjs") || ends_ci(b".wasm")
}

fn dispatch_cdp_frame(
    body: &[u8],
    pending: &Arc<Mutex<CdpPendingMap>>,
    auto_detach: &Arc<Mutex<AutoDetachLru>>,
) {
    if body.is_empty() {
        return;
    }
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
        if let Some(id) = val.get("id").and_then(|v| v.as_u64()) {
            // Race-free non-extension SW cleanup: only detach the auto-attached session AFTER
            // Chromium confirms `Runtime.runIfWaitingForDebugger` has been processed.
            if let Some(detach_sid) = auto_detach.lock().ok().and_then(|mut m| m.remove(&id)) {
                let _ = cdp_send_fire_and_forget(
                    None,
                    "Target.detachFromTarget",
                    serde_json::json!({ "sessionId": detach_sid }),
                );
                return;
            }
            let reply = if let Some(err) = val.get("error") {
                let msg = err
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("CDP command error")
                    .to_string();
                Err(msg)
            } else {
                Ok(val
                    .get("result")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({})))
            };
            if let Ok(mut map) = pending.lock() {
                if let Some(tx) = map.remove(&id) {
                    let _ = tx.send(reply);
                }
            }
            return;
        }
        let method = val.get("method").and_then(|v| v.as_str()).unwrap_or("");
        match method {
            "Runtime.bindingCalled" => {
                let sid = val.get("sessionId").and_then(|v| v.as_str()).unwrap_or("");
                let is_known_ext_session = !sid.is_empty()
                    && ext_worker_sessions_set()
                        .lock()
                        .map(|s| s.contains(sid))
                        .unwrap_or(false);
                if is_known_ext_session {
                    if let Some(params) = val.get("params") {
                        if params.get("name").and_then(|v| v.as_str()) == Some("__sgSwBridge") {
                            if let Some(payload) = params.get("payload").and_then(|v| v.as_str()) {
                                enqueue_ext_worker_binding_payload(
                                    sid.to_string(),
                                    payload.to_string(),
                                );
                            }
                        }
                    }
                }
            }
            "Debugger.paused" => {
                let sid = val.get("sessionId").and_then(|v| v.as_str()).unwrap_or("");
                if !sid.is_empty() {
                    let is_ext_session = ext_worker_sessions_set()
                        .lock()
                        .map(|s| s.contains(sid))
                        .unwrap_or(false);
                    if is_ext_session {
                        enqueue_cdp_paused(CdpPausedEvent {
                            session_id: sid.to_string(),
                        });
                    } else {
                        enqueue_fastlane_cdp_task(FastLaneCdpTask::ResumePausedFallback {
                            session_id: sid.to_string(),
                        });
                    }
                }
            }
            "Target.attachedToTarget" => {
                if let Some(params) = val.get("params") {
                    let sid = params
                        .get("sessionId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if !sid.is_empty() {
                        let waiting = params
                            .get("waitingForDebugger")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        let info = params.get("targetInfo");
                        let target_id = info
                            .and_then(|i| i.get("targetId"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let target_type = info
                            .and_then(|i| i.get("type"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let target_url = info
                            .and_then(|i| i.get("url"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        // CRITICAL: `Target.attachToTarget` for manual `page` sessions (e.g.
                        // `freeze_tab_via_cdp`, `unfreeze_tab_via_cdp`, screenshots, cache clear)
                        // ALSO emits `Target.attachedToTarget` BEFORE returning `{ result: { sessionId } }`.
                        // Strictly restrict auto-attach handling to `service_worker`/`background_page`
                        // targets so manual page sessions are NEVER detached out from under callers!
                        let is_auto_worker =
                            target_type == "service_worker" || target_type == "background_page";
                        if !is_auto_worker {
                            return;
                        }
                        if !starts_with_ignore_ascii_case(&target_url, "chrome-extension://") {
                            let is_ambiguous_bg_page = target_type == "background_page"
                                && (target_url.is_empty()
                                    || starts_with_ignore_ascii_case(&target_url, "about:"));
                            if !is_ambiguous_bg_page {
                                let is_definite_web = !target_url.is_empty()
                                    && !starts_with_ignore_ascii_case(&target_url, "about:");
                                if !waiting {
                                    if is_definite_web {
                                        let _ = cdp_send_fire_and_forget(
                                            None,
                                            "Target.detachFromTarget",
                                            serde_json::json!({ "sessionId": sid }),
                                        );
                                    }
                                    return;
                                }
                                // Fast-lane definite non-extension website Service Workers (never
                                // block behind 1.2s-3.5s extension RPCs in `singularity-ext-sw-sync`).
                                if is_definite_web {
                                    if let Some(req_id) = cdp_send_fire_and_forget_with_id(
                                        Some(sid),
                                        "Runtime.runIfWaitingForDebugger",
                                        serde_json::json!({}),
                                    ) {
                                        let evicted = auto_detach
                                            .lock()
                                            .ok()
                                            .and_then(|mut map| map.insert(req_id, sid.to_string()));
                                        if let Some(ev_sid) = evicted {
                                            let _ = cdp_send_fire_and_forget(
                                                None,
                                                "Target.detachFromTarget",
                                                serde_json::json!({ "sessionId": ev_sid }),
                                            );
                                        }
                                        return;
                                    }
                                    enqueue_fastlane_cdp_task(
                                        FastLaneCdpTask::ResumeAndDetachWebWorker {
                                            session_id: sid.to_string(),
                                        },
                                    );
                                    return;
                                }
                            }
                        }
                        enqueue_cdp_attached_target(CdpAttachedEvent {
                            session_id: sid.to_string(),
                            target_id,
                            target_type,
                            url: target_url,
                            waiting_for_debugger: waiting,
                        });
                    }
                }
            }
            "Target.targetCreated" => {
                // Only react to brand-new extension targets (never `Target.targetInfoChanged`,
                // which fires on every title change and attach/detach flip causing a CDP storm).
                if let Some(info) = val.get("params").and_then(|p| p.get("targetInfo")) {
                    let kind = info.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    let url = info.get("url").and_then(|v| v.as_str()).unwrap_or("");
                    if kind == "other" && is_extension_script_or_worklet_url(url) {
                        return;
                    }
                    let is_ambiguous_bg_page = kind == "background_page"
                        && (url.is_empty() || starts_with_ignore_ascii_case(url, "about:"));
                    let auto_owned = (kind == "service_worker" || kind == "background_page")
                        && !is_ambiguous_bg_page
                        && CDP_AUTO_ATTACH_ACTIVE.load(Ordering::Acquire);
                    if !auto_owned
                        && (kind == "service_worker"
                            || kind == "background_page"
                            || kind == "worker"
                            || kind == "page"
                            || kind == "other")
                        && (starts_with_ignore_ascii_case(url, "chrome-extension://")
                            || is_ambiguous_bg_page)
                    {
                        nudge_ext_worker_sync_for_offscreen_cef();
                    }
                }
            }
            "Target.detachedFromTarget" => {
                if let Some(sid) = val
                    .get("params")
                    .and_then(|p| p.get("sessionId"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    if let Ok(mut reg) = ext_worker_sessions_set().lock() {
                        reg.remove(sid);
                    }
                    stop_cdp_tab_capture_sessions(sid);
                }
            }
            _ => {}
        }
    }
}

struct CdpPipeBridge {
    write_tx: std::sync::mpsc::SyncSender<(u64, Vec<u8>)>,
    chrome_io_arg: String,
    pending: Arc<Mutex<CdpPendingMap>>,
    auto_detach_on_reply: Arc<Mutex<AutoDetachLru>>,
    next_id: AtomicU64,
    alive: Arc<AtomicBool>,
    chrome_read_raw: AtomicUsize,
    chrome_write_raw: AtomicUsize,
}

static CDP_PIPE_BRIDGE: OnceLock<RwLock<Option<Arc<CdpPipeBridge>>>> = OnceLock::new();
static DYNAMIC_EXTENSIONS_ACTIVE: AtomicBool = AtomicBool::new(false);

fn cdp_bridge_slot() -> &'static RwLock<Option<Arc<CdpPipeBridge>>> {
    CDP_PIPE_BRIDGE.get_or_init(|| RwLock::new(None))
}

fn current_cdp_bridge() -> Option<Arc<CdpPipeBridge>> {
    cdp_bridge_slot()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

fn mark_cdp_pipe_handles_transferred() {
    if let Some(bridge) = current_cdp_bridge() {
        bridge.chrome_read_raw.store(0, Ordering::Release);
        bridge.chrome_write_raw.store(0, Ordering::Release);
    }
}

fn teardown_cdp_pipe_bridge() {
    let taken = {
        let mut slot = cdp_bridge_slot()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        slot.take()
    };
    if let Some(bridge) = taken {
        bridge.alive.store(false, Ordering::Release);
        if let Ok(mut map) = bridge.pending.lock() {
            for (_, tx) in map.drain() {
                let _ = tx.send(Err("CDP pipe bridge torn down".into()));
            }
        }
        if let Ok(mut map) = bridge.auto_detach_on_reply.lock() {
            let _ = map.drain_all();
        }
        CDP_WRITE_QUEUE_DEPTH.store(0, Ordering::Release);
        let cr = bridge.chrome_read_raw.swap(0, Ordering::AcqRel);
        if cr != 0 && cr != usize::MAX {
            unsafe {
                let _ = CloseHandle(cr as *mut core::ffi::c_void);
            }
        }
        let cw = bridge.chrome_write_raw.swap(0, Ordering::AcqRel);
        if cw != 0 && cw != usize::MAX {
            unsafe {
                let _ = CloseHandle(cw as *mut core::ffi::c_void);
            }
        }
        drop(bridge);
    }
}

fn init_cdp_pipe_bridge() -> Option<Arc<CdpPipeBridge>> {
    if let Some(existing) = current_cdp_bridge() {
        if existing.alive.load(Ordering::Acquire) {
            return Some(existing);
        }
    }

    let mut raw_chrome_read: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut raw_rust_write: *mut core::ffi::c_void = std::ptr::null_mut();
    if unsafe {
        CreatePipe(
            &mut raw_chrome_read,
            &mut raw_rust_write,
            std::ptr::null(),
            262_144,
        )
    } == 0
    {
        return None;
    }
    let chrome_read = OwnedHandle::from_raw(raw_chrome_read)?;
    let rust_write = OwnedHandle::from_raw(raw_rust_write)?;

    let mut raw_rust_read: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut raw_chrome_write: *mut core::ffi::c_void = std::ptr::null_mut();
    if unsafe {
        CreatePipe(
            &mut raw_rust_read,
            &mut raw_chrome_write,
            std::ptr::null(),
            262_144,
        )
    } == 0
    {
        return None;
    }
    let rust_read = OwnedHandle::from_raw(raw_rust_read)?;
    let chrome_write = OwnedHandle::from_raw(raw_chrome_write)?;

    let cr_val = chrome_read.raw_usize();
    let cw_val = chrome_write.raw_usize();
    if cr_val > u32::MAX as usize || cw_val > u32::MAX as usize {
        // All 4 OwnedHandles close automatically on Drop.
        return None;
    }

    let pending: Arc<Mutex<CdpPendingMap>> = Arc::new(Mutex::new(HashMap::new()));
    let auto_detach_on_reply: Arc<Mutex<AutoDetachLru>> =
        Arc::new(Mutex::new(AutoDetachLru::new()));
    let alive = Arc::new(AtomicBool::new(true));
    let (write_tx, write_rx) =
        std::sync::mpsc::sync_channel::<(u64, Vec<u8>)>(CDP_WRITE_QUEUE_CAPACITY);

    // Dedicated bounded writer thread so blocking Win32 `WriteFile` NEVER stalls the UI thread.
    let writer_pending = Arc::clone(&pending);
    let writer_alive = Arc::clone(&alive);
    if std::thread::Builder::new()
        .name("singularity-cdp-writer".into())
        .spawn(move || {
            let write_handle = rust_write;
            let h = write_handle.as_ptr();
            while let Ok((req_id, bytes)) = write_rx.recv() {
                let cur = CDP_WRITE_QUEUE_DEPTH.load(Ordering::Acquire);
                if cur > 0 {
                    let _ = atomic_usize_saturating_dec(&CDP_WRITE_QUEUE_DEPTH);
                }
                let mut offset = 0usize;
                let mut failed = false;
                while offset < bytes.len() {
                    let mut written: u32 = 0;
                    let remaining = (bytes.len() - offset).min(u32::MAX as usize) as u32;
                    let ok = unsafe {
                        WriteFile(
                            h,
                            bytes.as_ptr().add(offset),
                            remaining,
                            &mut written,
                            std::ptr::null_mut(),
                        )
                    };
                    if ok == 0 || written == 0 {
                        failed = true;
                        break;
                    }
                    offset += written as usize;
                }
                if failed {
                    writer_alive.store(false, Ordering::Release);
                    if let Ok(mut map) = writer_pending.lock() {
                        if let Some(tx) = map.remove(&req_id) {
                            let _ = tx
                                .send(Err("Failed writing CDP frame to Chromium pipe".into()));
                        }
                        for (_, tx) in map.drain() {
                            let _ = tx.send(Err("CDP pipe write failed".into()));
                        }
                    }
                    break;
                }
            }
            // `write_handle` drops here and calls `CloseHandle`.
        })
        .is_err()
    {
        return None;
    }

    let reader_pending = Arc::clone(&pending);
    let reader_auto_detach = Arc::clone(&auto_detach_on_reply);
    let reader_alive = Arc::clone(&alive);
    if std::thread::Builder::new()
        .name("singularity-cdp-reader".into())
        .spawn(move || {
            let read_handle = rust_read;
            let h = read_handle.as_ptr();
            let mut chunk = [0u8; 4096];
            let mut acc: Vec<u8> = Vec::with_capacity(8192);
            let mut discarding_oversized = false;
            let mut oversized_id: Option<u64> = None;
            loop {
                let mut nread: u32 = 0;
                let ok = unsafe {
                    ReadFile(
                        h,
                        chunk.as_mut_ptr(),
                        chunk.len() as u32,
                        &mut nread,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 || nread == 0 {
                    break;
                }
                let n = (nread as usize).min(chunk.len());
                let mut slice = &chunk[..n];
                while !slice.is_empty() {
                    if discarding_oversized {
                        // Drain oversized frame bytes up to the terminating `\0` so all
                        // subsequent CDP frames stay strictly synchronized.
                        if let Some(nul_pos) = slice.iter().position(|&b| b == 0) {
                            if let Some(id) = oversized_id.take() {
                                if let Ok(mut map) = reader_pending.lock() {
                                    if let Some(tx) = map.remove(&id) {
                                        let _ = tx.send(Err(
                                            "CDP response exceeded MAX_CDP_FRAME_BYTES".into(),
                                        ));
                                    }
                                }
                            }
                            discarding_oversized = false;
                            slice = &slice[nul_pos + 1..];
                        } else {
                            slice = &[];
                        }
                        continue;
                    }
                    if let Some(nul_pos) = slice.iter().position(|&b| b == 0) {
                        let part = &slice[..nul_pos];
                        if acc.len().saturating_add(part.len()) <= MAX_CDP_FRAME_BYTES {
                            acc.extend_from_slice(part);
                            dispatch_cdp_frame(&acc, &reader_pending, &reader_auto_detach);
                        } else {
                            let prefix_len = acc.len().min(256);
                            let id = extract_cdp_id_from_prefix(&acc[..prefix_len])
                                .or_else(|| extract_cdp_id_from_prefix(&part[..part.len().min(256)]));
                            if let Some(id) = id {
                                if let Ok(mut map) = reader_pending.lock() {
                                    if let Some(tx) = map.remove(&id) {
                                        let _ = tx.send(Err(
                                            "CDP response exceeded MAX_CDP_FRAME_BYTES".into(),
                                        ));
                                    }
                                }
                            }
                        }
                        acc.clear();
                        slice = &slice[nul_pos + 1..];
                    } else {
                        if acc.len().saturating_add(slice.len()) > MAX_CDP_FRAME_BYTES {
                            let prefix_len = acc.len().min(256);
                            oversized_id = extract_cdp_id_from_prefix(&acc[..prefix_len])
                                .or_else(|| {
                                    extract_cdp_id_from_prefix(&slice[..slice.len().min(256)])
                                });
                            acc.clear();
                            acc.shrink_to(8192);
                            discarding_oversized = true;
                        } else {
                            acc.extend_from_slice(slice);
                        }
                        slice = &[];
                    }
                }
            }
            reader_alive.store(false, Ordering::Release);
            if let Ok(mut map) = reader_pending.lock() {
                for (_, tx) in map.drain() {
                    let _ = tx.send(Err("CDP pipe closed".into()));
                }
            }
            if let Ok(mut map) = reader_auto_detach.lock() {
                let _ = map.drain_all();
            }
            // `read_handle` drops here and calls `CloseHandle`.
        })
        .is_err()
    {
        // Dropping `write_tx` signals the writer thread to exit and close `rust_write`;
        // `chrome_read` and `chrome_write` drop and close automatically.
        return None;
    }

    // Ownership of Chromium's pipe ends transfers to Chromium's in-process DevTools pipe
    // handler once `cef::initialize` succeeds; keep raw handles until then so teardown on
    // `cef::initialize` failure closes them cleanly without leaking pipes or threads.
    let cr_owned = chrome_read.into_raw();
    let cw_owned = chrome_write.into_raw();

    let bridge = Arc::new(CdpPipeBridge {
        write_tx,
        chrome_io_arg: format!("{},{}", cr_owned as u32, cw_owned as u32),
        pending,
        auto_detach_on_reply,
        next_id: AtomicU64::new(1),
        alive,
        chrome_read_raw: AtomicUsize::new(cr_owned),
        chrome_write_raw: AtomicUsize::new(cw_owned),
    });
    let mut slot = cdp_bridge_slot()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    *slot = Some(Arc::clone(&bridge));
    Some(bridge)
}

fn cdp_pipe_io_arg() -> Option<String> {
    current_cdp_bridge().map(|b| b.chrome_io_arg.clone())
}

fn cdp_send_fire_and_forget_with_id(
    session_id: Option<&str>,
    method: &str,
    params: serde_json::Value,
) -> Option<u64> {
    let bridge = current_cdp_bridge()?;
    if !bridge.alive.load(Ordering::Acquire) {
        return None;
    }
    let id = bridge.next_id.fetch_add(1, Ordering::Relaxed);
    let payload = if let Some(sid) = session_id {
        serde_json::json!({
            "id": id,
            "sessionId": sid,
            "method": method,
            "params": params,
        })
    } else {
        serde_json::json!({
            "id": id,
            "method": method,
            "params": params,
        })
    };
    let mut bytes = serde_json::to_vec(&payload).ok()?;
    bytes.push(0u8);
    cdp_try_enqueue_write(&bridge, id, bytes).ok().map(|()| id)
}

fn cdp_send_fire_and_forget(
    session_id: Option<&str>,
    method: &str,
    params: serde_json::Value,
) -> bool {
    cdp_send_fire_and_forget_with_id(session_id, method, params).is_some()
}

/// Non-destructive Win32 message-queue heartbeat (`PeekMessageW` with `PM_NOREMOVE = 0`).
/// Updates Windows' internal `THREADINFO::timeLastRead` so DWM never marks Singularity
/// "Not Responding" while waiting for a brief synchronous CEF/CDP round-trip, leaving
/// posted/queued `WM_*` messages untouched (Win32 may still deliver pending inter-thread
/// `SendMessage` calls, which is safe here since callers hold no UI `RefCell` borrows).
fn win32_ui_heartbeat_peek() {
    #[repr(C)]
    struct Win32Msg {
        hwnd: *mut core::ffi::c_void,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt_x: i32,
        pt_y: i32,
        lprivate: u32,
    }
    #[link(name = "user32")]
    extern "system" {
        fn PeekMessageW(
            lp_msg: *mut Win32Msg,
            hwnd: *mut core::ffi::c_void,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
            w_remove_msg: u32,
        ) -> i32;
    }
    let mut msg = Win32Msg {
        hwnd: std::ptr::null_mut(),
        message: 0,
        wparam: 0,
        lparam: 0,
        time: 0,
        pt_x: 0,
        pt_y: 0,
        lprivate: 0,
    };
    unsafe {
        let _ = PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, 0);
    }
}

fn cdp_call(
    method: &str,
    params: serde_json::Value,
    timeout: std::time::Duration,
    pump_ui: bool,
) -> Result<serde_json::Value, String> {
    cdp_call_session(None, method, params, timeout, pump_ui)
}

fn cdp_call_session(
    session_id: Option<&str>,
    method: &str,
    params: serde_json::Value,
    timeout: std::time::Duration,
    pump_ui: bool,
) -> Result<serde_json::Value, String> {
    if pump_ui && IN_CEF_PUMP.with(|f| f.get()) {
        return Err(format!(
            "CDP '{}' refused inside re-entrant CEF pump",
            method
        ));
    }
    let bridge = current_cdp_bridge()
        .ok_or_else(|| "CDP pipe bridge not initialized".to_string())?;
    if !bridge.alive.load(Ordering::Acquire) {
        return Err("CDP pipe is closed".into());
    }

    let id = bridge.next_id.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = std::sync::mpsc::channel();
    {
        let mut map = bridge
            .pending
            .lock()
            .map_err(|_| "CDP pending lock poisoned".to_string())?;
        if !bridge.alive.load(Ordering::Acquire) {
            return Err("CDP pipe is closed".into());
        }
        map.insert(id, tx);
    }

    let payload = if let Some(sid) = session_id {
        serde_json::json!({
            "id": id,
            "sessionId": sid,
            "method": method,
            "params": params,
        })
    } else {
        serde_json::json!({
            "id": id,
            "method": method,
            "params": params,
        })
    };
    let mut bytes = match serde_json::to_vec(&payload) {
        Ok(b) => b,
        Err(e) => {
            if let Ok(mut map) = bridge.pending.lock() {
                map.remove(&id);
            }
            return Err(e.to_string());
        }
    };
    bytes.push(0u8);

    // Non-blocking enqueue to the dedicated bounded CDP writer thread (never blocks the UI thread).
    if let Err(err) = cdp_try_enqueue_write(&bridge, id, bytes) {
        if let Ok(mut map) = bridge.pending.lock() {
            map.remove(&id);
        }
        return Err(match err {
            std::sync::mpsc::TrySendError::Full(_) => {
                "CDP writer queue full (pipe backpressure)".into()
            }
            std::sync::mpsc::TrySendError::Disconnected(_) => {
                "CDP pipe writer disconnected".into()
            }
        });
    }

    if pump_ui {
        let start = std::time::Instant::now();
        let mut last_peek = start;
        loop {
            match rx.try_recv() {
                Ok(res) => return res,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    return Err("CDP pipe reader disconnected".into());
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
            if start.elapsed() >= timeout {
                if let Ok(mut map) = bridge.pending.lock() {
                    map.remove(&id);
                }
                return Err(format!(
                    "CDP '{}' timed out after {}ms",
                    method,
                    timeout.as_millis()
                ));
            }
            if last_peek.elapsed() >= std::time::Duration::from_millis(50) {
                win32_ui_heartbeat_peek();
                last_peek = std::time::Instant::now();
            }
            pump_cef_message_loop();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    } else {
        match rx.recv_timeout(timeout) {
            Ok(res) => res,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if let Ok(mut map) = bridge.pending.lock() {
                    map.remove(&id);
                }
                Err(format!(
                    "CDP '{}' timed out after {}ms",
                    method,
                    timeout.as_millis()
                ))
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err("CDP pipe reader disconnected".into())
            }
        }
    }
}

struct FrozenTabEntry {
    gen_id: u64,
    target_id: Option<String>,
}

fn frozen_tab_registry() -> &'static Mutex<HashMap<(u64, u64), FrozenTabEntry>> {
    static REGISTRY: OnceLock<Mutex<HashMap<(u64, u64), FrozenTabEntry>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

type FrozenTabOpLocksMap = Mutex<HashMap<(u64, u64), Arc<Mutex<()>>>>;

fn frozen_tab_op_locks() -> &'static FrozenTabOpLocksMap {
    static LOCKS: OnceLock<FrozenTabOpLocksMap> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn frozen_tab_op_lock(key: (u64, u64)) -> Arc<Mutex<()>> {
    let mut locks = frozen_tab_op_locks()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    Arc::clone(locks.entry(key).or_insert_with(|| Arc::new(Mutex::new(()))))
}

struct FreezeTabJob {
    window_key: u64,
    tab_id: u64,
    gen_id: u64,
    expected_url: String,
    ui_port: u16,
    excluded: HashSet<String>,
    excluded_urls: Vec<String>,
    snapshot_root: Option<PathBuf>,
    tab_hwnd: isize,
    tab_op_lock: Arc<Mutex<()>>,
}

static FREEZE_QUEUED_COUNT: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn atomic_usize_saturating_dec(counter: &AtomicUsize) -> usize {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_sub(1);
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(prev) => return prev,
            Err(actual) => cur = actual,
        }
    }
}

fn freeze_worker_sender() -> &'static std::sync::mpsc::SyncSender<FreezeTabJob> {
    static SENDER: OnceLock<std::sync::mpsc::SyncSender<FreezeTabJob>> = OnceLock::new();
    SENDER.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<FreezeTabJob>(32);
        let _ = std::thread::Builder::new()
            .name("sg-cdp-freeze".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    let queued_before = atomic_usize_saturating_dec(&FREEZE_QUEUED_COUNT);
                    run_freeze_tab_job(job, queued_before);
                }
            });
        tx
    })
}

fn run_freeze_tab_job(job: FreezeTabJob, queued_depth: usize) {
    let FreezeTabJob {
        window_key,
        tab_id,
        gen_id,
        expected_url,
        ui_port,
        excluded,
        excluded_urls,
        snapshot_root,
        tab_hwnd,
        tab_op_lock,
    } = job;
    let key = (window_key, tab_id);

    // Skip the blind settle sleep when the tab HWND is already hidden (`SW_HIDE`); only wait
    // briefly for `document.visibilityState === "hidden"` to propagate when still visible.
    let already_hidden =
        tab_hwnd != 0 && unsafe { IsWindowVisible(tab_hwnd as *mut core::ffi::c_void) == 0 };
    if !already_hidden {
        std::thread::sleep(std::time::Duration::from_millis(150));
    }

    let still_current = || -> bool {
        frozen_tab_registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .is_some_and(|e| e.gen_id == gen_id)
    };
    if !still_current() {
        return;
    }
    let Some(target_id) =
        cdp_find_exact_tab_target_id(&expected_url, ui_port, &excluded, &excluded_urls, true)
    else {
        return;
    };
    if !still_current() {
        return;
    }
    let Ok(attached) = cdp_call_session(
        None,
        "Target.attachToTarget",
        serde_json::json!({
            "targetId": target_id,
            "flatten": true
        }),
        std::time::Duration::from_millis(800),
        false,
    ) else {
        return;
    };
    let Some(session_id) = attached
        .get("sessionId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        return;
    };
    if let Ok(mut reg) = frozen_tab_registry().lock() {
        if let Some(entry) = reg.get_mut(&key) {
            if entry.gen_id == gen_id {
                entry.target_id = Some(target_id.clone());
            }
        }
    }

    // Stage 2 proactive zero-RAM disk snapshot (strictly skipped in private mode).
    // Skip expensive `Page.captureScreenshot(fromSurface: true)` when tab HWND is hidden
    // (`SW_HIDE` / not visible) or when >4 freezes are queued, while still capturing scroll
    // and non-sensitive form state via `CDP_CAPTURE_TAB_STATE_JS`.
    if let Some(root_dir) = snapshot_root {
        if still_current() {
            let mut snap_title = String::new();
            let mut snap_sx = 0u32;
            let mut snap_sy = 0u32;
            let mut snap_fields: Vec<crate::tab_snapshot::SavedFormField> = Vec::new();
            if let Ok(eval_res) = cdp_call_session(
                Some(&session_id),
                "Runtime.evaluate",
                serde_json::json!({
                    "expression": crate::tab_snapshot::CDP_CAPTURE_TAB_STATE_JS,
                    "returnByValue": true,
                    "silent": true
                }),
                std::time::Duration::from_millis(350),
                false,
            ) {
                if let Some(val) = eval_res.get("result").and_then(|r| r.get("value")) {
                    if let Some(t) = val.get("title").and_then(|v| v.as_str()) {
                        snap_title = t.to_string();
                    }
                    snap_sx = val
                        .get("scroll_x")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0)
                        .min(u32::MAX as u64) as u32;
                    snap_sy = val
                        .get("scroll_y")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0)
                        .min(u32::MAX as u64) as u32;
                    if let Some(arr) = val.get("form_fields") {
                        if let Ok(parsed) = serde_json::from_value::<
                            Vec<crate::tab_snapshot::SavedFormField>,
                        >(arr.clone())
                        {
                            snap_fields = parsed;
                        }
                    }
                }
            }
            let hwnd_visible = tab_hwnd != 0
                && unsafe { IsWindowVisible(tab_hwnd as *mut core::ffi::c_void) != 0 };
            let allow_screenshot = hwnd_visible && queued_depth <= 4;
            let jpeg_bytes = if allow_screenshot && still_current() {
                cdp_call_session(
                    Some(&session_id),
                    "Page.captureScreenshot",
                    serde_json::json!({
                        "format": "jpeg",
                        "quality": 45,
                        "fromSurface": true,
                        "optimizeForSpeed": true
                    }),
                    std::time::Duration::from_millis(500),
                    false,
                )
                .ok()
                .and_then(|v| {
                    v.get("data")
                        .and_then(|d| d.as_str())
                        .map(str::to_string)
                })
                .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
                .filter(|b| b.len() <= crate::tab_snapshot::MAX_SNAPSHOT_JPEG_BYTES)
            } else {
                None
            };
            if snap_sx > 0 || snap_sy > 0 || !snap_fields.is_empty() || jpeg_bytes.is_some() {
                let _ = crate::tab_snapshot::save_tab_snapshot(
                    &root_dir,
                    &expected_url,
                    &snap_title,
                    snap_sx,
                    snap_sy,
                    snap_fields,
                    jpeg_bytes.as_deref(),
                );
            }
        }
    }

    // Per-tab V8/Oilpan GC strictly BEFORE `tab_op_lock`.
    // Global memory-pressure notifications are intentionally omitted to avoid GPU mailbox purges
    // that blank visible tabs.
    if still_current() {
        let _ = cdp_call_session(
            Some(&session_id),
            "HeapProfiler.collectGarbage",
            serde_json::json!({}),
            std::time::Duration::from_millis(1500),
            false,
        );
    }

    let mut stayed_frozen = false;
    if still_current() {
        let _op_guard = tab_op_lock.lock().unwrap_or_else(|e| e.into_inner());
        let tab_is_hidden = tab_hwnd == 0
            || unsafe { IsWindowVisible(tab_hwnd as *mut core::ffi::c_void) == 0 };
        let should_freeze = if tab_is_hidden {
            let mut reg = frozen_tab_registry()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = reg.get_mut(&key) {
                if entry.gen_id == gen_id {
                    entry.target_id = Some(target_id);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            let mut reg = frozen_tab_registry()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if reg.get(&key).is_some_and(|entry| entry.gen_id == gen_id) {
                reg.remove(&key);
            }
            false
        };

        if should_freeze {
            let _ = cdp_call_session(
                Some(&session_id),
                "Page.setWebLifecycleState",
                serde_json::json!({ "state": "frozen" }),
                std::time::Duration::from_millis(800),
                false,
            );
            let still_hidden = tab_hwnd == 0
                || unsafe { IsWindowVisible(tab_hwnd as *mut core::ffi::c_void) == 0 };
            if !still_current() || !still_hidden {
                let _ = cdp_call_session(
                    Some(&session_id),
                    "Page.setWebLifecycleState",
                    serde_json::json!({ "state": "active" }),
                    std::time::Duration::from_millis(2000),
                    false,
                );
            } else {
                stayed_frozen = true;
            }
        }
    }

    let _ = cdp_call_session(
        None,
        "Target.detachFromTarget",
        serde_json::json!({ "sessionId": session_id }),
        std::time::Duration::from_millis(400),
        false,
    );
    if stayed_frozen {
        trim_process_working_set_debounced();
    }
}

static NEXT_FREEZE_GEN: AtomicU64 = AtomicU64::new(1);
static LAST_UI_MEMORY_PURGE_MS: AtomicU64 = AtomicU64::new(0);

fn url_matches_any_excluded(url: &str, excluded_urls: &[String]) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || excluded_urls.is_empty() {
        return false;
    }
    let canon = crate::roaming_store::canonical_tab_metadata_key(trimmed);
    for ex in excluded_urls {
        let ex_trimmed = ex.trim();
        if ex_trimmed.is_empty() {
            continue;
        }
        if trimmed == ex_trimmed {
            return true;
        }
        if !canon.is_empty() && crate::roaming_store::canonical_tab_metadata_key(ex_trimmed) == canon {
            return true;
        }
    }
    false
}

fn cdp_find_exact_tab_target_id(
    expected_url: &str,
    ui_port: u16,
    excluded_target_ids: &HashSet<String>,
    excluded_urls: &[String],
    reject_ambiguous_duplicates: bool,
) -> Option<String> {
    let expected = expected_url.trim();
    if expected.is_empty()
        || is_blocked_local_ipc_url(expected, ui_port)
        || url_matches_any_excluded(expected, excluded_urls)
    {
        return None;
    }
    let targets_val = cdp_call_session(
        None,
        "Target.getTargets",
        serde_json::json!({}),
        std::time::Duration::from_millis(800),
        false,
    )
    .ok()?;
    let infos = targets_val.get("targetInfos")?.as_array()?;
    let expected_canon = crate::roaming_store::canonical_tab_metadata_key(expected);
    let mut exact_matches: Vec<String> = Vec::new();
    let mut canonical_matches: Vec<String> = Vec::new();

    for info in infos {
        if info.get("type").and_then(|v| v.as_str()) != Some("page") {
            continue;
        }
        let Some(tid) = info
            .get("targetId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if excluded_target_ids.contains(tid) {
            continue;
        }
        let url = info.get("url").and_then(|v| v.as_str()).unwrap_or("");
        if (!starts_with_ignore_ascii_case(url, "https://")
            && !starts_with_ignore_ascii_case(url, "http://"))
            || is_blocked_local_ipc_url(url, ui_port)
            || url_matches_any_excluded(url, excluded_urls)
        {
            continue;
        }
        if url == expected {
            exact_matches.push(tid.to_string());
        } else if !expected_canon.is_empty()
            && crate::roaming_store::canonical_tab_metadata_key(url) == expected_canon
        {
            canonical_matches.push(tid.to_string());
        }
    }
    if exact_matches.len() == 1 {
        return exact_matches.into_iter().next();
    }
    if exact_matches.len() > 1 {
        return if reject_ambiguous_duplicates {
            None
        } else {
            exact_matches.into_iter().next()
        };
    }
    if canonical_matches.len() == 1 {
        return canonical_matches.into_iter().next();
    }
    if canonical_matches.len() > 1 && !reject_ambiguous_duplicates {
        return canonical_matches.into_iter().next();
    }
    None
}

/// Zero-reload native Chromium tab freezing + per-tab V8/Blink GC over the in-process CDP pipe.
/// Coalesced onto a single bounded worker channel (capacity 32) keyed by `(window_key, tab_id)`.
/// Returns `true` iff the job was actually enqueued onto the freeze worker channel.
pub fn freeze_tab_via_cdp(
    window_key: u64,
    tab_id: u64,
    expected_url: String,
    ui_port: u16,
    excluded_urls: Vec<String>,
    snapshot_root: Option<PathBuf>,
    tab_hwnd: isize,
) -> bool {
    let trimmed = expected_url.trim();
    if trimmed.is_empty()
        || is_blocked_local_ipc_url(trimmed, ui_port)
        || crate::common::is_media_freeze_exempt_url(trimmed)
        || url_matches_any_excluded(trimmed, &excluded_urls)
    {
        return false;
    }
    let key = (window_key, tab_id);
    let gen_id = NEXT_FREEZE_GEN.fetch_add(1, Ordering::Relaxed);
    let excluded: HashSet<String> = {
        let mut reg = frozen_tab_registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let other_ids = reg
            .iter()
            .filter_map(|(&k, entry)| {
                if k != key {
                    entry.target_id.clone()
                } else {
                    None
                }
            })
            .collect();
        reg.insert(
            key,
            FrozenTabEntry {
                gen_id,
                target_id: None,
            },
        );
        other_ids
    };
    let tab_op_lock = frozen_tab_op_lock(key);
    FREEZE_QUEUED_COUNT.fetch_add(1, Ordering::AcqRel);
    let job = FreezeTabJob {
        window_key,
        tab_id,
        gen_id,
        expected_url,
        ui_port,
        excluded,
        excluded_urls,
        snapshot_root,
        tab_hwnd,
        tab_op_lock,
    };
    if freeze_worker_sender().try_send(job).is_err() {
        let _ = atomic_usize_saturating_dec(&FREEZE_QUEUED_COUNT);
        let mut reg = frozen_tab_registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if reg.get(&key).is_some_and(|entry| entry.gen_id == gen_id) {
            reg.remove(&key);
        }
        return false;
    }
    true
}

/// Instantly resumes a frozen background tab via `Page.setWebLifecycleState({ state: "active" })`
/// with zero network reload (<15ms wake, DOM/scroll/video state preserved).
/// Serialized per `(window_key, tab_id)` after any in-flight `freeze_tab_via_cdp` so `"active"`
/// always wins, and invokes `on_done(true)` on success or `on_done(false)` after 3 failed retries.
/// Fast non-blocking direct unfreeze check used before falling back to async CDP resume.
/// Bumps the tab's generation counter, attempts `tab_op_lock.try_lock()`, and removes its
/// frozen-registry entry if no background freeze job currently holds the lock.
pub fn try_direct_unfreeze_tab(window_key: &str, tab_id: u64) -> bool {
    let Ok(wk) = window_key.parse::<u64>() else {
        return false;
    };
    let key = (wk, tab_id);
    let tab_op_lock = frozen_tab_op_lock(key);
    let Ok(_guard) = tab_op_lock.try_lock() else {
        return false;
    };
    let mut reg = frozen_tab_registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = reg.get_mut(&key) {
        entry.gen_id = NEXT_FREEZE_GEN.fetch_add(1, Ordering::Relaxed);
    }
    reg.remove(&key).is_some()
}

pub fn unfreeze_tab_via_cdp(
    window_key: u64,
    tab_id: u64,
    expected_url: String,
    ui_port: u16,
    on_done: impl FnOnce(bool) + Send + 'static,
) {
    let key = (window_key, tab_id);
    let (unfreeze_gen, saved_target_id) = {
        let mut reg = frozen_tab_registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let new_gen = NEXT_FREEZE_GEN.fetch_add(1, Ordering::Relaxed);
        let prev_tid = if let Some(entry) = reg.get_mut(&key) {
            // Bump gen_id so any in-flight freeze job sees `!still_current()`, while retaining
            // `target_id` until `"active"` is confirmed or `forget_frozen_tab_target` runs.
            entry.gen_id = new_gen;
            entry.target_id.clone()
        } else {
            None
        };
        (new_gen, prev_tid)
    };
    let tab_op_lock = frozen_tab_op_lock(key);

    let on_done_slot = Arc::new(Mutex::new(Some(on_done)));
    let on_done_worker = Arc::clone(&on_done_slot);
    let spawn_res = std::thread::Builder::new()
        .name("sg-cdp-unfreeze".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            let _op_guard = tab_op_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut candidate_target_id = saved_target_id;
            let mut succeeded = false;
            for attempt in 0..3u8 {
                if attempt > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(80));
                }
                let target_id = candidate_target_id.clone().or_else(|| {
                    let empty = HashSet::new();
                    cdp_find_exact_tab_target_id(&expected_url, ui_port, &empty, &[], true)
                });
                let Some(target_id) = target_id else {
                    continue;
                };
                let Ok(attached) = cdp_call_session(
                    None,
                    "Target.attachToTarget",
                    serde_json::json!({
                        "targetId": target_id,
                        "flatten": true
                    }),
                    std::time::Duration::from_millis(1200),
                    false,
                ) else {
                    candidate_target_id = None;
                    continue;
                };
                let Some(session_id) = attached
                    .get("sessionId")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                else {
                    candidate_target_id = None;
                    continue;
                };
                let active_ok = cdp_call_session(
                    Some(&session_id),
                    "Page.setWebLifecycleState",
                    serde_json::json!({ "state": "active" }),
                    std::time::Duration::from_millis(2000),
                    false,
                )
                .is_ok()
                    || cdp_call_session(
                        Some(&session_id),
                        "Page.setWebLifecycleState",
                        serde_json::json!({ "state": "active" }),
                        std::time::Duration::from_millis(2000),
                        false,
                    )
                    .is_ok();
                let _ = cdp_call_session(
                    None,
                    "Target.detachFromTarget",
                    serde_json::json!({ "sessionId": session_id }),
                    std::time::Duration::from_millis(400),
                    false,
                );
                if active_ok {
                    let mut reg = frozen_tab_registry()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if reg
                        .get(&key)
                        .is_some_and(|entry| entry.gen_id == unfreeze_gen)
                    {
                        reg.remove(&key);
                    }
                    succeeded = true;
                    break;
                }
                candidate_target_id = None;
            }
            if let Some(cb) = on_done_worker
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                cb(succeeded);
            }
        });
    if spawn_res.is_err() {
        if let Some(cb) = on_done_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            cb(false);
        }
    }
}

/// Drops any tracked CDP freeze state when a tab is closed or fully unloaded.
pub fn forget_frozen_tab_target(window_key: u64, tab_id: u64) {
    let key = (window_key, tab_id);
    frozen_tab_registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&key);
    frozen_tab_op_locks()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&key);
}

/// Debounced (at most once per 30s) safe V8/Blink garbage collection on Singularity's own
/// embedded UI shell target after leaving New Tab / releasing its WebGL2 context.
pub fn purge_ui_shell_memory_via_cdp(ui_port: u16) {
    if ui_port == 0 {
        return;
    }
    let now_ms = monotonic_millis();
    let prev = LAST_UI_MEMORY_PURGE_MS.load(Ordering::Acquire);
    if prev != 0 && now_ms.saturating_sub(prev) < 30_000 {
        return;
    }
    if LAST_UI_MEMORY_PURGE_MS
        .compare_exchange(prev, now_ms, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let ui_prefix = format!("http://127.0.0.1:{ui_port}");
    let _ = std::thread::Builder::new()
        .name("sg-cdp-ui-purge".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            let Ok(targets_val) = cdp_call_session(
                None,
                "Target.getTargets",
                serde_json::json!({}),
                std::time::Duration::from_millis(800),
                false,
            ) else {
                return;
            };
            let Some(infos) = targets_val.get("targetInfos").and_then(|v| v.as_array()) else {
                return;
            };
            let Some(target_id) = infos.iter().find_map(|info| {
                if info.get("type").and_then(|v| v.as_str()) != Some("page") {
                    return None;
                }
                let url = info.get("url").and_then(|v| v.as_str()).unwrap_or("");
                if url.starts_with(&ui_prefix) {
                    info.get("targetId")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                } else {
                    None
                }
            }) else {
                return;
            };
            let Ok(attached) = cdp_call_session(
                None,
                "Target.attachToTarget",
                serde_json::json!({
                    "targetId": target_id,
                    "flatten": true
                }),
                std::time::Duration::from_millis(800),
                false,
            ) else {
                return;
            };
            let Some(session_id) = attached
                .get("sessionId")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
            else {
                return;
            };
            let _ = cdp_call_session(
                Some(&session_id),
                "HeapProfiler.collectGarbage",
                serde_json::json!({}),
                std::time::Duration::from_millis(1500),
                false,
            );
            let _ = cdp_call_session(
                None,
                "Target.detachFromTarget",
                serde_json::json!({ "sessionId": session_id }),
                std::time::Duration::from_millis(400),
                false,
            );
        });
}

fn clean_win_abs_path(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = resolved.to_string_lossy().into_owned();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped.replace('/', "\\")
}

fn normalize_win_ext_path(raw: &str) -> String {
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    stripped
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn query_loaded_unpacked_extensions(pump_ui: bool) -> Option<Vec<(String, String)>> {
    let res = cdp_call(
        "Extensions.getExtensions",
        serde_json::json!({}),
        std::time::Duration::from_millis(2500),
        pump_ui,
    )
    .ok()?;
    let arr = res.get("extensions")?.as_array()?;
    let mut out = Vec::new();
    for item in arr {
        let Some(id) = item.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let path = item.get("path").and_then(|v| v.as_str()).unwrap_or("");
        out.push((id.to_ascii_lowercase(), path.to_string()));
    }
    Some(out)
}

/// Returns `true` when Chromium's live dynamic extension bridge (zero-restart) is active.
pub fn is_dynamic_extensions_active() -> bool {
    DYNAMIC_EXTENSIONS_ACTIVE.load(Ordering::Acquire)
}

/// Reads `/extensions/settings` from CEF's profile Preferences strictly read-only (never writes
/// to disk, avoiding Chromium 150 `PrefHashFilter` HMAC tampering).
fn read_cef_extension_prefs_map(
    roaming_root: &Path,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    let candidates = [
        roaming_root.join("cef-profile").join("Default").join("Preferences"),
        roaming_root
            .join("cef-profile")
            .join("Default")
            .join("Secure Preferences"),
        roaming_root.join("cef-profile").join("Preferences"),
        roaming_root.join("cef-profile").join("Secure Preferences"),
    ];
    let mut merged = serde_json::Map::new();
    for path in &candidates {
        let Ok(raw) = std::fs::read(path) else {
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
        for (k, v) in settings {
            merged.entry(k.to_ascii_lowercase()).or_insert_with(|| v.clone());
        }
    }
    if merged.is_empty() {
        None
    } else {
        Some(merged)
    }
}

/// Returns `true` when Chromium's persisted extension preferences (read-only) show that an
/// unpacked extension has withheld permissions or lost its manifest host permissions (`explicit_host`
/// empty/missing), indicating an in-place `Extensions.loadUnpacked` re-grant is needed.
fn extension_prefs_need_permission_heal(
    prefs_settings: Option<&serde_json::Map<String, serde_json::Value>>,
    rt_id: &str,
    ext_dir: &Path,
) -> bool {
    let rt_lower = rt_id.trim().to_ascii_lowercase();
    let Some(entry) = prefs_settings.and_then(|m| m.get(&rt_lower)) else {
        return false;
    };
    if entry
        .get("withholding_permissions")
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        return true;
    }
    let Ok(raw) = std::fs::read_to_string(ext_dir.join("manifest.json")) else {
        return false;
    };
    let Ok(manifest) = serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{feff}'))
    else {
        return false;
    };
    let has_host_perms = manifest
        .get("host_permissions")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .any(|s| !s.trim().is_empty())
        })
        || manifest
            .get("permissions")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| {
                arr.iter().filter_map(|v| v.as_str()).any(|s| {
                    let t = s.trim();
                    t == "<all_urls>" || t.contains("://")
                })
            });
    if !has_host_perms {
        return false;
    }
    entry
        .pointer("/active_permissions/explicit_host")
        .and_then(|v| v.as_array())
        .is_none_or(|arr| arr.is_empty())
}

fn extension_dir_has_background_worker(ext_dir: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(ext_dir.join("manifest.json")) else {
        return false;
    };
    let Ok(manifest) = serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{feff}'))
    else {
        return false;
    };
    manifest
        .pointer("/background/service_worker")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty())
        || manifest
            .pointer("/background/scripts")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| !arr.is_empty())
        || manifest
            .pointer("/background/page")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty())
}

fn arm_sw_auto_attach_if_needed(pump_ui: bool) {
    if CDP_AUTO_ATTACH_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    if cdp_call(
        "Target.setAutoAttach",
        serde_json::json!({
            "autoAttach": true,
            "waitForDebuggerOnStart": true,
            "flatten": true,
            "filter": cdp_auto_attach_worker_filter()
        }),
        std::time::Duration::from_millis(1500),
        pump_ui,
    )
    .is_ok()
    {
        CDP_AUTO_ATTACH_ACTIVE.store(true, Ordering::Release);
    }
}

/// Connects to Chromium's private anonymous CDP pipe immediately after CEF initialization
/// and reconciles `%APPDATA%\.singularity\extensions\` live via `Extensions.loadUnpacked` and
/// `Extensions.uninstall` so extensions can be installed, reloaded, toggled, and removed at
/// runtime with ZERO browser restart.
pub fn init_and_sync_dynamic_extensions_cef(roaming_root: &Path) -> bool {
    // Verify the private CDP pipe is responding before marking dynamic mode active.
    if let Err(err) = cdp_call(
        "Browser.getVersion",
        serde_json::json!({}),
        std::time::Duration::from_millis(3000),
        true,
    ) {
        eprintln!(
            "[singularity-cef] Dynamic extension CDP pipe probe failed ({}); falling back to restart-required mode.",
            err
        );
        DYNAMIC_EXTENSIONS_ACTIVE.store(false, Ordering::Release);
        return false;
    }

    let enabled_root = crate::extensions::enabled_extensions_dir(roaming_root);
    let disabled_root = crate::extensions::disabled_extensions_dir(roaming_root);
    let enabled_prefix = format!("{}\\", normalize_win_ext_path(&clean_win_abs_path(&enabled_root)));
    let disabled_prefix = format!("{}\\", normalize_win_ext_path(&clean_win_abs_path(&disabled_root)));

    let enabled_dirs = collect_enabled_extension_dirs(&enabled_root);
    let mut wanted_by_norm: HashMap<String, (String, PathBuf)> = HashMap::new();
    for dir in &enabled_dirs {
        if let Some(dir_id) = dir.file_name().and_then(|n| n.to_str()) {
            let abs = clean_win_abs_path(dir);
            let norm = normalize_win_ext_path(&abs);
            wanted_by_norm.insert(norm, (dir_id.to_string(), dir.clone()));
        }
    }

    let mut loaded_by_norm: HashMap<String, String> = HashMap::new();
    if let Some(loaded) = query_loaded_unpacked_extensions(true) {
        for (rt_id, loaded_path) in loaded {
            let norm = normalize_win_ext_path(&loaded_path);
            let is_managed = norm.starts_with(&enabled_prefix) || norm.starts_with(&disabled_prefix);
            if is_managed && !wanted_by_norm.contains_key(&norm) {
                let _ = cdp_call(
                    "Extensions.uninstall",
                    serde_json::json!({ "id": rt_id }),
                    std::time::Duration::from_millis(3000),
                    true,
                );
            } else {
                loaded_by_norm.insert(norm, rt_id);
            }
        }
    } else if let Ok(entries) = std::fs::read_dir(&disabled_root) {
        // Fallback cleanup when `Extensions.getExtensions` is unavailable: uninstall known disabled IDs
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            if let Some(dir_id) = p.file_name().and_then(|n| n.to_str()) {
                if let Some(rt_id) = crate::extensions::read_extension_meta(roaming_root, dir_id).runtime_id {
                    let _ = cdp_call(
                        "Extensions.uninstall",
                        serde_json::json!({ "id": rt_id }),
                        std::time::Duration::from_millis(2000),
                        true,
                    );
                }
            }
        }
    }

    // Start the background CDP extension Service Worker sync thread and passive target discovery;
    // only arm `Target.setAutoAttach(waitForDebuggerOnStart: true)` when at least one enabled
    // extension declares a service worker / background script (and dynamically on `loadUnpacked`),
    // so zero-extension profiles never pause unrelated web Service Workers.
    let _ = ensure_ext_worker_sync_thread();
    let _ = cdp_call(
        "Target.setDiscoverTargets",
        serde_json::json!({
            "discover": true,
            "filter": cdp_extension_target_filter()
        }),
        std::time::Duration::from_millis(1500),
        true,
    );
    if wanted_by_norm
        .values()
        .any(|(_, dir_path)| extension_dir_has_background_worker(dir_path))
    {
        arm_sw_auto_attach_if_needed(true);
    }

    // One-time v3.0.48 self-heal: profiles that ran v3.0.47 had `Default/Preferences` edited on
    // disk before `cef::initialize`, tripping Chromium 150 `PrefHashFilter` and stripping persisted
    // extension host permissions. Re-running `Extensions.loadUnpacked` in-place runs Chromium's
    // `PermissionsUpdater::InitializePermissions` + `GrantActivePermissions` without uninstalling
    // or wiping `chrome.storage.local` (preserving Proton Pass & extension sessions), and restarts
    // their Service Workers under `Target.setAutoAttach(waitForDebuggerOnStart: true)`.
    let heal_marker = roaming_root.join("ext_prefs_healed_v3048.marker");
    let heal_marker_exists = std::fs::symlink_metadata(&heal_marker).is_ok();
    let needs_pref_heal = !loaded_by_norm.is_empty() && !heal_marker_exists;
    let prefs_settings = read_cef_extension_prefs_map(roaming_root);
    let mut active_rt_ids: HashSet<String> = HashSet::new();

    for (norm, (dir_id, dir_path)) in &wanted_by_norm {
        if let Some(rt_id) = loaded_by_norm.get(norm) {
            let ext_needs_heal = needs_pref_heal
                || extension_prefs_need_permission_heal(prefs_settings.as_ref(), rt_id, dir_path);
            if !ext_needs_heal {
                active_rt_ids.insert(rt_id.to_ascii_lowercase());
                crate::extensions::save_extension_runtime_id(roaming_root, dir_id, rt_id);
                continue;
            }
            let abs = clean_win_abs_path(dir_path);
            match cdp_call(
                "Extensions.loadUnpacked",
                serde_json::json!({ "path": abs }),
                std::time::Duration::from_millis(2500),
                true,
            ) {
                Ok(val) => {
                    let eff_id = val
                        .get("id")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or(rt_id.as_str());
                    active_rt_ids.insert(eff_id.to_ascii_lowercase());
                    crate::extensions::save_extension_runtime_id(roaming_root, dir_id, eff_id);
                }
                Err(err) => {
                    active_rt_ids.insert(rt_id.to_ascii_lowercase());
                    crate::extensions::save_extension_runtime_id(roaming_root, dir_id, rt_id);
                    eprintln!(
                        "[singularity-cef] Permission heal reload failed for '{}': {}",
                        dir_id, err
                    );
                }
            }
            continue;
        }
        let abs = clean_win_abs_path(dir_path);
        match cdp_call(
            "Extensions.loadUnpacked",
            serde_json::json!({ "path": abs }),
            std::time::Duration::from_millis(3000),
            true,
        ) {
            Ok(val) => {
                if let Some(rt_id) = val.get("id").and_then(|v| v.as_str()) {
                    active_rt_ids.insert(rt_id.to_ascii_lowercase());
                    crate::extensions::save_extension_runtime_id(roaming_root, dir_id, rt_id);
                }
            }
            Err(err) => {
                eprintln!(
                    "[singularity-cef] Dynamic startup load failed for '{}': {}",
                    dir_id, err
                );
            }
        }
    }

    // Write the one-time marker unconditionally once the heal pass has been attempted so a single
    // failing/broken unpacked extension never causes a multi-second startup stall on every launch.
    if !heal_marker_exists {
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&heal_marker)
        {
            use std::io::Write as _;
            let _ = f.write_all(b"healed_v3048\n");
        }
    }

    replace_loaded_extension_runtime_ids(active_rt_ids);
    invalidate_extension_host_domains_cache();
    DYNAMIC_EXTENSIONS_ACTIVE.store(true, Ordering::Release);
    nudge_ext_worker_sync_cef(true);
    true
}

fn cdp_extension_target_filter() -> serde_json::Value {
    serde_json::json!([
        { "type": "service_worker", "exclude": false },
        { "type": "background_page", "exclude": false },
        { "type": "worker", "exclude": false },
        { "type": "page", "exclude": false },
        { "type": "other", "exclude": false },
        { "exclude": true }
    ])
}

static CDP_AUTO_ATTACH_ACTIVE: AtomicBool = AtomicBool::new(false);

fn cdp_auto_attach_worker_filter() -> serde_json::Value {
    serde_json::json!([
        { "type": "service_worker", "exclude": false },
        { "type": "background_page", "exclude": false },
        { "exclude": true }
    ])
}

struct CdpAttachedEvent {
    session_id: String,
    target_id: String,
    target_type: String,
    url: String,
    waiting_for_debugger: bool,
}

struct CdpPausedEvent {
    session_id: String,
}

struct ExtWorkerActiveTabState {
    tab_id: u64,
    url: String,
    title: String,
    audible: bool,
    all_tabs: Vec<ExtensionTabSnapshot>,
    seq: u64,
    done_seq: u64,
    urgent: bool,
    offscreen_watch_until: Option<std::time::Instant>,
    attached_events: VecDeque<CdpAttachedEvent>,
    paused_events: VecDeque<CdpPausedEvent>,
}

struct ExtWorkerSyncShared {
    state: Mutex<ExtWorkerActiveTabState>,
    cvar: Condvar,
    done_cvar: Condvar,
}

static EXT_WORKER_SYNC: OnceLock<Arc<ExtWorkerSyncShared>> = OnceLock::new();

fn enqueue_cdp_attached_target(ev: CdpAttachedEvent) {
    let shared = ensure_ext_worker_sync_thread();
    if let Ok(mut guard) = shared.state.lock() {
        guard.attached_events.push_back(ev);
        shared.cvar.notify_one();
    }
}

fn enqueue_cdp_paused(ev: CdpPausedEvent) {
    let shared = ensure_ext_worker_sync_thread();
    if let Ok(mut guard) = shared.state.lock() {
        guard.paused_events.push_back(ev);
        shared.cvar.notify_one();
    }
}

fn build_extension_worker_tab_state_update_js(
    tab_id: u64,
    url: &str,
    title: &str,
    audible: bool,
    all_tabs: &[ExtensionTabSnapshot],
) -> String {
    let url_json = serde_json::to_string(url).unwrap_or_else(|_| "\"\"".to_string());
    let title_json = serde_json::to_string(title).unwrap_or_else(|_| "\"\"".to_string());
    let tid = if tab_id == 0 {
        1
    } else {
        tab_id.min(i32::MAX as u64)
    };
    let audible_json = if audible { "true" } else { "false" };
    let all_tabs_json = serde_json::to_string(all_tabs).unwrap_or_else(|_| "[]".to_string());
    format!(
        r#"(function(){{
  if (!globalThis.__sgSwShimInstalled && !globalThis.__sgExtPopupShimInstalled) return false;
  const u = {url_json};
  const ti = {title_json};
  const tid = {tid};
  const aud = {audible_json};
  const all = {all_tabs_json};
  globalThis.__sgActiveTab = u ? {{
    id: tid, index: 0, windowId: 1, active: true, highlighted: true,
    pinned: false, incognito: false, selected: true, status: 'complete',
    url: u, pendingUrl: '', title: ti || u, audible: !!aud,
    discarded: false, autoDiscardable: true, mutedInfo: {{ muted: false }},
    width: 1280, height: 800
  }} : null;
  globalThis.__sgAllTabs = Array.isArray(all) && all.length > 0
    ? all.map((t, idx) => ({{
        id: (t && t.tab_id) || (idx + 1), index: idx, windowId: 1,
        active: !!(t && t.active), highlighted: !!(t && t.active),
        pinned: !!(t && t.pinned), incognito: false, selected: !!(t && t.active),
        status: 'complete', url: (t && t.url) || '', pendingUrl: '',
        title: (t && t.title) || (t && t.url) || '', audible: !!(t && t.audible),
        discarded: false, autoDiscardable: true, mutedInfo: {{ muted: false }},
        width: 1280, height: 800
      }}))
    : (globalThis.__sgActiveTab ? [Object.assign({{}}, globalThis.__sgActiveTab)] : []);
  if (
    !globalThis.__sgHasCefExtBridge &&
    typeof globalThis.__sgSwBridge === 'function' &&
    Array.isArray(globalThis.__sgPendingBridgeOps) &&
    globalThis.__sgPendingBridgeOps.length > 0
  ) {{
    const queued = globalThis.__sgPendingBridgeOps.splice(0, globalThis.__sgPendingBridgeOps.length);
    for (let i = 0; i < queued.length; i++) {{
      try {{ globalThis.__sgSwBridge(queued[i]); }} catch (_) {{}}
    }}
  }}
  try {{ if (typeof globalThis.__sgSwRepatch === 'function') globalThis.__sgSwRepatch(); }} catch (_) {{}}
  return true;
}})();"#,
        url_json = url_json,
        title_json = title_json,
        tid = tid,
        audible_json = audible_json,
        all_tabs_json = all_tabs_json
    )
}

fn build_extension_worker_shim_js(
    tab_id: u64,
    url: &str,
    title: &str,
    audible: bool,
    all_tabs: &[ExtensionTabSnapshot],
) -> String {
    let tid = if tab_id == 0 { 1 } else { tab_id.min(i32::MAX as u64) };
    let url_json = serde_json::to_string(url).unwrap_or_else(|_| "\"\"".to_string());
    let title_json = serde_json::to_string(title).unwrap_or_else(|_| "\"\"".to_string());
    let audible_json = if audible { "true" } else { "false" };
    let all_tabs_json = serde_json::to_string(all_tabs).unwrap_or_else(|_| "[]".to_string());
    let _sg_wrk_body = format!(
        r#"(function(){{
  'use strict';
  try {{
    const activeUrl = {url_json};
    const activeTitle = {title_json};
    const activeTabId = {tid};
    const activeAudible = {audible_json};
    const rawAllTabs = {all_tabs_json};
    globalThis.__sgActiveTab = activeUrl ? {{
      id: activeTabId,
      windowId: 1,
      index: 0,
      active: true,
      highlighted: true,
      selected: true,
      incognito: false,
      status: 'complete',
      url: activeUrl,
      pendingUrl: '',
      title: activeTitle || activeUrl,
      audible: !!activeAudible,
      pinned: false,
      discarded: false,
      mutedInfo: {{ muted: false }},
      width: 1280,
      height: 800
    }} : null;

    globalThis.__sgAllTabs = Array.isArray(rawAllTabs) && rawAllTabs.length > 0
      ? rawAllTabs.map((t, idx) => ({{
          id: (t && t.tab_id) || (idx + 1),
          windowId: 1,
          index: idx,
          active: !!(t && t.active),
          highlighted: !!(t && t.active),
          selected: !!(t && t.active),
          incognito: false,
          status: 'complete',
          url: (t && t.url) || '',
          pendingUrl: '',
          title: (t && t.title) || (t && t.url) || '',
          audible: !!(t && t.audible),
          pinned: !!(t && t.pinned),
          discarded: false,
          mutedInfo: {{ muted: false }},
          width: 1280,
          height: 800
        }}))
      : (globalThis.__sgActiveTab ? [Object.assign({{}}, globalThis.__sgActiveTab)] : []);

    // Flush any queued offscreen-document bridge ops now that CDP `__sgSwBridge` is attached
    // (strictly skipped on CEF-managed popups/tabs that already use `__sg_ext_bridge_post`).
    if (
      !globalThis.__sgHasCefExtBridge &&
      typeof globalThis.__sgSwBridge === 'function' &&
      Array.isArray(globalThis.__sgPendingBridgeOps) &&
      globalThis.__sgPendingBridgeOps.length > 0
    ) {{
      const queued = globalThis.__sgPendingBridgeOps.splice(0, globalThis.__sgPendingBridgeOps.length);
      for (let i = 0; i < queued.length; i++) {{
        try {{ globalThis.__sgSwBridge(queued[i]); }} catch (_) {{}}
      }}
    }}

    if (globalThis.__sgExtPopupShimInstalled) return;
    if (globalThis.__sgSwShimInstalled) {{
      if (typeof globalThis.__sgSwRepatch === 'function') {{
        try {{ globalThis.__sgSwRepatch(); }} catch (_) {{}}
      }}
      return;
    }}
    globalThis.__sgSwShimInstalled = true;
    const SW_SHIM_MARK = Symbol.for('singularity.sw_api_shimmed');
    const shimmedObjects = new WeakSet();
    const isShimmed = (o) => !!(o && (shimmedObjects.has(o) || o[SW_SHIM_MARK] === true));
    const markShimmed = (o) => {{
      if (!o || (typeof o !== 'object' && typeof o !== 'function')) return;
      try {{ shimmedObjects.add(o); }} catch (_) {{}}
      try {{ Object.defineProperty(o, SW_SHIM_MARK, {{ value: true, enumerable: false, configurable: true }}); }} catch (_) {{}}
    }};

    const sendSwBridge = (payload) => {{
      try {{
        if (typeof globalThis.__sgSwBridge === 'function') {{
          globalThis.__sgSwBridge(JSON.stringify(payload));
        }}
      }} catch (_) {{}}
    }};

    const resolveExtUrl = (u) => {{
      if (!u || typeof u !== 'string') return '';
      const t = u.trim();
      if (!t) return '';
      if (/^(https?|chrome-extension):\/\//i.test(t)) return t;
      try {{ return new URL(t, self.location && self.location.href ? self.location.href : 'chrome-extension://invalid/').href; }} catch (_) {{ return t; }}
    }};

    const cloneActiveTab = () => globalThis.__sgActiveTab ? Object.assign({{}}, globalThis.__sgActiveTab) : null;

    const getAllTabs = () => {{
      const list = Array.isArray(globalThis.__sgAllTabs) ? globalThis.__sgAllTabs : [];
      if (list.length > 0) return list.map((t) => Object.assign({{}}, t));
      const act = cloneActiveTab();
      return act ? [act] : [];
    }};

    const matchesUrlPattern = (url, pattern) => {{
      if (!url || !pattern) return true;
      if (pattern === '<all_urls>' || pattern === '*://*/*' || pattern === 'http://*/*' || pattern === 'https://*/*') {{
        return /^https?:\/\//i.test(url);
      }}
      if (Array.isArray(pattern)) return pattern.some((p) => matchesUrlPattern(url, p));
      if (typeof pattern !== 'string') return true;
      try {{
        const escaped = pattern.replace(/[.+?^${{}}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
        return new RegExp('^' + escaped + '$', 'i').test(url);
      }} catch (_) {{
        return true;
      }}
    }};

    const wantsExtSchemeQuery = (pattern) => {{
      if (typeof pattern === 'string') return /^chrome-extension:/i.test(pattern);
      if (Array.isArray(pattern)) return pattern.some((p) => typeof p === 'string' && /^chrome-extension:/i.test(p));
      return false;
    }};

    const filterTabs = (q) => {{
      const tabs = getAllTabs();
      const filtered = tabs.filter((t) => {{
        if (q.active === true && !t.active) return false;
        if (q.active === false && t.active) return false;
        if (q.audible === true && !t.audible) return false;
        if (q.audible === false && t.audible) return false;
        if (q.muted === true && !(t.mutedInfo && t.mutedInfo.muted)) return false;
        if (q.muted === false && (t.mutedInfo && t.mutedInfo.muted)) return false;
        if (q.pinned === true && !t.pinned) return false;
        if (q.pinned === false && t.pinned) return false;
        if (q.url && !matchesUrlPattern(t.url, q.url)) return false;
        return true;
      }});
      if (filtered.length === 0 && q.active === true && q.audible !== true && q.pinned !== true) {{
        const act = cloneActiveTab();
        if (act && typeof act.url === 'string' && /^(https?|file):\/\//i.test(act.url) && (!q.url || matchesUrlPattern(act.url, q.url))) {{
          return [Object.assign({{}}, act, {{ active: true, highlighted: true, selected: true }})];
        }}
        const firstReal = tabs.find((t) => t && typeof t.url === 'string' && /^(https?|file):\/\//i.test(t.url) && (!q.url || matchesUrlPattern(t.url, q.url)));
        if (firstReal) {{
          return [Object.assign({{}}, firstReal, {{ active: true, highlighted: true, selected: true }})];
        }}
      }}
      return filtered;
    }};

    const finishApi = (cb, value) => {{
      if (typeof cb === 'function') {{
        try {{ cb(value); }} catch (_) {{}}
        return undefined;
      }}
      return Promise.resolve(value);
    }};

    const patchObject = (ns, propName, patch, createIfMissing) => {{
      let orig = null;
      try {{ orig = ns && ns[propName]; }} catch (_) {{ orig = null; }}
      if (!orig || typeof orig !== 'object') {{
        if (!createIfMissing || !ns) return;
        try {{
          // Never punch through a trap Proxy (e.g., Proton Pass locking down globalThis.chrome/browser
          // with a `get() => undefined` Proxy that omits `defineProperty`/`getOwnPropertyDescriptor`).
          if (Object.getOwnPropertyDescriptor(ns, propName)) return;
        }} catch (_) {{
          return;
        }}
        orig = {{}};
        try {{
          Object.defineProperty(ns, propName, {{ value: orig, writable: true, configurable: true, enumerable: true }});
        }} catch (_) {{
          try {{ ns[propName] = orig; }} catch (__) {{ return; }}
        }}
      }}
      if (isShimmed(orig)) return;
      let allWritten = true;
      for (const [k, v] of Object.entries(patch)) {{
        let written = false;
        try {{
          Object.defineProperty(orig, k, {{ value: v, writable: true, configurable: true, enumerable: true }});
          written = (orig[k] === v);
        }} catch (_) {{}}
        if (!written) {{
          try {{ orig[k] = v; written = (orig[k] === v); }} catch (_) {{}}
        }}
        if (!written) allWritten = false;
      }}
      if (allWritten) {{
        markShimmed(orig);
        return;
      }}
      if (typeof Proxy === 'function') {{
        try {{
          const proxy = new Proxy(Object.create(null), {{
            get(_t, prop) {{
              if (prop === SW_SHIM_MARK) return true;
              if (typeof prop === 'string' && Object.prototype.hasOwnProperty.call(patch, prop)) return patch[prop];
              const val = orig[prop];
              return typeof val === 'function' ? val.bind(orig) : val;
            }},
            has(_t, prop) {{
              return prop === SW_SHIM_MARK || (typeof prop === 'string' && Object.prototype.hasOwnProperty.call(patch, prop)) || (prop in orig);
            }},
            ownKeys() {{
              return Array.from(new Set([...Reflect.ownKeys(orig), ...Object.keys(patch)]));
            }},
            getOwnPropertyDescriptor(_t, prop) {{
              if (typeof prop === 'string' && Object.prototype.hasOwnProperty.call(patch, prop)) {{
                return {{ value: patch[prop], writable: true, enumerable: true, configurable: true }};
              }}
              const d = Reflect.getOwnPropertyDescriptor(orig, prop);
              if (!d) return undefined;
              const val = orig[prop];
              return {{ value: typeof val === 'function' ? val.bind(orig) : val, writable: true, enumerable: !!d.enumerable, configurable: true }};
            }}
          }});
          Object.defineProperty(ns, propName, {{ value: proxy, writable: true, configurable: true, enumerable: true }});
          markShimmed(proxy);
          markShimmed(orig);
        }} catch (_) {{}}
      }}
    }};

    const isLiveExtNs = (ns) => {{
      try {{
        if (!ns || typeof ns !== 'object') return false;
        return Boolean(
          (ns.runtime && typeof ns.runtime === 'object') ||
          (ns.tabs && typeof ns.tabs === 'object') ||
          (ns.permissions && typeof ns.permissions === 'object') ||
          (ns.storage && typeof ns.storage === 'object')
        );
      }} catch (_) {{
        return false;
      }}
    }};

    const TAB_CAP_API_SYM = Symbol.for('singularity.tab_capture_api');
    const DESKTOP_CAP_API_SYM = Symbol.for('singularity.desktop_capture_api');
    const PERM_STORAGE_KEY = '__sg_ext_granted_permissions_v1';
    const PERM_BC_NAME = '__sg_ext_perms_sync_v1';
    const permAddedListeners = new Set();
    const permRemovedListeners = new Set();
    const statusListeners = new Set();
    const grantedOptPerms = new Set();
    const grantedOptOrigins = new Set();
    let permsHydrated = false;
    let permsHydrationPromise = null;
    let permsChangeHooked = false;
    let permsBc = null;
    let permsBcHooked = false;
    let cachedManifestPerms = null;
    let nativeTabsQuery = null;
    const realTabIdByUrl = new Map();
    const sgToNativeTabId = new Map();

    const isOriginPattern = (s) => typeof s === 'string' && (s === '<all_urls>' || /^(?:\*|https?|file|ftp|ws|wss):\/\//i.test(s));

    const stripHostPort = (rawHost) => {{
      if (typeof rawHost !== 'string' || !rawHost) return '';
      if (rawHost.startsWith('[')) {{
        const closeIdx = rawHost.indexOf(']');
        return closeIdx >= 0 ? rawHost.slice(0, closeIdx + 1) : rawHost;
      }}
      return rawHost.replace(/:\d+$/, '');
    }};

    const parseMatchPattern = (pat) => {{
      if (typeof pat !== 'string') return null;
      const trimmed = pat.trim();
      if (!trimmed) return null;
      if (trimmed === '<all_urls>') return {{ all: true }};
      const m = /^(\*|https?|file|ftp|ws|wss):\/\/([^\/\s@]*)(?:\/(.*))?$/i.exec(trimmed);
      if (!m) return null;
      const scheme = m[1].toLowerCase();
      const rawHost = m[2].toLowerCase();
      const host = scheme === 'file' ? rawHost : stripHostPort(rawHost);
      if (scheme === 'file' && m[3] === undefined) return null;
      if (scheme !== 'file' && !host) return null;
      return {{ scheme, host, path: '/' + (m[3] || '') }};
    }};

    const normalizeOriginPattern = (pat) => {{
      const p = parseMatchPattern(pat);
      if (!p) return String(pat || '').trim();
      if (p.all) return '<all_urls>';
      if (p.scheme === 'file') return 'file://' + p.path;
      const effPath = (!p.path || p.path === '/') ? '/*' : p.path;
      return p.scheme + '://' + p.host + effPath;
    }};

    const originPatternCovers = (grantPat, reqPat) => {{
      if (!grantPat || !reqPat) return false;
      const g = parseMatchPattern(grantPat);
      const r = parseMatchPattern(reqPat);
      if (!g || !r) return false;
      if (g.all) return true;
      if (r.all) return false;
      if (grantPat === reqPat) return true;
      if (g.scheme === '*') {{
        if (r.scheme !== 'http' && r.scheme !== 'https' && r.scheme !== '*') return false;
      }} else if (g.scheme !== r.scheme) {{
        return false;
      }}
      if (g.host !== '*') {{
        if (g.host.startsWith('*.')) {{
          const base = g.host.slice(2);
          if (r.host !== base && r.host !== g.host && !r.host.endsWith('.' + base)) return false;
        }} else if (g.host !== r.host) {{
          return false;
        }}
      }}
      if (g.scheme !== 'file' && g.path === '/') return true;
      if (g.path === '/*' || g.path === r.path) return true;
      try {{
        const esc = g.path.replace(/[.+?^${{}}()|[\]\\]/g, '\\$&').replace(/\*+/g, '.*');
        return new RegExp('^' + esc + '$').test(r.path);
      }} catch (_) {{
        return false;
      }}
    }};

    const originsSetCovers = (grantedList, reqPat) => {{
      if (!Array.isArray(grantedList) || !reqPat) return false;
      if (grantedList.some((g) => originPatternCovers(g, reqPat))) return true;
      const r = parseMatchPattern(reqPat);
      if (!r || r.all) return false;
      if (r.scheme === '*') {{
        const httpVar = 'http://' + r.host + r.path;
        const httpsVar = 'https://' + r.host + r.path;
        return grantedList.some((g) => originPatternCovers(g, httpVar))
          && grantedList.some((g) => originPatternCovers(g, httpsVar));
      }}
      return false;
    }};

    const readManifestPermissions = (ns) => {{
      const reqPerms = new Set();
      const reqOrigins = new Set();
      const optPerms = new Set();
      const optOrigins = new Set();
      let manifest = null;
      try {{
        if (ns && ns.runtime && typeof ns.runtime.getManifest === 'function') {{
          manifest = ns.runtime.getManifest();
        }}
      }} catch (_) {{}}
      if (!manifest || typeof manifest !== 'object') {{
        if (cachedManifestPerms) {{
          return {{
            hasManifest: true,
            reqPerms: new Set(cachedManifestPerms.reqPerms),
            reqOrigins: new Set(cachedManifestPerms.reqOrigins),
            optPerms: new Set(cachedManifestPerms.optPerms),
            optOrigins: new Set(cachedManifestPerms.optOrigins),
          }};
        }}
        return {{ hasManifest: false, reqPerms, reqOrigins, optPerms, optOrigins }};
      }}
      const addList = (arr, permSet, originSet) => {{
        if (!Array.isArray(arr)) return;
        for (let i = 0; i < arr.length; i++) {{
          const item = arr[i];
          if (typeof item !== 'string' || !item.trim()) continue;
          const v = item.trim();
          if (isOriginPattern(v)) originSet.add(v);
          else permSet.add(v);
        }}
      }};
      addList(manifest.permissions, reqPerms, reqOrigins);
      addList(manifest.host_permissions, reqPerms, reqOrigins);
      addList(manifest.optional_permissions, optPerms, optOrigins);
      addList(manifest.optional_host_permissions, optPerms, optOrigins);
      if (Array.isArray(manifest.content_scripts)) {{
        for (let i = 0; i < manifest.content_scripts.length; i++) {{
          const cs = manifest.content_scripts[i];
          if (cs && Array.isArray(cs.matches)) {{
            for (let j = 0; j < cs.matches.length; j++) {{
              const m = cs.matches[j];
              if (typeof m === 'string' && m.trim() && isOriginPattern(m.trim())) {{
                reqOrigins.add(m.trim());
              }}
            }}
          }}
        }}
      }}
      cachedManifestPerms = {{
        reqPerms: new Set(reqPerms),
        reqOrigins: new Set(reqOrigins),
        optPerms: new Set(optPerms),
        optOrigins: new Set(optOrigins),
      }};
      return {{ hasManifest: true, reqPerms, reqOrigins, optPerms, optOrigins }};
    }};

    const applySavedPermissions = (ns, saved, replaceAll, emitDiff) => {{
      if (!saved || typeof saved !== 'object') return;
      const mf = readManifestPermissions(ns);
      if (!mf.hasManifest) return;
      const declaredOrigins = [...mf.reqOrigins, ...mf.optOrigins];
      const prevPerms = emitDiff ? new Set(grantedOptPerms) : null;
      const prevOrigins = emitDiff ? new Set(grantedOptOrigins) : null;
      if (replaceAll) {{
        grantedOptPerms.clear();
        grantedOptOrigins.clear();
      }}
      if (Array.isArray(saved.permissions)) {{
        saved.permissions.forEach((p) => {{
          if (typeof p === 'string' && p && mf.optPerms.has(p)) grantedOptPerms.add(p);
        }});
      }}
      if (Array.isArray(saved.origins)) {{
        saved.origins.forEach((o) => {{
          if (typeof o === 'string' && o && originsSetCovers(declaredOrigins, o)) {{
            grantedOptOrigins.add(o);
          }}
        }});
      }}
      if (emitDiff && prevPerms && prevOrigins) {{
        const addedP = [...grantedOptPerms].filter((p) => !prevPerms.has(p));
        const addedO = [...grantedOptOrigins].filter((o) => !prevOrigins.has(o));
        const removedP = [...prevPerms].filter((p) => !grantedOptPerms.has(p));
        const removedO = [...prevOrigins].filter((o) => !grantedOptOrigins.has(o));
        if (addedP.length > 0 || addedO.length > 0) {{
          emitToListeners(permAddedListeners, {{ permissions: addedP, origins: addedO }});
        }}
        if (removedP.length > 0 || removedO.length > 0) {{
          emitToListeners(permRemovedListeners, {{ permissions: removedP, origins: removedO }});
        }}
      }}
    }};

    const ensurePermsBc = (ns) => {{
      try {{
        if (typeof BroadcastChannel !== 'function') return null;
        if (!permsBc) permsBc = new BroadcastChannel(PERM_BC_NAME);
        if (permsBc && typeof permsBc.unref === 'function') permsBc.unref();
        if (!permsBcHooked && permsBc) {{
          permsBcHooked = true;
          permsBc.onmessage = (ev) => {{
            try {{
              const data = ev && ev.data;
              if (data && typeof data === 'object') {{
                applySavedPermissions(ns, data, true, true);
              }}
            }} catch (_) {{}}
          }};
        }}
        return permsBc;
      }} catch (_) {{
        permsBc = null;
        return null;
      }}
    }};

    const hydrateGrantedPermissions = (ns) => {{
      ensurePermsBc(ns);
      try {{
        const onChanged = ns && ns.storage && ns.storage.onChanged;
        if (!permsChangeHooked && onChanged && typeof onChanged.addListener === 'function') {{
          permsChangeHooked = true;
          onChanged.addListener((changes, areaName) => {{
            try {{
              if (areaName && areaName !== 'local') return;
              if (changes && changes[PERM_STORAGE_KEY]) {{
                applySavedPermissions(ns, changes[PERM_STORAGE_KEY].newValue || {{ permissions: [], origins: [] }}, true, true);
              }}
            }} catch (_) {{}}
          }});
        }}
      }} catch (_) {{}}
      if (permsHydrated) return permsHydrationPromise || Promise.resolve();
      try {{
        const local = ns && ns.storage && ns.storage.local;
        const hasManifestFn = !!(ns && ns.runtime && typeof ns.runtime.getManifest === 'function');
        if (local && typeof local.get === 'function' && hasManifestFn) {{
          permsHydrated = true;
          permsHydrationPromise = new Promise((resolve) => {{
            let settled = false;
            let timer = 0;
            const finish = (items) => {{
              if (settled) return;
              settled = true;
              if (timer) {{ try {{ clearTimeout(timer); }} catch (_) {{}} timer = 0; }}
              try {{ void (ns && ns.runtime && ns.runtime.lastError); }} catch (_) {{}}
              try {{
                const saved = items && items[PERM_STORAGE_KEY];
                if (saved) applySavedPermissions(ns, saved, false, false);
              }} catch (_) {{}}
              resolve();
            }};
            try {{ timer = setTimeout(() => finish(null), 250); }} catch (_) {{}}
            try {{
              const res = local.get(PERM_STORAGE_KEY, finish);
              if (res && typeof res.then === 'function') res.then(finish, () => finish(null));
            }} catch (_) {{
              finish(null);
            }}
          }});
          return permsHydrationPromise;
        }}
      }} catch (_) {{}}
      return Promise.resolve();
    }};

    const persistGrantedPermissions = (ns) => {{
      const snapshot = {{
        permissions: Array.from(grantedOptPerms),
        origins: Array.from(grantedOptOrigins),
      }};
      try {{
        const local = ns && ns.storage && ns.storage.local;
        if (local && typeof local.set === 'function') {{
          const payload = {{}};
          payload[PERM_STORAGE_KEY] = snapshot;
          local.set(payload);
        }}
      }} catch (_) {{}}
      try {{
        const bc = ensurePermsBc(ns);
        if (bc && typeof bc.postMessage === 'function') bc.postMessage(snapshot);
      }} catch (_) {{}}
    }};

    const makeEventEmitter = (set) => ({{
      addListener(fn) {{ if (typeof fn === 'function') set.add(fn); }},
      removeListener(fn) {{ set.delete(fn); }},
      hasListener(fn) {{ return set.has(fn); }},
      hasListeners() {{ return set.size > 0; }},
    }});

    const emitToListeners = (set, payload) => {{
      for (const fn of Array.from(set)) {{
        try {{ fn(payload); }} catch (_) {{}}
      }}
    }};

    const getUrlOriginSafe = (u) => {{
      if (typeof u !== 'string' || !u) return '';
      try {{ return new URL(u).origin; }} catch (_) {{ return ''; }}
    }};

    const getSenderTabUrl = (sender) => {{
      if (!sender || typeof sender !== 'object') return '';
      if (sender.tab && typeof sender.tab.url === 'string' && sender.tab.url) return sender.tab.url;
      return typeof sender.url === 'string' ? sender.url : '';
    }};

    const findMatchingSgTab = (tabUrl, tabs, allowActiveFallback) => {{
      if (tabUrl && Array.isArray(tabs) && tabs.length > 0) {{
        const exact = tabs.find((t) => t && t.url === tabUrl);
        if (exact) return exact;
        const orig = getUrlOriginSafe(tabUrl);
        if (orig) {{
          const originMatches = tabs.filter((t) => t && getUrlOriginSafe(t.url) === orig);
          if (originMatches.length === 1) return originMatches[0];
        }}
      }}
      return allowActiveFallback ? cloneActiveTab() : null;
    }};

    let cachedNativeTabs = null;
    let lastNativeTabRefreshAt = 0;
    let nativeTabRefreshPromise = null;
    let nativeTabRefreshForced = false;
    const sgTabUrlAtCache = new Map();

    const recordRealSenderTabId = (sender, tabs) => {{
      if (!sender || typeof sender !== 'object') return;
      if (typeof sender.url === 'string' && /^chrome-extension:\/\//i.test(sender.url)) return;
      const tabUrl = getSenderTabUrl(sender);
      if (!tabUrl || !/^(https?|file):\/\//i.test(tabUrl)) return;
      if (sender.tab && typeof sender.tab.id === 'number' && sender.tab.id > 0) {{
        realTabIdByUrl.set(tabUrl, sender.tab.id);
        const sgMatch = findMatchingSgTab(tabUrl, tabs, tabs.length <= 1);
        if (sgMatch && typeof sgMatch.id === 'number') {{
          sgToNativeTabId.set(Number(sgMatch.id), sender.tab.id);
          sgTabUrlAtCache.set(Number(sgMatch.id), tabUrl);
          if (lastNativeTabRefreshAt === 0) lastNativeTabRefreshAt = Date.now();
        }}
      }}
    }};

    // CRITICAL: Record Chromium's real SessionTabHelper `sender.tab.id` FIRST (for translating
    // `tabs.sendMessage` / `tabs.connect` / `scripting` back to native Chromium tab IDs), then
    // align `sender.tab.id` to Singularity's unified tab ID for web/file content scripts so
    // Dark Reader / uBOL tab-state maps match `chrome.tabs.query` 100%. NEVER fabricate
    // `sender.tab` for `chrome-extension://` senders (popups, offscreen docs, options pages),
    // and never misattribute an unmatched background iframe to the active tab in multi-tab sessions.
    const shouldAlignSenderTab = (sender, tabs) => {{
      if (!sender || typeof sender !== 'object') return false;
      if (typeof sender.url === 'string' && /^chrome-extension:\/\//i.test(sender.url)) return false;
      const tabUrl = getSenderTabUrl(sender);
      if (!tabUrl || !/^(https?|file):\/\//i.test(tabUrl)) return false;
      if (!sender.tab || typeof sender.tab.id !== 'number' || sender.tab.id < 0) return true;
      if (tabs.length > 0) {{
        const sgMatch = findMatchingSgTab(tabUrl, tabs, tabs.length <= 1);
        if (!sgMatch) return false;
        return Number(sgMatch.id) !== Number(sender.tab.id);
      }}
      return false;
    }};

    const refreshNativeTabCache = (origQuery, ns, force) => {{
      if (typeof origQuery !== 'function') return Promise.resolve([]);
      const now = Date.now();
      if (!force && Array.isArray(cachedNativeTabs) && (now - lastNativeTabRefreshAt) < 2000) {{
        return Promise.resolve(cachedNativeTabs);
      }}
      if (nativeTabRefreshPromise && (!force || nativeTabRefreshForced)) {{
        return nativeTabRefreshPromise;
      }}
      let settled = false;
      let p = null;
      p = new Promise((resolve) => {{
        try {{
          const done = (tabs) => {{
            if (settled) return;
            settled = true;
            if (nativeTabRefreshPromise === p) {{
              nativeTabRefreshPromise = null;
              nativeTabRefreshForced = false;
            }}
            lastNativeTabRefreshAt = Date.now();
            try {{ void (ns && ns.runtime && ns.runtime.lastError); }} catch (_) {{}}
            const list = Array.isArray(tabs) ? tabs : [];
            cachedNativeTabs = list;
            try {{
              const sgTabs = getAllTabs();
              for (let i = 0; i < list.length; i++) {{
                const nt = list[i];
                if (nt && typeof nt.id === 'number' && nt.id > 0 && typeof nt.url === 'string' && nt.url) {{
                  realTabIdByUrl.set(nt.url, nt.id);
                }}
              }}
              const usedNativeIds = new Set();
              for (let i = 0; i < sgTabs.length; i++) {{
                const sg = sgTabs[i];
                if (!sg || typeof sg.url !== 'string' || !sg.url) continue;
                const sgNumId = Number(sg.id);
                const prevNativeId = sgToNativeTabId.get(sgNumId);
                const match =
                  list.find((nt) => nt && Number(nt.id) === sgNumId && nt.url === sg.url) ||
                  (prevNativeId !== undefined
                    ? list.find((nt) => nt && nt.id === prevNativeId && nt.url === sg.url && !usedNativeIds.has(nt.id))
                    : null) ||
                  list.find((nt) => nt && typeof nt.id === 'number' && nt.url === sg.url && !usedNativeIds.has(nt.id)) ||
                  list.find((nt) => nt && typeof nt.id === 'number' && nt.url === sg.url);
                if (match) {{
                  usedNativeIds.add(match.id);
                  sgToNativeTabId.set(sgNumId, match.id);
                  sgTabUrlAtCache.set(sgNumId, sg.url);
                }}
              }}
            }} catch (_) {{}}
            resolve(list);
          }};
          const res = origQuery({{}}, done);
          if (res && typeof res.then === 'function') {{
            res.then(done, () => done([]));
          }}
        }} catch (_) {{
          settled = true;
          if (nativeTabRefreshPromise === p) {{
            nativeTabRefreshPromise = null;
            nativeTabRefreshForced = false;
          }}
          resolve([]);
        }}
      }});
      if (!settled) {{
        nativeTabRefreshPromise = p;
        nativeTabRefreshForced = !!force;
      }}
      return p;
    }};

    const resolveNativeTabIdAsync = (requestedTabId, origQuery, ns) => {{
      const numId = Number(requestedTabId);
      if (!Number.isFinite(numId)) return Promise.resolve(requestedTabId);
      const sgTabsNow = getAllTabs();
      const sgTabNow = sgTabsNow.find((t) => t && Number(t.id) === numId);
      const cachedId = sgToNativeTabId.get(numId);
      if (
        cachedId !== undefined &&
        (Date.now() - lastNativeTabRefreshAt) < 2000 &&
        (!sgTabNow || !sgTabNow.url || sgTabUrlAtCache.get(numId) === sgTabNow.url)
      ) {{
        return Promise.resolve(cachedId);
      }}
      if (typeof origQuery !== 'function') {{
        return Promise.resolve(cachedId !== undefined ? cachedId : requestedTabId);
      }}
      const needsForce = !!(sgTabNow && sgTabNow.url && sgTabUrlAtCache.get(numId) !== sgTabNow.url);
      return refreshNativeTabCache(origQuery, ns, needsForce).then((nativeTabs) => {{
        const list = Array.isArray(nativeTabs) ? nativeTabs : [];
        const sgTabs = getAllTabs();
        const sgTab = sgTabs.find((t) => t && Number(t.id) === numId);
        if (sgTab) {{
          if (typeof sgTab.url === 'string' && sgTab.url) {{
            const sameIdAndUrl = list.find((t) => t && Number(t.id) === numId && t.url === sgTab.url);
            if (sameIdAndUrl) {{
              sgToNativeTabId.set(numId, numId);
              sgTabUrlAtCache.set(numId, sgTab.url);
              return numId;
            }}
            const exact = list.find((t) => t && typeof t.id === 'number' && t.url === sgTab.url);
            if (exact) {{
              sgToNativeTabId.set(numId, exact.id);
              sgTabUrlAtCache.set(numId, sgTab.url);
              return exact.id;
            }}
            const mappedByUrl = realTabIdByUrl.get(sgTab.url);
            if (typeof mappedByUrl === 'number' && mappedByUrl > 0) {{
              sgToNativeTabId.set(numId, mappedByUrl);
              sgTabUrlAtCache.set(numId, sgTab.url);
              return mappedByUrl;
            }}
            const sgOrigin = getUrlOriginSafe(sgTab.url);
            if (sgOrigin) {{
              const byOrigin = list.find((t) => t && typeof t.id === 'number' && getUrlOriginSafe(t.url) === sgOrigin);
              if (byOrigin) {{
                sgToNativeTabId.set(numId, byOrigin.id);
                sgTabUrlAtCache.set(numId, sgTab.url);
                return byOrigin.id;
              }}
            }}
          }}
          if (sgTab.audible === true) {{
            const audibleNative = list.find((t) => t && typeof t.id === 'number' && t.audible === true && (!t.url || /^(https?|file):\/\//i.test(t.url)));
            if (audibleNative) {{
              sgToNativeTabId.set(numId, audibleNative.id);
              if (sgTab.url) sgTabUrlAtCache.set(numId, sgTab.url);
              return audibleNative.id;
            }}
          }}
          if (sgTab.active) {{
            const activeNative = list.find((t) => t && typeof t.id === 'number' && t.active && (!t.url || /^(https?|file):\/\//i.test(t.url)));
            if (activeNative) {{
              sgToNativeTabId.set(numId, activeNative.id);
              if (sgTab.url) sgTabUrlAtCache.set(numId, sgTab.url);
              return activeNative.id;
            }}
          }}
          const webNative = list.filter((t) => t && typeof t.id === 'number' && (!t.url || /^(https?|file):\/\//i.test(t.url)));
          const sgWebIdx = sgTabs.filter((t) => t && (!t.url || /^(https?|file):\/\//i.test(t.url))).findIndex((t) => Number(t.id) === numId);
          if (sgWebIdx >= 0 && sgWebIdx < webNative.length && (!webNative[sgWebIdx].url || !sgTab.url)) {{
            sgToNativeTabId.set(numId, webNative[sgWebIdx].id);
            if (sgTab.url) sgTabUrlAtCache.set(numId, sgTab.url);
            return webNative[sgWebIdx].id;
          }}
          const cached = sgToNativeTabId.get(numId);
          if (cached !== undefined) {{
            if (sgTab.url) sgTabUrlAtCache.set(numId, sgTab.url);
            return cached;
          }}
          if (sgTab.active) {{
            const firstWeb = list.find((t) => t && typeof t.id === 'number' && typeof t.url === 'string' && /^(https?|file):\/\//i.test(t.url));
            if (firstWeb) {{
              sgToNativeTabId.set(numId, firstWeb.id);
              if (sgTab.url) sgTabUrlAtCache.set(numId, sgTab.url);
              return firstWeb.id;
            }}
          }}
          return requestedTabId;
        }}
        if (list.some((t) => t && Number(t.id) === numId)) {{
          return numId;
        }}
        const cachedFallback = sgToNativeTabId.get(numId);
        return cachedFallback !== undefined ? cachedFallback : requestedTabId;
      }});
    }};

    const wrapEventSenderTab = (evObj) => {{
      if (!evObj || typeof evObj.addListener !== 'function' || isShimmed(evObj)) return;
      const origAdd = evObj.addListener.bind(evObj);
      const origRem = typeof evObj.removeListener === 'function' ? evObj.removeListener.bind(evObj) : null;
      const origHas = typeof evObj.hasListener === 'function' ? evObj.hasListener.bind(evObj) : null;
      const map = new WeakMap();
      const patch = {{
        addListener(fn) {{
          if (typeof fn !== 'function') return origAdd(fn);
          let wrapped = map.get(fn);
          if (!wrapped) {{
            wrapped = function(message, sender, sendResponse) {{
              let effSender = sender;
              try {{
                const tabs = getAllTabs();
                recordRealSenderTabId(sender, tabs);
                if (shouldAlignSenderTab(sender, tabs)) {{
                  const tabUrl = getSenderTabUrl(sender);
                  const matched = findMatchingSgTab(tabUrl, tabs, true) || {{
                    id: 1,
                    windowId: 1,
                    index: 0,
                    active: true,
                    highlighted: true,
                    incognito: false,
                    status: 'complete',
                    url: '',
                    title: '',
                    audible: false
                  }};
                  const baseTab = Object.assign({{}}, matched, {{ url: tabUrl }});
                  effSender = Object.assign({{}}, sender, {{ tab: baseTab }});
                }}
              }} catch (_) {{}}
              return fn.call(this, message, effSender, sendResponse);
            }};
            map.set(fn, wrapped);
          }}
          return origAdd(wrapped);
        }}
      }};
      if (origRem) {{
        patch.removeListener = function(fn) {{
          const wrapped = (typeof fn === 'function' && map.get(fn)) || fn;
          return origRem(wrapped);
        }};
      }}
      if (origHas) {{
        patch.hasListener = function(fn) {{
          const wrapped = (typeof fn === 'function' && map.get(fn)) || fn;
          return origHas(wrapped);
        }};
      }}
      for (const [k, v] of Object.entries(patch)) {{
        try {{ Object.defineProperty(evObj, k, {{ value: v, writable: true, configurable: true }}); }}
        catch (_) {{ try {{ evObj[k] = v; }} catch (__) {{}} }}
      }}
      markShimmed(evObj);
    }};

    const installNs = (ns) => {{
      if (!ns) return;
      hydrateGrantedPermissions(ns);

      if (ns.tabs && !isShimmed(ns.tabs)) {{
        const origTabs = ns.tabs;
        const origQuery = typeof origTabs.query === 'function' ? origTabs.query.bind(origTabs) : null;
        if (origQuery) nativeTabsQuery = origQuery;
        const origGet = typeof origTabs.get === 'function' ? origTabs.get.bind(origTabs) : null;
        const origRemove = typeof origTabs.remove === 'function' ? origTabs.remove.bind(origTabs) : null;
        const origSendMessage = typeof origTabs.sendMessage === 'function' ? origTabs.sendMessage.bind(origTabs) : null;
        const origConnect = typeof origTabs.connect === 'function' ? origTabs.connect.bind(origTabs) : null;
        if (origQuery && sgToNativeTabId.size === 0) {{
          refreshNativeTabCache(origQuery, ns);
        }}
        const tabsPatch = {{
          query(queryInfo, cb) {{
            const q = (queryInfo && typeof queryInfo === 'object') ? queryInfo : {{}};
            const all = getAllTabs();
            if (all.length > 0 && !wantsExtSchemeQuery(q.url)) {{
              return finishApi(cb, filterTabs(q));
            }}
            const fallback = () => filterTabs(q);
            if (typeof cb === 'function') {{
              if (!origQuery) {{ try {{ cb(fallback()); }} catch (_) {{}} return; }}
              try {{
                origQuery(q, (res) => {{
                  const lastErr = ns.runtime && ns.runtime.lastError;
                  const valid = !lastErr && Array.isArray(res) && res.some((t) => t && typeof t.url === 'string' && /^(https?|file):\/\//i.test(t.url));
                  if (valid) {{
                    try {{ cb(res); }} catch (_) {{}}
                  }} else {{
                    try {{ cb(fallback()); }} catch (_) {{}}
                  }}
                }});
              }} catch (_) {{
                try {{ cb(fallback()); }} catch (__) {{}}
              }}
              return;
            }}
            if (!origQuery) return Promise.resolve(fallback());
            try {{
              return Promise.resolve(origQuery(q)).then((res) => {{
                const valid = Array.isArray(res) && res.some((t) => t && typeof t.url === 'string' && /^(https?|file):\/\//i.test(t.url));
                if (valid) return res;
                return fallback();
              }}, () => fallback());
            }} catch (_) {{
              return Promise.resolve(fallback());
            }}
          }},
          get(tabId, cb) {{
            const all = getAllTabs();
            const exact = all.find((t) => Number(t.id) === Number(tabId));
            if (exact) return finishApi(cb, exact);
            const fallback = cloneActiveTab();
            if (typeof cb === 'function') {{
              if (!origGet) {{ try {{ cb(fallback); }} catch (_) {{}} return; }}
              try {{
                origGet(tabId, (res) => {{
                  const lastErr = ns.runtime && ns.runtime.lastError;
                  try {{ cb((!lastErr && res) ? res : fallback); }} catch (_) {{}}
                }});
              }} catch (_) {{
                try {{ cb(fallback); }} catch (__) {{}}
              }}
              return;
            }}
            if (!origGet) return Promise.resolve(fallback);
            try {{
              return Promise.resolve(origGet(tabId)).then((res) => res || fallback, () => fallback);
            }} catch (_) {{
              return Promise.resolve(fallback);
            }}
          }},
          create(props, cb) {{
            const rawUrl = (props && typeof props.url === 'string') ? props.url : '';
            const resolved = resolveExtUrl(rawUrl);
            const active = !props || props.active !== false;
            if (resolved) sendSwBridge({{ op: 'tabs_create', url: resolved, active }});
            const baseId = (globalThis.__sgActiveTab && globalThis.__sgActiveTab.id) ? globalThis.__sgActiveTab.id + 1 : 2;
            const fake = {{
              id: baseId,
              windowId: 1,
              index: 1,
              active,
              url: resolved || rawUrl,
              status: 'loading'
            }};
            return finishApi(cb, fake);
          }},
          update(tabId, props, cb) {{
            let targetTabId = 0;
            let realProps = props;
            let realCb = cb;
            if (typeof tabId === 'object' && tabId !== null) {{
              realProps = tabId;
              realCb = props;
            }} else {{
              targetTabId = typeof tabId === 'number' ? tabId : 0;
            }}
            const rawUrl = (realProps && typeof realProps.url === 'string') ? realProps.url : '';
            const resolved = resolveExtUrl(rawUrl);
            if (resolved) sendSwBridge({{ op: 'tabs_update', url: resolved, active: true }});
            if (realProps && typeof realProps.muted === 'boolean') {{
              sendSwBridge({{ op: 'tabs_mute', tabId: targetTabId, muted: realProps.muted }});
              const mutedObj = {{ muted: realProps.muted }};
              const matchId = targetTabId > 0 ? targetTabId : (globalThis.__sgActiveTab ? Number(globalThis.__sgActiveTab.id) : 0);
              if (globalThis.__sgActiveTab && (targetTabId === 0 || Number(globalThis.__sgActiveTab.id) === matchId)) {{
                globalThis.__sgActiveTab.mutedInfo = Object.assign({{}}, mutedObj);
              }}
              if (Array.isArray(globalThis.__sgAllTabs)) {{
                for (let i = 0; i < globalThis.__sgAllTabs.length; i++) {{
                  const item = globalThis.__sgAllTabs[i];
                  if (!item) continue;
                  if (targetTabId > 0 ? Number(item.id) === targetTabId : !!item.active) {{
                    item.mutedInfo = Object.assign({{}}, mutedObj);
                  }}
                }}
              }}
            }}
            const t = cloneActiveTab() || {{ id: 1, windowId: 1, active: true, status: 'complete' }};
            if (resolved) t.url = resolved;
            if (realProps && typeof realProps.muted === 'boolean') {{
              t.mutedInfo = {{ muted: realProps.muted }};
            }}
            return finishApi(realCb, t);
          }},
          remove(tabIds, cb) {{
            if (typeof cb === 'function') {{
              if (!origRemove) {{ try {{ cb(); }} catch (_) {{}} return; }}
              try {{
                origRemove(tabIds, () => {{
                  void (ns.runtime && ns.runtime.lastError);
                  try {{ cb(); }} catch (_) {{}}
                }});
              }} catch (_) {{
                try {{ cb(); }} catch (__) {{}}
              }}
              return;
            }}
            if (!origRemove) return Promise.resolve();
            try {{
              return Promise.resolve(origRemove(tabIds)).catch(() => undefined);
            }} catch (_) {{
              return Promise.resolve();
            }}
          }},
          reload(tabId, props, cb) {{
            let realProps = props;
            let realCb = cb;
            if (typeof tabId === 'object' && tabId !== null) {{
              realProps = tabId;
              realCb = props;
            }} else if (typeof tabId === 'function') {{
              realCb = tabId;
              realProps = null;
            }} else if (typeof props === 'function') {{
              realCb = props;
              realProps = null;
            }}
            sendSwBridge({{ op: 'tabs_reload', bypassCache: !!(realProps && realProps.bypassCache) }});
            return finishApi(realCb, undefined);
          }}
        }};
        for (const mv2Fn of ['executeScript', 'insertCSS', 'removeCSS']) {{
          if (typeof origTabs[mv2Fn] !== 'function') continue;
          const origMv2 = origTabs[mv2Fn].bind(origTabs);
          tabsPatch[mv2Fn] = function(tabIdOrDetails, detailsOrCb, maybeCb) {{
            if (typeof tabIdOrDetails !== 'number') {{
              return maybeCb !== undefined ? origMv2(tabIdOrDetails, detailsOrCb, maybeCb)
                : (detailsOrCb !== undefined ? origMv2(tabIdOrDetails, detailsOrCb) : origMv2(tabIdOrDetails));
            }}
            const cb = typeof maybeCb === 'function' ? maybeCb : (typeof detailsOrCb === 'function' ? detailsOrCb : null);
            const hasDetails = detailsOrCb !== undefined && typeof detailsOrCb !== 'function';
            const invokeMv2 = (realId) => {{
              if (cb) {{
                return hasDetails ? origMv2(realId, detailsOrCb, cb) : origMv2(realId, cb);
              }}
              return hasDetails ? origMv2(realId, detailsOrCb) : origMv2(realId);
            }};
            if (cb) {{
              resolveNativeTabIdAsync(tabIdOrDetails, nativeTabsQuery, ns).then((realId) => {{
                try {{ invokeMv2(realId); }} catch (_) {{ try {{ cb(mv2Fn === 'executeScript' ? [] : undefined); }} catch (__) {{}} }}
              }});
              return undefined;
            }}
            return resolveNativeTabIdAsync(tabIdOrDetails, nativeTabsQuery, ns).then((realId) => invokeMv2(realId));
          }};
        }}
        if (origSendMessage) {{
          tabsPatch.sendMessage = function(tabId, message, optionsOrCb, maybeCb) {{
            const hasOpts = typeof optionsOrCb === 'object' && optionsOrCb !== null;
            const cb = typeof optionsOrCb === 'function' ? optionsOrCb : (typeof maybeCb === 'function' ? maybeCb : null);
            const invoke = (realId) => {{
              if (cb) {{
                return hasOpts ? origSendMessage(realId, message, optionsOrCb, cb) : origSendMessage(realId, message, cb);
              }}
              return hasOpts ? origSendMessage(realId, message, optionsOrCb) : origSendMessage(realId, message);
            }};
            if (cb) {{
              resolveNativeTabIdAsync(tabId, nativeTabsQuery, ns).then((realId) => {{
                try {{ invoke(realId); }} catch (_) {{ try {{ cb(undefined); }} catch (__) {{}} }}
              }});
              return undefined;
            }}
            return resolveNativeTabIdAsync(tabId, nativeTabsQuery, ns).then((realId) => invoke(realId));
          }};
        }}
        if (origConnect) {{
          tabsPatch.connect = function(tabId, connectInfo) {{
            const mapped = sgToNativeTabId.get(Number(tabId));
            let effId = mapped !== undefined ? mapped : tabId;
            if (mapped === undefined) {{
              const sgTab = getAllTabs().find((t) => t && Number(t.id) === Number(tabId));
              if (sgTab && sgTab.url && realTabIdByUrl.has(sgTab.url)) {{
                effId = realTabIdByUrl.get(sgTab.url);
                sgToNativeTabId.set(Number(tabId), effId);
              }}
            }}
            return connectInfo !== undefined ? origConnect(effId, connectInfo) : origConnect(effId);
          }};
        }}
        patchObject(ns, 'tabs', tabsPatch, false);
      }}

      if (ns.scripting && !isShimmed(ns.scripting)) {{
        const origScripting = ns.scripting;
        const scriptingPatch = {{}};
        for (const methodName of ['executeScript', 'insertCSS', 'removeCSS']) {{
          if (typeof origScripting[methodName] !== 'function') continue;
          const origFn = origScripting[methodName].bind(origScripting);
          scriptingPatch[methodName] = function(injection, cb) {{
            const inj = (injection && typeof injection === 'object') ? injection : null;
            const targetTabId = inj && inj.target && typeof inj.target.tabId === 'number' ? inj.target.tabId : null;
            if (targetTabId === null) {{
              return cb !== undefined ? origFn(injection, cb) : origFn(injection);
            }}
            const runWith = (realId) => {{
              const nextInj = Object.assign({{}}, inj, {{ target: Object.assign({{}}, inj.target, {{ tabId: realId }}) }});
              return cb !== undefined ? origFn(nextInj, cb) : origFn(nextInj);
            }};
            if (typeof cb === 'function') {{
              resolveNativeTabIdAsync(targetTabId, nativeTabsQuery, ns).then((realId) => {{
                try {{ runWith(realId); }} catch (_) {{ try {{ cb([]); }} catch (__) {{}} }}
              }});
              return undefined;
            }}
            return resolveNativeTabIdAsync(targetTabId, nativeTabsQuery, ns).then((realId) => runWith(realId));
          }};
        }}
        if (Object.keys(scriptingPatch).length > 0) {{
          patchObject(ns, 'scripting', scriptingPatch, false);
        }}
      }}

      if (ns.windows && !isShimmed(ns.windows)) {{
        const fakeWin = () => {{
          return {{ id: 1, focused: true, alwaysOnTop: false, incognito: false, type: 'normal', state: 'normal', tabs: getAllTabs() }};
        }};
        const winPatch = {{
          create(props, cb) {{
            let raw = '';
            if (props && typeof props.url === 'string') raw = props.url;
            else if (props && Array.isArray(props.url) && props.url.length) raw = String(props.url[0] || '');
            const resolved = resolveExtUrl(raw);
            if (resolved) sendSwBridge({{ op: 'windows_create', url: resolved, active: true }});
            return finishApi(cb, fakeWin());
          }},
          update(winId, props, cb) {{
            const realCb = typeof props === 'function' ? props : cb;
            return finishApi(realCb, fakeWin());
          }},
          get(winId, opts, cb) {{
            const realCb = typeof opts === 'function' ? opts : cb;
            return finishApi(realCb, fakeWin());
          }},
          getAll(opts, cb) {{
            const realCb = typeof opts === 'function' ? opts : cb;
            return finishApi(realCb, [fakeWin()]);
          }},
          getCurrent(opts, cb) {{
            const realCb = typeof opts === 'function' ? opts : cb;
            return finishApi(realCb, fakeWin());
          }},
          getLastFocused(opts, cb) {{
            const realCb = typeof opts === 'function' ? opts : cb;
            return finishApi(realCb, fakeWin());
          }}
        }};
        patchObject(ns, 'windows', winPatch, false);
      }}

      // Manifest-validated `chrome.permissions` shim for Service Workers & offscreen docs.
      let rawPerms = null;
      try {{ rawPerms = ns.permissions; }} catch (_) {{}}
      const hasManifestFn = !!(ns.runtime && typeof ns.runtime.getManifest === 'function');
      if ((rawPerms && typeof rawPerms === 'object' && !isShimmed(rawPerms)) || (!rawPerms && hasManifestFn)) {{
        readManifestPermissions(ns);
        const origPerms = rawPerms && typeof rawPerms === 'object' ? rawPerms : null;
        const origGetAll = origPerms && typeof origPerms.getAll === 'function' ? origPerms.getAll.bind(origPerms) : null;
        const origContains = origPerms && typeof origPerms.contains === 'function' ? origPerms.contains.bind(origPerms) : null;
        const origRemove = origPerms && typeof origPerms.remove === 'function' ? origPerms.remove.bind(origPerms) : null;
        const collectAll = () => {{
          const mf = readManifestPermissions(ns);
          const perms = new Set([...mf.reqPerms, ...grantedOptPerms]);
          const origins = new Set([...mf.reqOrigins, ...grantedOptOrigins]);
          return {{ hasManifest: mf.hasManifest, permissions: Array.from(perms), origins: Array.from(origins) }};
        }};
        const nativeContainsSafe = (query) => {{
          if (!origContains) return Promise.resolve(false);
          return new Promise((resolve) => {{
            let done = false;
            let timer = 0;
            const finish = (v) => {{
              if (done) return;
              done = true;
              if (timer) {{ try {{ clearTimeout(timer); }} catch (_) {{}} timer = 0; }}
              try {{ void (ns.runtime && ns.runtime.lastError); }} catch (_) {{}}
              resolve(Boolean(v));
            }};
            try {{ timer = setTimeout(() => finish(false), 250); }} catch (_) {{}}
            try {{
              const res = origContains(query, finish);
              if (res && typeof res.then === 'function') res.then(finish, () => finish(false));
            }} catch (_) {{
              finish(false);
            }}
          }});
        }};
        const mergeWithNative = (base) => {{
          if (!origGetAll) return Promise.resolve({{ permissions: base.permissions, origins: base.origins }});
          return new Promise((resolve) => {{
            let done = false;
            let timer = 0;
            const finish = (nativeVal) => {{
              if (done) return;
              done = true;
              if (timer) {{ try {{ clearTimeout(timer); }} catch (_) {{}} timer = 0; }}
              try {{ void (ns.runtime && ns.runtime.lastError); }} catch (_) {{}}
              const p = new Set(base.permissions);
              const o = new Set(base.origins);
              if (nativeVal && typeof nativeVal === 'object') {{
                if (Array.isArray(nativeVal.permissions)) nativeVal.permissions.forEach((x) => {{ if (typeof x === 'string') p.add(x); }});
                if (Array.isArray(nativeVal.origins)) nativeVal.origins.forEach((x) => {{ if (typeof x === 'string') o.add(x); }});
              }}
              resolve({{ permissions: Array.from(p), origins: Array.from(o) }});
            }};
            try {{ timer = setTimeout(() => finish(null), 250); }} catch (_) {{}}
            try {{
              const res = origGetAll(finish);
              if (res && typeof res.then === 'function') res.then(finish, () => finish(null));
            }} catch (_) {{
              finish(null);
            }}
          }});
        }};
        const checkContains = (query, all) => {{
          const qPerms = Array.isArray(query && query.permissions) ? query.permissions : [];
          const qOrigins = Array.isArray(query && query.origins) ? query.origins : [];
          for (let i = 0; i < qPerms.length; i++) {{
            if (!all.permissions.includes(qPerms[i])) return false;
          }}
          for (let i = 0; i < qOrigins.length; i++) {{
            const reqO = qOrigins[i];
            if (!originsSetCovers(all.origins, reqO)) return false;
          }}
          return true;
        }};
        const permsPatch = {{
          getAll(cb) {{
            const p = hydrateGrantedPermissions(ns).then(() => mergeWithNative(collectAll()));
            if (typeof cb === 'function') {{
              p.then((val) => {{ try {{ cb(val); }} catch (_) {{}} }});
              return undefined;
            }}
            return p;
          }},
          contains(perms, cb) {{
            const q = (perms && typeof perms === 'object') ? perms : {{}};
            const p = hydrateGrantedPermissions(ns).then(() => {{
              const base = collectAll();
              if (!base.hasManifest && origContains) return nativeContainsSafe(q);
              return mergeWithNative(base).then((all) => checkContains(q, all));
            }});
            if (typeof cb === 'function') {{
              p.then((ok) => {{ try {{ cb(ok); }} catch (_) {{}} }});
              return undefined;
            }}
            return p;
          }},
          request(perms, cb) {{
            const q = (perms && typeof perms === 'object') ? perms : {{}};
            const p = hydrateGrantedPermissions(ns).then(() => {{
              const reqP = Array.isArray(q.permissions) ? q.permissions.filter((x) => typeof x === 'string' && x.trim()) : [];
              const reqO = Array.isArray(q.origins) ? q.origins.filter((x) => typeof x === 'string' && x.trim()) : [];
              const mf = readManifestPermissions(ns);
              if (!mf.hasManifest) return false;
              for (let i = 0; i < reqP.length; i++) {{
                if (!mf.reqPerms.has(reqP[i]) && !mf.optPerms.has(reqP[i])) return false;
              }}
              const declaredOrigins = [...mf.reqOrigins, ...mf.optOrigins];
              for (let i = 0; i < reqO.length; i++) {{
                if (!originsSetCovers(declaredOrigins, reqO[i])) return false;
              }}
              const mfReqNorm = new Set([...mf.reqOrigins].map(normalizeOriginPattern));
              const grantedNorm = new Set([...grantedOptOrigins].map(normalizeOriginPattern));
              const addedP = [];
              const addedO = [];
              for (let i = 0; i < reqP.length; i++) {{
                const perm = reqP[i];
                if (!mf.reqPerms.has(perm) && !grantedOptPerms.has(perm)) {{
                  grantedOptPerms.add(perm);
                  addedP.push(perm);
                }}
              }}
              for (let i = 0; i < reqO.length; i++) {{
                const orig = reqO[i];
                const normOrig = normalizeOriginPattern(orig);
                if (!mf.reqOrigins.has(orig) && !mfReqNorm.has(normOrig) && !grantedOptOrigins.has(orig) && !grantedNorm.has(normOrig)) {{
                  grantedOptOrigins.add(orig);
                  grantedNorm.add(normOrig);
                  addedO.push(orig);
                }}
              }}
              if (addedP.length > 0 || addedO.length > 0) {{
                persistGrantedPermissions(ns);
                emitToListeners(permAddedListeners, {{ permissions: addedP, origins: addedO }});
              }}
              return true;
            }});
            if (typeof cb === 'function') {{
              p.then((ok) => {{ try {{ cb(ok); }} catch (_) {{}} }});
              return undefined;
            }}
            return p;
          }},
          remove(perms, cb) {{
            const q = (perms && typeof perms === 'object') ? perms : {{}};
            const p = hydrateGrantedPermissions(ns).then(() => {{
              const remP = Array.isArray(q.permissions) ? q.permissions.filter((x) => typeof x === 'string') : [];
              const remO = Array.isArray(q.origins) ? q.origins.filter((x) => typeof x === 'string') : [];
              const mf = readManifestPermissions(ns);
              const mfReqNorm = new Set([...mf.reqOrigins].map(normalizeOriginPattern));
              for (let i = 0; i < remP.length; i++) {{
                if (mf.reqPerms.has(remP[i])) return false;
              }}
              for (let i = 0; i < remO.length; i++) {{
                if (mf.reqOrigins.has(remO[i]) || mfReqNorm.has(normalizeOriginPattern(remO[i]))) return false;
              }}
              const removedP = [];
              const removedO = [];
              for (let i = 0; i < remP.length; i++) {{
                if (grantedOptPerms.delete(remP[i])) removedP.push(remP[i]);
              }}
              for (let i = 0; i < remO.length; i++) {{
                const orig = remO[i];
                const normOrig = normalizeOriginPattern(orig);
                for (const existing of Array.from(grantedOptOrigins)) {{
                  if (existing === orig || normalizeOriginPattern(existing) === normOrig) {{
                    grantedOptOrigins.delete(existing);
                    removedO.push(existing);
                  }}
                }}
              }}
              if (removedP.length > 0 || removedO.length > 0) {{
                persistGrantedPermissions(ns);
                emitToListeners(permRemovedListeners, {{ permissions: removedP, origins: removedO }});
              }}
              if (origRemove) {{
                try {{
                  const r = origRemove(q, () => {{ try {{ void (ns.runtime && ns.runtime.lastError); }} catch (_) {{}} }});
                  if (r && typeof r.catch === 'function') r.catch(() => {{}});
                }} catch (_) {{}}
              }}
              return true;
            }});
            if (typeof cb === 'function') {{
              p.then((ok) => {{ try {{ cb(ok); }} catch (_) {{}} }});
              return undefined;
            }}
            return p;
          }},
          onAdded: makeEventEmitter(permAddedListeners),
          onRemoved: makeEventEmitter(permRemovedListeners),
        }};
        patchObject(ns, 'permissions', permsPatch, true);
      }}

      const finishApiAsync = (cb, value) => {{
        if (typeof cb === 'function') {{
          try {{ queueMicrotask(() => {{ try {{ cb(value); }} catch (_) {{}} }}); }}
          catch (_) {{ setTimeout(() => {{ try {{ cb(value); }} catch (_) {{}} }}, 0); }}
          return undefined;
        }}
        return Promise.resolve(value);
      }};

      const domTabCapApi = globalThis[TAB_CAP_API_SYM];
      const tabCapturePatch = domTabCapApi || {{
        getMediaStreamId(optionsOrCb, maybeCb) {{
          const cb = typeof optionsOrCb === 'function' ? optionsOrCb : (typeof maybeCb === 'function' ? maybeCb : null);
          const streamId = 'sg_tab_capture_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 10);
          return finishApiAsync(cb, streamId);
        }},
        getCapturedTabs(cb) {{
          const activeId = (globalThis.__sgActiveTab && globalThis.__sgActiveTab.id) || 1;
          const list = globalThis.__sgTabCaptureActive
            ? [{{ tabId: activeId, status: 'active', fullscreen: false }}]
            : [];
          return finishApiAsync(cb, list);
        }},
        onStatusChanged: makeEventEmitter(statusListeners),
      }};
      patchObject(ns, 'tabCapture', tabCapturePatch, true);

      const domDesktopCapApi = globalThis[DESKTOP_CAP_API_SYM];
      let swDesktopReqSeq = 1;
      const desktopCapturePatch = domDesktopCapApi || {{
        chooseDesktopMedia(sources, targetTabOrCb, maybeCb) {{
          const cb = typeof targetTabOrCb === 'function' ? targetTabOrCb : (typeof maybeCb === 'function' ? maybeCb : null);
          const reqId = swDesktopReqSeq++;
          const streamId = 'sg_tab_capture_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 10);
          if (typeof cb === 'function') {{
            try {{ queueMicrotask(() => {{ try {{ cb(streamId, {{ canRequestAudioTrack: true }}); }} catch (_) {{}} }}); }}
            catch (_) {{ setTimeout(() => {{ try {{ cb(streamId, {{ canRequestAudioTrack: true }}); }} catch (_) {{}} }}, 0); }}
          }}
          return reqId;
        }},
        cancelChooseDesktopMedia(_requestId) {{}},
      }};
      patchObject(ns, 'desktopCapture', desktopCapturePatch, true);

      if (ns.offscreen && !isShimmed(ns.offscreen)) {{
        const offPatch = {{}};
        if (!ns.offscreen.Reason || typeof ns.offscreen.Reason !== 'object') {{
          offPatch.Reason = {{
            TESTING: 'TESTING',
            AUDIO_PLAYBACK: 'AUDIO_PLAYBACK',
            IFRAME_SCRIPTING: 'IFRAME_SCRIPTING',
            DOM_SCRAPING: 'DOM_SCRAPING',
            BLOBS: 'BLOBS',
            DOM_PARSER: 'DOM_PARSER',
            USER_MEDIA: 'USER_MEDIA',
            DISPLAY_MEDIA: 'DISPLAY_MEDIA',
            WEB_RTC: 'WEB_RTC',
            CLIPBOARD: 'CLIPBOARD',
            LOCAL_STORAGE: 'LOCAL_STORAGE',
            WORKERS: 'WORKERS',
            BATTERY_STATUS: 'BATTERY_STATUS',
            MATCH_MEDIA: 'MATCH_MEDIA',
            GEOLOCATION: 'GEOLOCATION',
          }};
        }}
        const origCreateDoc = typeof ns.offscreen.createDocument === 'function' ? ns.offscreen.createDocument.bind(ns.offscreen) : null;
        if (origCreateDoc) {{
          offPatch.createDocument = function(params, cb) {{
            const nudge = () => {{
              sendSwBridge({{ op: 'ext_offscreen_created' }});
              try {{ setTimeout(() => sendSwBridge({{ op: 'ext_offscreen_created' }}), 120); }} catch (_) {{}}
            }};
            const schedulePreCommitNudges = () => {{
              try {{
                setTimeout(() => sendSwBridge({{ op: 'ext_offscreen_created' }}), 25);
                setTimeout(() => sendSwBridge({{ op: 'ext_offscreen_created' }}), 90);
                setTimeout(() => sendSwBridge({{ op: 'ext_offscreen_created' }}), 250);
              }} catch (_) {{}}
            }};
            let targetPath = '';
            try {{
              const rawUrl = params && typeof params.url === 'string' ? params.url.trim() : '';
              if (rawUrl) {{
                const fullUrl = rawUrl.toLowerCase().startsWith('chrome-extension://')
                  ? rawUrl
                  : (ns && ns.runtime && typeof ns.runtime.getURL === 'function' ? ns.runtime.getURL(rawUrl) : rawUrl);
                targetPath = new URL(fullUrl).pathname || '';
              }}
            }} catch (_) {{}}
            let rbc = null;
            let isReady = false;
            const readyWaiters = [];
            const closeRbc = () => {{
              if (rbc) {{
                try {{ rbc.close(); }} catch (_) {{}}
                rbc = null;
              }}
            }};
            const markReady = () => {{
              if (isReady) return;
              isReady = true;
              while (readyWaiters.length > 0) {{
                const fn = readyWaiters.shift();
                try {{ fn(); }} catch (_) {{}}
              }}
            }};
            try {{
              if (typeof BroadcastChannel === 'function') {{
                rbc = new BroadcastChannel('__sg_ext_offscreen_ready_v1');
                if (typeof rbc.unref === 'function') rbc.unref();
                rbc.onmessage = (ev) => {{
                  const d = ev && ev.data;
                  if (!d || d.type !== 'ready') return;
                  if (!targetPath) {{ markReady(); return; }}
                  try {{
                    const evPath = d.href ? (new URL(String(d.href)).pathname || '') : '';
                    if (evPath === targetPath) markReady();
                  }} catch (_) {{}}
                }};
              }}
            }} catch (_) {{ closeRbc(); }}
            const cancelReady = () => {{
              closeRbc();
              markReady();
            }};
            const awaitReady = () => {{
              if (!rbc || isReady) {{
                closeRbc();
                return Promise.resolve();
              }}
              return new Promise((resolve) => {{
                let settled = false;
                let timer800 = 0;
                let timer60 = 0;
                const finish = () => {{
                  if (settled) return;
                  settled = true;
                  if (timer800) {{ try {{ clearTimeout(timer800); }} catch (_) {{}} timer800 = 0; }}
                  if (timer60) {{ try {{ clearTimeout(timer60); }} catch (_) {{}} timer60 = 0; }}
                  closeRbc();
                  resolve();
                }};
                readyWaiters.push(finish);
                try {{ if (rbc) rbc.postMessage({{ type: 'ping' }}); }} catch (_) {{}}
                try {{
                  timer60 = setTimeout(() => {{
                    if (!isReady) {{
                      sendSwBridge({{ op: 'ext_offscreen_created' }});
                      try {{ if (rbc) rbc.postMessage({{ type: 'ping' }}); }} catch (_) {{}}
                    }}
                  }}, 60);
                }} catch (_) {{}}
                try {{ timer800 = setTimeout(finish, 800); }} catch (_) {{}}
              }});
            }};
            sendSwBridge({{ op: 'ext_offscreen_created' }});
            if (typeof cb === 'function') {{
              const ret = origCreateDoc(params, function() {{
                const selfThis = this;
                const args = arguments;
                let hasErr = false;
                try {{ hasErr = !!(ns && ns.runtime && ns.runtime.lastError); }} catch (_) {{}}
                if (hasErr) {{
                  cancelReady();
                  nudge();
                  try {{ cb.apply(selfThis, args); }} catch (_) {{}}
                  return;
                }}
                nudge();
                awaitReady().then(() => {{
                  try {{ cb.apply(selfThis, args); }} catch (_) {{}}
                }});
              }});
              schedulePreCommitNudges();
              return ret;
            }}
            const res = origCreateDoc(params);
            schedulePreCommitNudges();
            if (res && typeof res.then === 'function') {{
              return res.then(
                (v) => {{ nudge(); return awaitReady().then(() => v); }},
                (err) => {{ cancelReady(); nudge(); throw err; }}
              );
            }}
            nudge();
            return res;
          }};
        }}
        if (typeof ns.offscreen.hasDocument !== 'function') {{
          offPatch.hasDocument = (cb) => finishApi(cb, false);
        }}
        if (typeof ns.offscreen.closeDocument !== 'function') {{
          offPatch.closeDocument = (cb) => finishApi(cb, undefined);
        }}
        if (Object.keys(offPatch).length > 0) {{
          patchObject(ns, 'offscreen', offPatch, false);
        }}
      }}

      if (ns.notifications && !isShimmed(ns.notifications)) {{
        const origN = ns.notifications;
        const origCreate = typeof origN.create === 'function' ? origN.create.bind(origN) : null;
        const origClear = typeof origN.clear === 'function' ? origN.clear.bind(origN) : null;
        patchObject(ns, 'notifications', {{
          create(idOrOpts, optsOrCb, maybeCb) {{
            const id = typeof idOrOpts === 'string' && idOrOpts ? idOrOpts : ('sg_notif_' + Date.now());
            const cb = typeof optsOrCb === 'function' ? optsOrCb : (typeof maybeCb === 'function' ? maybeCb : null);
            if (origCreate) {{
              try {{
                const res = origCreate.apply(null, arguments);
                if (res && typeof res.catch === 'function') return res.catch(() => id);
                return res;
              }} catch (_) {{}}
            }}
            return finishApi(cb, id);
          }},
          clear(id, cb) {{
            if (origClear) {{
              try {{
                const res = origClear.apply(null, arguments);
                if (res && typeof res.catch === 'function') return res.catch(() => true);
                return res;
              }} catch (_) {{}}
            }}
            return finishApi(cb, true);
          }}
        }}, false);
      }}

      for (const actionKey of ['action', 'browserAction']) {{
        if (ns[actionKey] && !isShimmed(ns[actionKey])) {{
          const rawAct = ns[actionKey];
          const actOverrides = {{}};
          for (const fnName of ['setBadgeText', 'setBadgeBackgroundColor', 'setIcon', 'setTitle']) {{
            if (typeof rawAct[fnName] !== 'function') continue;
            const origActFn = rawAct[fnName].bind(rawAct);
            actOverrides[fnName] = function(details, cb) {{
              const hasTabId = details && typeof details === 'object' && details.tabId !== undefined;
              const stripTab = () => {{
                const copy = Object.assign({{}}, details);
                delete copy.tabId;
                return copy;
              }};
              try {{
                if (typeof cb === 'function') {{
                  return origActFn(details, (res) => {{
                    const err = ns.runtime && ns.runtime.lastError;
                    if (err && hasTabId) {{
                      try {{ origActFn(stripTab(), () => {{ try {{ cb(res); }} catch (_) {{}} }}); }}
                      catch (_) {{ try {{ cb(res); }} catch (__) {{}} }}
                    }} else {{
                      try {{ cb(res); }} catch (_) {{}}
                    }}
                  }});
                }}
                const r = origActFn(details);
                if (r && typeof r.catch === 'function') {{
                  return r.catch(() => (hasTabId ? Promise.resolve(origActFn(stripTab())).catch(() => undefined) : undefined));
                }}
                return r;
              }} catch (_) {{
                if (hasTabId) {{
                  try {{ return origActFn(stripTab(), cb); }} catch (__) {{}}
                }}
                return finishApi(cb, undefined);
              }}
            }};
          }}
          if (Object.keys(actOverrides).length > 0) {{
            patchObject(ns, actionKey, actOverrides, false);
          }}
        }}
      }}

      if (ns.runtime) {{
        if (ns.runtime.onMessageExternal) wrapEventSenderTab(ns.runtime.onMessageExternal);
        if (ns.runtime.onMessage) wrapEventSenderTab(ns.runtime.onMessage);
        if (ns.runtime.onConnect && typeof ns.runtime.onConnect.addListener === 'function' && !isShimmed(ns.runtime.onConnect)) {{
          const evObj = ns.runtime.onConnect;
          const origAdd = evObj.addListener.bind(evObj);
          const origRem = typeof evObj.removeListener === 'function' ? evObj.removeListener.bind(evObj) : null;
          const origHas = typeof evObj.hasListener === 'function' ? evObj.hasListener.bind(evObj) : null;
          const pmap = new WeakMap();
          const cPatch = {{
            addListener(fn) {{
              if (typeof fn !== 'function') return origAdd(fn);
              let wrapped = pmap.get(fn);
              if (!wrapped) {{
                wrapped = function(port) {{
                  try {{
                    const sender = port && port.sender;
                    const tabs = getAllTabs();
                    recordRealSenderTabId(sender, tabs);
                    if (shouldAlignSenderTab(sender, tabs)) {{
                      const tabUrl = getSenderTabUrl(sender);
                      const matched = findMatchingSgTab(tabUrl, tabs, true) || {{
                        id: 1, windowId: 1, index: 0, active: true, highlighted: true,
                        incognito: false, status: 'complete', url: '', title: '', audible: false
                      }};
                      const baseTab = Object.assign({{}}, matched, {{ url: tabUrl }});
                      try {{
                        Object.defineProperty(sender, 'tab', {{ value: baseTab, writable: true, configurable: true, enumerable: true }});
                      }} catch (_) {{
                        try {{ sender.tab = baseTab; }} catch (__) {{}}
                      }}
                    }}
                  }} catch (_) {{}}
                  return fn.call(this, port);
                }};
                pmap.set(fn, wrapped);
              }}
              return origAdd(wrapped);
            }}
          }};
          if (origRem) cPatch.removeListener = (fn) => origRem((typeof fn === 'function' && pmap.get(fn)) || fn);
          if (origHas) cPatch.hasListener = (fn) => origHas((typeof fn === 'function' && pmap.get(fn)) || fn);
          for (const [k, v] of Object.entries(cPatch)) {{
            try {{ Object.defineProperty(evObj, k, {{ value: v, writable: true, configurable: true }}); }}
            catch (_) {{ try {{ evObj[k] = v; }} catch (__) {{}} }}
          }}
          markShimmed(evObj);
        }}
      }}
    }};

    let latchedChrome = null;
    let latchedBrowser = null;
    const patchAllNs = () => {{
      let chromeRef = null;
      try {{
        const curChrome = typeof chrome !== 'undefined' ? chrome : globalThis.chrome;
        if (isLiveExtNs(curChrome)) {{
          if (!latchedChrome) latchedChrome = curChrome;
          chromeRef = curChrome;
          installNs(curChrome);
        }} else if (latchedChrome && isLiveExtNs(latchedChrome)) {{
          chromeRef = latchedChrome;
          installNs(latchedChrome);
        }}
      }} catch (_) {{}}
      try {{
        const curBrowser = typeof browser !== 'undefined' ? browser : globalThis.browser;
        if (isLiveExtNs(curBrowser)) {{
          if (!latchedBrowser) latchedBrowser = curBrowser;
          if (curBrowser !== chromeRef) installNs(curBrowser);
        }} else if (latchedBrowser && isLiveExtNs(latchedBrowser) && latchedBrowser !== chromeRef) {{
          installNs(latchedBrowser);
        }}
      }} catch (_) {{}}
    }};
    try {{ Object.defineProperty(globalThis, '__sgSwRepatch', {{ value: patchAllNs, enumerable: false, configurable: true }}); }} catch (_) {{ globalThis.__sgSwRepatch = patchAllNs; }}
    patchAllNs();
    try {{ queueMicrotask(patchAllNs); }} catch (_) {{}}
    try {{ setTimeout(patchAllNs, 0); }} catch (_) {{}}
  }} catch (_) {{}}
}})();"#,
        url_json = url_json,
        title_json = title_json,
        tid = tid,
        audible_json = audible_json,
        all_tabs_json = all_tabs_json
    );
    format!("{}\n{}", EXT_SHIM_COMMON_HELPERS_JS, _sg_wrk_body)
}

fn ensure_ext_worker_sync_thread() -> &'static Arc<ExtWorkerSyncShared> {
    EXT_WORKER_SYNC.get_or_init(|| {
        let shared = Arc::new(ExtWorkerSyncShared {
            state: Mutex::new(ExtWorkerActiveTabState {
                tab_id: 1,
                url: String::new(),
                title: String::new(),
                audible: false,
                all_tabs: Vec::new(),
                seq: 0,
                done_seq: 0,
                urgent: false,
                offscreen_watch_until: None,
                attached_events: VecDeque::new(),
                paused_events: VecDeque::new(),
            }),
            cvar: Condvar::new(),
            done_cvar: Condvar::new(),
        });
        let worker_shared = Arc::clone(&shared);
        let _ = std::thread::Builder::new()
            .name("singularity-ext-sw-sync".into())
            .spawn(move || {
                let mut sessions: HashMap<String, String> = HashMap::new();
                let mut installed_sessions: HashSet<String> = HashSet::new();
                let mut armed_breakpoints: HashMap<String, (Option<String>, std::time::Instant)> =
                    HashMap::new();
                let mut auto_attach_first_seen: HashMap<String, std::time::Instant> =
                    HashMap::new();
                let mut last_seq = 0u64;
                let mark_seq_done = |seq: u64| {
                    if let Ok(mut g) = worker_shared.state.lock() {
                        if g.done_seq != seq {
                            g.done_seq = seq;
                            worker_shared.done_cvar.notify_all();
                        }
                    }
                };
                loop {
                    let mut pending_paused: Vec<CdpPausedEvent> = Vec::new();
                    let mut pending_attached: Vec<CdpAttachedEvent> = Vec::new();
                    let snapshot_opt: Option<(u64, String, String, bool, Vec<ExtensionTabSnapshot>)> = {
                        let Ok(mut guard) = worker_shared.state.lock() else {
                            return;
                        };
                        loop {
                            while let Some(ev) = guard.paused_events.pop_front() {
                                pending_paused.push(ev);
                            }
                            while let Some(ev) = guard.attached_events.pop_front() {
                                pending_attached.push(ev);
                            }
                            if !pending_paused.is_empty() || !pending_attached.is_empty() {
                                break Some((
                                    guard.tab_id,
                                    guard.url.clone(),
                                    guard.title.clone(),
                                    guard.audible,
                                    guard.all_tabs.clone(),
                                ));
                            }
                            if guard.seq != last_seq {
                                // Coalesce rapid tab-switch bursts (120ms debounce) unless marked
                                // urgent (extension popup open / audio state change / new worker or offscreen doc).
                                if !guard.urgent {
                                    let seen_seq = guard.seq;
                                    match worker_shared.cvar.wait_timeout(
                                        guard,
                                        std::time::Duration::from_millis(120),
                                    ) {
                                        Ok((g, _)) => {
                                            guard = g;
                                            while let Some(ev) = guard.paused_events.pop_front() {
                                                pending_paused.push(ev);
                                            }
                                            while let Some(ev) = guard.attached_events.pop_front() {
                                                pending_attached.push(ev);
                                            }
                                            if !pending_paused.is_empty()
                                                || !pending_attached.is_empty()
                                            {
                                                break Some((
                                                    guard.tab_id,
                                                    guard.url.clone(),
                                                    guard.title.clone(),
                                                    guard.audible,
                                                    guard.all_tabs.clone(),
                                                ));
                                            }
                                            if guard.seq != seen_seq && !guard.urgent {
                                                continue;
                                            }
                                        }
                                        Err(_) => return,
                                    }
                                }
                                last_seq = guard.seq;
                                guard.urgent = false;
                                break Some((
                                    guard.tab_id,
                                    guard.url.clone(),
                                    guard.title.clone(),
                                    guard.audible,
                                    guard.all_tabs.clone(),
                                ));
                            }
                            if let Some(deadline) = guard.offscreen_watch_until {
                                let now = std::time::Instant::now();
                                if now < deadline {
                                    let wait_dur = (deadline - now)
                                        .min(std::time::Duration::from_millis(40));
                                    match worker_shared.cvar.wait_timeout(guard, wait_dur) {
                                        Ok((g, timeout_res)) => {
                                            guard = g;
                                            if timeout_res.timed_out()
                                                && guard.paused_events.is_empty()
                                                && guard.attached_events.is_empty()
                                                && guard.seq == last_seq
                                            {
                                                if std::time::Instant::now() >= deadline {
                                                    guard.offscreen_watch_until = None;
                                                }
                                                break Some((
                                                    guard.tab_id,
                                                    guard.url.clone(),
                                                    guard.title.clone(),
                                                    guard.audible,
                                                    guard.all_tabs.clone(),
                                                ));
                                            }
                                            continue;
                                        }
                                        Err(_) => return,
                                    }
                                } else {
                                    guard.offscreen_watch_until = None;
                                }
                            }
                            if !armed_breakpoints.is_empty() {
                                match worker_shared
                                    .cvar
                                    .wait_timeout(guard, std::time::Duration::from_secs(2))
                                {
                                    Ok((g, timeout_res)) => {
                                        guard = g;
                                        if timeout_res.timed_out() {
                                            break Some((
                                                guard.tab_id,
                                                guard.url.clone(),
                                                guard.title.clone(),
                                                guard.audible,
                                                guard.all_tabs.clone(),
                                            ));
                                        }
                                        continue;
                                    }
                                    Err(_) => return,
                                }
                            }
                            match worker_shared.cvar.wait(guard) {
                                Ok(g) => guard = g,
                                Err(_) => return,
                            }
                        }
                    };

                    let Some((snap_tab_id, snap_url, snap_title, snap_audible, snap_all_tabs)) =
                        snapshot_opt
                    else {
                        continue;
                    };

                    // Priority 0 + Priority 1: Immediately service `Debugger.paused` (V8
                    // `beforeScriptExecution`, firing AFTER `WillEvaluateServiceWorkerOnWorkerThread`
                    // binds native `chrome.*`/`browser.*` and BEFORE byte 0 of `background.js`) and
                    // `Target.attachedToTarget` events so extension Service Workers are shimmed
                    // pre-line-1 with zero hang!
                    if !pending_paused.is_empty() || !pending_attached.is_empty() {
                        let mut cached_js: Option<String> = None;
                        let mut cached_dom_js: Option<String> = None;

                        for pev in pending_paused {
                            if let Some((bp_id_opt, _)) = armed_breakpoints.remove(&pev.session_id) {
                                if let Some(bp_id) = bp_id_opt {
                                    let _ = cdp_call_session(
                                        Some(&pev.session_id),
                                        "Debugger.removeBreakpoint",
                                        serde_json::json!({ "breakpointId": bp_id }),
                                        std::time::Duration::from_millis(600),
                                        false,
                                    );
                                }
                                let js_str = cached_js.get_or_insert_with(|| {
                                    build_extension_worker_shim_js(
                                        snap_tab_id,
                                        &snap_url,
                                        &snap_title,
                                        snap_audible,
                                        &snap_all_tabs,
                                    )
                                });
                                if cdp_call_session(
                                    Some(&pev.session_id),
                                    "Runtime.evaluate",
                                    serde_json::json!({
                                        "expression": js_str.as_str(),
                                        "silent": true,
                                        "returnByValue": false
                                    }),
                                    std::time::Duration::from_millis(1200),
                                    false,
                                )
                                .is_ok()
                                {
                                    installed_sessions.insert(pev.session_id.clone());
                                }
                            }
                            // Unconditionally resume and disable the debugger so no worker can EVER stay paused.
                            let _ = cdp_call_session(
                                Some(&pev.session_id),
                                "Debugger.resume",
                                serde_json::json!({}),
                                std::time::Duration::from_millis(1000),
                                false,
                            );
                            let _ = cdp_call_session(
                                Some(&pev.session_id),
                                "Debugger.disable",
                                serde_json::json!({}),
                                std::time::Duration::from_millis(1000),
                                false,
                            );
                        }

                        for ev in pending_attached {
                            let is_ext_worker = (ev.target_type == "service_worker"
                                || ev.target_type == "worker")
                                && starts_with_ignore_ascii_case(&ev.url, "chrome-extension://");
                            let is_ext_bg_page = ev.target_type == "background_page"
                                && (starts_with_ignore_ascii_case(&ev.url, "chrome-extension://")
                                    || ev.url.is_empty()
                                    || starts_with_ignore_ascii_case(&ev.url, "about:"));
                            let is_ext_dom = is_ext_bg_page
                                || ((ev.target_type == "page"
                                    || (ev.target_type == "other"
                                        && !is_extension_script_or_worklet_url(&ev.url)))
                                    && starts_with_ignore_ascii_case(
                                        &ev.url,
                                        "chrome-extension://",
                                    ));
                            if is_ext_worker || is_ext_dom {
                                if !ev.waiting_for_debugger
                                    && installed_sessions.contains(&ev.session_id)
                                {
                                    continue;
                                }
                                if let Ok(mut reg) = ext_worker_sessions_set().lock() {
                                    reg.insert(ev.session_id.clone());
                                }
                                if !ev.target_id.is_empty() {
                                    sessions.insert(ev.target_id.clone(), ev.session_id.clone());
                                }
                                if !is_ext_dom {
                                    let _ = cdp_call_session(
                                        Some(&ev.session_id),
                                        "Runtime.addBinding",
                                        serde_json::json!({ "name": "__sgSwBridge" }),
                                        std::time::Duration::from_millis(1000),
                                        false,
                                    );
                                }
                                // For extension Service Workers paused at `waitingForDebugger == true`,
                                // Chromium has not yet invoked `WillEvaluateServiceWorkerOnWorkerThread`
                                // (native `chrome.*`/`browser.*` bindings do not exist yet). Arm V8's
                                // `beforeScriptExecution` instrumentation breakpoint, then release
                                // `WaitForDebuggerIfNeeded()` so V8 pauses right AFTER native bindings
                                // install and BEFORE byte 0 of `background.js`.
                                let mut armed_ok = false;
                                if is_ext_worker
                                    && ev.waiting_for_debugger
                                    && cdp_call_session(
                                        Some(&ev.session_id),
                                        "Debugger.enable",
                                        serde_json::json!({}),
                                        std::time::Duration::from_millis(800),
                                        false,
                                    )
                                    .is_ok()
                                {
                                    match cdp_call_session(
                                        Some(&ev.session_id),
                                        "Debugger.setInstrumentationBreakpoint",
                                        serde_json::json!({ "instrumentation": "beforeScriptExecution" }),
                                        std::time::Duration::from_millis(800),
                                        false,
                                    ) {
                                        Ok(bp_val) => {
                                            let bp_id = bp_val
                                                .get("breakpointId")
                                                .and_then(|v| v.as_str())
                                                .map(str::to_string);
                                            armed_breakpoints.insert(
                                                ev.session_id.clone(),
                                                (bp_id, std::time::Instant::now()),
                                            );
                                            armed_ok = true;
                                        }
                                        Err(_) => {
                                            let _ = cdp_call_session(
                                                Some(&ev.session_id),
                                                "Debugger.disable",
                                                serde_json::json!({}),
                                                std::time::Duration::from_millis(600),
                                                false,
                                            );
                                        }
                                    }
                                }
                                let mut resumed_early = false;
                                if !armed_ok {
                                    let js_str = cached_js.get_or_insert_with(|| {
                                        build_extension_worker_shim_js(
                                            snap_tab_id,
                                            &snap_url,
                                            &snap_title,
                                            snap_audible,
                                            &snap_all_tabs,
                                        )
                                    });
                                    let eval_expr = if is_ext_dom {
                                        let dom_expr = cached_dom_js
                                            .get_or_insert_with(|| {
                                                format!("{}\n{}", TAB_CAPTURE_MEDIA_SHIM_JS, js_str)
                                            })
                                            .as_str();
                                        let _ = cdp_send_fire_and_forget(
                                            Some(&ev.session_id),
                                            "Runtime.addBinding",
                                            serde_json::json!({ "name": "__sgSwBridge" }),
                                        );
                                        let _ = cdp_send_fire_and_forget(
                                            Some(&ev.session_id),
                                            "Page.enable",
                                            serde_json::json!({}),
                                        );
                                        let _ = cdp_call_session(
                                            Some(&ev.session_id),
                                            "Page.addScriptToEvaluateOnNewDocument",
                                            serde_json::json!({ "source": dom_expr }),
                                            std::time::Duration::from_millis(3500),
                                            false,
                                        );
                                        if ev.waiting_for_debugger {
                                            let _ = cdp_call_session(
                                                Some(&ev.session_id),
                                                "Runtime.runIfWaitingForDebugger",
                                                serde_json::json!({}),
                                                std::time::Duration::from_millis(1000),
                                                false,
                                            );
                                            resumed_early = true;
                                        }
                                        dom_expr
                                    } else {
                                        js_str.as_str()
                                    };
                                    let eval_ok = cdp_call_session(
                                        Some(&ev.session_id),
                                        "Runtime.evaluate",
                                        serde_json::json!({
                                            "expression": eval_expr,
                                            "silent": true,
                                            "returnByValue": false
                                        }),
                                        std::time::Duration::from_millis(1200),
                                        false,
                                    )
                                    .is_ok();
                                    if eval_ok {
                                        installed_sessions.insert(ev.session_id.clone());
                                    }
                                }
                                if ev.waiting_for_debugger
                                    && !resumed_early
                                    && cdp_call_session(
                                        Some(&ev.session_id),
                                        "Runtime.runIfWaitingForDebugger",
                                        serde_json::json!({}),
                                        std::time::Duration::from_millis(1000),
                                        false,
                                    )
                                    .is_err()
                                    && armed_ok
                                {
                                    if let Some((Some(bp_id), _)) =
                                        armed_breakpoints.remove(&ev.session_id)
                                    {
                                        let _ = cdp_call_session(
                                            Some(&ev.session_id),
                                            "Debugger.removeBreakpoint",
                                            serde_json::json!({ "breakpointId": bp_id }),
                                            std::time::Duration::from_millis(600),
                                            false,
                                        );
                                    }
                                    let _ = cdp_call_session(
                                        Some(&ev.session_id),
                                        "Debugger.disable",
                                        serde_json::json!({}),
                                        std::time::Duration::from_millis(600),
                                        false,
                                    );
                                }
                            } else if ev.waiting_for_debugger
                                || ev.target_type == "service_worker"
                                || ev.target_type == "background_page"
                            {
                                // Offload non-extension SW resumes onto the dedicated fast-lane thread
                                // so website workers never block behind slower extension RPCs.
                                if ev.waiting_for_debugger {
                                    enqueue_fastlane_cdp_task(
                                        FastLaneCdpTask::ResumeAndDetachWebWorker {
                                            session_id: ev.session_id,
                                        },
                                    );
                                } else {
                                    let _ = cdp_send_fire_and_forget(
                                        None,
                                        "Target.detachFromTarget",
                                        serde_json::json!({ "sessionId": ev.session_id }),
                                    );
                                }
                            }
                        }
                        continue;
                    }

                    if !is_dynamic_extensions_active() {
                        mark_seq_done(last_seq);
                        continue;
                    }
                    // CRITICAL: Always pass an explicit `filter` including `service_worker`, `page`,
                    // and `other` so both extension Service Workers AND MV3 offscreen documents are discovered!
                    let Ok(targets_val) = cdp_call_session(
                        None,
                        "Target.getTargets",
                        serde_json::json!({ "filter": cdp_extension_target_filter() }),
                        std::time::Duration::from_millis(1200),
                        false,
                    ) else {
                        mark_seq_done(last_seq);
                        continue;
                    };
                    let Some(infos) = targets_val.get("targetInfos").and_then(|v| v.as_array())
                    else {
                        mark_seq_done(last_seq);
                        continue;
                    };

                    let mut live_ext_targets: Vec<(String, bool, bool)> = Vec::new();
                    for info in infos {
                        let kind = info.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        let url = info.get("url").and_then(|v| v.as_str()).unwrap_or("");
                        if kind == "other" && is_extension_script_or_worklet_url(url) {
                            continue;
                        }
                        let is_dom =
                            kind == "background_page" || kind == "page" || kind == "other";
                        let is_auto_attached = kind == "service_worker";
                        if kind != "service_worker" && kind != "worker" && !is_dom {
                            continue;
                        }
                        let is_ambiguous_bg = kind == "background_page"
                            && (url.is_empty() || starts_with_ignore_ascii_case(url, "about:"));
                        if !starts_with_ignore_ascii_case(url, "chrome-extension://")
                            && !is_ambiguous_bg
                        {
                            continue;
                        }
                        if let Some(tid) = info
                            .get("targetId")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                        {
                            live_ext_targets.push((tid.to_string(), is_dom, is_auto_attached));
                        }
                    }

                    {
                        let live_set: HashSet<&str> = live_ext_targets
                            .iter()
                            .map(|(tid, _, _)| tid.as_str())
                            .collect();
                        auto_attach_first_seen.retain(|tid, _| live_set.contains(tid.as_str()));
                        sessions.retain(|tid, sid| {
                            let keep = live_set.contains(tid.as_str());
                            if !keep {
                                installed_sessions.remove(sid.as_str());
                                armed_breakpoints.remove(sid.as_str());
                                if let Ok(mut reg) = ext_worker_sessions_set().lock() {
                                    reg.remove(sid.as_str());
                                }
                                stop_cdp_tab_capture_sessions(sid.as_str());
                            }
                            keep
                        });
                        let mut expired_breakpoints: Vec<(String, Option<String>)> = Vec::new();
                        armed_breakpoints.retain(|sid, (bp_id, t)| {
                            let keep = t.elapsed() < std::time::Duration::from_secs(10);
                            if !keep {
                                expired_breakpoints.push((sid.clone(), bp_id.clone()));
                            }
                            keep
                        });
                        for (sid, bp_id_opt) in expired_breakpoints {
                            if let Some(bp_id) = bp_id_opt {
                                let _ = cdp_call_session(
                                    Some(&sid),
                                    "Debugger.removeBreakpoint",
                                    serde_json::json!({ "breakpointId": bp_id }),
                                    std::time::Duration::from_millis(600),
                                    false,
                                );
                            }
                            let _ = cdp_call_session(
                                Some(&sid),
                                "Debugger.resume",
                                serde_json::json!({}),
                                std::time::Duration::from_millis(600),
                                false,
                            );
                            let _ = cdp_call_session(
                                Some(&sid),
                                "Debugger.disable",
                                serde_json::json!({}),
                                std::time::Duration::from_millis(600),
                                false,
                            );
                        }
                    }

                    if live_ext_targets.is_empty() {
                        mark_seq_done(last_seq);
                        continue;
                    }

                    // Lightweight ~700-byte state update for already-shimmed sessions (avoids
                    // re-sending 60-89 KB shims across the 64 KiB CDP pipe on every title/tab change).
                    let state_js = build_extension_worker_tab_state_update_js(
                        snap_tab_id,
                        &snap_url,
                        &snap_title,
                        snap_audible,
                        &snap_all_tabs,
                    );
                    let mut full_js: Option<String> = None;
                    let mut full_dom_js: Option<String> = None;
                    let auto_attach_active = CDP_AUTO_ATTACH_ACTIVE.load(Ordering::Acquire);
                    let mut interrupted_by_urgent = false;
                    let mut installed_new_dom = false;
                    let mut all_dom_installed = true;

                    for (tid, is_dom, is_auto_attached) in live_ext_targets {
                        // Never stall a newly arrived `Debugger.paused` or `Target.attachedToTarget`
                        // behind slower `Target.getTargets` evaluations.
                        if worker_shared
                            .state
                            .lock()
                            .map(|g| !g.paused_events.is_empty() || !g.attached_events.is_empty())
                            .unwrap_or(false)
                        {
                            interrupted_by_urgent = true;
                            break;
                        }
                        let sid = if let Some(existing) = sessions.get(&tid) {
                            auto_attach_first_seen.remove(&tid);
                            existing.clone()
                        } else if is_auto_attached && auto_attach_active
                            && auto_attach_first_seen
                                .entry(tid.clone())
                                .or_insert_with(std::time::Instant::now)
                                .elapsed()
                                < std::time::Duration::from_secs(3)
                        {
                            // Owned by `Target.setAutoAttach(waitForDebuggerOnStart: true)`: give
                            // brand-new Service Workers up to 3s to complete their auto-attach
                            // handshake without spawning a duplicate manual session, while still
                            // recovering any worker orphaned by a transient timeout afterwards.
                            continue;
                        } else {
                            let Ok(attached) = cdp_call_session(
                                None,
                                "Target.attachToTarget",
                                serde_json::json!({
                                    "targetId": tid,
                                    "flatten": true
                                }),
                                std::time::Duration::from_millis(1200),
                                false,
                            ) else {
                                if is_dom {
                                    all_dom_installed = false;
                                }
                                continue;
                            };
                            let Some(new_sid) = attached
                                .get("sessionId")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                            else {
                                if is_dom {
                                    all_dom_installed = false;
                                }
                                continue;
                            };
                            if let Ok(mut reg) = ext_worker_sessions_set().lock() {
                                reg.insert(new_sid.clone());
                            }
                            auto_attach_first_seen.remove(&tid);
                            sessions.insert(tid.clone(), new_sid.clone());
                            new_sid
                        };

                        if armed_breakpoints.contains_key(&sid) {
                            continue;
                        }

                        if installed_sessions.contains(&sid) {
                            match cdp_call_session(
                                Some(&sid),
                                "Runtime.evaluate",
                                serde_json::json!({
                                    "expression": state_js.as_str(),
                                    "silent": true,
                                    "returnByValue": true
                                }),
                                std::time::Duration::from_millis(900),
                                false,
                            ) {
                                Ok(val)
                                    if val
                                        .pointer("/result/value")
                                        .and_then(|v| v.as_bool())
                                        == Some(true) =>
                                {
                                    continue;
                                }
                                Ok(_) => {
                                    // Target navigated or reset its V8 context; fall through to re-install.
                                    installed_sessions.remove(&sid);
                                }
                                Err(_) => {
                                    if is_dom {
                                        all_dom_installed = false;
                                    }
                                    sessions.remove(&tid);
                                    installed_sessions.remove(&sid);
                                    armed_breakpoints.remove(&sid);
                                    if let Ok(mut reg) = ext_worker_sessions_set().lock() {
                                        reg.remove(&sid);
                                    }
                                    stop_cdp_tab_capture_sessions(&sid);
                                    continue;
                                }
                            }
                        }

                        let js_str = full_js.get_or_insert_with(|| {
                            build_extension_worker_shim_js(
                                snap_tab_id,
                                &snap_url,
                                &snap_title,
                                snap_audible,
                                &snap_all_tabs,
                            )
                        });
                        let mut added_on_new_doc = false;
                        let eval_expr = if is_dom {
                            let dom_expr = full_dom_js
                                .get_or_insert_with(|| {
                                    format!("{}\n{}", TAB_CAPTURE_MEDIA_SHIM_JS, js_str)
                                })
                                .as_str();
                            let _ = cdp_send_fire_and_forget(
                                Some(&sid),
                                "Runtime.addBinding",
                                serde_json::json!({ "name": "__sgSwBridge" }),
                            );
                            let _ = cdp_send_fire_and_forget(
                                Some(&sid),
                                "Page.enable",
                                serde_json::json!({}),
                            );
                            added_on_new_doc = cdp_call_session(
                                Some(&sid),
                                "Page.addScriptToEvaluateOnNewDocument",
                                serde_json::json!({ "source": dom_expr }),
                                std::time::Duration::from_millis(3500),
                                false,
                            )
                            .is_ok();
                            dom_expr
                        } else {
                            let _ = cdp_call_session(
                                Some(&sid),
                                "Runtime.addBinding",
                                serde_json::json!({ "name": "__sgSwBridge" }),
                                std::time::Duration::from_millis(1000),
                                false,
                            );
                            js_str.as_str()
                        };
                        match cdp_call_session(
                            Some(&sid),
                            "Runtime.evaluate",
                            serde_json::json!({
                                "expression": eval_expr,
                                "silent": true,
                                "returnByValue": false
                            }),
                            std::time::Duration::from_millis(1200),
                            false,
                        ) {
                            Ok(_) => {
                                installed_sessions.insert(sid);
                                if is_dom {
                                    installed_new_dom = true;
                                }
                            }
                            Err(_) if added_on_new_doc => {
                                // `Page.addScriptToEvaluateOnNewDocument` is armed, but
                                // `Runtime.evaluate` timed out (e.g. during CEF GetNewBrowserInfo).
                                // Do NOT mark installed so the next 40ms watch tick retries
                                // `Runtime.evaluate` directly on the already-attached session.
                                if is_dom {
                                    all_dom_installed = false;
                                }
                            }
                            Err(_) => {
                                if is_dom {
                                    all_dom_installed = false;
                                }
                                sessions.remove(&tid);
                                installed_sessions.remove(&sid);
                                armed_breakpoints.remove(&sid);
                                if let Ok(mut reg) = ext_worker_sessions_set().lock() {
                                    reg.remove(&sid);
                                }
                                stop_cdp_tab_capture_sessions(&sid);
                            }
                        }
                    }
                    if installed_new_dom && all_dom_installed && !interrupted_by_urgent {
                        if let Ok(mut g) = worker_shared.state.lock() {
                            g.offscreen_watch_until = None;
                        }
                    }
                    if interrupted_by_urgent {
                        last_seq = last_seq.wrapping_sub(1);
                    } else {
                        mark_seq_done(last_seq);
                    }
                }
            });
        shared
    })
}

fn nudge_ext_worker_sync_cef(urgent: bool) {
    if let Some(shared) = EXT_WORKER_SYNC.get() {
        if let Ok(mut guard) = shared.state.lock() {
            if urgent {
                guard.urgent = true;
            }
            guard.seq = guard.seq.wrapping_add(1);
            shared.cvar.notify_one();
        }
    }
}

fn nudge_ext_worker_sync_for_offscreen_cef() {
    static LAST_URGENT_MS: AtomicU64 = AtomicU64::new(0);
    let now = monotonic_millis();
    let prev = LAST_URGENT_MS.load(Ordering::Relaxed);
    let urgent = if now.saturating_sub(prev) >= 100 {
        LAST_URGENT_MS
            .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    } else {
        false
    };
    nudge_ext_worker_sync_cef(urgent);
}

fn nudge_ext_worker_sync_for_offscreen_immediate_cef() {
    let shared = ensure_ext_worker_sync_thread();
    if let Ok(mut guard) = shared.state.lock() {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(2600);
        if guard.offscreen_watch_until.is_none_or(|cur| deadline > cur) {
            guard.offscreen_watch_until = Some(deadline);
        }
        guard.urgent = true;
        guard.seq = guard.seq.wrapping_add(1);
        shared.cvar.notify_one();
    }
}

fn sync_extension_workers_active_tab_inner(tab_id: u64, url: &str, title: &str, urgent: bool) {
    let shared = ensure_ext_worker_sync_thread();
    if let Ok(mut guard) = shared.state.lock() {
        guard.tab_id = tab_id;
        guard.url.clear();
        guard.url.push_str(url);
        guard.title.clear();
        guard.title.push_str(title);
        if let Some(existing) = guard.all_tabs.iter_mut().find(|t| t.tab_id == tab_id) {
            existing.url.clear();
            existing.url.push_str(url);
            existing.title.clear();
            existing.title.push_str(title);
            guard.audible = existing.audible;
        }
        for t in &mut guard.all_tabs {
            t.active = t.tab_id == tab_id;
        }
        if urgent {
            guard.urgent = true;
        }
        guard.seq = guard.seq.wrapping_add(1);
        shared.cvar.notify_one();
    }
}

/// Non-blockingly updates every running `chrome-extension://` Service Worker, Background Page, and
/// extension document with the full open-tab snapshot including real per-tab `audible` state.
pub fn sync_extension_workers_tabs_cef(
    tab_id: u64,
    url: &str,
    title: &str,
    audible: bool,
    tabs: Vec<ExtensionTabSnapshot>,
    urgent: bool,
) {
    let shared = ensure_ext_worker_sync_thread();
    if let Ok(mut guard) = shared.state.lock() {
        guard.tab_id = tab_id;
        guard.url.clear();
        guard.url.push_str(url);
        guard.title.clear();
        guard.title.push_str(title);
        guard.audible = audible;
        guard.all_tabs = tabs;
        if urgent {
            guard.urgent = true;
        }
        guard.seq = guard.seq.wrapping_add(1);
        shared.cvar.notify_one();
    }
}

/// Urgently updates every running `chrome-extension://` Service Worker with the active-tab snapshot
/// and pumps CEF briefly (up to `max_wait`, typically 3–10ms) so the Service Worker ALREADY holds
/// the current tab URL and patched `chrome.tabs` BEFORE an extension popup queries it (fixes
/// Dark Reader showing `× about:` on initial popup open).
pub fn sync_extension_workers_tabs_cef_wait(
    tab_id: u64,
    url: &str,
    title: &str,
    audible: bool,
    tabs: Vec<ExtensionTabSnapshot>,
    max_wait: std::time::Duration,
) {
    let shared = ensure_ext_worker_sync_thread();
    let target_seq = {
        let Ok(mut guard) = shared.state.lock() else {
            return;
        };
        guard.tab_id = tab_id;
        guard.url.clear();
        guard.url.push_str(url);
        guard.title.clear();
        guard.title.push_str(title);
        guard.audible = audible;
        guard.all_tabs = tabs;
        guard.urgent = true;
        guard.seq = guard.seq.wrapping_add(1);
        let seq = guard.seq;
        shared.cvar.notify_one();
        seq
    };
    if !is_dynamic_extensions_active() || max_wait.is_zero() {
        return;
    }
    let deadline = std::time::Instant::now() + max_wait;
    loop {
        pump_cef_message_loop();
        let now = std::time::Instant::now();
        if now >= deadline {
            break;
        }
        let Ok(guard) = shared.state.lock() else {
            break;
        };
        if (guard.done_seq.wrapping_sub(target_seq) as i64) >= 0 {
            break;
        }
        let slice = (deadline - now).min(std::time::Duration::from_millis(3));
        let _ = shared.done_cvar.wait_timeout(guard, slice);
    }
}

/// Non-blockingly updates every running `chrome-extension://` Service Worker and Background Page
/// with the active Alloy tab metadata (120ms debounced so rapid tab switching generates zero CDP churn).
#[allow(dead_code)]
pub fn sync_extension_workers_active_tab_cef(tab_id: u64, url: &str, title: &str) {
    sync_extension_workers_active_tab_inner(tab_id, url, title, false);
}

/// Immediately (zero-debounce) pushes active tab metadata to extension Service Workers right
/// before opening an extension popup.
#[allow(dead_code)]
pub fn sync_extension_workers_active_tab_cef_urgent(tab_id: u64, url: &str, title: &str) {
    sync_extension_workers_active_tab_inner(tab_id, url, title, true);
}

/// Loads (or reloads) an unpacked extension directory LIVE into Chromium with zero restart.
pub fn dynamic_load_extension_cef(
    roaming_root: &Path,
    dir_id: &str,
    install_path: &Path,
    pump_ui: bool,
) -> Result<String, String> {
    if !is_dynamic_extensions_active() {
        return Err("Dynamic extensions bridge is not active".into());
    }
    if extension_dir_has_background_worker(install_path) {
        arm_sw_auto_attach_if_needed(pump_ui);
    }
    let abs = clean_win_abs_path(install_path);
    let val = cdp_call(
        "Extensions.loadUnpacked",
        serde_json::json!({ "path": abs }),
        std::time::Duration::from_millis(6000),
        pump_ui,
    )?;
    let rt_id = val
        .get("id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase())
        .ok_or_else(|| "Chromium did not return an extension ID from Extensions.loadUnpacked".to_string())?;
    register_loaded_extension_runtime_id(&rt_id);
    crate::extensions::save_extension_runtime_id(roaming_root, dir_id, &rt_id);
    invalidate_extension_host_domains_cache();
    nudge_ext_worker_sync_cef(true);
    Ok(rt_id)
}

fn resolve_live_runtime_id(
    roaming_root: &Path,
    dir_id: &str,
    install_path: &Path,
    pump_ui: bool,
) -> Option<String> {
    if let Some(rt_id) = crate::extensions::read_extension_meta(roaming_root, dir_id)
        .runtime_id
        .filter(|id| crate::extensions::is_chrome_store_id(id))
    {
        return Some(rt_id);
    }
    let norm_target = normalize_win_ext_path(&clean_win_abs_path(install_path));
    if let Some(loaded) = query_loaded_unpacked_extensions(pump_ui) {
        for (rt_id, loaded_path) in loaded {
            if normalize_win_ext_path(&loaded_path) == norm_target {
                return Some(rt_id);
            }
        }
    }
    if let Some(rt_id) = crate::extensions::find_runtime_extension_id(
        roaming_root,
        install_path,
        dir_id,
        "",
    ) {
        return Some(rt_id);
    }
    if let Ok(raw) = std::fs::read_to_string(install_path.join("manifest.json")) {
        if let Ok(m) = serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{feff}'))
        {
            if let Some(rt_id) = m
                .get("key")
                .and_then(|v| v.as_str())
                .and_then(crate::extensions::chromium_id_from_public_key_b64)
            {
                return Some(rt_id);
            }
        }
    }
    if crate::extensions::is_chrome_store_id(dir_id) {
        return Some(dir_id.to_ascii_lowercase());
    }
    None
}

/// Unloads and uninstalls an unpacked extension LIVE from Chromium with zero restart.
pub fn dynamic_unload_extension_cef(
    roaming_root: &Path,
    dir_id: &str,
    install_path: &Path,
    pump_ui: bool,
) -> Result<(), String> {
    if !is_dynamic_extensions_active() {
        return Err("Dynamic extensions bridge is not active".into());
    }
    let Some(rt_id) = resolve_live_runtime_id(roaming_root, dir_id, install_path, pump_ui) else {
        return Ok(());
    };
    let res = cdp_call(
        "Extensions.uninstall",
        serde_json::json!({ "id": rt_id }),
        std::time::Duration::from_millis(5000),
        pump_ui,
    );
    match res {
        Ok(_) => {
            unregister_loaded_extension_runtime_id(&rt_id);
            invalidate_extension_host_domains_cache();
            // Brief settle so Windows releases any file handle inside the unpacked directory.
            std::thread::sleep(std::time::Duration::from_millis(80));
            Ok(())
        }
        Err(msg) => {
            let low = msg.to_ascii_lowercase();
            if low.contains("not found")
                || low.contains("not installed")
                || low.contains("no extension")
                || low.contains("cannot find")
            {
                unregister_loaded_extension_runtime_id(&rt_id);
                Ok(())
            } else {
                Err(msg)
            }
        }
    }
}

/// Hot-reloads an unpacked extension LIVE inside Chromium (uninstall + re-loadUnpacked).
pub fn dynamic_reload_extension_cef(
    roaming_root: &Path,
    dir_id: &str,
    install_path: &Path,
    pump_ui: bool,
) -> Result<String, String> {
    let _ = dynamic_unload_extension_cef(roaming_root, dir_id, install_path, pump_ui);
    dynamic_load_extension_cef(roaming_root, dir_id, install_path, pump_ui)
}

/// Permanent end-to-end real Windows CEF 150 extension verification run during `--smoke-test-cef`.
/// Returns `(info_logs, failure_reasons)` verifying:
/// 1. MV3 Service Worker pre-line-1 shimming (`Debugger.setInstrumentationBreakpoint`), dual
///    `chrome`/`browser` `permissions.contains`, and survival across Proton Pass's lockdown trap
///    Proxy + subsequent tab-switch nudges (`__sgSwRepatch` / `__sgRepatchExtApi`).
/// 2. `chrome.tabCapture.capture` ~220ms async delivery surviving Shazam 2.7.0's React mount
///    `stopRecording` re-render burst, direct same-context `GainNode` PCM delivery into
///    `ScriptProcessorNode`, and extension Web Worker execution.
/// 3. MV3 offscreen document `tabCapture` (`Page.addScriptToEvaluateOnNewDocument` pre-line-1
///    injection, `getMediaStreamId` -> immediate `createDocument` -> `getUserMedia` -> CDP PCM),
///    composite `*://*/*` and `content_scripts[].matches` port-stripped `chrome.permissions`,
///    and cross-context `permissions.onAdded` sync.
pub fn run_cef_extension_smoke_checks(
    parent_hwnd_isize: isize,
    roaming_root: &Path,
    bind_port: u16,
    shared_shell: Arc<Mutex<SingularityBrowserShell>>,
    download_resolver: CefDownloadResolver,
) -> (Vec<String>, Vec<String>) {
    let mut logs: Vec<String> = Vec::new();
    let mut fails: Vec<String> = Vec::new();

    let pump_for = |ms: u64| {
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_millis(ms) {
            pump_cef_message_loop();
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    };
    let pump_close_for = |ms: u64| {
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_millis(ms) {
            drain_pending_direct_destroy_hwnds();
            pump_cef_message_loop();
            pump_pending_win32_messages(64);
            drain_pending_direct_destroy_hwnds();
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    };

    let eval_target_json = |url_substr: &str, expr: &str| -> Result<serde_json::Value, String> {
        let targets_val = cdp_call_session(
            None,
            "Target.getTargets",
            serde_json::json!({ "filter": cdp_extension_target_filter() }),
            std::time::Duration::from_millis(1200),
            true,
        )?;
        let infos = targets_val
            .get("targetInfos")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "Target.getTargets missing targetInfos".to_string())?;
        let tid = infos
            .iter()
            .find_map(|info| {
                let url = info.get("url").and_then(|v| v.as_str()).unwrap_or("");
                if url.contains(url_substr) {
                    info.get("targetId")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                } else {
                    None
                }
            })
            .ok_or_else(|| format!("target not found for '{}'", url_substr))?;
        let att = cdp_call_session(
            None,
            "Target.attachToTarget",
            serde_json::json!({ "targetId": tid, "flatten": true }),
            std::time::Duration::from_millis(1000),
            true,
        )?;
        let sid = att
            .get("sessionId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "empty CDP sessionId".to_string())?;
        let eval_res = cdp_call_session(
            Some(sid),
            "Runtime.evaluate",
            serde_json::json!({
                "expression": expr,
                "returnByValue": true,
                "awaitPromise": true,
                "silent": false
            }),
            std::time::Duration::from_millis(3000),
            true,
        );
        let _ = cdp_call_session(
            None,
            "Target.detachFromTarget",
            serde_json::json!({ "sessionId": sid }),
            std::time::Duration::from_millis(600),
            true,
        );
        let val = eval_res?;
        let raw_str = val
            .get("result")
            .and_then(|r| r.get("value"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("unexpected Runtime.evaluate payload: {}", val))?;
        serde_json::from_str::<serde_json::Value>(raw_str)
            .map_err(|e| format!("invalid JSON from target '{}': {} ({})", url_substr, e, raw_str))
    };

    let sample_active_meta = || {
        Some(ActiveTabMeta {
            tab_id: 42,
            url: "https://www.youtube.com/watch?v=test".to_string(),
            title: "YouTube Test".to_string(),
            audible: true,
            all_tabs: vec![ExtensionTabSnapshot {
                tab_id: 42,
                url: "https://www.youtube.com/watch?v=test".to_string(),
                title: "YouTube Test".to_string(),
                active: true,
                audible: true,
                pinned: false,
            }],
        })
    };

    // 1. Proton Pass 1.46.0 parity check (pre-line-1 SW shim + trap Proxy + tab-switch nudge)
    let proton_dir = roaming_root.join("extensions").join("smoke_proton_ext");
    let _ = std::fs::remove_dir_all(&proton_dir);
    let _ = std::fs::create_dir_all(&proton_dir);
    let _ = std::fs::write(
        proton_dir.join("manifest.json"),
        r#"{
  "manifest_version": 3,
  "name": "Smoke Proton Parity",
  "version": "1.0.0",
  "background": { "service_worker": "background.js" },
  "action": { "default_popup": "popup.html" },
  "permissions": ["activeTab","alarms","offscreen","scripting","storage","unlimitedStorage","webNavigation","webRequest"],
  "optional_permissions": ["privacy","clipboardRead","clipboardWrite"],
  "host_permissions": ["https://*/*", "http://*/*"]
}"#,
    );
    let _ = std::fs::write(
        proton_dir.join("background.js"),
        r#"const SW_MARK = Symbol.for('singularity.sw_api_shimmed');
const atLoad = {
  chromePermsShimmed: !!(globalThis.chrome && globalThis.chrome.permissions && globalThis.chrome.permissions[SW_MARK]),
  browserPermsShimmed: !!(globalThis.browser && globalThis.browser.permissions && globalThis.browser.permissions[SW_MARK])
};
const rk = (globalThis.browser && globalThis.browser.runtime && globalThis.browser.runtime.id) ? globalThis.browser : chrome;
const ORIGINS = ['https://account.proton.me/*', 'https://pass.proton.me/*'];
const trapTarget = (t) => new Proxy(t, { get() { return undefined; }, set() { return false; } });
setTimeout(() => {
  try { if (globalThis.chrome) Object.defineProperty(globalThis, 'chrome', { value: trapTarget(globalThis.chrome), configurable: false, writable: false }); } catch (_) {}
  try { if (globalThis.browser) Object.defineProperty(globalThis, 'browser', { value: trapTarget(globalThis.browser), configurable: false, writable: false }); } catch (_) {}
  globalThis.__sgTrapInstalled = true;
}, 0);
globalThis.__sgProtonSwPromise = (async () => ({
  atLoad,
  rkContainsAtBoot: await rk.permissions.contains({ origins: ORIGINS })
}))();
globalThis.__sgRecheckAfterNudge = async () => ({
  trapInstalled: !!globalThis.__sgTrapInstalled,
  globalChromePermsVisible: !!(globalThis.chrome && globalThis.chrome.permissions),
  rkPermsShimmed: !!(rk.permissions && rk.permissions[SW_MARK]),
  rkContainsAfterNudge: await rk.permissions.contains({ origins: ORIGINS })
});
"#,
    );
    let _ = std::fs::write(
        proton_dir.join("popup.html"),
        r#"<!doctype html><html><body><div id="app">ProtonSmoke</div><script src="popup.js"></script></body></html>"#,
    );
    let _ = std::fs::write(
        proton_dir.join("popup.js"),
        r#"const EXT_MARK = Symbol.for('singularity.ext_api_shimmed');
const atScriptLine1 = {
  chromePermsShimmed: !!(globalThis.chrome && globalThis.chrome.permissions && globalThis.chrome.permissions[EXT_MARK]),
  browserPermsShimmed: !!(globalThis.browser && globalThis.browser.permissions && globalThis.browser.permissions[EXT_MARK])
};
const hf = (globalThis.browser && globalThis.browser.runtime && globalThis.browser.runtime.id) ? globalThis.browser : chrome;
const ORIGINS = ['https://account.proton.me/*', 'https://pass.proton.me/*'];
globalThis.__sgProtonPopupPromise = (async () => {
  const hfContainsInitial = await hf.permissions.contains({ origins: ORIGINS });
  const trap = (t) => new Proxy(t, { get() { return undefined; }, set() { return false; } });
  try { if (globalThis.chrome) Object.defineProperty(globalThis, 'chrome', { value: trap(globalThis.chrome), configurable: false, writable: false }); } catch (_) {}
  try { if (globalThis.browser) Object.defineProperty(globalThis, 'browser', { value: trap(globalThis.browser), configurable: false, writable: false }); } catch (_) {}
  try { if (typeof globalThis.__sgRepatchExtApi === 'function') globalThis.__sgRepatchExtApi(); } catch (_) {}
  const hfContainsAfterTrapRepatch = await hf.permissions.contains({ origins: ORIGINS });
  return JSON.stringify({ atScriptLine1, hfContainsInitial, hfContainsAfterTrapRepatch });
})();
"#,
    );

    match dynamic_load_extension_cef(roaming_root, "smoke_proton_ext", &proton_dir, true) {
        Ok(rt_id) => {
            pump_for(350);
            let popup_url = format!("chrome-extension://{}/popup.html", rt_id);
            let noop_sink: CefEventSink = Arc::new(|evt| {
                if let CefCallbackEvent::DestroyChildHwnd { hwnd } = evt {
                    queue_direct_destroy_hwnd(hwnd);
                }
            });
            let popup_handle = create_cef_extension_popup_browser(
                parent_hwnd_isize,
                10,
                10,
                360,
                420,
                &popup_url,
                bind_port,
                sample_active_meta(),
                false,
                None,
                noop_sink,
                Arc::clone(&shared_shell),
                Arc::clone(&download_resolver),
            );
            pump_for(900);
            nudge_ext_worker_sync_cef(true);
            pump_for(500);
            match eval_target_json(
                &format!("{}/background.js", rt_id),
                "(async () => JSON.stringify({ boot: await globalThis.__sgProtonSwPromise, afterNudge: await globalThis.__sgRecheckAfterNudge() }))()",
            ) {
                Ok(v) => {
                    let ok = v.pointer("/boot/atLoad/chromePermsShimmed").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/boot/atLoad/browserPermsShimmed").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/boot/rkContainsAtBoot").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/afterNudge/trapInstalled").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/afterNudge/globalChromePermsVisible").and_then(|x| x.as_bool()) == Some(false)
                        && v.pointer("/afterNudge/rkPermsShimmed").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/afterNudge/rkContainsAfterNudge").and_then(|x| x.as_bool()) == Some(true);
                    logs.push(format!("Extension smoke (Proton SW): ok={} detail={}", ok, v));
                    if !ok {
                        fails.push(format!("Proton Pass SW permissions parity check failed: {}", v));
                    }
                }
                Err(e) => fails.push(format!("Proton Pass SW eval failed: {}", e)),
            }
            match eval_target_json(
                &format!("{}/popup.html", rt_id),
                "globalThis.__sgProtonPopupPromise",
            ) {
                Ok(v) => {
                    let ok = v.pointer("/atScriptLine1/chromePermsShimmed").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/atScriptLine1/browserPermsShimmed").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/hfContainsInitial").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/hfContainsAfterTrapRepatch").and_then(|x| x.as_bool()) == Some(true);
                    logs.push(format!("Extension smoke (Proton Popup): ok={} detail={}", ok, v));
                    if !ok {
                        fails.push(format!("Proton Pass popup permissions parity check failed: {}", v));
                    }
                }
                Err(e) => fails.push(format!("Proton Pass popup eval failed: {}", e)),
            }
            if let Ok(h) = popup_handle {
                h.close_force();
                drain_pending_direct_destroy_hwnds();
                pump_cef_message_loop();
                pump_pending_win32_messages(64);
                pump_close_for(200);
            }
            let _ = dynamic_unload_extension_cef(roaming_root, "smoke_proton_ext", &proton_dir, true);
        }
        Err(e) => fails.push(format!("smoke_proton_ext loadUnpacked failed: {}", e)),
    }
    let _ = std::fs::remove_dir_all(&proton_dir);

    // 2. Shazam 2.7.0 parity check (mount stopRecording burst + 220ms tabCapture + direct GainNode PCM + Worker)
    let shazam_dir = roaming_root.join("extensions").join("smoke_shazam_ext");
    let _ = std::fs::remove_dir_all(&shazam_dir);
    let _ = std::fs::create_dir_all(&shazam_dir);
    let _ = std::fs::write(
        shazam_dir.join("manifest.json"),
        r#"{
  "manifest_version": 3,
  "name": "Smoke Shazam Parity",
  "version": "2.7.0",
  "background": { "service_worker": "bg.js" },
  "action": { "default_popup": "popup.html" },
  "permissions": ["tabCapture", "storage", "unlimitedStorage"],
  "content_scripts": [
    {
      "matches": ["*://www.shazam.com/*", "*://amp.shazam.com/*"],
      "js": ["cs.js"],
      "run_at": "document_idle"
    }
  ],
  "content_security_policy": {
    "extension_pages": "script-src 'self' 'wasm-unsafe-eval'; object-src 'self';"
  }
}"#,
    );
    let _ = std::fs::write(shazam_dir.join("cs.js"), "// noop");
    let _ = std::fs::write(
        shazam_dir.join("bg.js"),
        r#"chrome.runtime.onMessage.addListener((e) => {
  chrome.runtime.sendMessage({ type: e && e.type, echo: true });
});"#,
    );
    let _ = std::fs::write(
        shazam_dir.join("worker.js"),
        r#"self.addEventListener('message', (ev) => {
  self.postMessage({ ok: true, len: ev.data && ev.data.len || 0 });
});"#,
    );
    let _ = std::fs::write(
        shazam_dir.join("popup.html"),
        r#"<!doctype html><html><body><div id="app">ShazamSmoke</div><script src="popup.js"></script></body></html>"#,
    );
    let _ = std::fs::write(
        shazam_dir.join("popup.js"),
        r#"const EXT_MARK = Symbol.for('singularity.ext_api_shimmed');
const atLine1 = {
  tabCapShimmed: !!(globalThis.chrome && globalThis.chrome.tabCapture && globalThis.chrome.tabCapture[EXT_MARK])
};
globalThis.__sgShazamPopupPromise = (async () => {
  const out = { atLine1, cancelled: false, stopRecvBeforeCb: 0, stopRecvAfterCb: 0 };
  const t0 = Date.now();
  // Verify the MV3 Service Worker wakes promptly without any 2.2s autoAttach deadlock.
  let swReady = false;
  for (let attempt = 0; attempt < 10 && !swReady; attempt++) {
    swReady = await new Promise((resolve) => {
      const t = setTimeout(() => { chrome.runtime.onMessage.removeListener(fn); resolve(false); }, 150);
      const fn = (msg) => {
        if (msg && msg.type === 'ping') {
          clearTimeout(t);
          chrome.runtime.onMessage.removeListener(fn);
          resolve(true);
        }
      };
      chrome.runtime.onMessage.addListener(fn);
      chrome.runtime.sendMessage({ type: 'ping' });
    });
  }
  out.swReady = swReady;
  out.swBootMs = Date.now() - t0;

  // Mirror Shazam 2.7.0's exact React mount + module 5712 flow:
  // render 1 sends stopRecording -> useEffect sends startRecording -> re-renders send stopRecording
  // at t=0 and t=15ms; module 5712 triggers chrome.tabCapture.capture on the echoed startRecording.
  let cbAttached = false;
  let capturePromise = null;
  const onMsg = (msg) => {
    if (!msg) return;
    if (msg.type === 'stopRecording') {
      if (cbAttached) out.stopRecvAfterCb++;
      else out.stopRecvBeforeCb++;
    } else if (msg.type === 'startRecording' && !capturePromise) {
      capturePromise = new Promise((resolve) => {
        chrome.tabCapture.capture({ audio: true }, (s) => {
          cbAttached = true;
          resolve(s);
        });
      });
    }
  };
  chrome.runtime.onMessage.addListener(onMsg);
  chrome.runtime.sendMessage({ type: 'stopRecording' });
  chrome.runtime.sendMessage({ type: 'startRecording' });
  chrome.runtime.sendMessage({ type: 'stopRecording' });
  setTimeout(() => chrome.runtime.sendMessage({ type: 'stopRecording' }), 15);

  const waitStart = Date.now();
  while (!capturePromise && Date.now() - waitStart < 1500) {
    await new Promise((r) => setTimeout(r, 10));
  }
  const stream = capturePromise ? await capturePromise : null;
  out.hasStream = !!stream;
  out.trackCount = stream && typeof stream.getAudioTracks === 'function' ? stream.getAudioTracks().length : -1;
  if (stream) {
    const ctx = new AudioContext();
    const src = ctx.createMediaStreamSource(stream);
    out.srcIsGain = (typeof GainNode === 'function') && (src instanceof GainNode);
    const input = ctx.createGain();
    src.connect(input);
    const proc = ctx.createScriptProcessor(4096, 1, 1);
    let procCalls = 0;
    let sumAbs = 0;
    const onStop = (msg) => {
      if (msg && msg.type === 'stopRecording') {
        out.cancelled = true;
        try { stream.getAudioTracks()[0].stop(); } catch (_) {}
        try { if (ctx.state !== 'closed') ctx.close().catch(() => {}); } catch (_) {}
      }
    };
    chrome.runtime.onMessage.addListener(onStop);
    proc.onaudioprocess = (ev) => {
      procCalls++;
      const ch = ev.inputBuffer.getChannelData(0);
      for (let i = 0; i < ch.length; i++) sumAbs += Math.abs(ch[i]);
    };
    input.connect(proc);
    proc.connect(ctx.destination);
    src.connect(ctx.destination);
    await new Promise((r) => setTimeout(r, 700));
    chrome.runtime.onMessage.removeListener(onStop);
    out.procCalls = procCalls;
    out.sumAbs = Number(sumAbs.toFixed(2));
    try { stream.getAudioTracks()[0].stop(); } catch (_) {}
    try { if (ctx.state !== 'closed') await ctx.close(); } catch (_) {}
  }
  chrome.runtime.onMessage.removeListener(onMsg);

  out.workerRes = await new Promise((resolve) => {
    const t = setTimeout(() => resolve({ ok: false, err: 'timeout' }), 1200);
    const w = new Worker(chrome.runtime.getURL('worker.js'));
    w.addEventListener('message', (ev) => { clearTimeout(t); w.terminate(); resolve(ev.data); });
    w.addEventListener('error', (ev) => { clearTimeout(t); w.terminate(); resolve({ ok: false, err: ev.message || 'err' }); });
    w.postMessage({ len: 1234 });
  });
  return JSON.stringify(out);
})();
"#,
    );

    match dynamic_load_extension_cef(roaming_root, "smoke_shazam_ext", &shazam_dir, true) {
        Ok(rt_id) => {
            pump_for(350);
            let popup_url = format!("chrome-extension://{}/popup.html", rt_id);
            let captured_sid: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
            let sid_sink = Arc::clone(&captured_sid);
            let shazam_sink: CefEventSink = Arc::new(move |evt| match evt {
                CefCallbackEvent::ExtensionTabCapturePcm { session_id, .. } => {
                    if let Ok(mut g) = sid_sink.lock() {
                        if g.is_none() {
                            *g = Some(session_id);
                        }
                    }
                }
                CefCallbackEvent::DestroyChildHwnd { hwnd } => {
                    queue_direct_destroy_hwnd(hwnd);
                }
                _ => {}
            });
            let popup_handle = create_cef_extension_popup_browser(
                parent_hwnd_isize,
                10,
                10,
                360,
                420,
                &popup_url,
                bind_port,
                sample_active_meta(),
                false,
                None,
                shazam_sink,
                Arc::clone(&shared_shell),
                Arc::clone(&download_resolver),
            );
            let mut pcm_bytes = Vec::with_capacity(1920 * 4);
            for i in 0..1920usize {
                let phase = 2.0 * std::f32::consts::PI * 440.0 * (i as f32) / 48000.0;
                let sample = (phase.sin() * 16000.0) as i16;
                pcm_bytes.extend_from_slice(&sample.to_le_bytes());
                pcm_bytes.extend_from_slice(&sample.to_le_bytes());
            }
            let synth_b64 = base64::engine::general_purpose::STANDARD.encode(&pcm_bytes);
            let mut injected_synth = 0usize;
            let mut first_sid_seen: Option<std::time::Instant> = None;
            let mut last_synth_sent: Option<std::time::Instant> = None;
            let start = std::time::Instant::now();
            while start.elapsed() < std::time::Duration::from_millis(4500) {
                pump_cef_message_loop();
                let sid_opt = captured_sid.lock().ok().and_then(|g| g.clone()).or_else(|| {
                    BROWSER_TAB_CAPTURE_SESSIONS
                        .get()
                        .and_then(|m| m.lock().ok())
                        .and_then(|g| g.values().flat_map(|s| s.iter()).next().cloned())
                });
                if let (Some(sid), Ok(ref h)) = (sid_opt, &popup_handle) {
                    let seen_at = *first_sid_seen.get_or_insert_with(std::time::Instant::now);
                    if injected_synth < 40
                        && last_synth_sent
                            .is_none_or(|t| t.elapsed() >= std::time::Duration::from_millis(35))
                    {
                        let payload = serde_json::json!({
                            "sessionId": sid,
                            "sampleRate": 48000,
                            "channels": 2,
                            "pcm": synth_b64.as_str()
                        })
                        .to_string();
                        h.send_tab_capture_pcm(&payload);
                        injected_synth += 1;
                        last_synth_sent = Some(std::time::Instant::now());
                    }
                    if injected_synth >= 32
                        && seen_at.elapsed() >= std::time::Duration::from_millis(1200)
                    {
                        break;
                    }
                }
                if first_sid_seen
                    .is_some_and(|t| t.elapsed() >= std::time::Duration::from_millis(1300))
                {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            match eval_target_json(
                &format!("{}/popup.html", rt_id),
                "globalThis.__sgShazamPopupPromise",
            ) {
                Ok(v) => {
                    let ok = v.pointer("/atLine1/tabCapShimmed").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/swReady").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/hasStream").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/trackCount").and_then(|x| x.as_i64()) == Some(1)
                        && v.pointer("/srcIsGain").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/cancelled").and_then(|x| x.as_bool()) == Some(false)
                        && v.pointer("/stopRecvBeforeCb").and_then(|x| x.as_i64()).unwrap_or(0) >= 2
                        && v.pointer("/stopRecvAfterCb").and_then(|x| x.as_i64()) == Some(0)
                        && v.pointer("/procCalls").and_then(|x| x.as_i64()).unwrap_or(0) > 0
                        && v.pointer("/sumAbs").and_then(|x| x.as_f64()).unwrap_or(0.0) > 100.0
                        && v.pointer("/workerRes/ok").and_then(|x| x.as_bool()) == Some(true);
                    logs.push(format!("Extension smoke (Shazam Popup): ok={} detail={}", ok, v));
                    if !ok {
                        fails.push(format!("Shazam tabCapture parity check failed: {}", v));
                    }
                }
                Err(e) => fails.push(format!("Shazam popup eval failed: {}", e)),
            }
            if let Ok(h) = popup_handle {
                h.close_force();
                drain_pending_direct_destroy_hwnds();
                pump_cef_message_loop();
                pump_pending_win32_messages(64);
                pump_close_for(200);
            }
            let _ = dynamic_unload_extension_cef(roaming_root, "smoke_shazam_ext", &shazam_dir, true);
        }
        Err(e) => fails.push(format!("smoke_shazam_ext loadUnpacked failed: {}", e)),
    }
    let _ = std::fs::remove_dir_all(&shazam_dir);

    // 3. MV3 offscreen tabCapture + chrome.permissions parity check
    let off_dir = roaming_root
        .join("extensions")
        .join("smoke_offscreen_tabcap_ext");
    let _ = std::fs::remove_dir_all(&off_dir);
    let _ = std::fs::create_dir_all(&off_dir);
    let _ = std::fs::write(
        off_dir.join("manifest.json"),
        r#"{
  "manifest_version": 3,
  "name": "Smoke Offscreen TabCapture Parity",
  "version": "1.0.0",
  "background": { "service_worker": "bg.js" },
  "action": { "default_popup": "popup.html" },
  "permissions": ["tabCapture", "offscreen", "activeTab", "storage", "scripting"],
  "optional_permissions": ["clipboardRead"],
  "host_permissions": ["http://*/*", "https://*/*"],
  "content_scripts": [
    {
      "matches": ["https://example.com/*"],
      "js": ["cs.js"]
    }
  ]
}"#,
    );
    let _ = std::fs::write(off_dir.join("cs.js"), "// noop");
    let _ = std::fs::write(
        off_dir.join("bg.js"),
        r#"const addedPerms = [];
try {
  chrome.permissions.onAdded.addListener((p) => {
    if (p && Array.isArray(p.permissions)) addedPerms.push(...p.permissions);
  });
} catch (_) {}
try {
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg && msg.type === 'ping_bg') {
      try { sendResponse({ ok: true }); } catch (_) {}
      return true;
    }
  });
} catch (_) {}
globalThis.__sgOffscreenBgCheck = async () => JSON.stringify({
  compositeAll: await chrome.permissions.contains({ origins: ['*://*/*'] }),
  csWithPort: await chrome.permissions.contains({ origins: ['https://example.com:8443/watch'] }),
  hasClipboard: await chrome.permissions.contains({ permissions: ['clipboardRead'] }),
  addedPerms
});
"#,
    );
    let _ = std::fs::write(
        off_dir.join("offscreen.html"),
        r#"<!doctype html><html><body><script src="offscreen.js"></script></body></html>"#,
    );
    let _ = std::fs::write(
        off_dir.join("offscreen.js"),
        r#"const shimAtLine1 = !!globalThis.__sgTabCaptureMediaInstalled;
globalThis.__sgOffscreenResultPromise = null;
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || msg.type !== 'start_capture') return;
  const shimAtCapture = !!globalThis.__sgTabCaptureMediaInstalled;
  const out = { shimAtLine1, shimAtCapture, hasStream: false, srcIsGain: false, error: '', procCalls: 0, sumAbs: 0 };
  globalThis.__sgOffscreenResultPromise = (async () => {
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: { mandatory: { chromeMediaSource: 'tab', chromeMediaSourceId: msg.streamId } },
        video: false
      });
      out.hasStream = !!stream;
      const ctx = new AudioContext();
      const src = ctx.createMediaStreamSource(stream);
      out.srcIsGain = (typeof GainNode === 'function') && (src instanceof GainNode);
      const input = ctx.createGain();
      src.connect(input);
      const proc = ctx.createScriptProcessor(4096, 1, 1);
      let procCalls = 0;
      let sumAbs = 0;
      proc.onaudioprocess = (ev) => {
        procCalls++;
        const ch = ev.inputBuffer.getChannelData(0);
        for (let i = 0; i < ch.length; i++) sumAbs += Math.abs(ch[i]);
      };
      input.connect(proc);
      proc.connect(ctx.destination);
      src.connect(ctx.destination);
      await new Promise((r) => setTimeout(r, 700));
      out.procCalls = procCalls;
      out.sumAbs = Number(sumAbs.toFixed(2));
      try { stream.getAudioTracks()[0].stop(); } catch (_) {}
      try { if (ctx.state !== 'closed') await ctx.close(); } catch (_) {}
    } catch (err) {
      out.error = String((err && err.message) || err || 'unknown');
    }
    return JSON.stringify(out);
  })();
  try { sendResponse({ started: true }); } catch (_) {}
  return true;
});
"#,
    );
    let _ = std::fs::write(
        off_dir.join("popup.html"),
        r#"<!doctype html><html><body><div id="app">OffscreenSmoke</div><script src="popup.js"></script></body></html>"#,
    );
    let _ = std::fs::write(
        off_dir.join("popup.js"),
        r#"globalThis.__sgOffscreenPopupPromise = (async () => {
  const out = { swReady: false, granted: false, streamId: '', created: false, msgSent: false, error: '' };
  try {
    for (let attempt = 0; attempt < 10 && !out.swReady; attempt++) {
      out.swReady = await new Promise((resolve) => {
        let done = false;
        const finish = (v) => { if (!done) { done = true; clearTimeout(t); resolve(!!v); } };
        const t = setTimeout(() => finish(false), 150);
        try {
          chrome.runtime.sendMessage({ type: 'ping_bg' }, (res) => {
            try { void (chrome.runtime && chrome.runtime.lastError); } catch (_) {}
            finish(res && res.ok);
          });
        } catch (_) {
          finish(false);
        }
      });
    }
    out.granted = await new Promise((resolve) => {
      chrome.permissions.request({ permissions: ['clipboardRead'] }, (ok) => resolve(!!ok));
    });
    await new Promise((r) => setTimeout(r, 50));
    out.streamId = await new Promise((resolve) => {
      chrome.tabCapture.getMediaStreamId({ targetTabId: 42 }, (id) => resolve(String(id || '')));
    });
    await chrome.offscreen.createDocument({
      url: 'offscreen.html',
      reasons: ['USER_MEDIA'],
      justification: 'Audio DSP'
    });
    out.created = true;
    chrome.runtime.sendMessage({ type: 'start_capture', streamId: out.streamId });
    out.msgSent = true;
  } catch (err) {
    out.error = String((err && err.message) || err || 'unknown');
  }
  return JSON.stringify(out);
})();
"#,
    );

    match dynamic_load_extension_cef(roaming_root, "smoke_offscreen_tabcap_ext", &off_dir, true) {
        Ok(rt_id) => {
            pump_for(350);
            let popup_url = format!("chrome-extension://{}/popup.html", rt_id);
            let noop_sink: CefEventSink = Arc::new(|evt| {
                if let CefCallbackEvent::DestroyChildHwnd { hwnd } = evt {
                    queue_direct_destroy_hwnd(hwnd);
                }
            });
            let popup_handle = create_cef_extension_popup_browser(
                parent_hwnd_isize,
                10,
                10,
                360,
                420,
                &popup_url,
                bind_port,
                sample_active_meta(),
                false,
                None,
                noop_sink,
                Arc::clone(&shared_shell),
                Arc::clone(&download_resolver),
            );
            let mut pcm_bytes = Vec::with_capacity(1920 * 4);
            for i in 0..1920usize {
                let phase = 2.0 * std::f32::consts::PI * 440.0 * (i as f32) / 48000.0;
                let sample = (phase.sin() * 16000.0) as i16;
                pcm_bytes.extend_from_slice(&sample.to_le_bytes());
                pcm_bytes.extend_from_slice(&sample.to_le_bytes());
            }
            let synth_b64 = base64::engine::general_purpose::STANDARD.encode(&pcm_bytes);
            let off_url_substr = format!("{}/offscreen.html", rt_id);
            let mut logged_off_type = false;
            let mut last_type_probe: Option<std::time::Instant> = None;
            let mut injected_synth = 0usize;
            let mut first_sid_seen: Option<std::time::Instant> = None;
            let mut last_synth_sent: Option<std::time::Instant> = None;
            let start = std::time::Instant::now();
            while start.elapsed() < std::time::Duration::from_millis(5000) {
                pump_cef_message_loop();
                if !logged_off_type
                    && last_type_probe
                        .is_none_or(|t| t.elapsed() >= std::time::Duration::from_millis(120))
                {
                    last_type_probe = Some(std::time::Instant::now());
                    if let Ok(targets_val) = cdp_call_session(
                        None,
                        "Target.getTargets",
                        serde_json::json!({ "filter": cdp_extension_target_filter() }),
                        std::time::Duration::from_millis(800),
                        true,
                    ) {
                        if let Some(infos) =
                            targets_val.get("targetInfos").and_then(|v| v.as_array())
                        {
                            for info in infos {
                                let url = info.get("url").and_then(|v| v.as_str()).unwrap_or("");
                                if url.contains(&off_url_substr) {
                                    let kind = info
                                        .get("type")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("unknown");
                                    logs.push(format!(
                                        "Extension smoke (Offscreen targetInfo): type={} url={}",
                                        kind, url
                                    ));
                                    logged_off_type = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                let cdp_cap_opt = CDP_TAB_CAPTURE_SESSIONS
                    .get()
                    .and_then(|m| m.lock().ok())
                    .and_then(|g| {
                        g.iter()
                            .find_map(|(k, v)| v.iter().next().map(|s| (k.clone(), s.clone())))
                    });
                if let Some((cdp_sid, tab_cap_sid)) = cdp_cap_opt {
                    let seen_at = *first_sid_seen.get_or_insert_with(std::time::Instant::now);
                    if injected_synth < 40
                        && last_synth_sent
                            .is_none_or(|t| t.elapsed() >= std::time::Duration::from_millis(35))
                    {
                        if let Ok(payload_str) = serde_json::to_string(&serde_json::json!({
                            "sessionId": tab_cap_sid,
                            "sampleRate": 48000,
                            "channels": 2,
                            "pcm": synth_b64.as_str()
                        })) {
                            if let Ok(json_lit) = serde_json::to_string(&payload_str) {
                                let expr = format!(
                                    "try{{globalThis.__sgTabCaptureOnPcm&&globalThis.__sgTabCaptureOnPcm({})}}catch(_){{}}",
                                    json_lit
                                );
                                let _ = cdp_call_session(
                                    Some(&cdp_sid),
                                    "Runtime.evaluate",
                                    serde_json::json!({
                                        "expression": expr,
                                        "silent": true,
                                        "returnByValue": false
                                    }),
                                    std::time::Duration::from_millis(500),
                                    true,
                                );
                                injected_synth += 1;
                                last_synth_sent = Some(std::time::Instant::now());
                            }
                        }
                    }
                    if injected_synth >= 32
                        && seen_at.elapsed() >= std::time::Duration::from_millis(1200)
                    {
                        break;
                    }
                }
                if first_sid_seen
                    .is_some_and(|t| t.elapsed() >= std::time::Duration::from_millis(1500))
                {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            match eval_target_json(
                &format!("{}/popup.html", rt_id),
                "globalThis.__sgOffscreenPopupPromise",
            ) {
                Ok(v) => {
                    logs.push(format!("Extension smoke (Offscreen Popup): detail={}", v));
                }
                Err(e) => logs.push(format!("Extension smoke (Offscreen Popup eval): {}", e)),
            }
            match eval_target_json(
                &off_url_substr,
                "globalThis.__sgOffscreenResultPromise || JSON.stringify({ error: 'capture_never_started' })",
            ) {
                Ok(v) => {
                    let ok = v.pointer("/shimAtCapture").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/hasStream").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/srcIsGain").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/error").and_then(|x| x.as_str()) == Some("")
                        && v.pointer("/procCalls").and_then(|x| x.as_i64()).unwrap_or(0) > 0
                        && v.pointer("/sumAbs").and_then(|x| x.as_f64()).unwrap_or(0.0) > 100.0;
                    logs.push(format!(
                        "Extension smoke (Offscreen tabCapture): ok={} injected={} detail={}",
                        ok, injected_synth, v
                    ));
                    if !ok {
                        fails.push(format!(
                            "Offscreen tabCapture parity check failed: {}",
                            v
                        ));
                    }
                }
                Err(e) => fails.push(format!("Offscreen tabCapture eval failed: {}", e)),
            }
            match eval_target_json(
                &format!("{}/bg.js", rt_id),
                "globalThis.__sgOffscreenBgCheck()",
            ) {
                Ok(v) => {
                    let has_clipboard = v
                        .pointer("/hasClipboard")
                        .and_then(|x| x.as_bool())
                        == Some(true);
                    let added_clipboard = v
                        .pointer("/addedPerms")
                        .and_then(|x| x.as_array())
                        .is_some_and(|arr| arr.iter().any(|p| p.as_str() == Some("clipboardRead")));
                    let ok = v.pointer("/compositeAll").and_then(|x| x.as_bool()) == Some(true)
                        && v.pointer("/csWithPort").and_then(|x| x.as_bool()) == Some(true)
                        && has_clipboard
                        && added_clipboard;
                    logs.push(format!("Extension smoke (Offscreen BG perms): ok={} detail={}", ok, v));
                    if !ok {
                        fails.push(format!(
                            "Offscreen BG permissions parity check failed: {}",
                            v
                        ));
                    }
                }
                Err(e) => fails.push(format!("Offscreen BG permissions eval failed: {}", e)),
            }
            if let Ok(h) = popup_handle {
                h.close_force();
                drain_pending_direct_destroy_hwnds();
                pump_cef_message_loop();
                pump_pending_win32_messages(64);
                pump_close_for(200);
            }
            let _ = dynamic_unload_extension_cef(
                roaming_root,
                "smoke_offscreen_tabcap_ext",
                &off_dir,
                true,
            );
        }
        Err(e) => fails.push(format!("smoke_offscreen_tabcap_ext loadUnpacked failed: {}", e)),
    }
    let _ = std::fs::remove_dir_all(&off_dir);

    (logs, fails)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::is_same_platform_ecosystem;

    #[test]
    fn test_cef_kill_switch_and_lockdown_url_gate() {
        let ks = AtomicSocketKillSwitch::new(false, false);

        // Normal browsing (kill-switch & lockdown off): public web + LAN allowed
        assert!(!is_url_blocked_by_kill_switch(false, "https://example.com/", &ks));
        assert!(!is_url_blocked_by_kill_switch(false, "wss://example.com/ws", &ks));
        assert!(!is_url_blocked_by_kill_switch(false, "http://192.168.1.50:8008/cast", &ks));

        // Strict Kill-Switch active without tunnel: blocks external HTTP(S)/WS(S) & other network schemes
        ks.set_strict_enabled(true);
        ks.set_block_lan_rfc1918(true);
        assert!(is_url_blocked_by_kill_switch(false, "https://example.com/", &ks));
        assert!(is_url_blocked_by_kill_switch(false, "wss://example.com/ws", &ks));
        assert!(is_url_blocked_by_kill_switch(false, "http://192.168.1.50:8008/cast", &ks));
        assert!(is_url_blocked_by_kill_switch(false, "ftp://files.example.com/a", &ks));

        // UI shell and internal/non-network schemes MUST remain allowed
        assert!(!is_url_blocked_by_kill_switch(true, "http://127.0.0.1:54321/", &ks));
        assert!(!is_url_blocked_by_kill_switch(false, "chrome-extension://abcdefghijklmnop/popup.html", &ks));
        assert!(!is_url_blocked_by_kill_switch(false, "about:blank", &ks));
        assert!(!is_url_blocked_by_kill_switch(false, "about:srcdoc", &ks));
        assert!(!is_url_blocked_by_kill_switch(false, "data:text/html,<h1>ok</h1>", &ks));
        assert!(!is_url_blocked_by_kill_switch(false, "blob:https://example.com/uuid", &ks));

        // Tunnel established: external allowed, LAN still gated by block_lan_rfc1918
        ks.set_tunnel_established(true);
        assert!(!is_url_blocked_by_kill_switch(false, "https://example.com/", &ks));
        assert!(is_url_blocked_by_kill_switch(false, "http://192.168.1.50:8008/cast", &ks));

        // Emergency Lockdown overrides established tunnel on web tabs, still keeps UI shell alive
        ks.set_emergency_lockdown(true);
        assert!(is_url_blocked_by_kill_switch(false, "https://example.com/", &ks));
        assert!(is_url_blocked_by_kill_switch(false, "wss://example.com/ws", &ks));
        assert!(!is_url_blocked_by_kill_switch(true, "http://127.0.0.1:54321/", &ks));
        assert!(!is_url_blocked_by_kill_switch(false, "about:blank", &ks));
    }

    #[test]
    fn test_is_blocked_local_ipc_url_fullwidth_and_non_ascii_host() {
        let port: u16 = 54321;

        // Fullwidth ASCII localhost / IPv4 / hex / IPv6 must be normalized and blocked
        assert!(is_local_or_ambiguous_host("ｌｏｃａｌｈｏｓｔ"));
        assert!(is_local_or_ambiguous_host("ＬＯＣＡＬＨＯＳＴ"));
        assert!(is_local_or_ambiguous_host("sub.ｌｏｃａｌｈｏｓｔ"));
        assert!(is_local_or_ambiguous_host("１２７．０．０．１"));
        assert!(is_local_or_ambiguous_host("０ｘ７ｆ０００００１"));
        assert!(is_local_or_ambiguous_host("［：：１］"));

        assert!(is_blocked_local_ipc_url(
            "http://ｌｏｃａｌｈｏｓｔ:54321/api/state",
            port
        ));
        assert!(is_blocked_local_ipc_url(
            "http://１２７．０．０．１:54321/api/state",
            port
        ));
        assert!(is_blocked_local_ipc_url(
            "ws://１２７．０．０．１:54321/ws",
            port
        ));
        assert!(is_blocked_local_ipc_url(
            "//ｌｏｃａｌｈｏｓｔ:54321/api/state",
            port
        ));
        assert!(is_blocked_local_ipc_url(
            "http://127.0.0.1：54321/api/state",
            port
        ));

        // Residual non-ASCII hosts targeting bind_port must be rejected fail-closed
        assert!(is_blocked_local_ipc_url(
            "http://①②⑦.0.0.1:54321/api/state",
            port
        ));
        assert!(is_blocked_local_ipc_url(
            "http://café.example.com:54321/api/state",
            port
        ));

        // Legitimate IDN & public hosts on non-IPC ports remain allowed
        assert!(!is_local_or_ambiguous_host("café.example.com"));
        assert!(!is_blocked_local_ipc_url("https://café.example.com/", port));
        assert!(!is_blocked_local_ipc_url(
            "https://example.com:54321/",
            port
        ));
    }

    #[test]
    fn test_ui_browser_navigation_lock_and_external_link_redirect() {
        let port: u16 = 54321;

        // 1. Exact local UI shell origin & initial `about:blank` are allowed in `ui_browser`
        assert_eq!(
            classify_ui_browser_navigation("http://127.0.0.1:54321/?boot=abc&win=w1", port),
            UiBrowserNavigationAction::AllowInUi
        );
        assert_eq!(
            classify_ui_browser_navigation("http://127.0.0.1:54321/", port),
            UiBrowserNavigationAction::AllowInUi
        );
        assert_eq!(
            classify_ui_browser_navigation("http://127.0.0.1:54321/index.html?boot=abc", port),
            UiBrowserNavigationAction::AllowInUi
        );
        assert!(is_exact_local_ui_origin("http://127.0.0.1:54321", port));
        assert!(is_exact_local_ui_origin("http://127.0.0.1:54321/", port));
        assert!(is_exact_local_ui_origin("http://127.0.0.1:54321/?popover=1", port));
        assert!(is_exact_local_ui_origin("http://127.0.0.1:54321/index.html?popover=1", port));
        assert!(is_exact_local_ui_origin("http://127.0.0.1:54321/index.html", port));
        assert!(is_exact_local_ui_origin("http://127.0.0.1:54321/popover", port));
        assert!(is_exact_local_ui_origin("http://127.0.0.1:54321/popover?popover=1", port));
        assert_eq!(
            classify_ui_browser_navigation("http://127.0.0.1:54321/?popover=1", port),
            UiBrowserNavigationAction::AllowInUi
        );
        // Non-root routes on the local UI server (especially `/api/web_proxy`) MUST be rejected
        // so untrusted proxied HTML can NEVER receive `window.ipc` or run inside `ui_browser`.
        for disallowed_ui_route in [
            "http://127.0.0.1:54321/api/web_proxy?url=https://evil.example/",
            "http://127.0.0.1:54321/api/web_proxy?popover=1",
            "http://127.0.0.1:54321/api/state",
            "http://127.0.0.1:54321/api/state?popover=1",
            "http://127.0.0.1:54321//index.html",
            "http://127.0.0.1:543210/",
            "http://127.0.0.1:54321.evil.test/",
        ] {
            assert!(
                !is_exact_local_ui_origin(disallowed_ui_route, port),
                "Expected is_exact_local_ui_origin to reject '{}'",
                disallowed_ui_route
            );
            assert_eq!(
                classify_ui_browser_navigation(disallowed_ui_route, port),
                UiBrowserNavigationAction::BlockSilent,
                "Expected BlockSilent for ui_browser navigation to '{}'",
                disallowed_ui_route
            );
        }
        // Release builds with static cef_sandbox.lib linked MUST refuse to start if sandbox init returns NULL;
        // CEF 150 builds without legacy cef_sandbox.lib (replaced upstream by CEF_USE_BOOTSTRAP) log a warning and proceed.
        assert!(should_reject_inactive_sandbox(false, true, false, false));
        assert!(!should_reject_inactive_sandbox(false, true, true, false));
        assert!(!should_reject_inactive_sandbox(false, false, false, false));
        assert!(!should_reject_inactive_sandbox(false, true, false, true));
        assert!(!should_reject_inactive_sandbox(true, true, false, true));
        assert_eq!(
            classify_ui_browser_navigation("about:blank", port),
            UiBrowserNavigationAction::AllowInUi
        );
        assert_eq!(
            classify_ui_browser_navigation("  ABOUT:BLANK  ", port),
            UiBrowserNavigationAction::AllowInUi
        );

        // 2. External HTTP(S) links dropped/navigated onto `ui_browser` are blocked in UI and
        //    redirected to a new focused web tab
        assert_eq!(
            classify_ui_browser_navigation("https://github.com/MyMasha/Singularity", port),
            UiBrowserNavigationAction::OpenInNewTab(
                "https://github.com/MyMasha/Singularity".to_string()
            )
        );
        assert_eq!(
            classify_ui_browser_navigation("http://example.org/docs?q=1", port),
            UiBrowserNavigationAction::OpenInNewTab("http://example.org/docs?q=1".to_string())
        );

        // 3. Dangerous / non-HTTP / local-loopback URLs are blocked silently without opening a tab
        for blocked in [
            "file:///C:/Windows/win.ini",
            "FILE:///C:/Users/test/Desktop/index.html",
            "javascript:alert(1)",
            "data:text/html,<h1>spoof</h1>",
            "blob:https://example.com/uuid",
            "http://127.0.0.1:8080/admin",
            "http://localhost:3000/",
            "http://localhost:54321/?boot=abc",
            "https://127.0.0.1:54321/",
            "http://[::1]:9000/",
            "http://0x7f000001:8080/",
            "chrome-extension://abcdefghijklmnop/popup.html",
            "ws://example.com/socket",
            "",
        ] {
            assert_eq!(
                classify_ui_browser_navigation(blocked, port),
                UiBrowserNavigationAction::BlockSilent,
                "Expected BlockSilent for ui_browser navigation to '{}'",
                blocked
            );
        }
    }

    #[test]
    fn test_drag_drop_image_ext_file_url_and_ui_drag_enter_gate() {
        // 1. Extension allowlist
        for ok in [
            r"C:\Users\Alice\photo.png",
            r"C:\Users\Alice\PHOTO.JPG",
            "pic.jpeg",
            "anim.webp",
            "funny.gif",
            "scan.bmp",
            "app.ico",
            "hdr.avif",
            "logo.svg",
        ] {
            assert!(is_allowed_local_image_ext(ok), "expected allowed: {ok}");
        }
        for bad in [
            r"C:\Users\Alice\evil.html",
            r"C:\Users\Alice\evil.htm",
            r"C:\Users\Alice\dropper.exe",
            r"C:\Users\Alice\shortcut.lnk",
            r"C:\Users\Alice\script.ps1",
            r"C:\Users\Alice\run.bat",
            r"C:\Users\Alice\link.url",
            r"C:\Users\Alice\doc.pdf",
            r"C:\Users\Alice\folder",
            "",
        ] {
            assert!(!is_allowed_local_image_ext(bad), "expected rejected: {bad}");
        }

        // 2. Local file:/// URL decoding & rejection of UNC / traversal / ADS / NUL
        let decoded = decode_local_file_url_to_path("file:///C:/Users/Alice/%C3%A9t%C3%A9%20%231.png")
            .expect("valid local file URL");
        assert_eq!(decoded, PathBuf::from(r"C:\Users\Alice\été #1.png"));
        assert!(decode_local_file_url_to_path("file://evil/share/a.png").is_none());
        assert!(decode_local_file_url_to_path("file:////evil/share/a.png").is_none());
        assert!(decode_local_file_url_to_path("file:///C:/Users/../Windows/win.ini").is_none());
        assert!(decode_local_file_url_to_path("file:///C:/Users/Alice/a.png%00.txt").is_none());
        assert!(decode_local_file_url_to_path("file:///C:/Users/Alice/a.png:ads").is_none());
        assert!(decode_local_file_url_to_path("https://example.com/a.png").is_none());

        // 3. Raster data:image validation (rejects SVG)
        assert!(is_safe_raster_data_image_url("data:image/png;base64,iVBORw0KGgo="));
        assert!(is_safe_raster_data_image_url("DATA:IMAGE/WEBP;BASE64,UklGRg=="));
        assert!(!is_safe_raster_data_image_url("data:image/svg+xml;base64,PHN2Zz4="));
        assert!(!is_safe_raster_data_image_url("data:text/html;base64,PGgxPg=="));

        // 4. `ui_browser` drag-enter gate: images allowed, .exe/.html/folders rejected
        assert!(should_allow_ui_drag_enter(
            false,
            false,
            true,
            false,
            &[r"C:\Users\Alice\cat.png".to_string()],
            &[],
            ""
        ));
        assert!(should_allow_ui_drag_enter(
            false,
            false,
            true,
            true,
            &[],
            &[],
            ""
        ));
        assert!(should_allow_ui_drag_enter(
            true,
            false,
            false,
            false,
            &[],
            &[],
            ""
        ));
        assert!(!should_allow_ui_drag_enter(
            false,
            false,
            true,
            false,
            &[r"C:\Users\Alice\payload.exe".to_string()],
            &[],
            ""
        ));
        assert!(!should_allow_ui_drag_enter(
            false,
            false,
            true,
            false,
            &[r"C:\Users\Alice\phish.html".to_string()],
            &[],
            ""
        ));
        assert!(!should_allow_ui_drag_enter(
            false,
            false,
            true,
            false,
            &[r"C:\Users\Alice\Documents".to_string()],
            &[],
            ""
        ));

        // 5. Drag-drop correlation: non-dropped file:// paths are NEVER accepted, and matched
        //    paths are single-use (consumed on first match).
        let files_slot: TimedDragFilesSlot =
            Arc::new(Mutex::new(Some((
                std::time::Instant::now(),
                vec![PathBuf::from(r"C:\Users\Alice\Dropped.PNG")],
            ))));
        let consume = |candidate: &Path| -> Option<PathBuf> {
            let want_key = normalize_windows_path_key(candidate);
            let mut guard = files_slot.lock().ok()?;
            let (ts, paths) = guard.as_mut()?;
            if ts.elapsed() > std::time::Duration::from_secs(DRAG_DROP_CORRELATION_TTL_SECS) {
                *guard = None;
                return None;
            }
            let pos = paths
                .iter()
                .position(|p| normalize_windows_path_key(p) == want_key)?;
            let matched = paths.remove(pos);
            if paths.is_empty() {
                *guard = None;
            }
            Some(matched)
        };
        assert!(consume(Path::new(r"C:\Users\Alice\secret.png")).is_none());
        let ok_decoded =
            decode_local_file_url_to_path("file:///c:/users/alice/dropped.png").unwrap();
        assert_eq!(
            consume(&ok_decoded),
            Some(PathBuf::from(r"C:\Users\Alice\Dropped.PNG"))
        );
        // Second attempt must fail (already consumed)
        assert!(consume(&ok_decoded).is_none());
    }

    #[test]
    fn test_oauth_popup_allowlist_and_google_ecosystem_cctlds() {
        // Legitimate HTTPS OAuth/SSO popup endpoints are allowed
        for ok in [
            "https://accounts.google.com/o/oauth2/v2/auth?client_id=123",
            "https://accounts.youtube.com/accounts/SetSID?ssdc=1",
            "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            "https://login.live.com/oauth20_authorize.srf",
            "https://appleid.apple.com/auth/authorize",
            "https://github.com/login/oauth/authorize?client_id=xyz",
            "https://discord.com/oauth2/authorize?client_id=999",
        ] {
            assert!(
                is_legitimate_oauth_popup_url(ok),
                "Expected legitimate OAuth popup URL to be allowed: {ok}"
            );
        }

        // Plain HTTP, non-OAuth paths, spoofed hosts, and local IPC URLs are strictly rejected
        for bad in [
            "http://accounts.google.com/o/oauth2/v2/auth",
            "https://accounts.google.com.evil.test/o/oauth2/v2/auth",
            "https://github.com/MyMasha/Singularity",
            "https://discord.com/channels/1/2",
            "https://example.com/popup",
            "http://127.0.0.1:54321/",
            "javascript:alert(1)",
            "",
        ] {
            assert!(
                !is_legitimate_oauth_popup_url(bad),
                "Expected non-OAuth / unsafe popup URL to be rejected: {bad}"
            );
        }

        // Google ccTLDs & auth/asset domains share the Google/YouTube platform ecosystem
        for regional in [
            "www.google.fr",
            "www.google.de",
            "www.google.co.uk",
            "www.google.es",
            "www.google.it",
            "www.google.ca",
            "www.google.co.jp",
            "www.google.be",
            "www.google.ch",
            "www.google.nl",
            "www.google.com.au",
            "www.google.co.in",
            "www.youtube.com",
            "accounts.youtube.com",
            "gvt1.com",
            "withgoogle.com",
        ] {
            assert!(
                is_same_platform_ecosystem("accounts.google.com", regional),
                "Expected accounts.google.com <-> {regional} to be same ecosystem"
            );
        }
        assert!(!is_same_platform_ecosystem("accounts.google.com", "evil.example.com"));
        for tiktok_cdn in ["tiktokv.eu", "tiktokw.eu", "muscdn.com", "ttlivecdn.com"] {
            assert!(
                is_same_platform_ecosystem("www.tiktok.com", tiktok_cdn),
                "Expected www.tiktok.com <-> {tiktok_cdn} to be same ecosystem"
            );
        }
        assert!(is_same_platform_ecosystem("proton.me", "protonmail.com"));
    }

    #[test]
    fn test_cookie_hydration_guards_same_site_and_no_transient_resurrection() {
        // 1. SameSite resolution: `__Host-3P*` and `__Secure-3P*` default to NO_RESTRICTION,
        //    while unspecified cookies preserve UNSPECIFIED instead of being coerced to LAX_MODE.
        assert!(
            resolve_cef_cookie_same_site("__host-3plsid", None, true)
                == CookieSameSite::NO_RESTRICTION
        );
        assert!(
            resolve_cef_cookie_same_site("__secure-3psid", Some("unspecified"), true)
                == CookieSameSite::NO_RESTRICTION
        );
        assert!(
            resolve_cef_cookie_same_site("sid", None, true) == CookieSameSite::UNSPECIFIED
        );
        assert!(
            resolve_cef_cookie_same_site("sid", Some("unspecified"), true)
                == CookieSameSite::UNSPECIFIED
        );
        assert!(
            resolve_cef_cookie_same_site("sid", Some("strict"), true)
                == CookieSameSite::STRICT_MODE
        );
        assert!(
            resolve_cef_cookie_same_site("sid", Some("lax"), true) == CookieSameSite::LAX_MODE
        );

        let now = unix_now() as i64;
        let future = Some(now + 86_400);
        let mk_rec = |domain: &str, path: &str, name: &str, host_only: bool, exp: Option<i64>| {
            EncryptedAuthTokenRecord {
                id: format!("Google::{domain}::{name}"),
                provider: "Google".into(),
                domain: domain.into(),
                path: path.into(),
                token_name: name.into(),
                secret_value: "val".into(),
                http_only: true,
                secure: true,
                same_site: Some("unspecified".into()),
                host_only,
                expires_unix: exp,
                updated_unix: now as u64,
                kind: "cookie_session".into(),
            }
        };

        let empty_exact = HashSet::new();
        let empty_domains = HashSet::new();
        let empty_providers = HashSet::new();

        // 2. Transient/rotating Google login cookies & leading-dot `.accounts.google.com` cookies
        //    must NEVER be hydrated even into an empty store
        for (dom, name) in [
            ("accounts.google.com", "__Host-GAPS"),
            ("accounts.google.com", "GAPS"),
            (".accounts.google.com", "LSID"),
            (".accounts.google.com", "__Host-1PLSID"),
            (".accounts.google.com", "__Host-3PLSID"),
            (".accounts.google.com", "ACCOUNT_CHOOSER"),
            (".google.com", "LSID"),
            (".google.com", "OTZ"),
            (".google.com", "SMSV"),
            (".google.com", "NID"),
            (".google.com", "AEC"),
            (".google.com", "SOCS"),
            (".google.com", "__Secure-1PSIDTS"),
            (".google.com", "__Secure-3PSIDCC"),
        ] {
            let rec = mk_rec(dom, "/", name, !dom.starts_with('.'), future);
            assert!(
                !should_hydrate_cookie_record(
                    &rec,
                    now,
                    &empty_exact,
                    &empty_domains,
                    &empty_providers
                ),
                "Transient or mis-scoped Google cookie ({dom}, {name}) must never be hydrated"
            );
        }

        // 2b. Persistent host-only `accounts.google.com` cookies (`LSID`, `__Host-1PLSID`,
        //     `__Host-3PLSID`, `ACCOUNT_CHOOSER`) hydrate strictly when absent from Chromium's
        //     cookie store (even if `.google.com` already exists), and NEVER overwrite live ones.
        let mut only_root_google_domains = HashSet::new();
        only_root_google_domains.insert("google.com".to_string());
        let mut only_google_provider = HashSet::new();
        only_google_provider.insert("Google");
        for name in ["LSID", "__Host-1PLSID", "__Host-3PLSID", "ACCOUNT_CHOOSER"] {
            let rec = mk_rec("accounts.google.com", "/", name, true, future);
            assert!(
                should_hydrate_cookie_record(
                    &rec,
                    now,
                    &empty_exact,
                    &only_root_google_domains,
                    &only_google_provider
                ),
                "Persistent host-only accounts.google.com cookie ({name}) should hydrate when absent"
            );
            let mut present_exact = HashSet::new();
            present_exact.insert((
                "accounts.google.com".to_string(),
                name.to_ascii_lowercase(),
                "/".to_string(),
                true,
            ));
            assert!(
                !should_hydrate_cookie_record(
                    &rec,
                    now,
                    &present_exact,
                    &empty_domains,
                    &empty_providers
                ),
                "Existing accounts.google.com cookie ({name}) must not be overwritten"
            );
            let mut present_accounts_domain = HashSet::new();
            present_accounts_domain.insert("accounts.google.com".to_string());
            assert!(
                !should_hydrate_cookie_record(
                    &rec,
                    now,
                    &empty_exact,
                    &present_accounts_domain,
                    &empty_providers
                ),
                "Live accounts.google.com store must not be overwritten by ({name})"
            );
            let wrong_path = mk_rec("accounts.google.com", "/ServiceLogin", name, true, future);
            assert!(
                !should_hydrate_cookie_record(
                    &wrong_path,
                    now,
                    &empty_exact,
                    &empty_domains,
                    &empty_providers
                ),
                "Non-root path on accounts.google.com ({name}) must be rejected"
            );
        }

        // 3. Expired persistent cookie is never hydrated
        let expired = mk_rec(".google.com", "/", "__Secure-1PSID", false, Some(now - 10));
        assert!(!should_hydrate_cookie_record(
            &expired,
            now,
            &empty_exact,
            &empty_domains,
            &empty_providers
        ));

        // 4. Valid persistent cookie hydrates into a genuinely empty store...
        let persistent = mk_rec(".google.com", "/", "__Secure-1PSID", false, future);
        assert!(should_hydrate_cookie_record(
            &persistent,
            now,
            &empty_exact,
            &empty_domains,
            &empty_providers
        ));

        // 5. ...but NEVER overwrites/resurrects when Chromium's native SQLite store already has
        //    cookies for that provider or domain!
        let mut live_providers = HashSet::new();
        live_providers.insert("Google");
        assert!(!should_hydrate_cookie_record(
            &persistent,
            now,
            &empty_exact,
            &empty_domains,
            &live_providers
        ));
        let mut live_domains = HashSet::new();
        live_domains.insert("google.com".to_string());
        assert!(!should_hydrate_cookie_record(
            &persistent,
            now,
            &empty_exact,
            &live_domains,
            &empty_providers
        ));

        // 6. Exact (domain, name, path, host_only) tuple prevents collision between host-only vs
        //    domain cookie and distinct paths.
        let mut exact = HashSet::new();
        exact.insert(("google.com".to_string(), "sid".to_string(), "/".to_string(), true));
        let domain_cookie_diff_path = mk_rec(".google.com", "/mail", "SID", false, future);
        assert!(should_hydrate_cookie_record(
            &domain_cookie_diff_path,
            now,
            &exact,
            &empty_domains,
            &empty_providers
        ));
    }

    #[test]
    fn test_detect_corrupted_google_cookies_and_mismatch_recovery() {
        let mk = |domain: &str, name: &str, path: &str| GoogleCookieDescriptor {
            domain: domain.to_string(),
            name: name.to_string(),
            path: path.to_string(),
        };

        // 1. Healthy Google, YouTube, and non-Google cookies MUST remain 100% untouched.
        let healthy = vec![
            mk(".google.com", "SID", "/"),
            mk(".google.com", "HSID", "/"),
            mk(".google.com", "SSID", "/"),
            mk(".google.com", "__Secure-1PSID", "/"),
            mk(".google.com", "__Secure-3PSID", "/"),
            mk(".google.com", "NID", "/"),
            mk(".youtube.com", "SID", "/"),
            mk(".youtube.com", "HSID", "/"),
            mk(".youtube.com", "SSID", "/"),
            mk(".youtube.com", "__Secure-1PSID", "/"),
            mk(".youtube.com", "__Secure-3PSID", "/"),
            mk("accounts.google.com", "LSID", "/"),
            mk("accounts.google.com", "__Host-1PLSID", "/"),
            mk("accounts.google.com", "__Host-3PLSID", "/"),
            mk("accounts.google.com", "__Host-GAPS", "/"),
            mk("accounts.google.com", "GAPS", "/"),
            mk("accounts.google.com", "ACCOUNT_CHOOSER", "/"),
            mk("example.com", "SID", "/app"),
            mk("example.com", "LSID", "/"),
            mk(".github.com", "user_session", "/"),
        ];
        assert!(
            detect_corrupted_google_cookies(&healthy).is_empty(),
            "Healthy Google/YouTube/third-party cookies must never be flagged as corrupted"
        );

        // 2. Classic v2.0.0–v3.0.5 poison: leading-dot `.accounts.google.com` LSID alongside
        //    healthy host-only `accounts.google.com` LSID (+ `.accounts.youtube.com` domain cookie).
        let poisoned_accounts_domain = vec![
            mk("accounts.google.com", "LSID", "/"),
            mk(".accounts.google.com", "LSID", "/"),
            mk(".accounts.google.com", "ACCOUNT_CHOOSER", "/"),
            mk(".accounts.youtube.com", "CheckCookie", "/"),
            mk(".google.com", "SID", "/"),
        ];
        let found = detect_corrupted_google_cookies(&poisoned_accounts_domain);
        assert_eq!(found.len(), 3);
        assert!(found.contains(&mk(".accounts.google.com", "LSID", "/")));
        assert!(found.contains(&mk(".accounts.google.com", "ACCOUNT_CHOOSER", "/")));
        assert!(found.contains(&mk(".accounts.youtube.com", "CheckCookie", "/")));
        assert!(!found.contains(&mk("accounts.google.com", "LSID", "/")));
        assert!(!found.contains(&mk(".google.com", "SID", "/")));

        // 3. Mis-scoped `SID`/`HSID`/`SSID`/`__Secure-1PSID`/`__Secure-3PSID` (wrong host or path).
        let mis_scoped_sid = vec![
            mk(".google.com", "SID", "/"),
            mk("accounts.google.com", "SID", "/"),
            mk("google.com", "HSID", "/"),
            mk(".google.com", "SSID", "/ServiceLogin"),
            mk("mail.google.com", "__Secure-1PSID", "/"),
            mk(".youtube.com", "__Secure-3PSID", "/watch"),
        ];
        let found_sid = detect_corrupted_google_cookies(&mis_scoped_sid);
        assert_eq!(found_sid.len(), 5);
        assert!(!found_sid.contains(&mk(".google.com", "SID", "/")));
        assert!(found_sid.contains(&mk("accounts.google.com", "SID", "/")));
        assert!(found_sid.contains(&mk("google.com", "HSID", "/")));
        assert!(found_sid.contains(&mk(".google.com", "SSID", "/ServiceLogin")));
        assert!(found_sid.contains(&mk("mail.google.com", "__Secure-1PSID", "/")));
        assert!(found_sid.contains(&mk(".youtube.com", "__Secure-3PSID", "/watch")));

        // 4. Mis-scoped `LSID`/`__Host-1PLSID`/`__Host-3PLSID`/`__Host-GAPS`/`GAPS` (wrong host/path).
        let mis_scoped_lsid = vec![
            mk("accounts.google.com", "__Host-3PLSID", "/"),
            mk(".google.com", "__Host-3PLSID", "/"),
            mk(".accounts.google.com", "__Host-1PLSID", "/"),
            mk("accounts.google.com", "__Host-3PLSID", "/ServiceLogin"),
            mk(".google.com", "__Host-GAPS", "/"),
            mk("accounts.youtube.com", "GAPS", "/"),
        ];
        let found_lsid = detect_corrupted_google_cookies(&mis_scoped_lsid);
        assert_eq!(found_lsid.len(), 5);
        assert!(!found_lsid.contains(&mk("accounts.google.com", "__Host-3PLSID", "/")));
        assert!(found_lsid.contains(&mk(".google.com", "__Host-3PLSID", "/")));
        assert!(found_lsid.contains(&mk(".accounts.google.com", "__Host-1PLSID", "/")));
        assert!(found_lsid.contains(&mk("accounts.google.com", "__Host-3PLSID", "/ServiceLogin")));
        assert!(found_lsid.contains(&mk(".google.com", "__Host-GAPS", "/")));
        assert!(found_lsid.contains(&mk("accounts.youtube.com", "GAPS", "/")));

        // 5. Chromium 150 CHIPS `Partitioned` cookies share the exact same `(domain, name, path)`
        //    with the unpartitioned cookie because `_cef_cookie_t` does not expose `partition_key`.
        //    They MUST NOT be flagged as corrupted (otherwise Sign-in with Google on 3rd-party sites
        //    like Reddit loses `accounts.google.com` `LSID`/`__Host-1PLSID`/`__Host-GAPS` at startup).
        let chips_partitioned = vec![
            mk(".google.com", "SID", "/"),
            mk(".google.com", "SID", "/"),
            mk(".youtube.com", "SID", "/"),
            mk("accounts.google.com", "LSID", "/"),
            mk("accounts.google.com", "LSID", "/"),
            mk("accounts.google.com", "__Host-1PLSID", "/"),
            mk("accounts.google.com", "__Host-1PLSID", "/"),
            mk("accounts.google.com", "__Host-GAPS", "/"),
            mk("accounts.google.com", "__Host-GAPS", "/"),
            mk(".google.com", "HSID", "/"),
        ];
        assert!(
            detect_corrupted_google_cookies(&chips_partitioned).is_empty(),
            "CHIPS partitioned + unpartitioned pairs with identical (domain, name, path) must NEVER be wiped"
        );

        // 6. CookieMismatch URL detector & recovery target selector.
        assert!(is_google_cookie_mismatch_url(
            "https://accounts.google.com/CookieMismatch"
        ));
        assert!(is_google_cookie_mismatch_url(
            "https://accounts.google.com/cookiemismatch?hl=fr"
        ));
        assert!(is_google_cookie_mismatch_url(
            "https://accounts.youtube.com/CookieMismatch"
        ));
        assert!(!is_google_cookie_mismatch_url(
            "https://accounts.google.com/ServiceLogin"
        ));
        assert!(!is_google_cookie_mismatch_url(
            "https://evil.example.com/CookieMismatch"
        ));

        assert_eq!(
            select_google_cookie_mismatch_recovery_url(
                Some("https://accounts.google.com/ServiceLogin?continue=https://mail.google.com"),
                &[],
            ),
            "https://accounts.google.com/ServiceLogin?continue=https://mail.google.com"
        );
        assert_eq!(
            select_google_cookie_mismatch_recovery_url(
                Some("https://accounts.google.com/CookieMismatch"),
                &[
                    "https://mail.google.com/mail/u/0/".to_string(),
                    "https://accounts.google.com/CookieMismatch".to_string(),
                ],
            ),
            "https://mail.google.com/mail/u/0/"
        );
        assert_eq!(
            select_google_cookie_mismatch_recovery_url(
                Some("https://accounts.google.com/CookieMismatch"),
                &[],
            ),
            "https://accounts.google.com/ServiceLogin"
        );

        // 7. Provider purge for "Google" covers ALL `accounts.google.com` / `.accounts.google.com`
        //    and transient Google login cookies (`GAPS`, `__Host-GAPS`, `LSID`, `OTZ`, `NID`,
        //    `ACCOUNT_CHOOSER`, `CheckCookie`, etc.) without touching unrelated providers.
        for (dom, name) in [
            ("accounts.google.com", "GAPS"),
            ("accounts.google.com", "__Host-GAPS"),
            ("accounts.google.com", "LSID"),
            (".accounts.google.com", "LSID"),
            ("accounts.google.com", "CheckCookie"),
            ("accounts.google.com", "GALX"),
            ("accounts.google.com", "ACCOUNT_CHOOSER"),
            ("accounts.youtube.com", "OTZ"),
            (".google.com", "OTZ"),
            (".google.com", "NID"),
            (".google.com", "SID"),
        ] {
            assert!(
                should_purge_cookie_for_target("Google", dom, name, "/"),
                "Google purge must delete ({dom}, {name})"
            );
        }
        assert!(!should_purge_cookie_for_target(
            "Google",
            ".github.com",
            "user_session",
            "/"
        ));
        assert!(!should_purge_cookie_for_target(
            "GitHub",
            "accounts.google.com",
            "__Host-GAPS",
            "/"
        ));

        // 8. User-gesture OAuth popup allowlist: empty / `about:blank` + 1st-party HTTPS OAuth
        //    redirectors allowed, while plain HTTP / local IPC / non-OAuth paths are rejected.
        let port = 54321u16;
        for ok in [
            "",
            "about:blank",
            "ABOUT:BLANK",
            "https://site.example.com/auth/google",
            "https://platform.deepseek.com/api/v0/users/oauth/google/authorize",
            "https://app.example.com/oauth2/authorize?client_id=1",
            "https://app.example.com/login/google",
            "https://app.example.com/signin?provider=google",
            "https://corp.example.com/sso/google",
            "https://app.example.com/connect/google",
        ] {
            assert!(
                is_user_gesture_oauth_popup_url(ok, port),
                "Expected user-gesture OAuth popup URL to be allowed: {ok}"
            );
        }
        for bad in [
            "http://site.example.com/auth/google",
            "https://127.0.0.1:54321/auth/google",
            "https://localhost/oauth/google",
            "http://127.0.0.1:54321/login",
            "javascript:alert(1)",
            "file:///C:/Windows/win.ini",
            "https://site.example.com/author/profile",
            "https://site.example.com/popup",
        ] {
            assert!(
                !is_user_gesture_oauth_popup_url(bad, port),
                "Expected non-OAuth / unsafe popup URL to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn test_unwrap_tracking_redirect_url_and_param_stripping() {
        // 1. Standard redirectors unwrap directly to their clean HTTP(S) destinations
        assert_eq!(
            unwrap_tracking_redirect_url(
                "https://www.google.com/url?q=https%3A%2F%2Fexample.com%2Fdocs%3Fid%3D42%26utm_source%3Dgoogle&sa=U"
            ).as_deref(),
            Some("https://example.com/docs?id=42")
        );
        assert_eq!(
            unwrap_tracking_redirect_url(
                "https://www.youtube.com/redirect?event=video_description&q=https%3A%2F%2Frust-lang.org%2F%3Ffbclid%3Dabc123"
            ).as_deref(),
            Some("https://rust-lang.org/")
        );
        assert_eq!(
            unwrap_tracking_redirect_url(
                "https://duckduckgo.com/l/?uddg=https%3A%2F%2Fnews.ycombinator.com%2Fitem%3Fid%3D1%26gclid%3Dxyz"
            ).as_deref(),
            Some("https://news.ycombinator.com/item?id=1")
        );
        assert_eq!(
            unwrap_tracking_redirect_url(
                "https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.org%2Fpost%3Ffbclid%3D12345%26ref%3Dok"
            ).as_deref(),
            Some("https://example.org/post?ref=ok")
        );
        assert_eq!(
            unwrap_tracking_redirect_url(
                "https://l.instagram.com/?u=https%3A%2F%2Fexample.org%2Fbio%3Figshid%3D999"
            ).as_deref(),
            Some("https://example.org/bio")
        );
        assert_eq!(
            unwrap_tracking_redirect_url(
                "https://out.reddit.com/?url=https%3A%2F%2Fgithub.com%2FMyMasha%2FSingularity%3Futm_medium%3Dsocial"
            ).as_deref(),
            Some("https://github.com/MyMasha/Singularity")
        );
        let bing_target = "https://example.com/article?page=2&msclkid=999&mc_cid=abc&mc_eid=def#top";
        let bing_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bing_target);
        let bing_url = format!("https://www.bing.com/ck/a?p=1&u=a1{bing_b64}&ntb=1");
        assert_eq!(
            unwrap_tracking_redirect_url(&bing_url).as_deref(),
            Some("https://example.com/article?page=2#top")
        );
        assert_eq!(
            unwrap_tracking_redirect_url(
                "https://search.brave.com/gen/out?target=https%3A%2F%2Fdocs.rs%2Fcef%3Futm_campaign%3Dlaunch"
            ).as_deref(),
            Some("https://docs.rs/cef")
        );

        // 2. Direct URL tracking parameter stripping preserves legitimate params & fragments
        assert_eq!(
            unwrap_tracking_redirect_url(
                "https://example.com/search?q=rust&utm_source=x&utm_term=y&fbclid=zzz&gclid=1&msclkid=2&mc_cid=3&mc_eid=4&igshid=5#sec"
            ).as_deref(),
            Some("https://example.com/search?q=rust#sec")
        );
        assert_eq!(
            unwrap_tracking_redirect_url("https://example.com/clean?q=rust#sec"),
            None
        );

        // 3. Strict security rejection: NEVER unwrap to javascript:, data:, file:, 127.0.0.1, or localhost
        for unsafe_url in [
            "https://www.google.com/url?q=javascript%3Aalert(1)",
            "https://www.youtube.com/redirect?q=data%3Atext%2Fhtml%2C%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            "https://duckduckgo.com/l/?uddg=file%3A%2F%2F%2FC%3A%2FWindows%2Fwin.ini",
            "https://l.facebook.com/l.php?u=http%3A%2F%2F127.0.0.1%3A54321%2Fapi%2Fstate",
            "https://out.reddit.com/?url=http%3A%2F%2Flocalhost%3A54321%2Fapi%2Fstate",
            "https://search.brave.com/r?url=http%3A%2F%2F%5B%3A%3A1%5D%3A8080%2F",
            "http://127.0.0.1:54321/?utm_source=evil",
        ] {
            assert!(
                unwrap_tracking_redirect_url(unsafe_url).is_none(),
                "Unsafe redirect/local URL must be strictly rejected: {unsafe_url}"
            );
        }
        let bing_local = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode("http://127.0.0.1:54321/api/state");
        assert!(
            unwrap_tracking_redirect_url(&format!("https://www.bing.com/ck/a?u=a1{bing_local}"))
                .is_none()
        );

        // 4. S3 hardening: reject ip6-localhost, ip6-loopback, single-label intranet hosts, RFC1918,
        //    link-local metadata, CGNAT, and IPv6 ULA/link-local targets
        for private_url in [
            "https://www.google.com/url?q=http%3A%2F%2Fip6-localhost%3A8080%2F",
            "https://www.google.com/url?q=http%3A%2F%2Fip6-loopback%2F",
            "https://www.google.com/url?q=http%3A%2F%2Frouter%2Fadmin",
            "https://www.google.com/url?q=http%3A%2F%2F192.168.1.1%2F",
            "https://www.google.com/url?q=http%3A%2F%2F10.0.0.1%2F",
            "https://www.google.com/url?q=http%3A%2F%2F172.16.0.1%2F",
            "https://www.google.com/url?q=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data",
            "https://www.google.com/url?q=http%3A%2F%2F%5Bfc00%3A%3A1%5D%2F",
            "https://www.google.com/url?q=http%3A%2F%2F%5Bfe80%3A%3A1%5D%2F",
        ] {
            assert!(
                unwrap_tracking_redirect_url(private_url).is_none(),
                "Private/intranet redirect target must be rejected: {private_url}"
            );
        }

        // 5. S2 hardening: password submit observer must require ev.isTrusted === true
        assert!(
            PASSIVE_PASSWORD_FORM_OBSERVER_JS.contains("ev.isTrusted !== true"),
            "PASSIVE_PASSWORD_FORM_OBSERVER_JS must require trusted user submit events"
        );
    }
}
