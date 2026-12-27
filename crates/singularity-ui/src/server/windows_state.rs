use super::win32_native::*;
use super::*;
use std::cell::Cell;
use std::collections::VecDeque;
use tao::dpi::{LogicalSize, PhysicalPosition as TaoPhysicalPosition, PhysicalSize as TaoPhysicalSize, Size};
use tao::event_loop::{EventLoopProxy, EventLoopWindowTarget};
use tao::platform::windows::{WindowBuilderExtWindows, WindowExtWindows};
use tao::window::{Fullscreen, Icon, Window, WindowBuilder, WindowId};

/// Maximum number of recently active CEF web tabs kept GPU-warm behind the active tab
/// via Win32 Z-order (`HWND_BOTTOM` + `WS_CLIPSIBLINGS`) instead of `SW_HIDE`, eliminating
/// Chromium `DelegatedFrameHost::WasHidden()` frame eviction and 1-3s black screens on tab switch.
pub(super) const HOT_TAB_ZORDER_POOL_LIMIT: usize = 2;
/// Longest time a new window may stay hidden while waiting for its first painted frame.
const STARTUP_REVEAL_TIMEOUT: Duration = Duration::from_millis(3000);
pub(super) const HOT_TAB_POOL_COOLOFF_SECS: u64 = 3;

#[inline]
pub(super) fn sanitize_scale_factor(raw: f64) -> f64 {
    if raw.is_finite() && raw > 0.0 {
        raw.clamp(0.5, 6.0)
    } else {
        1.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SaveDialogKind {
    PageHtml,
    PagePdf,
}

pub(super) type CapturedWindowGeometry = (bool, Option<(i32, i32)>, u32, u32);
type TabPaneRect = (u64, (i32, i32, u32, u32));
type PendingCefDeferPos = (
    u64,
    *mut core::ffi::c_void,
    bool,
    Option<(i32, i32, u32, u32)>,
    bool,
);

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub(super) enum WinEvent {
    CefPump(i64),
    /// No-op that wakes `tao` so it notices `ControlFlow::Exit` (see `loop_exiting`).
    LoopExitWake,
    CefCallback(WindowId, CefCallbackEvent),
    OpenNewWindowInProcess,
    OpenExternalUrls(Vec<String>),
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
    DownloadControl {
        cef_id: u32,
        action: String,
    },
    DownloadDirPicked {
        win_id: WindowId,
        path: String,
    },
    ClearCefBrowsingData {
        clear_cookies: bool,
        clear_cache: bool,
    },
    SaveFilePicked {
        win_id: WindowId,
        kind: SaveDialogKind,
        tab_id: u64,
        path: String,
    },
    PageHtmlSaved {
        wid: WindowId,
        tab_id: u64,
        safe_path: Option<PathBuf>,
        byte_len: u64,
        is_private: bool,
        is_fr: bool,
        surface_mode: String,
        err: Option<String>,
    },
    ApplyCefProxyConfig(crate::mullvad_cli::CefProxySpec),
    TabUnfreezeResult {
        wid: WindowId,
        tab_id: u64,
        ok: bool,
    },
    RecoverGoogleCookieMismatch {
        wid: WindowId,
        tab_id: u64,
        recovery_url: String,
        escalate: bool,
    },
}

#[derive(Debug, Deserialize)]
pub(super) struct CtxGroupItem {
    pub(super) id: String,
    pub(super) title: String,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub(super) enum UiIpcCmd {
    UiReady,
    /// The shell painted its first themed frame with restored tabs: reveal the window.
    StartupPainted,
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
        #[serde(default)]
        defer_focus: bool,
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
    FreezeTab {
        tab_id: u64,
    },
    SoftHibernateTab {
        tab_id: u64,
    },
    PurgeUiMemory,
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
        anchor_bottom: Option<f64>,
        #[serde(default)]
        viewport_w: Option<f64>,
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
        #[serde(default)]
        anchor_x: Option<i32>,
        #[serde(default)]
        anchor_y: Option<i32>,
    },
    SetViewMode {
        web_visible: bool,
        #[serde(default)]
        overlay_open: bool,
    },
    SetOverlay {
        open: bool,
        #[serde(default)]
        keep_focus: bool,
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
        is_pinned: bool,
        #[serde(default)]
        is_muted: bool,
        #[serde(default)]
        group_collapsed: bool,
        #[serde(default)]
        groups: Vec<CtxGroupItem>,
        #[serde(default)]
        lang: Option<String>,
        #[serde(default)]
        anchor_x: Option<i32>,
        #[serde(default)]
        anchor_y: Option<i32>,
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
    PageContextAction {
        action: String,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        x: Option<i32>,
        #[serde(default)]
        y: Option<i32>,
    },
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
        pane_urls: Vec<String>,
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
    ShowToast {
        msg: String,
        #[serde(default)]
        duration_ms: Option<u64>,
        #[serde(default)]
        surface_mode: Option<String>,
        #[serde(default)]
        action_kind: Option<String>,
        #[serde(default)]
        action_arg: Option<String>,
    },
    DismissToast,
    OpenFloatingPopover {
        kind: String,
        anchor_x: i32,
        anchor_y: i32,
        width: i32,
        height: i32,
        #[serde(default)]
        auto_dismiss: Option<bool>,
        #[serde(default)]
        anchor_corner: Option<String>,
        #[serde(default)]
        anchor_left: Option<f64>,
        #[serde(default)]
        anchor_right: Option<f64>,
        #[serde(default)]
        anchor_bottom: Option<f64>,
        #[serde(default)]
        viewport_w: Option<f64>,
        #[serde(default)]
        align: Option<String>,
        #[serde(default)]
        force_reopen: Option<bool>,
        #[serde(default)]
        payload: serde_json::Value,
    },
    CloseFloatingPopover,
    PopoverPainted {
        #[serde(default)]
        seq: u64,
    },
    PopoverAction {
        action: String,
        #[serde(default)]
        payload: serde_json::Value,
        #[serde(default)]
        close: Option<bool>,
    },
    PickDownloadDir,
    MediaTabControl {
        #[serde(default)]
        tab_id: u64,
        action: String,
        #[serde(default)]
        value: Option<f64>,
    },
    SetPowerSaver {
        enabled: bool,
    },
    OpenPrivateWindow,
    VaultAutofillFill {
        #[serde(default)]
        tab_id: u64,
        entry_id: String,
    },
    OpenNewWindowWithUrl {
        url: String,
    },
    OpenPrivateWindowWithUrl {
        url: String,
    },
    SavePage,
    ExportPagePdf,
    PermissionPromptDecision {
        prompt_id: u64,
        #[serde(default)]
        origin: String,
        #[serde(default)]
        kinds: Vec<String>,
        decision: String,
        #[serde(default)]
        remember: bool,
        /// Index of the picked device, for a device request.
        #[serde(default)]
        device: Option<usize>,
    },
    ExternalProtocolDecision {
        #[serde(default)]
        prompt_id: u64,
        #[serde(default)]
        allow: bool,
        #[serde(default)]
        remember: bool,
    },
}

pub(super) fn default_true_ipc() -> bool {
    true
}

#[derive(Default)]
pub(super) struct WebViewLayoutCache {
    pub(super) ui_visible: Option<bool>,
    pub(super) ui_bounds: Option<(i32, i32, u32, u32)>,
    pub(super) ui_full_bg: Option<bool>,
    pub(super) top_tab_id: Option<u64>,
    pub(super) tab_visible: HashMap<u64, bool>,
    pub(super) tab_bounds: HashMap<u64, (i32, i32, u32, u32)>,
}

impl WebViewLayoutCache {
    pub(super) fn invalidate_ui(&mut self) {
        self.ui_visible = None;
        self.ui_bounds = None;
        self.ui_full_bg = None;
    }

    pub(super) fn invalidate_tab(&mut self, tab_id: Option<u64>) {
        if let Some(tid) = tab_id {
            self.tab_visible.remove(&tid);
            self.tab_bounds.remove(&tid);
            if self.top_tab_id == Some(tid) {
                self.top_tab_id = None;
            }
        } else {
            self.tab_visible.clear();
            self.tab_bounds.clear();
            self.top_tab_id = None;
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct BgLinkIntent {
    pub(super) kind: String,
    pub(super) href: String,
    pub(super) title: String,
    pub(super) at: std::time::Instant,
}

#[derive(Debug, Clone)]
pub(super) struct TabNavHistory {
    pub(super) entries: Vec<String>,
    pub(super) index: usize,
    pub(super) cef_can_go_back: bool,
    pub(super) cef_can_go_forward: bool,
    pub(super) pending_traversal_at: Option<std::time::Instant>,
}

impl TabNavHistory {
    pub(super) fn new_with_home() -> Self {
        Self {
            entries: vec![String::new()],
            index: 0,
            cef_can_go_back: false,
            cef_can_go_forward: false,
            pending_traversal_at: None,
        }
    }

    pub(super) fn new_with_url(url: &str) -> Self {
        Self {
            entries: vec![url.to_string()],
            index: 0,
            cef_can_go_back: false,
            cef_can_go_forward: false,
            pending_traversal_at: None,
        }
    }

    pub(super) fn record_url(&mut self, url: &str) {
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

    pub(super) fn can_go_back(&self) -> bool {
        self.cef_can_go_back || self.index > 0
    }

    pub(super) fn can_go_forward(&self) -> bool {
        self.cef_can_go_forward || self.index.saturating_add(1) < self.entries.len()
    }
}

pub(super) const FLOATING_POPOVER_TAB_ID: u64 = 9_998;
/// Tolerance (in physical pixels) before snapping a floating popover back to `expected_size`,
/// absorbing Win32 fractional DPI rounding without re-issuing `set_inner_size`.
pub(super) const FLOATING_POPOVER_RESIZE_TOLERANCE_PX: u32 = 2;
/// Maximum corrective `set_inner_size` retries per popover open/target size so OS min-track
/// constraints (`SM_CXMINTRACK`) can never trigger an infinite 100% CPU resize loop.
pub(super) const FLOATING_POPOVER_MAX_RESIZE_CORRECTIONS: u8 = 3;

static NEXT_BROWSER_WINDOW_KEY: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

#[derive(Clone)]
pub(super) struct FloatingPopoverOpenSpec {
    pub(super) kind: String,
    pub(super) payload: serde_json::Value,
    pub(super) pos: (i32, i32),
    pub(super) size: (u32, u32),
    pub(super) auto_dismiss: bool,
}

pub(super) struct ExtPopupState {
    pub(super) ext_id: String,
    pub(super) window_id: WindowId,
    pub(super) auto_dismiss: bool,
    pub(super) anchor_x: Option<f64>,
    pub(super) anchor_bottom: Option<f64>,
    pub(super) viewport_w: Option<f64>,
    pub(super) expected_size: (u32, u32),
    pub(super) opened_at: std::time::Instant,
    pub(super) cloaked: bool,
    pub(super) pending_uncloak_deadline: Option<std::time::Instant>,
    // Drop order: close & release child CEF browser BEFORE destroying parent popup Window!
    pub(super) browser: CefBrowserHandle,
    pub(super) window: Window,
}

pub(super) struct FloatingPopoverState {
    pub(super) window_id: WindowId,
    pub(super) visible: bool,
    pub(super) ready: bool,
    pub(super) auto_dismiss: bool,
    pub(super) current_kind: String,
    pub(super) opened_at: std::time::Instant,
    pub(super) reveal_seq: u64,
    pub(super) pending_uncloak_deadline: Option<std::time::Instant>,
    pub(super) expected_size: (u32, u32),
    pub(super) expected_pos: (i32, i32),
    pub(super) resize_correction_attempts: u8,
    pub(super) consecutive_paint_timeouts: u8,
    pub(super) non2xx_respawn_attempted: bool,
    pub(super) paint_timeout_respawn_attempted: bool,
    pub(super) last_open_spec: Option<FloatingPopoverOpenSpec>,
    pub(super) pending_open: Option<(String, serde_json::Value)>,
    // Drop order: close & release child CEF browser BEFORE destroying parent popup Window!
    pub(super) browser: CefBrowserHandle,
    pub(super) window: Window,
}

pub(super) fn set_child_hwnd_zorder(hwnd: *mut core::ffi::c_void, to_top: bool) -> bool {
    if hwnd.is_null() {
        return false;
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
        fn InvalidateRect(
            hwnd: *mut core::ffi::c_void,
            lprect: *const core::ffi::c_void,
            berase: i32,
        ) -> i32;
        fn RedrawWindow(
            hwnd: *mut core::ffi::c_void,
            lprc_update: *const core::ffi::c_void,
            hrgn_update: *mut core::ffi::c_void,
            flags: u32,
        ) -> i32;
    }
    const GWL_STYLE: i32 = -16;
    const WS_CLIPSIBLINGS: isize = 0x0400_0000;
    const HWND_TOP: isize = 0;
    const HWND_BOTTOM: isize = 1;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_SHOWWINDOW: u32 = 0x0040;
    const RDW_INVALIDATE: u32 = 0x0001;
    const RDW_ALLCHILDREN: u32 = 0x0080;
    const RDW_FRAME: u32 = 0x0400;
    unsafe {
        if IsWindow(hwnd) == 0 {
            return false;
        }
        let cur = GetWindowLongPtrW(hwnd, GWL_STYLE);
        if (cur & WS_CLIPSIBLINGS) == 0 {
            let _ = SetWindowLongPtrW(hwnd, GWL_STYLE, cur | WS_CLIPSIBLINGS);
        }
        let insert_after = if to_top { HWND_TOP } else { HWND_BOTTOM } as *mut core::ffi::c_void;
        let flags = if to_top {
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW
        } else {
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE
        };
        let ok = SetWindowPos(hwnd, insert_after, 0, 0, 0, 0, flags) != 0;
        if to_top && ok {
            // Prompt DWM & Chromium's inner `Chrome_RenderWidgetHostHWND` to re-compose the
            // newly raised tab immediately even when it was already `WS_VISIBLE` in `recent_hot_tabs`.
            let _ = InvalidateRect(hwnd, core::ptr::null(), 0);
            let _ = RedrawWindow(
                hwnd,
                core::ptr::null(),
                core::ptr::null_mut(),
                RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_FRAME,
            );
        }
        ok
    }
}

/// Strips caption, border, sizing frame, maximize/minimize boxes, system menu, edge extended
/// styles, and zoomed state from a floating popover or borderless extension popup HWND so:
/// 1. Windows shortcuts (`Win+Up`, `Alt+Space -> Maximize`, Aero Snap) can NEVER maximize or
///    fullscreen a right-click context menu or toolbar popover.
/// 2. Zero Win32 non-client frame or white/Aero Basic border can ever appear around the popup.
/// 3. Windows 11 DWM rounded corners (`DWMWCP_ROUND`) and border-none (`DWMWA_COLOR_NONE`)
///    stay active after any `SetWindowPos(..., SWP_FRAMECHANGED)` frame refresh.
fn floating_popover_style_cache() -> &'static Mutex<HashMap<isize, (isize, isize)>> {
    static CACHE: std::sync::OnceLock<Mutex<HashMap<isize, (isize, isize)>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn floating_popover_cloak_cache() -> &'static Mutex<HashMap<isize, bool>> {
    static CACHE: std::sync::OnceLock<Mutex<HashMap<isize, bool>>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn forget_floating_popover_win32_cache(hwnd: *mut core::ffi::c_void) {
    if hwnd.is_null() {
        return;
    }
    let key = hwnd as isize;
    if let Ok(mut g) = floating_popover_style_cache().lock() {
        g.remove(&key);
    }
    if let Ok(mut g) = floating_popover_cloak_cache().lock() {
        g.remove(&key);
    }
}

pub(super) fn enforce_floating_popover_style_win32(hwnd: *mut core::ffi::c_void) {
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
        fn IsZoomed(hwnd: *mut core::ffi::c_void) -> i32;
        fn ShowWindow(hwnd: *mut core::ffi::c_void, n_cmd_show: i32) -> i32;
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
    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: *mut core::ffi::c_void,
            dw_attribute: u32,
            pv_attribute: *const core::ffi::c_void,
            cb_attribute: u32,
        ) -> i32;
    }
    const GWL_STYLE: i32 = -16;
    const GWL_EXSTYLE: i32 = -20;
    const WS_POPUP: isize = 0x8000_0000u32 as isize;
    const WS_MINIMIZE: isize = 0x2000_0000;
    const WS_CLIPCHILDREN: isize = 0x0200_0000;
    const WS_CLIPSIBLINGS: isize = 0x0400_0000;
    const WS_MAXIMIZE: isize = 0x0100_0000;
    const WS_CAPTION: isize = 0x00C0_0000;
    const WS_BORDER: isize = 0x0080_0000;
    const WS_DLGFRAME: isize = 0x0040_0000;
    const WS_SYSMENU: isize = 0x0008_0000;
    const WS_THICKFRAME: isize = 0x0004_0000;
    const WS_MINIMIZEBOX: isize = 0x0002_0000;
    const WS_MAXIMIZEBOX: isize = 0x0001_0000;
    const WS_EX_DLGMODALFRAME: isize = 0x0000_0001;
    const WS_EX_TOOLWINDOW: isize = 0x0000_0080;
    const WS_EX_WINDOWEDGE: isize = 0x0000_0100;
    const WS_EX_CLIENTEDGE: isize = 0x0000_0200;
    const WS_EX_STATICEDGE: isize = 0x0002_0000;
    const WS_EX_APPWINDOW: isize = 0x0004_0000;
    const SW_RESTORE: i32 = 9;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_ROUND: u32 = 2;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;
    unsafe {
        let mut frame_dirty = false;
        if IsZoomed(hwnd) != 0 {
            let _ = ShowWindow(hwnd, SW_RESTORE);
            frame_dirty = true;
        }
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        let new_style = (style
            & !(WS_CAPTION
                | WS_BORDER
                | WS_DLGFRAME
                | WS_THICKFRAME
                | WS_SYSMENU
                | WS_MAXIMIZEBOX
                | WS_MINIMIZEBOX
                | WS_MAXIMIZE
                | WS_MINIMIZE))
            | WS_POPUP
            | WS_CLIPCHILDREN
            | WS_CLIPSIBLINGS;
        if new_style != style {
            let _ = SetWindowLongPtrW(hwnd, GWL_STYLE, new_style);
            frame_dirty = true;
        }
        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let new_ex = (ex_style | WS_EX_TOOLWINDOW)
            & !(WS_EX_APPWINDOW
                | WS_EX_WINDOWEDGE
                | WS_EX_DLGMODALFRAME
                | WS_EX_CLIENTEDGE
                | WS_EX_STATICEDGE);
        if new_ex != ex_style {
            let _ = SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);
            frame_dirty = true;
        }
        let key = hwnd as isize;
        let cached_matches = floating_popover_style_cache()
            .lock()
            .ok()
            .and_then(|g| g.get(&key).copied())
            == Some((new_style, new_ex));
        if !frame_dirty && cached_matches {
            return;
        }
        if frame_dirty {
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
        let no_border: u32 = DWMWA_COLOR_NONE;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            &no_border as *const u32 as *const core::ffi::c_void,
            core::mem::size_of::<u32>() as u32,
        );
        let corner_pref: u32 = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &corner_pref as *const u32 as *const core::ffi::c_void,
            core::mem::size_of::<u32>() as u32,
        );
        if let Ok(mut g) = floating_popover_style_cache().lock() {
            g.insert(key, (new_style, new_ex));
        }
    }
}

pub(super) fn configure_floating_popover_win32(hwnd: *mut core::ffi::c_void) {
    enable_win32_immersive_dark_window(hwnd);
    if hwnd.is_null() {
        return;
    }
    enforce_floating_popover_style_win32(hwnd);
    set_win32_window_cloaked(hwnd, true);
}

/// Cloaks or uncloaks a top-level Win32 window via DWM (`DWMWA_CLOAK = 13`).
/// While cloaked, Chromium CEF still runs `requestAnimationFrame` and paints its GPU frame
/// off-screen without flashing an empty black window on desktop until the first frame is ready.
pub(super) fn set_win32_window_cloaked(hwnd: *mut core::ffi::c_void, cloaked: bool) {
    if hwnd.is_null() {
        return;
    }
    let key = hwnd as isize;
    if floating_popover_cloak_cache()
        .lock()
        .ok()
        .and_then(|g| g.get(&key).copied())
        == Some(cloaked)
    {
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
    const DWMWA_CLOAK: u32 = 13;
    let val: u32 = u32::from(cloaked);
    unsafe {
        if DwmSetWindowAttribute(
            hwnd,
            DWMWA_CLOAK,
            &val as *const u32 as *const core::ffi::c_void,
            core::mem::size_of::<u32>() as u32,
        ) == 0
        {
            if let Ok(mut g) = floating_popover_cloak_cache().lock() {
                g.insert(key, cloaked);
            }
        }
    }
}

pub(super) fn show_floating_popover_noactivate(hwnd: *mut core::ffi::c_void) {
    if hwnd.is_null() {
        return;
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
    }
    const HWND_TOP: isize = 0;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_SHOWWINDOW: u32 = 0x0040;
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            HWND_TOP as *mut core::ffi::c_void,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
        );
    }
}

pub(super) fn hide_floating_popover_win32(hwnd: *mut core::ffi::c_void) {
    if hwnd.is_null() {
        return;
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
    }
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_HIDEWINDOW: u32 = 0x0080;
    unsafe {
        if IsWindowVisible(hwnd) == 0 {
            return;
        }
        let _ = SetWindowPos(
            hwnd,
            core::ptr::null_mut(),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_HIDEWINDOW,
        );
    }
}

/// Returns `(client_screen_x, client_screen_y, client_width, client_height)` in exact physical
/// screen pixels for `hwnd` via Win32 `GetClientRect` + `ClientToScreen`.
pub(super) fn get_win32_client_screen_rect(
    hwnd: *mut core::ffi::c_void,
) -> Option<(i32, i32, i32, i32)> {
    if hwnd.is_null() {
        return None;
    }
    #[repr(C)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    #[repr(C)]
    struct WinPoint {
        x: i32,
        y: i32,
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetClientRect(hwnd: *mut core::ffi::c_void, lp_rect: *mut WinRect) -> i32;
        fn ClientToScreen(hwnd: *mut core::ffi::c_void, lp_point: *mut WinPoint) -> i32;
    }
    let mut rc = WinRect {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    let mut pt = WinPoint { x: 0, y: 0 };
    unsafe {
        if GetClientRect(hwnd, &mut rc) == 0 {
            return None;
        }
        if ClientToScreen(hwnd, &mut pt) == 0 {
            return None;
        }
    }
    let w = rc.right.saturating_sub(rc.left);
    let h = rc.bottom.saturating_sub(rc.top);
    if w <= 0 || h <= 0 {
        return None;
    }
    Some((pt.x, pt.y, w, h))
}

/// Returns `(work_x, work_y, work_w, work_h)` of the monitor work area (`rcWork`, excluding
/// the Windows taskbar) containing `hwnd` via `MonitorFromWindow` + `GetMonitorInfoW`.
pub(super) fn get_win32_monitor_work_area(
    hwnd: *mut core::ffi::c_void,
) -> Option<(i32, i32, i32, i32)> {
    if hwnd.is_null() {
        return None;
    }
    #[repr(C)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    #[repr(C)]
    struct MonitorInfo {
        cb_size: u32,
        rc_monitor: WinRect,
        rc_work: WinRect,
        dw_flags: u32,
    }
    #[link(name = "user32")]
    extern "system" {
        fn MonitorFromWindow(hwnd: *mut core::ffi::c_void, dw_flags: u32) -> *mut core::ffi::c_void;
        fn GetMonitorInfoW(hmonitor: *mut core::ffi::c_void, lpmi: *mut MonitorInfo) -> i32;
    }
    const MONITOR_DEFAULTTONEAREST: u32 = 2;
    let mut mi = MonitorInfo {
        cb_size: core::mem::size_of::<MonitorInfo>() as u32,
        rc_monitor: WinRect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        },
        rc_work: WinRect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        },
        dw_flags: 0,
    };
    unsafe {
        let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if hmon.is_null() || GetMonitorInfoW(hmon, &mut mi) == 0 {
            return None;
        }
    }
    let w = mi.rc_work.right.saturating_sub(mi.rc_work.left);
    let h = mi.rc_work.bottom.saturating_sub(mi.rc_work.top);
    if w <= 0 || h <= 0 {
        return None;
    }
    Some((mi.rc_work.left, mi.rc_work.top, w, h))
}

/// Forces Windows to re-run `WM_NCCALCSIZE` when a maximized borderless window's client rect
/// diverges from its monitor `rcWork` (e.g., Windows Aero Snap drag-to-top, where `WM_NCCALCSIZE`
/// fires before `WS_MAXIMIZE` settles and `tao` subtracts `insets.bottom`, leaving an ~8px gap
/// at the bottom showing windows behind Singularity). A 2px tolerance absorbs `tao`'s 1px
/// auto-hide taskbar adjustment so this never loops.
pub(super) fn reconcile_maximized_work_area_win32(hwnd: *mut core::ffi::c_void) -> bool {
    if hwnd.is_null() {
        return false;
    }
    #[link(name = "user32")]
    extern "system" {
        fn IsZoomed(hwnd: *mut core::ffi::c_void) -> i32;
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
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;

    let is_zoomed = unsafe { IsWindow(hwnd) != 0 && IsZoomed(hwnd) != 0 };
    if !is_zoomed {
        return false;
    }
    let Some((cx, cy, cw, ch)) = get_win32_client_screen_rect(hwnd) else {
        return false;
    };
    let Some((mx, my, mw, mh)) = get_win32_monitor_work_area(hwnd) else {
        return false;
    };
    let mismatch = cx.abs_diff(mx) > 2
        || cy.abs_diff(my) > 2
        || cw.abs_diff(mw) > 2
        || ch.abs_diff(mh) > 2;
    if !mismatch {
        return false;
    }

    type ReconcileMemo = (usize, (i32, i32, i32, i32), (i32, i32, i32, i32), u8, std::time::Instant);
    thread_local! {
        static LAST_MAX_RECONCILE: std::cell::RefCell<Option<ReconcileMemo>> =
            const { std::cell::RefCell::new(None) };
    }
    let key_hwnd = hwnd as usize;
    let cur_client = (cx, cy, cw, ch);
    let cur_work = (mx, my, mw, mh);
    let now = std::time::Instant::now();
    let prev_attempts = LAST_MAX_RECONCILE.with(|cell| {
        if let Some((h, cr, wr, attempts, at)) = *cell.borrow() {
            if h == key_hwnd
                && cr == cur_client
                && wr == cur_work
                && now.saturating_duration_since(at) < Duration::from_millis(1500)
            {
                return attempts;
            }
        }
        0
    });
    if prev_attempts >= 2 {
        return false;
    }

    unsafe {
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
    ensure_win32_clip_children(hwnd);
    let after_client = get_win32_client_screen_rect(hwnd);
    let changed = after_client.is_some_and(|after| after != cur_client);
    LAST_MAX_RECONCILE.with(|cell| {
        if changed {
            *cell.borrow_mut() = None;
        } else {
            *cell.borrow_mut() = Some((
                key_hwnd,
                cur_client,
                cur_work,
                prev_attempts.saturating_add(1),
                now,
            ));
        }
    });
    changed || prev_attempts == 0
}

/// Atomically moves and sizes a frameless `WS_POPUP` floating popover in physical screen pixels
/// via a single `SetWindowPos` call (avoids two-step `set_inner_size` + `set_outer_position` drift).
pub(super) fn set_floating_popover_bounds_win32(
    hwnd: *mut core::ffi::c_void,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
) {
    if hwnd.is_null() {
        return;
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
    }
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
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
}

pub(super) fn force_swp_framechanged_noactivate(hwnd: *mut core::ffi::c_void) {
    if hwnd.is_null() {
        return;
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
    }
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    unsafe {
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

pub(super) fn dispatch_floating_popover_open(
    browser: &CefBrowserHandle,
    kind: &str,
    payload: &serde_json::Value,
    reveal_seq: u64,
) {
    let mut enriched = match payload {
        serde_json::Value::Object(map) => serde_json::Value::Object(map.clone()),
        _ => serde_json::json!({}),
    };
    if let serde_json::Value::Object(ref mut map) = enriched {
        map.insert(
            "__reveal_seq".to_string(),
            serde_json::Value::Number(reveal_seq.into()),
        );
    }
    if let (Ok(kind_json), Ok(payload_json)) = (
        serde_json::to_string(kind),
        serde_json::to_string(&enriched),
    ) {
        let js = format!(
            "(function(k,p){{try{{if(typeof window.__sgOpenPopover==='function'){{window.__sgOpenPopover(k,p);}}else{{window.__sgPendingPopover={{kind:k,payload:p}};}}}}catch(_){{}}}})({},{});",
            kind_json, payload_json
        );
        browser.evaluate_script(&js);
    }
}

pub(super) enum TabBrowser {
    Cef(CefBrowserHandle),
    Drm(crate::drm_webview::DrmWebViewHandle),
}

impl TabBrowser {
    pub(super) fn is_drm(&self) -> bool {
        matches!(self, Self::Drm(_))
    }

    pub(super) fn hwnd(&self) -> *mut core::ffi::c_void {
        match self {
            Self::Cef(b) => b.hwnd(),
            Self::Drm(_) => core::ptr::null_mut(),
        }
    }

    pub(super) fn set_audio_muted(&self, muted: bool) {
        match self {
            Self::Cef(b) => b.set_audio_muted(muted),
            Self::Drm(d) => {
                let _ = d.set_audio_muted(muted);
            }
        }
    }

    pub(super) fn open_devtools(
        &self,
        parent_hwnd: Option<isize>,
        rect: Option<(i32, i32, u32, u32)>,
    ) {
        match self {
            Self::Cef(b) => b.show_dev_tools(parent_hwnd, rect, None),
            Self::Drm(d) => d.open_devtools(),
        }
    }

    pub(super) fn open_devtools_at(&self, x: i32, y: i32) {
        match self {
            Self::Cef(b) => b.show_dev_tools(None, None, Some((x, y))),
            Self::Drm(d) => d.open_devtools(),
        }
    }

    pub(super) fn close_devtools(&self) {
        if let Self::Cef(b) = self {
            b.close_dev_tools();
        }
    }

    pub(super) fn has_devtools(&self) -> bool {
        matches!(self, Self::Cef(b) if b.has_dev_tools())
    }

    pub(super) fn autofill_credentials_main_frame(
        &self,
        expected_origin: &str,
        username: &str,
        password: &str,
    ) -> bool {
        match self {
            Self::Cef(b) => b.autofill_credentials_main_frame(expected_origin, username, password),
            Self::Drm(_) => false,
        }
    }

    pub(super) fn print(&self) {
        match self {
            Self::Cef(b) => b.print(),
            Self::Drm(d) => d.evaluate_script("window.print()"),
        }
    }

    pub(super) fn reload_ignore_cache(&self) {
        match self {
            Self::Cef(b) => b.reload_ignore_cache(),
            Self::Drm(d) => d.reload(),
        }
    }

    pub(super) fn set_web_lifecycle_state_direct(&self, active: bool) -> bool {
        match self {
            Self::Cef(b) => b.set_web_lifecycle_state_direct(active),
            Self::Drm(_) => false,
        }
    }

    pub(super) fn force_post_uncloak_present(&self) -> bool {
        match self {
            Self::Cef(b) => b.force_post_uncloak_present(),
            Self::Drm(_) => false,
        }
    }

    pub(super) fn has_live_main_frame(&self) -> bool {
        match self {
            Self::Cef(b) => b.has_live_main_frame(),
            Self::Drm(_) => true,
        }
    }

    pub(super) fn drm_try_suspend(&self, audible: bool, pip_active: bool) -> bool {
        match self {
            Self::Drm(d) => d.try_suspend(audible, pip_active),
            Self::Cef(_) => false,
        }
    }

    pub(super) fn drm_resume(&self) -> bool {
        match self {
            Self::Drm(d) => d.resume(),
            Self::Cef(_) => false,
        }
    }

    pub(super) fn drm_set_memory_usage_target_low(&self, low: bool) -> bool {
        match self {
            Self::Drm(d) => d.set_memory_usage_target_low(low),
            Self::Cef(_) => false,
        }
    }
}

pub(super) struct SpareTabBrowser {
    pub(super) browser: CefBrowserHandle,
    pub(super) is_private: bool,
    #[allow(dead_code)]
    pub(super) created_at: std::time::Instant,
}

impl SpareTabBrowser {
    pub(super) fn close_force(&self) {
        self.browser.close_force();
    }

    pub(super) fn set_visible(&self, vis: bool) -> bool {
        self.browser.set_visible(vis)
    }
}

macro_rules! impl_tab_browser_delegates {
    (
        both { $( $fn_both:ident ( $( $arg_b:ident : $ty_b:ty ),* ) $( -> $ret_b:ty )? ; )* }
        cef_only { $( $fn_cef:ident ( $( $arg_c:ident : $ty_c:ty ),* ) ; )* }
    ) => {
        impl TabBrowser {
            $(
                pub(super) fn $fn_both(&self, $( $arg_b : $ty_b ),* ) $( -> $ret_b )? {
                    match self {
                        Self::Cef(b) => b.$fn_both($( $arg_b ),*),
                        Self::Drm(d) => d.$fn_both($( $arg_b ),*),
                    }
                }
            )*
            $(
                pub(super) fn $fn_cef(&self, $( $arg_c : $ty_c ),* ) {
                    if let Self::Cef(b) = self {
                        b.$fn_cef($( $arg_c ),*);
                    }
                }
            )*
        }
    };
}

impl_tab_browser_delegates! {
    both {
        set_bounds(x: i32, y: i32, w: u32, h: u32) -> bool;
        set_visible(vis: bool) -> bool;
        focus();
        load_url(url: &str);
        url() -> Option<String>;
        evaluate_script(js: &str);
        reload();
        can_go_back() -> bool;
        can_go_forward() -> bool;
        go_back() -> bool;
        go_forward() -> bool;
        zoom_step(delta: f64) -> i32;
        zoom_reset() -> i32;
        set_zoom_level(zoom_level: f64);
        is_audio_muted() -> bool;
        close_force();
    }
    cef_only {
        cache_hwnd(hwnd: isize);
        exec_edit_command(cmd: &str);
        start_download(url: &str);
        find(text: &str, forward: bool, match_case: bool, find_next: bool);
        stop_finding(clear_selection: bool);
        print_to_pdf(path: &std::path::Path);
        request_page_html_snapshot(request_id: &str);
        view_source();
        stop_load();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct SiteSecurityInfo {
    pub(super) status: &'static str,
    pub(super) scheme: String,
    pub(super) is_secure: bool,
    pub(super) cert_status_bits: u32,
    pub(super) tls_version: String,
    pub(super) subject: String,
    pub(super) issuer: String,
    pub(super) valid_start_unix: i64,
    pub(super) valid_expiry_unix: i64,
}

pub(super) struct BrowserWindowState {
    pub(super) session_id: String,
    pub(super) window_key: u64,
    // Drop order matters on Windows: child browsers & owned popups (`ui_browser`, `tab_browsers`,
    // `ext_popup`, `floating_popover`, `toast_overlay`) MUST be closed and released BEFORE the
    // parent `tao::Window` destroys the top-level HWND, preventing use-after-destroy crashes!
    pub(super) ext_popup: Option<ExtPopupState>,
    pub(super) floating_popover: Option<FloatingPopoverState>,
    pub(super) toast_overlay: Option<NativeToastOverlay>,
    pub(super) tab_browsers: HashMap<u64, TabBrowser>,
    pub(super) spare_browser: Option<SpareTabBrowser>,
    pub(super) ui_browser: CefBrowserHandle,
    pub(super) window: Window,
    pub(super) tab_drm_pinned: HashSet<u64>,
    pub(super) tab_drm_opted_out: HashSet<u64>,
    pub(super) loading_tabs: HashSet<u64>,
    pub(super) tab_is_loading: HashMap<u64, bool>,
    pub(super) tab_audio_muted: HashMap<u64, bool>,
    pub(super) tab_last_urls: HashMap<u64, String>,
    pub(super) tab_last_titles: HashMap<u64, String>,
    pub(super) tab_last_title_urls: HashMap<u64, String>,
    pub(super) tab_security_info: HashMap<u64, SiteSecurityInfo>,
    pub(super) tab_last_zoom_hosts: HashMap<u64, String>,
    pub(super) blocked_ads_by_tab: HashMap<u64, (u32, Vec<String>)>,
    pub(super) tab_nav_history: HashMap<u64, TabNavHistory>,
    pub(super) tab_media_times: HashMap<u64, u64>,
    pub(super) tab_media_times_ms: HashMap<u64, u64>,
    pub(super) tab_scroll_ys: HashMap<u64, u32>,
    pub(super) tab_bg_intents: HashMap<u64, BgLinkIntent>,
    pub(super) last_favicon_at: HashMap<u64, std::time::Instant>,
    pub(super) tab_crash_recoveries: HashMap<u64, u8>,
    pub(super) tab_cookie_mismatch_repaired_at: HashMap<u64, std::time::Instant>,
    pub(super) layout_cache: WebViewLayoutCache,
    pub(super) last_captured_geometry: Cell<Option<CapturedWindowGeometry>>,
    pub(super) active_tab_id: u64,
    pub(super) web_visible: bool,
    pub(super) overlay_open: bool,
    pub(super) html_fullscreen: bool,
    pub(super) user_f11_fullscreen: bool,
    pub(super) was_maximized_before_fs: bool,
    pub(super) pre_fs_normal_rect: Option<(i32, i32, i32, i32)>,
    pub(super) last_maximized: Option<bool>,
    pub(super) ui_ready_received: bool,
    /// Set while the main window is still cloaked at startup.
    pub(super) startup_reveal_deadline: Option<std::time::Instant>,
    /// Restored next to the main window at launch: appears behind it, without taking the focus.
    pub(super) startup_in_background: bool,
    pub(super) ui_recovery_attempts: u8,
    pub(super) ui_watchdog_reloads: u8,
    pub(super) was_minimized: bool,
    pub(super) last_ext_popup_closed: Option<(String, std::time::Instant)>,
    pub(super) ext_popup_size_cache: HashMap<String, (u32, u32)>,
    pub(super) last_floating_popover_closed: Option<(String, std::time::Instant)>,
    pub(super) last_nav_at: Option<std::time::Instant>,
    pub(super) top_bar_extra_logical_px: u32,
    pub(super) left_sidebar_logical_px: u32,
    pub(super) right_sidebar_logical_px: u32,
    pub(super) bottom_bar_logical_px: u32,
    pub(super) split_layout: Option<singularity_core::SplitLayoutTree>,
    pub(super) recent_hot_tabs: VecDeque<u64>,
    pub(super) recent_hot_tab_timestamps: HashMap<u64, std::time::Instant>,
    pub(super) window_focused: bool,
    pub(super) frozen_tabs: HashSet<u64>,
    pub(super) waking_frozen_tabs: HashMap<u64, std::time::Instant>,
    pub(super) missing_page: MissingPageWatch,
    pub(super) power_saver_mode: bool,
    pub(super) is_private: bool,
    pub(super) pending_page_html_saves: HashMap<u64, (String, PathBuf)>,
    pub(super) pending_external_protocol: Option<PendingExternalProtocolPrompt>,
    pub(super) last_external_protocol_launch: Option<(String, std::time::Instant)>,
    pub(super) last_status_message: String,
    pub(super) last_loading_progress_emitted: Option<(u64, f64, std::time::Instant)>,
    pub(super) last_adblock_sync_at: Option<std::time::Instant>,
    pub(super) last_ext_title_sync_at: Option<std::time::Instant>,
    pub(super) resizing_active: bool,
    pub(super) last_resized_at: Option<std::time::Instant>,
    pub(super) is_occluded: bool,
    pub(super) geometry_dirty_at: Option<std::time::Instant>,
    pub(super) tab_last_active_at: HashMap<u64, std::time::Instant>,
    pub(super) stage15_tabs: HashSet<u64>,
}

pub(super) struct PendingExternalProtocolPrompt {
    pub(super) prompt_id: u64,
    pub(super) url: String,
    pub(super) scheme: String,
    pub(super) origin: String,
    pub(super) created_at: std::time::Instant,
}

impl BrowserWindowState {
    #[inline]
    pub(super) fn is_fullscreen(&self) -> bool {
        self.html_fullscreen || self.user_f11_fullscreen
    }

    /// Single shared source of truth for effective top chrome height in logical pixels:
    /// `APPLE_BAR_LOGICAL_HEIGHT + top_bar_extra_logical_px`, or `0.0` while fullscreen.
    #[inline]
    pub(super) fn effective_top_chrome_logical_height(&self) -> f64 {
        if self.is_fullscreen() {
            0.0
        } else {
            APPLE_BAR_LOGICAL_HEIGHT + (self.top_bar_extra_logical_px as f64)
        }
    }

    /// Returns the logical `(pane_x, pane_y)` origin within the main window's inner client area
    /// for `tab_id` if it is currently visible (either the active tab or any active Split View
    /// pane), or `None` if `tab_id` is a hidden background tab.
    pub(super) fn visible_tab_logical_origin(&self, tab_id: u64) -> Option<(i32, i32)> {
        let effective_tid = if tab_id == 0 {
            self.active_tab_id
        } else {
            tab_id
        };
        if self.is_fullscreen() {
            return (effective_tid == self.active_tab_id).then_some((0, 0));
        }
        let scale = sanitize_scale_factor(self.window.scale_factor());
        let top_logical = self.effective_top_chrome_logical_height();
        let phys = self.window.inner_size();
        if phys.width > 0 && phys.height > 0 && !self.overlay_open {
            let w = phys.width;
            let h = phys.height;
            let bar_h = ((top_logical * scale).round() as u32).min(h);
            let left_w = ((self.left_sidebar_logical_px as f64 * scale).round() as u32)
                .min(w.saturating_sub(200));
            let right_w = ((self.right_sidebar_logical_px as f64 * scale).round() as u32)
                .min(w.saturating_sub(left_w.saturating_add(200)));
            let bottom_h = ((self.bottom_bar_logical_px as f64 * scale).round() as u32)
                .min(h.saturating_sub(bar_h.saturating_add(100)));
            let content_x = left_w.min(i32::MAX as u32) as i32;
            let content_y = bar_h.min(i32::MAX as u32) as i32;
            let content_w = w.saturating_sub(left_w.saturating_add(right_w)).max(1);
            let content_h = h.saturating_sub(bar_h.saturating_add(bottom_h)).max(1);
            if let Some(ref tree) = self.split_layout {
                let panes = tree.compute_pane_rects(
                    content_x as f32,
                    content_y as f32,
                    content_w as f32,
                    content_h as f32,
                    4.0,
                );
                if panes.len() >= 2
                    && panes
                        .iter()
                        .any(|(tid, _, _, _, _)| *tid == self.active_tab_id)
                {
                    if let Some((_, rx, ry, _, _)) = panes
                        .iter()
                        .find(|(tid, _, _, _, _)| *tid == effective_tid)
                    {
                        let lx = ((*rx as f64) / scale).round() as i32;
                        let ly = ((*ry as f64) / scale).round() as i32;
                        return Some((lx, ly));
                    }
                    return None;
                }
            }
        }
        if effective_tid != self.active_tab_id {
            return None;
        }
        Some((
            self.left_sidebar_logical_px as i32,
            top_logical.round() as i32,
        ))
    }

    /// Hides the UI shell and ALL child tab browsers (active tab, every `recent_hot_tabs`
    /// GPU-warm HWND, and all secondary Split View pane HWNDs) when the window is minimized
    /// so Chromium suspends timers, video decoding, and GPU compositing across all tabs.
    pub(super) fn hide_all_browsers_for_minimize(&mut self) {
        let _ = self.ui_browser.set_visible(false);
        self.layout_cache.ui_visible = Some(false);
        self.layout_cache.top_tab_id = None;
        if let Some(ref spare) = self.spare_browser {
            let _ = spare.set_visible(false);
        }
        for (&tid, b) in &self.tab_browsers {
            let should_hide = self
                .layout_cache
                .tab_visible
                .get(&tid)
                .copied()
                .unwrap_or(true)
                || tid == self.active_tab_id
                || self.recent_hot_tabs.contains(&tid);
            if should_hide {
                let _ = b.set_visible(false);
            }
            self.layout_cache.tab_visible.insert(tid, false);
        }
    }

    pub(super) fn touch_hot_tab(&mut self, tab_id: u64) {
        if tab_id == 0 {
            return;
        }
        self.recent_hot_tabs.retain(|&id| id != tab_id);
        self.recent_hot_tabs.push_front(tab_id);
        self.recent_hot_tab_timestamps
            .insert(tab_id, std::time::Instant::now());
        while self.recent_hot_tabs.len() > HOT_TAB_ZORDER_POOL_LIMIT {
            if let Some(evicted) = self.recent_hot_tabs.pop_back() {
                self.recent_hot_tab_timestamps.remove(&evicted);
            }
        }
    }

    pub(super) fn remove_hot_tab(&mut self, tab_id: u64) {
        self.recent_hot_tabs.retain(|&id| id != tab_id);
        self.recent_hot_tab_timestamps.remove(&tab_id);
    }

    pub(super) fn close_ext_popup(&mut self) {
        if let Some(p) = self.ext_popup.take() {
            forget_floating_popover_win32_cache(p.window.hwnd() as *mut core::ffi::c_void);
            self.last_ext_popup_closed = Some((p.ext_id, std::time::Instant::now()));
            p.browser.close_force();
            drop(p.browser);
            drop(p.window);
        }
    }

    pub(super) fn reveal_ext_popup_now(&mut self) {
        if let Some(ref mut p) = self.ext_popup {
            let pop_hwnd = p.window.hwnd() as *mut core::ffi::c_void;
            p.cloaked = false;
            p.pending_uncloak_deadline = None;
            p.opened_at = std::time::Instant::now();
            // Never call `p.window.set_visible(true)` here: tao rewrites `GWL_STYLE` without
            // `WS_CLIPCHILDREN` and fires `WM_ERASEBKGND`, painting solid black over the child
            // Chromium HWND. Show via native Win32, enforce styles, reveal child CEF HWND, then uncloak.
            show_floating_popover_noactivate(pop_hwnd);
            enforce_floating_popover_style_win32(pop_hwnd);
            let _ = p.browser.set_visible(true);
            set_win32_window_cloaked(pop_hwnd, false);
            let (ew, eh) = p.expected_size;
            if ew > 0 && eh > 0 {
                let _ = p.browser.set_bounds(0, 0, ew, eh);
            }
            let _ = p.browser.force_post_uncloak_present();
            force_swp_framechanged_noactivate(pop_hwnd);
            if p.auto_dismiss {
                super::win32_native::bring_win32_window_to_front(p.window.hwnd());
                p.browser.focus();
            }
        }
    }

    pub(super) fn hide_floating_popover(&mut self) {
        let mut closed_kind: Option<String> = None;
        if let Some(ref mut fp) = self.floating_popover {
            let hwnd = fp.window.hwnd() as *mut core::ffi::c_void;
            let os_visible = !hwnd.is_null() && unsafe { IsWindowVisible(hwnd) != 0 };
            if fp.visible || os_visible || fp.pending_uncloak_deadline.is_some() {
                if !fp.current_kind.is_empty() {
                    closed_kind = Some(fp.current_kind.clone());
                }
                fp.visible = false;
                fp.pending_open = None;
                fp.pending_uncloak_deadline = None;
                fp.resize_correction_attempts = 0;
                set_win32_window_cloaked(hwnd, true);
                fp.browser
                    .evaluate_script("window.__sgClosePopover && window.__sgClosePopover();");
                let _ = fp.browser.set_visible(false);
                hide_floating_popover_win32(hwnd);
            }
        }
        if let Some(kind) = closed_kind {
            self.last_floating_popover_closed = Some((kind, std::time::Instant::now()));
        }
    }

    pub(super) fn reveal_floating_popover_now(&mut self) {
        if let Some(ref mut fp) = self.floating_popover {
            if !fp.visible {
                return;
            }
            let hwnd = fp.window.hwnd() as *mut core::ffi::c_void;
            if fp.ready {
                fp.pending_open = None;
            }
            fp.pending_uncloak_deadline = None;
            fp.opened_at = std::time::Instant::now();
            // Never call `fp.window.set_visible(true)` here: tao rewrites `GWL_STYLE` without
            // `WS_CLIPCHILDREN` and fires `WM_ERASEBKGND`, painting solid black over the child
            // Chromium HWND. Show via native Win32, enforce styles BEFORE uncloaking, and ensure
            // the child CEF HWND is visible, bounded, and invalidated for redraw.
            show_floating_popover_noactivate(hwnd);
            enforce_floating_popover_style_win32(hwnd);
            let (tw, th) = fp.expected_size;
            let _ = fp.browser.set_visible(true);
            set_win32_window_cloaked(hwnd, false);
            if tw > 0 && th > 0 {
                let _ = fp.browser.set_bounds(0, 0, tw, th);
            }
            let _ = fp.browser.force_post_uncloak_present();
            force_swp_framechanged_noactivate(hwnd);
            if fp.auto_dismiss {
                super::win32_native::bring_win32_window_to_front(fp.window.hwnd());
                fp.browser.focus();
            }
        }
    }

    pub(super) fn close_floating_popover(&mut self) {
        if let Some(fp) = self.floating_popover.take() {
            let hwnd = fp.window.hwnd() as *mut core::ffi::c_void;
            hide_floating_popover_win32(hwnd);
            forget_floating_popover_win32_cache(hwnd);
            fp.browser.close_force();
            drop(fp.browser);
            drop(fp.window);
        }
    }

    pub(super) fn show_native_toast(
        &mut self,
        msg: &str,
        duration_ms: u64,
        surface_mode: &str,
        action: Option<(String, String)>,
    ) {
        let owner_hwnd = self.window.hwnd();
        let overlay = self
            .toast_overlay
            .get_or_insert_with(|| NativeToastOverlay::new(owner_hwnd));
        overlay.set_owner_minimized(self.was_minimized);
        overlay.show(msg, duration_ms, surface_mode, action);
        overlay.reposition(owner_hwnd);
    }

    /// Hides the top-level window immediately for instant perceived responsiveness, triggers CEF
    /// `close_browser(1)` on every child browser, and runs a bounded CEF pump/drain loop BEFORE
    /// dropping `self` (which destroys the parent Win32 `HWND`), for both primary & secondary windows.
    pub(super) fn close_cleanly(mut self) {
        let mut closing_cef_count = self
            .tab_browsers
            .values()
            .filter(|b| !b.is_drm())
            .count()
            .saturating_add(1); // +1 for ui_browser
        if self.ext_popup.is_some() {
            closing_cef_count = closing_cef_count.saturating_add(1);
        }
        if self.floating_popover.is_some() {
            closing_cef_count = closing_cef_count.saturating_add(1);
        }
        if self.spare_browser.is_some() {
            closing_cef_count = closing_cef_count.saturating_add(1);
        }
        let target_remaining =
            cef_runtime::open_cef_browser_count().saturating_sub(closing_cef_count);

        self.close_ext_popup();
        self.close_floating_popover();
        if let Some(spare) = self.spare_browser.take() {
            spare.close_force();
            drop(spare);
        }
        if let Some(mut toast) = self.toast_overlay.take() {
            toast.dismiss();
            drop(toast);
        }
        self.window.set_visible(false);
        for (_, b) in self.tab_browsers.drain() {
            b.close_force();
            drop(b);
        }
        self.ui_browser.close_force();

        // Drain closing CEF child browsers while `self.window` (parent Win32 HWND) is still alive.
        if target_remaining == 0 {
            let _ = cef_runtime::drain_browsers_before_shutdown(Duration::from_millis(800));
        } else {
            let drain_start = std::time::Instant::now();
            let drain_budget = Duration::from_millis(350);
            while cef_runtime::open_cef_browser_count() > target_remaining
                && drain_start.elapsed() < drain_budget
            {
                cef_runtime::pump_cef_message_loop();
                std::thread::sleep(Duration::from_millis(5));
            }
            for _ in 0..3 {
                cef_runtime::pump_cef_message_loop();
                std::thread::sleep(Duration::from_millis(3));
            }
        }
        drop(self);
    }

    /// Asks the UI for the active page when the window should show one but it does not exist.
    pub(super) fn request_missing_page(&mut self, now: std::time::Instant) {
        let missing = self.web_visible
            && !self.overlay_open
            && !self.was_minimized
            && self.split_layout.is_none()
            && !self.tab_browsers.contains_key(&self.active_tab_id);
        if self.missing_page.should_request(missing, now) {
            emit_ui_sync(&self.ui_browser, &UiWakeActiveTabSync { wake_active_tab: true });
        }
    }

    pub(super) fn sync_layout(&mut self) {
        if self.was_minimized {
            self.hide_all_browsers_for_minimize();
            return;
        }
        let hwnd = self.window.hwnd() as *mut core::ffi::c_void;
        let in_fs = self.is_fullscreen();
        if !in_fs {
            // Re-enforce WS_CLIPCHILDREN on tao's parent HWND (tao's WindowFlags::apply_diff
            // strips it on set_visible / set_maximized / set_fullscreen, causing WM_ERASEBKGND
            // to paint solid black directly over child Chromium HWNDs!). In fullscreen,
            // `enforce_fullscreen_enter_win32` already sets `WS_CLIPCHILDREN | WS_CLIPSIBLINGS`
            // before `ITaskbarList2::MarkFullscreenWindow`, so we avoid firing a second
            // `SWP_FRAMECHANGED` that could resurface the taskbar strip.
            ensure_win32_clip_children(hwnd);
            if self.window.is_maximized() && reconcile_maximized_work_area_win32(hwnd) {
                self.layout_cache.invalidate_ui();
                self.layout_cache.invalidate_tab(None);
            }
        }

        let mut phys = self.window.inner_size();
        if phys.width == 0 || phys.height == 0 {
            return;
        }
        if in_fs {
            if let Some((_, _, mw, mh)) = get_win32_monitor_full_rect(hwnd) {
                if (phys.width, phys.height) != (mw as u32, mh as u32) {
                    let _ = enforce_fullscreen_enter_win32(hwnd);
                    phys = self.window.inner_size();
                    if phys.width == 0 || phys.height == 0 {
                        return;
                    }
                }
            }
        }
        let w = phys.width;
        let h = phys.height;
        let scale = sanitize_scale_factor(self.window.scale_factor());
        let top_logical = APPLE_BAR_LOGICAL_HEIGHT + (self.top_bar_extra_logical_px as f64);
        let bar_h = ((top_logical * scale).round() as u32).min(h);
        let left_w = ((self.left_sidebar_logical_px as f64 * scale).round() as u32)
            .min(w.saturating_sub(200));
        let right_w = ((self.right_sidebar_logical_px as f64 * scale).round() as u32)
            .min(w.saturating_sub(left_w.saturating_add(200)));
        let bottom_h = ((self.bottom_bar_logical_px as f64 * scale).round() as u32)
            .min(h.saturating_sub(bar_h.saturating_add(100)));
        let content_x = left_w.min(i32::MAX as u32) as i32;
        let content_y = bar_h.min(i32::MAX as u32) as i32;
        let content_w = w.saturating_sub(left_w.saturating_add(right_w)).max(1);
        let content_h = h.saturating_sub(bar_h.saturating_add(bottom_h)).max(1);
        // Multi-pane Split View support via `singularity_core::SplitLayoutTree`
        let split_rects: Option<Vec<TabPaneRect>> =
            if !self.overlay_open && !in_fs {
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
                })
            } else {
                None
            };
        let split_has_any_browser = split_rects
            .as_ref()
            .is_some_and(|rects| rects.iter().any(|(tid, _)| self.tab_browsers.contains_key(tid)));
        let split_has_empty_pane = split_rects
            .as_ref()
            .is_some_and(|rects| rects.iter().any(|(tid, _)| !self.tab_browsers.contains_key(tid)));
        let show_active_web = !self.overlay_open
            && ((self.web_visible && self.tab_browsers.contains_key(&self.active_tab_id))
                || split_has_any_browser);

        self.layout_cache
            .tab_visible
            .retain(|tid, _| self.tab_browsers.contains_key(tid));
        self.layout_cache
            .tab_bounds
            .retain(|tid, _| self.tab_browsers.contains_key(tid));
        self.recent_hot_tabs
            .retain(|tid| self.tab_browsers.contains_key(tid));
        self.recent_hot_tab_timestamps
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
            // Pass 1: reveal & raise active fullscreen tab FIRST (zero transition gap)
            if let Some(active_b) = self.tab_browsers.get(&self.active_tab_id) {
                let was_vis = self
                    .layout_cache
                    .tab_visible
                    .get(&self.active_tab_id)
                    .copied()
                    .unwrap_or(false);
                apply_tab(
                    &mut self.layout_cache,
                    self.active_tab_id,
                    active_b,
                    true,
                    Some((0, 0, w, h)),
                );
                if !was_vis || self.layout_cache.top_tab_id != Some(self.active_tab_id) {
                    if set_child_hwnd_zorder(active_b.hwnd(), true) {
                        self.layout_cache.top_tab_id = Some(self.active_tab_id);
                    } else {
                        self.layout_cache.top_tab_id = None;
                    }
                }
            }
            // Pass 2: hide inactive tabs & chrome AFTER active tab covers the viewport
            for (&tid, b) in &self.tab_browsers {
                if tid != self.active_tab_id {
                    apply_tab(&mut self.layout_cache, tid, b, false, None);
                }
            }
            apply_ui(&mut self.layout_cache, &self.ui_browser, false, None);
            self.layout_cache.ui_full_bg = None;
        } else if show_active_web {
            // Keep UI shell covering full chrome frame when sidebars/status bar are open OR
            // when a Split View pane has no tab_browser yet (showing the right-side HTML picker
            // cleanly behind the left web pane instead of black background!).
            let ui_full_bg = left_w > 0 || right_w > 0 || bottom_h > 0 || split_has_empty_pane;
            let ui_full_bg_changed = self.layout_cache.ui_full_bg != Some(ui_full_bg);
            let ui_rect = if ui_full_bg {
                (0, 0, w, h)
            } else {
                (0, 0, w, bar_h.max(1))
            };
            apply_ui(&mut self.layout_cache, &self.ui_browser, true, Some(ui_rect));
            if ui_full_bg && ui_full_bg_changed {
                let _ = set_child_hwnd_zorder(self.ui_browser.hwnd(), false);
            }
            self.layout_cache.ui_full_bg = Some(ui_full_bg);

            if let Some(ref rects) = split_rects {
                self.layout_cache.top_tab_id = None;
                // Pass 1: reveal all split-view panes FIRST
                for &(tid, rect) in rects {
                    if let Some(b) = self.tab_browsers.get(&tid) {
                        apply_tab(&mut self.layout_cache, tid, b, true, Some(rect));
                        if ui_full_bg {
                            let _ = set_child_hwnd_zorder(b.hwnd(), true);
                        }
                    }
                }
                // Pass 2: hide all non-split tabs AFTER panes are visible
                for (&tid, b) in &self.tab_browsers {
                    if !rects.iter().any(|&(id, _)| id == tid) {
                        apply_tab(&mut self.layout_cache, tid, b, false, None);
                    }
                }
            } else {
                let prev_top_tab_id = self.layout_cache.top_tab_id;
                let content_rect = (content_x, content_y, content_w, content_h);
                let active_is_cef = self
                    .tab_browsers
                    .get(&self.active_tab_id)
                    .is_some_and(|b| !b.is_drm());
                let active_hwnd = self
                    .tab_browsers
                    .get(&self.active_tab_id)
                    .map(|b| b.hwnd())
                    .unwrap_or(core::ptr::null_mut());
                let active_hwnd_ready = !active_hwnd.is_null();
                self.waking_frozen_tabs
                    .retain(|_, ts| ts.elapsed() < Duration::from_millis(250));
                let active_waking_frozen = self.waking_frozen_tabs.contains_key(&self.active_tab_id);
                let active_loading = self.loading_tabs.contains(&self.active_tab_id);
                let active_was_vis = self
                    .layout_cache
                    .tab_visible
                    .get(&self.active_tab_id)
                    .copied()
                    .unwrap_or(false);
                // Keep sibling hot tabs (`recent_hot_tabs`) live in VRAM behind the active tab
                // whenever the active tab has a live HWND that is already visible (even while
                // reloading) or finished loading and not waking from Stage-2 CDP freeze.
                // When switching to an unloaded/spawning tab (`!active_hwnd_ready`), a hidden
                // initial-loading tab (`!active_was_vis && active_loading`), or a tab waking from
                // Stage-2 freeze, hide inactive tabs (`SW_HIDE`) immediately so the previous tab
                // can never linger visibly on screen.
                let active_surface_ready = active_hwnd_ready
                    && !active_waking_frozen
                    && (active_was_vis || !active_loading);

                // Pass 1: position, reveal, and raise ONLY the active tab to HWND_TOP FIRST.
                // Never poison `top_tab_id` while `active_hwnd` is still null (newly spawning tab).
                if let Some(active_b) = self.tab_browsers.get(&self.active_tab_id) {
                    apply_tab(
                        &mut self.layout_cache,
                        self.active_tab_id,
                        active_b,
                        true,
                        Some(content_rect),
                    );
                    if !active_was_vis
                        || ui_full_bg_changed
                        || self.layout_cache.top_tab_id != Some(self.active_tab_id)
                    {
                        if set_child_hwnd_zorder(active_hwnd, true) {
                            self.layout_cache.top_tab_id = Some(self.active_tab_id);
                        } else {
                            self.layout_cache.top_tab_id = None;
                        }
                    }
                    if (!active_was_vis || active_waking_frozen)
                        && active_hwnd_ready
                        && !active_b.is_drm()
                    {
                        let _ = active_b.force_post_uncloak_present();
                    }
                }

                // Pass 2: keep up to `HOT_TAB_ZORDER_POOL_LIMIT` (2) most recently used CEF tabs
                // live behind the active tab (`WS_CLIPSIBLINGS`) when `active_surface_ready` is
                // true, and explicitly demote the previous top tab (`prev_top_tab_id`) to `HWND_BOTTOM`.
                // Note: pool cap is tuned via `HOT_TAB_ZORDER_POOL_LIMIT` (2) and
                // `HOT_TAB_POOL_COOLOFF_SECS` (3) to bound VRAM/commit during idle browsing.
                #[link(name = "user32")]
                extern "system" {
                    fn BeginDeferWindowPos(n_num_windows: i32) -> *mut core::ffi::c_void;
                    fn DeferWindowPos(
                        h_win_pos_info: *mut core::ffi::c_void,
                        h_wnd: *mut core::ffi::c_void,
                        h_wnd_insert_after: *mut core::ffi::c_void,
                        x: i32,
                        y: i32,
                        cx: i32,
                        cy: i32,
                        u_flags: u32,
                    ) -> *mut core::ffi::c_void;
                    fn EndDeferWindowPos(h_win_pos_info: *mut core::ffi::c_void) -> i32;
                }
                const HWND_BOTTOM_DWP: isize = 1;
                const SWP_NOSIZE_DWP: u32 = 0x0001;
                const SWP_NOMOVE_DWP: u32 = 0x0002;
                const SWP_NOZORDER_DWP: u32 = 0x0004;
                const SWP_NOACTIVATE_DWP: u32 = 0x0010;
                const SWP_SHOWWINDOW_DWP: u32 = 0x0040;
                const SWP_HIDEWINDOW_DWP: u32 = 0x0080;

                let mut pending_cef_dwp: Vec<PendingCefDeferPos> = Vec::new();
                for (&tid, b) in &self.tab_browsers {
                    if tid == self.active_tab_id {
                        continue;
                    }
                    // In Power Saver mode (or once a background tab enters zero-reload CDP freeze),
                    // hide the tab (`SW_HIDE`) so Chromium natively applies `document.hidden = true`,
                    // releases its GPU Viz surface/VRAM, applies 1Hz timer throttling, and allows
                    // `Page.setWebLifecycleState("frozen")` (0% CPU, <10ms instant resume, 0% reload).
                    let hot_within_cooloff = self
                        .recent_hot_tab_timestamps
                        .get(&tid)
                        .is_some_and(|ts| {
                            ts.elapsed() < Duration::from_secs(HOT_TAB_POOL_COOLOFF_SECS)
                        });
                    let keep_hot = !self.power_saver_mode
                        && self.window_focused
                        && !self.resizing_active
                        && !self.is_occluded
                        && active_is_cef
                        && active_surface_ready
                        && !b.is_drm()
                        && !self.frozen_tabs.contains(&tid)
                        && self.recent_hot_tabs.contains(&tid)
                        && hot_within_cooloff;
                    if b.is_drm() {
                        // DRM WebView2 returns null HWND; update directly outside DeferWindowPos.
                        apply_tab(&mut self.layout_cache, tid, b, false, None);
                        continue;
                    }
                    let child_hwnd = b.hwnd();
                    let was_vis = self
                        .layout_cache
                        .tab_visible
                        .get(&tid)
                        .copied()
                        .unwrap_or(false);
                    if keep_hot {
                        let need_bounds =
                            self.layout_cache.tab_bounds.get(&tid).copied() != Some(content_rect);
                        let need_zorder = !was_vis
                            || prev_top_tab_id == Some(tid)
                            || (ui_full_bg && ui_full_bg_changed);
                        if !child_hwnd.is_null() && (need_bounds || !was_vis || need_zorder) {
                            pending_cef_dwp.push((
                                tid,
                                child_hwnd,
                                true,
                                need_bounds.then_some(content_rect),
                                need_zorder,
                            ));
                        } else if child_hwnd.is_null() {
                            apply_tab(&mut self.layout_cache, tid, b, true, Some(content_rect));
                            if need_zorder {
                                let _ = set_child_hwnd_zorder(b.hwnd(), false);
                            }
                        }
                    } else if was_vis || !self.layout_cache.tab_visible.contains_key(&tid) {
                        if !child_hwnd.is_null() {
                            pending_cef_dwp.push((tid, child_hwnd, false, None, false));
                        } else {
                            apply_tab(&mut self.layout_cache, tid, b, false, None);
                        }
                    }
                }
                if !pending_cef_dwp.is_empty() {
                    let mut dwp = unsafe { BeginDeferWindowPos(pending_cef_dwp.len() as i32) };
                    let mut dwp_ok = !dwp.is_null();
                    if dwp_ok {
                        for &(_, hwnd, vis, rect_opt, need_zorder) in &pending_cef_dwp {
                            let mut flags = SWP_NOACTIVATE_DWP;
                            let (x, y, cw, ch) = if let Some((rx, ry, rw, rh)) = rect_opt {
                                (rx, ry, rw as i32, rh as i32)
                            } else {
                                flags |= SWP_NOMOVE_DWP | SWP_NOSIZE_DWP;
                                (0, 0, 0, 0)
                            };
                            let insert_after = if need_zorder {
                                HWND_BOTTOM_DWP as *mut core::ffi::c_void
                            } else {
                                flags |= SWP_NOZORDER_DWP;
                                core::ptr::null_mut()
                            };
                            flags |= if vis { SWP_SHOWWINDOW_DWP } else { SWP_HIDEWINDOW_DWP };
                            dwp = unsafe {
                                DeferWindowPos(dwp, hwnd, insert_after, x, y, cw, ch, flags)
                            };
                            if dwp.is_null() {
                                dwp_ok = false;
                                break;
                            }
                        }
                    }
                    if dwp_ok && unsafe { EndDeferWindowPos(dwp) != 0 } {
                        for (tid, _, vis, rect_opt, _) in pending_cef_dwp {
                            if let Some(r) = rect_opt {
                                self.layout_cache.tab_bounds.insert(tid, r);
                            }
                            self.layout_cache.tab_visible.insert(tid, vis);
                        }
                    } else {
                        for (tid, _, vis, rect_opt, need_zorder) in pending_cef_dwp {
                            if let Some(b) = self.tab_browsers.get(&tid) {
                                apply_tab(&mut self.layout_cache, tid, b, vis, rect_opt);
                                if vis && need_zorder {
                                    let _ = set_child_hwnd_zorder(b.hwnd(), false);
                                }
                            }
                        }
                    }
                }
            }
        } else {
            // Show & expand dark OLED UI browser on top BEFORE hiding content tabs (zero flash).
            let ui_was_top = self.layout_cache.top_tab_id.is_none()
                && self.layout_cache.ui_full_bg == Some(false)
                && self.layout_cache.ui_visible == Some(true)
                && self.layout_cache.ui_bounds == Some((0, 0, w, h));
            apply_ui(&mut self.layout_cache, &self.ui_browser, true, Some((0, 0, w, h)));
            if !ui_was_top {
                let _ = set_child_hwnd_zorder(self.ui_browser.hwnd(), true);
            }
            self.layout_cache.top_tab_id = None;
            self.layout_cache.ui_full_bg = Some(false);
            for (&tid, b) in &self.tab_browsers {
                apply_tab(&mut self.layout_cache, tid, b, false, None);
            }
            self.ui_browser.focus();
        }
    }

    /// Shows the main window once its first real frame is ready (see `create_browser_window`).
    pub(super) fn reveal_startup_window(&mut self) {
        if self.startup_reveal_deadline.take().is_some() {
            if self.startup_in_background {
                cef_runtime::place_behind_front_window(
                    self.window.hwnd() as *mut core::ffi::c_void
                );
            }
            set_win32_window_cloaked(self.window.hwnd() as *mut core::ffi::c_void, false);
            if self.startup_in_background {
                return;
            }
            // Windows does not activate a cloaked window, so ask again now that it is visible.
            bring_win32_window_to_front(self.window.hwnd());
            if !self.web_visible {
                self.ui_browser.focus();
            }
        }
    }

    pub(super) fn sync_maximized(&mut self, force: bool) {
        let is_max = self.window.is_maximized() || self.window.fullscreen().is_some();
        if force || self.last_maximized != Some(is_max) {
            self.last_maximized = Some(is_max);
            emit_ui_sync(&self.ui_browser, &UiMaximizedSync { maximized: is_max });
        }
    }

    pub(super) fn apply_fullscreen(&mut self, prev_fs: bool, next_fs: bool) {
        let hwnd = self.window.hwnd() as *mut core::ffi::c_void;
        if !prev_fs && next_fs {
            self.was_maximized_before_fs = self.window.is_maximized();
            if !self.was_maximized_before_fs {
                let mut rc = WinRect {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                };
                if !hwnd.is_null() && unsafe { GetWindowRect(hwnd, &mut rc) != 0 } {
                    let rw = rc.right.saturating_sub(rc.left);
                    let rh = rc.bottom.saturating_sub(rc.top);
                    self.pre_fs_normal_rect =
                        (rw > 0 && rh > 0).then_some((rc.left, rc.top, rw, rh));
                } else {
                    self.pre_fs_normal_rect = None;
                }
            } else {
                self.pre_fs_normal_rect = None;
                // Clear tao's WindowFlags::MAXIMIZED before set_fullscreen so tao 0.37.2's
                // apply_diff does not leave WS_MAXIMIZE / WS_EX_WINDOWEDGE set in fullscreen.
                self.window.set_maximized(false);
            }
            self.window.set_fullscreen(Some(Fullscreen::Borderless(None)));
            let _ = enforce_fullscreen_enter_win32(hwnd);
        } else if prev_fs && !next_fs {
            mark_win32_taskbar_fullscreen(hwnd, false);
            self.window.set_fullscreen(None);
            if self.was_maximized_before_fs {
                restore_fullscreen_exit_win32(hwnd, None);
                self.window.set_maximized(true);
            } else {
                restore_fullscreen_exit_win32(hwnd, self.pre_fs_normal_rect.take());
            }
            ensure_win32_clip_children(hwnd);
        }
        self.layout_cache.invalidate_ui();
        self.layout_cache.invalidate_tab(None);
        self.sync_layout();
        self.sync_maximized(false);
        emit_ui_sync(&self.ui_browser, &UiFullscreenSync { fullscreen: next_fs });
    }

    pub(super) fn capture_geometry(
        &self,
        server_cfg: &ServerConfig,
        shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
    ) {
        if self.window.fullscreen().is_some() || self.was_minimized {
            return;
        }
        let hwnd_ptr = self.window.hwnd() as *mut core::ffi::c_void;
        if !hwnd_ptr.is_null() && unsafe { IsIconic(hwnd_ptr) != 0 } {
            return;
        }
        let phys = self.window.inner_size();
        if phys.width == 0 || phys.height == 0 {
            return;
        }
        let is_max = self.window.is_maximized();
        let pos = self
            .window
            .outer_position()
            .ok()
            .filter(|p| p.x > -30_000 && p.y > -30_000);
        let snapshot = (
            is_max,
            pos.map(|p| (p.x, p.y)),
            phys.width.max(480),
            phys.height.max(360),
        );
        if self.last_captured_geometry.get() == Some(snapshot) {
            return;
        }
        self.last_captured_geometry.set(Some(snapshot));

        let apply_geom = |g: &mut WindowGeometry| {
            g.maximized = is_max;
            if !is_max {
                if let Some((px, py)) = snapshot.1 {
                    g.pos_x = Some(px);
                    g.pos_y = Some(py);
                }
                g.width = Some(snapshot.2);
                g.height = Some(snapshot.3);
            }
        };
        if let Ok(mut map) = server_cfg.window_sessions.lock() {
            if let Some(sess) = map.get_mut(&self.session_id) {
                apply_geom(&mut sess.geometry);
            }
        }
        if let Ok(mut shell) = shared_shell.lock() {
            if shell.roaming.window_id() == self.session_id {
                apply_geom(&mut shell.roaming.window_geometry);
            }
        }
    }
}

#[derive(Serialize)]
pub(super) struct UiMaximizedSync {
    pub(super) maximized: bool,
}

#[derive(Serialize)]
pub(super) struct UiFullscreenSync {
    pub(super) fullscreen: bool,
}

#[derive(Serialize)]
pub(super) struct UiZoomPctSync {
    pub(super) tab_id: u64,
    pub(super) zoom_pct: i32,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) zoom_silent: bool,
}

#[derive(Serialize)]
pub(super) struct UiFindResultPayload {
    pub(super) count: i32,
    pub(super) active_match_ordinal: i32,
    pub(super) final_update: bool,
}

#[derive(Serialize)]
pub(super) struct UiFindResultSync {
    pub(super) tab_id: u64,
    pub(super) find_result: UiFindResultPayload,
}

#[derive(Serialize)]
pub(super) struct UiTabNavStateSync {
    pub(super) tab_id: u64,
    pub(super) can_go_back: bool,
    pub(super) can_go_forward: bool,
    pub(super) is_loading: bool,
}

#[derive(Serialize)]
pub(super) struct UiNavBlockedSync<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) tab_id: Option<u64>,
    pub(super) nav_blocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) url: Option<&'a str>,
    pub(super) reason: &'a str,
}

#[derive(Serialize)]
pub(super) struct UiDrmEngineSync<'a> {
    pub(super) tab_id: u64,
    pub(super) drm_engine: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) drm_service: Option<Option<&'a str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) drm_fallback: Option<bool>,
}

#[derive(Serialize)]
pub(super) struct UiNavToHomeSync {
    pub(super) tab_id: u64,
    pub(super) nav_to_home: bool,
    pub(super) drm_engine: bool,
    pub(super) drm_service: Option<&'static str>,
    pub(super) can_go_back: bool,
    pub(super) can_go_forward: bool,
    pub(super) ram_active_count: usize,
}

#[derive(Serialize)]
pub(super) struct UiNavRestoreWebSync<'a> {
    pub(super) tab_id: u64,
    pub(super) url: &'a str,
    pub(super) nav_restore_web: bool,
    pub(super) ram_active_count: usize,
}

#[derive(Serialize)]
pub(super) struct UiPrivateModeSync {
    pub(super) private_browsing: bool,
    pub(super) ram_active_count: usize,
}

#[derive(Serialize)]
pub(super) struct UiTabUrlSync<'a> {
    pub(super) tab_id: u64,
    pub(super) url: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) drm_service: Option<&'a str>,
}

#[derive(Serialize)]
pub(super) struct UiTabTitleSync<'a> {
    pub(super) tab_id: u64,
    pub(super) title: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) url: Option<&'a str>,
}

#[derive(Serialize)]
pub(super) struct UiFaviconSync<'a> {
    pub(super) tab_id: u64,
    pub(super) favicon_url: &'a str,
}

#[derive(Serialize)]
pub(super) struct UiSecurityInfoSync<'a> {
    pub(super) tab_id: u64,
    pub(super) security_info: &'a SiteSecurityInfo,
}

#[derive(Serialize)]
pub(super) struct UiStatusMessageSync<'a> {
    pub(super) tab_id: u64,
    pub(super) status_message: &'a str,
}

#[derive(Serialize)]
pub(super) struct UiLoadingProgressSync {
    pub(super) tab_id: u64,
    pub(super) loading_progress: f64,
}

#[derive(Serialize)]
pub(super) struct UiMediaStateSync {
    pub(super) tab_id: u64,
    pub(super) media_time_sec: u64,
    pub(super) scroll_y: u32,
}

#[derive(Serialize)]
pub(super) struct UiAudioMutedSync {
    pub(super) tab_id: u64,
    pub(super) audio_muted: bool,
}

#[derive(Serialize)]
pub(super) struct UiAudioPlayingSync {
    pub(super) tab_id: u64,
    pub(super) audible: bool,
}

#[derive(Serialize)]
pub(super) struct UiShortcutSync<'a> {
    pub(super) shortcut: &'a str,
    pub(super) shortcut_index: u64,
}

#[derive(Serialize)]
pub(super) struct UiRamCountSync {
    pub(super) ram_active_count: usize,
}

/// Asks the UI to activate its current tab again, which creates the page if there is none.
#[derive(Serialize)]
pub(super) struct UiWakeActiveTabSync {
    pub(super) wake_active_tab: bool,
}

/// Notices a window that should show a web page but has none for its active tab.
///
/// The UI wakes unloaded tabs with a small delay when tabs change quickly. If that request is lost
/// (closing many tabs in a row), nothing else ever creates the page and the window stays black.
#[derive(Default)]
pub(super) struct MissingPageWatch {
    since: Option<std::time::Instant>,
    requests: u32,
}

impl MissingPageWatch {
    /// Returns `true` when the page should be requested now. Requests are spaced further apart each
    /// time, so a page that cannot be created is not retried in a tight loop.
    pub(super) fn should_request(&mut self, missing: bool, now: std::time::Instant) -> bool {
        if !missing {
            *self = Self::default();
            return false;
        }
        let since = *self.since.get_or_insert(now);
        let wait_ms = 300u64 << self.requests.min(5);
        if now.saturating_duration_since(since) < std::time::Duration::from_millis(wait_ms) {
            return false;
        }
        self.since = Some(now);
        self.requests += 1;
        true
    }
}

/// Time the UI has to answer before it is reloaded.
pub(super) const UI_STARTUP_WATCHDOG: Duration = Duration::from_secs(4);

pub(super) fn arm_ui_startup_watchdog(proxy: &EventLoopProxy<WinEvent>, win_id: WindowId) {
    let proxy = proxy.clone();
    let _ = std::thread::Builder::new()
        .name("singularity-ui-watchdog".into())
        .stack_size(128 * 1024)
        .spawn(move || {
            std::thread::sleep(UI_STARTUP_WATCHDOG);
            let _ = proxy.send_event(WinEvent::UiStartupWatchdog(win_id));
        });
}

#[derive(Serialize)]
pub(super) struct UiTabActiveCountSync {
    pub(super) tab_id: u64,
    pub(super) unloaded: bool,
    pub(super) ram_active_count: usize,
}

/// Serializes `payload` directly into a single pre-sized JS invocation buffer (zero intermediate
/// `serde_json::Value` tree or extra `format!` String allocation).
pub(super) fn emit_ui_sync<T: serde::Serialize + ?Sized>(ui_b: &CefBrowserHandle, payload: &T) {
    const PREFIX: &[u8] = b"window.__singularitySyncWeb && window.__singularitySyncWeb(";
    const SUFFIX: &[u8] = b");";
    let mut buf = Vec::with_capacity(PREFIX.len() + 96 + SUFFIX.len());
    buf.extend_from_slice(PREFIX);
    if serde_json::to_writer(&mut buf, payload).is_ok() {
        buf.extend_from_slice(SUFFIX);
        if let Ok(script) = String::from_utf8(buf) {
            ui_b.evaluate_script(&script);
        }
    }
}

pub(super) fn read_live_http_url(b: &TabBrowser) -> Option<String> {
    let u = b.url()?;
    if u.starts_with("https://") || u.starts_with("http://") {
        Some(u)
    } else {
        None
    }
}


// Extension popup Escape dismissal, web keyboard shortcuts, and mouse back/forward buttons
// are handled natively in the trusted browser process (`SingularityKeyboardHandler` +
// `MouseButton::Other` / `VK_XBUTTON1`/`VK_XBUTTON2`), so no dead JS bridge script is injected
// into untrusted web frames or extension popups on `on_context_created`.

pub(super) const TOGGLE_ACTIVE_MEDIA_SCRIPT: &str = r##"(function(){
  try {
const ae = document.activeElement;
const tag = ae && ae.tagName ? ae.tagName.toUpperCase() : "";
if (ae && (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || ae.isContentEditable || (ae.closest && ae.closest("input,textarea,select,[contenteditable='true'],[contenteditable=''],[role='textbox']")))) return;
if (typeof window.__singularityUnlockStartPaused === "function") {
  try { window.__singularityUnlockStartPaused(); } catch (_) {}
}
const player = document.getElementById("movie_player") || document.querySelector(".html5-video-player");
const video = (player && player.querySelector("video")) || document.querySelector("video") || document.querySelector("audio");
if (!video || !isFinite(video.duration) || video.duration <= 0) return;
if (player) { try { player.focus({ preventScroll: true }); } catch (_) {} }
if (video.paused) {
  if (player && typeof player.playVideo === "function") {
    try { player.playVideo(); } catch (_) {}
  } else {
    try { const p = video.play(); if (p && p.catch) p.catch(function(){}); } catch (_) {}
  }
} else {
  if (player && typeof player.pauseVideo === "function") {
    try { player.pauseVideo(); } catch (_) {}
  } else {
    try { video.pause(); } catch (_) {}
  }
}
  } catch (_) {}
})();"##;

pub(super) fn build_media_control_script(action: &str, value: Option<f64>) -> Option<String> {
    use std::borrow::Cow;
    let body: Cow<'static, str> = match action {
        "toggle" => Cow::Borrowed(r#"
if (typeof window.__singularityUnlockStartPaused === "function") { try { window.__singularityUnlockStartPaused(); } catch (_) {} }
if (media.paused) {
  if (player && typeof player.playVideo === "function") { try { player.playVideo(); } catch (_) {} }
  else { try { const p = media.play(); if (p && p.catch) p.catch(function(){}); } catch (_) {} }
} else {
  if (player && typeof player.pauseVideo === "function") { try { player.pauseVideo(); } catch (_) {} }
  else { try { media.pause(); } catch (_) {} }
}
"#),
        "play" => Cow::Borrowed(r#"
if (typeof window.__singularityUnlockStartPaused === "function") { try { window.__singularityUnlockStartPaused(); } catch (_) {} }
if (player && typeof player.playVideo === "function") { try { player.playVideo(); } catch (_) {} }
else { try { const p = media.play(); if (p && p.catch) p.catch(function(){}); } catch (_) {} }
"#),
        "pause" => Cow::Borrowed(r#"
if (player && typeof player.pauseVideo === "function") { try { player.pauseVideo(); } catch (_) {} }
else { try { media.pause(); } catch (_) {} }
"#),
        "replay" => Cow::Borrowed(r#"
if (typeof window.__singularityUnlockStartPaused === "function") { try { window.__singularityUnlockStartPaused(); } catch (_) {} }
if (player && typeof player.seekTo === "function") {
  try { player.seekTo(0, true); } catch (_) {}
  if (typeof player.playVideo === "function") { try { player.playVideo(); } catch (_) {} }
} else {
  try { media.currentTime = 0; const p = media.play(); if (p && p.catch) p.catch(function(){}); } catch (_) {}
}
"#),
        "seek_rel" => {
            let delta = value.unwrap_or(0.0);
            let clamped = if delta.is_finite() { delta.clamp(-600.0, 600.0) } else { 0.0 };
            Cow::Owned(format!(
                r#"
const delta = {clamped};
if (player && typeof player.getCurrentTime === "function" && typeof player.seekTo === "function") {{
  try {{
    const cur = Number(player.getCurrentTime()) || 0;
    const dur = (typeof player.getDuration === "function" ? Number(player.getDuration()) : media.duration) || 0;
    const next = Math.max(0, dur > 0 && isFinite(dur) ? Math.min(dur, cur + delta) : cur + delta);
    player.seekTo(next, true);
  }} catch (_) {{}}
}} else {{
  try {{
    const cur = Number(media.currentTime) || 0;
    const dur = Number(media.duration) || 0;
    media.currentTime = Math.max(0, dur > 0 && isFinite(dur) ? Math.min(dur, cur + delta) : cur + delta);
  }} catch (_) {{}}
}}
"#
            ))
        }
        "volume" => {
            let vol = value.unwrap_or(1.0);
            let clamped = if vol.is_finite() { vol.clamp(0.0, 1.0) } else { 1.0 };
            let pct = (clamped * 100.0).round() as i32;
            Cow::Owned(format!(
                r#"
const vol = {clamped};
try {{ media.volume = vol; media.muted = (vol <= 0); }} catch (_) {{}}
if (player && typeof player.setVolume === "function") {{
  try {{
    player.setVolume({pct});
    if (vol <= 0 && typeof player.mute === "function") player.mute();
    else if (vol > 0 && typeof player.unMute === "function") player.unMute();
  }} catch (_) {{}}
}}
"#
            ))
        }
        _ => return None,
    };

    Some(format!(
        r##"(function(){{
  try {{
    const player = document.getElementById("movie_player") || document.querySelector(".html5-video-player");
    const list = Array.from(document.querySelectorAll("video, audio"));
    const media = (player && player.querySelector("video"))
      || list.find(function(m){{ return m && !m.paused && isFinite(m.duration) && m.duration > 0; }})
      || list.find(function(m){{ return m && isFinite(m.duration) && m.duration > 0; }})
      || list[0];
    if (!media) return;
    {body}
  }} catch (_) {{}}
}})();"##
    ))
}

pub(super) fn build_resume_init_script_exact(
    target_url: &str,
    resume_time_ms: Option<u64>,
    resume_scroll_y: Option<u32>,
    start_paused: bool,
    strip_injected_t: bool,
    disk_snapshot: Option<&crate::tab_snapshot::TabDiskSnapshot>,
) -> Option<String> {
    let target_ms = resume_time_ms.unwrap_or(0).min(864_000_000);
    let snap_scroll_x = disk_snapshot.map(|s| s.scroll_x).unwrap_or(0).min(10_000_000);
    let target_scroll = resume_scroll_y
        .filter(|&sy| sy >= 40)
        .or_else(|| disk_snapshot.map(|s| s.scroll_y))
        .unwrap_or(0)
        .min(10_000_000);
    let saved_forms = disk_snapshot
        .map(|s| s.form_fields.as_slice())
        .unwrap_or(&[]);
    if !start_paused
        && target_ms < 500
        && target_scroll < 40
        && snap_scroll_x < 40
        && saved_forms.is_empty()
    {
        return None;
    }
    let target_sec_js = format!("{:.3}", (target_ms as f64) / 1000.0);
    let expected_norm = normalize_url_without_media_time(target_url);
    let expected_json = serde_json::to_string(&expected_norm).ok()?;
    let saved_forms_json = serde_json::to_string(saved_forms).unwrap_or_else(|_| "[]".to_string());
    let nonce_key = format!("__singularity_resumed_{}", random_hex::<8>());
    let nonce_json = serde_json::to_string(&nonce_key).ok()?;
    let start_paused_js = if start_paused { "true" } else { "false" };
    let strip_injected_t_js = if strip_injected_t { "true" } else { "false" };
    Some(format!(
        r##"(function(){{
  if (window.top !== window) return;
  const expectedNorm = {expected_json};
  const nonceKey = {nonce_json};
  const targetSec = {target_sec_js};
  const targetScrollX = {snap_scroll_x};
  const targetScroll = {target_scroll};
  const savedForms = {saved_forms_json};
  const startPaused = {start_paused_js};
  const stripInjectedT = {strip_injected_t_js};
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

  const needSeek = targetSec >= 0.5;
  let mediaSettled = !needSeek;
  let firstSeekAt = 0;
  let scrollDone = targetScroll < 40 && targetScrollX < 40;
  let userScrolled = false;
  let formsDone = !Array.isArray(savedForms) || savedForms.length === 0;
  const restoredFormIndices = new Set();
  let userPlayIntent = !startPaused;
  let userSeekInteracted = false;
  let urlCleaned = !stripInjectedT;
  const nativePlay = (typeof HTMLMediaElement !== "undefined" && HTMLMediaElement.prototype && typeof HTMLMediaElement.prototype.play === "function")
    ? HTMLMediaElement.prototype.play
    : null;
  let patchedPlay = null;
  let attempts = 0;

  // Stealth visual + audio mask: hides only the <video> frame & mutes momentarily while
  // repositioning from 0:00 (or stale YouTube server history) to targetSec so the user
  // never sees a frame jump or hears an audio blip.
  const MASK_STYLE_ID = "__sg-resume-mask-style";
  const maskedAudioMap = new WeakMap();
  const maskedMediaSet = new Set();
  let maskActive = false;

  function installStealthMask() {{
    if (!needSeek || maskActive || userSeekInteracted) return;
    maskActive = true;
    globalThis.__sgResumeSeeking = true;
    try {{
      if (!document.getElementById(MASK_STYLE_ID)) {{
        const st = document.createElement("style");
        st.id = MASK_STYLE_ID;
        st.textContent = "video.html5-main-video,#movie_player video,video[data-sg-resume-mask='1']{{opacity:0 !important;transition:none !important;}}";
        (document.head || document.documentElement).appendChild(st);
      }}
    }} catch (_) {{}}
  }}

  function muteForSeek(m) {{
    if (!m || !maskActive || maskedAudioMap.has(m)) return;
    try {{
      maskedAudioMap.set(m, !!m.muted);
      maskedMediaSet.add(m);
      if (m.tagName === "VIDEO") m.setAttribute("data-sg-resume-mask", "1");
      if (!m.muted) m.muted = true;
    }} catch (_) {{}}
  }}

  function releaseStealthMask() {{
    if (!maskActive) return;
    maskActive = false;
    try {{
      const st = document.getElementById(MASK_STYLE_ID);
      if (st) st.remove();
    }} catch (_) {{}}
    for (const m of Array.from(maskedMediaSet)) {{
      try {{
        if (m.tagName === "VIDEO") m.removeAttribute("data-sg-resume-mask");
        if (maskedAudioMap.has(m)) {{
          const origMuted = maskedAudioMap.get(m);
          maskedAudioMap.delete(m);
          if (m.muted !== origMuted) m.muted = origMuted;
        }}
      }} catch (_) {{}}
    }}
    maskedMediaSet.clear();
  }}

  function cleanInjectedUrlTimestamp() {{
    if (urlCleaned || !matchesTargetPage()) return;
    urlCleaned = true;
    try {{
      const u = new URL(location.href);
      if (u.searchParams.has("t")) {{
        u.searchParams.delete("t");
        if (window.history && typeof window.history.replaceState === "function") {{
          window.history.replaceState(window.history.state, "", u.toString());
        }}
      }}
    }} catch (_) {{}}
  }}

  function finishMediaResume() {{
    mediaSettled = true;
    globalThis.__sgResumeSeeking = false;
    releaseStealthMask();
    cleanInjectedUrlTimestamp();
  }}

  if (needSeek) {{
    installStealthMask();
    setTimeout(releaseStealthMask, 2400);
  }}

  function restoreOrigPlay() {{
    if (nativePlay && patchedPlay && typeof HTMLMediaElement !== "undefined" && HTMLMediaElement.prototype) {{
      try {{
        if (HTMLMediaElement.prototype.play === patchedPlay) {{
          HTMLMediaElement.prototype.play = nativePlay;
        }}
      }} catch (_) {{}}
    }}
  }}

  function isAdShowing() {{
    return !!document.querySelector(".html5-video-player.ad-showing, .html5-video-player.ad-interrupting");
  }}

  function getYtPlayer() {{
    return document.getElementById("movie_player") || document.querySelector(".html5-video-player");
  }}

  function seekElementAndYt(m) {{
    const yp = getYtPlayer();
    if (yp && typeof yp.seekTo === "function") {{
      try {{ yp.seekTo(targetSec, true); }} catch (_) {{}}
    }}
    try {{
      if (Math.abs(m.currentTime - targetSec) > 0.5) {{
        m.currentTime = targetSec;
      }}
    }} catch (_) {{}}
  }}

  function tryApplyMedia() {{
    if (mediaSettled) return;
    if (!matchesTargetPage() || userSeekInteracted) {{ finishMediaResume(); return; }}
    if (isAdShowing()) {{ releaseStealthMask(); return; }}
    const yp = getYtPlayer();
    if (yp) {{
      try {{
        const vd = typeof yp.getVideoData === "function" ? yp.getVideoData() : null;
        if (vd && vd.isLive) {{ finishMediaResume(); return; }}
      }} catch (_) {{}}
    }}
    const mainYtVid = yp && typeof yp.querySelector === "function" ? yp.querySelector("video.html5-main-video, video") : null;
    const candidates = mainYtVid ? [mainYtVid] : Array.from(document.querySelectorAll("video, audio"));
    for (let i = 0; i < candidates.length; i++) {{
      const m = candidates[i];
      if (!m || !isFinite(m.duration) || m.duration < 3) continue;
      if (targetSec >= m.duration - 1) {{
        finishMediaResume();
        return;
      }}
      const diff = Math.abs(m.currentTime - targetSec);
      if (diff > 0.85) {{
        muteForSeek(m);
        seekElementAndYt(m);
        if (!firstSeekAt) firstSeekAt = Date.now();
        return;
      }}
      // Positioned accurately at targetSec!
      if (m.readyState >= 2) {{
        releaseStealthMask();
      }}
      if (!firstSeekAt) firstSeekAt = Date.now();
      // Keep anti-snapback guard alive briefly (2.2s) so YouTube's async watch-history init
      // cannot snap the video back to 0:00 or a stale server timestamp.
      if (Date.now() - firstSeekAt >= 2200) {{
        finishMediaResume();
      }}
      return;
    }}
  }}

  function setNativeControlValue(el, val) {{
    try {{
      const proto = el.tagName === "TEXTAREA"
        ? (typeof HTMLTextAreaElement !== "undefined" ? HTMLTextAreaElement.prototype : null)
        : (el.tagName === "SELECT"
          ? (typeof HTMLSelectElement !== "undefined" ? HTMLSelectElement.prototype : null)
          : (typeof HTMLInputElement !== "undefined" ? HTMLInputElement.prototype : null));
      const desc = proto ? Object.getOwnPropertyDescriptor(proto, "value") : null;
      if (desc && typeof desc.set === "function") {{
        desc.set.call(el, val);
      }} else {{
        el.value = val;
      }}
      el.dispatchEvent(new Event("input", {{ bubbles: true }}));
      el.dispatchEvent(new Event("change", {{ bubbles: true }}));
    }} catch (_) {{}}
  }}

  function tryApplySavedForms() {{
    if (formsDone) return;
    if (!matchesTargetPage()) {{ formsDone = true; return; }}
    if (!document.body) return;
    let remaining = 0;
    for (let i = 0; i < savedForms.length; i++) {{
      if (restoredFormIndices.has(i)) continue;
      const spec = savedForms[i];
      if (!spec || typeof spec !== "object") {{ restoredFormIndices.add(i); continue; }}
      let el = null;
      if (spec.id) {{
        el = document.getElementById(spec.id);
      }}
      if (!el && spec.name) {{
        const list = document.getElementsByName(spec.name);
        for (let j = 0; j < list.length; j++) {{
          const cand = list[j];
          if (cand && String(cand.tagName || "").toLowerCase() === spec.tag) {{
            if (spec.field_type === "radio" && String(cand.value || "") !== String(spec.value || "")) continue;
            el = cand;
            break;
          }}
        }}
      }}
      if (!el) {{
        remaining++;
        continue;
      }}
      const t = String(el.type || "").toLowerCase();
      if (t === "password" || t === "hidden" || t === "file" || el.disabled || el.readOnly) {{
        restoredFormIndices.add(i);
        continue;
      }}
      if (spec.tag === "input" && (t === "checkbox" || t === "radio") && typeof spec.checked === "boolean") {{
        if (el.checked !== spec.checked) {{
          el.checked = spec.checked;
          try {{ el.dispatchEvent(new Event("change", {{ bubbles: true }})); }} catch (_) {{}}
        }}
      }} else if (typeof spec.value === "string" && spec.value.length > 0) {{
        const cur = String(el.value || "");
        let defVal = typeof el.defaultValue === "string" ? el.defaultValue : "";
        if (spec.tag === "select" && el.options) {{
          const opts = Array.from(el.options);
          const defOpt = opts.find((o) => o && o.defaultSelected) || opts[0];
          defVal = defOpt ? String(defOpt.value || "") : "";
        }}
        if (cur === "" || cur === defVal) {{
          setNativeControlValue(el, spec.value);
        }}
      }}
      restoredFormIndices.add(i);
    }}
    if (remaining === 0) formsDone = true;
  }}

  function tryApplyScroll() {{
    if (scrollDone || userScrolled) return;
    if (!matchesTargetPage()) {{ scrollDone = true; return; }}
    const docEl = document.documentElement;
    const canY = targetScroll < 40 || (docEl && docEl.scrollHeight > targetScroll + 80);
    const canX = targetScrollX < 40 || (docEl && docEl.scrollWidth > targetScrollX + 40);
    if (window.scrollY < 40 && window.scrollX < 40 && canY && canX) {{
      window.scrollTo(targetScrollX, targetScroll);
      scrollDone = true;
    }}
  }}

  if (!scrollDone) {{
    const cancelScrollRestore = () => {{ userScrolled = true; scrollDone = true; }};
    window.addEventListener("wheel", cancelScrollRestore, {{ once: true, passive: true }});
    window.addEventListener("touchmove", cancelScrollRestore, {{ once: true, passive: true }});
  }}

  function pauseAllMediaAndYt() {{
    if (userPlayIntent) return;
    if (!matchesTargetPage()) {{ unlockStartPaused(); return; }}
    const yp = getYtPlayer();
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

  function onUserSeekCancel(e) {{
    if (!e || e.isTrusted === false) return;
    const k = String(e.key || "").toLowerCase();
    if (e.type === "keydown" && !(k === "arrowleft" || k === "arrowright" || k === "j" || k === "l" || k === "home" || k === "end" || (k >= "0" && k <= "9"))) {{
      return;
    }}
    if (e.type === "pointerdown" || e.type === "mousedown" || e.type === "touchstart") {{
      const tgt = e.target;
      if (!tgt || !tgt.closest || !tgt.closest(".ytp-progress-bar-container,.ytp-progress-bar,video,input[type='range'],[role='slider']")) {{
        return;
      }}
    }}
    userSeekInteracted = true;
    finishMediaResume();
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
    if (!mediaSettled) tryApplyMedia();
  }}

  if (startPaused) {{
    window.__singularityStartPausedLock = true;
    window.__singularityUnlockStartPaused = unlockStartPaused;
    if (nativePlay) {{
      patchedPlay = function() {{
        if (!userPlayIntent && matchesTargetPage()) {{
          try {{ this.pause(); }} catch (_) {{}}
          setTimeout(pauseAllMediaAndYt, 0);
          return Promise.reject(new DOMException("Singularity restored tab starts paused until user plays", "NotAllowedError"));
        }}
        return nativePlay.apply(this, arguments);
      }};
      HTMLMediaElement.prototype.play = patchedPlay;
    }}
    document.addEventListener("play", onMediaPlayEvent, true);
    document.addEventListener("playing", onMediaPlayEvent, true);
    window.addEventListener("keydown", onUserKeyUnlock, true);
    window.addEventListener("pointerdown", onUserPointerUnlock, true);
    window.addEventListener("mousedown", onUserPointerUnlock, true);
    window.addEventListener("touchstart", onUserPointerUnlock, true);
    window.addEventListener("click", onUserPointerUnlock, true);
  }}

  if (needSeek) {{
    window.addEventListener("keydown", onUserSeekCancel, true);
    window.addEventListener("pointerdown", onUserSeekCancel, true);
    window.addEventListener("touchstart", onUserSeekCancel, true);
    window.addEventListener("yt-navigate-start", finishMediaResume, true);
    window.addEventListener("popstate", finishMediaResume, true);
  }}

  document.addEventListener("DOMContentLoaded", function() {{ tryApplySavedForms(); tryApplyScroll(); }}, {{ once: true }});
  document.addEventListener("loadedmetadata", function() {{ tryApplyMedia(); if (startPaused && !userPlayIntent) pauseAllMediaAndYt(); }}, true);
  document.addEventListener("loadeddata", function() {{ tryApplyMedia(); if (startPaused && !userPlayIntent) pauseAllMediaAndYt(); }}, true);
  document.addEventListener("canplay", function() {{ tryApplyMedia(); if (startPaused && !userPlayIntent) pauseAllMediaAndYt(); }}, true);
  document.addEventListener("seeked", function(e) {{
    const m = e && e.target;
    if (m && (m.tagName === "VIDEO" || m.tagName === "AUDIO") && Math.abs(m.currentTime - targetSec) <= 1.2) {{
      releaseStealthMask();
    }}
  }}, true);
  document.addEventListener("playing", tryApplyMedia, true);
  window.addEventListener("load", function() {{
    tryApplyMedia();
    tryApplySavedForms();
    if (startPaused && !userPlayIntent) pauseAllMediaAndYt();
    setTimeout(tryApplyScroll, 350);
  }}, {{ once: true }});
  const retryDelays = [120, 250, 500, 1000, 1000, 1000, 1000, 1000];
  let resumeTimer = null;
  function scheduleNextResumeTick() {{
    if (attempts >= retryDelays.length) {{
      finishMediaResume();
      return;
    }}
    const delay = retryDelays[attempts];
    resumeTimer = setTimeout(function() {{
      resumeTimer = null;
      attempts++;
      tryApplyMedia();
      tryApplySavedForms();
      tryApplyScroll();
      if (startPaused && !userPlayIntent) pauseAllMediaAndYt();
      if (mediaSettled && scrollDone && formsDone) {{
        finishMediaResume();
        return;
      }}
      scheduleNextResumeTick();
    }}, delay);
  }}
  scheduleNextResumeTick();
}})();"##
    ))
}


pub(super) struct SmokeTracker {
    pub(super) opts: CefSmokeTestOptions,
    pub(super) started_at: std::time::Instant,
    pub(super) context_initialized: bool,
    pub(super) browser_created: bool,
    pub(super) ui_http_status: Option<i32>,
    pub(super) ui_ready: bool,
    pub(super) probe_ok: bool,
    pub(super) probe_summary: String,
    pub(super) codecs_summary: String,
    pub(super) pixel_fail_reasons: Vec<String>,
    pub(super) close_requested_count: usize,
    pub(super) smoke_tab_created: bool,
    pub(super) smoke_tab_closed: bool,
    pub(super) fatal_error: Option<String>,
    pub(super) finished: bool,
}
impl SmokeTracker {
    pub(super) fn new(opts: CefSmokeTestOptions) -> Self {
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
    pub(super) fn log(&self, msg: &str) {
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


#[allow(clippy::too_many_arguments)]
pub(super) fn create_browser_window(
    elwt: &EventLoopWindowTarget<WinEvent>,
    bind_port: u16,
    server_cfg: &ServerConfig,
    shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
    proxy: &EventLoopProxy<WinEvent>,
    download_resolver: &CefDownloadResolver,
    ui_shell_ctx: Option<cef::RequestContext>,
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

    let effective_pos = override_pos.or(match (saved_geom.pos_x, saved_geom.pos_y) {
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
            px.clamp(-32000, 32000),
            py.clamp(-32000, 32000),
        ));
    }
    let window = win_builder
        .build(elwt)
        .map_err(|e| format!("Window creation error: {}", e))?;
    let win_id = window.id();
    enable_win32_immersive_dark_window(window.hwnd() as *mut core::ffi::c_void);

    if let Some(mon) = window.current_monitor().or_else(|| window.primary_monitor()) {
        let mpos = mon.position();
        let msize = mon.size();
        if !saved_geom.maximized && override_pos.is_none() && msize.width > 0 && msize.height > 0 {
            let cur_inner = window.inner_size();
            let clamped_w = cur_inner.width.min(msize.width).max(480.min(msize.width));
            let clamped_h = cur_inner.height.min(msize.height).max(360.min(msize.height));
            if clamped_w != cur_inner.width || clamped_h != cur_inner.height {
                window.set_inner_size(Size::Physical(TaoPhysicalSize::new(clamped_w, clamped_h)));
            }
        }
        if let Some((px, py)) = effective_pos {
            let wsize = window.outer_size();
            let mon_w = msize.width.min(i32::MAX as u32) as i32;
            let mon_h = msize.height.min(i32::MAX as u32) as i32;
            let win_w = wsize.width.min(i32::MAX as u32) as i32;
            let max_x = mpos
                .x
                .saturating_add(mon_w)
                .saturating_sub(360)
                .max(mpos.x);
            let max_y = mpos
                .y
                .saturating_add(mon_h)
                .saturating_sub(200)
                .max(mpos.y);
            let min_x = mpos.x.saturating_sub(win_w / 3).min(max_x);
            let cx = px.clamp(min_x, max_x);
            let cy = py.clamp(mpos.y, max_y);
            window.set_outer_position(TaoPhysicalPosition::new(cx, cy));
        }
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
        ui_shell_ctx,
        ui_sink,
        Arc::clone(shared_shell),
        Arc::clone(download_resolver),
    )?;

    // Stay DWM-cloaked until the UI has painted (`StartupPainted`) or the deadline passes: showing
    // the empty window flashed black, then gray, then the UI on every launch.
    set_win32_window_cloaked(window.hwnd() as *mut core::ffi::c_void, true);
    cef_runtime::mark_main_window(window.hwnd() as *mut core::ffi::c_void);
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

    // Reloads the UI if it never answers.
    arm_ui_startup_watchdog(proxy, win_id);

    let mut st = BrowserWindowState {
        session_id,
        window_key: NEXT_BROWSER_WINDOW_KEY.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        window,
        ui_browser,
        tab_browsers: HashMap::new(),
        spare_browser: None,
        tab_drm_pinned: HashSet::new(),
        tab_drm_opted_out: HashSet::new(),
        loading_tabs: HashSet::new(),
        tab_is_loading: HashMap::new(),
        tab_audio_muted: HashMap::new(),
        tab_last_urls: HashMap::new(),
        tab_last_titles: HashMap::new(),
        tab_last_title_urls: HashMap::new(),
        tab_security_info: HashMap::new(),
        tab_last_zoom_hosts: HashMap::new(),
        blocked_ads_by_tab: HashMap::new(),
        tab_nav_history: HashMap::new(),
        tab_media_times: HashMap::new(),
        tab_media_times_ms: HashMap::new(),
        tab_scroll_ys: HashMap::new(),
        tab_bg_intents: HashMap::new(),
        last_favicon_at: HashMap::new(),
        tab_crash_recoveries: HashMap::new(),
        tab_cookie_mismatch_repaired_at: HashMap::new(),
        layout_cache: WebViewLayoutCache::default(),
        last_captured_geometry: Cell::new(None),
        active_tab_id: 1,
        web_visible: false,
        overlay_open: false,
        html_fullscreen: false,
        user_f11_fullscreen: false,
        was_maximized_before_fs: false,
        pre_fs_normal_rect: None,
        last_maximized: None,
        ui_ready_received: false,
        startup_reveal_deadline: Some(std::time::Instant::now() + STARTUP_REVEAL_TIMEOUT),
        startup_in_background: false,
        ui_recovery_attempts: 0,
        ui_watchdog_reloads: 0,
        was_minimized: false,
        ext_popup: None,
        floating_popover: None,
        toast_overlay: None,
        last_ext_popup_closed: None,
        ext_popup_size_cache: HashMap::new(),
        last_floating_popover_closed: None,
        last_nav_at: None,
        top_bar_extra_logical_px: 0,
        left_sidebar_logical_px: 0,
        right_sidebar_logical_px: 0,
        bottom_bar_logical_px: 0,
        split_layout: None,
        recent_hot_tabs: VecDeque::with_capacity(HOT_TAB_ZORDER_POOL_LIMIT),
        recent_hot_tab_timestamps: HashMap::with_capacity(HOT_TAB_ZORDER_POOL_LIMIT),
        window_focused: true,
        frozen_tabs: HashSet::new(),
        waking_frozen_tabs: HashMap::new(),
        missing_page: MissingPageWatch::default(),
        power_saver_mode: shared_shell
            .lock()
            .map(|s| s.roaming.profile.power_saver_mode)
            .unwrap_or(false),
        is_private: shared_shell
            .lock()
            .map(|s| s.private_browsing_active)
            .unwrap_or(false),
        pending_page_html_saves: HashMap::new(),
        pending_external_protocol: None,
        last_external_protocol_launch: None,
        last_status_message: String::new(),
        last_loading_progress_emitted: None,
        last_adblock_sync_at: None,
        last_ext_title_sync_at: None,
        resizing_active: false,
        last_resized_at: None,
        is_occluded: false,
        geometry_dirty_at: None,
        tab_last_active_at: HashMap::new(),
        stage15_tabs: HashSet::new(),
    };
    st.capture_geometry(server_cfg, shared_shell);
    st.sync_layout();
    cef_runtime::pump_cef_message_loop();
    Ok((win_id, st))
}

#[cfg(test)]
mod missing_page_tests {
    use super::MissingPageWatch;
    use std::time::{Duration, Instant};

    #[test]
    fn missing_page_is_requested_after_a_grace_period_then_less_and_less_often() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut watch = MissingPageWatch::default();
        assert!(!watch.should_request(true, at(0)));
        assert!(!watch.should_request(true, at(299)));
        assert!(watch.should_request(true, at(300)));
        assert!(!watch.should_request(true, at(800)), "retries must back off");
        assert!(watch.should_request(true, at(900)));
        // The page showed up: the next loss starts from scratch.
        assert!(!watch.should_request(false, at(1000)));
        assert!(!watch.should_request(true, at(1100)));
        assert!(watch.should_request(true, at(1400)));
    }
}
