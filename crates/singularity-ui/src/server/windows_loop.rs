use super::win32_native::*;
use super::windows_state::*;
use super::windows_tabs::*;
use super::*;
use tao::platform::windows::WindowExtWindows;

fn sanitize_url_for_crash_or_log(url: &str, is_private: bool) -> String {
    if is_private {
        return "<private-tab>".to_string();
    }
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return "<none>".to_string();
    }
    let without_query_or_frag = trimmed.split(['?', '#']).next().unwrap_or("");
    let stripped = if let Some((scheme, rest)) = without_query_or_frag.split_once("://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if let Some((_, host_port)) = authority.rsplit_once('@') {
            format!("{scheme}://{host_port}{path}")
        } else {
            without_query_or_frag.to_string()
        }
    } else {
        without_query_or_frag.to_string()
    };
    crate::crash_guard::anonymize_crash_text(&stripped)
}

const LOADING_CEF_PUMP_MS: u64 = 8;
const POWER_SAVER_LOADING_CEF_PUMP_MS: u64 = 16;
const ACTIVE_CEF_PUMP_MS: u64 = 16;
const POPUP_CEF_PUMP_MS: u64 = 50;
// Web-page mouse/scroll/keyboard input goes directly to child CEF HWNDs without updating
// `last_activity_at`, so keep visible foreground fallback responsive (50 ms = 20 Hz, <0.1% CPU)
// while keeping deep 1000–2000 ms sleep when minimized.
const IDLE_CEF_PUMP_MS: u64 = 250;
const POWER_SAVER_IDLE_CEF_PUMP_MS: u64 = 400;
const MINIMIZED_CEF_PUMP_MS: u64 = 1000;
const POWER_SAVER_MINIMIZED_CEF_PUMP_MS: u64 = 2000;
const ACTIVITY_BURST_WINDOW: Duration = Duration::from_millis(1000);
const POWER_SAVER_ACTIVITY_BURST_WINDOW: Duration = Duration::from_millis(350);

#[allow(clippy::too_many_arguments)]
fn compute_cef_pump_ceiling_ms(
    all_minimized: bool,
    has_loading_tab: bool,
    has_auto_popup: bool,
    has_active_toast: bool,
    has_active_tab_capture: bool,
    power_saver_mode: bool,
    last_activity_elapsed: Duration,
    smoke_active: bool,
) -> u64 {
    let burst_window = if power_saver_mode {
        POWER_SAVER_ACTIVITY_BURST_WINDOW
    } else {
        ACTIVITY_BURST_WINDOW
    };
    if smoke_active {
        ACTIVE_CEF_PUMP_MS
    } else if has_active_tab_capture {
        if has_loading_tab && !all_minimized && !power_saver_mode {
            LOADING_CEF_PUMP_MS
        } else {
            ACTIVE_CEF_PUMP_MS
        }
    } else if all_minimized {
        if power_saver_mode {
            POWER_SAVER_MINIMIZED_CEF_PUMP_MS
        } else {
            MINIMIZED_CEF_PUMP_MS
        }
    } else if has_loading_tab {
        if power_saver_mode {
            POWER_SAVER_LOADING_CEF_PUMP_MS
        } else {
            LOADING_CEF_PUMP_MS
        }
    } else if has_active_toast {
        ACTIVE_CEF_PUMP_MS
    } else if has_auto_popup {
        POPUP_CEF_PUMP_MS
    } else if last_activity_elapsed < burst_window {
        ACTIVE_CEF_PUMP_MS
    } else if power_saver_mode {
        POWER_SAVER_IDLE_CEF_PUMP_MS
    } else {
        IDLE_CEF_PUMP_MS
    }
}

fn extension_info_to_cws_management_json(
    ext: &extensions::ChromeExtensionInfo,
) -> serde_json::Value {
    serde_json::json!({
        "id": ext.id,
        "name": ext.name,
        "shortName": ext.name,
        "description": ext.description,
        "version": ext.version,
        "enabled": ext.enabled,
        "mayDisable": true,
        "type": "extension",
        "installType": "normal",
        "permissions": ext.permissions,
        "hostPermissions": ext.host_permissions,
    })
}

fn send_cws_reply_to_tab(st: &BrowserWindowState, tab_id: u64, payload: &serde_json::Value) {
    if let Some(TabBrowser::Cef(browser)) = st.tab_browsers.get(&tab_id) {
        if let Ok(raw) = serde_json::to_string(payload) {
            browser.send_cws_reply(&raw);
        }
    }
}

fn collect_extension_tabs_snapshot(
    st: &BrowserWindowState,
    audible_tabs: &HashSet<(tao::window::WindowId, u64)>,
    wid: tao::window::WindowId,
    bind_port: u16,
) -> (bool, Vec<cef_runtime::ExtensionTabSnapshot>) {
    let is_safe_ext_url = |u: &str| -> bool {
        let trimmed = u.trim();
        is_nonempty_http_url_prefix(trimmed)
            && !cef_runtime::is_blocked_local_ipc_url(trimmed, bind_port)
    };
    let mut tab_ids: Vec<u64> = st
        .tab_browsers
        .keys()
        .copied()
        .chain(st.tab_last_urls.keys().copied())
        .filter(|&tid| tid != 0 && tid != FLOATING_POPOVER_TAB_ID)
        .collect();
    tab_ids.sort_unstable();
    tab_ids.dedup();

    let mut snapshots = Vec::with_capacity(tab_ids.len());
    let mut active_audible = false;
    let active_web_live =
        st.web_visible || (!st.overlay_open && st.tab_browsers.contains_key(&st.active_tab_id));

    for tid in tab_ids {
        let is_active = active_web_live && tid == st.active_tab_id;
        // Prefer cached `tab_last_urls` for background tabs to avoid N CEF FFI calls on the UI thread;
        // query live URL only for the active tab or when no cached URL exists yet.
        let url = if is_active {
            st.tab_browsers
                .get(&tid)
                .and_then(read_live_http_url)
                .filter(|u| is_safe_ext_url(u))
                .or_else(|| {
                    st.tab_last_urls
                        .get(&tid)
                        .filter(|u| is_safe_ext_url(u))
                        .cloned()
                })
                .unwrap_or_default()
        } else {
            st.tab_last_urls
                .get(&tid)
                .filter(|u| is_safe_ext_url(u))
                .cloned()
                .or_else(|| {
                    st.tab_browsers
                        .get(&tid)
                        .and_then(read_live_http_url)
                        .filter(|u| is_safe_ext_url(u))
                })
                .unwrap_or_default()
        };
        if url.is_empty() {
            continue;
        }
        let title = st.tab_last_titles.get(&tid).cloned().unwrap_or_default();
        let is_muted = st.tab_audio_muted.get(&tid).copied().unwrap_or(false);
        let is_audible = audible_tabs.contains(&(wid, tid)) && !is_muted;
        if tid == st.active_tab_id {
            active_audible = is_audible;
        }
        snapshots.push(cef_runtime::ExtensionTabSnapshot {
            tab_id: tid,
            url,
            title,
            active: is_active,
            audible: is_audible,
            pinned: false,
        });
    }
    (active_audible, snapshots)
}

fn sync_extension_workers_for_window(
    st: &BrowserWindowState,
    audible_tabs: &HashSet<(tao::window::WindowId, u64)>,
    wid: tao::window::WindowId,
    bind_port: u16,
    urgent: bool,
) {
    let (active_audible, all_tabs) = collect_extension_tabs_snapshot(st, audible_tabs, wid, bind_port);
    let active_web_live =
        st.web_visible || (!st.overlay_open && st.tab_browsers.contains_key(&st.active_tab_id));
    let (eff_url, eff_title) = if active_web_live {
        let u = st
            .tab_browsers
            .get(&st.active_tab_id)
            .and_then(read_live_http_url)
            .filter(|u| {
                is_nonempty_http_url_prefix(u.trim())
                    && !cef_runtime::is_blocked_local_ipc_url(u.trim(), bind_port)
            })
            .or_else(|| {
                st.tab_last_urls
                    .get(&st.active_tab_id)
                    .filter(|u| {
                        is_nonempty_http_url_prefix(u.trim())
                            && !cef_runtime::is_blocked_local_ipc_url(u.trim(), bind_port)
                    })
                    .cloned()
            })
            .unwrap_or_default();
        let t = st
            .tab_last_titles
            .get(&st.active_tab_id)
            .cloned()
            .unwrap_or_default();
        (u, t)
    } else {
        (String::new(), String::new())
    };
    cef_runtime::sync_extension_workers_tabs_cef(
        st.active_tab_id,
        &eff_url,
        &eff_title,
        active_audible,
        all_tabs,
        urgent,
    );
}

static NEXT_EXTERNAL_PROTOCOL_PROMPT_ID: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

fn handle_external_protocol_request(
    st: &mut BrowserWindowState,
    tab_id: u64,
    url: String,
    scheme: String,
    origin: String,
    root_dir: &Path,
) -> bool {
    let Some(app_name) = lookup_windows_external_protocol_app(&scheme) else {
        return false;
    };
    let now = std::time::Instant::now();
    if let Some((ref prev_url, prev_at)) = st.last_external_protocol_launch {
        if prev_url == &url && now.saturating_duration_since(prev_at) < Duration::from_millis(1500)
        {
            return true;
        }
    }
    if !origin.is_empty() && is_external_protocol_allowed_for_origin(root_dir, &origin, &scheme) {
        st.last_external_protocol_launch = Some((url.clone(), now));
        let _ = launch_external_protocol_url_win32(&url);
        return true;
    }
    if let Some(ref existing) = st.pending_external_protocol {
        if existing.url == url
            && existing.origin == origin
            && now.saturating_duration_since(existing.created_at) < Duration::from_millis(1500)
        {
            return true;
        }
    }
    let prompt_id = NEXT_EXTERNAL_PROTOCOL_PROMPT_ID.fetch_add(1, Ordering::Relaxed);
    st.pending_external_protocol = Some(PendingExternalProtocolPrompt {
        prompt_id,
        url,
        scheme: scheme.clone(),
        origin: origin.clone(),
        created_at: now,
    });
    emit_ui_sync(
        &st.ui_browser,
        &serde_json::json!({
            "external_protocol_prompt": {
                "tab_id": tab_id,
                "prompt_id": prompt_id,
                "origin": origin,
                "scheme": scheme,
                "app_name": app_name,
            }
        }),
    );
    true
}

fn extract_safe_download_ext(filename_or_path: &str) -> Option<String> {
    if !singularity_core::is_safe_auto_open_filename(filename_or_path) {
        return None;
    }
    let ext = singularity_core::extract_clean_file_extension(filename_or_path)?;
    if singularity_core::is_safe_auto_open_extension(&ext) {
        Some(ext)
    } else {
        None
    }
}

fn collect_download_fs_context(shell: &SingularityBrowserShell) -> (Vec<String>, Vec<String>) {
    let mut dirs = Vec::with_capacity(3);
    dirs.push(resolve_downloads_dir().to_string_lossy().into_owned());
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
    (dirs, tracked)
}

fn validate_picked_download_dir(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed.bytes().any(|b| b <= 0x1f || b == 0x7f)
        || trimmed.starts_with("\\\\")
        || trimmed.starts_with("//")
        || trimmed.split(['/', '\\']).any(|seg| seg == "..")
    {
        return None;
    }
    let candidate = Path::new(trimmed);
    if !candidate.is_absolute() {
        return None;
    }
    for comp in candidate.components() {
        match comp {
            std::path::Component::ParentDir => return None,
            std::path::Component::Prefix(pref) => {
                if !matches!(pref.kind(), std::path::Prefix::Disk(_)) {
                    return None;
                }
            }
            std::path::Component::Normal(seg) if seg.to_string_lossy().contains(':') => {
                return None;
            }
            _ => {}
        }
    }
    for anc in candidate.ancestors() {
        if anc.as_os_str().is_empty() || anc.parent().is_none() {
            break;
        }
        let meta = std::fs::symlink_metadata(anc).ok()?;
        if !meta.is_dir() || crate::api_v3::is_unsafe_symlink_or_reparse(anc, &meta) {
            return None;
        }
    }
    let canon = std::fs::canonicalize(candidate).ok()?;
    let canon_str = canon.to_string_lossy();
    if canon_str.len() >= 8 && canon_str.as_bytes()[..8].eq_ignore_ascii_case(br"\\?\UNC\") {
        return None;
    }
    let clean = canon_str.strip_prefix("\\\\?\\").unwrap_or(&canon_str);
    (!clean.is_empty()).then(|| clean.to_string())
}

fn build_single_tab_handoff_session(scrubbed: String) -> (String, WindowTabSession) {
    let title = scrubbed
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .filter(|h| !h.is_empty())
        .unwrap_or(scrubbed.as_str())
        .to_string();
    let sid = crate::roaming_store::RoamingSingularityStore::new_window_session_id();
    let sess = WindowTabSession {
        saved_tabs: vec![SavedTabEntry {
            title,
            url: scrubbed,
            media_time_sec: None,
            scroll_y: None,
            group_id: None,
            favicon_url: None,
            pinned: false,
        }],
        saved_tab_groups: Vec::new(),
        active_tab_index: 0,
        geometry: WindowGeometry::default(),
        is_detached_handoff: true,
        is_secondary_live_window: true,
        restored_windows_count: 0,
    };
    (sid, sess)
}

#[allow(clippy::too_many_arguments)]
fn launch_save_file_picker(
    wid: tao::window::WindowId,
    windows: &HashMap<tao::window::WindowId, BrowserWindowState>,
    proxy: &tao::event_loop::EventLoopProxy<WinEvent>,
    busy: &'static std::sync::atomic::AtomicBool,
    kind: SaveDialogKind,
    ext: &'static str,
    filter_label: &'static str,
    filter_pattern: &'static str,
    thread_name: &'static str,
) {
    if busy
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let active_info = windows.get(&wid).and_then(|st| {
        let tid = st.active_tab_id;
        if !st.tab_browsers.contains_key(&tid) {
            return None;
        }
        let raw_title = st
            .tab_last_titles
            .get(&tid)
            .map(String::as_str)
            .filter(|t| !t.trim().is_empty())
            .or_else(|| {
                st.tab_last_urls
                    .get(&tid)
                    .and_then(|u| u.split("://").nth(1))
                    .and_then(|r| r.split('/').next())
                    .filter(|h| !h.is_empty())
            })
            .unwrap_or("page");
        Some((tid, sanitize_suggested_filename(raw_title, ext)))
    });
    let Some((tab_id, suggested)) = active_info else {
        busy.store(false, Ordering::Release);
        return;
    };
    let pick_proxy = proxy.clone();
    if std::thread::Builder::new()
        .name(thread_name.into())
        .spawn(move || {
            let picked = pick_save_file_dialog(&suggested, filter_label, filter_pattern, ext);
            busy.store(false, Ordering::Release);
            if let Some(path) = picked {
                let _ = pick_proxy.send_event(WinEvent::SaveFilePicked {
                    win_id: wid,
                    kind,
                    tab_id,
                    path,
                });
            }
        })
        .is_err()
    {
        busy.store(false, Ordering::Release);
    }
}

/// Synchronously snapshots CEF auth cookies into `roaming.tokens` (thread-safe across UI & HTTP
/// updater threads via `run_cookie_hygiene_cef(..., false, true, ...)` + `Condvar`).
fn snapshot_auth_cookies_from_cef_sync(
    shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
    timeout: Duration,
) -> usize {
    let pair = Arc::new((Mutex::new((false, 0usize)), Condvar::new()));
    let cb_pair = Arc::clone(&pair);
    cef_runtime::run_cookie_hygiene_cef(
        shared_shell,
        false,
        true,
        Some(Arc::new(move |_tr, _ad, _mal, synced| {
            let (lock, cvar) = &*cb_pair;
            if let Ok(mut guard) = lock.lock() {
                *guard = (true, synced);
                cvar.notify_all();
            }
        })),
    );
    let (lock, cvar) = &*pair;
    let Ok(mut guard) = lock.lock() else {
        return 0;
    };
    let start = Instant::now();
    while !guard.0 {
        let Some(rem) = timeout.checked_sub(start.elapsed()) else {
            break;
        };
        let Ok((next_guard, _)) = cvar.wait_timeout(guard, rem) else {
            return 0;
        };
        guard = next_guard;
    }
    guard.1
}

fn tick_window_toasts(
    windows: &mut HashMap<tao::window::WindowId, BrowserWindowState>,
    shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
) {
    let mut clicked_actions: Vec<(tao::window::WindowId, String, String)> = Vec::new();
    for (&wid, st) in windows.iter_mut() {
        if let Some(ref mut toast) = st.toast_overlay {
            if toast.is_active() {
                let _ = toast.tick(st.window.hwnd());
            }
            if let Some((kind, arg)) = toast.take_clicked_action() {
                clicked_actions.push((wid, kind, arg));
            }
        }
    }
    for (wid, kind, arg) in clicked_actions {
        match kind.as_str() {
            "open_download" => {
                let (dirs, tracked) = {
                    let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                    collect_download_fs_context(&shell)
                };
                if open_download_file(&arg, &dirs, &tracked).is_err() {
                    let _ = reveal_download_in_explorer_with_allowed(&arg, &dirs, &tracked);
                }
            }
            "reveal_download" => {
                let (dirs, tracked) = {
                    let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                    collect_download_fs_context(&shell)
                };
                let _ = reveal_download_in_explorer_with_allowed(&arg, &dirs, &tracked);
            }
            "open_downloads_page" => {
                if let Some(st) = windows.get(&wid) {
                    emit_ui_sync(
                        &st.ui_browser,
                        &serde_json::json!({ "open_downloads_page": true }),
                    );
                }
            }
            _ => {
                if let Some(st) = windows.get(&wid) {
                    emit_ui_sync(
                        &st.ui_browser,
                        &serde_json::json!({
                            "toast_action": { "kind": kind, "arg": arg }
                        }),
                    );
                }
            }
        }
    }
}

/// Applies in-memory media timestamps, scroll offsets, and real titles to `saved_tabs` in O(M + N) time.
fn apply_live_media_and_scroll_to_saved_tabs(
    st: &BrowserWindowState,
    saved_tabs: &mut [SavedTabEntry],
) {
    if saved_tabs.is_empty()
        || (st.tab_media_times.is_empty()
            && st.tab_media_times_ms.is_empty()
            && st.tab_scroll_ys.is_empty()
            && st.tab_last_titles.is_empty())
    {
        return;
    }
    let mut progress_by_url: HashMap<String, (u64, u32)> = HashMap::new();
    let mut title_by_url: HashMap<String, String> = HashMap::new();
    for (&tid, u) in &st.tab_last_urls {
        let canon = canonical_tab_metadata_key(u);
        let t = st
            .tab_media_times_ms
            .get(&tid)
            .copied()
            .map(|ms| ms / 1000)
            .or_else(|| st.tab_media_times.get(&tid).copied())
            .unwrap_or(0);
        let sy = st.tab_scroll_ys.get(&tid).copied().unwrap_or(0);
        if t >= 1 || sy > 0 {
            progress_by_url.insert(canon.clone(), (t, sy));
        }
        if let Some(title) = st.tab_last_titles.get(&tid) {
            let matches_title_url = st
                .tab_last_title_urls
                .get(&tid)
                .map(|tu| tu == &canon)
                .unwrap_or(true);
            if matches_title_url && !is_placeholder_tab_title(u, title) {
                title_by_url.insert(canon, title.clone());
            }
        }
    }
    if progress_by_url.is_empty() && title_by_url.is_empty() {
        return;
    }
    for entry in saved_tabs {
        let canon_u = canonical_tab_metadata_key(&entry.url);
        if let Some(&(t, sy)) = progress_by_url.get(&canon_u) {
            if t >= 1 {
                entry.media_time_sec = Some(t);
            }
            if sy > 0 {
                entry.scroll_y = Some(sy);
            }
        }
        if entry.title.trim().is_empty() || is_placeholder_tab_title(&entry.url, &entry.title) {
            if let Some(real_title) = title_by_url.get(&canon_u) {
                entry.title = real_title.clone();
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn poll_xbutton_navigation(
    windows: &mut HashMap<tao::window::WindowId, BrowserWindowState>,
    prev_xbtn1_down: &mut bool,
    prev_xbtn2_down: &mut bool,
    bind_port: u16,
    enable_widevine_drm: bool,
    root_dir: &Path,
    incognito_ctx: &mut Option<cef::RequestContext>,
    drm_web_context: &mut Option<crate::drm_webview::DrmWebContext>,
    proxy: &tao::event_loop::EventLoopProxy<WinEvent>,
    shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
    download_resolver: &CefDownloadResolver,
) -> bool {
    // Edge-triggered mouse side-button (XBUTTON1 = Back, XBUTTON2 = Forward) fallback when
    // Singularity is foreground so mouse shortcuts also work over PDFs, loading pages, and
    // sandboxed cross-origin iframes (invoked strictly on OS input wakeups, never idle ticks).
    const VK_XBUTTON1: i32 = 0x05;
    const VK_XBUTTON2: i32 = 0x06;
    let x1_down = unsafe { ((GetAsyncKeyState(VK_XBUTTON1) as u16) & 0x8000) != 0 };
    let x2_down = unsafe { ((GetAsyncKeyState(VK_XBUTTON2) as u16) & 0x8000) != 0 };
    let x1_edge = x1_down && !*prev_xbtn1_down;
    let x2_edge = x2_down && !*prev_xbtn2_down;
    *prev_xbtn1_down = x1_down;
    *prev_xbtn2_down = x2_down;
    if !(x1_edge || x2_edge) {
        return false;
    }
    let fg = get_win32_foreground_hwnd();
    if fg.is_null() {
        return false;
    }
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
                        root_dir,
                        incognito_ctx,
                        drm_web_context,
                        proxy,
                        shared_shell,
                        download_resolver,
                    );
                } else if x2_edge {
                    perform_tab_go_forward(
                        target_wid,
                        st,
                        bind_port,
                        is_private,
                        enable_widevine_drm,
                        root_dir,
                        incognito_ctx,
                        drm_web_context,
                        proxy,
                        shared_shell,
                        download_resolver,
                    );
                }
                return true;
            }
        }
    }
    false
}

fn flush_dirty_stores(
    shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
    history_dirty: &mut bool,
    bookmarks_dirty: &mut bool,
) {
    if *history_dirty || *bookmarks_dirty {
        let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
        if *history_dirty {
            let _ = shell.roaming.save_profile();
            let _ = shell.save_history_store();
            *history_dirty = false;
        }
        if *bookmarks_dirty {
            let _ = shell.save_bookmarks_store();
            *bookmarks_dirty = false;
        }
    }
}

fn escape_html_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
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

fn percent_encode_utf8(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len().saturating_mul(2));
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn build_dark_oled_error_data_url(
    title: &str,
    heading: &str,
    detail: &str,
    target_url: &str,
    action_label: &str,
) -> String {
    let safe_title = escape_html_text(title);
    let safe_heading = escape_html_text(heading);
    let safe_detail = escape_html_text(detail);
    let safe_url = escape_html_text(target_url);
    let safe_action = escape_html_text(action_label);
    let reload_js = if is_nonempty_http_url_prefix(target_url) {
        let json_url = serde_json::to_string(target_url).unwrap_or_else(|_| "\"\"".to_string());
        format!("location.replace({})", escape_html_text(&json_url))
    } else {
        "history.back()".to_string()
    };
    let html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{safe_title}</title>\
<style>html,body{{margin:0;height:100%;background:#07070b;color:#f3f4f8;font-family:system-ui,-apple-system,Segoe UI,sans-serif;display:flex;align-items:center;justify-content:center}}\
.card{{max-width:520px;width:90%;background:#111218;border:1px solid #202330;border-radius:14px;padding:28px 30px;box-sizing:border-box}}\
h1{{margin:0 0 10px;font-size:20px;font-weight:600;letter-spacing:-0.01em}}\
p{{margin:0 0 8px;color:#9aa0b4;font-size:13px;line-height:1.5;word-break:break-word}}\
.u{{font-family:ui-monospace,Consolas,monospace;font-size:12px;color:#737a91;margin-top:6px}}\
button{{margin-top:18px;background:#2f6fed;color:#fff;border:0;border-radius:8px;padding:9px 18px;font-size:13px;font-weight:600;cursor:pointer}}\
button:hover{{background:#3c7cff}}</style></head>\
<body><main class=\"card\"><h1>{safe_heading}</h1><p>{safe_detail}</p>\
<p class=\"u\">{safe_url}</p><button type=\"button\" onclick=\"{reload_js}\">{safe_action}</button></main></body></html>"
    );
    format!("data:text/html;charset=utf-8,{}", percent_encode_utf8(&html))
}

#[allow(clippy::too_many_arguments)]
fn spawn_floating_popover_state(
    elwt: &tao::event_loop::EventLoopWindowTarget<WinEvent>,
    wid: tao::window::WindowId,
    st: &BrowserWindowState,
    bind_port: u16,
    cfg_clone: &ServerConfig,
    proxy: &tao::event_loop::EventLoopProxy<WinEvent>,
    ui_shell_ctx: &Option<cef::RequestContext>,
    shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
    download_resolver: &CefDownloadResolver,
    spec: FloatingPopoverOpenSpec,
    non2xx_respawn_attempted: bool,
    paint_timeout_respawn_attempted: bool,
) -> Option<FloatingPopoverState> {
    use tao::platform::windows::WindowBuilderExtWindows;
    let (px, py) = spec.pos;
    let (phys_w, phys_h) = (spec.size.0.max(1), spec.size.1.max(1));
    let pop_win = tao::window::WindowBuilder::new()
        .with_title("Singularity Popover")
        .with_owner_window(st.window.hwnd())
        .with_decorations(false)
        // MUST be false for non-resizable WS_POPUP windows:
        // tao's undecorated_shadow(true) insets WM_NCCALCSIZE by
        // 7px left/right/bottom + 1px top assuming WS_THICKFRAME,
        // which Windows paints as a bright white/Aero Basic border
        // once WS_CAPTION/WS_THICKFRAME are absent. DWM rounded
        // corners (DWMWCP_ROUND) provide native Win11 shadow cleanly.
        .with_undecorated_shadow(false)
        .with_skip_taskbar(true)
        .with_resizable(false)
        .with_maximizable(false)
        .with_minimizable(false)
        .with_visible(false)
        .with_background_color((14, 15, 20, 255))
        .with_inner_size(tao::dpi::Size::Physical(tao::dpi::PhysicalSize::new(
            phys_w, phys_h,
        )))
        .with_position(tao::dpi::PhysicalPosition::new(px, py))
        .build(elwt)
        .ok()?;
    configure_floating_popover_win32(pop_win.hwnd() as *mut core::ffi::c_void);
    let pphys = pop_win.inner_size();
    let fresh_nonce = cfg_clone.mint_bootstrap_nonce();
    let pop_url = format!(
        "http://127.0.0.1:{}/popover?boot={}&win={}&popover=1",
        bind_port, fresh_nonce, st.session_id
    );
    let pop_proxy = proxy.clone();
    let pop_sink: CefEventSink = Arc::new(move |evt| {
        let _ = pop_proxy.send_event(WinEvent::CefCallback(wid, evt));
    });
    match cef_runtime::spawn_cef_child_browser(
        pop_win.hwnd(),
        0,
        0,
        pphys.width.max(1),
        pphys.height.max(1),
        &pop_url,
        true,
        false,
        FLOATING_POPOVER_TAB_ID,
        bind_port,
        None,
        None,
        ui_shell_ctx.clone(),
        pop_sink,
        Arc::clone(shared_shell),
        Arc::clone(download_resolver),
    ) {
        Ok(pop_b) => {
            let pid = pop_win.id();
            Some(FloatingPopoverState {
                window_id: pid,
                visible: false,
                ready: false,
                auto_dismiss: spec.auto_dismiss,
                current_kind: spec.kind.clone(),
                opened_at: std::time::Instant::now(),
                reveal_seq: 0,
                pending_uncloak_deadline: None,
                expected_size: (phys_w, phys_h),
                expected_pos: (px, py),
                resize_correction_attempts: 0,
                consecutive_paint_timeouts: 0,
                non2xx_respawn_attempted,
                paint_timeout_respawn_attempted,
                pending_open: Some((spec.kind.clone(), spec.payload.clone())),
                last_open_spec: Some(spec),
                browser: pop_b,
                window: pop_win,
            })
        }
        Err(_) => {
            drop(pop_win);
            None
        }
    }
}

fn unfreeze_tab_if_frozen(
    wid: tao::window::WindowId,
    st: &mut BrowserWindowState,
    tab_id: u64,
    fallback_url: Option<&str>,
    bind_port: u16,
    proxy: &tao::event_loop::EventLoopProxy<WinEvent>,
) -> bool {
    if !st.frozen_tabs.remove(&tab_id) {
        return false;
    }
    if let Some(b) = st.tab_browsers.get(&tab_id) {
        if !b.is_drm() {
            let wake_url = read_live_http_url(b)
                .or_else(|| st.tab_last_urls.get(&tab_id).cloned())
                .or_else(|| fallback_url.map(str::to_string))
                .unwrap_or_default();
            let wk = st.window_key;
            let done_proxy = proxy.clone();
            cef_runtime::unfreeze_tab_via_cdp(wk, tab_id, wake_url, bind_port, move |ok| {
                let _ = done_proxy.send_event(WinEvent::TabUnfreezeResult { wid, tab_id, ok });
            });
        }
    }
    emit_ui_sync(
        &st.ui_browser,
        &serde_json::json!({ "tab_id": tab_id, "frozen": false }),
    );
    true
}

fn collect_visible_tab_urls<K>(windows: &HashMap<K, BrowserWindowState>) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    let mut push_tab_url = |st: &BrowserWindowState, tid: u64| {
        let u = st
            .tab_browsers
            .get(&tid)
            .and_then(read_live_http_url)
            .or_else(|| st.tab_last_urls.get(&tid).cloned());
        if let Some(u) = u {
            if !u.trim().is_empty() && !urls.iter().any(|existing| existing == &u) {
                urls.push(u);
            }
        }
    };
    for st in windows.values() {
        if st.web_visible && st.active_tab_id != 0 {
            push_tab_url(st, st.active_tab_id);
        }
        if let Some(ref tree) = st.split_layout {
            for tid in tree.leaf_tab_ids() {
                push_tab_url(st, tid);
            }
        }
    }
    urls
}

fn reload_active_tab_checked(
    wid: tao::window::WindowId,
    st: &mut BrowserWindowState,
    shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
    bind_port: u16,
    bypass_cache: bool,
    proxy: &tao::event_loop::EventLoopProxy<WinEvent>,
) {
    let active_tid = st.active_tab_id;
    if let Some(b) = st.tab_browsers.get(&active_tid) {
        if !b.is_drm() {
            let _ = b.set_web_lifecycle_state_direct(true);
        }
    }
    let woke = unfreeze_tab_if_frozen(wid, st, active_tid, None, bind_port, proxy);
    if bypass_cache {
        // A forced reload also re-applies the page's position and visibility.
        st.layout_cache.invalidate_tab(Some(active_tid));
    }
    if woke || bypass_cache {
        st.sync_layout();
    }
    let Some(b) = st.tab_browsers.get(&active_tid) else {
        // Nothing to reload: the tab was unloaded or lost its page. Have the UI open it again.
        emit_ui_sync(&st.ui_browser, &UiWakeActiveTabSync { wake_active_tab: true });
        return;
    };
    let cur_url =
        read_live_http_url(b).or_else(|| st.tab_last_urls.get(&active_tid).cloned());
    let policy_err = match cur_url {
        Some(ref u) => check_navigation_policy(u, shared_shell).err(),
        None => check_killswitch_global_block(shared_shell),
    };
    if let Some(reason) = policy_err {
        emit_ui_sync(
            &st.ui_browser,
            &UiNavBlockedSync {
                tab_id: Some(active_tid),
                nav_blocked: true,
                url: cur_url.as_deref(),
                reason: &reason,
            },
        );
    } else if bypass_cache {
        b.reload_ignore_cache();
    } else {
        b.reload();
    }
}

pub(super) fn run_windows_frameless_browser(
    bind_port: u16,
    server_cfg: &ServerConfig,
    shared_shell: Arc<Mutex<SingularityBrowserShell>>,
    smoke_opt: Option<CefSmokeTestOptions>,
) -> Result<(), String> {
    use tao::dpi::{PhysicalPosition as TaoPhysicalPosition, Size};
    use tao::event::{ElementState, Event, MouseButton, StartCause, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoopBuilder};
    use tao::platform::windows::{WindowBuilderExtWindows, WindowExtWindows};
    use tao::window::{ResizeDirection, WindowBuilder, WindowId};


    enable_win32_dark_menus();

    let event_loop = EventLoopBuilder::<WinEvent>::with_user_event().build();
    event_loop.set_device_event_filter(tao::event_loop::DeviceEventFilter::Always);
    let proxy = event_loop.create_proxy();

    let adopt_proxy = proxy.clone();
    server_cfg.set_adopt_tab_handler(move |payload| {
        let _ = adopt_proxy.send_event(WinEvent::AdoptExternalTab(payload));
    });

    let pm_proxy = proxy.clone();
    server_cfg.set_private_mode_handler(move |enabled| {
        let _ = pm_proxy.send_event(WinEvent::ApplyPrivateMode(enabled));
    });

    let dl_ctrl_proxy = proxy.clone();
    crate::api_v3::register_cef_download_control_hook(Arc::new(move |cef_id, action| {
        let _ = dl_ctrl_proxy.send_event(WinEvent::DownloadControl {
            cef_id,
            action: action.to_string(),
        });
    }));

    struct WindowsCefCookieControlHook {
        proxy: tao::event_loop::EventLoopProxy<WinEvent>,
    }

    impl crate::api_v3::CefCookieControlHook for WindowsCefCookieControlHook {
        fn list_cookies(&self) -> Vec<crate::api_v3::CookieDomainSummary> {
            let _ = self.proxy.send_event(WinEvent::CefPump(0));
            cef_runtime::list_cookies_metadata_cef_sync(Duration::from_millis(2500))
        }

        fn delete_domain(&self, domain: &str) -> u32 {
            let _ = self.proxy.send_event(WinEvent::CefPump(0));
            cef_runtime::delete_cookies_for_domain_cef_sync(domain, Duration::from_millis(2500))
        }

        fn delete_one(&self, domain: &str, name: &str, path: &str) -> bool {
            let _ = self.proxy.send_event(WinEvent::CefPump(0));
            cef_runtime::delete_single_cookie_cef_sync(
                domain,
                name,
                path,
                Duration::from_millis(2500),
            )
        }

        fn clear_all_cookies_and_cache(&self, clear_cookies: bool, clear_cache: bool) {
            let _ = self.proxy.send_event(WinEvent::ClearCefBrowsingData {
                clear_cookies,
                clear_cache,
            });
        }
    }

    crate::api_v3::register_cef_cookie_control_hook(Arc::new(WindowsCefCookieControlHook {
        proxy: proxy.clone(),
    }));
    {
        let proxy_cfg_proxy = proxy.clone();
        crate::mullvad_cli::register_cef_proxy_hook(Arc::new(move |spec| {
            let _ = proxy_cfg_proxy.send_event(WinEvent::ApplyCefProxyConfig(spec));
        }));
    }

    let launched_private = smoke_opt.is_none()
        && std::env::args()
            .skip(1)
            .take_while(|a| a != "--")
            .any(|a| a == "--private" || a == "--incognito");
    let track_global_process_lifecycle = smoke_opt.is_none() && !launched_private;
    let ephemeral_private_profile_dir: Option<PathBuf> = if launched_private {
        let mut rnd = [0u8; 16];
        OsRng.fill_bytes(&mut rnd);
        let mut hex = String::with_capacity(32);
        for b in rnd {
            let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{:02x}", b));
        }
        let p = std::env::temp_dir().join(format!("singularity-priv-{}", hex));
        let _ = std::fs::create_dir(&p);
        Some(p)
    } else {
        None
    };

    // 1. Initialize ONE single Pure Chromium (CEF) runtime shared across ALL windows & tabs!
    let (cef_profile_dir, extensions_dir, root_dir, primary_session_id, primary_session, pending_restore_ids, startup_pos, initial_power_saver) = {
        let mut shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
        if launched_private {
            server_cfg.set_private_browsing_active(&mut shell, true);
        }
        let detach_pos = if launched_private {
            None
        } else {
            shell
                .roaming
                .startup_handoff
                .as_ref()
                .and_then(|h| match (h.pos_x, h.pos_y) {
                    (Some(x), Some(y)) => Some((x, y)),
                    _ => None,
                })
        };
        let p_sess = if launched_private {
            let has_cli_launch = shell.roaming.startup_handoff.is_some();
            WindowTabSession {
                saved_tabs: if has_cli_launch {
                    shell.roaming.profile.saved_tabs.clone()
                } else {
                    Vec::new()
                },
                active_tab_index: 0,
                geometry: shell.roaming.window_geometry,
                is_detached_handoff: has_cli_launch,
                is_secondary_live_window: true,
                ..Default::default()
            }
        } else {
            WindowTabSession {
                saved_tabs: shell.roaming.profile.saved_tabs.clone(),
                saved_tab_groups: shell.roaming.profile.saved_tab_groups.clone(),
                active_tab_index: shell.roaming.profile.active_tab_index,
                geometry: shell.roaming.window_geometry,
                is_detached_handoff: shell.roaming.startup_handoff.is_some(),
                is_secondary_live_window: shell.roaming.is_secondary_live_window,
                restored_windows_count: shell.roaming.restored_windows_count,
            }
        };
        for tab in &p_sess.saved_tabs {
            if crate::common::starts_with_ignore_ascii_case(tab.url.trim(), "file:///") {
                let _ = crate::default_browser::authorize_local_browser_file_url(tab.url.trim());
            }
        }
        let restore_ids = if launched_private {
            Vec::new()
        } else {
            std::mem::take(&mut shell.roaming.pending_restore_window_ids)
        };
        (
            ephemeral_private_profile_dir
                .clone()
                .unwrap_or_else(|| shell.roaming.chromium_profile_dir()),
            shell.roaming.extensions_dir(),
            shell.roaming.root_dir().to_path_buf(),
            shell.roaming.window_id().to_string(),
            p_sess,
            restore_ids,
            detach_pos,
            shell.roaming.profile.power_saver_mode,
        )
    };
    let (cef_profile_dir, cef_log_override, cef_verbose) = if let Some(ref sm) = smoke_opt {
        (sm.profile_dir.clone(), Some(sm.cef_log_path.clone()), true)
    } else {
        (
            cef_profile_dir,
            crate::offline_debug::cef_log_path_override(),
            std::env::var_os("SINGULARITY_CEF_VERBOSE").is_some()
                || crate::offline_debug::is_offline_debug_mode(),
        )
    };
    let _ = std::fs::create_dir_all(&cef_profile_dir);
    let _ = std::fs::create_dir_all(&extensions_dir);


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
    let prev_cef_log_tail = if track_global_process_lifecycle {
        crate::crash_guard::anonymize_crash_text(&crate::crash_guard::read_cef_log_tail(
            &root_dir, 40,
        ))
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

    let cef_pump_epoch = std::time::Instant::now();
    let cef_pump_immediate_queued = Arc::new(AtomicBool::new(false));
    let cef_pump_scheduled_deadline_ms = Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));
    let power_saver_atomic = Arc::new(AtomicBool::new(initial_power_saver));
    let all_minimized_atomic = Arc::new(AtomicBool::new(false));
    let pump_queued_cb = Arc::clone(&cef_pump_immediate_queued);
    let pump_deadline_cb = Arc::clone(&cef_pump_scheduled_deadline_ms);
    let pump_eco_cb = Arc::clone(&power_saver_atomic);
    let pump_min_cb = Arc::clone(&all_minimized_atomic);
    let pump_proxy = proxy.clone();
    let relaunch_proxy = proxy.clone();
    let cef_guard_res = CefRuntimeGuard::initialize(
        &cef_profile_dir,
        &extensions_dir,
        cef_log_override.as_deref(),
        cef_verbose,
        enable_widevine_drm,
        Arc::new(move |delay_ms| {
            if delay_ms <= 0 {
                // If Chromium reschedules immediate work synchronously inside `do_message_loop_work()`,
                // mark `PUMP_AGAIN` directly so `pump_cef_message_loop()` drains it in-place within
                // its 8 ms budget without a full Win32 PostMessageW / tao event-loop round-trip.
                if cef_runtime::mark_cef_pump_work_pending() {
                    return;
                }
                // Keep `pump_deadline_cb` strictly independent from `pump_queued_cb` so a pending
                // immediate wakeup NEVER suppresses Chromium's future delayed timers (e.g. 16 ms vsync).
                if !pump_queued_cb.swap(true, Ordering::AcqRel) {
                    let _ = pump_proxy.send_event(WinEvent::CefPump(0));
                }
            } else {
                let eco_minimized =
                    pump_eco_cb.load(Ordering::Relaxed) && pump_min_cb.load(Ordering::Relaxed);
                let raw_delay = delay_ms as u64;
                // Only stretch tiny renderer timer delays when ALL windows are minimized in Power
                // Saver mode; while visible, never delay Chromium past vsync (avoids missed-frame
                // catch-up CPU spikes) and keep a tight 2ms dedup window.
                let eff_delay = if eco_minimized {
                    raw_delay.max(16)
                } else {
                    raw_delay
                };
                let coalesce_ms: u64 = if eco_minimized { 12 } else { 2 };
                let now_ms = cef_pump_epoch.elapsed().as_millis() as u64;
                let target_ms = now_ms.saturating_add(eff_delay);
                let mut cur = pump_deadline_cb.load(Ordering::Acquire);
                loop {
                    if cur > now_ms && cur <= target_ms.saturating_add(coalesce_ms) {
                        break;
                    }
                    match pump_deadline_cb.compare_exchange_weak(
                        cur,
                        target_ms,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => {
                            let _ = pump_proxy.send_event(WinEvent::CefPump(eff_delay as i64));
                            break;
                        }
                        Err(observed) => cur = observed,
                    }
                }
            }
        }),
        Arc::new(move |urls, force_new_window| {
            if !urls.is_empty() && !force_new_window {
                let _ = relaunch_proxy.send_event(WinEvent::OpenExternalUrls(urls));
            } else {
                let _ = relaunch_proxy.send_event(WinEvent::OpenNewWindowInProcess);
                if !urls.is_empty() {
                    let _ = relaunch_proxy.send_event(WinEvent::OpenExternalUrls(urls));
                }
            }
        }),
    );
    let cef_guard = match cef_guard_res {
        Ok(g) => g,
        Err(e) => {
            if let Some(ref sm) = smoke_tracker {
                sm.log(&format!("FAIL: CefRuntimeGuard::initialize failed: {}", e));
            }
            if track_global_process_lifecycle {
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
    // ONLY after acquiring ownership of the single Chromium profile so relaunches (and `--private`
    // isolated processes sharing `root_dir`) never clobber the primary session's lock.
    let mut pending_crash_report: Option<crate::crash_guard::CrashReport> =
        if track_global_process_lifecycle {
            crate::crash_guard::detect_previous_crash_and_mark_running_with_cef_log(
                &root_dir,
                &prev_cef_log_tail,
            )
            .filter(|rep| rep.kind != "unclean_shutdown")
        } else if smoke_opt.is_some() {
            // Also arm `running.lock` inside the isolated smoke profile so CI verifies clean removal!
            let _ = crate::crash_guard::detect_previous_crash_and_mark_running(&cef_profile_dir);
            None
        } else {
            None
        };

    // Register a hidden top-level Win32 WM_QUERYENDSESSION/WM_ENDSESSION sentinel AFTER CEF init
    // so Windows OS shutdown/restart clears `running.lock` and arms `planned_restart.flag`
    // immediately before Chromium/tao teardown can stall or exit.
    let mut shutdown_sentinel = if track_global_process_lifecycle {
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

    let dl_shell = Arc::clone(&shared_shell);
    let download_resolver: CefDownloadResolver = Arc::new(move |suggested: &str, uri: &str| {
        let (base_dir, rules) = dl_shell
            .lock()
            .ok()
            .map(|s| {
                let dir = s
                    .roaming
                    .profile
                    .download_dir
                    .clone()
                    .filter(|d| !d.trim().is_empty() && Path::new(d.trim()).is_dir())
                    .map(PathBuf::from)
                    .unwrap_or_else(resolve_user_downloads_dir);
                let rules = s.core.download_manager.routing_rules().to_vec();
                (dir, rules)
            })
            .unwrap_or_else(|| (resolve_user_downloads_dir(), Vec::new()));
        let (routed_dir, effective_suggested) =
            resolve_download_routing_target(&base_dir, &rules, suggested, uri);
        choose_unique_download_path(&routed_dir, &effective_suggested, uri)
    });

    let mut ui_shell_ctx: Option<cef::RequestContext> =
        cef_runtime::create_ui_shell_request_context();
    let mut incognito_ctx: Option<cef::RequestContext> = None;
    let mut drm_web_context: Option<crate::drm_webview::DrmWebContext> = None;

    let mut windows: HashMap<WindowId, BrowserWindowState> = HashMap::new();

    // Create Primary Window #1 inside our single Chromium CEF process immediately so first paint
    // is never blocked behind extension CDP sync or cookie store repair/hydration.
    let (primary_win_id, primary_state) = create_browser_window(
        &event_loop,
        bind_port,
        server_cfg,
        &shared_shell,
        &proxy,
        &download_resolver,
        ui_shell_ctx.clone(),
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
    if track_global_process_lifecycle {
        let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
        shell.roaming.register_live_window(
            bind_port,
            primary_state.window.hwnd(),
            &server_cfg.transfer_token,
        );
    }
    cef_runtime::set_front_main_window(primary_state.window.hwnd() as *mut core::ffi::c_void);
    windows.insert(primary_win_id, primary_state);
    {
        let sw_proxy = proxy.clone();
        let sw_sink: CefEventSink = Arc::new(move |evt| {
            let _ = sw_proxy.send_event(WinEvent::CefCallback(primary_win_id, evt));
        });
        let sw_ks = {
            let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(shell.core.mullvad_vpn.kill_switch())
        };
        cef_runtime::register_ext_worker_sink_cef(bind_port, sw_sink, sw_ks);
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

    // Synchronously repair any corrupted/duplicate Google auth cookies left over from earlier
    // versions (eliminating `accounts.google.com/CookieMismatch`), then warm Chromium's SQLite
    // CookieStore AND hydrate any missing encrypted Roaming auth cookies BEFORE restored tabs
    // navigate — preventing the "appeared logged out until manual F5 refresh" startup race!
    if smoke_opt.is_none() && !launched_private {
        // Bound startup waits tightly (these CEF sync helpers drive the UI-thread message pump)
        // so slow disk/cookie locks cannot stall first paint while keeping auth hydration intact.
        let _repaired = cef_runtime::repair_corrupted_google_cookies_cef_sync(
            Duration::from_millis(500),
        );
        let _hydrated = cef_runtime::hydrate_cookies_from_roaming_cef_sync(
            &shared_shell,
            Duration::from_millis(500),
        );
    }

    // Register pre-update Google/auth cookie snapshot + encrypted backup flush hook so
    // self-updating Singularity never loses logged-in sessions during installer replacement.
    if smoke_opt.is_none() && !launched_private {
        let pre_upd_shell = Arc::clone(&shared_shell);
        crate::updater::register_pre_update_flush_hook(Box::new(move || {
            let _ = snapshot_auth_cookies_from_cef_sync(
                &pre_upd_shell,
                Duration::from_millis(2000),
            );
            if let Ok(shell) = pre_upd_shell.lock() {
                let _ = shell.roaming.save_pre_update_tokens_backup();
                shell.roaming.flush_async_persistence();
            }
            cef_runtime::flush_cookie_store_cef_sync(Duration::from_millis(1200));
        }));
    }

    // Native Prism Download Manager non-blocking startup bootstrap (Windows only, strictly skipped
    // during `--smoke-test-cef` and `--private` sessions so cold startup stays unaffected).
    {
        let prism_enabled = shared_shell
            .lock()
            .map(|s| s.roaming.profile.prism_download_manager_enabled)
            .unwrap_or(false);
        crate::prism::maybe_auto_install_prism_on_startup(
            root_dir.clone(),
            prism_enabled,
            launched_private,
            smoke_opt.is_some(),
        );
    }

    // Multi-window restart: open EVERY restored sibling window separately right inside this
    // SAME single low-RAM Chromium process (zero duplicate Chromium Browser/GPU/Network trees!)
    if track_global_process_lifecycle {
        for rid in pending_restore_ids {
            if let Some(rp) =
                crate::roaming_store::RoamingSingularityStore::consume_window_restore_handoff(
                    &root_dir, &rid,
                )
            {
                for tab in &rp.tabs {
                    if crate::common::starts_with_ignore_ascii_case(tab.url.trim(), "file:///") {
                        let _ = crate::default_browser::authorize_local_browser_file_url(
                            tab.url.trim(),
                        );
                    }
                }
                let sid = Some(rp.window_id)
                    .filter(|id| is_valid_window_id(id))
                    .unwrap_or_else(
                        crate::roaming_store::RoamingSingularityStore::new_window_session_id,
                    );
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
                    ui_shell_ctx.clone(),
                    sid,
                    sess,
                    None,
                ) {
                    let mut sst = sst;
                    sst.startup_in_background = true;
                    windows.insert(swid, sst);
                }
            }
            // Opening the other windows activated them in turn: put the main one back in front.
            if let Some(st) = windows.get(&primary_win_id) {
                bring_win32_window_to_front(st.window.hwnd());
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
    let mut bookmarks_dirty = false;
    let mut last_cookie_hygiene_at: Option<std::time::Instant> = None;
    let mut last_google_cookie_mismatch_repair_at: Option<std::time::Instant> = None;
    let mut google_cookie_mismatch_repair_count: u32 = 0;
    let mut last_shortcut_at = std::time::Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(std::time::Instant::now);

    let persist_window_on_close = |st: &BrowserWindowState,
                                   other_windows_alive: bool,
                                   cfg: &ServerConfig,
                                   shared: &Arc<Mutex<SingularityBrowserShell>>| {
        st.capture_geometry(cfg, shared);
        // Serialize with in-flight `save_tabs` writes, then refuse late ones: the page's unload
        // flush would otherwise save this window as still open and reopen it at next launch.
        let _persist_guard = cfg.session_persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        cfg.mark_window_session_closed(&st.session_id);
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
            // Apply latest in-memory media timestamps, scroll offsets & real titles before close snapshot
            apply_live_media_and_scroll_to_saved_tabs(st, &mut sess.saved_tabs);
            let _ = shell.roaming.ingest_saved_tabs_into_metadata(&mut sess.saved_tabs);
            let _ = shell.roaming.save_tab_metadata();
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
                    apply_live_media_and_scroll_to_saved_tabs(st, &mut sess.saved_tabs);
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
                    shell.roaming.flush_live_crash_checkpoint(&live_files);
                }
            }
        }
    };

    let schedule_live_crash_checkpoint = |wins: &HashMap<WindowId, BrowserWindowState>,
                                          cfg: &ServerConfig,
                                          shared: &Arc<Mutex<SingularityBrowserShell>>| {
        let mut live_files: Vec<crate::roaming_store::WindowSessionFile> = Vec::new();
        let pid = std::process::id();
        let now_ts = crate::roaming_store::unix_now();
        if let Ok(mut map) = cfg.window_sessions.lock() {
            for st in wins.values() {
                if let Some(sess) = map.get_mut(&st.session_id) {
                    apply_live_media_and_scroll_to_saved_tabs(st, &mut sess.saved_tabs);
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
                    shell.roaming.schedule_crash_checkpoint(live_files);
                }
            }
        }
    };

    if track_global_process_lifecycle {
        schedule_live_crash_checkpoint(&windows, &cfg_clone, &shared_shell);
    }


    let try_auto_repair_google_cookie_mismatch =
        |wid: WindowId,
         st: &mut BrowserWindowState,
         tab_id: u64,
         url: &str,
         shared: &Arc<Mutex<SingularityBrowserShell>>,
         last_global_at: &mut Option<std::time::Instant>,
         global_repair_count: &mut u32,
         proxy: &tao::event_loop::EventLoopProxy<WinEvent>|
         -> bool {
            if !cef_runtime::is_google_cookie_mismatch_url(url) {
                return false;
            }
            let is_private = shared
                .lock()
                .map(|s| s.private_browsing_active)
                .unwrap_or(false);
            if is_private {
                return false;
            }
            const COOLDOWN: Duration = Duration::from_secs(60);
            if last_global_at.is_some_and(|t| t.elapsed() < COOLDOWN)
                || st
                    .tab_cookie_mismatch_repaired_at
                    .get(&tab_id)
                    .is_some_and(|t| t.elapsed() < COOLDOWN)
            {
                return false;
            }
            let now = std::time::Instant::now();
            *last_global_at = Some(now);
            st.tab_cookie_mismatch_repaired_at.insert(tab_id, now);
            let escalate = *global_repair_count > 0;
            *global_repair_count = global_repair_count.saturating_add(1);

            let prev_url = st.tab_last_urls.get(&tab_id).map(String::as_str);
            let hist_entries: &[String] = st
                .tab_nav_history
                .get(&tab_id)
                .map(|h| h.entries.as_slice())
                .unwrap_or(&[]);
            let recovery_url =
                cef_runtime::select_google_cookie_mismatch_recovery_url(prev_url, hist_entries);

            let _ = proxy.send_event(WinEvent::RecoverGoogleCookieMismatch {
                wid,
                tab_id,
                recovery_url,
                escalate,
            });
            true
        };

    let mut cef_private_mode_applied = shared_shell
        .lock()
        .map(|s| s.private_browsing_active)
        .unwrap_or(false);
    const POWER_SAVER_TAB_ENABLE_JS: &str = "globalThis.__sgPowerSaverActive=true;if(typeof globalThis.__sgSetPowerSaver==='function')globalThis.__sgSetPowerSaver(true);";
    const POWER_SAVER_TAB_DISABLE_JS: &str = "globalThis.__sgPowerSaverActive=false;if(typeof globalThis.__sgSetPowerSaver==='function')globalThis.__sgSetPowerSaver(false);";
    let mut power_saver_mode = initial_power_saver;
    // Do NOT force Windows 11 EcoQoS onto active foreground browser/GPU/tab processes:
    // throttling foreground work onto low-clock E-cores raises CPU % and breaks race-to-idle.
    // Chromium's native `UseEcoQoSForBackgroundProcess` handles background tabs while visible,
    // and we engage full process-tree EcoQoS only when all windows are minimized in Power Saver.
    let mut eco_qos_currently_applied = false;
    let mut last_eco_qos_refresh_at = std::time::Instant::now();
    let mut audible_tabs: HashSet<(WindowId, u64)> = HashSet::new();
    if smoke_tracker.is_none() {
        let (init_mv_linked, init_mv_bypass, init_mv_root) = shared_shell
            .lock()
            .map(|s| {
                (
                    s.roaming.profile.mullvad_linked,
                    s.roaming.profile.mullvad_bypass_domains.clone(),
                    s.roaming.root_dir().to_path_buf(),
                )
            })
            .unwrap_or_else(|_| (false, Vec::new(), root_dir.clone()));
        if init_mv_linked || !init_mv_bypass.is_empty() {
            let _ = std::thread::Builder::new()
                .name("singularity-mullvad-init".into())
                .stack_size(256 * 1024)
                .spawn(move || {
                    let _ = crate::mullvad_cli::sync_mullvad_bypass_runtime(
                        &init_mv_root,
                        init_mv_linked,
                        &init_mv_bypass,
                    );
                });
        }
    }
    let mut last_power_poll_at = std::time::Instant::now()
        .checked_sub(Duration::from_secs(25))
        .unwrap_or_else(std::time::Instant::now);
    let mut last_auto_power_saver: Option<bool> = None;
    let mut manual_power_saver_override: Option<bool> = None;
    let mut last_power_ac_state: Option<bool> = None;
    let mut last_focused_window_id: Option<WindowId> = Some(primary_win_id);
    let mut last_emitted_power_telemetry: Option<singularity_core::PowerTelemetry> = None;
    let mut prev_xbtn1_down = false;
    let mut prev_xbtn2_down = false;
    let mut last_activity_at = std::time::Instant::now();
    let mut woke_for_os_event = false;
    let mut toasts_ticked_this_wake = false;
    let mut scheduled_cef_pump: Option<std::time::Instant> = None;
    let mut last_hot_tab_cooloff_check_at = std::time::Instant::now();
    let mut last_occlusion_poll_at = std::time::Instant::now();
    let mut last_mem_pressure_poll_at = std::time::Instant::now();
    let mut drm_idle_since: Option<std::time::Instant> = None;
    let mut last_spare_replenish_at = std::time::Instant::now();
    let mut last_xbtn_poll_at: Option<std::time::Instant> = None;
    let mut cached_all_minimized = false;
    let mut cached_has_active_toast = false;
    let mut cached_has_auto_popup = false;
    let mut cached_pump_ceiling_ms = IDLE_CEF_PUMP_MS;

    fn pick_preferred_external_target_window_id(
        windows: &HashMap<WindowId, BrowserWindowState>,
        last_focused: Option<WindowId>,
    ) -> Option<WindowId> {
        if let Some(fid) = last_focused {
            if windows.get(&fid).is_some_and(|st| !st.is_private) {
                return Some(fid);
            }
        }
        if let Some((&wid, _)) = windows.iter().find(|(_, st)| !st.is_private) {
            return Some(wid);
        }
        if let Some(fid) = last_focused {
            if windows.contains_key(&fid) {
                return Some(fid);
            }
        }
        windows.keys().next().copied()
    }

    // Set once the last window is closed and CEF is shut down. `tao` only leaves its loop after one
    // more `WM_PAINT` on its internal window, which the CEF pumping done while closing can swallow:
    // `GetMessageW` then sleeps forever and the process never exits. Posting `LoopExitWake` after
    // the last pump guarantees that paint.
    let mut loop_exiting = false;
    let loop_started_at = std::time::Instant::now();
    event_loop.run(move |event, elwt, control_flow| {
        if loop_exiting && !matches!(event, Event::LoopDestroyed) {
            // CEF is already shut down: late pump or callback events must not reach it.
            return;
        }
        let now_tick = std::time::Instant::now();
        let skip_preamble = matches!(
            event,
            Event::NewEvents(_) | Event::RedrawEventsCleared | Event::DeviceEvent { .. }
        );
        let (all_minimized, has_active_toast, has_auto_popup, pump_ceiling_ms) = if skip_preamble {
            (
                cached_all_minimized,
                cached_has_active_toast,
                cached_has_auto_popup,
                cached_pump_ceiling_ms,
            )
        } else {
            let all_min = windows.values().all(|st| st.was_minimized);
            all_minimized_atomic.store(all_min, Ordering::Relaxed);
            if !audible_tabs.is_empty() {
                audible_tabs.retain(|(w, tid)| {
                    windows
                        .get(w)
                        .is_some_and(|st| st.tab_browsers.contains_key(tid))
                });
            }
            let any_audio_playing = !audible_tabs.is_empty();
            let want_tree_eco_qos = power_saver_mode && all_min && !any_audio_playing;
            if want_tree_eco_qos != eco_qos_currently_applied {
                let _ = set_win32_process_eco_qos(want_tree_eco_qos);
                eco_qos_currently_applied = want_tree_eco_qos;
                last_eco_qos_refresh_at = now_tick;
            }
            let all_occluded = !all_min
                && !windows.is_empty()
                && windows.values().all(|st| st.is_occluded);
            for st in windows.values_mut() {
                if st.startup_reveal_deadline.is_some_and(|d| now_tick >= d) {
                    st.reveal_startup_window();
                }
                st.request_missing_page(now_tick);
            }
            let has_pending_popover_reveal = windows.values().any(|st| {
                st.startup_reveal_deadline.is_some()
                    || st.floating_popover
                    .as_ref()
                    .is_some_and(|fp| fp.visible && fp.pending_uncloak_deadline.is_some())
                    || st
                        .ext_popup
                        .as_ref()
                        .is_some_and(|p| p.cloaked && p.pending_uncloak_deadline.is_some())
            });
            let has_loading_tab = has_pending_popover_reveal
                || windows
                    .values()
                    .any(|st| !st.was_minimized && !st.loading_tabs.is_empty());
            let has_toast = windows
                .values()
                .any(|st| st.toast_overlay.as_ref().is_some_and(|t| t.is_active()));
            let has_popup = windows.values().any(|st| {
                st.ext_popup
                    .as_ref()
                    .is_some_and(|p| p.auto_dismiss || p.pending_uncloak_deadline.is_some())
                    || st.floating_popover.as_ref().is_some_and(|fp| {
                        fp.visible && (fp.auto_dismiss || fp.pending_uncloak_deadline.is_some())
                    })
            });
            cef_runtime::set_all_windows_minimized_for_trim(all_min);
            let has_active_tab_capture = crate::wasapi_loopback::has_active_tab_capture();
            let in_burst = !all_min
                && !all_occluded
                && !power_saver_mode
                && (has_loading_tab
                    || has_toast
                    || has_active_tab_capture
                    || has_pending_popover_reveal
                    || smoke_tracker.is_some()
                    || now_tick.saturating_duration_since(last_activity_at)
                        < ACTIVITY_BURST_WINDOW);
            set_win32_high_res_timer_enabled(in_burst);
            // Form suggestions unlock on a Chromium timer, so do not let the pump slow down.
            let suggestions_open = cef_runtime::is_native_popup_open();
            let ceiling = compute_cef_pump_ceiling_ms(
                all_min || (all_occluded && !suggestions_open),
                has_loading_tab,
                has_popup || suggestions_open,
                has_toast,
                has_active_tab_capture,
                power_saver_mode,
                now_tick.saturating_duration_since(last_activity_at),
                smoke_tracker.is_some(),
            );
            cached_all_minimized = all_min;
            cached_has_active_toast = has_toast;
            cached_has_auto_popup = has_popup;
            cached_pump_ceiling_ms = ceiling;
            (all_min, has_toast, has_popup, ceiling)
        };
        let max_deadline = now_tick + Duration::from_millis(pump_ceiling_ms);
        if let Some(sched) = scheduled_cef_pump {
            if sched < next_cef_pump {
                next_cef_pump = sched;
            }
        }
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
                cef_pump_immediate_queued.store(false, Ordering::Release);
                cef_pump_scheduled_deadline_ms.store(u64::MAX, Ordering::Release);
                cef_runtime::pump_cef_message_loop();
                if has_active_toast {
                    tick_window_toasts(&mut windows, &shared_shell);
                    toasts_ticked_this_wake = true;
                }
                let after = std::time::Instant::now();
                if cef_runtime::take_cef_pump_needs_reschedule()
                    && !cef_pump_immediate_queued.swap(true, Ordering::AcqRel)
                {
                    let _ = proxy.send_event(WinEvent::CefPump(0));
                }
                if scheduled_cef_pump.is_some_and(|t| t <= after) {
                    scheduled_cef_pump = None;
                }
                let fallback = after + Duration::from_millis(pump_ceiling_ms);
                next_cef_pump = scheduled_cef_pump.map_or(fallback, |s| s.min(fallback));
            }
            Event::NewEvents(StartCause::WaitCancelled { .. }) => {
                woke_for_os_event = true;
            }
            Event::MainEventsCleared => {
                let now = std::time::Instant::now();
                let mut fp_timeout_respawns: Vec<(WindowId, FloatingPopoverOpenSpec)> = Vec::new();
                for (&cur_wid, st) in windows.iter_mut() {
                    let fp_deadline_hit = st.floating_popover.as_ref().is_some_and(|fp| {
                        fp.visible
                            && (fp.ready || fp.opened_at.elapsed() >= Duration::from_secs(5))
                            && fp
                                .pending_uncloak_deadline
                                .is_some_and(|deadline| now >= deadline)
                    });
                    if fp_deadline_hit {
                        let mut respawn_spec: Option<FloatingPopoverOpenSpec> = None;
                        if let Some(ref mut fp) = st.floating_popover {
                            if fp.ready {
                                fp.consecutive_paint_timeouts =
                                    fp.consecutive_paint_timeouts.saturating_add(1);
                            }
                            let dead = !fp.browser.has_live_main_frame();
                            if (dead || fp.consecutive_paint_timeouts >= 2)
                                && !fp.paint_timeout_respawn_attempted
                            {
                                fp.paint_timeout_respawn_attempted = true;
                                crate::crash_guard::record_runtime_diagnostic(
                                    "floating_popover_paint_timeout_respawn",
                                    &format!(
                                        "kind={} dead={} timeouts={}",
                                        fp.current_kind, dead, fp.consecutive_paint_timeouts
                                    ),
                                );
                                respawn_spec = fp.last_open_spec.clone();
                            } else if dead || fp.consecutive_paint_timeouts >= 2 {
                                crate::crash_guard::record_runtime_diagnostic(
                                    "floating_popover_paint_timeout_uncloak",
                                    &format!(
                                        "kind={} dead={} timeouts={}",
                                        fp.current_kind, dead, fp.consecutive_paint_timeouts
                                    ),
                                );
                            }
                        }
                        if let Some(spec) = respawn_spec {
                            st.close_floating_popover();
                            fp_timeout_respawns.push((cur_wid, spec));
                        } else {
                            st.reveal_floating_popover_now();
                        }
                    }
                    if st.ext_popup.as_ref().is_some_and(|p| {
                        p.cloaked
                            && p.pending_uncloak_deadline
                                .is_some_and(|deadline| now >= deadline)
                    }) {
                        st.reveal_ext_popup_now();
                    }
                }
                for (cur_wid, spec) in fp_timeout_respawns {
                    if let Some(st) = windows.get_mut(&cur_wid) {
                        if let Some(mut fp) = spawn_floating_popover_state(
                            elwt,
                            cur_wid,
                            st,
                            bind_port,
                            &cfg_clone,
                            &proxy,
                            &ui_shell_ctx,
                            &shared_shell,
                            &download_resolver,
                            spec.clone(),
                            false,
                            true,
                        ) {
                            let hwnd = fp.window.hwnd() as *mut core::ffi::c_void;
                            let (px, py) = spec.pos;
                            let (tw, th) = (spec.size.0.max(1), spec.size.1.max(1));
                            set_win32_window_cloaked(hwnd, true);
                            enforce_floating_popover_style_win32(hwnd);
                            set_floating_popover_bounds_win32(hwnd, px, py, tw, th);
                            let _ = fp.browser.set_bounds(0, 0, tw, th);
                            fp.visible = true;
                            fp.reveal_seq = 1;
                            fp.pending_uncloak_deadline =
                                Some(std::time::Instant::now() + Duration::from_millis(3500));
                            show_floating_popover_noactivate(hwnd);
                            let _ = fp.browser.set_visible(true);
                            st.floating_popover = Some(fp);
                            next_cef_pump = std::time::Instant::now();
                        }
                    }
                }
                if has_active_toast && !toasts_ticked_this_wake {
                    tick_window_toasts(&mut windows, &shared_shell);
                }
                toasts_ticked_this_wake = false;
                // Poll host AC / battery / Windows Battery Saver status every 30 s so laptop
                // auto-activation policies engage and disengage cleanly without busy polling.
                if now.saturating_duration_since(last_power_poll_at) >= Duration::from_secs(30) {
                    last_power_poll_at = now;
                    let telemetry = singularity_core::PowerTelemetry::sample();
                    if let Some(prev_ac) = last_power_ac_state {
                        if prev_ac != telemetry.on_ac_power {
                            // Clear explicit manual override only on an actual AC/battery transition.
                            manual_power_saver_override = None;
                        }
                    }
                    last_power_ac_state = Some(telemetry.on_ac_power);
                    let auto_eval = shared_shell.lock().ok().map(|mut shell| {
                        let policy = singularity_core::EnergySaverActivationPolicy::from_key(
                            &shell.roaming.profile.power_saver_policy,
                        )
                        .unwrap_or(
                            singularity_core::EnergySaverActivationPolicy::BelowBatteryPercent(20),
                        );
                        shell.core.power_orchestrator.set_policy(policy);
                        let decision = shell.core.apply_power_telemetry(telemetry);
                        (policy, decision.energy_saver_engaged)
                    });
                    let mut auto_toggled_to: Option<bool> = None;
                    if let Some((policy, auto_engaged)) = auto_eval {
                        let prev = last_auto_power_saver;
                        last_auto_power_saver = Some(auto_engaged);
                        if policy != singularity_core::EnergySaverActivationPolicy::Off
                            && manual_power_saver_override.is_none()
                        {
                            let should_apply = match prev {
                                None => auto_engaged && !power_saver_mode,
                                Some(p) => p != auto_engaged && auto_engaged != power_saver_mode,
                            };
                            if should_apply {
                                power_saver_mode = auto_engaged;
                                power_saver_atomic.store(auto_engaged, Ordering::Release);
                                auto_toggled_to = Some(auto_engaged);
                                let any_audio_playing = audible_tabs.iter().any(|(w, tid)| {
                                    windows
                                        .get(w)
                                        .is_some_and(|st| st.tab_browsers.contains_key(tid))
                                });
                                let next_tree_eco =
                                    auto_engaged && all_minimized && !any_audio_playing;
                                if next_tree_eco != eco_qos_currently_applied {
                                    let _ = set_win32_process_eco_qos(next_tree_eco);
                                    eco_qos_currently_applied = next_tree_eco;
                                    last_eco_qos_refresh_at = now;
                                }
                                if let Ok(mut shell) = shared_shell.lock() {
                                    shell.roaming.profile.power_saver_mode = auto_engaged;
                                    shell.sync_power_saver_runtime();
                                    shell.roaming.schedule_save_profile();
                                }
                                let tab_ps_js = if auto_engaged {
                                    POWER_SAVER_TAB_ENABLE_JS
                                } else {
                                    POWER_SAVER_TAB_DISABLE_JS
                                };
                                for st in windows.values_mut() {
                                    st.power_saver_mode = auto_engaged;
                                    st.sync_layout();
                                    for b in st.tab_browsers.values() {
                                        b.evaluate_script(tab_ps_js);
                                    }
                                }
                            }
                        }
                    }
                    // While minimized in Power Saver mode with no active audio playback,
                    // periodically refresh EcoQoS so background CEF child processes inherit
                    // Efficiency Mode without throttling foreground or AudioService/GPU processes.
                    let any_audio_playing = audible_tabs.iter().any(|(w, tid)| {
                        windows
                            .get(w)
                            .is_some_and(|st| st.tab_browsers.contains_key(tid))
                    });
                    if power_saver_mode
                        && all_minimized
                        && !any_audio_playing
                        && auto_toggled_to.is_none()
                        && now.saturating_duration_since(last_eco_qos_refresh_at)
                            >= Duration::from_secs(30)
                    {
                        let _ = set_win32_process_eco_qos(true);
                        eco_qos_currently_applied = true;
                        last_eco_qos_refresh_at = now;
                    }
                    let telemetry_changed = last_emitted_power_telemetry != Some(telemetry);
                    if telemetry_changed || auto_toggled_to.is_some() {
                        last_emitted_power_telemetry = Some(telemetry);
                        let mut payload = serde_json::json!({
                            "power_telemetry": telemetry,
                        });
                        if let Some(enabled) = auto_toggled_to {
                            payload["power_saver_mode"] = serde_json::Value::Bool(enabled);
                            payload["power_saver_auto"] = serde_json::Value::Bool(true);
                        }
                        for st in windows.values() {
                            emit_ui_sync(&st.ui_browser, &payload);
                        }
                    }
                }
                if !all_minimized
                    && now.saturating_duration_since(last_occlusion_poll_at)
                        >= Duration::from_secs(2)
                {
                    last_occlusion_poll_at = now;
                    for st in windows.values_mut() {
                        if st.was_minimized || st.window_focused {
                            if st.is_occluded {
                                st.is_occluded = false;
                                st.sync_layout();
                            }
                            continue;
                        }
                        let hwnd = st.window.hwnd() as *mut core::ffi::c_void;
                        let occ = is_win32_window_fully_occluded(hwnd);
                        if occ != st.is_occluded {
                            st.is_occluded = occ;
                            st.sync_layout();
                        }
                    }
                }
                for st in windows.values_mut() {
                    if st.resizing_active
                        && st
                            .last_resized_at
                            .is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_millis(180))
                    {
                        st.resizing_active = false;
                        st.sync_layout();
                    }
                    if st
                        .geometry_dirty_at
                        .is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_millis(250))
                    {
                        st.geometry_dirty_at = None;
                        st.capture_geometry(&cfg_clone, &shared_shell);
                    }
                }
                if drm_web_context.is_some() {
                    let any_drm_tab = windows
                        .values()
                        .any(|st| st.tab_browsers.values().any(|b| b.is_drm()));
                    if any_drm_tab {
                        drm_idle_since = None;
                    } else {
                        let since = *drm_idle_since.get_or_insert(now);
                        if now.saturating_duration_since(since) >= Duration::from_secs(60) {
                            drop(drm_web_context.take());
                            drm_idle_since = None;
                        }
                    }
                } else {
                    drm_idle_since = None;
                }
                if smoke_tracker.is_none()
                    && now.saturating_duration_since(last_mem_pressure_poll_at)
                        >= Duration::from_secs(15)
                {
                    last_mem_pressure_poll_at = now;
                    let mem_snap = singularity_core::SystemMemorySnapshot::capture();
                    let pressure = mem_snap.pressure_level();
                    let mut freeze_candidates: Vec<(WindowId, u64, String, isize, bool)> = Vec::new();
                    for (&cur_wid, st) in windows.iter_mut() {
                        let mut drm_to_suspend: Vec<u64> = Vec::new();
                        let mut media_to_hibernate: Vec<u64> = Vec::new();
                        let mut frozen_hwnds: Vec<*mut core::ffi::c_void> = Vec::new();
                        for (&tid, b) in &st.tab_browsers {
                            if tid == st.active_tab_id {
                                continue;
                            }
                            let is_audible = audible_tabs.contains(&(cur_wid, tid));
                            let idle_secs = st
                                .tab_last_active_at
                                .get(&tid)
                                .map(|t| now.saturating_duration_since(*t).as_secs())
                                .unwrap_or(60);
                            if st.frozen_tabs.contains(&tid) {
                                if !b.is_drm() {
                                    frozen_hwnds.push(b.hwnd());
                                }
                                continue;
                            }
                            if b.is_drm() {
                                if idle_secs >= 60 && !is_audible && !st.stage15_tabs.contains(&tid) {
                                    drm_to_suspend.push(tid);
                                }
                                continue;
                            }
                            let tab_url = st.tab_last_urls.get(&tid).cloned().unwrap_or_default();
                            let media_exempt = crate::common::is_media_freeze_exempt_url(&tab_url);
                            if media_exempt {
                                if idle_secs >= 60 && !is_audible && !st.stage15_tabs.contains(&tid) {
                                    media_to_hibernate.push(tid);
                                }
                            } else if !is_audible {
                                freeze_candidates.push((
                                    cur_wid,
                                    tid,
                                    tab_url,
                                    b.hwnd() as isize,
                                    false,
                                ));
                            }
                        }
                        for tid in drm_to_suspend {
                            if let Some(b) = st.tab_browsers.get(&tid) {
                                let _ = b.drm_set_memory_usage_target_low(true);
                                if b.drm_try_suspend(false, false) {
                                    st.stage15_tabs.insert(tid);
                                }
                            }
                        }
                        for tid in media_to_hibernate {
                            if let Some(TabBrowser::Cef(bh)) = st.tab_browsers.get(&tid) {
                                if cef_runtime::soft_hibernate_media_tab(bh) {
                                    st.stage15_tabs.insert(tid);
                                }
                            }
                        }
                        for hwnd in frozen_hwnds {
                            let _ = cef_runtime::trim_frozen_renderer_working_set_for_hwnd(hwnd);
                        }
                    }
                    if pressure >= singularity_core::MemoryPressureLevel::Moderate
                        && !freeze_candidates.is_empty()
                    {
                        let visible_urls = collect_visible_tab_urls(&windows);
                        let scored_victims: Vec<u64> = {
                            let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                            let cands: Vec<singularity_core::TabEvictionCandidate> =
                                freeze_candidates
                                    .iter()
                                    .map(|(w, tid, _, _, _)| {
                                        let idle_seconds = windows
                                            .get(w)
                                            .and_then(|st| st.tab_last_active_at.get(tid))
                                            .map(|t| now.saturating_duration_since(*t).as_secs())
                                            .unwrap_or(60);
                                        singularity_core::TabEvictionCandidate {
                                            tab_id: *tid,
                                            idle_seconds,
                                            rss_bytes: 96 * 1024 * 1024,
                                            protection_flags: singularity_core::TabProtectionFlags::empty(),
                                            is_active: false,
                                            is_never_sleep_domain: false,
                                            is_fast_sleep_domain: false,
                                            visit_frequency: 1,
                                        }
                                    })
                                    .collect();
                            shell
                                .core
                                .memory_scorer
                                .rank_eviction_victims(&cands, pressure)
                                .into_iter()
                                .map(|(tid, _)| tid)
                                .collect()
                        };
                        let max_freeze = if pressure == singularity_core::MemoryPressureLevel::Critical {
                            4
                        } else {
                            2
                        };
                        let mut frozen_now = 0usize;
                        for victim_tid in scored_victims {
                            if frozen_now >= max_freeze {
                                break;
                            }
                            if let Some((vwid, tid, vurl, vhwnd, _)) = freeze_candidates
                                .iter()
                                .find(|(_, t, _, _, _)| *t == victim_tid)
                            {
                                if let Some(st) = windows.get_mut(vwid) {
                                    let snapshot_root = if st.is_private {
                                        None
                                    } else {
                                        Some(root_dir.clone())
                                    };
                                    if cef_runtime::freeze_tab_via_cdp(
                                        st.window_key,
                                        *tid,
                                        vurl.clone(),
                                        bind_port,
                                        visible_urls.clone(),
                                        snapshot_root,
                                        *vhwnd,
                                    ) {
                                        st.waking_frozen_tabs.remove(tid);
                                        st.frozen_tabs.insert(*tid);
                                        st.sync_layout();
                                        frozen_now += 1;
                                    }
                                }
                            }
                        }
                    }
                    // Idle spare browser replenishment (strictly skipped under pressure, private, Eco, or minimized)
                    if !power_saver_mode
                        && pressure < singularity_core::MemoryPressureLevel::Moderate
                        && now.saturating_duration_since(last_spare_replenish_at)
                            >= Duration::from_secs(15)
                    {
                        last_spare_replenish_at = now;
                        if let Some((&twid, st)) = windows
                            .iter_mut()
                            .find(|(_, st)| !st.was_minimized && !st.is_private && st.spare_browser.is_none())
                        {
                            let sp_proxy = proxy.clone();
                            let sp_sink: CefEventSink = Arc::new(move |evt| {
                                let _ = sp_proxy.send_event(WinEvent::CefCallback(twid, evt));
                            });
                            if let Ok(spare_handle) = cef_runtime::spawn_spare_cef_child_browser(
                                st.window.hwnd() as *mut core::ffi::c_void,
                                false,
                                None,
                                Arc::clone(&shared_shell),
                                Arc::clone(&download_resolver),
                                sp_sink,
                            ) {
                                st.spare_browser = Some(SpareTabBrowser {
                                    browser: spare_handle,
                                    is_private: false,
                                    created_at: now,
                                });
                            }
                        }
                    }
                }
                if !all_minimized
                    && now.saturating_duration_since(last_hot_tab_cooloff_check_at)
                        >= Duration::from_secs(2)
                {
                    last_hot_tab_cooloff_check_at = now;
                    let cooloff = Duration::from_secs(HOT_TAB_POOL_COOLOFF_SECS);
                    for st in windows.values_mut() {
                        if st.was_minimized {
                            continue;
                        }
                        let has_stale_visible_hot = st.recent_hot_tabs.iter().any(|&tid| {
                            tid != st.active_tab_id
                                && st
                                    .layout_cache
                                    .tab_visible
                                    .get(&tid)
                                    .copied()
                                    .unwrap_or(false)
                                && !st
                                    .split_layout
                                    .as_ref()
                                    .is_some_and(|tree| tree.leaf_tab_ids().contains(&tid))
                                && st
                                    .recent_hot_tab_timestamps
                                    .get(&tid)
                                    .is_none_or(|ts| now.saturating_duration_since(*ts) >= cooloff)
                        });
                        if has_stale_visible_hot {
                            st.sync_layout();
                        }
                    }
                }
                let check_xbtn = woke_for_os_event
                    || (!all_minimized
                        && now.saturating_duration_since(last_activity_at) < ACTIVITY_BURST_WINDOW);
                woke_for_os_event = false;
                let xbtn_cooldown_ok = last_xbtn_poll_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_millis(16));
                if check_xbtn && xbtn_cooldown_ok {
                    last_xbtn_poll_at = Some(now);
                    if poll_xbutton_navigation(
                        &mut windows,
                        &mut prev_xbtn1_down,
                        &mut prev_xbtn2_down,
                        bind_port,
                        enable_widevine_drm,
                        &root_dir,
                        &mut incognito_ctx,
                        &mut drm_web_context,
                        &proxy,
                        &shared_shell,
                        &download_resolver,
                    ) {
                        last_activity_at = now;
                    }
                }
                if now >= next_cef_pump {
                    cef_pump_immediate_queued.store(false, Ordering::Release);
                    cef_pump_scheduled_deadline_ms.store(u64::MAX, Ordering::Release);
                    cef_runtime::pump_cef_message_loop();
                    let after = std::time::Instant::now();
                    if cef_runtime::take_cef_pump_needs_reschedule()
                        && !cef_pump_immediate_queued.swap(true, Ordering::AcqRel)
                    {
                        let _ = proxy.send_event(WinEvent::CefPump(0));
                    }
                    if scheduled_cef_pump.is_some_and(|t| t <= after) {
                        scheduled_cef_pump = None;
                    }
                    let fallback = after + Duration::from_millis(pump_ceiling_ms);
                    next_cef_pump = scheduled_cef_pump.map_or(fallback, |s| s.min(fallback));
                }
                let still_toast = windows.values().any(|st| {
                    !st.was_minimized && st.toast_overlay.as_ref().is_some_and(|t| t.is_active())
                });
                if still_toast {
                    let toast_deadline =
                        std::time::Instant::now() + Duration::from_millis(ACTIVE_CEF_PUMP_MS);
                    if next_cef_pump > toast_deadline {
                        next_cef_pump = toast_deadline;
                    }
                }
                for st in windows.values() {
                    if let Some(deadline) = st
                        .floating_popover
                        .as_ref()
                        .filter(|fp| fp.visible)
                        .and_then(|fp| fp.pending_uncloak_deadline)
                    {
                        if next_cef_pump > deadline {
                            next_cef_pump = deadline;
                        }
                    }
                    if let Some(deadline) = st
                        .ext_popup
                        .as_ref()
                        .filter(|p| p.cloaked)
                        .and_then(|p| p.pending_uncloak_deadline)
                    {
                        if next_cef_pump > deadline {
                            next_cef_pump = deadline;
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
                last_activity_at = std::time::Instant::now();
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
                    if last_focused_window_id == Some(window_id) {
                        last_focused_window_id = None;
                    }
                    st.close_ext_popup();
                    let others_alive = !windows.is_empty();
                    persist_window_on_close(&st, others_alive, &cfg_clone, &shared_shell);
                    schedule_live_crash_checkpoint(&windows, &cfg_clone, &shared_shell);
                    if !others_alive && track_global_process_lifecycle {
                        crate::crash_guard::mark_clean_shutdown(&root_dir);
                    }
                    st.close_cleanly();
                    if windows.is_empty() {
                        flush_dirty_stores(&shared_shell, &mut history_dirty, &mut bookmarks_dirty);
                        cef_runtime::run_cookie_hygiene_cef(&shared_shell, true, true, None);
                        for _ in 0..8 {
                            cef_runtime::pump_cef_message_loop();
                            std::thread::sleep(Duration::from_millis(8));
                        }
                        cef_runtime::flush_cookie_store_cef_sync(Duration::from_millis(800));
                        {
                            let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                            shell.roaming.flush_async_persistence();
                            if track_global_process_lifecycle {
                                shell.roaming.unregister_live_window();
                            }
                        }
                        let _ = cef_runtime::drain_browsers_before_shutdown(
                            Duration::from_millis(1200),
                        );
                        drop(drm_web_context.take());
                        drop(incognito_ctx.take());
                        drop(ui_shell_ctx.take());
                        drop(cef_guard.take());
                        *control_flow = ControlFlow::Exit;
                        loop_exiting = true;
                        let _ = proxy.send_event(WinEvent::LoopExitWake);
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
                        if st
                            .floating_popover
                            .as_ref()
                            .map(|fp| fp.window_id == window_id)
                            .unwrap_or(false)
                        {
                            st.hide_floating_popover();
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
                last_activity_at = std::time::Instant::now();
                // Another window took over since this event was queued: reacting now would fight it
                // for the focus.
                if windows.get(&window_id).is_some_and(|st| {
                    cef_runtime::is_sibling_window_active(st.window.hwnd() as *mut core::ffi::c_void)
                }) {
                    return;
                }
                if let Some(st) = windows.get_mut(&window_id) {
                    st.window_focused = true;
                    cef_runtime::set_front_main_window(st.window.hwnd() as *mut core::ffi::c_void);
                    if st.is_occluded {
                        st.is_occluded = false;
                        st.sync_layout();
                    }
                    last_focused_window_id = Some(window_id);
                    if let Some(ref p) = st.ext_popup {
                        let inside_popup =
                            is_win32_focus_inside_popup(p.window.hwnd() as *mut core::ffi::c_void);
                        if p.cloaked
                            || p.opened_at.elapsed() < Duration::from_millis(500)
                            || inside_popup
                        {
                            return;
                        }
                        if p.auto_dismiss {
                            st.close_ext_popup();
                        }
                    }
                    if let Some(ref fp) = st.floating_popover {
                        if fp.visible && fp.pending_uncloak_deadline.is_some() {
                            return;
                        }
                        if fp.visible && fp.auto_dismiss && fp.pending_uncloak_deadline.is_none() {
                            let inside_fp = is_win32_focus_inside_popup(
                                fp.window.hwnd() as *mut core::ffi::c_void,
                            );
                            if fp.opened_at.elapsed() < Duration::from_millis(250) || inside_fp {
                                return;
                            }
                            st.hide_floating_popover();
                        }
                    }
                    if st.web_visible
                        && !st.overlay_open
                        && !is_cursor_clicking_top_bar(
                            &st.window,
                            st.effective_top_chrome_logical_height(),
                            if st.is_fullscreen() {
                                0
                            } else {
                                st.left_sidebar_logical_px
                            },
                        )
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
                if let Some(st) = windows.get_mut(&window_id) {
                    if st.window_focused {
                        st.window_focused = false;
                        st.sync_layout();
                    }
                } else {
                    for st in windows.values_mut() {
                        let should_close = st
                            .ext_popup
                            .as_ref()
                            .map(|p| {
                                p.window_id == window_id
                                    && p.auto_dismiss
                                    && !p.cloaked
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
                        let should_hide_fp = st
                            .floating_popover
                            .as_ref()
                            .map(|fp| {
                                fp.window_id == window_id
                                    && fp.visible
                                    && fp.auto_dismiss
                                    && fp.pending_uncloak_deadline.is_none()
                                    && fp.opened_at.elapsed() >= Duration::from_millis(250)
                                    && !is_win32_focus_inside_popup(
                                        fp.window.hwnd() as *mut core::ffi::c_void,
                                    )
                            })
                            .unwrap_or(false);
                        if should_hide_fp {
                            st.hide_floating_popover();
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
                last_activity_at = std::time::Instant::now();
                if let Some(st) = windows.get_mut(&window_id) {
                    if new_size.width == 0 || new_size.height == 0 {
                        st.was_minimized = true;
                        st.hide_floating_popover();
                        if let Some(ref mut toast) = st.toast_overlay {
                            toast.set_owner_minimized(true);
                        }
                        st.hide_all_browsers_for_minimize();
                        cef_runtime::trim_process_working_set();
                        return;
                    }
                    if st.was_minimized {
                        st.was_minimized = false;
                        st.layout_cache.invalidate_ui();
                        st.layout_cache.invalidate_tab(None);
                        if let Some(ref mut toast) = st.toast_overlay {
                            toast.set_owner_minimized(false);
                        }
                    }
                    if st
                        .floating_popover
                        .as_ref()
                        .is_some_and(|fp| fp.visible && fp.auto_dismiss)
                    {
                        st.hide_floating_popover();
                    }
                    let owner_hwnd = st.window.hwnd();
                    if let Some(ref mut toast) = st.toast_overlay {
                        toast.reposition(owner_hwnd);
                    }
                    let now_resize = std::time::Instant::now();
                    st.last_resized_at = Some(now_resize);
                    st.geometry_dirty_at = Some(now_resize);
                    st.is_occluded = false;
                    st.sync_layout();
                    st.sync_maximized(false);
                } else {
                    for st in windows.values_mut() {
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
                        if let Some(ref mut fp) = st.floating_popover {
                            if fp.window_id == window_id {
                                let exp_w = fp.expected_size.0.max(1);
                                let exp_h = fp.expected_size.1.max(1);
                                let forced_state = fp.window.is_maximized()
                                    || fp.window.fullscreen().is_some();
                                let size_out_of_tolerance = new_size.width.abs_diff(exp_w)
                                    > FLOATING_POPOVER_RESIZE_TOLERANCE_PX
                                    || new_size.height.abs_diff(exp_h)
                                        > FLOATING_POPOVER_RESIZE_TOLERANCE_PX;
                                if forced_state
                                    || (size_out_of_tolerance
                                        && fp.resize_correction_attempts
                                            < FLOATING_POPOVER_MAX_RESIZE_CORRECTIONS)
                                {
                                    if !forced_state {
                                        fp.resize_correction_attempts =
                                            fp.resize_correction_attempts.saturating_add(1);
                                    }
                                    fp.window.set_fullscreen(None);
                                    fp.window.set_maximized(false);
                                    let fp_hwnd = fp.window.hwnd() as *mut core::ffi::c_void;
                                    enforce_floating_popover_style_win32(fp_hwnd);
                                    set_floating_popover_bounds_win32(
                                        fp_hwnd,
                                        fp.expected_pos.0,
                                        fp.expected_pos.1,
                                        exp_w,
                                        exp_h,
                                    );
                                    let _ = fp.browser.set_bounds(0, 0, exp_w, exp_h);
                                } else {
                                    let _ = fp.browser.set_bounds(
                                        0,
                                        0,
                                        new_size.width.max(1),
                                        new_size.height.max(1),
                                    );
                                }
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
                    if st.ext_popup.as_ref().is_some_and(|p| p.auto_dismiss) {
                        st.close_ext_popup();
                    }
                    if st
                        .floating_popover
                        .as_ref()
                        .is_some_and(|fp| fp.visible && fp.auto_dismiss)
                    {
                        st.hide_floating_popover();
                    }
                    st.layout_cache.invalidate_ui();
                    st.layout_cache.invalidate_tab(None);
                    let owner_hwnd = st.window.hwnd();
                    if let Some(ref mut toast) = st.toast_overlay {
                        toast.reposition(owner_hwnd);
                    }
                    st.geometry_dirty_at = Some(std::time::Instant::now());
                    st.sync_layout();
                    st.sync_maximized(false);
                }
            }
            Event::WindowEvent {
                window_id,
                event: WindowEvent::Moved(_),
                ..
            } => {
                last_activity_at = std::time::Instant::now();
                if let Some(st) = windows.get_mut(&window_id) {
                    let should_close = st
                        .ext_popup
                        .as_ref()
                        .map(|p| {
                            p.auto_dismiss
                                && !p.cloaked
                                && p.opened_at.elapsed() >= Duration::from_millis(500)
                        })
                        .unwrap_or(false);
                    if should_close {
                        st.close_ext_popup();
                    }
                    if st
                        .floating_popover
                        .as_ref()
                        .is_some_and(|fp| fp.visible && fp.auto_dismiss)
                    {
                        st.hide_floating_popover();
                    }
                    let owner_hwnd = st.window.hwnd();
                    if let Some(ref mut toast) = st.toast_overlay {
                        toast.reposition(owner_hwnd);
                    }
                    st.is_occluded = false;
                    st.geometry_dirty_at = Some(std::time::Instant::now());
                    st.sync_maximized(false);
                }
            }
            Event::UserEvent(win_evt) => match win_evt {
                WinEvent::CefPump(delay_ms) => {
                    // Pure CEF message-pump wakeups are not OS mouse/window input events — avoid
                    // polling Win32 GetAsyncKeyState on every renderer timer wakeup.
                    woke_for_os_event = false;
                    if delay_ms <= 0 {
                        cef_pump_immediate_queued.store(false, Ordering::Release);
                        cef_pump_scheduled_deadline_ms.store(u64::MAX, Ordering::Release);
                        cef_runtime::pump_cef_message_loop();
                        let after = std::time::Instant::now();
                        if cef_runtime::take_cef_pump_needs_reschedule()
                            && !cef_pump_immediate_queued.swap(true, Ordering::AcqRel)
                        {
                            let _ = proxy.send_event(WinEvent::CefPump(0));
                        }
                        if scheduled_cef_pump.is_some_and(|t| t <= after) {
                            scheduled_cef_pump = None;
                        }
                        let fallback = after + Duration::from_millis(pump_ceiling_ms);
                        next_cef_pump = scheduled_cef_pump.map_or(fallback, |s| s.min(fallback));
                        // Auto-dismiss an open extension popup or floating popover cleanly if the
                        // user clicked directly back onto a main Singularity web tab (where child
                        // HWND activation may not resend WM_SETFOCUS to the top-level parent).
                        let has_auto_popup_ready = has_auto_popup
                            && windows.values().any(|w| {
                                w.ext_popup.as_ref().is_some_and(|p| {
                                    p.auto_dismiss
                                        && !p.cloaked
                                        && p.opened_at.elapsed() >= Duration::from_millis(500)
                                }) || w.floating_popover.as_ref().is_some_and(|fp| {
                                    fp.visible
                                        && fp.auto_dismiss
                                        && fp.pending_uncloak_deadline.is_none()
                                        && fp.opened_at.elapsed() >= Duration::from_millis(250)
                                })
                            });
                        if has_auto_popup_ready {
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
                                                && !p.cloaked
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
                                    let should_hide_fp = st
                                        .floating_popover
                                        .as_ref()
                                        .map(|fp| {
                                            fp.visible
                                                && fp.auto_dismiss
                                                && fp.pending_uncloak_deadline.is_none()
                                                && fp.opened_at.elapsed()
                                                    >= Duration::from_millis(250)
                                                && !is_win32_focus_inside_popup(
                                                    fp.window.hwnd() as *mut core::ffi::c_void,
                                                )
                                        })
                                        .unwrap_or(false);
                                    if should_hide_fp {
                                        st.hide_floating_popover();
                                    }
                                }
                            }
                        }
                    } else {
                        let target = std::time::Instant::now()
                            + Duration::from_millis((delay_ms as u64).min(pump_ceiling_ms));
                        scheduled_cef_pump = Some(match scheduled_cef_pump {
                            Some(existing) if existing < target => existing,
                            _ => target,
                        });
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
                        ui_shell_ctx.clone(),
                        sid,
                        sess,
                        None,
                    ) {
                        bring_win32_window_to_front(nst.window.hwnd());
                        windows.insert(nwid, nst);
                        last_focused_window_id = Some(nwid);
                    }
                }
                WinEvent::OpenExternalUrls(urls) => {
                    if let Some(target_wid) =
                        pick_preferred_external_target_window_id(&windows, last_focused_window_id)
                    {
                        if let Some(st) = windows.get_mut(&target_wid) {
                            if st.was_minimized {
                                st.window.set_minimized(false);
                                st.was_minimized = false;
                                st.layout_cache.invalidate_ui();
                                st.layout_cache.invalidate_tab(None);
                                if let Some(ref mut toast) = st.toast_overlay {
                                    toast.set_owner_minimized(false);
                                }
                                ensure_win32_clip_children(
                                    st.window.hwnd() as *mut core::ffi::c_void,
                                );
                                st.sync_layout();
                            }
                            bring_win32_window_to_front(st.window.hwnd());
                            last_focused_window_id = Some(target_wid);
                            last_activity_at = std::time::Instant::now();
                            for raw_url in urls {
                                if raw_url.eq_ignore_ascii_case("singularity://settings")
                                    || raw_url
                                        .get(..23)
                                        .is_some_and(|p| p.eq_ignore_ascii_case("singularity://settings/"))
                                {
                                    let section = raw_url
                                        .get(23..)
                                        .filter(|s| !s.is_empty())
                                        .unwrap_or("general");
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({
                                            "popover_action": {
                                                "action": "open_settings",
                                                "payload": { "section": section }
                                            }
                                        }),
                                    );
                                    continue;
                                }
                                if crate::common::starts_with_ignore_ascii_case(
                                    raw_url.trim(),
                                    "file:///",
                                ) || !raw_url.contains("://")
                                {
                                    match crate::default_browser::authorize_local_browser_file_url(
                                        &raw_url,
                                    ) {
                                        Some(canonical_file_url) => {
                                            let title =
                                                crate::default_browser::display_filename_for_local_file_url(
                                                    &canonical_file_url,
                                                )
                                                .unwrap_or_default();
                                            emit_ui_sync(
                                                &st.ui_browser,
                                                &serde_json::json!({
                                                    "new_tab_url": canonical_file_url,
                                                    "new_tab_title": title,
                                                    "new_tab_background": false
                                                }),
                                            );
                                        }
                                        None => {
                                            emit_ui_sync(
                                                &st.ui_browser,
                                                &serde_json::json!({
                                                    "nav_blocked": true,
                                                    "url": raw_url,
                                                    "reason": "Local file cannot be opened (missing, unsupported type, or unsafe path)."
                                                }),
                                            );
                                        }
                                    }
                                    continue;
                                }
                                match check_navigation_policy(&raw_url, &shared_shell) {
                                    Ok(scrubbed_url) => {
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &serde_json::json!({
                                                "new_tab_url": scrubbed_url,
                                                "new_tab_background": false
                                            }),
                                        );
                                    }
                                    Err(reason) => {
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &serde_json::json!({
                                                "nav_blocked": true,
                                                "url": raw_url,
                                                "reason": reason
                                            }),
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                WinEvent::AdoptExternalTab(handoff) => {
                    if let Some(target_wid) =
                        pick_preferred_external_target_window_id(&windows, last_focused_window_id)
                    {
                        if let Some(st) = windows.get(&target_wid) {
                            bring_win32_window_to_front(st.window.hwnd());
                            last_focused_window_id = Some(target_wid);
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
                        &cfg_clone,
                        &download_resolver,
                    );
                }
                WinEvent::UiStartupWatchdog(wid) => {
                    if let Some(st) = windows.get_mut(&wid) {
                        if !st.ui_ready_received {
                            // Nothing could load while this loop was not running yet (slow launch
                            // after an update): give the page its full delay before reloading it.
                            if st.ui_watchdog_reloads >= 3 {
                                return;
                            }
                            arm_ui_startup_watchdog(&proxy, wid);
                            if loop_started_at.elapsed() < UI_STARTUP_WATCHDOG {
                                return;
                            }
                            st.ui_watchdog_reloads += 1;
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

                        if dynamic_ext_ok {
                            if let Some(p_hwnd_isize) = windows.get(&wid).map(|st| st.window.hwnd()) {
                                let (ext_logs, ext_fails) = cef_runtime::run_cef_extension_smoke_checks(
                                    p_hwnd_isize,
                                    &sm.opts.profile_dir,
                                    bind_port,
                                    Arc::clone(&shared_shell),
                                    Arc::clone(&download_resolver),
                                );
                                for line in ext_logs {
                                    sm.log(&line);
                                }
                                fail_reasons.extend(ext_fails);
                            }
                        }

                        let exit_code = if fail_reasons.is_empty() && dynamic_ext_ok {
                            sm.log("RESULT=PASS (Pure Chromium CEF UI rendered cleanly, zero-restart dynamic extensions + Proton/Shazam parity verified & single-tab close kept parent window alive!)");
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
                        drop(ui_shell_ctx.take());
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
                        drop(ui_shell_ctx.take());
                        drop(cef_guard.take());
                        std::process::exit(1);
                    }
                }
                WinEvent::LoopExitWake => {}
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
                WinEvent::DownloadControl { cef_id, action } => {
                    let _ = cef_runtime::cef_control_download(cef_id, &action);
                    cef_pump_scheduled_deadline_ms.store(u64::MAX, Ordering::Release);
                    scheduled_cef_pump = None;
                    cef_runtime::pump_cef_message_loop();
                }
                WinEvent::ClearCefBrowsingData {
                    clear_cookies,
                    clear_cache,
                } => {
                    cef_runtime::clear_all_cookies_and_cache_cef(clear_cookies, clear_cache);
                    if clear_cookies || clear_cache {
                        crate::drm_webview::clear_drm_webview_storage(&root_dir);
                    }
                    cef_pump_scheduled_deadline_ms.store(u64::MAX, Ordering::Release);
                    scheduled_cef_pump = None;
                    cef_runtime::pump_cef_message_loop();
                }
                WinEvent::ApplyCefProxyConfig(spec) => {
                    if let Err(err) = cef_runtime::apply_global_proxy_config(&spec) {
                        eprintln!("[singularity-mullvad] Failed applying global CEF proxy pref: {err}");
                    }
                    if let Some(ref inc_ctx) = incognito_ctx {
                        let _ = cef_runtime::apply_proxy_config_to_request_context(inc_ctx, &spec);
                    }
                    cef_pump_scheduled_deadline_ms.store(u64::MAX, Ordering::Release);
                    scheduled_cef_pump = None;
                    cef_runtime::pump_cef_message_loop();
                }
                WinEvent::PageHtmlSaved {
                    wid,
                    tab_id,
                    safe_path,
                    byte_len,
                    is_private,
                    is_fr,
                    surface_mode,
                    err,
                } => {
                    if let Some(st) = windows.get_mut(&wid) {
                        if let Some(safe_path) = safe_path {
                            let file_name = safe_path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("page.html")
                                .to_string();
                            let saved_path_str = safe_path.to_string_lossy().into_owned();
                            if !is_private {
                                static NEXT_HTML_DL_ID: std::sync::atomic::AtomicU32 =
                                    std::sync::atomic::AtomicU32::new(0x7000_0001);
                                let synth_id = NEXT_HTML_DL_ID
                                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                let src_url = st
                                    .tab_last_urls
                                    .get(&tab_id)
                                    .cloned()
                                    .unwrap_or_default();
                                if let Ok(mut shell) = shared_shell.lock() {
                                    let _ = shell.core.download_manager.upsert_cef_download(
                                        synth_id,
                                        &src_url,
                                        &file_name,
                                        &saved_path_str,
                                        byte_len,
                                        Some(byte_len),
                                        0,
                                        100,
                                        false,
                                        true,
                                        false,
                                        unix_now(),
                                    );
                                    let persistent =
                                        shell.core.download_manager.persistent_records();
                                    shell.roaming.schedule_save_downloads_history(&persistent);
                                }
                                crate::api_v3::bump_downloads_revision();
                                bump_state_revision();
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &serde_json::json!({ "downloads_changed": true }),
                                );
                            }
                            let toast_msg = if is_fr {
                                format!("Page enregistrée : {}", file_name)
                            } else {
                                format!("Saved page: {}", file_name)
                            };
                            let action = if !is_private {
                                Some(("reveal_download".to_string(), saved_path_str))
                            } else {
                                None
                            };
                            st.show_native_toast(&toast_msg, 5000, &surface_mode, action);
                        } else if let Some(err) = err {
                            let toast_msg = if is_fr {
                                format!("Échec de l'enregistrement : {}", err)
                            } else {
                                format!("Failed to save page: {}", err)
                            };
                            st.show_native_toast(&toast_msg, 4500, &surface_mode, None);
                        }
                    }
                }
                WinEvent::TabUnfreezeResult { wid, tab_id, ok } => {
                    if let Some(st) = windows.get_mut(&wid) {
                        st.waking_frozen_tabs.remove(&tab_id);
                        let is_active_visible = tab_id == st.active_tab_id
                            && st.web_visible
                            && !st.overlay_open;
                        if !is_active_visible {
                            return;
                        }
                        st.layout_cache.tab_visible.remove(&tab_id);
                        st.sync_layout();
                        if ok {
                            if let Some(b) = st.tab_browsers.get(&tab_id) {
                                if !b.is_drm() {
                                    let _ = b.force_post_uncloak_present();
                                }
                            }
                        } else {
                            let fallback = st
                                .tab_browsers
                                .get(&tab_id)
                                .and_then(read_live_http_url)
                                .or_else(|| st.tab_last_urls.get(&tab_id).cloned())
                                .unwrap_or_default();
                            crate::crash_guard::record_runtime_diagnostic(
                                "tab_unfreeze_failed",
                                &format!(
                                    "tab={} url={}",
                                    tab_id,
                                    sanitize_url_for_crash_or_log(&fallback, st.is_private)
                                ),
                            );
                            let mut need_recreate = false;
                            if let Some(b) = st.tab_browsers.get(&tab_id) {
                                let _ = b.set_web_lifecycle_state_direct(true);
                                if b.has_live_main_frame() {
                                    b.reload_ignore_cache();
                                } else {
                                    need_recreate = true;
                                }
                            }
                            if need_recreate && is_nonempty_http_url_prefix(&fallback) {
                                if let Ok(scrubbed_url) =
                                    check_navigation_policy(&fallback, &shared_shell)
                                {
                                    if let Some(old) = st.tab_browsers.remove(&tab_id) {
                                        if old.is_drm() {
                                            old.close_force();
                                        }
                                        drop(old);
                                    }
                                    st.layout_cache.invalidate_tab(Some(tab_id));
                                    let is_private = shared_shell
                                        .lock()
                                        .map(|s| s.private_browsing_active)
                                        .unwrap_or(false);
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
                                        None,
                                        None,
                                        false,
                                        &proxy,
                                        &shared_shell,
                                        &download_resolver,
                                    );
                                    st.sync_layout();
                                }
                            }
                        }
                    }
                }
                WinEvent::RecoverGoogleCookieMismatch {
                    wid,
                    tab_id,
                    recovery_url,
                    escalate,
                } => {
                    let repaired = cef_runtime::recover_google_cookie_mismatch_cef_sync(
                        Duration::from_millis(450),
                        escalate,
                    );
                    eprintln!(
                        "[singularity-cef] Detected accounts.google.com/CookieMismatch on tab {} (escalate={}) -> repaired/purged {} cookie(s), reloading recovery URL.",
                        tab_id, escalate, repaired
                    );
                    if let Some(st) = windows.get(&wid) {
                        if let Some(b) = st.tab_browsers.get(&tab_id) {
                            b.load_url(&recovery_url);
                        }
                    }
                }
                WinEvent::DownloadDirPicked { win_id, path } => {
                    if let Some(clean_dir) = validate_picked_download_dir(&path) {
                        {
                            let mut shell =
                                shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                            shell.roaming.profile.download_dir = Some(clean_dir.clone());
                            shell.apply_profile_to_settings();
                            let active_ids: Vec<u64> = shell
                                .core
                                .download_manager
                                .records()
                                .iter()
                                .filter(|r| r.state == singularity_core::DownloadState::InProgress)
                                .map(|r| r.id)
                                .collect();
                            let records = shell.core.download_manager.export_records();
                            let rules = shell.core.download_manager.routing_rules().to_vec();
                            let max_conc = shell.core.download_manager.max_concurrent();
                            let policy = shell.core.download_manager.collision_policy();
                            let mut mgr =
                                singularity_core::DownloadManager::new(clean_dir.clone(), max_conc);
                            mgr.set_collision_policy(policy);
                            for rule in rules {
                                mgr.add_routing_rule(rule);
                            }
                            mgr.import_records(records);
                            let now = unix_now();
                            for id in active_ids {
                                let _ = mgr.resume(id, now);
                            }
                            shell.core.download_manager = mgr;
                            let _ = shell.roaming.save_profile();
                            if let Ok(toml_str) = shell.core.settings.export_toml(true) {
                                let _ = shell.roaming.save_settings_toml(&toml_str);
                            }
                        }
                        bump_state_revision();
                        if let Some(st) = windows.get(&win_id) {
                            bring_win32_window_to_front(st.window.hwnd());
                            emit_ui_sync(
                                &st.ui_browser,
                                &serde_json::json!({
                                    "download_dir_picked": clean_dir,
                                    "download_dir": clean_dir,
                                    "effective_download_dir": clean_dir
                                }),
                            );
                        }
                    }
                }
                WinEvent::SaveFilePicked {
                    win_id,
                    kind,
                    tab_id,
                    path,
                } => {
                    let (is_fr, surface_mode, is_private) = shared_shell
                        .lock()
                        .map(|s| {
                            (
                                s.roaming.profile.language == "fr",
                                s.roaming.profile.surface_mode.clone(),
                                s.private_browsing_active,
                            )
                        })
                        .unwrap_or((false, "oled".to_string(), false));
                    if let Some(st) = windows.get_mut(&win_id) {
                        bring_win32_window_to_front(st.window.hwnd());
                        match kind {
                            SaveDialogKind::PageHtml => {
                                match validate_safe_save_output_path(&path, &["html", "htm"]) {
                                    Ok(safe_html) => {
                                        if let Some(b) = st.tab_browsers.get(&tab_id) {
                                            let mut nonce = [0u8; 16];
                                            OsRng.fill_bytes(&mut nonce);
                                            let request_id = hex::encode(nonce);
                                            b.request_page_html_snapshot(&request_id);
                                            st.pending_page_html_saves
                                                .insert(tab_id, (request_id, safe_html));
                                        }
                                    }
                                    Err(err) => {
                                        let msg = if is_fr {
                                            format!("Chemin de sauvegarde refusé : {}", err)
                                        } else {
                                            format!("Save path rejected: {}", err)
                                        };
                                        st.show_native_toast(&msg, 4200, &surface_mode, None);
                                    }
                                }
                            }
                            SaveDialogKind::PagePdf => {
                                match validate_safe_save_output_path(&path, &["pdf"]) {
                                    Ok(safe_pdf) => {
                                        let has_browser =
                                            if let Some(b) = st.tab_browsers.get(&tab_id) {
                                                b.print_to_pdf(&safe_pdf);
                                                true
                                            } else {
                                                false
                                            };
                                        if has_browser {
                                            let file_name = safe_pdf
                                                .file_name()
                                                .and_then(|n| n.to_str())
                                                .unwrap_or("page.pdf")
                                                .to_string();
                                            let saved_path_str =
                                                safe_pdf.to_string_lossy().into_owned();
                                            if !is_private {
                                                static NEXT_PDF_DL_ID: std::sync::atomic::AtomicU32 =
                                                    std::sync::atomic::AtomicU32::new(0x7100_0001);
                                                let synth_id = NEXT_PDF_DL_ID.fetch_add(
                                                    1,
                                                    std::sync::atomic::Ordering::Relaxed,
                                                );
                                                let src_url = st
                                                    .tab_last_urls
                                                    .get(&tab_id)
                                                    .cloned()
                                                    .unwrap_or_default();
                                                if let Ok(mut shell) = shared_shell.lock() {
                                                    let _ = shell
                                                        .core
                                                        .download_manager
                                                        .upsert_cef_download(
                                                            synth_id,
                                                            &src_url,
                                                            &file_name,
                                                            &saved_path_str,
                                                            0,
                                                            None,
                                                            0,
                                                            100,
                                                            false,
                                                            true,
                                                            false,
                                                            unix_now(),
                                                        );
                                                    let persistent = shell
                                                        .core
                                                        .download_manager
                                                        .persistent_records();
                                                    shell
                                                        .roaming
                                                        .schedule_save_downloads_history(
                                                            &persistent,
                                                        );
                                                }
                                                bump_state_revision();
                                                emit_ui_sync(
                                                    &st.ui_browser,
                                                    &serde_json::json!({ "downloads_changed": true }),
                                                );
                                            }
                                            let toast_msg = if is_fr {
                                                format!("PDF exporté : {}", file_name)
                                            } else {
                                                format!("Exported PDF: {}", file_name)
                                            };
                                            let action = if !is_private {
                                                Some(("reveal_download".to_string(), saved_path_str))
                                            } else {
                                                None
                                            };
                                            st.show_native_toast(
                                                &toast_msg,
                                                5000,
                                                &surface_mode,
                                                action,
                                            );
                                        }
                                    }
                                    Err(err) => {
                                        let msg = if is_fr {
                                            format!("Chemin PDF refusé : {}", err)
                                        } else {
                                            format!("PDF path rejected: {}", err)
                                        };
                                        st.show_native_toast(&msg, 4200, &surface_mode, None);
                                    }
                                }
                            }
                        }
                    }
                }
                WinEvent::CefCallback(wid, cb_evt) => match cb_evt {
                    CefCallbackEvent::DestroyChildHwnd { hwnd } => {
                        destroy_cef_child_hwnd(hwnd);
                    }
                    CefCallbackEvent::BrowserCreated { tab_id, is_ui, hwnd } => {
                        if let Some(st) = windows.get_mut(&wid) {
                            if is_ui && tab_id == FLOATING_POPOVER_TAB_ID {
                                if let Some(ref mut fp) = st.floating_popover {
                                    fp.browser.cache_hwnd(hwnd);
                                    ensure_win32_clip_children(
                                        fp.window.hwnd() as *mut core::ffi::c_void,
                                    );
                                    let psize = fp.window.inner_size();
                                    let _ = fp.browser.set_bounds(
                                        0,
                                        0,
                                        psize.width.max(1),
                                        psize.height.max(1),
                                    );
                                    let _ = fp.browser.set_visible(fp.visible);
                                }
                                return;
                            } else if is_ui {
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
                        let is_private = !is_ui
                            && shared_shell
                                .lock()
                                .map(|s| s.private_browsing_active)
                                .unwrap_or(false);
                        let safe_url = sanitize_url_for_crash_or_log(&failed_url, is_private);
                        let safe_err_text = crate::crash_guard::anonymize_crash_text(&error_text);
                        eprintln!(
                            "Singularity CEF LoadError (is_ui={}, tab={}, code={}, text={}, url={})",
                            is_ui, tab_id, error_code, safe_err_text, safe_url
                        );
                        if let Some(ref mut sm) = smoke_tracker {
                            let msg = format!(
                                "LoadError(is_ui={}, code={}, text={}, url={})",
                                is_ui, error_code, safe_err_text, safe_url
                            );
                            sm.log(&msg);
                            if is_ui && sm.fatal_error.is_none() {
                                sm.fatal_error = Some(msg);
                            }
                        }
                        if is_ui && tab_id == FLOATING_POPOVER_TAB_ID {
                            if let Some(st) = windows.get_mut(&wid) {
                                st.close_floating_popover();
                            }
                            return;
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
                        } else if tab_id != 0 {
                            if let Some(st) = windows.get_mut(&wid) {
                                st.loading_tabs.remove(&tab_id);
                                st.tab_is_loading.insert(tab_id, false);
                                emit_tab_nav_state(st, tab_id);
                                // Skip ERR_ABORTED (-3) and internal data: error pages.
                                if error_code != -3 && !failed_url.starts_with("data:") {
                                    crate::crash_guard::record_runtime_diagnostic(
                                        "tab_load_error",
                                        &format!(
                                            "tab={} code={} text={} url={}",
                                            tab_id, error_code, safe_err_text, safe_url
                                        ),
                                    );
                                    let err_detail = if error_text.trim().is_empty() {
                                        format!("Network error code {}", error_code)
                                    } else {
                                        format!("{} ({})", error_text.trim(), error_code)
                                    };
                                    let display_url = if is_private {
                                        String::new()
                                    } else {
                                        failed_url.clone()
                                    };
                                    let data_url = build_dark_oled_error_data_url(
                                        "Page Failed to Load",
                                        "This page could not be loaded",
                                        &err_detail,
                                        &display_url,
                                        "Reload",
                                    );
                                    if let Some(tab_b) = st.tab_browsers.get(&tab_id) {
                                        tab_b.load_url(&data_url);
                                    }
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
                        if is_ui && tab_id == FLOATING_POPOVER_TAB_ID {
                            if let Some(st) = windows.get_mut(&wid) {
                                st.close_floating_popover();
                            }
                            return;
                        }
                        let safe_err_string = if error_string.is_empty() {
                            "<none>".to_string()
                        } else {
                            crate::crash_guard::anonymize_crash_text(&error_string)
                        };
                        eprintln!(
                            "Singularity CEF RenderProcessTerminated (is_ui={}, tab={}, status={}, code={}, err={})",
                            is_ui, tab_id, status, error_code, safe_err_string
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
                                is_ui, status, error_code, safe_err_string
                            );
                            sm.log(&msg);
                            if is_ui && sm.fatal_error.is_none() {
                                sm.fatal_error = Some(msg);
                            }
                        } else {
                            let is_private = !is_ui
                                && shared_shell
                                    .lock()
                                    .map(|s| s.private_browsing_active)
                                    .unwrap_or(false);
                            let tab_url = windows
                                .get(&wid)
                                .and_then(|st| st.tab_last_urls.get(&tab_id).cloned())
                                .unwrap_or_default();
                            let safe_tab_url =
                                sanitize_url_for_crash_or_log(&tab_url, is_private);
                            let kind = if is_ui {
                                "cef_ui_renderer_crash"
                            } else {
                                "cef_tab_renderer_crash"
                            };
                            let summary = crate::crash_guard::anonymize_crash_text(&format!(
                                "Chromium renderer terminated (is_ui={}, tab={}, status={}, code={})",
                                is_ui, tab_id, status, error_code
                            ));
                            let details = crate::crash_guard::anonymize_crash_text(&format!(
                                "Component  : {}\nTab ID     : {}\nURL        : {}\nStatus     : {}\nError Code : {}\nError Text : {}",
                                if is_ui { "Browser UI Shell" } else { "Web Tab Renderer" },
                                tab_id,
                                safe_tab_url,
                                status,
                                error_code,
                                safe_err_string
                            ));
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
                            st.loading_tabs.remove(&tab_id);
                            st.tab_is_loading.insert(tab_id, false);
                            let last_url = st
                                .tab_last_urls
                                .get(&tab_id)
                                .filter(|u| is_nonempty_http_url_prefix(u))
                                .cloned()
                                .or_else(|| {
                                    st.tab_nav_history.get(&tab_id).and_then(|h| {
                                        h.entries
                                            .iter()
                                            .rev()
                                            .find(|u| is_nonempty_http_url_prefix(u))
                                            .cloned()
                                    })
                                })
                                .unwrap_or_default();
                            crate::crash_guard::record_runtime_diagnostic(
                                "tab_renderer_crash",
                                &format!(
                                    "tab={} status={} code={} url={}",
                                    tab_id,
                                    status,
                                    error_code,
                                    sanitize_url_for_crash_or_log(&last_url, st.is_private)
                                ),
                            );
                            // Single-shot automatic recovery on first crash for a non-empty http(s)
                            // URL; on repeat crash (or no reloadable URL) render a dark OLED
                            // recovery page instead of leaving solid white forever.
                            let attempts = st.tab_crash_recoveries.entry(tab_id).or_insert(0);
                            if *attempts < 1 && !last_url.is_empty() {
                                *attempts += 1;
                                if let Some(tab_b) = st.tab_browsers.get(&tab_id) {
                                    tab_b.load_url(&last_url);
                                }
                            } else {
                                *attempts = attempts.saturating_add(1);
                                let display_url = if st.is_private {
                                    String::new()
                                } else {
                                    last_url
                                };
                                let detail = format!(
                                    "The tab renderer stopped unexpectedly (status={}, code={}).",
                                    status, error_code
                                );
                                let data_url = build_dark_oled_error_data_url(
                                    "Tab Crashed",
                                    "Tab Crashed",
                                    &detail,
                                    &display_url,
                                    "Reload Tab",
                                );
                                if let Some(tab_b) = st.tab_browsers.get(&tab_id) {
                                    tab_b.load_url(&data_url);
                                }
                            }
                            emit_tab_nav_state(st, tab_id);
                        }
                    }
                    CefCallbackEvent::ExtPopupPageFinished { url, http_status } => {
                        let mut fallback_ext_id: Option<String> = None;
                        if let Some(st) = windows.get_mut(&wid) {
                            if (200..400).contains(&http_status) {
                                let mut bump_soon = false;
                                if let Some(ref mut p) = st.ext_popup {
                                    let (ew, eh) = p.expected_size;
                                    if ew > 0 && eh > 0 {
                                        let _ = p.browser.set_bounds(0, 0, ew, eh);
                                    }
                                    if p.cloaked {
                                        let dl = std::time::Instant::now()
                                            + Duration::from_millis(60);
                                        if p.pending_uncloak_deadline.is_none_or(|cur| dl < cur) {
                                            p.pending_uncloak_deadline = Some(dl);
                                            bump_soon = true;
                                        }
                                    }
                                }
                                if bump_soon {
                                    let soon = std::time::Instant::now()
                                        + Duration::from_millis(ACTIVE_CEF_PUMP_MS);
                                    if next_cef_pump > soon {
                                        next_cef_pump = soon;
                                    }
                                }
                            } else {
                                if let Some(ref p) = st.ext_popup {
                                    crate::crash_guard::record_runtime_diagnostic(
                                        "ext_popup_non2xx",
                                        &format!(
                                            "ext={} http_status={} url={}",
                                            p.ext_id, http_status, url
                                        ),
                                    );
                                    fallback_ext_id = Some(p.ext_id.clone());
                                }
                                st.close_ext_popup();
                                if let Some(ext_id) = fallback_ext_id {
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({ "ext_popup_fallback": ext_id }),
                                    );
                                }
                            }
                        }
                    }
                    CefCallbackEvent::ExtPopupLoadError {
                        error_code,
                        error_text,
                        failed_url,
                    } => {
                        if error_code == -3 {
                            return;
                        }
                        if let Some(st) = windows.get_mut(&wid) {
                            let safe_err = crate::crash_guard::anonymize_crash_text(&error_text);
                            let safe_url = sanitize_url_for_crash_or_log(&failed_url, false);
                            let fallback_ext_id = st.ext_popup.as_ref().map(|p| p.ext_id.clone());
                            crate::crash_guard::record_runtime_diagnostic(
                                "ext_popup_load_error",
                                &format!(
                                    "ext={:?} code={} text={} url={}",
                                    fallback_ext_id, error_code, safe_err, safe_url
                                ),
                            );
                            st.close_ext_popup();
                            if let Some(ext_id) = fallback_ext_id {
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &serde_json::json!({ "ext_popup_fallback": ext_id }),
                                );
                            }
                        }
                    }
                    CefCallbackEvent::ExtPopupRenderProcessTerminated {
                        status,
                        error_code,
                        error_string,
                    } => {
                        if let Some(st) = windows.get_mut(&wid) {
                            let safe_err = crate::crash_guard::anonymize_crash_text(&error_string);
                            let fallback_ext_id = st.ext_popup.as_ref().map(|p| p.ext_id.clone());
                            crate::crash_guard::record_runtime_diagnostic(
                                "ext_popup_renderer_crash",
                                &format!(
                                    "ext={:?} status={} code={} err={}",
                                    fallback_ext_id, status, error_code, safe_err
                                ),
                            );
                            st.close_ext_popup();
                            if let Some(ext_id) = fallback_ext_id {
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &serde_json::json!({ "ext_popup_fallback": ext_id }),
                                );
                            }
                        }
                    }
                    CefCallbackEvent::CloseExtensionPopup => {
                        if let Some(st) = windows.get_mut(&wid) {
                            st.close_ext_popup();
                            if st
                                .floating_popover
                                .as_ref()
                                .is_some_and(|fp| fp.visible)
                            {
                                st.hide_floating_popover();
                            }
                        }
                    }
                    CefCallbackEvent::PageContextMenu {
                        tab_id,
                        x,
                        y,
                        page_url,
                        link_url,
                        src_url,
                        selection_text,
                        is_editable,
                        can_go_back,
                        can_go_forward,
                    } => {
                        if let Some(st) = windows.get_mut(&wid) {
                            let effective_tid = if tab_id == 0 {
                                st.active_tab_id
                            } else {
                                tab_id
                            };
                            let Some((pane_x, pane_y)) =
                                st.visible_tab_logical_origin(effective_tid)
                            else {
                                return;
                            };
                            let anchor_x = pane_x.saturating_add(x);
                            let anchor_y = pane_y.saturating_add(y);
                            let link_title = if !link_url.is_empty() {
                                let from_intent = st
                                    .tab_bg_intents
                                    .get(&effective_tid)
                                    .filter(|it| {
                                        it.kind == "context_link"
                                            && it.at.elapsed() <= Duration::from_secs(15)
                                            && (it.href == link_url
                                                || canonical_tab_metadata_key(&it.href)
                                                    == canonical_tab_metadata_key(&link_url))
                                            && !it.title.is_empty()
                                            && !is_placeholder_tab_title(&link_url, &it.title)
                                    })
                                    .map(|it| it.title.clone());
                                from_intent.or_else(|| {
                                    shared_shell
                                        .lock()
                                        .ok()
                                        .and_then(|s| {
                                            s.roaming.lookup_tab_title(&link_url).map(str::to_string)
                                        })
                                })
                                .unwrap_or_default()
                            } else {
                                String::new()
                            };
                            emit_ui_sync(
                                &st.ui_browser,
                                &serde_json::json!({
                                    "open_page_context_menu": {
                                        "tab_id": effective_tid,
                                        "anchor_x": anchor_x,
                                        "anchor_y": anchor_y,
                                        "inspect_x": x,
                                        "inspect_y": y,
                                        "page_url": page_url,
                                        "link_url": link_url,
                                        "link_title": link_title,
                                        "src_url": src_url,
                                        "selection_text": selection_text,
                                        "is_editable": is_editable,
                                        "can_go_back": can_go_back,
                                        "can_go_forward": can_go_forward
                                    }
                                }),
                            );
                        }
                    }
                    CefCallbackEvent::ExtensionPopupResized {
                        width,
                        height,
                        dpr,
                        ready,
                    } => {
                        if let Some(st) = windows.get_mut(&wid) {
                            let scale = sanitize_scale_factor(st.window.scale_factor());
                            let main_hwnd = st.window.hwnd() as *mut core::ffi::c_void;
                            let (client_x, client_y, win_w, _win_h) =
                                get_win32_client_screen_rect(main_hwnd).unwrap_or_else(|| {
                                    let wp = st
                                        .window
                                        .inner_position()
                                        .or_else(|_| st.window.outer_position())
                                        .unwrap_or(TaoPhysicalPosition::new(80, 80));
                                    let ws = st.window.inner_size();
                                    (
                                        wp.x,
                                        wp.y,
                                        ws.width.min(i32::MAX as u32) as i32,
                                        ws.height.min(i32::MAX as u32) as i32,
                                    )
                                });
                            let top_chrome_logical = st.effective_top_chrome_logical_height();
                            let monitor_work = get_win32_monitor_work_area(main_hwnd).or_else(|| {
                                st.window
                                    .current_monitor()
                                    .or_else(|| st.window.primary_monitor())
                                    .map(|m| {
                                        let mpos = m.position();
                                        let msize = m.size();
                                        (
                                            mpos.x,
                                            mpos.y,
                                            msize.width.min(i32::MAX as u32) as i32,
                                            msize.height.min(i32::MAX as u32) as i32,
                                        )
                                    })
                            });
                            let mut cache_entry: Option<(String, u32, u32)> = None;
                            let mut reveal_now = false;
                            let mut reveal_deadline: Option<std::time::Instant> = None;
                            if let Some(ref mut p) = st.ext_popup {
                                if p.auto_dismiss {
                                    // `ui_css_to_phys` converts UI-shell CSS coordinates (anchor_x,
                                    // anchor_bottom, top bar height) into screen pixels. The popup
                                    // browser itself runs at its own `devicePixelRatio` (`popup_scale`),
                                    // NOT the UI shell's zoom — mixing them caused a 1.1x `#1f1f1f`
                                    // dead strip on right & bottom when UI zoom != monitor DPI.
                                    let ui_css_to_phys = p
                                        .viewport_w
                                        .filter(|vw| vw.is_finite() && *vw >= 200.0)
                                        .map(|vw| (win_w as f64) / vw)
                                        .map(sanitize_scale_factor)
                                        .unwrap_or(scale);
                                    let popup_scale = sanitize_scale_factor(
                                        if dpr.is_finite() && (0.5..=4.0).contains(&dpr) {
                                            dpr
                                        } else {
                                            p.window.scale_factor()
                                        },
                                    );
                                    let clamped_w = width.clamp(240, 800);
                                    let clamped_h = height.clamp(180, 680);
                                    let pop_w = clamped_w as f64;
                                    let pop_h = clamped_h as f64;
                                    let mut pop_phys_w = (pop_w * popup_scale).round() as i32;
                                    let mut pop_phys_h = (pop_h * popup_scale).round() as i32;
                                    let bar_phys_h = (top_chrome_logical * ui_css_to_phys).round() as i32;
                                    let margin = (8.0 * ui_css_to_phys).round() as i32;
                                    let anchor_phys_x = p
                                        .anchor_x
                                        .filter(|ax| ax.is_finite())
                                        .map(|ax| {
                                            (ax.clamp(-8192.0, 16384.0) * ui_css_to_phys).round()
                                                as i32
                                        })
                                        .unwrap_or(
                                            win_w.saturating_sub(
                                                (16.0 * ui_css_to_phys).round() as i32,
                                            ),
                                        );
                                    let raw_x = client_x
                                        .saturating_add(anchor_phys_x)
                                        .saturating_sub(pop_phys_w);
                                    let min_x = client_x.saturating_add(margin);
                                    let max_x = client_x
                                        .saturating_add(win_w)
                                        .saturating_sub(pop_phys_w)
                                        .saturating_sub(margin)
                                        .max(min_x);
                                    let mut px = raw_x.clamp(min_x, max_x);
                                    let anchor_y_off = p
                                        .anchor_bottom
                                        .filter(|ab| ab.is_finite() && *ab > 0.0)
                                        .map(|ab| ((ab + 4.0) * ui_css_to_phys).round() as i32)
                                        .map(|y| y.max(bar_phys_h))
                                        .unwrap_or_else(|| {
                                            bar_phys_h.saturating_add(
                                                (4.0 * ui_css_to_phys).round() as i32,
                                            )
                                        });
                                    let mut py = client_y.saturating_add(anchor_y_off);
                                    if let Some((mx, my, mon_w, mon_h)) = monitor_work {
                                        let avail_w = mon_w.saturating_sub(margin.saturating_mul(2));
                                        let avail_h = mon_h.saturating_sub(margin.saturating_mul(2));
                                        if avail_w > 0 {
                                            pop_phys_w =
                                                pop_phys_w.min(avail_w).max(240.min(avail_w));
                                        }
                                        if avail_h > 0 {
                                            pop_phys_h =
                                                pop_phys_h.min(avail_h).max(160.min(avail_h));
                                        }
                                        let mon_min_x = mx.saturating_add(margin);
                                        let mon_min_y = my.saturating_add(margin);
                                        let mon_max_x = mx
                                            .saturating_add(mon_w)
                                            .saturating_sub(pop_phys_w)
                                            .saturating_sub(margin)
                                            .max(mon_min_x);
                                        let mon_max_y = my
                                            .saturating_add(mon_h)
                                            .saturating_sub(pop_phys_h)
                                            .saturating_sub(margin)
                                            .max(mon_min_y);
                                        px = px.clamp(mon_min_x, mon_max_x);
                                        py = py.clamp(mon_min_y, mon_max_y);
                                    }
                                    let pop_hwnd = p.window.hwnd() as *mut core::ffi::c_void;
                                    let prev_client = get_win32_client_screen_rect(pop_hwnd);
                                    let size_changed = prev_client
                                        .map(|(_, _, cw, ch)| {
                                            cw.abs_diff(pop_phys_w) > 2
                                                || ch.abs_diff(pop_phys_h) > 2
                                        })
                                        .unwrap_or(true);
                                    enforce_floating_popover_style_win32(pop_hwnd);
                                    set_floating_popover_bounds_win32(
                                        pop_hwnd,
                                        px,
                                        py,
                                        pop_phys_w.max(1) as u32,
                                        pop_phys_h.max(1) as u32,
                                    );
                                    let (_, _, actual_w, actual_h) =
                                        get_win32_client_screen_rect(pop_hwnd)
                                            .unwrap_or((0, 0, pop_phys_w, pop_phys_h));
                                    let exp_w = actual_w.max(1) as u32;
                                    let exp_h = actual_h.max(1) as u32;
                                    p.expected_size = (exp_w, exp_h);
                                    let _ = p.browser.set_bounds(0, 0, exp_w, exp_h);
                                    if ready {
                                        cache_entry = Some((p.ext_id.clone(), clamped_w, clamped_h));
                                        if p.cloaked {
                                            if !size_changed {
                                                reveal_now = true;
                                            } else {
                                                // Let Chromium composite 2 frames at the exact
                                                // final dimensions while cloaked, then uncloak once.
                                                let dl = std::time::Instant::now()
                                                    + Duration::from_millis(36);
                                                p.pending_uncloak_deadline = Some(dl);
                                                reveal_deadline = Some(dl);
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some((eid, cw, ch)) = cache_entry {
                                st.ext_popup_size_cache.insert(eid, (cw, ch));
                            }
                            if reveal_now {
                                st.reveal_ext_popup_now();
                            } else if let Some(dl) = reveal_deadline {
                                if next_cef_pump > dl {
                                    next_cef_pump = dl;
                                }
                            }
                        }
                    }
                    CefCallbackEvent::PrismDownloadHandoffResult {
                        download_id,
                        accepted,
                        filename,
                        url,
                        reason: _,
                    } => {
                        cef_runtime::resolve_pending_before_download_cef(download_id, accepted);
                        if accepted {
                            if let Some(st) = windows.get(&wid) {
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &serde_json::json!({
                                        "prism_download_handoff": {
                                            "filename": filename,
                                            "url": url,
                                        }
                                    }),
                                );
                            }
                        }
                    }
                    CefCallbackEvent::ReloadActiveTab { bypass_cache } => {
                        if let Some(st) = windows.get_mut(&wid) {
                            reload_active_tab_checked(
                                wid,
                                st,
                                &shared_shell,
                                bind_port,
                                bypass_cache,
                                &proxy,
                            );
                        }
                    }
                    CefCallbackEvent::OpenExtensionUrl { url } => {
                        let trimmed = url.trim();
                        let allowed_url = if trimmed.starts_with("chrome-extension://")
                            && !trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
                        {
                            Some(trimmed.to_string())
                        } else {
                            check_navigation_policy(trimmed, &shared_shell).ok()
                        };
                        if let Some(target_url) = allowed_url {
                            if let Some(st) = windows.get_mut(&wid) {
                                st.close_ext_popup();
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &serde_json::json!({
                                        "new_tab_url": target_url,
                                        "new_tab_background": false
                                    }),
                                );
                            }
                        }
                    }
                    CefCallbackEvent::AdBlocked {
                        tab_id,
                        blocked_url,
                        domain,
                    } => {
                        if tab_id == 0 || tab_id == FLOATING_POPOVER_TAB_ID {
                            return;
                        }
                        if let Some(st) = windows.get_mut(&wid) {
                            let entry = st
                                .blocked_ads_by_tab
                                .entry(tab_id)
                                .or_insert_with(|| (0, Vec::new()));
                            entry.0 = entry.0.saturating_add(1);
                            let label: String = if !domain.trim().is_empty() {
                                domain.trim().chars().take(120).collect()
                            } else {
                                blocked_url.trim().chars().take(120).collect()
                            };
                            if !label.is_empty() && !entry.1.contains(&label) {
                                if entry.1.len() >= 25 {
                                    entry.1.remove(0);
                                }
                                entry.1.push(label);
                            }
                            let now = std::time::Instant::now();
                            let sync_due = entry.0 == 1
                                || st
                                    .last_adblock_sync_at
                                    .map(|t| now.saturating_duration_since(t) >= Duration::from_millis(150))
                                    .unwrap_or(true);
                            if sync_due {
                                st.last_adblock_sync_at = Some(now);
                                let payload = serde_json::json!({
                                    "adblock_tab_stats": {
                                        "tab_id": tab_id,
                                        "count": entry.0,
                                        "recent": entry.1
                                    }
                                });
                                emit_ui_sync(&st.ui_browser, &payload);
                                if let Some(ref fp) = st.floating_popover {
                                    if fp.visible {
                                        emit_ui_sync(&fp.browser, &payload);
                                    }
                                }
                            }
                        }
                    }
                    CefCallbackEvent::PasswordFormSubmitted {
                        tab_id,
                        origin,
                        domain,
                        username,
                        password,
                        is_registration,
                    } => {
                        // Only accept password save prompts from the currently active, visible web tab
                        // (prevents background tabs or hidden frames from spoofing a save popover).
                        let is_active_visible_tab = windows
                            .get(&wid)
                            .is_some_and(|st| st.web_visible && st.active_tab_id == tab_id);
                        if !is_active_visible_tab {
                            return;
                        }
                        let secret_pw = password;
                        let Some(norm_dom) = crate::api_v3::normalize_vault_domain(&domain) else {
                            return;
                        };
                        if norm_dom.is_empty() || secret_pw.is_empty() {
                            return;
                        }
                        let prompt_meta: Option<(u32, bool, Option<String>)> = {
                            let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                            // Strictly respect Private Browsing mode: zero vault queries, zero save
                            // prompts, and zero profile/domain persistence on disk.
                            if shell.private_browsing_active {
                                None
                            } else if crate::api_v3::vault_domain_matches_never_save(
                                &norm_dom,
                                &shell.roaming.profile.password_never_save_domains,
                            ) {
                                // Immediate short-circuit when user opted out for this domain (zero vault query, zero popup).
                                None
                            } else {
                                let check = shell
                                    .vault
                                    .credentials()
                                    .ok()
                                    .map(|creds| {
                                        crate::api_v3::classify_password_form_submission(
                                            creds,
                                            &norm_dom,
                                            &username,
                                            secret_pw.as_str(),
                                        )
                                    })
                                    .unwrap_or(crate::api_v3::PasswordPromptCheck::SaveNew);
                                match check {
                                    crate::api_v3::PasswordPromptCheck::AlreadySavedExact => None,
                                    crate::api_v3::PasswordPromptCheck::UpdateExisting {
                                        existing_id,
                                    } => Some((
                                        shell
                                            .roaming
                                            .profile
                                            .password_dismiss_counts
                                            .get(&norm_dom)
                                            .copied()
                                            .unwrap_or(0),
                                        true,
                                        Some(existing_id),
                                    )),
                                    crate::api_v3::PasswordPromptCheck::SaveNew => Some((
                                        shell
                                            .roaming
                                            .profile
                                            .password_dismiss_counts
                                            .get(&norm_dom)
                                            .copied()
                                            .unwrap_or(0),
                                        false,
                                        None,
                                    )),
                                }
                            }
                        };
                        if let Some((dismiss_count, is_update, existing_id)) = prompt_meta {
                            if let Some(st) = windows.get(&wid) {
                                let pw_len = secret_pw.len();
                                let prompt_id = crate::api_v3::register_pending_password_prompt(
                                    norm_dom.clone(),
                                    origin.clone(),
                                    username.clone(),
                                    secret_pw,
                                );
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &serde_json::json!({
                                        "password_save_prompt": {
                                            "tab_id": tab_id,
                                            "prompt_id": prompt_id,
                                            "domain": norm_dom,
                                            "origin": origin,
                                            "username": username,
                                            "password_len": pw_len,
                                            "is_registration": is_registration,
                                            "is_update": is_update,
                                            "existing_id": existing_id,
                                            "dismiss_count": dismiss_count,
                                            "suggest_never": dismiss_count >= 6
                                        }
                                    }),
                                );
                            }
                        }
                    }
                    CefCallbackEvent::PermissionRequested {
                        tab_id,
                        prompt_id,
                        origin,
                        kinds,
                    } => {
                        let is_active_visible_tab = windows
                            .get(&wid)
                            .is_some_and(|st| st.web_visible && st.active_tab_id == tab_id);
                        if !is_active_visible_tab {
                            let _ =
                                cef_runtime::cef_resolve_permission_prompt(prompt_id, "dismiss");
                            return;
                        }
                        if let Some(st) = windows.get(&wid) {
                            emit_ui_sync(
                                &st.ui_browser,
                                &serde_json::json!({
                                    "permission_prompt": {
                                        "tab_id": tab_id,
                                        "prompt_id": prompt_id,
                                        "origin": origin,
                                        "kinds": kinds,
                                    }
                                }),
                            );
                        }
                    }
                    CefCallbackEvent::HidChooserRequested {
                        tab_id,
                        origin,
                        req_id,
                        devices,
                    } => {
                        let Some(st) = windows.get(&wid) else {
                            return;
                        };
                        let Some(TabBrowser::Cef(browser)) = st.tab_browsers.get(&tab_id) else {
                            return;
                        };
                        let shown = st.web_visible
                            && st.active_tab_id == tab_id
                            && browser.main_frame_origin() == origin;
                        if !shown {
                            browser.send_hid_reply(&origin, &serde_json::json!({ "req_id": req_id }));
                            return;
                        }
                        let listed: Vec<serde_json::Value> = devices
                            .iter()
                            .map(|d| {
                                serde_json::json!({
                                    "name": d.name,
                                    "id": format!("{:04X}:{:04X}", d.vendor_id, d.product_id),
                                })
                            })
                            .collect();
                        let prompt_id = cef_runtime::next_permission_prompt_id();
                        crate::device_chooser::register_request(
                            prompt_id,
                            tab_id,
                            origin.clone(),
                            req_id,
                            devices,
                        );
                        emit_ui_sync(
                            &st.ui_browser,
                            &serde_json::json!({
                                "permission_prompt": {
                                    "tab_id": tab_id,
                                    "prompt_id": prompt_id,
                                    "origin": origin,
                                    "kinds": ["web_hid"],
                                    "devices": listed,
                                }
                            }),
                        );
                    }
                    CefCallbackEvent::ExternalProtocolRequested {
                        tab_id,
                        url,
                        scheme,
                        origin,
                    } => {
                        let is_eligible_tab = windows.get(&wid).is_some_and(|st| {
                            tab_id == 0 || (st.web_visible && st.active_tab_id == tab_id)
                        });
                        if !is_eligible_tab {
                            return;
                        }
                        if let Some(st) = windows.get_mut(&wid) {
                            let _ = handle_external_protocol_request(
                                st, tab_id, url, scheme, origin, &root_dir,
                            );
                        }
                    }
                    CefCallbackEvent::ChromeWebStoreRequest {
                        tab_id,
                        req_id,
                        op,
                        ext_id,
                        enabled,
                    } => {
                        let (root, pinned, is_fr) = {
                            let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                            (
                                shell.roaming.root_dir().to_path_buf(),
                                shell.roaming.profile.pinned_extensions.clone(),
                                shell.roaming.profile.language == "fr",
                            )
                        };
                        match op.as_str() {
                            "get_all" => {
                                let list: Vec<serde_json::Value> =
                                    extensions::list_extensions(&root, &pinned)
                                        .iter()
                                        .map(extension_info_to_cws_management_json)
                                        .collect();
                                if let Some(st) = windows.get(&wid) {
                                    send_cws_reply_to_tab(
                                        st,
                                        tab_id,
                                        &serde_json::json!({
                                            "req_id": req_id,
                                            "ok": true,
                                            "extensions": list,
                                        }),
                                    );
                                }
                            }
                            "status" => {
                                let all = extensions::list_extensions(&root, &pinned);
                                let found = all.iter().find(|e| {
                                    e.id.eq_ignore_ascii_case(&ext_id)
                                        || e.runtime_id
                                            .as_deref()
                                            .is_some_and(|r| r.eq_ignore_ascii_case(&ext_id))
                                });
                                let status = match found {
                                    Some(e) if e.enabled => "enabled",
                                    Some(_) => "disabled",
                                    None => "installable",
                                };
                                if let Some(st) = windows.get(&wid) {
                                    send_cws_reply_to_tab(
                                        st,
                                        tab_id,
                                        &serde_json::json!({
                                            "req_id": req_id,
                                            "ok": true,
                                            "status": status,
                                        }),
                                    );
                                }
                            }
                            "install" => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    if st
                                        .ext_popup
                                        .as_ref()
                                        .is_some_and(|p| p.ext_id.eq_ignore_ascii_case(&ext_id))
                                    {
                                        st.close_ext_popup();
                                    }
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({
                                            "cws_toast": if is_fr {
                                                "Installation de l'extension..."
                                            } else {
                                                "Installing extension..."
                                            }
                                        }),
                                    );
                                }
                                let tx_proxy = proxy.clone();
                                let bg_root = root.clone();
                                let bg_pinned = pinned.clone();
                                let bg_ext_id = ext_id.clone();
                                let bg_req_id = req_id.clone();
                                if let Err(err) = std::thread::Builder::new()
                                    .name("sg-cws-install".to_string())
                                    .spawn(move || {
                                        if cef_runtime::is_dynamic_extensions_active() {
                                            let enabled_path =
                                                extensions::enabled_extensions_dir(&bg_root)
                                                    .join(&bg_ext_id);
                                            if enabled_path.is_dir() {
                                                let _ = cef_runtime::dynamic_unload_extension_cef(
                                                    &bg_root,
                                                    &bg_ext_id,
                                                    &enabled_path,
                                                    false,
                                                );
                                            }
                                        }
                                        let mut result = extensions::install_from_chrome_web_store(
                                            &bg_root,
                                            &bg_ext_id,
                                            &bg_pinned,
                                        );
                                        if let Ok(ref mut info) = result {
                                            if cef_runtime::is_dynamic_extensions_active() {
                                                if let Ok(rt_id) =
                                                    cef_runtime::dynamic_load_extension_cef(
                                                        &bg_root,
                                                        &info.id,
                                                        std::path::Path::new(&info.install_path),
                                                        false,
                                                    )
                                                {
                                                    info.runtime_id = Some(rt_id);
                                                }
                                            }
                                        }
                                        let _ = tx_proxy.send_event(WinEvent::CefCallback(
                                            wid,
                                            CefCallbackEvent::ChromeWebStoreInstallFinished {
                                                tab_id,
                                                req_id: bg_req_id,
                                                ext_id: bg_ext_id,
                                                result,
                                            },
                                        ));
                                    })
                                {
                                    if let Some(st) = windows.get(&wid) {
                                        send_cws_reply_to_tab(
                                            st,
                                            tab_id,
                                            &serde_json::json!({
                                                "req_id": req_id,
                                                "ok": false,
                                                "error": format!("Failed to spawn installer thread: {}", err),
                                            }),
                                        );
                                    }
                                }
                            }
                            "uninstall" => {
                                let ext_name = extensions::list_extensions(&root, &pinned)
                                    .into_iter()
                                    .find(|e| e.id.eq_ignore_ascii_case(&ext_id))
                                    .map(|e| e.name)
                                    .unwrap_or_else(|| ext_id.clone());
                                if let Some(st) = windows.get_mut(&wid) {
                                    if st
                                        .ext_popup
                                        .as_ref()
                                        .is_some_and(|p| p.ext_id.eq_ignore_ascii_case(&ext_id))
                                    {
                                        st.close_ext_popup();
                                    }
                                }
                                let tx_proxy = proxy.clone();
                                let bg_root = root.clone();
                                let bg_ext_id = ext_id.clone();
                                let bg_ext_name = ext_name.clone();
                                let bg_req_id = req_id.clone();
                                if let Err(err) = std::thread::Builder::new()
                                    .name("sg-cws-ext-op".to_string())
                                    .spawn(move || {
                                        if cef_runtime::is_dynamic_extensions_active() {
                                            let enabled_path =
                                                extensions::enabled_extensions_dir(&bg_root)
                                                    .join(&bg_ext_id);
                                            if enabled_path.is_dir() {
                                                let _ = cef_runtime::dynamic_unload_extension_cef(
                                                    &bg_root,
                                                    &bg_ext_id,
                                                    &enabled_path,
                                                    false,
                                                );
                                            }
                                        }
                                        let result =
                                            extensions::remove_extension(&bg_root, &bg_ext_id);
                                        let _ = tx_proxy.send_event(WinEvent::CefCallback(
                                            wid,
                                            CefCallbackEvent::ChromeWebStoreOpFinished {
                                                tab_id,
                                                req_id: bg_req_id,
                                                op: "uninstall".to_string(),
                                                ext_id: bg_ext_id,
                                                ext_name: bg_ext_name,
                                                enabled: false,
                                                result,
                                            },
                                        ));
                                    })
                                {
                                    if let Some(st) = windows.get(&wid) {
                                        send_cws_reply_to_tab(
                                            st,
                                            tab_id,
                                            &serde_json::json!({
                                                "req_id": req_id,
                                                "ok": false,
                                                "error": format!("Failed to spawn uninstall thread: {}", err),
                                            }),
                                        );
                                    }
                                }
                            }
                            "set_enabled" => {
                                if !enabled {
                                    if let Some(st) = windows.get_mut(&wid) {
                                        if st
                                            .ext_popup
                                            .as_ref()
                                            .is_some_and(|p| p.ext_id.eq_ignore_ascii_case(&ext_id))
                                        {
                                            st.close_ext_popup();
                                        }
                                    }
                                }
                                let tx_proxy = proxy.clone();
                                let bg_root = root.clone();
                                let bg_ext_id = ext_id.clone();
                                let bg_req_id = req_id.clone();
                                if let Err(err) = std::thread::Builder::new()
                                    .name("sg-cws-ext-op".to_string())
                                    .spawn(move || {
                                        if !enabled && cef_runtime::is_dynamic_extensions_active() {
                                            let enabled_path =
                                                extensions::enabled_extensions_dir(&bg_root)
                                                    .join(&bg_ext_id);
                                            if enabled_path.is_dir() {
                                                let _ = cef_runtime::dynamic_unload_extension_cef(
                                                    &bg_root,
                                                    &bg_ext_id,
                                                    &enabled_path,
                                                    false,
                                                );
                                            }
                                        }
                                        let result = extensions::set_extension_enabled(
                                            &bg_root,
                                            &bg_ext_id,
                                            enabled,
                                        );
                                        if result.is_ok()
                                            && enabled
                                            && cef_runtime::is_dynamic_extensions_active()
                                        {
                                            let enabled_path =
                                                extensions::enabled_extensions_dir(&bg_root)
                                                    .join(&bg_ext_id);
                                            let _ = cef_runtime::dynamic_load_extension_cef(
                                                &bg_root,
                                                &bg_ext_id,
                                                &enabled_path,
                                                false,
                                            );
                                        }
                                        let _ = tx_proxy.send_event(WinEvent::CefCallback(
                                            wid,
                                            CefCallbackEvent::ChromeWebStoreOpFinished {
                                                tab_id,
                                                req_id: bg_req_id,
                                                op: "set_enabled".to_string(),
                                                ext_id: bg_ext_id,
                                                ext_name: String::new(),
                                                enabled,
                                                result,
                                            },
                                        ));
                                    })
                                {
                                    if let Some(st) = windows.get(&wid) {
                                        send_cws_reply_to_tab(
                                            st,
                                            tab_id,
                                            &serde_json::json!({
                                                "req_id": req_id,
                                                "ok": false,
                                                "error": format!("Failed to spawn extension toggle thread: {}", err),
                                            }),
                                        );
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    CefCallbackEvent::ChromeWebStoreOpFinished {
                        tab_id,
                        req_id,
                        op,
                        ext_id,
                        ext_name,
                        enabled,
                        result,
                    } => {
                        let is_fr = shared_shell
                            .lock()
                            .map(|s| s.roaming.profile.language == "fr")
                            .unwrap_or(false);
                        match (op.as_str(), result) {
                            ("uninstall", Ok(())) => {
                                {
                                    let mut shell =
                                        shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                                    shell
                                        .roaming
                                        .profile
                                        .pinned_extensions
                                        .retain(|p| !p.eq_ignore_ascii_case(&ext_id));
                                    shell.roaming.schedule_save_profile();
                                }
                                extensions::invalidate_extensions_cache();
                                bump_state_revision();
                                let toast_msg = if is_fr {
                                    format!("Extension « {} » supprimée", ext_name)
                                } else {
                                    format!("Extension \"{}\" removed", ext_name)
                                };
                                for (&w_id, wst) in &windows {
                                    if w_id == wid {
                                        emit_ui_sync(
                                            &wst.ui_browser,
                                            &serde_json::json!({
                                                "extensions_changed": true,
                                                "cws_toast": toast_msg,
                                            }),
                                        );
                                        send_cws_reply_to_tab(
                                            wst,
                                            tab_id,
                                            &serde_json::json!({
                                                "req_id": req_id,
                                                "ok": true,
                                                "status": "installable",
                                                "uninstalled_id": ext_id,
                                            }),
                                        );
                                    } else {
                                        emit_ui_sync(
                                            &wst.ui_browser,
                                            &serde_json::json!({
                                                "extensions_changed": true,
                                            }),
                                        );
                                    }
                                }
                            }
                            ("set_enabled", Ok(())) => {
                                extensions::invalidate_extensions_cache();
                                bump_state_revision();
                                let reply = if enabled {
                                    serde_json::json!({
                                        "req_id": req_id,
                                        "ok": true,
                                        "status": "enabled",
                                        "enabled_id": ext_id,
                                    })
                                } else {
                                    serde_json::json!({
                                        "req_id": req_id,
                                        "ok": true,
                                        "status": "disabled",
                                        "disabled_id": ext_id,
                                    })
                                };
                                for (&w_id, wst) in &windows {
                                    emit_ui_sync(
                                        &wst.ui_browser,
                                        &serde_json::json!({ "extensions_changed": true }),
                                    );
                                    if w_id == wid {
                                        send_cws_reply_to_tab(wst, tab_id, &reply);
                                    }
                                }
                            }
                            (_, Err(err)) => {
                                if let Some(st) = windows.get(&wid) {
                                    send_cws_reply_to_tab(
                                        st,
                                        tab_id,
                                        &serde_json::json!({
                                            "req_id": req_id,
                                            "ok": false,
                                            "error": err,
                                        }),
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                    CefCallbackEvent::ChromeWebStoreInstallFinished {
                        tab_id,
                        req_id,
                        ext_id: _,
                        result,
                    } => {
                        let is_fr = shared_shell
                            .lock()
                            .map(|s| s.roaming.profile.language == "fr")
                            .unwrap_or(false);
                        match result {
                            Ok(mut info) => {
                                {
                                    let mut shell =
                                        shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                                    if !shell
                                        .roaming
                                        .profile
                                        .pinned_extensions
                                        .iter()
                                        .any(|p| p.eq_ignore_ascii_case(&info.id))
                                    {
                                        shell
                                            .roaming
                                            .profile
                                            .pinned_extensions
                                            .push(info.id.clone());
                                        let _ = shell.roaming.save_profile();
                                    }
                                }
                                info.pinned = true;
                                extensions::invalidate_extensions_cache();
                                bump_state_revision();
                                let toast_msg = if is_fr {
                                    format!("Extension « {} » installée", info.name)
                                } else {
                                    format!("Extension \"{}\" installed", info.name)
                                };
                                let reply = serde_json::json!({
                                    "req_id": req_id,
                                    "ok": true,
                                    "status": "enabled",
                                    "extension": extension_info_to_cws_management_json(&info),
                                });
                                for (&w_id, wst) in &windows {
                                    if w_id == wid {
                                        emit_ui_sync(
                                            &wst.ui_browser,
                                            &serde_json::json!({
                                                "extensions_changed": true,
                                                "cws_toast": toast_msg,
                                            }),
                                        );
                                        send_cws_reply_to_tab(wst, tab_id, &reply);
                                    } else {
                                        emit_ui_sync(
                                            &wst.ui_browser,
                                            &serde_json::json!({ "extensions_changed": true }),
                                        );
                                    }
                                }
                            }
                            Err(err) => {
                                let err_toast = if is_fr {
                                    format!("Échec de l'installation : {}", err)
                                } else {
                                    format!("Extension install failed: {}", err)
                                };
                                if let Some(st) = windows.get(&wid) {
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({ "cws_toast": err_toast }),
                                    );
                                    send_cws_reply_to_tab(
                                        st,
                                        tab_id,
                                        &serde_json::json!({
                                            "req_id": req_id,
                                            "ok": false,
                                            "error": err,
                                        }),
                                    );
                                }
                            }
                        }
                    }
                    CefCallbackEvent::ExtensionTabCapturePcm {
                        session_id,
                        sample_rate,
                        channels,
                        pcm_b64,
                    } => {
                        if let Ok(payload) = serde_json::to_string(&serde_json::json!({
                            "sessionId": session_id,
                            "sampleRate": sample_rate,
                            "channels": channels,
                            "pcm": pcm_b64,
                        })) {
                            for st in windows.values() {
                                if let Some(ref p) = st.ext_popup {
                                    p.browser.send_tab_capture_pcm(&payload);
                                }
                                for (tid, b) in &st.tab_browsers {
                                    if let TabBrowser::Cef(cb) = b {
                                        let is_ext_tab = st.tab_last_urls.get(tid).is_some_and(|u| {
                                            u.len() >= 19
                                                && u.as_bytes()[..19]
                                                    .eq_ignore_ascii_case(b"chrome-extension://")
                                        });
                                        if is_ext_tab {
                                            cb.send_tab_capture_pcm(&payload);
                                        }
                                    }
                                }
                            }
                            cef_runtime::send_tab_capture_pcm_to_standalone_ext_popups(&payload);
                            let soon = std::time::Instant::now() + Duration::from_millis(12);
                            if next_cef_pump > soon {
                                next_cef_pump = soon;
                            }
                        }
                    }
                    CefCallbackEvent::SetTabAudioMuted { tab_id, muted } => {
                        let mut applied = false;
                        if tab_id != 0 {
                            for st in windows.values_mut() {
                                if let Some(b) = st.tab_browsers.get(&tab_id) {
                                    b.set_audio_muted(muted);
                                    st.tab_audio_muted.insert(tab_id, muted);
                                    if let Ok(mut shell) = shared_shell.lock() {
                                        shell.media_sessions.update_tab(tab_id, |sess| {
                                            sess.is_muted = muted;
                                        });
                                    }
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &UiAudioMutedSync {
                                            tab_id,
                                            audio_muted: muted,
                                        },
                                    );
                                    applied = true;
                                    break;
                                }
                            }
                        }
                        if !applied {
                            let target_wid = if windows.contains_key(&wid) {
                                Some(wid)
                            } else {
                                windows.keys().next().copied()
                            };
                            if let Some(st) = target_wid.and_then(|k| windows.get_mut(&k)) {
                                let target_id = st.active_tab_id;
                                if let Some(b) = st.tab_browsers.get(&target_id) {
                                    b.set_audio_muted(muted);
                                    st.tab_audio_muted.insert(target_id, muted);
                                    if let Ok(mut shell) = shared_shell.lock() {
                                        shell.media_sessions.update_tab(target_id, |sess| {
                                            sess.is_muted = muted;
                                        });
                                    }
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &UiAudioMutedSync {
                                            tab_id: target_id,
                                            audio_muted: muted,
                                        },
                                    );
                                }
                            }
                        }
                    }
                    CefCallbackEvent::NavigationStateChanged {
                        tab_id,
                        can_go_back,
                        can_go_forward,
                        is_loading,
                    } => {
                        if tab_id == 0 {
                            return;
                        }
                        if let Some(st) = windows.get_mut(&wid) {
                            if !st.tab_browsers.contains_key(&tab_id) {
                                st.loading_tabs.remove(&tab_id);
                                st.tab_is_loading.remove(&tab_id);
                                return;
                            }
                            let prev_loading =
                                st.tab_is_loading.insert(tab_id, is_loading).unwrap_or(false);
                            if is_loading {
                                st.loading_tabs.insert(tab_id);
                                last_activity_at = std::time::Instant::now();
                                let soon =
                                    last_activity_at + Duration::from_millis(LOADING_CEF_PUMP_MS);
                                if next_cef_pump > soon {
                                    next_cef_pump = soon;
                                }
                            } else {
                                st.loading_tabs.remove(&tab_id);
                            }
                            let nav = st
                                .tab_nav_history
                                .entry(tab_id)
                                .or_insert_with(TabNavHistory::new_with_home);
                            nav.cef_can_go_back = can_go_back;
                            nav.cef_can_go_forward = can_go_forward;
                            if tab_id == st.active_tab_id || prev_loading != is_loading {
                                emit_tab_nav_state(st, tab_id);
                            }
                        }
                    }
                    CefCallbackEvent::AudioPlayingChanged { tab_id, audible } => {
                        if tab_id == 0 || tab_id == FLOATING_POPOVER_TAB_ID {
                            return;
                        }
                        if audible {
                            audible_tabs.insert((wid, tab_id));
                            if eco_qos_currently_applied {
                                let _ = set_win32_process_eco_qos(false);
                                eco_qos_currently_applied = false;
                                last_eco_qos_refresh_at = std::time::Instant::now();
                            }
                        } else {
                            audible_tabs.remove(&(wid, tab_id));
                        }
                        if let Some(st) = windows.get_mut(&wid) {
                            if audible {
                                unfreeze_tab_if_frozen(wid, st, tab_id, None, bind_port, &proxy);
                            }
                            let is_muted = st.tab_audio_muted.get(&tab_id).copied().unwrap_or(false);
                            let tab_url = st
                                .tab_last_urls
                                .get(&tab_id)
                                .cloned()
                                .unwrap_or_default();
                            let tab_title = st
                                .tab_last_titles
                                .get(&tab_id)
                                .cloned()
                                .unwrap_or_default();
                            let is_drm = st
                                .tab_browsers
                                .get(&tab_id)
                                .map(|b| b.is_drm())
                                .unwrap_or(false);
                            if let Ok(mut shell) = shared_shell.lock() {
                                if shell.media_sessions.get(tab_id).is_some() {
                                    shell.media_sessions.update_tab(tab_id, |existing| {
                                        existing.is_playing = audible;
                                        existing.is_muted = is_muted;
                                        if !tab_title.is_empty() {
                                            existing.title = tab_title;
                                        }
                                        if !tab_url.is_empty() {
                                            existing.origin = tab_url;
                                        }
                                    });
                                } else if audible {
                                    let mut sess = singularity_media::TabMediaSession::new(
                                        tab_id,
                                        tab_title,
                                        tab_url,
                                    );
                                    sess.is_playing = true;
                                    sess.is_muted = is_muted;
                                    sess.is_private = shell.private_browsing_active;
                                    sess.is_drm = is_drm;
                                    shell.media_sessions.register_or_update(sess);
                                }
                            }
                            emit_ui_sync(
                                &st.ui_browser,
                                &UiAudioPlayingSync { tab_id, audible },
                            );
                            sync_extension_workers_for_window(
                                st,
                                &audible_tabs,
                                wid,
                                bind_port,
                                true,
                            );
                        }
                    }
                    CefCallbackEvent::MediaProgressChanged {
                        tab_id,
                        url,
                        media_time_ms,
                        scroll_y,
                        paused: _,
                        reset,
                    } => {
                        if tab_id == 0 || tab_id == FLOATING_POPOVER_TAB_ID {
                            return;
                        }
                        let Some(st) = windows.get_mut(&wid) else {
                            return;
                        };
                        if !st.tab_browsers.contains_key(&tab_id) {
                            return;
                        }
                        let trusted_url = if !url.trim().is_empty() {
                            url
                        } else if let Some(u) = st
                            .tab_browsers
                            .get(&tab_id)
                            .and_then(read_live_http_url)
                            .or_else(|| st.tab_last_urls.get(&tab_id).cloned())
                        {
                            u
                        } else {
                            return;
                        };
                        let prev_sec = st.tab_media_times.get(&tab_id).copied().unwrap_or(0);
                        let prev_scroll = st.tab_scroll_ys.get(&tab_id).copied().unwrap_or(0);
                        let time_sec = (media_time_ms / 1000).min(864_000);
                        if reset && media_time_ms < 1000 {
                            st.tab_media_times_ms.remove(&tab_id);
                            st.tab_media_times.remove(&tab_id);
                        } else if media_time_ms >= 500 {
                            st.tab_media_times_ms.insert(tab_id, media_time_ms);
                            if time_sec >= 1 {
                                st.tab_media_times.insert(tab_id, time_sec);
                            }
                        }
                        if scroll_y > 0 {
                            st.tab_scroll_ys.insert(tab_id, scroll_y);
                        }
                        let should_sync_ui = reset
                            || (time_sec >= 1 && (prev_sec == 0 || time_sec.abs_diff(prev_sec) >= 15))
                            || (scroll_y > 0 && scroll_y.abs_diff(prev_scroll) >= 120);
                        if should_sync_ui {
                            emit_ui_sync(
                                &st.ui_browser,
                                &UiMediaStateSync {
                                    tab_id,
                                    media_time_sec: if reset && media_time_ms < 1000 {
                                        0
                                    } else {
                                        time_sec
                                    },
                                    scroll_y,
                                },
                            );
                        }
                        let media_flush_min = if reset {
                            Duration::from_secs(4)
                        } else if power_saver_mode {
                            Duration::from_secs(60)
                        } else {
                            Duration::from_secs(30)
                        };
                        let mut should_flush_checkpoint = false;
                        {
                            let mut shell = shared_shell
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            if !shell.private_browsing_active {
                                let meta_changed = shell.roaming.record_tab_media_progress(
                                    &trusted_url,
                                    media_time_ms,
                                    scroll_y,
                                    reset,
                                );
                                let saved_changed = shell.roaming.profile.restore_session
                                    && shell.roaming.update_saved_tab_media_progress(
                                        &trusted_url,
                                        time_sec,
                                        scroll_y,
                                    );
                                if (meta_changed || saved_changed)
                                    && last_media_disk_flush.elapsed() >= media_flush_min
                                {
                                    should_flush_checkpoint = true;
                                    if meta_changed {
                                        shell.roaming.schedule_save_tab_metadata();
                                    }
                                    if saved_changed {
                                        shell.roaming.schedule_save_profile();
                                    }
                                    last_media_disk_flush = std::time::Instant::now();
                                }
                            }
                        }
                        if should_flush_checkpoint && track_global_process_lifecycle {
                            let _ = st;
                            schedule_live_crash_checkpoint(&windows, &cfg_clone, &shared_shell);
                        }
                    }
                    CefCallbackEvent::LinkIntentCaptured {
                        tab_id,
                        kind,
                        href,
                        title,
                    } => {
                        if tab_id == 0 || tab_id == FLOATING_POPOVER_TAB_ID {
                            return;
                        }
                        if let Some(st) = windows.get_mut(&wid) {
                            if !st.web_visible || st.overlay_open || !st.tab_browsers.contains_key(&tab_id) {
                                return;
                            }
                            if href.len() > 2048 {
                                return;
                            }
                            let Ok((target_host, _)) = parse_http_url_authority(&href) else {
                                return;
                            };
                            if kind == "hover" && !st.is_private {
                                let first_party_host = st
                                    .tab_last_urls
                                    .get(&tab_id)
                                    .and_then(|u| parse_http_url_authority(u).ok())
                                    .map(|(h, _)| h)
                                    .unwrap_or_default();
                                if let Ok(mut shell) = shared_shell.try_lock() {
                                    let verdict = shell.core.speculation_gate.evaluate_speculation(
                                        singularity_core::SpeculationPurpose::Prefetch,
                                        &href,
                                        &target_host,
                                        &first_party_host,
                                        &shell.core.adblocker,
                                    );
                                    if matches!(verdict, singularity_core::SpeculationDecision::Allow { .. }) {
                                        let _ = shell.core.preconnect_pool.evaluate_link_intent(
                                            &target_host,
                                            singularity_core::HoverIntentSignal::MouseOver {
                                                dwell_ms: 80,
                                                velocity_px_per_sec: 100.0,
                                            },
                                        );
                                    }
                                }
                            }
                            let clean_title: String = title
                                .chars()
                                .filter(|c| !c.is_control())
                                .take(200)
                                .collect::<String>()
                                .trim()
                                .to_string();
                            st.tab_bg_intents.insert(
                                tab_id,
                                BgLinkIntent {
                                    kind,
                                    href,
                                    title: clean_title,
                                    at: std::time::Instant::now(),
                                },
                            );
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
                                    perform_tab_zoom(st, action_str, &shared_shell);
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
                                    let active_tid = st.active_tab_id;
                                    if let Some(b) = st.tab_browsers.get(&active_tid) {
                                        let next_muted = !b.is_audio_muted();
                                        b.set_audio_muted(next_muted);
                                        st.tab_audio_muted.insert(active_tid, next_muted);
                                        if let Ok(mut shell) = shared_shell.lock() {
                                            shell.media_sessions.update_tab(active_tid, |sess| {
                                                sess.is_muted = next_muted;
                                            });
                                        }
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &UiAudioMutedSync {
                                                tab_id: active_tid,
                                                audio_muted: next_muted,
                                            },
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
                                                        &UiShortcutSync {
                                                            shortcut: act,
                                                            shortcut_index: idx,
                                                        },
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
                    CefCallbackEvent::FindResult {
                        tab_id,
                        count,
                        active_match_ordinal,
                        final_update,
                    } => {
                        if let Some(st) = windows.get(&wid) {
                            if tab_id == st.active_tab_id {
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &UiFindResultSync {
                                        tab_id,
                                        find_result: UiFindResultPayload {
                                            count,
                                            active_match_ordinal,
                                            final_update,
                                        },
                                    },
                                );
                            }
                        }
                    }
                    CefCallbackEvent::StatusMessage { tab_id, value } => {
                        if let Some(st) = windows.get_mut(&wid) {
                            if tab_id == st.active_tab_id && st.last_status_message != value {
                                st.last_status_message = value.clone();
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &UiStatusMessageSync {
                                        tab_id,
                                        status_message: &value,
                                    },
                                );
                            }
                        }
                    }
                    CefCallbackEvent::LoadingProgress { tab_id, progress } => {
                        if let Some(st) = windows.get_mut(&wid) {
                            if tab_id == st.active_tab_id {
                                let now = std::time::Instant::now();
                                let should_emit = progress <= 0.01
                                    || progress >= 0.99
                                    || match st.last_loading_progress_emitted {
                                        None => true,
                                        Some((prev_tid, prev_p, prev_at)) => {
                                            prev_tid != tab_id
                                                || (progress - prev_p).abs() >= 0.05
                                                || now.saturating_duration_since(prev_at)
                                                    >= Duration::from_millis(60)
                                        }
                                    };
                                if should_emit {
                                    st.last_loading_progress_emitted = Some((tab_id, progress, now));
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &UiLoadingProgressSync {
                                            tab_id,
                                            loading_progress: progress,
                                        },
                                    );
                                }
                            }
                        }
                    }
                    CefCallbackEvent::PageStarted { tab_id, url } => {
                        if tab_id == FLOATING_POPOVER_TAB_ID {
                            return;
                        }
                        if tab_id == 0 {
                            if let Some(ref sm) = smoke_tracker {
                                sm.log(&format!("UI PageStarted: {}", url));
                            }
                            if !cef_runtime::is_exact_local_ui_origin(&url, bind_port)
                                && !url.trim().eq_ignore_ascii_case("about:blank")
                            {
                                eprintln!(
                                    "[singularity-ui] Self-healing ui_browser: unexpected main-frame navigation '{}' -> reloading local UI shell",
                                    sanitize_url_for_crash_or_log(&url, false)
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
                            if power_saver_mode {
                                if let Some(b) = st.tab_browsers.get(&tab_id) {
                                    b.evaluate_script(POWER_SAVER_TAB_ENABLE_JS);
                                }
                            }
                            let mut was_audible = false;
                            if let Ok(mut shell) = shared_shell.lock() {
                                shell.media_sessions.update_tab(tab_id, |sess| {
                                    if sess.is_playing {
                                        sess.is_playing = false;
                                        was_audible = true;
                                    }
                                });
                            }
                            if was_audible {
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &UiAudioPlayingSync {
                                        tab_id,
                                        audible: false,
                                    },
                                );
                            }
                            if st.blocked_ads_by_tab.remove(&tab_id).is_some() {
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &serde_json::json!({
                                        "adblock_tab_stats": {
                                            "tab_id": tab_id,
                                            "count": 0u32,
                                            "recent": []
                                        }
                                    }),
                                );
                            }
                            if try_auto_repair_google_cookie_mismatch(
                                wid,
                                st,
                                tab_id,
                                &url,
                                &shared_shell,
                                &mut last_google_cookie_mismatch_repair_at,
                                &mut google_cookie_mismatch_repair_count,
                                &proxy,
                            ) {
                                return;
                            }
                            if st
                                .tab_last_urls
                                .get(&tab_id)
                                .map(|prev| {
                                    canonical_tab_metadata_key(prev)
                                        != canonical_tab_metadata_key(&url)
                                })
                                .unwrap_or(false)
                            {
                                st.tab_media_times.remove(&tab_id);
                                st.tab_media_times_ms.remove(&tab_id);
                                st.tab_scroll_ys.remove(&tab_id);
                            }
                            st.tab_last_urls.insert(tab_id, url.clone());
                            st.tab_nav_history
                                .entry(tab_id)
                                .or_insert_with(TabNavHistory::new_with_home)
                                .record_url(&url);
                            let drm_service = if st
                                .tab_browsers
                                .get(&tab_id)
                                .map(|b| b.is_drm())
                                .unwrap_or(false)
                            {
                                crate::drm_webview::drm_service_label(&url)
                            } else {
                                None
                            };
                            emit_ui_sync(
                                &st.ui_browser,
                                &UiTabUrlSync {
                                    tab_id,
                                    url: &url,
                                    drm_service,
                                },
                            );
                            if tab_id == st.active_tab_id {
                                emit_tab_nav_state(st, tab_id);
                            }
                            apply_site_zoom_for_url(st, tab_id, &url, &shared_shell, true);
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
                            if try_auto_repair_google_cookie_mismatch(
                                wid,
                                st,
                                tab_id,
                                &url,
                                &shared_shell,
                                &mut last_google_cookie_mismatch_repair_at,
                                &mut google_cookie_mismatch_repair_count,
                                &proxy,
                            ) {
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
                                        canonical_tab_metadata_key(prev)
                                            != canonical_tab_metadata_key(&url)
                                    })
                                    .unwrap_or(false)
                                {
                                    st.tab_media_times.remove(&tab_id);
                                    st.tab_media_times_ms.remove(&tab_id);
                                    st.tab_scroll_ys.remove(&tab_id);
                                }
                                st.tab_last_urls.insert(tab_id, url.clone());
                                st.tab_nav_history
                                    .entry(tab_id)
                                    .or_insert_with(TabNavHistory::new_with_home)
                                    .record_url(&url);
                                let drm_service = if st
                                    .tab_browsers
                                    .get(&tab_id)
                                    .map(|b| b.is_drm())
                                    .unwrap_or(false)
                                {
                                    crate::drm_webview::drm_service_label(&url)
                                } else {
                                    None
                                };
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &UiTabUrlSync {
                                        tab_id,
                                        url: &url,
                                        drm_service,
                                    },
                                );
                                if tab_id == st.active_tab_id {
                                    emit_tab_nav_state(st, tab_id);
                                    if !cef_runtime::is_blocked_local_ipc_url(&url, bind_port) {
                                        sync_extension_workers_for_window(
                                            st,
                                            &audible_tabs,
                                            wid,
                                            bind_port,
                                            false,
                                        );
                                    }
                                }
                            }
                            apply_site_zoom_for_url(st, tab_id, &url, &shared_shell, false);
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
                        if tab_id == FLOATING_POPOVER_TAB_ID {
                            let mut respawn_spec: Option<FloatingPopoverOpenSpec> = None;
                            if let Some(st) = windows.get_mut(&wid) {
                                if let Some(ref mut fp) = st.floating_popover {
                                    let is_ok = (200..400).contains(&http_status);
                                    if is_ok {
                                        fp.ready = true;
                                        fp.non2xx_respawn_attempted = false;
                                        if fp.visible {
                                            if let Some((kind, payload)) = fp.pending_open.take() {
                                                if fp.pending_uncloak_deadline.is_some() {
                                                    fp.pending_uncloak_deadline = Some(
                                                        std::time::Instant::now()
                                                            + Duration::from_millis(700),
                                                    );
                                                }
                                                dispatch_floating_popover_open(
                                                    &fp.browser,
                                                    &kind,
                                                    &payload,
                                                    fp.reveal_seq,
                                                );
                                            }
                                        } else {
                                            fp.pending_open = None;
                                            fp.pending_uncloak_deadline = None;
                                            let hwnd = fp.window.hwnd() as *mut core::ffi::c_void;
                                            set_win32_window_cloaked(hwnd, true);
                                            let _ = fp.browser.set_visible(false);
                                            hide_floating_popover_win32(hwnd);
                                        }
                                    } else {
                                        fp.ready = false;
                                        crate::crash_guard::record_runtime_diagnostic(
                                            "floating_popover_non2xx",
                                            &format!(
                                                "kind={} http_status={} retry_used={}",
                                                fp.current_kind,
                                                http_status,
                                                fp.non2xx_respawn_attempted
                                            ),
                                        );
                                        if fp.visible && !fp.non2xx_respawn_attempted {
                                            respawn_spec = fp.last_open_spec.clone().or_else(|| {
                                                fp.pending_open.clone().map(|(kind, payload)| {
                                                    FloatingPopoverOpenSpec {
                                                        kind,
                                                        payload,
                                                        pos: fp.expected_pos,
                                                        size: fp.expected_size,
                                                        auto_dismiss: fp.auto_dismiss,
                                                    }
                                                })
                                            });
                                        } else {
                                            fp.pending_open = None;
                                            fp.pending_uncloak_deadline = None;
                                            let hwnd = fp.window.hwnd() as *mut core::ffi::c_void;
                                            set_win32_window_cloaked(hwnd, true);
                                            let _ = fp.browser.set_visible(false);
                                            hide_floating_popover_win32(hwnd);
                                        }
                                    }
                                }
                                if let Some(spec) = respawn_spec {
                                    st.close_floating_popover();
                                    if let Some(mut fp) = spawn_floating_popover_state(
                                        elwt,
                                        wid,
                                        st,
                                        bind_port,
                                        &cfg_clone,
                                        &proxy,
                                        &ui_shell_ctx,
                                        &shared_shell,
                                        &download_resolver,
                                        spec.clone(),
                                        true,
                                        false,
                                    ) {
                                        let hwnd = fp.window.hwnd() as *mut core::ffi::c_void;
                                        let (px, py) = spec.pos;
                                        let (tw, th) = (spec.size.0.max(1), spec.size.1.max(1));
                                        set_win32_window_cloaked(hwnd, true);
                                        enforce_floating_popover_style_win32(hwnd);
                                        set_floating_popover_bounds_win32(hwnd, px, py, tw, th);
                                        let _ = fp.browser.set_bounds(0, 0, tw, th);
                                        fp.visible = true;
                                        fp.reveal_seq = 1;
                                        fp.pending_uncloak_deadline = Some(
                                            std::time::Instant::now() + Duration::from_millis(3500),
                                        );
                                        show_floating_popover_noactivate(hwnd);
                                        let _ = fp.browser.set_visible(true);
                                        st.floating_popover = Some(fp);
                                        next_cef_pump = std::time::Instant::now();
                                    }
                                }
                            }
                            return;
                        }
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
                            if try_auto_repair_google_cookie_mismatch(
                                wid,
                                st,
                                tab_id,
                                &final_url,
                                &shared_shell,
                                &mut last_google_cookie_mismatch_repair_at,
                                &mut google_cookie_mismatch_repair_count,
                                &proxy,
                            ) {
                                return;
                            }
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
                                let now_ts = unix_now();
                                shell.roaming.record_history_in_memory("", &final_url);
                                if let Some(visit_id) = shell.history_store.record_visit(
                                    &final_url,
                                    "",
                                    crate::history_store::VisitTransitionType::Link,
                                    None,
                                    None,
                                    None,
                                    now_ts,
                                ) {
                                    shell.schedule_append_history_wal(visit_id);
                                }
                                if shell.bookmarks_store.record_visit_by_url(&final_url, now_ts) {
                                    bookmarks_dirty = true;
                                }
                                history_dirty = true;
                                if last_history_disk_flush.elapsed() >= Duration::from_secs(30) {
                                    shell.roaming.schedule_save_profile();
                                    shell.schedule_save_history_store();
                                    if bookmarks_dirty {
                                        shell.schedule_save_bookmarks_store();
                                        bookmarks_dirty = false;
                                    }
                                    history_dirty = false;
                                    last_history_disk_flush = std::time::Instant::now();
                                }
                            }
                            if let Some((cnt, recent)) = st.blocked_ads_by_tab.get(&tab_id) {
                                if *cnt > 0 {
                                    let payload = serde_json::json!({
                                        "adblock_tab_stats": {
                                            "tab_id": tab_id,
                                            "count": *cnt,
                                            "recent": recent
                                        }
                                    });
                                    emit_ui_sync(&st.ui_browser, &payload);
                                    st.last_adblock_sync_at = Some(std::time::Instant::now());
                                }
                            }
                            emit_ui_sync(
                                &st.ui_browser,
                                &UiTabUrlSync {
                                    tab_id,
                                    url: &final_url,
                                    drm_service: None,
                                },
                            );
                        }
                    }
                    CefCallbackEvent::TitleChanged { tab_id, title } => {
                        if let Some(st) = windows.get_mut(&wid) {
                            if tab_id == 0 || tab_id == FLOATING_POPOVER_TAB_ID {
                                return;
                            }
                            let live_url = st
                                .tab_browsers
                                .get(&tab_id)
                                .and_then(read_live_http_url)
                                .or_else(|| st.tab_last_urls.get(&tab_id).cloned());
                            let mut effective_title = title.clone();
                            if let Some(ref u) = live_url {
                                let canon_u = canonical_tab_metadata_key(u);
                                let is_placeholder = is_placeholder_tab_title(u, &title);
                                if is_placeholder {
                                    let existing_real = st
                                        .tab_last_title_urls
                                        .get(&tab_id)
                                        .filter(|prev_key| *prev_key == &canon_u)
                                        .and_then(|_| st.tab_last_titles.get(&tab_id))
                                        .filter(|prev_t| !is_placeholder_tab_title(u, prev_t))
                                        .cloned();
                                    let cached_real = existing_real.or_else(|| {
                                        shared_shell
                                            .lock()
                                            .ok()
                                            .and_then(|s| s.roaming.lookup_tab_title(u).map(str::to_string))
                                    });
                                    if let Some(real_t) = cached_real {
                                        effective_title = real_t;
                                        st.tab_last_titles.insert(tab_id, effective_title.clone());
                                        st.tab_last_title_urls.insert(tab_id, canon_u.clone());
                                    }
                                } else {
                                    st.tab_last_titles.insert(tab_id, title.clone());
                                    st.tab_last_title_urls.insert(tab_id, canon_u);
                                }
                                let url_changed = st.tab_last_urls.get(&tab_id).map(String::as_str)
                                    != Some(u.as_str());
                                if url_changed {
                                    st.tab_last_urls.insert(tab_id, u.clone());
                                    st.tab_nav_history
                                        .entry(tab_id)
                                        .or_insert_with(TabNavHistory::new_with_home)
                                        .record_url(u);
                                    let drm_service = if st
                                        .tab_browsers
                                        .get(&tab_id)
                                        .map(|b| b.is_drm())
                                        .unwrap_or(false)
                                    {
                                        crate::drm_webview::drm_service_label(u)
                                    } else {
                                        None
                                    };
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &UiTabUrlSync {
                                            tab_id,
                                            url: u,
                                            drm_service,
                                        },
                                    );
                                    if tab_id == st.active_tab_id {
                                        emit_tab_nav_state(st, tab_id);
                                    }
                                }
                                let title_sync_due = url_changed
                                    || st
                                        .last_ext_title_sync_at
                                        .map(|t| t.elapsed() >= Duration::from_millis(400))
                                        .unwrap_or(true);
                                if title_sync_due
                                    && tab_id == st.active_tab_id
                                    && !cef_runtime::is_blocked_local_ipc_url(u, bind_port)
                                {
                                    st.last_ext_title_sync_at = Some(std::time::Instant::now());
                                    sync_extension_workers_for_window(
                                        st,
                                        &audible_tabs,
                                        wid,
                                        bind_port,
                                        false,
                                    );
                                }
                                if !is_placeholder {
                                    let mut shell =
                                        shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                                    if !shell.private_browsing_active {
                                        if shell.roaming.record_tab_title(u, &effective_title) {
                                            shell.roaming.schedule_save_tab_metadata();
                                        }
                                        let now_ts = unix_now();
                                        shell.roaming.record_history_in_memory(&effective_title, u);
                                        if !shell.history_store.update_title(u, &effective_title) {
                                            if let Some(visit_id) = shell.history_store.record_visit(
                                                u,
                                                &effective_title,
                                                crate::history_store::VisitTransitionType::Link,
                                                None,
                                                None,
                                                None,
                                                now_ts,
                                            ) {
                                                shell.schedule_append_history_wal(visit_id);
                                            }
                                            if shell.bookmarks_store.record_visit_by_url(u, now_ts) {
                                                bookmarks_dirty = true;
                                            }
                                        }
                                        history_dirty = true;
                                        if last_history_disk_flush.elapsed() >= Duration::from_secs(30)
                                        {
                                            shell.roaming.schedule_save_profile();
                                            shell.schedule_save_history_store();
                                            if bookmarks_dirty {
                                                shell.schedule_save_bookmarks_store();
                                                bookmarks_dirty = false;
                                            }
                                            history_dirty = false;
                                            last_history_disk_flush = std::time::Instant::now();
                                        }
                                    }
                                }
                            } else {
                                st.tab_last_titles.insert(tab_id, title.clone());
                            }
                            emit_ui_sync(
                                &st.ui_browser,
                                &UiTabTitleSync {
                                    tab_id,
                                    title: &effective_title,
                                    url: live_url.as_deref(),
                                },
                            );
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
                                &UiFaviconSync {
                                    tab_id,
                                    favicon_url: &favicon_url,
                                },
                            );
                        }
                    }
                    CefCallbackEvent::SecurityInfoChanged {
                        tab_id,
                        scheme,
                        is_secure,
                        cert_status_bits,
                        tls_version,
                        subject,
                        issuer,
                        valid_start_unix,
                        valid_expiry_unix,
                    } => {
                        if let Some(st) = windows.get_mut(&wid) {
                            if tab_id == 0 || tab_id == FLOATING_POPOVER_TAB_ID {
                                return;
                            }
                            let url_for_classify = st
                                .tab_last_urls
                                .get(&tab_id)
                                .map(String::as_str)
                                .unwrap_or("");
                            let status = if !url_for_classify.is_empty() {
                                classify_url_security(url_for_classify, cert_status_bits)
                            } else if cert_status_bits != 0 {
                                "cert_error"
                            } else if is_secure || scheme.eq_ignore_ascii_case("https") {
                                "secure"
                            } else if scheme.eq_ignore_ascii_case("http") {
                                "insecure"
                            } else {
                                "internal"
                            };
                            let info = SiteSecurityInfo {
                                status,
                                scheme,
                                is_secure: status == "secure",
                                cert_status_bits,
                                tls_version,
                                subject,
                                issuer,
                                valid_start_unix,
                                valid_expiry_unix,
                            };
                            let changed = st.tab_security_info.get(&tab_id) != Some(&info);
                            if changed {
                                st.tab_security_info.insert(tab_id, info.clone());
                                emit_ui_sync(
                                    &st.ui_browser,
                                    &UiSecurityInfoSync {
                                        tab_id,
                                        security_info: &info,
                                    },
                                );
                            }
                        }
                    }
                    CefCallbackEvent::FullscreenChanged { tab_id, enabled } => {
                        if tab_id == FLOATING_POPOVER_TAB_ID {
                            return;
                        }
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
                                st.hide_floating_popover();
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
                            if st.ext_popup.is_some() {
                                st.close_ext_popup();
                            }
                            let mut bg = background;
                            let mut title: Option<String> = None;
                            if !from_ui {
                                if let Some(intent) = st.tab_bg_intents.remove(&st.active_tab_id) {
                                    let age = intent.at.elapsed();
                                    let is_bg_click = intent.kind == "bg_click"
                                        && age <= Duration::from_millis(1800);
                                    let is_context_link = intent.kind == "context_link"
                                        && age <= Duration::from_secs(15)
                                        && intent.href == url;
                                    if is_bg_click || is_context_link {
                                        bg = true;
                                        if !intent.title.is_empty() {
                                            title = Some(intent.title);
                                        }
                                    }
                                }
                            }
                            if let Some(ref t) = title {
                                if !is_placeholder_tab_title(&scrubbed_url, t) {
                                    if let Ok(mut shell) = shared_shell.lock() {
                                        if !shell.private_browsing_active
                                            && shell.roaming.record_tab_title(&scrubbed_url, t)
                                        {
                                            shell.roaming.schedule_save_tab_metadata();
                                        }
                                    }
                                } else {
                                    title = None;
                                }
                            }
                            if title.is_none() {
                                if let Ok(shell) = shared_shell.lock() {
                                    title = shell
                                        .roaming
                                        .lookup_tab_title(&scrubbed_url)
                                        .map(str::to_string);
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
                        crate::api_v3::set_has_active_downloads(true);
                        crate::api_v3::bump_downloads_revision();
                        if let Some(st) = windows.get_mut(&wid) {
                            emit_ui_sync(
                                &st.ui_browser,
                                &serde_json::json!({
                                    "download_started": { "filename": filename, "path": path },
                                    "downloads_changed": true
                                }),
                            );
                            let (surface_mode, is_fr) = shared_shell
                                .lock()
                                .map(|s| {
                                    (
                                        s.roaming.profile.surface_mode.clone(),
                                        s.roaming.profile.language == "fr",
                                    )
                                })
                                .unwrap_or_else(|_| ("trou_noir".to_string(), false));
                            let toast_msg = if is_fr {
                                format!("Téléchargement : {}", filename)
                            } else {
                                format!("Downloading: {}", filename)
                            };
                            st.show_native_toast(
                                &toast_msg,
                                3200,
                                &surface_mode,
                                Some(("open_downloads_page".to_string(), String::new())),
                            );
                        }
                    }
                    CefCallbackEvent::DownloadUpdated {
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
                    } => {
                        let effective_canceled =
                            is_canceled || (!is_in_progress && !is_complete && !is_paused);
                        let now_ts = unix_now();
                        let (
                            rec_id,
                            newly_completed,
                            should_auto_open,
                            allowed_dirs,
                            tracked_paths,
                            surface_mode,
                            is_fr,
                            safe_for_click_open,
                            rec_total_bytes,
                            rec_speed_bps,
                            rec_percent,
                        ) = {
                            let mut shell =
                                shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                            let prev_info = shell
                                .core
                                .download_manager
                                .find_by_cef_id(cef_id)
                                .map(|r| (r.state.clone(), r.auto_open));
                            let was_complete = matches!(
                                prev_info.as_ref().map(|(s, _)| s),
                                Some(singularity_core::DownloadState::Completed)
                            );
                            let rec_id = shell.core.download_manager.upsert_cef_download(
                                cef_id,
                                &url,
                                &filename,
                                &full_path,
                                received_bytes,
                                total_bytes,
                                current_speed,
                                percent,
                                is_paused && !effective_canceled,
                                is_complete,
                                effective_canceled,
                                now_ts,
                            );
                            if shell.private_browsing_active {
                                shell
                                    .core
                                    .download_manager
                                    .mark_ephemeral_private(rec_id);
                            }
                            let cur_rec = shell.core.download_manager.get(rec_id);
                            let cur_state = cur_rec.map(|r| r.state.clone());
                            let has_active_dl = is_in_progress && !is_complete && !effective_canceled;
                            crate::api_v3::set_has_active_downloads(has_active_dl);
                            crate::api_v3::bump_downloads_revision();
                            let rec_total_bytes = cur_rec.and_then(|r| r.total_bytes);
                            let rec_speed_bps = cur_rec.map(|r| r.speed_bps).unwrap_or(0);
                            let rec_percent = cur_rec.map(|r| r.percent).unwrap_or(percent);
                            let rec_auto_open = cur_rec.map(|r| r.auto_open).unwrap_or(false);
                            let rec_ephemeral = cur_rec.map(|r| r.ephemeral_private).unwrap_or(false);
                            let state_changed =
                                prev_info.as_ref().map(|(s, _)| s) != cur_state.as_ref();
                            if !shell.private_browsing_active
                                && !rec_ephemeral
                                && (state_changed || is_complete || effective_canceled)
                            {
                                let persistent = shell.core.download_manager.persistent_records();
                                shell
                                    .roaming
                                    .schedule_save_downloads_history(&persistent);
                            }
                            let newly_completed = is_complete && !was_complete;
                            let name_safe_ext = extract_safe_download_ext(&filename);
                            let path_safe_ext = if full_path.trim().is_empty() {
                                name_safe_ext.clone()
                            } else {
                                extract_safe_download_ext(&full_path)
                            };
                            let safe_ext = match (name_safe_ext, path_safe_ext) {
                                (Some(a), Some(b)) if a == b => Some(a),
                                _ => None,
                            };
                            let danger_safe = cur_rec
                                .map(|r| r.danger_level.is_safe())
                                .unwrap_or(false);
                            let ext_auto_enabled = safe_ext.as_ref().is_some_and(|ext| {
                                shell
                                    .roaming
                                    .profile
                                    .auto_open_safe_extensions
                                    .iter()
                                    .any(|e| e.eq_ignore_ascii_case(ext))
                            });
                            let safe_for_click_open = safe_ext.is_some() && danger_safe;
                            let should_auto_open = newly_completed
                                && safe_for_click_open
                                && (rec_auto_open || ext_auto_enabled);
                            let (dirs, tracked) = if newly_completed {
                                collect_download_fs_context(&shell)
                            } else {
                                (Vec::new(), Vec::new())
                            };
                            (
                                rec_id,
                                newly_completed,
                                should_auto_open,
                                dirs,
                                tracked,
                                shell.roaming.profile.surface_mode.clone(),
                                shell.roaming.profile.language == "fr",
                                safe_for_click_open,
                                rec_total_bytes,
                                rec_speed_bps,
                                rec_percent,
                            )
                        };
                        if let Some(st) = windows.get_mut(&wid) {
                            let payload = serde_json::json!({
                                "downloads_changed": true,
                                "download_update": {
                                    "id": rec_id,
                                    "cef_download_id": cef_id,
                                    "url": url,
                                    "filename": filename,
                                    "destination_path": full_path,
                                    "received_bytes": received_bytes,
                                    "total_bytes": rec_total_bytes,
                                    "speed_bps": rec_speed_bps,
                                    "percent": rec_percent,
                                    "is_paused": is_paused && !effective_canceled,
                                    "is_complete": is_complete,
                                    "is_canceled": effective_canceled
                                }
                            });
                            emit_ui_sync(&st.ui_browser, &payload);
                            if let Some(ref fp) = st.floating_popover {
                                if fp.visible {
                                    emit_ui_sync(&fp.browser, &payload);
                                }
                            }
                            if newly_completed {
                                let toast_msg = if is_fr {
                                    format!("Téléchargé : {}", filename)
                                } else {
                                    format!("Downloaded: {}", filename)
                                };
                                let click_action = if safe_for_click_open {
                                    ("open_download".to_string(), full_path.clone())
                                } else {
                                    ("reveal_download".to_string(), full_path.clone())
                                };
                                st.show_native_toast(
                                    &toast_msg,
                                    5200,
                                    &surface_mode,
                                    Some(click_action),
                                );
                            }
                        }
                        if should_auto_open && !full_path.trim().is_empty() {
                            let _ = open_download_file(&full_path, &allowed_dirs, &tracked_paths);
                        }
                    }
                    CefCallbackEvent::DownloadCompleted {
                        filename,
                        path,
                        success,
                        ..
                    } => {
                        crate::api_v3::set_has_active_downloads(false);
                        crate::api_v3::bump_downloads_revision();
                        if let Some(st) = windows.get(&wid) {
                            emit_ui_sync(
                                &st.ui_browser,
                                &serde_json::json!({
                                    "download_completed": {
                                        "filename": filename,
                                        "path": path,
                                        "success": success
                                    },
                                    "downloads_changed": true
                                }),
                            );
                        }
                    }
                    CefCallbackEvent::PageHtmlSnapshot {
                        tab_id,
                        request_id,
                        html,
                    } => {
                        const MAX_PAGE_HTML_BYTES: usize = 32 * 1024 * 1024;
                        if html.is_empty() || html.len() > MAX_PAGE_HTML_BYTES {
                            if let Some(st) = windows.get_mut(&wid) {
                                let matches_pending = st
                                    .pending_page_html_saves
                                    .get(&tab_id)
                                    .is_some_and(|(expected_id, _)| expected_id == &request_id);
                                if matches_pending {
                                    st.pending_page_html_saves.remove(&tab_id);
                                }
                            }
                            return;
                        }
                        {
                            let (is_fr, surface_mode, is_private) = shared_shell
                                .lock()
                                .map(|s| {
                                    (
                                        s.roaming.profile.language == "fr",
                                        s.roaming.profile.surface_mode.clone(),
                                        s.private_browsing_active,
                                    )
                                })
                                .unwrap_or((false, "oled".to_string(), false));
                            if let Some(st) = windows.get_mut(&wid) {
                                let matches_pending = st
                                    .pending_page_html_saves
                                    .get(&tab_id)
                                    .is_some_and(|(expected_id, _)| expected_id == &request_id);
                                if matches_pending {
                                    if let Some((_, target_path)) =
                                        st.pending_page_html_saves.remove(&tab_id)
                                    {
                                        let byte_len = html.len() as u64;
                                        let save_proxy = proxy.clone();
                                        let target_str =
                                            target_path.to_string_lossy().into_owned();
                                        let _ = std::thread::Builder::new()
                                            .name("sg-page-html-save".into())
                                            .stack_size(256 * 1024)
                                            .spawn(move || {
                                                match validate_safe_save_output_path(
                                                    &target_str,
                                                    &["html", "htm"],
                                                )
                                                .and_then(|safe_path| {
                                                    atomic_write_file_safe(&safe_path, html.as_bytes())
                                                        .map(|()| safe_path)
                                                }) {
                                                    Ok(safe_path) => {
                                                        let _ = save_proxy.send_event(
                                                            WinEvent::PageHtmlSaved {
                                                                wid,
                                                                tab_id,
                                                                safe_path: Some(safe_path),
                                                                byte_len,
                                                                is_private,
                                                                is_fr,
                                                                surface_mode,
                                                                err: None,
                                                            },
                                                        );
                                                    }
                                                    Err(err) => {
                                                        let _ = save_proxy.send_event(
                                                            WinEvent::PageHtmlSaved {
                                                                wid,
                                                                tab_id,
                                                                safe_path: None,
                                                                byte_len: 0,
                                                                is_private,
                                                                is_fr,
                                                                surface_mode,
                                                                err: Some(err),
                                                            },
                                                        );
                                                    }
                                                }
                                            });
                                    }
                                }
                            }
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
                                    &UiMediaStateSync {
                                        tab_id,
                                        media_time_sec: time_sec,
                                        scroll_y,
                                    },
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
                                    }
                                    last_media_disk_flush = std::time::Instant::now();
                                }
                                if should_flush_checkpoint && track_global_process_lifecycle {
                                    let _ = st;
                                    schedule_live_crash_checkpoint(&windows, &cfg_clone, &shared_shell);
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
                        last_activity_at = std::time::Instant::now();
                        let Ok(cmd) = serde_json::from_str::<UiIpcCmd>(&raw) else {
                            return;
                        };
                        match cmd {
                            UiIpcCmd::StartupPainted => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.reveal_startup_window();
                                }
                            }
                            UiIpcCmd::UiReady => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.ui_ready_received = true;
                                    st.layout_cache.invalidate_ui();
                                    st.sync_layout();
                                    st.sync_maximized(true);
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &UiRamCountSync {
                                            ram_active_count: st.tab_browsers.len(),
                                        },
                                    );
                                    if track_global_process_lifecycle {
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
                                    let hwnd = st.window.hwnd() as *mut core::ffi::c_void;
                                    if !st.is_fullscreen() {
                                        let _ = reconcile_maximized_work_area_win32(hwnd);
                                    }
                                    ensure_win32_clip_children(hwnd);
                                    st.layout_cache.invalidate_ui();
                                    st.layout_cache.invalidate_tab(None);
                                    st.capture_geometry(&cfg_clone, &shared_shell);
                                    st.sync_layout();
                                    st.sync_maximized(false);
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
                                            st.resizing_active = true;
                                            st.last_resized_at = Some(std::time::Instant::now());
                                            st.sync_layout();
                                            cef_runtime::set_cef_nestable_tasks_allowed(true);
                                            let _ = st.window.drag_resize_window(d);
                                            cef_runtime::set_cef_nestable_tasks_allowed(false);
                                            st.resizing_active = false;
                                            st.last_resized_at = Some(std::time::Instant::now());
                                            st.sync_layout();
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::Minimize => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.close_ext_popup();
                                    st.hide_floating_popover();
                                    st.window.set_minimized(true);
                                }
                            }
                            UiIpcCmd::ToggleMaximize => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.hide_floating_popover();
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
                                    st.hide_floating_popover();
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
                                    if last_focused_window_id == Some(wid) {
                                        last_focused_window_id = None;
                                    }
                                    st.close_ext_popup();
                                    let others_alive = !windows.is_empty();
                                    persist_window_on_close(
                                        &st,
                                        others_alive,
                                        &cfg_clone,
                                        &shared_shell,
                                    );
                                    schedule_live_crash_checkpoint(
                                        &windows,
                                        &cfg_clone,
                                        &shared_shell,
                                    );
                                    if !others_alive && track_global_process_lifecycle {
                                        crate::crash_guard::mark_clean_shutdown(&root_dir);
                                    }
                                    st.close_cleanly();
                                    if windows.is_empty() {
                                        flush_dirty_stores(
                                            &shared_shell,
                                            &mut history_dirty,
                                            &mut bookmarks_dirty,
                                        );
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
                                            if track_global_process_lifecycle {
                                                shell.roaming.unregister_live_window();
                                            }
                                        }
                                        let _ = cef_runtime::drain_browsers_before_shutdown(
                                            Duration::from_millis(1200),
                                        );
                                        drop(drm_web_context.take());
                                        drop(incognito_ctx.take());
                                        drop(ui_shell_ctx.take());
                                        drop(cef_guard.take());
                                        *control_flow = ControlFlow::Exit;
                                        loop_exiting = true;
                                        let _ = proxy.send_event(WinEvent::LoopExitWake);
                                    }
                                }
                            }
                            UiIpcCmd::NavigateWeb {
                                tab_id,
                                url,
                                overlay_open: ov,
                            } => {
                                if let ExternalProtocolVerdict::External { scheme } =
                                    classify_external_protocol_url(&url)
                                {
                                    if let Some(st) = windows.get_mut(&wid) {
                                        let tid = if tab_id == 0 {
                                            st.active_tab_id
                                        } else {
                                            tab_id
                                        };
                                        if handle_external_protocol_request(
                                            st,
                                            tid,
                                            url.trim().to_string(),
                                            scheme,
                                            String::new(),
                                            &root_dir,
                                        ) {
                                            return;
                                        }
                                    }
                                }
                                let nav_url = if crate::common::starts_with_ignore_ascii_case(
                                    url.trim(),
                                    "file:///",
                                ) {
                                    crate::default_browser::authorize_local_browser_file_url(
                                        url.trim(),
                                    )
                                    .unwrap_or_else(|| url.trim().to_string())
                                } else {
                                    url.clone()
                                };
                                let scrubbed_url = match check_navigation_policy(&nav_url, &shared_shell) {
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
                                            canonical_tab_metadata_key(prev)
                                                != canonical_tab_metadata_key(&scrubbed_url)
                                        })
                                        .unwrap_or(true)
                                    {
                                        st.tab_media_times.remove(&tid);
                                        st.tab_media_times_ms.remove(&tid);
                                        st.tab_scroll_ys.remove(&tid);
                                    }
                                    st.active_tab_id = tid;
                                    st.web_visible = true;
                                    st.overlay_open = ov;
                                    st.loading_tabs.insert(tid);
                                    st.tab_is_loading.insert(tid, true);
                                    st.touch_hot_tab(tid);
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
                                        audible_tabs.remove(&(wid, tid));
                                        st.frozen_tabs.remove(&tid);
                                        cef_runtime::forget_frozen_tab_target(st.window_key, tid);
                                        if let Some(old) = st.tab_browsers.remove(&tid) {
                                            if old.is_drm() {
                                                old.close_force();
                                            }
                                            drop(old);
                                        }
                                        st.layout_cache.invalidate_tab(Some(tid));
                                    } else {
                                        unfreeze_tab_if_frozen(
                                            wid,
                                            st,
                                            tid,
                                            Some(&scrubbed_url),
                                            bind_port,
                                            &proxy,
                                        );
                                    }
                                    if let Some(existing) = st.tab_browsers.get(&tid) {
                                        let spa_nav = match existing {
                                            TabBrowser::Cef(bh) => {
                                                let cur_url = st
                                                    .tab_last_urls
                                                    .get(&tid)
                                                    .map(String::as_str)
                                                    .unwrap_or("");
                                                bh.try_spa_soft_navigate(cur_url, &scrubbed_url)
                                            }
                                            TabBrowser::Drm(_) => false,
                                        };
                                        if !spa_nav {
                                            existing.load_url(&scrubbed_url);
                                        }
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
                                    last_activity_at = std::time::Instant::now();
                                    let soon = last_activity_at
                                        + Duration::from_millis(LOADING_CEF_PUMP_MS);
                                    if next_cef_pump > soon {
                                        next_cef_pump = soon;
                                    }
                                    cef_pump_scheduled_deadline_ms.store(u64::MAX, Ordering::Release);
                                    scheduled_cef_pump = None;
                                    cef_runtime::pump_cef_message_loop();
                                    if !cef_runtime::is_blocked_local_ipc_url(
                                        &scrubbed_url,
                                        bind_port,
                                    ) {
                                        sync_extension_workers_for_window(
                                            st,
                                            &audible_tabs,
                                            wid,
                                            bind_port,
                                            false,
                                        );
                                    }
                                    if st.web_visible && !st.overlay_open {
                                        if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                            b.focus();
                                        }
                                    }
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &UiTabActiveCountSync {
                                            tab_id: tid,
                                            unloaded: false,
                                            ram_active_count: st.tab_browsers.len(),
                                        },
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
                                defer_focus,
                            } => {
                                let is_private = shared_shell
                                    .lock()
                                    .map(|s| s.private_browsing_active)
                                    .unwrap_or(false);
                                if let Some(st) = windows.get_mut(&wid) {
                                    let prev_tab_id = st.active_tab_id;
                                    if tab_id != prev_tab_id {
                                        st.pending_external_protocol = None;
                                        if st.html_fullscreen {
                                            st.html_fullscreen = false;
                                            if !st.user_f11_fullscreen {
                                                st.apply_fullscreen(true, false);
                                            }
                                        }
                                    }
                                    st.active_tab_id = tab_id;
                                    st.web_visible = wv_vis;
                                    st.overlay_open = ov;
                                    st.stage15_tabs.remove(&tab_id);
                                    st.tab_last_active_at.insert(tab_id, std::time::Instant::now());
                                    if st.web_visible {
                                        st.touch_hot_tab(tab_id);
                                    }

                                    let was_frozen = st.frozen_tabs.remove(&tab_id);
                                    if was_frozen {
                                        st.waking_frozen_tabs
                                            .insert(tab_id, std::time::Instant::now());
                                    }
                                    let mut layout_synced = false;
                                    let mut emitted_nav_state = false;
                                    let mut woke_unloaded_tab = false;
                                    if st.web_visible {
                                        let mut unfroze_early = false;
                                        if st.tab_browsers.contains_key(&tab_id) {
                                            if let Some(existing) = st.tab_browsers.get(&tab_id) {
                                                if !existing.is_drm() {
                                                    let _ = existing
                                                        .set_web_lifecycle_state_direct(true);
                                                } else {
                                                    let _ = existing.drm_resume();
                                                    let _ = existing.drm_set_memory_usage_target_low(false);
                                                }
                                            }
                                            if was_frozen {
                                                if let Some(existing) = st.tab_browsers.get(&tab_id) {
                                                    if !existing.is_drm() {
                                                        let wk = st.window_key;
                                                        if cef_runtime::try_direct_unfreeze_tab(
                                                            &wk.to_string(),
                                                            tab_id,
                                                        ) {
                                                            st.waking_frozen_tabs.remove(&tab_id);
                                                            unfroze_early = true;
                                                        } else {
                                                            let wake_url = read_live_http_url(existing)
                                                                .or_else(|| {
                                                                    st.tab_last_urls
                                                                        .get(&tab_id)
                                                                        .cloned()
                                                                })
                                                                .unwrap_or_else(|| url.clone());
                                                            let done_proxy = proxy.clone();
                                                            cef_runtime::unfreeze_tab_via_cdp(
                                                                wk,
                                                                tab_id,
                                                                wake_url,
                                                                bind_port,
                                                                move |ok| {
                                                                    let _ = done_proxy.send_event(
                                                                        WinEvent::TabUnfreezeResult {
                                                                            wid,
                                                                            tab_id,
                                                                            ok,
                                                                        },
                                                                    );
                                                                },
                                                            );
                                                            unfroze_early = true;
                                                        }
                                                    }
                                                }
                                            }
                                            // Switch Win32 child HWND Z-order & visibility FIRST on
                                            // microsecond 0 before any secondary CEF FFI URL/history
                                            // reads or UI sync IPCs so rapid tab switches never lag
                                            // showing the previous tab.
                                            st.sync_layout();
                                            layout_synced = true;
                                        }
                                        if let Some(existing) = st.tab_browsers.get(&tab_id) {
                                            emitted_nav_state = true;
                                            let is_drm = existing.is_drm();
                                            let can_back = existing.can_go_back();
                                            let can_fwd = existing.can_go_forward();
                                            let live_http_url = read_live_http_url(existing);
                                            if was_frozen && !is_drm && !unfroze_early {
                                                let wake_url = live_http_url
                                                    .clone()
                                                    .or_else(|| st.tab_last_urls.get(&tab_id).cloned())
                                                    .unwrap_or_else(|| url.clone());
                                                let wk = st.window_key;
                                                let done_proxy = proxy.clone();
                                                cef_runtime::unfreeze_tab_via_cdp(
                                                    wk,
                                                    tab_id,
                                                    wake_url,
                                                    bind_port,
                                                    move |ok| {
                                                        let _ = done_proxy.send_event(
                                                            WinEvent::TabUnfreezeResult {
                                                                wid,
                                                                tab_id,
                                                                ok,
                                                            },
                                                        );
                                                    },
                                                );
                                            }
                                            if let Some(live_url) = live_http_url {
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
                                                        "can_go_back": can_back,
                                                        "can_go_forward": can_fwd,
                                                        "unloaded": false,
                                                        "frozen": false,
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
                                                        "can_go_back": can_back,
                                                        "can_go_forward": can_fwd,
                                                        "unloaded": false,
                                                        "ram_active_count": st.tab_browsers.len()
                                                    }),
                                                );
                                            }
                                        } else if !url.trim().is_empty() {
                                            let nav_url = if crate::common::starts_with_ignore_ascii_case(
                                                url.trim(),
                                                "file:///",
                                            ) {
                                                crate::default_browser::authorize_local_browser_file_url(
                                                    url.trim(),
                                                )
                                                .unwrap_or_else(|| url.trim().to_string())
                                            } else {
                                                url.clone()
                                            };
                                            match check_navigation_policy(&nav_url, &shared_shell) {
                                                Ok(scrubbed_url) => {
                                                    let (disk_media_ms, disk_scroll, disk_title) =
                                                        shared_shell
                                                            .lock()
                                                            .ok()
                                                            .map(|s| {
                                                                (
                                                                    s.roaming
                                                                        .lookup_tab_media_time_ms(
                                                                            &scrubbed_url,
                                                                        ),
                                                                    s.roaming.lookup_tab_scroll_y(
                                                                        &scrubbed_url,
                                                                    ),
                                                                    s.roaming
                                                                        .lookup_tab_title(
                                                                            &scrubbed_url,
                                                                        )
                                                                        .map(str::to_string),
                                                                )
                                                            })
                                                            .unwrap_or((None, None, None));
                                                    let target_ms = st
                                                        .tab_media_times_ms
                                                        .get(&tab_id)
                                                        .copied()
                                                        .filter(|&ms| ms >= 500)
                                                        .or_else(|| {
                                                            st.tab_media_times
                                                                .get(&tab_id)
                                                                .copied()
                                                                .filter(|&t| t >= 1)
                                                                .map(|t| t.saturating_mul(1000))
                                                        })
                                                        .or_else(|| {
                                                            resume_time_sec
                                                                .filter(|&t| t >= 1)
                                                                .map(|t| t.saturating_mul(1000))
                                                        })
                                                        .or(disk_media_ms);
                                                    let target_sec = target_ms
                                                        .map(|ms| ms / 1000)
                                                        .filter(|&t| t >= 1);
                                                    let target_scroll = st
                                                        .tab_scroll_ys
                                                        .get(&tab_id)
                                                        .copied()
                                                        .filter(|&sy| sy >= 40)
                                                        .or_else(|| {
                                                            resume_scroll_y.filter(|&sy| sy >= 40)
                                                        })
                                                        .or_else(|| {
                                                            disk_scroll.filter(|&sy| sy >= 40)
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
                                                    if let Some(ms) = target_ms {
                                                        st.tab_media_times_ms.insert(tab_id, ms);
                                                    }
                                                    if let Some(t) = target_sec {
                                                        st.tab_media_times.insert(tab_id, t);
                                                    }
                                                    if let Some(sy) = target_scroll {
                                                        st.tab_scroll_ys.insert(tab_id, sy);
                                                    }
                                                    let canon_u =
                                                        canonical_tab_metadata_key(&scrubbed_url);
                                                    let real_title = st
                                                        .tab_last_title_urls
                                                        .get(&tab_id)
                                                        .filter(|k| *k == &canon_u)
                                                        .and_then(|_| {
                                                            st.tab_last_titles.get(&tab_id)
                                                        })
                                                        .filter(|t| {
                                                            !is_placeholder_tab_title(
                                                                &scrubbed_url,
                                                                t,
                                                            )
                                                        })
                                                        .cloned()
                                                        .or(disk_title);
                                                    if let Some(ref rt) = real_title {
                                                        st.tab_last_titles
                                                            .insert(tab_id, rt.clone());
                                                        st.tab_last_title_urls
                                                            .insert(tab_id, canon_u);
                                                    }
                                                    st.loading_tabs.insert(tab_id);
                                                    st.tab_is_loading.insert(tab_id, true);
                                                    woke_unloaded_tab = true;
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
                                                    let mut wake_payload = serde_json::json!({
                                                        "tab_id": tab_id,
                                                        "unloaded": false,
                                                        "ram_active_count": st.tab_browsers.len()
                                                    });
                                                    if let Some(rt) = real_title {
                                                        wake_payload["title"] =
                                                            serde_json::Value::String(rt);
                                                    }
                                                    if let Some(t) = target_sec {
                                                        wake_payload["media_time_sec"] =
                                                            serde_json::Value::from(t);
                                                    }
                                                    emit_ui_sync(&st.ui_browser, &wake_payload);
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
                                    if !layout_synced {
                                        st.sync_layout();
                                    }
                                    if tab_id != prev_tab_id {
                                        if let Some(prev_b) = st.tab_browsers.get(&prev_tab_id) {
                                            if let Some(live_url) = read_live_http_url(prev_b) {
                                                let changed = st
                                                    .tab_last_urls
                                                    .get(&prev_tab_id)
                                                    .map(String::as_str)
                                                    != Some(live_url.as_str());
                                                if changed {
                                                    st.tab_last_urls
                                                        .insert(prev_tab_id, live_url.clone());
                                                    emit_ui_sync(
                                                        &st.ui_browser,
                                                        &serde_json::json!({
                                                            "tab_id": prev_tab_id,
                                                            "url": live_url
                                                        }),
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    last_activity_at = std::time::Instant::now();
                                    // Pump CEF on the very next loop tick (0ms wait) so freshly
                                    // raised or newly spawned tab HWNDs commit immediately.
                                    next_cef_pump = last_activity_at;
                                    if woke_unloaded_tab {
                                        cef_pump_scheduled_deadline_ms.store(u64::MAX, Ordering::Release);
                                        scheduled_cef_pump = None;
                                        cef_runtime::pump_cef_message_loop();
                                        if !cef_pump_immediate_queued.swap(true, Ordering::AcqRel) {
                                            let _ = proxy.send_event(WinEvent::CefPump(0));
                                        }
                                    }
                                    sync_extension_workers_for_window(
                                        st,
                                        &audible_tabs,
                                        wid,
                                        bind_port,
                                        false,
                                    );
                                    if !emitted_nav_state {
                                        emit_tab_nav_state(st, tab_id);
                                    }
                                    if let Some(sec_info) = st.tab_security_info.get(&tab_id) {
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &UiSecurityInfoSync {
                                                tab_id,
                                                security_info: sec_info,
                                            },
                                        );
                                    }
                                    if !defer_focus && st.web_visible && !st.overlay_open {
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
                                audible_tabs.remove(&(wid, tab_id));
                                cef_runtime::cef_cancel_tab_permission_prompts(tab_id);
                                if let Some(st) = windows.get_mut(&wid) {
                                    cef_runtime::forget_frozen_tab_target(st.window_key, tab_id);
                                    st.frozen_tabs.remove(&tab_id);
                                    st.waking_frozen_tabs.remove(&tab_id);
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
                                    st.remove_hot_tab(tab_id);
                                    st.tab_last_urls.remove(&tab_id);
                                    st.tab_last_titles.remove(&tab_id);
                                    st.tab_last_title_urls.remove(&tab_id);
                                    st.tab_security_info.remove(&tab_id);
                                    st.tab_last_zoom_hosts.remove(&tab_id);
                                    st.blocked_ads_by_tab.remove(&tab_id);
                                    st.tab_nav_history.remove(&tab_id);
                                    st.tab_media_times.remove(&tab_id);
                                    st.tab_media_times_ms.remove(&tab_id);
                                    st.tab_scroll_ys.remove(&tab_id);
                                    st.tab_bg_intents.remove(&tab_id);
                                    st.last_favicon_at.remove(&tab_id);
                                    st.tab_crash_recoveries.remove(&tab_id);
                                    st.tab_cookie_mismatch_repaired_at.remove(&tab_id);
                                    st.tab_drm_pinned.remove(&tab_id);
                                    st.tab_drm_opted_out.remove(&tab_id);
                                    st.loading_tabs.remove(&tab_id);
                                    st.tab_is_loading.remove(&tab_id);
                                    st.tab_audio_muted.remove(&tab_id);
                                    st.pending_page_html_saves.remove(&tab_id);
                                    if let Ok(mut shell) = shared_shell.lock() {
                                        shell.media_sessions.remove_tab(tab_id);
                                    }
                                    if let Some(tree) = st.split_layout.take() {
                                        let remaining = tree.close_leaf(tab_id);
                                        st.split_layout =
                                            remaining.filter(|t| t.leaf_tab_ids().len() >= 2);
                                        st.sync_layout();
                                    }
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &UiRamCountSync {
                                            ram_active_count: st.tab_browsers.len(),
                                        },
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
                                    if st
                                        .split_layout
                                        .as_ref()
                                        .is_some_and(|tree| tree.leaf_tab_ids().contains(&tab_id))
                                    {
                                        return;
                                    }
                                    audible_tabs.remove(&(wid, tab_id));
                                    st.frozen_tabs.remove(&tab_id);
                                    st.waking_frozen_tabs.remove(&tab_id);
                                    cef_runtime::forget_frozen_tab_target(st.window_key, tab_id);
                                    cef_runtime::cef_cancel_tab_permission_prompts(tab_id);
                                    if let Some(b) = st.tab_browsers.remove(&tab_id) {
                                        let exact_url = read_live_http_url(&b)
                                            .or_else(|| st.tab_last_urls.get(&tab_id).cloned());
                                        if b.is_drm() {
                                            b.close_force();
                                        }
                                        drop(b); // Force-closes tab browser & reclaims 100% renderer RAM!
                                        st.layout_cache.invalidate_tab(Some(tab_id));
                                        st.remove_hot_tab(tab_id);
                                        st.loading_tabs.remove(&tab_id);
                                        st.tab_is_loading.remove(&tab_id);
                                        st.tab_last_zoom_hosts.remove(&tab_id);
                                        let live_ms = st
                                            .tab_media_times_ms
                                            .get(&tab_id)
                                            .copied()
                                            .filter(|&ms| ms >= 500)
                                            .or_else(|| {
                                                st.tab_media_times
                                                    .get(&tab_id)
                                                    .copied()
                                                    .filter(|&t| t >= 1)
                                                    .map(|t| t.saturating_mul(1000))
                                            });
                                        let live_sy = st.tab_scroll_ys.get(&tab_id).copied().unwrap_or(0);
                                        let mut preserved_title: Option<String> = exact_url
                                            .as_deref()
                                            .and_then(|u| {
                                                let canon = canonical_tab_metadata_key(u);
                                                let matches = st
                                                    .tab_last_title_urls
                                                    .get(&tab_id)
                                                    .map(|tu| tu == &canon)
                                                    .unwrap_or(true);
                                                if !matches {
                                                    return None;
                                                }
                                                st.tab_last_titles
                                                    .get(&tab_id)
                                                    .filter(|t| !is_placeholder_tab_title(u, t))
                                                    .cloned()
                                            });
                                        let mut persisted_ms = live_ms;
                                        if let Ok(mut shell) = shared_shell.lock() {
                                            shell.media_sessions.remove_tab(tab_id);
                                            if let Some(ref u) = exact_url {
                                                if preserved_title.is_none() {
                                                    preserved_title = shell
                                                        .roaming
                                                        .lookup_tab_title(u)
                                                        .map(str::to_string);
                                                }
                                                if persisted_ms.is_none() {
                                                    persisted_ms = shell
                                                        .roaming
                                                        .lookup_tab_media_time_ms(u);
                                                }
                                                if !shell.private_browsing_active {
                                                    let mut meta_dirty = false;
                                                    if let Some(ref pt) = preserved_title {
                                                        if shell.roaming.record_tab_title(u, pt) {
                                                            meta_dirty = true;
                                                        }
                                                    }
                                                    if let Some(ms) = persisted_ms {
                                                        if shell.roaming.record_tab_media_progress(
                                                            u, ms, live_sy, false,
                                                        ) {
                                                            meta_dirty = true;
                                                        }
                                                    } else if live_sy > 0
                                                        && shell.roaming.record_tab_media_progress(
                                                            u, 0, live_sy, false,
                                                        )
                                                    {
                                                        meta_dirty = true;
                                                    }
                                                    if meta_dirty {
                                                        shell.roaming.schedule_save_tab_metadata();
                                                        if shell.roaming.profile.restore_session {
                                                            shell.roaming.schedule_save_profile();
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if let Some(ms) = persisted_ms {
                                            st.tab_media_times_ms.insert(tab_id, ms);
                                            if ms >= 1000 {
                                                st.tab_media_times.insert(tab_id, ms / 1000);
                                            }
                                        }
                                        let mut payload = serde_json::json!({
                                            "tab_id": tab_id,
                                            "unloaded": true,
                                            "frozen": false,
                                            "is_loading": false,
                                            "audible": false,
                                            "ram_active_count": st.tab_browsers.len()
                                        });
                                        if let Some(u) = exact_url {
                                            if !st.is_private && live_sy >= 40 {
                                                let snap_root = root_dir.clone();
                                                let snap_url = u.clone();
                                                let snap_title =
                                                    preserved_title.clone().unwrap_or_default();
                                                let _ = std::thread::Builder::new()
                                                    .name("sg-tab-scroll-snap".into())
                                                    .spawn(move || {
                                                        let _ =
                                                            crate::tab_snapshot::save_tab_scroll_fallback(
                                                                &snap_root,
                                                                &snap_url,
                                                                &snap_title,
                                                                live_sy,
                                                            );
                                                    });
                                            }
                                            let canon = canonical_tab_metadata_key(&u);
                                            if let Some(ref pt) = preserved_title {
                                                st.tab_last_titles.insert(tab_id, pt.clone());
                                                st.tab_last_title_urls.insert(tab_id, canon);
                                                payload["title"] =
                                                    serde_json::Value::String(pt.clone());
                                            }
                                            st.tab_last_urls.insert(tab_id, u.clone());
                                            payload["url"] = serde_json::Value::String(u);
                                        }
                                        if let Some(ms) = persisted_ms {
                                            let sec = ms / 1000;
                                            if sec >= 1 {
                                                payload["media_time_sec"] =
                                                    serde_json::Value::from(sec);
                                            }
                                        }
                                        if live_sy > 0 {
                                            payload["scroll_y"] = serde_json::Value::from(live_sy);
                                        }
                                        emit_ui_sync(&st.ui_browser, &payload);
                                    }
                                }
                            }
                            UiIpcCmd::FreezeTab { tab_id } => {
                                let visible_urls = collect_visible_tab_urls(&windows);
                                let has_media_session = shared_shell
                                    .lock()
                                    .ok()
                                    .is_some_and(|s| s.media_sessions.get(tab_id).is_some());
                                if let Some(st) = windows.get_mut(&wid) {
                                    if tab_id == st.active_tab_id {
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &serde_json::json!({
                                                "frozen_tab_rejected": tab_id,
                                                "tab_id": tab_id,
                                                "frozen": false
                                            }),
                                        );
                                        return;
                                    }
                                    if st
                                        .split_layout
                                        .as_ref()
                                        .is_some_and(|tree| tree.leaf_tab_ids().contains(&tab_id))
                                    {
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &serde_json::json!({ "tab_id": tab_id, "frozen": false }),
                                        );
                                        return;
                                    }
                                    if st.loading_tabs.contains(&tab_id) {
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &serde_json::json!({
                                                "frozen_tab_rejected": tab_id,
                                                "tab_id": tab_id,
                                                "frozen": false
                                            }),
                                        );
                                        return;
                                    }
                                    if st.frozen_tabs.contains(&tab_id) {
                                        return;
                                    }
                                    let target_url = if let Some(b) = st.tab_browsers.get(&tab_id) {
                                        if b.is_drm() {
                                            emit_ui_sync(
                                                &st.ui_browser,
                                                &serde_json::json!({ "tab_id": tab_id, "frozen": false }),
                                            );
                                            return;
                                        }
                                        read_live_http_url(b)
                                            .or_else(|| st.tab_last_urls.get(&tab_id).cloned())
                                    } else {
                                        return;
                                    };
                                    let Some(url) = target_url else {
                                        return;
                                    };
                                    let has_media_progress = st
                                        .tab_media_times_ms
                                        .get(&tab_id)
                                        .copied()
                                        .unwrap_or(0)
                                        >= 500
                                        || st.tab_media_times.get(&tab_id).copied().unwrap_or(0)
                                            >= 1;
                                    let url_canon = canonical_tab_metadata_key(&url);
                                    let duplicates_visible_tab = visible_urls.iter().any(|vu| {
                                        vu == &url
                                            || (!url_canon.is_empty()
                                                && canonical_tab_metadata_key(vu) == url_canon)
                                    });
                                    if audible_tabs.contains(&(wid, tab_id))
                                        || has_media_session
                                        || has_media_progress
                                        || crate::common::is_media_freeze_exempt_url(&url)
                                        || duplicates_visible_tab
                                    {
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &serde_json::json!({ "tab_id": tab_id, "frozen": false }),
                                        );
                                        return;
                                    }
                                    // Transition the tab out of the Win32-visible `keep_hot` pool (`SW_HIDE`)
                                    // to release its GPU Viz surface/VRAM even in Normal mode, save a zero-RAM
                                    // disk snapshot (non-private only), purge V8/Blink/PartitionAlloc caches,
                                    // and freeze its Page Lifecycle state via CDP (0% CPU, <15ms zero-reload wake!).
                                    let snapshot_root = if st.is_private {
                                        None
                                    } else {
                                        Some(root_dir.clone())
                                    };
                                    let tab_hwnd = st
                                        .tab_browsers
                                        .get(&tab_id)
                                        .map(|b| b.hwnd() as isize)
                                        .unwrap_or(0);
                                    let enqueued = cef_runtime::freeze_tab_via_cdp(
                                        st.window_key,
                                        tab_id,
                                        url,
                                        bind_port,
                                        visible_urls,
                                        snapshot_root,
                                        tab_hwnd,
                                    );
                                    if enqueued {
                                        st.waking_frozen_tabs.remove(&tab_id);
                                        st.frozen_tabs.insert(tab_id);
                                        st.sync_layout();
                                    } else {
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &serde_json::json!({
                                                "frozen_tab_rejected": tab_id,
                                                "tab_id": tab_id,
                                                "frozen": false
                                            }),
                                        );
                                    }
                                }
                            }
                            UiIpcCmd::SoftHibernateTab { tab_id } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    if tab_id == st.active_tab_id {
                                        return;
                                    }
                                    let is_audible = audible_tabs.contains(&(wid, tab_id));
                                    let throttled = match st.tab_browsers.get(&tab_id) {
                                        Some(TabBrowser::Cef(bh)) => {
                                            cef_runtime::soft_hibernate_media_tab(bh)
                                        }
                                        Some(TabBrowser::Drm(dh)) => {
                                            let _ = dh.set_memory_usage_target_low(true);
                                            dh.try_suspend(is_audible, false)
                                        }
                                        None => false,
                                    };
                                    if throttled {
                                        st.stage15_tabs.insert(tab_id);
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &serde_json::json!({
                                                "tab_id": tab_id,
                                                "throttled": true
                                            }),
                                        );
                                    }
                                }
                            }
                            UiIpcCmd::PurgeUiMemory => {
                                cef_runtime::purge_ui_shell_memory_via_cdp(bind_port);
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
                                    audible_tabs.remove(&(wid, tid));
                                    st.frozen_tabs.remove(&tid);
                                    cef_runtime::forget_frozen_tab_target(st.window_key, tid);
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
                                if track_global_process_lifecycle {
                                    flush_live_crash_checkpoint(
                                        &windows,
                                        &cfg_clone,
                                        &shared_shell,
                                    );
                                    cef_runtime::flush_cookie_store_cef_sync(
                                        Duration::from_millis(500),
                                    );
                                    flush_dirty_stores(
                                        &shared_shell,
                                        &mut history_dirty,
                                        &mut bookmarks_dirty,
                                    );
                                    if let Ok(shell) = shared_shell.lock() {
                                        let _ = shell.roaming.save_profile();
                                        shell.roaming.flush_async_persistence();
                                        shell.roaming.unregister_live_window();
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
                                if track_global_process_lifecycle {
                                    crate::crash_guard::mark_clean_shutdown(&root_dir);
                                }
                                drop(drm_web_context.take());
                                drop(incognito_ctx.take());
                                drop(ui_shell_ctx.take());
                                drop(cef_guard.take());
                                *control_flow = ControlFlow::Exit;
                                loop_exiting = true;
                                let _ = proxy.send_event(WinEvent::LoopExitWake);
                            }
                            UiIpcCmd::ToggleExtensionPopup {
                                ext_id,
                                anchor_x,
                                anchor_bottom,
                                viewport_w,
                                open_options,
                            } => {
                                if !extensions::is_valid_extension_dir_id(&ext_id) {
                                    return;
                                }
                                let Some(st) = windows.get_mut(&wid) else {
                                    return;
                                };
                                st.hide_floating_popover();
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
                                        if prev_id == &ext_id && at.elapsed() < Duration::from_millis(450)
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
                                } else if let Some(&(cw, ch)) = st.ext_popup_size_cache.get(&ext_id)
                                {
                                    (cw.clamp(240, 800) as f64, ch.clamp(180, 680) as f64)
                                } else {
                                    (440.0_f64, 600.0_f64)
                                };
                                let scale = sanitize_scale_factor(st.window.scale_factor());
                                let main_hwnd = st.window.hwnd() as *mut core::ffi::c_void;
                                let (client_x, client_y, win_w, _win_h) =
                                    get_win32_client_screen_rect(main_hwnd).unwrap_or_else(|| {
                                        let wp = st
                                            .window
                                            .inner_position()
                                            .or_else(|_| st.window.outer_position())
                                            .unwrap_or(TaoPhysicalPosition::new(80, 80));
                                        let ws = st.window.inner_size();
                                        (
                                            wp.x,
                                            wp.y,
                                            ws.width.min(i32::MAX as u32) as i32,
                                            ws.height.min(i32::MAX as u32) as i32,
                                        )
                                    });
                                let ui_css_to_phys = viewport_w
                                    .filter(|vw| vw.is_finite() && *vw >= 200.0)
                                    .map(|vw| (win_w as f64) / vw)
                                    .map(sanitize_scale_factor)
                                    .unwrap_or(scale);
                                let popup_scale = scale;
                                let mut pop_phys_w = (pop_w * popup_scale).round() as i32;
                                let mut pop_phys_h = (pop_h * popup_scale).round() as i32;
                                let bar_phys_h =
                                    (st.effective_top_chrome_logical_height() * ui_css_to_phys)
                                        .round() as i32;
                                let margin = (8.0 * ui_css_to_phys).round() as i32;
                                let anchor_phys_x = anchor_x
                                    .filter(|ax| ax.is_finite())
                                    .map(|ax| {
                                        (ax.clamp(-8192.0, 16384.0) * ui_css_to_phys).round() as i32
                                    })
                                    .unwrap_or(
                                        win_w.saturating_sub(
                                            (16.0 * ui_css_to_phys).round() as i32,
                                        ),
                                    );
                                let raw_x = client_x
                                    .saturating_add(anchor_phys_x)
                                    .saturating_sub(pop_phys_w);
                                let min_x = client_x.saturating_add(margin);
                                let max_x = client_x
                                    .saturating_add(win_w)
                                    .saturating_sub(pop_phys_w)
                                    .saturating_sub(margin)
                                    .max(min_x);
                                let mut px = raw_x.clamp(min_x, max_x);
                                let anchor_y_off = anchor_bottom
                                    .filter(|ab| ab.is_finite() && *ab > 0.0)
                                    .map(|ab| ((ab + 4.0) * ui_css_to_phys).round() as i32)
                                    .map(|y| y.max(bar_phys_h))
                                    .unwrap_or_else(|| {
                                        bar_phys_h.saturating_add(
                                            (4.0 * ui_css_to_phys).round() as i32,
                                        )
                                    });
                                let mut py = client_y.saturating_add(anchor_y_off);
                                if let Some((mx, my, mon_w, mon_h)) =
                                    get_win32_monitor_work_area(main_hwnd).or_else(|| {
                                        st.window
                                            .current_monitor()
                                            .or_else(|| st.window.primary_monitor())
                                            .map(|mon| {
                                                let mpos = mon.position();
                                                let msize = mon.size();
                                                (
                                                    mpos.x,
                                                    mpos.y,
                                                    msize.width.min(i32::MAX as u32) as i32,
                                                    msize.height.min(i32::MAX as u32) as i32,
                                                )
                                            })
                                    })
                                {
                                    let avail_w = mon_w.saturating_sub(margin.saturating_mul(2));
                                    let avail_h = mon_h.saturating_sub(margin.saturating_mul(2));
                                    if avail_w > 0 {
                                        pop_phys_w = pop_phys_w.min(avail_w).max(240.min(avail_w));
                                    }
                                    if avail_h > 0 {
                                        pop_phys_h = pop_phys_h.min(avail_h).max(160.min(avail_h));
                                    }
                                    let mon_min_x = mx.saturating_add(margin);
                                    let mon_min_y = my.saturating_add(margin);
                                    let mon_max_x = mx
                                        .saturating_add(mon_w)
                                        .saturating_sub(pop_phys_w)
                                        .saturating_sub(margin)
                                        .max(mon_min_x);
                                    let mon_max_y = my
                                        .saturating_add(mon_h)
                                        .saturating_sub(pop_phys_h)
                                        .saturating_sub(margin)
                                        .max(mon_min_y);
                                    px = px.clamp(mon_min_x, mon_max_x);
                                    py = py.clamp(mon_min_y, mon_max_y);
                                }

                                let popup_title = format!("{} — Singularity", ext_name);
                                let Ok(popup_win) = WindowBuilder::new()
                                    .with_title(&popup_title)
                                    .with_owner_window(st.window.hwnd())
                                    .with_decorations(open_options)
                                    // MUST be false: borderless (!open_options) popups strip
                                    // WS_CAPTION/WS_THICKFRAME, so tao's undecorated_shadow(true)
                                    // 7px WM_NCCALCSIZE inset would render as a white/Aero frame;
                                    // decorated options windows already use native OS chrome.
                                    .with_undecorated_shadow(false)
                                    .with_skip_taskbar(true)
                                    .with_visible(open_options)
                                    .with_resizable(open_options)
                                    .with_maximizable(open_options)
                                    .with_minimizable(open_options)
                                    .with_background_color((16, 17, 22, 255))
                                    .with_inner_size(Size::Physical(
                                        tao::dpi::PhysicalSize::new(
                                            pop_phys_w.max(1) as u32,
                                            pop_phys_h.max(1) as u32,
                                        ),
                                    ))
                                    .with_position(TaoPhysicalPosition::new(px, py))
                                    .build(elwt)
                                else {
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({ "ext_popup_fallback": ext_id }),
                                    );
                                    return;
                                };
                                let pop_hwnd = popup_win.hwnd() as *mut core::ffi::c_void;
                                enable_win32_immersive_dark_window(pop_hwnd);
                                if !open_options {
                                    // DWM-cloak and enforce borderless WS_POPUP style + bounds
                                    // BEFORE spawning the child CEF browser and BEFORE calling
                                    // show_floating_popover_noactivate so zero blank/black flash occurs.
                                    set_win32_window_cloaked(pop_hwnd, true);
                                    enforce_floating_popover_style_win32(pop_hwnd);
                                    set_floating_popover_bounds_win32(
                                        pop_hwnd,
                                        px,
                                        py,
                                        pop_phys_w.max(1) as u32,
                                        pop_phys_h.max(1) as u32,
                                    );
                                } else {
                                    ensure_win32_clip_children(pop_hwnd);
                                }
                                let active_tab_meta: Option<ActiveTabMeta> = {
                                    let is_safe_ext_active_url = |u: &str| -> bool {
                                        let trimmed = u.trim();
                                        is_nonempty_http_url_prefix(trimmed)
                                            && !cef_runtime::is_blocked_local_ipc_url(
                                                trimmed, bind_port,
                                            )
                                    };
                                    let active_web_live = st.web_visible
                                        || (!st.overlay_open
                                            && st.tab_browsers.contains_key(&st.active_tab_id));
                                    let active_url = if active_web_live {
                                        st.tab_browsers
                                            .get(&st.active_tab_id)
                                            .and_then(read_live_http_url)
                                            .filter(|u| is_safe_ext_active_url(u))
                                            .or_else(|| {
                                                st.tab_last_urls
                                                    .get(&st.active_tab_id)
                                                    .filter(|u| is_safe_ext_active_url(u))
                                                    .cloned()
                                            })
                                            .unwrap_or_default()
                                    } else {
                                        String::new()
                                    };
                                    let active_title = if active_web_live {
                                        st.tab_last_titles
                                            .get(&st.active_tab_id)
                                            .cloned()
                                            .unwrap_or_default()
                                    } else {
                                        String::new()
                                    };
                                    let (active_audible, all_tabs) = collect_extension_tabs_snapshot(
                                        st,
                                        &audible_tabs,
                                        wid,
                                        bind_port,
                                    );
                                    if !active_url.is_empty() || !all_tabs.is_empty() {
                                        cef_runtime::sync_extension_workers_tabs_cef_wait(
                                            st.active_tab_id,
                                            &active_url,
                                            &active_title,
                                            active_audible,
                                            all_tabs.clone(),
                                            Duration::from_millis(50),
                                        );
                                        Some(ActiveTabMeta {
                                            tab_id: st.active_tab_id,
                                            url: active_url,
                                            title: active_title,
                                            audible: active_audible,
                                            all_tabs,
                                        })
                                    } else {
                                        None
                                    }
                                };
                                let (_, _, actual_w, actual_h) =
                                    get_win32_client_screen_rect(pop_hwnd).unwrap_or_else(|| {
                                        let pphys = popup_win.inner_size();
                                        (
                                            0,
                                            0,
                                            pphys.width.min(i32::MAX as u32) as i32,
                                            pphys.height.min(i32::MAX as u32) as i32,
                                        )
                                    });
                                let pop_proxy = proxy.clone();
                                let pop_sink: CefEventSink = Arc::new(move |evt| {
                                    let _ = pop_proxy.send_event(WinEvent::CefCallback(wid, evt));
                                });
                                if let Ok(popup_b) = cef_runtime::create_cef_extension_popup_browser(
                                    popup_win.hwnd(),
                                    0,
                                    0,
                                    actual_w.max(1) as u32,
                                    actual_h.max(1) as u32,
                                    &popup_url,
                                    bind_port,
                                    active_tab_meta,
                                    !open_options,
                                    None,
                                    pop_sink,
                                    Arc::clone(&shared_shell),
                                    Arc::clone(&download_resolver),
                                ) {
                                    if !open_options {
                                        // Show the cloaked owner popup AFTER the child CEF browser exists.
                                        show_floating_popover_noactivate(pop_hwnd);
                                    }
                                    let now = std::time::Instant::now();
                                    let (cloaked, pending_uncloak_deadline) = if open_options {
                                        bring_win32_window_to_front(popup_win.hwnd());
                                        popup_b.focus();
                                        (false, None)
                                    } else {
                                        let fallback_dl = now + Duration::from_millis(360);
                                        let soon = now + Duration::from_millis(ACTIVE_CEF_PUMP_MS);
                                        if next_cef_pump > soon {
                                            next_cef_pump = soon;
                                        }
                                        (true, Some(fallback_dl))
                                    };
                                    let pid = popup_win.id();
                                    st.ext_popup = Some(ExtPopupState {
                                        ext_id,
                                        window_id: pid,
                                        auto_dismiss: !open_options,
                                        anchor_x,
                                        anchor_bottom,
                                        viewport_w,
                                        expected_size: (
                                            actual_w.max(1) as u32,
                                            actual_h.max(1) as u32,
                                        ),
                                        opened_at: now,
                                        cloaked,
                                        pending_uncloak_deadline,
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
                                anchor_x,
                                anchor_y,
                            } => {
                                if !extensions::is_valid_extension_dir_id(&ext_id) {
                                    return;
                                }
                                let effective_lang = lang.unwrap_or_else(|| {
                                    shared_shell
                                        .lock()
                                        .map(|s| s.roaming.profile.language.clone())
                                        .unwrap_or_else(|_| "en".to_string())
                                });
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.close_ext_popup();
                                    let (ax, ay) = match (anchor_x, anchor_y) {
                                        (Some(x), Some(y)) => (x, y),
                                        _ => {
                                            let scale =
                                                sanitize_scale_factor(st.window.scale_factor());
                                            let mut pt = WinPoint { x: 0, y: 0 };
                                            if unsafe { GetCursorPos(&mut pt) != 0 } {
                                                let win_pos = st
                                                    .window
                                                    .inner_position()
                                                    .unwrap_or(TaoPhysicalPosition::new(0, 0));
                                                (
                                                    (pt.x.saturating_sub(win_pos.x) as f64 / scale)
                                                        .round()
                                                        as i32,
                                                    (pt.y.saturating_sub(win_pos.y) as f64 / scale)
                                                        .round()
                                                        as i32,
                                                )
                                            } else {
                                                (0, 0)
                                            }
                                        }
                                    };
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({
                                            "open_ext_context_menu": {
                                                "ext_id": ext_id,
                                                "has_popup": has_popup,
                                                "has_options": has_options,
                                                "lang": effective_lang,
                                                "anchor_x": ax,
                                                "anchor_y": ay
                                            }
                                        }),
                                    );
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
                                    if st.web_visible && !st.overlay_open {
                                        if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                            if !b.is_drm() {
                                                let _ = b.set_web_lifecycle_state_direct(true);
                                            }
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
                            UiIpcCmd::SetOverlay { open, keep_focus } => {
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
                                    if st.web_visible && !st.overlay_open {
                                        if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                            if !b.is_drm() {
                                                let _ = b.set_web_lifecycle_state_direct(true);
                                            }
                                        }
                                    }
                                    st.sync_layout();
                                    if keep_focus {
                                        st.ui_browser.focus();
                                    } else if st.web_visible && !st.overlay_open {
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
                                    &cfg_clone,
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
                                    perform_tab_zoom(st, action.as_str(), &shared_shell);
                                }
                            }
                            UiIpcCmd::WebReload => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    reload_active_tab_checked(
                                        wid,
                                        st,
                                        &shared_shell,
                                        bind_port,
                                        false,
                                        &proxy,
                                    );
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
                                        shell.history_store.clear_all();
                                        let _ = shell.save_history_store();
                                        let _ = shell.roaming.clear_tab_metadata();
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
                                let (dirs, tracked) = {
                                    let shell =
                                        shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                                    collect_download_fs_context(&shell)
                                };
                                let _ = reveal_download_in_explorer_with_allowed(
                                    &path, &dirs, &tracked,
                                );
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
                                    ui_shell_ctx.clone(),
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
                                            ensure_win32_clip_children(
                                                st.window.hwnd() as *mut core::ffi::c_void,
                                            );
                                        }
                                        st.window.set_outer_position(TaoPhysicalPosition::new(
                                            cur_x.saturating_sub(180),
                                            clamp_detach_y_to_virtual_screen(
                                                cur_y.saturating_sub(24),
                                            ),
                                        ));
                                    }
                                } else {
                                    // Instant in-process torn-off window (zero new OS process!)
                                    let drop_pos = if force_new_window {
                                        win_outer.map(|p| (p.x + 36, p.y + 36))
                                    } else {
                                        Some((
                                            cur_x.saturating_sub(180),
                                            clamp_detach_y_to_virtual_screen(
                                                cur_y.saturating_sub(24),
                                            ),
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
                                            pinned: false,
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
                                        ui_shell_ctx.clone(),
                                        new_sid,
                                        new_sess,
                                        drop_pos,
                                    ) {
                                        bring_win32_window_to_front(nst.window.hwnd());
                                        windows.insert(nwid, nst);
                                        last_focused_window_id = Some(nwid);
                                        transferred = true;
                                    }
                                }

                                if transferred {
                                    if is_only_tab {
                                        if let Some(st) = windows.remove(&wid) {
                                            if last_focused_window_id == Some(wid) {
                                                last_focused_window_id = None;
                                            }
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
                                            if windows.is_empty() && track_global_process_lifecycle {
                                                crate::crash_guard::mark_clean_shutdown(&root_dir);
                                            }
                                            st.close_cleanly();
                                        }
                                        if windows.is_empty() {
                                            flush_dirty_stores(
                                                &shared_shell,
                                                &mut history_dirty,
                                                &mut bookmarks_dirty,
                                            );
                                            cef_runtime::flush_cookie_store_cef_sync(
                                                Duration::from_millis(800),
                                            );
                                            if track_global_process_lifecycle {
                                                if let Ok(shell) = shared_shell.lock() {
                                                    shell.roaming.unregister_live_window();
                                                }
                                            }
                                            let _ = cef_runtime::drain_browsers_before_shutdown(
                                                Duration::from_millis(1200),
                                            );
                                            drop(drm_web_context.take());
                                            drop(incognito_ctx.take());
                                            drop(ui_shell_ctx.take());
                                            drop(cef_guard.take());
                                            *control_flow = ControlFlow::Exit;
                                            loop_exiting = true;
                                            let _ = proxy.send_event(WinEvent::LoopExitWake);
                                        }
                                    } else if let Some(st) = windows.get_mut(&wid) {
                                        cef_runtime::cef_cancel_tab_permission_prompts(tab_id);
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
                                        st.remove_hot_tab(tab_id);
                                        st.tab_last_urls.remove(&tab_id);
                                        st.tab_last_titles.remove(&tab_id);
                                        st.tab_last_title_urls.remove(&tab_id);
                                        st.tab_security_info.remove(&tab_id);
                                        st.tab_last_zoom_hosts.remove(&tab_id);
                                        st.blocked_ads_by_tab.remove(&tab_id);
                                        st.tab_nav_history.remove(&tab_id);
                                        st.tab_media_times.remove(&tab_id);
                                        st.tab_media_times_ms.remove(&tab_id);
                                        st.tab_scroll_ys.remove(&tab_id);
                                        st.tab_bg_intents.remove(&tab_id);
                                        st.last_favicon_at.remove(&tab_id);
                                        st.tab_crash_recoveries.remove(&tab_id);
                                        st.tab_cookie_mismatch_repaired_at.remove(&tab_id);
                                        st.tab_drm_pinned.remove(&tab_id);
                                        st.tab_drm_opted_out.remove(&tab_id);
                                        st.loading_tabs.remove(&tab_id);
                                        st.tab_is_loading.remove(&tab_id);
                                        st.pending_page_html_saves.remove(&tab_id);
                                        if let Ok(mut shell) = shared_shell.lock() {
                                            shell.media_sessions.remove_tab(tab_id);
                                        }
                                        if let Some(tree) = st.split_layout.take() {
                                            let remaining = tree.close_leaf(tab_id);
                                            st.split_layout =
                                                remaining.filter(|t| t.leaf_tab_ids().len() >= 2);
                                            st.sync_layout();
                                        }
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
                                is_pinned,
                                is_muted,
                                group_collapsed,
                                groups,
                                lang,
                                anchor_x,
                                anchor_y,
                            } => {
                                let effective_lang = lang.unwrap_or_else(|| {
                                    shared_shell
                                        .lock()
                                        .map(|s| s.roaming.profile.language.clone())
                                        .unwrap_or_else(|_| "en".to_string())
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
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.close_ext_popup();
                                    let (ax, ay) = match (anchor_x, anchor_y) {
                                        (Some(x), Some(y)) => (x, y),
                                        _ => {
                                            let scale =
                                                sanitize_scale_factor(st.window.scale_factor());
                                            let mut pt = WinPoint { x: 0, y: 0 };
                                            if unsafe { GetCursorPos(&mut pt) != 0 } {
                                                let win_pos = st
                                                    .window
                                                    .inner_position()
                                                    .unwrap_or(TaoPhysicalPosition::new(0, 0));
                                                (
                                                    (pt.x.saturating_sub(win_pos.x) as f64 / scale)
                                                        .round()
                                                        as i32,
                                                    (pt.y.saturating_sub(win_pos.y) as f64 / scale)
                                                        .round()
                                                        as i32,
                                                )
                                            } else {
                                                (0, 0)
                                            }
                                        }
                                    };
                                    let groups_json: Vec<serde_json::Value> = groups
                                        .iter()
                                        .take(24)
                                        .map(|g| {
                                            serde_json::json!({
                                                "id": g.id,
                                                "title": g.title
                                            })
                                        })
                                        .collect();
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({
                                            "open_tab_context_menu": {
                                                "kind": kind,
                                                "tab_id": tab_id,
                                                "group_id": group_id,
                                                "tab_in_group": tab_in_group,
                                                "can_reopen": can_reopen,
                                                "is_unloaded": is_unloaded,
                                                "is_pinned": is_pinned,
                                                "is_muted": is_muted,
                                                "group_collapsed": group_collapsed,
                                                "groups": groups_json,
                                                "other_window_ids": other_window_ids,
                                                "lang": effective_lang,
                                                "anchor_x": ax,
                                                "anchor_y": ay
                                            }
                                        }),
                                    );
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
                            UiIpcCmd::PageContextAction { action, url, x, y } => {
                                if action == "back" || action == "forward" {
                                    if let Some(st) = windows.get_mut(&wid) {
                                        let is_private = shared_shell
                                            .lock()
                                            .map(|s| s.private_browsing_active)
                                            .unwrap_or(false);
                                        if action == "back" {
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
                                        } else {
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
                                    return;
                                }
                                if action == "reload" {
                                    if let Some(st) = windows.get_mut(&wid) {
                                        reload_active_tab_checked(
                                            wid,
                                            st,
                                            &shared_shell,
                                            bind_port,
                                            false,
                                            &proxy,
                                        );
                                    }
                                    return;
                                }
                                let mut show_copy_img_toast = false;
                                if let Some(st) = windows.get(&wid) {
                                    if let Some(b) = st.tab_browsers.get(&st.active_tab_id) {
                                        match action.as_str() {
                                            "print" => b.print(),
                                            "view_source" => b.view_source(),
                                            "inspect" => {
                                                if let (Some(ix), Some(iy)) = (x, y) {
                                                    b.open_devtools_at(ix, iy);
                                                } else {
                                                    b.open_devtools(None, None);
                                                }
                                            }
                                            "save_as" => {
                                                let target = url
                                                    .as_deref()
                                                    .map(str::trim)
                                                    .filter(|s| !s.is_empty())
                                                    .map(str::to_string)
                                                    .or_else(|| read_live_http_url(b))
                                                    .or_else(|| {
                                                        st.tab_last_urls
                                                            .get(&st.active_tab_id)
                                                            .cloned()
                                                    });
                                                if let Some(dl_url) = target {
                                                    if !cef_runtime::is_blocked_local_ipc_url(
                                                        &dl_url, bind_port,
                                                    ) {
                                                        b.start_download(&dl_url);
                                                    }
                                                }
                                            }
                                            "copy_image" => {
                                                if let Some(img_url) = url
                                                    .as_deref()
                                                    .map(str::trim)
                                                    .filter(|s| !s.is_empty() && s.len() <= 8192)
                                                {
                                                    if !cef_runtime::is_blocked_local_ipc_url(
                                                        img_url, bind_port,
                                                    ) {
                                                        if let Ok(url_json) =
                                                            serde_json::to_string(img_url)
                                                        {
                                                            let js = format!(
                                                                "(function(src){{(async function(){{try{{const drawAndCopy=(imgEl)=>new Promise((resolve,reject)=>{{try{{const w=imgEl.naturalWidth||imgEl.width||0;const h=imgEl.naturalHeight||imgEl.height||0;if(!w||!h)return reject(new Error('empty'));const c=document.createElement('canvas');c.width=w;c.height=h;const ctx=c.getContext('2d');if(!ctx)return reject(new Error('no2d'));ctx.drawImage(imgEl,0,0);c.toBlob(async(blob)=>{{try{{if(!blob)return reject(new Error('blob'));await navigator.clipboard.write([new ClipboardItem({{'image/png':blob}})]);resolve(true);}}catch(e){{reject(e);}}}},'image/png');}}catch(e){{reject(e);}}}});try{{const resp=await fetch(src,{{credentials:'include'}});if(resp.ok){{const rawBlob=await resp.blob();if(rawBlob.type==='image/png'&&navigator.clipboard&&window.ClipboardItem){{await navigator.clipboard.write([new ClipboardItem({{'image/png':rawBlob}})]);return;}}const bmpUrl=URL.createObjectURL(rawBlob);try{{const im=new Image();await new Promise((res,rej)=>{{im.onload=res;im.onerror=rej;im.src=bmpUrl;}});await drawAndCopy(im);return;}}finally{{URL.revokeObjectURL(bmpUrl);}}}}}}catch(_){{}}const imgs=Array.from(document.querySelectorAll('img'));const match=imgs.find(el=>el.currentSrc===src||el.src===src);if(match){{await drawAndCopy(match);return;}}const im2=new Image();im2.crossOrigin='anonymous';await new Promise((res,rej)=>{{im2.onload=res;im2.onerror=rej;im2.src=src;}});await drawAndCopy(im2);}}catch(_){{}}}})();}})({});",
                                                                url_json
                                                            );
                                                            b.evaluate_script(&js);
                                                            show_copy_img_toast = true;
                                                        }
                                                    }
                                                }
                                            }
                                            "cut" | "copy" | "paste" | "select_all" => {
                                                b.exec_edit_command(action.as_str());
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                if show_copy_img_toast {
                                    let (is_fr, surface_mode) = shared_shell
                                        .lock()
                                        .map(|s| {
                                            (
                                                s.roaming.profile.language == "fr",
                                                s.roaming.profile.surface_mode.clone(),
                                            )
                                        })
                                        .unwrap_or((false, "oled".to_string()));
                                    if let Some(st) = windows.get_mut(&wid) {
                                        let toast_msg = if is_fr {
                                            "Image copiée dans le presse-papiers"
                                        } else {
                                            "Image copied to clipboard"
                                        };
                                        st.show_native_toast(toast_msg, 2800, &surface_mode, None);
                                    }
                                }
                            }
                            UiIpcCmd::HardReload => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    reload_active_tab_checked(
                                        wid,
                                        st,
                                        &shared_shell,
                                        bind_port,
                                        true,
                                        &proxy,
                                    );
                                }
                            }
                            UiIpcCmd::StopLoad => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    let tid = st.active_tab_id;
                                    if let Some(b) = st.tab_browsers.get(&tid) {
                                        b.stop_load();
                                    }
                                    let prev_loading =
                                        st.tab_is_loading.insert(tid, false).unwrap_or(false);
                                    st.loading_tabs.remove(&tid);
                                    if prev_loading {
                                        emit_tab_nav_state(st, tid);
                                    }
                                }
                            }
                            UiIpcCmd::SetTabAudioMuted { tab_id, muted } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    let tid = if tab_id == 0 { st.active_tab_id } else { tab_id };
                                    st.tab_audio_muted.insert(tid, muted);
                                    if let Some(b) = st.tab_browsers.get(&tid) {
                                        b.set_audio_muted(muted);
                                    }
                                    if let Ok(mut shell) = shared_shell.lock() {
                                        shell.media_sessions.update_tab(tid, |sess| {
                                            sess.is_muted = muted;
                                        });
                                    }
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &UiAudioMutedSync {
                                            tab_id: tid,
                                            audio_muted: muted,
                                        },
                                    );
                                }
                            }
                            UiIpcCmd::SetSplitLayout {
                                tab_ids,
                                pane_urls,
                                orientation,
                                ratio,
                            } => {
                                let is_private = shared_shell
                                    .lock()
                                    .map(|s| s.private_browsing_active)
                                    .unwrap_or(false);
                                if let Some(st) = windows.get_mut(&wid) {
                                    let mut unique_panes: Vec<(u64, Option<&str>)> =
                                        Vec::with_capacity(4);
                                    for (idx, &tid) in tab_ids.iter().enumerate() {
                                        if tid == 0
                                            || tid == 9999
                                            || tid == FLOATING_POPOVER_TAB_ID
                                            || unique_panes.iter().any(|&(seen, _)| seen == tid)
                                        {
                                            continue;
                                        }
                                        let pane_url = pane_urls
                                            .get(idx)
                                            .map(|s| s.trim())
                                            .filter(|s| !s.is_empty());
                                        unique_panes.push((tid, pane_url));
                                        if unique_panes.len() >= 4 {
                                            break;
                                        }
                                    }
                                    if unique_panes.len() < 2 {
                                        st.split_layout = None;
                                    } else {
                                        let ori = if orientation.eq_ignore_ascii_case("vertical") {
                                            singularity_core::SplitOrientation::Vertical
                                        } else {
                                            singularity_core::SplitOrientation::Horizontal
                                        };
                                        let r = if ratio.is_finite() && ratio > 0.15 && ratio < 0.85
                                        {
                                            singularity_core::snap_split_ratio(ratio)
                                        } else {
                                            0.5
                                        };
                                        let mut tree = singularity_core::SplitLayoutTree::Split {
                                            orientation: ori,
                                            ratio: r,
                                            first: Box::new(singularity_core::SplitLayoutTree::leaf(
                                                unique_panes[0].0,
                                            )),
                                            second: Box::new(singularity_core::SplitLayoutTree::leaf(
                                                unique_panes[1].0,
                                            )),
                                        };
                                        for &(extra_tid, _) in unique_panes.iter().skip(2) {
                                            tree = singularity_core::SplitLayoutTree::Split {
                                                orientation: ori,
                                                ratio: 0.5,
                                                first: Box::new(tree),
                                                second: Box::new(
                                                    singularity_core::SplitLayoutTree::leaf(
                                                        extra_tid,
                                                    ),
                                                ),
                                            };
                                        }
                                        // Automatically spawn missing web panes and wake any frozen panes
                                        // so Split View never shows a black or frozen viewport!
                                        for &(pane_tid, pane_url_opt) in &unique_panes {
                                            if st.tab_browsers.contains_key(&pane_tid) {
                                                unfreeze_tab_if_frozen(
                                                    wid,
                                                    st,
                                                    pane_tid,
                                                    pane_url_opt,
                                                    bind_port,
                                                    &proxy,
                                                );
                                                continue;
                                            }
                                            let candidate_url = pane_url_opt
                                                .map(str::to_string)
                                                .or_else(|| st.tab_last_urls.get(&pane_tid).cloned());
                                            if let Some(raw_u) = candidate_url {
                                                if is_nonempty_http_url_prefix(&raw_u) {
                                                    if let Ok(scrubbed) = check_navigation_policy(
                                                        &raw_u,
                                                        &shared_shell,
                                                    ) {
                                                        st.tab_last_urls
                                                            .insert(pane_tid, scrubbed.clone());
                                                        st.tab_nav_history
                                                            .entry(pane_tid)
                                                            .or_insert_with(|| {
                                                                TabNavHistory::new_with_url(
                                                                    &scrubbed,
                                                                )
                                                            });
                                                        spawn_content_tab(
                                                            wid,
                                                            st,
                                                            pane_tid,
                                                            &scrubbed,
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
                                                }
                                            }
                                        }
                                        st.split_layout = Some(tree);
                                    }
                                    st.layout_cache.invalidate_ui();
                                    st.layout_cache.invalidate_tab(None);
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
                            UiIpcCmd::ShowToast {
                                msg,
                                duration_ms,
                                surface_mode,
                                action_kind,
                                action_arg,
                            } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    // "Session restored" of a window that opens behind the main
                                    // one would pop up over it, once per window.
                                    if st.startup_in_background
                                        && st.startup_reveal_deadline.is_some()
                                    {
                                        return;
                                    }
                                    let sm = surface_mode
                                        .filter(|s| !s.trim().is_empty())
                                        .unwrap_or_else(|| {
                                            shared_shell
                                                .lock()
                                                .map(|s| s.roaming.profile.surface_mode.clone())
                                                .unwrap_or_else(|_| "trou_noir".to_string())
                                        });
                                    let action = action_kind
                                        .filter(|k| !k.trim().is_empty())
                                        .map(|k| (k, action_arg.unwrap_or_default()));
                                    st.show_native_toast(
                                        &msg,
                                        duration_ms.unwrap_or(3200),
                                        &sm,
                                        action,
                                    );
                                    let soon = std::time::Instant::now()
                                        + Duration::from_millis(ACTIVE_CEF_PUMP_MS);
                                    if next_cef_pump > soon {
                                        next_cef_pump = soon;
                                    }
                                }
                            }
                            UiIpcCmd::DismissToast => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    if let Some(ref mut toast) = st.toast_overlay {
                                        toast.dismiss();
                                    }
                                }
                            }
                            UiIpcCmd::OpenFloatingPopover {
                                kind,
                                anchor_x,
                                anchor_y,
                                width,
                                height,
                                auto_dismiss,
                                anchor_corner,
                                anchor_left,
                                anchor_right,
                                anchor_bottom,
                                viewport_w,
                                align,
                                force_reopen,
                                payload,
                            } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.close_ext_popup();
                                    let allow_toggle_close = !force_reopen.unwrap_or(false)
                                        && !matches!(
                                            kind.as_str(),
                                            "page_context_menu"
                                                | "tab_context_menu"
                                                | "ext_context_menu"
                                                | "permission_prompt"
                                                | "external_protocol_prompt"
                                                | "update_prompt"
                                        );
                                    if allow_toggle_close {
                                        let is_same_visible = st
                                            .floating_popover
                                            .as_ref()
                                            .is_some_and(|fp| fp.visible && fp.current_kind == kind);
                                        if is_same_visible {
                                            st.hide_floating_popover();
                                            st.last_floating_popover_closed = None;
                                            return;
                                        }
                                        if let Some((ref prev_kind, closed_at)) =
                                            st.last_floating_popover_closed
                                        {
                                            if prev_kind == &kind
                                                && closed_at.elapsed() < Duration::from_millis(450)
                                            {
                                                st.last_floating_popover_closed = None;
                                                return;
                                            }
                                        }
                                    }
                                    st.last_floating_popover_closed = None;
                                    let scale = sanitize_scale_factor(st.window.scale_factor());
                                    let main_hwnd = st.window.hwnd() as *mut core::ffi::c_void;
                                    let (client_x, client_y, client_w, client_h) =
                                        get_win32_client_screen_rect(main_hwnd).unwrap_or_else(|| {
                                            let win_inner_pos = st
                                                .window
                                                .inner_position()
                                                .or_else(|_| st.window.outer_position())
                                                .unwrap_or(TaoPhysicalPosition::new(80, 80));
                                            let win_size = st.window.inner_size();
                                            (
                                                win_inner_pos.x,
                                                win_inner_pos.y,
                                                win_size.width.min(i32::MAX as u32) as i32,
                                                win_size.height.min(i32::MAX as u32) as i32,
                                            )
                                        });
                                    let css_to_phys = viewport_w
                                        .filter(|vw| vw.is_finite() && *vw >= 200.0)
                                        .map(|vw| (client_w as f64) / vw)
                                        .map(sanitize_scale_factor)
                                        .unwrap_or(scale);
                                    let clamped_w = width.clamp(160, 1200);
                                    let clamped_h = height.clamp(80, 1100);
                                    let mut phys_w = ((clamped_w as f64) * css_to_phys).round() as i32;
                                    let mut phys_h = ((clamped_h as f64) * css_to_phys).round() as i32;
                                    let margin = (6.0 * css_to_phys).round() as i32;
                                    let (mut px, mut py) =
                                        if anchor_corner.as_deref() == Some("bottom_right") {
                                            let safe_scale = css_to_phys;
                                            let win_logical_w =
                                                ((client_w as f64) / safe_scale).round() as i32;
                                            let win_logical_h =
                                                ((client_h as f64) / safe_scale).round() as i32;
                                            let corner_margin = 16;
                                            let logical_x = (win_logical_w - clamped_w - corner_margin).max(0);
                                            let logical_y = (win_logical_h - clamped_h - corner_margin).max(0);
                                            (
                                                client_x.saturating_add(
                                                    ((logical_x as f64) * safe_scale).round() as i32,
                                                ),
                                                client_y.saturating_add(
                                                    ((logical_y as f64) * safe_scale).round() as i32,
                                                ),
                                            )
                                        } else if let (Some(al), Some(ar)) = (
                                            anchor_left.filter(|v| v.is_finite()),
                                            anchor_right.filter(|v| v.is_finite()),
                                        ) {
                                            let left_px = (al.clamp(-8192.0, 16384.0) * css_to_phys)
                                                .round() as i32;
                                            let right_px = (ar.clamp(-8192.0, 16384.0) * css_to_phys)
                                                .round() as i32;
                                            let raw_x = match align.as_deref() {
                                                Some("left") => client_x.saturating_add(left_px),
                                                Some("center") => {
                                                    let mid_px =
                                                        left_px.saturating_add(right_px) / 2;
                                                    client_x
                                                        .saturating_add(mid_px)
                                                        .saturating_sub(phys_w / 2)
                                                }
                                                _ => client_x
                                                    .saturating_add(right_px)
                                                    .saturating_sub(phys_w),
                                            };
                                            let raw_y = anchor_bottom
                                                .filter(|v| v.is_finite() && *v > 0.0)
                                                .map(|ab| {
                                                    client_y.saturating_add(
                                                        ((ab + 4.0) * css_to_phys).round() as i32,
                                                    )
                                                })
                                                .unwrap_or_else(|| {
                                                    client_y.saturating_add(
                                                        ((anchor_y.clamp(-8192, 16384) as f64)
                                                            * css_to_phys)
                                                            .round()
                                                            as i32,
                                                    )
                                                });
                                            (raw_x, raw_y)
                                        } else {
                                            let eff_anchor_x = anchor_x.clamp(-8192, 16384);
                                            let eff_anchor_y = anchor_y.clamp(-8192, 16384);
                                            (
                                                client_x.saturating_add(
                                                    ((eff_anchor_x as f64) * css_to_phys).round()
                                                        as i32,
                                                ),
                                                client_y.saturating_add(
                                                    ((eff_anchor_y as f64) * css_to_phys).round()
                                                        as i32,
                                                ),
                                            )
                                        };
                                    if let Some((mx, my, mon_w, mon_h)) =
                                        get_win32_monitor_work_area(main_hwnd).or_else(|| {
                                            st.window
                                                .current_monitor()
                                                .or_else(|| st.window.primary_monitor())
                                                .map(|mon| {
                                                    let mpos = mon.position();
                                                    let msize = mon.size();
                                                    (
                                                        mpos.x,
                                                        mpos.y,
                                                        msize.width.min(i32::MAX as u32) as i32,
                                                        msize.height.min(i32::MAX as u32) as i32,
                                                    )
                                                })
                                        })
                                    {
                                        let avail_w = mon_w.saturating_sub(margin.saturating_mul(2));
                                        let avail_h = mon_h.saturating_sub(margin.saturating_mul(2));
                                        if avail_w > 0 {
                                            phys_w = phys_w.min(avail_w).max(160.min(avail_w));
                                        }
                                        if avail_h > 0 {
                                            phys_h = phys_h.min(avail_h).max(80.min(avail_h));
                                        }
                                        let mon_min_x = mx.saturating_add(margin);
                                        let mon_max_x = mx
                                            .saturating_add(mon_w)
                                            .saturating_sub(phys_w)
                                            .saturating_sub(margin)
                                            .max(mon_min_x);
                                        let mut min_y = my.saturating_add(margin);
                                        let mon_max_y = my
                                            .saturating_add(mon_h)
                                            .saturating_sub(phys_h)
                                            .saturating_sub(margin)
                                            .max(min_y);
                                        px = px.clamp(mon_min_x, mon_max_x);
                                        let top_chrome_logical =
                                            st.effective_top_chrome_logical_height();
                                        if anchor_y >= 72 && top_chrome_logical > 0.0 {
                                            let bar_floor = client_y.saturating_add(
                                                (top_chrome_logical * css_to_phys).round() as i32,
                                            );
                                            if bar_floor <= mon_max_y {
                                                min_y = min_y.max(bar_floor);
                                            }
                                        }
                                        py = py.clamp(min_y, mon_max_y);
                                    }
                                    let want_auto_dismiss = auto_dismiss.unwrap_or(true);
                                    let target_w = phys_w.max(1) as u32;
                                    let target_h = phys_h.max(1) as u32;
                                    let open_spec = FloatingPopoverOpenSpec {
                                        kind: kind.clone(),
                                        payload: payload.clone(),
                                        pos: (px, py),
                                        size: (target_w, target_h),
                                        auto_dismiss: want_auto_dismiss,
                                    };

                                    if let Some(ref fp) = st.floating_popover {
                                        let live = fp.browser.has_live_main_frame();
                                        let healthy = live && fp.consecutive_paint_timeouts < 2;
                                        if !healthy {
                                            crate::crash_guard::record_runtime_diagnostic(
                                                "floating_popover_respawn",
                                                &format!(
                                                    "kind={} live={} timeouts={}",
                                                    kind, live, fp.consecutive_paint_timeouts
                                                ),
                                            );
                                            st.close_floating_popover();
                                        }
                                    }

                                    if st.floating_popover.is_none() {
                                        st.floating_popover = spawn_floating_popover_state(
                                            elwt,
                                            wid,
                                            st,
                                            bind_port,
                                            &cfg_clone,
                                            &proxy,
                                            &ui_shell_ctx,
                                            &shared_shell,
                                            &download_resolver,
                                            open_spec.clone(),
                                            false,
                                            false,
                                        );
                                    }

                                    if let Some(ref mut fp) = st.floating_popover {
                                        let was_visible_same_kind = fp.visible
                                            && fp.current_kind == kind
                                            && fp.pending_uncloak_deadline.is_none();
                                        let hwnd = fp.window.hwnd() as *mut core::ffi::c_void;
                                        if !was_visible_same_kind {
                                            set_win32_window_cloaked(hwnd, true);
                                        }
                                        if fp.window.fullscreen().is_some() {
                                            fp.window.set_fullscreen(None);
                                        }
                                        if fp.window.is_maximized() {
                                            fp.window.set_maximized(false);
                                        }
                                        enforce_floating_popover_style_win32(hwnd);
                                        fp.expected_size = (target_w, target_h);
                                        fp.expected_pos = (px, py);
                                        fp.resize_correction_attempts = 0;
                                        fp.non2xx_respawn_attempted = false;
                                        fp.paint_timeout_respawn_attempted = false;
                                        fp.last_open_spec = Some(open_spec);
                                        set_floating_popover_bounds_win32(
                                            hwnd, px, py, target_w, target_h,
                                        );
                                        let _ = fp.browser.set_bounds(0, 0, target_w, target_h);
                                        fp.visible = true;
                                        fp.auto_dismiss = want_auto_dismiss;
                                        fp.current_kind = kind.clone();
                                        fp.opened_at = std::time::Instant::now();
                                        fp.reveal_seq = fp.reveal_seq.wrapping_add(1).max(1);
                                        let reveal_seq = fp.reveal_seq;
                                        if !was_visible_same_kind {
                                            let timeout_ms = if fp.ready { 700 } else { 3500 };
                                            fp.pending_uncloak_deadline = Some(
                                                std::time::Instant::now()
                                                    + Duration::from_millis(timeout_ms),
                                            );
                                            show_floating_popover_noactivate(hwnd);
                                        } else if !want_auto_dismiss {
                                            show_floating_popover_noactivate(hwnd);
                                        }
                                        let _ = fp.browser.set_visible(true);
                                        if fp.ready {
                                            fp.pending_open = None;
                                            dispatch_floating_popover_open(
                                                &fp.browser,
                                                &kind,
                                                &payload,
                                                reveal_seq,
                                            );
                                        } else {
                                            fp.pending_open = Some((kind.clone(), payload.clone()));
                                        }
                                        next_cef_pump = std::time::Instant::now();
                                    }
                                }
                            }
                            UiIpcCmd::CloseFloatingPopover => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    st.hide_floating_popover();
                                    st.last_floating_popover_closed = None;
                                }
                            }
                            UiIpcCmd::PopoverPainted { seq } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    let should_reveal = st.floating_popover.as_ref().is_some_and(
                                        |fp| {
                                            fp.visible
                                                && fp.pending_uncloak_deadline.is_some()
                                                && (seq == 0 || seq == fp.reveal_seq)
                                        },
                                    );
                                    if should_reveal {
                                        if let Some(ref mut fp) = st.floating_popover {
                                            fp.consecutive_paint_timeouts = 0;
                                            fp.paint_timeout_respawn_attempted = false;
                                        }
                                        st.reveal_floating_popover_now();
                                    }
                                }
                            }
                            UiIpcCmd::PopoverAction {
                                action,
                                payload,
                                close,
                            } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    let keep_open = payload
                                        .get("keep_open")
                                        .and_then(|v| v.as_bool())
                                        .unwrap_or(false);
                                    let should_close = match close {
                                        Some(c) => c,
                                        None => {
                                            !keep_open
                                                && !matches!(
                                                    action.as_str(),
                                                    "zoom_in"
                                                        | "zoom_out"
                                                        | "zoom_reset"
                                                        | "media_control"
                                                        | "download_action"
                                                        | "toggle_adblock"
                                                        | "toggle_adblock_site"
                                                        | "toggle_mullvad"
                                                        | "toggle_mullvad_bypass"
                                                        | "keep_open"
                                                )
                                        }
                                    };
                                    emit_ui_sync(
                                        &st.ui_browser,
                                        &serde_json::json!({
                                            "popover_action": {
                                                "action": action,
                                                "payload": payload
                                            }
                                        }),
                                    );
                                    if should_close {
                                        st.hide_floating_popover();
                                    }
                                }
                            }
                            UiIpcCmd::PickDownloadDir => {
                                static DL_PICKER_BUSY: std::sync::atomic::AtomicBool =
                                    std::sync::atomic::AtomicBool::new(false);
                                if DL_PICKER_BUSY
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
                                let initial_dir = shared_shell
                                    .lock()
                                    .ok()
                                    .and_then(|s| s.roaming.profile.download_dir.clone())
                                    .filter(|d| !d.trim().is_empty())
                                    .or_else(|| {
                                        Some(
                                            resolve_downloads_dir()
                                                .to_string_lossy()
                                                .into_owned(),
                                        )
                                    });
                                let pick_proxy = proxy.clone();
                                if std::thread::Builder::new()
                                    .name("singularity-dl-dir-picker".into())
                                    .spawn(move || {
                                        // Use a null owner HWND (`0`) on this worker thread to
                                        // prevent cross-thread Win32 modal input deadlocks.
                                        let picked = pick_win32_downloads_folder(
                                            0,
                                            initial_dir.as_deref(),
                                        );
                                        DL_PICKER_BUSY
                                            .store(false, std::sync::atomic::Ordering::Release);
                                        if let Some(path) = picked {
                                            let _ = pick_proxy.send_event(
                                                WinEvent::DownloadDirPicked { win_id: wid, path },
                                            );
                                        }
                                    })
                                    .is_err()
                                {
                                    DL_PICKER_BUSY
                                        .store(false, std::sync::atomic::Ordering::Release);
                                }
                            }
                            UiIpcCmd::MediaTabControl {
                                tab_id,
                                action,
                                value,
                            } => {
                                if let Some(st) = windows.get_mut(&wid) {
                                    let tid = if tab_id == 0 { st.active_tab_id } else { tab_id };
                                    match action.as_str() {
                                        "mute" => {
                                            if let Some(b) = st.tab_browsers.get(&tid) {
                                                b.set_audio_muted(true);
                                                st.tab_audio_muted.insert(tid, true);
                                                if let Ok(mut shell) = shared_shell.lock() {
                                                    shell.media_sessions.update_tab(tid, |sess| {
                                                        sess.is_muted = true;
                                                    });
                                                }
                                                emit_ui_sync(
                                                    &st.ui_browser,
                                                    &UiAudioMutedSync {
                                                        tab_id: tid,
                                                        audio_muted: true,
                                                    },
                                                );
                                            }
                                        }
                                        "unmute" => {
                                            if let Some(b) = st.tab_browsers.get(&tid) {
                                                b.set_audio_muted(false);
                                                st.tab_audio_muted.insert(tid, false);
                                                if let Ok(mut shell) = shared_shell.lock() {
                                                    shell.media_sessions.update_tab(tid, |sess| {
                                                        sess.is_muted = false;
                                                    });
                                                }
                                                emit_ui_sync(
                                                    &st.ui_browser,
                                                    &UiAudioMutedSync {
                                                        tab_id: tid,
                                                        audio_muted: false,
                                                    },
                                                );
                                            }
                                        }
                                        "toggle_mute" => {
                                            if let Some(b) = st.tab_browsers.get(&tid) {
                                                let next = !b.is_audio_muted();
                                                b.set_audio_muted(next);
                                                st.tab_audio_muted.insert(tid, next);
                                                if let Ok(mut shell) = shared_shell.lock() {
                                                    shell.media_sessions.update_tab(tid, |sess| {
                                                        sess.is_muted = next;
                                                    });
                                                }
                                                emit_ui_sync(
                                                    &st.ui_browser,
                                                    &UiAudioMutedSync {
                                                        tab_id: tid,
                                                        audio_muted: next,
                                                    },
                                                );
                                            }
                                        }
                                        "focus" => {
                                            emit_ui_sync(
                                                &st.ui_browser,
                                                &serde_json::json!({ "media_focus_tab": tid }),
                                            );
                                        }
                                        "close" => {
                                            emit_ui_sync(
                                                &st.ui_browser,
                                                &serde_json::json!({ "media_close_tab": tid }),
                                            );
                                        }
                                        other => {
                                            if let Some(js) =
                                                build_media_control_script(other, value)
                                            {
                                                if let Some(b) = st.tab_browsers.get(&tid) {
                                                    b.evaluate_script(&js);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::SetPowerSaver { enabled } => {
                                power_saver_mode = enabled;
                                power_saver_atomic.store(enabled, Ordering::Release);
                                manual_power_saver_override = Some(enabled);
                                let any_audio_playing = audible_tabs.iter().any(|(w, tid)| {
                                    windows
                                        .get(w)
                                        .is_some_and(|st| st.tab_browsers.contains_key(tid))
                                });
                                let next_tree_eco = enabled && all_minimized && !any_audio_playing;
                                if next_tree_eco != eco_qos_currently_applied {
                                    let _ = set_win32_process_eco_qos(next_tree_eco);
                                    eco_qos_currently_applied = next_tree_eco;
                                    last_eco_qos_refresh_at = std::time::Instant::now();
                                }
                                if let Ok(mut shell) = shared_shell.lock() {
                                    shell.roaming.profile.power_saver_mode = enabled;
                                    shell.sync_power_saver_runtime();
                                    shell.roaming.schedule_save_profile();
                                }
                                let tab_ps_js = if enabled {
                                    POWER_SAVER_TAB_ENABLE_JS
                                } else {
                                    POWER_SAVER_TAB_DISABLE_JS
                                };
                                for (&other_wid, st) in windows.iter_mut() {
                                    st.power_saver_mode = enabled;
                                    st.sync_layout();
                                    for b in st.tab_browsers.values() {
                                        b.evaluate_script(tab_ps_js);
                                    }
                                    if other_wid != wid {
                                        emit_ui_sync(
                                            &st.ui_browser,
                                            &serde_json::json!({ "power_saver_mode": enabled }),
                                        );
                                    }
                                }
                            }
                            UiIpcCmd::OpenPrivateWindow => {
                                let spawn_res: Result<(), String> = std::env::current_exe()
                                    .map_err(|e| e.to_string())
                                    .and_then(|exe| {
                                        use std::os::windows::process::CommandExt;
                                        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                                        Command::new(exe)
                                            .arg("--private")
                                            .arg("--new-window")
                                            .creation_flags(CREATE_NO_WINDOW)
                                            .spawn()
                                            .map(|_| ())
                                            .map_err(|e| e.to_string())
                                    });
                                if let Err(err) = spawn_res {
                                    eprintln!(
                                        "[singularity] Failed to spawn isolated private window: {}",
                                        err
                                    );
                                    let (is_fr, surface_mode) = shared_shell
                                        .lock()
                                        .map(|s| {
                                            (
                                                s.roaming.profile.language == "fr",
                                                s.roaming.profile.surface_mode.clone(),
                                            )
                                        })
                                        .unwrap_or((false, "oled".to_string()));
                                    if let Some(st) = windows.get_mut(&wid) {
                                        let toast_msg = if is_fr {
                                            "Impossible d'ouvrir une fenêtre privée isolée"
                                        } else {
                                            "Failed to open an isolated private window"
                                        };
                                        st.show_native_toast(toast_msg, 4500, &surface_mode, None);
                                    }
                                }
                            }
                            UiIpcCmd::VaultAutofillFill { tab_id, entry_id } => {
                                let trimmed_id = entry_id.trim();
                                if !trimmed_id.is_empty() {
                                    if let Some(st) = windows.get(&wid) {
                                        let tid = if tab_id != 0 {
                                            tab_id
                                        } else {
                                            st.active_tab_id
                                        };
                                        if st.web_visible && tid != 0 && tid == st.active_tab_id {
                                            if let Some(tab_browser) = st.tab_browsers.get(&tid) {
                                                if let Some(tab_url) = tab_browser.url() {
                                                    if let Some(safe_origin) =
                                                        crate::api_v3::is_safe_autofill_origin(
                                                            &tab_url, &tab_url,
                                                        )
                                                    {
                                                        let creds_pair: Option<(
                                                            Zeroizing<String>,
                                                            Zeroizing<String>,
                                                        )> = {
                                                            let mut shell = shared_shell
                                                                .lock()
                                                                .unwrap_or_else(|e| e.into_inner());
                                                            enforce_vault_auto_lock_and_sync(
                                                                &mut shell,
                                                                &cfg_clone,
                                                            );
                                                            if shell.vault.is_locked() {
                                                                None
                                                            } else {
                                                                let found = shell
                                                                    .vault
                                                                    .match_for_uri(&tab_url)
                                                                    .ok()
                                                                    .and_then(|matches| {
                                                                        matches.into_iter().find_map(
                                                                            |m| {
                                                                                if m.item.id
                                                                                    != trimmed_id
                                                                                {
                                                                                    return None;
                                                                                }
                                                                                if let singularity_vault::VaultItemKind::Login(ref login) = m.item.kind {
                                                                                    Some((
                                                                                        Zeroizing::new(login.username.clone()),
                                                                                        Zeroizing::new(login.password.clone()),
                                                                                    ))
                                                                                } else {
                                                                                    None
                                                                                }
                                                                            },
                                                                        )
                                                                    });
                                                                if found.is_some() {
                                                                    shell.touch_vault_activity();
                                                                    cfg_clone.note_vault_activity(
                                                                        shell.vault_auto_lock_secs,
                                                                    );
                                                                }
                                                                found
                                                            }
                                                        };
                                                        if let Some((username, password)) =
                                                            creds_pair
                                                        {
                                                            let _ = tab_browser
                                                                .autofill_credentials_main_frame(
                                                                    &safe_origin,
                                                                    username.as_str(),
                                                                    password.as_str(),
                                                                );
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::OpenNewWindowWithUrl { url } => {
                                let trimmed = url.trim();
                                if is_nonempty_http_url_prefix(trimmed)
                                    && !cef_runtime::is_blocked_local_ipc_url(trimmed, bind_port)
                                {
                                    if let Ok(scrubbed) =
                                        check_navigation_policy(trimmed, &shared_shell)
                                    {
                                        let (sid, sess) =
                                            build_single_tab_handoff_session(scrubbed);
                                        if let Ok((nwid, nst)) = create_browser_window(
                                            elwt,
                                            bind_port,
                                            &cfg_clone,
                                            &shared_shell,
                                            &proxy,
                                            &download_resolver,
                                            ui_shell_ctx.clone(),
                                            sid,
                                            sess,
                                            None,
                                        ) {
                                            bring_win32_window_to_front(nst.window.hwnd());
                                            windows.insert(nwid, nst);
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::OpenPrivateWindowWithUrl { url } => {
                                let trimmed = url.trim();
                                if is_nonempty_http_url_prefix(trimmed)
                                    && !cef_runtime::is_blocked_local_ipc_url(trimmed, bind_port)
                                {
                                    if let Ok(scrubbed) =
                                        check_navigation_policy(trimmed, &shared_shell)
                                    {
                                        let spawn_res: Result<(), String> = std::env::current_exe()
                                            .map_err(|e| e.to_string())
                                            .and_then(|exe| {
                                                use std::os::windows::process::CommandExt;
                                                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                                                Command::new(exe)
                                                    .arg("--private")
                                                    .arg("--new-window")
                                                    .arg("--")
                                                    .arg(&scrubbed)
                                                    .creation_flags(CREATE_NO_WINDOW)
                                                    .spawn()
                                                    .map(|_| ())
                                                    .map_err(|e| e.to_string())
                                            });
                                        if let Err(err) = spawn_res {
                                            eprintln!(
                                                "[singularity] Failed to spawn isolated private window for URL: {}",
                                                err
                                            );
                                            let (is_fr, surface_mode) = shared_shell
                                                .lock()
                                                .map(|s| {
                                                    (
                                                        s.roaming.profile.language == "fr",
                                                        s.roaming.profile.surface_mode.clone(),
                                                    )
                                                })
                                                .unwrap_or((false, "oled".to_string()));
                                            if let Some(st) = windows.get_mut(&wid) {
                                                let toast_msg = if is_fr {
                                                    "Impossible d'ouvrir l'URL dans une fenêtre privée isolée"
                                                } else {
                                                    "Failed to open URL in an isolated private window"
                                                };
                                                st.show_native_toast(
                                                    toast_msg,
                                                    4500,
                                                    &surface_mode,
                                                    None,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            UiIpcCmd::SavePage => {
                                static SAVE_PAGE_PICKER_BUSY: std::sync::atomic::AtomicBool =
                                    std::sync::atomic::AtomicBool::new(false);
                                launch_save_file_picker(
                                    wid,
                                    &windows,
                                    &proxy,
                                    &SAVE_PAGE_PICKER_BUSY,
                                    SaveDialogKind::PageHtml,
                                    "html",
                                    "Web Page, HTML Only (*.html;*.htm)",
                                    "*.html;*.htm",
                                    "singularity-save-page-picker",
                                );
                            }
                            UiIpcCmd::ExportPagePdf => {
                                static EXPORT_PDF_PICKER_BUSY: std::sync::atomic::AtomicBool =
                                    std::sync::atomic::AtomicBool::new(false);
                                launch_save_file_picker(
                                    wid,
                                    &windows,
                                    &proxy,
                                    &EXPORT_PDF_PICKER_BUSY,
                                    SaveDialogKind::PagePdf,
                                    "pdf",
                                    "PDF (*.pdf)",
                                    "*.pdf",
                                    "singularity-export-pdf-picker",
                                );
                            }
                            UiIpcCmd::PermissionPromptDecision {
                                prompt_id,
                                origin,
                                kinds,
                                decision,
                                remember,
                                device,
                            } => {
                                if let Some(answer) = crate::device_chooser::take_answer(
                                    prompt_id,
                                    device.filter(|_| decision == "allow"),
                                ) {
                                    if let Some(st) = windows.get_mut(&wid) {
                                        if let Some(TabBrowser::Cef(browser)) =
                                            st.tab_browsers.get(&answer.tab_id)
                                        {
                                            if let Some(picked) = answer.device.as_ref().filter(|_| {
                                                browser.main_frame_origin() == answer.origin
                                            }) {
                                                cef_runtime::set_hid_grants_pref(
                                                    &crate::device_chooser::grant(
                                                        &answer.origin,
                                                        picked,
                                                    ),
                                                );
                                            }
                                            browser.send_hid_reply(
                                                &answer.origin,
                                                &answer.to_page_json(),
                                            );
                                        }
                                        if st.floating_popover.as_ref().is_some_and(|fp| {
                                            fp.current_kind == "permission_prompt"
                                        }) {
                                            st.hide_floating_popover();
                                        }
                                    }
                                    return;
                                }
                                let resolved_meta = cef_runtime::cef_resolve_permission_prompt(
                                    prompt_id, &decision,
                                );
                                let (eff_origin, eff_kinds) =
                                    resolved_meta.unwrap_or((origin, kinds));
                                if let Ok(mut shell) = shared_shell.lock() {
                                    let _ = crate::api_v3::apply_permission_prompt_decision(
                                        &mut shell,
                                        &eff_origin,
                                        &eff_kinds,
                                        &decision,
                                        remember,
                                    );
                                }
                                if let Some(st) = windows.get_mut(&wid) {
                                    if st
                                        .floating_popover
                                        .as_ref()
                                        .is_some_and(|fp| fp.current_kind == "permission_prompt")
                                    {
                                        st.hide_floating_popover();
                                    }
                                }
                            }
                            UiIpcCmd::ExternalProtocolDecision {
                                prompt_id,
                                allow,
                                remember,
                            } => {
                                let is_private = shared_shell
                                    .lock()
                                    .map(|s| s.private_browsing_active)
                                    .unwrap_or(false);
                                if let Some(st) = windows.get_mut(&wid) {
                                    let pending = st.pending_external_protocol.take().filter(|p| {
                                        prompt_id == 0 || p.prompt_id == prompt_id
                                    });
                                    if st.floating_popover.as_ref().is_some_and(|fp| {
                                        fp.current_kind == "external_protocol_prompt"
                                    }) {
                                        st.hide_floating_popover();
                                    }
                                    if allow {
                                        if let Some(pending) = pending {
                                            if remember && !is_private && !pending.origin.is_empty()
                                            {
                                                let _ = remember_external_protocol_for_origin(
                                                    &root_dir,
                                                    &pending.origin,
                                                    &pending.scheme,
                                                );
                                            }
                                            st.last_external_protocol_launch =
                                                Some((pending.url.clone(), std::time::Instant::now()));
                                            let _ = launch_external_protocol_url_win32(&pending.url);
                                        }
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
                if track_global_process_lifecycle {
                    if had_open_windows {
                        crate::crash_guard::mark_planned_restart(&root_dir);
                    } else {
                        crate::crash_guard::mark_clean_shutdown(&root_dir);
                    }
                }
                crate::mullvad_cli::shutdown_direct_proxy_helper();
                if had_open_windows {
                    let drained: Vec<BrowserWindowState> =
                        windows.drain().map(|(_, st)| st).collect();
                    for mut st in drained {
                        st.close_ext_popup();
                        persist_window_on_close(&st, false, &cfg_clone, &shared_shell);
                        st.close_cleanly();
                    }
                    flush_dirty_stores(&shared_shell, &mut history_dirty, &mut bookmarks_dirty);
                    cef_runtime::flush_cookie_store_cef_sync(Duration::from_millis(350));
                    {
                        let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                        shell.roaming.flush_async_persistence();
                        if track_global_process_lifecycle {
                            shell.roaming.unregister_live_window();
                        }
                    }
                } else {
                    flush_dirty_stores(&shared_shell, &mut history_dirty, &mut bookmarks_dirty);
                }
                if cef_guard.is_some() {
                    let _ = cef_runtime::drain_browsers_before_shutdown(
                        Duration::from_millis(800),
                    );
                }
                drop(shutdown_sentinel.take());
                drop(drm_web_context.take());
                drop(incognito_ctx.take());
                drop(ui_shell_ctx.take());
                drop(cef_guard.take());
                set_win32_high_res_timer_enabled(false);
                if let Some(ref priv_dir) = ephemeral_private_profile_dir {
                    let _ = std::fs::remove_dir_all(priv_dir);
                }
            }
            _ => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{
        compute_cef_pump_ceiling_ms, sanitize_url_for_crash_or_log, ACTIVE_CEF_PUMP_MS,
        ACTIVITY_BURST_WINDOW, IDLE_CEF_PUMP_MS, LOADING_CEF_PUMP_MS, MINIMIZED_CEF_PUMP_MS,
        POPUP_CEF_PUMP_MS, POWER_SAVER_ACTIVITY_BURST_WINDOW, POWER_SAVER_IDLE_CEF_PUMP_MS,
        POWER_SAVER_LOADING_CEF_PUMP_MS, POWER_SAVER_MINIMIZED_CEF_PUMP_MS,
    };
    use std::time::Duration;

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn test_adaptive_cef_pump_ceiling_is_sub_2hz_when_idle() {
        // Actively loading visible tab pumps at 125 Hz (8 ms) even after activity burst expires
        assert_eq!(
            compute_cef_pump_ceiling_ms(
                false,
                true,
                false,
                false,
                false,
                false,
                Duration::from_secs(10),
                false
            ),
            LOADING_CEF_PUMP_MS
        );
        // Active burst, active native toast, active tab capture & smoke test stay responsive at 60 Hz (16 ms)
        assert_eq!(
            compute_cef_pump_ceiling_ms(
                false,
                false,
                false,
                false,
                false,
                false,
                Duration::from_millis(50),
                false
            ),
            ACTIVE_CEF_PUMP_MS
        );
        assert_eq!(
            compute_cef_pump_ceiling_ms(
                false,
                false,
                false,
                true,
                false,
                false,
                Duration::from_secs(30),
                false
            ),
            ACTIVE_CEF_PUMP_MS
        );
        assert_eq!(
            compute_cef_pump_ceiling_ms(
                true,
                false,
                false,
                false,
                false,
                false,
                Duration::from_secs(60),
                true
            ),
            ACTIVE_CEF_PUMP_MS
        );
        // Active WASAPI tab capture stays at 60 Hz even when idle, minimized, or in power saver mode
        assert_eq!(
            compute_cef_pump_ceiling_ms(
                false,
                false,
                false,
                false,
                true,
                false,
                Duration::from_secs(30),
                false
            ),
            ACTIVE_CEF_PUMP_MS
        );
        assert_eq!(
            compute_cef_pump_ceiling_ms(
                true,
                false,
                false,
                false,
                true,
                true,
                Duration::from_secs(30),
                false
            ),
            ACTIVE_CEF_PUMP_MS
        );
        assert_eq!(
            compute_cef_pump_ceiling_ms(
                false,
                true,
                false,
                false,
                true,
                false,
                Duration::from_secs(30),
                false
            ),
            LOADING_CEF_PUMP_MS
        );
        // Open auto-dismiss extension popup keeps crisp responsiveness
        assert_eq!(
            compute_cef_pump_ceiling_ms(
                false,
                false,
                true,
                false,
                false,
                false,
                Duration::from_secs(10),
                false
            ),
            POPUP_CEF_PUMP_MS
        );
        // Visible foreground idle stays responsive (<= 50 ms) because mouse/scroll/keyboard input
        // inside child CEF HWNDs never updates `last_activity_at`, while minimized drops to <= 1 Hz.
        let idle_ms = compute_cef_pump_ceiling_ms(
            false,
            false,
            false,
            false,
            false,
            false,
            ACTIVITY_BURST_WINDOW,
            false,
        );
        assert_eq!(idle_ms, IDLE_CEF_PUMP_MS);
        assert!(
            idle_ms <= 250,
            "visible foreground idle ceiling must stay responsive (<= 250 ms)"
        );
        assert!(
            MINIMIZED_CEF_PUMP_MS >= 1000 && POWER_SAVER_MINIMIZED_CEF_PUMP_MS >= 2000,
            "minimized ceiling must stay <= 1 Hz (>= 1000 ms)"
        );
        // Power saver mode relaxes visible idle to 150 ms, cools burst faster (350 ms),
        // caps loading pump to 60 Hz (16 ms), and drops minimized pump to 0.5 Hz (2000 ms).
        assert_eq!(
            compute_cef_pump_ceiling_ms(
                false,
                false,
                false,
                false,
                false,
                true,
                Duration::from_secs(10),
                false
            ),
            POWER_SAVER_IDLE_CEF_PUMP_MS
        );
        assert_eq!(
            compute_cef_pump_ceiling_ms(
                false,
                false,
                false,
                false,
                false,
                true,
                POWER_SAVER_ACTIVITY_BURST_WINDOW,
                false
            ),
            POWER_SAVER_IDLE_CEF_PUMP_MS
        );
        assert_eq!(
            compute_cef_pump_ceiling_ms(
                false,
                true,
                false,
                false,
                false,
                true,
                Duration::from_secs(10),
                false
            ),
            POWER_SAVER_LOADING_CEF_PUMP_MS
        );
        assert_eq!(
            compute_cef_pump_ceiling_ms(
                true,
                true,
                false,
                false,
                false,
                true,
                Duration::from_secs(10),
                false
            ),
            POWER_SAVER_MINIMIZED_CEF_PUMP_MS
        );
        // Minimized windows drop to 1 Hz even if a background tab reports loading
        assert_eq!(
            compute_cef_pump_ceiling_ms(
                true,
                true,
                false,
                false,
                false,
                false,
                Duration::from_secs(10),
                false
            ),
            MINIMIZED_CEF_PUMP_MS
        );
    }

    #[test]
    fn test_sanitize_url_for_crash_or_log_redacts_private_and_sensitive_parts() {
        assert_eq!(
            sanitize_url_for_crash_or_log(
                "https://secret.example.com/private?token=abc#frag",
                true
            ),
            "<private-tab>"
        );
        assert_eq!(sanitize_url_for_crash_or_log("", false), "<none>");
        assert_eq!(
            sanitize_url_for_crash_or_log(
                "https://oauth.example.com/callback?code=secret_oauth&state=123#access_token=xyz",
                false
            ),
            "https://oauth.example.com/callback"
        );
        assert_eq!(
            sanitize_url_for_crash_or_log(
                "https://alice:hunter2@app.example.com/dashboard?session=1",
                false
            ),
            "https://app.example.com/dashboard"
        );
        assert_eq!(
            sanitize_url_for_crash_or_log(
                "http://127.0.0.1:54321/?boot=secret_nonce&win=w1",
                false
            ),
            "http://127.0.0.1:54321/"
        );
    }
}
