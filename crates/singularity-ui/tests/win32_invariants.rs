//! Static source-level regression invariants for Windows-only `windows_loop.rs` and
//! `win32_native.rs` modules (verified on all platforms, including Linux CI).
//!
//! Covers FIX-19:
//! 1. `--private` / `--incognito` child process isolation from global `root_dir` lifecycle
//!    (`running.lock`, `planned_restart.flag`, `Win32ShutdownSentinel`, `live_windows`).
//! 2. `Event::LoopDestroyed` CEF teardown order: `mark_planned_restart` before `close_cleanly`,
//!    and `drain_browsers_before_shutdown` + `incognito_ctx.take()` + `cef_guard.take()` strictly
//!    before `std::fs::remove_dir_all(priv_dir)`.
//! 3. `pick_win32_downloads_folder` null owner HWND on worker thread (zero cross-thread modal
//!    deadlock and zero `IsWindow` TOCTOU race).

use std::path::Path;

fn read_crate_file(rel: &str) -> String {
    let full = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", full.display(), e))
        .replace("\r\n", "\n")
}

/// Asserts that every occurrence of `needle` in `src` has `guard` within the preceding
/// `lookback_lines` lines (preventing accidental unguarded calls in `--private` mode).
fn assert_every_occurrence_guarded(
    src: &str,
    needle: &str,
    guard: &str,
    lookback_lines: usize,
) {
    let lines: Vec<&str> = src.lines().collect();
    let mut found = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        if line.contains(needle) {
            found += 1;
            let start = idx.saturating_sub(lookback_lines);
            let window = lines[start..=idx].join("\n");
            assert!(
                window.contains(guard),
                "occurrence #{} of `{}` at line {} is not guarded by `{}` within preceding {} lines:\n{}",
                found,
                needle,
                idx + 1,
                guard,
                lookback_lines,
                window
            );
        }
    }
    assert!(
        found > 0,
        "expected at least one occurrence of `{}` in source",
        needle
    );
}

#[test]
fn test_private_process_isolated_from_global_lifecycle_and_live_windows() {
    let loop_src = read_crate_file("src/server/windows_loop.rs");

    assert!(
        loop_src.contains("let track_global_process_lifecycle = smoke_opt.is_none() && !launched_private;"),
        "windows_loop.rs must define `track_global_process_lifecycle = smoke_opt.is_none() && !launched_private`"
    );

    // Every global root_dir lifecycle call must be guarded by `track_global_process_lifecycle`
    assert_every_occurrence_guarded(
        &loop_src,
        "detect_previous_crash_and_mark_running_with_cef_log(",
        "track_global_process_lifecycle",
        3,
    );
    assert_every_occurrence_guarded(
        &loop_src,
        "Win32ShutdownSentinel::install(&root_dir)",
        "track_global_process_lifecycle",
        3,
    );
    assert_every_occurrence_guarded(
        &loop_src,
        "shell.roaming.register_live_window(",
        "track_global_process_lifecycle",
        4,
    );
    assert_every_occurrence_guarded(
        &loop_src,
        "shell.roaming.unregister_live_window()",
        "track_global_process_lifecycle",
        20,
    );
    assert_every_occurrence_guarded(
        &loop_src,
        "mark_clean_shutdown(&root_dir)",
        "track_global_process_lifecycle",
        8,
    );
    assert_every_occurrence_guarded(
        &loop_src,
        "mark_planned_restart(&root_dir)",
        "track_global_process_lifecycle",
        25,
    );

    // Ensure `--private` does NOT fall into the smoke-test `else` branch that arms `running.lock`
    let detect_pos = loop_src
        .find("detect_previous_crash_and_mark_running_with_cef_log(")
        .expect("detect_previous_crash_and_mark_running_with_cef_log call");
    let detect_window = &loop_src[detect_pos..(detect_pos + 500).min(loop_src.len())];
    assert!(
        detect_window.contains("else if smoke_opt.is_some()"),
        "smoke-test running.lock arming must use `else if smoke_opt.is_some()` so `--private` does not arm it"
    );
}

#[test]
fn test_loop_destroyed_order_and_private_profile_handle_release() {
    let loop_src = read_crate_file("src/server/windows_loop.rs");

    let loop_pos = loop_src
        .find("Event::LoopDestroyed =>")
        .expect("Event::LoopDestroyed handler");
    let loop_end = loop_src[loop_pos..]
        .find("_ => {}")
        .map(|off| loop_pos + off)
        .expect("end of Event::LoopDestroyed handler");
    let body = &loop_src[loop_pos..loop_end];

    let mark_pos = body
        .find("mark_planned_restart(&root_dir)")
        .expect("mark_planned_restart inside Event::LoopDestroyed");
    let close_pos = body
        .find("st.close_cleanly()")
        .expect("st.close_cleanly inside Event::LoopDestroyed");
    let drain_guard_pos = body
        .find("if cef_guard.is_some()")
        .expect("cef_guard.is_some() guard before drain_browsers_before_shutdown in Event::LoopDestroyed");
    let drain_pos = body
        .find("drain_browsers_before_shutdown(")
        .expect("drain_browsers_before_shutdown inside Event::LoopDestroyed");
    let incog_drop_pos = body
        .find("incognito_ctx.take()")
        .expect("incognito_ctx.take() inside Event::LoopDestroyed");
    let cef_drop_pos = body
        .find("cef_guard.take()")
        .expect("cef_guard.take() inside Event::LoopDestroyed");
    let remove_priv_pos = body
        .find("std::fs::remove_dir_all(priv_dir)")
        .expect("std::fs::remove_dir_all(priv_dir) inside Event::LoopDestroyed");

    assert!(
        mark_pos < close_pos,
        "mark_planned_restart(&root_dir) must run BEFORE st.close_cleanly() in Event::LoopDestroyed"
    );
    assert!(
        close_pos < drain_guard_pos && drain_guard_pos < drain_pos,
        "drain_browsers_before_shutdown must run after close_cleanly and be guarded by cef_guard.is_some()"
    );
    assert!(
        drain_pos < incog_drop_pos && incog_drop_pos < cef_drop_pos,
        "incognito_ctx.take() and cef_guard.take() must run after draining browsers"
    );
    assert!(
        cef_drop_pos < remove_priv_pos,
        "incognito_ctx and cef_guard must be dropped BEFORE std::fs::remove_dir_all(priv_dir) releases CEF file handles"
    );
}

#[test]
fn test_pick_win32_downloads_folder_uses_null_owner_hwnd_without_iswindow_toctou() {
    let win32_src = read_crate_file("src/server/win32_native.rs");
    let fn_start = win32_src
        .find("pub fn pick_win32_downloads_folder(")
        .expect("pick_win32_downloads_folder definition");
    // Bound the slice to the end of `pick_win32_downloads_folder` (next `pub` / `fn` top-level item)
    let after_sig = &win32_src[fn_start..];
    let fn_end = after_sig[1..]
        .find("\npub ")
        .or_else(|| after_sig[1..].find("\nfn "))
        .map(|off| off + 1)
        .unwrap_or(after_sig.len());
    let fn_body = &after_sig[..fn_end];

    assert!(
        fn_body.contains("_owner_hwnd: isize"),
        "pick_win32_downloads_folder should prefix `_owner_hwnd: isize` to avoid unused-variable warnings on Windows"
    );
    assert!(
        fn_body.contains("hwnd_owner: std::ptr::null_mut()"),
        "pick_win32_downloads_folder must pass `hwnd_owner: std::ptr::null_mut()` to avoid cross-thread Win32 modal deadlocks"
    );
    assert!(
        !fn_body.contains("IsWindow("),
        "pick_win32_downloads_folder must not call `IsWindow` on a foreign thread's HWND (TOCTOU race)"
    );

    // Also verify `UiIpcCmd::PickDownloadDir` in `windows_loop.rs` passes null (`0`) instead of `window.hwnd()`
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let cmd_start = loop_src
        .find("UiIpcCmd::PickDownloadDir =>")
        .expect("UiIpcCmd::PickDownloadDir arm");
    let cmd_after = &loop_src[cmd_start..];
    let cmd_end = cmd_after[1..]
        .find("UiIpcCmd::")
        .map(|off| off + 1)
        .unwrap_or(cmd_after.len());
    let cmd_body = &cmd_after[..cmd_end];

    assert!(
        !cmd_body.contains(".window.hwnd()"),
        "UiIpcCmd::PickDownloadDir must not capture main-thread window.hwnd() for the worker thread dialog"
    );
    assert!(
        cmd_body.contains("pick_win32_downloads_folder("),
        "UiIpcCmd::PickDownloadDir must call pick_win32_downloads_folder"
    );
}

#[test]
fn test_windows_loop_http_prefix_check_is_utf8_safe() {
    let loop_src = read_crate_file("src/server/windows_loop.rs");

    assert!(
        !loop_src.contains("trimmed[..7]"),
        "windows_loop.rs must not index `&str` directly with `trimmed[..7]` (panics on multi-byte UTF-8)"
    );
    assert!(
        !loop_src.contains("trimmed[..8]"),
        "windows_loop.rs must not index `&str` directly with `trimmed[..8]` (panics on multi-byte UTF-8)"
    );
    assert!(
        loop_src.contains("is_nonempty_http_url_prefix(trimmed)"),
        "windows_loop.rs must delegate HTTP(S) prefix validation to UTF-8-safe `is_nonempty_http_url_prefix`"
    );

    use singularity_ui::server::is_nonempty_http_url_prefix;

    // Multi-byte UTF-8 strings whose char boundaries fall across byte offsets 7 and 8
    // previously panicked with `byte index 7/8 is not a char boundary`.
    assert!(!is_nonempty_http_url_prefix("hélloééé"));
    assert!(!is_nonempty_http_url_prefix("abcdefé"));
    assert!(!is_nonempty_http_url_prefix("abcdefgé"));
    assert!(!is_nonempty_http_url_prefix("🚀🔥✨🎉"));

    // Valid HTTP/HTTPS URLs (case-insensitive, trimmed, with non-empty suffix)
    assert!(is_nonempty_http_url_prefix("http://example.com"));
    assert!(is_nonempty_http_url_prefix("HTTPS://Example.COM/path"));
    assert!(is_nonempty_http_url_prefix("  Http://a  "));
    assert!(is_nonempty_http_url_prefix("http://é"));
    assert!(is_nonempty_http_url_prefix("https://é"));

    // Bare schemes and non-HTTP schemes are rejected
    assert!(!is_nonempty_http_url_prefix(""));
    assert!(!is_nonempty_http_url_prefix("   "));
    assert!(!is_nonempty_http_url_prefix("http://"));
    assert!(!is_nonempty_http_url_prefix("https://"));
    assert!(!is_nonempty_http_url_prefix("ftp://example.com"));
    assert!(!is_nonempty_http_url_prefix("javascript:alert(1)"));
    assert!(!is_nonempty_http_url_prefix("singularity://settings"));
}

#[test]
fn test_bug_11_open_floating_popover_bottom_right_uses_main_window_inner_size() {
    let state_src = read_crate_file("src/server/windows_state.rs");
    let enum_start = state_src
        .find("OpenFloatingPopover {")
        .expect("OpenFloatingPopover variant in windows_state.rs");
    let enum_end = state_src[enum_start..]
        .find("CloseFloatingPopover")
        .map(|off| enum_start + off)
        .expect("end of OpenFloatingPopover variant");
    let variant_body = &state_src[enum_start..enum_end];

    assert!(
        variant_body.contains("#[serde(default)]\n        anchor_corner: Option<String>"),
        "UiIpcCmd::OpenFloatingPopover must declare `#[serde(default)] anchor_corner: Option<String>`"
    );

    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let arm_start = loop_src
        .find("UiIpcCmd::OpenFloatingPopover {")
        .expect("UiIpcCmd::OpenFloatingPopover arm in windows_loop.rs");
    let arm_end = loop_src[arm_start..]
        .find("UiIpcCmd::CloseFloatingPopover")
        .map(|off| arm_start + off)
        .expect("end of UiIpcCmd::OpenFloatingPopover arm");
    let arm_body = &loop_src[arm_start..arm_end];

    assert!(
        arm_body.contains("anchor_corner,"),
        "UiIpcCmd::OpenFloatingPopover arm must destructure `anchor_corner`"
    );
    assert!(
        arm_body.contains("anchor_corner.as_deref() == Some(\"bottom_right\")"),
        "UiIpcCmd::OpenFloatingPopover must handle `anchor_corner == Some(\"bottom_right\")`"
    );
    assert!(
        arm_body.contains("st.window.inner_size()")
            && arm_body.contains("/ safe_scale")
            && arm_body.contains("corner_margin = 16"),
        "bottom_right anchor must derive logical right/bottom from real `st.window.inner_size()` divided by scale_factor with 16px margin"
    );
}

#[test]
fn test_feat_02_per_tab_loading_and_audio_playing_changed_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let state_src = read_crate_file("src/server/windows_state.rs");
    let tabs_src = read_crate_file("src/server/windows_tabs.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");

    // 1. cef_runtime.rs: AudioPlayingChanged + sg_audio_state renderer bridge
    assert!(
        cef_src.contains("const AUDIO_STATE_MESSAGE_NAME: &str = \"sg_audio_state\";"),
        "cef_runtime.rs must define AUDIO_STATE_MESSAGE_NAME = \"sg_audio_state\""
    );
    assert!(
        cef_src.contains("AudioPlayingChanged {\n        tab_id: u64,\n        audible: bool,\n    },"),
        "CefCallbackEvent must define AudioPlayingChanged {{ tab_id: u64, audible: bool }}"
    );
    assert!(
        cef_src.contains("Self::AudioPlayingChanged { tab_id, audible } =>"),
        "CefCallbackEvent Debug impl must format AudioPlayingChanged"
    );
    assert!(
        cef_src.contains("struct SingularityAudioStateV8Handler;")
            && cef_src.contains("if fn_name != \"__sg_audio_report\""),
        "cef_runtime.rs must register SingularityAudioStateV8Handler for __sg_audio_report"
    );
    assert!(
        cef_src.contains("const PASSIVE_AUDIO_STATE_OBSERVER_JS: &str =")
            && cef_src.contains("'volumechange'")
            && cef_src.contains("AudioContext"),
        "PASSIVE_AUDIO_STATE_OBSERVER_JS must detect <audio>/<video> events and WebAudio AudioContext"
    );
    assert!(
        cef_src.contains("if msg_name == AUDIO_STATE_MESSAGE_NAME")
            && cef_src.contains("(self.cfg.sink)(CefCallbackEvent::AudioPlayingChanged {"),
        "on_process_message_received must handle sg_audio_state and emit CefCallbackEvent::AudioPlayingChanged"
    );

    // 2. windows_state.rs: tab_is_loading, UiTabNavStateSync.is_loading, UiAudioPlayingSync, ShowTabContextMenu.is_muted
    assert!(
        state_src.contains("pub(super) tab_is_loading: HashMap<u64, bool>,")
            && state_src.contains("tab_is_loading: HashMap::new(),"),
        "BrowserWindowState must store and initialize tab_is_loading: HashMap<u64, bool>"
    );
    let nav_sync_start = state_src
        .find("pub(super) struct UiTabNavStateSync {")
        .expect("UiTabNavStateSync definition");
    let nav_sync_end = state_src[nav_sync_start..]
        .find('}')
        .map(|off| nav_sync_start + off)
        .expect("end of UiTabNavStateSync");
    assert!(
        state_src[nav_sync_start..nav_sync_end].contains("pub(super) is_loading: bool,"),
        "UiTabNavStateSync must include `pub(super) is_loading: bool`"
    );
    assert!(
        state_src.contains("pub(super) struct UiAudioPlayingSync {\n    pub(super) tab_id: u64,\n    pub(super) audible: bool,\n}"),
        "windows_state.rs must define UiAudioPlayingSync {{ tab_id: u64, audible: bool }}"
    );
    let ctx_start = state_src
        .find("ShowTabContextMenu {")
        .expect("ShowTabContextMenu variant");
    let ctx_end = state_src[ctx_start..]
        .find("DevToolsAction")
        .map(|off| ctx_start + off)
        .expect("end of ShowTabContextMenu");
    assert!(
        state_src[ctx_start..ctx_end].contains("#[serde(default)]\n        is_muted: bool,"),
        "UiIpcCmd::ShowTabContextMenu must declare `#[serde(default)] is_muted: bool`"
    );

    // 3. windows_tabs.rs: emit_tab_nav_state passes is_loading
    let emit_start = tabs_src
        .find("pub(super) fn emit_tab_nav_state(")
        .expect("emit_tab_nav_state definition");
    let emit_end = tabs_src[emit_start..]
        .find("pub(super) fn perform_tab_go_back(")
        .map(|off| emit_start + off)
        .expect("end of emit_tab_nav_state");
    let emit_body = &tabs_src[emit_start..emit_end];
    assert!(
        emit_body.contains("st\n        .tab_is_loading") && emit_body.contains("is_loading,"),
        "emit_tab_nav_state must read st.tab_is_loading and pass is_loading in UiTabNavStateSync"
    );

    // 4. windows_loop.rs: NavigationStateChanged (incl. background tabs), AudioPlayingChanged, ShowTabContextMenu, StopLoad
    let nav_arm_start = loop_src
        .find("CefCallbackEvent::NavigationStateChanged {")
        .expect("NavigationStateChanged arm");
    let nav_arm_end = loop_src[nav_arm_start..]
        .find("CefCallbackEvent::AudioPlayingChanged {")
        .map(|off| nav_arm_start + off)
        .expect("AudioPlayingChanged arm after NavigationStateChanged");
    let nav_arm = &loop_src[nav_arm_start..nav_arm_end];
    assert!(
        nav_arm.contains("st.tab_is_loading.insert(tab_id, is_loading)")
            && nav_arm.contains("if tab_id == st.active_tab_id || prev_loading != is_loading"),
        "NavigationStateChanged must update tab_is_loading and emit UiTabNavStateSync for background tabs when is_loading changes"
    );

    let audio_arm_end = loop_src[nav_arm_end..]
        .find("CefCallbackEvent::NativeShortcut")
        .map(|off| nav_arm_end + off)
        .expect("end of AudioPlayingChanged arm");
    let audio_arm = &loop_src[nav_arm_end..audio_arm_end];
    assert!(
        audio_arm.contains("shell.media_sessions")
            && audio_arm.contains("UiAudioPlayingSync { tab_id, audible }"),
        "AudioPlayingChanged arm must update shell.media_sessions and emit UiAudioPlayingSync"
    );

    let show_ctx_start = loop_src
        .find("UiIpcCmd::ShowTabContextMenu {")
        .expect("ShowTabContextMenu arm in windows_loop.rs");
    let show_ctx_end = loop_src[show_ctx_start..]
        .find("UiIpcCmd::DevToolsAction")
        .map(|off| show_ctx_start + off)
        .expect("end of ShowTabContextMenu arm");
    let show_ctx_arm = &loop_src[show_ctx_start..show_ctx_end];
    assert!(
        show_ctx_arm.contains("is_muted,") && show_ctx_arm.contains("\"is_muted\": is_muted,"),
        "ShowTabContextMenu handler must destructure and forward is_muted"
    );

    let stop_start = loop_src
        .find("UiIpcCmd::StopLoad =>")
        .expect("UiIpcCmd::StopLoad arm");
    let stop_end = loop_src[stop_start..]
        .find("UiIpcCmd::SetTabAudioMuted")
        .map(|off| stop_start + off)
        .expect("end of StopLoad arm");
    let stop_arm = &loop_src[stop_start..stop_end];
    assert!(
        stop_arm.contains("b.stop_load();") && stop_arm.contains("st.tab_is_loading.insert(tid, false)"),
        "UiIpcCmd::StopLoad must stop the active tab load and clear tab_is_loading"
    );
}

#[test]
fn test_feat_12_save_dialog_html_snapshot_pdf_export_and_context_menu_invariants() {
    let win32_src = read_crate_file("src/server/win32_native.rs");
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let cef_src = read_crate_file("src/cef_runtime.rs");

    // 1. win32_native.rs: pick_save_file_dialog uses GetSaveFileNameW with null owner HWND on worker thread
    let dlg_start = win32_src
        .find("pub(super) fn pick_save_file_dialog(")
        .expect("pick_save_file_dialog definition");
    let dlg_end = win32_src[dlg_start + 1..]
        .find("\n#[repr(C)]")
        .map(|off| dlg_start + 1 + off)
        .unwrap_or(win32_src.len());
    let dlg_body = &win32_src[dlg_start..dlg_end];
    assert!(
        dlg_body.contains("GetSaveFileNameW(")
            && dlg_body.contains("hwnd_owner: std::ptr::null_mut()")
            && dlg_body.contains("OFN_OVERWRITEPROMPT")
            && dlg_body.contains("OFN_NOCHANGEDIR")
            && !dlg_body.contains("IsWindow("),
        "pick_save_file_dialog must call GetSaveFileNameW with null owner HWND and safe OFN flags"
    );

    // 2. windows_state.rs: SaveDialogKind, WinEvent::SaveFilePicked, new UiIpcCmd variants
    assert!(
        state_src.contains("enum SaveDialogKind")
            && state_src.contains("PageHtml,")
            && state_src.contains("PagePdf,")
            && state_src.contains("SaveFilePicked {")
            && state_src.contains("SavePage,")
            && state_src.contains("ExportPagePdf,")
            && state_src.contains("OpenNewWindowWithUrl {")
            && state_src.contains("OpenPrivateWindowWithUrl {")
            && state_src.contains("pending_page_html_saves: HashMap<u64, (String, PathBuf)>"),
        "windows_state.rs must declare SaveDialogKind, SaveFilePicked, pending_page_html_saves, and FEAT-12 UiIpcCmd variants"
    );

    // 3. cef_runtime.rs: bounded sg_page_html_snapshot (<= 32 MiB) V8 + process message bridge
    assert!(
        cef_src.contains("const PAGE_HTML_SNAPSHOT_MESSAGE_NAME: &str = \"sg_page_html_snapshot\";")
            && cef_src.contains("const MAX_PAGE_HTML_SNAPSHOT_BYTES: usize = 32 * 1024 * 1024;")
            && cef_src.contains("struct SingularityPageHtmlSnapshotV8Handler;")
            && cef_src.contains("PageHtmlSnapshot {")
            && cef_src.contains("pub fn request_page_html_snapshot(")
            && cef_src.contains("document.documentElement.outerHTML"),
        "cef_runtime.rs must wire bounded sg_page_html_snapshot extraction via V8 + process message"
    );

    // 4. windows_loop.rs: SavePage, ExportPagePdf, SaveFilePicked, PageHtmlSnapshot, copy_image, link window actions
    assert!(
        loop_src.contains("WinEvent::SaveFilePicked {")
            && loop_src.contains("SaveDialogKind::PageHtml =>")
            && loop_src.contains("SaveDialogKind::PagePdf =>")
            && loop_src.contains("validate_safe_save_output_path(&path, &[\"html\", \"htm\"])")
            && loop_src.contains("validate_safe_save_output_path(&path, &[\"pdf\"])")
            && loop_src.contains("b.print_to_pdf(&safe_pdf)"),
        "windows_loop.rs must validate SaveFilePicked paths and trigger HTML snapshot / print_to_pdf"
    );
    assert!(
        loop_src.contains("CefCallbackEvent::PageHtmlSnapshot {")
            && loop_src.contains("atomic_write_file_safe(&safe_path, html.as_bytes())")
            && loop_src.contains("if !is_private"),
        "windows_loop.rs must atomically write validated PageHtmlSnapshot and skip download history in private mode"
    );
    assert!(
        loop_src.contains("UiIpcCmd::SavePage =>")
            && loop_src.contains("UiIpcCmd::ExportPagePdf =>")
            && loop_src.contains("UiIpcCmd::OpenNewWindowWithUrl { url } =>")
            && loop_src.contains("UiIpcCmd::OpenPrivateWindowWithUrl { url } =>")
            && loop_src.contains("\"copy_image\" =>")
            && loop_src.contains("navigator.clipboard.write([new ClipboardItem({{'image/png':"),
        "windows_loop.rs must implement SavePage, ExportPagePdf, OpenNewWindowWithUrl, OpenPrivateWindowWithUrl, and copy_image"
    );

    // 5. Cross-platform public helper re-exports
    use singularity_ui::server::{sanitize_suggested_filename, validate_safe_save_output_path};
    assert_eq!(sanitize_suggested_filename("Hello: World?", "html"), "Hello World.html");
    assert_eq!(sanitize_suggested_filename("CON", "pdf"), "_CON.pdf");
    assert!(validate_safe_save_output_path(r"\\evil\share\a.html", &["html"]).is_err());
    assert!(validate_safe_save_output_path("../escape.pdf", &["pdf"]).is_err());
}

#[test]
fn test_floating_popover_cloaked_until_painted_no_black_flash() {
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");

    assert!(
        state_src.contains("const DWMWA_CLOAK: u32 = 13;")
            && state_src.contains("pub(super) fn set_win32_window_cloaked(")
            && state_src.contains("PopoverPainted {")
            && state_src.contains("pub(super) reveal_seq: u64,")
            && state_src.contains("pub(super) pending_uncloak_deadline: Option<std::time::Instant>,")
            && state_src.contains("\"__reveal_seq\"")
            && state_src.contains("pub(super) fn reveal_floating_popover_now(&mut self)"),
        "windows_state.rs must cloak floating popovers via DWMWA_CLOAK and expose PopoverPainted / reveal_floating_popover_now"
    );

    let cfg_start = state_src
        .find("pub(super) fn configure_floating_popover_win32(")
        .expect("configure_floating_popover_win32");
    let cfg_end = state_src[cfg_start..]
        .find("pub(super) fn set_win32_window_cloaked(")
        .map(|i| cfg_start + i)
        .expect("end of configure_floating_popover_win32");
    assert!(
        state_src[cfg_start..cfg_end].contains("set_win32_window_cloaked(hwnd, true);"),
        "configure_floating_popover_win32 must start new popover HWNDs cloaked"
    );

    let hide_start = state_src
        .find("pub(super) fn hide_floating_popover(&mut self)")
        .expect("hide_floating_popover");
    let hide_end = state_src[hide_start..]
        .find("pub(super) fn reveal_floating_popover_now(&mut self)")
        .map(|i| hide_start + i)
        .expect("end of hide_floating_popover");
    assert!(
        state_src[hide_start..hide_end].contains("set_win32_window_cloaked(hwnd, true);")
            && state_src[hide_start..hide_end].contains("fp.pending_uncloak_deadline = None;"),
        "hide_floating_popover must re-cloak HWND and clear pending_uncloak_deadline"
    );

    let open_start = loop_src
        .find("UiIpcCmd::OpenFloatingPopover {")
        .expect("OpenFloatingPopover arm");
    let close_start = loop_src[open_start..]
        .find("UiIpcCmd::CloseFloatingPopover =>")
        .map(|i| open_start + i)
        .expect("CloseFloatingPopover arm");
    let open_arm = &loop_src[open_start..close_start];
    assert!(
        open_arm.contains("set_win32_window_cloaked(hwnd, true);")
            && open_arm.contains("fp.pending_uncloak_deadline = Some(")
            && open_arm.contains("show_floating_popover_noactivate(hwnd);")
            && !open_arm.contains("bring_win32_window_to_front(fp.window.hwnd())"),
        "OpenFloatingPopover must show cloaked without flashing or stealing focus before PopoverPainted"
    );

    assert!(
        loop_src.contains("UiIpcCmd::PopoverPainted { seq } =>")
            && loop_src.contains("st.reveal_floating_popover_now();")
            && loop_src.contains("fp.pending_uncloak_deadline.is_none()"),
        "windows_loop.rs must uncloak on PopoverPainted / deadline and guard auto-dismiss while cloaked"
    );
}

#[test]
fn test_external_protocol_app_launch_pipeline() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let win32_src = read_crate_file("src/server/win32_native.rs");
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");

    // 1. CEF intercepts external protocols across all 3 entry points (browse/iframe/redirect, popup, open_urlfrom_tab)
    assert!(
        cef_src.contains("ExternalProtocolRequested {")
            && cef_src.matches("CefCallbackEvent::ExternalProtocolRequested {").count() >= 3
            && cef_src.contains("fn resolve_frame_origin("),
        "cef_runtime.rs must intercept external protocols in on_before_browse, on_before_popup, and on_open_urlfrom_tab"
    );

    // 2. Win32 Registry + shlwapi verification & hardened ShellExecuteW launcher
    assert!(
        win32_src.contains("pub(super) fn lookup_windows_external_protocol_app(")
            && win32_src.contains("\"URL Protocol\"")
            && win32_src.contains("AssocQueryStringW")
            && win32_src.contains("pub(super) fn launch_external_protocol_url_win32(")
            && win32_src.contains("classify_external_protocol_url(trimmed)"),
        "win32_native.rs must verify Windows URL Protocol registration and re-validate before ShellExecuteW"
    );

    // 3. State & event loop wiring (including Remember persistence and Omnibox NavigateWeb support)
    assert!(
        state_src.contains("ExternalProtocolDecision {")
            && state_src.contains("pub(super) struct PendingExternalProtocolPrompt {")
            && loop_src.contains("CefCallbackEvent::ExternalProtocolRequested {")
            && loop_src.contains("UiIpcCmd::ExternalProtocolDecision {")
            && loop_src.contains("handle_external_protocol_request(")
            && loop_src.contains("launch_external_protocol_url_win32(&pending.url)")
            && loop_src.contains("remember_external_protocol_for_origin("),
        "windows_state.rs and windows_loop.rs must wire ExternalProtocolRequested, ExternalProtocolDecision, and ShellExecuteW launch"
    );

    // 4. Cross-platform classifier sanity check
    use singularity_ui::server::{classify_external_protocol_url, ExternalProtocolVerdict};
    assert_eq!(
        classify_external_protocol_url("roblox-player:1+launchmode:play"),
        ExternalProtocolVerdict::External {
            scheme: "roblox-player".to_string()
        }
    );
    assert_eq!(
        classify_external_protocol_url("antigravity://auth/callback?token=123"),
        ExternalProtocolVerdict::External {
            scheme: "antigravity".to_string()
        }
    );
    assert_eq!(
        classify_external_protocol_url("ms-msdt:/id PCWDiagnostic"),
        ExternalProtocolVerdict::BlockedDangerous
    );
    assert_eq!(
        classify_external_protocol_url("https://www.roblox.com"),
        ExternalProtocolVerdict::NotExternal
    );
}

#[test]
fn test_complete_windows_default_browser_registration() {
    let db_src = read_crate_file("src/default_browser.rs");
    let installer_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../singularity-installer/src/main.rs");
    let installer_src = std::fs::read_to_string(&installer_path)
        .expect("read singularity-installer/src/main.rs")
        .replace("\r\n", "\n");

    for (label, src) in [
        ("default_browser.rs", &db_src),
        ("singularity-installer/src/main.rs", &installer_src),
    ] {
        for needle in [
            "SingularityPDF",
            "OpenWithProgids",
            "InstallInfo",
            "IconsVisible",
            "AppUserModelId",
            "\"mailto\"",
            "\"read\"",
            "\"ftp\"",
            "\"webcal\"",
            "\".mhtml\"",
            "\".avif\"",
            "\".xml\"",
            "Software\\Classes\\singularity",
        ] {
            assert!(
                src.contains(needle),
                "{label} must register complete Windows 11 default browser entry `{needle}`"
            );
        }
    }
    assert!(
        db_src.contains("UserChoiceLatest\\ProgId")
            && db_src.contains("pub html_default: bool")
            && db_src.contains("pub pdf_default: bool")
            && db_src.contains("pub all_defaults_set: bool"),
        "default_browser.rs must check Windows 11 24H2 UserChoiceLatest and expose full html/pdf default status"
    );
}

#[test]
fn test_floating_popover_cannot_maximize_or_fullscreen() {
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");

    assert!(
        state_src.contains("pub(super) fn enforce_floating_popover_style_win32(")
            && state_src.contains("WS_MAXIMIZEBOX")
            && state_src.contains("WS_MINIMIZEBOX")
            && state_src.contains("WS_SYSMENU")
            && state_src.contains("WS_MAXIMIZE")
            && state_src.contains("IsZoomed(")
            && state_src.contains("pub(super) expected_size: (u32, u32),")
            && state_src.contains("pub(super) expected_pos: (i32, i32),"),
        "windows_state.rs must strip WS_MAXIMIZEBOX/WS_MINIMIZEBOX/WS_SYSMENU/WS_MAXIMIZE and track expected popover bounds"
    );

    assert!(
        loop_src.contains(".with_maximizable(false)")
            && loop_src.contains(".with_minimizable(false)")
            && loop_src.contains("fp.window.is_maximized()")
            && loop_src.contains("fp.window.set_fullscreen(None);")
            && loop_src.contains("enforce_floating_popover_style_win32("),
        "windows_loop.rs must disable maximize/minimize on floating popovers and snap back any OS resize/maximize attempt"
    );
}

#[test]
fn test_borderless_popups_zero_white_nonclient_border() {
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let css_src = read_crate_file("assets/ui/styles.css");

    // 1. Both floating_popover and ext_popup MUST disable tao's undecorated_shadow(true)
    //    so WM_NCCALCSIZE never carves out a 7px non-client white/Aero Basic frame around WS_POPUP.
    let pop_start = loop_src
        .find(".with_title(\"Singularity Popover\")")
        .expect("floating popover WindowBuilder");
    let pop_end = loop_src[pop_start..]
        .find(".build(elwt)")
        .map(|i| pop_start + i)
        .expect("floating popover build");
    let pop_builder = &loop_src[pop_start..pop_end];
    assert!(
        pop_builder.contains(".with_undecorated_shadow(false)")
            && !pop_builder.contains(".with_undecorated_shadow(true)"),
        "floating popover WindowBuilder must use with_undecorated_shadow(false) to prevent 7px non-client border"
    );

    let ext_start = loop_src
        .find(".with_title(&popup_title)")
        .expect("ext_popup WindowBuilder");
    let ext_end = loop_src[ext_start..]
        .find(".build(elwt)")
        .map(|i| ext_start + i)
        .expect("ext_popup build");
    let ext_builder = &loop_src[ext_start..ext_end];
    assert!(
        ext_builder.contains(".with_undecorated_shadow(false)")
            && !ext_builder.contains(".with_undecorated_shadow(true)"),
        "extension popup WindowBuilder must use with_undecorated_shadow(false) to prevent 7px non-client border"
    );

    // 2. enforce_floating_popover_style_win32 must strip all border/edge extended styles and
    //    re-assert DWMWA_BORDER_COLOR=DWMWA_COLOR_NONE + DWMWA_WINDOW_CORNER_PREFERENCE=DWMWCP_ROUND.
    let enf_start = state_src
        .find("pub(super) fn enforce_floating_popover_style_win32(")
        .expect("enforce_floating_popover_style_win32");
    let enf_end = state_src[enf_start..]
        .find("pub(super) fn configure_floating_popover_win32(")
        .map(|i| enf_start + i)
        .expect("end of enforce_floating_popover_style_win32");
    let enf_fn = &state_src[enf_start..enf_end];
    for needle in [
        "WS_BORDER",
        "WS_DLGFRAME",
        "WS_EX_WINDOWEDGE",
        "WS_EX_DLGMODALFRAME",
        "WS_EX_CLIENTEDGE",
        "WS_EX_STATICEDGE",
        "DWMWA_BORDER_COLOR",
        "DWMWA_COLOR_NONE",
        "DWMWA_WINDOW_CORNER_PREFERENCE",
        "DWMWCP_ROUND",
    ] {
        assert!(
            enf_fn.contains(needle),
            "enforce_floating_popover_style_win32 must handle `{needle}`"
        );
    }

    // 3. reveal_floating_popover_now must enforce styles BEFORE uncloaking (zero 1-frame border flash).
    let rev_start = state_src
        .find("pub(super) fn reveal_floating_popover_now(&mut self)")
        .expect("reveal_floating_popover_now");
    let rev_end = state_src[rev_start..]
        .find("pub(super) fn close_floating_popover(&mut self)")
        .map(|i| rev_start + i)
        .expect("end of reveal_floating_popover_now");
    let rev_fn = &state_src[rev_start..rev_end];
    let first_enforce = rev_fn
        .find("enforce_floating_popover_style_win32(hwnd);")
        .expect("enforce in reveal_floating_popover_now");
    let first_uncloak = rev_fn
        .find("set_win32_window_cloaked(hwnd, false);")
        .expect("uncloak in reveal_floating_popover_now");
    assert!(
        first_enforce < first_uncloak,
        "reveal_floating_popover_now must enforce borderless WS_POPUP style before uncloaking"
    );

    // 4. CSS popover root corner radius matches Win11 DWMWCP_ROUND (8px).
    let pop_css_start = css_src
        .find("body.popover-mode #floating-popover-root {")
        .expect("popover root CSS");
    let pop_css_end = css_src[pop_css_start..]
        .find('}')
        .map(|i| pop_css_start + i)
        .expect("end of popover root CSS");
    assert!(
        css_src[pop_css_start..pop_css_end].contains("border-radius: 8px;"),
        "body.popover-mode #floating-popover-root should use 8px border-radius matching DWMWCP_ROUND"
    );
}

#[test]
fn test_permission_prompt_refcell_no_reentrant_borrow_panic() {
    let cef_src = read_crate_file("src/cef_runtime.rs");

    let start = cef_src
        .find("static PENDING_PERMISSION_PROMPTS:")
        .expect("PENDING_PERMISSION_PROMPTS");
    let end = cef_src[start..]
        .find("wrap_permission_handler!")
        .map(|i| start + i)
        .expect("end of permission prompt helpers");
    let section = &cef_src[start..end];

    // Never call .dismiss() or .resolve() inside any PENDING_PERMISSION_PROMPTS.with(|cell| ...) closure,
    // because CEF synchronously invokes on_dismiss_permission_prompt -> remove_pending_permission_prompt_by_cef_id
    // on the main thread, which would panic with "RefCell already borrowed".
    assert!(
        !section.contains("prune_expired_permission_prompts_locked")
            && section.contains("fn take_expired_permission_prompts_locked(")
            && section.contains("fn dismiss_permission_prompts_unlocked("),
        "cef_runtime.rs must drain expired/evicted/tab permission prompts out of RefCell before dismissing"
    );

    let mut search_from = 0usize;
    let mut with_blocks = 0usize;
    while let Some(rel) = section[search_from..].find("PENDING_PERMISSION_PROMPTS.with(") {
        let blk_start = search_from + rel;
        let blk_end = section[blk_start..]
            .find("});")
            .map(|i| blk_start + i + 3)
            .expect("closing }); for PENDING_PERMISSION_PROMPTS.with");
        let blk = &section[blk_start..blk_end];
        assert!(
            !blk.contains(".dismiss(") && !blk.contains(".resolve("),
            "PENDING_PERMISSION_PROMPTS.with block must not call .dismiss() or .resolve() while RefCell is borrowed:\n{blk}"
        );
        with_blocks += 1;
        search_from = blk_end;
    }
    assert_eq!(
        with_blocks, 4,
        "Expected all 4 PENDING_PERMISSION_PROMPTS.with blocks (register, remove_by_cef_id, resolve, cancel_tab) to be verified"
    );
}








