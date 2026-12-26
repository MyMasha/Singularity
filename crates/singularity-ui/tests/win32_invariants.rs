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

mod common;

use common::{read_crate_file, slice_between};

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









// ============================================================================
// CONSOLIDATED CEF / DRM / WINDOWS LIFECYCLE REGRESSIONS (FORMERLY zone07 & zone09)
// ============================================================================

#[test]
fn test_cookie_visitors_drop_before_wait_no_timeout_hang() {
    let cef_src = read_crate_file("src/cef_runtime.rs");

    // 1. CookieListFinalize must NOT own `grouped`, and list_cookies_metadata_cef_sync must NOT
    //    keep a second Arc clone of `fin` across `wait_condvar_flag` (which prevented Drop from running).
    let list_fin = slice_between(&cef_src, "struct CookieListFinalize {", "impl Drop for CookieListFinalize");
    assert!(
        !list_fin.contains("grouped"),
        "CookieListFinalize must not hold `grouped` (prevents releasing fin before wait_condvar_flag)"
    );
    let list_fn = slice_between(
        &cef_src,
        "pub fn list_cookies_metadata_cef_sync(",
        "fn is_valid_cookie_domain_token(",
    );
    assert!(
        !list_fn.contains("Arc::clone(&fin)")
            && list_fn.contains("drop(visitor);")
            && list_fn.contains("wait_condvar_flag(&done, timeout);"),
        "list_cookies_metadata_cef_sync must drop the sole visitor/fin owner before wait_condvar_flag"
    );

    // 2. repair_corrupted_google_cookies_cef_sync: Pass-2 fallback checks `pass2_cb_deleted == 0`
    //    (not `total_repaired == 0`) and drops `visitor` BEFORE waiting on `pass2_done`.
    let repair_fn = slice_between(
        &cef_src,
        "pub fn repair_corrupted_google_cookies_cef_sync(",
        "pub fn recover_google_cookie_mismatch_cef_sync(",
    );
    assert!(
        repair_fn.contains("if !residual.is_empty() && pass2_cb_deleted == 0 && start.elapsed() < timeout"),
        "Pass-2 residual cleanup must check pass2_cb_deleted == 0 so Pass-1 deletions never suppress it"
    );
    let pass2_drop = repair_fn
        .find("drop(visitor);")
        .expect("drop(visitor) in repair pass 2");
    let pass2_wait = repair_fn
        .find("while !pass2_done.load(Ordering::Acquire)")
        .expect("pass2_done wait loop");
    assert!(
        pass2_drop < pass2_wait,
        "SingularityExactCookieDeleteVisitor must be dropped BEFORE polling pass2_done"
    );

    // 3. recover_google_cookie_mismatch_cef_sync: drops `visitor` BEFORE waiting on `purge_done`.
    let recover_fn = slice_between(
        &cef_src,
        "pub fn recover_google_cookie_mismatch_cef_sync(",
        "pub fn hydrate_cookies_from_roaming_cef_sync(",
    );
    let purge_drop = recover_fn
        .find("drop(visitor);")
        .expect("drop(visitor) in recover_google_cookie_mismatch_cef_sync");
    let purge_wait = recover_fn
        .find("while !purge_done.load(Ordering::Acquire)")
        .expect("purge_done wait loop");
    assert!(
        purge_drop < purge_wait,
        "SingularityGoogleAccountsLoginPurgeVisitor must be dropped BEFORE polling purge_done"
    );
}

#[test]
fn test_hydrate_finalize_aborts_on_failed_visit_all_cookies() {
    let cef_src = read_crate_file("src/cef_runtime.rs");

    let fin_block = slice_between(
        &cef_src,
        "struct HydrateFinalize {",
        "wrap_cookie_visitor! {\n    struct SingularityHydrateCollector",
    );
    assert!(
        fin_block.contains("aborted: Arc<AtomicBool>,")
            && fin_block.contains("if self.aborted.load(Ordering::Acquire)"),
        "HydrateFinalize::drop must check `aborted` before hydrating stale cookies"
    );

    let hydrate_fn = slice_between(
        &cef_src,
        "pub fn hydrate_cookies_from_roaming_cef_sync(",
        "pub fn flush_cookie_store_cef_sync(",
    );
    let set_aborted = hydrate_fn
        .find("aborted.store(true, Ordering::Release);")
        .expect("aborted.store(true) when visit_all_cookies fails");
    let early_ret = hydrate_fn[set_aborted..]
        .find("return 0;")
        .expect("return 0 after setting aborted");
    assert!(
        early_ret < 80,
        "hydrate_cookies_from_roaming_cef_sync must set aborted immediately before returning 0 on visit failure"
    );
}

#[test]
fn test_cef_shutdown_drains_thread_local_callbacks_outside_refcell() {
    let cef_src = read_crate_file("src/cef_runtime.rs");

    let helper = slice_between(
        &cef_src,
        "fn drain_cef_thread_local_callbacks()",
        "wrap_client! {",
    );
    assert!(
        helper.contains("PENDING_PERMISSION_PROMPTS.with(")
            && helper.contains("ACTIVE_DOWNLOAD_CALLBACKS.with(")
            && helper.contains("try_borrow_mut()")
            && helper.contains("dismiss_permission_prompts_unlocked(pending_prompts);")
            && helper.contains("drop(pending_downloads);"),
        "drain_cef_thread_local_callbacks must drain both thread_local maps with try_borrow_mut and release callbacks outside borrows"
    );

    let drop_impl = slice_between(
        &cef_src,
        "impl Drop for CefRuntimeGuard {",
        "thread_local! {\n    static IN_CEF_PUMP:",
    );
    let drain_pos = drop_impl
        .find("drain_cef_thread_local_callbacks();")
        .expect("drain_cef_thread_local_callbacks in CefRuntimeGuard::drop");
    let shutdown_pos = drop_impl
        .find("shutdown();")
        .expect("shutdown() in CefRuntimeGuard::drop");
    assert!(
        drain_pos < shutdown_pos,
        "CefRuntimeGuard::drop must drain thread-local CEF FFI callbacks strictly BEFORE cef::shutdown()"
    );

    let drain_browsers = slice_between(
        &cef_src,
        "pub fn drain_browsers_before_shutdown(",
        "pub(crate) fn is_legitimate_oauth_popup_url(",
    );
    assert!(
        drain_browsers.contains("drain_cef_thread_local_callbacks();"),
        "drain_browsers_before_shutdown must drain thread-local CEF callbacks before pumping"
    );
}

#[test]
fn test_renderer_configs_never_calls_cef_ffi_inside_refcell_borrow() {
    let cef_src = read_crate_file("src/cef_runtime.rs");

    assert!(
        !cef_src.contains(".get(&b.identifier())")
            && !cef_src.contains(".get(&browser.identifier())"),
        "cef_runtime.rs must evaluate browser/b.identifier() BEFORE borrowing RENDERER_CONFIGS RefCell"
    );

    let pw_handler = slice_between(
        &cef_src,
        "struct SingularityPwFormV8Handler;",
        "wrap_v8_handler! {\n    struct SingularityAudioStateV8Handler;",
    );
    assert!(
        pw_handler.contains("let payload = Zeroizing::new("),
        "SingularityPwFormV8Handler must wrap password payload in Zeroizing"
    );
}

#[test]
fn test_security_gates_fail_closed_and_path_hardening() {
    let cef_src = read_crate_file("src/cef_runtime.rs");

    // 1. on_open_urlfrom_tab fails closed on blocked local IPC / Kill-Switch BEFORE CURRENT_TAB
    let open_url_fn = slice_between(
        &cef_src,
        "fn on_open_urlfrom_tab(",
        "fn resource_request_handler(",
    );
    let block_pos = open_url_fn
        .find("if is_blocked_local_ipc_url(&url, self.cfg.bind_port)")
        .expect("local IPC / kill-switch guard in on_open_urlfrom_tab");
    let cur_tab_pos = open_url_fn
        .find("if target_disposition == WindowOpenDisposition::CURRENT_TAB")
        .expect("CURRENT_TAB branch in on_open_urlfrom_tab");
    assert!(
        block_pos < cur_tab_pos
            && open_url_fn[block_pos..cur_tab_pos].contains("self.cfg.is_blocked_by_kill_switch(&url)")
            && open_url_fn[block_pos..cur_tab_pos].contains("return 1;"),
        "on_open_urlfrom_tab must return 1 (cancel) on blocked local IPC or Kill-Switch URLs before CURRENT_TAB"
    );

    // 2. on_before_popup enforces Kill-Switch on PiP and fallback OpenNewTab branches
    let popup_fn = slice_between(&cef_src, "fn on_before_popup(", "fn do_close(");
    let pip_start = popup_fn
        .find("WindowOpenDisposition::NEW_PICTURE_IN_PICTURE")
        .expect("NEW_PICTURE_IN_PICTURE branch");
    let pip_window = &popup_fn[pip_start..(pip_start + 260).min(popup_fn.len())];
    assert!(
        pip_window.contains("!self.cfg.is_blocked_by_kill_switch(&url)"),
        "NEW_PICTURE_IN_PICTURE popup branch must check !self.cfg.is_blocked_by_kill_switch(&url)"
    );
    let fallback_start = popup_fn
        .rfind("CefCallbackEvent::OpenNewTab {")
        .expect("fallback OpenNewTab in on_before_popup");
    let fallback_guard = &popup_fn[fallback_start.saturating_sub(320)..fallback_start];
    assert!(
        fallback_guard.contains("!self.cfg.is_blocked_by_kill_switch(&url)"),
        "fallback OpenNewTab branch in on_before_popup must check !self.cfg.is_blocked_by_kill_switch(&url)"
    );

    // 3. Backslash authority terminator consistency across OAuth, redirector, and CookieMismatch
    for (label, start, end) in [
        (
            "unwrap_single_redirect_hop",
            "fn unwrap_single_redirect_hop(",
            "fn is_tracking_query_param_key(",
        ),
        (
            "is_legitimate_oauth_popup_url",
            "pub(crate) fn is_legitimate_oauth_popup_url(",
            "pub(crate) fn is_user_gesture_oauth_popup_url(",
        ),
        (
            "is_user_gesture_oauth_popup_url",
            "pub(crate) fn is_user_gesture_oauth_popup_url(",
            "wrap_life_span_handler!",
        ),
        (
            "is_google_cookie_mismatch_url",
            "pub(crate) fn is_google_cookie_mismatch_url(",
            "pub(crate) fn select_google_cookie_mismatch_recovery_url(",
        ),
    ] {
        let body = slice_between(&cef_src, start, end);
        assert!(
            body.contains(".find(['/', '\\\\', '?', '#'])") && body.contains(".replace('\\\\', \"/\")"),
            "{label} must treat `\\` as a WHATWG authority/path separator consistently with parse_http_host_port"
        );
    }

    // 4. Local image path & custom download dir hardening (RootDir + ADS + reparse before create_dir_all)
    let img_fn = slice_between(
        &cef_src,
        "fn is_safe_non_unc_local_image_path(",
        "pub(crate) fn should_allow_ui_drag_enter(",
    );
    assert!(
        img_fn.contains("Component::RootDir => saw_root_dir = true")
            && img_fn.contains("!saw_disk_prefix || !saw_root_dir")
            && img_fn.contains("trimmed.get(2..).is_some_and(|rest| rest.contains(':'))"),
        "is_safe_non_unc_local_image_path must require RootDir and reject NTFS alternate data streams"
    );

    let dl_dir_fn = slice_between(
        &cef_src,
        "fn validate_custom_download_dir(",
        "fn choose_unique_path_in_dir(",
    );
    let sym_pos = dl_dir_fn
        .find("std::fs::symlink_metadata(p)")
        .expect("symlink_metadata in validate_custom_download_dir");
    let mkdir_pos = dl_dir_fn
        .find("std::fs::create_dir_all(p)")
        .expect("create_dir_all in validate_custom_download_dir");
    assert!(
        sym_pos < mkdir_pos
            && dl_dir_fn.contains("FILE_ATTRIBUTE_REPARSE_POINT")
            && dl_dir_fn.contains("Component::RootDir => saw_root_dir = true")
            && dl_dir_fn.contains("trimmed.get(2..).is_some_and(|rest| rest.contains(':'))"),
        "validate_custom_download_dir must inspect symlink_metadata/reparse point BEFORE create_dir_all and require RootDir"
    );

    // 5. Cookie delete domain validation
    assert!(
        cef_src.contains("fn is_valid_cookie_domain_token(dom: &str) -> bool")
            && cef_src.matches("is_valid_cookie_domain_token(&clean_dom)").count() >= 2,
        "delete_cookies_for_domain_cef_sync and delete_single_cookie_cef_sync must validate domain tokens"
    );
}

#[test]
fn test_cef_zoom_bounds_progress_and_cdp_bridge_safety() {
    let cef_src = read_crate_file("src/cef_runtime.rs");

    // 1. Finite f64 guards on zoom_step, set_zoom_level, and on_loading_progress_change
    let zoom_block = slice_between(
        &cef_src,
        "pub fn zoom_step(&self, delta: f64) -> i32 {",
        "pub fn set_audio_muted(",
    );
    assert!(
        zoom_block.contains("cur.is_finite()")
            && zoom_block.contains("!delta.is_finite()")
            && zoom_block.contains("!zoom_level.is_finite()"),
        "CefBrowserHandle::zoom_step and set_zoom_level must guard against NaN/Inf"
    );

    let prog_fn = slice_between(
        &cef_src,
        "fn on_loading_progress_change(",
        "fn on_auto_resize(",
    );
    assert!(
        prog_fn.contains("progress.is_finite()"),
        "on_loading_progress_change must guard against NaN before clamping"
    );

    // 2. Clamped u32 -> i32 bounds (no negative sign wrap)
    assert!(
        cef_src.matches(".clamp(1, i32::MAX as u32) as i32").count() >= 6,
        "set_bounds, show_dev_tools, and spawn_cef_child_browser_inner must clamp u32 dims to i32::MAX"
    );

    // 3. CDP bridge TOCTOU fix, ReadFile bound clamp, and Target.detachedFromTarget cleanup
    let cdp_fn = slice_between(&cef_src, "fn cdp_call_session(", "fn clean_win_abs_path(");
    let lock_pos = cdp_fn.find("bridge\n            .pending\n            .lock()").expect("pending lock");
    let insert_pos = cdp_fn.find("map.insert(id, tx);").expect("map.insert");
    assert!(
        cdp_fn[lock_pos..insert_pos].contains("if !bridge.alive.load(Ordering::Acquire)"),
        "cdp_call_session must re-check bridge.alive under pending lock before inserting"
    );
    assert!(
        cef_src.contains("\"Target.detachedFromTarget\" =>")
            && cef_src.contains("let n = (nread as usize).min(chunk.len());"),
        "CDP pipe bridge must clean up detached sessions and clamp ReadFile slice length"
    );
}

#[test]
fn test_drm_webview_navigation_policy_normalizes_http_schemes() {
    let drm_src = read_crate_file("src/drm_webview.rs");

    assert!(
        drm_src.contains("pub(super) fn is_allowed_drm_navigation_url(")
            && drm_src.contains("if !is_allowed_drm_navigation_url(url, bind_port, &nav_policy)")
            && drm_src.contains("if !is_allowed_drm_navigation_url(&nav_url, bind_port, &nav_policy_cb)")
            && drm_src.contains("if is_allowed_drm_navigation_url(&req_url, bind_port, &nw_policy_cb)"),
        "drm_webview.rs must route spawn, navigation, and new-window checks through is_allowed_drm_navigation_url"
    );

    // Cross-platform sanity checks on drm_webview public classifiers
    assert!(singularity_ui::drm_webview::requires_vmp_drm_engine(
        "HTTPS://WWW.NETFLIX.COM/watch/80100172"
    ));
    assert!(singularity_ui::drm_webview::should_use_drm_engine(
        "HTTPS://APP.DISNEYPLUS.COM:443/en-us/home",
        false
    ));
    assert!(!singularity_ui::drm_webview::should_use_drm_engine(
        "wss://push.netflix.com/socket",
        true
    ));
    assert!(!singularity_ui::drm_webview::should_use_drm_engine(
        "file:///C:/netflix.com/index.html",
        true
    ));
}

#[test]
fn test_zone09_windows_lifecycle_and_path_normalization_invariants() {
    let mod_src = read_crate_file("src/server/mod.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let win32_src = read_crate_file("src/server/win32_native.rs");

    // 1. LocalPathTarget::OutputFile normalizes Windows verbatim local-drive prefix \\?\
    let out_start = mod_src
        .find("LocalPathTarget::OutputFile =>")
        .expect("OutputFile branch");
    let out_body = &mod_src[out_start..(out_start + 1500).min(mod_src.len())];
    assert!(
        out_body.contains("strip_prefix(\"\\\\\\\\?\\\\\")")
            && out_body.contains("rb[0].is_ascii_alphabetic() && rb[1] == b':'"),
        "OutputFile must strip Windows verbatim prefix only for local drive paths after UNC check"
    );

    // 2. NavigationStateChanged ignores closed tabs so loading_tabs cannot pin 125 Hz pump
    let nav_start = loop_src
        .find("CefCallbackEvent::NavigationStateChanged {")
        .expect("NavigationStateChanged arm");
    let nav_end = loop_src[nav_start..]
        .find("CefCallbackEvent::AudioPlayingChanged {")
        .map(|o| nav_start + o)
        .expect("end of NavigationStateChanged");
    let nav_body = &loop_src[nav_start..nav_end];
    assert!(
        nav_body.contains("if !st.tab_browsers.contains_key(&tab_id)")
            && nav_body.contains("st.loading_tabs.remove(&tab_id);"),
        "NavigationStateChanged must ignore closed tabs and clear loading_tabs"
    );

    // 3. DetachTab (!is_only_tab) cancels permission prompts and clears loading/media/fullscreen state
    let det_start = loop_src
        .find("UiIpcCmd::DetachTab {")
        .expect("DetachTab arm");
    let det_end = loop_src[det_start..]
        .find("UiIpcCmd::ShowTabContextMenu {")
        .map(|o| det_start + o)
        .expect("end of DetachTab");
    let det_body = &loop_src[det_start..det_end];
    for needle in [
        "cef_cancel_tab_permission_prompts(tab_id)",
        "st.loading_tabs.remove(&tab_id);",
        "st.tab_is_loading.remove(&tab_id);",
        "st.remove_hot_tab(tab_id);",
        "shell.media_sessions.remove_tab(tab_id);",
    ] {
        assert!(
            det_body.contains(needle),
            "DetachTab must perform `{needle}` when removing detached tab"
        );
    }

    // 4. PageHtmlSnapshot removes pending entry even on empty/oversized HTML
    let snap_start = loop_src
        .find("CefCallbackEvent::PageHtmlSnapshot {")
        .expect("PageHtmlSnapshot arm");
    let snap_end = loop_src[snap_start..]
        .find("CefCallbackEvent::ContentIpc {")
        .map(|o| snap_start + o)
        .expect("end of PageHtmlSnapshot");
    let snap_body = &loop_src[snap_start..snap_end];
    assert!(
        snap_body.contains("if html.is_empty() || html.len() > MAX_PAGE_HTML_BYTES")
            && snap_body.contains("st.pending_page_html_saves.remove(&tab_id);"),
        "PageHtmlSnapshot must clean up pending_page_html_saves on empty/oversized HTML"
    );

    // 5. NativeToastOverlay deletes dib/txt_dib on partial CreateDIBSection failure
    assert!(
        win32_src.contains("if !dib.is_null() {\n                    let _ = DeleteObject(dib);")
            && win32_src.contains("} else if !txt_dib.is_null() {\n                    let _ = DeleteObject(txt_dib);"),
        "NativeToastOverlay must free HBITMAP handles if CreateDIBSection returns null bits_ptr"
    );
}

#[test]
fn test_cef_oauth_and_google_gsi_subresources_not_blocked() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let fn_start = cef_src
        .find("fn on_before_resource_load(")
        .expect("on_before_resource_load");
    let fn_end = cef_src[fn_start..]
        .find("fn resolve_frame_origin(")
        .map(|o| fn_start + o)
        .expect("end of on_before_resource_load");
    let body = &cef_src[fn_start..fn_end];

    let oauth_pos = body
        .find("is_exempt_oauth_or_gsi_subresource(")
        .expect("on_before_resource_load must exempt embedded OAuth/GSI subresources");
    let eval_pos = body
        .rfind("crate::adblock_cache::evaluate_request(")
        .expect("adblock_cache::evaluate_request in on_before_resource_load");
    assert!(
        oauth_pos < eval_pos,
        "OAuth/GSI exemption must run before native adblocker evaluate_request so accounts.google.com/gsi/log and OAuth-iframe play.google.com/log are never cancelled with (blocked:other)"
    );

    // CEF Alloy lacks Chrome's FedCM UI (cef#4373), so FedCm must be disabled in `disable_feats`
    // for Google Identity Services ("Continue with Google") to fall back to the OAuth popup flow.
    assert!(
        cef_src.contains("BackForwardCache,FedCm,"),
        "CEF Alloy must disable FedCm in disable_feats so Google GSI falls back to classic OAuth popup flow"
    );
    assert!(
        cef_src.contains("allow_oauth_iframe_blank_popup")
            && cef_src.contains("allow_oauth_window"),
        "on_before_popup must allow direct OAuth IdP popups (even without explicit popup_features) and blank popups opened from trusted OAuth iframes"
    );
}

#[test]
fn test_web_canvas_background_prevents_black_sites() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let drm_src = read_crate_file("src/drm_webview.rs");
    let proxy_src = read_crate_file("src/server/proxy.rs");

    // 1. CEF must keep pure black ONLY for Singularity's own UI chrome & DevTools,
    //    and use standard opaque white (0xFFFF_FFFF) for CefSettings, web tabs, and popups
    //    so sites omitting `html`/`body` background-color never render black text on #000000.
    assert!(
        cef_src.contains("const CEF_UI_BACKGROUND_COLOR: u32 = 0xFF00_0000;")
            && cef_src.contains("const CEF_WEB_BACKGROUND_COLOR: u32 = 0xFFFF_FFFF;")
            && cef_src.contains("background_color: CEF_WEB_BACKGROUND_COLOR,")
            && cef_src.contains("background_color: cef_browser_background_color(is_ui),"),
        "cef_runtime.rs must use CEF_WEB_BACKGROUND_COLOR (0xFFFF_FFFF) for web tabs and CEF_UI_BACKGROUND_COLOR only for is_ui"
    );
    assert!(
        !cef_src.contains("s.background_color = 0xFF00_0000;"),
        "on_before_popup must never force 0xFF00_0000 on web/OAuth/extension popups"
    );
    assert!(
        cef_src.matches("s.background_color = CEF_WEB_BACKGROUND_COLOR;").count() >= 5,
        "all popup creation paths in on_before_popup must set CEF_WEB_BACKGROUND_COLOR"
    );

    // 2. DRM WebView2 uses dark OLED base canvas ((12, 13, 18, 255)) matching Theme::Dark
    //    to avoid white startup flashes on dark streaming sites (Netflix/Disney+/Spotify/Prime).
    assert!(
        drm_src.contains(".with_background_color((12, 13, 18, 255))")
            && !drm_src.contains(".with_background_color((0, 0, 0, 255))")
            && !drm_src.contains(".with_background_color((255, 255, 255, 255))"),
        "drm_webview.rs must use dark OLED default canvas ((12, 13, 18, 255)) matching Theme::Dark"
    );

    // 3. Fallback proxy must not inject `html { color-scheme: dark; }` into arbitrary light sites
    assert!(
        !proxy_src.contains("html {{ color-scheme: dark; }}"),
        "proxy.rs must not force color-scheme: dark on arbitrary light websites"
    );
}

#[test]
fn test_enhanced_power_saver_win32_invariants() {
    let win32_src = read_crate_file("src/server/win32_native.rs");
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");

    // 1. Windows EcoQoS (Efficiency Mode) FFI helper
    assert!(
        win32_src.contains("pub(super) fn set_win32_process_eco_qos(enabled: bool) -> bool")
            && win32_src.contains("SetProcessInformation")
            && win32_src.contains("PROCESS_POWER_THROTTLING_EXECUTION_SPEED"),
        "win32_native.rs must implement Windows EcoQoS via SetProcessInformation(ProcessPowerThrottling)"
    );

    // 2. Hot background tab Z-order pool must be disabled in Power Saver mode so Chromium hides/throttles them
    assert!(
        state_src.contains("pub(super) power_saver_mode: bool")
            && state_src.contains("let keep_hot = !self.power_saver_mode"),
        "windows_state.rs must disable keep_hot Z-order pool when power_saver_mode is active"
    );

    // 3. Event loop must engage EcoQoS, trim working set, sync all windows, tighten pump timings, and poll battery
    assert!(
        loop_src.contains("POWER_SAVER_LOADING_CEF_PUMP_MS")
            && loop_src.contains("POWER_SAVER_MINIMIZED_CEF_PUMP_MS")
            && loop_src.contains("POWER_SAVER_ACTIVITY_BURST_WINDOW")
            && loop_src.contains("set_win32_process_eco_qos")
            && loop_src.contains("singularity_core::PowerTelemetry::sample()")
            && loop_src.contains("cef_runtime::trim_process_working_set()"),
        "windows_loop.rs must wire EcoQoS, tightened pump ceilings, working-set trim, and live battery polling"
    );
}

#[test]
fn test_floating_popover_resize_tolerance_and_max_retry_loop_guard() {
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");

    assert!(
        state_src.contains("pub(super) const FLOATING_POPOVER_RESIZE_TOLERANCE_PX: u32 = 2;")
            && state_src.contains("pub(super) const FLOATING_POPOVER_MAX_RESIZE_CORRECTIONS: u8 = 3;")
            && state_src.contains("pub(super) resize_correction_attempts: u8,"),
        "windows_state.rs must declare 2px resize tolerance, max-3 retry bound, and resize_correction_attempts"
    );

    let resized_arm = slice_between(
        &loop_src,
        "if let Some(ref mut fp) = st.floating_popover {",
        "Event::WindowEvent {\n                window_id,\n                event: WindowEvent::ScaleFactorChanged",
    );
    assert!(
        resized_arm.contains("new_size.width.abs_diff(exp_w)\n                                    > FLOATING_POPOVER_RESIZE_TOLERANCE_PX")
            && resized_arm.contains("new_size.height.abs_diff(exp_h)\n                                        > FLOATING_POPOVER_RESIZE_TOLERANCE_PX")
            && resized_arm.contains("fp.resize_correction_attempts\n                                            < FLOATING_POPOVER_MAX_RESIZE_CORRECTIONS")
            && resized_arm.contains("fp.resize_correction_attempts.saturating_add(1)"),
        "floating_popover Resized handler must enforce 2px DPI tolerance and max-retry guard against infinite resize loops"
    );

    let open_arm = slice_between(
        &loop_src,
        "UiIpcCmd::OpenFloatingPopover {",
        "UiIpcCmd::CloseFloatingPopover =>",
    );
    assert!(
        open_arm.contains("fp.resize_correction_attempts = 0;"),
        "OpenFloatingPopover must reset resize_correction_attempts when targeting a new popover size"
    );
}

#[test]
fn test_chrome_offset_split_view_and_fullscreen_geometry_invariants() {
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let win32_src = read_crate_file("src/server/win32_native.rs");

    // 1. Single shared helper for effective top chrome height (0 in fullscreen) + visible split-pane origin
    assert!(
        state_src.contains("pub(super) fn effective_top_chrome_logical_height(&self) -> f64")
            && state_src.contains("pub(super) fn visible_tab_logical_origin(&self, tab_id: u64) -> Option<(i32, i32)>"),
        "windows_state.rs must define effective_top_chrome_logical_height and visible_tab_logical_origin"
    );
    let origin_fn = slice_between(
        &state_src,
        "pub(super) fn visible_tab_logical_origin(",
        "pub(super) fn hide_all_browsers_for_minimize(",
    );
    assert!(
        origin_fn.contains("if self.is_fullscreen()")
            && origin_fn.contains(".then_some((0, 0))")
            && origin_fn.contains("tree.compute_pane_rects(")
            && origin_fn.contains("*tid == effective_tid"),
        "visible_tab_logical_origin must return (0, 0) in fullscreen and actual pane origin for any visible split pane"
    );

    // 2. PageContextMenu must accept secondary split panes and use visible_tab_logical_origin
    let ctx_arm = slice_between(
        &loop_src,
        "CefCallbackEvent::PageContextMenu {",
        "CefCallbackEvent::ExtensionPopupResized {",
    );
    assert!(
        !ctx_arm.contains("if tab_id != st.active_tab_id && tab_id != 0")
            && ctx_arm.contains("st.visible_tab_logical_origin(effective_tid)")
            && ctx_arm.contains("\"tab_id\": effective_tid,"),
        "PageContextMenu must not drop secondary split-pane context menus and must use visible_tab_logical_origin"
    );

    // 3. ExtensionPopupResized, ToggleExtensionPopup, OpenFloatingPopover, and is_cursor_clicking_top_bar
    let ext_resized = slice_between(
        &loop_src,
        "CefCallbackEvent::ExtensionPopupResized {",
        "CefCallbackEvent::ReloadActiveTab {",
    );
    assert!(
        ext_resized.contains("st.effective_top_chrome_logical_height()"),
        "ExtensionPopupResized must use effective_top_chrome_logical_height"
    );
    let toggle_ext = slice_between(
        &loop_src,
        "UiIpcCmd::ToggleExtensionPopup {",
        "UiIpcCmd::ShowExtensionContextMenu {",
    );
    assert!(
        toggle_ext.contains("st.effective_top_chrome_logical_height()"),
        "ToggleExtensionPopup must use effective_top_chrome_logical_height"
    );
    let open_fp = slice_between(
        &loop_src,
        "UiIpcCmd::OpenFloatingPopover {",
        "UiIpcCmd::CloseFloatingPopover =>",
    );
    assert!(
        open_fp.contains("st.effective_top_chrome_logical_height()")
            && open_fp.contains("if anchor_y >= 72")
            && !open_fp.contains("76.0 * scale"),
        "OpenFloatingPopover must derive bar_floor from effective_top_chrome_logical_height instead of hardcoded 76.0 * scale"
    );

    let hit_fn = slice_between(
        &win32_src,
        "pub(super) fn is_cursor_clicking_top_bar(",
        "pub(super) fn find_peer_in_process_window(",
    );
    assert!(
        hit_fn.contains("top_chrome_logical_px: f64")
            && hit_fn.contains("left_sidebar_logical_px: u32")
            && hit_fn.contains("left_w > 0 && cx < inner_pos.x.saturating_add(left_w)"),
        "is_cursor_clicking_top_bar must cover extra top chrome (bookmarks bar) and left sidebar"
    );
}

#[test]
fn test_process_tree_eco_qos_manual_override_and_cached_nontopmost_toast() {
    let win32_src = read_crate_file("src/server/win32_native.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");

    // 1. Process-tree EcoQoS enumerates child/descendant PIDs via CreateToolhelp32Snapshot
    let eco_fn = slice_between(
        &win32_src,
        "pub(super) fn set_win32_process_eco_qos(enabled: bool) -> bool",
        "pub(super) fn apply_win32_black_class_brush(",
    );
    for needle in [
        "GetCurrentProcessId",
        "CreateToolhelp32Snapshot",
        "TH32CS_SNAPPROCESS",
        "Process32FirstW",
        "Process32NextW",
        "OpenProcess",
        "PROCESS_SET_INFORMATION",
        "SetProcessInformation",
    ] {
        assert!(
            eco_fn.contains(needle),
            "set_win32_process_eco_qos must use `{needle}` to apply EcoQoS across descendant CEF/DRM processes"
        );
    }

    // 2. Manual user Power Saver override prevents battery polling oscillation near 20%
    assert!(
        loop_src.contains("manual_power_saver_override")
            && loop_src.contains("manual_power_saver_override.is_none()")
            && loop_src.contains("manual_power_saver_override = Some(enabled);"),
        "windows_loop.rs must track manual_power_saver_override across battery polling and SetPowerSaver"
    );

    // 3. NativeToastOverlay: NO WS_EX_TOPMOST / HWND_TOPMOST, and caches DIB across 60Hz frames
    let toast_section = slice_between(
        &win32_src,
        "struct CachedToastBitmap {",
        "pub(super) fn clamp_detach_y_to_virtual_screen(",
    );
    assert!(
        !toast_section.contains("WS_EX_TOPMOST")
            && !toast_section.contains("HWND_TOPMOST")
            && toast_section.contains("cached_bitmap: Option<CachedToastBitmap>")
            && toast_section.contains("let cache_valid = self.cached_bitmap.as_ref().is_some_and(")
            && toast_section.contains("cache.mem_dc")
            && toast_section.contains("source_constant_alpha: master_alpha"),
        "NativeToastOverlay must omit WS_EX_TOPMOST/HWND_TOPMOST and cache its rasterized DIB bitmap across 60Hz animation frames"
    );
}

#[test]
fn test_lockfree_drm_webview2_overhaul_shortcuts_mute_and_oauth_popups() {
    let drm_src = read_crate_file("src/drm_webview.rs");
    let tabs_src = read_crate_file("src/server/windows_tabs.rs");
    let mod_src = read_crate_file("src/server/mod.rs");

    // 1. Lock-free kill-switch + adblock_cache evaluation (zero shell_mutex lock in steady state)
    assert!(
        mod_src.contains("pub(crate) fn check_navigation_policy_lockfree(")
            && mod_src.contains("kill_switch: &singularity_net_mullvad::AtomicSocketKillSwitch")
            && mod_src.contains("crate::adblock_cache::evaluate_request("),
        "server/mod.rs must expose lock-free check_navigation_policy_lockfree using AtomicSocketKillSwitch + adblock_cache"
    );
    let drm_spawn_call = slice_between(
        &tabs_src,
        "if want_drm {",
        "let resume_script =",
    );
    assert!(
        drm_spawn_call.contains("shell.core.mullvad_vpn.kill_switch()")
            && drm_spawn_call.contains("crate::adblock_cache::ensure_synced(shared_shell)")
            && drm_spawn_call.contains("check_navigation_policy_lockfree(")
            && !drm_spawn_call.contains("check_navigation_policy(u,"),
        "spawn_content_tab DRM branch must pre-clone AtomicSocketKillSwitch and use lock-free policy callbacks"
    );

    // 2. Real NetworkResourceType mapping + release DevTools + load_url COM cleanup + SetIsMuted + AcceleratorKeyPressed
    assert!(
        drm_src.contains("pub(super) fn map_webview2_resource_context(")
            && drm_src.contains("COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT => NetworkResourceType::Script")
            && drm_src.contains("COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE => NetworkResourceType::Image")
            && drm_src.contains("COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET => NetworkResourceType::Stylesheet")
            && drm_src.contains("args.ResourceContext(&mut ctx)")
            && drm_src.contains(".with_devtools(true)")
            && !drm_src.contains(".with_devtools(cfg!(debug_assertions))")
            && drm_src.contains("ICoreWebView2_8")
            && drm_src.contains("wv8.SetIsMuted(muted)")
            && drm_src.contains("add_AcceleratorKeyPressed")
            && drm_src.contains("args.SetHandled(true)")
            && drm_src.contains("wry::NewWindowResponse::Allow"),
        "drm_webview.rs must map WebResourceContext to NetworkResourceType, enable release DevTools, use native ICoreWebView2_8::SetIsMuted, forward AcceleratorKeyPressed shortcuts, and allow safe OAuth popups"
    );

    let load_err_block = slice_between(
        &drm_src,
        "if let Err(err) = webview.load_url(url) {",
        "Ok(Self {",
    );
    assert!(
        load_err_block.contains("cleanup_com_event_tokens(&core_wv, &core_ctrl, &mut registered_tokens);")
            && load_err_block.contains("core_ctrl.Close()"),
        "DrmWebViewHandle::spawn must clean up COM event tokens and close controller if load_url fails"
    );

    // 3. Cross-platform unit tests for safe OAuth & same-site login popups
    use singularity_ui::drm_webview::is_safe_drm_oauth_or_same_site_popup_url;
    assert!(is_safe_drm_oauth_or_same_site_popup_url(
        "https://accounts.google.com/o/oauth2/v2/auth?client_id=abc",
        "https://www.netflix.com/login"
    ));
    assert!(is_safe_drm_oauth_or_same_site_popup_url(
        "https://login.microsoftonline.com/common/oauth2/authorize",
        "https://www.disneyplus.com/login"
    ));
    assert!(is_safe_drm_oauth_or_same_site_popup_url(
        "https://appleid.apple.com/auth/authorize",
        "https://open.spotify.com/"
    ));
    assert!(is_safe_drm_oauth_or_same_site_popup_url(
        "https://auth.disneyplus.com/signin",
        "https://www.disneyplus.com/home"
    ));
    assert!(!is_safe_drm_oauth_or_same_site_popup_url(
        "https://evil-ads.example/popup",
        "https://www.netflix.com/watch/123"
    ));
    assert!(!is_safe_drm_oauth_or_same_site_popup_url(
        "http://accounts.google.com/insecure",
        "https://www.netflix.com/login"
    ));
    assert!(!is_safe_drm_oauth_or_same_site_popup_url(
        "https://help.netflix.com/en/node/123",
        "https://www.netflix.com/browse"
    ));
}

#[test]
fn test_minimize_hot_tabs_close_cleanly_drain_multimonitor_detach_and_download_routing() {
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let win32_src = read_crate_file("src/server/win32_native.rs");

    // 1. Minimize hides all recent_hot_tabs and secondary split-pane HWNDs (and sync_layout stays hidden while minimized)
    let hide_min_fn = slice_between(
        &state_src,
        "pub(super) fn hide_all_browsers_for_minimize(&mut self)",
        "pub(super) fn touch_hot_tab(",
    );
    assert!(
        hide_min_fn.contains("for (&tid, b) in &self.tab_browsers")
            && hide_min_fn.contains("self.recent_hot_tabs.contains(&tid)")
            && hide_min_fn.contains("b.set_visible(false)")
            && loop_src.contains("st.hide_all_browsers_for_minimize();"),
        "Minimize must hide all recent_hot_tabs and secondary split-pane HWNDs via hide_all_browsers_for_minimize"
    );

    // 2. close_cleanly triggers close_force + bounded CEF drain/pump strictly BEFORE drop(self)
    let close_fn = slice_between(
        &state_src,
        "pub(super) fn close_cleanly(mut self)",
        "pub(super) fn sync_layout(&mut self)",
    );
    let close_ui_pos = close_fn
        .find("self.ui_browser.close_force();")
        .expect("ui_browser.close_force in close_cleanly");
    let drain_pos = close_fn
        .find("drain_browsers_before_shutdown(")
        .expect("drain_browsers_before_shutdown in close_cleanly");
    let pump_pos = close_fn
        .find("while cef_runtime::open_cef_browser_count() > target_remaining")
        .expect("bounded secondary-window pump loop in close_cleanly");
    let drop_self_pos = close_fn
        .find("drop(self);")
        .expect("drop(self) in close_cleanly");
    assert!(
        close_ui_pos < drain_pos && drain_pos < pump_pos && pump_pos < drop_self_pos,
        "close_cleanly must trigger close_force and drain/pump CEF child browsers strictly BEFORE drop(self) destroys parent HWND"
    );

    // 3. Multi-monitor DetachTab clamps Y against SM_YVIRTUALSCREEN (no hardcoded .max(0))
    let det_arm = slice_between(
        &loop_src,
        "UiIpcCmd::DetachTab {",
        "UiIpcCmd::ShowTabContextMenu {",
    );
    assert!(
        !det_arm.contains("cur_y.saturating_sub(24).max(0)")
            && det_arm.matches("clamp_detach_y_to_virtual_screen(").count() >= 2
            && win32_src.contains("SM_YVIRTUALSCREEN"),
        "DetachTab must clamp Y via clamp_detach_y_to_virtual_screen (SM_YVIRTUALSCREEN) instead of .max(0)"
    );

    // 4. OpenExternalUrls / AdoptExternalTab prefer last-focused non-private window
    assert!(
        loop_src.contains("fn pick_preferred_external_target_window_id(")
            && loop_src.contains("last_focused_window_id")
            && loop_src.matches("pick_preferred_external_target_window_id(&windows, last_focused_window_id)").count() >= 2,
        "OpenExternalUrls and AdoptExternalTab must route through pick_preferred_external_target_window_id"
    );

    // 5. Smart download routing rules evaluated in download_resolver + cross-platform unit test
    assert!(
        loop_src.contains("download_manager.routing_rules()")
            && loop_src.contains("resolve_download_routing_target("),
        "download_resolver must evaluate download routing rules before falling back to download_dir"
    );

    use singularity_core::DownloadRoutingRule;
    use singularity_ui::server::resolve_download_routing_target;

    let tmp_base = std::env::temp_dir().join(format!(
        "singularity_dl_routing_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_base);
    std::fs::create_dir_all(&tmp_base).expect("create tmp base dir");

    let rules = vec![
        DownloadRoutingRule {
            id: "r-pdf-github".into(),
            category: None,
            extension_glob: Some("pdf".into()),
            source_domain_glob: Some("*.github.com".into()),
            target_dir: "GitHubDocs".into(),
            filename_template: None,
            enabled: true,
        },
        DownloadRoutingRule {
            id: "r-evil-traversal".into(),
            category: None,
            extension_glob: Some("zip".into()),
            source_domain_glob: None,
            target_dir: "../../escaped".into(),
            filename_template: None,
            enabled: true,
        },
    ];

    let (routed_dir, _) = resolve_download_routing_target(
        &tmp_base,
        &rules,
        "whitepaper.pdf",
        "https://releases.github.com/org/repo/whitepaper.pdf",
    );
    assert_eq!(routed_dir, tmp_base.join("GitHubDocs"));
    assert!(routed_dir.is_dir());

    // Non-matching domain falls back to base_dir
    let (fallback_dir, _) = resolve_download_routing_target(
        &tmp_base,
        &rules,
        "whitepaper.pdf",
        "https://example.org/whitepaper.pdf",
    );
    assert_eq!(fallback_dir, tmp_base);

    // Path traversal rule is rejected and falls back safely to base_dir
    let (safe_dir, _) = resolve_download_routing_target(
        &tmp_base,
        &rules,
        "bundle.zip",
        "https://example.org/bundle.zip",
    );
    assert_eq!(safe_dir, tmp_base);

    let _ = std::fs::remove_dir_all(&tmp_base);
}

#[test]
fn test_windows11_default_browser_chromium_parity_and_local_file_opening() {
    let db_src = read_crate_file("src/default_browser.rs");
    let main_src = read_crate_file("src/main.rs");
    let shell_src = read_crate_file("src/shell.rs");
    let server_mod_src = read_crate_file("src/server/mod.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let installer_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../singularity-installer/src/main.rs");
    let installer_src = std::fs::read_to_string(&installer_path)
        .expect("read singularity-installer/src/main.rs")
        .replace("\r\n", "\n");

    // 1. Chromium-parity Windows 11 Default Apps registration in both runtime and installer
    assert!(
        db_src.contains("set_reg_sz(&url_assoc_key, Some(proto), WINDOWS_PROG_ID_HTML)")
            && db_src.contains("delete_reg_value(&cls, \"URL Protocol\")")
            && db_src.contains("\"ApplicationCompany\"")
            && db_src.contains("\"Hidden\", 0")
            && db_src.contains("MIMEAssociations")
            && db_src.contains("App Paths\\singularity.exe")
            && db_src.contains("&exe_quoted")
            && db_src.contains("Duration::from_millis(150)"),
        "default_browser.rs must map URLAssociations -> SingularityHTML, strip stale URL Protocol on ProgIDs, use bare exe_quoted on StartMenuInternet, and register ApplicationCompany/Hidden/MIMEAssociations/App Paths"
    );
    assert!(
        installer_src.contains("URLAssociations\", cap), Some(proto), \"SingularityHTML\"")
            && installer_src.contains("delete_key_value(&cls, \"URL Protocol\")")
            && installer_src.contains("\"ApplicationCompany\"")
            && installer_src.contains("\"Hidden\", 0")
            && installer_src.contains("MIMEAssociations")
            && installer_src.contains("App Paths\\singularity.exe")
            && installer_src.contains("StartMenuInternet\\SingularityBrowser\\shell\\open\\command\", None, &exe_quoted"),
        "singularity-installer must mirror Chromium-parity Windows 11 Default Apps registration"
    );
    assert!(
        main_src.contains("register_default_browser_capabilities()")
            && main_src.contains("extract_positional_launch_urls_with_cwd("),
        "main.rs must silently refresh Windows default browser registry on startup and resolve relative CLI file paths"
    );

    // 2. Authorized local HTML/PDF file opening end-to-end (cold launch + warm relaunch + CEF)
    assert!(
        shell_src.contains("authorize_local_browser_file_url(")
            && shell_src.contains("display_filename_for_local_file_url("),
        "shell.rs must authorize OS-launched local browser files and set clean filename tab titles"
    );
    assert!(
        server_mod_src.contains("is_authorized_local_file_document_url("),
        "server/mod.rs must permit explicitly authorized local file:/// documents in check_navigation_policy_lockfree"
    );
    assert!(
        loop_src.contains("authorize_local_browser_file_url(")
            && loop_src.contains("\"new_tab_title\": title"),
        "windows_loop.rs must authorize local files in WinEvent::OpenExternalUrls and open them in the existing window"
    );
    assert!(
        cef_src.contains("parse_command_line_launch_urls_with_cwd(")
            && cef_src.contains("is_allowed_authorized_local_file_nav(")
            && cef_src.contains("is_any_authorized_local_file_path_url("),
        "cef_runtime.rs must resolve relaunch local files with cwd and allow only explicitly authorized local documents & same-dir subresources"
    );
}

#[test]
fn test_oauth_popup_cross_site_main_frame_cookie_and_challenge_fix() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let common_src = read_crate_file("src/common.rs");
    let adblock_src = read_crate_file("src/adblock_cache.rs");

    assert!(
        cef_src.contains("let is_main_frame = req.resource_type() == ResourceType::MAIN_FRAME;")
            && cef_src.contains("should_block_cookie_for_request(&doc_host, &req_host, &cookie_domain)")
            && cef_src.contains("is_trusted_antibot_host_extended(&cookie_domain)")
            && cef_src.contains("is_trusted_antibot_host_extended(&req_host)")
            && cef_src.contains("crate::common::is_trusted_antibot_challenge_host(host)")
            && cef_src.contains("/cdn-cgi/challenge-platform"),
        "cef_runtime.rs must treat MAIN_FRAME target host as first-party during cross-site OAuth redirects, pass req_host to cookie policy, and skip FP spoofing on OAuth/WAF challenge pages via is_trusted_antibot_host_extended"
    );
    assert!(
        common_src.contains("pub(crate) fn is_trusted_antibot_challenge_host(")
            && common_src.contains("\"challenges.cloudflare.com\"")
            && common_src.contains("\"canva.com\""),
        "common.rs must exempt trusted anti-bot challenge hosts and Canva first-party ecosystem"
    );
    assert!(
        adblock_src.contains("pub(crate) fn should_block_cookie_for_request(")
            && adblock_src.contains("is_trusted_antibot_challenge_host(&req)"),
        "adblock_cache.rs must expose request-aware cookie policy allowing embedded OAuth IdPs and anti-bot challenges"
    );
}

#[test]
fn test_tab_title_persistence_and_invisible_video_resume_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let state_src = read_crate_file("src/server/windows_state.rs");
    let tabs_src = read_crate_file("src/server/windows_tabs.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");

    // 1. CEF passive media progress + link intent observers
    assert!(
        cef_src.contains("const MEDIA_PROGRESS_MESSAGE_NAME: &str = \"sg_media_progress\";")
            && cef_src.contains("const LINK_INTENT_MESSAGE_NAME: &str = \"sg_link_intent\";")
            && cef_src.contains("struct SingularityMediaProgressV8Handler;")
            && cef_src.contains("if fn_name != \"__sg_media_report\"")
            && cef_src.contains("struct SingularityLinkIntentV8Handler;")
            && cef_src.contains("if fn_name != \"__sg_link_intent\"")
            && cef_src.contains("const PASSIVE_MEDIA_PROGRESS_OBSERVER_JS: &str =")
            && cef_src.contains("const PASSIVE_LINK_INTENT_OBSERVER_JS: &str =")
            && cef_src.contains("CefCallbackEvent::MediaProgressChanged {")
            && cef_src.contains("CefCallbackEvent::LinkIntentCaptured {"),
        "cef_runtime.rs must wire passive __sg_media_report and __sg_link_intent observers and emit MediaProgressChanged / LinkIntentCaptured"
    );

    // 2. Stealth invisible video repositioning in build_resume_init_script_exact
    assert!(
        state_src.contains("pub(super) tab_last_title_urls: HashMap<u64, String>,")
            && state_src.contains("pub(super) tab_media_times_ms: HashMap<u64, u64>,")
            && state_src.contains("pub(super) fn build_resume_init_script_exact(")
            && state_src.contains("__sg-resume-mask-style")
            && state_src.contains("installStealthMask")
            && state_src.contains("releaseStealthMask")
            && state_src.contains("yp.seekTo(targetSec, true)")
            && state_src.contains("cleanInjectedUrlTimestamp")
            && state_src.contains("globalThis.__sgResumeSeeking"),
        "windows_state.rs must track exact ms timestamps, title URLs, and apply stealth visual/audio masking + YouTube seekTo + URL cleanup on resume"
    );
    assert!(
        tabs_src.contains("build_resume_init_script_exact(")
            && tabs_src.contains("strip_injected_t"),
        "windows_tabs.rs must pass exact ms timestamp and strip_injected_t to build_resume_init_script_exact"
    );

    // 3. windows_loop.rs handles MediaProgressChanged for ALL live tabs (including background),
    //    protects TitleChanged from placeholder overwrites, persists tab_titles.json on UnloadTab/close,
    //    restores exact ms + title on ActivateTab, and resolves link_title on PageContextMenu.
    let media_arm = slice_between(
        &loop_src,
        "CefCallbackEvent::MediaProgressChanged {",
        "CefCallbackEvent::LinkIntentCaptured {",
    );
    assert!(
        media_arm.contains("st.tab_media_times_ms.insert(tab_id, media_time_ms)")
            && media_arm.contains("record_tab_media_progress(")
            && media_arm.contains("schedule_save_tab_metadata()")
            && !media_arm.contains("tab_id != st.active_tab_id"),
        "MediaProgressChanged must persist progress for any live tab (active or background)"
    );
    assert!(
        loop_src.contains("is_placeholder_tab_title(u, &title)")
            && loop_src.contains("shell.roaming.record_tab_title(u, &effective_title)")
            && loop_src.contains(".lookup_tab_media_time_ms(")
            && loop_src.contains("shell.roaming.save_tab_metadata()")
            && loop_src.contains("shell.roaming.clear_tab_metadata()")
            && loop_src.contains("\"link_title\": link_title"),
        "windows_loop.rs must guard placeholder titles, persist/lookup tab_titles.json, attach link_title, and clear on reset"
    );
}

#[test]
fn test_laptop_battery_youtube_power_optimizations_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let tabs_src = read_crate_file("src/server/windows_tabs.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");

    // 1. CEF Alloy explicitly enables safe Windows HW video overlays, D3D11 video decoder,
    //    background EcoQoS, and intensive timer throttling — while explicitly DISABLING
    //    `CalculateNativeWinOcclusion` (cef#3638: causes solid-background blank pages in Alloy).
    let cmd_fn = slice_between(
        &cef_src,
        "fn on_before_command_line_processing(",
        "let mut extra_flag_switches: Vec<String> = Vec::new();",
    );
    let enable_line = cmd_fn
        .lines()
        .find(|l| l.contains("let mut enable_feats ="))
        .expect("enable_feats line must exist");
    let disable_line = cmd_fn
        .lines()
        .find(|l| l.contains("let mut disable_feats ="))
        .expect("disable_feats line must exist");
    for feat in [
        "PlatformHEVCDecoderSupport",
        "DirectCompositionVideoOverlays",
        "D3D11VideoDecoder",
        "UseEcoQoSForBackgroundProcess",
        "IntensiveWakeUpThrottling",
        "QuickIntensiveTimerThrottlingAfterLoading",
    ] {
        assert!(
            enable_line.contains(feat),
            "cef_runtime.rs must enable Chromium battery/video feature `{feat}`"
        );
    }
    assert!(
        disable_line.contains("CalculateNativeWinOcclusion")
            && !enable_line.contains("CalculateNativeWinOcclusion"),
        "cef_runtime.rs must disable CalculateNativeWinOcclusion in CEF Alloy (cef#3638 blank solid-background fix)"
    );

    // 2. Power Saver media optimizer & throttled passive media observer in cef_runtime.rs
    assert!(
        cef_src.contains("const POWER_SAVER_MEDIA_OPTIMIZER_JS: &str =")
            && cef_src.contains("singularity://init/power_saver_media.js")
            && cef_src.contains("ytp-cinematics-canvas")
            && cef_src.contains("mediaDelta >= 15000")
            && cef_src.contains("nowMs - lastTimeUpdateCheckMs < 2000"),
        "cef_runtime.rs must inject POWER_SAVER_MEDIA_OPTIMIZER_JS and throttle periodic media checkpoints to 15s"
    );

    // 3. Initial Power Saver flag passed at document-start for new content tabs
    assert!(
        tabs_src.contains("globalThis.__sgPowerSaverActive=true;")
            && tabs_src.contains("power_saver_init"),
        "windows_tabs.rs must pass initial power_saver_init script when spawning tabs in Power Saver mode"
    );

    // 4. windows_loop.rs: coalesced CefPump deadlines (only stretching when minimized+Power Saver),
    //    zero XButton polling on CefPump wakeups, minimized+silent-only process-tree EcoQoS (never
    //    throttling foreground work or active WASAPI audio playback), live tab Power Saver sync,
    //    and throttled MediaProgressChanged.
    assert!(
        loop_src.contains("cef_pump_scheduled_deadline_ms")
            && loop_src.contains("power_saver_atomic")
            && loop_src.contains("all_minimized_atomic")
            && loop_src.contains("let eco_minimized =")
            && loop_src.contains("pump_deadline_cb.compare_exchange_weak")
            && loop_src.contains("woke_for_os_event = false;")
            && loop_src
                .contains("let want_tree_eco_qos = power_saver_mode && all_min && !any_audio_playing;")
            && loop_src.contains("eco_qos_currently_applied")
            && loop_src.contains("POWER_SAVER_TAB_ENABLE_JS")
            && loop_src.contains("POWER_SAVER_TAB_DISABLE_JS")
            && loop_src.contains("let should_sync_ui = reset")
            && loop_src.contains("Duration::from_secs(60)"),
        "windows_loop.rs must coalesce CefPump without throttling foreground, scope process-tree EcoQoS to minimized silent Power Saver, sync live tabs, and throttle media UI/SSD flushes"
    );
}

#[test]
fn test_mullvad_cli_and_live_cef_split_tunnel_proxy_invariants() {
    let main_src = read_crate_file("src/main.rs");
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let routes_src = read_crate_file("src/server/routes.rs");

    // 1. Direct-bypass helper CLI runs before libcef.dll is touched
    assert!(
        main_src.contains("\"--mullvad-direct-proxy\"")
            && main_src.contains("run_mullvad_direct_proxy_helper("),
        "main.rs must handle --mullvad-direct-proxy before CEF initialization"
    );

    // 2. Live CEF RequestContext proxy preference applier (system / fixed_servers / pac_script)
    assert!(
        cef_src.contains("pub fn apply_proxy_config_to_request_context(")
            && cef_src.contains("pub fn apply_global_proxy_config(")
            && cef_src.contains("request_context_get_global_context()")
            && cef_src.contains("ctx.set_preference(")
            && cef_src.contains("\"pac_script\"")
            && cef_src.contains("\"pac_url\""),
        "cef_runtime.rs must apply live CEF proxy preferences via RequestContext::set_preference"
    );

    // 3. WinEvent::ApplyCefProxyConfig hook, startup sync, and clean shutdown in windows_loop.rs
    assert!(
        state_src.contains("ApplyCefProxyConfig(crate::mullvad_cli::CefProxySpec)")
            && loop_src.contains("crate::mullvad_cli::register_cef_proxy_hook(")
            && loop_src.contains("WinEvent::ApplyCefProxyConfig(spec) =>")
            && loop_src.contains("cef_runtime::apply_global_proxy_config(&spec)")
            && loop_src.contains("crate::mullvad_cli::shutdown_direct_proxy_helper()"),
        "windows_loop.rs must wire register_cef_proxy_hook, ApplyCefProxyConfig, and helper teardown"
    );

    // 4. routes.rs exposes real Mullvad CLI connect/disconnect and syncs bypass runtime on mutations
    assert!(
        routes_src.contains("\"/api/mullvad/cli_connect\"")
            && routes_src.contains("\"/api/mullvad/cli_disconnect\"")
            && routes_src.contains("crate::mullvad_cli::connect_mullvad_cli(")
            && routes_src.contains("crate::mullvad_cli::disconnect_mullvad_cli()")
            && routes_src.contains("crate::mullvad_cli::sync_mullvad_bypass_runtime("),
        "routes.rs must expose /api/mullvad/cli_connect, /api/mullvad/cli_disconnect, and live bypass runtime sync"
    );
}

#[test]
fn test_zero_reload_cdp_freeze_and_brave_grade_perf_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let mod_src = read_crate_file("src/server/mod.rs");

    // 1. Regression guard: driver-unsafe `--enable-zero-copy` and site/audio-breaking feature flags
    //    MUST NOT be forced unconditionally on Windows CEF Alloy defaults.
    let cmd_fn = slice_between(
        &cef_src,
        "fn on_before_command_line_processing(",
        "let mut extra_flag_switches: Vec<String> = Vec::new();",
    );
    let enable_line = cmd_fn
        .lines()
        .find(|l| l.contains("let mut enable_feats ="))
        .expect("enable_feats line must exist");
    assert!(
        !cmd_fn.contains("\"enable-zero-copy\"")
            && !enable_line.contains("ProcessPerSiteUpToMainFrameThreshold")
            && !enable_line.contains("MemoryPurgeInBackground")
            && !enable_line.contains("ThrottleDisplayNoneAndVisibilityHiddenCrossOriginIframes")
            && !enable_line.contains("FreezeFramesOnVisibility"),
        "cef_runtime.rs must NOT force driver/audio-unsafe enable-zero-copy, ProcessPerSiteUpToMainFrameThreshold, MemoryPurgeInBackground, or hidden-iframe freezing by default"
    );

    // 2. Zero-reload native Chromium CDP tab freezing + safe GC + serialized race-free instant unfreeze
    //    (must use HeapProfiler.collectGarbage, NEVER destructive Memory.forciblyPurgeJavaScriptMemory!)
    assert!(
        cef_src.contains("pub fn freeze_tab_via_cdp(")
            && cef_src.contains("pub fn unfreeze_tab_via_cdp(")
            && cef_src.contains("pub fn forget_frozen_tab_target(")
            && cef_src.contains("pub fn purge_ui_shell_memory_via_cdp(")
            && cef_src.contains("fn frozen_tab_op_lock(")
            && cef_src.contains("\"HeapProfiler.collectGarbage\"")
            && !cef_src.contains("\"Memory.forciblyPurgeJavaScriptMemory\"")
            && cef_src.contains("\"Page.setWebLifecycleState\"")
            && cef_src.contains("\"state\": \"frozen\"")
            && cef_src.contains("\"state\": \"active\""),
        "cef_runtime.rs must implement serialized CDP zero-reload freeze/unfreeze with safe HeapProfiler.collectGarbage"
    );

    // 3. Frozen background tabs leave keep_hot (SW_HIDE releases GPU Viz surfaces even in Normal mode)
    assert!(
        state_src.contains("FreezeTab {")
            && state_src.contains("PurgeUiMemory")
            && state_src.contains("pub(super) frozen_tabs: HashSet<u64>")
            && state_src.contains("&& !self.frozen_tabs.contains(&tid)"),
        "windows_state.rs must track frozen_tabs, expose FreezeTab/PurgeUiMemory IPC, and hide frozen tabs from keep_hot"
    );

    // 4. windows_loop.rs handles FreezeTab, PurgeUiMemory, instant unfreeze on ActivateTab, and cleanup on CloseTab/UnloadTab
    assert!(
        loop_src.contains("UiIpcCmd::FreezeTab { tab_id } =>")
            && loop_src.contains("UiIpcCmd::PurgeUiMemory =>")
            && loop_src.contains("cef_runtime::freeze_tab_via_cdp(")
            && loop_src.contains("cef_runtime::unfreeze_tab_via_cdp(")
            && loop_src.contains("cef_runtime::forget_frozen_tab_target(")
            && loop_src.contains("cef_runtime::purge_ui_shell_memory_via_cdp("),
        "windows_loop.rs must wire FreezeTab, PurgeUiMemory, ActivateTab unfreeze, and CloseTab/UnloadTab cleanup"
    );

    // 5. Vault watchdog uses lock-free fast-path when locked or before deadline (0 idle mutex wakeups)
    assert!(
        mod_src.contains("guard_cfg.vault_autolock_deadline_unix()")
            && mod_src.contains("!guard_cfg.is_vault_unlocked_hint()")
            && mod_src.contains("if unix_now() < deadline"),
        "server/mod.rs vault watchdog must skip locking shared_shell when vault is locked or before deadline"
    );
}

#[test]
fn test_v3036_pdf_viewer_and_exact_popover_anchoring_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");

    // 1. Modern Chromium 150 PDFium viewer features enabled & chrome-untrusted allowed
    assert!(
        cef_src.contains("PdfOopif,PdfCr23,PdfSearchify,PdfUseSkiaRenderer,PdfUseShowSaveFilePicker")
            && cef_src.contains("fn is_chrome_pdf_viewer_context_url(")
            && cef_src.contains("fn is_local_pdf_file_url(")
            && cef_src.contains("fn is_safe_non_unc_local_pdf_path(")
            && cef_src.contains("chrome-untrusted://"),
        "cef_runtime.rs must enable modern Chromium 150 PDF viewer features and permit PdfOopif chrome-untrusted + authorized local PDFs"
    );

    // 2. on_before_browse MUST NOT unconditionally cancel authorized main-frame local PDF/HTML file: navigations
    let on_before_browse = cef_src
        .split("fn on_before_browse(")
        .nth(1)
        .expect("on_before_browse must exist in cef_runtime.rs");
    let on_before_browse_body = on_before_browse
        .split("fn get_resource_request_handler(")
        .next()
        .unwrap_or(on_before_browse);
    assert!(
        on_before_browse_body.contains("is_safe_non_unc_local_browser_doc_path")
            && on_before_browse_body.contains("authorize_local_browser_file_url")
            && on_before_browse_body.contains("if !is_allowed_authorized_local_file_nav(&url, None, true)"),
        "on_before_browse must allow authorized main-frame local PDF/HTML documents instead of returning 1 unconditionally (blank white PDF regression)"
    );

    // 3. Exact anchor_left/anchor_right/anchor_bottom/viewport_w/align IPC + Win32 work-area + atomic SetWindowPos
    assert!(
        state_src.contains("anchor_left: Option<f64>")
            && state_src.contains("anchor_right: Option<f64>")
            && state_src.contains("anchor_bottom: Option<f64>")
            && state_src.contains("viewport_w: Option<f64>")
            && state_src.contains("align: Option<String>")
            && state_src.contains("pub(super) fn get_win32_client_screen_rect(")
            && state_src.contains("pub(super) fn get_win32_monitor_work_area(")
            && state_src.contains("pub(super) fn set_floating_popover_bounds_win32("),
        "windows_state.rs must expose exact popover anchor fields and Win32 client/work-area/atomic-SetWindowPos helpers"
    );
    assert!(
        loop_src.contains("get_win32_client_screen_rect(main_hwnd)")
            && loop_src.contains("get_win32_monitor_work_area(main_hwnd)")
            && loop_src.contains("set_floating_popover_bounds_win32(")
            && loop_src.contains("let css_to_phys ="),
        "windows_loop.rs must anchor floating popovers & extension popups directly under trigger buttons via live css_to_phys and Win32 work-area bounds"
    );
}

#[test]
fn test_v3037_local_html_navigation_subresources_drag_and_restore_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let routes_src = read_crate_file("src/server/routes.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");

    // 1. CEF accepts dragged local HTML/PDF/SVG docs, tracks browser-initiated file:/// loads
    //    (preventing stale previous tab frame.url() cancellation), and falls back to active_local_file_doc_url
    //    for local subresources under Chromium 150 opaque file:/// origins.
    assert!(
        cef_src.contains("fn is_safe_non_unc_local_browser_doc_path(")
            && cef_src.contains("is_safe_non_unc_local_browser_doc_path(p)")
            && cef_src.contains("browser_initiated_local_file:")
            && cef_src.contains("active_local_file_doc:")
            && cef_src.contains("fn matches_browser_initiated_local_file(")
            && cef_src.contains("fn active_local_file_doc_url(")
            && cef_src.contains("self.mark_local_file_nav(url);")
            && cef_src.contains("self.refresh_local_file_nav_for_reload();"),
        "cef_runtime.rs must support dragged local HTML docs, browser-initiated file:/// navigation over existing tabs, and opaque-origin local subresources"
    );

    // 2. Trusted UI shell navigation (/api/navigate_check, NavigateWeb, ActivateTab, and saved_tabs restore)
    //    authorizes valid allowlisted local file:/// documents without permitting unsafe files.
    let nav_check = routes_src
        .split("\"/api/navigate_check\" => {")
        .nth(1)
        .expect("/api/navigate_check arm must exist");
    let nav_check_body = nav_check.split("\"/api/updater/check\"").next().unwrap_or(nav_check);
    assert!(
        nav_check_body.contains("authorize_local_browser_file_url("),
        "/api/navigate_check must authorize valid allowlisted local browser documents requested by the trusted UI shell"
    );
    assert!(
        loop_src.contains("for tab in &p_sess.saved_tabs")
            && loop_src.contains("for tab in &rp.tabs"),
        "windows_loop.rs must re-authorize restored local file:/// tabs on startup and multi-window restore"
    );
}

#[test]
fn test_v3038_download_cancel_popover_toggle_and_ext_popup_sizing_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let dl_routes_src = read_crate_file("src/api_v3/routes_downloads_media.rs");
    let shell_src = read_crate_file("src/shell.rs");

    // 1. Download anti-loop, guaranteed CEF cancellation on cancel/remove, interrupted-download handling,
    //    and component-updater suppression when Widevine is already seeded locally
    assert!(
        cef_src.contains("USER_CANCELED_DOWNLOADS")
            && cef_src.contains("RECENT_CANCELED_DOWNLOAD_URLS")
            && cef_src.contains("is_recently_canceled_download_url(&u)")
            && cef_src.contains("disable_component_update: bool")
            && cef_src.contains("widevine_seeded_locally"),
        "cef_runtime.rs must track canceled downloads/URLs to prevent infinite loops and suppress component-updater Wi-Fi drain when Widevine is seeded"
    );
    assert!(
        loop_src.contains("let effective_canceled =")
            && loop_src.contains("cef_runtime::cef_control_download(cef_id, &action);")
            && dl_routes_src.contains("let (ok, cancel_cef_id) =")
            && shell_src.contains("rec.cef_download_id = None;"),
        "windows_loop.rs, routes_downloads_media.rs, and shell.rs must handle interrupted downloads, cancel live CEF streams on remove, and clear stale cef_download_id on startup"
    );

    // 2. Toolbar popover click-to-toggle close + Win32 focus-loss debounce
    assert!(
        state_src.contains("force_reopen: Option<bool>")
            && state_src.contains("last_floating_popover_closed: Option<(String, std::time::Instant)>")
            && loop_src.contains("let allow_toggle_close = !force_reopen.unwrap_or(false)")
            && loop_src.contains("if is_same_visible {")
            && loop_src.contains("if let Some((ref prev_kind, closed_at)) ="),
        "windows_state.rs and windows_loop.rs must toggle floating popovers closed when re-clicking the same toolbar button (including across Win32 focus-loss auto-dismiss)"
    );

    // 3. Extension popups (e.g. Proton Pass) must open spacious (440x600), allow compact intrinsic
    //    popups (Shazam, uBOL, Dark Reader) down to 240x180 without dead borders, and preserve
    //    exact DPI anchoring + popup_scale separation on ExtensionPopupResized
    let has_active_set_auto_resize = cef_src
        .lines()
        .any(|l| !l.trim_start().starts_with("//") && l.contains("set_auto_resize_enabled("));
    assert!(
        !has_active_set_auto_resize
            && cef_src.contains("sz.width.clamp(240, 800)")
            && cef_src.contains("sz.height.clamp(180, 680)")
            && cef_src.contains("Math.max(240, Math.min(800, Math.ceil(wRaw)))")
            && cef_src.contains("Math.max(180, Math.min(680, Math.ceil(hRaw)))"),
        "cef_runtime.rs must drive 240x180..800x680 extension popup bounds via JS measureAndEmit without premature Blink set_auto_resize_enabled"
    );
    assert!(
        state_src.contains("pub(super) anchor_bottom: Option<f64>")
            && state_src.contains("pub(super) viewport_w: Option<f64>")
            && loop_src.contains("(440.0_f64, 600.0_f64)")
            && loop_src.contains("let clamped_w = width.clamp(240, 800);")
            && loop_src.contains("let clamped_h = height.clamp(180, 680);"),
        "windows_state.rs and windows_loop.rs must default extension popups to 440x600 and preserve 240x180 min bounds + DPI anchoring in ExtensionPopupResized"
    );
}

#[test]
fn test_v3039_no_unclean_shutdown_startup_modal_and_early_clean_shutdown() {
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let crash_src = read_crate_file("src/crash_guard.rs");

    // 1. Startup pending_crash_report must suppress blocking modal for unclean_shutdown
    assert!(
        loop_src.contains(".filter(|rep| rep.kind != \"unclean_shutdown\")"),
        "windows_loop.rs must filter out unclean_shutdown from startup pending_crash_report modal"
    );

    // 2. WM_QUERYENDSESSION must immediately mark_planned_restart before OS teardown
    let qes_pos = crash_src
        .find("WM_QUERYENDSESSION =>")
        .expect("WM_QUERYENDSESSION arm must exist");
    let end_pos = crash_src[qes_pos..]
        .find("WM_ENDSESSION =>")
        .map(|off| qes_pos + off)
        .expect("WM_ENDSESSION arm must follow WM_QUERYENDSESSION");
    assert!(
        crash_src[qes_pos..end_pos].contains("mark_planned_restart(root)"),
        "Win32ShutdownSentinel must mark_planned_restart on WM_QUERYENDSESSION"
    );

    // 3. Normal close paths must clear running.lock BEFORE st.close_cleanly()
    for marker in ["event: WindowEvent::CloseRequested,", "UiIpcCmd::Close => {"] {
        let start = loop_src.find(marker).expect(marker);
        let slice = &loop_src[start..(start + 1500).min(loop_src.len())];
        let mark_pos = slice
            .find("mark_clean_shutdown(&root_dir)")
            .expect("mark_clean_shutdown in close handler");
        let close_pos = slice
            .find("st.close_cleanly()")
            .expect("st.close_cleanly in close handler");
        assert!(
            mark_pos < close_pos,
            "{marker} must call mark_clean_shutdown(&root_dir) BEFORE st.close_cleanly()"
        );
    }
}

#[test]
fn test_v3040_cef_alloy_rendering_and_audio_renderer_error_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let win32_src = read_crate_file("src/server/win32_native.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let tabs_src = read_crate_file("src/server/windows_tabs.rs");

    // 1. CEF Alloy child HWND reveal invalidates nested Chromium child windows via non-blocking RedrawWindow
    let set_vis = slice_between(&cef_src, "pub fn set_visible(&self, visible: bool) -> bool {", "pub fn focus(&self) {");
    assert!(
        set_vis.contains("RedrawWindow(")
            && set_vis.contains("RDW_INVALIDATE | RDW_ALLCHILDREN")
            && !set_vis.contains("RDW_UPDATENOW")
            && !set_vis.contains("UpdateWindow"),
        "cef_runtime::set_visible must invalidate nested Chromium HWNDs with non-blocking RedrawWindow"
    );

    // 2. PASSIVE_AUDIO_STATE_OBSERVER_JS preserves native AudioContext constructor as newTarget
    assert!(
        cef_src.contains("Reflect.construct(target, args, newTarget === Wrapped ? target : newTarget)"),
        "PASSIVE_AUDIO_STATE_OBSERVER_JS must pass native AudioContext constructor as newTarget"
    );

    // 3. CDP freeze/unfreeze serializes per-tab ops, exempts media URLs, excludes active/visible URLs,
    //    rejects ambiguous duplicate targets, and retries active wake with 2000ms timeout
    assert!(
        cef_src.contains("fn frozen_tab_op_locks(")
            && cef_src.contains("fn url_matches_any_excluded(")
            && cef_src.contains("reject_ambiguous_duplicates: bool")
            && cef_src.contains("crate::common::is_media_freeze_exempt_url(trimmed)")
            && cef_src.contains("std::time::Duration::from_millis(2000)"),
        "cef_runtime.rs must serialize CDP freeze/unfreeze per tab, exempt media URLs, exclude active URLs, and reject ambiguous duplicate targets"
    );

    // 4. Win32 process-tree EcoQoS queries child command line (aligned buffer) and fails closed on AudioService & gpu-process
    assert!(
        win32_src.contains("fn query_win32_process_cmdline(")
            && win32_src.contains("NtQueryInformationProcess")
            && win32_src.contains("PROCESS_QUERY_LIMITED_INFORMATION")
            && win32_src.contains("let mut words = vec![0usize; 256];")
            && win32_src.contains("query_win32_process_cmdline(h_child).map_or(true, |cmd|")
            && win32_src.contains("crate::common::should_skip_child_process_eco_qos(&cmd)"),
        "win32_native.rs must use usize-aligned NtQueryInformationProcess and fail closed on AudioService/gpu-process EcoQoS"
    );

    // 5. windows_loop.rs tracks per-window (WindowId, u64) audible_tabs to suppress EcoQoS during audio,
    //    guards FreezeTab against media/duplicate-URL tabs, and unfreezes on NavigateWeb, Reload, SplitView, DRM toggle, and audio start
    assert!(
        loop_src.contains("let mut audible_tabs: HashSet<(WindowId, u64)> = HashSet::new();")
            && loop_src.contains("fn unfreeze_tab_if_frozen(")
            && loop_src.contains("fn collect_visible_tab_urls<K>(")
            && loop_src.contains("crate::common::is_media_freeze_exempt_url(&url)")
            && loop_src.contains("duplicates_visible_tab")
            && loop_src.contains("has_media_session")
            && loop_src.contains("has_media_progress")
            && tabs_src.contains("if st.frozen_tabs.remove(&tid)"),
        "windows_loop.rs and windows_tabs.rs must protect media/active tabs from freezing, suppress EcoQoS during audio, and unfreeze on all navigation/split/reload/history paths"
    );
}

#[test]
fn test_v3041_render_document_and_view_transition_unpause_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let cmd_fn = slice_between(
        &cef_src,
        "fn on_before_command_line_processing(",
        "if let Some(io_pipes) = cdp_pipe_io_arg()",
    );
    let disable_line = cmd_fn
        .lines()
        .find(|l| l.contains("let mut disable_feats ="))
        .expect("disable_feats line must exist");
    let enable_line = cmd_fn
        .lines()
        .find(|l| l.contains("let mut enable_feats ="))
        .expect("enable_feats line must exist");

    // 1. Chromium 150 ships `kRenderDocument` enabled by default at `kAllFrames`.
    //    Never disable `RenderDocument`: reusing a RenderFrameHost / cc::LayerTreeHost across
    //    same-origin navigations triggers permanent compositor `BeginMainFrame` freezes (`raf`
    //    timeout, zero paints, solid body background such as `#1b193b` on loaded.com).
    assert!(
        !disable_line.contains("RenderDocument"),
        "cef_runtime.rs must NOT disable RenderDocument in Chromium 150 (causes permanent compositor pause on same-origin @view-transition navigations)"
    );

    // 2. Disable Chromium 150's `ViewTransitionDelayUnpauseOnTeardown` killswitch in BOTH
    //    `--disable-features` and `--disable-blink-features` (crbug/537790296: Chromium 150 lacks
    //    post-M150 timeout `crrev.com/c/8158600` when `cc::ProxyImpl::SetPauseRendering` waits
    //    indefinitely for a visibility change).
    for required in [
        "BackForwardCache",
        "FedCm",
        "CalculateNativeWinOcclusion",
        "ViewTransitionDelayUnpauseOnTeardown",
    ] {
        assert!(
            disable_line.contains(required),
            "cef_runtime.rs disable_feats must contain `{required}`"
        );
    }
    assert!(
        !enable_line.contains("ViewTransitionDelayUnpauseOnTeardown"),
        "cef_runtime.rs enable_feats must NOT enable ViewTransitionDelayUnpauseOnTeardown"
    );
    assert!(
        cmd_fn.contains("\"disable-blink-features\"")
            && cmd_fn.contains("\"AutomationControlled,ViewTransitionDelayUnpauseOnTeardown\""),
        "cef_runtime.rs must also disable ViewTransitionDelayUnpauseOnTeardown via --disable-blink-features"
    );
}

#[test]
fn test_v3042_fullscreen_cws_oneclick_shazam_tabcapture_and_icons_invariants() {
    let win32_src = read_crate_file("src/server/win32_native.rs");
    let state_src = read_crate_file("src/server/windows_state.rs");
    let tabs_src = read_crate_file("src/server/windows_tabs.rs");
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let ext_src = read_crate_file("src/extensions.rs");
    let routes_src = read_crate_file("src/server/routes.rs");
    let wasapi_src = read_crate_file("src/wasapi_loopback.rs");

    // 1. Win32 true pixel-exact borderless fullscreen (eliminates taskbar/bottom strip)
    assert!(
        win32_src.contains("pub(super) fn get_win32_monitor_full_rect(")
            && win32_src.contains("pub(super) fn mark_win32_taskbar_fullscreen(")
            && win32_src.contains("pub(super) fn enforce_fullscreen_enter_win32(")
            && win32_src.contains("pub(super) fn restore_fullscreen_exit_win32(")
            && win32_src.contains("rcMonitor")
            && win32_src.contains("SWP_FRAMECHANGED | SWP_SHOWWINDOW"),
        "win32_native.rs must implement full-monitor rcMonitor borderless fullscreen + ITaskbarList2::MarkFullscreenWindow"
    );
    let enter_fn = slice_between(
        &win32_src,
        "pub(super) fn enforce_fullscreen_enter_win32(",
        "pub(super) fn restore_fullscreen_exit_win32(",
    );
    let swp_pos = enter_fn
        .find("SetWindowPos(")
        .expect("enforce_fullscreen_enter_win32 must call SetWindowPos");
    let mark_pos = enter_fn
        .find("mark_win32_taskbar_fullscreen(hwnd, true)")
        .expect("enforce_fullscreen_enter_win32 must call mark_win32_taskbar_fullscreen(hwnd, true)");
    assert!(
        swp_pos < mark_pos,
        "enforce_fullscreen_enter_win32 must call mark_win32_taskbar_fullscreen(hwnd, true) AFTER SetWindowPos"
    );
    let clip_guard_block = slice_between(
        &state_src,
        "if !in_fs {",
        "let mut phys = self.window.inner_size();",
    );
    assert!(
        state_src.contains("pub(super) pre_fs_normal_rect: Option<(i32, i32, i32, i32)>")
            && state_src.contains("enforce_fullscreen_enter_win32(hwnd)")
            && state_src.contains("restore_fullscreen_exit_win32(hwnd, self.pre_fs_normal_rect.take())")
            && clip_guard_block.contains("ensure_win32_clip_children(hwnd);")
            && tabs_src.contains("st.effective_top_chrome_logical_height()"),
        "windows_state.rs and windows_tabs.rs must enforce Win32 borderless fullscreen, skip ensure_win32_clip_children during fullscreen, and preserve pre-fullscreen rect"
    );

    // 2. Chrome Web Store 1-click classic button bridge + Chromium 150 prodversion
    assert!(
        ext_src.contains("const CHROME_WEB_STORE_PROD_VERSION: &str = \"150.0.0.0\";")
            && cef_src.contains("const CWS_BRIDGE_MESSAGE_NAME: &str = \"sg_cws_bridge\";")
            && cef_src.contains("const CHROME_WEB_STORE_BRIDGE_JS: &str =")
            && cef_src.contains("webstorePrivate")
            && cef_src.contains("beginInstallWithManifest3")
            && cef_src.contains("completeInstall")
            && cef_src.contains("crate::common::is_chrome_web_store_url")
            && loop_src.contains("CefCallbackEvent::ChromeWebStoreRequest {")
            && loop_src.contains("CefCallbackEvent::ChromeWebStoreInstallFinished {")
            && loop_src.contains("sg-cws-install"),
        "Chrome Web Store 1-click bridge must be origin-locked, expose webstorePrivate/management, use prodversion 150.0.0.0, and install live via background thread"
    );

    // 3. Shazam & audio extensions: WASAPI loopback + chrome.tabCapture shim + extension permissions + audible + sender.tab guard
    assert!(
        wasapi_src.contains("AUDCLNT_STREAMFLAGS_LOOPBACK")
            && wasapi_src.contains("convert_wasapi_frames_to_i16_stereo")
            && cef_src.contains("const TAB_CAPTURE_MEDIA_SHIM_JS: &str =")
            && cef_src.contains("getMediaStreamId")
            && cef_src.contains("createMediaStreamDestination")
            && cef_src.contains("fn is_installed_chrome_extension_origin(")
            && cef_src.contains("CefCallbackEvent::ExtensionTabCapturePcm {")
            && loop_src.contains("CefCallbackEvent::ExtensionTabCapturePcm {")
            && loop_src.contains("fn collect_extension_tabs_snapshot("),
        "Shazam tabCapture pipeline must include WASAPI loopback, TAB_CAPTURE_MEDIA_SHIM_JS, installed extension permission allowance, and real audible/tab snapshots"
    );
    let sender_tab_fn = slice_between(
        &cef_src,
        "const shouldAlignSenderTab = (sender, tabs) => {{",
        "const installNs = (ns) => {{",
    );
    assert!(
        sender_tab_fn.contains("/^chrome-extension:\\/\\//i.test(sender.url)")
            && (sender_tab_fn.contains("/^(https?|file):\\/\\//i.test(tabUrl)")
                || sender_tab_fn.contains("/^(https?|file):\\/\\//i.test(sender.url)")),
        "wrapEventSenderTab/shouldAlignSenderTab must only synthesize/align sender.tab for content-script web origins (never chrome-extension:// popups or offscreen docs)"
    );

    // 4. Broken extension icons fix: inline data URL + magic-byte sniffing + scoped SVG CSP + singularity_sid cookie protection
    assert!(
        ext_src.contains("pub icon_data_url: Option<String>,")
            && ext_src.contains("fn collect_manifest_icon_rel_paths(")
            && ext_src.contains("fn detect_icon_mime(")
            && routes_src.contains("if mime == \"image/svg+xml\"")
            && cef_src.contains("is_singularity_loopback_session_cookie_cef("),
        "Extension icons must provide inline data URLs, magic-byte MIME sniffing, SVG-only sandbox CSP, and preserve loopback singularity_sid"
    );
}

#[test]
fn test_v3043_ui_shell_isolated_from_extensions_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");

    // 1. Dedicated in-memory OTR RequestContext factory for Singularity UI shell + popovers
    assert!(
        cef_src.contains("pub fn create_ui_shell_request_context() -> Option<RequestContext>"),
        "cef_runtime.rs must expose create_ui_shell_request_context()"
    );

    // 2. is_ui resource loader must cancel any chrome-extension:// or chrome-untrusted:// subresource
    let ui_res_block = slice_between(
        &cef_src,
        "if self.cfg.is_ui {",
        "if starts_with_ignore_ascii_case(&url, \"chrome-extension://\")\n                || starts_with_ignore_ascii_case(&url, \"chrome-untrusted://\")\n            {\n                return ReturnValue::CONTINUE;",
    );
    assert!(
        ui_res_block.contains("starts_with_ignore_ascii_case(&url, \"chrome-extension://\")")
            && ui_res_block.contains("return ReturnValue::CANCEL;"),
        "SingularityResourceRequestHandler::on_before_resource_load must cancel chrome-extension:// subresources inside is_ui browsers"
    );

    // 3. create_browser_window must accept and forward ui_shell_ctx to spawn_cef_child_browser
    let create_win_fn = slice_between(
        &state_src,
        "pub(super) fn create_browser_window(",
        "window.set_visible(true);",
    );
    assert!(
        create_win_fn.contains("ui_shell_ctx: Option<cef::RequestContext>")
            && create_win_fn.contains("\n        ui_shell_ctx,\n"),
        "windows_state::create_browser_window must forward ui_shell_ctx into ui_browser"
    );

    // 4. windows_loop.rs must initialize ui_shell_ctx, pass it to EVERY create_browser_window + floating popover,
    //    and drop ui_shell_ctx before cef_guard on EVERY exit/teardown path (including Event::LoopDestroyed)
    assert!(
        loop_src.contains("let mut ui_shell_ctx: Option<cef::RequestContext> =\n        cef_runtime::create_ui_shell_request_context();"),
        "windows_loop.rs must initialize ui_shell_ctx via create_ui_shell_request_context()"
    );
    let create_win_calls = loop_src.matches("create_browser_window(").count();
    let ui_ctx_clones = loop_src.matches("ui_shell_ctx.clone(),").count();
    assert_eq!(
        ui_ctx_clones,
        create_win_calls + 1,
        "every create_browser_window call ({create_win_calls}) plus floating popover must pass ui_shell_ctx.clone() (found {ui_ctx_clones})"
    );
    let cef_guard_drops = loop_src.matches("drop(cef_guard.take());").count();
    let ui_ctx_drops = loop_src.matches("drop(ui_shell_ctx.take());").count();
    assert_eq!(
        ui_ctx_drops, cef_guard_drops,
        "every drop(cef_guard.take()) ({cef_guard_drops}) must be preceded by drop(ui_shell_ctx.take()) (found {ui_ctx_drops})"
    );
    let loop_destroyed = slice_between(&loop_src, "Event::LoopDestroyed => {", "if let Some(ref priv_dir)");
    let ui_drop_pos = loop_destroyed
        .find("drop(ui_shell_ctx.take());")
        .expect("drop(ui_shell_ctx.take()) in Event::LoopDestroyed");
    let cef_drop_pos = loop_destroyed
        .find("drop(cef_guard.take());")
        .expect("drop(cef_guard.take()) in Event::LoopDestroyed");
    assert!(
        ui_drop_pos < cef_drop_pos,
        "ui_shell_ctx must be dropped BEFORE cef_guard in Event::LoopDestroyed"
    );
}

#[test]
fn test_v3044_extension_popup_dpr_sizing_and_native_prism_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let prism_src = read_crate_file("src/prism.rs");

    // 1. Extension popup physical dimensions MUST use popup_scale (popup's own DPR / monitor DPI),
    //    never ui_css_to_phys (UI shell zoom), preventing the 1.1x #1f1f1f dead strip on popups.
    let resized_arm = slice_between(
        &loop_src,
        "CefCallbackEvent::ExtensionPopupResized {",
        "CefCallbackEvent::PrismDownloadHandoffResult {",
    );
    assert!(
        resized_arm.contains("let ui_css_to_phys = p")
            && resized_arm.contains("let popup_scale = sanitize_scale_factor(")
            && resized_arm.contains("let mut pop_phys_w = (pop_w * popup_scale).round() as i32;")
            && resized_arm.contains("let mut pop_phys_h = (pop_h * popup_scale).round() as i32;")
            && resized_arm.contains("get_win32_client_screen_rect(pop_hwnd)")
            && resized_arm.contains("actual_w.max(1) as u32"),
        "ExtensionPopupResized must separate popup_scale from ui_css_to_phys and pass actual Win32 client bounds to set_bounds"
    );

    let toggle_arm = slice_between(
        &loop_src,
        "let (pop_w, pop_h) = if open_options {",
        "let pop_proxy = proxy.clone();",
    );
    assert!(
        toggle_arm.contains("let ui_css_to_phys = viewport_w")
            && toggle_arm.contains("let popup_scale = scale;")
            && toggle_arm.contains("let mut pop_phys_w = (pop_w * popup_scale).round() as i32;")
            && toggle_arm.contains("let mut pop_phys_h = (pop_h * popup_scale).round() as i32;")
            && toggle_arm.contains("get_win32_client_screen_rect(pop_hwnd)"),
        "ToggleExtensionPopup must separate initial popup_scale from ui_css_to_phys and query actual Win32 client bounds"
    );

    // 2. Premature Blink set_auto_resize_enabled(240x180) must be absent; popup shim waits for mounted content
    //    and emits { op: 'sg_ext_resize', width, height, dpr }.
    let has_active_set_auto_resize = cef_src
        .lines()
        .any(|l| !l.trim_start().starts_with("//") && l.contains("set_auto_resize_enabled("));
    assert!(
        !has_active_set_auto_resize
            && cef_src.contains("const hasRenderedContent = (body) =>")
            && cef_src.contains("sendOp({{ op: 'sg_ext_resize', width, height, dpr }});"),
        "cef_runtime.rs must wait for mounted SPA content and emit popup dpr in sg_ext_resize"
    );

    // 3. Dark Reader active tab parity: chrome.windows.getAll + get in BOTH popup & worker shims,
    //    and chrome.runtime.onConnect wrapped in worker shim.
    assert!(
        cef_src.contains("getAll: function(getInfoOrCb, maybeCb)")
            && cef_src.contains("getAll(opts, cb)")
            && cef_src.contains("if (ns.runtime.onConnect && typeof ns.runtime.onConnect.addListener === 'function'"),
        "cef_runtime.rs must shim chrome.windows.getAll in popup & worker and wrap chrome.runtime.onConnect"
    );

    // 4. Native Prism Download Manager CEF handoff safety:
    //    - Must gate on !is_private && has_user_gesture && is_prism_interceptable_url
    //    - Must drain PENDING_BEFORE_DOWNLOAD_CALLBACKS outside RefCell borrow before cef::shutdown()
    //    - Startup bootstrap must skip --smoke-test-cef and --private sessions
    //    - Prism IPC must enforce HMAC-SHA256 challenge proof and constant-time SHA-256 verification
    assert!(
        cef_src.contains("if prism_enabled\n                && !is_private\n                && !ask_where_to_save\n                && has_user_gesture\n                && crate::prism::is_prism_interceptable_url(&effective_url)")
            && cef_src.contains("if !self.cfg.is_ext_popup || !self.cfg.ext_auto_resize {")
            && cef_src.contains("if self.cfg.is_ext_popup && self.cfg.ext_auto_resize {")
            && cef_src.contains("static PRISM_ACCEPTED_DOWNLOADS: RefCell<HashSet<u32>>")
            && cef_src.contains("pub fn resolve_pending_before_download_cef(download_id: u32, accepted: bool)")
            && cef_src.contains("let pending_before_downloads: Vec<PendingBeforeDownloadFallback> =")
            && loop_src.contains("crate::prism::maybe_auto_install_prism_on_startup(")
            && loop_src.contains("cef_runtime::resolve_pending_before_download_cef(download_id, accepted);"),
        "CEF Prism download handoff must enforce privacy/gesture gates, suppress phantom canceled rows, gate ext_auto_resize, and drain pending callbacks cleanly"
    );
    assert!(
        prism_src.contains("FortoGraphy/prism-download-manager")
            && prism_src.contains("X-Prism-Challenge")
            && prism_src.contains("prism-ipc-health-v1:")
            && prism_src.contains("ct_eq")
            && prism_src.contains("if !enabled || is_private || is_smoke || !cfg!(target_os = \"windows\")"),
        "prism.rs must verify HMAC-SHA256 health challenge, constant-time SHA-256, and skip private/smoke startup bootstrap"
    );
}

#[test]
fn test_v3045_aero_snap_maximize_cloaked_ext_popup_and_progressive_snapshots_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let tabs_src = read_crate_file("src/server/windows_tabs.rs");
    let routes_src = read_crate_file("src/server/routes.rs");
    let privacy_routes_src = read_crate_file("src/api_v3/routes_tools_privacy.rs");

    // 1. Aero Snap maximize bottom-gap fix: reconcile_maximized_work_area_win32 forces SWP_FRAMECHANGED
    //    when IsZoomed client rect diverges >2px from rcWork, invoked in DragWindow AND sync_layout.
    let reconcile_fn = slice_between(
        &state_src,
        "pub(super) fn reconcile_maximized_work_area_win32(",
        "pub(super) fn set_floating_popover_bounds_win32(",
    );
    assert!(
        reconcile_fn.contains("IsZoomed(hwnd)")
            && reconcile_fn.contains("get_win32_client_screen_rect(hwnd)")
            && reconcile_fn.contains("get_win32_monitor_work_area(hwnd)")
            && reconcile_fn.contains("SWP_FRAMECHANGED")
            && reconcile_fn.contains("ensure_win32_clip_children(hwnd)"),
        "reconcile_maximized_work_area_win32 must verify IsZoomed, compare client rect vs rcWork, and re-run WM_NCCALCSIZE via SWP_FRAMECHANGED"
    );
    let drag_arm = slice_between(
        &loop_src,
        "UiIpcCmd::DragWindow => {",
        "UiIpcCmd::DragResize {",
    );
    assert!(
        drag_arm.contains("reconcile_maximized_work_area_win32(hwnd)")
            && drag_arm.contains("st.layout_cache.invalidate_ui();")
            && drag_arm.contains("st.sync_layout();")
            && drag_arm.contains("st.sync_maximized(false);"),
        "UiIpcCmd::DragWindow must reconcile maximized work area and resync layout after drag_window()"
    );
    let sync_layout_fn = slice_between(
        &state_src,
        "pub(super) fn sync_layout(&mut self) {",
        "let mut phys = self.window.inner_size();",
    );
    assert!(
        sync_layout_fn.contains("self.window.is_maximized() && reconcile_maximized_work_area_win32(hwnd)"),
        "sync_layout must reconcile Aero-Snapped maximized work area before reading inner_size"
    );

    // 2. Zero-jump cloaked extension popups + per-extension size cache + synchronous Service Worker sync
    assert!(
        state_src.contains("pub(super) cloaked: bool,")
            && state_src.contains("pub(super) pending_uncloak_deadline: Option<std::time::Instant>,")
            && state_src.contains("pub(super) ext_popup_size_cache: HashMap<String, (u32, u32)>,")
            && state_src.contains("pub(super) fn reveal_ext_popup_now(&mut self)")
            && loop_src.contains("st.ext_popup_size_cache.get(&ext_id)")
            && loop_src.contains(".with_visible(open_options)")
            && loop_src.contains("set_win32_window_cloaked(pop_hwnd, true);")
            && loop_src.contains("show_floating_popover_noactivate(pop_hwnd);")
            && loop_src.contains("cef_runtime::sync_extension_workers_tabs_cef_wait(")
            && loop_src.contains("st.reveal_ext_popup_now();")
            && cef_src.contains("pub fn sync_extension_workers_tabs_cef_wait(")
            && cef_src.contains("const SW_SHIM_MARK = Symbol.for('singularity.sw_api_shimmed');")
            && cef_src.contains("const runInitialSettle = () => {{"),
        "Extension popups must pre-size from cache, DWM-cloak with SW_SHOWNOACTIVATE until final settled paint, and synchronously sync Service Workers before opening"
    );

    // 3. Progressive Stage-2 tab freeze with per-tab GC (never process-global Memory.simulatePressureNotification),
    //    debounced working-set trim, zero-RAM disk snapshots (disabled in private mode, cleared on Ctrl+Shift+Del),
    //    resume form/scroll restore, and authed /api/tab_snapshot
    assert!(
        cef_src.contains("HeapProfiler.collectGarbage")
            && !cef_src.contains("Memory.simulatePressureNotification")
            && cef_src.contains("crate::tab_snapshot::CDP_CAPTURE_TAB_STATE_JS")
            && cef_src.contains("Page.captureScreenshot")
            && cef_src.contains("crate::tab_snapshot::save_tab_snapshot(")
            && cef_src.contains("trim_process_working_set_debounced();")
            && loop_src.contains("let snapshot_root = if st.is_private {")
            && loop_src.contains("crate::tab_snapshot::save_tab_scroll_fallback(")
            && tabs_src.contains("crate::tab_snapshot::load_tab_snapshot_meta(root_dir, url)")
            && state_src.contains("function tryApplySavedForms()")
            && routes_src.contains("\"/api/tab_snapshot\" => {")
            && routes_src.contains("crate::tab_snapshot::load_tab_snapshot_image(&root, target_url)")
            && routes_src.contains("crate::tab_snapshot::clear_all_tab_snapshots(")
            && privacy_routes_src.contains("crate::tab_snapshot::clear_tab_snapshots_since("),
        "Progressive tab freeze & disk snapshots must capture non-private state before freezing, run per-tab GC without process-global Memory.simulatePressureNotification, clear on Clear Browsing Data, restore scroll/forms on wake, and serve authenticated /api/tab_snapshot"
    );
}

#[test]
fn test_v3046_startup_download_and_rapid_tab_switch_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs");
    let state_src = read_crate_file("src/server/windows_state.rs");
    let loop_src = read_crate_file("src/server/windows_loop.rs");
    let tabs_src = read_crate_file("src/server/windows_tabs.rs");
    let shell_src = read_crate_file("src/shell.rs");
    let dl_routes_src = read_crate_file("src/api_v3/routes_downloads_media.rs");
    let prism_src = read_crate_file("src/prism.rs");
    let app_js = read_crate_file("assets/ui/app.js");

    // 1. Startup parasite "download" suppression: restored-tab download blocking before streaming,
    //    shared tracked downloads map, empty-path untracked tick suppression, pending-Prism cancel,
    //    cold-boot phantom record cleanup, desktop zombie-resume guard, and Prism bootstrap backoff.
    assert!(
        cef_src.contains("static SHARED_TRACKED_DOWNLOADS:")
            && cef_src.contains("fn should_block_restored_startup_download(")
            && cef_src.contains("self.cfg.should_block_restored_startup_download(&u, &u)")
            && cef_src.contains("self.cfg.should_block_restored_startup_download(&uri, &orig_uri)")
            && cef_src.contains(".should_block_restored_startup_download(&raw_item_url, &raw_orig_url)")
            && cef_src.contains("} else if item_full_path.is_empty() {")
            && cef_src.contains("pub fn spawn_cef_child_browser_with_restore(")
            && tabs_src.contains("cef_runtime::spawn_cef_child_browser_with_restore(")
            && shell_src.contains("is_phantom_interrupted_download(rec)")
            && dl_routes_src.contains("matches!(action, \"resume\" | \"retry\")")
            && dl_routes_src.contains("&& has_cef_hook")
            && dl_routes_src.contains("&& cef_id.is_none()")
            && tabs_src.contains("cef_runtime::clear_shared_tracked_downloads();")
            && prism_src.contains("is_prism_auto_bootstrap_in_backoff("),
        "Startup download protection must block unprompted restored-tab downloads in CEF, suppress empty-path phantom ticks, purge stale zero-byte phantom entries on boot, reject stale desktop resume/retry, clear tracked downloads on private toggle, and apply Prism failure backoff"
    );

    // Cancel must drain PENDING_BEFORE_DOWNLOAD_CALLBACKS outside any RefCell borrow
    let ctrl_fn = slice_between(
        &cef_src,
        "pub fn cef_control_download_for_browser(",
        "pub fn cef_control_download(",
    );
    assert!(
        ctrl_fn.contains("PENDING_BEFORE_DOWNLOAD_CALLBACKS.with(")
            && ctrl_fn.contains("drop(pending_before);"),
        "cef_control_download_for_browser(cancel) must cancel pending Prism handoff callbacks outside RefCell borrow"
    );

    // 2. Rapid tab switching: zero-contention CDP unfreeze (tab_op_lock acquired AFTER slow per-tab GC,
    //    and NO process-global Memory.simulatePressureNotification which blanks visible GPU surfaces),
    //    non-null top_tab_id + SWP_SHOWWINDOW + RedrawWindow + active_surface_ready + prev_top demotion,
    //    sync_layout before secondary metadata IPCs, 0ms CEF pump, and instant pointerdown tab activation.
    let freeze_job_fn = slice_between(
        &cef_src,
        "fn run_freeze_tab_job(",
        "pub fn freeze_tab_via_cdp(",
    );
    let freeze_dispatch_fn = slice_between(
        &cef_src,
        "pub fn freeze_tab_via_cdp(",
        "pub fn unfreeze_tab_via_cdp(",
    );
    let gc_pos = freeze_job_fn
        .find("HeapProfiler.collectGarbage")
        .expect("run_freeze_tab_job must invoke HeapProfiler.collectGarbage");
    let lock_pos = freeze_job_fn
        .find("let _op_guard = tab_op_lock.lock()")
        .expect("run_freeze_tab_job must acquire tab_op_lock");
    let set_state_pos = freeze_job_fn
        .find("\"Page.setWebLifecycleState\"")
        .expect("run_freeze_tab_job must invoke Page.setWebLifecycleState");
    assert!(
        gc_pos < lock_pos
            && lock_pos < set_state_pos
            && !freeze_job_fn.contains("Memory.simulatePressureNotification")
            && !cef_src.contains("Memory.simulatePressureNotification")
            && freeze_dispatch_fn.contains("let key = (window_key, tab_id);")
            && freeze_dispatch_fn.contains("freeze_worker_sender().try_send(job)"),
        "freeze_tab_via_cdp / run_freeze_tab_job must key by (window_key, tab_id), run HeapProfiler.collectGarbage BEFORE tab_op_lock, and MUST NOT call process-global Memory.simulatePressureNotification"
    );

    let zorder_fn = slice_between(
        &state_src,
        "pub(super) fn set_child_hwnd_zorder(",
        "pub(super) fn enforce_floating_popover_style_win32(",
    );
    assert!(
        zorder_fn.contains("-> bool")
            && zorder_fn.contains("SWP_SHOWWINDOW")
            && zorder_fn.contains("RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_FRAME"),
        "set_child_hwnd_zorder must return bool, pass SWP_SHOWWINDOW on raise, and trigger non-blocking RedrawWindow on child HWNDs"
    );

    let sync_fn = slice_between(
        &state_src,
        "pub(super) fn sync_layout(&mut self) {",
        "pub(super) fn sync_maximized(",
    );
    assert!(
        sync_fn.contains("let prev_top_tab_id = self.layout_cache.top_tab_id;")
            && sync_fn.contains("let active_surface_ready = active_hwnd_ready")
            && sync_fn.contains("&& !active_waking_frozen")
            && sync_fn.contains("&& (active_was_vis || !active_loading);")
            && sync_fn.contains("if set_child_hwnd_zorder(active_hwnd, true)")
            && sync_fn.contains("|| prev_top_tab_id == Some(tid)")
            && sync_fn.contains("&& self.layout_cache.ui_bounds == Some((0, 0, w, h))"),
        "sync_layout must avoid poisoning top_tab_id on null HWND, hide inactive tabs while active tab is spawning/hidden-loading/waking, demote prev_top_tab_id to HWND_BOTTOM, and check ui_bounds before skipping UI raise"
    );

    let activate_arm = slice_between(
        &loop_src,
        "UiIpcCmd::ActivateTab {",
        "UiIpcCmd::FocusActiveWeb {",
    );
    let sync_pos = activate_arm
        .find("st.sync_layout();")
        .expect("ActivateTab must invoke st.sync_layout()");
    let ext_pos = activate_arm
        .find("sync_extension_workers_for_window(")
        .expect("ActivateTab must invoke sync_extension_workers_for_window");
    assert!(
        sync_pos < ext_pos
            && activate_arm.contains("next_cef_pump = last_activity_at;")
            && activate_arm.contains("if !defer_focus && st.web_visible && !st.overlay_open"),
        "ActivateTab must switch layout before secondary IPC/extension sync, pump CEF immediately, and honor defer_focus"
    );

    assert!(
        app_js.contains("activateTab(tabId, { deferFocus: true });")
            && app_js.contains("defer_focus: !!(opts && opts.deferFocus)"),
        "app.js must activate clicked tabs immediately on pointerdown with deferred focus"
    );
}

#[test]
fn test_extension_tab_audio_capture_and_multi_permission_invariants() {
    let wasapi_src = read_crate_file("src/wasapi_loopback.rs").replace("\r\n", "\n");
    let drm_src = read_crate_file("src/drm_webview.rs").replace("\r\n", "\n");
    let cef_src = read_crate_file("src/cef_runtime.rs").replace("\r\n", "\n");
    let loop_src = read_crate_file("src/server/windows_loop.rs").replace("\r\n", "\n");

    // 1. WASAPI loopback: multi-endpoint peak selection, 48kHz AUTOCONVERTPCM fallback,
    //    device-invalidation recovery, RAII Stop guard, and error logging.
    assert!(
        wasapi_src.contains("IID_IAUDIO_METER_INFORMATION")
            && wasapi_src.contains("IMMDeviceCollectionVtbl")
            && wasapi_src.contains("AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM")
            && wasapi_src.contains("AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY")
            && wasapi_src.contains("pick_active_render_device(")
            && wasapi_src.contains("initialize_loopback_client(")
            && wasapi_src.contains("AudioClientRunGuard")
            && wasapi_src.contains("is_device_invalidated_hr(")
            && wasapi_src.contains("pcm_i16_stereo_has_signal(")
            && wasapi_src.contains("[singularity-wasapi] loopback capture"),
        "wasapi_loopback.rs must implement multi-endpoint peak selection, 48kHz AUTOCONVERTPCM fallback, invalidation recovery, RAII Stop guard, and error logging"
    );

    // 2. Live CEF PrefService developer_mode (NEVER raw disk Preferences rewrite which breaks
    //    Chromium 144+/150 PrefHashFilter HMACs) + one-time v3.0.48 profile self-heal reload.
    assert!(
        !drm_src.contains("ensure_cef_preferences_extension_compat"),
        "drm_webview.rs must NOT rewrite Default/Preferences on disk for extensions.ui.developer_mode (trips Chromium 150 PrefHashFilter HMACs)"
    );
    let init_fn = slice_between(&cef_src, "pub fn initialize(", "let effective_widevine_drm");
    assert!(
        !init_fn.contains("ensure_cef_preferences_extension_compat"),
        "CefRuntimeGuard::initialize must NOT edit Default/Preferences on disk before cef::initialize"
    );
    let dev_pref_fn = slice_between(
        &cef_src,
        "fn enable_cef_extension_developer_mode_pref()",
        "wrap_browser_process_handler!",
    );
    assert!(
        dev_pref_fn.contains("request_context_get_global_context()")
            && dev_pref_fn.contains("value_create()")
            && dev_pref_fn.contains("val.set_bool(1)")
            && dev_pref_fn.contains("\"extensions.ui.developer_mode\"")
            && dev_pref_fn.contains("ctx.set_preference("),
        "enable_cef_extension_developer_mode_pref must set extensions.ui.developer_mode via CEF RequestContext::set_preference"
    );
    let bp_handler = slice_between(
        &cef_src,
        "struct SingularityBrowserProcessHandler {",
        "fn on_schedule_message_pump_work(",
    );
    assert!(
        bp_handler.contains("enable_cef_extension_developer_mode_pref();"),
        "SingularityBrowserProcessHandler::on_context_initialized must invoke enable_cef_extension_developer_mode_pref()"
    );
    let sync_ext_fn = slice_between(
        &cef_src,
        "pub fn init_and_sync_dynamic_extensions_cef(",
        "fn cdp_extension_target_filter()",
    );
    assert!(
        sync_ext_fn.contains("ext_prefs_healed_v3048.marker")
            && sync_ext_fn.contains("needs_pref_heal")
            && sync_ext_fn.contains("create_new(true)")
            && sync_ext_fn.contains("\"Extensions.loadUnpacked\""),
        "init_and_sync_dynamic_extensions_cef must run one-time symlink-safe v3.0.48 in-place Extensions.loadUnpacked heal"
    );

    // 2b. Renderer-side SingularityRendererLoadHandler wired into SingularityRenderProcessHandler::load_handler:
    //     forces frame.v8_context() (completing on_context_created + NativeExtensionBindingsSystem)
    //     and synchronously executes __sgRepatchExtApi() BEFORE Blink parses popup.html / offscreen.html.
    let renderer_lh = slice_between(
        &cef_src,
        "struct SingularityRendererLoadHandler;",
        "fn enable_cef_extension_developer_mode_pref()",
    );
    assert!(
        renderer_lh.contains("fn on_load_start(")
            && renderer_lh.contains("frame.is_valid() == 0 || frame.is_main() == 0")
            && renderer_lh.contains("if let Some(v8_ctx) = frame.v8_context()")
            && renderer_lh.contains("drop(v8_ctx);")
            && renderer_lh.contains("globalThis.__sgRepatchExtApi()")
            && renderer_lh.contains("chrome-extension://"),
        "SingularityRendererLoadHandler::on_load_start must force v8_context() and synchronously run __sgRepatchExtApi() on chrome-extension:// main frames before HTML parsing"
    );
    let rph_top = slice_between(
        &cef_src,
        "struct SingularityRenderProcessHandler;",
        "fn on_browser_created(",
    );
    assert!(
        rph_top.contains("fn load_handler(&self) -> Option<LoadHandler>")
            && rph_top.contains("Some(SingularityRendererLoadHandler::new())"),
        "SingularityRenderProcessHandler must return SingularityRendererLoadHandler from load_handler()"
    );

    // 3. TAB_CAPTURE_MEDIA_SHIM_JS: direct same-context PCM feed, 48kHz AudioContext clamp,
    //    muted <audio> puller, onended disconnect, suspended-context skip, reverse-wired echo suppression,
    //    onStatusChanged, desktopCapture, audio-only getDisplayMedia, and MutationObserver-safe timing.
    let tab_cap_shim = slice_between(
        &cef_src,
        "const TAB_CAPTURE_MEDIA_SHIM_JS: &str =",
        "const CHROME_WEB_STORE_BRIDGE_JS: &str =",
    );
    assert!(
        tab_cap_shim.contains("STREAM_TO_SESSION")
            && tab_cap_shim.contains("directSinks")
            && tab_cap_shim.contains("ClampedAudioContext")
            && tab_cap_shim.contains("detectedHardwareSampleRate > 48000")
            && tab_cap_shim.contains("pullAudio.muted = true")
            && tab_cap_shim.contains("src.onended = () =>")
            && tab_cap_shim.contains("rerouteNodeIfNeeded")
            && tab_cap_shim.contains("DOWNSTREAM_EDGES")
            && tab_cap_shim.contains("if (targetCtx.state === 'suspended') {")
            && tab_cap_shim.contains("onStatusChanged:")
            && tab_cap_shim.contains("DESKTOP_API_SYM")
            && tab_cap_shim.contains("md.getDisplayMedia = function(constraints)")
            && tab_cap_shim.contains("if (!globalThis.__sgExtPopupShimInstalled)"),
        "TAB_CAPTURE_MEDIA_SHIM_JS must provide direct same-context PCM feed, 48kHz AudioContext clamp, muted puller, reverse-wired echo suppression, suspended-context skip, onStatusChanged, desktopCapture, audio-only getDisplayMedia, and renderer-LoadHandler-safe timing"
    );

    // 4. Popup shim: renderer LoadHandler + MessageChannel + MutationObserver repatch AFTER
    //    NativeExtensionBindingsSystem (no synchronous __sgRepatchExtApi or premature repatch(true)
    //    microtask at end of on_context_created), bare-origin match patterns, 250ms timeout guards,
    //    manifest-validated chrome.permissions with async hydration, nativeTabsQuery closure,
    //    native tabId resolution, tabs_mute, offscreen.createDocument CDP nudge, notifications/action.
    let popup_shim_fn = slice_between(
        &cef_src,
        "fn build_extension_popup_shim_js(",
        "const PASSIVE_PASSWORD_FORM_OBSERVER_JS: &str =",
    );
    assert!(
        popup_shim_fn.contains("const bindMo = new MutationObserver(")
            && popup_shim_fn.contains("new MessageChannel()")
            && popup_shim_fn.contains("queueMicrotask(() => repatch(false))")
            && popup_shim_fn.contains("let nativeTabsQuery = null;")
            && popup_shim_fn.contains("let permsHydrationPromise = null;")
            && popup_shim_fn.contains("applySavedPermissions")
            && popup_shim_fn.contains("readManifestPermissions")
            && popup_shim_fn.contains("originPatternCovers")
            && popup_shim_fn.contains("setTimeout(() => finish(null), 250)")
            && popup_shim_fn.contains("patchObject(ns, 'permissions', permsOverrides")
            && popup_shim_fn.contains("op: 'ext_offscreen_created'")
            && popup_shim_fn.contains("resolveNativeTabIdAsync")
            && popup_shim_fn.contains("op: 'tabs_mute'")
            && popup_shim_fn.contains("patchObject(ns, 'desktopCapture', desktopCapApi")
            && popup_shim_fn.contains("format!(\"{}\\n{}\", popup_shim, TAB_CAPTURE_MEDIA_SHIM_JS)")
            && !popup_shim_fn.contains("queueMicrotask(() => repatch(true))")
            && !popup_shim_fn.contains("globalThis.__sgRepatchExtApi();}}catch"),
        "build_extension_popup_shim_js must patch after NativeExtensionBindingsSystem with MessageChannel + MutationObserver defense-in-depth, 250ms timeout guards, manifest-validated chrome.permissions, offscreen.createDocument CDP nudge, nativeTabsQuery preservation, native tabId resolution, and tabs_mute"
    );

    // 5. Worker shim: records Chromium's real positive sender.tab.id (using top-level sender.tab.url)
    //    into sgToNativeTabId BEFORE aligning sender.tab.id to Singularity's unified tab ID,
    //    preserves nativeTabsQuery across repatches, resolves native tab IDs on sendMessage/connect/scripting,
    //    provides manifest-validated permissions with 250ms timeout guards & offscreen.createDocument nudge,
    //    and both popup + worker Rust bridges handle ext_offscreen_created.
    let worker_shim_fn = slice_between(
        &cef_src,
        "fn build_extension_worker_shim_js(",
        "fn ensure_ext_worker_sync_thread(",
    );
    assert!(
        worker_shim_fn.contains("getSenderTabUrl")
            && worker_shim_fn.contains("recordRealSenderTabId(sender, tabs)")
            && worker_shim_fn.contains("shouldAlignSenderTab(sender, tabs)")
            && worker_shim_fn.contains("sgToNativeTabId.set(")
            && worker_shim_fn.contains("let nativeTabsQuery = null;")
            && worker_shim_fn.contains("let permsHydrationPromise = null;")
            && worker_shim_fn.contains("applySavedPermissions")
            && worker_shim_fn.contains("setTimeout(() => finish(null), 250)")
            && worker_shim_fn.contains("patchObject(ns, 'permissions', permsPatch, true)")
            && worker_shim_fn.contains("op: 'ext_offscreen_created'")
            && worker_shim_fn.contains("op: 'tabs_mute'")
            && worker_shim_fn.contains("resolveNativeTabIdAsync")
            && cef_src.contains("\"ext_offscreen_created\" =>")
            && cef_src.contains("if op == \"ext_offscreen_created\"")
            && cef_src.contains("format!(\"{}\\n{}\", TAB_CAPTURE_MEDIA_SHIM_JS, js_str)"),
        "build_extension_worker_shim_js and both Rust extension bridges must preserve real sender.tab.id, enforce 250ms permissions timeout guards, handle ext_offscreen_created CDP nudge, and run TAB_CAPTURE_MEDIA_SHIM_JS before worker shim on offscreen docs"
    );

    // 6. SingularityPermissionHandler fallback (main-frame guarded) & standalone popup PCM helper outside RefCell
    let perm_handler = slice_between(
        &cef_src,
        "struct SingularityPermissionHandler {",
        "fn drain_cef_thread_local_callbacks(",
    );
    assert!(
        perm_handler.contains("ext_origin_candidate")
            && perm_handler.contains("allow_main_frame_fallback")
            && perm_handler.contains("if self.cfg.is_ui"),
        "SingularityPermissionHandler must retain strict is_ui deny, subframe guard on main-frame fallback, and fallback to frame/main_frame URL for empty requesting_origin on installed extensions"
    );
    let standalone_pcm_fn = slice_between(
        &cef_src,
        "pub fn send_tab_capture_pcm_to_standalone_ext_popups(",
        "pub fn drain_browsers_before_shutdown(",
    );
    assert!(
        standalone_pcm_fn.contains("STANDALONE_POPUP_BROWSERS.with(")
            && standalone_pcm_fn.contains("map.values().cloned().collect()")
            && standalone_pcm_fn.contains("starts_with_ignore_ascii_case(&url, \"chrome-extension://\")"),
        "send_tab_capture_pcm_to_standalone_ext_popups must clone browsers out of RefCell before CEF FFI and restrict delivery to chrome-extension:// frames"
    );

    // 7. windows_loop.rs: wires has_active_tab_capture into CEF pump ceiling, broadcasts PCM to all
    //    windows + standalone popups + bumps next_cef_pump, and handles SetTabAudioMuted.
    assert!(
        loop_src.contains("let has_active_tab_capture = crate::wasapi_loopback::has_active_tab_capture();")
            && loop_src.contains("cef_runtime::send_tab_capture_pcm_to_standalone_ext_popups(&payload);")
            && loop_src.contains("CefCallbackEvent::SetTabAudioMuted { tab_id, muted } =>"),
        "windows_loop.rs must wire has_active_tab_capture into CEF pump ceiling, broadcast PCM to all windows/standalone popups, and handle SetTabAudioMuted"
    );
}

#[test]
fn v3_0_49_proton_trap_proxy_sw_before_script_and_shazam_tabcapture_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs").replace("\r\n", "\n");
    let loop_src = read_crate_file("src/server/windows_loop.rs").replace("\r\n", "\n");

    // 1. TAB_CAPTURE_MEDIA_SHIM_JS: tabCapture.capture starts WASAPI immediately and delivers the
    //    MediaStream asynchronously after ~220ms (beating Shazam 2.7.0's React mount stopRecording
    //    re-render burst echoed through MV3 SW) while guarding early popup close via sess.stopped.
    let tab_cap_shim = slice_between(
        &cef_src,
        "const TAB_CAPTURE_MEDIA_SHIM_JS: &str =",
        "const CHROME_WEB_STORE_BRIDGE_JS: &str =",
    );
    assert!(
        tab_cap_shim.contains("const sess = getSessionForMediaStream(stream);")
            && tab_cap_shim.contains("if (sess && sess.stopped)")
            && tab_cap_shim.contains(", 220);"),
        "TAB_CAPTURE_MEDIA_SHIM_JS tabCapture.capture must warm up WASAPI immediately, deliver asynchronously at 220ms, and guard early close with sess.stopped"
    );

    // 2. Popup shim: trap Proxy own-property guard, isLiveExtNs, cachedManifestPerms,
    //    nativeContainsSafe fallback, and latchedChrome/latchedBrowser in repatch.
    let popup_shim_fn = slice_between(
        &cef_src,
        "fn build_extension_popup_shim_js(",
        "const PASSIVE_PASSWORD_FORM_OBSERVER_JS: &str =",
    );
    assert!(
        popup_shim_fn.contains("if (Object.getOwnPropertyDescriptor(parent, propName)) return false;")
            && popup_shim_fn.contains("const isLiveExtNs = (ns) =>")
            && popup_shim_fn.contains("let cachedManifestPerms = null;")
            && popup_shim_fn.contains("const nativeContainsSafe = (query) =>")
            && popup_shim_fn.contains("if (!base.hasManifest && origContains) return nativeContainsSafe(q);")
            && popup_shim_fn.contains("let latchedChrome = null;")
            && popup_shim_fn.contains("let latchedBrowser = null;"),
        "build_extension_popup_shim_js must guard trap Proxies via getOwnPropertyDescriptor + isLiveExtNs + latched references and preserve manifest cache + nativeContainsSafe fallback"
    );

    // 3. Worker shim: matching trap Proxy own-property guard, isLiveExtNs, cachedManifestPerms,
    //    nativeContainsSafe fallback, and latchedChrome/latchedBrowser in patchAllNs.
    let worker_shim_fn = slice_between(
        &cef_src,
        "fn build_extension_worker_shim_js(",
        "fn ensure_ext_worker_sync_thread(",
    );
    assert!(
        worker_shim_fn.contains("if (Object.getOwnPropertyDescriptor(ns, propName)) return;")
            && worker_shim_fn.contains("const isLiveExtNs = (ns) =>")
            && worker_shim_fn.contains("let cachedManifestPerms = null;")
            && worker_shim_fn.contains("const nativeContainsSafe = (query) =>")
            && worker_shim_fn.contains("if (!base.hasManifest && origContains) return nativeContainsSafe(q);")
            && worker_shim_fn.contains("let latchedChrome = null;")
            && worker_shim_fn.contains("let latchedBrowser = null;"),
        "build_extension_worker_shim_js must guard trap Proxies via getOwnPropertyDescriptor + isLiveExtNs + latched references and preserve manifest cache + nativeContainsSafe fallback"
    );

    // 4. CDP pre-line-1 MV3 Service Worker shimming via Debugger.setInstrumentationBreakpoint
    //    ("beforeScriptExecution") with unconditional Debugger.resume + Debugger.disable and
    //    armed_breakpoints TTL so no Service Worker can ever stall.
    let dispatch_fn = slice_between(&cef_src, "fn dispatch_cdp_frame(", "struct CdpPipeBridge {");
    assert!(
        dispatch_fn.contains("\"Debugger.paused\" =>")
            && dispatch_fn.contains("enqueue_cdp_paused(CdpPausedEvent")
            && dispatch_fn.contains("CDP_AUTO_ATTACH_ACTIVE.load(Ordering::Acquire)"),
        "dispatch_cdp_frame must forward Debugger.paused to enqueue_cdp_paused and avoid nudging Target.getTargets on auto-attached service_worker/background_page creation"
    );
    let sync_thread_fn = slice_between(
        &cef_src,
        "fn ensure_ext_worker_sync_thread(",
        "fn nudge_ext_worker_sync_cef(",
    );
    assert!(
        sync_thread_fn.contains("\"Debugger.enable\"")
            && sync_thread_fn.contains("\"Debugger.setInstrumentationBreakpoint\"")
            && sync_thread_fn.contains("\"beforeScriptExecution\"")
            && sync_thread_fn.contains("\"Debugger.removeBreakpoint\"")
            && sync_thread_fn.contains("\"Debugger.resume\"")
            && sync_thread_fn.contains("\"Debugger.disable\"")
            && sync_thread_fn.contains("armed_breakpoints.retain(|sid, (bp_id, t)|")
            && sync_thread_fn.contains("for (sid, bp_id_opt) in expired_breakpoints")
            && sync_thread_fn.contains("if armed_breakpoints.contains_key(&sid) {")
            && sync_thread_fn.contains("else if is_auto_attached && auto_attach_active")
            && sync_thread_fn.contains("interrupted_by_urgent = true;"),
        "ensure_ext_worker_sync_thread must arm beforeScriptExecution on waiting extension workers, remove breakpoint + shim + unconditionally resume/disable on Debugger.paused, tear down expired armed_breakpoints, never manually attach auto-attached SWs, and yield to urgent debugger events"
    );

    // 5. Permanent real Windows CEF 150 Proton Pass + Shazam extension smoke verification wired
    //    into --smoke-test-cef.
    assert!(
        cef_src.contains("pub fn run_cef_extension_smoke_checks(")
            && loop_src.contains("cef_runtime::run_cef_extension_smoke_checks(")
            && loop_src.contains("fail_reasons.extend(ext_fails);"),
        "cef_runtime::run_cef_extension_smoke_checks must exist and be wired into windows_loop.rs --smoke-test-cef failure gating"
    );
}

#[test]
fn v3_0_50_lag_freeze_black_context_menu_and_cloudflare_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs").replace("\r\n", "\n");
    let loop_src = read_crate_file("src/server/windows_loop.rs").replace("\r\n", "\n");
    let state_src = read_crate_file("src/server/windows_state.rs").replace("\r\n", "\n");
    let wasapi_src = read_crate_file("src/wasapi_loopback.rs").replace("\r\n", "\n");
    let adblock_src = read_crate_file("src/adblock_cache.rs").replace("\r\n", "\n");
    let common_src = read_crate_file("src/common.rs").replace("\r\n", "\n");
    let app_js = read_crate_file("assets/ui/app.js").replace("\r\n", "\n");

    // 1. Lag fix: 700-byte state-update fast path for already-installed extension targets,
    //    no Target.targetInfoChanged storm nudge, instant fire-and-forget non-ext SW resume,
    //    2s TTL + deduplication on resolveNativeTabIdAsync, and zero cb.url() FFI in PCM broadcast.
    let dispatch_fn = slice_between(&cef_src, "fn dispatch_cdp_frame(", "struct CdpPipeBridge {");
    assert!(
        !dispatch_fn.contains("\"Target.targetInfoChanged\"")
            && dispatch_fn.contains("\"Target.targetCreated\" =>")
            && dispatch_fn.contains("cdp_send_fire_and_forget(")
            && dispatch_fn.contains("nudge_ext_worker_sync_for_offscreen_cef();"),
        "dispatch_cdp_frame must fast-resume/detach non-extension SWs via cdp_send_fire_and_forget and never trigger CDP storms on Target.targetInfoChanged"
    );
    let sync_thread_fn = slice_between(
        &cef_src,
        "fn ensure_ext_worker_sync_thread(",
        "fn nudge_ext_worker_sync_cef(",
    );
    assert!(
        cef_src.contains("fn build_extension_worker_tab_state_update_js(")
            && sync_thread_fn.contains("let state_js = build_extension_worker_tab_state_update_js(")
            && sync_thread_fn.contains("if installed_sessions.contains(&sid) {")
            && sync_thread_fn.contains("let mut full_js: Option<String> = None;"),
        "ensure_ext_worker_sync_thread must send lightweight state_js to installed sessions and lazily build full shims only for uninstalled targets"
    );
    assert!(
        cef_src.matches("let nativeTabRefreshPromise = null;").count() >= 2
            && cef_src.matches("const sgTabUrlAtCache = new Map();").count() >= 2,
        "Both popup and worker shims must cache sgToNativeTabId with TTL and deduplicate concurrent chrome.tabs.query calls"
    );
    assert!(
        wasapi_src.contains("if let Err(e) = std::thread::Builder::new()")
            && wasapi_src.contains("if map.get(&session_id).is_some_and(|entry| entry.started_seq == seq)"),
        "wasapi_loopback must remove ACTIVE_CAPTURES entry if spawning the capture thread fails"
    );
    let pcm_arm = slice_between(
        &loop_src,
        "CefCallbackEvent::ExtensionTabCapturePcm {",
        "CefCallbackEvent::SetTabAudioMuted {",
    );
    assert!(
        pcm_arm.contains("st.tab_last_urls.get(tid)")
            && !pcm_arm.contains("cb.url()")
            && pcm_arm.contains("Duration::from_millis(12)"),
        "ExtensionTabCapturePcm must use cached tab_last_urls instead of cb.url() FFI across all tabs and avoid 250Hz 4ms pump clamping"
    );

    // 2. Anti-freeze ("Not Responding") fixes: 8ms time-budgeted pump_cef_message_loop,
    //    IN_CEF_PUMP re-entrancy guard + PeekMessageW(PM_NOREMOVE) heartbeat in cdp_call_session,
    //    unconditional v3.0.48 heal marker write, defensive auto-attach exclude catch-all, and
    //    off-main-thread UnloadTab scroll snapshot.
    let pump_fn = slice_between(
        &cef_src,
        "pub fn pump_cef_message_loop() {",
        "pub fn set_cef_nestable_tasks_allowed(",
    );
    assert!(
        pump_fn.contains("for i in 0..4")
            && pump_fn.contains("Duration::from_millis(8)"),
        "pump_cef_message_loop must enforce a 4-iteration / 8ms time budget so Chromium cannot starve Win32 input/paint"
    );
    let cdp_session_fn = slice_between(&cef_src, "fn cdp_call_session(", "struct FrozenTabEntry {");
    assert!(
        cdp_session_fn.contains("if pump_ui && IN_CEF_PUMP.with(|f| f.get())")
            && cdp_session_fn.contains("win32_ui_heartbeat_peek();")
            && cef_src.contains("fn win32_ui_heartbeat_peek()")
            && cef_src.contains("PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, 0)"),
        "cdp_call_session must refuse re-entrant pump_ui deadlocks and call PeekMessageW(PM_NOREMOVE) to prevent Windows ghost-window hangs"
    );
    let auto_filter = slice_between(
        &cef_src,
        "fn cdp_auto_attach_worker_filter()",
        "struct CdpAttachedEvent {",
    );
    assert!(
        auto_filter.contains("\"exclude\": true"),
        "cdp_auto_attach_worker_filter must include defensive exclude:true catch-all"
    );
    assert!(
        loop_src.contains(".name(\"sg-tab-scroll-snap\".into())")
            && loop_src.contains("last_history_disk_flush.elapsed() >= Duration::from_secs(30)"),
        "windows_loop.rs must offload UnloadTab scroll snapshot I/O and relax main-thread history disk flush interval to 30s"
    );

    // 3. Solid-black right-click context menu fixes:
    //    - reveal_floating_popover_now never wipes pending_open when !fp.ready, never calls
    //      tao fp.window.set_visible(true) (which strips WS_CLIPCHILDREN), and explicitly
    //      bounds + shows fp.browser before uncloaking.
    //    - MainEventsCleared never prematurely uncloaks an unready popover at 1200ms.
    //    - notifyPopoverPainted has a 90ms setTimeout DWM-cloak fallback.
    let reveal_fn = slice_between(
        &state_src,
        "pub(super) fn reveal_floating_popover_now(&mut self) {",
        "pub(super) fn close_floating_popover(&mut self) {",
    );
    assert!(
        reveal_fn.contains("if fp.ready {\n                fp.pending_open = None;\n            }")
            && !reveal_fn.contains("fp.window.set_visible(true);")
            && reveal_fn.contains("show_floating_popover_noactivate(hwnd);")
            && reveal_fn.contains("enforce_floating_popover_style_win32(hwnd);")
            && reveal_fn.contains("let _ = fp.browser.set_visible(true);")
            && reveal_fn.contains("set_win32_window_cloaked(hwnd, false);"),
        "reveal_floating_popover_now must preserve pending_open while !fp.ready, avoid tao set_visible(true), enforce styles + show child CEF HWND, then uncloak"
    );
    assert!(
        loop_src.contains("(fp.ready || fp.opened_at.elapsed() >= Duration::from_secs(5))")
            && loop_src.contains("let timeout_ms = if fp.ready { 700 } else { 3500 };"),
        "windows_loop.rs must not prematurely uncloak an unready floating popover before PageFinished"
    );
    let notify_fn = slice_between(
        &app_js,
        "function notifyPopoverPainted(revealSeq, renderSeq) {",
        "async function renderPopoverContent(root, kind, payload) {",
    );
    assert!(
        notify_fn.contains("fallbackTimer = setTimeout(notify, 90);")
            && notify_fn.contains("clearTimeout(fallbackTimer)"),
        "notifyPopoverPainted must include a 90ms setTimeout fallback with clearTimeout cleanup"
    );

    // 4. Cloudflare Turnstile fixes:
    //    - Sec-GPC restricted strictly to top-level MAIN_FRAME (zero subresource OOR-CORS preflight breakage)
    //    - on_resource_response + ClientConfig::cf_challenge_active skips shields_guard.js FP overrides
    //    - resource_request_handler returns None for safe blob:/data: requests
    //    - on_context_created skips init_script & passive observers on anti-bot challenge frames
    //    - adblock_cache.rs reports WebGL GLSL ES 3.00 for WebGL2, skips non-2D canvases, and checks _cf_chl_opt
    let res_req_handler = slice_between(
        &cef_src,
        "struct SingularityResourceRequestHandler {",
        "fn resolve_frame_origin(",
    );
    assert!(
        res_req_handler.matches("\"Sec-GPC\"").count() == 1
            && res_req_handler.contains("fn on_resource_response(")
            && res_req_handler.contains("is_waf_challenge_response_extended(")
            && cef_src.contains("crate::common::is_cloudflare_challenge_response(")
            && res_req_handler.contains("cf_challenge_active"),
        "SingularityResourceRequestHandler must inject Sec-GPC only on MAIN_FRAME and detect Cloudflare/WAF Managed Challenge responses via on_resource_response"
    );
    let rrh_factory = slice_between(
        &cef_src,
        "fn resource_request_handler(",
        "fn on_certificate_error(",
    );
    assert!(
        rrh_factory.contains("starts_with_ignore_ascii_case(&url, \"blob:\")")
            && rrh_factory.contains("return None;"),
        "SingularityRequestHandler::resource_request_handler must bypass CefProxyingURLLoaderFactory for safe blob:/data: requests"
    );
    assert!(
        cef_src.contains("|| self.cfg.cf_challenge_active.load(Ordering::Acquire);")
            && cef_src.contains("let is_antibot_frame = frame_url.contains(\"/cdn-cgi/challenge-platform\")")
            && common_src.contains("pub(crate) fn is_cloudflare_challenge_response(")
            && adblock_src.contains("isWebGL2 ? \"WebGL GLSL ES 3.00\" : \"WebGL GLSL ES 1.0\"")
            && adblock_src.contains("window._cf_chl_opt || window.__CF$cv$params")
            && adblock_src.contains("if (!canvas.getContext || !canvas.getContext(\"2d\")) return null;"),
        "Cloudflare Managed Challenges must be exempted from shields_guard.js & anti-bot frame tampering, and WebGL2 GLSL version / canvas clone must be spec-compliant"
    );
}

#[test]
fn v3_0_51_black_viewport_cdp_session_pump_and_perf_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs").replace("\r\n", "\n");
    let loop_src = read_crate_file("src/server/windows_loop.rs").replace("\r\n", "\n");
    let state_src = read_crate_file("src/server/windows_state.rs").replace("\r\n", "\n");
    let adblock_src = read_crate_file("src/adblock_cache.rs").replace("\r\n", "\n");
    let wasapi_src = read_crate_file("src/wasapi_loopback.rs").replace("\r\n", "\n");
    let app_js = read_crate_file("assets/ui/app.js").replace("\r\n", "\n");

    // 1. CDP page-session preservation & race-free website SW resume/detach (fixes frozen black tabs):
    //    - dispatch_cdp_frame restricts Target.attachedToTarget strictly to service_worker/background_page
    //    - defers website SW Target.detachFromTarget until Runtime.runIfWaitingForDebugger replies
    //    - never detaches empty/about: URLs or manual page sessions
    //    - enlarged 256 KiB CDP pipes and 256-slot writer queue
    let dispatch_fn = slice_between(&cef_src, "fn dispatch_cdp_frame(", "struct CdpPipeBridge {");
    assert!(
        dispatch_fn.contains("let is_auto_worker =\n                            target_type == \"service_worker\" || target_type == \"background_page\";")
            && dispatch_fn.contains("if !is_auto_worker {\n                            return;\n                        }")
            && dispatch_fn.contains("auto_detach.lock()")
            && dispatch_fn.contains("cdp_send_fire_and_forget_with_id(")
            && dispatch_fn.contains("let is_definite_web = !target_url.is_empty()")
            && dispatch_fn.contains("!starts_with_ignore_ascii_case(&target_url, \"about:\")"),
        "dispatch_cdp_frame must never detach manual page sessions or empty-URL extension SWs, and must defer website SW detach until runIfWaitingForDebugger replies"
    );
    assert!(
        cef_src.contains("const CDP_WRITE_QUEUE_CAPACITY: usize = 256;")
            && cef_src.matches("262_144,").count() >= 2,
        "CDP pipes and write queue must be enlarged to 256 KiB / 256 slots"
    );
    let ext_filter_fn = slice_between(
        &cef_src,
        "fn cdp_extension_target_filter()",
        "static CDP_AUTO_ATTACH_ACTIVE:",
    );
    assert!(
        ext_filter_fn.contains("\"exclude\": true"),
        "cdp_extension_target_filter must append exclude:true catch-all"
    );
    let sync_thread_fn = slice_between(
        &cef_src,
        "fn ensure_ext_worker_sync_thread(",
        "fn nudge_ext_worker_sync_cef(",
    );
    assert!(
        sync_thread_fn.contains("auto_attach_first_seen")
            && sync_thread_fn.contains("Duration::from_secs(3)")
            && sync_thread_fn.contains("} else if ev.waiting_for_debugger"),
        "ensure_ext_worker_sync_thread must guard fallback detach against manual page sessions and recover orphaned auto-attached SWs after 3s"
    );

    // 2. CEF external message pump fixes:
    //    - mark_cef_pump_work_pending drains synchronous zero-delay wakeups in-place
    //    - take_cef_pump_needs_reschedule re-enqueues WinEvent::CefPump(0) whenever 8ms budget truncates work
    //    - on_schedule_message_pump_work never overwrites pump_deadline_cb with 0
    //    - foreground IDLE_CEF_PUMP_MS lowered from 600ms to 50ms
    assert!(
        cef_src.contains("pub fn mark_cef_pump_work_pending() -> bool")
            && cef_src.contains("pub fn take_cef_pump_needs_reschedule() -> bool")
            && cef_src.contains("PUMP_NEEDS_RESCHEDULE.with(|f| f.set(true));")
            && loop_src.contains("if cef_runtime::mark_cef_pump_work_pending() {")
            && !loop_src.contains("pump_deadline_cb.store(0, Ordering::Release);")
            && loop_src.matches("cef_runtime::take_cef_pump_needs_reschedule()").count() == 3
            && loop_src.contains("const IDLE_CEF_PUMP_MS: u64 = 250;")
            && loop_src.contains("const POWER_SAVER_IDLE_CEF_PUMP_MS: u64 = 400;"),
        "CEF external message pump must drain synchronous zero-delay work in-place, never drop delayed timers or truncated PUMP_AGAIN work, and keep foreground idle ceiling at 50ms"
    );

    // 3. Performance & freeze elimination:
    //    - K32EmptyWorkingSet debounced trim strictly gated on ALL_WINDOWS_MINIMIZED_FOR_TRIM
    //    - unfreeze_tab_via_cdp retries 3 times & freeze_tab_via_cdp stores target_id right after attach
    //    - adblock_cache::evaluate_request accepts m.shell_key == 0
    //    - wasapi_loopback::has_active_tab_capture is lock-free via ACTIVE_CAPTURE_COUNT
    //    - CookieHygieneFinalize::drop offloads shared_shell.lock() + disk sync off Chromium IO thread
    //    - PageFinished/TitleChanged use async schedule_save_history_store / schedule_save_bookmarks_store
    //    - CWS install/uninstall/set_enabled CDP calls run off UI thread with pump_ui = false
    assert!(
        cef_src.contains("static ALL_WINDOWS_MINIMIZED_FOR_TRIM: AtomicBool")
            && cef_src.contains("pub fn set_all_windows_minimized_for_trim(minimized: bool)")
            && cef_src.contains("if !ALL_WINDOWS_MINIMIZED_FOR_TRIM.load(Ordering::Acquire) {")
            && cef_src.contains("for attempt in 0..3u8 {")
            && cef_src.contains(".name(\"sg-cookie-hygiene-save\".into())")
            && adblock_src.contains("if m.generation == gen && (m.shell_key == shell_key || m.shell_key == 0) {")
            && wasapi_src.contains("static ACTIVE_CAPTURE_COUNT: AtomicUsize = AtomicUsize::new(0);")
            && wasapi_src.contains("ACTIVE_CAPTURE_COUNT.load(Ordering::Acquire) > 0")
            && loop_src.contains("cef_runtime::set_all_windows_minimized_for_trim(all_min);")
            && loop_src.contains("shell.schedule_save_history_store();")
            && loop_src.contains("shell.schedule_save_bookmarks_store();")
            && loop_src.contains("CefCallbackEvent::ChromeWebStoreOpFinished {")
            && loop_src.contains("st.last_adblock_sync_at")
            && loop_src.contains("st.last_status_message != value")
            && loop_src.contains("st.last_loading_progress_emitted"),
        "Performance and anti-freeze hardening must gate active working-set trims, retry unfreeze, fix adblock shell_key==0 clone, use lock-free WASAPI check, offload CookieHygiene/CWS/history saves, and coalesce UI IPC floods"
    );

    // 4. Win32 maximized storm cap, extension popup black-box fix, and UI overlay/progress cleanup
    let reconcile_fn = slice_between(
        &state_src,
        "pub(super) fn reconcile_maximized_work_area_win32(",
        "pub(super) fn set_floating_popover_bounds_win32(",
    );
    assert!(
        reconcile_fn.contains("if prev_attempts >= 2 {")
            && reconcile_fn.contains("let after_client = get_win32_client_screen_rect(hwnd);"),
        "reconcile_maximized_work_area_win32 must enforce retry cap and post-SetWindowPos convergence check"
    );
    let reveal_ext_fn = slice_between(
        &state_src,
        "pub(super) fn reveal_ext_popup_now(&mut self) {",
        "pub(super) fn hide_floating_popover(&mut self) {",
    );
    assert!(
        !reveal_ext_fn.contains("p.window.set_visible(true);")
            && reveal_ext_fn.contains("show_floating_popover_noactivate(pop_hwnd);")
            && reveal_ext_fn.contains("let _ = p.browser.set_visible(true);"),
        "reveal_ext_popup_now must not call tao p.window.set_visible(true) and must reveal via Win32 + child browser visibility"
    );
    assert!(
        app_js.contains("window.__sgCloseOmniboxDropdowns = (silent) => {")
            && app_js.contains("if (window.__sgCloseOmniboxDropdowns(true)) closedAny = true;")
            && app_js.contains("[\"v3-internal-frame-modal\", \"clear-data-modal\"].forEach(")
            && app_js.contains("if (msg.is_loading === false && window.__sgMotion && typeof window.__sgMotion.setLoadProgress === \"function\")"),
        "app.js must cancel pending omnibox timers, close stale modals on tab switch, and reset #v3-load-progress when loading stops"
    );
}

#[test]
fn v3_0_52_offscreen_tabcapture_and_extension_permissions_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs").replace("\r\n", "\n");
    let wasapi_src = read_crate_file("src/wasapi_loopback.rs").replace("\r\n", "\n");

    for needle in [
        "Page.enable",
        "Page.addScriptToEvaluateOnNewDocument",
        "is_ext_bg_page",
        "is_ambiguous_bg",
        "is_extension_script_or_worklet_url",
        "nudge_ext_worker_sync_for_offscreen_immediate_cef",
        "extractFromTrackSpec",
        "MediaDevices.prototype",
        "ms.clone",
        "track.clone",
        "originsSetCovers",
        "normalizeOriginPattern",
        "stripHostPort",
        "manifest.content_scripts",
        "emitDiff",
        "executeScript",
        "LOADED_EXTENSION_RUNTIME_IDS",
        "read_cef_extension_prefs_map",
        "extension_prefs_need_permission_heal",
        "smoke_offscreen_tabcap_ext",
        "__sg_ext_perms_sync_v1",
        "BroadcastChannel",
        "__sg_ext_offscreen_ready_v1",
        "offscreen_watch_until",
    ] {
        assert!(
            cef_src.contains(needle),
            "cef_runtime.rs missing required v3.0.52 extension/offscreen invariant: {}",
            needle
        );
    }

    assert!(
        wasapi_src.contains("MAX_CAPTURE_DURATION_SECS: u64 = 14_400")
            && !wasapi_src.contains("MAX_CAPTURE_DURATION_SECS: u64 = 90;"),
        "wasapi_loopback.rs must raise MAX_CAPTURE_DURATION_SECS to 14_400 (4 hours)"
    );
}

#[test]
fn test_v3054_popups_white_screen_shutdown_perf_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs").replace("\r\n", "\n");
    let state_src = read_crate_file("src/server/windows_state.rs").replace("\r\n", "\n");
    let loop_src = read_crate_file("src/server/windows_loop.rs").replace("\r\n", "\n");
    let win32_src = read_crate_file("src/server/win32_native.rs").replace("\r\n", "\n");

    // 1. hide_floating_popover & floating-popover PageFinished never call fp.window.set_visible(false)
    let hide_fp_fn = slice_between(
        &state_src,
        "pub(super) fn hide_floating_popover(&mut self) {",
        "pub(super) fn reveal_floating_popover_now(&mut self) {",
    );
    assert!(
        !hide_fp_fn.contains("fp.window.set_visible(false)")
            && hide_fp_fn.contains("hide_floating_popover_win32(hwnd);"),
        "hide_floating_popover must hide via native Win32 without calling tao fp.window.set_visible(false)"
    );
    let page_finished_arm = slice_between(
        &loop_src,
        "CefCallbackEvent::PageFinished {\n                        tab_id,\n                        url,\n                        http_status,\n                    } => {",
        "if tab_id == 0 {",
    );
    let fp_page_finished = slice_between(
        page_finished_arm,
        "if tab_id == FLOATING_POPOVER_TAB_ID {",
        "return;\n                        }",
    );
    assert!(
        !fp_page_finished.contains("fp.window.set_visible(false)"),
        "FLOATING_POPOVER_TAB_ID PageFinished must never call tao fp.window.set_visible(false)"
    );

    // 2. reveal_floating_popover_now & reveal_ext_popup_now enforce styles BEFORE uncloaking
    //    AND call set_bounds + force_post_uncloak_present() AFTER uncloaking.
    let rev_fp_fn = slice_between(
        &state_src,
        "pub(super) fn reveal_floating_popover_now(&mut self) {",
        "pub(super) fn close_floating_popover(&mut self) {",
    );
    let fp_enforce = rev_fp_fn
        .find("enforce_floating_popover_style_win32(hwnd);")
        .expect("enforce in reveal_floating_popover_now");
    let fp_uncloak = rev_fp_fn
        .find("set_win32_window_cloaked(hwnd, false);")
        .expect("uncloak in reveal_floating_popover_now");
    let fp_after = &rev_fp_fn[fp_uncloak..];
    assert!(
        fp_enforce < fp_uncloak
            && fp_after.contains("fp.browser.set_bounds(0, 0, tw, th)")
            && fp_after.contains("fp.browser.force_post_uncloak_present()"),
        "reveal_floating_popover_now must enforce styles before uncloaking and call set_bounds + force_post_uncloak_present() after uncloaking"
    );

    let rev_ext_fn = slice_between(
        &state_src,
        "pub(super) fn reveal_ext_popup_now(&mut self) {",
        "pub(super) fn hide_floating_popover(&mut self) {",
    );
    let ext_enforce = rev_ext_fn
        .find("enforce_floating_popover_style_win32(pop_hwnd);")
        .expect("enforce in reveal_ext_popup_now");
    let ext_uncloak = rev_ext_fn
        .find("set_win32_window_cloaked(pop_hwnd, false);")
        .expect("uncloak in reveal_ext_popup_now");
    let ext_after = &rev_ext_fn[ext_uncloak..];
    assert!(
        ext_enforce < ext_uncloak
            && ext_after.contains("p.browser.set_bounds(0, 0, ew, eh)")
            && ext_after.contains("p.browser.force_post_uncloak_present()"),
        "reveal_ext_popup_now must enforce styles before uncloaking and call set_bounds + force_post_uncloak_present() after uncloaking"
    );

    // 3. OpenFloatingPopover checks has_live_main_frame() and shows parent before child set_visible(true)
    let open_fp_arm = slice_between(
        &loop_src,
        "UiIpcCmd::OpenFloatingPopover {",
        "UiIpcCmd::CloseFloatingPopover =>",
    );
    let show_parent_pos = open_fp_arm
        .find("show_floating_popover_noactivate(hwnd);")
        .expect("show parent in OpenFloatingPopover");
    let show_child_pos = open_fp_arm
        .find("let _ = fp.browser.set_visible(true);")
        .expect("show child in OpenFloatingPopover");
    assert!(
        open_fp_arm.contains("fp.browser.has_live_main_frame()")
            && show_parent_pos < show_child_pos,
        "OpenFloatingPopover must check has_live_main_frame() and show parent HWND via show_floating_popover_noactivate before child set_visible(true)"
    );

    // 4. PageFinished gates fp.ready = true on (200..400).contains(&http_status)
    assert!(
        fp_page_finished.contains("let is_ok = (200..400).contains(&http_status);")
            && fp_page_finished.contains("if is_ok {\n                                        fp.ready = true;")
            && fp_page_finished.contains("fp.ready = false;"),
        "FLOATING_POPOVER_TAB_ID PageFinished must gate fp.ready = true on (200..400).contains(&http_status)"
    );

    // 5. WindowEvent::Focused(true) guards cloaked / pending-uncloak floating_popover
    let focused_arm = slice_between(
        &loop_src,
        "event: WindowEvent::Focused(true),",
        "if st.web_visible",
    );
    assert!(
        focused_arm.contains("if let Some(ref fp) = st.floating_popover {")
            && focused_arm.contains("if fp.visible && fp.pending_uncloak_deadline.is_some() {\n                            return;\n                        }"),
        "WindowEvent::Focused(true) must ignore focus churn while floating_popover is still cloaked/pending uncloak"
    );

    // 6. SingularityLifeSpanHandler::do_close returns 1 + DestroyChildHwnd for embedded browsers
    //    including is_ext_popup (returns 0 ONLY for is_standalone_popup).
    let do_close_fn = slice_between(
        &cef_src,
        "fn do_close(&self, browser: Option<&mut Browser>) -> ::std::os::raw::c_int {",
        "fn extract_url_scheme_lower(",
    );
    assert!(
        do_close_fn.contains("if self.cfg.is_standalone_popup {\n                return 0;")
            && !do_close_fn.contains("is_ext_popup")
            && do_close_fn.contains("CefCallbackEvent::DestroyChildHwnd { hwnd }")
            && do_close_fn.trim_end().contains("\n            1\n"),
        "SingularityLifeSpanHandler::do_close must return 0 only for is_standalone_popup and return 1 + DestroyChildHwnd for embedded browsers including is_ext_popup"
    );

    // 7. Multi-window (window_key, tab_id) freeze/unfreeze keying + TabUnfreezeResult reload fallback
    let freeze_fn = slice_between(
        &cef_src,
        "pub fn freeze_tab_via_cdp(",
        "pub fn unfreeze_tab_via_cdp(",
    );
    let unfreeze_fn = slice_between(
        &cef_src,
        "pub fn unfreeze_tab_via_cdp(",
        "pub fn forget_frozen_tab_target(",
    );
    let unfreeze_res_arm = slice_between(
        &loop_src,
        "WinEvent::TabUnfreezeResult { wid, tab_id, ok } => {",
        "WinEvent::RecoverGoogleCookieMismatch {",
    );
    assert!(
        freeze_fn.contains("let key = (window_key, tab_id);")
            && unfreeze_fn.contains("let key = (window_key, tab_id);")
            && unfreeze_res_arm.contains("let is_active_visible = tab_id == st.active_tab_id")
            && unfreeze_res_arm.contains("&& st.web_visible")
            && unfreeze_res_arm.contains("&& !st.overlay_open;")
            && unfreeze_res_arm.contains("st.layout_cache.tab_visible.remove(&tab_id);")
            && unfreeze_res_arm.contains("st.sync_layout();")
            && unfreeze_res_arm.contains("let _ = b.set_web_lifecycle_state_direct(true);")
            && unfreeze_res_arm.contains("b.reload_ignore_cache();")
            && unfreeze_res_arm.contains("spawn_content_tab("),
        "freeze/unfreeze must key by (window_key, tab_id) and TabUnfreezeResult must enforce active+visible+!overlay guard, invalidate tab_visible, call sync_layout(), resume lifecycle, and fall back to reload_ignore_cache/spawn_content_tab on failure"
    );

    // 8. Alloy LoadError & RenderProcessTerminated dark OLED recovery pages
    let load_err_arm = slice_between(
        &loop_src,
        "CefCallbackEvent::LoadError {",
        "CefCallbackEvent::RenderProcessTerminated {",
    );
    let render_term_arm = slice_between(
        &loop_src,
        "CefCallbackEvent::RenderProcessTerminated {",
        "CefCallbackEvent::ExtPopupPageFinished {",
    );
    assert!(
        load_err_arm.contains("build_dark_oled_error_data_url(")
            && load_err_arm.contains("Page Failed to Load")
            && render_term_arm.contains("build_dark_oled_error_data_url(")
            && render_term_arm.contains("Tab Crashed"),
        "LoadError and RenderProcessTerminated must render dark OLED recovery pages via build_dark_oled_error_data_url"
    );

    // 9. CefRuntimeGuard::drop calls teardown_cdp_pipe_bridge() before cef::shutdown()
    let drop_fn = slice_between(
        &cef_src,
        "impl Drop for CefRuntimeGuard {",
        "thread_local! {",
    );
    let td_pos = drop_fn
        .find("teardown_cdp_pipe_bridge();")
        .expect("teardown_cdp_pipe_bridge in CefRuntimeGuard::drop");
    let sd_pos = drop_fn
        .find("shutdown();")
        .expect("shutdown in CefRuntimeGuard::drop");
    assert!(
        td_pos < sd_pos,
        "CefRuntimeGuard::drop must call teardown_cdp_pipe_bridge() strictly before cef::shutdown()"
    );

    // 10. flags.toml neutralizes BackForwardCache in CEF Alloy
    assert!(
        cef_src.contains("let flags_toml = roaming_dir.join(\"flags.toml\");")
            && cef_src.contains("Ignoring flags.toml override enabling BackForwardCache in CEF Alloy.")
            && cef_src.contains("key.eq_ignore_ascii_case(\"back-forward-cache\")"),
        "CEF Alloy must ignore flags.toml overrides enabling BackForwardCache"
    );

    // 11. set_win32_process_eco_qos descendant sweep runs on background worker sg-eco-qos
    let eco_fn = slice_between(
        &win32_src,
        "pub(super) fn set_win32_process_eco_qos(enabled: bool) -> bool",
        "pub(super) fn apply_win32_black_class_brush(",
    );
    let worker_pos = eco_fn
        .find(".name(\"sg-eco-qos\".into())")
        .expect("sg-eco-qos worker in set_win32_process_eco_qos");
    let snap_pos = eco_fn
        .find("CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS")
        .expect("CreateToolhelp32Snapshot call in set_win32_process_eco_qos");
    assert!(
        worker_pos < snap_pos,
        "set_win32_process_eco_qos must offload CreateToolhelp32Snapshot descendant sweep onto sg-eco-qos background worker"
    );
}

#[test]
fn test_v3056_rapid_tab_switch_white_screen_and_perf_invariants() {
    let cef_src = read_crate_file("src/cef_runtime.rs").replace("\r\n", "\n");
    let state_src = read_crate_file("src/server/windows_state.rs").replace("\r\n", "\n");
    let loop_src = read_crate_file("src/server/windows_loop.rs").replace("\r\n", "\n");
    let win32_src = read_crate_file("src/server/win32_native.rs").replace("\r\n", "\n");

    // 1. CefBrowserHandle::set_web_lifecycle_state_direct exists and is called in
    //    ActivateTab, SetViewMode, SetOverlay, and reload_active_tab_checked (WebReload/HardReload).
    let lifecycle_fn = slice_between(
        &cef_src,
        "pub fn set_web_lifecycle_state_direct(&self, active: bool) -> bool {",
        "pub fn view_source(&self) {",
    );
    assert!(
        lifecycle_fn.contains("Page.setWebLifecycleState")
            && lifecycle_fn.contains("self.send_dev_tools_message("),
        "CefBrowserHandle::set_web_lifecycle_state_direct must send Page.setWebLifecycleState via send_dev_tools_message"
    );
    let reload_fn = slice_between(
        &loop_src,
        "fn reload_active_tab_checked(",
        "let event_loop = EventLoopBuilder::<WinEvent>::with_user_event().build();",
    );
    let activate_arm = slice_between(
        &loop_src,
        "UiIpcCmd::ActivateTab {",
        "UiIpcCmd::FocusActiveWeb {",
    );
    let view_mode_arm = slice_between(
        &loop_src,
        "UiIpcCmd::SetViewMode {",
        "UiIpcCmd::SetOverlay { open } => {",
    );
    let overlay_arm = slice_between(
        &loop_src,
        "UiIpcCmd::SetOverlay { open } => {",
        "UiIpcCmd::SetPrivateMode { enabled } => {",
    );
    let web_reload_arm = slice_between(
        &loop_src,
        "UiIpcCmd::WebReload => {",
        "UiIpcCmd::SyncTokens => {",
    );
    let hard_reload_arm = slice_between(
        &loop_src,
        "UiIpcCmd::HardReload => {",
        "UiIpcCmd::StopLoad => {",
    );
    assert!(
        reload_fn.contains("set_web_lifecycle_state_direct(true)")
            && activate_arm.contains("set_web_lifecycle_state_direct(true)")
            && view_mode_arm.contains("set_web_lifecycle_state_direct(true)")
            && overlay_arm.contains("set_web_lifecycle_state_direct(true)")
            && web_reload_arm.contains("reload_active_tab_checked(")
            && hard_reload_arm.contains("reload_active_tab_checked("),
        "set_web_lifecycle_state_direct(true) must be wired into ActivateTab, SetViewMode, SetOverlay, and reload_active_tab_checked (used by WebReload/HardReload)"
    );

    // 2. run_freeze_tab_job re-checks IsWindowVisible before freezing; unfreeze_tab_via_cdp
    //    does not eagerly drop target_id and passes reject_ambiguous_duplicates = true.
    let freeze_job_fn = slice_between(
        &cef_src,
        "fn run_freeze_tab_job(job: FreezeTabJob, queued_depth: usize) {",
        "pub fn freeze_tab_via_cdp(",
    );
    let unfreeze_fn = slice_between(
        &cef_src,
        "pub fn unfreeze_tab_via_cdp(",
        "pub fn forget_frozen_tab_target(",
    );
    assert!(
        freeze_job_fn.matches("IsWindowVisible(").count() >= 4
            && freeze_job_fn.contains("let tab_is_hidden = tab_hwnd == 0")
            && freeze_job_fn.contains("let still_hidden = tab_hwnd == 0"),
        "run_freeze_tab_job must re-check IsWindowVisible both before and after Page.setWebLifecycleState(frozen)"
    );
    assert!(
        !unfreeze_fn.contains("entry.target_id.take()")
            && unfreeze_fn.contains("entry.target_id.clone()")
            && unfreeze_fn.contains("cdp_find_exact_tab_target_id(&expected_url, ui_port, &empty, &[], true)"),
        "unfreeze_tab_via_cdp must retain target_id until active is confirmed and pass reject_ambiguous_duplicates = true"
    );

    // 3. FreezeTab rejects tab_id == st.active_tab_id unconditionally, emits frozen_tab_rejected,
    //    and inserts frozen_tabs only when freeze_tab_via_cdp returns true.
    let freeze_arm = slice_between(
        &loop_src,
        "UiIpcCmd::FreezeTab { tab_id } => {",
        "UiIpcCmd::PurgeUiMemory => {",
    );
    let active_reject = slice_between(
        freeze_arm,
        "if tab_id == st.active_tab_id {",
        "if st\n                                        .split_layout",
    );
    assert!(
        active_reject.contains("\"frozen_tab_rejected\": tab_id")
            && active_reject.contains("return;")
            && freeze_arm.contains("let enqueued = cef_runtime::freeze_tab_via_cdp(")
            && freeze_arm.contains("if enqueued {\n                                        st.waking_frozen_tabs.remove(&tab_id);\n                                        st.frozen_tabs.insert(tab_id);\n                                        st.sync_layout();\n                                    } else {\n                                        emit_ui_sync(\n                                            &st.ui_browser,\n                                            &serde_json::json!({\n                                                \"frozen_tab_rejected\": tab_id,"),
        "FreezeTab must reject active_tab_id unconditionally with frozen_tab_rejected and insert frozen_tabs only when freeze_tab_via_cdp returns true"
    );

    // 4. sync_layout Pass 1 calls force_post_uncloak_present() on hidden->visible / waking-frozen
    //    active tab transitions.
    let sync_layout_fn = slice_between(
        &state_src,
        "pub(super) fn sync_layout(&mut self) {",
        "pub(super) fn sync_maximized(&mut self, force: bool) {",
    );
    let pass1 = slice_between(
        sync_layout_fn,
        "// Pass 1: position, reveal, and raise ONLY the active tab to HWND_TOP FIRST.",
        "// Pass 2: keep the 6 most recently used CEF tabs live behind the active tab",
    );
    assert!(
        pass1.contains("(!active_was_vis || active_waking_frozen)")
            && pass1.contains("active_hwnd_ready")
            && pass1.contains("active_b.force_post_uncloak_present()"),
        "sync_layout Pass 1 must call force_post_uncloak_present() on hidden->visible or waking-frozen active tab transitions"
    );

    // 5. HOT_TAB_POOL_COOLOFF_SECS + window_focused gate keep_hot.
    assert!(
        state_src.contains("pub(super) const HOT_TAB_POOL_COOLOFF_SECS: u64 =")
            && sync_layout_fn.contains("Duration::from_secs(HOT_TAB_POOL_COOLOFF_SECS)")
            && sync_layout_fn.contains("&& self.window_focused")
            && sync_layout_fn.contains("&& hot_within_cooloff;"),
        "keep_hot in sync_layout must be gated by window_focused and HOT_TAB_POOL_COOLOFF_SECS"
    );

    // 6. DeviceEventFilter::Always is set on tao EventLoop.
    assert!(
        loop_src.contains("event_loop.set_device_event_filter(tao::event_loop::DeviceEventFilter::Always);"),
        "tao EventLoop must enable DeviceEventFilter::Always"
    );

    // 7. set_win32_high_res_timer_enabled (timeBeginPeriod/timeEndPeriod) is paired and released
    //    (false) inside Event::LoopDestroyed.
    let timer_fn = slice_between(
        &win32_src,
        "pub(crate) fn set_win32_high_res_timer_enabled(enabled: bool) {",
        "pub(super) fn apply_win32_black_class_brush(",
    );
    let destroyed_arm = slice_between(
        &loop_src,
        "Event::LoopDestroyed => {",
        "_ => {}",
    );
    assert!(
        timer_fn.contains("timeBeginPeriod(1)")
            && timer_fn.contains("timeEndPeriod(1)")
            && timer_fn.contains("HIGH_RES_TIMER_ENABLED")
            && timer_fn.matches(".compare_exchange(").count() >= 2
            && destroyed_arm.contains("set_win32_high_res_timer_enabled(false);"),
        "set_win32_high_res_timer_enabled must pair timeBeginPeriod/timeEndPeriod with atomic guard and release (false) in Event::LoopDestroyed"
    );
}

#[test]
fn test_v3_0_57_wave3_win32_perf_invariants() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let native_src = std::fs::read_to_string(manifest_dir.join("src/server/win32_native.rs"))
        .expect("read win32_native.rs")
        .replace("\r\n", "\n");
    let loop_src = std::fs::read_to_string(manifest_dir.join("src/server/windows_loop.rs"))
        .expect("read windows_loop.rs")
        .replace("\r\n", "\n");

    // 1. GetDpiForWindow resolved once via OnceLock
    assert!(
        native_src.contains("static GET_DPI_FOR_WINDOW: std::sync::OnceLock<usize>")
            && native_src.contains("GetProcAddress(hmod, b\"GetDpiForWindow\\0\".as_ptr())"),
        "GetDpiForWindow must be resolved once via OnceLock"
    );

    // 2. UpdateLayeredWindow skips redundant identical frames via last_presented
    assert!(
        native_src.contains("last_presented: Option<(i32, i32, i32, i32, u8, i32, u64)>")
            && native_src.contains("&& self.last_presented")
            && native_src.contains("== Some((x, y, w, h, master_alpha, expected_fill_px, self.bitmap_gen))"),
        "NativeToastOverlay must skip redundant UpdateLayeredWindow calls when frame state is unchanged"
    );

    // 3. Process-tree BFS uses O(N) children_by_ppid HashMap
    assert!(
        native_src.contains("let mut children_by_ppid: std::collections::HashMap<u32, Vec<u32>> =")
            && native_src.contains("children_by_ppid.get(&parent_pid)"),
        "Process-tree EcoQoS traversal must index children by PPID in a HashMap (O(N))"
    );

    // 4. timeBeginPeriod(1) burst-only gating & tuned idle ceilings
    assert!(
        loop_src.contains("let in_burst = !all_min")
            && loop_src.contains("set_win32_high_res_timer_enabled(in_burst);")
            && loop_src.contains("const IDLE_CEF_PUMP_MS: u64 = 250;")
            && loop_src.contains("const POWER_SAVER_IDLE_CEF_PUMP_MS: u64 = 400;"),
        "windows_loop.rs must gate timeBeginPeriod(1) on active bursts and use 250ms/400ms idle pump ceilings"
    );
}



