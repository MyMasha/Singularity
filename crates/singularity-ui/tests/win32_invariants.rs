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
