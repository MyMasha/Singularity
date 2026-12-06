//! Regression invariants for Zone 07 (`cef_runtime.rs` and `drm_webview.rs`).
//!
//! Because `cef_runtime.rs` and `drm_webview::windows_drm` are gated under
//! `#[cfg(target_os = "windows")]`, these cross-platform tests verify every fixed
//! invariant statically on all platforms (including Linux CI), alongside runtime
//! checks on the cross-platform `drm_webview` helpers.

use std::path::Path;

fn read_crate_file(rel: &str) -> String {
    let full = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", full.display(), e))
        .replace("\r\n", "\n")
}

fn slice_between<'a>(src: &'a str, start_marker: &str, end_marker: &str) -> &'a str {
    let start = src
        .find(start_marker)
        .unwrap_or_else(|| panic!("missing start marker `{start_marker}`"));
    let rest = &src[start..];
    let end = rest
        .find(end_marker)
        .unwrap_or_else(|| panic!("missing end marker `{end_marker}` after `{start_marker}`"));
    &rest[..end]
}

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
