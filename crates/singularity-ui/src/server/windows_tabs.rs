use super::windows_state::*;
use super::*;
use std::borrow::Cow;
use tao::event_loop::EventLoopProxy;
use tao::platform::windows::WindowExtWindows;
use tao::window::WindowId;

pub(super) fn should_tab_use_drm(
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
pub(super) fn spawn_content_tab(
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
    let scale = sanitize_scale_factor(st.window.scale_factor());
    // Uses `effective_top_chrome_logical_height()` (`0.0` in fullscreen, otherwise
    // `APPLE_BAR_LOGICAL_HEIGHT + st.top_bar_extra_logical_px as f64`) so tabs spawned
    // while fullscreen start at y = 0 with full monitor height.
    let bar_h = ((st.effective_top_chrome_logical_height() * scale).round() as u32)
        .min(phys.height.max(1))
        .min(i32::MAX as u32);
    let exact_resume_ms = st
        .tab_media_times_ms
        .get(&tab_id)
        .copied()
        .filter(|&ms| ms >= 500)
        .or_else(|| {
            resume_time_sec
                .filter(|&s| s >= 1)
                .map(|s| s.saturating_mul(1000))
        });
    let effective_url: Cow<'_, str> = Cow::Borrowed(url);
    let strip_injected_t = false;

    let want_drm = should_tab_use_drm(st, tab_id, effective_url.as_ref(), enable_widevine_drm);
    let mut drm_fallback = false;
    if want_drm {
        let web_ctx = drm_web_context
            .get_or_insert_with(|| crate::drm_webview::create_drm_web_context(root_dir));
        let tab_proxy = proxy.clone();
        let drm_sink: CefEventSink = Arc::new(move |evt| {
            let _ = tab_proxy.send_event(WinEvent::CefCallback(win_id, evt));
        });
        let kill_switch = {
            let shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(shell.core.mullvad_vpn.kill_switch())
        };
        crate::adblock_cache::ensure_synced(shared_shell);

        let nav_ks = Arc::clone(&kill_switch);
        let nav_shell = Arc::clone(shared_shell);
        let nav_policy: crate::drm_webview::DrmNavigationPolicyFn = Arc::new(move |u: &str| {
            check_navigation_policy_lockfree(
                u,
                None,
                NetworkResourceType::MainFrameDocument,
                &nav_ks,
                &nav_shell,
            )
            .is_ok()
        });

        let res_ks = Arc::clone(&kill_switch);
        let res_shell = Arc::clone(shared_shell);
        let res_policy: crate::drm_webview::DrmResourcePolicyFn =
            Arc::new(move |u: &str, source_host: &str, resource_type: NetworkResourceType| {
                check_navigation_policy_lockfree(
                    u,
                    Some(source_host),
                    resource_type,
                    &res_ks,
                    &res_shell,
                )
                .is_ok()
            });

        match crate::drm_webview::DrmWebViewHandle::spawn(
            &st.window,
            web_ctx,
            0,
            bar_h as i32,
            phys.width.max(1),
            phys.height.saturating_sub(bar_h).max(1),
            effective_url.as_ref(),
            tab_id,
            bind_port,
            is_private,
            drm_sink,
            nav_policy,
            res_policy,
        ) {
            Ok(handle) => {
                st.tab_browsers.insert(tab_id, TabBrowser::Drm(handle));
                emit_ui_sync(
                    &st.ui_browser,
                    &UiDrmEngineSync {
                        tab_id,
                        drm_engine: true,
                        drm_service: Some(crate::drm_webview::drm_service_label(
                            effective_url.as_ref(),
                        )),
                        drm_fallback: None,
                    },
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

    let disk_snapshot = if !is_private {
        crate::tab_snapshot::load_tab_snapshot_meta(root_dir, url)
    } else {
        None
    };

    let resume_script = build_resume_init_script_exact(
        url,
        exact_resume_ms,
        resume_scroll_y,
        start_paused,
        strip_injected_t,
        disk_snapshot.as_ref(),
    );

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

    let power_saver_init = if st.power_saver_mode {
        Some("globalThis.__sgPowerSaverActive=true;")
    } else {
        None
    };

    if !want_drm
        && !is_private
        && tab_id != 9999
        && resume_script.is_none()
        && !start_paused
        && !crate::common::starts_with_ignore_ascii_case(effective_url.as_ref().trim(), "file:///")
    {
        if let Some(spare) = st.spare_browser.take() {
            if !spare.is_private {
                let bh = spare.browser;
                bh.reassign_tab_id(tab_id);
                let _ = bh.set_bounds(0, bar_h as i32, phys.width.max(1), phys.height.saturating_sub(bar_h).max(1));
                if let Some(ps_js) = power_saver_init {
                    bh.evaluate_script(ps_js);
                }
                bh.load_url(effective_url.as_ref());
                st.tab_browsers.insert(tab_id, TabBrowser::Cef(bh));
                emit_ui_sync(
                    &st.ui_browser,
                    &UiDrmEngineSync {
                        tab_id,
                        drm_engine: false,
                        drm_service: Some(None),
                        drm_fallback: None,
                    },
                );
                return;
            }
            spare.close_force();
            drop(spare);
        }
    }

    if let Ok(browser_handle) = cef_runtime::spawn_cef_child_browser_with_restore(
        st.window.hwnd(),
        0,
        bar_h as i32,
        phys.width.max(1),
        phys.height.saturating_sub(bar_h).max(1),
        effective_url.as_ref(),
        false,
        false,
        tab_id,
        bind_port,
        power_saver_init,
        resume_script.as_deref(),
        start_paused,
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
                    &UiDrmEngineSync {
                        tab_id,
                        drm_engine: false,
                        drm_service: None,
                        drm_fallback: Some(true),
                    },
                );
            } else {
                emit_ui_sync(
                    &st.ui_browser,
                    &UiDrmEngineSync {
                        tab_id,
                        drm_engine: false,
                        drm_service: Some(None),
                        drm_fallback: None,
                    },
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn maybe_upgrade_tab_to_drm(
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

pub(super) fn emit_tab_nav_state(st: &BrowserWindowState, tab_id: u64) {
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
    let is_loading = st
        .tab_is_loading
        .get(&tab_id)
        .copied()
        .unwrap_or_else(|| st.loading_tabs.contains(&tab_id));
    emit_ui_sync(
        &st.ui_browser,
        &UiTabNavStateSync {
            tab_id,
            can_go_back: can_back,
            can_go_forward: can_fwd,
            is_loading,
        },
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn perform_tab_go_back(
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
    perform_tab_history_step(
        win_id,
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
        false,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn perform_tab_go_forward(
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
    perform_tab_history_step(
        win_id,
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
        true,
    );
}

#[allow(clippy::too_many_arguments)]
fn perform_tab_history_step(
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
    forward: bool,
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
    st.hide_floating_popover();

    let tid = st.active_tab_id;
    if let Some(reason) = check_killswitch_global_block(shared_shell) {
        emit_ui_sync(
            &st.ui_browser,
            &UiNavBlockedSync {
                tab_id: Some(tid),
                nav_blocked: true,
                url: None,
                reason: &reason,
            },
        );
        return;
    }
    let advance_nav = |nav: &mut TabNavHistory| {
        if forward {
            if nav.index.saturating_add(1) < nav.entries.len() {
                nav.index += 1;
                nav.pending_traversal_at = Some(now);
            }
        } else if nav.index > 0 {
            nav.index -= 1;
            nav.pending_traversal_at = Some(now);
        }
    };

    if st.web_visible {
        if st.frozen_tabs.remove(&tid) {
            st.stage15_tabs.remove(&tid);
            if let Some(b) = st.tab_browsers.get(&tid) {
                if !b.is_drm() {
                    let _ = b.set_web_lifecycle_state_direct(true);
                    let wake_url = read_live_http_url(b)
                        .or_else(|| st.tab_last_urls.get(&tid).cloned())
                        .unwrap_or_default();
                    let wk = st.window_key;
                    let done_proxy = proxy.clone();
                    if !cef_runtime::try_direct_unfreeze_tab(&wk.to_string(), tid) {
                        cef_runtime::unfreeze_tab_via_cdp(wk, tid, wake_url, bind_port, move |ok| {
                            let _ = done_proxy.send_event(WinEvent::TabUnfreezeResult {
                                wid: win_id,
                                tab_id: tid,
                                ok,
                            });
                        });
                    }
                } else {
                    let _ = b.drm_resume();
                    let _ = b.drm_set_memory_usage_target_low(false);
                }
            }
            emit_ui_sync(
                &st.ui_browser,
                &serde_json::json!({ "tab_id": tid, "frozen": false }),
            );
        }
        if let Some(b) = st.tab_browsers.get(&tid) {
            let stepped = if forward { b.go_forward() } else { b.go_back() };
            if stepped {
                if let Some(nav) = st.tab_nav_history.get_mut(&tid) {
                    nav.pending_traversal_at = Some(now);
                    if forward {
                        if nav.index.saturating_add(1) < nav.entries.len() {
                            nav.index += 1;
                        }
                    } else if nav.index > 0 {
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
        if forward {
            nav.index
                .checked_add(1)
                .and_then(|idx| nav.entries.get(idx))
                .cloned()
        } else if nav.index > 0 {
            nav.entries.get(nav.index - 1).cloned()
        } else {
            None
        }
    });

    if let Some(target_url) = peek_target {
        if target_url.is_empty() {
            if !forward {
                if let Some(nav) = st.tab_nav_history.get_mut(&tid) {
                    advance_nav(nav);
                }
                st.frozen_tabs.remove(&tid);
                cef_runtime::forget_frozen_tab_target(st.window_key, tid);
                cef_runtime::cef_cancel_tab_permission_prompts(tid);
                // Smoothly step back to the New Tab page while preserving forward history!
                if let Some(old) = st.tab_browsers.remove(&tid) {
                    if old.is_drm() {
                        old.close_force();
                    }
                    drop(old);
                }
                st.layout_cache.invalidate_tab(Some(tid));
                st.remove_hot_tab(tid);
                st.loading_tabs.remove(&tid);
                st.tab_is_loading.remove(&tid);
                st.blocked_ads_by_tab.remove(&tid);
                st.tab_security_info.remove(&tid);
                if let Ok(mut shell) = shared_shell.lock() {
                    shell.media_sessions.remove_tab(tid);
                }
                st.web_visible = false;
                st.sync_layout();
                let (can_back, can_fwd) = st
                    .tab_nav_history
                    .get(&tid)
                    .map(|h| (h.can_go_back(), h.can_go_forward()))
                    .unwrap_or((false, true));
                emit_ui_sync(
                    &st.ui_browser,
                    &UiNavToHomeSync {
                        tab_id: tid,
                        nav_to_home: true,
                        drm_engine: false,
                        drm_service: None,
                        can_go_back: can_back,
                        can_go_forward: can_fwd,
                        ram_active_count: st.tab_browsers.len(),
                    },
                );
            }
        } else {
            let scrubbed_target = match check_navigation_policy(&target_url, shared_shell) {
                Ok(u) => u,
                Err(reason) => {
                    emit_ui_sync(
                        &st.ui_browser,
                        &UiNavBlockedSync {
                            tab_id: Some(tid),
                            nav_blocked: true,
                            url: Some(&target_url),
                            reason: &reason,
                        },
                    );
                    return;
                }
            };
            if let Some(nav) = st.tab_nav_history.get_mut(&tid) {
                advance_nav(nav);
            }
            st.web_visible = true;
            let want_drm = should_tab_use_drm(st, tid, &scrubbed_target, enable_widevine_drm);
            let needs_swap = st
                .tab_browsers
                .get(&tid)
                .map(|existing| existing.is_drm() != want_drm)
                .unwrap_or(false);
            if needs_swap {
                st.frozen_tabs.remove(&tid);
                cef_runtime::forget_frozen_tab_target(st.window_key, tid);
                if let Some(old) = st.tab_browsers.remove(&tid) {
                    if old.is_drm() {
                        old.close_force();
                    }
                    drop(old);
                }
                st.layout_cache.invalidate_tab(Some(tid));
            } else if st.frozen_tabs.remove(&tid) {
                if let Some(existing) = st.tab_browsers.get(&tid) {
                    if !existing.is_drm() {
                        let wake_url = read_live_http_url(existing)
                            .or_else(|| st.tab_last_urls.get(&tid).cloned())
                            .unwrap_or_else(|| scrubbed_target.clone());
                        let wk = st.window_key;
                        let done_proxy = proxy.clone();
                        cef_runtime::unfreeze_tab_via_cdp(
                            wk,
                            tid,
                            wake_url,
                            bind_port,
                            move |ok| {
                                let _ = done_proxy.send_event(WinEvent::TabUnfreezeResult {
                                    wid: win_id,
                                    tab_id: tid,
                                    ok,
                                });
                            },
                        );
                    }
                }
                emit_ui_sync(
                    &st.ui_browser,
                    &serde_json::json!({ "tab_id": tid, "frozen": false }),
                );
            }
            if let Some(existing) = st.tab_browsers.get(&tid) {
                existing.load_url(&scrubbed_target);
                emit_ui_sync(
                    &st.ui_browser,
                    &UiDrmEngineSync {
                        tab_id: tid,
                        drm_engine: existing.is_drm(),
                        drm_service: Some(if existing.is_drm() {
                            crate::drm_webview::drm_service_label(&scrubbed_target)
                        } else {
                            None
                        }),
                        drm_fallback: None,
                    },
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
                &UiNavRestoreWebSync {
                    tab_id: tid,
                    url: &scrubbed_target,
                    nav_restore_web: true,
                    ram_active_count: st.tab_browsers.len(),
                },
            );
            st.tab_last_urls.insert(tid, scrubbed_target);
            emit_tab_nav_state(st, tid);
        }
        return;
    }

    // Last-resort SPA safety net for client-side hash/pushState history
    if st.web_visible {
        if let Some(b) = st.tab_browsers.get(&tid) {
            b.evaluate_script(if forward {
                "if (window.history && window.history.length > 1) window.history.forward();"
            } else {
                "if (window.history && window.history.length > 1) window.history.back();"
            });
        }
    }
}

pub(super) fn perform_tab_zoom(
    st: &BrowserWindowState,
    action: &str,
    shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
) {
    if !st.web_visible || st.overlay_open {
        return;
    }
    let tab_id = st.active_tab_id;
    if let Some(b) = st.tab_browsers.get(&tab_id) {
        let pct = match action {
            "zoom_in" => b.zoom_step(0.5),
            "zoom_out" => b.zoom_step(-0.5),
            "zoom_reset" => b.zoom_reset(),
            _ => return,
        };
        let url_opt = b
            .url()
            .or_else(|| st.tab_last_urls.get(&tab_id).cloned());
        if let Some(url) = url_opt {
            if let Ok((host, _)) = parse_http_url_authority(&url) {
                let mut shell = shared_shell.lock().unwrap_or_else(|e| e.into_inner());
                shell
                    .customization
                    .set_site_zoom(&host, pct.clamp(25, 500) as u16);
                shell.schedule_save_customization();
            }
        }
        emit_ui_sync(
            &st.ui_browser,
            &UiZoomPctSync {
                tab_id,
                zoom_pct: pct,
                zoom_silent: false,
            },
        );
    }
}

pub(super) fn apply_site_zoom_for_url(
    st: &mut BrowserWindowState,
    tab_id: u64,
    url: &str,
    shared_shell: &Arc<Mutex<SingularityBrowserShell>>,
    reapply_if_custom: bool,
) {
    let Ok((host, _)) = parse_http_url_authority(url) else {
        return;
    };
    let (had_prev, host_changed) = match st.tab_last_zoom_hosts.get(&tab_id) {
        Some(prev) => (true, prev.as_str() != host.as_str()),
        None => (false, true),
    };
    let saved_pct = shared_shell
        .lock()
        .ok()
        .and_then(|s| s.customization.site_zoom(&host));
    if host_changed {
        st.tab_last_zoom_hosts.insert(tab_id, host);
        if saved_pct.is_some() || had_prev {
            let target_pct = saved_pct.unwrap_or(100);
            if let Some(b) = st.tab_browsers.get(&tab_id) {
                b.set_zoom_level(pct_to_cef_zoom(target_pct));
            }
            emit_ui_sync(
                &st.ui_browser,
                &UiZoomPctSync {
                    tab_id,
                    zoom_pct: target_pct as i32,
                    zoom_silent: true,
                },
            );
        }
    } else if reapply_if_custom {
        if let Some(pct) = saved_pct {
            if let Some(b) = st.tab_browsers.get(&tab_id) {
                b.set_zoom_level(pct_to_cef_zoom(pct));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_private_mode_all_windows(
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
        if !enabled {
            shell.core.download_manager.purge_ephemeral_private();
        }
    }
    bump_state_revision();
    if !enabled {
        *incognito_ctx = None;
    }
    for (&cur_wid, st) in windows.iter_mut() {
        st.is_private = enabled;
        st.close_ext_popup();
        st.hide_floating_popover();
        st.blocked_ads_by_tab.clear();
        st.split_layout = None;
        let active_url = st.tab_last_urls.get(&st.active_tab_id).cloned();
        let active_sec = st.tab_media_times.get(&st.active_tab_id).copied();
        let active_sy = st.tab_scroll_ys.get(&st.active_tab_id).copied();
        let active_tid = st.active_tab_id;
        for (tid, old) in st.tab_browsers.drain() {
            cef_runtime::forget_frozen_tab_target(st.window_key, tid);
            cef_runtime::cef_cancel_tab_permission_prompts(tid);
            if old.is_drm() {
                old.close_force();
            }
            drop(old);
        }
        if let Some(spare) = st.spare_browser.take() {
            spare.close_force();
            drop(spare);
        }
        st.loading_tabs.clear();
        st.tab_is_loading.clear();
        st.recent_hot_tabs.clear();
        st.frozen_tabs.clear();
        st.waking_frozen_tabs.clear();
        st.stage15_tabs.clear();
        cef_runtime::clear_shared_tracked_downloads();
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
                            &UiNavBlockedSync {
                                tab_id: Some(active_tid),
                                nav_blocked: true,
                                url: Some(&u),
                                reason: &reason,
                            },
                        );
                    }
                }
            }
        }
        st.sync_layout();
        emit_ui_sync(
            &st.ui_browser,
            &UiPrivateModeSync {
                private_browsing: enabled,
                ram_active_count: st.tab_browsers.len(),
            },
        );
    }
}

