use super::{
    deserialize_field, err_json, has_control_chars, j_opt_usize, jstr, lock_shell, ok_flag,
    ok_json, ok_or_bad_req, try_resp, validate_nonempty_str, validate_slug_id, ApiRouteModule,
    RouteContext,
};
use crate::crash_guard::{delete_crash_report, list_crash_reports, purge_all_crash_reports};
use crate::drm_webview::inspect_widevine_status;
use crate::internal_pages::{
    find_internal_page, render_internal_page_html, ComponentEntry, CrashReportEntry, FlagEntry,
    InternalPageContext, PolicyEntry, ProcessEntry, PwaSummaryEntry, SettingDiffEntry,
    UserscriptSummaryEntry, INTERNAL_PAGE_REGISTRY,
};
use crate::roaming_store::is_valid_language;
use crate::server::HttpResponse;
use crate::shell::SingularityBrowserShell;
use rand_core::{OsRng, RngCore};
use singularity_core::{SystemMemorySnapshot, TabLifecycleState};
use singularity_settings_registry::schema::SettingCategory;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const MAX_SETTINGS_IMPORT_BYTES: usize = 512 * 1024;
const MAX_INTERNAL_SLUG_BYTES: usize = 64;

fn sync_and_save_settings(shell: &mut SingularityBrowserShell) {
    shell.sync_runtime_from_settings();
    if let Ok(toml) = shell.core.settings.export_toml(true) {
        shell.roaming.schedule_save_settings_toml(toml);
    }
}

fn sanitize_display_text(raw: &str, max_len: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max_len)
        .collect()
}

fn sanitize_http_display_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && trimmed.len() <= 2048
        && !has_control_chars(trimmed)
        && crate::server::parse_http_url_authority(trimmed).is_ok()
    {
        trimmed.to_string()
    } else {
        String::new()
    }
}

pub(super) struct InternalRoutes;

impl ApiRouteModule for InternalRoutes {
    fn name(&self) -> &'static str {
        "internal"
    }

    fn prefixes(&self) -> &'static [&'static str] {
        &[
            "/api/internal/",
            "/api/flags/",
            "/api/crashes/",
            "/api/settings/",
        ]
    }

    fn handle(&self, ctx: &RouteContext<'_>) -> Option<HttpResponse> {
        handle(ctx)
    }
}

fn handle(ctx: &RouteContext<'_>) -> Option<HttpResponse> {
    let resp = match ctx.path {
        // ====================================================================
        // DOMAIN 8: INTERNAL PAGES, FLAGS, CRASHES, POLICY, SETTINGS DIFF/JSON
        // ====================================================================
        "/api/internal/urls" => ok_json(&serde_json::json!({
            "pages": INTERNAL_PAGE_REGISTRY.iter().map(|p| serde_json::json!({
                "slug": p.slug,
                "url": format!("browser://{}", p.slug),
                "category": p.category.label_en(),
                "category_fr": p.category.label_fr(),
                "title_en": p.title_en,
                "title_fr": p.title_fr,
                "aliases": p.aliases,
            })).collect::<Vec<_>>()
        })),
        "/api/internal/version" => {
            let (settings_count, flags_count, profile_dir) = {
                let shell = ctx.lock_shell();
                (
                    shell.core.settings.len(),
                    shell.flags.len(),
                    shell.roaming.root_dir().to_string_lossy().into_owned(),
                )
            };
            ok_json(&serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "settings_count": settings_count,
                "flags_count": flags_count,
                "profile_dir": profile_dir,
                "telemetry_enabled": false,
                "engine": "Pure Rust + Chromium CEF 150.2.1",
            }))
        }
        "/api/internal/flags" => {
            let q = ctx.param("q");
            if q.len() > 512 || has_control_chars(q) {
                return Some(err_json("400 Bad Request", "Invalid flag filter query"));
            }
            let modified_only = ctx.param_flag("modified_only");
            let (flags_val, total, modified_count, pending_restart, ef, df, sw) = {
                let shell = ctx.lock_shell();
                let flags = shell.flags.list_filtered(q, modified_only);
                let (ef, df, sw) = shell.flags.compile_chromium_args();
                (
                    serde_json::to_value(&flags).unwrap_or(serde_json::Value::Array(Vec::new())),
                    shell.flags.len(),
                    shell.flags.modified_count(),
                    shell.flags.has_pending_restart(),
                    ef,
                    df,
                    sw,
                )
            };
            ok_json(&serde_json::json!({
                "flags": flags_val,
                "total": total,
                "modified_count": modified_count,
                "pending_restart": pending_restart,
                "compiled_args": { "enable_features": ef, "disable_features": df, "switches": sw }
            }))
        }
        "/api/flags/set" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_nonempty_str(jstr(&body, "id"), "id", 128));
            let idx = try_resp!(j_opt_usize(&body, "option_index", 0, "Invalid option_index"));
            let res: Result<(bool, usize), (&'static str, String)> = {
                let mut shell = ctx.lock_shell();
                if let Err(e) = shell.policy.can_modify_flag(id, idx, &shell.flags) {
                    let status = if shell.policy.is_flag_locked(id) {
                        "403 Forbidden"
                    } else {
                        "400 Bad Request"
                    };
                    Err((status, e))
                } else {
                    match shell.flags.set_flag(id, idx) {
                        Ok(()) => {
                            if let Err(e) = shell.save_flags() {
                                Err((
                                    "500 Internal Server Error",
                                    format!("Failed to persist flags: {}", e),
                                ))
                            } else {
                                Ok((
                                    shell.flags.has_pending_restart(),
                                    shell.flags.modified_count(),
                                ))
                            }
                        }
                        Err(e) => Err(("400 Bad Request", e)),
                    }
                }
            };
            match res {
                Ok((pending_restart, modified_count)) => ok_json(&serde_json::json!({
                    "ok": true,
                    "pending_restart": pending_restart,
                    "modified_count": modified_count
                })),
                Err((status, e)) => err_json(status, e),
            }
        }
        "/api/flags/reset_all" => {
            try_resp!(ctx.require_post());
            let count = {
                let mut shell_guard = ctx.lock_shell();
                let shell = &mut *shell_guard;
                let count = shell.flags.reset_all();
                shell.policy.enforce_on_flags_store(&mut shell.flags);
                if let Err(e) = shell.save_flags() {
                    return Some(err_json(
                        "500 Internal Server Error",
                        format!("Failed to persist flags: {}", e),
                    ));
                }
                count
            };
            ok_json(&serde_json::json!({ "ok": true, "reset_count": count }))
        }
        "/api/internal/crashes" => {
            let root = ctx.lock_shell().roaming.root_dir().to_path_buf();
            ok_json(&serde_json::json!({ "crashes": list_crash_reports(&root) }))
        }
        "/api/crashes/delete" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_slug_id(jstr(&body, "id"), "id", 128, true));
            let root = ctx.lock_shell().roaming.root_dir().to_path_buf();
            ok_flag(delete_crash_report(&root, id))
        }
        "/api/crashes/purge" => {
            try_resp!(ctx.require_post());
            let root = ctx.lock_shell().roaming.root_dir().to_path_buf();
            ok_json(&serde_json::json!({ "ok": true, "removed": purge_all_crash_reports(&root) }))
        }
        "/api/internal/process-manager" => {
            let mem = SystemMemorySnapshot::capture();
            let proc_sample = sample_browser_process_telemetry();
            let (tasks, reclaimed_ram_bytes, cache_bytes) = {
                let shell = ctx.lock_shell();
                let (_, _, cache_bytes) = shell.core.asset_cache.stats();
                let tabs = shell.core.tab_manager.tabs();
                let active_tab_id = shell.core.tab_manager.active_tab_id();
                let active_count = tabs
                    .iter()
                    .filter(|t| {
                        !matches!(
                            t.lifecycle,
                            TabLifecycleState::FrozenZeroCpu { .. }
                                | TabLifecycleState::SuspendedFrozen { .. }
                        )
                    })
                    .count()
                    .max(1);
                let per_active_tab_bytes = (proc_sample.rss_bytes / active_count as u64).max(1024 * 1024);
                let tasks: Vec<_> = tabs
                    .iter()
                    .map(|t| {
                        let (ram_bytes, cpu_pct) = match &t.lifecycle {
                            TabLifecycleState::FrozenZeroCpu { rss_bytes, .. } => (*rss_bytes, 0.0),
                            TabLifecycleState::SuspendedFrozen { .. } => (512 * 1024, 0.0),
                            _ => {
                                let share = if t.tab_id == active_tab_id || t.playing_audio {
                                    proc_sample.cpu_percent
                                } else {
                                    (proc_sample.cpu_percent / active_count as f64 * 0.25).min(proc_sample.cpu_percent)
                                };
                                (per_active_tab_bytes, (share * 10.0).round() / 10.0)
                            }
                        };
                        serde_json::json!({
                            "tab_id": t.tab_id,
                            "title": t.title,
                            "url": t.url,
                            "origin": t.first_party_etld,
                            "ram_bytes": ram_bytes,
                            "cpu_percent": cpu_pct,
                            "state": format!("{:?}", t.lifecycle),
                            "pinned": t.pinned,
                            "audible": t.playing_audio,
                        })
                    })
                    .collect();
                (
                    tasks,
                    shell.core.tab_manager.total_reclaimed_ram_bytes(),
                    cache_bytes,
                )
            };
            #[cfg(target_os = "windows")]
            let cef_cache_bytes = crate::cef_runtime::static_asset_cache_bytes();
            #[cfg(not(target_os = "windows"))]
            let cef_cache_bytes: usize = 0;
            let ram_cache_bytes = cache_bytes
                .saturating_add(crate::server::favicon::favicon_ram_cache_bytes())
                .saturating_add(cef_cache_bytes);
            ok_json(&serde_json::json!({
                "browser_process": {
                    "pid": std::process::id(),
                    "rss_bytes": proc_sample.rss_bytes,
                    "memory_mb": ((proc_sample.rss_bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0,
                    "cpu_percent": proc_sample.cpu_percent,
                },
                "tasks": tasks,
                "system_memory": mem,
                "reclaimed_ram_bytes": reclaimed_ram_bytes,
                "ram_cache_bytes": ram_cache_bytes,
            }))
        }
        "/api/internal/net-internals" => {
            let (dns_cache, preconnect_sessions, mullvad_dns_ip) = {
                let shell = ctx.lock_shell();
                (
                    shell.core.dns_resolver.snapshot_cache_entries(),
                    shell.core.preconnect_pool.snapshot_sessions(),
                    shell.core.mullvad_vpn.effective_in_tunnel_dns_ipv4(),
                )
            };
            ok_json(&serde_json::json!({
                "dns_cache": dns_cache,
                "preconnect_sessions": preconnect_sessions,
                "mullvad_dns_ip": mullvad_dns_ip,
            }))
        }
        "/api/internal/policy" => {
            let shell = ctx.lock_shell();
            ok_json(&serde_json::json!({
                "sources": shell.policy.loaded_sources(),
                "entries": shell.policy.list_policies()
            }))
        }
        "/api/internal/histograms" => {
            let items: Vec<_> = {
                let shell = ctx.lock_shell();
                shell
                    .core
                    .histograms
                    .metric_names()
                    .into_iter()
                    .filter_map(|m| shell.core.histograms.summary(&m))
                    .collect()
            };
            ok_json(&serde_json::json!({ "histograms": items }))
        }
        "/api/internal/components" => {
            let (cef_profile_dir, filter_lists, threat_signatures, translate_engine) = {
                let shell = ctx.lock_shell();
                (
                    shell.roaming.chromium_profile_dir(),
                    serde_json::to_value(shell.core.adblocker.subscriptions())
                        .unwrap_or(serde_json::Value::Array(Vec::new())),
                    shell.core.threat_guard.signature_count(),
                    Arc::clone(&shell.translate_engine),
                )
            };
            let translate_pairs = {
                let engine = translate_engine.read().unwrap_or_else(|e| e.into_inner());
                serde_json::to_value(engine.available_pairs())
                    .unwrap_or(serde_json::Value::Array(Vec::new()))
            };
            let wv = inspect_widevine_status(&cef_profile_dir);
            ok_json(&serde_json::json!({
                "widevine": wv,
                "filter_lists": filter_lists,
                "threat_signatures": threat_signatures,
                "translate_pairs": translate_pairs,
            }))
        }
        "/api/settings/diff" => {
            let rows = ctx.lock_shell().core.settings.diff_modified_settings();
            ok_json(&serde_json::json!({ "modified": rows, "count": rows.len() }))
        }
        "/api/settings/reset_key" => {
            let body = try_resp!(ctx.post_json());
            let key = try_resp!(validate_nonempty_str(jstr(&body, "key"), "key", 128));
            let res = {
                let mut shell = ctx.lock_shell();
                shell
                    .core
                    .settings
                    .reset_to_default(key)
                    .map(|_| sync_and_save_settings(&mut shell))
            };
            ok_or_bad_req(res)
        }
        "/api/settings/reset_category" => {
            let body = try_resp!(ctx.post_json());
            let category: SettingCategory =
                try_resp!(deserialize_field(&body, "category", "Unknown settings category"));
            let count = {
                let mut shell = ctx.lock_shell();
                let count = shell.core.settings.reset_category(category);
                sync_and_save_settings(&mut shell);
                count
            };
            ok_json(&serde_json::json!({ "ok": true, "reset_count": count }))
        }
        "/api/settings/export_json" => {
            let modified_only = ctx.param_flag("modified_only");
            let shell = ctx.lock_shell();
            match shell.core.settings.export_json(modified_only) {
                Ok(json) => HttpResponse::new(
                    "200 OK",
                    "application/json; charset=utf-8",
                    json.into_bytes(),
                ),
                Err(e) => err_json("500 Internal Server Error", e),
            }
        }
        "/api/settings/import_json" => {
            let body = try_resp!(ctx.post_json());
            let raw = jstr(&body, "json");
            if raw.trim().is_empty() || raw.len() > MAX_SETTINGS_IMPORT_BYTES {
                return Some(err_json(
                    "400 Bad Request",
                    "Missing or oversized settings JSON payload",
                ));
            }
            let res = {
                let mut shell = ctx.lock_shell();
                shell.core.settings.import_json(raw).inspect(|_| {
                    sync_and_save_settings(&mut shell);
                })
            };
            match res {
                Ok(applied) => ok_json(&serde_json::json!({ "ok": true, "applied": applied })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }

        _ => return None,
    };
    Some(resp)
}

// ============================================================================
// BROWSER:// INTERNAL OLED PAGE RENDERING (`GET /browser/<slug>`)
// ============================================================================

fn is_renderable_internal_page_slug(canonical: &str) -> bool {
    matches!(
        canonical,
        "urls"
            | "version"
            | "flags"
            | "gpu"
            | "process-manager"
            | "net-internals"
            | "crashes"
            | "components"
            | "sandbox"
            | "media-internals"
            | "policy"
            | "tracing"
            | "histograms"
            | "discards"
            | "system"
            | "credits"
            | "omnibox"
            | "inspect"
            | "performance"
            | "logger"
            | "diff"
            | "apps"
            | "userscripts"
            | "history"
            | "downloads"
            | "cert-error"
            | "https-warning"
    )
}

fn populate_internal_flags(shell: &SingularityBrowserShell, ctx: &mut InternalPageContext) {
    ctx.flags = shell
        .flags
        .all_flags()
        .iter()
        .map(|f| FlagEntry {
            id: f.id.clone(),
            name: f.title.clone(),
            description: f.description.clone(),
            enabled: f.current_index != 0,
            default_enabled: f.default_index != 0,
            category: f.origin.label().to_string(),
        })
        .collect();
}

struct BrowserProcessTelemetry {
    rss_bytes: u64,
    cpu_percent: f64,
}

fn sample_browser_process_telemetry() -> BrowserProcessTelemetry {
    use std::sync::OnceLock;
    use std::time::Instant;

    static PREV_CPU: OnceLock<Mutex<Option<(Instant, u64)>>> = OnceLock::new();

    #[cfg(target_os = "linux")]
    let (rss_bytes, cpu_ticks_100ns) = {
        let mut rss = 0u64;
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        rss = kb.saturating_mul(1024);
                        break;
                    }
                }
            }
        }
        if rss == 0 {
            if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
                if let Some(pages) = statm
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    rss = pages.saturating_mul(4096);
                }
            }
        }
        let mut cpu_100ns = 0u64;
        if let Ok(stat) = std::fs::read_to_string("/proc/self/stat") {
            if let Some(rparen) = stat.rfind(')') {
                let fields: Vec<&str> = stat[rparen + 1..].split_whitespace().collect();
                let utime = fields
                    .get(11)
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let stime = fields
                    .get(12)
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                // Linux USER_HZ is 100 ticks/sec => 100_000 * 100ns per tick.
                cpu_100ns = utime.saturating_add(stime).saturating_mul(100_000);
            }
        }
        (rss, cpu_100ns)
    };

    #[cfg(target_os = "windows")]
    let (rss_bytes, cpu_ticks_100ns) = {
        #[repr(C)]
        struct ProcessMemoryCounters {
            cb: u32,
            page_fault_count: u32,
            peak_working_set_size: usize,
            working_set_size: usize,
            quota_peak_paged_pool_usage: usize,
            quota_paged_pool_usage: usize,
            quota_peak_non_paged_pool_usage: usize,
            quota_non_paged_pool_usage: usize,
            pagefile_usage: usize,
            peak_pagefile_usage: usize,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> *mut core::ffi::c_void;
            fn K32GetProcessMemoryInfo(
                process: *mut core::ffi::c_void,
                ppsmem_counters: *mut ProcessMemoryCounters,
                cb: u32,
            ) -> i32;
            fn GetProcessTimes(
                h_process: *mut core::ffi::c_void,
                lp_creation_time: *mut u64,
                lp_exit_time: *mut u64,
                lp_kernel_time: *mut u64,
                lp_user_time: *mut u64,
            ) -> i32;
        }
        unsafe {
            let proc_handle = GetCurrentProcess();
            let mut counters = ProcessMemoryCounters {
                cb: core::mem::size_of::<ProcessMemoryCounters>() as u32,
                page_fault_count: 0,
                peak_working_set_size: 0,
                working_set_size: 0,
                quota_peak_paged_pool_usage: 0,
                quota_paged_pool_usage: 0,
                quota_peak_non_paged_pool_usage: 0,
                quota_non_paged_pool_usage: 0,
                pagefile_usage: 0,
                peak_pagefile_usage: 0,
            };
            let rss = if K32GetProcessMemoryInfo(proc_handle, &mut counters, counters.cb) != 0 {
                counters.working_set_size as u64
            } else {
                0
            };
            let (mut c_t, mut e_t, mut k_t, mut u_t) = (0u64, 0u64, 0u64, 0u64);
            let cpu_100ns = if GetProcessTimes(proc_handle, &mut c_t, &mut e_t, &mut k_t, &mut u_t)
                != 0
            {
                k_t.saturating_add(u_t)
            } else {
                0
            };
            (rss, cpu_100ns)
        }
    };

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let (rss_bytes, cpu_ticks_100ns) = (0u64, 0u64);

    let now = Instant::now();
    let cpu_count = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0)
        .max(1.0);
    let mut cpu_percent = 0.0f64;
    let slot = PREV_CPU.get_or_init(|| Mutex::new(None));
    if let Ok(mut prev) = slot.lock() {
        if let Some((prev_t, prev_ticks)) = *prev {
            let dt = now.saturating_duration_since(prev_t).as_secs_f64();
            if dt >= 0.05 && cpu_ticks_100ns >= prev_ticks {
                let cpu_secs = (cpu_ticks_100ns - prev_ticks) as f64 / 10_000_000.0;
                cpu_percent = ((cpu_secs / (dt * cpu_count)) * 100.0).clamp(0.0, 100.0);
                cpu_percent = (cpu_percent * 10.0).round() / 10.0;
            }
        }
        *prev = Some((now, cpu_ticks_100ns));
    }

    BrowserProcessTelemetry {
        rss_bytes,
        cpu_percent,
    }
}

fn populate_internal_processes(shell: &SingularityBrowserShell, ctx: &mut InternalPageContext) {
    let sample = sample_browser_process_telemetry();
    let total_mb = ((sample.rss_bytes as f64 / (1024.0 * 1024.0)) * 10.0).round() / 10.0;
    let tabs = shell.core.tab_manager.tabs();
    let active_tab_id = shell.core.tab_manager.active_tab_id();
    let active_count = tabs
        .iter()
        .filter(|t| {
            !matches!(
                t.lifecycle,
                TabLifecycleState::FrozenZeroCpu { .. } | TabLifecycleState::SuspendedFrozen { .. }
            )
        })
        .count()
        .max(1);
    let per_active_mb = ((total_mb / active_count as f64).max(1.0) * 10.0).round() / 10.0;

    ctx.processes.clear();
    ctx.processes.reserve(tabs.len() + 1);
    ctx.processes.push(ProcessEntry {
        pid: std::process::id(),
        kind: "Browser".to_string(),
        title: "Singularity Browser (Main Process)".to_string(),
        cpu_percent: sample.cpu_percent as f32,
        memory_mb: total_mb,
        gpu_mb: 0.0,
        hibernated: false,
    });
    for t in tabs {
        let (mem_mb, cpu_pct) = match &t.lifecycle {
            TabLifecycleState::FrozenZeroCpu { rss_bytes, .. } => {
                (((*rss_bytes as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0, 0.0f32)
            }
            TabLifecycleState::SuspendedFrozen { .. } => (0.5, 0.0f32),
            _ => {
                let share = if t.tab_id == active_tab_id || t.playing_audio {
                    sample.cpu_percent
                } else {
                    (sample.cpu_percent / active_count as f64 * 0.25).min(sample.cpu_percent)
                };
                (per_active_mb, ((share * 10.0).round() / 10.0) as f32)
            }
        };
        ctx.processes.push(ProcessEntry {
            pid: u32::try_from(t.tab_id).unwrap_or(u32::MAX),
            kind: "Tab".to_string(),
            title: sanitize_display_text(&t.title, 256),
            cpu_percent: cpu_pct,
            memory_mb: mem_mb,
            gpu_mb: 0.0,
            hibernated: matches!(
                t.lifecycle,
                TabLifecycleState::SuspendedFrozen { .. }
                    | TabLifecycleState::FrozenZeroCpu { .. }
            ),
        });
    }
}

fn populate_internal_policies(shell: &SingularityBrowserShell, ctx: &mut InternalPageContext) {
    let policies = shell.policy.list_policies();
    ctx.policies.reserve(policies.len());
    for entry in policies {
        ctx.policies.push(PolicyEntry {
            key: entry.key.clone(),
            value: format!("{:?}", entry.value),
            source: format!("{:?}", entry.source),
            mandatory: entry.enforcement
                == singularity_settings_registry::PolicyEnforcement::Mandatory,
        });
    }
}

fn populate_internal_diff_entries(shell: &SingularityBrowserShell, ctx: &mut InternalPageContext) {
    ctx.diff_entries = shell
        .core
        .settings
        .diff_modified_settings()
        .into_iter()
        .map(|d| SettingDiffEntry {
            key: d.key,
            default_value: format!("{:?}", d.default_value),
            current_value: format!("{:?}", d.current_value),
        })
        .collect();
}

fn populate_internal_pwa_apps(shell: &mut SingularityBrowserShell, ctx: &mut InternalPageContext) {
    ctx.pwa_apps = shell
        .pwas()
        .list()
        .into_iter()
        .map(|p| PwaSummaryEntry {
            id: sanitize_display_text(&p.id, 128),
            name: sanitize_display_text(p.manifest.display_title(), 128),
            start_url: sanitize_http_display_url(&p.manifest.start_url),
            scope: sanitize_http_display_url(&p.manifest.scope),
            open_in_window: p.open_in_window,
            is_synthetic: p.is_synthetic,
        })
        .collect();
}

fn populate_internal_userscripts(shell: &mut SingularityBrowserShell, ctx: &mut InternalPageContext) {
    ctx.userscripts = shell
        .userscripts()
        .list()
        .into_iter()
        .map(|u| UserscriptSummaryEntry {
            id: sanitize_display_text(&u.id, 128),
            name: sanitize_display_text(&u.meta.name, 128),
            version: sanitize_display_text(u.meta.version.as_deref().unwrap_or("1.0.0"), 32),
            enabled: u.enabled,
            matches: u
                .meta
                .matches
                .iter()
                .take(64)
                .map(|m| sanitize_display_text(m, 256))
                .collect(),
            risk_level: if u.meta.grants.iter().any(|g| g.contains("xmlhttpRequest")) {
                "Elevated".to_string()
            } else {
                "Standard".to_string()
            },
        })
        .collect();
}

fn populate_internal_crashes_from_disk(ctx: &mut InternalPageContext, roaming_root: &Path) {
    ctx.crashes = list_crash_reports(roaming_root)
        .into_iter()
        .map(|c| CrashReportEntry {
            id: sanitize_display_text(&c.id, 128),
            timestamp: c.timestamp_unix.to_string(),
            process_kind: sanitize_display_text(&c.kind, 64),
            reason: sanitize_display_text(&c.summary, 512),
            recovered_tabs: 0,
        })
        .collect();
}

fn populate_internal_components_from_disk(ctx: &mut InternalPageContext, cef_profile_dir: &Path) {
    let wv = inspect_widevine_status(cef_profile_dir);
    ctx.components.push(ComponentEntry {
        id: "widevine-cdm".to_string(),
        name: "Widevine Content Decryption Module".to_string(),
        version: wv
            .detected_version
            .unwrap_or_else(|| "bundled/pending".to_string()),
        status: if wv.cef_widevine_ready {
            "Ready".to_string()
        } else {
            "Not seeded".to_string()
        },
        signature_verified: wv.cef_widevine_ready,
    });
}

/// Serves `GET /browser/<slug>` OLED internal pages cleanly (session cookie or IPC token required).
pub(crate) fn handle_browser_internal_page(
    slug: &str,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    _api_token: &str,
) -> HttpResponse {
    // Resolve and validate the slug BEFORE acquiring `shell_mutex` or performing any disk I/O
    // so unknown/non-renderable/malformed routes return 404 in O(1) with zero lock or filesystem work.
    let trimmed_slug = slug.trim().trim_start_matches('/');
    if trimmed_slug.len() > MAX_INTERNAL_SLUG_BYTES || has_control_chars(trimmed_slug) {
        return HttpResponse::text("404 Not Found", "Unknown browser:// internal page");
    }
    let normalized_slug = trimmed_slug.to_ascii_lowercase();
    let target = if normalized_slug.is_empty() {
        "urls"
    } else {
        normalized_slug.as_str()
    };
    let Some(spec) = find_internal_page(target) else {
        return HttpResponse::text("404 Not Found", "Unknown browser:// internal page");
    };
    let canonical = spec.slug;
    if !is_renderable_internal_page_slug(canonical) {
        return HttpResponse::text("404 Not Found", "Unknown browser:// internal page");
    }

    let mut ctx = InternalPageContext::default();
    let mut roaming_root_opt: Option<PathBuf> = None;
    let mut cef_profile_dir_opt: Option<PathBuf> = None;
    {
        let mut shell = lock_shell(shell_mutex);
        ctx.language = if is_valid_language(&shell.roaming.profile.language) {
            shell.roaming.profile.language.clone()
        } else {
            "en".to_string()
        };
        match canonical {
            "version" => {
                ctx.profile_path = shell.roaming.root_dir().to_string_lossy().into_owned();
            }
            "flags" => populate_internal_flags(&shell, &mut ctx),
            "process-manager" => populate_internal_processes(&shell, &mut ctx),
            "policy" => populate_internal_policies(&shell, &mut ctx),
            "diff" => populate_internal_diff_entries(&shell, &mut ctx),
            "apps" => populate_internal_pwa_apps(&mut shell, &mut ctx),
            "userscripts" => populate_internal_userscripts(&mut shell, &mut ctx),
            "crashes" => roaming_root_opt = Some(shell.roaming.root_dir().to_path_buf()),
            "components" => cef_profile_dir_opt = Some(shell.roaming.chromium_profile_dir()),
            _ => {}
        }
    }

    if canonical == "version" {
        ctx.executable_path = std::env::current_exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "singularity".to_string());
    }
    if let Some(ref roaming_root) = roaming_root_opt {
        populate_internal_crashes_from_disk(&mut ctx, roaming_root);
    }
    if let Some(ref cef_profile_dir) = cef_profile_dir_opt {
        populate_internal_components_from_disk(&mut ctx, cef_profile_dir);
    }

    let mut csp_nonce_raw = [0u8; 16];
    OsRng.fill_bytes(&mut csp_nonce_raw);
    let csp_nonce = hex::encode(csp_nonce_raw);
    ctx.sandboxed_iframe_relay = true;
    ctx.api_token.clear();
    ctx.csp_nonce = Some(csp_nonce.clone());
    match render_internal_page_html(canonical, &ctx) {
        Some(html) => {
            let csp_header = format!(
                "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'nonce-{}'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'self';",
                csp_nonce
            );
            HttpResponse::new("200 OK", "text/html; charset=utf-8", html.into_bytes())
                .with_header("Content-Security-Policy", csp_header)
                .with_header("X-Frame-Options", "SAMEORIGIN")
                .with_header("X-Content-Type-Options", "nosniff")
                .with_header("Referrer-Policy", "no-referrer")
                .with_header("Cache-Control", "no-store")
        }
        None => HttpResponse::text("404 Not Found", "Unknown browser:// internal page"),
    }
}
