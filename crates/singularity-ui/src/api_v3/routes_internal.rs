use super::{
    err_json, jstr, lock_shell, ok_flag, ok_json, ok_true, param_flag, param_str, post_body,
    require_post,
};
use crate::crash_guard::{delete_crash_report, list_crash_reports, purge_all_crash_reports};
use crate::drm_webview::inspect_widevine_status;
use crate::internal_pages::{
    find_internal_page, render_internal_page_html, ComponentEntry, CrashReportEntry, FlagEntry,
    InternalPageContext, PolicyEntry, ProcessEntry, PwaSummaryEntry, SettingDiffEntry,
    UserscriptSummaryEntry, INTERNAL_PAGE_REGISTRY,
};
use crate::server::{HttpResponse, ParsedHttpRequest, ServerConfig};
use crate::shell::SingularityBrowserShell;
use rand_core::{OsRng, RngCore};
use singularity_core::{SystemMemorySnapshot, TabLifecycleState};
use singularity_settings_registry::schema::SettingCategory;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn sync_and_save_settings(shell: &mut SingularityBrowserShell) {
    shell.sync_runtime_from_settings();
    if let Ok(toml) = shell.core.settings.export_toml(true) {
        shell.roaming.schedule_save_settings_toml(toml);
    }
}

pub(super) fn handle(
    path: &str,
    req: &ParsedHttpRequest,
    params: &HashMap<String, String>,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    _cfg: Option<&ServerConfig>,
) -> Option<HttpResponse> {
    let resp = match path {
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
                let shell = lock_shell(shell_mutex);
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
            let q = param_str(params, "q");
            let modified_only = param_flag(params, "modified_only");
            let (flags_val, total, modified_count, pending_restart, ef, df, sw) = {
                let shell = lock_shell(shell_mutex);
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
            let body = post_body!(req);
            let id = jstr(&body, "id");
            let idx: usize = match body.get("option_index") {
                None | Some(serde_json::Value::Null) => 0,
                Some(v) => match v.as_u64().and_then(|n| usize::try_from(n).ok()) {
                    Some(i) => i,
                    None => return Some(err_json("400 Bad Request", "Invalid option_index")),
                },
            };
            let res: Result<(bool, usize), (&'static str, String)> = {
                let mut shell = lock_shell(shell_mutex);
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
                            let _ = shell.save_flags();
                            Ok((
                                shell.flags.has_pending_restart(),
                                shell.flags.modified_count(),
                            ))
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
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let count = {
                let mut shell_guard = lock_shell(shell_mutex);
                let shell = &mut *shell_guard;
                let count = shell.flags.reset_all();
                shell.policy.enforce_on_flags_store(&mut shell.flags);
                let _ = shell.save_flags();
                count
            };
            ok_json(&serde_json::json!({ "ok": true, "reset_count": count }))
        }
        "/api/internal/crashes" => {
            let root = lock_shell(shell_mutex).roaming.root_dir().to_path_buf();
            ok_json(&serde_json::json!({ "crashes": list_crash_reports(&root) }))
        }
        "/api/crashes/delete" => {
            let body = post_body!(req);
            let root = lock_shell(shell_mutex).roaming.root_dir().to_path_buf();
            ok_flag(delete_crash_report(&root, jstr(&body, "id")))
        }
        "/api/crashes/purge" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let root = lock_shell(shell_mutex).roaming.root_dir().to_path_buf();
            ok_json(&serde_json::json!({ "ok": true, "removed": purge_all_crash_reports(&root) }))
        }
        "/api/internal/process-manager" => {
            let mem = SystemMemorySnapshot::capture();
            let (tasks, reclaimed_ram_bytes, cache_bytes) = {
                let shell = lock_shell(shell_mutex);
                let (_, _, cache_bytes) = shell.core.asset_cache.stats();
                let tasks: Vec<_> = shell
                    .core
                    .tab_manager
                    .tabs()
                    .iter()
                    .map(|t| {
                        serde_json::json!({
                            "tab_id": t.tab_id,
                            "title": t.title,
                            "url": t.url,
                            "origin": t.first_party_etld,
                            "ram_bytes": match &t.lifecycle {
                                TabLifecycleState::FrozenZeroCpu { rss_bytes, .. } => *rss_bytes,
                                TabLifecycleState::SuspendedFrozen { .. } => 512 * 1024,
                                _ => 48 * 1024 * 1024,
                            },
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
            ok_json(&serde_json::json!({
                "tasks": tasks,
                "system_memory": mem,
                "reclaimed_ram_bytes": reclaimed_ram_bytes,
                "ram_cache_bytes": cache_bytes,
            }))
        }
        "/api/internal/net-internals" => {
            let (dns_cache, preconnect_sessions, mullvad_dns_ip) = {
                let shell = lock_shell(shell_mutex);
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
            let shell = lock_shell(shell_mutex);
            ok_json(&serde_json::json!({
                "sources": shell.policy.loaded_sources(),
                "entries": shell.policy.list_policies()
            }))
        }
        "/api/internal/histograms" => {
            let items: Vec<_> = {
                let shell = lock_shell(shell_mutex);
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
                let shell = lock_shell(shell_mutex);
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
            let rows = lock_shell(shell_mutex)
                .core
                .settings
                .diff_modified_settings();
            ok_json(&serde_json::json!({ "modified": rows, "count": rows.len() }))
        }
        "/api/settings/reset_key" => {
            let body = post_body!(req);
            let key = jstr(&body, "key");
            let res = {
                let mut shell = lock_shell(shell_mutex);
                shell
                    .core
                    .settings
                    .reset_to_default(key)
                    .map(|_| sync_and_save_settings(&mut shell))
                    .map_err(|e| e.to_string())
            };
            match res {
                Ok(()) => ok_true(),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/settings/reset_category" => {
            let body = post_body!(req);
            let Ok(category) = serde_json::from_value::<SettingCategory>(
                body.get("category")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            ) else {
                return Some(err_json("400 Bad Request", "Unknown settings category"));
            };
            let count = {
                let mut shell = lock_shell(shell_mutex);
                let count = shell.core.settings.reset_category(category);
                sync_and_save_settings(&mut shell);
                count
            };
            ok_json(&serde_json::json!({ "ok": true, "reset_count": count }))
        }
        "/api/settings/export_json" => {
            let modified_only = param_flag(params, "modified_only");
            let shell = lock_shell(shell_mutex);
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
            let body = post_body!(req);
            let raw = jstr(&body, "json");
            let res = {
                let mut shell = lock_shell(shell_mutex);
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

fn populate_internal_processes(shell: &SingularityBrowserShell, ctx: &mut InternalPageContext) {
    ctx.processes = shell
        .core
        .tab_manager
        .tabs()
        .iter()
        .map(|t| {
            let mem_mb = match &t.lifecycle {
                TabLifecycleState::FrozenZeroCpu { rss_bytes, .. } => {
                    (*rss_bytes as f64) / (1024.0 * 1024.0)
                }
                TabLifecycleState::SuspendedFrozen { .. } => 0.5,
                _ => 48.0,
            };
            ProcessEntry {
                pid: u32::try_from(t.tab_id).unwrap_or(u32::MAX),
                kind: "Tab".to_string(),
                title: t.title.clone(),
                cpu_percent: 0.0,
                memory_mb: mem_mb,
                gpu_mb: 0.0,
                hibernated: matches!(
                    t.lifecycle,
                    TabLifecycleState::SuspendedFrozen { .. }
                        | TabLifecycleState::FrozenZeroCpu { .. }
                ),
            }
        })
        .collect();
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

fn populate_internal_pwa_apps(shell: &SingularityBrowserShell, ctx: &mut InternalPageContext) {
    ctx.pwa_apps = shell
        .pwas
        .list()
        .into_iter()
        .map(|p| PwaSummaryEntry {
            id: p.id.clone(),
            name: p.manifest.display_title().to_string(),
            start_url: p.manifest.start_url.clone(),
            scope: p.manifest.scope.clone(),
            open_in_window: p.open_in_window,
            is_synthetic: p.is_synthetic,
        })
        .collect();
}

fn populate_internal_userscripts(shell: &SingularityBrowserShell, ctx: &mut InternalPageContext) {
    ctx.userscripts = shell
        .userscripts
        .list()
        .into_iter()
        .map(|u| UserscriptSummaryEntry {
            id: u.id.clone(),
            name: u.meta.name.clone(),
            version: u
                .meta
                .version
                .clone()
                .unwrap_or_else(|| "1.0.0".to_string()),
            enabled: u.enabled,
            matches: u.meta.matches.clone(),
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
            id: c.id,
            timestamp: c.timestamp_unix.to_string(),
            process_kind: c.kind,
            reason: c.summary,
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
    // so unknown/non-renderable routes return 404 in O(1) with zero lock or filesystem work.
    let normalized_slug = slug.trim().trim_start_matches('/').to_ascii_lowercase();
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
        let shell = lock_shell(shell_mutex);
        ctx.language = shell.roaming.profile.language.clone();
        match canonical {
            "version" => {
                ctx.profile_path = shell.roaming.root_dir().to_string_lossy().into_owned();
            }
            "flags" => populate_internal_flags(&shell, &mut ctx),
            "process-manager" => populate_internal_processes(&shell, &mut ctx),
            "policy" => populate_internal_policies(&shell, &mut ctx),
            "diff" => populate_internal_diff_entries(&shell, &mut ctx),
            "apps" => populate_internal_pwa_apps(&shell, &mut ctx),
            "userscripts" => populate_internal_userscripts(&shell, &mut ctx),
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
        }
        None => HttpResponse::text("404 Not Found", "Unknown browser:// internal page"),
    }
}
