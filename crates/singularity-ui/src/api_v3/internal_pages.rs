use super::lock_shell;
use crate::crash_guard::list_crash_reports;
use crate::drm_webview::inspect_widevine_status;
use crate::internal_pages::{
    find_internal_page, render_internal_page_html, ComponentEntry, CrashReportEntry, FlagEntry,
    InternalPageContext, PolicyEntry, ProcessEntry, PwaSummaryEntry, SettingDiffEntry,
    UserscriptSummaryEntry,
};
use crate::server::HttpResponse;
use crate::shell::SingularityBrowserShell;
use rand_core::{OsRng, RngCore};
use singularity_core::TabLifecycleState;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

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
