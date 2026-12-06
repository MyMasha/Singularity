#[allow(unused_imports)]
use super::*;

#[allow(unused_variables)]
pub(super) fn handle(
    path: &str,
    req: &ParsedHttpRequest,
    params: &HashMap<String, String>,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    cfg: Option<&ServerConfig>,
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
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
            let q = params.get("q").map(String::as_str).unwrap_or("");
            let modified_only = params
                .get("modified_only")
                .is_some_and(|v| v == "1" || v == "true");
            let (flags_val, total, modified_count, pending_restart, ef, df, sw) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let idx: usize = match body.get("option_index") {
                None | Some(serde_json::Value::Null) => 0,
                Some(v) => match v.as_u64().and_then(|n| usize::try_from(n).ok()) {
                    Some(i) => i,
                    None => return Some(err_json("400 Bad Request", "Invalid option_index")),
                },
            };
            let res: Result<(bool, usize), (&'static str, String)> = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
                let mut shell_guard = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let shell = &mut *shell_guard;
                let count = shell.flags.reset_all();
                shell.policy.enforce_on_flags_store(&mut shell.flags);
                let _ = shell.save_flags();
                count
            };
            ok_json(&serde_json::json!({ "ok": true, "reset_count": count }))
        }
        "/api/internal/crashes" => {
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            let list = list_crash_reports(&root);
            ok_json(&serde_json::json!({ "crashes": list }))
        }
        "/api/crashes/delete" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            let removed = delete_crash_report(&root, id);
            ok_flag(removed)
        }
        "/api/crashes/purge" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            let removed = purge_all_crash_reports(&root);
            ok_json(&serde_json::json!({ "ok": true, "removed": removed }))
        }
        "/api/internal/process-manager" => {
            let mem = SystemMemorySnapshot::capture();
            let (tasks, reclaimed_ram_bytes, cache_bytes) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let (_, _, cache_bytes) = shell.core.asset_cache.stats();
                let tabs = shell.core.tab_manager.tabs();
                let mut tasks = Vec::with_capacity(tabs.len());
                for t in tabs {
                    tasks.push(serde_json::json!({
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
                    }));
                }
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
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "sources": shell.policy.loaded_sources(),
                "entries": shell.policy.list_policies()
            }))
        }
        "/api/internal/histograms" => {
            let items: Vec<_> = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
            let rows = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.core.settings.diff_modified_settings()
            };
            ok_json(&serde_json::json!({ "modified": rows, "count": rows.len() }))
        }
        "/api/settings/reset_key" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let res = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                match shell.core.settings.reset_to_default(key) {
                    Ok(_) => {
                        shell.sync_runtime_from_settings();
                        if let Ok(toml) = shell.core.settings.export_toml(true) {
                            shell.roaming.schedule_save_settings_toml(toml);
                        }
                        Ok(())
                    }
                    Err(e) => Err(e.to_string()),
                }
            };
            match res {
                Ok(()) => ok_true(),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/settings/reset_category" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let cat_str = body.get("category").and_then(|v| v.as_str()).unwrap_or("");
            let cat = serde_json::from_value::<SettingCategory>(serde_json::Value::String(
                cat_str.to_string(),
            ));
            let Ok(category) = cat else {
                return Some(err_json("400 Bad Request", "Unknown settings category"));
            };
            let count = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let count = shell.core.settings.reset_category(category);
                shell.sync_runtime_from_settings();
                if let Ok(toml) = shell.core.settings.export_toml(true) {
                    shell.roaming.schedule_save_settings_toml(toml);
                }
                count
            };
            ok_json(&serde_json::json!({ "ok": true, "reset_count": count }))
        }
        "/api/settings/export_json" => {
            let modified_only = params
                .get("modified_only")
                .is_some_and(|v| v == "1" || v == "true");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw = body.get("json").and_then(|v| v.as_str()).unwrap_or("");
            let res = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                match shell.core.settings.import_json(raw) {
                    Ok(applied) => {
                        shell.sync_runtime_from_settings();
                        if let Ok(toml) = shell.core.settings.export_toml(true) {
                            shell.roaming.schedule_save_settings_toml(toml);
                        }
                        Ok(applied)
                    }
                    Err(e) => Err(e),
                }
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
