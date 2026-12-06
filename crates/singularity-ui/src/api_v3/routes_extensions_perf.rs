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
        // DOMAIN 7: GRANULAR EXTENSIONS, USERSCRIPTS & PWA
        // ====================================================================
        "/api/extensions/site_access" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let mode = match body
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("on_all_sites")
            {
                "on_click" => SiteAccessMode::OnClick,
                "on_specific_sites" => SiteAccessMode::OnSpecificSites,
                _ => SiteAccessMode::OnAllSites,
            };
            let sites: Vec<String> = body
                .get("allowed_sites")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            match set_extension_site_access(&root, id, mode, sites) {
                Ok(()) => ok_true(),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/extensions/privacy_flags" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            match set_extension_privacy_flags(
                &root,
                id,
                body.get("allow_in_incognito").and_then(|v| v.as_bool()),
                body.get("allow_file_urls").and_then(|v| v.as_bool()),
                body.get("allow_user_scripts").and_then(|v| v.as_bool()),
            ) {
                Ok(()) => ok_true(),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/extensions/shortcut" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let cmd_name = body.get("command").and_then(|v| v.as_str()).unwrap_or("");
            let shortcut = body
                .get("shortcut")
                .and_then(|v| v.as_str())
                .map(String::from);
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            match set_extension_command_shortcut(&root, id, cmd_name, shortcut) {
                Ok(()) => ok_true(),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/extensions/errors" => {
            let id = params.get("id").map(String::as_str).unwrap_or("");
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            ok_json(&serde_json::json!({
                "errors": get_extension_errors(&root, id)
            }))
        }
        "/api/extensions/errors_clear" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            match clear_extension_errors(&root, id) {
                Ok(()) => ok_true(),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/extensions/badge" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let text = body
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let bg = body
                .get("bg_color")
                .and_then(|v| v.as_str())
                .map(String::from);
            let root = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.roaming.root_dir().to_path_buf()
            };
            match set_extension_action_badge(&root, id, text, bg) {
                Ok(()) => ok_true(),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/extensions/stage_review" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            if let Some(p) = body.get("path").and_then(|v| v.as_str()) {
                let canon_target = match verify_safe_local_path(
                    p,
                    true,
                    Some(1024),
                    Some(MAX_STAGE_REVIEW_CRX_BYTES),
                ) {
                    Ok(c) => c,
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                };
                let roaming_root = {
                    let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    shell.roaming.root_dir().to_path_buf()
                };
                let allowed_roots = resolve_stage_review_allowed_roots_for(&roaming_root);
                if !allowed_roots
                    .iter()
                    .any(|root| canon_target.starts_with(root))
                {
                    return Some(err_json(
                        "403 Forbidden",
                        "Extension package path must reside inside an allowed user directory",
                    ));
                }
                match stage_extension_for_review(&canon_target) {
                    Ok(mut rev) => {
                        rev.staged_path = canon_target
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("staged_ext")
                            .to_string();
                        ok_json(&rev)
                    }
                    Err(_) => err_json(
                        "400 Bad Request",
                        "Invalid or unreadable extension package",
                    ),
                }
            } else {
                let perms: Vec<String> = body
                    .get("permissions")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let hosts: Vec<String> = body
                    .get("host_permissions")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                ok_json(&serde_json::json!({
                    "warnings": describe_extension_permissions(&perms, &hosts)
                }))
            }
        }
        "/api/extensions/parse_edge_id" => {
            let input = params.get("input").map(String::as_str).unwrap_or("");
            ok_json(&serde_json::json!({ "id": parse_edge_addons_id(input) }))
        }
        "/api/userscripts/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({ "scripts": shell.userscripts.list() }))
        }
        "/api/userscripts/install" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let source = body.get("source").and_then(|v| v.as_str()).unwrap_or("");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.userscripts.install_source(source) {
                Ok(rec) => ok_json(&serde_json::json!({ "ok": true, "script": rec })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/userscripts/toggle" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let enabled = body
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.userscripts.set_enabled(id, enabled) {
                Ok(()) => ok_true(),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/userscripts/delete" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.userscripts.remove(id) {
                Ok(removed) => ok_flag(removed),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/pwa/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({ "apps": shell.pwas.list() }))
        }
        "/api/pwa/install" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let title = body
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("Singularity App");
            let theme_color = body.get("theme_color").and_then(|v| v.as_str());
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.pwas.install_site_as_app(url, title, theme_color) {
                Ok(app) => ok_json(&serde_json::json!({ "ok": true, "app": app })),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/pwa/uninstall" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.pwas.uninstall(id) {
                Ok(removed) => ok_flag(removed),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/pwa/launch" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body
                .get("id")
                .or_else(|| body.get("app_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.pwas.get(id) {
                Some(app) => ok_json(&serde_json::json!({
                    "ok": true,
                    "app": app,
                    "start_url": app.manifest.start_url,
                })),
                None => err_json("404 Not Found", "Installed PWA not found"),
            }
        }
        "/api/process/action" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let pid = body.get("pid").and_then(|v| v.as_u64()).unwrap_or(0);
            let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let core = &mut shell.core;
            let ok = match action {
                "hibernate" => core.tab_manager.freeze_tab_soft(
                    pid,
                    unix_now(),
                    48 * 1024 * 1024,
                    &core.chromium_bridge,
                ),
                "terminate" => core.tab_manager.close_tab(pid).is_some(),
                _ => return Some(err_json("400 Bad Request", "Unsupported process action")),
            };
            ok_json(&serde_json::json!({ "ok": ok, "pid": pid, "action": action }))
        }
        "/api/tabs/discard" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let tab_id = body
                .get("tab_id")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .unwrap_or(0);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let core = &mut shell.core;
            let discarded = core.tab_manager.discard_tab_with_reclaimed_ram(
                tab_id,
                48 * 1024 * 1024,
                &core.chromium_bridge,
            );
            ok_json(&serde_json::json!({ "ok": discarded, "tab_id": tab_id }))
        }
        "/api/tracing/toggle" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let active = body
                .get("active")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            ok_json(&serde_json::json!({ "ok": true, "active": active }))
        }
        "/api/devtools/inspect" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let target_id = body
                .get("target_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if target_id.is_empty() {
                return Some(err_json("400 Bad Request", "Missing target_id"));
            }
            ok_json(&serde_json::json!({ "ok": true, "target_id": target_id }))
        }
        "/api/security/cert_bypass" | "/api/security/allow_http_once" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let host = body
                .get("host")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let url = body
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let indicator = if !url.is_empty() { url } else { host };
            if indicator.is_empty() {
                return Some(err_json("400 Bad Request", "Missing host or url"));
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.threat_guard.add_session_exception(indicator);
            ok_json(&serde_json::json!({
                "ok": true,
                "scope": "session",
                "host": host,
                "url": url,
            }))
        }

        // ====================================================================
        // DOMAIN 1 & 9: TABS ORGANIZER, PERFORMANCE, LIMITERS, POWER, MULLVAD
        // ====================================================================
        "/api/tabs/organize_suggest" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let tabs = shell.core.tab_manager.tabs();
            let suggested = singularity_core::suggest_domain_groups(tabs, 2);
            let duplicates = singularity_core::find_duplicate_tabs(tabs);
            ok_json(&serde_json::json!({
                "suggested_groups": suggested,
                "duplicates": duplicates
            }))
        }
        "/api/performance/status" => {
            let mem = SystemMemorySnapshot::capture();
            let (limiter, power, health, reclaimed_ram_bytes, cache_bytes) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let power = shell.core.power_orchestrator.refresh_and_evaluate();
                let health = shell.core.health_detector.evaluate_health();
                let (_, _, cache_bytes) = shell.core.asset_cache.stats();
                (
                    shell.core.resource_limiter.config().clone(),
                    power,
                    health,
                    shell.core.tab_manager.total_reclaimed_ram_bytes(),
                    cache_bytes,
                )
            };
            ok_json(&serde_json::json!({
                "limiter": limiter,
                "power": power,
                "memory": mem,
                "health": health,
                "reclaimed_ram_bytes": reclaimed_ram_bytes,
                "cache_bytes": cache_bytes,
            }))
        }
        "/api/performance/profile" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let preset = match body
                .get("preset")
                .and_then(|v| v.as_str())
                .unwrap_or("balanced")
            {
                "eco" | "battery" => PerformanceProfilePreset::EcoEfficiency,
                "gaming" => PerformanceProfilePreset::GamingMode,
                "ultra" | "max" => PerformanceProfilePreset::MaxPerformance200Hz,
                _ => PerformanceProfilePreset::Balanced,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.resource_limiter.apply_preset(preset);
            ok_json(&serde_json::json!({
                "ok": true,
                "limiter": shell.core.resource_limiter.config(),
            }))
        }
        "/api/performance/limiter" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(cfg) = serde_json::from_value::<ResourceLimiterConfig>(body) else {
                return Some(err_json("400 Bad Request", "Invalid ResourceLimiterConfig"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.core.resource_limiter.set_config(cfg) {
                Ok(()) => ok_true(),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/performance/power_policy" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let pol = match body
                .get("policy")
                .and_then(|v| v.as_str())
                .unwrap_or("unplugged")
            {
                "always" => EnergySaverActivationPolicy::AlwaysOn,
                "never" | "off" => EnergySaverActivationPolicy::Off,
                "threshold" => {
                    let pct: u8 = match body.get("percent") {
                        None | Some(serde_json::Value::Null) => 20,
                        Some(v) => match v.as_u64() {
                            Some(n) if n <= 100 => n as u8,
                            _ => {
                                return Some(err_json(
                                    "400 Bad Request",
                                    "Battery threshold percent must be an integer between 0 and 100",
                                ));
                            }
                        },
                    };
                    EnergySaverActivationPolicy::BelowBatteryPercent(pct)
                }
                "follow_os" => EnergySaverActivationPolicy::FollowOsBatterySaver,
                _ => EnergySaverActivationPolicy::OnBatteryOnly,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.power_orchestrator.set_policy(pol);
            let decision = shell.core.power_orchestrator.refresh_and_evaluate();
            ok_json(&serde_json::json!({ "ok": true, "decision": decision }))
        }
        "/api/mullvad/relays_filtered" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let criteria = RelayFilterCriteria {
                country_code: params.get("country").cloned(),
                city: params.get("city").cloned(),
                owned_only: params
                    .get("owned")
                    .is_some_and(|v| v == "1" || v == "true"),
                daita_only: params
                    .get("daita")
                    .is_some_and(|v| v == "1" || v == "true"),
                pq_only: params.get("pq").is_some_and(|v| v == "1" || v == "true"),
                min_speed_gbps: params.get("min_speed").and_then(|v| v.parse().ok()),
                search_query: params.get("q").cloned(),
                obfuscation_mode: None,
            };
            ok_json(&serde_json::json!({
                "relays": shell.core.mullvad_vpn.filtered_relays(&criteria),
                "dns_ip": shell.core.mullvad_vpn.effective_in_tunnel_dns_ipv4(),
            }))
        }
        "/api/mullvad/dns_blocker" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(blocker) = serde_json::from_value::<MullvadDnsContentBlocker>(body) else {
                return Some(err_json("400 Bad Request", "Invalid MullvadDnsContentBlocker"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.mullvad_vpn.set_dns_blocker(blocker);
            ok_json(&serde_json::json!({
                "ok": true,
                "dns_ip": shell.core.mullvad_vpn.effective_in_tunnel_dns_ipv4(),
            }))
        }
        "/api/mullvad/obfuscation" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let mode = match body.get("mode").and_then(|v| v.as_str()).unwrap_or("auto") {
                "off" => ObfuscationMode::Off,
                "udp2tcp" => ObfuscationMode::Udp2Tcp443,
                "shadowsocks" => ObfuscationMode::Shadowsocks,
                _ => ObfuscationMode::Auto,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.mullvad_vpn.set_obfuscation_mode(mode);
            ok_json(&serde_json::json!({ "ok": true, "mode": mode }))
        }
        "/api/mullvad/split_tunnel" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(mut rule) = serde_json::from_value::<SplitTunnelRule>(body) else {
                return Some(err_json("400 Bad Request", "Invalid SplitTunnelRule"));
            };
            let Some(norm_pattern) = crate::server::normalize_safe_domain(&rule.pattern, true)
            else {
                return Some(err_json(
                    "400 Bad Request",
                    "Invalid split-tunnel pattern (wildcards, IP/CIDR literals, localhost, .onion, and local TLDs are disallowed).",
                ));
            };
            rule.pattern = norm_pattern;
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if shell.core.mullvad_vpn.split_tunnel_domain_rules().len() >= 256 {
                return Some(err_json(
                    "400 Bad Request",
                    "Maximum of 256 split-tunnel rules reached.",
                ));
            }
            shell.core.mullvad_vpn.add_split_tunnel_domain_rule(rule);
            ok_true()
        }
        "/api/mullvad/proxy_config" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let profile_id = body
                .get("profile_id")
                .and_then(|v| v.as_str())
                .unwrap_or("default")
                .trim()
                .to_string();
            if profile_id.is_empty()
                || profile_id.len() > 64
                || !profile_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Some(err_json("400 Bad Request", "Invalid proxy profile_id"));
            }
            let Ok(cfg) = serde_json::from_value::<ProxyProfileConfig>(
                body.get("config")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            ) else {
                return Some(err_json("400 Bad Request", "Invalid ProxyProfileConfig"));
            };
            if cfg.bypass_list.len() > 256
                || cfg.bypass_list.iter().any(|e| e.trim() == "*")
            {
                return Some(err_json(
                    "400 Bad Request",
                    "Invalid proxy bypass_list (max 256 entries; wildcard '*' disallowed).",
                ));
            }
            if let Err(err) = cfg.validate() {
                return Some(err_json("400 Bad Request", err));
            }
            let cef_pref = match cfg.try_to_cef_proxy_pref_json() {
                Ok(pref) => pref,
                Err(err) => return Some(err_json("400 Bad Request", err)),
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.mullvad_vpn.set_proxy_config(profile_id, cfg);
            ok_json(&serde_json::json!({ "ok": true, "cef_proxy_pref": cef_pref }))
        }

        // ====================================================================

        _ => return None,
    };
    Some(resp)
}
