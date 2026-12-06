use super::{
    err_json, jbool, jstr, jstr_opt, jstr_or, jstr_vec, ju64, lock_shell, ok_flag, ok_json,
    ok_true, param_flag, param_str, post_body, resolve_stage_review_allowed_roots_for,
    verify_safe_local_path, MAX_STAGE_REVIEW_CRX_BYTES,
};
use crate::extensions::{
    clear_extension_errors, describe_extension_permissions, get_extension_errors,
    parse_edge_addons_id, set_extension_action_badge, set_extension_command_shortcut,
    set_extension_privacy_flags, set_extension_site_access, stage_extension_for_review,
    SiteAccessMode,
};
use crate::roaming_store::unix_now;
use crate::server::{HttpResponse, ParsedHttpRequest, ServerConfig};
use crate::shell::SingularityBrowserShell;
use singularity_core::{
    EnergySaverActivationPolicy, PerformanceProfilePreset, ResourceLimiterConfig,
    SystemMemorySnapshot,
};
use singularity_net_mullvad::{
    MullvadDnsContentBlocker, ObfuscationMode, ProxyProfileConfig, RelayFilterCriteria,
    SplitTunnelRule,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

fn ok_or_bad_req(res: Result<(), impl AsRef<str>>) -> HttpResponse {
    match res {
        Ok(()) => ok_true(),
        Err(e) => err_json("400 Bad Request", e),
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
        // DOMAIN 7: GRANULAR EXTENSIONS, USERSCRIPTS & PWA
        // ====================================================================
        "/api/extensions/site_access" => {
            let body = post_body!(req);
            let mode = match jstr_or(&body, "mode", "on_all_sites") {
                "on_click" => SiteAccessMode::OnClick,
                "on_specific_sites" => SiteAccessMode::OnSpecificSites,
                _ => SiteAccessMode::OnAllSites,
            };
            let root = lock_shell(shell_mutex).roaming.root_dir().to_path_buf();
            ok_or_bad_req(set_extension_site_access(
                &root,
                jstr(&body, "id"),
                mode,
                jstr_vec(&body, "allowed_sites"),
            ))
        }
        "/api/extensions/privacy_flags" => {
            let body = post_body!(req);
            let root = lock_shell(shell_mutex).roaming.root_dir().to_path_buf();
            ok_or_bad_req(set_extension_privacy_flags(
                &root,
                jstr(&body, "id"),
                body.get("allow_in_incognito").and_then(|v| v.as_bool()),
                body.get("allow_file_urls").and_then(|v| v.as_bool()),
                body.get("allow_user_scripts").and_then(|v| v.as_bool()),
            ))
        }
        "/api/extensions/shortcut" => {
            let body = post_body!(req);
            let root = lock_shell(shell_mutex).roaming.root_dir().to_path_buf();
            ok_or_bad_req(set_extension_command_shortcut(
                &root,
                jstr(&body, "id"),
                jstr(&body, "command"),
                jstr_opt(&body, "shortcut").map(String::from),
            ))
        }
        "/api/extensions/errors" => {
            let root = lock_shell(shell_mutex).roaming.root_dir().to_path_buf();
            ok_json(&serde_json::json!({
                "errors": get_extension_errors(&root, param_str(params, "id"))
            }))
        }
        "/api/extensions/errors_clear" => {
            let body = post_body!(req);
            let root = lock_shell(shell_mutex).roaming.root_dir().to_path_buf();
            ok_or_bad_req(clear_extension_errors(&root, jstr(&body, "id")))
        }
        "/api/extensions/badge" => {
            let body = post_body!(req);
            let root = lock_shell(shell_mutex).roaming.root_dir().to_path_buf();
            ok_or_bad_req(set_extension_action_badge(
                &root,
                jstr(&body, "id"),
                jstr(&body, "text").to_string(),
                jstr_opt(&body, "bg_color").map(String::from),
            ))
        }
        "/api/extensions/stage_review" => {
            let body = post_body!(req);
            if let Some(p) = jstr_opt(&body, "path") {
                let canon_target = match verify_safe_local_path(
                    p,
                    true,
                    Some(1024),
                    Some(MAX_STAGE_REVIEW_CRX_BYTES),
                ) {
                    Ok(c) => c,
                    Err(e) => return Some(err_json("400 Bad Request", e)),
                };
                let roaming_root = lock_shell(shell_mutex).roaming.root_dir().to_path_buf();
                if !resolve_stage_review_allowed_roots_for(&roaming_root)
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
                let perms = jstr_vec(&body, "permissions");
                let hosts = jstr_vec(&body, "host_permissions");
                ok_json(&serde_json::json!({
                    "warnings": describe_extension_permissions(&perms, &hosts)
                }))
            }
        }
        "/api/extensions/parse_edge_id" => ok_json(&serde_json::json!({
            "id": parse_edge_addons_id(param_str(params, "input"))
        })),
        "/api/userscripts/list" => {
            let shell = lock_shell(shell_mutex);
            ok_json(&serde_json::json!({ "scripts": shell.userscripts.list() }))
        }
        "/api/userscripts/install" => {
            let body = post_body!(req);
            let mut shell = lock_shell(shell_mutex);
            match shell.userscripts.install_source(jstr(&body, "source")) {
                Ok(rec) => ok_json(&serde_json::json!({ "ok": true, "script": rec })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/userscripts/toggle" => {
            let body = post_body!(req);
            let mut shell = lock_shell(shell_mutex);
            ok_or_bad_req(
                shell
                    .userscripts
                    .set_enabled(jstr(&body, "id"), jbool(&body, "enabled", true)),
            )
        }
        "/api/userscripts/delete" => {
            let body = post_body!(req);
            let mut shell = lock_shell(shell_mutex);
            match shell.userscripts.remove(jstr(&body, "id")) {
                Ok(removed) => ok_flag(removed),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/pwa/list" => {
            let shell = lock_shell(shell_mutex);
            ok_json(&serde_json::json!({ "apps": shell.pwas.list() }))
        }
        "/api/pwa/install" => {
            let body = post_body!(req);
            let mut shell = lock_shell(shell_mutex);
            match shell.pwas.install_site_as_app(
                jstr(&body, "url"),
                jstr_or(&body, "title", "Singularity App"),
                jstr_opt(&body, "theme_color"),
            ) {
                Ok(app) => ok_json(&serde_json::json!({ "ok": true, "app": app })),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/pwa/uninstall" => {
            let body = post_body!(req);
            let mut shell = lock_shell(shell_mutex);
            match shell.pwas.uninstall(jstr(&body, "id")) {
                Ok(removed) => ok_flag(removed),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/pwa/launch" => {
            let body = post_body!(req);
            let id = jstr_opt(&body, "id")
                .or_else(|| jstr_opt(&body, "app_id"))
                .unwrap_or("");
            let shell = lock_shell(shell_mutex);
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
            let body = post_body!(req);
            let pid = ju64(&body, "pid", 0);
            let action = jstr(&body, "action");
            let mut shell = lock_shell(shell_mutex);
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
            let body = post_body!(req);
            let tab_id = body
                .get("tab_id")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .unwrap_or(0);
            let mut shell = lock_shell(shell_mutex);
            let core = &mut shell.core;
            let discarded = core.tab_manager.discard_tab_with_reclaimed_ram(
                tab_id,
                48 * 1024 * 1024,
                &core.chromium_bridge,
            );
            ok_json(&serde_json::json!({ "ok": discarded, "tab_id": tab_id }))
        }
        "/api/tracing/toggle" => {
            let body = post_body!(req);
            ok_json(&serde_json::json!({ "ok": true, "active": jbool(&body, "active", false) }))
        }
        "/api/devtools/inspect" => {
            let body = post_body!(req);
            let target_id = jstr(&body, "target_id").trim();
            if target_id.is_empty() {
                return Some(err_json("400 Bad Request", "Missing target_id"));
            }
            ok_json(&serde_json::json!({ "ok": true, "target_id": target_id }))
        }
        "/api/security/cert_bypass" | "/api/security/allow_http_once" => {
            let body = post_body!(req);
            let host = jstr(&body, "host").trim();
            let url = jstr(&body, "url").trim();
            let indicator = if !url.is_empty() { url } else { host };
            if indicator.is_empty() {
                return Some(err_json("400 Bad Request", "Missing host or url"));
            }
            lock_shell(shell_mutex)
                .core
                .threat_guard
                .add_session_exception(indicator);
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
            let shell = lock_shell(shell_mutex);
            let tabs = shell.core.tab_manager.tabs();
            ok_json(&serde_json::json!({
                "suggested_groups": singularity_core::suggest_domain_groups(tabs, 2),
                "duplicates": singularity_core::find_duplicate_tabs(tabs),
            }))
        }
        "/api/performance/status" => {
            let mem = SystemMemorySnapshot::capture();
            let (limiter, power, health, reclaimed_ram_bytes, cache_bytes) = {
                let mut shell = lock_shell(shell_mutex);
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
            let body = post_body!(req);
            let preset = match jstr_or(&body, "preset", "balanced") {
                "eco" | "battery" => PerformanceProfilePreset::EcoEfficiency,
                "gaming" => PerformanceProfilePreset::GamingMode,
                "ultra" | "max" => PerformanceProfilePreset::MaxPerformance200Hz,
                _ => PerformanceProfilePreset::Balanced,
            };
            let mut shell = lock_shell(shell_mutex);
            shell.core.resource_limiter.apply_preset(preset);
            ok_json(&serde_json::json!({
                "ok": true,
                "limiter": shell.core.resource_limiter.config(),
            }))
        }
        "/api/performance/limiter" => {
            let body = post_body!(req);
            let Ok(cfg) = serde_json::from_value::<ResourceLimiterConfig>(body) else {
                return Some(err_json("400 Bad Request", "Invalid ResourceLimiterConfig"));
            };
            let mut shell = lock_shell(shell_mutex);
            ok_or_bad_req(shell.core.resource_limiter.set_config(cfg))
        }
        "/api/performance/power_policy" => {
            let body = post_body!(req);
            let pol = match jstr_or(&body, "policy", "unplugged") {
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
            let mut shell = lock_shell(shell_mutex);
            shell.core.power_orchestrator.set_policy(pol);
            let decision = shell.core.power_orchestrator.refresh_and_evaluate();
            ok_json(&serde_json::json!({ "ok": true, "decision": decision }))
        }
        "/api/mullvad/relays_filtered" => {
            let shell = lock_shell(shell_mutex);
            let criteria = RelayFilterCriteria {
                country_code: params.get("country").cloned(),
                city: params.get("city").cloned(),
                owned_only: param_flag(params, "owned"),
                daita_only: param_flag(params, "daita"),
                pq_only: param_flag(params, "pq"),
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
            let body = post_body!(req);
            let Ok(blocker) = serde_json::from_value::<MullvadDnsContentBlocker>(body) else {
                return Some(err_json("400 Bad Request", "Invalid MullvadDnsContentBlocker"));
            };
            let mut shell = lock_shell(shell_mutex);
            shell.core.mullvad_vpn.set_dns_blocker(blocker);
            ok_json(&serde_json::json!({
                "ok": true,
                "dns_ip": shell.core.mullvad_vpn.effective_in_tunnel_dns_ipv4(),
            }))
        }
        "/api/mullvad/obfuscation" => {
            let body = post_body!(req);
            let mode = match jstr_or(&body, "mode", "auto") {
                "off" => ObfuscationMode::Off,
                "udp2tcp" => ObfuscationMode::Udp2Tcp443,
                "shadowsocks" => ObfuscationMode::Shadowsocks,
                _ => ObfuscationMode::Auto,
            };
            lock_shell(shell_mutex)
                .core
                .mullvad_vpn
                .set_obfuscation_mode(mode);
            ok_json(&serde_json::json!({ "ok": true, "mode": mode }))
        }
        "/api/mullvad/split_tunnel" => {
            let body = post_body!(req);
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
            let mut shell = lock_shell(shell_mutex);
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
            let body = post_body!(req);
            let profile_id = jstr_or(&body, "profile_id", "default").trim();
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
            if cfg.bypass_list.len() > 256 || cfg.bypass_list.iter().any(|e| e.trim() == "*") {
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
            lock_shell(shell_mutex)
                .core
                .mullvad_vpn
                .set_proxy_config(profile_id.to_string(), cfg);
            ok_json(&serde_json::json!({ "ok": true, "cef_proxy_pref": cef_pref }))
        }

        _ => return None,
    };
    Some(resp)
}
