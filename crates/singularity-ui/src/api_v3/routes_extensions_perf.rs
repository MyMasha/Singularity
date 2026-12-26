use super::{
    deserialize_field, deserialize_json, err_json, has_control_chars, j_opt_u8_max, jbool, jstr,
    jstr_opt, jstr_or, jstr_vec_bounded, ju64, ok_flag, ok_json, ok_or_bad_req, ok_true,
    resolve_stage_review_allowed_roots_for, try_resp, validate_bounded_str, validate_http_url,
    validate_nonempty_str, validate_slug_id, verify_safe_local_path, ApiRouteModule, RouteContext,
    MAX_STAGE_REVIEW_CRX_BYTES,
};
use crate::extensions::{
    clear_extension_errors, describe_extension_permissions, get_extension_errors,
    parse_edge_addons_id, set_extension_action_badge, set_extension_command_shortcut,
    set_extension_privacy_flags, set_extension_site_access, stage_extension_for_review,
    SiteAccessMode,
};
use crate::roaming_store::unix_now;
use crate::server::HttpResponse;
use singularity_core::{
    EnergySaverActivationPolicy, PerformanceProfilePreset, ResourceLimiterConfig,
    SystemMemorySnapshot,
};
use singularity_net_mullvad::{
    MullvadDnsContentBlocker, ObfuscationMode, ProxyProfileConfig, RelayFilterCriteria,
    SplitTunnelRule,
};

const MAX_USERSCRIPT_SOURCE_BYTES: usize = 512 * 1024;

pub(super) struct ExtensionsPerfRoutes;

impl ApiRouteModule for ExtensionsPerfRoutes {
    fn name(&self) -> &'static str {
        "extensions_perf"
    }

    fn prefixes(&self) -> &'static [&'static str] {
        &[
            "/api/extensions/",
            "/api/userscripts/",
            "/api/pwa/",
            "/api/process/",
            "/api/tabs/",
            "/api/tracing/",
            "/api/devtools/",
            "/api/security/",
            "/api/performance/",
            "/api/mullvad/",
        ]
    }

    fn handle(&self, ctx: &RouteContext<'_>) -> Option<HttpResponse> {
        handle(ctx)
    }
}

fn handle(ctx: &RouteContext<'_>) -> Option<HttpResponse> {
    let resp = match ctx.path {
        // ====================================================================
        // DOMAIN 7: GRANULAR EXTENSIONS, USERSCRIPTS & PWA
        // ====================================================================
        "/api/extensions/site_access" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_slug_id(jstr(&body, "id"), "id", 128, true));
            let mode = match jstr_or(&body, "mode", "on_all_sites") {
                "on_click" => SiteAccessMode::OnClick,
                "on_specific_sites" => SiteAccessMode::OnSpecificSites,
                "on_all_sites" => SiteAccessMode::OnAllSites,
                _ => {
                    return Some(err_json(
                        "400 Bad Request",
                        "Invalid site access mode (expected 'on_click', 'on_specific_sites', or 'on_all_sites')",
                    ));
                }
            };
            let root = ctx.lock_shell().roaming.root_dir().to_path_buf();
            ok_or_bad_req(set_extension_site_access(
                &root,
                id,
                mode,
                jstr_vec_bounded(&body, "allowed_sites", 128, 512),
            ))
        }
        "/api/extensions/privacy_flags" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_slug_id(jstr(&body, "id"), "id", 128, true));
            let root = ctx.lock_shell().roaming.root_dir().to_path_buf();
            ok_or_bad_req(set_extension_privacy_flags(
                &root,
                id,
                body.get("allow_in_incognito").and_then(|v| v.as_bool()),
                body.get("allow_file_urls").and_then(|v| v.as_bool()),
                body.get("allow_user_scripts").and_then(|v| v.as_bool()),
            ))
        }
        "/api/extensions/shortcut" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_slug_id(jstr(&body, "id"), "id", 128, true));
            let command = try_resp!(validate_nonempty_str(jstr(&body, "command"), "command", 128));
            let shortcut = jstr_opt(&body, "shortcut")
                .map(|s| validate_bounded_str(s, "shortcut", 64, false))
                .transpose();
            let shortcut = try_resp!(shortcut).map(String::from);
            let root = ctx.lock_shell().roaming.root_dir().to_path_buf();
            ok_or_bad_req(set_extension_command_shortcut(&root, id, command, shortcut))
        }
        "/api/extensions/errors" => {
            let id = try_resp!(validate_slug_id(ctx.param("id"), "id", 128, true));
            let root = ctx.lock_shell().roaming.root_dir().to_path_buf();
            ok_json(&serde_json::json!({
                "errors": get_extension_errors(&root, id)
            }))
        }
        "/api/extensions/errors_clear" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_slug_id(jstr(&body, "id"), "id", 128, true));
            let root = ctx.lock_shell().roaming.root_dir().to_path_buf();
            ok_or_bad_req(clear_extension_errors(&root, id))
        }
        "/api/extensions/badge" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_slug_id(jstr(&body, "id"), "id", 128, true));
            let text = try_resp!(validate_bounded_str(jstr(&body, "text"), "text", 32, false));
            let bg_color = match jstr_opt(&body, "bg_color")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw_color) => {
                    let s = try_resp!(validate_bounded_str(raw_color, "bg_color", 32, false));
                    if !singularity_browser_data::appearance::theme::is_valid_hex_color(s) {
                        return Some(err_json(
                            "400 Bad Request",
                            "Invalid bg_color: expected strict CSS hex color (#RGB, #RGBA, #RRGGBB, or #RRGGBBAA)",
                        ));
                    }
                    Some(s.to_string())
                }
                None => None,
            };
            let root = ctx.lock_shell().roaming.root_dir().to_path_buf();
            ok_or_bad_req(set_extension_action_badge(
                &root,
                id,
                text.to_string(),
                bg_color,
            ))
        }
        "/api/extensions/stage_review" => {
            let body = try_resp!(ctx.post_json());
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
                let roaming_root = ctx.lock_shell().roaming.root_dir().to_path_buf();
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
                let perms = jstr_vec_bounded(&body, "permissions", 256, 256);
                let hosts = jstr_vec_bounded(&body, "host_permissions", 256, 256);
                ok_json(&serde_json::json!({
                    "warnings": describe_extension_permissions(&perms, &hosts)
                }))
            }
        }
        "/api/extensions/parse_edge_id" => {
            let input = ctx.param("input");
            if input.len() > 2048 || has_control_chars(input) {
                return Some(err_json("400 Bad Request", "Invalid Edge Add-ons input"));
            }
            ok_json(&serde_json::json!({
                "id": parse_edge_addons_id(input)
            }))
        }
        "/api/userscripts/list" => {
            let mut shell = ctx.lock_shell();
            ok_json(&serde_json::json!({ "scripts": shell.userscripts().list() }))
        }
        "/api/userscripts/install" => {
            let body = try_resp!(ctx.post_json());
            let source = jstr(&body, "source");
            if source.trim().is_empty() || source.len() > MAX_USERSCRIPT_SOURCE_BYTES {
                return Some(err_json(
                    "400 Bad Request",
                    "Missing or oversized userscript source",
                ));
            }
            let mut shell = ctx.lock_shell();
            match shell.userscripts().install_source(source) {
                Ok(rec) => ok_json(&serde_json::json!({ "ok": true, "script": rec })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/userscripts/toggle" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_nonempty_str(jstr(&body, "id"), "id", 128));
            let mut shell = ctx.lock_shell();
            ok_or_bad_req(shell.userscripts().set_enabled(id, jbool(&body, "enabled", true)))
        }
        "/api/userscripts/delete" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_nonempty_str(jstr(&body, "id"), "id", 128));
            let mut shell = ctx.lock_shell();
            match shell.userscripts().remove(id) {
                Ok(removed) => ok_flag(removed),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/pwa/list" => {
            let mut shell = ctx.lock_shell();
            ok_json(&serde_json::json!({ "apps": shell.pwas().list() }))
        }
        "/api/pwa/install" => {
            let body = try_resp!(ctx.post_json());
            let url = try_resp!(validate_http_url(
                jstr(&body, "url"),
                2048,
                "Invalid PWA URL: only http:// and https:// URLs are allowed",
            ));
            let title = try_resp!(validate_bounded_str(
                jstr_or(&body, "title", "Singularity App"),
                "title",
                128,
                false,
            ));
            let theme_color = match jstr_opt(&body, "theme_color")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw_color) => {
                    let s = try_resp!(validate_bounded_str(raw_color, "theme_color", 32, false));
                    if !singularity_browser_data::appearance::theme::is_valid_hex_color(s) {
                        return Some(err_json(
                            "400 Bad Request",
                            "Invalid theme_color: expected strict CSS hex color (#RGB, #RGBA, #RRGGBB, or #RRGGBBAA)",
                        ));
                    }
                    Some(s)
                }
                None => None,
            };
            let mut shell = ctx.lock_shell();
            match shell.pwas().install_site_as_app(url, title, theme_color) {
                Ok(app) => ok_json(&serde_json::json!({ "ok": true, "app": app })),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/pwa/uninstall" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_nonempty_str(jstr(&body, "id"), "id", 128));
            let mut shell = ctx.lock_shell();
            match shell.pwas().uninstall(id) {
                Ok(removed) => ok_flag(removed),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/pwa/launch" => {
            let body = try_resp!(ctx.post_json());
            let raw_id = jstr_opt(&body, "id")
                .or_else(|| jstr_opt(&body, "app_id"))
                .unwrap_or("");
            let id = try_resp!(validate_nonempty_str(raw_id, "id", 128));
            let mut shell = ctx.lock_shell();
            match shell.pwas().get(id) {
                Some(app) => ok_json(&serde_json::json!({
                    "ok": true,
                    "app": app,
                    "start_url": app.manifest.start_url,
                })),
                None => err_json("404 Not Found", "Installed PWA not found"),
            }
        }
        "/api/process/action" => {
            let body = try_resp!(ctx.post_json());
            let pid = ju64(&body, "pid", 0);
            if pid == 0 {
                return Some(err_json("400 Bad Request", "Invalid or missing pid"));
            }
            let action = jstr(&body, "action").trim();
            let mut shell = ctx.lock_shell();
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
            let body = try_resp!(ctx.post_json());
            let tab_id = body
                .get("tab_id")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .unwrap_or(0);
            if tab_id == 0 {
                return Some(err_json("400 Bad Request", "Invalid or missing tab_id"));
            }
            let mut shell = ctx.lock_shell();
            let core = &mut shell.core;
            let discarded = core.tab_manager.discard_tab_with_reclaimed_ram(
                tab_id,
                48 * 1024 * 1024,
                &core.chromium_bridge,
            );
            ok_json(&serde_json::json!({ "ok": discarded, "tab_id": tab_id }))
        }
        "/api/tracing/toggle" => {
            let _body = try_resp!(ctx.post_json());
            err_json(
                "501 Not Implemented",
                "Tracing toggle is not implemented in this build",
            )
        }
        "/api/devtools/inspect" => {
            let body = try_resp!(ctx.post_json());
            let _target_id = try_resp!(validate_nonempty_str(
                jstr(&body, "target_id"),
                "target_id",
                128
            ));
            err_json(
                "501 Not Implemented",
                "DevTools inspect endpoint is not implemented in this build",
            )
        }
        "/api/security/cert_bypass" | "/api/security/allow_http_once" => {
            let body = try_resp!(ctx.post_json());
            let host = jstr(&body, "host").trim();
            let url = jstr(&body, "url").trim();
            let indicator: String = if !url.is_empty() {
                try_resp!(validate_http_url(
                    url,
                    2048,
                    "Invalid security exception URL (must be http:// or https://)",
                ))
                .to_string()
            } else if !host.is_empty() {
                if host.len() > 255 || has_control_chars(host) || host.contains('*') {
                    return Some(err_json("400 Bad Request", "Invalid host"));
                }
                let bare_ip = host.trim_start_matches('[').trim_end_matches(']');
                if let Some(norm) = crate::server::normalize_safe_domain(host, false) {
                    norm
                } else if bare_ip.parse::<std::net::IpAddr>().is_ok() {
                    bare_ip.to_string()
                } else {
                    return Some(err_json("400 Bad Request", "Invalid host"));
                }
            } else {
                return Some(err_json("400 Bad Request", "Missing host or url"));
            };
            // Keep cert_bypass, allow_http_once, and threat_guard strictly disjoint:
            // never add cert_bypass or allow_http_once grants into threat_guard/adblock_cache.
            let scope = if ctx.path == "/api/security/cert_bypass" {
                super::record_cert_bypass_exception(&indicator);
                "session"
            } else {
                super::record_allow_http_once_exception(&indicator);
                "once"
            };
            ok_json(&serde_json::json!({
                "ok": true,
                "scope": scope,
                "host": host,
                "url": url,
            }))
        }

        // ====================================================================
        // DOMAIN 1 & 9: TABS ORGANIZER, PERFORMANCE, LIMITERS, POWER, MULLVAD
        // ====================================================================
        "/api/tabs/organize_suggest" => {
            let shell = ctx.lock_shell();
            let tabs = shell.core.tab_manager.tabs();
            ok_json(&serde_json::json!({
                "suggested_groups": singularity_core::suggest_domain_groups(tabs, 2),
                "duplicates": singularity_core::find_duplicate_tabs(tabs),
            }))
        }
        "/api/performance/status" => {
            let mem = SystemMemorySnapshot::capture();
            let (
                limiter,
                power,
                telemetry,
                power_saver_mode,
                power_saver_policy,
                health,
                reclaimed_ram_bytes,
                cache_bytes,
            ) = {
                let mut shell = ctx.lock_shell();
                let power = shell.sync_power_saver_runtime();
                let telemetry = shell.core.power_orchestrator.last_telemetry();
                let health = shell.core.health_detector.evaluate_health();
                let (_, _, cache_bytes) = shell.core.asset_cache.stats();
                (
                    shell.core.resource_limiter.config().clone(),
                    power,
                    telemetry,
                    shell.roaming.profile.power_saver_mode,
                    shell.roaming.profile.power_saver_policy.clone(),
                    health,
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
                "limiter": limiter,
                "power": power,
                "telemetry": telemetry,
                "power_saver_mode": power_saver_mode,
                "power_saver_policy": power_saver_policy,
                "memory": mem,
                "health": health,
                "reclaimed_ram_bytes": reclaimed_ram_bytes,
                "cache_bytes": cache_bytes,
                "ram_cache_bytes": ram_cache_bytes,
            }))
        }
        "/api/performance/profile" => {
            let body = try_resp!(ctx.post_json());
            let preset = match jstr_or(&body, "preset", "balanced") {
                "balanced" => PerformanceProfilePreset::Balanced,
                "eco" | "battery" => PerformanceProfilePreset::EcoEfficiency,
                "gaming" => PerformanceProfilePreset::GamingMode,
                "ultra" | "max" => PerformanceProfilePreset::MaxPerformance200Hz,
                _ => {
                    return Some(err_json(
                        "400 Bad Request",
                        "Unsupported performance preset",
                    ));
                }
            };
            let mut shell = ctx.lock_shell();
            shell.core.resource_limiter.apply_preset(preset);
            match preset {
                PerformanceProfilePreset::EcoEfficiency => {
                    shell.roaming.profile.power_saver_mode = true;
                }
                PerformanceProfilePreset::GamingMode
                | PerformanceProfilePreset::MaxPerformance200Hz => {
                    shell.roaming.profile.power_saver_mode = false;
                }
                PerformanceProfilePreset::Balanced | PerformanceProfilePreset::Custom => {}
            }
            let power = shell.sync_power_saver_runtime();
            shell.roaming.schedule_save_profile();
            ok_json(&serde_json::json!({
                "ok": true,
                "limiter": shell.core.resource_limiter.config(),
                "power_saver_mode": shell.roaming.profile.power_saver_mode,
                "power": power,
            }))
        }
        "/api/performance/limiter" => {
            let body = try_resp!(ctx.post_json());
            let cfg: ResourceLimiterConfig =
                try_resp!(deserialize_json(body, "Invalid ResourceLimiterConfig"));
            let mut shell = ctx.lock_shell();
            ok_or_bad_req(shell.core.resource_limiter.set_config(cfg))
        }
        "/api/performance/power_policy" => {
            let body = try_resp!(ctx.post_json());
            let pol_raw = jstr_or(&body, "policy", "unplugged");
            let pol = if pol_raw == "threshold" {
                let pct = try_resp!(j_opt_u8_max(
                    &body,
                    "percent",
                    20,
                    100,
                    "Battery threshold percent must be an integer between 0 and 100",
                ));
                EnergySaverActivationPolicy::BelowBatteryPercent(pct)
            } else if let Some(parsed) = EnergySaverActivationPolicy::from_key(pol_raw) {
                parsed
            } else {
                return Some(err_json("400 Bad Request", "Unsupported power policy"));
            };
            let mut shell = ctx.lock_shell();
            shell.roaming.profile.power_saver_policy = pol.as_key();
            shell.core.power_orchestrator.set_policy(pol);
            let decision = shell.sync_power_saver_runtime();
            let telemetry = shell.core.power_orchestrator.last_telemetry();
            shell.roaming.schedule_save_profile();
            ok_json(&serde_json::json!({
                "ok": true,
                "policy": shell.roaming.profile.power_saver_policy,
                "decision": decision,
                "telemetry": telemetry,
            }))
        }
        "/api/mullvad/relays_filtered" => {
            let shell = ctx.lock_shell();
            let criteria = RelayFilterCriteria {
                country_code: ctx.params.get("country").cloned(),
                city: ctx.params.get("city").cloned(),
                owned_only: ctx.param_flag("owned"),
                daita_only: ctx.param_flag("daita"),
                pq_only: ctx.param_flag("pq"),
                min_speed_gbps: ctx.params.get("min_speed").and_then(|v| v.parse().ok()),
                search_query: ctx.params.get("q").cloned(),
                obfuscation_mode: None,
            };
            ok_json(&serde_json::json!({
                "relays": shell.core.mullvad_vpn.filtered_relays(&criteria),
                "dns_ip": shell.core.mullvad_vpn.effective_in_tunnel_dns_ipv4(),
            }))
        }
        "/api/mullvad/dns_blocker" => {
            let body = try_resp!(ctx.post_json());
            let blocker: MullvadDnsContentBlocker =
                try_resp!(deserialize_json(body, "Invalid MullvadDnsContentBlocker"));
            let mut shell = ctx.lock_shell();
            shell.core.mullvad_vpn.set_dns_blocker(blocker);
            ok_json(&serde_json::json!({
                "ok": true,
                "dns_ip": shell.core.mullvad_vpn.effective_in_tunnel_dns_ipv4(),
            }))
        }
        "/api/mullvad/obfuscation" => {
            let body = try_resp!(ctx.post_json());
            let mode = match jstr_or(&body, "mode", "auto") {
                "auto" => ObfuscationMode::Auto,
                "off" => ObfuscationMode::Off,
                "udp2tcp" => ObfuscationMode::Udp2Tcp443,
                "shadowsocks" => ObfuscationMode::Shadowsocks,
                _ => {
                    return Some(err_json(
                        "400 Bad Request",
                        "Unsupported Mullvad obfuscation mode",
                    ));
                }
            };
            ctx.lock_shell().core.mullvad_vpn.set_obfuscation_mode(mode);
            ok_json(&serde_json::json!({ "ok": true, "mode": mode }))
        }
        "/api/mullvad/split_tunnel" => {
            let body = try_resp!(ctx.post_json());
            let mut rule: SplitTunnelRule =
                try_resp!(deserialize_json(body, "Invalid SplitTunnelRule"));
            let Some(norm_pattern) = crate::server::normalize_safe_domain(&rule.pattern, true)
            else {
                return Some(err_json(
                    "400 Bad Request",
                    "Invalid split-tunnel pattern (wildcards, IP/CIDR literals, localhost, .onion, and local TLDs are disallowed).",
                ));
            };
            rule.pattern = norm_pattern;
            let mut shell = ctx.lock_shell();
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
            let body = try_resp!(ctx.post_json());
            let profile_id = try_resp!(validate_slug_id(
                jstr_or(&body, "profile_id", "default"),
                "profile_id",
                64,
                false,
            ));
            let cfg: ProxyProfileConfig =
                try_resp!(deserialize_field(&body, "config", "Invalid ProxyProfileConfig"));
            let is_catchall_bypass = |raw: &str| -> bool {
                let t = raw.trim();
                t.is_empty()
                    || t.eq_ignore_ascii_case("<all>")
                    || t == "0.0.0.0/0"
                    || t == "::/0"
                    || t.ends_with("/0")
                    || t.bytes().all(|b| matches!(b, b'*' | b'.' | b'?'))
            };
            if cfg.bypass_list.len() > 256 || cfg.bypass_list.iter().any(|e| is_catchall_bypass(e)) {
                return Some(err_json(
                    "400 Bad Request",
                    "Invalid proxy bypass_list (max 256 entries; catch-all wildcards and /0 CIDRs disallowed).",
                ));
            }
            if let Err(err) = cfg.validate() {
                return Some(err_json("400 Bad Request", err));
            }
            let cef_pref = match cfg.try_to_cef_proxy_pref_json() {
                Ok(pref) => pref,
                Err(err) => return Some(err_json("400 Bad Request", err)),
            };
            ctx.lock_shell()
                .core
                .mullvad_vpn
                .set_proxy_config(profile_id.to_string(), cfg);
            ok_json(&serde_json::json!({ "ok": true, "cef_proxy_pref": cef_pref }))
        }

        _ => return None,
    };
    Some(resp)
}
