use super::{
    deserialize_field, deserialize_json, err_json, has_control_chars, j_opt_finite_f64, jbool,
    jstr, jstr_opt, jstr_or, jstr_vec_bounded, ok_json, ok_true, try_resp, validate_bounded_str,
    validate_http_url, validate_nonempty_str, validate_slug_id, ApiRouteModule, RouteContext,
};
use crate::keybinds::{CommandChain, KeymapPreset};
use crate::profiles::{
    ContainerTabProfile, CustomThemeManifest, SiteBoostRule, WebPanelConfig, WorkspaceRecord,
};
use crate::roaming_store::{is_valid_theme_id, unix_now, PersistedSyncChainRecord};
use crate::server::HttpResponse;
use crate::shell::SingularityBrowserShell;
use singularity_sync::{SingularitySyncEngine, SyncCollectionKind};
use singularity_translate::TranslationPrefs;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use zeroize::Zeroizing;

const MAX_TRANSLATE_TEXT_BYTES: usize = 256 * 1024;
const MAX_TRANSLATE_SEGMENTS: usize = 500;
const MAX_SAVED_THEMES: usize = 64;
const MAX_SITE_BOOSTS: usize = 256;
const MAX_WEB_PANELS: usize = 64;
const MAX_WORKSPACES: usize = 64;
const MAX_WORKSPACE_TABS: usize = 512;
const MAX_WORKSPACE_GROUPS: usize = 64;
const MAX_WORKSPACE_ROUTING_DOMAINS: usize = 64;

fn effective_bindings_map(shell: &SingularityBrowserShell) -> HashMap<String, String> {
    shell
        .keybinds
        .effective_bindings()
        .into_iter()
        .map(|(k, v)| (k, v.to_canonical_string()))
        .collect()
}

fn store_sync_chain(
    shell: &mut SingularityBrowserShell,
    engine: SingularitySyncEngine,
    permanent_words: &Zeroizing<String>,
    device_name: &str,
    now: u64,
) -> Result<(), String> {
    if shell.private_browsing_active {
        return Err("Sync chain cannot be modified in private browsing mode".to_string());
    }
    let record = PersistedSyncChainRecord {
        permanent_phrase: permanent_words.as_str().to_string(),
        device_name: device_name.to_string(),
        platform: std::env::consts::OS.to_string(),
        created_unix: now,
        state: Some(engine.export_persisted_state()),
    };
    shell.roaming.save_sync_chain(&record)?;
    shell.sync_engine = Some(engine);
    Ok(())
}

pub(super) struct WorkspaceSyncRoutes;

impl ApiRouteModule for WorkspaceSyncRoutes {
    fn name(&self) -> &'static str {
        "workspace_sync"
    }

    fn prefixes(&self) -> &'static [&'static str] {
        &[
            "/api/profiles/",
            "/api/containers/",
            "/api/workspaces/",
            "/api/palette/",
            "/api/keybinds/",
            "/api/command_chains/",
            "/api/gestures/",
            "/api/customization/",
            "/api/translate/",
            "/api/sync/",
        ]
    }

    fn handle(&self, ctx: &RouteContext<'_>) -> Option<HttpResponse> {
        handle(ctx)
    }
}

fn handle(ctx: &RouteContext<'_>) -> Option<HttpResponse> {
    let resp = match ctx.path {
        // DOMAIN 10: PROFILES, CONTAINERS, WORKSPACES, PALETTE, KEYBINDS, CHAINS,
        // GESTURES, CUSTOMIZATION, OFFLINE TRANSLATE & ZERO-KNOWLEDGE P2P SYNC
        // ====================================================================
        "/api/profiles/list" => ok_json(ctx.lock_shell().profiles()),
        "/api/profiles/create" => {
            let body = try_resp!(ctx.post_json());
            let id = match jstr_opt(&body, "id").map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw_id) => Some(try_resp!(validate_slug_id(raw_id, "id", 64, false))),
                None => None,
            };
            let name = try_resp!(validate_bounded_str(
                jstr_or(&body, "name", "Profile").trim(),
                "name",
                64,
                false,
            ));
            let name = if name.is_empty() { "Profile" } else { name };
            let avatar = try_resp!(validate_bounded_str(
                jstr_or(&body, "avatar", "cosmic-orb"),
                "avatar",
                64,
                false,
            ));
            let color = try_resp!(validate_bounded_str(
                jstr_or(&body, "color", "#7C3AED"),
                "color",
                32,
                false,
            ));
            if !singularity_browser_data::appearance::theme::is_valid_hex_color(color) {
                return Some(err_json(
                    "400 Bad Request",
                    "Invalid color: expected strict CSS hex color (#RGB, #RGBA, #RRGGBB, or #RRGGBBAA)",
                ));
            }
            let theme = jstr_opt(&body, "theme_id")
                .filter(|t| is_valid_theme_id(t))
                .unwrap_or("singularity");
            let res = {
                let mut shell = ctx.lock_shell();
                shell
                    .profiles()
                    .create_profile(id, name, avatar, color, theme)
                    .map(|prof| (prof, shell.take_profiles_saver()))
            };
            match res {
                Ok((prof, save_fn)) => {
                    super::invalidate_omnibox_mirror();
                    save_fn();
                    ok_json(&serde_json::json!({ "ok": true, "profile": prof }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/profiles/switch" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_nonempty_str(
                jstr_or(&body, "id", "default"),
                "id",
                64
            ));
            let res = {
                let mut shell = ctx.lock_shell();
                shell
                    .profiles()
                    .switch_profile(id)
                    .cloned()
                    .map(|prof| (prof, shell.take_profiles_saver()))
            };
            match res {
                Ok((prof, save_fn)) => {
                    super::invalidate_omnibox_mirror();
                    save_fn();
                    ok_json(&serde_json::json!({ "ok": true, "profile": prof }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/containers/list" => ok_json(ctx.lock_shell().containers()),
        "/api/containers/upsert" => {
            let body = try_resp!(ctx.post_json());
            let container: ContainerTabProfile =
                try_resp!(deserialize_json(body, "Invalid ContainerTabProfile"));
            try_resp!(validate_nonempty_str(&container.id, "id", 128));
            let res = {
                let mut shell = ctx.lock_shell();
                shell
                    .containers()
                    .upsert_custom(container)
                    .map(|()| shell.take_containers_saver())
            };
            match res {
                Ok(save_fn) => {
                    save_fn();
                    ok_true()
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/workspaces/list" => ok_json(ctx.lock_shell().workspaces()),
        "/api/workspaces/upsert" => {
            let body = try_resp!(ctx.post_json());
            let ws: WorkspaceRecord = try_resp!(deserialize_json(body, "Invalid WorkspaceRecord"));
            try_resp!(validate_nonempty_str(&ws.id, "id", 128));
            try_resp!(validate_bounded_str(&ws.name, "name", 128, false));
            try_resp!(validate_bounded_str(&ws.icon, "icon", 64, false));
            if !singularity_browser_data::appearance::theme::is_valid_hex_color(&ws.accent_hex) {
                return Some(err_json(
                    "400 Bad Request",
                    "Invalid workspace accent_hex: expected strict CSS hex color",
                ));
            }
            if ws.tabs.len() > MAX_WORKSPACE_TABS
                || ws.groups.len() > MAX_WORKSPACE_GROUPS
                || ws.routing_domains.len() > MAX_WORKSPACE_ROUTING_DOMAINS
            {
                return Some(err_json(
                    "400 Bad Request",
                    "Workspace exceeds maximum tabs, groups, or routing_domains limit",
                ));
            }
            for tab in &ws.tabs {
                let turl = tab.url.trim();
                if turl.is_empty() || turl.eq_ignore_ascii_case("about:blank") {
                    continue;
                }
                let is_internal = turl
                    .get(..14)
                    .is_some_and(|p| p.eq_ignore_ascii_case("singularity://"))
                    && !has_control_chars(turl)
                    && turl.len() <= 2048;
                let is_http = turl.len() <= 4096
                    && !has_control_chars(turl)
                    && crate::server::parse_http_url_authority(turl).is_ok();
                if !is_internal && !is_http {
                    return Some(err_json(
                        "400 Bad Request",
                        "Invalid workspace tab URL: only http://, https://, singularity://, or about:blank URLs are allowed",
                    ));
                }
            }
            let mut shell = ctx.lock_shell();
            let ws_id = ws.id.clone();
            let prev = shell
                .workspaces()
                .workspaces
                .iter()
                .find(|w| w.id == ws_id)
                .cloned();
            if prev.is_none() && shell.workspaces().workspaces.len() >= MAX_WORKSPACES {
                return Some(err_json(
                    "400 Bad Request",
                    "Maximum number of workspaces reached",
                ));
            }
            match shell.workspaces().upsert_workspace(ws) {
                Ok(()) => {
                    if let Err(e) = shell.save_workspaces() {
                        let store = shell.workspaces();
                        if let Some(old) = prev {
                            let _ = store.upsert_workspace(old);
                        } else {
                            store.workspaces.retain(|w| w.id != ws_id);
                        }
                        return Some(err_json(
                            "500 Internal Server Error",
                            format!("Failed to persist workspaces: {}", e),
                        ));
                    }
                    ok_true()
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/workspaces/delete" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_nonempty_str(jstr(&body, "id"), "id", 128));
            let mut shell = ctx.lock_shell();
            let Some(pos) = shell
                .workspaces()
                .workspaces
                .iter()
                .position(|w| w.id == id)
            else {
                return Some(err_json("404 Not Found", "Workspace not found"));
            };
            let prev_active = shell.workspaces().active_workspace_id.clone();
            let removed = shell.workspaces().workspaces.remove(pos);
            if shell.workspaces().active_workspace_id == id {
                let next_active = shell
                    .workspaces()
                    .workspaces
                    .first()
                    .map(|w| w.id.clone())
                    .unwrap_or_default();
                shell.workspaces().active_workspace_id = next_active;
            }
            if let Err(e) = shell.save_workspaces() {
                let store = shell.workspaces();
                store.workspaces.insert(pos, removed);
                store.active_workspace_id = prev_active;
                return Some(err_json(
                    "500 Internal Server Error",
                    format!("Failed to persist workspaces: {}", e),
                ));
            }
            ok_true()
        }
        "/api/workspaces/closed_stack" => {
            let mut shell = ctx.lock_shell();
            ok_json(&serde_json::json!({
                "entries": shell.workspaces().closed_stack.as_slice()
            }))
        }
        "/api/palette/query" => {
            let q = ctx.param("q");
            if q.len() > 512 || has_control_chars(q) {
                return Some(err_json("400 Bad Request", "Invalid command palette query"));
            }
            let limit = ctx.param_usize_clamped("limit", 20, 1, 200);
            let cmds: Vec<_> = {
                let shell = ctx.lock_shell();
                shell
                    .commands
                    .search_commands(q)
                    .into_iter()
                    .take(limit)
                    .map(|hit| {
                        let c = &hit.command;
                        let shortcut = shell
                            .keybinds
                            .binding_for(&c.id)
                            .map(|s| s.to_canonical_string());
                        serde_json::json!({
                            "id": c.id,
                            "category": c.category,
                            "label_en": c.title_en,
                            "label_fr": c.title_fr,
                            "score": hit.score,
                            "shortcut": shortcut,
                        })
                    })
                    .collect()
            };
            ok_json(&serde_json::json!({ "commands": cmds }))
        }
        "/api/keybinds/list" => {
            let (preset, bindings, commands, overrides, conflicts) = {
                let shell = ctx.lock_shell();
                let mut bindings = effective_bindings_map(&shell);

                // Extra desktop actions supported by the UI shell alongside CommandRegistry builtins
                type ExtraKeybindDef = (&'static str, &'static str, &'static str, &'static str, &'static str, &'static str, Option<&'static str>);
                const EXTRA_DEFS: [ExtraKeybindDef; 6] = [
                    (
                        "move_tab_left",
                        "Move Tab Left",
                        "Déplacer l'onglet à gauche",
                        "tabs",
                        "Tabs",
                        "Onglets",
                        Some("Ctrl+Shift+PageUp"),
                    ),
                    (
                        "move_tab_right",
                        "Move Tab Right",
                        "Déplacer l'onglet à droite",
                        "tabs",
                        "Tabs",
                        "Onglets",
                        Some("Ctrl+Shift+PageDown"),
                    ),
                    (
                        "toggle_split_view",
                        "Toggle Split View",
                        "Activer / Quitter la vue scindée",
                        "split_view",
                        "Split View",
                        "Vue Scindée",
                        Some("Ctrl+Alt+V"),
                    ),
                    (
                        "toggle_power_saver",
                        "Toggle Power Saver Mode",
                        "Activer / Désactiver l'économiseur d'énergie",
                        "window",
                        "Window & Layout",
                        "Fenêtre & Affichage",
                        Some("Alt+Shift+E"),
                    ),
                    (
                        "open_downloads",
                        "Open Downloads",
                        "Ouvrir les téléchargements",
                        "sidebar",
                        "Sidebar",
                        "Barre latérale",
                        Some("Ctrl+J"),
                    ),
                    (
                        "open_private_window",
                        "New Private Window",
                        "Nouvelle fenêtre privée",
                        "window",
                        "Window & Layout",
                        "Fenêtre & Affichage",
                        Some("Ctrl+Shift+N"),
                    ),
                ];

                let mut seen_ids: HashSet<&str> = HashSet::with_capacity(shell.commands.len() + 8);
                let mut commands = Vec::with_capacity(shell.commands.len() + EXTRA_DEFS.len());

                let mut resolve_binding = |id: &str, default_sc: Option<&str>| -> (bool, Option<String>) {
                    let is_overridden = shell.keybinds.user_overrides.contains_key(id);
                    let current = if let Some(ov) = shell.keybinds.user_overrides.get(id) {
                        ov.as_ref().map(|s| s.to_canonical_string())
                    } else if let Some(b) = bindings.get(id) {
                        Some(b.clone())
                    } else {
                        default_sc.map(String::from)
                    };
                    if let Some(ref cur) = current {
                        if !bindings.contains_key(id) {
                            bindings.insert(id.to_string(), cur.clone());
                        }
                    }
                    (is_overridden, current)
                };

                for cmd in shell.commands.all() {
                    seen_ids.insert(&cmd.id);
                    let (is_overridden, current) =
                        resolve_binding(&cmd.id, cmd.default_shortcut.as_deref());
                    commands.push(serde_json::json!({
                        "id": cmd.id,
                        "title_en": cmd.title_en,
                        "title_fr": cmd.title_fr,
                        "category": cmd.category,
                        "category_en": cmd.category.label_en(),
                        "category_fr": cmd.category.label_fr(),
                        "default_shortcut": cmd.default_shortcut,
                        "shortcut": current,
                        "is_overridden": is_overridden,
                        "icon": cmd.icon,
                    }));
                }

                for (id, title_en, title_fr, cat_slug, cat_en, cat_fr, def_sc) in EXTRA_DEFS {
                    if !seen_ids.insert(id) {
                        continue;
                    }
                    let (is_overridden, current) = resolve_binding(id, def_sc);
                    commands.push(serde_json::json!({
                        "id": id,
                        "title_en": title_en,
                        "title_fr": title_fr,
                        "category": cat_slug,
                        "category_en": cat_en,
                        "category_fr": cat_fr,
                        "default_shortcut": def_sc,
                        "shortcut": current,
                        "is_overridden": is_overridden,
                        "icon": "keyboard",
                    }));
                }

                let overrides: HashMap<String, Option<String>> = shell
                    .keybinds
                    .user_overrides
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_ref().map(|s| s.to_canonical_string())))
                    .collect();

                (
                    shell.keybinds.preset,
                    bindings,
                    commands,
                    overrides,
                    shell.keybinds.find_conflicts(),
                )
            };
            ok_json(&serde_json::json!({
                "preset": preset,
                "bindings": bindings,
                "commands": commands,
                "user_overrides": overrides,
                "conflicts": conflicts,
            }))
        }
        "/api/keybinds/set" => {
            let body = try_resp!(ctx.post_json());
            let cmd_id = try_resp!(validate_slug_id(
                jstr(&body, "command_id"),
                "command_id",
                80,
                true
            ));
            let reset_flag = jbool(&body, "reset", false);
            let seq = try_resp!(validate_bounded_str(
                jstr(&body, "sequence").trim(),
                "sequence",
                128,
                false,
            ));
            let mut shell = ctx.lock_shell();
            let res = if reset_flag {
                shell.keybinds.reset_override(cmd_id);
                Ok(())
            } else if seq.is_empty() {
                shell.keybinds.unbind(cmd_id);
                Ok(())
            } else {
                shell.keybinds.bind_override_str(cmd_id, seq)
            };
            match res {
                Ok(()) => {
                    shell.sync_keybind_snapshot();
                    let _ = shell.save_keybinds();
                    let bindings = effective_bindings_map(&shell);
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "command_id": cmd_id,
                        "sequence": bindings.get(cmd_id),
                        "bindings": bindings,
                        "conflicts": shell.keybinds.find_conflicts(),
                    }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/keybinds/reset" => {
            let body = try_resp!(ctx.post_json());
            let cmd_id = match jstr_opt(&body, "command_id")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => Some(try_resp!(validate_slug_id(raw, "command_id", 80, true))),
                None => None,
            };
            let reset_all = jbool(&body, "all", false);
            let mut shell = ctx.lock_shell();
            if reset_all || cmd_id.is_none() {
                shell.keybinds.reset_all_overrides();
            } else if let Some(cid) = cmd_id {
                shell.keybinds.reset_override(cid);
            }
            shell.sync_keybind_snapshot();
            let _ = shell.save_keybinds();
            let bindings = effective_bindings_map(&shell);
            ok_json(&serde_json::json!({
                "ok": true,
                "preset": shell.keybinds.preset,
                "bindings": bindings,
                "conflicts": shell.keybinds.find_conflicts(),
            }))
        }
        "/api/keybinds/preset" => {
            let body = try_resp!(ctx.post_json());
            let preset = match jstr_or(&body, "preset", "chrome_edge") {
                "chrome_edge" => KeymapPreset::ChromeEdge,
                "vivaldi" => KeymapPreset::Vivaldi,
                "arc" => KeymapPreset::Arc,
                "vim" => KeymapPreset::VimModal,
                _ => {
                    return Some(err_json(
                        "400 Bad Request",
                        "Unsupported keymap preset (expected 'chrome_edge', 'vivaldi', 'arc', or 'vim')",
                    ));
                }
            };
            let mut shell = ctx.lock_shell();
            shell.keybinds = crate::keybinds::KeymapTable::from_preset(preset);
            shell.sync_keybind_snapshot();
            let _ = shell.save_keybinds();
            ok_json(&serde_json::json!({ "ok": true, "preset": preset }))
        }
        "/api/command_chains/list" => {
            let mut shell = ctx.lock_shell();
            ok_json(&serde_json::json!({ "chains": shell.command_chains().list() }))
        }
        "/api/command_chains/upsert" => {
            let body = try_resp!(ctx.post_json());
            let chain: CommandChain = try_resp!(deserialize_json(body, "Invalid CommandChain"));
            try_resp!(validate_nonempty_str(&chain.id, "id", 128));
            let mut shell = ctx.lock_shell();
            match shell.command_chains().upsert(chain) {
                Ok(()) => {
                    let _ = shell.save_command_chains();
                    ok_true()
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/gestures/recognize" => {
            let body = try_resp!(ctx.post_json());
            let pts: Vec<(f64, f64)> = body
                .get("points")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .take(2048)
                        .filter_map(|p| {
                            let x = p.get(0)?.as_f64()?;
                            let y = p.get(1)?.as_f64()?;
                            (x.is_finite() && y.is_finite()).then_some((x, y))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let shell = ctx.lock_shell();
            ok_json(&serde_json::json!({
                "code": shell.gestures.gesture_code_from_points(&pts),
                "command_id": shell.gestures.recognize(&pts),
            }))
        }
        "/api/customization/state" => ok_json(&ctx.lock_shell().customization),
        "/api/customization/theme" => {
            let body = try_resp!(ctx.post_json());
            let theme: CustomThemeManifest =
                try_resp!(deserialize_json(body, "Invalid CustomThemeManifest"));
            try_resp!(validate_nonempty_str(&theme.id, "id", 64));
            let contrast = theme.primary_text_contrast();
            let mut shell = ctx.lock_shell();
            let exists = shell.customization.saved_themes.iter().any(|t| t.id == theme.id);
            if !exists && shell.customization.saved_themes.len() >= MAX_SAVED_THEMES {
                return Some(err_json("400 Bad Request", "Maximum number of saved themes reached"));
            }
            shell.customization.saved_themes.retain(|t| t.id != theme.id);
            shell.customization.saved_themes.push(theme);
            let _ = shell.save_customization();
            ok_json(&serde_json::json!({ "ok": true, "primary_contrast_ratio": contrast }))
        }
        "/api/customization/boost" => {
            let body = try_resp!(ctx.post_json());
            let rule: SiteBoostRule = try_resp!(deserialize_json(body, "Invalid SiteBoostRule"));
            try_resp!(validate_nonempty_str(&rule.id, "id", 64));
            let compiled = rule.compile_css();
            let mut shell = ctx.lock_shell();
            let exists = shell.customization.site_boosts.iter().any(|r| r.id == rule.id);
            if !exists && shell.customization.site_boosts.len() >= MAX_SITE_BOOSTS {
                return Some(err_json("400 Bad Request", "Maximum number of site boosts reached"));
            }
            shell.customization.site_boosts.retain(|r| r.id != rule.id);
            shell.customization.site_boosts.push(rule);
            let _ = shell.save_customization();
            ok_json(&serde_json::json!({ "ok": true, "compiled_css": compiled }))
        }
        "/api/customization/web_panel" => {
            let body = try_resp!(ctx.post_json());
            let mut panel: WebPanelConfig =
                try_resp!(deserialize_json(body, "Invalid WebPanelConfig"));
            try_resp!(validate_nonempty_str(&panel.id, "id", 64));
            try_resp!(validate_bounded_str(&panel.title, "title", 128, false));
            panel.url = try_resp!(validate_http_url(
                &panel.url,
                2048,
                "Invalid web panel URL: only http:// and https:// URLs are allowed",
            ))
            .to_string();
            panel.width_px = panel.width_px.clamp(160, 1600);
            let mut shell = ctx.lock_shell();
            let exists = shell.customization.web_panels.iter().any(|p| p.id == panel.id);
            if !exists && shell.customization.web_panels.len() >= MAX_WEB_PANELS {
                return Some(err_json("400 Bad Request", "Maximum number of web panels reached"));
            }
            shell.customization.web_panels.retain(|p| p.id != panel.id);
            shell.customization.web_panels.push(panel);
            let _ = shell.save_customization();
            ok_true()
        }
        "/api/customization/zoom" => {
            let body = try_resp!(ctx.post_json());
            let origin = try_resp!(validate_nonempty_str(jstr(&body, "origin"), "origin", 512));
            let action = jstr_or(&body, "action", "get").trim();
            let set_factor = if action == "set" {
                let f = try_resp!(j_opt_finite_f64(&body, "factor", "Invalid zoom factor"))
                    .unwrap_or(1.0);
                if !(0.25..=5.0).contains(&f) {
                    return Some(err_json(
                        "400 Bad Request",
                        "Zoom factor must be between 0.25 and 5.0",
                    ));
                }
                Some(f)
            } else {
                None
            };
            let factor = {
                let mut shell = ctx.lock_shell();
                if shell.private_browsing_active {
                    match action {
                        "in" => (shell.customization.zoom.get(origin) + 0.1).clamp(0.25, 5.0),
                        "out" => (shell.customization.zoom.get(origin) - 0.1).clamp(0.25, 5.0),
                        "reset" => 1.0,
                        "set" => set_factor.unwrap_or(1.0),
                        "get" => shell.customization.zoom.get(origin),
                        _ => {
                            return Some(err_json(
                                "400 Bad Request",
                                "Unsupported zoom action (expected 'get', 'in', 'out', 'reset', or 'set')",
                            ));
                        }
                    }
                } else {
                    let (factor, mutated) = match action {
                        "in" => (shell.customization.zoom.zoom_in(origin), true),
                        "out" => (shell.customization.zoom.zoom_out(origin), true),
                        "reset" => (shell.customization.zoom.reset(origin), true),
                        "set" => (
                            shell.customization.zoom.set(origin, set_factor.unwrap_or(1.0)),
                            true,
                        ),
                        "get" => (shell.customization.zoom.get(origin), false),
                        _ => {
                            return Some(err_json(
                                "400 Bad Request",
                                "Unsupported zoom action (expected 'get', 'in', 'out', 'reset', or 'set')",
                            ));
                        }
                    };
                    if mutated {
                        shell.schedule_save_customization();
                    }
                    factor
                }
            };
            ok_json(&serde_json::json!({ "ok": true, "origin": origin, "factor": factor }))
        }
        "/api/translate/detect" => {
            let body = try_resp!(ctx.post_json());
            let text = jstr(&body, "text");
            if text.len() > MAX_TRANSLATE_TEXT_BYTES {
                return Some(err_json(
                    "400 Bad Request",
                    "Translation text exceeds maximum size limit",
                ));
            }
            let translate_engine = Arc::clone(&ctx.lock_shell().translate_engine);
            let detected = translate_engine
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .detect_language(text);
            ok_json(&detected)
        }
        "/api/translate/batch" => {
            let body = try_resp!(ctx.post_json());
            let source_lang = try_resp!(validate_slug_id(
                jstr_or(&body, "source_lang", "en"),
                "source_lang",
                16,
                false,
            ));
            let target_lang = try_resp!(validate_slug_id(
                jstr_or(&body, "target_lang", "fr"),
                "target_lang",
                16,
                false,
            ));
            let segments =
                jstr_vec_bounded(&body, "segments", MAX_TRANSLATE_SEGMENTS, 8 * 1024);
            let total_bytes: usize = segments.iter().map(|s| s.len()).sum();
            if total_bytes > MAX_TRANSLATE_TEXT_BYTES {
                return Some(err_json(
                    "400 Bad Request",
                    "Translation batch exceeds maximum size limit",
                ));
            }
            let translate_engine = Arc::clone(&ctx.lock_shell().translate_engine);
            let translated_res = translate_engine
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .translate_batch(source_lang, target_lang, &segments);
            match translated_res {
                Ok(translated) => {
                    ok_json(&serde_json::json!({ "ok": true, "segments": translated }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/translate/prefs" => {
            if ctx.is_post() {
                let body = try_resp!(ctx.parse_json_strict());
                let prefs: TranslationPrefs =
                    try_resp!(deserialize_json(body, "Invalid TranslationPrefs"));
                let mut shell = ctx.lock_shell();
                crate::adblock_cache::hydrate_persisted_profile_prefs(&mut shell);
                *shell
                    .translate_engine
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .prefs_mut() = prefs.clone();
                shell.roaming.profile.translate_prefs = Some(prefs);
                shell.roaming.schedule_save_profile();
                ok_true()
            } else {
                let translate_engine = {
                    let mut shell = ctx.lock_shell();
                    crate::adblock_cache::hydrate_persisted_profile_prefs(&mut shell);
                    Arc::clone(&shell.translate_engine)
                };
                let engine = translate_engine.read().unwrap_or_else(|e| e.into_inner());
                ok_json(&serde_json::json!({
                    "prefs": engine.prefs(),
                    "available_pairs": engine.available_pairs(),
                    "installed_packs": engine.installed_packs(),
                }))
            }
        }
        "/api/sync/status" => {
            let shell = ctx.lock_shell();
            if let Some(ref sync) = shell.sync_engine {
                // Never expose the secret 25-word daily sync phrase on GET (use POST /api/sync/daily_phrase).
                ok_json(&serde_json::json!({
                    "linked": true,
                    "chain_id": sync.chain_id(),
                    "device_id": sync.local_device_id(),
                    "daily_25_word_phrase": serde_json::Value::Null,
                    "transport": sync.transport_config(),
                    "devices": sync.device_registry().all_devices(),
                }))
            } else {
                ok_json(&serde_json::json!({ "linked": false }))
            }
        }
        "/api/sync/daily_phrase" => {
            try_resp!(ctx.require_post());
            let phrase = {
                let shell = ctx.lock_shell();
                let Some(ref sync) = shell.sync_engine else {
                    return Some(err_json("400 Bad Request", "Sync chain not initialized"));
                };
                Zeroizing::new(sync.current_25_word_phrase(unix_now()))
            };
            #[derive(serde::Serialize)]
            struct DailySyncPhraseResp<'a> {
                ok: bool,
                daily_25_word_phrase: &'a str,
            }
            HttpResponse::json_secret(
                "200 OK",
                &DailySyncPhraseResp {
                    ok: true,
                    daily_25_word_phrase: phrase.as_str(),
                },
            )
        }
        "/api/sync/create_chain" => {
            let body = try_resp!(ctx.post_json());
            if ctx.lock_shell().private_browsing_active {
                return Some(err_json(
                    "403 Forbidden",
                    "Sync chain cannot be modified in private browsing mode",
                ));
            }
            let raw_name = jstr_or(&body, "device_name", "Singularity Desktop").trim();
            let device_name = if raw_name.is_empty() {
                "Singularity Desktop"
            } else {
                try_resp!(validate_bounded_str(raw_name, "device_name", 128, false))
            };
            let now = unix_now();
            let (engine, permanent_24, daily_25) =
                SingularitySyncEngine::create_new_chain(device_name, std::env::consts::OS, now);
            let permanent_words = Zeroizing::new(permanent_24);
            let daily_words = Zeroizing::new(daily_25);
            let chain_id = engine.chain_id().to_string();
            let device_id = engine.local_device_id().to_string();
            if let Err(err) = store_sync_chain(
                &mut ctx.lock_shell(),
                engine,
                &permanent_words,
                device_name,
                now,
            ) {
                return Some(err_json("500 Internal Server Error", err));
            }
            #[derive(serde::Serialize)]
            struct CreateSyncChainResp<'a> {
                ok: bool,
                chain_id: &'a str,
                device_id: &'a str,
                permanent_24_words: &'a str,
                daily_25_words: &'a str,
            }
            HttpResponse::json_secret(
                "200 OK",
                &CreateSyncChainResp {
                    ok: true,
                    chain_id: &chain_id,
                    device_id: &device_id,
                    permanent_24_words: permanent_words.as_str(),
                    daily_25_words: daily_words.as_str(),
                },
            )
        }
        "/api/sync/join_chain" => {
            try_resp!(ctx.require_post());
            if ctx.lock_shell().private_browsing_active {
                return Some(err_json(
                    "403 Forbidden",
                    "Sync chain cannot be modified in private browsing mode",
                ));
            }
            #[derive(Default, serde::Deserialize)]
            struct JoinChainReq {
                #[serde(default)]
                phrase: String,
                #[serde(default)]
                device_name: Option<String>,
            }
            impl Drop for JoinChainReq {
                fn drop(&mut self) {
                    zeroize::Zeroize::zeroize(&mut self.phrase);
                }
            }
            let join_req: JoinChainReq = match serde_json::from_slice(&ctx.req.body) {
                Ok(v) => v,
                Err(_) => return Some(err_json("400 Bad Request", "Invalid JSON request body")),
            };
            if join_req.phrase.trim().is_empty() || join_req.phrase.len() > 2048 {
                return Some(err_json("400 Bad Request", "Missing or invalid sync phrase"));
            }
            let raw_dev = join_req
                .device_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Singularity Desktop");
            let device_name = try_resp!(validate_bounded_str(raw_dev, "device_name", 128, false));
            let now = unix_now();
            let res = if join_req.phrase.split_whitespace().count() == 25 {
                SingularitySyncEngine::join_from_25_words(
                    &join_req.phrase,
                    now,
                    device_name,
                    std::env::consts::OS,
                )
            } else {
                SingularitySyncEngine::join_from_24_words(
                    &join_req.phrase,
                    now,
                    device_name,
                    std::env::consts::OS,
                )
            };
            match res {
                Ok(engine) => {
                    let chain_id = engine.chain_id().to_string();
                    let device_id = engine.local_device_id().to_string();
                    let permanent_words = Zeroizing::new(engine.permanent_24_word_phrase());
                    if let Err(err) = store_sync_chain(
                        &mut ctx.lock_shell(),
                        engine,
                        &permanent_words,
                        device_name,
                        now,
                    ) {
                        return Some(err_json("500 Internal Server Error", err));
                    }
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "chain_id": chain_id,
                        "device_id": device_id,
                    }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/sync/leave_chain" => {
            try_resp!(ctx.require_post());
            let mut shell = ctx.lock_shell();
            if shell.private_browsing_active {
                return Some(err_json(
                    "403 Forbidden",
                    "Sync chain cannot be modified in private browsing mode",
                ));
            }
            shell.sync_engine = None;
            if let Err(err) = shell.roaming.delete_sync_chain() {
                return Some(err_json("500 Internal Server Error", err));
            }
            ok_json(&serde_json::json!({ "ok": true, "linked": false }))
        }
        "/api/sync/types" => {
            let body = try_resp!(ctx.post_json());
            let kind: SyncCollectionKind = try_resp!(deserialize_field(
                &body,
                "collection",
                "Invalid SyncCollectionKind"
            ));
            let enabled = jbool(&body, "enabled", true);
            let mut shell = ctx.lock_shell();
            let effective_enabled = {
                let Some(ref mut sync) = shell.sync_engine else {
                    return Some(err_json("400 Bad Request", "Sync chain not initialized"));
                };
                sync.set_collection_enabled(kind, enabled);
                sync.is_collection_enabled(kind)
            };
            if let Err(err) = persist_active_sync_chain(&shell) {
                return Some(err_json("500 Internal Server Error", err));
            }
            ok_json(&serde_json::json!({
                "ok": true,
                "enabled": effective_enabled
            }))
        }
        "/api/sync/send_tab" => {
            let body = try_resp!(ctx.post_json());
            let url = try_resp!(validate_http_url(
                jstr(&body, "url"),
                4096,
                "Invalid tab URL: only http:// and https:// URLs are allowed",
            ));
            let title = try_resp!(validate_bounded_str(
                jstr_or(&body, "title", url),
                "title",
                512,
                false,
            ));
            let target_device_id = try_resp!(validate_nonempty_str(
                jstr_or(&body, "target_device_id", "*"),
                "target_device_id",
                128,
            ));
            let media_time_sec = try_resp!(j_opt_finite_f64(
                &body,
                "media_time_sec",
                "Invalid media_time_sec"
            ));
            if let Some(t) = media_time_sec {
                if t < 0.0 {
                    return Some(err_json(
                        "400 Bad Request",
                        "media_time_sec must be non-negative",
                    ));
                }
            }
            let mut shell = ctx.lock_shell();
            let envelope_res = {
                let Some(ref mut sync) = shell.sync_engine else {
                    return Some(err_json("400 Bad Request", "Sync chain not initialized"));
                };
                sync.create_send_tab_envelope(
                    url,
                    title,
                    media_time_sec,
                    target_device_id,
                    unix_now().saturating_mul(1000),
                )
            };
            match envelope_res {
                Ok(env) => {
                    if let Err(err) = persist_active_sync_chain(&shell) {
                        return Some(err_json("500 Internal Server Error", err));
                    }
                    ok_json(&serde_json::json!({ "ok": true, "envelope": env }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }

        _ => return None,
    };
    Some(resp)
}

fn persist_active_sync_chain(shell: &SingularityBrowserShell) -> Result<(), String> {
    if shell.private_browsing_active {
        return Ok(());
    }
    let Some(ref sync) = shell.sync_engine else {
        return Ok(());
    };
    let state = sync.export_persisted_state();
    let permanent_words = Zeroizing::new(sync.permanent_24_word_phrase());
    let record = PersistedSyncChainRecord {
        permanent_phrase: permanent_words.as_str().to_string(),
        device_name: state.local_device_name.clone(),
        platform: std::env::consts::OS.to_string(),
        created_unix: unix_now(),
        state: Some(state),
    };
    shell.roaming.save_sync_chain(&record)
}

