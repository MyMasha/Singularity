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
        // DOMAIN 10: PROFILES, CONTAINERS, WORKSPACES, PALETTE, KEYBINDS, CHAINS,
        // GESTURES, CUSTOMIZATION, OFFLINE TRANSLATE & ZERO-KNOWLEDGE P2P SYNC
        // ====================================================================
        "/api/profiles/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&shell.profiles)
        }
        "/api/profiles/create" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str());
            let name = body
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("Profile");
            let avatar = body
                .get("avatar")
                .and_then(|v| v.as_str())
                .unwrap_or("cosmic-orb");
            let color = body
                .get("color")
                .and_then(|v| v.as_str())
                .unwrap_or("#7C3AED");
            let theme = body
                .get("theme_id")
                .and_then(|v| v.as_str())
                .filter(|t| is_valid_theme_id(t))
                .unwrap_or("singularity");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.profiles.create_profile(id, name, avatar, color, theme) {
                Ok(prof) => {
                    let _ = shell.save_profiles();
                    ok_json(&serde_json::json!({ "ok": true, "profile": prof }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/profiles/switch" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("default");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.profiles.switch_profile(id).cloned() {
                Ok(prof) => {
                    let _ = shell.save_profiles();
                    ok_json(&serde_json::json!({ "ok": true, "profile": prof }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/containers/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&shell.containers)
        }
        "/api/containers/upsert" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(container) = serde_json::from_value::<ContainerTabProfile>(body) else {
                return Some(err_json("400 Bad Request", "Invalid ContainerTabProfile"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.containers.add_custom(container) {
                Ok(()) => {
                    let _ = shell.save_containers();
                    ok_true()
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/workspaces/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&shell.workspaces)
        }
        "/api/workspaces/upsert" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(ws) = serde_json::from_value::<WorkspaceRecord>(body) else {
                return Some(err_json("400 Bad Request", "Invalid WorkspaceRecord"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.workspaces.upsert_workspace(ws) {
                Ok(()) => {
                    let _ = shell.save_workspaces();
                    ok_true()
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/workspaces/closed_stack" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "entries": shell.workspaces.closed_stack.as_slice()
            }))
        }
        "/api/palette/query" => {
            let q = params.get("q").map(String::as_str).unwrap_or("");
            let limit = params
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(20)
                .clamp(1, 200);
            let cmds: Vec<_> = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let effective = shell.keybinds.effective_bindings();
                let mut bindings: HashMap<String, String> = effective
                    .iter()
                    .map(|(k, v)| (k.clone(), v.to_canonical_string()))
                    .collect();

                // Extra desktop actions supported by the UI shell alongside CommandRegistry builtins
                type ExtraKeybindDef<'a> = (&'a str, &'a str, &'a str, &'a str, &'a str, &'a str, Option<&'a str>);
                let extra_defs: [ExtraKeybindDef<'_>; 6] = [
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

                let mut seen_ids = std::collections::HashSet::with_capacity(shell.commands.len() + 8);
                let mut commands = Vec::with_capacity(shell.commands.len() + extra_defs.len());

                for cmd in shell.commands.all() {
                    seen_ids.insert(cmd.id.clone());
                    let is_overridden = shell.keybinds.user_overrides.contains_key(&cmd.id);
                    let current = if let Some(ov) = shell.keybinds.user_overrides.get(&cmd.id) {
                        ov.as_ref().map(|s| s.to_canonical_string())
                    } else if let Some(b) = bindings.get(&cmd.id) {
                        Some(b.clone())
                    } else {
                        cmd.default_shortcut.clone()
                    };
                    if let Some(ref cur) = current {
                        bindings.entry(cmd.id.clone()).or_insert_with(|| cur.clone());
                    }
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

                for (id, title_en, title_fr, cat_slug, cat_en, cat_fr, def_sc) in extra_defs {
                    if !seen_ids.insert(id.to_string()) {
                        continue;
                    }
                    let is_overridden = shell.keybinds.user_overrides.contains_key(id);
                    let current = if let Some(ov) = shell.keybinds.user_overrides.get(id) {
                        ov.as_ref().map(|s| s.to_canonical_string())
                    } else if let Some(b) = bindings.get(id) {
                        Some(b.clone())
                    } else {
                        def_sc.map(String::from)
                    };
                    if let Some(ref cur) = current {
                        bindings.entry(id.to_string()).or_insert_with(|| cur.clone());
                    }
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
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let cmd_id = body
                .get("command_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if cmd_id.is_empty()
                || cmd_id.len() > 80
                || !cmd_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Some(err_json("400 Bad Request", "Invalid command_id."));
            }
            let reset_flag = body.get("reset").and_then(|v| v.as_bool()).unwrap_or(false);
            let seq = body
                .get("sequence")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
                    let bindings: HashMap<String, String> = shell
                        .keybinds
                        .effective_bindings()
                        .into_iter()
                        .map(|(k, v)| (k, v.to_canonical_string()))
                        .collect();
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "command_id": cmd_id,
                        "sequence": bindings.get(cmd_id).cloned(),
                        "bindings": bindings,
                        "conflicts": shell.keybinds.find_conflicts(),
                    }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/keybinds/reset" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let cmd_id = body
                .get("command_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let reset_all = body.get("all").and_then(|v| v.as_bool()).unwrap_or(false);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if reset_all || cmd_id.is_none() {
                shell.keybinds.reset_all_overrides();
            } else if let Some(cid) = cmd_id {
                shell.keybinds.reset_override(cid);
            }
            shell.sync_keybind_snapshot();
            let _ = shell.save_keybinds();
            let bindings: HashMap<String, String> = shell
                .keybinds
                .effective_bindings()
                .into_iter()
                .map(|(k, v)| (k, v.to_canonical_string()))
                .collect();
            ok_json(&serde_json::json!({
                "ok": true,
                "preset": shell.keybinds.preset,
                "bindings": bindings,
                "conflicts": shell.keybinds.find_conflicts(),
            }))
        }
        "/api/keybinds/preset" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let preset = match body
                .get("preset")
                .and_then(|v| v.as_str())
                .unwrap_or("chrome_edge")
            {
                "vivaldi" => KeymapPreset::Vivaldi,
                "arc" => KeymapPreset::Arc,
                "vim" => KeymapPreset::VimModal,
                _ => KeymapPreset::ChromeEdge,
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.keybinds = crate::keybinds::KeymapTable::from_preset(preset);
            shell.sync_keybind_snapshot();
            let _ = shell.save_keybinds();
            ok_json(&serde_json::json!({ "ok": true, "preset": preset }))
        }
        "/api/command_chains/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({ "chains": shell.command_chains.list() }))
        }
        "/api/command_chains/upsert" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(chain) = serde_json::from_value::<CommandChain>(body) else {
                return Some(err_json("400 Bad Request", "Invalid CommandChain"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.command_chains.upsert(chain) {
                Ok(()) => {
                    let _ = shell.save_command_chains();
                    ok_true()
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/gestures/recognize" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let pts: Vec<(f64, f64)> = body
                .get("points")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .take(2048)
                        .filter_map(|p| {
                            let x = p.get(0).and_then(|n| n.as_f64())?;
                            let y = p.get(1).and_then(|n| n.as_f64())?;
                            Some((x, y))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let code = shell.gestures.gesture_code_from_points(&pts);
            let cmd = shell.gestures.recognize(&pts);
            ok_json(&serde_json::json!({ "code": code, "command_id": cmd }))
        }
        "/api/customization/state" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&shell.customization)
        }
        "/api/customization/theme" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(theme) = serde_json::from_value::<CustomThemeManifest>(body) else {
                return Some(err_json("400 Bad Request", "Invalid CustomThemeManifest"));
            };
            let contrast = theme.primary_text_contrast();
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.customization.saved_themes.retain(|t| t.id != theme.id);
            shell.customization.saved_themes.push(theme);
            let _ = shell.save_customization();
            ok_json(&serde_json::json!({ "ok": true, "primary_contrast_ratio": contrast }))
        }
        "/api/customization/boost" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(rule) = serde_json::from_value::<SiteBoostRule>(body) else {
                return Some(err_json("400 Bad Request", "Invalid SiteBoostRule"));
            };
            let compiled = rule.compile_css();
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.customization.site_boosts.retain(|r| r.id != rule.id);
            shell.customization.site_boosts.push(rule);
            let _ = shell.save_customization();
            ok_json(&serde_json::json!({ "ok": true, "compiled_css": compiled }))
        }
        "/api/customization/web_panel" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(panel) = serde_json::from_value::<WebPanelConfig>(body) else {
                return Some(err_json("400 Bad Request", "Invalid WebPanelConfig"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.customization.web_panels.retain(|p| p.id != panel.id);
            shell.customization.web_panels.push(panel);
            let _ = shell.save_customization();
            ok_true()
        }
        "/api/customization/zoom" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let origin = body.get("origin").and_then(|v| v.as_str()).unwrap_or("");
            let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("get");
            let factor = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let (factor, mutated) = match action {
                    "in" => (shell.customization.zoom.zoom_in(origin), true),
                    "out" => (shell.customization.zoom.zoom_out(origin), true),
                    "reset" => (shell.customization.zoom.reset(origin), true),
                    "set" => {
                        let f = body.get("factor").and_then(|v| v.as_f64()).unwrap_or(1.0);
                        (shell.customization.zoom.set(origin, f), true)
                    }
                    _ => (shell.customization.zoom.get(origin), false),
                };
                if mutated {
                    shell.schedule_save_customization();
                }
                factor
            };
            ok_json(&serde_json::json!({ "ok": true, "origin": origin, "factor": factor }))
        }
        "/api/translate/detect" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let text = body.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let translate_engine = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                Arc::clone(&shell.translate_engine)
            };
            let detected = translate_engine
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .detect_language(text);
            ok_json(&detected)
        }
        "/api/translate/batch" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let source = body
                .get("source_lang")
                .and_then(|v| v.as_str())
                .unwrap_or("en");
            let target = body
                .get("target_lang")
                .and_then(|v| v.as_str())
                .unwrap_or("fr");
            let segments: Vec<String> = body
                .get("segments")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let translate_engine = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                Arc::clone(&shell.translate_engine)
            };
            let translated_res = translate_engine
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .translate_batch(source, target, &segments);
            match translated_res {
                Ok(translated) => {
                    ok_json(&serde_json::json!({ "ok": true, "segments": translated }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/translate/prefs" => {
            let translate_engine = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                Arc::clone(&shell.translate_engine)
            };
            if req.method == "POST" {
                let body = parse_body(req);
                let Ok(prefs) = serde_json::from_value::<TranslationPrefs>(body) else {
                    return Some(err_json("400 Bad Request", "Invalid TranslationPrefs"));
                };
                *translate_engine
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .prefs_mut() = prefs;
                ok_true()
            } else {
                let engine = translate_engine.read().unwrap_or_else(|e| e.into_inner());
                ok_json(&serde_json::json!({
                    "prefs": engine.prefs(),
                    "available_pairs": engine.available_pairs(),
                    "installed_packs": engine.installed_packs(),
                }))
            }
        }
        "/api/sync/status" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let phrase = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
            match serde_json::to_vec(&DailySyncPhraseResp {
                ok: true,
                daily_25_word_phrase: phrase.as_str(),
            }) {
                Ok(bytes) => {
                    HttpResponse::new("200 OK", "application/json; charset=utf-8", bytes)
                }
                Err(e) => err_json("500 Internal Server Error", e.to_string()),
            }
        }
        "/api/sync/create_chain" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let device_name = body
                .get("device_name")
                .and_then(|v| v.as_str())
                .unwrap_or("Singularity Desktop");
            let now = unix_now();
            let (engine, permanent_24, daily_25) =
                SingularitySyncEngine::create_new_chain(device_name, std::env::consts::OS, now);
            let permanent_words = Zeroizing::new(permanent_24);
            let daily_words = Zeroizing::new(daily_25);
            let chain_id = engine.chain_id().to_string();
            let device_id = engine.local_device_id().to_string();
            {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                if !shell.private_browsing_active {
                    let record = crate::roaming_store::PersistedSyncChainRecord {
                        permanent_phrase: permanent_words.as_str().to_string(),
                        device_name: device_name.to_string(),
                        platform: std::env::consts::OS.to_string(),
                        created_unix: now,
                        state: Some(engine.export_persisted_state()),
                    };
                    if let Err(err) = shell.roaming.save_sync_chain(&record) {
                        return Some(err_json("500 Internal Server Error", err));
                    }
                }
                shell.sync_engine = Some(engine);
            }
            #[derive(serde::Serialize)]
            struct CreateSyncChainResp<'a> {
                ok: bool,
                chain_id: &'a str,
                device_id: &'a str,
                permanent_24_words: &'a str,
                daily_25_words: &'a str,
            }
            match serde_json::to_vec(&CreateSyncChainResp {
                ok: true,
                chain_id: &chain_id,
                device_id: &device_id,
                permanent_24_words: permanent_words.as_str(),
                daily_25_words: daily_words.as_str(),
            }) {
                Ok(bytes) => {
                    HttpResponse::new("200 OK", "application/json; charset=utf-8", bytes)
                }
                Err(e) => err_json("500 Internal Server Error", e.to_string()),
            }
        }
        "/api/sync/join_chain" => {
            if req.method != "POST" {
                return Some(HttpResponse::json_bytes(
                    "405 Method Not Allowed",
                    b"{\"error\":\"POST method required.\"}",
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
            let join_req: JoinChainReq =
                serde_json::from_slice(&req.body).unwrap_or_default();
            let device_name = join_req
                .device_name
                .as_deref()
                .unwrap_or("Singularity Desktop");
            let now = unix_now();
            let word_count = join_req.phrase.split_whitespace().count();
            let res = if word_count == 25 {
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
                    let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    if !shell.private_browsing_active {
                        let record = crate::roaming_store::PersistedSyncChainRecord {
                            permanent_phrase: permanent_words.as_str().to_string(),
                            device_name: device_name.to_string(),
                            platform: std::env::consts::OS.to_string(),
                            created_unix: now,
                            state: Some(engine.export_persisted_state()),
                        };
                        if let Err(err) = shell.roaming.save_sync_chain(&record) {
                            return Some(err_json("500 Internal Server Error", err));
                        }
                    }
                    shell.sync_engine = Some(engine);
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
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.sync_engine = None;
            if let Err(err) = shell.roaming.delete_sync_chain() {
                return Some(err_json("500 Internal Server Error", err));
            }
            ok_json(&serde_json::json!({ "ok": true, "linked": false }))
        }
        "/api/sync/types" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(kind) = serde_json::from_value::<SyncCollectionKind>(
                body.get("collection")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            ) else {
                return Some(err_json("400 Bad Request", "Invalid SyncCollectionKind"));
            };
            let enabled = body
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let effective_enabled = {
                let Some(ref mut sync) = shell.sync_engine else {
                    return Some(err_json("400 Bad Request", "Sync chain not initialized"));
                };
                sync.set_collection_enabled(kind, enabled);
                sync.is_collection_enabled(kind)
            };
            let _ = persist_active_sync_chain(&shell);
            ok_json(&serde_json::json!({
                "ok": true,
                "enabled": effective_enabled
            }))
        }
        "/api/sync/send_tab" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let title = body.get("title").and_then(|v| v.as_str()).unwrap_or(url);
            let target_device_id = body
                .get("target_device_id")
                .and_then(|v| v.as_str())
                .unwrap_or("*");
            let media_time_sec = body.get("media_time_sec").and_then(|v| v.as_f64());
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
                    let _ = persist_active_sync_chain(&shell);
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
    let record = crate::roaming_store::PersistedSyncChainRecord {
        permanent_phrase: permanent_words.as_str().to_string(),
        device_name: state.local_device_name.clone(),
        platform: std::env::consts::OS.to_string(),
        created_unix: unix_now(),
        state: Some(state),
    };
    shell.roaming.save_sync_chain(&record)
}

