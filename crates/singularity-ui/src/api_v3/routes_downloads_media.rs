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
        // DOMAIN 6: DOWNLOADS, GLOBAL MEDIA CONTROLS, DSP EQ 600%, TTS, CAPTIONS, CAST
        // ====================================================================
        "/api/downloads/list" => {
            let (raw_records, active_count, queued_count, max_concurrent, rules) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                (
                    shell.core.download_manager.records().to_vec(),
                    shell.core.download_manager.active_count(),
                    shell.core.download_manager.queued_count(),
                    shell.core.download_manager.max_concurrent(),
                    shell.core.download_manager.routing_rules().to_vec(),
                )
            };
            #[derive(serde::Serialize)]
            struct EnrichedDownloadRecord<'a> {
                id: u64,
                url: &'a str,
                referring_page_url: Option<&'a str>,
                filename: &'a str,
                destination_path: &'a str,
                mime_type: Option<&'a str>,
                category: &'a DownloadCategory,
                danger_level: &'a DownloadDangerLevel,
                state: &'a DownloadState,
                total_bytes: Option<u64>,
                received_bytes: u64,
                bytes_downloaded: u64,
                expected_sha256: Option<&'a str>,
                segments: &'a [DownloadSegmentPlan],
                created_at_unix: u64,
                started_at_unix: u64,
                updated_at_unix: u64,
                retry_count: u32,
                cef_download_id: Option<u32>,
                speed_bps: u64,
                percent: i32,
                auto_open: bool,
                file_exists: bool,
            }
            #[derive(serde::Serialize)]
            struct DownloadsListResp<'a> {
                records: Vec<EnrichedDownloadRecord<'a>>,
                active_count: usize,
                queued_count: usize,
                max_concurrent: usize,
                rules: &'a [DownloadRoutingRule],
            }
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut enriched: Vec<EnrichedDownloadRecord<'_>> = raw_records
                .iter()
                .map(|r| {
                    let is_stalled_speed = matches!(r.state, DownloadState::InProgress)
                        && r.updated_at_unix > 0
                        && now_unix.saturating_sub(r.updated_at_unix) >= 6;
                    EnrichedDownloadRecord {
                        id: r.id,
                        url: &r.url,
                        referring_page_url: r.referring_page_url.as_deref(),
                        filename: &r.filename,
                        destination_path: &r.destination_path,
                        mime_type: r.mime_type.as_deref(),
                        category: &r.category,
                        danger_level: &r.danger_level,
                        state: &r.state,
                        total_bytes: r.total_bytes,
                        received_bytes: r.received_bytes,
                        bytes_downloaded: r.received_bytes,
                        expected_sha256: r.expected_sha256.as_deref(),
                        segments: &r.segments,
                        created_at_unix: r.created_at_unix,
                        started_at_unix: r.created_at_unix,
                        updated_at_unix: r.updated_at_unix,
                        retry_count: r.retry_count,
                        cef_download_id: r.cef_download_id,
                        speed_bps: if is_stalled_speed { 0 } else { r.speed_bps },
                        percent: r.percent,
                        auto_open: r.auto_open,
                        file_exists: cached_download_file_exists(&r.destination_path),
                    }
                })
                .collect();
            // Always order newest downloads first (active/most-recently-updated at top, tie-broken by creation time and id desc).
            enriched.sort_by(|a, b| {
                let a_ts = a.updated_at_unix.max(a.created_at_unix);
                let b_ts = b.updated_at_unix.max(b.created_at_unix);
                b_ts.cmp(&a_ts)
                    .then_with(|| b.created_at_unix.cmp(&a.created_at_unix))
                    .then_with(|| b.id.cmp(&a.id))
            });
            ok_json(&DownloadsListResp {
                records: enriched,
                active_count,
                queued_count,
                max_concurrent,
                rules: &rules,
            })
        }
        "/api/downloads/enqueue" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let filename = body
                .get("filename")
                .and_then(|v| v.as_str())
                .unwrap_or("download.bin");
            let referrer = body.get("referrer").and_then(|v| v.as_str());
            let mime = body.get("mime").and_then(|v| v.as_str());
            let total = body.get("total_bytes").and_then(|v| v.as_u64());
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let is_private = shell.private_browsing_active;
            let core = &mut shell.core;
            let danger = classify_download_danger(
                filename,
                url,
                referrer,
                Some(&core.threat_guard),
            );
            let id = core.download_manager.enqueue_download(
                url,
                filename,
                referrer,
                mime,
                total,
                false,
                Some(&core.threat_guard),
                unix_now(),
            );
            if is_private {
                core.download_manager.mark_ephemeral_private(id);
            }
            let rec = core.download_manager.get(id).cloned();
            ok_json(&serde_json::json!({ "ok": true, "id": id, "record": rec, "danger": danger }))
        }
        "/api/downloads/action" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
            let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("");
            let explicit_path = body.get("path").and_then(|v| v.as_str()).map(str::to_string);

            match action {
                "open_folder" => {
                    let custom_dir = {
                        let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        shell.roaming.profile.download_dir.clone()
                    };
                    match invoke_open_downloads_folder(custom_dir.as_deref()) {
                        Ok(()) => ok_true(),
                        Err(e) => err_json("400 Bad Request", e),
                    }
                }
                "open" | "reveal" => {
                    let (target_path, allowed_dirs, tracked_paths) = {
                        let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        let from_rec = if id != 0 {
                            shell
                                .core
                                .download_manager
                                .get(id)
                                .map(|r| r.destination_path.clone())
                        } else {
                            None
                        };
                        if id != 0 && from_rec.is_none() {
                            return Some(err_json("404 Not Found", "Download record not found."));
                        }
                        let resolved = from_rec.or(explicit_path).unwrap_or_default();
                        let mut dirs = Vec::with_capacity(3);
                        dirs.push(
                            crate::server::resolve_downloads_dir()
                                .to_string_lossy()
                                .into_owned(),
                        );
                        dirs.push(
                            shell
                                .roaming
                                .root_dir()
                                .join("downloads")
                                .to_string_lossy()
                                .into_owned(),
                        );
                        if let Some(ref custom) = shell.roaming.profile.download_dir {
                            if !custom.trim().is_empty() {
                                dirs.push(custom.trim().to_string());
                            }
                        }
                        let tracked = shell.core.download_manager.tracked_destination_paths();
                        (resolved, dirs, tracked)
                    };
                    if target_path.trim().is_empty() {
                        return Some(err_json("400 Bad Request", "Missing download path or ID."));
                    }
                    let res = if action == "open" {
                        invoke_open_download_file(&target_path, &allowed_dirs, &tracked_paths)
                    } else {
                        invoke_reveal_download_file(&target_path, &allowed_dirs, &tracked_paths)
                    };
                    match res {
                        Ok(()) => ok_true(),
                        Err(e) => {
                            let is_exec_blocked = action == "open"
                                && is_blocked_open_download_path(&target_path);
                            if is_exec_blocked {
                                HttpResponse::json(
                                    "400 Bad Request",
                                    &serde_json::json!({
                                        "ok": false,
                                        "error": e,
                                        "blocked_executable": true
                                    }),
                                )
                            } else {
                                err_json("400 Bad Request", e)
                            }
                        }
                    }
                }
                "remove" => {
                    let ok = {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        let is_ephemeral = shell
                            .core
                            .download_manager
                            .get(id)
                            .is_some_and(|r| r.ephemeral_private);
                        let removed = shell.core.download_manager.remove_record(id);
                        if removed && !is_ephemeral && !shell.private_browsing_active {
                            let persistent = shell.core.download_manager.persistent_records();
                            shell.roaming.schedule_save_downloads_history(&persistent);
                        }
                        removed
                    };
                    ok_flag(ok)
                }
                "clear_completed" => {
                    let cleared = {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        let n = shell.core.download_manager.clear_completed();
                        if !shell.private_browsing_active {
                            let persistent = shell.core.download_manager.persistent_records();
                            shell.roaming.schedule_save_downloads_history(&persistent);
                        }
                        n
                    };
                    ok_json(&serde_json::json!({ "ok": true, "cleared": cleared }))
                }
                "toggle_auto_open" => {
                    let desired_opt = body.get("auto_open").and_then(|v| v.as_bool());
                    let res = {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        let Some(rec) = shell.core.download_manager.get(id).cloned() else {
                            return Some(err_json("404 Not Found", "Download record not found."));
                        };
                        let next = desired_opt.unwrap_or(!rec.auto_open);
                        if next {
                            let danger = classify_download_danger_for_paths(
                                &rec.filename,
                                &rec.destination_path,
                                &rec.url,
                                rec.referring_page_url.as_deref(),
                                Some(&shell.core.threat_guard),
                            );
                            let dest_unsafe = !rec.destination_path.trim().is_empty()
                                && is_dangerous_auto_open_filename(&rec.destination_path);
                            if !rec.danger_level.is_safe()
                                || !danger.is_safe()
                                || is_dangerous_auto_open_filename(&rec.filename)
                                || dest_unsafe
                            {
                                return Some(err_json(
                                    "403 Forbidden",
                                    "Auto-open is blocked for potentially dangerous or non-allowlisted file extensions.",
                                ));
                            }
                        }
                        let ok = shell.core.download_manager.set_auto_open(id, next);
                        if ok && !rec.ephemeral_private && !shell.private_browsing_active {
                            let persistent = shell.core.download_manager.persistent_records();
                            shell.roaming.schedule_save_downloads_history(&persistent);
                        }
                        (ok, next)
                    };
                    ok_json(&serde_json::json!({ "ok": res.0, "auto_open": res.1 }))
                }
                "pause" | "resume" | "cancel" | "retry" => {
                    let (ok, cef_id) = {
                        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        let (cef_id, is_ephemeral) = shell
                            .core
                            .download_manager
                            .get(id)
                            .map(|r| (r.cef_download_id, r.ephemeral_private))
                            .unwrap_or((None, false));
                        let now = unix_now();
                        let ok = match action {
                            "pause" => shell.core.download_manager.pause(id, now),
                            "resume" => shell.core.download_manager.resume(id, now),
                            "cancel" => shell.core.download_manager.cancel(id, now),
                            "retry" => shell.core.download_manager.retry(id, now),
                            _ => false,
                        };
                        if ok && !is_ephemeral && !shell.private_browsing_active {
                            let persistent = shell.core.download_manager.persistent_records();
                            shell.roaming.schedule_save_downloads_history(&persistent);
                        }
                        (ok, cef_id)
                    };
                    let mut cef_dispatched = false;
                    if matches!(action, "pause" | "resume" | "cancel") {
                        if let (Some(cid), Some(hook)) =
                            (cef_id, CEF_DOWNLOAD_CONTROL_HOOK.get())
                        {
                            hook(cid, action);
                            cef_dispatched = true;
                        }
                    }
                    ok_json(&serde_json::json!({
                        "ok": ok,
                        "cef_dispatched": cef_dispatched
                    }))
                }
                _ => ok_flag(false),
            }
        }
        "/api/downloads/verify_sha256" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw_path = body.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let expected = body
                .get("expected_sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let canon_target = match verify_safe_local_path(raw_path, true, None, None) {
                Ok(c) => c,
                Err(e) => return Some(err_json("400 Bad Request", e)),
            };
            let mut allowed_roots = Vec::with_capacity(3);
            if let Ok(canon_dl) = std::fs::canonicalize(crate::server::resolve_downloads_dir()) {
                if !canon_dl
                    .to_string_lossy()
                    .to_ascii_uppercase()
                    .starts_with("\\\\?\\UNC\\")
                {
                    allowed_roots.push(canon_dl);
                }
            }
            let (profile_dl, custom_dl_dir) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                (
                    shell.roaming.root_dir().join("downloads"),
                    shell.roaming.profile.download_dir.clone(),
                )
            };
            if let Ok(canon_pdl) = std::fs::canonicalize(profile_dl) {
                if !canon_pdl
                    .to_string_lossy()
                    .to_ascii_uppercase()
                    .starts_with("\\\\?\\UNC\\")
                {
                    allowed_roots.push(canon_pdl);
                }
            }
            if let Some(ref custom) = custom_dl_dir {
                let trimmed_dir = custom.trim();
                if !trimmed_dir.is_empty()
                    && !is_unc_or_device_path(trimmed_dir)
                    && !has_parent_dir_component(trimmed_dir)
                {
                    if let Ok(canon_custom) = std::fs::canonicalize(trimmed_dir) {
                        if !canon_custom
                            .to_string_lossy()
                            .to_ascii_uppercase()
                            .starts_with("\\\\?\\UNC\\")
                        {
                            allowed_roots.push(canon_custom);
                        }
                    }
                }
            }
            if !allowed_roots
                .iter()
                .any(|root| canon_target.starts_with(root))
            {
                return Some(err_json(
                    "403 Forbidden",
                    "File path must reside inside the configured downloads directory",
                ));
            }
            match verify_file_sha256(&canon_target, expected) {
                Ok(matched) => ok_json(&serde_json::json!({ "ok": true, "matched": matched })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/downloads/rules" => {
            if req.method == "POST" {
                let body = parse_body(req);
                let Ok(rule) = serde_json::from_value::<DownloadRoutingRule>(body) else {
                    return Some(err_json("400 Bad Request", "Invalid DownloadRoutingRule"));
                };
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.core.download_manager.add_routing_rule(rule);
                ok_true()
            } else {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                ok_json(&serde_json::json!({
                    "rules": shell.core.download_manager.routing_rules()
                }))
            }
        }
        "/api/media/sessions" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "sessions": shell.media_sessions.sessions(),
                "os_transport": shell.media_sessions.os_transport_metadata(shell.private_browsing_active),
            }))
        }
        "/api/media/session_upsert" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(session) = serde_json::from_value::<TabMediaSession>(body) else {
                return Some(err_json("400 Bad Request", "Invalid TabMediaSession"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.media_sessions.register_or_update(session);
            ok_true()
        }
        "/api/media/control" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let tab_id = body.get("tab_id").and_then(|v| v.as_u64());
            let Ok(action) = serde_json::from_value::<MediaControlAction>(
                body.get("action")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            ) else {
                return Some(err_json("400 Bad Request", "Invalid MediaControlAction"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let applied = shell.media_sessions.dispatch_action(tab_id, action);
            ok_json(&serde_json::json!({ "ok": applied.is_some(), "session": applied }))
        }
        "/api/media/capabilities" => ok_json(&probe_platform_capabilities()),
        "/api/media/equalizer" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(boost) = body.get("volume_boost_percent").and_then(|v| v.as_f64()) {
                shell.equalizer.set_volume_boost_percent(boost);
            }
            if let Some(preset_str) = body.get("preset").and_then(|v| v.as_str()) {
                let preset = match preset_str {
                    "event_horizon" | "sub_bass" => EqualizerPreset::EventHorizonSubBass,
                    "harman" => EqualizerPreset::HarmanOverEar2018,
                    "vocal" | "podcast" => EqualizerPreset::VocalPodcast,
                    "cinema" => EqualizerPreset::Cinema,
                    "gaming" => EqualizerPreset::Gaming,
                    _ => EqualizerPreset::Flat,
                };
                shell.equalizer.apply_preset(preset);
            }
            if let Some(gains) = body.get("bands_db").and_then(|v| v.as_array()) {
                for (i, g) in gains.iter().take(10).enumerate() {
                    if let Some(db) = g.as_f64() {
                        shell.equalizer.set_band_gain_db(i, db, 1.41);
                    }
                }
            }
            ok_json(&serde_json::json!({
                "ok": true,
                "volume_boost_percent": shell.equalizer.volume_boost_percent(),
                "bands_db": shell.equalizer.bands().iter().map(|b| b.gain_db).collect::<Vec<_>>(),
            }))
        }
        "/api/media/subtitles_convert" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw = body.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let fmt = body.get("format").and_then(|v| v.as_str()).unwrap_or("srt");
            let offset_ms = body.get("offset_ms").and_then(|v| v.as_i64()).unwrap_or(0);
            let cues = match fmt {
                "ass" | "ssa" => parse_ass(raw),
                "vtt" => parse_vtt(raw),
                _ => parse_srt(raw),
            };
            ok_json(&serde_json::json!({
                "cue_count": cues.len(),
                "webvtt": format_as_webvtt(&cues, offset_ms),
            }))
        }
        "/api/media/tts/state" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "state": shell.tts_session.state(),
                "progress": shell.tts_session.progress(),
                "current_segment": shell.tts_session.current_segment(),
                "config": shell.tts_session.config(),
            }))
        }
        "/api/media/tts/control" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let action = body.get("action").and_then(|v| v.as_str()).unwrap_or("");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match action {
                "load" => {
                    let text = body.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    shell.tts_session.load_text(text);
                }
                "play" => {
                    let _ = shell.tts_session.play();
                }
                "pause" => shell.tts_session.pause(),
                "stop" => shell.tts_session.stop(),
                "next" => {
                    let _ = shell.tts_session.next_sentence();
                }
                "prev" => {
                    let _ = shell.tts_session.prev_sentence();
                }
                "config" => {
                    if let Ok(cfg) = serde_json::from_value::<TtsConfig>(
                        body.get("config")
                            .cloned()
                            .unwrap_or(serde_json::Value::Null),
                    ) {
                        *shell.tts_session.config_mut() = cfg.sanitized();
                    }
                }
                _ => {}
            }
            ok_json(&serde_json::json!({
                "ok": true,
                "state": shell.tts_session.state(),
                "progress": shell.tts_session.progress(),
                "current_segment": shell.tts_session.current_segment(),
            }))
        }
        "/api/media/captions/state" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "config": shell.live_captions.config,
                "visible_lines": shell.live_captions.visible_lines(),
            }))
        }
        "/api/media/captions/config" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(cfg) = serde_json::from_value::<LiveCaptionsConfig>(body) else {
                return Some(err_json("400 Bad Request", "Invalid LiveCaptionsConfig"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.live_captions.config = cfg;
            ok_true()
        }
        "/api/media/captions/export" => {
            let fmt = params.get("format").map(String::as_str).unwrap_or("srt");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let out = if fmt == "txt" {
                shell.live_captions.export_txt()
            } else {
                shell.live_captions.export_srt()
            };
            HttpResponse::text("200 OK", &out)
        }
        "/api/cast/status" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "discovery_active": shell.cast_controller.is_discovery_active(),
                "active_sockets": shell.cast_controller.active_socket_count(),
                "devices": shell.cast_controller.discovered_devices(),
                "session": shell.cast_controller.session_state(),
                "mullvad_lan_exception": shell.cast_controller.mullvad_lan_exception_target(),
            }))
        }
        "/api/cast/discover_start" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let res = shell
                .cast_controller
                .begin_user_discovery_session(unix_now().saturating_mul(1000));
            ok_json(&serde_json::json!({
                "ok": res.is_ok(),
                "discovery_active": shell.cast_controller.is_discovery_active(),
            }))
        }
        "/api/cast/discover_stop" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.cast_controller.end_discovery_session();
            ok_json(&serde_json::json!({
                "ok": true,
                "discovery_active": shell.cast_controller.is_discovery_active(),
                "active_sockets": shell.cast_controller.active_socket_count(),
            }))
        }
        "/api/cast/command" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(cmd) = serde_json::from_value::<CastPlaybackCommand>(body) else {
                return Some(err_json("400 Bad Request", "Invalid CastPlaybackCommand"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.cast_controller.send_command(cmd) {
                Ok(wire) => ok_json(&serde_json::json!({
                    "ok": true,
                    "wire_bytes": wire.payload.len(),
                    "endpoint": wire.endpoint_hint
                })),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }


        _ => return None,
    };
    Some(resp)
}
