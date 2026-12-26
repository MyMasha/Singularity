use super::{
    cached_download_file_exists, deserialize_field, deserialize_json, err_json, has_control_chars,
    has_parent_dir_component, invoke_open_download_file, invoke_open_downloads_folder,
    invoke_reveal_download_file, is_dangerous_auto_open_filename, is_unc_canonical_path,
    is_unc_or_device_path, j_opt_finite_f64, jstr, jstr_opt, jstr_or, ju64, ok_flag, ok_json,
    ok_true, try_resp, validate_bounded_str, validate_http_url, validate_nonempty_str,
    verify_safe_local_path, ApiRouteModule, RouteContext, CEF_DOWNLOAD_CONTROL_HOOK,
};
use crate::roaming_store::unix_now;
use crate::server::HttpResponse;
use crate::shell::SingularityBrowserShell;
use singularity_cast::CastPlaybackCommand;
use singularity_core::{
    classify_download_danger, classify_download_danger_for_paths, is_blocked_open_download_path,
    verify_file_sha256, DownloadCategory, DownloadDangerLevel, DownloadRoutingRule,
    DownloadSegmentPlan, DownloadState,
};
use singularity_media::{
    format_as_webvtt, parse_ass, parse_srt, parse_vtt, probe_platform_capabilities,
    EqualizerPreset, LiveCaptionsConfig, MediaControlAction, TabMediaSession, TtsConfig,
};
use std::path::{Component, Path, PathBuf};

const MAX_DOWNLOAD_ROUTING_RULES: usize = 256;
const MAX_VERIFY_SHA256_BYTES: u64 = 256 * 1024 * 1024;
const MAX_MEDIA_SESSIONS: usize = 256;
const MAX_SUBTITLE_TEXT_BYTES: usize = 512 * 1024;
const MAX_TTS_TEXT_BYTES: usize = 256 * 1024;

fn schedule_downloads_if_persistent(shell: &mut SingularityBrowserShell) {
    if !shell.private_browsing_active {
        let persistent = shell.core.download_manager.persistent_records();
        shell.roaming.schedule_save_downloads_history(&persistent);
    }
}

fn push_non_unc_canonical_dir(out: &mut Vec<PathBuf>, dir: &Path) {
    if let Ok(canon) = std::fs::canonicalize(dir) {
        if !is_unc_canonical_path(&canon) {
            out.push(canon);
        }
    }
}

fn collect_allowed_download_roots(shell: &SingularityBrowserShell) -> Vec<PathBuf> {
    let mut allowed_roots = Vec::with_capacity(3);
    push_non_unc_canonical_dir(&mut allowed_roots, &crate::server::resolve_downloads_dir());
    let profile_dl = shell.roaming.root_dir().join("downloads");
    push_non_unc_canonical_dir(&mut allowed_roots, &profile_dl);
    if let Some(ref custom) = shell.roaming.profile.download_dir {
        let trimmed_dir = custom.trim();
        if !trimmed_dir.is_empty()
            && !is_unc_or_device_path(trimmed_dir)
            && !has_parent_dir_component(trimmed_dir)
        {
            push_non_unc_canonical_dir(&mut allowed_roots, Path::new(trimmed_dir));
        }
    }
    allowed_roots
}

fn validate_routing_rule(
    rule: &mut DownloadRoutingRule,
    allowed_roots: &[PathBuf],
) -> Result<(), HttpResponse> {
    let id = validate_nonempty_str(&rule.id, "id", 128)?.to_string();
    rule.id = id;
    let target_dir = rule.target_dir.trim();
    if target_dir.is_empty()
        || target_dir.len() > 1024
        || has_control_chars(target_dir)
        || is_unc_or_device_path(target_dir)
        || has_parent_dir_component(target_dir)
    {
        return Err(err_json(
            "400 Bad Request",
            "Invalid or disallowed download routing target_dir",
        ));
    }
    let target_path = Path::new(target_dir);
    if !target_path.is_absolute() {
        return Err(err_json(
            "400 Bad Request",
            "Download routing target_dir must be an absolute path",
        ));
    }
    for comp in target_path.components() {
        match comp {
            Component::ParentDir => {
                return Err(err_json(
                    "400 Bad Request",
                    "Path traversal is not permitted in target_dir",
                ));
            }
            Component::Prefix(pref) if !matches!(pref.kind(), std::path::Prefix::Disk(_)) => {
                return Err(err_json(
                    "400 Bad Request",
                    "Only local drive paths are permitted in target_dir",
                ));
            }
            Component::Normal(seg) if seg.to_string_lossy().contains(':') => {
                return Err(err_json(
                    "400 Bad Request",
                    "Alternate data streams are not permitted in target_dir",
                ));
            }
            _ => {}
        }
    }
    // Walk up to the deepest existing ancestor, reject symlinks/reparse points, and canonicalize
    // so both existing and not-yet-created subdirectories are confined inside allowed_roots.
    let mut existing = target_path;
    let mut missing_tail: Vec<&std::ffi::OsStr> = Vec::new();
    let canon_base = loop {
        match std::fs::symlink_metadata(existing) {
            Ok(meta) => {
                if super::is_unsafe_symlink_or_reparse(existing, &meta) || !meta.file_type().is_dir()
                {
                    return Err(err_json(
                        "400 Bad Request",
                        "Download routing target_dir must reside in a real non-symlink directory",
                    ));
                }
                for anc in existing.ancestors().skip(1) {
                    if anc.as_os_str().is_empty() || anc.parent().is_none() {
                        break;
                    }
                    let ameta = std::fs::symlink_metadata(anc).map_err(|_| {
                        err_json("400 Bad Request", "Parent directory is not accessible")
                    })?;
                    if super::is_unsafe_symlink_or_reparse(anc, &ameta) {
                        return Err(err_json(
                            "400 Bad Request",
                            "Symbolic links or reparse points in target_dir are not permitted",
                        ));
                    }
                }
                let canon = std::fs::canonicalize(existing).map_err(|_| {
                    err_json("400 Bad Request", "Unable to canonicalize target_dir")
                })?;
                if is_unc_canonical_path(&canon) {
                    return Err(err_json(
                        "400 Bad Request",
                        "UNC network paths are not permitted in target_dir",
                    ));
                }
                break canon;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = existing.file_name() else {
                    return Err(err_json(
                        "400 Bad Request",
                        "Download routing target_dir must reside inside an allowed downloads root",
                    ));
                };
                missing_tail.push(name);
                let Some(parent) = existing.parent() else {
                    return Err(err_json(
                        "400 Bad Request",
                        "Download routing target_dir must reside inside an allowed downloads root",
                    ));
                };
                existing = parent;
            }
            Err(_) => {
                return Err(err_json(
                    "400 Bad Request",
                    "Download routing target_dir is not accessible",
                ));
            }
        }
    };
    let mut resolved = canon_base;
    for seg in missing_tail.into_iter().rev() {
        resolved.push(seg);
    }
    if !allowed_roots.iter().any(|root| resolved.starts_with(root)) {
        return Err(err_json(
            "403 Forbidden",
            "Download routing target_dir must reside inside the configured downloads directory",
        ));
    }
    rule.target_dir = target_dir.to_string();

    if let Some(ref tpl) = rule.filename_template {
        let t = tpl.trim();
        if t.len() > 256
            || has_control_chars(t)
            || t.contains('/')
            || t.contains('\\')
            || t.contains("..")
            || t.contains(':')
        {
            return Err(err_json(
                "400 Bad Request",
                "Invalid filename_template in download routing rule",
            ));
        }
    }
    if let Some(ref ext) = rule.extension_glob {
        validate_bounded_str(ext, "extension_glob", 256, false)?;
    }
    if let Some(ref dom) = rule.source_domain_glob {
        validate_bounded_str(dom, "source_domain_glob", 256, false)?;
    }
    Ok(())
}

pub(super) struct DownloadsMediaRoutes;

impl ApiRouteModule for DownloadsMediaRoutes {
    fn name(&self) -> &'static str {
        "downloads_media"
    }

    fn prefixes(&self) -> &'static [&'static str] {
        &["/api/downloads/", "/api/media/", "/api/cast/"]
    }

    fn handle(&self, ctx: &RouteContext<'_>) -> Option<HttpResponse> {
        handle(ctx)
    }
}

fn handle(ctx: &RouteContext<'_>) -> Option<HttpResponse> {
    let resp = match ctx.path {
        // ====================================================================
        // DOMAIN 6: DOWNLOADS, GLOBAL MEDIA CONTROLS, DSP EQ 600%, TTS, CAPTIONS, CAST
        // ====================================================================
        "/api/downloads/list" => {
            try_resp!(ctx.require_get());
            let cur_rev = super::downloads_revision();
            let client_rev = ctx.params.get("rev").and_then(|s| s.parse::<u64>().ok());
            if client_rev == Some(cur_rev) && !super::has_active_downloads() {
                return Some(ok_json(&serde_json::json!({
                    "unchanged": true,
                    "rev": cur_rev,
                })));
            }
            let (raw_records, active_count, queued_count, max_concurrent, rules) = {
                let shell = ctx.lock_shell();
                (
                    shell.core.download_manager.records().to_vec(),
                    shell.core.download_manager.active_count(),
                    shell.core.download_manager.queued_count(),
                    shell.core.download_manager.max_concurrent(),
                    shell.core.download_manager.routing_rules().to_vec(),
                )
            };
            super::set_has_active_downloads(active_count > 0 || queued_count > 0);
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
                rev: u64,
                records: Vec<EnrichedDownloadRecord<'a>>,
                active_count: usize,
                queued_count: usize,
                max_concurrent: usize,
                rules: &'a [DownloadRoutingRule],
            }
            let now_unix = unix_now();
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
                rev: cur_rev,
                records: enriched,
                active_count,
                queued_count,
                max_concurrent,
                rules: &rules,
            })
        }
        "/api/downloads/enqueue" => {
            let body = try_resp!(ctx.post_json());
            let url = try_resp!(validate_http_url(
                jstr(&body, "url"),
                4096,
                "Invalid download URL: only http:// and https:// URLs are allowed",
            ));
            let raw_filename = jstr_or(&body, "filename", "download.bin").trim();
            let filename = if raw_filename.is_empty() {
                "download.bin"
            } else {
                if raw_filename.len() > 255
                    || has_control_chars(raw_filename)
                    || raw_filename == "."
                    || raw_filename == ".."
                    || raw_filename.contains("..")
                    || raw_filename.contains(['/', '\\', ':', '<', '>', '"', '|', '?', '*'])
                {
                    return Some(err_json(
                        "400 Bad Request",
                        "Invalid download filename (path separators, traversal, and reserved characters are disallowed)",
                    ));
                }
                raw_filename
            };
            let referrer = jstr_opt(&body, "referrer")
                .map(|r| validate_bounded_str(r, "referrer", 4096, false))
                .transpose();
            let referrer = try_resp!(referrer);
            let mime = jstr_opt(&body, "mime")
                .map(|m| validate_bounded_str(m, "mime", 256, false))
                .transpose();
            let mime = try_resp!(mime);
            let total = body.get("total_bytes").and_then(|v| v.as_u64());
            let mut shell = ctx.lock_shell();
            let is_private = shell.private_browsing_active;
            let core = &mut shell.core;
            let danger = classify_download_danger(filename, url, referrer, Some(&core.threat_guard));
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
            let active = core.download_manager.active_count() > 0
                || core.download_manager.queued_count() > 0;
            drop(shell);
            super::set_has_active_downloads(active);
            super::bump_downloads_revision();
            ok_json(&serde_json::json!({ "ok": true, "id": id, "record": rec, "danger": danger }))
        }
        "/api/downloads/action" => {
            let body = try_resp!(ctx.post_json());
            let id = ju64(&body, "id", 0);
            let action = jstr(&body, "action").trim();
            let explicit_path = jstr_opt(&body, "path").map(str::to_string);

            match action {
                "open_folder" => {
                    let custom_dir = ctx.lock_shell().roaming.profile.download_dir.clone();
                    match invoke_open_downloads_folder(custom_dir.as_deref()) {
                        Ok(()) => ok_true(),
                        Err(e) => err_json("400 Bad Request", e),
                    }
                }
                "open" | "reveal" => {
                    let (target_path, allowed_dirs, tracked_paths) = {
                        let shell = ctx.lock_shell();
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
                            let trimmed = custom.trim();
                            if !trimmed.is_empty() {
                                dirs.push(trimmed.to_string());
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
                            if action == "open" && is_blocked_open_download_path(&target_path) {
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
                    if id == 0 {
                        return Some(err_json("400 Bad Request", "Missing or invalid download id."));
                    }
                    let (ok, cancel_cef_id) = {
                        let mut shell = ctx.lock_shell();
                        let (is_ephemeral, cancel_cef_id) = shell
                            .core
                            .download_manager
                            .get(id)
                            .map(|r| {
                                let live = matches!(
                                    r.state,
                                    DownloadState::InProgress
                                        | DownloadState::Queued
                                        | DownloadState::Paused
                                );
                                (r.ephemeral_private, if live { r.cef_download_id } else { None })
                            })
                            .unwrap_or((false, None));
                        let removed = shell.core.download_manager.remove_record(id);
                        if removed && !is_ephemeral {
                            schedule_downloads_if_persistent(&mut shell);
                        }
                        if removed {
                            let active = shell.core.download_manager.active_count() > 0
                                || shell.core.download_manager.queued_count() > 0;
                            super::set_has_active_downloads(active);
                            super::bump_downloads_revision();
                        }
                        (removed, cancel_cef_id)
                    };
                    if let (Some(cid), Some(hook)) = (cancel_cef_id, CEF_DOWNLOAD_CONTROL_HOOK.get())
                    {
                        hook(cid, "cancel");
                    }
                    ok_flag(ok)
                }
                "clear_completed" => {
                    let cleared = {
                        let mut shell = ctx.lock_shell();
                        let n = shell.core.download_manager.clear_completed();
                        schedule_downloads_if_persistent(&mut shell);
                        if n > 0 {
                            super::bump_downloads_revision();
                        }
                        n
                    };
                    ok_json(&serde_json::json!({ "ok": true, "cleared": cleared }))
                }
                "toggle_auto_open" => {
                    if id == 0 {
                        return Some(err_json("400 Bad Request", "Missing or invalid download id."));
                    }
                    let desired_opt = body.get("auto_open").and_then(|v| v.as_bool());
                    let res = {
                        let mut shell = ctx.lock_shell();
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
                        if ok && !rec.ephemeral_private {
                            schedule_downloads_if_persistent(&mut shell);
                        }
                        if ok {
                            super::bump_downloads_revision();
                        }
                        (ok, next)
                    };
                    ok_json(&serde_json::json!({ "ok": res.0, "auto_open": res.1 }))
                }
                "pause" | "resume" | "cancel" | "retry" => {
                    if id == 0 {
                        return Some(err_json("400 Bad Request", "Missing or invalid download id."));
                    }
                    let has_cef_hook = CEF_DOWNLOAD_CONTROL_HOOK.get().is_some();
                    let (ok, cef_id, stale_unresumable) = {
                        let mut shell = ctx.lock_shell();
                        let rec_meta = shell
                            .core
                            .download_manager
                            .get(id)
                            .map(|r| (r.cef_download_id, r.ephemeral_private));
                        if let Some((cef_id, is_ephemeral)) = rec_meta {
                            if matches!(action, "resume" | "retry")
                                && has_cef_hook
                                && cef_id.is_none()
                            {
                                (false, None, true)
                            } else {
                                let now = unix_now();
                                let ok = match action {
                                    "pause" => shell.core.download_manager.pause(id, now),
                                    "resume" => shell.core.download_manager.resume(id, now),
                                    "cancel" => shell.core.download_manager.cancel(id, now),
                                    "retry" => shell.core.download_manager.retry(id, now),
                                    _ => false,
                                };
                                if ok && !is_ephemeral {
                                    schedule_downloads_if_persistent(&mut shell);
                                }
                                if ok {
                                    let active = shell.core.download_manager.active_count() > 0
                                        || shell.core.download_manager.queued_count() > 0;
                                    super::set_has_active_downloads(active);
                                    super::bump_downloads_revision();
                                }
                                (ok, cef_id, false)
                            }
                        } else {
                            (false, None, false)
                        }
                    };
                    if stale_unresumable {
                        return Some(err_json(
                            "409 Conflict",
                            "Interrupted download from a previous session cannot be resumed directly; please restart it from the source link.",
                        ));
                    }
                    let mut cef_dispatched = false;
                    if matches!(action, "pause" | "resume" | "cancel") {
                        if let (Some(cid), Some(hook)) = (cef_id, CEF_DOWNLOAD_CONTROL_HOOK.get()) {
                            hook(cid, action);
                            cef_dispatched = true;
                        }
                    }
                    ok_json(&serde_json::json!({
                        "ok": ok,
                        "cef_dispatched": cef_dispatched
                    }))
                }
                _ => err_json("400 Bad Request", "Unsupported download action."),
            }
        }
        "/api/downloads/verify_sha256" => {
            let body = try_resp!(ctx.post_json());
            let expected_sha256 =
                try_resp!(validate_nonempty_str(jstr(&body, "expected_sha256"), "expected_sha256", 128));
            let canon_target = match verify_safe_local_path(
                jstr(&body, "path"),
                true,
                Some(2048),
                Some(MAX_VERIFY_SHA256_BYTES),
            ) {
                Ok(c) => c,
                Err(e) => return Some(err_json("400 Bad Request", e)),
            };
            let allowed_roots = collect_allowed_download_roots(&ctx.lock_shell());
            if !allowed_roots.iter().any(|root| canon_target.starts_with(root)) {
                return Some(err_json(
                    "403 Forbidden",
                    "File path must reside inside the configured downloads directory",
                ));
            }
            match verify_file_sha256(&canon_target, expected_sha256) {
                Ok(matched) => ok_json(&serde_json::json!({ "ok": true, "matched": matched })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/downloads/rules" => {
            if ctx.is_post() {
                let body = try_resp!(ctx.parse_json_strict());
                let mut rule: DownloadRoutingRule =
                    try_resp!(deserialize_json(body, "Invalid DownloadRoutingRule"));
                let mut shell = ctx.lock_shell();
                let allowed_roots = collect_allowed_download_roots(&shell);
                try_resp!(validate_routing_rule(&mut rule, &allowed_roots));
                if shell.core.download_manager.routing_rules().len() >= MAX_DOWNLOAD_ROUTING_RULES {
                    return Some(err_json(
                        "400 Bad Request",
                        "Maximum number of download routing rules reached",
                    ));
                }
                shell.core.download_manager.add_routing_rule(rule);
                super::bump_downloads_revision();
                ok_true()
            } else {
                let shell = ctx.lock_shell();
                ok_json(&serde_json::json!({
                    "rules": shell.core.download_manager.routing_rules()
                }))
            }
        }
        "/api/downloads/prism/status" => {
            try_resp!(ctx.require_get());
            let (root, enabled) = {
                let shell = ctx.lock_shell();
                (
                    shell.roaming.root_dir().to_path_buf(),
                    shell.roaming.profile.prism_download_manager_enabled,
                )
            };
            let status = crate::prism::get_prism_status(&root, enabled);
            ok_json(&status)
        }
        "/api/downloads/prism/install" => {
            let body = try_resp!(ctx.post_json());
            let force_update = body
                .get("force")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let (root, enabled) = {
                let shell = ctx.lock_shell();
                (
                    shell.roaming.root_dir().to_path_buf(),
                    shell.roaming.profile.prism_download_manager_enabled,
                )
            };
            let started = crate::prism::start_prism_install_async(root.clone(), force_update);
            let status = crate::prism::get_prism_status(&root, enabled);
            ok_json(&serde_json::json!({
                "ok": true,
                "started": started,
                "status": status
            }))
        }
        "/api/downloads/prism/toggle" => {
            let body = try_resp!(ctx.post_json());
            let next_enabled = body
                .get("enabled")
                .and_then(|v| v.as_bool())
                .ok_or_else(|| err_json("400 Bad Request", "Missing boolean 'enabled' field"));
            let next_enabled = try_resp!(next_enabled);
            let (root, is_private) = {
                let mut shell = ctx.lock_shell();
                let prev = shell.roaming.profile.prism_download_manager_enabled;
                shell.roaming.profile.prism_download_manager_enabled = next_enabled;
                if !shell.private_browsing_active {
                    if let Err(e) = shell.roaming.save_profile() {
                        shell.roaming.profile.prism_download_manager_enabled = prev;
                        return Some(err_json(
                            "500 Internal Server Error",
                            format!("Failed to persist Prism setting: {}", e),
                        ));
                    }
                }
                (
                    shell.roaming.root_dir().to_path_buf(),
                    shell.private_browsing_active,
                )
            };
            if next_enabled
                && !is_private
                && cfg!(target_os = "windows")
                && !crate::prism::is_prism_available_for_handoff(&root)
            {
                let _ = crate::prism::start_prism_install_async(root.clone(), false);
            }
            let status = crate::prism::get_prism_status(&root, next_enabled);
            ok_json(&serde_json::json!({
                "ok": true,
                "status": status
            }))
        }
        "/api/downloads/prism/open" => {
            let _body = try_resp!(ctx.post_json());
            let root = {
                let shell = ctx.lock_shell();
                shell.roaming.root_dir().to_path_buf()
            };
            match crate::prism::open_prism_ui(&root) {
                Ok(msg) => ok_json(&serde_json::json!({ "ok": true, "message": msg })),
                Err(e) => err_json("400 Bad Request", e),
            }
        }
        "/api/downloads/prism/send" => {
            let body = try_resp!(ctx.post_json());
            let url = try_resp!(validate_http_url(
                jstr(&body, "url"),
                4096,
                "Invalid download URL: only http:// and https:// URLs are allowed",
            ));
            if !crate::prism::is_prism_interceptable_url(url) {
                return Some(err_json(
                    "400 Bad Request",
                    "Local loopback URLs cannot be handed off to Prism",
                ));
            }
            let filename = jstr_opt(&body, "filename")
                .map(|s| validate_bounded_str(s, "filename", 255, false))
                .transpose();
            let filename = try_resp!(filename).map(String::from);
            let referrer = jstr_opt(&body, "referrer")
                .map(|s| validate_bounded_str(s, "referrer", 4096, false))
                .transpose();
            let referrer = try_resp!(referrer)
                .filter(|r| crate::prism::is_prism_interceptable_url(r))
                .map(String::from);
            let root = {
                let shell = ctx.lock_shell();
                shell.roaming.root_dir().to_path_buf()
            };
            let outcome = crate::prism::handoff_download_to_prism(
                &root,
                crate::prism::PrismDownloadRequest {
                    url: url.to_string(),
                    final_url: None,
                    filename,
                    mime: None,
                    referrer: referrer.clone(),
                    page_url: referrer,
                    cookies: None,
                    user_agent: None,
                    file_size: None,
                    deadline_ms: None,
                },
            );
            if outcome.accepted {
                ok_json(&serde_json::json!({
                    "ok": true,
                    "accepted": true,
                    "download_id": outcome.download_id
                }))
            } else {
                ok_json(&serde_json::json!({
                    "ok": false,
                    "accepted": false,
                    "reason": outcome.reason.unwrap_or_else(|| "Prism did not accept download".into())
                }))
            }
        }
        "/api/media/sessions" => {
            let shell = ctx.lock_shell();
            ok_json(&serde_json::json!({
                "sessions": shell.media_sessions.sessions(),
                "os_transport": shell.media_sessions.os_transport_metadata(shell.private_browsing_active),
            }))
        }
        "/api/media/session_upsert" => {
            let body = try_resp!(ctx.post_json());
            let session: TabMediaSession =
                try_resp!(deserialize_json(body, "Invalid TabMediaSession"));
            try_resp!(validate_bounded_str(&session.title, "title", 512, false));
            try_resp!(validate_bounded_str(&session.artist, "artist", 256, false));
            try_resp!(validate_bounded_str(&session.album, "album", 256, false));
            try_resp!(validate_bounded_str(&session.origin, "origin", 512, false));
            if let Some(ref art) = session.artwork_url {
                try_resp!(validate_bounded_str(art, "artwork_url", 2048, false));
            }
            if let Some(ref dev) = session.output_device_id {
                try_resp!(validate_bounded_str(dev, "output_device_id", 256, false));
            }
            let mut shell = ctx.lock_shell();
            let exists = shell
                .media_sessions
                .sessions()
                .iter()
                .any(|s| s.tab_id == session.tab_id);
            if !exists && shell.media_sessions.sessions().len() >= MAX_MEDIA_SESSIONS {
                return Some(err_json(
                    "400 Bad Request",
                    "Maximum number of media sessions reached",
                ));
            }
            shell.media_sessions.register_or_update(session);
            ok_true()
        }
        "/api/media/control" => {
            let body = try_resp!(ctx.post_json());
            let tab_id = body.get("tab_id").and_then(|v| v.as_u64());
            let action: MediaControlAction =
                try_resp!(deserialize_field(&body, "action", "Invalid MediaControlAction"));
            let applied = ctx.lock_shell().media_sessions.dispatch_action(tab_id, action);
            ok_json(&serde_json::json!({ "ok": applied.is_some(), "session": applied }))
        }
        "/api/media/capabilities" => ok_json(&probe_platform_capabilities()),
        "/api/media/equalizer" => {
            let body = try_resp!(ctx.post_json());
            let boost_opt = try_resp!(j_opt_finite_f64(
                &body,
                "volume_boost_percent",
                "Invalid volume_boost_percent"
            ));
            if let Some(boost) = boost_opt {
                if !(0.0..=600.0).contains(&boost) {
                    return Some(err_json(
                        "400 Bad Request",
                        "volume_boost_percent must be between 0 and 600",
                    ));
                }
            }
            let preset_opt = match jstr_opt(&body, "preset") {
                None => None,
                Some("flat") => Some(EqualizerPreset::Flat),
                Some("event_horizon" | "sub_bass") => Some(EqualizerPreset::EventHorizonSubBass),
                Some("harman") => Some(EqualizerPreset::HarmanOverEar2018),
                Some("vocal" | "podcast") => Some(EqualizerPreset::VocalPodcast),
                Some("cinema") => Some(EqualizerPreset::Cinema),
                Some("gaming") => Some(EqualizerPreset::Gaming),
                Some(_) => {
                    return Some(err_json("400 Bad Request", "Unsupported equalizer preset"));
                }
            };
            let mut shell = ctx.lock_shell();
            if let Some(boost) = boost_opt {
                shell.equalizer.set_volume_boost_percent(boost);
            }
            if let Some(preset) = preset_opt {
                shell.equalizer.apply_preset(preset);
            }
            if let Some(gains) = body.get("bands_db").and_then(|v| v.as_array()) {
                for (i, g) in gains.iter().take(10).enumerate() {
                    if let Some(db) = g.as_f64().filter(|v| v.is_finite()) {
                        shell
                            .equalizer
                            .set_band_gain_db(i, db.clamp(-24.0, 24.0), 1.41);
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
            let body = try_resp!(ctx.post_json());
            let raw = jstr(&body, "text");
            if raw.len() > MAX_SUBTITLE_TEXT_BYTES {
                return Some(err_json(
                    "400 Bad Request",
                    "Subtitle payload exceeds maximum size limit",
                ));
            }
            let offset_ms = body.get("offset_ms").and_then(|v| v.as_i64()).unwrap_or(0);
            let cues = match jstr_or(&body, "format", "srt") {
                "ass" | "ssa" => parse_ass(raw),
                "vtt" => parse_vtt(raw),
                "srt" => parse_srt(raw),
                _ => {
                    return Some(err_json(
                        "400 Bad Request",
                        "Unsupported subtitle format (expected 'srt', 'vtt', 'ass', or 'ssa')",
                    ));
                }
            };
            ok_json(&serde_json::json!({
                "cue_count": cues.len(),
                "webvtt": format_as_webvtt(&cues, offset_ms),
            }))
        }
        "/api/media/tts/state" => {
            let mut shell = ctx.lock_shell();
            let tts = shell.tts_session();
            ok_json(&serde_json::json!({
                "state": tts.state(),
                "progress": tts.progress(),
                "current_segment": tts.current_segment(),
                "config": tts.config(),
            }))
        }
        "/api/media/tts/control" => {
            let body = try_resp!(ctx.post_json());
            let action = jstr(&body, "action").trim();
            let mut shell = ctx.lock_shell();
            match action {
                "load" => {
                    let text = jstr(&body, "text");
                    if text.len() > MAX_TTS_TEXT_BYTES {
                        return Some(err_json(
                            "400 Bad Request",
                            "TTS text exceeds maximum size limit",
                        ));
                    }
                    shell.tts_session().load_text(text);
                }
                "play" => {
                    let _ = shell.tts_session().play();
                }
                "pause" => shell.tts_session().pause(),
                "stop" => shell.tts_session().stop(),
                "next" => {
                    let _ = shell.tts_session().next_sentence();
                }
                "prev" => {
                    let _ = shell.tts_session().prev_sentence();
                }
                "config" => {
                    let cfg: TtsConfig =
                        try_resp!(deserialize_field(&body, "config", "Invalid TtsConfig"));
                    *shell.tts_session().config_mut() = cfg.sanitized();
                }
                _ => return Some(err_json("400 Bad Request", "Unsupported TTS action")),
            }
            let tts = shell.tts_session();
            ok_json(&serde_json::json!({
                "ok": true,
                "state": tts.state(),
                "progress": tts.progress(),
                "current_segment": tts.current_segment(),
            }))
        }
        "/api/media/captions/state" => {
            let mut shell = ctx.lock_shell();
            let lc = shell.live_captions();
            ok_json(&serde_json::json!({
                "config": lc.config,
                "visible_lines": lc.visible_lines(),
            }))
        }
        "/api/media/captions/config" => {
            let body = try_resp!(ctx.post_json());
            let mut cfg: LiveCaptionsConfig =
                try_resp!(deserialize_json(body, "Invalid LiveCaptionsConfig"));
            cfg.font_size_px = cfg.font_size_px.clamp(12, 72);
            cfg.bg_opacity_pct = cfg.bg_opacity_pct.min(100);
            cfg.max_lines = cfg.max_lines.clamp(1, 8);
            ctx.lock_shell().live_captions().config = cfg;
            ok_true()
        }
        "/api/media/captions/export" => {
            let fmt = ctx.param("format").trim();
            let mut shell = ctx.lock_shell();
            let lc = shell.live_captions();
            let out = match fmt {
                "" | "srt" => lc.export_srt(),
                "txt" => lc.export_txt(),
                _ => {
                    return Some(err_json(
                        "400 Bad Request",
                        "Unsupported captions export format (expected 'srt' or 'txt')",
                    ));
                }
            };
            HttpResponse::text("200 OK", &out)
        }
        "/api/cast/status" => {
            let shell = ctx.lock_shell();
            ok_json(&serde_json::json!({
                "discovery_active": shell.cast_controller.is_discovery_active(),
                "active_sockets": shell.cast_controller.active_socket_count(),
                "devices": shell.cast_controller.discovered_devices(),
                "session": shell.cast_controller.session_state(),
                "mullvad_lan_exception": shell.cast_controller.mullvad_lan_exception_target(),
            }))
        }
        "/api/cast/discover_start" => {
            try_resp!(ctx.require_post());
            let mut shell = ctx.lock_shell();
            let res = shell
                .cast_controller
                .begin_user_discovery_session(unix_now().saturating_mul(1000));
            ok_json(&serde_json::json!({
                "ok": res.is_ok(),
                "discovery_active": shell.cast_controller.is_discovery_active(),
            }))
        }
        "/api/cast/discover_stop" => {
            try_resp!(ctx.require_post());
            let mut shell = ctx.lock_shell();
            shell.cast_controller.end_discovery_session();
            ok_json(&serde_json::json!({
                "ok": true,
                "discovery_active": shell.cast_controller.is_discovery_active(),
                "active_sockets": shell.cast_controller.active_socket_count(),
            }))
        }
        "/api/cast/command" => {
            let body = try_resp!(ctx.post_json());
            let cmd: CastPlaybackCommand =
                try_resp!(deserialize_json(body, "Invalid CastPlaybackCommand"));
            let mut shell = ctx.lock_shell();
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
