use super::{
    build_omnibox_response_and_recent_links, deserialize_json, err_json,
    filter_safe_bookmark_tree_nodes, has_control_chars, host_matches_domain, j_opt_usize,
    j_opt_usize_opt, jbool, jstr, jstr_opt, jstr_or, jstr_vec_bounded, lock_shell,
    normalize_history_domain, ok_json, ok_true, sync_roaming_bookmarks_from_store, try_resp,
    validate_bounded_str, validate_nonempty_str, ApiRouteModule, RecentLinkDto, RouteContext,
};
#[cfg(not(target_os = "windows"))]
use super::{build_pinned_https_curl_command, parse_curl_http_response, run_curl_bounded};
use crate::bookmarks_store::{
    parse_netscape_html_tree_with_stats, BookmarkNodeKind, BookmarkNodeUpdate, NewBookmarkNode,
    ROOT_BOOKMARK_BAR, ROOT_OTHER_BOOKMARKS,
};
use crate::history_store::{HistoryQueryParams, VisitTransitionType};
use crate::omnibox::{generate_qr_svg, SearchEngineEntry};
use crate::roaming_store::unix_now;
use crate::server::HttpResponse;
use crate::shell::SingularityBrowserShell;
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_NETSCAPE_IMPORT_HTML_BYTES: usize = 8 * 1024 * 1024;
const MAX_HISTORY_DELETE_IDS: usize = 10_000;
const MAX_BOOKMARK_ALL_TABS: usize = 500;

fn validate_bookmark_custom_icon(raw_icon: &str) -> Result<String, HttpResponse> {
    let s = validate_bounded_str(raw_icon, "custom_icon", 256, false)?;
    if s.contains(':') && crate::server::parse_http_url_authority(s).is_err() {
        return Err(err_json(
            "400 Bad Request",
            "Invalid custom_icon: dangerous or unsupported URL scheme",
        ));
    }
    Ok(s.to_string())
}

fn validate_bookmark_tags_slice(tags: &[String]) -> Result<Vec<String>, HttpResponse> {
    let mut out = Vec::with_capacity(tags.len().min(64));
    for tag in tags.iter().take(64) {
        out.push(validate_bounded_str(tag.trim(), "tag", 64, false)?.to_string());
    }
    Ok(out)
}

pub(super) struct BrowsingRoutes;

impl ApiRouteModule for BrowsingRoutes {
    fn name(&self) -> &'static str {
        "browsing"
    }

    fn prefixes(&self) -> &'static [&'static str] {
        &[
            "/api/omnibox/",
            "/api/ntp/",
            "/api/search_engines/",
            "/api/history/",
            "/api/bookmarks/",
        ]
    }

    fn handle(&self, ctx: &RouteContext<'_>) -> Option<HttpResponse> {
        handle(ctx)
    }
}

fn handle(ctx: &RouteContext<'_>) -> Option<HttpResponse> {
    let resp = match ctx.path {
        // ====================================================================
        // DOMAIN 2: OMNIBOX, SEARCH ENGINES, QR CODE & HISTORY
        // ====================================================================
        "/api/omnibox/suggest" => {
            let q = ctx.param("q");
            if q.len() > 2048 || has_control_chars(q) {
                return Some(err_json("400 Bad Request", "Invalid omnibox query"));
            }
            let max_results = ctx.param_usize_clamped("limit", 10, 1, 30);
            let exclude_tabs = ctx
                .params
                .get("exclude_tabs")
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                || ctx
                    .params
                    .get("mode")
                    .is_some_and(|v| v.eq_ignore_ascii_case("ntp"));
            let include_recent = q.trim().is_empty() || exclude_tabs;
            let (result, recent_links) = build_omnibox_response_and_recent_links(
                ctx.shell_mutex,
                q,
                max_results,
                exclude_tabs,
                include_recent,
            );
            if include_recent {
                #[derive(serde::Serialize)]
                struct OmniboxSuggestWithRecent<'a> {
                    #[serde(flatten)]
                    result: &'a crate::omnibox::OmniboxResponse,
                    recent_links: &'a [RecentLinkDto],
                }
                ok_json(&OmniboxSuggestWithRecent {
                    result: &result,
                    recent_links: &recent_links,
                })
            } else {
                ok_json(&result)
            }
        }
        "/api/omnibox/remote_suggest" => {
            handle_remote_suggest(ctx.param("q"), ctx.shell_mutex)
        }
        "/api/ntp/recent" => {
            let max_results = ctx.param_usize_clamped("limit", 8, 1, 30);
            let (result, recent_links) = build_omnibox_response_and_recent_links(
                ctx.shell_mutex,
                "",
                max_results,
                true,
                true,
            );
            #[derive(serde::Serialize)]
            struct NtpRecentResp<'a, I: serde::Serialize> {
                ok: bool,
                recent_links: &'a [RecentLinkDto],
                items: &'a I,
            }
            ok_json(&NtpRecentResp {
                ok: true,
                recent_links: &recent_links,
                items: &result.items,
            })
        }
        "/api/omnibox/qr" => {
            let data = ctx.param("data");
            if data.is_empty() || data.len() > 2048 {
                return Some(err_json("400 Bad Request", "QR data must be 1..=2048 bytes"));
            }
            ok_json(&serde_json::json!({ "ok": true, "svg": generate_qr_svg(data) }))
        }
        "/api/search_engines/list" => {
            let shell = ctx.lock_shell();
            ok_json(&serde_json::json!({
                "engines": shell.omnibox.search_engines.engines,
                "default_normal": shell.omnibox.search_engines.default_engine(false),
                "default_private": shell.omnibox.search_engines.default_engine(true),
            }))
        }
        "/api/search_engines/upsert" => {
            let body = try_resp!(ctx.post_json());
            let mut entry: SearchEngineEntry =
                try_resp!(deserialize_json(body, "Invalid SearchEngineEntry JSON"));
            entry.id = entry.id.trim().to_string();
            entry.name = entry.name.trim().to_string();
            entry.keyword = entry.keyword.trim().to_ascii_lowercase();
            if entry.id.is_empty()
                || entry.id.len() > 64
                || !entry
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return Some(err_json("400 Bad Request", "Invalid search engine id."));
            }
            if entry.name.is_empty()
                || entry.name.len() > 80
                || entry.name.chars().any(|c| c.is_control())
            {
                return Some(err_json("400 Bad Request", "Invalid search engine name."));
            }
            if entry.keyword.is_empty()
                || entry.keyword.len() > 32
                || entry
                    .keyword
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
            {
                return Some(err_json("400 Bad Request", "Invalid search engine keyword."));
            }
            match crate::shell::validate_search_engine_url_template(&entry.search_url_template) {
                Ok(valid_url) => entry.search_url_template = valid_url,
                Err(msg) => return Some(err_json("400 Bad Request", msg)),
            }
            if let Some(ref suggest_raw) = entry.suggest_url_template {
                let st = suggest_raw.trim();
                if st.is_empty() {
                    entry.suggest_url_template = None;
                } else {
                    if st.len() > 2048 || st.chars().any(|c| c.is_control() || c.is_ascii_whitespace()) {
                        return Some(err_json(
                            "400 Bad Request",
                            "Suggest URL template must be a valid https:// URL.",
                        ));
                    }
                    let probe = st.replace("{searchTerms}", "test");
                    if let Err(msg) = validate_remote_suggest_url(&probe) {
                        return Some(err_json("400 Bad Request", msg));
                    }
                    entry.suggest_url_template = Some(st.to_string());
                }
            }
            let mut shell = ctx.lock_shell();
            let res = if shell.omnibox.search_engines.get_engine(&entry.id).is_some() {
                shell.omnibox.search_engines.update_engine(entry)
            } else {
                shell.omnibox.search_engines.add_engine(entry)
            };
            match res {
                Ok(()) => {
                    if let Err(e) = shell.save_search_engines() {
                        return Some(err_json(
                            "500 Internal Server Error",
                            format!("Failed to persist search engines: {}", e),
                        ));
                    }
                    super::invalidate_omnibox_mirror();
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "engines": shell.omnibox.search_engines.engines,
                        "default_normal": shell.omnibox.search_engines.default_engine(false),
                        "default_private": shell.omnibox.search_engines.default_engine(true),
                    }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/search_engines/delete" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_nonempty_str(jstr(&body, "id"), "id", 64));
            let mut shell = ctx.lock_shell();
            match shell.omnibox.search_engines.remove_engine(id) {
                Ok(_) => {
                    if let Err(e) = shell.save_search_engines() {
                        return Some(err_json(
                            "500 Internal Server Error",
                            format!("Failed to persist search engines: {}", e),
                        ));
                    }
                    super::invalidate_omnibox_mirror();
                    ok_true()
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/search_engines/set_default" => {
            let body = try_resp!(ctx.post_json());
            let raw_id = try_resp!(validate_nonempty_str(jstr(&body, "id"), "id", 64));
            let is_private = jbool(&body, "private", false);
            let res = {
                let mut shell = ctx.lock_shell();
                let resolved_id = if shell.omnibox.search_engines.get_engine(raw_id).is_none()
                    && raw_id.eq_ignore_ascii_case("ddg")
                    && shell.omnibox.search_engines.get_engine("duckduckgo").is_some()
                {
                    "duckduckgo"
                } else {
                    raw_id
                };
                shell
                    .omnibox
                    .search_engines
                    .set_default_engine(resolved_id, is_private)
                    .map(|()| {
                        let save_se = shell.take_search_engines_saver();
                        let profile_eng = if resolved_id == "duckduckgo" {
                            "ddg".to_string()
                        } else {
                            resolved_id.to_string()
                        };
                        if is_private {
                            shell.roaming.profile.private_search_engine = profile_eng;
                        } else {
                            shell.roaming.profile.default_search_engine = profile_eng;
                        }
                        let _ = shell.roaming.save_profile();
                        save_se
                    })
            };
            match res {
                Ok(save_se) => {
                    super::invalidate_omnibox_mirror();
                    save_se();
                    ok_true()
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/history/query" => {
            let q_raw = ctx.param("q");
            if q_raw.len() > 2048 || has_control_chars(q_raw) {
                return Some(err_json("400 Bad Request", "Invalid history query"));
            }
            let domain_opt = ctx.params.get("domain");
            if let Some(d) = domain_opt {
                if d.len() > 255 || has_control_chars(d) {
                    return Some(err_json("400 Bad Request", "Invalid history domain filter"));
                }
            }
            let qp = HistoryQueryParams {
                query: q_raw.to_string(),
                offset: ctx.params.get("offset").and_then(|v| v.parse().ok()).unwrap_or(0),
                limit: ctx.param_usize_clamped("limit", 50, 1, 200),
                since_unix: ctx.params.get("since").and_then(|v| v.parse().ok()),
                until_unix: ctx.params.get("until").and_then(|v| v.parse().ok()),
                domain: domain_opt.cloned(),
                ..Default::default()
            };
            let page = ctx.lock_shell().history_store.query(&qp);
            ok_json(&page)
        }
        "/api/history/journeys" => {
            let max = ctx.param_usize_clamped("limit", 20, 1, 200);
            let journeys = ctx.lock_shell().history_store.build_history_journeys(max);
            ok_json(&serde_json::json!({ "journeys": journeys }))
        }
        "/api/history/stats" => {
            let days = ctx
                .params
                .get("days")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(30)
                .clamp(1, 3650);
            let stats = ctx.lock_shell().history_store.compute_visit_stats(days);
            ok_json(&stats)
        }
        "/api/history/record" => {
            let body = try_resp!(ctx.post_json());
            let url = jstr(&body, "url").trim();
            if url.is_empty()
                || url.len() > 4096
                || has_control_chars(url)
                || crate::server::parse_http_url_authority(url).is_err()
            {
                return Some(err_json("400 Bad Request", "Invalid URL or excluded domain"));
            }
            let title_raw = jstr_or(&body, "title", url);
            let title: &str = if title_raw.len() > 1024 {
                let mut end = 1024;
                while end > 0 && !title_raw.is_char_boundary(end) {
                    end -= 1;
                }
                &title_raw[..end]
            } else {
                title_raw
            };
            let typed = jbool(&body, "typed", false);
            let source = jstr_or(&body, "source", "link");
            let visit_opt = {
                let mut shell = ctx.lock_shell();
                if shell.private_browsing_active {
                    return Some(ok_json(&serde_json::json!({
                        "ok": true,
                        "skipped_private": true
                    })));
                }
                let transition = if source.eq_ignore_ascii_case("bookmark") {
                    VisitTransitionType::Bookmark
                } else if typed
                    || source.eq_ignore_ascii_case("typed")
                    || source.eq_ignore_ascii_case("autocomplete")
                {
                    VisitTransitionType::Typed
                } else {
                    VisitTransitionType::Link
                };
                let now = unix_now();
                let res = shell.history_store.record_visit(
                    url,
                    title,
                    transition,
                    None,
                    None,
                    None,
                    now,
                );
                if res.is_some() {
                    // Coalesced off-lock persistence (cancelled automatically before synchronous
                    // `/api/history/delete*` writes and drained cleanly on shutdown).
                    shell.schedule_save_history_store();
                    if shell.bookmarks_store.record_visit_by_url(url, now) {
                        shell.schedule_save_bookmarks_store();
                    }
                    shell.roaming.record_history_in_memory(title, url);
                    shell.roaming.schedule_save_profile();
                }
                res
            };
            match visit_opt {
                Some(vid) => {
                    super::invalidate_omnibox_mirror();
                    ok_json(&serde_json::json!({ "ok": true, "visit_id": vid }))
                }
                None => err_json("400 Bad Request", "Invalid URL or excluded domain"),
            }
        }
        "/api/history/delete" => {
            let body = try_resp!(ctx.post_json());
            let mut shell = ctx.lock_shell();
            let prof_before = shell.roaming.profile.history.len();
            let removed = if let Some(dom) = jstr_opt(&body, "domain") {
                if dom.len() > 512 || has_control_chars(dom) {
                    return Some(err_json("400 Bad Request", "Invalid history domain"));
                }
                let norm = normalize_history_domain(dom);
                if norm.is_empty() {
                    return Some(err_json("400 Bad Request", "Invalid history domain"));
                }
                let n = shell.history_store.delete_domain(&norm);
                shell.roaming.profile.history.retain(|h| {
                    let host = normalize_history_domain(&h.url);
                    !host_matches_domain(&host, &norm)
                });
                n
            } else if let (Some(s), Some(u)) = (
                body.get("since_unix").and_then(|v| v.as_u64()),
                body.get("until_unix").and_then(|v| v.as_u64()),
            ) {
                let (lo, hi) = (s.min(u), s.max(u));
                let n = shell.history_store.delete_time_range(lo, hi);
                shell
                    .roaming
                    .profile
                    .history
                    .retain(|h| h.visited_unix < lo || h.visited_unix > hi);
                n
            } else if let Some(ids) = body.get("visit_ids").and_then(|v| v.as_array()) {
                let list: Vec<u64> = ids
                    .iter()
                    .take(MAX_HISTORY_DELETE_IDS)
                    .filter_map(|x| x.as_u64())
                    .collect();
                let n = shell.history_store.delete_visits(&list);
                if n > 0 {
                    let remaining_urls: HashSet<String> = shell
                        .history_store
                        .all_url_records()
                        .into_iter()
                        .map(|u| u.url.clone())
                        .collect();
                    shell
                        .roaming
                        .profile
                        .history
                        .retain(|h| remaining_urls.contains(h.url.trim()));
                }
                n
            } else {
                return Some(err_json(
                    "400 Bad Request",
                    "Missing delete selector ('domain', 'since_unix'+'until_unix', or 'visit_ids')",
                ));
            };
            let save_hist = shell.take_history_store_saver();
            let profile_save_err = if shell.roaming.profile.history.len() < prof_before {
                shell.roaming.save_profile().err()
            } else {
                None
            };
            drop(shell);
            if removed > 0 {
                super::invalidate_omnibox_mirror();
            }
            save_hist();
            if let Some(err) = profile_save_err {
                return Some(err_json(
                    "500 Internal Server Error",
                    format!("Failed to persist history deletion: {}", err),
                ));
            }
            ok_json(&serde_json::json!({ "ok": true, "removed": removed }))
        }
        "/api/history/delete_range" => {
            let body = try_resp!(ctx.post_json());
            let Some(minutes) = body.get("minutes").and_then(|v| v.as_u64()) else {
                return Some(err_json(
                    "400 Bad Request",
                    "Missing or invalid 'minutes' field (expected positive integer such as 5 or 15).",
                ));
            };
            if minutes == 0 || minutes > 525_600 {
                return Some(err_json(
                    "400 Bad Request",
                    "Invalid 'minutes' value (must be between 1 and 525600).",
                ));
            }
            let cutoff = unix_now().saturating_sub(minutes.saturating_mul(60));
            let (removed, save_hist) = {
                let mut shell = ctx.lock_shell();
                let removed = shell.history_store.delete_since(cutoff);
                let save_hist = shell.take_history_store_saver();
                let prof_before = shell.roaming.profile.history.len();
                shell
                    .roaming
                    .profile
                    .history
                    .retain(|h| h.visited_unix < cutoff);
                if shell.roaming.profile.history.len() < prof_before {
                    shell.roaming.schedule_save_profile();
                }
                (removed, save_hist)
            };
            if removed > 0 {
                super::invalidate_omnibox_mirror();
            }
            save_hist();
            ok_json(&serde_json::json!({
                "ok": true,
                "minutes": minutes,
                "since_unix": cutoff,
                "removed": removed
            }))
        }
        "/api/history/delete_batch" => {
            let body = try_resp!(ctx.post_json());
            let Some(arr) = body.get("urls").and_then(|v| v.as_array()) else {
                return Some(err_json("400 Bad Request", "Missing 'urls' array."));
            };
            let urls: Vec<String> = arr
                .iter()
                .take(5_000)
                .filter_map(|v| v.as_str().map(str::trim))
                .filter(|s| !s.is_empty() && s.len() <= 4096)
                .map(String::from)
                .collect();
            let requested = urls.len();
            let (removed, save_hist) = {
                let mut shell = ctx.lock_shell();
                let removed = shell.history_store.delete_by_urls(&urls);
                let save_hist = shell.take_history_store_saver();
                if !urls.is_empty() {
                    let url_set: HashSet<&str> = urls.iter().map(String::as_str).collect();
                    let prof_before = shell.roaming.profile.history.len();
                    shell
                        .roaming
                        .profile
                        .history
                        .retain(|h| !url_set.contains(h.url.as_str()));
                    if shell.roaming.profile.history.len() < prof_before {
                        shell.roaming.schedule_save_profile();
                    }
                }
                (removed, save_hist)
            };
            if removed > 0 {
                super::invalidate_omnibox_mirror();
            }
            save_hist();
            ok_json(&serde_json::json!({
                "ok": true,
                "removed": removed,
                "requested": requested
            }))
        }
        "/api/history/export" => {
            let fmt = ctx
                .params
                .get("format")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("json");
            let shell = ctx.lock_shell();
            if fmt.eq_ignore_ascii_case("csv") {
                HttpResponse::new(
                    "200 OK",
                    "text/csv; charset=utf-8",
                    shell.history_store.export_csv().into_bytes(),
                )
                .with_header(
                    "Content-Disposition",
                    "attachment; filename=\"singularity-history.csv\"",
                )
            } else if fmt.eq_ignore_ascii_case("json") {
                match shell.history_store.export_json() {
                    Ok(j) => HttpResponse::new(
                        "200 OK",
                        "application/json; charset=utf-8",
                        j.into_bytes(),
                    ),
                    Err(e) => err_json("500 Internal Server Error", e.to_string()),
                }
            } else {
                err_json("400 Bad Request", "Unsupported export format (expected 'json' or 'csv')")
            }
        }

        // ====================================================================
        // DOMAIN 3: BOOKMARKS TREE, COLLECTIONS, NOTES, READING LIST, READER & PAGE TOOLS
        // ====================================================================
        "/api/bookmarks/tree" => {
            let raw_parent = ctx.param("parent_id").trim();
            if raw_parent.len() > 128 || has_control_chars(raw_parent) {
                return Some(err_json("400 Bad Request", "Invalid parent_id"));
            }
            let parent = if raw_parent.is_empty() {
                ROOT_BOOKMARK_BAR
            } else {
                raw_parent
            };
            let shell = ctx.lock_shell();
            ok_json(&serde_json::json!({
                "parent_id": parent,
                "node": shell.bookmarks_store.get_node(parent),
                "children": shell.bookmarks_store.children_of(parent),
                "total_nodes": shell.bookmarks_store.node_count(),
                "can_undo": shell.bookmarks_store.can_undo(),
                "can_redo": shell.bookmarks_store.can_redo(),
            }))
        }
        "/api/bookmarks/create" => {
            let body = try_resp!(ctx.post_json());
            let kind = if jbool(&body, "is_folder", false) {
                BookmarkNodeKind::Folder
            } else {
                match jstr_or(&body, "kind", "url") {
                    "folder" => BookmarkNodeKind::Folder,
                    "separator" => BookmarkNodeKind::Separator,
                    _ => BookmarkNodeKind::Url,
                }
            };
            let parent_id = jstr_opt(&body, "parent_id")
                .or_else(|| jstr_opt(&body, "folder_id"))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(ROOT_BOOKMARK_BAR);
            try_resp!(validate_bounded_str(parent_id, "parent_id", 128, false));
            let raw_title =
                try_resp!(validate_bounded_str(jstr(&body, "title").trim(), "title", 512, false));
            let mut url = jstr(&body, "url").trim().to_string();
            if kind == BookmarkNodeKind::Url {
                if url.len() > 4096 || has_control_chars(&url) {
                    return Some(err_json(
                        "400 Bad Request",
                        "Invalid bookmark URL: exceeds max length or contains control characters",
                    ));
                }
                let has_http_scheme = (url.len() >= 7
                    && url.as_bytes()[..7].eq_ignore_ascii_case(b"http://"))
                    || (url.len() >= 8 && url.as_bytes()[..8].eq_ignore_ascii_case(b"https://"));
                if !url.is_empty() && !has_http_scheme && !url.contains(':') {
                    url = format!("https://{}", url);
                }
                if crate::server::parse_http_url_authority(&url).is_err() {
                    return Some(err_json(
                        "400 Bad Request",
                        "Invalid bookmark URL: only http:// and https:// URLs are allowed",
                    ));
                }
            }
            if kind == BookmarkNodeKind::Folder && raw_title.is_empty() {
                return Some(err_json("400 Bad Request", "Folder title is required"));
            }
            let display_title = if raw_title.is_empty() && !url.is_empty() {
                url.clone()
            } else {
                raw_title.to_string()
            };
            let position = try_resp!(j_opt_usize_opt(
                &body,
                "position",
                "Invalid bookmark position"
            ));
            let nickname = jstr_opt(&body, "nickname")
                .map(|s| validate_bounded_str(s, "nickname", 64, false))
                .transpose();
            let nickname = try_resp!(nickname).map(String::from);
            let description = jstr_opt(&body, "description")
                .map(|s| validate_bounded_str(s, "description", 2048, true))
                .transpose();
            let description = try_resp!(description).map(String::from);
            let custom_icon = match jstr_opt(&body, "custom_icon")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw_icon) => Some(try_resp!(validate_bookmark_custom_icon(raw_icon))),
                None => None,
            };
            let input = NewBookmarkNode {
                parent_id: parent_id.to_string(),
                position,
                kind,
                title: display_title,
                url: (kind == BookmarkNodeKind::Url).then_some(url),
                nickname,
                description,
                tags: jstr_vec_bounded(&body, "tags", 64, 64),
                icon_only: jbool(&body, "icon_only", false),
                custom_icon,
            };
            let mut shell = ctx.lock_shell();
            match shell.bookmarks_store.add_node(input, unix_now()) {
                Ok(node_id) => {
                    let save_bm = shell.take_bookmarks_store_saver();
                    if kind == BookmarkNodeKind::Url {
                        sync_roaming_bookmarks_from_store(&mut shell);
                    }
                    let resp = ok_json(&serde_json::json!({
                        "ok": true,
                        "id": node_id,
                        "node": shell.bookmarks_store.get_node(&node_id),
                        "bookmarks": shell.roaming.profile.bookmarks,
                        "can_undo": shell.bookmarks_store.can_undo(),
                        "can_redo": shell.bookmarks_store.can_redo(),
                    }));
                    drop(shell);
                    super::invalidate_omnibox_mirror();
                    save_bm();
                    resp
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/bookmarks/search" => {
            let q = ctx.param("q");
            if q.len() > 512 || has_control_chars(q) {
                return Some(err_json("400 Bad Request", "Invalid bookmark search query"));
            }
            let shell = ctx.lock_shell();
            ok_json(&serde_json::json!({ "items": shell.bookmarks_store.search(q) }))
        }
        "/api/bookmarks/update" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_nonempty_str(jstr(&body, "id"), "id", 128)).to_string();
            let mut update: BookmarkNodeUpdate =
                try_resp!(deserialize_json(body, "Invalid bookmark update payload"));
            if let Some(ref raw_title) = update.title {
                let valid = try_resp!(validate_bounded_str(raw_title.trim(), "title", 512, false));
                update.title = Some(valid.to_string());
            }
            if let Some(Some(ref raw_url)) = update.url {
                let trimmed_url = raw_url.trim();
                if trimmed_url.len() > 4096
                    || has_control_chars(trimmed_url)
                    || crate::server::parse_http_url_authority(trimmed_url).is_err()
                {
                    return Some(err_json(
                        "400 Bad Request",
                        "Invalid bookmark URL: only http:// and https:// URLs are allowed",
                    ));
                }
                update.url = Some(Some(trimmed_url.to_string()));
            }
            if let Some(Some(ref raw_nick)) = update.nickname {
                let valid = try_resp!(validate_bounded_str(raw_nick, "nickname", 64, false));
                update.nickname = Some(Some(valid.to_string()));
            }
            if let Some(Some(ref raw_desc)) = update.description {
                let valid = try_resp!(validate_bounded_str(raw_desc, "description", 2048, true));
                update.description = Some(Some(valid.to_string()));
            }
            if let Some(ref raw_tags) = update.tags {
                update.tags = Some(try_resp!(validate_bookmark_tags_slice(raw_tags)));
            }
            if let Some(Some(ref raw_icon)) = update.custom_icon {
                let trimmed_icon = raw_icon.trim();
                if trimmed_icon.is_empty() {
                    update.custom_icon = Some(None);
                } else {
                    update.custom_icon =
                        Some(Some(try_resp!(validate_bookmark_custom_icon(trimmed_icon))));
                }
            }
            let mut shell = ctx.lock_shell();
            let old_url = shell
                .bookmarks_store
                .get_node(&id)
                .and_then(|n| n.url.clone());
            match shell.bookmarks_store.update_node(&id, update, unix_now()) {
                Ok(()) => {
                    let save_bm = shell.take_bookmarks_store_saver();
                    if let Some(updated) = shell.bookmarks_store.get_node(&id).cloned() {
                        if updated.kind == BookmarkNodeKind::Url {
                            let mut profile_changed = false;
                            for entry in &mut shell.roaming.profile.bookmarks {
                                if entry.id == id || old_url.as_deref() == Some(entry.url.as_str())
                                {
                                    entry.title = updated.title.clone();
                                    if let Some(ref new_url) = updated.url {
                                        entry.url = new_url.clone();
                                    }
                                    profile_changed = true;
                                }
                            }
                            if profile_changed {
                                shell.roaming.schedule_save_profile();
                            }
                        }
                    }
                    let resp = ok_json(&serde_json::json!({
                        "ok": true,
                        "can_undo": shell.bookmarks_store.can_undo(),
                        "can_redo": shell.bookmarks_store.can_redo(),
                    }));
                    drop(shell);
                    super::invalidate_omnibox_mirror();
                    save_bm();
                    resp
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/bookmarks/move" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_nonempty_str(jstr(&body, "id"), "id", 128));
            let new_parent = jstr_or(&body, "parent_id", ROOT_BOOKMARK_BAR).trim();
            let new_parent = if new_parent.is_empty() {
                ROOT_BOOKMARK_BAR
            } else {
                try_resp!(validate_bounded_str(new_parent, "parent_id", 128, false))
            };
            let pos = try_resp!(j_opt_usize(&body, "position", 0, "Invalid bookmark position"));
            let mut shell = ctx.lock_shell();
            match shell
                .bookmarks_store
                .move_node(id, new_parent, pos, unix_now())
            {
                Ok(()) => {
                    let save_bm = shell.take_bookmarks_store_saver();
                    sync_roaming_bookmarks_from_store(&mut shell);
                    let resp = ok_json(&serde_json::json!({
                        "ok": true,
                        "can_undo": shell.bookmarks_store.can_undo(),
                        "can_redo": shell.bookmarks_store.can_redo(),
                    }));
                    drop(shell);
                    super::invalidate_omnibox_mirror();
                    save_bm();
                    resp
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/bookmarks/undo" | "/api/bookmarks/redo" => {
            try_resp!(ctx.require_post());
            let mut shell = ctx.lock_shell();
            let ok = if ctx.path == "/api/bookmarks/undo" {
                shell.bookmarks_store.undo()
            } else {
                shell.bookmarks_store.redo()
            };
            let save_bm = if ok {
                let saver = shell.take_bookmarks_store_saver();
                sync_roaming_bookmarks_from_store(&mut shell);
                Some(saver)
            } else {
                None
            };
            let resp = ok_json(&serde_json::json!({
                "ok": ok,
                "bookmarks": shell.roaming.profile.bookmarks,
                "can_undo": shell.bookmarks_store.can_undo(),
                "can_redo": shell.bookmarks_store.can_redo(),
            }));
            drop(shell);
            if let Some(s) = save_bm {
                super::invalidate_omnibox_mirror();
                s();
            }
            resp
        }
        "/api/bookmarks/duplicates" => {
            let shell = ctx.lock_shell();
            ok_json(&serde_json::json!({
                "groups": shell.bookmarks_store.find_duplicate_groups()
            }))
        }
        "/api/bookmarks/merge_duplicates" => {
            try_resp!(ctx.require_post());
            let mut shell = ctx.lock_shell();
            let merged = shell.bookmarks_store.merge_duplicates(unix_now());
            let save_bm = if merged > 0 {
                let saver = shell.take_bookmarks_store_saver();
                sync_roaming_bookmarks_from_store(&mut shell);
                Some(saver)
            } else {
                None
            };
            let resp = ok_json(&serde_json::json!({
                "ok": true,
                "merged": merged,
                "bookmarks": shell.roaming.profile.bookmarks,
                "can_undo": shell.bookmarks_store.can_undo(),
                "can_redo": shell.bookmarks_store.can_redo(),
            }));
            drop(shell);
            if let Some(s) = save_bm {
                super::invalidate_omnibox_mirror();
                s();
            }
            resp
        }
        "/api/bookmarks/bookmark_all_tabs" => {
            let body = try_resp!(ctx.post_json());
            let raw_folder = jstr_or(&body, "folder_name", "Saved Session").trim();
            let folder_name = if raw_folder.is_empty() {
                "Saved Session"
            } else {
                try_resp!(validate_bounded_str(raw_folder, "folder_name", 256, false))
            };
            let live_tabs: Vec<(String, String)> = body
                .get("tabs")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .take(MAX_BOOKMARK_ALL_TABS)
                        .filter_map(|item| {
                            let raw_url = jstr_opt(item, "url")?.trim();
                            if raw_url.len() > 4096
                                || has_control_chars(raw_url)
                                || crate::server::parse_http_url_authority(raw_url).is_err()
                            {
                                return None;
                            }
                            let title = jstr_opt(item, "title")
                                .map(str::trim)
                                .filter(|s| !s.is_empty() && s.len() <= 512)
                                .unwrap_or(raw_url);
                            Some((title.to_string(), raw_url.to_string()))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut shell = ctx.lock_shell();
            let tabs: Vec<(String, String)> = if !live_tabs.is_empty() {
                live_tabs
            } else {
                shell
                    .roaming
                    .profile
                    .saved_tabs
                    .iter()
                    .filter_map(|t| {
                        let raw_url = t.url.trim();
                        if crate::server::parse_http_url_authority(raw_url).is_err() {
                            return None;
                        }
                        let trimmed_title = t.title.trim();
                        let title = if trimmed_title.is_empty() {
                            raw_url
                        } else {
                            trimmed_title
                        };
                        Some((title.to_string(), raw_url.to_string()))
                    })
                    .collect()
            };
            match shell
                .bookmarks_store
                .bookmark_all_tabs(folder_name, ROOT_BOOKMARK_BAR, &tabs, unix_now())
            {
                Ok(fid) => {
                    let save_bm = shell.take_bookmarks_store_saver();
                    let created_children: Vec<(String, String, String)> = shell
                        .bookmarks_store
                        .children_of(&fid)
                        .into_iter()
                        .filter_map(|node| {
                            let url = node.url.as_ref()?.clone();
                            Some((node.id.clone(), node.title.clone(), url))
                        })
                        .collect();
                    let mut existing_urls: HashSet<String> = shell
                        .roaming
                        .profile
                        .bookmarks
                        .iter()
                        .map(|b| b.url.clone())
                        .collect();
                    let mut profile_changed = false;
                    for (node_id, title, url) in created_children {
                        if shell.roaming.profile.bookmarks.len() >= 2000 {
                            break;
                        }
                        if existing_urls.insert(url.clone()) {
                            shell
                                .roaming
                                .profile
                                .bookmarks
                                .push(crate::roaming_store::BookmarkEntry {
                                    id: node_id,
                                    title,
                                    url,
                                });
                            profile_changed = true;
                        }
                    }
                    if profile_changed {
                        shell.roaming.schedule_save_profile();
                    }
                    drop(shell);
                    super::invalidate_omnibox_mirror();
                    save_bm();
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "folder_id": fid,
                        "count": tabs.len()
                    }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/bookmarks/export_netscape" => {
            let shell = ctx.lock_shell();
            HttpResponse::new(
                "200 OK",
                "text/html; charset=utf-8",
                shell
                    .bookmarks_store
                    .export_netscape_html_tree()
                    .into_bytes(),
            )
            .with_header(
                "Content-Disposition",
                "attachment; filename=\"singularity-bookmarks.html\"",
            )
        }
        "/api/bookmarks/import_netscape" => {
            let body = try_resp!(ctx.post_json());
            let explicit_parent = jstr_opt(&body, "parent_id")
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(p) = explicit_parent {
                try_resp!(validate_bounded_str(p, "parent_id", 128, false));
            }
            let html = jstr(&body, "html");
            if html.trim().is_empty() || html.len() > MAX_NETSCAPE_IMPORT_HTML_BYTES {
                return Some(err_json(
                    "400 Bad Request",
                    "Missing or oversized Netscape bookmarks HTML payload",
                ));
            }
            let (parsed_trees, parser_rejected) =
                match parse_netscape_html_tree_with_stats(html) {
                    Ok(res) => res,
                    Err(e) => return Some(err_json("400 Bad Request", e.to_string())),
                };
            let mut valid_urls = 0usize;
            let mut rejected_urls = parser_rejected;
            let filtered =
                filter_safe_bookmark_tree_nodes(parsed_trees, &mut valid_urls, &mut rejected_urls);
            if rejected_urls > 0 && valid_urls == 0 {
                return Some(err_json(
                    "400 Bad Request",
                    "Disallowed bookmark URL scheme: only http:// and https:// URLs are allowed",
                ));
            }
            let mut has_toolbar_folder = false;
            let mut bar_nodes = Vec::new();
            let mut other_nodes = Vec::new();
            for node in filtered {
                if node.is_bookmark_bar && node.kind == BookmarkNodeKind::Folder {
                    has_toolbar_folder = true;
                    bar_nodes.extend(node.children);
                } else {
                    other_nodes.push(node);
                }
            }
            let now = unix_now();
            let mut shell = ctx.lock_shell();
            let mut total_imported = 0usize;
            if has_toolbar_folder {
                if !bar_nodes.is_empty() {
                    match shell
                        .bookmarks_store
                        .import_tree_nodes(&bar_nodes, ROOT_BOOKMARK_BAR, now)
                    {
                        Ok(c) => total_imported += c,
                        Err(e) => return Some(err_json("400 Bad Request", e.to_string())),
                    }
                }
                if !other_nodes.is_empty() {
                    let target = explicit_parent.unwrap_or(ROOT_OTHER_BOOKMARKS);
                    match shell
                        .bookmarks_store
                        .import_tree_nodes(&other_nodes, target, now)
                    {
                        Ok(c) => total_imported += c,
                        Err(e) => return Some(err_json("400 Bad Request", e.to_string())),
                    }
                }
            } else {
                let target = explicit_parent.unwrap_or(ROOT_BOOKMARK_BAR);
                match shell
                    .bookmarks_store
                    .import_tree_nodes(&other_nodes, target, now)
                {
                    Ok(c) => total_imported += c,
                    Err(e) => return Some(err_json("400 Bad Request", e.to_string())),
                }
            }
            let save_bm = shell.take_bookmarks_store_saver();
            sync_roaming_bookmarks_from_store(&mut shell);
            let resp = ok_json(&serde_json::json!({
                "ok": true,
                "imported": total_imported,
                "rejected_urls": rejected_urls,
                "bookmarks": shell.roaming.profile.bookmarks,
                "can_undo": shell.bookmarks_store.can_undo(),
                "can_redo": shell.bookmarks_store.can_redo(),
            }));
            drop(shell);
            super::invalidate_omnibox_mirror();
            save_bm();
            resp
        }

        _ => return None,
    };
    Some(resp)
}

// ============================================================================
// LIVE REMOTE SEARCH ENGINE SUGGESTIONS (PRIVACY-GUARDED, SSRF-SAFE, CACHED)
// ============================================================================

const REMOTE_SUGGEST_TTL: Duration = Duration::from_secs(60);
const REMOTE_SUGGEST_CACHE_MAX_ENTRIES: usize = 128;
const REMOTE_SUGGEST_MAX_BYTES: usize = 32 * 1024;
#[cfg(target_os = "windows")]
const REMOTE_SUGGEST_TIMEOUT_MS: u32 = 600;
const REMOTE_SUGGEST_MAX_SUGGESTIONS: usize = 6;
const REMOTE_SUGGEST_MAX_ITEM_CHARS: usize = 120;
const REMOTE_SUGGEST_MIN_QUERY_CHARS: usize = 2;
const REMOTE_SUGGEST_MAX_QUERY_CHARS: usize = 160;
const REMOTE_SUGGEST_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

struct RemoteSuggestCacheEntry {
    key: (String, String),
    suggestions: Vec<String>,
    inserted_at: Instant,
}

#[derive(Default)]
struct RemoteSuggestCache {
    entries: VecDeque<RemoteSuggestCacheEntry>,
}

impl RemoteSuggestCache {
    fn get(&mut self, key: &(String, String), now: Instant) -> Option<Vec<String>> {
        self.prune_expired(now);
        let pos = self.entries.iter().position(|e| &e.key == key)?;
        let entry = self.entries.remove(pos)?;
        let res = entry.suggestions.clone();
        self.entries.push_back(entry);
        Some(res)
    }

    fn insert(&mut self, key: (String, String), suggestions: Vec<String>, now: Instant) {
        self.prune_expired(now);
        if let Some(pos) = self.entries.iter().position(|e| e.key == key) {
            self.entries.remove(pos);
        }
        while self.entries.len() >= REMOTE_SUGGEST_CACHE_MAX_ENTRIES {
            self.entries.pop_front();
        }
        self.entries.push_back(RemoteSuggestCacheEntry {
            key,
            suggestions,
            inserted_at: now,
        });
    }

    fn prune_expired(&mut self, now: Instant) {
        self.entries
            .retain(|e| now.saturating_duration_since(e.inserted_at) < REMOTE_SUGGEST_TTL);
    }
}

static REMOTE_SUGGEST_CACHE: OnceLock<Mutex<RemoteSuggestCache>> = OnceLock::new();

fn remote_suggest_cache() -> &'static Mutex<RemoteSuggestCache> {
    REMOTE_SUGGEST_CACHE.get_or_init(|| Mutex::new(RemoteSuggestCache::default()))
}

fn is_public_remote_suggest_ip(ip: std::net::IpAddr) -> bool {
    !singularity_net_mullvad::killswitch::is_non_global_ip(ip)
        && crate::winhttp_client::is_public_routable_ip(ip)
}

fn is_remote_suggest_query_blocked(q: &str) -> bool {
    const BLOCKED_PREFIXES: &[&str] = &[
        "localhost:",
        "localhost/",
        "browser:",
        "singularity:",
        "chrome:",
        "about:",
        "file:",
        "data:",
        "javascript:",
        "mailto:",
        "www.",
    ];
    let trimmed = q.trim();
    let char_len = trimmed.chars().count();
    if !(REMOTE_SUGGEST_MIN_QUERY_CHARS..=REMOTE_SUGGEST_MAX_QUERY_CHARS).contains(&char_len)
        || trimmed.chars().any(|c| c.is_control())
        || trimmed.starts_with(['!', '@', '>'])
        || trimmed.contains("://")
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost"
        || lower.contains(".localhost")
        || BLOCKED_PREFIXES.iter().any(|p| lower.starts_with(p))
    {
        return true;
    }
    if !trimmed.chars().any(|c| c.is_whitespace()) {
        let bare = trimmed
            .split('/')
            .next()
            .unwrap_or(trimmed)
            .trim_start_matches('[')
            .trim_end_matches(']');
        if bare.parse::<std::net::IpAddr>().is_ok()
            || trimmed.parse::<std::net::SocketAddr>().is_ok()
        {
            return true;
        }
    }
    false
}

/// Strictly validates that a remote search suggestion URL uses `https://` and targets a public
/// non-loopback, non-RFC1918, non-local host/IP (zero SSRF).
pub(super) fn validate_remote_suggest_url(
    raw_url: &str,
) -> Result<crate::winhttp_client::ParsedHttpUrl, String> {
    const BLOCKED_SUFFIXES: &[&str] = &[".localhost", ".local", ".internal", ".home.arpa", ".lan"];
    let parsed = crate::winhttp_client::parse_http_url_parts(raw_url)?;
    if !parsed.is_https {
        return Err("Remote suggest URL must use https://".into());
    }
    if parsed.port != 443 {
        return Err("Remote suggest URL must use standard HTTPS port 443".into());
    }
    let host_clean = parsed.host.trim().trim_end_matches('.');
    if host_clean.is_empty() || host_clean.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("Invalid remote suggest host".into());
    }
    let host_lower = host_clean.to_ascii_lowercase();
    if matches!(
        host_lower.as_str(),
        "localhost" | "ip6-localhost" | "ip6-loopback"
    ) || BLOCKED_SUFFIXES.iter().any(|s| host_lower.ends_with(s))
    {
        return Err("Local or internal remote suggest host rejected".into());
    }
    if let Ok(ip) = host_clean.parse::<std::net::IpAddr>() {
        if !is_public_remote_suggest_ip(ip) {
            return Err("Non-public IP address rejected for remote suggest".into());
        }
        return Ok(parsed);
    }
    if !host_lower.contains('.') {
        return Err("Single-label host rejected for remote suggest".into());
    }
    Ok(parsed)
}

fn sanitize_remote_suggestion(raw: &str) -> Option<String> {
    let mut cleaned = String::with_capacity(raw.len().min(REMOTE_SUGGEST_MAX_ITEM_CHARS));
    let mut char_count = 0usize;
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch.is_control() {
            if matches!(ch, '\t' | '\n' | '\r') && !prev_space {
                cleaned.push(' ');
                char_count += 1;
                prev_space = true;
            }
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space {
                cleaned.push(' ');
                char_count += 1;
                prev_space = true;
            }
            continue;
        }
        cleaned.push(ch);
        char_count += 1;
        prev_space = false;
        if char_count >= REMOTE_SUGGEST_MAX_ITEM_CHARS {
            break;
        }
    }
    if cleaned.ends_with(' ') {
        cleaned.pop();
    }
    (!cleaned.is_empty()).then_some(cleaned)
}

fn push_sanitized_suggestion(out: &mut Vec<String>, seen: &mut HashSet<String>, raw: &str) {
    if out.len() >= REMOTE_SUGGEST_MAX_SUGGESTIONS {
        return;
    }
    let Some(clean) = sanitize_remote_suggestion(raw) else {
        return;
    };
    if seen.insert(clean.to_lowercase()) {
        out.push(clean);
    }
}

fn collect_suggestions_from_array(
    items: &[serde_json::Value],
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
    extract: impl Fn(&serde_json::Value) -> Option<&str>,
) {
    for item in items {
        if let Some(s) = extract(item) {
            push_sanitized_suggestion(out, seen, s);
            if out.len() >= REMOTE_SUGGEST_MAX_SUGGESTIONS {
                break;
            }
        }
    }
}

/// Pure, 100% deterministic parser for remote search engine autocomplete JSON payloads.
///
/// Supports:
/// - OpenSearch JSON (`["query", ["s1", "s2", ...]]` — DuckDuckGo `type=list`, Google, Bing,
///   Startpage, Wikipedia, Kagi, Yahoo, Brave array format)
/// - Brave JSON object format (`{"results": [{"query": "s1"}, ...]}`)
/// - Qwant JSON format (`{"data": {"items": [{"value": "s1"}, ...]}}`)
/// - DuckDuckGo legacy array format (`[{"phrase": "s1"}, ...]`)
/// - Generic `{"suggestions": ["s1", ...]}`
///
/// Sanitizes all control characters, caps each item to 120 Unicode scalar values, deduplicates
/// case-insensitively, and returns at most 6 suggestions.
pub(crate) fn parse_remote_search_suggestions(body: &[u8]) -> Vec<String> {
    if body.is_empty() || body.len() > REMOTE_SUGGEST_MAX_BYTES {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(REMOTE_SUGGEST_MAX_SUGGESTIONS);
    let mut seen = HashSet::with_capacity(REMOTE_SUGGEST_MAX_SUGGESTIONS);

    fn extract_obj_or_str(item: &serde_json::Value) -> Option<&str> {
        item.as_str().or_else(|| {
            item.get("query")
                .or_else(|| item.get("phrase"))
                .or_else(|| item.get("value"))
                .and_then(|v| v.as_str())
        })
    }

    match val {
        serde_json::Value::Array(arr) => {
            // OpenSearch / Brave / Google / Bing / DDG type=list: ["query", ["s1", "s2", ...]]
            if arr.len() >= 2 && arr[0].is_string() {
                if let Some(list) = arr[1].as_array() {
                    collect_suggestions_from_array(list, &mut out, &mut seen, extract_obj_or_str);
                    return out;
                }
            }
            // DuckDuckGo legacy format: [{"phrase": "..."}, ...] or flat ["s1", "s2"]
            collect_suggestions_from_array(&arr, &mut out, &mut seen, |item| {
                item.get("phrase")
                    .or_else(|| item.get("query"))
                    .or_else(|| item.get("value"))
                    .and_then(|v| v.as_str())
                    .or_else(|| item.as_str())
            });
        }
        serde_json::Value::Object(obj) => {
            if let Some(results) = obj.get("results").and_then(|r| r.as_array()) {
                collect_suggestions_from_array(results, &mut out, &mut seen, extract_obj_or_str);
            } else if let Some(items) = obj
                .get("data")
                .and_then(|d| d.get("items"))
                .and_then(|i| i.as_array())
            {
                collect_suggestions_from_array(items, &mut out, &mut seen, |item| {
                    item.get("value")
                        .or_else(|| item.get("query"))
                        .and_then(|v| v.as_str())
                });
            } else if let Some(list) = obj.get("suggestions").and_then(|s| s.as_array()) {
                collect_suggestions_from_array(list, &mut out, &mut seen, |item| item.as_str());
            }
        }
        _ => {}
    }

    out
}

fn fetch_remote_suggestions_https_bounded(
    url: &str,
    parsed: &crate::winhttp_client::ParsedHttpUrl,
    kill_switch: &Arc<singularity_net_mullvad::killswitch::AtomicSocketKillSwitch>,
) -> Option<Vec<u8>> {
    let resolved_ips = kill_switch
        .authorize_outbound_host_and_dns(&parsed.host, parsed.port)
        .ok()?;
    if resolved_ips.is_empty()
        || resolved_ips
            .iter()
            .any(|ip| !is_public_remote_suggest_ip(*ip))
    {
        return None;
    }

    #[cfg(target_os = "windows")]
    {
        let resp = crate::winhttp_client::winhttp_get_no_redirect_pinned(
            url,
            REMOTE_SUGGEST_MAX_BYTES,
            REMOTE_SUGGEST_UA,
            REMOTE_SUGGEST_TIMEOUT_MS,
            resolved_ips.first().copied(),
            Some(is_public_remote_suggest_ip),
        )
        .ok()?;
        if resp.status_code != 200 || resp.body.len() > REMOTE_SUGGEST_MAX_BYTES {
            return None;
        }
        Some(resp.body)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let cmd = build_pinned_https_curl_command(
            url,
            parsed,
            &resolved_ips,
            REMOTE_SUGGEST_MAX_BYTES,
            "0.6",
            "0.6",
            REMOTE_SUGGEST_UA,
            "Accept: application/json, text/plain;q=0.5",
        );
        let raw = run_curl_bounded(cmd, REMOTE_SUGGEST_MAX_BYTES + 8 * 1024).ok()?;
        let (code, _, body_slice) = parse_curl_http_response(&raw)?;
        if code != 200 || body_slice.len() > REMOTE_SUGGEST_MAX_BYTES {
            return None;
        }
        Some(body_slice.to_vec())
    }
}

fn remote_suggest_disabled_response() -> HttpResponse {
    ok_json(&serde_json::json!({
        "suggestions": [],
        "disabled": true
    }))
}

fn handle_remote_suggest(
    raw_query: &str,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> HttpResponse {
    let trimmed_q = raw_query.trim();
    if is_remote_suggest_query_blocked(trimmed_q) {
        return remote_suggest_disabled_response();
    }

    // Lock `shell_mutex` ONLY long enough to verify privacy guards and clone engine + kill-switch,
    // then immediately drop the lock before any cache lookup, DNS resolution, or HTTPS fetch.
    let (engine, kill_switch) = {
        let shell = lock_shell(shell_mutex);
        if shell.private_browsing_active {
            return remote_suggest_disabled_response();
        }
        let enabled = shell
            .core
            .settings
            .get("omnibox.suggestions.search_autocomplete_enabled")
            .and_then(|e| e.current_value.as_bool())
            .unwrap_or(false);
        if !enabled {
            return remote_suggest_disabled_response();
        }
        let Some(engine) = shell.omnibox.search_engines.default_engine(false).cloned() else {
            return remote_suggest_disabled_response();
        };
        (engine, shell.core.mullvad_vpn.kill_switch().clone())
    };

    let Some(suggest_url) = engine.build_suggest_url(trimmed_q) else {
        return remote_suggest_disabled_response();
    };
    let Ok(parsed_url) = validate_remote_suggest_url(&suggest_url) else {
        return remote_suggest_disabled_response();
    };

    let cache_key = (engine.id.clone(), trimmed_q.to_lowercase());
    let now = Instant::now();
    let cached_hit = remote_suggest_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&cache_key, now);

    let (suggestions, cached) = if let Some(hit) = cached_hit {
        (hit, true)
    } else {
        match fetch_remote_suggestions_https_bounded(&suggest_url, &parsed_url, &kill_switch) {
            Some(body) => {
                let parsed = parse_remote_search_suggestions(&body);
                remote_suggest_cache()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(cache_key, parsed.clone(), Instant::now());
                (parsed, false)
            }
            None => (Vec::new(), false),
        }
    };

    #[derive(serde::Serialize)]
    struct RemoteSuggestItemDto<'a> {
        kind: &'static str,
        title: &'a str,
        subtitle: &'a str,
        url: String,
    }

    let subtitle = format!("Search with {}", engine.name);
    let items: Vec<RemoteSuggestItemDto<'_>> = suggestions
        .iter()
        .map(|s| RemoteSuggestItemDto {
            kind: "search_suggestion",
            title: s.as_str(),
            subtitle: &subtitle,
            url: engine.build_search_url(s),
        })
        .collect();

    ok_json(&serde_json::json!({
        "suggestions": suggestions,
        "items": items,
        "engine_id": engine.id,
        "engine_name": engine.name,
        "cached": cached
    }))
}

