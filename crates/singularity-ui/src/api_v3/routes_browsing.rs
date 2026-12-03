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
        // DOMAIN 2: OMNIBOX, SEARCH ENGINES, QR CODE & HISTORY
        // ====================================================================
        "/api/omnibox/suggest" => {
            let q = params.get("q").map(String::as_str).unwrap_or("");
            let max_results = params
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(10)
                .clamp(1, 30);
            let exclude_tabs = params
                .get("exclude_tabs")
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                || params
                    .get("mode")
                    .is_some_and(|v| v.eq_ignore_ascii_case("ntp"));
            let include_recent = q.trim().is_empty() || exclude_tabs;
            let (result, recent_links) = build_omnibox_response_and_recent_links(
                shell_mutex,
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
        "/api/ntp/recent" => {
            let max_results = params
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(8)
                .clamp(1, 30);
            let (result, recent_links) =
                build_omnibox_response_and_recent_links(shell_mutex, "", max_results, true, true);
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
            let data = params.get("data").map(String::as_str).unwrap_or("");
            if data.is_empty() || data.len() > 2048 {
                return Some(err_json("400 Bad Request", "QR data must be 1..=2048 bytes"));
            }
            let svg = generate_qr_svg(data);
            ok_json(&serde_json::json!({ "ok": true, "svg": svg }))
        }
        "/api/search_engines/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "engines": shell.omnibox.search_engines.engines,
                "default_normal": shell.omnibox.search_engines.default_engine(false),
                "default_private": shell.omnibox.search_engines.default_engine(true),
            }))
        }
        "/api/search_engines/upsert" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let Ok(entry) = serde_json::from_value::<SearchEngineEntry>(body) else {
                return Some(err_json("400 Bad Request", "Invalid SearchEngineEntry JSON"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let _ = shell.omnibox.search_engines.remove_engine(&entry.id);
            match shell.omnibox.search_engines.add_engine(entry) {
                Ok(()) => ok_true(),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/search_engines/delete" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.omnibox.search_engines.remove_engine(id) {
                Ok(_) => ok_true(),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/search_engines/set_default" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let is_private = body
                .get("private")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.omnibox.search_engines.set_default_engine(id, is_private) {
                Ok(()) => ok_true(),
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/history/query" => {
            let qp = HistoryQueryParams {
                query: params.get("q").cloned().unwrap_or_default(),
                offset: params.get("offset").and_then(|v| v.parse().ok()).unwrap_or(0),
                limit: params
                    .get("limit")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(50)
                    .clamp(1, 200),
                since_unix: params.get("since").and_then(|v| v.parse().ok()),
                until_unix: params.get("until").and_then(|v| v.parse().ok()),
                domain: params.get("domain").cloned(),
                ..Default::default()
            };
            let page = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.history_store.query(&qp)
            };
            ok_json(&page)
        }
        "/api/history/journeys" => {
            let max = params.get("limit").and_then(|v| v.parse().ok()).unwrap_or(20);
            let journeys = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.history_store.build_history_journeys(max)
            };
            ok_json(&serde_json::json!({ "journeys": journeys }))
        }
        "/api/history/stats" => {
            let days = params.get("days").and_then(|v| v.parse().ok()).unwrap_or(30);
            let stats = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.history_store.compute_visit_stats(days)
            };
            ok_json(&stats)
        }
        "/api/history/record" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let title = body.get("title").and_then(|v| v.as_str()).unwrap_or(url);
            let typed = body.get("typed").and_then(|v| v.as_bool()).unwrap_or(false);
            let source = body.get("source").and_then(|v| v.as_str()).unwrap_or("link");
            let visit_opt = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
                Some(vid) => ok_json(&serde_json::json!({ "ok": true, "visit_id": vid })),
                None => err_json("400 Bad Request", "Invalid URL or excluded domain"),
            }
        }
        "/api/history/delete" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let prof_before = shell.roaming.profile.history.len();
            let removed = if let Some(dom) = body.get("domain").and_then(|v| v.as_str()) {
                let norm = normalize_history_domain(dom);
                if norm.is_empty() {
                    0
                } else {
                    let n = shell.history_store.delete_domain(&norm);
                    shell.roaming.profile.history.retain(|h| {
                        let host = normalize_history_domain(&h.url);
                        !host_matches_domain(&host, &norm)
                    });
                    n
                }
            } else if let (Some(s), Some(u)) = (
                body.get("since_unix").and_then(|v| v.as_u64()),
                body.get("until_unix").and_then(|v| v.as_u64()),
            ) {
                let lo = s.min(u);
                let hi = s.max(u);
                let n = shell.history_store.delete_time_range(lo, hi);
                shell
                    .roaming
                    .profile
                    .history
                    .retain(|h| h.visited_unix < lo || h.visited_unix > hi);
                n
            } else if let Some(ids) = body.get("visit_ids").and_then(|v| v.as_array()) {
                let list: Vec<u64> = ids.iter().filter_map(|x| x.as_u64()).collect();
                let n = shell.history_store.delete_visits(&list);
                if n > 0 {
                    let remaining_urls: std::collections::HashSet<String> = shell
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
                0
            };
            let _ = shell.save_history_store();
            if shell.roaming.profile.history.len() < prof_before {
                let _ = shell.roaming.save_profile();
            }
            ok_json(&serde_json::json!({ "ok": true, "removed": removed }))
        }
        "/api/history/delete_range" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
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
            let now = unix_now();
            let cutoff = now.saturating_sub(minutes.saturating_mul(60));
            let removed = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let removed = shell.history_store.delete_since(cutoff);
                let _ = shell.save_history_store();
                let prof_before = shell.roaming.profile.history.len();
                shell
                    .roaming
                    .profile
                    .history
                    .retain(|h| h.visited_unix < cutoff);
                if shell.roaming.profile.history.len() < prof_before {
                    let _ = shell.roaming.save_profile();
                }
                removed
            };
            ok_json(&serde_json::json!({
                "ok": true,
                "minutes": minutes,
                "since_unix": cutoff,
                "removed": removed
            }))
        }
        "/api/history/delete_batch" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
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
            let removed = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let removed = shell.history_store.delete_by_urls(&urls);
                let _ = shell.save_history_store();
                if !urls.is_empty() {
                    let url_set: std::collections::HashSet<&str> =
                        urls.iter().map(String::as_str).collect();
                    let prof_before = shell.roaming.profile.history.len();
                    shell
                        .roaming
                        .profile
                        .history
                        .retain(|h| !url_set.contains(h.url.as_str()));
                    if shell.roaming.profile.history.len() < prof_before {
                        let _ = shell.roaming.save_profile();
                    }
                }
                removed
            };
            ok_json(&serde_json::json!({
                "ok": true,
                "removed": removed,
                "requested": requested
            }))
        }
        "/api/history/export" => {
            let fmt = params.get("format").map(String::as_str).unwrap_or("json");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if fmt.eq_ignore_ascii_case("csv") {
                HttpResponse::new(
                    "200 OK",
                    "text/csv; charset=utf-8",
                    shell.history_store.export_csv().into_bytes(),
                )
            } else {
                match shell.history_store.export_json() {
                    Ok(j) => HttpResponse::new(
                        "200 OK",
                        "application/json; charset=utf-8",
                        j.into_bytes(),
                    ),
                    Err(e) => err_json("500 Internal Server Error", e.to_string()),
                }
            }
        }

        // ====================================================================
        // DOMAIN 3: BOOKMARKS TREE, COLLECTIONS, NOTES, READING LIST, READER & PAGE TOOLS
        // ====================================================================
        "/api/bookmarks/tree" => {
            let parent = params
                .get("parent_id")
                .map(String::as_str)
                .unwrap_or(ROOT_BOOKMARK_BAR);
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let is_folder = body
                .get("is_folder")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let kind = if is_folder {
                BookmarkNodeKind::Folder
            } else {
                match body.get("kind").and_then(|v| v.as_str()).unwrap_or("url") {
                    "folder" => BookmarkNodeKind::Folder,
                    "separator" => BookmarkNodeKind::Separator,
                    _ => BookmarkNodeKind::Url,
                }
            };
            let parent_id = body
                .get("parent_id")
                .or_else(|| body.get("folder_id"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(ROOT_BOOKMARK_BAR)
                .to_string();
            let raw_title = body
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let mut url = body
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if kind == BookmarkNodeKind::Url {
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
                raw_title
            };
            let input = NewBookmarkNode {
                parent_id,
                position: body
                    .get("position")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize),
                kind,
                title: display_title,
                url: if kind == BookmarkNodeKind::Url {
                    Some(url)
                } else {
                    None
                },
                nickname: body
                    .get("nickname")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                description: body
                    .get("description")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                tags: body
                    .get("tags")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default(),
                icon_only: body
                    .get("icon_only")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                custom_icon: body
                    .get("custom_icon")
                    .and_then(|v| v.as_str())
                    .map(String::from),
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.bookmarks_store.add_node(input, unix_now()) {
                Ok(node_id) => {
                    let _ = shell.save_bookmarks_store();
                    if kind == BookmarkNodeKind::Url {
                        sync_roaming_bookmarks_from_store(&mut shell);
                    }
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "id": node_id,
                        "node": shell.bookmarks_store.get_node(&node_id),
                        "bookmarks": shell.roaming.profile.bookmarks,
                        "can_undo": shell.bookmarks_store.can_undo(),
                        "can_redo": shell.bookmarks_store.can_redo(),
                    }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/bookmarks/search" => {
            let q = params.get("q").map(String::as_str).unwrap_or("");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({ "items": shell.bookmarks_store.search(q) }))
        }
        "/api/bookmarks/update" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let Ok(mut update) = serde_json::from_value::<BookmarkNodeUpdate>(body.clone()) else {
                return Some(err_json("400 Bad Request", "Invalid bookmark update payload"));
            };
            if let Some(Some(ref raw_url)) = update.url {
                let trimmed_url = raw_url.trim();
                if crate::server::parse_http_url_authority(trimmed_url).is_err() {
                    return Some(err_json(
                        "400 Bad Request",
                        "Invalid bookmark URL: only http:// and https:// URLs are allowed",
                    ));
                }
                update.url = Some(Some(trimmed_url.to_string()));
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let old_url = shell
                .bookmarks_store
                .get_node(id)
                .and_then(|n| n.url.clone());
            match shell.bookmarks_store.update_node(id, update, unix_now()) {
                Ok(()) => {
                    let _ = shell.save_bookmarks_store();
                    if let Some(updated) = shell.bookmarks_store.get_node(id).cloned() {
                        if updated.kind == BookmarkNodeKind::Url {
                            let mut profile_changed = false;
                            for entry in &mut shell.roaming.profile.bookmarks {
                                if entry.id == id
                                    || old_url.as_deref() == Some(entry.url.as_str())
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
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "can_undo": shell.bookmarks_store.can_undo(),
                        "can_redo": shell.bookmarks_store.can_redo(),
                    }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/bookmarks/move" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let new_parent = body
                .get("parent_id")
                .and_then(|v| v.as_str())
                .unwrap_or(ROOT_BOOKMARK_BAR);
            let pos = body.get("position").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell
                .bookmarks_store
                .move_node(id, new_parent, pos, unix_now())
            {
                Ok(()) => {
                    let _ = shell.save_bookmarks_store();
                    sync_roaming_bookmarks_from_store(&mut shell);
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "can_undo": shell.bookmarks_store.can_undo(),
                        "can_redo": shell.bookmarks_store.can_redo(),
                    }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/bookmarks/undo" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let ok = shell.bookmarks_store.undo();
            if ok {
                let _ = shell.save_bookmarks_store();
                sync_roaming_bookmarks_from_store(&mut shell);
            }
            ok_json(&serde_json::json!({
                "ok": ok,
                "bookmarks": shell.roaming.profile.bookmarks,
                "can_undo": shell.bookmarks_store.can_undo(),
                "can_redo": shell.bookmarks_store.can_redo(),
            }))
        }
        "/api/bookmarks/redo" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let ok = shell.bookmarks_store.redo();
            if ok {
                let _ = shell.save_bookmarks_store();
                sync_roaming_bookmarks_from_store(&mut shell);
            }
            ok_json(&serde_json::json!({
                "ok": ok,
                "bookmarks": shell.roaming.profile.bookmarks,
                "can_undo": shell.bookmarks_store.can_undo(),
                "can_redo": shell.bookmarks_store.can_redo(),
            }))
        }
        "/api/bookmarks/duplicates" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "groups": shell.bookmarks_store.find_duplicate_groups()
            }))
        }
        "/api/bookmarks/merge_duplicates" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let merged = shell.bookmarks_store.merge_duplicates(unix_now());
            if merged > 0 {
                let _ = shell.save_bookmarks_store();
                sync_roaming_bookmarks_from_store(&mut shell);
            }
            ok_json(&serde_json::json!({
                "ok": true,
                "merged": merged,
                "bookmarks": shell.roaming.profile.bookmarks,
                "can_undo": shell.bookmarks_store.can_undo(),
                "can_redo": shell.bookmarks_store.can_redo(),
            }))
        }
        "/api/bookmarks/bookmark_all_tabs" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let folder_name = body
                .get("folder_name")
                .and_then(|v| v.as_str())
                .unwrap_or("Saved Session");
            let live_tabs: Vec<(String, String)> = body
                .get("tabs")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            let raw_url = item.get("url").and_then(|v| v.as_str())?.trim();
                            if crate::server::parse_http_url_authority(raw_url).is_err() {
                                return None;
                            }
                            let title = item
                                .get("title")
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or(raw_url);
                            Some((title.to_string(), raw_url.to_string()))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
                        let title = if t.title.trim().is_empty() {
                            raw_url
                        } else {
                            t.title.trim()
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
                    let _ = shell.save_bookmarks_store();
                    let created_children: Vec<(String, String, String)> = shell
                        .bookmarks_store
                        .children_of(&fid)
                        .into_iter()
                        .filter_map(|node| {
                            let url = node.url.as_ref()?.clone();
                            Some((node.id.clone(), node.title.clone(), url))
                        })
                        .collect();
                    let mut profile_changed = false;
                    for (node_id, title, url) in created_children {
                        if shell.roaming.profile.bookmarks.len() >= 2000 {
                            break;
                        }
                        if !shell.roaming.profile.bookmarks.iter().any(|b| b.url == url) {
                            shell.roaming.profile.bookmarks.push(
                                crate::roaming_store::BookmarkEntry {
                                    id: node_id,
                                    title,
                                    url,
                                },
                            );
                            profile_changed = true;
                        }
                    }
                    if profile_changed {
                        shell.roaming.schedule_save_profile();
                    }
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
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let html = body.get("html").and_then(|v| v.as_str()).unwrap_or("");
            let explicit_parent = body
                .get("parent_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty());
            let (parsed_trees, parser_rejected) = match parse_netscape_html_tree_with_stats(html) {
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
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
            let _ = shell.save_bookmarks_store();
            sync_roaming_bookmarks_from_store(&mut shell);
            ok_json(&serde_json::json!({
                "ok": true,
                "imported": total_imported,
                "rejected_urls": rejected_urls,
                "bookmarks": shell.roaming.profile.bookmarks,
                "can_undo": shell.bookmarks_store.can_undo(),
                "can_redo": shell.bookmarks_store.can_redo(),
            }))
        }

        _ => return None,
    };
    Some(resp)
}
