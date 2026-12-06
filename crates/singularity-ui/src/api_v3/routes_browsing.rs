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
        "/api/omnibox/remote_suggest" => {
            let q = params.get("q").map(String::as_str).unwrap_or("");
            handle_remote_suggest(q, shell_mutex)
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
            let Ok(mut entry) = serde_json::from_value::<SearchEngineEntry>(body) else {
                return Some(err_json("400 Bad Request", "Invalid SearchEngineEntry JSON"));
            };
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
                    let valid_scheme = (st.len() > 8
                        && st.as_bytes()[..8].eq_ignore_ascii_case(b"https://"))
                        || (st.len() > 7 && st.as_bytes()[..7].eq_ignore_ascii_case(b"http://"));
                    if !valid_scheme
                        || st.len() > 2048
                        || st.chars().any(|c| c.is_control() || c.is_ascii_whitespace())
                    {
                        return Some(err_json(
                            "400 Bad Request",
                            "Suggest URL template must use https:// or http://.",
                        ));
                    }
                    entry.suggest_url_template = Some(st.to_string());
                }
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let res = if shell.omnibox.search_engines.get_engine(&entry.id).is_some() {
                shell.omnibox.search_engines.update_engine(entry)
            } else {
                shell.omnibox.search_engines.add_engine(entry)
            };
            match res {
                Ok(()) => {
                    let _ = shell.save_search_engines();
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
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.omnibox.search_engines.remove_engine(id) {
                Ok(_) => {
                    let _ = shell.save_search_engines();
                    ok_true()
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/search_engines/set_default" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw_id = body.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            let is_private = body
                .get("private")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let resolved_id = if shell.omnibox.search_engines.get_engine(raw_id).is_some() {
                raw_id.to_string()
            } else if raw_id.eq_ignore_ascii_case("ddg")
                && shell.omnibox.search_engines.get_engine("duckduckgo").is_some()
            {
                "duckduckgo".to_string()
            } else {
                raw_id.to_string()
            };
            match shell
                .omnibox
                .search_engines
                .set_default_engine(&resolved_id, is_private)
            {
                Ok(()) => {
                    let _ = shell.save_search_engines();
                    let profile_eng = if resolved_id == "duckduckgo" {
                        "ddg".to_string()
                    } else {
                        resolved_id
                    };
                    if is_private {
                        shell.roaming.profile.private_search_engine = profile_eng;
                    } else {
                        shell.roaming.profile.default_search_engine = profile_eng;
                    }
                    let _ = shell.roaming.save_profile();
                    ok_true()
                }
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
            let max = params
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(20)
                .clamp(1, 200);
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
            let position: Option<usize> = match body.get("position") {
                None | Some(serde_json::Value::Null) => None,
                Some(v) => match v.as_u64().and_then(|n| usize::try_from(n).ok()) {
                    Some(p) => Some(p),
                    None => return Some(err_json("400 Bad Request", "Invalid bookmark position")),
                },
            };
            let input = NewBookmarkNode {
                parent_id,
                position,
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
            let pos: usize = match body.get("position") {
                None | Some(serde_json::Value::Null) => 0,
                Some(v) => match v.as_u64().and_then(|n| usize::try_from(n).ok()) {
                    Some(p) => p,
                    None => return Some(err_json("400 Bad Request", "Invalid bookmark position")),
                },
            };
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
    entries: std::collections::VecDeque<RemoteSuggestCacheEntry>,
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
    let trimmed = q.trim();
    let char_len = trimmed.chars().count();
    if !(REMOTE_SUGGEST_MIN_QUERY_CHARS..=REMOTE_SUGGEST_MAX_QUERY_CHARS).contains(&char_len) {
        return true;
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return true;
    }
    if trimmed.starts_with('!') || trimmed.starts_with('@') || trimmed.starts_with('>') {
        return true;
    }
    if trimmed.contains("://") {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost"
        || lower.starts_with("localhost:")
        || lower.starts_with("localhost/")
        || lower.contains(".localhost")
        || lower.starts_with("browser:")
        || lower.starts_with("singularity:")
        || lower.starts_with("chrome:")
        || lower.starts_with("about:")
        || lower.starts_with("file:")
        || lower.starts_with("data:")
        || lower.starts_with("javascript:")
        || lower.starts_with("mailto:")
        || lower.starts_with("www.")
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
    let parsed = crate::winhttp_client::parse_http_url_parts(raw_url)?;
    if !parsed.is_https {
        return Err("Remote suggest URL must use https://".into());
    }
    let host_clean = parsed.host.trim().trim_end_matches('.');
    if host_clean.is_empty() || host_clean.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("Invalid remote suggest host".into());
    }
    let host_lower = host_clean.to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower == "ip6-localhost"
        || host_lower == "ip6-loopback"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || host_lower.ends_with(".home.arpa")
        || host_lower.ends_with(".lan")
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
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch.is_control() {
            if matches!(ch, '\t' | '\n' | '\r') && !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space {
                cleaned.push(' ');
                prev_space = true;
            }
            continue;
        }
        cleaned.push(ch);
        prev_space = false;
        if cleaned.chars().count() >= REMOTE_SUGGEST_MAX_ITEM_CHARS {
            break;
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn push_sanitized_suggestion(
    out: &mut Vec<String>,
    seen: &mut std::collections::HashSet<String>,
    raw: &str,
) {
    if out.len() >= REMOTE_SUGGEST_MAX_SUGGESTIONS {
        return;
    }
    let Some(clean) = sanitize_remote_suggestion(raw) else {
        return;
    };
    let key = clean.to_lowercase();
    if seen.insert(key) {
        out.push(clean);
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
    let mut seen = std::collections::HashSet::with_capacity(REMOTE_SUGGEST_MAX_SUGGESTIONS);

    match val {
        serde_json::Value::Array(arr) => {
            // OpenSearch / Brave / Google / Bing / DDG type=list: ["query", ["s1", "s2", ...]]
            if arr.len() >= 2 && arr[0].is_string() {
                if let Some(list) = arr[1].as_array() {
                    for item in list {
                        if let Some(s) = item.as_str() {
                            push_sanitized_suggestion(&mut out, &mut seen, s);
                        } else if let Some(s) = item
                            .get("query")
                            .or_else(|| item.get("phrase"))
                            .or_else(|| item.get("value"))
                            .and_then(|v| v.as_str())
                        {
                            push_sanitized_suggestion(&mut out, &mut seen, s);
                        }
                        if out.len() >= REMOTE_SUGGEST_MAX_SUGGESTIONS {
                            break;
                        }
                    }
                    return out;
                }
            }
            // DuckDuckGo legacy format: [{"phrase": "..."}, ...] or flat ["s1", "s2"]
            for item in arr {
                if let Some(s) = item
                    .get("phrase")
                    .or_else(|| item.get("query"))
                    .or_else(|| item.get("value"))
                    .and_then(|v| v.as_str())
                    .or_else(|| item.as_str())
                {
                    push_sanitized_suggestion(&mut out, &mut seen, s);
                }
                if out.len() >= REMOTE_SUGGEST_MAX_SUGGESTIONS {
                    break;
                }
            }
        }
        serde_json::Value::Object(obj) => {
            // Brave object format: {"results": [{"query": "..."}, ...]}
            if let Some(results) = obj.get("results").and_then(|r| r.as_array()) {
                for item in results {
                    if let Some(s) = item
                        .get("query")
                        .or_else(|| item.get("phrase"))
                        .or_else(|| item.get("value"))
                        .and_then(|v| v.as_str())
                        .or_else(|| item.as_str())
                    {
                        push_sanitized_suggestion(&mut out, &mut seen, s);
                    }
                    if out.len() >= REMOTE_SUGGEST_MAX_SUGGESTIONS {
                        break;
                    }
                }
            }
            // Qwant format: {"data": {"items": [{"value": "..."}, ...]}}
            else if let Some(items) = obj
                .get("data")
                .and_then(|d| d.get("items"))
                .and_then(|i| i.as_array())
            {
                for item in items {
                    if let Some(s) = item
                        .get("value")
                        .or_else(|| item.get("query"))
                        .and_then(|v| v.as_str())
                    {
                        push_sanitized_suggestion(&mut out, &mut seen, s);
                    }
                    if out.len() >= REMOTE_SUGGEST_MAX_SUGGESTIONS {
                        break;
                    }
                }
            }
            // Generic format: {"suggestions": ["...", ...]}
            else if let Some(list) = obj.get("suggestions").and_then(|s| s.as_array()) {
                for item in list {
                    if let Some(s) = item.as_str() {
                        push_sanitized_suggestion(&mut out, &mut seen, s);
                    }
                    if out.len() >= REMOTE_SUGGEST_MAX_SUGGESTIONS {
                        break;
                    }
                }
            }
        }
        _ => {}
    }

    out
}

#[cfg(not(target_os = "windows"))]
fn parse_curl_suggest_http_response(raw: &[u8]) -> Option<(u16, &[u8])> {
    let mut slice = raw;
    loop {
        let sep = slice.windows(4).position(|w| w == b"\r\n\r\n")?;
        let header_block = std::str::from_utf8(&slice[..sep]).ok()?;
        let body = &slice[sep + 4..];
        let status_line = header_block.split("\r\n").next()?;
        let mut parts = status_line.split_whitespace();
        let _http_ver = parts.next()?;
        let code: u16 = parts.next()?.parse().ok()?;
        if (100..200).contains(&code)
            || (code == 200
                && status_line
                    .to_ascii_lowercase()
                    .contains("connection established"))
        {
            slice = body;
            continue;
        }
        return Some((code, body));
    }
}

#[cfg(not(target_os = "windows"))]
fn run_curl_bounded_bytes(mut cmd: std::process::Command, max_total_bytes: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::process::Stdio;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let mut stdout = child.stdout.take()?;

    let cap = max_total_bytes.saturating_add(1);
    let mut out = Vec::with_capacity(max_total_bytes.min(16 * 1024));
    let mut chunk = [0u8; 8 * 1024];
    let mut exceeded = false;

    loop {
        match stdout.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = cap.saturating_sub(out.len());
                let take = n.min(remaining);
                out.extend_from_slice(&chunk[..take]);
                if out.len() > max_total_bytes {
                    exceeded = true;
                    break;
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                drop(stdout);
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }

    drop(stdout);
    if exceeded {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    let status = child.wait().ok()?;
    if !status.success() {
        return None;
    }
    Some(out)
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
        let mut cmd = std::process::Command::new("curl");
        for var in [
            "http_proxy",
            "https_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "all_proxy",
            "ALL_PROXY",
            "no_proxy",
            "NO_PROXY",
        ] {
            cmd.env_remove(var);
        }
        cmd.args([
            "--noproxy",
            "*",
            "--max-redirs",
            "0",
            "-sS",
            "-i",
            "-g",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-filesize",
            &REMOTE_SUGGEST_MAX_BYTES.to_string(),
            "--connect-timeout",
            "0.6",
            "--max-time",
            "0.6",
            "-A",
            REMOTE_SUGGEST_UA,
            "-H",
            "Accept: application/json, text/plain;q=0.5",
        ]);
        let bare_host = parsed
            .host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.');
        if !bare_host.is_empty() && bare_host.parse::<std::net::IpAddr>().is_err() {
            if let Some(ip) = resolved_ips.first() {
                let ip_str = match ip {
                    std::net::IpAddr::V4(v4) => v4.to_string(),
                    std::net::IpAddr::V6(v6) => format!("[{}]", v6),
                };
                cmd.arg("--resolve")
                    .arg(format!("{}:{}:{}", bare_host, parsed.port, ip_str));
            }
        }
        cmd.arg("--").arg(url);

        let raw = run_curl_bounded_bytes(cmd, REMOTE_SUGGEST_MAX_BYTES + 8 * 1024)?;
        let (code, body_slice) = parse_curl_suggest_http_response(&raw)?;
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
        let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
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
    let cached_hit = {
        let mut cache = remote_suggest_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.get(&cache_key, now)
    };

    let (suggestions, cached) = if let Some(hit) = cached_hit {
        (hit, true)
    } else {
        match fetch_remote_suggestions_https_bounded(&suggest_url, &parsed_url, &kill_switch) {
            Some(body) => {
                let parsed = parse_remote_search_suggestions(&body);
                let mut cache = remote_suggest_cache()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                cache.insert(cache_key, parsed.clone(), Instant::now());
                (parsed, false)
            }
            None => (Vec::new(), false),
        }
    };

    #[derive(serde::Serialize)]
    struct RemoteSuggestItemDto {
        kind: &'static str,
        title: String,
        subtitle: String,
        url: String,
    }

    let subtitle = format!("Search with {}", engine.name);
    let items: Vec<RemoteSuggestItemDto> = suggestions
        .iter()
        .map(|s| RemoteSuggestItemDto {
            kind: "search_suggestion",
            title: s.clone(),
            subtitle: subtitle.clone(),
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

