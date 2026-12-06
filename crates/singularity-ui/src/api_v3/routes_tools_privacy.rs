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
        "/api/collections/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({ "collections": shell.collections.collections }))
        }
        "/api/collections/create" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let title = body
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("Collection");
            let desc = body
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let color = body.get("color").and_then(|v| v.as_str());
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let id = shell
                .collections
                .create_collection(title, desc, color, unix_now());
            let _ = shell.save_collections();
            ok_json(&serde_json::json!({ "ok": true, "id": id }))
        }
        "/api/collections/add_item" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let col_id = body
                .get("collection_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let kind = match body.get("kind").and_then(|v| v.as_str()).unwrap_or("page_link") {
                "note" => CollectionItemKind::Note {
                    markdown: body
                        .get("content")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                },
                "text_excerpt" => CollectionItemKind::TextExcerpt {
                    text: body
                        .get("content")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    source_url: body.get("url").and_then(|v| v.as_str()).map(String::from),
                    source_title: body.get("title").and_then(|v| v.as_str()).map(String::from),
                },
                _ => CollectionItemKind::PageLink {
                    url: body
                        .get("url")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    title: body
                        .get("title")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    favicon_url: None,
                },
            };
            let color_tag = body
                .get("color_tag")
                .and_then(|v| v.as_str())
                .map(String::from);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell
                .collections
                .add_item(col_id, kind, color_tag, unix_now())
            {
                Ok(item_id) => {
                    let _ = shell.save_collections();
                    ok_json(&serde_json::json!({ "ok": true, "id": item_id }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/collections/delete" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            if id.is_empty() {
                return Some(err_json("400 Bad Request", "Missing collection id"));
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if shell.collections.delete_collection(id) {
                let _ = shell.save_collections();
                ok_json(&serde_json::json!({ "ok": true, "deleted": true, "id": id }))
            } else {
                err_json("404 Not Found", "Collection not found")
            }
        }
        "/api/collections/remove_item" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let col_id = body
                .get("collection_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let item_id = body
                .get("item_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if col_id.is_empty() || item_id.is_empty() {
                return Some(err_json(
                    "400 Bad Request",
                    "Missing collection_id or item_id",
                ));
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.collections.remove_item(col_id, item_id, unix_now()) {
                Ok(true) => {
                    let _ = shell.save_collections();
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "deleted": true,
                        "collection_id": col_id,
                        "item_id": item_id
                    }))
                }
                Ok(false) => err_json("404 Not Found", "Collection item not found"),
                Err(e) => err_json("404 Not Found", e.to_string()),
            }
        }
        "/api/notes/list" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let notes: Vec<_> = shell
                .notes
                .notes
                .iter()
                .filter(|n| n.trashed_unix.is_none())
                .collect();
            ok_json(&serde_json::json!({ "notes": notes }))
        }
        "/api/notes/create" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let title = body
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("Untitled Note");
            let md = body.get("markdown").and_then(|v| v.as_str()).unwrap_or("");
            let source_url = body
                .get("source_url")
                .and_then(|v| v.as_str())
                .map(String::from);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let id = shell
                .notes
                .create_note(title, md, None, source_url, Vec::new(), unix_now());
            let _ = shell.save_notes();
            ok_json(&serde_json::json!({ "ok": true, "id": id }))
        }
        "/api/notes/update" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            if id.is_empty() {
                return Some(err_json("400 Bad Request", "Missing note id"));
            }
            let title = body.get("title").and_then(|v| v.as_str());
            let markdown = body.get("markdown").and_then(|v| v.as_str());
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell
                .notes
                .update_note(id, title, markdown, None, unix_now())
            {
                Ok(()) => {
                    let _ = shell.save_notes();
                    ok_json(&serde_json::json!({ "ok": true, "id": id }))
                }
                Err(e) => err_json("404 Not Found", e.to_string()),
            }
        }
        "/api/notes/delete" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            if id.is_empty() {
                return Some(err_json("400 Bad Request", "Missing note id"));
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            match shell.notes.trash_note(id, unix_now()) {
                Ok(()) => {
                    let _ = shell.save_notes();
                    ok_json(&serde_json::json!({ "ok": true, "deleted": true, "id": id }))
                }
                Err(e) => err_json("404 Not Found", e.to_string()),
            }
        }
        "/api/notes/render_markdown" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let md = body.get("markdown").and_then(|v| v.as_str()).unwrap_or("");
            ok_json(&serde_json::json!({ "html": render_safe_markdown_html(md) }))
        }
        "/api/reading_list/list" => {
            let only_unread = params
                .get("unread")
                .is_some_and(|v| v == "1" || v == "true");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({ "items": shell.reading_list.list(only_unread) }))
        }
        "/api/reading_list/add" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let title = body.get("title").and_then(|v| v.as_str()).unwrap_or(url);
            let html = body.get("html").and_then(|v| v.as_str());
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let id = shell.reading_list.add_or_update(url, title, html, unix_now());
            let _ = shell.save_reading_list();
            ok_json(&serde_json::json!({ "ok": true, "id": id }))
        }
        "/api/reading_list/delete" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            if id.is_empty() {
                return Some(err_json("400 Bad Request", "Missing reading list item id"));
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if shell.reading_list.remove(id) {
                let _ = shell.save_reading_list();
                ok_json(&serde_json::json!({ "ok": true, "deleted": true, "id": id }))
            } else {
                err_json("404 Not Found", "Reading list item not found")
            }
        }
        "/api/reader/extract" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let url = body
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("https://example.com");
            let html = body.get("html").and_then(|v| v.as_str()).unwrap_or("");
            let theme = match body.get("theme").and_then(|v| v.as_str()).unwrap_or("oled") {
                "sepia" => ReaderTheme::Sepia,
                "slate" => ReaderTheme::Slate,
                "light" => ReaderTheme::Light,
                "wcag_aaa" => ReaderTheme::WcagAaa,
                _ => ReaderTheme::OledBlack,
            };
            let opts = ReaderRenderOptions {
                theme,
                use_open_dyslexic: body
                    .get("dyslexic")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                font_size_px: u8::try_from(
                    body.get("font_size_px")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(18),
                )
                .unwrap_or(u8::MAX),
                line_focus_lines: body
                    .get("line_focus")
                    .and_then(|v| v.as_u64())
                    .map(|n| u8::try_from(n).unwrap_or(u8::MAX)),
                ..Default::default()
            };
            let article = ReaderModeExtractor::extract_article(url, html);
            let rendered = ReaderModeExtractor::render_reader_page_html(&article, &opts);
            ok_json(&serde_json::json!({ "article": article, "html": rendered }))
        }
        "/api/page_tools/text_fragment" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let page_url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let page_text = body.get("page_text").and_then(|v| v.as_str()).unwrap_or("");
            let selected = body.get("selected").and_then(|v| v.as_str()).unwrap_or("");
            match build_text_fragment_url(page_url, page_text, selected) {
                Some(frag_url) => ok_json(&serde_json::json!({ "ok": true, "url": frag_url })),
                None => err_json("400 Bad Request", "Unable to build text fragment"),
            }
        }
        "/api/page_tools/smart_copy" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let title = body.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let fmt = match body
                .get("format")
                .and_then(|v| v.as_str())
                .unwrap_or("markdown")
            {
                "plain" => SmartCopyFormat::Plain,
                "clean" => SmartCopyFormat::Clean,
                "html" => SmartCopyFormat::HtmlRich,
                _ => SmartCopyFormat::Markdown,
            };
            ok_json(&serde_json::json!({ "output": format_smart_copy(title, url, fmt) }))
        }
        "/api/page_tools/diff" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let left = body.get("left").and_then(|v| v.as_str()).unwrap_or("");
            let right = body.get("right").and_then(|v| v.as_str()).unwrap_or("");
            ok_json(&serde_json::json!({ "lines": compute_line_diff(left, right) }))
        }
        "/api/page_tools/jsonpath" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let data = body.get("data").cloned().unwrap_or(serde_json::Value::Null);
            let expr = body.get("expr").and_then(|v| v.as_str()).unwrap_or("$");
            let matches = evaluate_jsonpath(&data, expr);
            ok_json(&serde_json::json!({ "matches": matches }))
        }
        "/api/page_tools/xml" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let xml = body.get("xml").and_then(|v| v.as_str()).unwrap_or("");
            let xpath = body.get("xpath").and_then(|v| v.as_str()).unwrap_or("");
            match parse_xml_tree(xml) {
                Ok(root) => {
                    let nodes = if xpath.is_empty() {
                        Vec::new()
                    } else {
                        evaluate_xpath_simple(&root, xpath)
                    };
                    ok_json(&serde_json::json!({ "root": root, "xpath_matches": nodes }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/page_tools/rss" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let html = body.get("html").and_then(|v| v.as_str()).unwrap_or("");
            ok_json(&serde_json::json!({ "feeds": extract_rss_feeds_from_html(html) }))
        }

        // ====================================================================
        // DOMAIN 4: PRIVACY SHIELDS, THREAT GUARD, PERMISSIONS, DNS & HSTS
        // ====================================================================
        "/api/shields/site_policy" => {
            if req.method == "POST" {
                let body = parse_body(req);
                let site = body.get("site").and_then(|v| v.as_str()).unwrap_or("");
                if site.is_empty() {
                    return Some(err_json("400 Bad Request", "Missing site"));
                }
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let mut pol = shell.core.adblocker.get_site_policy(site);
                if let Some(v) = body.get("enabled").and_then(|x| x.as_bool()) {
                    pol.enabled = v;
                }
                if let Some(lvl) = body.get("adblock_level").and_then(|x| x.as_str()) {
                    pol.adblock_level = match lvl {
                        "disabled" | "off" => AdblockLevel::Off,
                        "aggressive" => AdblockLevel::Aggressive,
                        _ => AdblockLevel::Standard,
                    };
                }
                if let Some(lvl) = body.get("fingerprint_level").and_then(|x| x.as_str()) {
                    pol.fingerprint_level = match lvl {
                        "disabled" | "off" => FingerprintProtectionLevel::Off,
                        "strict" => FingerprintProtectionLevel::Strict,
                        _ => FingerprintProtectionLevel::Standard,
                    };
                }
                if let Some(lvl) = body.get("cookie_level").and_then(|x| x.as_str()) {
                    pol.cookie_level = match lvl {
                        "allow_all" => CookieBlockingLevel::AllowAll,
                        "block_all" => CookieBlockingLevel::BlockAll,
                        _ => CookieBlockingLevel::BlockThirdParty,
                    };
                }
                if let Some(v) = body.get("block_all_scripts").and_then(|x| x.as_bool()) {
                    pol.block_all_scripts = v;
                }
                if let Some(v) = body.get("forgetful_browsing").and_then(|x| x.as_bool()) {
                    pol.forgetful_browsing = v;
                }
                shell.core.adblocker.set_site_policy(site, pol.clone());
                crate::adblock_cache::sync_from_engine(&shell.core.adblocker);
                ok_json(&serde_json::json!({ "ok": true, "policy": pol }))
            } else {
                let site = params.get("site").map(String::as_str).unwrap_or("");
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let pol: SiteShieldsPolicy = shell.core.adblocker.get_site_policy(site);
                ok_json(&serde_json::json!({
                    "site": site,
                    "policy": pol,
                    "total_blocked": shell.core.adblocker.total_blocked_requests().saturating_add(crate::adblock_cache::mirror_blocked_count()),
                }))
            }
        }
        "/api/shields/filter_lists" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let lists = shell.core.adblocker.subscriptions();
            let enabled_count = lists.iter().filter(|l| l.enabled).count();
            let total_rules: usize = lists.iter().map(|l| l.rule_count).sum();
            ok_json(&serde_json::json!({
                "ok": true,
                "lists": lists,
                "enabled_count": enabled_count,
                "total_rules": total_rules,
            }))
        }
        "/api/shields/filter_lists/toggle" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
            if !is_safe_filter_list_id(id) {
                return Some(err_json("400 Bad Request", "Invalid or missing filter list id"));
            }
            let Some(enabled) = body.get("enabled").and_then(|v| v.as_bool()) else {
                return Some(err_json("400 Bad Request", "Missing boolean enabled field"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if !shell.core.adblocker.set_subscription_enabled(id, enabled) {
                return Some(err_json("404 Not Found", "Filter list subscription not found"));
            }
            let state_map: HashMap<String, bool> = shell
                .core
                .adblocker
                .subscriptions()
                .iter()
                .map(|s| (s.id.clone(), s.enabled))
                .collect();
            let lists_dir = shell.roaming.root_dir().join("filter_lists");
            if std::fs::create_dir_all(&lists_dir).is_ok() {
                if let Ok(json_bytes) = serde_json::to_vec_pretty(&state_map) {
                    let _ = crate::roaming_store::atomic_write(
                        &lists_dir.join("subscriptions_state.json"),
                        &json_bytes,
                    );
                }
            }
            crate::adblock_cache::sync_from_engine(&shell.core.adblocker);
            ok_json(&serde_json::json!({
                "ok": true,
                "id": id,
                "enabled": enabled,
                "lists": shell.core.adblocker.subscriptions(),
            }))
        }
        "/api/shields/filter_lists/update" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let target_id = body
                .get("id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            if let Some(ref tid) = target_id {
                if !is_safe_filter_list_id(tid) {
                    return Some(err_json("400 Bad Request", "Invalid filter list id"));
                }
            }

            let (targets, roaming_root, kill_switch) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let subs: Vec<(String, String)> = shell
                    .core
                    .adblocker
                    .subscriptions()
                    .iter()
                    .filter(|s| match &target_id {
                        Some(tid) => s.id == *tid,
                        None => s.enabled,
                    })
                    .map(|s| (s.id.clone(), s.source_url.clone()))
                    .collect();
                let ks = Arc::clone(shell.core.mullvad_vpn.kill_switch());
                (subs, shell.roaming.root_dir().to_path_buf(), ks)
            };

            if target_id.is_some() && targets.is_empty() {
                return Some(err_json("404 Not Found", "Filter list subscription not found"));
            }

            let lists_dir = roaming_root.join("filter_lists");
            let _ = std::fs::create_dir_all(&lists_dir);

            let mut updated = Vec::new();
            let mut errors = Vec::new();
            for (id, source_url) in targets {
                if !is_safe_filter_list_id(&id) {
                    errors.push(serde_json::json!({ "id": id, "error": "Invalid filter list id" }));
                    continue;
                }
                match fetch_filter_list_https_safe(&source_url, &kill_switch) {
                    Ok(text) => {
                        let out_path = lists_dir.join(format!("{}.txt", id));
                        if let Err(e) =
                            crate::roaming_store::atomic_write(&out_path, text.as_bytes())
                        {
                            errors.push(serde_json::json!({
                                "id": id,
                                "error": format!("Failed to persist filter list: {}", e),
                            }));
                            continue;
                        }
                        let stats = {
                            let mut shell =
                                shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                            let st = shell.core.adblocker.update_subscription_content(
                                &id,
                                &text,
                                None,
                                None,
                                unix_now(),
                            );
                            crate::adblock_cache::sync_from_engine(&shell.core.adblocker);
                            st
                        };
                        let rules_added = stats.map(|s| s.total_added).unwrap_or(0);
                        updated.push(serde_json::json!({
                            "id": id,
                            "rules_added": rules_added,
                            "bytes": text.len(),
                        }));
                    }
                    Err(err_msg) => {
                        errors.push(serde_json::json!({
                            "id": id,
                            "error": err_msg,
                        }));
                    }
                }
            }

            let lists = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.core.adblocker.subscriptions().to_vec()
            };
            ok_json(&serde_json::json!({
                "ok": true,
                "updated": updated,
                "errors": errors,
                "lists": lists,
            }))
        }
        "/api/shields/custom_rules" => {
            const MAX_CUSTOM_RULES_BYTES: usize = 512 * 1024;
            const MAX_CUSTOM_RULES_LINES: usize = 10_000;
            if req.method == "POST" {
                let body = parse_body(req);
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let rules_path = shell.roaming.root_dir().join("custom_adblock_rules.txt");

                let (final_text, added_count) =
                    if let Some(single_rule) = body.get("rule").and_then(|v| v.as_str()) {
                        let trimmed = single_rule.trim();
                        if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.contains('\0') {
                            return Some(err_json("400 Bad Request", "Invalid custom filter rule"));
                        }
                        let mut existing =
                            std::fs::read_to_string(&rules_path).unwrap_or_default();
                        if !existing.is_empty() && !existing.ends_with('\n') {
                            existing.push('\n');
                        }
                        existing.push_str(trimmed);
                        existing.push('\n');
                        if existing.len() > MAX_CUSTOM_RULES_BYTES
                            || existing.lines().count() > MAX_CUSTOM_RULES_LINES
                        {
                            return Some(err_json(
                                "400 Bad Request",
                                "Custom rules exceed maximum size limit",
                            ));
                        }
                        if let Err(e) =
                            crate::roaming_store::atomic_write(&rules_path, existing.as_bytes())
                        {
                            return Some(err_json(
                                "500 Internal Server Error",
                                format!("Failed to save custom rules: {}", e),
                            ));
                        }
                        let stats = shell.core.adblocker.add_custom_rule(trimmed);
                        (existing, stats.total_added)
                    } else {
                        let raw_text = if let Some(s) = body
                            .get("rules")
                            .or_else(|| body.get("rules_text"))
                            .and_then(|v| v.as_str())
                        {
                            s.replace("\r\n", "\n")
                        } else if let Some(arr) = body.get("rules").and_then(|v| v.as_array()) {
                            arr.iter()
                                .filter_map(|x| x.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .collect::<Vec<_>>()
                                .join("\n")
                        } else {
                            return Some(err_json(
                                "400 Bad Request",
                                "Missing rules or rule field",
                            ));
                        };
                        if raw_text.contains('\0')
                            || raw_text.len() > MAX_CUSTOM_RULES_BYTES
                            || raw_text.lines().count() > MAX_CUSTOM_RULES_LINES
                        {
                            return Some(err_json(
                                "400 Bad Request",
                                "Custom rules exceed maximum size or contain invalid bytes",
                            ));
                        }
                        if let Err(e) =
                            crate::roaming_store::atomic_write(&rules_path, raw_text.as_bytes())
                        {
                            return Some(err_json(
                                "500 Internal Server Error",
                                format!("Failed to save custom rules: {}", e),
                            ));
                        }
                        let stats = shell.core.adblocker.ingest_filter_list(&raw_text);
                        (raw_text, stats.total_added)
                    };

                crate::adblock_cache::sync_from_engine(&shell.core.adblocker);
                let rules_vec: Vec<String> = final_text
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('!'))
                    .map(String::from)
                    .collect();
                ok_json(&serde_json::json!({
                    "ok": true,
                    "rules_text": final_text,
                    "rules": rules_vec,
                    "count": rules_vec.len(),
                    "added": added_count,
                }))
            } else {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let rules_path = shell.roaming.root_dir().join("custom_adblock_rules.txt");
                let text = std::fs::read_to_string(&rules_path).unwrap_or_default();
                let rules_vec: Vec<String> = text
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('!'))
                    .map(String::from)
                    .collect();
                ok_json(&serde_json::json!({
                    "ok": true,
                    "rules_text": text,
                    "rules": rules_vec,
                    "count": rules_vec.len(),
                }))
            }
        }
        "/api/shields/cosmetic" => {
            let host = params.get("host").map(String::as_str).unwrap_or("");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&shell.core.adblocker.cosmetic_resources_for_host(host))
        }
        "/api/shields/logger" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "enabled": shell.core.adblocker.is_logger_enabled(),
                "events": shell.core.adblocker.recent_log_events(),
            }))
        }
        "/api/shields/logger_toggle" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let enabled = body
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.core.adblocker.set_logger_enabled(enabled);
            if body.get("clear").and_then(|v| v.as_bool()).unwrap_or(false) {
                shell.core.adblocker.clear_log();
            }
            crate::adblock_cache::set_logger_active(enabled);
            ok_json(&serde_json::json!({ "ok": true, "enabled": enabled }))
        }
        "/api/shields/threat_check" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let verdict = shell.core.threat_guard.evaluate_url(url);
            let debounced = UBlockNetworkEngine::debounce_tracking_redirect(url);
            ok_json(&serde_json::json!({
                "verdict": verdict,
                "is_safe": verdict.is_safe(),
                "debounced_url": debounced,
            }))
        }
        "/api/permissions/list" => {
            let origin = params.get("origin").map(String::as_str).unwrap_or("");
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "origin": origin,
                "grants": shell.permissions.list_for_origin(origin),
            }))
        }
        "/api/permissions/set" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw_origin = body.get("origin").and_then(|v| v.as_str()).unwrap_or("");
            let origin = normalize_permission_origin(raw_origin);
            if origin.is_empty() {
                return Some(err_json("400 Bad Request", "Invalid or missing origin"));
            }
            let Ok(kind) = serde_json::from_value::<PermissionKind>(
                body.get("kind").cloned().unwrap_or(serde_json::Value::Null),
            ) else {
                return Some(err_json("400 Bad Request", "Invalid PermissionKind"));
            };
            let Ok(decision) = serde_json::from_value::<PermissionDecision>(
                body.get("decision")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            ) else {
                return Some(err_json("400 Bad Request", "Invalid PermissionDecision"));
            };
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.permissions.set_permission(
                &origin,
                kind,
                decision,
                PermissionScope::Permanent,
                unix_now(),
            );
            let _ = shell.save_permissions();
            ok_true()
        }
        "/api/permissions/reset_site" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let origin = body.get("origin").and_then(|v| v.as_str()).unwrap_or("");
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let removed = shell.permissions.reset_origin(origin);
            let _ = shell.save_permissions();
            ok_json(&serde_json::json!({ "ok": true, "removed": removed }))
        }
        "/api/permissions/all" => {
            let now = unix_now();
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let mut sites = Vec::with_capacity(shell.permissions.grants.len());
            for (origin, grants_map) in &shell.permissions.grants {
                let active_grants: std::collections::BTreeMap<PermissionKind, _> = grants_map
                    .iter()
                    .filter(|(_, g)| match g.scope {
                        PermissionScope::UntilUnix(deadline) => now < deadline,
                        PermissionScope::Permanent | PermissionScope::Session => true,
                    })
                    .map(|(k, v)| (*k, v.clone()))
                    .collect();
                if !active_grants.is_empty() {
                    sites.push(serde_json::json!({
                        "origin": origin,
                        "grants": active_grants,
                    }));
                }
            }
            ok_json(&serde_json::json!({
                "ok": true,
                "sites": sites,
                "grants": shell.permissions.grants,
                "default_policies": shell.permissions.default_policies,
                "total_sites": sites.len(),
            }))
        }
        "/api/permissions/reset_all" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let reset_defaults = body
                .get("reset_defaults")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let removed_sites = shell.permissions.grants.len();
            let removed_grants: usize = shell.permissions.grants.values().map(|m| m.len()).sum();
            shell.permissions.grants.clear();
            if reset_defaults {
                shell.permissions.default_policies =
                    SitePermissionsStore::new_hardened().default_policies;
            }
            let _ = shell.save_permissions();
            ok_json(&serde_json::json!({
                "ok": true,
                "removed_sites": removed_sites,
                "removed": removed_grants,
                "default_policies": shell.permissions.default_policies,
            }))
        }
        "/api/dns/presets" => ok_json(&serde_json::json!({
            "presets": DnsProviderPreset::all_presets()
        })),
        "/api/dns/cache" => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "entries": shell.core.dns_resolver.snapshot_cache_entries()
            }))
        }
        "/api/dns/clear_cache" => {
            if let Err(r) = require_post(req) {
                return Some(r);
            }
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let cleared = shell.core.dns_resolver.clear_cache();
            ok_json(&serde_json::json!({ "ok": true, "cleared": cleared }))
        }
        "/api/privacy/cookies" => {
            let filter_q = params
                .get("q")
                .or_else(|| params.get("domain"))
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();

            // Fetch live CEF cookie metadata OUTSIDE `shell_mutex` to avoid holding the lock during IPC.
            let cef_groups = get_cef_cookie_control_hook()
                .map(|hook| hook.list_cookies())
                .unwrap_or_default();

            let roaming_meta: Vec<CookieMetadataItem> = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell
                    .roaming
                    .tokens
                    .sessions
                    .iter()
                    .filter(|tok| !tok.domain.trim().is_empty() && !tok.token_name.trim().is_empty())
                    .map(|tok| {
                        // SECURITY: Read metadata ONLY — NEVER touch `tok.secret_value`.
                        let eff_path = if tok.path.trim().is_empty() {
                            "/".to_string()
                        } else {
                            tok.path.clone()
                        };
                        CookieMetadataItem {
                            name: tok.token_name.clone(),
                            domain: tok.domain.clone(),
                            path: eff_path,
                            secure: tok.secure,
                            http_only: tok.http_only,
                            same_site: tok
                                .same_site
                                .clone()
                                .unwrap_or_else(|| "unspecified".to_string()),
                            expires_unix: tok.expires_unix,
                        }
                    })
                    .collect()
            };

            let mut grouped: std::collections::BTreeMap<String, Vec<CookieMetadataItem>> =
                std::collections::BTreeMap::new();
            let mut seen: std::collections::HashSet<(String, String, String)> =
                std::collections::HashSet::new();

            let mut push_cookie = |item: CookieMetadataItem| {
                let group_dom = item
                    .domain
                    .trim()
                    .trim_start_matches('.')
                    .to_ascii_lowercase();
                if group_dom.is_empty() || item.name.trim().is_empty() {
                    return;
                }
                let eff_path = if item.path.trim().is_empty() {
                    "/".to_string()
                } else {
                    item.path.clone()
                };
                let dedup_key = (
                    item.domain.trim().to_ascii_lowercase(),
                    item.name.trim().to_ascii_lowercase(),
                    eff_path.clone(),
                );
                if !seen.insert(dedup_key) {
                    return;
                }
                grouped.entry(group_dom).or_default().push(CookieMetadataItem {
                    name: item.name,
                    domain: item.domain,
                    path: eff_path,
                    secure: item.secure,
                    http_only: item.http_only,
                    same_site: item.same_site,
                    expires_unix: item.expires_unix,
                });
            };

            for grp in cef_groups {
                for item in grp.cookies {
                    push_cookie(item);
                }
            }
            for item in roaming_meta {
                push_cookie(item);
            }

            let mut domains: Vec<CookieDomainSummary> = grouped
                .into_iter()
                .filter_map(|(domain, mut cookies)| {
                    if !filter_q.is_empty()
                        && !domain.contains(&filter_q)
                        && !cookies
                            .iter()
                            .any(|c| c.name.to_ascii_lowercase().contains(&filter_q))
                    {
                        return None;
                    }
                    cookies.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.path.cmp(&b.path)));
                    let count = cookies.len();
                    Some(CookieDomainSummary {
                        domain,
                        count,
                        cookies,
                    })
                })
                .collect();
            domains.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
            let total_cookies: usize = domains.iter().map(|d| d.count).sum();

            ok_json(&serde_json::json!({
                "ok": true,
                "total_domains": domains.len(),
                "total_cookies": total_cookies,
                "domains": domains,
            }))
        }
        "/api/privacy/cookies/delete_domain" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw_domain = body
                .get("domain")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if raw_domain.is_empty()
                || raw_domain.len() > 255
                || raw_domain.bytes().any(|b| b <= 0x1f || b == 0x7f)
            {
                return Some(err_json("400 Bad Request", "Invalid or missing domain"));
            }
            let norm = normalize_history_domain(raw_domain);
            if norm.is_empty() {
                return Some(err_json("400 Bad Request", "Missing domain"));
            }

            let cef_deleted = get_cef_cookie_control_hook()
                .map(|hook| hook.delete_domain(&norm))
                .unwrap_or(0);

            let roaming_deleted = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let matching_ids: Vec<String> = shell
                    .roaming
                    .tokens
                    .sessions
                    .iter()
                    .filter(|t| {
                        let host = normalize_history_domain(&t.domain);
                        !host.is_empty() && host_matches_domain(&host, &norm)
                    })
                    .map(|t| t.id.clone())
                    .collect();
                let mut removed = 0usize;
                for id in matching_ids {
                    if let Ok(n) = shell.roaming.remove_tokens_by_provider_or_id(&id) {
                        removed += n;
                    }
                }
                removed
            };

            ok_json(&serde_json::json!({
                "ok": true,
                "domain": norm,
                "deleted": (cef_deleted as usize).saturating_add(roaming_deleted),
                "cef_deleted": cef_deleted,
                "roaming_deleted": roaming_deleted,
            }))
        }
        "/api/privacy/cookies/delete_one" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw_domain = body
                .get("domain")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let name = body
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let raw_path = body
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("/")
                .trim();
            let cookie_path = if raw_path.is_empty() { "/" } else { raw_path };
            let norm_target_dom = raw_domain
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();

            if raw_domain.is_empty()
                || norm_target_dom.is_empty()
                || raw_domain.len() > 255
                || name.is_empty()
                || name.len() > 255
                || cookie_path.len() > 1024
                || raw_domain.bytes().any(|b| b <= 0x1f || b == 0x7f)
                || name.bytes().any(|b| b <= 0x1f || b == 0x7f)
                || cookie_path.bytes().any(|b| b <= 0x1f || b == 0x7f)
            {
                return Some(err_json(
                    "400 Bad Request",
                    "Invalid or missing domain, name, or path",
                ));
            }

            let cef_deleted = get_cef_cookie_control_hook()
                .map(|hook| hook.delete_one(raw_domain, name, cookie_path))
                .unwrap_or(false);

            let roaming_deleted = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let matching_ids: Vec<String> = shell
                    .roaming
                    .tokens
                    .sessions
                    .iter()
                    .filter(|t| {
                        let tok_dom = t
                            .domain
                            .trim()
                            .trim_start_matches('.')
                            .trim_end_matches('.')
                            .to_ascii_lowercase();
                        let tok_path = if t.path.trim().is_empty() {
                            "/"
                        } else {
                            t.path.trim()
                        };
                        tok_dom == norm_target_dom
                            && t.token_name.eq_ignore_ascii_case(name)
                            && tok_path == cookie_path
                    })
                    .map(|t| t.id.clone())
                    .collect();
                let mut removed = 0usize;
                for id in matching_ids {
                    if let Ok(n) = shell.roaming.remove_tokens_by_provider_or_id(&id) {
                        removed += n;
                    }
                }
                removed
            };

            ok_json(&serde_json::json!({
                "ok": true,
                "deleted": cef_deleted || roaming_deleted > 0,
                "domain": raw_domain,
                "name": name,
                "path": cookie_path,
            }))
        }
        "/api/privacy/clear_browsing_data" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let range_str = body
                .get("range")
                .and_then(|v| v.as_str())
                .unwrap_or("all")
                .trim();
            let now = unix_now();
            let cutoff: Option<u64> = match range_str {
                "1h" => Some(now.saturating_sub(3_600)),
                "24h" => Some(now.saturating_sub(86_400)),
                "7d" => Some(now.saturating_sub(7 * 86_400)),
                "4w" => Some(now.saturating_sub(28 * 86_400)),
                "all" => None,
                _ => {
                    return Some(err_json(
                        "400 Bad Request",
                        "Invalid range (expected '1h', '24h', '7d', '4w', or 'all')",
                    ));
                }
            };

            let clear_history = body.get("history").and_then(|v| v.as_bool()).unwrap_or(false);
            let clear_downloads = body
                .get("downloads")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let clear_cookies = body.get("cookies").and_then(|v| v.as_bool()).unwrap_or(false);
            let clear_cache = body.get("cache").and_then(|v| v.as_bool()).unwrap_or(false);
            let clear_site_permissions = body
                .get("site_permissions")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let clear_auth_tokens = body
                .get("auth_tokens")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let (
                history_removed,
                downloads_removed,
                permissions_removed,
                auth_tokens_removed,
                cache_entries_removed,
            ) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());

                let hist_removed = if clear_history {
                    let removed = if let Some(since_ts) = cutoff {
                        let r = shell.history_store.delete_since(since_ts);
                        let prof_before = shell.roaming.profile.history.len();
                        shell
                            .roaming
                            .profile
                            .history
                            .retain(|h| h.visited_unix < since_ts);
                        let prof_removed = prof_before.saturating_sub(shell.roaming.profile.history.len());
                        r.max(prof_removed)
                    } else {
                        let count = shell
                            .history_store
                            .visit_count()
                            .max(shell.roaming.profile.history.len());
                        shell.history_store.clear_all();
                        shell.roaming.profile.history.clear();
                        count
                    };
                    let _ = shell.save_history_store();
                    let _ = shell.roaming.save_profile();
                    removed
                } else {
                    0
                };

                let dl_removed = if clear_downloads {
                    let removed = if let Some(since_ts) = cutoff {
                        let target_ids: Vec<u64> = shell
                            .core
                            .download_manager
                            .records()
                            .iter()
                            .filter(|r| {
                                !matches!(r.state, DownloadState::InProgress | DownloadState::Queued)
                                    && (r.updated_at_unix >= since_ts || r.created_at_unix >= since_ts)
                            })
                            .map(|r| r.id)
                            .collect();
                        let mut n = 0usize;
                        for id in target_ids {
                            if shell.core.download_manager.remove_record(id) {
                                n += 1;
                            }
                        }
                        n
                    } else {
                        shell.core.download_manager.clear_completed()
                    };
                    if !shell.private_browsing_active {
                        let persistent: Vec<_> = shell
                            .core
                            .download_manager
                            .records()
                            .iter()
                            .filter(|r| !r.ephemeral_private)
                            .cloned()
                            .collect();
                        let _ = shell.roaming.save_downloads_history(&persistent);
                    }
                    removed
                } else {
                    0
                };

                let perm_removed = if clear_site_permissions {
                    let removed = if let Some(since_ts) = cutoff {
                        let mut n = 0usize;
                        for per_origin in shell.permissions.grants.values_mut() {
                            let before = per_origin.len();
                            per_origin.retain(|_, g| g.updated_unix < since_ts);
                            n += before.saturating_sub(per_origin.len());
                        }
                        shell.permissions.grants.retain(|_, m| !m.is_empty());
                        n
                    } else {
                        let total: usize = shell
                            .permissions
                            .grants
                            .values()
                            .map(|m| m.len())
                            .sum();
                        shell.permissions.grants.clear();
                        total
                    };
                    let _ = shell.save_permissions();
                    removed
                } else {
                    0
                };

                let tok_removed = if clear_auth_tokens {
                    if let Some(since_ts) = cutoff {
                        let target_ids: Vec<String> = shell
                            .roaming
                            .tokens
                            .sessions
                            .iter()
                            .filter(|t| t.updated_unix >= since_ts)
                            .map(|t| t.id.clone())
                            .collect();
                        let mut n = 0usize;
                        for id in target_ids {
                            if let Ok(r) = shell.roaming.remove_tokens_by_provider_or_id(&id) {
                                n += r;
                            }
                        }
                        n
                    } else {
                        let total = shell.roaming.tokens.sessions.len();
                        if shell.roaming.clear_all_tokens().is_ok() {
                            total
                        } else {
                            0
                        }
                    }
                } else {
                    0
                };

                let cache_removed = if clear_cache {
                    let dns_n = shell.core.dns_resolver.clear_cache();
                    let ram_n = shell.core.asset_cache.purge_older_than(u64::MAX);
                    dns_n.saturating_add(ram_n)
                } else {
                    0
                };

                (hist_removed, dl_removed, perm_removed, tok_removed, cache_removed)
            };

            if clear_cookies || clear_cache {
                if let Some(hook) = get_cef_cookie_control_hook() {
                    hook.clear_all_cookies_and_cache(clear_cookies, clear_cache);
                }
            }

            ok_json(&serde_json::json!({
                "ok": true,
                "range": range_str,
                "since_unix": cutoff,
                "cleared": {
                    "history": history_removed,
                    "downloads": downloads_removed,
                    "cookies": clear_cookies,
                    "cache": clear_cache,
                    "cache_entries": cache_entries_removed,
                    "site_permissions": permissions_removed,
                    "auth_tokens": auth_tokens_removed,
                }
            }))
        }
        "/api/privacy/shred_site" => {
            let body = match require_post(req) {
                Ok(v) => v,
                Err(r) => return Some(r),
            };
            let raw_domain = body
                .get("domain")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let norm = normalize_history_domain(raw_domain);
            if norm.is_empty() {
                return Some(err_json("400 Bad Request", "Missing domain"));
            }
            let (hist_removed, perm_removed, tokens_removed) = {
                let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let hist_removed = shell.history_store.delete_domain(&norm);
                let prof_before = shell.roaming.profile.history.len();
                shell.roaming.profile.history.retain(|h| {
                    let host = normalize_history_domain(&h.url);
                    !host_matches_domain(&host, &norm)
                });
                let matching_perm_origins: Vec<String> = shell
                    .permissions
                    .grants
                    .keys()
                    .filter(|origin| {
                        let host = normalize_history_domain(origin);
                        !host.is_empty() && host_matches_domain(&host, &norm)
                    })
                    .cloned()
                    .collect();
                let mut perm_removed = 0usize;
                for origin in matching_perm_origins {
                    perm_removed += shell.permissions.reset_origin(&origin);
                }
                let tok_ids: Vec<String> = shell
                    .roaming
                    .tokens
                    .sessions
                    .iter()
                    .filter(|t| {
                        let host = normalize_history_domain(&t.domain);
                        !host.is_empty() && host_matches_domain(&host, &norm)
                    })
                    .map(|t| t.id.clone())
                    .collect();
                let mut tokens_removed = 0usize;
                for id in tok_ids {
                    if let Ok(n) = shell.roaming.remove_tokens_by_provider_or_id(&id) {
                        tokens_removed += n;
                    }
                }
                shell.core.hsts_store.purge_partition(&norm);
                shell.core.asset_cache.purge_first_party_partition(&norm);
                shell.core.adblocker.remove_site_policy(&norm);
                crate::adblock_cache::sync_from_engine(&shell.core.adblocker);
                let _ = shell.save_history_store();
                let _ = shell.save_permissions();
                if shell.roaming.profile.history.len() < prof_before {
                    let _ = shell.roaming.save_profile();
                }
                (hist_removed, perm_removed, tokens_removed)
            };
            let cookies_removed = get_cef_cookie_control_hook()
                .map(|hook| hook.delete_domain(&norm))
                .unwrap_or(0);
            ok_json(&serde_json::json!({
                "ok": true,
                "domain": norm,
                "history_removed": hist_removed,
                "permissions_removed": perm_removed,
                "cookies_removed": cookies_removed,
                "tokens_removed": tokens_removed,
            }))
        }

        _ => return None,
    };
    Some(resp)
}

const FILTER_LIST_MAX_BYTES: usize = 12 * 1024 * 1024;
const FILTER_LIST_TIMEOUT_MS: u32 = 15_000;
const FILTER_LIST_UA: &str = "SingularityBrowser-Shields/1.0";

fn is_safe_filter_list_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(crate) fn validate_filter_list_https_url(
    raw_url: &str,
) -> Result<crate::winhttp_client::ParsedHttpUrl, String> {
    let parsed = crate::winhttp_client::parse_http_url_parts(raw_url)?;
    if !parsed.is_https {
        return Err("Filter list URL must use https://".into());
    }
    if parsed.port != 443 {
        return Err("Filter list URL must use standard HTTPS port 443".into());
    }
    let host_lower = parsed
        .host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host_lower.is_empty()
        || host_lower == "localhost"
        || host_lower == "ip6-localhost"
        || host_lower == "ip6-loopback"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || host_lower.ends_with(".home.arpa")
        || host_lower.ends_with(".lan")
        || !host_lower.contains('.')
    {
        return Err("Filter list host is not a public internet domain".into());
    }
    if let Ok(ip) = host_lower.parse::<std::net::IpAddr>() {
        if singularity_net_mullvad::killswitch::is_non_global_ip(ip)
            || !crate::winhttp_client::is_public_routable_ip(ip)
        {
            return Err("Filter list IP is non-public (SSRF blocked)".into());
        }
    }
    Ok(parsed)
}

#[cfg(not(target_os = "windows"))]
fn parse_curl_filter_list_response(raw: &[u8]) -> Option<(u16, Option<String>, &[u8])> {
    let mut slice = raw;
    loop {
        let sep = slice.windows(4).position(|w| w == b"\r\n\r\n")?;
        let header_block = std::str::from_utf8(&slice[..sep]).ok()?;
        let body = &slice[sep + 4..];
        let mut lines = header_block.split("\r\n");
        let status_line = lines.next()?;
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
        let location = lines.find_map(|line| {
            let (name, val) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("location") {
                Some(val.trim().to_string())
            } else {
                None
            }
        });
        return Some((code, location, body));
    }
}

#[cfg(not(target_os = "windows"))]
fn run_curl_filter_list_bounded(
    mut cmd: std::process::Command,
    max_total_bytes: usize,
) -> Result<Vec<u8>, String> {
    use std::io::Read;
    use std::process::Stdio;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn HTTPS downloader: {}", e))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Downloader stdout unavailable".to_string())?;

    let cap = max_total_bytes.saturating_add(1);
    let mut out = Vec::with_capacity(64 * 1024);
    let mut chunk = [0u8; 16 * 1024];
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
            Err(e) => {
                drop(stdout);
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Read error while downloading filter list: {}", e));
            }
        }
    }

    drop(stdout);
    if exceeded {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Filter list exceeds maximum allowed size (12 MiB)".into());
    }
    let status = child
        .wait()
        .map_err(|e| format!("Downloader wait failed: {}", e))?;
    if !status.success() {
        return Err("HTTPS download failed or timed out".into());
    }
    Ok(out)
}

fn fetch_filter_list_https_safe(
    initial_url: &str,
    kill_switch: &Arc<singularity_net_mullvad::killswitch::AtomicSocketKillSwitch>,
) -> Result<String, String> {
    let mut current_url = initial_url.trim().to_string();
    for hop in 0..=2 {
        let parsed = validate_filter_list_https_url(&current_url)?;
        let resolved_ips = kill_switch
            .authorize_outbound_host_and_dns(&parsed.host, parsed.port)
            .map_err(|e| format!("Blocked by network policy/DNS: {}", e))?;
        if resolved_ips.is_empty()
            || resolved_ips.iter().any(|ip| {
                singularity_net_mullvad::killswitch::is_non_global_ip(*ip)
                    || !crate::winhttp_client::is_public_routable_ip(*ip)
            })
        {
            return Err("Resolved IP is non-public (SSRF blocked)".into());
        }

        let (status_code, location, body_bytes): (u16, Option<String>, Vec<u8>) = {
            #[cfg(target_os = "windows")]
            {
                let resp = crate::winhttp_client::winhttp_get_no_redirect_pinned(
                    &current_url,
                    FILTER_LIST_MAX_BYTES,
                    FILTER_LIST_UA,
                    FILTER_LIST_TIMEOUT_MS,
                    resolved_ips.first().copied(),
                    Some(|ip| {
                        !singularity_net_mullvad::killswitch::is_non_global_ip(ip)
                            && crate::winhttp_client::is_public_routable_ip(ip)
                    }),
                )?;
                (resp.status_code, resp.location, resp.body)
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
                let timeout_secs = (FILTER_LIST_TIMEOUT_MS / 1000).max(1).to_string();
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
                    &FILTER_LIST_MAX_BYTES.to_string(),
                    "--connect-timeout",
                    "10",
                    "--max-time",
                    &timeout_secs,
                    "-A",
                    FILTER_LIST_UA,
                    "-H",
                    "Accept: text/plain, */*;q=0.1",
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
                cmd.arg("--").arg(&current_url);
                let raw = run_curl_filter_list_bounded(cmd, FILTER_LIST_MAX_BYTES + 16 * 1024)?;
                let (code, loc, body_slice) = parse_curl_filter_list_response(&raw)
                    .ok_or_else(|| "Invalid HTTP response from filter list host".to_string())?;
                (code, loc, body_slice.to_vec())
            }
        };

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            if hop == 2 {
                return Err("Too many redirects while fetching filter list".into());
            }
            let Some(next_loc) = location else {
                return Err("Redirect missing Location header".into());
            };
            let trimmed_loc = next_loc.trim();
            if trimmed_loc.len() >= 8
                && trimmed_loc.as_bytes()[..8].eq_ignore_ascii_case(b"https://")
            {
                current_url = trimmed_loc.to_string();
            } else if trimmed_loc.starts_with("//") {
                current_url = format!("https:{}", trimmed_loc);
            } else if trimmed_loc.starts_with('/') {
                current_url = format!("https://{}{}", parsed.host, trimmed_loc);
            } else {
                return Err("Unsafe non-HTTPS redirect rejected".into());
            }
            continue;
        }

        if status_code != 200 {
            return Err(format!("HTTP {} while downloading filter list", status_code));
        }
        if body_bytes.len() > FILTER_LIST_MAX_BYTES {
            return Err("Filter list exceeds 12 MiB limit".into());
        }
        if body_bytes.contains(&0) {
            return Err("Filter list contains binary NUL bytes".into());
        }
        let text = String::from_utf8(body_bytes)
            .map_err(|_| "Filter list is not valid UTF-8 text".to_string())?;
        return Ok(text);
    }
    Err("Failed to download filter list".into())
}

// ============================================================================
// FEAT-13: Cross-Platform CEF Permission Bitmask Mapping & Evaluation
// ============================================================================

/// Outcome of evaluating one or more requested web platform permissions against
/// `SitePermissionsStore` for a specific origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionEvalOutcome {
    AllowAll,
    DenyAny,
    Ask(Vec<PermissionKind>),
}

/// Normalizes a requesting origin (lowercase, stripped trailing `/`, rejects control chars).
pub fn normalize_permission_origin(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return String::new();
    }
    trimmed.to_ascii_lowercase()
}

/// Maps a `PermissionKind` to its canonical `snake_case` wire string.
pub fn permission_kind_to_str(kind: PermissionKind) -> &'static str {
    match kind {
        PermissionKind::Camera => "camera",
        PermissionKind::Microphone => "microphone",
        PermissionKind::Geolocation => "geolocation",
        PermissionKind::ClipboardRead => "clipboard_read",
        PermissionKind::ClipboardWrite => "clipboard_write",
        PermissionKind::Notifications => "notifications",
        PermissionKind::Popups => "popups",
        PermissionKind::Autoplay => "autoplay",
        PermissionKind::Sensors => "sensors",
        PermissionKind::WebUsb => "web_usb",
        PermissionKind::WebBluetooth => "web_bluetooth",
        PermissionKind::WebHid => "web_hid",
        PermissionKind::WebSerial => "web_serial",
        PermissionKind::WebMidi => "web_midi",
        PermissionKind::PersistentStorage => "persistent_storage",
        PermissionKind::WindowManagement => "window_management",
        PermissionKind::LocalNetworkAccess => "local_network_access",
        PermissionKind::ScreenShare => "screen_share",
        PermissionKind::LocalFonts => "local_fonts",
    }
}

/// Parses a `snake_case` wire string into a `PermissionKind`.
pub fn parse_permission_kind(raw: &str) -> Option<PermissionKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "camera" => Some(PermissionKind::Camera),
        "microphone" => Some(PermissionKind::Microphone),
        "geolocation" => Some(PermissionKind::Geolocation),
        "clipboard_read" | "clipboard" => Some(PermissionKind::ClipboardRead),
        "clipboard_write" => Some(PermissionKind::ClipboardWrite),
        "notifications" => Some(PermissionKind::Notifications),
        "popups" => Some(PermissionKind::Popups),
        "autoplay" => Some(PermissionKind::Autoplay),
        "sensors" => Some(PermissionKind::Sensors),
        "web_usb" => Some(PermissionKind::WebUsb),
        "web_bluetooth" => Some(PermissionKind::WebBluetooth),
        "web_hid" => Some(PermissionKind::WebHid),
        "web_serial" => Some(PermissionKind::WebSerial),
        "web_midi" => Some(PermissionKind::WebMidi),
        "persistent_storage" => Some(PermissionKind::PersistentStorage),
        "window_management" => Some(PermissionKind::WindowManagement),
        "local_network_access" => Some(PermissionKind::LocalNetworkAccess),
        "screen_share" => Some(PermissionKind::ScreenShare),
        "local_fonts" => Some(PermissionKind::LocalFonts),
        _ => None,
    }
}

#[inline]
fn push_unique_kind(out: &mut Vec<PermissionKind>, kind: PermissionKind) {
    if !out.contains(&kind) {
        out.push(kind);
    }
}

/// Maps a CEF `cef_media_access_permission_types_t` bitmask (CEF 150.2.1) into deduplicated
/// Singularity `PermissionKind`s:
/// - `CEF_MEDIA_PERMISSION_DEVICE_AUDIO_CAPTURE` (`1`) / `DESKTOP_AUDIO_CAPTURE` (`4`) -> `Microphone`
/// - `CEF_MEDIA_PERMISSION_DEVICE_VIDEO_CAPTURE` (`2`) / `DESKTOP_VIDEO_CAPTURE` (`8`) -> `Camera`
pub fn map_cef_media_permissions_mask(mask: u32) -> Vec<PermissionKind> {
    const DEVICE_AUDIO_CAPTURE: u32 = 1 << 0;
    const DEVICE_VIDEO_CAPTURE: u32 = 1 << 1;
    const DESKTOP_AUDIO_CAPTURE: u32 = 1 << 2;
    const DESKTOP_VIDEO_CAPTURE: u32 = 1 << 3;

    let mut out = Vec::with_capacity(2);
    if (mask & (DEVICE_VIDEO_CAPTURE | DESKTOP_VIDEO_CAPTURE)) != 0 {
        push_unique_kind(&mut out, PermissionKind::Camera);
    }
    if (mask & (DEVICE_AUDIO_CAPTURE | DESKTOP_AUDIO_CAPTURE)) != 0 {
        push_unique_kind(&mut out, PermissionKind::Microphone);
    }
    out
}

/// Maps a CEF `cef_permission_request_types_t` bitmask (CEF 150.2.1) into deduplicated
/// Singularity `PermissionKind`s.
pub fn map_cef_prompt_permissions_mask(mask: u32) -> Vec<PermissionKind> {
    const AR_SESSION: u32 = 1 << 0;
    const CAMERA_PAN_TILT_ZOOM: u32 = 1 << 1;
    const CAMERA_STREAM: u32 = 1 << 2;
    const CAPTURED_SURFACE_CONTROL: u32 = 1 << 3;
    const CLIPBOARD: u32 = 1 << 4;
    const TOP_LEVEL_STORAGE_ACCESS: u32 = 1 << 5;
    const DISK_QUOTA: u32 = 1 << 6;
    const LOCAL_FONTS: u32 = 1 << 7;
    const GEOLOCATION: u32 = 1 << 8;
    const HAND_TRACKING: u32 = 1 << 9;
    const IDLE_DETECTION: u32 = 1 << 11;
    const MIC_STREAM: u32 = 1 << 12;
    const MIDI_SYSEX: u32 = 1 << 13;
    const NOTIFICATIONS: u32 = 1 << 15;
    const STORAGE_ACCESS: u32 = 1 << 20;
    const VR_SESSION: u32 = 1 << 21;
    const WINDOW_MANAGEMENT: u32 = 1 << 23;
    const LOCAL_NETWORK_ACCESS_DEPRECATED: u32 = 1 << 25;
    const LOCAL_NETWORK: u32 = 1 << 26;
    const LOOPBACK_NETWORK: u32 = 1 << 27;
    const SENSORS: u32 = 1 << 28;

    let mut out = Vec::new();
    if (mask & (CAMERA_STREAM | CAMERA_PAN_TILT_ZOOM)) != 0 {
        push_unique_kind(&mut out, PermissionKind::Camera);
    }
    if (mask & MIC_STREAM) != 0 {
        push_unique_kind(&mut out, PermissionKind::Microphone);
    }
    if (mask & GEOLOCATION) != 0 {
        push_unique_kind(&mut out, PermissionKind::Geolocation);
    }
    if (mask & NOTIFICATIONS) != 0 {
        push_unique_kind(&mut out, PermissionKind::Notifications);
    }
    if (mask & CLIPBOARD) != 0 {
        push_unique_kind(&mut out, PermissionKind::ClipboardRead);
    }
    if (mask & CAPTURED_SURFACE_CONTROL) != 0 {
        push_unique_kind(&mut out, PermissionKind::ScreenShare);
    }
    if (mask & MIDI_SYSEX) != 0 {
        push_unique_kind(&mut out, PermissionKind::WebMidi);
    }
    if (mask & LOCAL_FONTS) != 0 {
        push_unique_kind(&mut out, PermissionKind::LocalFonts);
    }
    if (mask & (TOP_LEVEL_STORAGE_ACCESS | DISK_QUOTA | STORAGE_ACCESS)) != 0 {
        push_unique_kind(&mut out, PermissionKind::PersistentStorage);
    }
    if (mask & WINDOW_MANAGEMENT) != 0 {
        push_unique_kind(&mut out, PermissionKind::WindowManagement);
    }
    if (mask & (LOCAL_NETWORK_ACCESS_DEPRECATED | LOCAL_NETWORK | LOOPBACK_NETWORK)) != 0 {
        push_unique_kind(&mut out, PermissionKind::LocalNetworkAccess);
    }
    if (mask & (SENSORS | AR_SESSION | VR_SESSION | HAND_TRACKING | IDLE_DETECTION)) != 0 {
        push_unique_kind(&mut out, PermissionKind::Sensors);
    }
    out
}

/// Evaluates `kinds` for `origin` against `store` at `now_unix`:
/// - Any `Deny` -> `PermissionEvalOutcome::DenyAny` (fail-closed)
/// - Any `Ask` -> `PermissionEvalOutcome::Ask(ask_kinds)`
/// - Non-empty and all `Allow` -> `PermissionEvalOutcome::AllowAll`
/// - Empty `kinds` -> `PermissionEvalOutcome::DenyAny`
pub fn evaluate_site_permissions_at(
    store: &SitePermissionsStore,
    origin: &str,
    kinds: &[PermissionKind],
    now_unix: u64,
) -> PermissionEvalOutcome {
    if kinds.is_empty() {
        return PermissionEvalOutcome::DenyAny;
    }
    let mut ask_kinds = Vec::new();
    for &kind in kinds {
        match store.get_effective_decision(origin, kind, now_unix) {
            PermissionDecision::Deny => return PermissionEvalOutcome::DenyAny,
            PermissionDecision::Ask => push_unique_kind(&mut ask_kinds, kind),
            PermissionDecision::Allow => {}
        }
    }
    if ask_kinds.is_empty() {
        PermissionEvalOutcome::AllowAll
    } else {
        PermissionEvalOutcome::Ask(ask_kinds)
    }
}

/// Evaluates `kinds` for `origin` against `store` using the current wall-clock timestamp.
pub fn evaluate_site_permissions(
    store: &SitePermissionsStore,
    origin: &str,
    kinds: &[PermissionKind],
) -> PermissionEvalOutcome {
    evaluate_site_permissions_at(store, origin, kinds, unix_now())
}

/// Applies an interactive user permission decision to `SingularityBrowserShell`.
///
/// Returns `(accepted, persisted_to_disk)`:
/// - `"allow"` / `"session_only"` -> `accepted = true`
/// - `"deny"` / `"dismiss"` / other -> `accepted = false`
/// - Only writes to `shell.permissions` + `permissions.json` when
///   `remember && !shell.private_browsing_active && decision in ("allow", "deny")`.
///   Zero disk writes occur for `"session_only"`, `remember == false`, or private browsing mode.
pub fn apply_permission_prompt_decision(
    shell: &mut SingularityBrowserShell,
    origin: &str,
    kinds: &[String],
    decision: &str,
    remember: bool,
) -> (bool, bool) {
    let dec_norm = decision.trim().to_ascii_lowercase();
    let (accepted, perm_decision, is_session_only) = match dec_norm.as_str() {
        "allow" => (true, Some(PermissionDecision::Allow), false),
        "session_only" | "allow_once" | "once" => (true, Some(PermissionDecision::Allow), true),
        "deny" | "block" => (false, Some(PermissionDecision::Deny), false),
        _ => (false, None, true),
    };

    let clean_origin = normalize_permission_origin(origin);
    if clean_origin.is_empty() || kinds.is_empty() {
        return (accepted, false);
    }

    let parsed_kinds: Vec<PermissionKind> = kinds
        .iter()
        .filter_map(|k| parse_permission_kind(k))
        .collect();
    if parsed_kinds.is_empty() {
        return (accepted, false);
    }

    if remember && !is_session_only && !shell.private_browsing_active {
        if let Some(dec) = perm_decision {
            let now = unix_now();
            for kind in parsed_kinds {
                shell.permissions.set_permission(
                    &clean_origin,
                    kind,
                    dec,
                    PermissionScope::Permanent,
                    now,
                );
            }
            let persisted = shell.save_permissions().is_ok();
            return (accepted, persisted);
        }
    }

    (accepted, false)
}

#[cfg(test)]
mod feat06_shields_routes_tests {
    use super::*;

    fn test_shell(tag: &str) -> (PathBuf, Arc<Mutex<SingularityBrowserShell>>) {
        let dir = std::env::temp_dir().join(format!(
            "singularity-feat06-routes-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let sh = SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell");
        (dir, Arc::new(Mutex::new(sh)))
    }

    fn make_req(method: &str, path: &str, body: &str) -> ParsedHttpRequest {
        ParsedHttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body: Zeroizing::new(body.as_bytes().to_vec()),
        }
    }

    #[test]
    fn test_feat06_filter_lists_and_custom_rules_routes() {
        let (dir, shell) = test_shell("lists-custom");
        let params = HashMap::new();

        // 1. GET /api/shields/filter_lists returns built-in EasyList & EasyPrivacy subscriptions
        let req_get = make_req("GET", "/api/shields/filter_lists", "");
        let resp = handle("/api/shields/filter_lists", &req_get, &params, &shell, None)
            .expect("filter_lists handled");
        assert_eq!(resp.status, "200 OK");
        let j: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let lists = j["lists"].as_array().unwrap();
        assert!(lists.iter().any(|l| l["id"] == "easylist"));
        assert!(lists.iter().any(|l| l["id"] == "easyprivacy"));

        // 2. POST /api/shields/filter_lists/toggle disables easyprivacy & persists subscriptions_state.json
        let req_tog = make_req(
            "POST",
            "/api/shields/filter_lists/toggle",
            r#"{"id":"easyprivacy","enabled":false}"#,
        );
        let resp_tog = handle(
            "/api/shields/filter_lists/toggle",
            &req_tog,
            &params,
            &shell,
            None,
        )
        .expect("toggle handled");
        assert_eq!(resp_tog.status, "200 OK");
        let j_tog: serde_json::Value = serde_json::from_slice(&resp_tog.body).unwrap();
        assert_eq!(j_tog["ok"], true);
        assert_eq!(j_tog["enabled"], false);
        assert!(dir.join("filter_lists").join("subscriptions_state.json").is_file());

        // 3. POST /api/shields/custom_rules persists rules to custom_adblock_rules.txt and ingests them
        let req_custom_post = make_req(
            "POST",
            "/api/shields/custom_rules",
            r#"{"rules":"||evil-custom-tracker.test^\nnews.test##.sticky-nag\n"}"#,
        );
        let resp_cp = handle(
            "/api/shields/custom_rules",
            &req_custom_post,
            &params,
            &shell,
            None,
        )
        .expect("custom_rules POST handled");
        assert_eq!(resp_cp.status, "200 OK");
        let j_cp: serde_json::Value = serde_json::from_slice(&resp_cp.body).unwrap();
        assert_eq!(j_cp["ok"], true);
        assert_eq!(j_cp["count"], 2);
        assert!(j_cp["added"].as_u64().unwrap() >= 2);
        assert!(dir.join("custom_adblock_rules.txt").is_file());

        // Verify ingested network + cosmetic rules are immediately active in adblocker
        {
            let sh = shell.lock().unwrap();
            let dec = sh.core.adblocker.evaluate_request(
                "https://evil-custom-tracker.test/beacon.js",
                "evil-custom-tracker.test",
                "news.test",
                singularity_core::NetworkResourceType::Script,
            );
            assert!(
                !matches!(
                    dec,
                    singularity_core::FilterDecision::Allow
                        | singularity_core::FilterDecision::AllowByExceptionRule(_)
                ),
                "custom network rule must block immediately"
            );
            let cos = sh.core.adblocker.cosmetic_resources_for_host("news.test");
            assert!(cos.css_selectors.iter().any(|s| s == ".sticky-nag"));
        }

        // 4. GET /api/shields/custom_rules returns persisted rules
        let req_custom_get = make_req("GET", "/api/shields/custom_rules", "");
        let resp_cg = handle(
            "/api/shields/custom_rules",
            &req_custom_get,
            &params,
            &shell,
            None,
        )
        .expect("custom_rules GET handled");
        assert_eq!(resp_cg.status, "200 OK");
        let j_cg: serde_json::Value = serde_json::from_slice(&resp_cg.body).unwrap();
        assert_eq!(j_cg["count"], 2);
        assert!(j_cg["rules_text"]
            .as_str()
            .unwrap()
            .contains("||evil-custom-tracker.test^"));

        // 5. Relaunching shell at same dir restores persisted subscription toggle + custom rules
        let relaunched =
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("relaunch shell");
        let ep = relaunched
            .core
            .adblocker
            .subscriptions()
            .iter()
            .find(|s| s.id == "easyprivacy")
            .unwrap();
        assert!(!ep.enabled, "persisted toggle state must survive restart");
        let cos2 = relaunched
            .core
            .adblocker
            .cosmetic_resources_for_host("news.test");
        assert!(
            cos2.css_selectors.iter().any(|s| s == ".sticky-nag"),
            "persisted custom rules must reload on startup"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_feat06_filter_list_update_ssrf_guards() {
        assert!(validate_filter_list_https_url("https://easylist.to/easylist/easylist.txt").is_ok());
        assert!(validate_filter_list_https_url("http://easylist.to/easylist/easylist.txt").is_err());
        assert!(validate_filter_list_https_url("https://127.0.0.1/list.txt").is_err());
        assert!(validate_filter_list_https_url("https://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_filter_list_https_url("https://localhost/list.txt").is_err());
        assert!(validate_filter_list_https_url("https://[::1]/list.txt").is_err());
        assert!(validate_filter_list_https_url("https://easylist.to:8443/list.txt").is_err());

        // Updating a custom subscription pointing to loopback must fail safely via SSRF guard
        let (dir, shell) = test_shell("ssrf-update");
        {
            let mut sh = shell.lock().unwrap();
            sh.core.adblocker.add_custom_subscription(
                "ssrf-test",
                "SSRF Test",
                "https://127.0.0.1/secret.txt",
            );
        }
        let req_upd = make_req(
            "POST",
            "/api/shields/filter_lists/update",
            r#"{"id":"ssrf-test"}"#,
        );
        let resp = handle(
            "/api/shields/filter_lists/update",
            &req_upd,
            &HashMap::new(),
            &shell,
            None,
        )
        .expect("update handled");
        assert_eq!(resp.status, "200 OK");
        let j: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(j["updated"].as_array().unwrap().len(), 0);
        assert_eq!(j["errors"].as_array().unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod feat07_privacy_routes_tests {
    use super::*;
    use crate::roaming_store::{EncryptedAuthTokenRecord, HistoryItem};
    use std::sync::Mutex as StdMutex;

    static COOKIE_HOOK_TEST_LOCK: OnceLock<StdMutex<()>> = OnceLock::new();

    struct HookGuard<'a> {
        _lock: std::sync::MutexGuard<'a, ()>,
    }

    impl Drop for HookGuard<'_> {
        fn drop(&mut self) {
            clear_cef_cookie_control_hook();
        }
    }

    fn lock_cookie_hook() -> HookGuard<'static> {
        let m = COOKIE_HOOK_TEST_LOCK.get_or_init(|| StdMutex::new(()));
        let guard = m.lock().unwrap_or_else(|e| e.into_inner());
        clear_cef_cookie_control_hook();
        HookGuard { _lock: guard }
    }

    struct MockCefCookieHook {
        cookies: StdMutex<Vec<CookieMetadataItem>>,
        deleted_domains: StdMutex<Vec<String>>,
        deleted_ones: StdMutex<Vec<(String, String, String)>>,
        cleared_calls: StdMutex<Vec<(bool, bool)>>,
    }

    impl MockCefCookieHook {
        fn new(items: Vec<CookieMetadataItem>) -> Self {
            Self {
                cookies: StdMutex::new(items),
                deleted_domains: StdMutex::new(Vec::new()),
                deleted_ones: StdMutex::new(Vec::new()),
                cleared_calls: StdMutex::new(Vec::new()),
            }
        }
    }

    impl CefCookieControlHook for MockCefCookieHook {
        fn list_cookies(&self) -> Vec<CookieDomainSummary> {
            let items = self.cookies.lock().unwrap().clone();
            let mut grouped: std::collections::BTreeMap<String, Vec<CookieMetadataItem>> =
                std::collections::BTreeMap::new();
            for item in items {
                let dom = item
                    .domain
                    .trim()
                    .trim_start_matches('.')
                    .to_ascii_lowercase();
                grouped.entry(dom).or_default().push(item);
            }
            grouped
                .into_iter()
                .map(|(domain, cookies)| CookieDomainSummary {
                    count: cookies.len(),
                    domain,
                    cookies,
                })
                .collect()
        }

        fn delete_domain(&self, domain: &str) -> u32 {
            let norm = domain.trim().trim_start_matches('.').to_ascii_lowercase();
            self.deleted_domains.lock().unwrap().push(norm.clone());
            let mut guard = self.cookies.lock().unwrap();
            let before = guard.len();
            guard.retain(|c| {
                let cd = c.domain.trim().trim_start_matches('.').to_ascii_lowercase();
                !(cd == norm || cd.ends_with(&format!(".{}", norm)))
            });
            (before - guard.len()) as u32
        }

        fn delete_one(&self, domain: &str, name: &str, path: &str) -> bool {
            let norm = domain.trim().trim_start_matches('.').to_ascii_lowercase();
            self.deleted_ones
                .lock()
                .unwrap()
                .push((norm.clone(), name.to_string(), path.to_string()));
            let mut guard = self.cookies.lock().unwrap();
            let before = guard.len();
            guard.retain(|c| {
                let cd = c.domain.trim().trim_start_matches('.').to_ascii_lowercase();
                !(cd == norm && c.name == name && c.path == path)
            });
            guard.len() < before
        }

        fn clear_all_cookies_and_cache(&self, clear_cookies: bool, clear_cache: bool) {
            self.cleared_calls
                .lock()
                .unwrap()
                .push((clear_cookies, clear_cache));
            if clear_cookies {
                self.cookies.lock().unwrap().clear();
            }
        }
    }

    fn test_shell(tag: &str) -> (PathBuf, Arc<Mutex<SingularityBrowserShell>>) {
        let dir = std::env::temp_dir().join(format!(
            "singularity-feat07-routes-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let sh = SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell");
        (dir, Arc::new(Mutex::new(sh)))
    }

    fn make_req(method: &str, path: &str, body: &str) -> ParsedHttpRequest {
        ParsedHttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body: Zeroizing::new(body.as_bytes().to_vec()),
        }
    }

    fn assert_json_has_no_value_key(v: &serde_json::Value) {
        match v {
            serde_json::Value::Object(map) => {
                for (k, val) in map {
                    assert!(
                        k != "value" && k != "secret_value",
                        "SECURITY VIOLATION: cookie API must NEVER expose '{}' field",
                        k
                    );
                    assert_json_has_no_value_key(val);
                }
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    assert_json_has_no_value_key(item);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn test_feat07_cookies_list_never_exposes_value_and_supports_delete_domain_and_one() {
        let _guard = lock_cookie_hook();
        let (dir, shell) = test_shell("cookies-crud");

        let mock = Arc::new(MockCefCookieHook::new(vec![
            CookieMetadataItem {
                name: "session_id".into(),
                domain: ".github.com".into(),
                path: "/".into(),
                secure: true,
                http_only: true,
                same_site: "lax".into(),
                expires_unix: Some(1_900_000_000),
            },
            CookieMetadataItem {
                name: "theme_pref".into(),
                domain: "github.com".into(),
                path: "/settings".into(),
                secure: true,
                http_only: false,
                same_site: "strict".into(),
                expires_unix: None,
            },
            CookieMetadataItem {
                name: "tracker_id".into(),
                domain: ".tracker.example".into(),
                path: "/".into(),
                secure: false,
                http_only: false,
                same_site: "none".into(),
                expires_unix: None,
            },
        ]));
        register_cef_cookie_control_hook(mock.clone());

        // Also seed an encrypted roaming token with a secret_value to prove secret_value NEVER leaks.
        let secret_sentinel = "SUPER_SECRET_AUTH_TOKEN_DO_NOT_LEAK_998877";
        {
            let mut sh = shell.lock().unwrap();
            sh.roaming.tokens.sessions.push(EncryptedAuthTokenRecord {
                id: "tok-roaming-1".into(),
                provider: "GitHub".into(),
                domain: ".github.com".into(),
                path: "/".into(),
                token_name: "roaming_auth".into(),
                secret_value: secret_sentinel.into(),
                http_only: true,
                secure: true,
                same_site: Some("lax".into()),
                host_only: false,
                expires_unix: Some(1_950_000_000),
                updated_unix: unix_now(),
                kind: "cookie_session".into(),
            });
        }

        // 1. GET /api/privacy/cookies groups CEF + roaming metadata and NEVER exposes any value/secret_value
        let req_get = make_req("GET", "/api/privacy/cookies", "");
        let resp = handle("/api/privacy/cookies", &req_get, &HashMap::new(), &shell, None)
            .expect("cookies list handled");
        assert_eq!(resp.status, "200 OK");
        let raw_str = std::str::from_utf8(&resp.body).unwrap();
        assert!(
            !raw_str.contains(secret_sentinel),
            "cookie secret_value must NEVER appear in /api/privacy/cookies response"
        );
        let j: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_json_has_no_value_key(&j);
        assert_eq!(j["ok"], true);
        assert_eq!(j["total_domains"], 2);
        assert_eq!(j["total_cookies"], 4);

        // 2. POST /api/privacy/cookies/delete_one deletes only the targeted cookie
        let req_one = make_req(
            "POST",
            "/api/privacy/cookies/delete_one",
            r#"{"domain":"github.com","name":"theme_pref","path":"/settings"}"#,
        );
        let resp_one = handle(
            "/api/privacy/cookies/delete_one",
            &req_one,
            &HashMap::new(),
            &shell,
            None,
        )
        .expect("delete_one handled");
        assert_eq!(resp_one.status, "200 OK");
        let j_one: serde_json::Value = serde_json::from_slice(&resp_one.body).unwrap();
        assert_eq!(j_one["ok"], true);
        assert_eq!(j_one["deleted"], true);

        // Verify remaining github.com cookies = 2 (session_id + roaming_auth)
        let resp_after_one = handle("/api/privacy/cookies", &req_get, &HashMap::new(), &shell, None)
            .expect("cookies list after delete_one");
        let j_after_one: serde_json::Value = serde_json::from_slice(&resp_after_one.body).unwrap();
        assert_eq!(j_after_one["total_cookies"], 3);

        // 3. POST /api/privacy/cookies/delete_domain deletes CEF + roaming cookies for github.com
        let req_dom = make_req(
            "POST",
            "/api/privacy/cookies/delete_domain",
            r#"{"domain":"github.com"}"#,
        );
        let resp_dom = handle(
            "/api/privacy/cookies/delete_domain",
            &req_dom,
            &HashMap::new(),
            &shell,
            None,
        )
        .expect("delete_domain handled");
        assert_eq!(resp_dom.status, "200 OK");
        let j_dom: serde_json::Value = serde_json::from_slice(&resp_dom.body).unwrap();
        assert_eq!(j_dom["ok"], true);
        assert_eq!(j_dom["cef_deleted"], 1);
        assert_eq!(j_dom["roaming_deleted"], 1);
        assert_eq!(j_dom["deleted"], 2);

        // Only tracker.example remains
        let resp_after_dom = handle("/api/privacy/cookies", &req_get, &HashMap::new(), &shell, None)
            .expect("cookies list after delete_domain");
        let j_after_dom: serde_json::Value = serde_json::from_slice(&resp_after_dom.body).unwrap();
        assert_eq!(j_after_dom["total_domains"], 1);
        assert_eq!(j_after_dom["total_cookies"], 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_feat07_clear_browsing_data_ranges_and_categories() {
        let _guard = lock_cookie_hook();
        let (dir, shell) = test_shell("clear-browsing-data");

        let mock = Arc::new(MockCefCookieHook::new(vec![CookieMetadataItem {
            name: "sid".into(),
            domain: ".example.org".into(),
            path: "/".into(),
            secure: true,
            http_only: true,
            same_site: "lax".into(),
            expires_unix: None,
        }]));
        register_cef_cookie_control_hook(mock.clone());

        let now = unix_now();
        let recent_ts = now.saturating_sub(600); // 10 minutes ago (inside 1h)
        let old_ts = now.saturating_sub(3 * 86_400); // 3 days ago (outside 1h / 24h, inside 7d)

        {
            let mut sh = shell.lock().unwrap();
            // Seed recent + old history
            sh.history_store.record_visit(
                "https://recent.example.test/page",
                "Recent",
                VisitTransitionType::Typed,
                None,
                None,
                None,
                recent_ts,
            );
            sh.history_store.record_visit(
                "https://old.example.test/page",
                "Old",
                VisitTransitionType::Link,
                None,
                None,
                None,
                old_ts,
            );
            sh.roaming.profile.history.push(HistoryItem {
                title: "Recent".into(),
                url: "https://recent.example.test/page".into(),
                visited_unix: recent_ts,
            });
            sh.roaming.profile.history.push(HistoryItem {
                title: "Old".into(),
                url: "https://old.example.test/page".into(),
                visited_unix: old_ts,
            });

            // Seed recent + old completed downloads
            let d1 = sh.core.download_manager.enqueue_download(
                "https://cdn.example.test/recent.txt",
                "recent.txt",
                None,
                Some("text/plain"),
                Some(16),
                false,
                None,
                recent_ts,
            );
            let d2 = sh.core.download_manager.enqueue_download(
                "https://cdn.example.test/old.txt",
                "old.txt",
                None,
                Some("text/plain"),
                Some(16),
                false,
                None,
                old_ts,
            );
            let mut r1 = sh.core.download_manager.get(d1).cloned().unwrap();
            r1.state = DownloadState::Completed;
            r1.updated_at_unix = recent_ts;
            let mut r2 = sh.core.download_manager.get(d2).cloned().unwrap();
            r2.state = DownloadState::Completed;
            r2.updated_at_unix = old_ts;
            sh.core.download_manager.remove_record(d1);
            sh.core.download_manager.remove_record(d2);
            sh.core.download_manager.import_records(vec![r1, r2]);

            // Seed recent + old site permissions
            sh.permissions.set_permission(
                "https://recent.example.test",
                PermissionKind::Camera,
                PermissionDecision::Allow,
                PermissionScope::Permanent,
                recent_ts,
            );
            sh.permissions.set_permission(
                "https://old.example.test",
                PermissionKind::Notifications,
                PermissionDecision::Deny,
                PermissionScope::Permanent,
                old_ts,
            );

            // Seed auth token
            sh.roaming.tokens.sessions.push(EncryptedAuthTokenRecord {
                id: "tok-clear-1".into(),
                provider: "Example".into(),
                domain: ".example.org".into(),
                path: "/".into(),
                token_name: "auth".into(),
                secret_value: "secret".into(),
                http_only: true,
                secure: true,
                same_site: Some("lax".into()),
                host_only: false,
                expires_unix: None,
                updated_unix: old_ts,
                kind: "cookie_session".into(),
            });
        }

        // Invalid range must return 400
        let req_bad = make_req(
            "POST",
            "/api/privacy/clear_browsing_data",
            r#"{"range":"99y","history":true}"#,
        );
        let resp_bad = handle(
            "/api/privacy/clear_browsing_data",
            &req_bad,
            &HashMap::new(),
            &shell,
            None,
        )
        .expect("bad range handled");
        assert_eq!(resp_bad.status, "400 Bad Request");

        // 1. Clear "1h" for history + downloads + site_permissions ONLY (keeps old entries & tokens)
        let req_1h = make_req(
            "POST",
            "/api/privacy/clear_browsing_data",
            r#"{"range":"1h","history":true,"downloads":true,"cookies":false,"cache":false,"site_permissions":true,"auth_tokens":false}"#,
        );
        let resp_1h = handle(
            "/api/privacy/clear_browsing_data",
            &req_1h,
            &HashMap::new(),
            &shell,
            None,
        )
        .expect("clear 1h handled");
        assert_eq!(resp_1h.status, "200 OK");
        let j_1h: serde_json::Value = serde_json::from_slice(&resp_1h.body).unwrap();
        assert_eq!(j_1h["ok"], true);
        assert_eq!(j_1h["range"], "1h");
        assert_eq!(j_1h["cleared"]["history"], 1);
        assert_eq!(j_1h["cleared"]["downloads"], 1);
        assert_eq!(j_1h["cleared"]["site_permissions"], 1);
        assert_eq!(j_1h["cleared"]["auth_tokens"], 0);
        assert!(mock.cleared_calls.lock().unwrap().is_empty());

        {
            let sh = shell.lock().unwrap();
            assert_eq!(sh.history_store.visit_count(), 1, "old history entry must survive 1h clear");
            assert_eq!(sh.core.download_manager.records().len(), 1, "old download must survive 1h clear");
            assert_eq!(sh.permissions.grants.len(), 1, "old permission must survive 1h clear");
            assert_eq!(sh.roaming.tokens.sessions.len(), 1, "token must survive when auth_tokens=false");
        }

        // 2. Clear "all" across every category including cookies, cache, auth_tokens
        let req_all = make_req(
            "POST",
            "/api/privacy/clear_browsing_data",
            r#"{"range":"all","history":true,"downloads":true,"cookies":true,"cache":true,"site_permissions":true,"auth_tokens":true}"#,
        );
        let resp_all = handle(
            "/api/privacy/clear_browsing_data",
            &req_all,
            &HashMap::new(),
            &shell,
            None,
        )
        .expect("clear all handled");
        assert_eq!(resp_all.status, "200 OK");
        let j_all: serde_json::Value = serde_json::from_slice(&resp_all.body).unwrap();
        assert_eq!(j_all["ok"], true);
        assert_eq!(j_all["range"], "all");
        assert_eq!(j_all["cleared"]["history"], 1);
        assert_eq!(j_all["cleared"]["downloads"], 1);
        assert_eq!(j_all["cleared"]["site_permissions"], 1);
        assert_eq!(j_all["cleared"]["auth_tokens"], 1);
        assert_eq!(j_all["cleared"]["cookies"], true);
        assert_eq!(j_all["cleared"]["cache"], true);
        assert_eq!(*mock.cleared_calls.lock().unwrap(), vec![(true, true)]);
        assert!(mock.cookies.lock().unwrap().is_empty());

        {
            let sh = shell.lock().unwrap();
            assert_eq!(sh.history_store.visit_count(), 0);
            assert!(sh.roaming.profile.history.is_empty());
            assert!(sh.core.download_manager.records().is_empty());
            assert!(sh.permissions.grants.is_empty());
            assert!(sh.roaming.tokens.sessions.is_empty());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_feat07_shred_site_invokes_cookie_hook_delete_domain() {
        let _guard = lock_cookie_hook();
        let (dir, shell) = test_shell("shred-site-cookies");

        let mock = Arc::new(MockCefCookieHook::new(vec![
            CookieMetadataItem {
                name: "ad_id".into(),
                domain: ".evil-shred.test".into(),
                path: "/".into(),
                secure: true,
                http_only: false,
                same_site: "none".into(),
                expires_unix: None,
            },
            CookieMetadataItem {
                name: "keep_me".into(),
                domain: ".good.test".into(),
                path: "/".into(),
                secure: true,
                http_only: true,
                same_site: "lax".into(),
                expires_unix: None,
            },
        ]));
        register_cef_cookie_control_hook(mock.clone());

        let req_shred = make_req(
            "POST",
            "/api/privacy/shred_site",
            r#"{"domain":"https://evil-shred.test/tracking"}"#,
        );
        let resp = handle(
            "/api/privacy/shred_site",
            &req_shred,
            &HashMap::new(),
            &shell,
            None,
        )
        .expect("shred_site handled");
        assert_eq!(resp.status, "200 OK");
        let j: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(j["ok"], true);
        assert_eq!(j["domain"], "evil-shred.test");
        assert_eq!(j["cookies_removed"], 1);
        assert_eq!(*mock.deleted_domains.lock().unwrap(), vec!["evil-shred.test"]);
        assert_eq!(mock.cookies.lock().unwrap().len(), 1);
        assert_eq!(mock.cookies.lock().unwrap()[0].name, "keep_me");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod feat13_permissions_tests {
    use super::*;

    fn test_shell(tag: &str) -> (PathBuf, Arc<Mutex<SingularityBrowserShell>>) {
        let mut rnd = [0u8; 6];
        OsRng.fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "singularity-feat13-perms-{}-{}-{}",
            tag,
            std::process::id(),
            hex::encode(rnd)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let sh = SingularityBrowserShell::launch_at_dir(dir.clone()).expect("launch shell");
        (dir, Arc::new(Mutex::new(sh)))
    }

    fn make_req(method: &str, path: &str, body: &str) -> ParsedHttpRequest {
        ParsedHttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body: Zeroizing::new(body.as_bytes().to_vec()),
        }
    }

    #[test]
    fn test_feat13_map_cef_media_and_prompt_permissions_masks() {
        // Media access bitmask (cef_media_access_permission_types_t)
        assert!(map_cef_media_permissions_mask(0).is_empty());
        assert_eq!(
            map_cef_media_permissions_mask(1),
            vec![PermissionKind::Microphone]
        );
        assert_eq!(
            map_cef_media_permissions_mask(2),
            vec![PermissionKind::Camera]
        );
        assert_eq!(
            map_cef_media_permissions_mask(4),
            vec![PermissionKind::Microphone]
        );
        assert_eq!(
            map_cef_media_permissions_mask(8),
            vec![PermissionKind::Camera]
        );
        // Combined device + desktop audio & video deduplicates cleanly
        assert_eq!(
            map_cef_media_permissions_mask(1 | 2 | 4 | 8),
            vec![PermissionKind::Camera, PermissionKind::Microphone]
        );

        // Prompt bitmask (cef_permission_request_types_t)
        assert!(map_cef_prompt_permissions_mask(0).is_empty());
        assert_eq!(
            map_cef_prompt_permissions_mask(256 | 32768 | 16 | 4 | 4096 | 8192),
            vec![
                PermissionKind::Camera,
                PermissionKind::Microphone,
                PermissionKind::Geolocation,
                PermissionKind::Notifications,
                PermissionKind::ClipboardRead,
                PermissionKind::WebMidi,
            ]
        );
        assert_eq!(
            map_cef_prompt_permissions_mask(128 | 64 | 8388608 | 67108864 | 268435456 | 8),
            vec![
                PermissionKind::ScreenShare,
                PermissionKind::LocalFonts,
                PermissionKind::PersistentStorage,
                PermissionKind::WindowManagement,
                PermissionKind::LocalNetworkAccess,
                PermissionKind::Sensors,
            ]
        );
    }

    #[test]
    fn test_feat13_evaluate_site_permissions_allow_deny_ask() {
        let mut store = SitePermissionsStore::new_hardened();
        let origin = "https://meet.example.com";

        // Empty kinds -> fail-closed DenyAny
        assert_eq!(
            evaluate_site_permissions_at(&store, origin, &[], 1000),
            PermissionEvalOutcome::DenyAny
        );

        // Hardened defaults: Camera + Microphone -> Ask both
        assert_eq!(
            evaluate_site_permissions_at(
                &store,
                origin,
                &[PermissionKind::Camera, PermissionKind::Microphone],
                1000
            ),
            PermissionEvalOutcome::Ask(vec![PermissionKind::Camera, PermissionKind::Microphone])
        );

        // Hardened default for ClipboardRead is Deny -> DenyAny even if paired with Ask
        assert_eq!(
            evaluate_site_permissions_at(
                &store,
                origin,
                &[PermissionKind::Camera, PermissionKind::ClipboardRead],
                1000
            ),
            PermissionEvalOutcome::DenyAny
        );

        // Allow Camera only -> still Ask Microphone
        store.set_permission(
            origin,
            PermissionKind::Camera,
            PermissionDecision::Allow,
            PermissionScope::Permanent,
            1000,
        );
        assert_eq!(
            evaluate_site_permissions_at(
                &store,
                origin,
                &[PermissionKind::Camera, PermissionKind::Microphone],
                1000
            ),
            PermissionEvalOutcome::Ask(vec![PermissionKind::Microphone])
        );

        // Allow Microphone as well -> AllowAll
        store.set_permission(
            origin,
            PermissionKind::Microphone,
            PermissionDecision::Allow,
            PermissionScope::UntilUnix(2000),
            1000,
        );
        assert_eq!(
            evaluate_site_permissions_at(
                &store,
                origin,
                &[PermissionKind::Camera, PermissionKind::Microphone],
                1500
            ),
            PermissionEvalOutcome::AllowAll
        );

        // Once Microphone grant expires -> falls back to Ask([Microphone])
        assert_eq!(
            evaluate_site_permissions_at(
                &store,
                origin,
                &[PermissionKind::Camera, PermissionKind::Microphone],
                2000
            ),
            PermissionEvalOutcome::Ask(vec![PermissionKind::Microphone])
        );

        // Explicit Deny on Microphone overrides Camera Allow -> DenyAny
        store.set_permission(
            origin,
            PermissionKind::Microphone,
            PermissionDecision::Deny,
            PermissionScope::Permanent,
            2100,
        );
        assert_eq!(
            evaluate_site_permissions_at(
                &store,
                origin,
                &[PermissionKind::Camera, PermissionKind::Microphone],
                2200
            ),
            PermissionEvalOutcome::DenyAny
        );
    }

    #[test]
    fn test_feat13_private_browsing_and_session_only_zero_disk_persistence() {
        let (dir, shell_arc) = test_shell("private-nopersist");
        let perms_file = dir.join("permissions.json");
        let _ = std::fs::remove_file(&perms_file);

        {
            let mut sh = shell_arc.lock().unwrap();
            // 1. Private browsing active: even with remember = true, zero disk writes & no permanent grant!
            sh.private_browsing_active = true;
            let (accepted, persisted) = apply_permission_prompt_decision(
                &mut sh,
                "https://secret.example.com/",
                &["camera".into(), "microphone".into()],
                "allow",
                true,
            );
            assert!(accepted, "allow in private mode must accept the request");
            assert!(
                !persisted,
                "private mode must NEVER persist permission decisions to disk"
            );
            assert!(
                !perms_file.exists(),
                "permissions.json must not be created in private mode"
            );
            assert!(
                sh.permissions.grants.is_empty(),
                "private mode must not leave permanent grants in store"
            );

            // 2. Normal mode with remember = false ("Autoriser cette fois"): zero disk writes!
            sh.private_browsing_active = false;
            let (accepted_once, persisted_once) = apply_permission_prompt_decision(
                &mut sh,
                "https://once.example.com",
                &["notifications".into()],
                "allow",
                false,
            );
            assert!(accepted_once);
            assert!(!persisted_once);
            assert!(!perms_file.exists());

            // 3. Normal mode with decision = "session_only": accepted, zero disk writes!
            let (accepted_sess, persisted_sess) = apply_permission_prompt_decision(
                &mut sh,
                "https://sess.example.com",
                &["geolocation".into()],
                "session_only",
                true,
            );
            assert!(accepted_sess);
            assert!(!persisted_sess);
            assert!(!perms_file.exists());

            // 4. Normal mode with remember = true and allow -> persists to disk!
            let (accepted_perm, persisted_perm) = apply_permission_prompt_decision(
                &mut sh,
                "https://meet.example.com/",
                &["camera".into()],
                "allow",
                true,
            );
            assert!(accepted_perm);
            assert!(persisted_perm);
            assert!(perms_file.exists());

            // 5. Normal mode with remember = true and deny -> rejects & persists Deny!
            let (accepted_deny, persisted_deny) = apply_permission_prompt_decision(
                &mut sh,
                "https://spam.example.com",
                &["notifications".into()],
                "deny",
                true,
            );
            assert!(!accepted_deny);
            assert!(persisted_deny);
        }

        // Reload from disk and verify only permanent non-private decisions survived
        let reloaded = SitePermissionsStore::load_from_path(&perms_file).expect("reload permissions");
        assert_eq!(
            evaluate_site_permissions(&reloaded, "https://meet.example.com", &[PermissionKind::Camera]),
            PermissionEvalOutcome::AllowAll
        );
        assert_eq!(
            evaluate_site_permissions(&reloaded, "https://spam.example.com", &[PermissionKind::Notifications]),
            PermissionEvalOutcome::DenyAny
        );
        assert!(reloaded.list_for_origin("https://secret.example.com").is_empty());
        assert!(reloaded.list_for_origin("https://once.example.com").is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_feat13_permissions_all_and_reset_all_endpoints() {
        let (dir, shell) = test_shell("all-and-reset");

        // Configure two sites via /api/permissions/set
        for body in [
            r#"{"origin":"https://meet.example.com","kind":"camera","decision":"allow"}"#,
            r#"{"origin":"https://meet.example.com","kind":"microphone","decision":"allow"}"#,
            r#"{"origin":"https://news.example.org","kind":"notifications","decision":"deny"}"#,
        ] {
            let req = make_req("POST", "/api/permissions/set", body);
            let resp = handle("/api/permissions/set", &req, &HashMap::new(), &shell, None)
                .expect("set handled");
            assert_eq!(resp.status, "200 OK");
        }

        // GET /api/permissions/all returns both sites + default_policies
        let req_all = make_req("GET", "/api/permissions/all", "");
        let resp_all = handle("/api/permissions/all", &req_all, &HashMap::new(), &shell, None)
            .expect("all handled");
        assert_eq!(resp_all.status, "200 OK");
        let j_all: serde_json::Value = serde_json::from_slice(&resp_all.body).unwrap();
        assert_eq!(j_all["ok"], true);
        assert_eq!(j_all["total_sites"], 2);
        let sites = j_all["sites"].as_array().expect("sites array");
        assert_eq!(sites.len(), 2);
        assert!(j_all["default_policies"].as_object().unwrap().contains_key("camera"));
        assert_eq!(j_all["default_policies"]["camera"], "ask");
        assert_eq!(j_all["default_policies"]["autoplay"], "deny");

        // POST /api/permissions/reset_all clears all sites & persists
        let req_reset = make_req("POST", "/api/permissions/reset_all", "{}");
        let resp_reset = handle(
            "/api/permissions/reset_all",
            &req_reset,
            &HashMap::new(),
            &shell,
            None,
        )
        .expect("reset_all handled");
        assert_eq!(resp_reset.status, "200 OK");
        let j_reset: serde_json::Value = serde_json::from_slice(&resp_reset.body).unwrap();
        assert_eq!(j_reset["ok"], true);
        assert_eq!(j_reset["removed_sites"], 2);
        assert_eq!(j_reset["removed"], 3);

        // Subsequent GET /api/permissions/all returns 0 sites
        let resp_after = handle("/api/permissions/all", &req_all, &HashMap::new(), &shell, None)
            .expect("all after reset");
        let j_after: serde_json::Value = serde_json::from_slice(&resp_after.body).unwrap();
        assert_eq!(j_after["total_sites"], 0);
        assert!(j_after["sites"].as_array().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
