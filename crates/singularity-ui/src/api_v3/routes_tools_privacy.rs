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
                font_size_px: body
                    .get("font_size_px")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(18) as u8,
                line_focus_lines: body
                    .get("line_focus")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as u8),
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
                crate::adblock_cache::invalidate();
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
            ok_json(&serde_json::json!({ "lists": shell.core.adblocker.subscriptions() }))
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
            let origin = body.get("origin").and_then(|v| v.as_str()).unwrap_or("");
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
                origin,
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
            let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let hist_removed = shell.history_store.delete_domain(&norm);
            let prof_before = shell.roaming.profile.history.len();
            shell.roaming.profile.history.retain(|h| {
                let host = normalize_history_domain(&h.url);
                !host_matches_domain(&host, &norm)
            });
            let mut perm_removed = shell
                .permissions
                .reset_origin(&format!("https://{}", norm));
            perm_removed += shell
                .permissions
                .reset_origin(&format!("http://{}", norm));
            if !norm.starts_with("www.") {
                perm_removed += shell
                    .permissions
                    .reset_origin(&format!("https://www.{}", norm));
                perm_removed += shell
                    .permissions
                    .reset_origin(&format!("http://www.{}", norm));
            }
            shell.core.hsts_store.purge_partition(&norm);
            shell.core.adblocker.remove_site_policy(&norm);
            crate::adblock_cache::invalidate();
            let _ = shell.save_history_store();
            let _ = shell.save_permissions();
            if shell.roaming.profile.history.len() < prof_before {
                let _ = shell.roaming.save_profile();
            }
            ok_json(&serde_json::json!({
                "ok": true,
                "domain": norm,
                "history_removed": hist_removed,
                "permissions_removed": perm_removed,
            }))
        }


        _ => return None,
    };
    Some(resp)
}
