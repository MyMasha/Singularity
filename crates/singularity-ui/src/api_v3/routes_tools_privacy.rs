use super::{
    deserialize_field, err_json, get_cef_cookie_control_hook, has_control_chars,
    host_matches_domain, jbool, jstr, jstr_opt, jstr_or, normalize_history_domain, ok_json,
    ok_true, parse_canonical_http_origin, try_resp, validate_bounded_str, validate_http_url,
    validate_nonempty_str, ApiRouteModule, CookieDomainSummary, CookieMetadataItem, RouteContext,
    CEF_DOWNLOAD_CONTROL_HOOK,
};
#[cfg(not(target_os = "windows"))]
use super::{build_pinned_https_curl_command, parse_curl_http_response, run_curl_bounded};
use crate::page_tools::{
    build_text_fragment_url, compute_line_diff, evaluate_jsonpath, evaluate_xpath_simple,
    extract_rss_feeds_from_html, format_smart_copy, parse_xml_tree, render_safe_markdown_html,
    CollectionItemKind, ReaderModeExtractor, ReaderRenderOptions, ReaderTheme, SmartCopyFormat,
};
use crate::profiles::{PermissionDecision, PermissionKind, PermissionScope, SitePermissionsStore};
use crate::roaming_store::unix_now;
use crate::server::HttpResponse;
#[cfg(test)]
use crate::server::{ParsedHttpRequest, ServerConfig};
use crate::shell::SingularityBrowserShell;
use singularity_core::{
    AdblockLevel, CookieBlockingLevel, DnsProviderPreset, DownloadState,
    FingerprintProtectionLevel, SiteShieldsPolicy, UBlockNetworkEngine,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

const MAX_NOTE_MARKDOWN_BYTES: usize = 256 * 1024;
const MAX_PAGE_HTML_BYTES: usize = 512 * 1024;

struct FilterListUpdateJobState {
    in_flight: bool,
    pending_rerun: bool,
    pending_target_id: Option<String>,
    job_id: u64,
    last_started_unix: u64,
    last_finished_unix: Option<u64>,
    last_updated: Vec<serde_json::Value>,
    last_errors: Vec<serde_json::Value>,
}

impl Default for FilterListUpdateJobState {
    fn default() -> Self {
        Self {
            in_flight: false,
            pending_rerun: false,
            pending_target_id: None,
            job_id: 0,
            last_started_unix: 0,
            last_finished_unix: None,
            last_updated: Vec::new(),
            last_errors: Vec::new(),
        }
    }
}

/// Serializes all adblocker rebuilds and `custom_adblock_rules.txt` read-modify-writes.
/// Lock hierarchy: `adblock_rebuild_lock -> shell_mutex`.
fn adblock_rebuild_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn filter_list_update_job_state() -> &'static Mutex<FilterListUpdateJobState> {
    static STATE: OnceLock<Mutex<FilterListUpdateJobState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(FilterListUpdateJobState::default()))
}

fn spawn_filter_list_update_worker(shell_mutex: Arc<Mutex<SingularityBrowserShell>>) {
    let spawn_res = std::thread::Builder::new()
        .name("filter-list-update".to_string())
        .spawn(move || loop {
            let target_id = {
                let mut st = filter_list_update_job_state()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !st.pending_rerun {
                    st.in_flight = false;
                    break;
                }
                st.pending_rerun = false;
                st.pending_target_id.take()
            };

            let (targets, roaming_root, kill_switch) = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let subs: Vec<(String, String)> = shell
                    .core
                    .adblocker
                    .subscriptions()
                    .iter()
                    .filter(|s| match target_id.as_deref() {
                        Some(tid) => s.id == tid,
                        None => s.enabled,
                    })
                    .map(|s| (s.id.clone(), s.source_url.clone()))
                    .collect();
                (
                    subs,
                    shell.roaming.root_dir().to_path_buf(),
                    Arc::clone(shell.core.mullvad_vpn.kill_switch()),
                )
            };

            let lists_dir = roaming_root.join("filter_lists");
            let mut updated = Vec::new();
            let mut errors = Vec::new();
            let mut fetched: Vec<(String, String)> = Vec::new();

            if let Err(e) = std::fs::create_dir_all(&lists_dir) {
                errors.push(serde_json::json!({
                    "id": target_id.as_deref().unwrap_or("*"),
                    "error": format!("Failed to create filter_lists directory: {}", e),
                }));
            } else {
                for (id, source_url) in targets {
                    if !is_safe_filter_list_id(&id) {
                        errors.push(serde_json::json!({
                            "id": id,
                            "error": "Invalid filter list id",
                        }));
                        continue;
                    }
                    match fetch_filter_list_https_safe(&source_url, &kill_switch) {
                        Ok(text) => fetched.push((id, text)),
                        Err(err_msg) => {
                            errors.push(serde_json::json!({ "id": id, "error": err_msg }));
                        }
                    }
                }
            }

            if !fetched.is_empty() {
                let _rebuild_guard = adblock_rebuild_lock();
                let mut persisted = Vec::with_capacity(fetched.len());
                for (id, text) in fetched {
                    let out_path = lists_dir.join(format!("{}.txt", id));
                    match crate::roaming_store::atomic_write(&out_path, text.as_bytes()) {
                        Ok(()) => persisted.push((id, text)),
                        Err(e) => {
                            errors.push(serde_json::json!({
                                "id": id,
                                "error": format!("Failed to persist filter list: {}", e),
                            }));
                        }
                    }
                }
                if !persisted.is_empty() {
                    let mut cloned_engine = shell_mutex
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .core
                        .adblocker
                        .clone();
                    let now = unix_now();
                    for (id, text) in persisted {
                        let stats = cloned_engine.update_subscription_content(
                            &id,
                            &text,
                            None,
                            None,
                            now,
                        );
                        updated.push(serde_json::json!({
                            "id": id,
                            "rules_added": stats.map(|s| s.total_added).unwrap_or(0),
                            "bytes": text.len(),
                        }));
                    }
                    shell_mutex
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .swap_rebuilt_adblocker(cloned_engine);
                }
            }

            let mut st = filter_list_update_job_state()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.last_updated = updated;
            st.last_errors = errors;
            st.last_finished_unix = Some(unix_now());
            if !st.pending_rerun {
                st.in_flight = false;
                break;
            }
        });
    if let Err(e) = spawn_res {
        let mut st = filter_list_update_job_state()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        st.in_flight = false;
        st.pending_rerun = false;
        st.last_finished_unix = Some(unix_now());
        st.last_errors = vec![serde_json::json!({
            "id": "*",
            "error": format!("Failed to spawn filter list update worker: {}", e),
        })];
    }
}

#[cfg(test)]
use super::{clear_cef_cookie_control_hook, register_cef_cookie_control_hook, CefCookieControlHook};
#[cfg(test)]
use crate::history_store::VisitTransitionType;
#[cfg(test)]
use rand_core::{OsRng, RngCore};
#[cfg(test)]
use std::path::PathBuf;
#[cfg(test)]
use zeroize::Zeroizing;

fn parse_custom_rules_list(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('!'))
        .collect()
}

fn remove_roaming_tokens_where(
    shell: &mut SingularityBrowserShell,
    mut pred: impl FnMut(&crate::roaming_store::EncryptedAuthTokenRecord) -> bool,
) -> usize {
    let matching_ids: Vec<String> = shell
        .roaming
        .tokens
        .sessions
        .iter()
        .filter(|t| pred(t))
        .map(|t| t.id.clone())
        .collect();
    let mut removed = 0usize;
    for id in matching_ids {
        if let Ok(n) = shell.roaming.remove_tokens_by_provider_or_id(&id) {
            removed += n;
        }
    }
    removed
}

fn contains_ascii_icase(haystack: &str, needle_lower: &str) -> bool {
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(n.len())
        .any(|w| w.iter().zip(n).all(|(&a, &b)| a.to_ascii_lowercase() == b))
}

pub(super) struct ToolsPrivacyRoutes;

impl ApiRouteModule for ToolsPrivacyRoutes {
    fn name(&self) -> &'static str {
        "tools_privacy"
    }

    fn prefixes(&self) -> &'static [&'static str] {
        &[
            "/api/collections/",
            "/api/notes/",
            "/api/reading_list/",
            "/api/reader/",
            "/api/page/",
            "/api/page_tools/",
            "/api/shields/",
            "/api/permissions/",
            "/api/dns/",
            "/api/privacy/",
        ]
    }

    fn handle(&self, ctx: &RouteContext<'_>) -> Option<HttpResponse> {
        handle_ctx(ctx)
    }
}

#[cfg(test)]
pub(super) fn handle(
    path: &str,
    req: &ParsedHttpRequest,
    params: &HashMap<String, String>,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    cfg: Option<&ServerConfig>,
) -> Option<HttpResponse> {
    let ctx = RouteContext {
        path,
        req,
        params,
        shell_mutex,
        cfg,
    };
    handle_ctx(&ctx)
}

fn handle_ctx(ctx: &RouteContext<'_>) -> Option<HttpResponse> {
    let resp = match ctx.path {
        "/api/collections/list" => {
            let mut shell = ctx.lock_shell();
            ok_json(&serde_json::json!({ "collections": shell.collections().collections }))
        }
        "/api/collections/create" => {
            let body = try_resp!(ctx.post_json());
            let title = try_resp!(validate_bounded_str(
                jstr_or(&body, "title", "Collection").trim(),
                "title",
                256,
                false,
            ));
            let title = if title.is_empty() { "Collection" } else { title };
            let description = try_resp!(validate_bounded_str(
                jstr(&body, "description"),
                "description",
                2048,
                true,
            ));
            let color = jstr_opt(&body, "color")
                .map(|c| validate_bounded_str(c.trim(), "color", 32, false))
                .transpose();
            let color = try_resp!(color);
            if let Some(c) = color {
                if c.contains(['<', '>', '"', '\'', ';']) {
                    return Some(err_json("400 Bad Request", "Invalid collection color"));
                }
            }
            let (id, save_fn) = {
                let mut shell = ctx.lock_shell();
                let id = shell
                    .collections()
                    .create_collection(title, description, color, unix_now());
                (id, shell.take_collections_saver())
            };
            save_fn();
            ok_json(&serde_json::json!({ "ok": true, "id": id }))
        }
        "/api/collections/add_item" => {
            let body = try_resp!(ctx.post_json());
            let col_id = try_resp!(validate_nonempty_str(
                jstr(&body, "collection_id"),
                "collection_id",
                128
            ));
            let kind = match jstr_or(&body, "kind", "page_link") {
                "note" => {
                    let content = try_resp!(validate_bounded_str(
                        jstr(&body, "content"),
                        "content",
                        MAX_NOTE_MARKDOWN_BYTES,
                        true,
                    ));
                    CollectionItemKind::Note {
                        markdown: content.to_string(),
                    }
                }
                "text_excerpt" => {
                    let content = try_resp!(validate_bounded_str(
                        jstr(&body, "content"),
                        "content",
                        MAX_NOTE_MARKDOWN_BYTES,
                        true,
                    ));
                    let source_url = match jstr_opt(&body, "url").map(str::trim).filter(|s| !s.is_empty()) {
                        Some(raw) => Some(
                            try_resp!(validate_http_url(
                                raw,
                                4096,
                                "Invalid source URL: only http:// and https:// URLs are allowed",
                            ))
                            .to_string(),
                        ),
                        None => None,
                    };
                    let source_title = jstr_opt(&body, "title")
                        .map(|t| validate_bounded_str(t, "title", 512, false))
                        .transpose();
                    let source_title = try_resp!(source_title).map(String::from);
                    CollectionItemKind::TextExcerpt {
                        text: content.to_string(),
                        source_url,
                        source_title,
                    }
                }
                "page_link" => {
                    let url = try_resp!(validate_http_url(
                        jstr(&body, "url"),
                        4096,
                        "Invalid page link URL: only http:// and https:// URLs are allowed",
                    ));
                    let title = try_resp!(validate_bounded_str(
                        jstr(&body, "title"),
                        "title",
                        512,
                        false,
                    ));
                    CollectionItemKind::PageLink {
                        url: url.to_string(),
                        title: title.to_string(),
                        favicon_url: None,
                    }
                }
                _ => {
                    return Some(err_json(
                        "400 Bad Request",
                        "Invalid collection item kind (expected 'page_link', 'note', or 'text_excerpt')",
                    ));
                }
            };
            let color_tag = jstr_opt(&body, "color_tag")
                .map(|c| validate_bounded_str(c, "color_tag", 32, false))
                .transpose();
            let color_tag = try_resp!(color_tag).map(String::from);
            let res = {
                let mut shell = ctx.lock_shell();
                shell
                    .collections()
                    .add_item(col_id, kind, color_tag, unix_now())
                    .map(|item_id| (item_id, shell.take_collections_saver()))
            };
            match res {
                Ok((item_id, save_fn)) => {
                    save_fn();
                    ok_json(&serde_json::json!({ "ok": true, "id": item_id }))
                }
                Err(e) => err_json("400 Bad Request", e.to_string()),
            }
        }
        "/api/collections/delete" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_nonempty_str(jstr(&body, "id"), "id", 128));
            let save_opt = {
                let mut shell = ctx.lock_shell();
                shell
                    .collections()
                    .delete_collection(id)
                    .then(|| shell.take_collections_saver())
            };
            if let Some(save_fn) = save_opt {
                save_fn();
                ok_json(&serde_json::json!({ "ok": true, "deleted": true, "id": id }))
            } else {
                err_json("404 Not Found", "Collection not found")
            }
        }
        "/api/collections/remove_item" => {
            let body = try_resp!(ctx.post_json());
            let col_id = try_resp!(validate_nonempty_str(
                jstr(&body, "collection_id"),
                "collection_id",
                128
            ));
            let item_id = try_resp!(validate_nonempty_str(
                jstr(&body, "item_id"),
                "item_id",
                128
            ));
            let res = {
                let mut shell = ctx.lock_shell();
                shell
                    .collections()
                    .remove_item(col_id, item_id, unix_now())
                    .map(|removed| (removed, removed.then(|| shell.take_collections_saver())))
            };
            match res {
                Ok((true, Some(save_fn))) => {
                    save_fn();
                    ok_json(&serde_json::json!({
                        "ok": true,
                        "deleted": true,
                        "collection_id": col_id,
                        "item_id": item_id
                    }))
                }
                Ok(_) => err_json("404 Not Found", "Collection item not found"),
                Err(e) => err_json("404 Not Found", e.to_string()),
            }
        }
        "/api/notes/list" => {
            let mut shell = ctx.lock_shell();
            let notes: Vec<_> = shell
                .notes()
                .notes
                .iter()
                .filter(|n| n.trashed_unix.is_none())
                .collect();
            ok_json(&serde_json::json!({ "notes": notes }))
        }
        "/api/notes/create" => {
            let body = try_resp!(ctx.post_json());
            let title = try_resp!(validate_bounded_str(
                jstr_or(&body, "title", "Untitled Note"),
                "title",
                256,
                false,
            ));
            let markdown = try_resp!(validate_bounded_str(
                jstr(&body, "markdown"),
                "markdown",
                MAX_NOTE_MARKDOWN_BYTES,
                true,
            ));
            let source_url = match jstr_opt(&body, "source_url")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => Some(
                    try_resp!(validate_http_url(
                        raw,
                        4096,
                        "Invalid note source_url: only http:// and https:// URLs are allowed",
                    ))
                    .to_string(),
                ),
                None => None,
            };
            let (id, save_fn) = {
                let mut shell = ctx.lock_shell();
                let id = shell.notes().create_note(
                    title,
                    markdown,
                    None,
                    source_url,
                    Vec::new(),
                    unix_now(),
                );
                (id, shell.take_notes_saver())
            };
            save_fn();
            ok_json(&serde_json::json!({ "ok": true, "id": id }))
        }
        "/api/notes/update" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_nonempty_str(jstr(&body, "id"), "id", 128));
            let title = jstr_opt(&body, "title")
                .map(|t| validate_bounded_str(t, "title", 256, false))
                .transpose();
            let title = try_resp!(title);
            let markdown = jstr_opt(&body, "markdown")
                .map(|m| validate_bounded_str(m, "markdown", MAX_NOTE_MARKDOWN_BYTES, true))
                .transpose();
            let markdown = try_resp!(markdown);
            let res = {
                let mut shell = ctx.lock_shell();
                shell
                    .notes()
                    .update_note(id, title, markdown, None, unix_now())
                    .map(|()| shell.take_notes_saver())
            };
            match res {
                Ok(save_fn) => {
                    save_fn();
                    ok_json(&serde_json::json!({ "ok": true, "id": id }))
                }
                Err(e) => err_json("404 Not Found", e.to_string()),
            }
        }
        "/api/notes/delete" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_nonempty_str(jstr(&body, "id"), "id", 128));
            let res = {
                let mut shell = ctx.lock_shell();
                shell
                    .notes()
                    .trash_note(id, unix_now())
                    .map(|()| shell.take_notes_saver())
            };
            match res {
                Ok(save_fn) => {
                    save_fn();
                    ok_json(&serde_json::json!({ "ok": true, "deleted": true, "id": id }))
                }
                Err(e) => err_json("404 Not Found", e.to_string()),
            }
        }
        "/api/notes/render_markdown" => {
            let body = try_resp!(ctx.post_json());
            let markdown = try_resp!(validate_bounded_str(
                jstr(&body, "markdown"),
                "markdown",
                MAX_NOTE_MARKDOWN_BYTES,
                true,
            ));
            ok_json(&serde_json::json!({ "html": render_safe_markdown_html(markdown) }))
        }
        "/api/reading_list/list" => {
            let mut shell = ctx.lock_shell();
            ok_json(&serde_json::json!({
                "items": shell.reading_list().list(ctx.param_flag("unread"))
            }))
        }
        "/api/reading_list/add" => {
            let body = try_resp!(ctx.post_json());
            let url = try_resp!(validate_http_url(
                jstr(&body, "url"),
                4096,
                "Invalid reading list URL: only http:// and https:// URLs are allowed",
            ));
            let title = try_resp!(validate_bounded_str(
                jstr_or(&body, "title", url),
                "title",
                512,
                false,
            ));
            let html = jstr_opt(&body, "html")
                .map(|h| validate_bounded_str(h, "html", MAX_PAGE_HTML_BYTES, true))
                .transpose();
            let html = try_resp!(html);
            let (id, save_fn) = {
                let mut shell = ctx.lock_shell();
                let id = shell.reading_list().add_or_update(url, title, html, unix_now());
                (id, shell.take_reading_list_saver())
            };
            save_fn();
            ok_json(&serde_json::json!({ "ok": true, "id": id }))
        }
        "/api/reading_list/delete" => {
            let body = try_resp!(ctx.post_json());
            let id = try_resp!(validate_nonempty_str(jstr(&body, "id"), "id", 128));
            let save_opt = {
                let mut shell = ctx.lock_shell();
                shell
                    .reading_list()
                    .remove(id)
                    .then(|| shell.take_reading_list_saver())
            };
            if let Some(save_fn) = save_opt {
                save_fn();
                ok_json(&serde_json::json!({ "ok": true, "deleted": true, "id": id }))
            } else {
                err_json("404 Not Found", "Reading list item not found")
            }
        }
        "/api/reader/extract" => {
            let body = try_resp!(ctx.post_json());
            let html = jstr(&body, "html");
            if html.len() > MAX_PAGE_HTML_BYTES {
                return Some(err_json("400 Bad Request", "HTML payload exceeds maximum size"));
            }
            let raw_url = jstr_or(&body, "url", "https://example.com");
            let url = try_resp!(validate_http_url(
                raw_url,
                4096,
                "Invalid reader URL: only http:// and https:// URLs are allowed",
            ));
            let theme = match jstr_or(&body, "theme", "oled") {
                "sepia" => ReaderTheme::Sepia,
                "slate" => ReaderTheme::Slate,
                "light" => ReaderTheme::Light,
                "wcag_aaa" => ReaderTheme::WcagAaa,
                _ => ReaderTheme::OledBlack,
            };
            let opts = ReaderRenderOptions {
                theme,
                use_open_dyslexic: jbool(&body, "dyslexic", false),
                font_size_px: u8::try_from(
                    body.get("font_size_px").and_then(|v| v.as_u64()).unwrap_or(18),
                )
                .unwrap_or(48)
                .clamp(10, 48),
                line_focus_lines: body
                    .get("line_focus")
                    .and_then(|v| v.as_u64())
                    .map(|n| u8::try_from(n).unwrap_or(20).clamp(1, 20)),
                ..Default::default()
            };
            let article = ReaderModeExtractor::extract_article(url, html);
            let rendered = ReaderModeExtractor::render_reader_page_html(&article, &opts);
            ok_json(&serde_json::json!({ "article": article, "html": rendered }))
        }
        "/api/page_tools/text_fragment" => {
            let body = try_resp!(ctx.post_json());
            let url = try_resp!(validate_http_url(
                jstr(&body, "url"),
                4096,
                "Invalid URL: only http:// and https:// URLs are allowed",
            ));
            let selected = try_resp!(validate_nonempty_str(
                jstr(&body, "selected"),
                "selected",
                2048
            ));
            let page_text = jstr(&body, "page_text");
            if page_text.len() > MAX_PAGE_HTML_BYTES {
                return Some(err_json(
                    "400 Bad Request",
                    "page_text payload exceeds maximum size",
                ));
            }
            match build_text_fragment_url(url, page_text, selected) {
                Some(frag_url) => ok_json(&serde_json::json!({ "ok": true, "url": frag_url })),
                None => err_json("400 Bad Request", "Unable to build text fragment"),
            }
        }
        "/api/page_tools/smart_copy" => {
            let body = try_resp!(ctx.post_json());
            let title = try_resp!(validate_bounded_str(
                jstr(&body, "title"),
                "title",
                1024,
                false,
            ));
            let raw_url = jstr(&body, "url").trim();
            let url = if raw_url.is_empty() {
                ""
            } else {
                try_resp!(validate_http_url(
                    raw_url,
                    4096,
                    "Invalid URL: only http:// and https:// URLs are allowed",
                ))
            };
            let fmt = match jstr_or(&body, "format", "markdown") {
                "plain" => SmartCopyFormat::Plain,
                "clean" => SmartCopyFormat::Clean,
                "html" => SmartCopyFormat::HtmlRich,
                "markdown" => SmartCopyFormat::Markdown,
                _ => {
                    return Some(err_json(
                        "400 Bad Request",
                        "Unsupported smart_copy format (expected 'markdown', 'plain', 'clean', or 'html')",
                    ));
                }
            };
            ok_json(&serde_json::json!({
                "output": format_smart_copy(title, url, fmt)
            }))
        }
        "/api/page_tools/diff" => {
            let body = try_resp!(ctx.post_json());
            let left = jstr(&body, "left");
            let right = jstr(&body, "right");
            if left.len() > MAX_PAGE_HTML_BYTES || right.len() > MAX_PAGE_HTML_BYTES {
                return Some(err_json(
                    "400 Bad Request",
                    "Diff payload exceeds maximum size",
                ));
            }
            ok_json(&serde_json::json!({
                "lines": compute_line_diff(left, right)
            }))
        }
        "/api/page_tools/jsonpath" => {
            let body = try_resp!(ctx.post_json());
            let null = serde_json::Value::Null;
            let data = body.get("data").unwrap_or(&null);
            let expr = try_resp!(validate_bounded_str(
                jstr_or(&body, "expr", "$"),
                "expr",
                512,
                false,
            ));
            ok_json(&serde_json::json!({
                "matches": evaluate_jsonpath(data, expr)
            }))
        }
        "/api/page_tools/xml" => {
            let body = try_resp!(ctx.post_json());
            let xpath = try_resp!(validate_bounded_str(jstr(&body, "xpath"), "xpath", 512, false));
            let xml = jstr(&body, "xml");
            if xml.len() > MAX_PAGE_HTML_BYTES {
                return Some(err_json(
                    "400 Bad Request",
                    "XML payload exceeds maximum size",
                ));
            }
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
            let body = try_resp!(ctx.post_json());
            let html = jstr(&body, "html");
            if html.len() > MAX_PAGE_HTML_BYTES {
                return Some(err_json("400 Bad Request", "HTML payload exceeds maximum size"));
            }
            ok_json(&serde_json::json!({
                "feeds": extract_rss_feeds_from_html(html)
            }))
        }
        "/api/page/screenshot" => {
            let body = try_resp!(ctx.post_json());
            let raw_url = jstr(&body, "url").trim();
            let url_hint = if !raw_url.is_empty() {
                let validated = try_resp!(validate_http_url(
                    raw_url,
                    2048,
                    "Invalid screenshot target URL (must be http:// or https://)",
                ));
                Some(validated.to_string())
            } else {
                let shell = ctx.lock_shell();
                let aid = shell.core.tab_manager.active_tab_id();
                shell
                    .core
                    .tab_manager
                    .tabs()
                    .iter()
                    .find(|t| t.tab_id == aid)
                    .map(|t| t.url.clone())
                    .filter(|u| !u.is_empty())
            };
            let full_page = jbool(&body, "full_page", false);
            #[cfg(target_os = "windows")]
            {
                match crate::cef_runtime::cdp_capture_screenshot_for_url(
                    url_hint.as_deref(),
                    full_page,
                ) {
                    Ok(data_base64) => ok_json(&serde_json::json!({
                        "ok": true,
                        "format": "png",
                        "full_page": full_page,
                        "data_base64": data_base64,
                    })),
                    Err(e) => err_json("503 Service Unavailable", e),
                }
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = (url_hint, full_page);
                err_json(
                    "501 Not Implemented",
                    "CDP screenshot capture requires the Windows CEF runtime",
                )
            }
        }

        // ====================================================================
        // DOMAIN 4: PRIVACY SHIELDS, THREAT GUARD, PERMISSIONS, DNS & HSTS
        // ====================================================================
        "/api/shields/site_policy" => {
            if ctx.is_post() {
                let body = try_resp!(ctx.parse_json_strict());
                let site = try_resp!(validate_nonempty_str(jstr(&body, "site"), "site", 255));
                let mut shell = ctx.lock_shell();
                crate::adblock_cache::hydrate_persisted_profile_prefs(&mut shell);
                let mut pol = shell.core.adblocker.get_site_policy(site);
                if let Some(v) = body.get("enabled").and_then(|x| x.as_bool()) {
                    pol.enabled = v;
                }
                if let Some(lvl) = jstr_opt(&body, "adblock_level") {
                    pol.adblock_level = match lvl {
                        "disabled" | "off" => AdblockLevel::Off,
                        "standard" => AdblockLevel::Standard,
                        "aggressive" => AdblockLevel::Aggressive,
                        _ => {
                            return Some(err_json("400 Bad Request", "Invalid adblock_level"));
                        }
                    };
                }
                if let Some(lvl) = jstr_opt(&body, "fingerprint_level") {
                    pol.fingerprint_level = match lvl {
                        "disabled" | "off" => FingerprintProtectionLevel::Off,
                        "standard" => FingerprintProtectionLevel::Standard,
                        "strict" => FingerprintProtectionLevel::Strict,
                        _ => {
                            return Some(err_json("400 Bad Request", "Invalid fingerprint_level"));
                        }
                    };
                }
                if let Some(lvl) = jstr_opt(&body, "cookie_level") {
                    pol.cookie_level = match lvl {
                        "allow_all" => CookieBlockingLevel::AllowAll,
                        "block_third_party" => CookieBlockingLevel::BlockThirdParty,
                        "block_all" => CookieBlockingLevel::BlockAll,
                        _ => {
                            return Some(err_json("400 Bad Request", "Invalid cookie_level"));
                        }
                    };
                }
                if let Some(v) = body.get("block_all_scripts").and_then(|x| x.as_bool()) {
                    pol.block_all_scripts = v;
                }
                if let Some(v) = body.get("forgetful_browsing").and_then(|x| x.as_bool()) {
                    pol.forgetful_browsing = v;
                }
                const MAX_SITE_POLICIES: usize = 512;
                let norm_site = site.trim().trim_start_matches('.').to_ascii_lowercase();
                if !norm_site.is_empty()
                    && !shell.roaming.profile.site_policies.contains_key(&norm_site)
                    && shell.roaming.profile.site_policies.len() >= MAX_SITE_POLICIES
                {
                    return Some(err_json(
                        "400 Bad Request",
                        "Maximum number of per-site Shield policies (512) reached",
                    ));
                }
                shell.core.adblocker.set_site_policy(site, pol.clone());
                if !norm_site.is_empty() {
                    shell
                        .roaming
                        .profile
                        .site_policies
                        .insert(norm_site, pol.clone());
                    shell.roaming.schedule_save_profile();
                }
                crate::adblock_cache::invalidate();
                ok_json(&serde_json::json!({ "ok": true, "policy": pol }))
            } else {
                let site = ctx.param("site");
                if site.len() > 255 || has_control_chars(site) {
                    return Some(err_json("400 Bad Request", "Invalid site parameter"));
                }
                let mut shell = ctx.lock_shell();
                crate::adblock_cache::hydrate_persisted_profile_prefs(&mut shell);
                let pol: SiteShieldsPolicy = shell.core.adblocker.get_site_policy(site);
                ok_json(&serde_json::json!({
                    "site": site,
                    "policy": pol,
                    "total_blocked": shell.core.adblocker.total_blocked_requests().saturating_add(crate::adblock_cache::mirror_blocked_count()),
                }))
            }
        }
        "/api/shields/filter_lists" => {
            let shell = ctx.lock_shell();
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
            let body = try_resp!(ctx.post_json());
            let id = jstr(&body, "id").trim();
            if !is_safe_filter_list_id(id) {
                return Some(err_json("400 Bad Request", "Invalid or missing filter list id"));
            }
            let Some(enabled) = body.get("enabled").and_then(|v| v.as_bool()) else {
                return Some(err_json("400 Bad Request", "Missing boolean enabled field"));
            };
            let _rebuild_guard = adblock_rebuild_lock();
            let (prev_enabled, state_json_bytes, lists_dir, rebuild_snapshot) = {
                let mut shell = ctx.lock_shell();
                let Some(prev) = shell
                    .core
                    .adblocker
                    .subscriptions()
                    .iter()
                    .find(|s| s.id == id)
                    .map(|s| s.enabled)
                else {
                    return Some(err_json("404 Not Found", "Filter list subscription not found"));
                };
                if !shell.core.adblocker.set_subscription_enabled(id, enabled) {
                    return Some(err_json("404 Not Found", "Filter list subscription not found"));
                }
                let state_map: HashMap<&str, bool> = shell
                    .core
                    .adblocker
                    .subscriptions()
                    .iter()
                    .map(|s| (s.id.as_str(), s.enabled))
                    .collect();
                let lists_dir = shell.roaming.root_dir().join("filter_lists");
                let json_bytes = serde_json::to_vec_pretty(&state_map)
                    .map_err(|e| format!("Failed to serialize filter list state: {}", e));
                (prev, json_bytes, lists_dir, shell.snapshot_adblocker_rebuild())
            };
            let json_bytes = match state_json_bytes {
                Ok(b) => b,
                Err(e) => {
                    let _ = ctx
                        .lock_shell()
                        .core
                        .adblocker
                        .set_subscription_enabled(id, prev_enabled);
                    return Some(err_json("500 Internal Server Error", e));
                }
            };
            if let Err(e) = std::fs::create_dir_all(&lists_dir)
                .map_err(|e| e.to_string())
                .and_then(|()| {
                    crate::roaming_store::atomic_write(
                        &lists_dir.join("subscriptions_state.json"),
                        &json_bytes,
                    )
                })
            {
                let _ = ctx
                    .lock_shell()
                    .core
                    .adblocker
                    .set_subscription_enabled(id, prev_enabled);
                return Some(err_json(
                    "500 Internal Server Error",
                    format!("Failed to persist filter list state: {}", e),
                ));
            }
            let fresh = crate::shell::rebuild_adblocker_from_snapshot(rebuild_snapshot);
            let lists = {
                let mut shell = ctx.lock_shell();
                shell.swap_rebuilt_adblocker(fresh);
                shell.core.adblocker.subscriptions().to_vec()
            };
            ok_json(&serde_json::json!({
                "ok": true,
                "id": id,
                "enabled": enabled,
                "lists": lists,
            }))
        }
        "/api/shields/filter_lists/update_status" => {
            let st = filter_list_update_job_state()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            ok_json(&serde_json::json!({
                "ok": true,
                "in_flight": st.in_flight,
                "pending_rerun": st.pending_rerun,
                "job_id": st.job_id,
                "last_started_unix": st.last_started_unix,
                "last_finished_unix": st.last_finished_unix,
                "updated": st.last_updated,
                "errors": st.last_errors,
            }))
        }
        "/api/shields/filter_lists/update" => {
            let body = try_resp!(ctx.post_json());
            let target_id = jstr_opt(&body, "id")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            if let Some(ref tid) = target_id {
                if !is_safe_filter_list_id(tid) {
                    return Some(err_json("400 Bad Request", "Invalid filter list id"));
                }
            }

            let lists = {
                let shell = ctx.lock_shell();
                let subs = shell.core.adblocker.subscriptions();
                if let Some(ref tid) = target_id {
                    if !subs.iter().any(|s| &s.id == tid) {
                        return Some(err_json("404 Not Found", "Filter list subscription not found"));
                    }
                }
                subs.to_vec()
            };

            let (job_id, status, should_spawn) = {
                let mut st = filter_list_update_job_state()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if st.in_flight {
                    st.pending_rerun = true;
                    match (&st.pending_target_id, &target_id) {
                        (Some(existing), Some(next)) if existing == next => {}
                        _ => st.pending_target_id = None,
                    }
                    (st.job_id, "coalesced", false)
                } else {
                    st.job_id = st.job_id.saturating_add(1);
                    st.in_flight = true;
                    st.pending_rerun = true;
                    st.pending_target_id = target_id;
                    st.last_started_unix = unix_now();
                    st.last_updated.clear();
                    st.last_errors.clear();
                    (st.job_id, "queued", true)
                }
            };
            if should_spawn {
                spawn_filter_list_update_worker(Arc::clone(ctx.shell_mutex));
            }
            HttpResponse::json(
                "202 Accepted",
                &serde_json::json!({
                    "ok": true,
                    "accepted": true,
                    "queued": true,
                    "status": status,
                    "job_id": job_id,
                    "updated": [],
                    "errors": [],
                    "lists": lists,
                }),
            )
        }
        "/api/shields/custom_rules" => {
            const MAX_CUSTOM_RULES_BYTES: usize = 512 * 1024;
            const MAX_CUSTOM_RULES_LINES: usize = 10_000;
            if ctx.is_post() {
                let body = try_resp!(ctx.parse_json_strict());
                let _rebuild_guard = adblock_rebuild_lock();
                let rules_path = ctx
                    .lock_shell()
                    .roaming
                    .root_dir()
                    .join("custom_adblock_rules.txt");

                let (final_text, added_count) =
                    if let Some(single_rule) = jstr_opt(&body, "rule") {
                        let trimmed = single_rule.trim();
                        if trimmed.is_empty()
                            || trimmed.len() > 2048
                            || has_control_chars(trimmed)
                        {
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
                        let mut cloned_engine = ctx.lock_shell().core.adblocker.clone();
                        let stats = cloned_engine.add_custom_rule(trimmed);
                        ctx.lock_shell().swap_rebuilt_adblocker(cloned_engine);
                        (existing, stats.total_added)
                    } else {
                        let raw_text = if let Some(s) = jstr_opt(&body, "rules")
                            .or_else(|| jstr_opt(&body, "rules_text"))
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
                        let parsed_count = parse_custom_rules_list(&raw_text).len();
                        let snapshot = ctx.lock_shell().snapshot_adblocker_rebuild();
                        let fresh = crate::shell::rebuild_adblocker_from_snapshot(snapshot);
                        ctx.lock_shell().swap_rebuilt_adblocker(fresh);
                        (raw_text, parsed_count)
                    };

                let rules_vec = parse_custom_rules_list(&final_text);
                ok_json(&serde_json::json!({
                    "ok": true,
                    "rules_text": final_text,
                    "rules": rules_vec,
                    "count": rules_vec.len(),
                    "added": added_count,
                }))
            } else {
                let rules_path = ctx
                    .lock_shell()
                    .roaming
                    .root_dir()
                    .join("custom_adblock_rules.txt");
                let text = std::fs::read_to_string(&rules_path).unwrap_or_default();
                let rules_vec = parse_custom_rules_list(&text);
                ok_json(&serde_json::json!({
                    "ok": true,
                    "rules_text": text,
                    "rules": rules_vec,
                    "count": rules_vec.len(),
                }))
            }
        }
        "/api/shields/cosmetic" => {
            let host = ctx.param("host");
            if host.len() > 255 || has_control_chars(host) {
                return Some(err_json("400 Bad Request", "Invalid host parameter"));
            }
            let shell = ctx.lock_shell();
            ok_json(&shell.core.adblocker.cosmetic_resources_for_host(host))
        }
        "/api/shields/logger" => {
            let shell = ctx.lock_shell();
            ok_json(&serde_json::json!({
                "enabled": shell.core.adblocker.is_logger_enabled(),
                "events": shell.core.adblocker.recent_log_events(),
            }))
        }
        "/api/shields/logger_toggle" => {
            let body = try_resp!(ctx.post_json());
            let enabled = jbool(&body, "enabled", false);
            let shell = ctx.lock_shell();
            shell.core.adblocker.set_logger_enabled(enabled);
            if jbool(&body, "clear", false) {
                shell.core.adblocker.clear_log();
            }
            crate::adblock_cache::set_logger_active(enabled);
            ok_json(&serde_json::json!({ "ok": true, "enabled": enabled }))
        }
        "/api/shields/threat_check" => {
            let body = try_resp!(ctx.post_json());
            let url = try_resp!(validate_nonempty_str(jstr(&body, "url"), "url", 4096));
            let verdict = ctx.lock_shell().core.threat_guard.evaluate_url(url);
            ok_json(&serde_json::json!({
                "verdict": verdict,
                "is_safe": verdict.is_safe(),
                "debounced_url": UBlockNetworkEngine::debounce_tracking_redirect(url),
            }))
        }
        "/api/permissions/list" => {
            let origin = normalize_permission_origin(ctx.param("origin"));
            if origin.is_empty() {
                return Some(err_json("400 Bad Request", "Invalid or missing origin"));
            }
            let shell = ctx.lock_shell();
            ok_json(&serde_json::json!({
                "origin": origin,
                "grants": shell.permissions.list_for_origin(&origin),
            }))
        }
        "/api/permissions/set" => {
            let body = try_resp!(ctx.post_json());
            let origin = normalize_permission_origin(jstr(&body, "origin"));
            if origin.is_empty() {
                return Some(err_json("400 Bad Request", "Invalid or missing origin"));
            }
            let kind: PermissionKind =
                try_resp!(deserialize_field(&body, "kind", "Invalid PermissionKind"));
            let decision: PermissionDecision = try_resp!(deserialize_field(
                &body,
                "decision",
                "Invalid PermissionDecision"
            ));
            let mut shell = ctx.lock_shell();
            let scope = if shell.private_browsing_active {
                PermissionScope::Session
            } else {
                PermissionScope::Permanent
            };
            shell.permissions.set_permission(
                &origin,
                kind,
                decision,
                scope,
                unix_now(),
            );
            if !shell.private_browsing_active {
                if let Err(e) = shell.save_permissions() {
                    return Some(err_json(
                        "500 Internal Server Error",
                        format!("Failed to persist permissions: {}", e),
                    ));
                }
            }
            ok_true()
        }
        "/api/permissions/reset_site" => {
            let body = try_resp!(ctx.post_json());
            let origin = normalize_permission_origin(jstr(&body, "origin"));
            if origin.is_empty() {
                return Some(err_json("400 Bad Request", "Invalid or missing origin"));
            }
            let mut shell = ctx.lock_shell();
            let removed = shell.permissions.reset_origin(&origin);
            if !shell.private_browsing_active {
                if let Err(e) = shell.save_permissions() {
                    return Some(err_json(
                        "500 Internal Server Error",
                        format!("Failed to persist permissions: {}", e),
                    ));
                }
            }
            ok_json(&serde_json::json!({ "ok": true, "removed": removed }))
        }
        "/api/permissions/all" => {
            let now = unix_now();
            let shell = ctx.lock_shell();
            let mut sites = Vec::with_capacity(shell.permissions.grants.len());
            for (origin, grants_map) in &shell.permissions.grants {
                let active_grants: BTreeMap<PermissionKind, _> = grants_map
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
            let body = try_resp!(ctx.post_json());
            let mut shell = ctx.lock_shell();
            let removed_sites = shell.permissions.grants.len();
            let removed_grants: usize = shell.permissions.grants.values().map(|m| m.len()).sum();
            shell.permissions.grants.clear();
            if jbool(&body, "reset_defaults", false) {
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
            let entries = ctx
                .lock_shell()
                .core
                .dns_resolver
                .snapshot_cache_entries();
            ok_json(&serde_json::json!({ "entries": entries }))
        }
        "/api/dns/clear_cache" => {
            try_resp!(ctx.require_post());
            let cleared = ctx.lock_shell().core.dns_resolver.clear_cache();
            ok_json(&serde_json::json!({ "ok": true, "cleared": cleared }))
        }
        "/api/privacy/cookies" => {
            let filter_q = ctx
                .params
                .get("q")
                .or_else(|| ctx.params.get("domain"))
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if filter_q.len() > 255 || has_control_chars(&filter_q) {
                return Some(err_json("400 Bad Request", "Invalid cookie filter query"));
            }

            // Fetch live CEF cookie metadata OUTSIDE `shell_mutex` to avoid holding the lock during IPC.
            let cef_groups = get_cef_cookie_control_hook()
                .map(|hook| hook.list_cookies())
                .unwrap_or_default();

            let roaming_meta: Vec<CookieMetadataItem> = {
                let shell = ctx.lock_shell();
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

            let mut grouped: BTreeMap<String, Vec<CookieMetadataItem>> = BTreeMap::new();
            let mut seen: HashSet<(String, String, String)> = HashSet::new();

            let mut push_cookie = |mut item: CookieMetadataItem| {
                let group_dom = item
                    .domain
                    .trim()
                    .trim_start_matches('.')
                    .to_ascii_lowercase();
                if group_dom.is_empty() || item.name.trim().is_empty() {
                    return;
                }
                if item.path.trim().is_empty() {
                    item.path = "/".to_string();
                }
                let dedup_key = (
                    item.domain.trim().to_ascii_lowercase(),
                    item.name.trim().to_ascii_lowercase(),
                    item.path.clone(),
                );
                if seen.insert(dedup_key) {
                    grouped.entry(group_dom).or_default().push(item);
                }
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
                            .any(|c| contains_ascii_icase(&c.name, &filter_q))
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
            let body = try_resp!(ctx.post_json());
            let raw_domain = jstr(&body, "domain").trim();
            if raw_domain.is_empty() || raw_domain.len() > 255 || has_control_chars(raw_domain) {
                return Some(err_json("400 Bad Request", "Invalid or missing domain"));
            }
            let norm = normalize_history_domain(raw_domain);
            if norm.is_empty() {
                return Some(err_json("400 Bad Request", "Missing domain"));
            }

            let cef_deleted = get_cef_cookie_control_hook()
                .map(|hook| hook.delete_domain(&norm))
                .unwrap_or(0);

            let roaming_deleted = remove_roaming_tokens_where(&mut ctx.lock_shell(), |t| {
                let host = normalize_history_domain(&t.domain);
                !host.is_empty() && host_matches_domain(&host, &norm)
            });

            ok_json(&serde_json::json!({
                "ok": true,
                "domain": norm,
                "deleted": (cef_deleted as usize).saturating_add(roaming_deleted),
                "cef_deleted": cef_deleted,
                "roaming_deleted": roaming_deleted,
            }))
        }
        "/api/privacy/cookies/delete_one" => {
            let body = try_resp!(ctx.post_json());
            let raw_domain = jstr(&body, "domain").trim();
            let name = jstr(&body, "name").trim();
            let raw_path = jstr_or(&body, "path", "/").trim();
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
                || has_control_chars(raw_domain)
                || has_control_chars(name)
                || has_control_chars(cookie_path)
            {
                return Some(err_json(
                    "400 Bad Request",
                    "Invalid or missing domain, name, or path",
                ));
            }

            let cef_deleted = get_cef_cookie_control_hook()
                .map(|hook| hook.delete_one(&norm_target_dom, name, cookie_path))
                .unwrap_or(false);

            let roaming_deleted = remove_roaming_tokens_where(&mut ctx.lock_shell(), |t| {
                let tok_dom = t
                    .domain
                    .trim()
                    .trim_start_matches('.')
                    .trim_end_matches('.');
                let tok_path = t.path.trim();
                let eff_path = if tok_path.is_empty() { "/" } else { tok_path };
                tok_dom.eq_ignore_ascii_case(&norm_target_dom)
                    && t.token_name.eq_ignore_ascii_case(name)
                    && eff_path == cookie_path
            });

            ok_json(&serde_json::json!({
                "ok": true,
                "deleted": cef_deleted || roaming_deleted > 0,
                "domain": norm_target_dom,
                "name": name,
                "path": cookie_path,
            }))
        }
        "/api/privacy/clear_browsing_data" => {
            let body = try_resp!(ctx.post_json());
            let range_str = jstr_or(&body, "range", "all").trim();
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

            let clear_history = jbool(&body, "history", false);
            let clear_downloads = jbool(&body, "downloads", false);
            let clear_cookies = jbool(&body, "cookies", false);
            let clear_cache = jbool(&body, "cache", false);
            let clear_site_permissions = jbool(&body, "site_permissions", false);
            let clear_auth_tokens = jbool(&body, "auth_tokens", false);

            let (
                history_removed,
                downloads_removed,
                permissions_removed,
                auth_tokens_removed,
                cache_entries_removed,
                save_hist_opt,
                save_perm_opt,
                cancel_cef_ids,
                persist_errors,
            ) = {
                let mut shell = ctx.lock_shell();
                let mut persist_errors: Vec<String> = Vec::new();
                let mut cancel_cef_ids: Vec<u32> = Vec::new();

                let (hist_removed, save_hist_opt) = if clear_history {
                    let removed = if let Some(since_ts) = cutoff {
                        let r = shell.history_store.delete_since(since_ts);
                        let prof_before = shell.roaming.profile.history.len();
                        shell
                            .roaming
                            .profile
                            .history
                            .retain(|h| h.visited_unix < since_ts);
                        r.max(prof_before.saturating_sub(shell.roaming.profile.history.len()))
                    } else {
                        let count = shell
                            .history_store
                            .visit_count()
                            .max(shell.roaming.profile.history.len());
                        shell.history_store.clear_all();
                        shell.roaming.profile.history.clear();
                        count
                    };
                    let save_hist = shell.take_history_store_saver();
                    if let Err(e) = shell.roaming.save_profile() {
                        persist_errors.push(format!("history profile save failed: {}", e));
                    }
                    (removed, Some(save_hist))
                } else {
                    (0, None)
                };

                let dl_removed = if clear_downloads {
                    let removed = if let Some(since_ts) = cutoff {
                        let targets: Vec<(u64, Option<u32>)> = shell
                            .core
                            .download_manager
                            .records()
                            .iter()
                            .filter(|r| {
                                !matches!(r.state, DownloadState::InProgress | DownloadState::Queued)
                                    && (r.updated_at_unix >= since_ts
                                        || r.created_at_unix >= since_ts)
                            })
                            .map(|r| {
                                let cancel_id = matches!(r.state, DownloadState::Paused)
                                    .then_some(r.cef_download_id)
                                    .flatten();
                                (r.id, cancel_id)
                            })
                            .collect();
                        let mut count = 0usize;
                        for (id, cancel_id) in targets {
                            if shell.core.download_manager.remove_record(id) {
                                count += 1;
                                if let Some(cid) = cancel_id {
                                    cancel_cef_ids.push(cid);
                                }
                            }
                        }
                        count
                    } else {
                        shell.core.download_manager.clear_completed()
                    };
                    if !shell.private_browsing_active {
                        let persistent = shell.core.download_manager.persistent_records();
                        if let Err(e) = shell.roaming.save_downloads_history(&persistent) {
                            persist_errors.push(format!("downloads history save failed: {}", e));
                        }
                    }
                    if removed > 0 {
                        super::bump_downloads_revision();
                    }
                    removed
                } else {
                    0
                };

                let (perm_removed, save_perm_opt) = if clear_site_permissions {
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
                        let total: usize = shell.permissions.grants.values().map(|m| m.len()).sum();
                        shell.permissions.grants.clear();
                        total
                    };
                    (removed, Some(shell.take_permissions_saver()))
                } else {
                    (0, None)
                };

                let tok_removed = if clear_auth_tokens {
                    if let Some(since_ts) = cutoff {
                        remove_roaming_tokens_where(&mut shell, |t| t.updated_unix >= since_ts)
                    } else {
                        let total = shell.roaming.tokens.sessions.len();
                        match shell.roaming.clear_all_tokens() {
                            Ok(()) => total,
                            Err(e) => {
                                persist_errors.push(format!("auth tokens clear failed: {}", e));
                                0
                            }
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
                if clear_history || clear_cache {
                    crate::tab_snapshot::clear_tab_snapshots_since(
                        shell.roaming.root_dir(),
                        cutoff,
                    );
                }

                (
                    hist_removed,
                    dl_removed,
                    perm_removed,
                    tok_removed,
                    cache_removed,
                    save_hist_opt,
                    save_perm_opt,
                    cancel_cef_ids,
                    persist_errors,
                )
            };
            if clear_history {
                super::invalidate_omnibox_mirror();
            }
            if let Some(hook) = CEF_DOWNLOAD_CONTROL_HOOK.get() {
                for cid in cancel_cef_ids {
                    hook(cid, "cancel");
                }
            }
            if let Some(save_hist) = save_hist_opt {
                save_hist();
            }
            if let Some(save_perm) = save_perm_opt {
                save_perm();
            }

            if clear_cookies || clear_cache {
                if let Some(hook) = get_cef_cookie_control_hook() {
                    let cutoff_i64 = cutoff.and_then(|ts| i64::try_from(ts).ok());
                    hook.clear_cookies_and_cache_since(clear_cookies, clear_cache, cutoff_i64);
                }
            }

            if !persist_errors.is_empty() {
                return Some(err_json(
                    "500 Internal Server Error",
                    persist_errors.join("; "),
                ));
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
            let body = try_resp!(ctx.post_json());
            let raw_dom = try_resp!(validate_nonempty_str(jstr(&body, "domain"), "domain", 512));
            let norm = normalize_history_domain(raw_dom);
            if norm.is_empty() {
                return Some(err_json("400 Bad Request", "Missing domain"));
            }
            let (hist_removed, perm_removed, tokens_removed, save_hist, save_perm, save_err) = {
                let mut shell = ctx.lock_shell();
                crate::adblock_cache::hydrate_persisted_profile_prefs(&mut shell);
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
                let tokens_removed = remove_roaming_tokens_where(&mut shell, |t| {
                    let host = normalize_history_domain(&t.domain);
                    !host.is_empty() && host_matches_domain(&host, &norm)
                });
                shell.core.hsts_store.purge_partition(&norm);
                shell.core.asset_cache.purge_first_party_partition(&norm);
                let matching_engine_policies: Vec<String> = shell
                    .core
                    .adblocker
                    .site_policies()
                    .keys()
                    .filter(|k| {
                        let host = normalize_history_domain(k);
                        !host.is_empty() && host_matches_domain(&host, &norm)
                    })
                    .cloned()
                    .collect();
                for key in &matching_engine_policies {
                    shell.core.adblocker.remove_site_policy(key);
                }
                shell.core.adblocker.remove_site_policy(&norm);
                let matching_profile_policies: Vec<String> = shell
                    .roaming
                    .profile
                    .site_policies
                    .keys()
                    .filter(|k| {
                        let host = normalize_history_domain(k);
                        !host.is_empty() && host_matches_domain(&host, &norm)
                    })
                    .cloned()
                    .collect();
                let mut policy_removed = false;
                for key in matching_profile_policies {
                    if shell.roaming.profile.site_policies.remove(&key).is_some() {
                        shell.core.adblocker.remove_site_policy(&key);
                        policy_removed = true;
                    }
                }
                crate::adblock_cache::invalidate();
                let save_hist = shell.take_history_store_saver();
                let save_perm = shell.take_permissions_saver();
                let save_err = if shell.roaming.profile.history.len() < prof_before
                    || policy_removed
                {
                    shell.roaming.save_profile().err()
                } else {
                    None
                };
                (
                    hist_removed,
                    perm_removed,
                    tokens_removed,
                    save_hist,
                    save_perm,
                    save_err,
                )
            };
            super::invalidate_omnibox_mirror();
            save_hist();
            save_perm();
            let cookies_removed = get_cef_cookie_control_hook()
                .map(|hook| hook.delete_domain(&norm))
                .unwrap_or(0);
            if let Some(err) = save_err {
                return Some(err_json(
                    "500 Internal Server Error",
                    format!("Failed to persist shredded site state: {}", err),
                ));
            }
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
    const BLOCKED_SUFFIXES: &[&str] = &[".localhost", ".local", ".internal", ".home.arpa", ".lan"];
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
        || matches!(
            host_lower.as_str(),
            "localhost" | "ip6-localhost" | "ip6-loopback"
        )
        || BLOCKED_SUFFIXES.iter().any(|s| host_lower.ends_with(s))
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
                let timeout_secs = (FILTER_LIST_TIMEOUT_MS / 1000).max(1).to_string();
                let cmd = build_pinned_https_curl_command(
                    &current_url,
                    &parsed,
                    &resolved_ips,
                    FILTER_LIST_MAX_BYTES,
                    "10",
                    &timeout_secs,
                    FILTER_LIST_UA,
                    "Accept: text/plain, */*;q=0.1",
                );
                let raw = run_curl_bounded(cmd, FILTER_LIST_MAX_BYTES + 16 * 1024)?;
                let (code, loc, body_slice) = parse_curl_http_response(&raw)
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
            if trimmed_loc
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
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
        return String::from_utf8(body_bytes)
            .map_err(|_| "Filter list is not valid UTF-8 text".to_string());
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

/// Strictly normalizes a requesting web origin (`http://` or `https://`) to its canonical
/// lowercase `scheme://host[:port]` form (default ports and paths stripped).
///
/// Rejects non-HTTP(S) schemes (`javascript:`, `file:`, `data:`, `blob:`, `about:`), userinfo,
/// backslashes, whitespace, control characters, and inputs > 512 bytes by returning an empty string.
pub fn normalize_permission_origin(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return String::new();
    }
    parse_canonical_http_origin(trimmed, false).unwrap_or_default()
}

const PERMISSION_KIND_NAMES: [(PermissionKind, &str); 19] = [
    (PermissionKind::Camera, "camera"),
    (PermissionKind::Microphone, "microphone"),
    (PermissionKind::Geolocation, "geolocation"),
    (PermissionKind::ClipboardRead, "clipboard_read"),
    (PermissionKind::ClipboardWrite, "clipboard_write"),
    (PermissionKind::Notifications, "notifications"),
    (PermissionKind::Popups, "popups"),
    (PermissionKind::Autoplay, "autoplay"),
    (PermissionKind::Sensors, "sensors"),
    (PermissionKind::WebUsb, "web_usb"),
    (PermissionKind::WebBluetooth, "web_bluetooth"),
    (PermissionKind::WebHid, "web_hid"),
    (PermissionKind::WebSerial, "web_serial"),
    (PermissionKind::WebMidi, "web_midi"),
    (PermissionKind::PersistentStorage, "persistent_storage"),
    (PermissionKind::WindowManagement, "window_management"),
    (PermissionKind::LocalNetworkAccess, "local_network_access"),
    (PermissionKind::ScreenShare, "screen_share"),
    (PermissionKind::LocalFonts, "local_fonts"),
];

/// Maps a `PermissionKind` to its canonical `snake_case` wire string.
pub fn permission_kind_to_str(kind: PermissionKind) -> &'static str {
    PERMISSION_KIND_NAMES
        .iter()
        .find_map(|&(k, s)| (k == kind).then_some(s))
        .unwrap_or("camera")
}

/// Parses a `snake_case` wire string into a `PermissionKind`.
pub fn parse_permission_kind(raw: &str) -> Option<PermissionKind> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("clipboard") {
        return Some(PermissionKind::ClipboardRead);
    }
    PERMISSION_KIND_NAMES
        .iter()
        .find_map(|&(k, s)| trimmed.eq_ignore_ascii_case(s).then_some(k))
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
    const MEDIA_MASK_MAP: [(u32, PermissionKind); 2] = [
        ((1 << 1) | (1 << 3), PermissionKind::Camera),
        ((1 << 0) | (1 << 2), PermissionKind::Microphone),
    ];
    let mut out = Vec::with_capacity(2);
    for &(bits, kind) in &MEDIA_MASK_MAP {
        if (mask & bits) != 0 {
            out.push(kind);
        }
    }
    out
}

/// Maps a CEF `cef_permission_request_types_t` bitmask (CEF 150.2.1) into deduplicated
/// Singularity `PermissionKind`s.
pub fn map_cef_prompt_permissions_mask(mask: u32) -> Vec<PermissionKind> {
    const PROMPT_MASK_MAP: [(u32, PermissionKind); 12] = [
        ((1 << 2) | (1 << 1), PermissionKind::Camera),
        (1 << 12, PermissionKind::Microphone),
        (1 << 8, PermissionKind::Geolocation),
        (1 << 15, PermissionKind::Notifications),
        (1 << 4, PermissionKind::ClipboardRead),
        (1 << 3, PermissionKind::ScreenShare),
        (1 << 13, PermissionKind::WebMidi),
        (1 << 7, PermissionKind::LocalFonts),
        ((1 << 5) | (1 << 6) | (1 << 20), PermissionKind::PersistentStorage),
        (1 << 23, PermissionKind::WindowManagement),
        ((1 << 25) | (1 << 26) | (1 << 27), PermissionKind::LocalNetworkAccess),
        (
            (1 << 28) | (1 << 0) | (1 << 21) | (1 << 9) | (1 << 11),
            PermissionKind::Sensors,
        ),
    ];

    let mut out = Vec::new();
    for &(bits, kind) in &PROMPT_MASK_MAP {
        if (mask & bits) != 0 {
            out.push(kind);
        }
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
    let dec_trim = decision.trim();
    let (accepted, perm_decision, is_session_only) = if dec_trim.eq_ignore_ascii_case("allow") {
        (true, Some(PermissionDecision::Allow), false)
    } else if dec_trim.eq_ignore_ascii_case("session_only")
        || dec_trim.eq_ignore_ascii_case("allow_once")
        || dec_trim.eq_ignore_ascii_case("once")
    {
        (true, Some(PermissionDecision::Allow), true)
    } else if dec_trim.eq_ignore_ascii_case("deny") || dec_trim.eq_ignore_ascii_case("block") {
        (false, Some(PermissionDecision::Deny), false)
    } else {
        (false, None, true)
    };

    let clean_origin = normalize_permission_origin(origin);
    if clean_origin.is_empty() || kinds.is_empty() {
        return (false, false);
    }

    let parsed_kinds: Vec<PermissionKind> = kinds
        .iter()
        .filter_map(|k| parse_permission_kind(k))
        .collect();
    if parsed_kinds.is_empty() {
        return (false, false);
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
            return (accepted, shell.save_permissions().is_ok());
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
        assert_eq!(resp.status, "202 Accepted");
        let mut final_status = serde_json::Value::Null;
        for _ in 0..100 {
            let req_st = make_req("GET", "/api/shields/filter_lists/update_status", "");
            let st_resp = handle(
                "/api/shields/filter_lists/update_status",
                &req_st,
                &HashMap::new(),
                &shell,
                None,
            )
            .expect("status handled");
            let j: serde_json::Value = serde_json::from_slice(&st_resp.body).unwrap();
            if j["in_flight"] == false {
                final_status = j;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert_eq!(final_status["updated"].as_array().unwrap().len(), 0);
        assert_eq!(final_status["errors"].as_array().unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod feat07_privacy_routes_tests {
    use super::*;
    use crate::roaming_store::{EncryptedAuthTokenRecord, HistoryItem};
    use std::sync::Mutex as StdMutex;

    pub(super) static COOKIE_HOOK_TEST_LOCK: OnceLock<StdMutex<()>> = OnceLock::new();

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

    #[test]
    fn test_persisted_site_policy_translate_prefs_time_range_cookies_and_telemetry() {
        let (dir, shell) = test_shell("worker2_persistence_and_telemetry");
        let empty = HashMap::new();

        // 1. Persist site_policy via POST /api/shields/site_policy
        let set_pol = make_req(
            "POST",
            "/api/shields/site_policy",
            r#"{"site":"strict.example.org","enabled":true,"adblock_level":"aggressive","fingerprint_level":"strict","cookie_level":"block_all","block_all_scripts":true}"#,
        );
        let resp_pol = handle("/api/shields/site_policy", &set_pol, &empty, &shell, None)
            .expect("site_policy handled");
        assert_eq!(resp_pol.status, "200 OK");

        // 2. Persist translate_prefs via POST /api/translate/prefs
        let set_tr = make_req(
            "POST",
            "/api/translate/prefs",
            r#"{"enabled":true,"target_lang":"de","auto_prompt_on_foreign_page":false,"always_translate_langs":["fr"],"never_translate_langs":["en"],"never_translate_sites":["docs.example.org"],"selection_popup_enabled":false}"#,
        );
        let resp_tr =
            crate::api_v3::try_handle_v3_route(&set_tr, &empty, &shell).expect("translate prefs");
        assert_eq!(resp_tr.status, "200 OK");

        // 3. Reload a fresh shell from the same directory and verify both hydrate cleanly!
        drop(shell);
        let reloaded = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("relaunch shell"),
        ));
        let mut q = HashMap::new();
        q.insert("site".to_string(), "strict.example.org".to_string());
        let get_pol = make_req("GET", "/api/shields/site_policy", "");
        let resp_get_pol = handle("/api/shields/site_policy", &get_pol, &q, &reloaded, None)
            .expect("get site_policy");
        assert_eq!(resp_get_pol.status, "200 OK");
        let j_pol: serde_json::Value = serde_json::from_slice(&resp_get_pol.body).unwrap();
        assert_eq!(j_pol["policy"]["block_all_scripts"], true);
        assert_eq!(j_pol["policy"]["cookie_level"], "BlockAll");

        let get_tr = make_req("GET", "/api/translate/prefs", "");
        let resp_get_tr = crate::api_v3::try_handle_v3_route(&get_tr, &empty, &reloaded)
            .expect("get translate prefs");
        assert_eq!(resp_get_tr.status, "200 OK");
        let j_tr: serde_json::Value = serde_json::from_slice(&resp_get_tr.body).unwrap();
        assert_eq!(j_tr["prefs"]["target_lang"], "de");
        assert_eq!(j_tr["prefs"]["auto_prompt_on_foreign_page"], false);

        // 4. Verify /api/internal/process-manager returns real OS process telemetry
        let pm_req = make_req("GET", "/api/internal/process-manager", "");
        let pm_resp = crate::api_v3::try_handle_v3_route(&pm_req, &empty, &reloaded)
            .expect("process-manager");
        assert_eq!(pm_resp.status, "200 OK");
        let j_pm: serde_json::Value = serde_json::from_slice(&pm_resp.body).unwrap();
        assert_eq!(j_pm["browser_process"]["pid"], std::process::id());
        #[cfg(target_os = "linux")]
        assert!(
            j_pm["browser_process"]["rss_bytes"].as_u64().unwrap_or(0) > 0,
            "Linux /proc/self RSS telemetry must be > 0"
        );

        // 5. Verify /api/security/cert_bypass & /api/security/allow_http_once update fast registries
        let cert_req = make_req(
            "POST",
            "/api/security/cert_bypass",
            r#"{"host":"selfsigned.example.test"}"#,
        );
        let cert_resp = crate::api_v3::try_handle_v3_route(&cert_req, &empty, &reloaded)
            .expect("cert_bypass");
        assert_eq!(cert_resp.status, "200 OK");
        assert!(crate::api_v3::is_cert_bypassed(
            &reloaded,
            "selfsigned.example.test",
            "https://selfsigned.example.test/"
        ));

        let http_req = make_req(
            "POST",
            "/api/security/allow_http_once",
            r#"{"url":"http://legacy.example.test/login"}"#,
        );
        let http_resp = crate::api_v3::try_handle_v3_route(&http_req, &empty, &reloaded)
            .expect("allow_http_once");
        assert_eq!(http_resp.status, "200 OK");
        assert!(crate::api_v3::is_http_allowed_for_host_or_url(
            &reloaded,
            "legacy.example.test",
            "http://legacy.example.test/login"
        ));

        // 6. Verify /api/privacy/clear_browsing_data passes time-range cutoff to hook
        struct RangeCaptureHook(std::sync::Mutex<Vec<(bool, bool, Option<i64>)>>);
        impl CefCookieControlHook for RangeCaptureHook {
            fn list_cookies(&self) -> Vec<CookieDomainSummary> {
                Vec::new()
            }
            fn delete_domain(&self, _domain: &str) -> u32 {
                0
            }
            fn delete_one(&self, _domain: &str, _name: &str, _path: &str) -> bool {
                false
            }
            fn clear_all_cookies_and_cache(&self, _clear_cookies: bool, _clear_cache: bool) {}
            fn clear_cookies_and_cache_since(
                &self,
                clear_cookies: bool,
                clear_cache: bool,
                cutoff_unix_secs: Option<i64>,
            ) {
                self.0
                    .lock()
                    .unwrap()
                    .push((clear_cookies, clear_cache, cutoff_unix_secs));
            }
        }
        let _hook_lock = super::feat07_privacy_routes_tests::COOKIE_HOOK_TEST_LOCK
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cap_hook = Arc::new(RangeCaptureHook(std::sync::Mutex::new(Vec::new())));
        register_cef_cookie_control_hook(cap_hook.clone());

        let r1 = make_req(
            "POST",
            "/api/privacy/clear_browsing_data",
            r#"{"range":"1h","cookies":true,"cache":false}"#,
        );
        let resp1 = handle(
            "/api/privacy/clear_browsing_data",
            &r1,
            &empty,
            &reloaded,
            None,
        )
        .expect("clear 1h");
        assert_eq!(resp1.status, "200 OK");

        let r2 = make_req(
            "POST",
            "/api/privacy/clear_browsing_data",
            r#"{"range":"all","cookies":true,"cache":true}"#,
        );
        let resp2 = handle(
            "/api/privacy/clear_browsing_data",
            &r2,
            &empty,
            &reloaded,
            None,
        )
        .expect("clear all");
        assert_eq!(resp2.status, "200 OK");
        clear_cef_cookie_control_hook();

        let calls = cap_hook.0.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert!(calls[0].0 && !calls[0].1 && calls[0].2.is_some());
        assert!(calls[1].0 && calls[1].1 && calls[1].2.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
