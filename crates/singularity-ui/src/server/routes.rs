use super::*;

fn validate_safe_local_extension_path(raw: &str) -> Result<PathBuf, &'static str> {
    validate_safe_local_path(
        raw,
        LocalPathPolicy {
            trim_whitespace: true,
            strip_quotes: true,
            reject_win_wildcards: false,
            check_file_uri_host: true,
            target: LocalPathTarget::ExistingAny,
        },
    )
}

fn validate_safe_download_dir(raw: &str) -> Result<String, &'static str> {
    let canon = validate_safe_local_path(
        raw,
        LocalPathPolicy {
            trim_whitespace: true,
            strip_quotes: true,
            reject_win_wildcards: false,
            check_file_uri_host: false,
            target: LocalPathTarget::DirCreateIfMissing,
        },
    )?;
    let canon_str = canon.to_string_lossy();
    let clean = canon_str.strip_prefix("\\\\?\\").unwrap_or(&canon_str);
    Ok(clean.to_string())
}

fn sanitize_auto_open_safe_extensions(arr: &[serde_json::Value]) -> Vec<String> {
    let mut out = Vec::with_capacity(arr.len().min(32));
    for item in arr.iter().take(64) {
        let Some(raw) = item.as_str() else {
            continue;
        };
        let ext = raw.trim().trim_start_matches('.').to_ascii_lowercase();
        if ext.is_empty()
            || ext.len() > 24
            || !singularity_core::is_safe_auto_open_extension(&ext)
        {
            continue;
        }
        if !out.contains(&ext) {
            out.push(ext);
            if out.len() >= 32 {
                break;
            }
        }
    }
    out
}

const PROFILE_MULLVAD_BYPASS_RULE_NOTE: &str = "profile_mullvad_bypass";

fn json_ok_err(status: &'static str, msg: &str) -> HttpResponse {
    #[derive(Serialize)]
    struct JsonOkErr<'a> {
        ok: bool,
        error: &'a str,
    }
    HttpResponse::json_serialize(status, &JsonOkErr { ok: false, error: msg })
}

/// Normalizes and validates a domain or HTTP(S) URL into a lowercase canonical hostname
/// (e.g. `"https://www.Netflix.com/watch/1"` -> `"netflix.com"`).
/// When `strict_vpn_bypass` is `true`, rejects `.onion`, loopback/LAN/local TLDs, and ALL
/// IP literals (including POSIX/WHATWG hex/octal/decimal forms like `0x7f.0x0.0x0.0x1`) so
/// Mullvad split-tunnel bypass can never weaken `.onion` isolation or RFC1918 kill-switch enforcement.
pub(crate) fn normalize_safe_domain(raw: &str, strict_vpn_bypass: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || trimmed.contains('*')
    {
        return None;
    }

    let without_scheme = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return None;
        }
        rest
    } else {
        trimmed
    };

    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme)
        .trim();
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('[')
        || authority.contains(']')
    {
        return None;
    }

    let host_part = if let Some((h, port)) = authority.split_once(':') {
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().ok().filter(|&p| p > 0).is_none()
        {
            return None;
        }
        h
    } else {
        authority
    };

    let mut host = host_part.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.contains("..") {
        return None;
    }

    if host.starts_with("www.") && host[4..].contains('.') {
        host.drain(..4);
    }

    if !strict_vpn_bypass && host == "localhost" {
        return Some(host);
    }

    let is_hex_label = |part: &str| {
        part.strip_prefix("0x")
            .or_else(|| part.strip_prefix("0X"))
            .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
    };

    if strict_vpn_bypass {
        if host == "localhost"
            || host == "ip6-localhost"
            || host == "ip6-loopback"
            || host.parse::<IpAddr>().is_ok()
            || singularity_net_mullvad::killswitch::parse_any_ip_representation(&host).is_some()
        {
            return None;
        }
        // Fail closed on any dotted host whose labels are all numeric/octal/hex (e.g. `0x7f.0x0.0x0.0x1`,
        // `127.0.0.0x1`, `10.0.0.0x1`) so POSIX/WHATWG IPv4 literals can never bypass VPN rules.
        let all_numeric_or_hex = host.split('.').all(|part| {
            !part.is_empty() && (part.bytes().all(|b| b.is_ascii_digit()) || is_hex_label(part))
        });
        if all_numeric_or_hex {
            return None;
        }
    }

    if !host.contains('.') {
        return None;
    }

    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return None;
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        last_label = label;
    }

    if strict_vpn_bypass
        && (last_label.len() < 2
            || last_label.bytes().all(|b| b.is_ascii_digit())
            || is_hex_label(last_label)
            || matches!(
                last_label,
                "onion" | "local" | "localhost" | "internal" | "lan" | "home" | "arpa"
            ))
    {
        return None;
    }

    Some(host)
}

fn sanitize_domain_list(arr: &[serde_json::Value], strict_vpn_bypass: bool) -> Vec<String> {
    let mut out = Vec::with_capacity(arr.len().min(64));
    for item in arr.iter().take(512) {
        let Some(raw) = item.as_str() else {
            continue;
        };
        let Some(norm) = normalize_safe_domain(raw, strict_vpn_bypass) else {
            continue;
        };
        if !out.iter().any(|existing: &String| existing.eq_ignore_ascii_case(&norm)) {
            out.push(norm);
            if out.len() >= 256 {
                break;
            }
        }
    }
    out
}

fn validate_ignored_update_version(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err("Invalid ignored_update_version format.");
    }
    Ok(trimmed.to_string())
}

fn sync_mullvad_bypass_rules(shell: &mut SingularityBrowserShell, removed_domain: Option<&str>) {
    let mut rules: Vec<singularity_net_mullvad::SplitTunnelRule> = shell
        .core
        .mullvad_vpn
        .split_tunnel_domain_rules()
        .iter()
        .filter(|r| {
            if r.note.as_deref() == Some(PROFILE_MULLVAD_BYPASS_RULE_NOTE) {
                return false;
            }
            if let Some(rem) = removed_domain {
                if r.target == singularity_net_mullvad::SplitTunnelTarget::BypassDirect
                    && r.pattern.eq_ignore_ascii_case(rem)
                {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect();

    let mut clean_domains = Vec::with_capacity(shell.roaming.profile.mullvad_bypass_domains.len());
    for dom in &shell.roaming.profile.mullvad_bypass_domains {
        if let Some(norm) = normalize_safe_domain(dom, true) {
            if !clean_domains.iter().any(|d: &String| d.eq_ignore_ascii_case(&norm)) {
                clean_domains.push(norm.clone());
            }
            let already = rules.iter().any(|r| {
                r.target == singularity_net_mullvad::SplitTunnelTarget::BypassDirect
                    && r.pattern.eq_ignore_ascii_case(&norm)
            });
            if !already {
                rules.push(
                    singularity_net_mullvad::SplitTunnelRule::bypass_direct(norm)
                        .with_note(PROFILE_MULLVAD_BYPASS_RULE_NOTE),
                );
            }
        }
    }
    shell.core.mullvad_vpn.set_split_tunnel_domain_rules(rules);

    // Keep linked local Mullvad SOCKS5h proxy bypass list synchronized as well.
    if shell.roaming.profile.mullvad_linked {
        if let Some(existing_proxy) = shell.core.mullvad_vpn.get_proxy_config("default").cloned() {
            if matches!(
                existing_proxy.mode,
                singularity_net_mullvad::ProxyMode::Manual { .. }
            ) {
                let mut updated = existing_proxy;
                let mut bypass = Vec::with_capacity(4 + clean_domains.len() * 2);
                bypass.extend(
                    ["localhost", "127.0.0.1", "::1", "<local>"]
                        .into_iter()
                        .map(String::from),
                );
                for dom in &clean_domains {
                    bypass.push(dom.clone());
                    bypass.push(format!("*.{}", dom));
                }
                updated.bypass_list = bypass;
                shell.core.mullvad_vpn.set_proxy_config("default", updated);
            }
        }
    }
}

fn sync_adblock_disabled_domains(shell: &mut SingularityBrowserShell, prev_disabled: &[String]) {
    let current = &shell.roaming.profile.adblock_disabled_domains;
    for old_dom in prev_disabled {
        if !current.iter().any(|d| d.eq_ignore_ascii_case(old_dom)) {
            let mut pol = shell.core.adblocker.get_site_policy(old_dom);
            pol.adblock_level = singularity_core::AdblockLevel::Standard;
            shell.core.adblocker.set_site_policy(old_dom, pol);
        }
    }
    for dom in current {
        let mut pol = shell.core.adblocker.get_site_policy(dom);
        pol.adblock_level = singularity_core::AdblockLevel::Off;
        shell.core.adblocker.set_site_policy(dom, pol);
    }
    crate::adblock_cache::invalidate();
    #[cfg(target_os = "windows")]
    crate::cef_runtime::invalidate_adblock_disabled_domains_cache();
}

fn effective_download_dir_cow(shell: &SingularityBrowserShell) -> std::borrow::Cow<'_, str> {
    if let Some(ref custom) = shell.roaming.profile.download_dir {
        let t = custom.trim();
        if !t.is_empty() {
            return std::borrow::Cow::Borrowed(t);
        }
    }
    std::borrow::Cow::Owned(resolve_downloads_dir().to_string_lossy().into_owned())
}

/// The bare value the UI compares against (`"true"`, `"always"`, `"8"`). Serializing the enum
/// itself yields a tagged object, which the UI reads as `false` for every switch.
fn setting_value_raw(value: &SettingValue) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    match value {
        SettingValue::Bool(b) => Cow::Borrowed(if *b { "true" } else { "false" }),
        SettingValue::Int(i) => Cow::Owned(i.to_string()),
        SettingValue::Float(f) => Cow::Owned(format!("{f:.2}")),
        SettingValue::Text(s) | SettingValue::ColorHex(s) => Cow::Borrowed(s.as_str()),
    }
}

/// Preferences the UI needs before its first paint, as bare values.
fn boot_settings_map(
    entries: &[singularity_settings_registry::SettingEntry],
) -> std::collections::BTreeMap<String, String> {
    entries
        .iter()
        // The sidebar remembers its own state per window. An untouched default must not force it
        // open at every launch.
        .filter(|e| {
            e.is_modified()
                || !matches!(
                    e.key.as_str(),
                    "ui.sidebar.enabled" | "ui.sidebar.auto_hide_enabled"
                )
        })
        .filter(|e| {
            ["ui.", "omnibox.", "bookmarks.", "performance."]
                .iter()
                .any(|prefix| e.key.starts_with(prefix))
        })
        .map(|e| (e.key.clone(), setting_value_raw(&e.current_value).into_owned()))
        .collect()
}

fn effective_download_dir_str(shell: &SingularityBrowserShell) -> String {
    effective_download_dir_cow(shell).into_owned()
}

fn sync_download_manager_dir(shell: &mut SingularityBrowserShell) {
    let eff_dir = effective_download_dir_str(shell);
    shell.rebuild_download_manager_with_dir(&eff_dir);
}

fn detect_local_mullvad_vpn_cross_platform() -> (bool, Option<String>) {
    #[cfg(target_os = "windows")]
    {
        super::win32_native::detect_local_mullvad_vpn()
    }
    #[cfg(not(target_os = "windows"))]
    {
        for candidate in [
            "/usr/bin/mullvad",
            "/usr/local/bin/mullvad",
            "/Applications/Mullvad VPN.app/Contents/Resources/mullvad",
        ] {
            if std::path::Path::new(candidate).is_file() {
                return (true, Some(candidate.to_string()));
            }
        }
        (false, None)
    }
}

/// 30s TTL cache over `detect_local_mullvad_vpn_cross_platform()` so `/api/state` avoids
/// repeated filesystem probes on every state revision.
fn detect_local_mullvad_vpn_cached() -> (bool, Option<String>) {
    const MULLVAD_DETECT_TTL: Duration = Duration::from_secs(30);
    type MullvadDetectCacheEntry = (Instant, bool, Option<String>);
    static CACHE: OnceLock<Mutex<Option<MullvadDetectCacheEntry>>> = OnceLock::new();
    let lock = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = lock.lock() {
        if let Some((ts, detected, ref path)) = *guard {
            if ts.elapsed() < MULLVAD_DETECT_TTL {
                return (detected, path.clone());
            }
        }
    }
    let (detected, path) = detect_local_mullvad_vpn_cross_platform();
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((Instant::now(), detected, path.clone()));
    }
    (detected, path)
}

/// Deduplicates imported browser tabs against `saved_tabs` (and within the incoming batch),
/// validates HTTP(S) URL authority, enforces the 150-tab ceiling, and returns ONLY the newly
/// added entries so `saved_tabs` and `imported_tabs_out` stay in exact sync.
pub(super) fn import_tabs_into_saved_tabs(
    saved_tabs: &mut Vec<SavedTabEntry>,
    incoming: Vec<browser_import::ImportedTab>,
) -> Vec<SavedTabEntry> {
    let mut imported_tabs_out: Vec<SavedTabEntry> = Vec::new();
    let mut existing_urls: std::collections::HashSet<String> =
        saved_tabs.iter().map(|t| t.url.clone()).collect();
    for t in incoming {
        if saved_tabs.len() >= 150 {
            break;
        }
        if parse_http_url_authority(&t.url).is_err() {
            continue;
        }
        if existing_urls.insert(t.url.clone()) {
            let entry = SavedTabEntry {
                title: t.title,
                url: t.url,
                media_time_sec: None,
                scroll_y: None,
                group_id: None,
                favicon_url: None,
                pinned: false,
            };
            saved_tabs.push(entry.clone());
            imported_tabs_out.push(entry);
        }
    }
    imported_tabs_out
}

type BookmarkImportResult = (usize, usize, Option<Box<dyn FnOnce() + Send>>);

/// O(N) bookmark importer shared by `/api/import/execute` and `/api/bookmarks/import-file`.
/// Deduplicates against both `roaming.profile.bookmarks` and `bookmarks_store` via `HashSet`,
/// and commits all new tree nodes in a single `import_tree_nodes` transaction (1 undo snapshot).
fn import_bookmarks_into_shell(
    shell: &mut SingularityBrowserShell,
    incoming: Vec<browser_import::ImportedBookmark>,
    id_prefix: &str,
) -> BookmarkImportResult {
    let mut existing_bms: HashSet<String> = shell
        .roaming
        .profile
        .bookmarks
        .iter()
        .map(|b| crate::bookmarks_store::canonicalize_bookmark_url(&b.url))
        .collect();
    let mut existing_store_urls: HashSet<String> = shell
        .bookmarks_store
        .search("")
        .into_iter()
        .filter(|n| n.kind == crate::bookmarks_store::BookmarkNodeKind::Url)
        .filter_map(|n| n.url.as_deref())
        .map(crate::bookmarks_store::canonicalize_bookmark_url)
        .filter(|c| !c.is_empty())
        .collect();

    let ts = unix_now();
    let mut imported_count = 0usize;
    let mut skipped_duplicates = 0usize;
    let remaining_cap = 2000usize.saturating_sub(shell.roaming.profile.bookmarks.len());
    let mut tree_nodes: Vec<crate::bookmarks_store::BookmarkTreeNode> =
        Vec::with_capacity(incoming.len().min(remaining_cap));

    for (i, bm) in incoming.into_iter().enumerate() {
        if shell.roaming.profile.bookmarks.len() >= 2000 {
            break;
        }
        if parse_http_url_authority(&bm.url).is_err() {
            continue;
        }
        let canon = crate::bookmarks_store::canonicalize_bookmark_url(&bm.url);
        let display_title = if bm.title.trim().is_empty() {
            bm.url.clone()
        } else {
            bm.title.trim().to_string()
        };
        if !canon.is_empty() && existing_store_urls.insert(canon.clone()) {
            tree_nodes.push(crate::bookmarks_store::BookmarkTreeNode {
                kind: crate::bookmarks_store::BookmarkNodeKind::Url,
                title: display_title.clone(),
                url: Some(bm.url.clone()),
                nickname: None,
                description: None,
                tags: Vec::new(),
                icon_only: false,
                custom_icon: None,
                created_unix: Some(ts),
                updated_unix: Some(ts),
                is_bookmark_bar: false,
                children: Vec::new(),
            });
        }
        if existing_bms.insert(canon) {
            shell.roaming.profile.bookmarks.push(BookmarkEntry {
                id: format!("{}-{}-{}", id_prefix, ts, i),
                title: display_title,
                url: bm.url,
            });
            imported_count += 1;
        } else {
            skipped_duplicates += 1;
        }
    }

    let mut bm_saver: Option<Box<dyn FnOnce() + Send>> = None;
    if !tree_nodes.is_empty() {
        if let Ok(added) = shell.bookmarks_store.import_tree_nodes(
            &tree_nodes,
            crate::bookmarks_store::ROOT_BOOKMARK_BAR,
            ts,
        ) {
            if added > 0 {
                bm_saver = Some(Box::new(shell.take_bookmarks_store_saver()));
            }
        }
    }
    (imported_count, skipped_duplicates, bm_saver)
}

/// Atomically persists `sessions/<wid>.json`, `sessions/<wid>.json.bak`, and
/// `sessions/crash_checkpoint.json` outside `shell_mutex`, serialized per `ServerConfig` so
/// concurrent `save_tabs` calls never overwrite newer snapshots with stale ones.
fn persist_window_session_and_checkpoint_off_lock(
    cfg: &ServerConfig,
    sessions_dir: &Path,
    wid: &str,
) {
    if !is_valid_window_id(wid) {
        return;
    }
    let _persist_guard = cfg
        .session_persist_lock
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let (target_file, all_live_sessions) = match cfg.window_sessions.lock() {
        Ok(map) => {
            let pid = std::process::id();
            let now_ts = unix_now();
            let target = map
                .get(wid)
                .map(|s| crate::roaming_store::WindowSessionFile {
                    window_id: wid.to_string(),
                    pid,
                    updated_unix: now_ts,
                    active_tab_index: s
                        .active_tab_index
                        .min(s.saved_tabs.len().saturating_sub(1)),
                    tabs: s.saved_tabs.clone(),
                    tab_groups: s.saved_tab_groups.clone(),
                    geometry: s.geometry,
                    closed_while_other_live: false,
                });
            let snap: Vec<crate::roaming_store::WindowSessionFile> = map
                .iter()
                .filter(|(_, s)| !s.saved_tabs.is_empty())
                .map(|(id, s)| crate::roaming_store::WindowSessionFile {
                    window_id: id.clone(),
                    pid,
                    updated_unix: now_ts,
                    active_tab_index: s.active_tab_index,
                    tabs: s.saved_tabs.clone(),
                    tab_groups: s.saved_tab_groups.clone(),
                    geometry: s.geometry,
                    closed_while_other_live: false,
                })
                .collect();
            (target, snap)
        }
        Err(_) => (None, Vec::new()),
    };

    let Some(sess) = target_file else {
        return;
    };
    let _ = std::fs::create_dir_all(sessions_dir);
    let path = sessions_dir.join(format!("{}.json", wid));
    let mut bytes = Vec::with_capacity(256 + sess.tabs.len() * 192 + sess.tab_groups.len() * 64);
    if serde_json::to_writer(&mut bytes, &sess).is_ok() {
        let _ = atomic_write_file_safe(&path, &bytes);
        if !sess.tabs.is_empty() {
            let _ = atomic_write_file_safe(&path.with_extension("json.bak"), &bytes);
        }
    }
    if !all_live_sessions.is_empty() {
        if let Ok(cp_bytes) = serde_json::to_vec(&all_live_sessions) {
            let _ = atomic_write_file_safe(&sessions_dir.join("crash_checkpoint.json"), &cp_bytes);
        }
    }
}

#[derive(Serialize)]
struct BookmarksBarTreeNodeDto<'a> {
    id: &'a str,
    kind: &'static str,
    title: &'a str,
    url: Option<&'a str>,
    icon_only: bool,
    children: Vec<BookmarksBarTreeNodeDto<'a>>,
}

fn build_bookmarks_subtree_dto<'a>(
    store: &'a crate::bookmarks_store::BookmarksStore,
    parent_id: &str,
    depth: usize,
) -> Vec<BookmarksBarTreeNodeDto<'a>> {
    if depth >= 12 {
        return Vec::new();
    }
    let children = store.children_of(parent_id);
    if children.is_empty() {
        return Vec::new();
    }
    let mut folders = Vec::with_capacity(children.len());
    let mut others = Vec::with_capacity(children.len());
    for node in children {
        match node.kind {
            crate::bookmarks_store::BookmarkNodeKind::Folder => {
                folders.push(BookmarksBarTreeNodeDto {
                    id: node.id.as_str(),
                    kind: "folder",
                    title: node.title.as_str(),
                    url: None,
                    icon_only: node.icon_only,
                    children: build_bookmarks_subtree_dto(store, &node.id, depth + 1),
                });
            }
            crate::bookmarks_store::BookmarkNodeKind::Url => {
                others.push(BookmarksBarTreeNodeDto {
                    id: node.id.as_str(),
                    kind: "url",
                    title: node.title.as_str(),
                    url: node.url.as_deref(),
                    icon_only: node.icon_only,
                    children: Vec::new(),
                });
            }
            crate::bookmarks_store::BookmarkNodeKind::Separator => {
                others.push(BookmarksBarTreeNodeDto {
                    id: node.id.as_str(),
                    kind: "separator",
                    title: node.title.as_str(),
                    url: None,
                    icon_only: false,
                    children: Vec::new(),
                });
            }
        }
    }
    // Place folders first on the left of the bookmarks bar / submenu, followed by links & separators.
    if folders.is_empty() {
        others
    } else {
        folders.extend(others);
        folders
    }
}

fn build_bookmarks_bar_tree<'a>(
    store: &'a crate::bookmarks_store::BookmarksStore,
    fallback_bookmarks: &'a [BookmarkEntry],
) -> Vec<BookmarksBarTreeNodeDto<'a>> {
    let mut items = build_bookmarks_subtree_dto(store, crate::bookmarks_store::ROOT_BOOKMARK_BAR, 0);
    if items.is_empty() && !fallback_bookmarks.is_empty() {
        items.reserve(fallback_bookmarks.len());
        for bm in fallback_bookmarks {
            items.push(BookmarksBarTreeNodeDto {
                id: bm.id.as_str(),
                kind: "url",
                title: bm.title.as_str(),
                url: Some(bm.url.as_str()),
                icon_only: false,
                children: Vec::new(),
            });
        }
    }
    items
}

fn sanitize_startup_urls(arr: &[serde_json::Value]) -> Result<Vec<String>, &'static str> {
    let mut out: Vec<String> = Vec::with_capacity(arr.len().min(20));
    for item in arr {
        let Some(raw) = item.as_str() else {
            return Err("Invalid startup_urls entry: expected string.");
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > 2048
            || trimmed
                .chars()
                .any(|c| c.is_control() || c.is_ascii_whitespace())
        {
            return Err("Invalid startup URL: must be <= 2048 chars with no whitespace or control characters.");
        }
        let rest = if trimmed.len() > 8
            && trimmed
                .as_bytes()
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
        {
            &trimmed[8..]
        } else if trimmed.len() > 7
            && trimmed
                .as_bytes()
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
        {
            &trimmed[7..]
        } else {
            return Err("Invalid startup URL: only http:// and https:// URLs are allowed.");
        };
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        if host.is_empty() || !host.bytes().any(|b| b.is_ascii_alphanumeric()) {
            return Err("Invalid startup URL: missing host.");
        }
        if !out.iter().any(|u| u == trimmed) {
            out.push(trimmed.to_string());
            if out.len() >= 20 {
                break;
            }
        }
    }
    Ok(out)
}

fn sync_omnibox_default_engine(shell: &mut SingularityBrowserShell, eng: &str, is_private: bool) {
    let trimmed = eng.trim();
    if trimmed.is_empty() {
        return;
    }
    let resolved = if shell.omnibox.search_engines.get_engine(trimmed).is_some() {
        trimmed
    } else if trimmed.eq_ignore_ascii_case("ddg")
        && shell
            .omnibox
            .search_engines
            .get_engine("duckduckgo")
            .is_some()
    {
        "duckduckgo"
    } else {
        return;
    };
    if shell
        .omnibox
        .search_engines
        .set_default_engine(resolved, is_private)
        .is_ok()
    {
        let _ = shell.save_search_engines();
    }
}

struct ValidatedExtendedProfilePrefs {
    download_dir: Option<Option<String>>,
    ignored_update_version: Option<String>,
    private_search_engine: Option<String>,
    startup_mode: Option<String>,
    startup_urls: Option<Vec<String>>,
}

/// Validates all fallible profile preference fields BEFORE acquiring `shell_mutex` or mutating
/// any in-memory state, guaranteeing atomic 400 Bad Request rejection with zero partial updates.
fn validate_extended_profile_prefs(
    body: &serde_json::Value,
) -> Result<ValidatedExtendedProfilePrefs, &'static str> {
    let download_dir = if let Some(dl_val) = body.get("download_dir") {
        if dl_val.is_null() {
            Some(None)
        } else if let Some(raw_dir) = dl_val.as_str() {
            if raw_dir.trim().is_empty() {
                Some(None)
            } else {
                Some(Some(validate_safe_download_dir(raw_dir)?))
            }
        } else {
            None
        }
    } else {
        None
    };

    let ignored_update_version = if let Some(iv) = body.get("ignored_update_version") {
        if iv.is_null() {
            Some(String::new())
        } else if let Some(raw) = iv.as_str() {
            Some(validate_ignored_update_version(raw)?)
        } else {
            None
        }
    } else {
        None
    };

    let private_search_engine = if let Some(pse) = body.get("private_search_engine") {
        if pse.is_null() {
            Some(String::new())
        } else if let Some(raw) = pse.as_str() {
            let clean = raw.trim();
            if clean.len() > 64 || clean.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err("Invalid private_search_engine identifier.");
            }
            Some(clean.to_string())
        } else {
            None
        }
    } else {
        None
    };

    let startup_mode = if let Some(mode_val) = body.get("startup_mode") {
        let Some(mode) = mode_val.as_str() else {
            return Err("Invalid startup_mode; expected ntp, restore, or specific_urls.");
        };
        if !matches!(mode, "ntp" | "restore" | "specific_urls") {
            return Err("Invalid startup_mode; expected ntp, restore, or specific_urls.");
        }
        Some(mode.to_string())
    } else {
        None
    };

    let startup_urls = if let Some(urls_val) = body.get("startup_urls") {
        let Some(arr) = urls_val.as_array() else {
            return Err("Invalid startup_urls; expected JSON array.");
        };
        Some(sanitize_startup_urls(arr)?)
    } else {
        None
    };

    Ok(ValidatedExtendedProfilePrefs {
        download_dir,
        ignored_update_version,
        private_search_engine,
        startup_mode,
        startup_urls,
    })
}

fn apply_common_profile_prefs(
    body: &serde_json::Value,
    validated: ValidatedExtendedProfilePrefs,
    shell: &mut SingularityBrowserShell,
    sync_omnibox_engine: bool,
) {
    if let Some(lang) = body.get("language").and_then(|v| v.as_str()) {
        if is_valid_language(lang) {
            shell.roaming.profile.language = lang.to_string();
        }
    }
    if let Some(eng) = body.get("engine").and_then(|v| v.as_str()) {
        let clean = eng.trim();
        if !clean.is_empty() && clean.len() <= 64 && !clean.chars().any(|c| c.is_control()) {
            shell.roaming.profile.default_search_engine = clean.to_string();
            if sync_omnibox_engine {
                sync_omnibox_default_engine(shell, clean, false);
            }
        }
    }
    if let Some(theme) = body.get("theme_id").and_then(|v| v.as_str()) {
        if is_valid_theme_id(theme) {
            shell.roaming.profile.theme_id = theme.to_string();
        }
    }
    if let Some(mode) = body.get("tab_unload_mode").and_then(|v| v.as_str()) {
        if matches!(mode, "low" | "medium" | "hard" | "custom") {
            shell.roaming.profile.tab_unload_mode = mode.to_string();
        }
    }
    if let Some(mins) = body.get("tab_unload_custom_minutes").and_then(|v| v.as_u64()) {
        shell.roaming.profile.tab_unload_custom_minutes = mins.clamp(1, 43_200);
    }
    apply_extended_profile_prefs(body, validated, shell);
}

fn apply_extended_profile_prefs(
    body: &serde_json::Value,
    validated: ValidatedExtendedProfilePrefs,
    shell: &mut SingularityBrowserShell,
) {
    if let Some(next_dl) = validated.download_dir {
        shell.roaming.profile.download_dir = next_dl;
        sync_download_manager_dir(shell);
    }
    if let Some(ask) = body.get("ask_where_to_save").and_then(|v| v.as_bool()) {
        shell.roaming.profile.ask_where_to_save = ask;
    }
    if let Some(prism_on) = body
        .get("prism_download_manager_enabled")
        .and_then(|v| v.as_bool())
    {
        shell.roaming.profile.prism_download_manager_enabled = prism_on;
    }
    if let Some(arr) = body
        .get("auto_open_safe_extensions")
        .and_then(|v| v.as_array())
    {
        shell.roaming.profile.auto_open_safe_extensions = sanitize_auto_open_safe_extensions(arr);
    }
    if let Some(sm) = body.get("surface_mode").and_then(|v| v.as_str()) {
        if crate::roaming_store::is_valid_surface_mode(sm) {
            shell.roaming.profile.surface_mode = sm.to_string();
        }
    }
    let mut power_pref_changed = false;
    if let Some(ps) = body.get("power_saver_mode").and_then(|v| v.as_bool()) {
        shell.roaming.profile.power_saver_mode = ps;
        power_pref_changed = true;
    }
    if let Some(pol_raw) = body.get("power_saver_policy").and_then(|v| v.as_str()) {
        if let Some(pol) = singularity_core::EnergySaverActivationPolicy::from_key(pol_raw) {
            shell.roaming.profile.power_saver_policy = pol.as_key();
            power_pref_changed = true;
        }
    }
    if power_pref_changed {
        shell.sync_power_saver_runtime();
    }
    if let Some(ml) = body.get("mullvad_linked").and_then(|v| v.as_bool()) {
        shell.roaming.profile.mullvad_linked = ml;
    }
    if let Some(iv) = validated.ignored_update_version {
        shell.roaming.profile.ignored_update_version = iv;
    }
    if let Some(pse) = validated.private_search_engine {
        shell.roaming.profile.private_search_engine = pse.clone();
        if !pse.is_empty() {
            sync_omnibox_default_engine(shell, &pse, true);
        }
    }
    if let Some(mode) = validated.startup_mode {
        shell.roaming.profile.restore_session = mode == "restore";
        shell.roaming.profile.startup_mode = mode;
    }
    if let Some(urls) = validated.startup_urls {
        shell.roaming.profile.startup_urls = urls;
    }
    if let Some(arr) = body
        .get("adblock_disabled_domains")
        .and_then(|v| v.as_array())
    {
        let prev = shell.roaming.profile.adblock_disabled_domains.clone();
        shell.roaming.profile.adblock_disabled_domains = sanitize_domain_list(arr, false);
        sync_adblock_disabled_domains(shell, &prev);
    }
    if let Some(arr) = body
        .get("mullvad_bypass_domains")
        .and_then(|v| v.as_array())
    {
        shell.roaming.profile.mullvad_bypass_domains = sanitize_domain_list(arr, true);
        sync_mullvad_bypass_rules(shell, None);
    }
    shell.apply_profile_to_settings();
    if body.get("download_dir").is_some() || body.get("ask_where_to_save").is_some() {
        if let Ok(toml_str) = shell.core.settings.export_toml(true) {
            let _ = shell.roaming.save_settings_toml(&toml_str);
        }
    }
}

fn ensure_download_fs_hooks_registered() {
    #[cfg(target_os = "windows")]
    {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            crate::api_v3::register_download_fs_hooks(
                Arc::new(|path, allowed_dirs, tracked_paths| {
                    super::win32_native::open_download_file(path, allowed_dirs, tracked_paths)
                }),
                Arc::new(|path, allowed_dirs, tracked_paths| {
                    super::win32_native::reveal_download_in_explorer_with_allowed(
                        path,
                        allowed_dirs,
                        tracked_paths,
                    )
                }),
                Arc::new(super::win32_native::open_downloads_folder),
            );
        });
    }
}

pub(crate) fn handle_bookmarks_add(
    req: &ParsedHttpRequest,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> HttpResponse {
    let body = match require_post_json(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let is_folder = body
        .get("is_folder")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let kind = if is_folder {
        crate::bookmarks_store::BookmarkNodeKind::Folder
    } else {
        match body.get("kind").and_then(|v| v.as_str()).unwrap_or("url") {
            "folder" => crate::bookmarks_store::BookmarkNodeKind::Folder,
            "separator" => crate::bookmarks_store::BookmarkNodeKind::Separator,
            _ => crate::bookmarks_store::BookmarkNodeKind::Url,
        }
    };
    let has_v3_fields = is_folder
        || body.get("parent_id").is_some()
        || body.get("folder_id").is_some()
        || body.get("tags").is_some()
        || body.get("kind").is_some()
        || body.get("nickname").is_some()
        || body.get("description").is_some()
        || body.get("position").is_some();
    let parent_id = body
        .get("parent_id")
        .or_else(|| body.get("folder_id"))
        .and_then(|v| v.as_str())
        .unwrap_or(crate::bookmarks_store::ROOT_BOOKMARK_BAR)
        .to_string();
    let raw_title = body.get("title").and_then(|v| v.as_str()).unwrap_or("");
    let raw_url = body.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();
    let url = if kind == crate::bookmarks_store::BookmarkNodeKind::Url
        && !raw_url.is_empty()
        && !(raw_url.len() >= 7 && raw_url.as_bytes()[..7].eq_ignore_ascii_case(b"http://"))
        && !(raw_url.len() >= 8 && raw_url.as_bytes()[..8].eq_ignore_ascii_case(b"https://"))
    {
        format!("https://{}", raw_url)
    } else {
        raw_url.to_string()
    };
    if kind == crate::bookmarks_store::BookmarkNodeKind::Url
        && parse_http_url_authority(&url).is_err()
    {
        if has_v3_fields {
            return json_ok_err("400 Bad Request", "Invalid bookmark URL");
        }
        let bookmarks = {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            shell.roaming.profile.bookmarks.clone()
        };
        #[derive(Serialize)]
        struct ErrBookmarksResp {
            ok: bool,
            bookmarks: Vec<BookmarkEntry>,
        }
        return HttpResponse::json_serialize(
            "200 OK",
            &ErrBookmarksResp {
                ok: false,
                bookmarks,
            },
        );
    }
    let display_title = if raw_title.trim().is_empty() && !url.is_empty() {
        url.clone()
    } else {
        raw_title.trim().to_string()
    };
    let input = crate::bookmarks_store::NewBookmarkNode {
        parent_id,
        position: body
            .get("position")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize),
        kind,
        title: display_title.clone(),
        url: if kind == crate::bookmarks_store::BookmarkNodeKind::Url {
            Some(url.clone())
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
    let res = {
        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
        match shell.bookmarks_store.add_node(input, unix_now()) {
            Ok(node_id) => {
                let save_bm = shell.take_bookmarks_store_saver();
                if kind == crate::bookmarks_store::BookmarkNodeKind::Url
                    && !shell.roaming.profile.bookmarks.iter().any(|b| b.url == url)
                {
                    shell.roaming.profile.bookmarks.push(BookmarkEntry {
                        id: node_id.clone(),
                        title: display_title,
                        url,
                    });
                    shell.roaming.schedule_save_profile();
                }
                Ok((node_id, shell.roaming.profile.bookmarks.clone(), save_bm))
            }
            Err(e) => Err(e.to_string()),
        }
    };
    match res {
        Ok((node_id, bookmarks, save_bm)) => {
            save_bm();
            #[derive(Serialize)]
            struct AddBookmarkResp {
                ok: bool,
                id: String,
                bookmarks: Vec<BookmarkEntry>,
            }
            HttpResponse::json_serialize(
                "200 OK",
                &AddBookmarkResp {
                    ok: true,
                    id: node_id,
                    bookmarks,
                },
            )
        }
        Err(e) => json_ok_err("400 Bad Request", &e),
    }
}

pub(crate) fn handle_bookmarks_delete(
    req: &ParsedHttpRequest,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> HttpResponse {
    fn collect_subtree_ids_and_urls(
        store: &crate::bookmarks_store::BookmarksStore,
        node_id: &str,
        depth: usize,
        ids: &mut HashSet<String>,
        urls: &mut HashSet<String>,
    ) {
        if depth > 64 || !ids.insert(node_id.to_string()) {
            return;
        }
        if let Some(node) = store.get_node(node_id) {
            if let Some(ref u) = node.url {
                urls.insert(u.clone());
            }
            if node.kind == crate::bookmarks_store::BookmarkNodeKind::Folder {
                for child in store.children_of(node_id) {
                    collect_subtree_ids_and_urls(store, &child.id, depth + 1, ids, urls);
                }
            }
        }
    }

    let body = match require_post_json(req) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
    let (bookmarks, save_bm_opt) = {
        let mut shell = lock_recover(shell_mutex);
        if id.is_empty() {
            (shell.roaming.profile.bookmarks.clone(), None)
        } else {
            let mut deleted_ids = HashSet::new();
            let mut deleted_urls = HashSet::new();
            collect_subtree_ids_and_urls(
                &shell.bookmarks_store,
                id,
                0,
                &mut deleted_ids,
                &mut deleted_urls,
            );
            let prof_url = shell
                .roaming
                .profile
                .bookmarks
                .iter()
                .find(|b| b.id == id)
                .map(|b| b.url.clone());
            let now = unix_now();
            let mut save_bm = None;
            if shell.bookmarks_store.soft_delete(id, now).is_ok() {
                save_bm = Some(shell.take_bookmarks_store_saver());
            } else if let Some(ref u) = prof_url {
                let matching_ids: Vec<String> = shell
                    .bookmarks_store
                    .search(u)
                    .into_iter()
                    .filter(|n| n.url.as_deref() == Some(u.as_str()))
                    .map(|n| n.id.clone())
                    .collect();
                if !matching_ids.is_empty() {
                    for nid in matching_ids {
                        let _ = shell.bookmarks_store.soft_delete(&nid, now);
                    }
                    save_bm = Some(shell.take_bookmarks_store_saver());
                }
            }
            let shell_inner = &mut *shell;
            let store_ref = &shell_inner.bookmarks_store;
            shell_inner.roaming.profile.bookmarks.retain(|b| {
                !deleted_ids.contains(&b.id)
                    && !(deleted_urls.contains(&b.url) && !store_ref.has_canonical_url(&b.url))
            });
            shell.roaming.schedule_save_profile();
            (shell.roaming.profile.bookmarks.clone(), save_bm)
        }
    };
    if let Some(save_bm) = save_bm_opt {
        save_bm();
    }
    #[derive(Serialize)]
    struct DeleteBookmarkResp {
        ok: bool,
        bookmarks: Vec<BookmarkEntry>,
    }
    HttpResponse::json_serialize(
        "200 OK",
        &DeleteBookmarkResp {
            ok: true,
            bookmarks,
        },
    )
}

pub(super) fn dispatch_http_request(
    req: &ParsedHttpRequest,
    cfg: &ServerConfig,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> HttpResponse {
    // 1. Strict Host header verification (blocks DNS rebinding attacks)
    let Some(host_hdr) = req.headers.get("host") else {
        return HttpResponse::text("400 Bad Request", "Missing Host header");
    };
    if !cfg.is_valid_host(host_hdr) {
        return HttpResponse::text("403 Forbidden", "Invalid Host header");
    }

    // 2. Reject cross-origin requests and non-same-origin fetches (blocks CSRF & localhost cross-port exfiltration).
    // Local `file://` ephemeral bootstrap forms on `/` send `Origin: null` and `Sec-Fetch-Site: cross-site`,
    // which are strictly gated by the one-time 192-bit CSPRNG bootstrap nonce below.
    let is_root_bootstrap = matches!(req.path.as_str(), "/" | "/index.html" | "/popover");
    if let Some(origin) = req.headers.get("origin") {
        let allow_null_bootstrap = is_root_bootstrap && origin.trim().eq_ignore_ascii_case("null");
        if !allow_null_bootstrap && !cfg.is_valid_origin(origin) {
            return HttpResponse::text("403 Forbidden", "Cross-origin request denied");
        }
    }
    if let Some(sfs) = req.headers.get("sec-fetch-site") {
        let s = sfs.trim();
        let allow_file_nav = is_root_bootstrap && s.eq_ignore_ascii_case("cross-site");
        if !allow_file_nav
            && !s.eq_ignore_ascii_case("same-origin")
            && !s.eq_ignore_ascii_case("none")
        {
            return HttpResponse::text("403 Forbidden", "Cross-site or cross-port fetch denied");
        }
    }

    // 3. Static shell HTML, icons, cross-window tab transfer & sandboxed web proxy
    match req.path.as_str() {
        "/"
        | "/index.html"
        | "/popover"
        | "/assets/styles.css"
        | "/assets/app.js"
        | "/api/logo.png"
        | "/api/favicon"
        | "/api/tab_snapshot"
        | "/api/extensions/icon"
        | "/api/local_media"
        | "/api/web_proxy"
        | "/api/window/adopt_tab" => {
            return dispatch_static_routes(req, cfg, shell_mutex);
        }
        p if p == "/browser" || p.starts_with("/browser/") => {
            return dispatch_static_routes(req, cfg, shell_mutex);
        }
        _ => {}
    }

    // 4. All remaining `/api/*` endpoints REQUIRE the per-session constant-time IPC token
    if !cfg.verify_token(req.headers.get("x-singularity-token").map(String::as_str)) {
        return HttpResponse::json_bytes(
            "403 Forbidden",
            b"{\"error\":\"Missing or invalid Singularity IPC token.\"}",
        );
    }

    let params = parse_query_params(&req.query);

    let resp = dispatch_state_and_profile_routes(req, &params, cfg, shell_mutex)
        .or_else(|| dispatch_extensions_and_browsing_routes(req, cfg, shell_mutex))
        .or_else(|| dispatch_tokens_and_settings_routes(req, &params, cfg, shell_mutex))
        .or_else(|| dispatch_mullvad_and_adblock_routes(req, shell_mutex))
        .or_else(|| dispatch_vault_and_misc_routes(req, &params, cfg, shell_mutex))
        .or_else(|| {
            ensure_download_fs_hooks_registered();
            crate::api_v3::try_handle_v3_route_with_config(req, &params, shell_mutex, Some(cfg))
        })
        .unwrap_or_else(|| HttpResponse::text("404 Not Found", "Not Found"));

    // Invalidate cached extension list & bump state rev ONLY AFTER a mutating POST succeeds
    // on a route that actually changes `/api/state` fields, preventing concurrent
    // `GET /api/state?rev=N` pollers from observing `N+1` with stale state or unnecessary busts.
    if req.method == "POST" && resp.status.starts_with("200 ") {
        if req.path.starts_with("/api/extensions/") {
            extensions::invalidate_extensions_cache();
        }
        if req.path.starts_with("/api/bookmarks/")
            || req.path.starts_with("/api/history/")
            || req.path.starts_with("/api/omnibox/engines")
            || req.path == "/api/profile/save_tabs"
            || req.path == "/api/private_browsing/set"
        {
            crate::api_v3::invalidate_omnibox_mirror();
        }
        if route_affects_state_snapshot(&req.path) {
            bump_state_revision();
        }
    }

    resp
}

fn resolve_host(
    kill_switch: &singularity_net_mullvad::AtomicSocketKillSwitch,
    host: &str,
    port: u16,
) -> bool {
    kill_switch.authorize_outbound_host_and_dns(host, port).is_ok()
}

fn schedule_preconnect_dns_warmup(
    kill_switch: Arc<singularity_net_mullvad::AtomicSocketKillSwitch>,
    host: String,
    port: u16,
) {
    struct DnsWarmupJob {
        kill_switch: Arc<singularity_net_mullvad::AtomicSocketKillSwitch>,
        host: String,
        port: u16,
    }
    const DNS_DEDUP_TTL: Duration = Duration::from_secs(30);
    const MAX_DEDUP_HOSTS: usize = 256;

    static DEDUP_MAP: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    let norm = host.to_ascii_lowercase();
    {
        let mut map = DEDUP_MAP
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if let Some(&ts) = map.get(&norm) {
            if now.saturating_duration_since(ts) < DNS_DEDUP_TTL {
                return;
            }
        }
        if map.len() >= MAX_DEDUP_HOSTS {
            map.retain(|_, ts| now.saturating_duration_since(*ts) < DNS_DEDUP_TTL);
            if map.len() >= MAX_DEDUP_HOSTS {
                return;
            }
        }
        map.insert(norm, now);
    }

    static WARMUP_TX: OnceLock<Mutex<Option<std::sync::mpsc::SyncSender<DnsWarmupJob>>>> =
        OnceLock::new();
    let slot_mutex = WARMUP_TX.get_or_init(|| Mutex::new(None));
    let tx = {
        let mut slot = lock_recover(slot_mutex);
        if let Some(ref existing) = *slot {
            existing.clone()
        } else {
            let (tx, rx) = std::sync::mpsc::sync_channel::<DnsWarmupJob>(64);
            match std::thread::Builder::new()
                .name("singularity-preconnect-dns".into())
                .stack_size(512 * 1024)
                .spawn(move || {
                    while let Ok(job) = rx.recv() {
                        let _ = resolve_host(&job.kill_switch, &job.host, job.port);
                    }
                }) {
                Ok(_) => {
                    *slot = Some(tx.clone());
                    tx
                }
                Err(err) => {
                    eprintln!(
                        "[singularity] Failed spawning singularity-preconnect-dns worker: {}",
                        err
                    );
                    return;
                }
            }
        }
    };
    if let Err(std::sync::mpsc::TrySendError::Disconnected(_)) = tx.try_send(DnsWarmupJob {
        kill_switch,
        host,
        port,
    }) {
        eprintln!("[singularity] singularity-preconnect-dns channel disconnected; resetting sender");
        *lock_recover(slot_mutex) = None;
    }
}

fn route_affects_state_snapshot(path: &str) -> bool {
    if matches!(
        path,
        "/api/profile/save_tabs"
            | "/api/preconnect"
            | "/api/clipboard/clear"
            | "/api/vault/export"
            | "/api/vault/generate_password"
            | "/api/vault/hibp"
            | "/api/vault/totp"
            | "/api/vault/check_breach"
            | "/api/shields/custom_rules"
            | "/api/shields/logger_toggle"
            | "/api/shields/threat_check"
    ) {
        return false;
    }
    const UNRELATED_PREFIXES: &[&str] = &[
        "/api/history/",
        "/api/collections/",
        "/api/notes/",
        "/api/reading_list/",
        "/api/reader/",
        "/api/translate/",
        "/api/containers/",
        "/api/workspaces/",
        "/api/permissions/",
        "/api/keybinds/",
        "/api/command_chains/",
        "/api/customization/",
        "/api/userscripts/",
        "/api/pwas/",
        "/api/flags/",
        "/api/pdf/",
        "/api/media/",
        "/api/tts/",
        "/api/captions/",
        "/api/cast/",
        "/api/omnibox/",
        "/api/page/",
        "/api/shields/filter_lists/",
        "/api/privacy/cookies",
        "/api/downloads/",
        "/api/sync/",
    ];
    !UNRELATED_PREFIXES.iter().any(|p| path.starts_with(p))
}

#[inline]
fn require_get(req: &ParsedHttpRequest) -> Result<(), HttpResponse> {
    if req.method != "GET" {
        return Err(HttpResponse::text("405 Method Not Allowed", "Method Not Allowed"));
    }
    Ok(())
}

fn require_get_authed(req: &ParsedHttpRequest, cfg: &ServerConfig) -> Result<(), HttpResponse> {
    require_get(req)?;
    if !cfg.verify_token_or_session_cookie(req) {
        return Err(HttpResponse::text("401 Unauthorized", "Authentication required"));
    }
    Ok(())
}

fn compute_asset_etag(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    format!("\"{}\"", hex::encode(&digest[..16]))
}

fn if_none_match_matches(req: &ParsedHttpRequest, etag: &str) -> bool {
    let Some(header) = req.headers.get("if-none-match") else {
        return false;
    };
    let clean_etag = etag.trim();
    header.split(',').any(|part| {
        let tok = part.trim();
        tok == "*" || tok == clean_etag || tok.strip_prefix("W/") == Some(clean_etag)
    })
}

fn serve_ui_asset(
    req: &ParsedHttpRequest,
    cfg: &ServerConfig,
    content_type: &'static str,
    bytes: std::borrow::Cow<'static, [u8]>,
    #[cfg(not(debug_assertions))] etag_cache: &'static OnceLock<String>,
) -> HttpResponse {
    if let Err(r) = require_get_authed(req, cfg) {
        return r;
    }
    #[cfg(not(debug_assertions))]
    let etag = etag_cache
        .get_or_init(|| compute_asset_etag(bytes.as_ref()))
        .as_str();
    #[cfg(debug_assertions)]
    let etag_owned = compute_asset_etag(bytes.as_ref());
    #[cfg(debug_assertions)]
    let etag = etag_owned.as_str();

    #[cfg(not(debug_assertions))]
    let cache_ctrl = "private, max-age=31536000, immutable";
    #[cfg(debug_assertions)]
    let cache_ctrl = "no-cache";

    if if_none_match_matches(req, etag) {
        return HttpResponse::static_bytes("304 Not Modified", content_type, &[])
            .with_header("ETag", etag.to_string())
            .with_header("Cache-Control", cache_ctrl);
    }

    let resp = match bytes {
        std::borrow::Cow::Borrowed(slice) => HttpResponse::static_bytes("200 OK", content_type, slice),
        std::borrow::Cow::Owned(vec) => HttpResponse::new("200 OK", content_type, vec),
    };
    resp.with_header("ETag", etag.to_string())
        .with_header("Cache-Control", cache_ctrl)
}

fn dispatch_static_routes(
    req: &ParsedHttpRequest,
    cfg: &ServerConfig,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> HttpResponse {
    match req.path.as_str() {
        "/" | "/index.html" | "/popover" => {
            if req.method != "GET" && req.method != "POST" {
                return HttpResponse::text("405 Method Not Allowed", "Method Not Allowed");
            }
            // Require the one-time CSPRNG bootstrap nonce (query string for in-process CEF, or
            // POST form body from the private `0600` ephemeral bootstrap HTML file).
            let boot_param = if req.method == "POST" {
                let form_str = Zeroizing::new(String::from_utf8_lossy(&req.body).into_owned());
                parse_query_params(&form_str).remove("boot")
            } else {
                parse_query_params(&req.query).remove("boot")
            };
            if !cfg.consume_bootstrap_nonce(boot_param.as_deref()) {
                return HttpResponse::text(
                    "403 Forbidden",
                    "Missing, invalid, or already-consumed Singularity bootstrap nonce.",
                );
            }
            let csp_nonce = random_hex::<16>();
            let csp_header = format!(
                "default-src 'self'; script-src 'self' 'nonce-{}'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';",
                csp_nonce
            );
            let session_cookie_hdr = format!(
                "singularity_sid={}; HttpOnly; SameSite=Strict; Path=/",
                cfg.session_cookie
            );
            let html = if req.path == "/popover" {
                cfg.render_popover_html_with_nonce(&csp_nonce)
            } else {
                cfg.render_index_html_with_nonce(&csp_nonce)
            };
            HttpResponse::secret("200 OK", "text/html; charset=utf-8", html)
                .with_header("X-Frame-Options", "DENY")
                .with_header("Set-Cookie", session_cookie_hdr)
                .with_header("Content-Security-Policy", csp_header)
        }
        "/assets/styles.css" => {
            #[cfg(not(debug_assertions))]
            static STYLES_ETAG: OnceLock<String> = OnceLock::new();
            serve_ui_asset(
                req,
                cfg,
                "text/css; charset=utf-8",
                crate::ui_app::load_ui_styles_bytes(),
                #[cfg(not(debug_assertions))]
                &STYLES_ETAG,
            )
        }
        "/assets/app.js" => {
            #[cfg(not(debug_assertions))]
            static APP_JS_ETAG: OnceLock<String> = OnceLock::new();
            serve_ui_asset(
                req,
                cfg,
                "application/javascript; charset=utf-8",
                crate::ui_app::load_ui_app_js_bytes(),
                #[cfg(not(debug_assertions))]
                &APP_JS_ETAG,
            )
        }
        "/api/logo.png" => {
            if req.method != "GET" {
                return HttpResponse::text("405 Method Not Allowed", "Method Not Allowed");
            }
            HttpResponse::static_bytes("200 OK", "image/png", BRAND_LOGO_128_PNG)
                .with_header("Cache-Control", "private, max-age=86400")
        }
        "/api/favicon" => {
            if let Err(r) = require_get_authed(req, cfg) {
                return r;
            }
            handle_favicon_request_with_cfg(req, shell_mutex, Some(cfg))
        }
        "/api/tab_snapshot" => {
            if let Err(r) = require_get_authed(req, cfg) {
                return r;
            }
            let q = parse_query_params(&req.query);
            let target_url = q.get("url").map(String::as_str).unwrap_or("").trim();
            if target_url.is_empty()
                || crate::tab_snapshot::snapshot_key_for_url(target_url).is_none()
            {
                return HttpResponse::text("400 Bad Request", "Invalid snapshot URL");
            }
            let root = cfg.cached_root_dir(shell_mutex);
            let is_private = cfg.is_private_browsing_hint()
                || lock_recover(shell_mutex).private_browsing_active;
            if is_private {
                return HttpResponse::text("404 Not Found", "Snapshots disabled in private mode");
            }
            if let Some(bytes) = crate::tab_snapshot::load_tab_snapshot_image(&root, target_url) {
                return HttpResponse::new("200 OK", "image/jpeg", bytes)
                    .with_header("Cache-Control", "private, no-store")
                    .with_header("Content-Security-Policy", "default-src 'none'")
                    .with_header("X-Content-Type-Options", "nosniff");
            }
            HttpResponse::text("404 Not Found", "Tab snapshot not found")
        }
        "/api/extensions/icon" => {
            if let Err(r) = require_get_authed(req, cfg) {
                return r;
            }
            let q = parse_query_params(&req.query);
            let ext_id = q.get("id").map(String::as_str).unwrap_or("");
            if !extensions::is_valid_extension_dir_id(ext_id) {
                return HttpResponse::text("400 Bad Request", "Invalid extension ID");
            }
            let root = cfg.cached_root_dir(shell_mutex);
            if let Some((bytes, mime)) = extensions::read_extension_icon(&root, ext_id) {
                let csp = if mime == "image/svg+xml" {
                    "default-src 'none'; style-src 'unsafe-inline'; sandbox"
                } else {
                    "default-src 'none'"
                };
                return HttpResponse::new("200 OK", mime, bytes)
                    .with_header("Cache-Control", "private, max-age=86400")
                    .with_header("Content-Security-Policy", csp);
            }
            HttpResponse::text("404 Not Found", "Extension icon not found")
        }
        "/api/local_media" => {
            if let Err(r) = require_get_authed(req, cfg) {
                return r;
            }
            let q = parse_query_params(&req.query);
            let media_id = q.get("id").map(String::as_str).unwrap_or("");
            if !is_valid_local_media_id(media_id) {
                return HttpResponse::text("400 Bad Request", "Invalid local media ID");
            }
            let entry = cfg
                .local_media_store
                .lock()
                .ok()
                .and_then(|mut store| store.get(media_id));
            if let Some((bytes, mime)) = entry {
                return HttpResponse::shared("200 OK", mime, bytes)
                    .with_header("Cache-Control", "private, no-store")
                    .with_header("Content-Security-Policy", "default-src 'none'; sandbox")
                    .with_header("X-Content-Type-Options", "nosniff");
            }
            HttpResponse::text("404 Not Found", "Local media not found")
        }
        "/api/web_proxy" => {
            if let Err(r) = require_get_authed(req, cfg) {
                return r;
            }
            handle_web_proxy_with_cfg(req, shell_mutex, Some(cfg))
        }
        p if p == "/browser" || p.starts_with("/browser/") => {
            if let Err(r) = require_get_authed(req, cfg) {
                return r;
            }
            let slug = p.strip_prefix("/browser/").unwrap_or("urls");
            crate::api_v3::handle_browser_internal_page(slug, shell_mutex, &cfg.ipc_token)
        }
        "/api/window/adopt_tab" => {
            if req.method != "POST" {
                return HttpResponse::text("405 Method Not Allowed", "POST required");
            }
            // Dedicated least-privilege 256-bit CSPRNG transfer token (separate from ipc_token)
            if !cfg.verify_transfer_token(
                req.headers
                    .get("x-singularity-transfer")
                    .map(String::as_str),
            ) {
                return HttpResponse::json_error(
                    "403 Forbidden",
                    "Invalid cross-window transfer token.",
                );
            }
            let Ok(mut payload) = serde_json::from_slice::<TabHandoffPayload>(&req.body) else {
                return HttpResponse::json_error("400 Bad Request", "Invalid tab handoff payload.");
            };
            let trimmed_url = payload.url.trim().to_string();
            let is_valid_settings =
                crate::default_browser::is_safe_singularity_settings_url(&trimmed_url);
            if !trimmed_url.is_empty()
                && parse_http_url_authority(&trimmed_url).is_err()
                && !is_valid_settings
            {
                return HttpResponse::json_error("400 Bad Request", "Unsupported URL scheme.");
            }
            payload.url = trimmed_url;
            payload.title = payload.title.chars().take(180).collect();
            payload.favicon_url = payload.favicon_url.and_then(|u| {
                let t = u.trim();
                if t.len() <= 512 && parse_http_url_authority(t).is_ok() {
                    Some(t.to_string())
                } else {
                    None
                }
            });
            payload.media_time_sec = payload.media_time_sec.filter(|&s| s >= 2).map(|s| s.min(864_000));
            payload.scroll_y = payload.scroll_y.filter(|&y| y > 0).map(|y| y.min(10_000_000));
            if cfg.dispatch_adopt_tab(payload) {
                return HttpResponse::json_ok_true();
            }
            HttpResponse::json_error("503 Service Unavailable", "Window event loop unavailable.")
        }

        _ => HttpResponse::text("404 Not Found", "Not Found"),
    }
}

fn unchanged_state_resp(rev: u64) -> HttpResponse {
    #[derive(Serialize)]
    struct UnchangedStateResp {
        unchanged: bool,
        rev: u64,
    }
    HttpResponse::json_serialize(
        "200 OK",
        &UnchangedStateResp {
            unchanged: true,
            rev,
        },
    )
}

fn dispatch_state_and_profile_routes(
    req: &ParsedHttpRequest,
    params: &HashMap<String, String>,
    cfg: &ServerConfig,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> Option<HttpResponse> {
    let resp = match req.path.as_str() {
        "/api/state" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            let validated_wid = match extract_validated_window_id(req) {
                Ok(w) => w,
                Err(resp) => return Some(resp),
            };
            let lite = params
                .get("lite")
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            let client_rev = params.get("rev").and_then(|s| s.parse::<u64>().ok());
            let fast_rev = STATE_REVISION.load(Ordering::Acquire);
            let vault_unlocked_hint = cfg.is_vault_unlocked_hint();
            let vault_safe_lockfree =
                !vault_unlocked_hint || unix_now() < cfg.vault_autolock_deadline_unix();

            // Lock-free fast-path: when `rev` is unchanged and vault auto-lock cannot fire yet,
            // respond without acquiring `shell_mutex` or `window_sessions`.
            if client_rev == Some(fast_rev) && vault_safe_lockfree {
                return Some(unchanged_state_resp(fast_rev));
            }

            // Pre-compute off-lock Mullvad PC detection & check cached serialized `/api/state`
            // `Arc<[u8]>` BEFORE acquiring `shell_mutex`.
            let (mullvad_pc_detected, mullvad_pc_path) = detect_local_mullvad_vpn_cached();
            let fast_sessions_rev = cfg.window_sessions_rev();
            let cached_vault_has_file = cfg.cached_vault_has_file().or_else(|| {
                cfg.vault_file_path_cache.get().map(|p| {
                    let exists = p.is_file();
                    cfg.set_vault_has_file_cache(exists);
                    exists
                })
            });
            if vault_safe_lockfree {
                if let Some(vhf) = cached_vault_has_file {
                    if let Some(shared_bytes) = cfg.get_cached_state_json(
                        fast_rev,
                        fast_sessions_rev,
                        validated_wid.as_deref(),
                        lite,
                        vhf,
                        !vault_unlocked_hint,
                        mullvad_pc_detected,
                        mullvad_pc_path.as_deref(),
                    ) {
                        return Some(HttpResponse::shared(
                            "200 OK",
                            "application/json; charset=utf-8",
                            shared_bytes,
                        ));
                    }
                }
            }

            // Pre-warm `extensions` off-lock using our last-known `(root, lang)` hint so
            // steady-state `/api/state` builds borrow directly from `shell` under `shell_mutex`
            // without cloning bookmarks or running directory scans under lock.
            let mut prepared_ext: Option<(
                ExtensionsQueryHint,
                Arc<[extensions::ExtensionStateSummary]>,
            )> = lock_recover(&cfg.ext_query_hint)
                .clone()
                .map(|hint| {
                    let exts = extensions::list_extension_state_summaries_cached_shared_for_lang(
                        &hint.root,
                        &hint.lang,
                    );
                    (hint, exts)
                });
            let mut prepared_vault_has_file = cached_vault_has_file;

            #[derive(Serialize)]
            struct OwnedBookmarksBarTreeNode {
                id: String,
                kind: &'static str,
                title: String,
                url: Option<String>,
                icon_only: bool,
                children: Vec<OwnedBookmarksBarTreeNode>,
            }

            fn own_bookmarks_tree(nodes: Vec<BookmarksBarTreeNodeDto<'_>>) -> Vec<OwnedBookmarksBarTreeNode> {
                nodes
                    .into_iter()
                    .map(|n| OwnedBookmarksBarTreeNode {
                        id: n.id.to_string(),
                        kind: n.kind,
                        title: n.title.to_string(),
                        url: n.url.map(str::to_string),
                        icon_only: n.icon_only,
                        children: own_bookmarks_tree(n.children),
                    })
                    .collect()
            }

            #[derive(Serialize)]
            struct OwnedStateResponseDto {
                rev: u64,
                version: &'static str,
                channel: &'static str,
                roaming_dir: String,
                onboarding_completed: bool,
                tutorial_v1_completed: bool,
                language: String,
                theme_id: String,
                surface_mode: String,
                power_saver_mode: bool,
                power_saver_policy: String,
                download_dir: Option<String>,
                effective_download_dir: String,
                ask_where_to_save: bool,
                prism_download_manager_enabled: bool,
                auto_open_safe_extensions: Vec<String>,
                default_search_engine: String,
                private_search_engine: String,
                startup_mode: String,
                startup_urls: Vec<String>,
                restore_session: bool,
                tab_unload_mode: String,
                tab_unload_custom_minutes: u64,
                tab_unload_effective_seconds: u64,
                extensions: Arc<[extensions::ExtensionStateSummary]>,
                boot_settings: std::collections::BTreeMap<String, String>,
                saved_tabs: Vec<SavedTabEntry>,
                saved_tab_groups: Vec<SavedTabGroup>,
                merged_windows_count: usize,
                restored_windows_count: usize,
                is_secondary_live_window: bool,
                is_detached_handoff: bool,
                active_tab_index: usize,
                private_browsing: bool,
                #[serde(skip_serializing_if = "Option::is_none")]
                bookmarks: Option<Vec<BookmarkEntry>>,
                #[serde(skip_serializing_if = "Option::is_none")]
                bookmarks_bar_tree: Option<Vec<OwnedBookmarksBarTreeNode>>,
                mullvad_authenticated: bool,
                mullvad_connected: bool,
                mullvad_real_tunnel: bool,
                mullvad_linked: bool,
                mullvad_pc_detected: bool,
                mullvad_pc_path: Option<String>,
                mullvad_route: String,
                mullvad_bypass_domains: Vec<String>,
                adblock_disabled_domains: Vec<String>,
                ignored_update_version: String,
                password_never_save_domains: Vec<String>,
                password_dismiss_counts: HashMap<String, u32>,
                strict_killswitch: bool,
                killswitch_blocked: bool,
                blocked_requests: u64,
                dropped_packets: u64,
                encrypted_tokens_count: usize,
                encrypted_providers: HashMap<String, usize>,
                vault_has_file: bool,
                vault_locked: bool,
            }

            enum StateBuildStep {
                Unchanged(u64),
                NeedPrepare {
                    hint: ExtensionsQueryHint,
                    vault_path: PathBuf,
                },
                ReadyToSerialize {
                    rev: u64,
                    vault_has_file: bool,
                    vault_locked: bool,
                    dto: Box<OwnedStateResponseDto>,
                },
            }

            for attempt in 0..3 {
                let step = {
                    let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    enforce_vault_auto_lock_and_sync(&mut shell, cfg);
                    let cur_rev = STATE_REVISION.load(Ordering::Acquire);
                    if client_rev == Some(cur_rev) {
                        StateBuildStep::Unchanged(cur_rev)
                    } else {
                        let ext_root = shell.roaming.root_dir();
                        let vault_path_cached = cfg
                            .vault_file_path_cache
                            .get_or_init(|| shell.roaming.vault_file_path());
                        let _ = cfg
                            .favicons_dir_cache
                            .get_or_init(|| shell.roaming.favicons_dir());

                        let ext_matches = prepared_ext.as_ref().is_some_and(|(h, _)| {
                            h.root.as_path() == ext_root
                                && h.lang.as_str() == shell.roaming.profile.language.as_str()
                        });

                        if (!ext_matches || prepared_vault_has_file.is_none()) && attempt < 2 {
                            StateBuildStep::NeedPrepare {
                                hint: ExtensionsQueryHint {
                                    root: ext_root.to_path_buf(),
                                    lang: shell.roaming.profile.language.clone(),
                                },
                                vault_path: vault_path_cached.clone(),
                            }
                        } else {
                            let installed_exts: Arc<[extensions::ExtensionStateSummary]> =
                                if let Some((_, ref exts)) = prepared_ext {
                                    if ext_matches {
                                        Arc::clone(exts)
                                    } else {
                                        extensions::list_extension_state_summaries_cached_shared_for_lang(
                                            ext_root,
                                            shell.roaming.profile.language.as_str(),
                                        )
                                    }
                                } else {
                                    extensions::list_extension_state_summaries_cached_shared_for_lang(
                                        ext_root,
                                        shell.roaming.profile.language.as_str(),
                                    )
                                };
                            let vault_has_file = prepared_vault_has_file
                                .unwrap_or_else(|| cfg.resolve_vault_has_file(vault_path_cached));

                            let (
                                saved_tabs,
                                saved_tab_groups,
                                active_tab_index,
                                restored_windows_count,
                                is_secondary_live_window,
                                is_detached_handoff,
                            ) = if validated_wid.is_some() {
                                (
                                    Vec::new(),
                                    Vec::new(),
                                    0usize,
                                    shell.roaming.restored_windows_count,
                                    shell.roaming.is_secondary_live_window,
                                    shell.roaming.startup_handoff.is_some(),
                                )
                            } else {
                                (
                                    shell.roaming.profile.saved_tabs.clone(),
                                    shell.roaming.profile.saved_tab_groups.clone(),
                                    shell.roaming.profile.active_tab_index,
                                    shell.roaming.restored_windows_count,
                                    shell.roaming.is_secondary_live_window,
                                    shell.roaming.startup_handoff.is_some(),
                                )
                            };

                            let ks = shell.core.mullvad_vpn.kill_switch();
                            let mv_connected = shell.core.mullvad_vpn.is_tunnel_connected();
                            let mv_real_tunnel = shell.core.mullvad_vpn.is_real_os_tunnel_active();
                            let strict_killswitch = ks.is_strict_enabled();
                            let ks_blocked = ks.is_emergency_lockdown()
                                || (strict_killswitch && !ks.is_tunnel_established());
                            let dropped_packets = ks.dropped_packets();

                            let mut provider_counts: HashMap<String, usize> =
                                HashMap::with_capacity(shell.roaming.tokens.sessions.len().min(16));
                            for s in &shell.roaming.tokens.sessions {
                                *provider_counts.entry(s.provider.clone()).or_insert(0) += 1;
                            }

                            let (bookmarks, bookmarks_bar_tree) = if lite {
                                (None, None)
                            } else {
                                (
                                    Some(shell.roaming.profile.bookmarks.clone()),
                                    Some(own_bookmarks_tree(build_bookmarks_bar_tree(
                                        &shell.bookmarks_store,
                                        &shell.roaming.profile.bookmarks,
                                    ))),
                                )
                            };
                            let boot_settings = boot_settings_map(shell.core.settings.all_entries());
                            let eff_download_dir = effective_download_dir_cow(&shell).into_owned();
                            let vault_locked = shell.vault.is_locked();

                            let dto = Box::new(OwnedStateResponseDto {
                                rev: cur_rev,
                                version: env!("CARGO_PKG_VERSION"),
                                channel: singularity_channel::CHANNEL,
                                roaming_dir: ext_root.to_string_lossy().into_owned(),
                                onboarding_completed: shell.roaming.profile.onboarding_completed,
                                tutorial_v1_completed: shell.roaming.profile.tutorial_v1_completed,
                                language: shell.roaming.profile.language.clone(),
                                theme_id: shell.roaming.profile.theme_id.clone(),
                                surface_mode: shell.roaming.profile.surface_mode.clone(),
                                power_saver_mode: shell.roaming.profile.power_saver_mode,
                                power_saver_policy: shell.roaming.profile.power_saver_policy.clone(),
                                download_dir: shell.roaming.profile.download_dir.clone(),
                                effective_download_dir: eff_download_dir,
                                ask_where_to_save: shell.roaming.profile.ask_where_to_save,
                                prism_download_manager_enabled: shell
                                    .roaming
                                    .profile
                                    .prism_download_manager_enabled,
                                auto_open_safe_extensions: shell
                                    .roaming
                                    .profile
                                    .auto_open_safe_extensions
                                    .clone(),
                                default_search_engine: shell
                                    .roaming
                                    .profile
                                    .default_search_engine
                                    .clone(),
                                private_search_engine: shell
                                    .roaming
                                    .profile
                                    .private_search_engine
                                    .clone(),
                                startup_mode: shell.roaming.profile.startup_mode.clone(),
                                startup_urls: shell.roaming.profile.startup_urls.clone(),
                                restore_session: shell.roaming.profile.restore_session,
                                tab_unload_mode: shell.roaming.profile.tab_unload_mode.clone(),
                                tab_unload_custom_minutes: shell
                                    .roaming
                                    .profile
                                    .tab_unload_custom_minutes,
                                tab_unload_effective_seconds: shell
                                    .roaming
                                    .effective_tab_unload_seconds(),
                                extensions: extensions::with_pinned_flags(
                                    installed_exts,
                                    &shell.roaming.profile.pinned_extensions,
                                ),
                                boot_settings,
                                saved_tabs,
                                saved_tab_groups,
                                merged_windows_count: shell.roaming.merged_windows_count,
                                restored_windows_count,
                                is_secondary_live_window,
                                is_detached_handoff,
                                active_tab_index,
                                private_browsing: shell.private_browsing_active,
                                bookmarks,
                                bookmarks_bar_tree,
                                mullvad_authenticated: shell.core.mullvad_vpn.is_authenticated(),
                                mullvad_connected: mv_connected,
                                mullvad_real_tunnel: mv_real_tunnel,
                                mullvad_linked: shell.roaming.profile.mullvad_linked,
                                mullvad_pc_detected,
                                mullvad_pc_path: mullvad_pc_path.clone(),
                                mullvad_route: shell
                                    .core
                                    .mullvad_vpn
                                    .active_route()
                                    .toolbar_badge_label(),
                                mullvad_bypass_domains: shell
                                    .roaming
                                    .profile
                                    .mullvad_bypass_domains
                                    .clone(),
                                adblock_disabled_domains: shell
                                    .roaming
                                    .profile
                                    .adblock_disabled_domains
                                    .clone(),
                                ignored_update_version: shell
                                    .roaming
                                    .profile
                                    .ignored_update_version
                                    .clone(),
                                password_never_save_domains: shell
                                    .roaming
                                    .profile
                                    .password_never_save_domains
                                    .clone(),
                                password_dismiss_counts: shell
                                    .roaming
                                    .profile
                                    .password_dismiss_counts
                                    .clone(),
                                strict_killswitch,
                                killswitch_blocked: ks_blocked,
                                blocked_requests: shell
                                    .core
                                    .adblocker
                                    .total_blocked_requests(),
                                dropped_packets,
                                encrypted_tokens_count: shell.roaming.tokens.sessions.len(),
                                encrypted_providers: provider_counts,
                                vault_has_file,
                                vault_locked,
                            });
                            StateBuildStep::ReadyToSerialize {
                                rev: cur_rev,
                                vault_has_file,
                                vault_locked,
                                dto,
                            }
                        }
                    }
                };

                match step {
                    StateBuildStep::Unchanged(cur_rev) => return Some(unchanged_state_resp(cur_rev)),
                    StateBuildStep::NeedPrepare { hint, vault_path } => {
                        let exts = extensions::list_extension_state_summaries_cached_shared_for_lang(
                            &hint.root,
                            hint.lang.as_str(),
                        );
                        *lock_recover(&cfg.ext_query_hint) = Some(hint.clone());
                        prepared_ext = Some((hint, exts));
                        let exists = cfg.resolve_vault_has_file(&vault_path);
                        prepared_vault_has_file = Some(exists);
                    }
                    StateBuildStep::ReadyToSerialize {
                        rev,
                        vault_has_file,
                        vault_locked,
                        mut dto,
                    } => {
                        // Read `window_sessions` strictly AFTER `shell_mutex` is dropped (zero lock nesting),
                        // and run JSON serialization completely OFF both locks!
                        let cur_sessions_rev = cfg.window_sessions_rev();
                        if let Some(ref wid) = validated_wid {
                            let sess_snap = lock_recover(&cfg.window_sessions).get(wid).cloned();
                            if let Some(sess) = sess_snap {
                                dto.saved_tabs = sess.saved_tabs;
                                dto.saved_tab_groups = sess.saved_tab_groups;
                                dto.active_tab_index = sess.active_tab_index;
                                dto.restored_windows_count = sess.restored_windows_count;
                                dto.is_secondary_live_window = sess.is_secondary_live_window;
                                dto.is_detached_handoff = sess.is_detached_handoff;
                            } else {
                                let shell = lock_recover(shell_mutex);
                                dto.saved_tabs = shell.roaming.profile.saved_tabs.clone();
                                dto.saved_tab_groups = shell.roaming.profile.saved_tab_groups.clone();
                                dto.active_tab_index = shell.roaming.profile.active_tab_index;
                            }
                        }
                        let json_vec =
                            serde_json::to_vec(&*dto).unwrap_or_else(|_| b"{}".to_vec());
                        let bytes: Arc<[u8]> = Arc::from(json_vec);
                        cfg.put_cached_state_json(CachedStateJson {
                            rev,
                            sessions_rev: cur_sessions_rev,
                            wid: validated_wid,
                            lite,
                            vault_has_file,
                            vault_locked,
                            mullvad_pc_detected,
                            mullvad_pc_path,
                            bytes: Arc::clone(&bytes),
                        });
                        return Some(HttpResponse::shared(
                            "200 OK",
                            "application/json; charset=utf-8",
                            bytes,
                        ));
                    }
                }
            }
            HttpResponse::json_bytes("500 Internal Server Error", b"{}")
        }
        "/api/profile/complete_onboarding" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let validated = match validate_extended_profile_prefs(&body) {
                Ok(v) => v,
                Err(msg) => return Some(json_ok_err("400 Bad Request", msg)),
            };
            let (language, theme_id, surface_mode) = {
                let mut shell = lock_recover(shell_mutex);
                apply_common_profile_prefs(&body, validated, &mut shell, false);
                let eff_sec = shell.roaming.effective_tab_unload_seconds();
                shell.core.tab_manager.set_freeze_timeout_seconds(eff_sec);
                shell.roaming.profile.onboarding_completed = true;
                shell.roaming.profile.tutorial_v1_completed = true;
                shell.roaming.schedule_save_profile();
                (
                    shell.roaming.profile.language.clone(),
                    shell.roaming.profile.theme_id.clone(),
                    shell.roaming.profile.surface_mode.clone(),
                )
            };
            #[derive(Serialize)]
            struct CompleteOnboardingResp {
                ok: bool,
                language: String,
                theme_id: String,
                surface_mode: String,
            }
            HttpResponse::json_serialize(
                "200 OK",
                &CompleteOnboardingResp {
                    ok: true,
                    language,
                    theme_id,
                    surface_mode,
                },
            )
        }
        "/api/profile/update_prefs" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            // Pre-validate all fallible fields off-lock so invalid payloads return 400 Bad Request
            // with zero partial mutation to `private_browsing`, downloads, or profile preferences.
            let validated = match validate_extended_profile_prefs(&body) {
                Ok(v) => v,
                Err(msg) => return Some(json_ok_err("400 Bad Request", msg)),
            };
            let private_mode_update = body.get("private_browsing").and_then(|v| v.as_bool());
            let val = {
                let mut shell = lock_recover(shell_mutex);
                if let Some(tut) = body.get("tutorial_v1_completed").and_then(|v| v.as_bool()) {
                    shell.roaming.profile.tutorial_v1_completed = tut;
                }
                if let Some(rs) = body.get("restore_session").and_then(|v| v.as_bool()) {
                    shell.roaming.profile.restore_session = rs;
                    if body.get("startup_mode").is_none() {
                        if rs {
                            shell.roaming.profile.startup_mode = "restore".to_string();
                        } else if shell.roaming.profile.startup_mode == "restore" {
                            shell.roaming.profile.startup_mode = "ntp".to_string();
                        }
                    }
                }
                if let Some(pb) = private_mode_update {
                    cfg.set_private_browsing_active(&mut shell, pb);
                    if !pb {
                        shell.core.download_manager.purge_ephemeral_private();
                    }
                }
                apply_common_profile_prefs(&body, validated, &mut shell, true);
                let eff_sec = shell.roaming.effective_tab_unload_seconds();
                shell.core.tab_manager.set_freeze_timeout_seconds(eff_sec);
                let eff_dl = effective_download_dir_cow(&shell);
                shell.roaming.schedule_save_profile();
                serde_json::json!({
                    "ok": true,
                    "language": shell.roaming.profile.language,
                    "theme_id": shell.roaming.profile.theme_id,
                    "surface_mode": shell.roaming.profile.surface_mode,
                    "power_saver_mode": shell.roaming.profile.power_saver_mode,
                    "power_saver_policy": shell.roaming.profile.power_saver_policy,
                    "default_search_engine": shell.roaming.profile.default_search_engine,
                    "private_search_engine": shell.roaming.profile.private_search_engine,
                    "startup_mode": shell.roaming.profile.startup_mode,
                    "startup_urls": shell.roaming.profile.startup_urls,
                    "restore_session": shell.roaming.profile.restore_session,
                    "download_dir": shell.roaming.profile.download_dir,
                    "effective_download_dir": eff_dl,
                    "ask_where_to_save": shell.roaming.profile.ask_where_to_save,
                    "prism_download_manager_enabled": shell.roaming.profile.prism_download_manager_enabled,
                    "auto_open_safe_extensions": shell.roaming.profile.auto_open_safe_extensions,
                    "mullvad_linked": shell.roaming.profile.mullvad_linked,
                    "mullvad_bypass_domains": shell.roaming.profile.mullvad_bypass_domains,
                    "adblock_disabled_domains": shell.roaming.profile.adblock_disabled_domains,
                    "ignored_update_version": shell.roaming.profile.ignored_update_version,
                    "tab_unload_mode": shell.roaming.profile.tab_unload_mode,
                    "tab_unload_custom_minutes": shell.roaming.profile.tab_unload_custom_minutes,
                    "tab_unload_effective_seconds": eff_sec
                })
            };
            if let Some(pb) = private_mode_update {
                cfg.dispatch_private_mode(pb);
            }
            HttpResponse::json("200 OK", &val)
        }
        "/api/import/browsers" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            let browsers = browser_import::scan_installed_browsers();
            HttpResponse::json("200 OK", &serde_json::json!({ "browsers": browsers }))
        }
        "/api/import/execute" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let browser_ids: Vec<String> = body
                .get("browser_ids")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty() && s.len() <= 32)
                        .take(16)
                        .collect()
                })
                .unwrap_or_default();
            let import_tabs = body
                .get("import_tabs")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let import_bookmarks = body
                .get("import_bookmarks")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);

            let extracted = browser_import::extract_from_browser_ids(&browser_ids);

            let mut shell = lock_recover(shell_mutex);
            let imported_tabs_out: Vec<SavedTabEntry> = if import_tabs {
                import_tabs_into_saved_tabs(&mut shell.roaming.profile.saved_tabs, extracted.tabs)
            } else {
                Vec::new()
            };
            let mut imported_bm_count = 0usize;

            let mut bm_saver = None;
            if import_bookmarks {
                let (imported, _, saver) =
                    import_bookmarks_into_shell(&mut shell, extracted.bookmarks, "bm-imp");
                imported_bm_count = imported;
                bm_saver = saver;
            }

            shell.roaming.schedule_save_profile();
            let bookmarks = shell.roaming.profile.bookmarks.clone();
            drop(shell);
            if let Some(save_bm) = bm_saver {
                save_bm();
            }
            #[derive(Serialize)]
            struct ImportExecuteResp {
                ok: bool,
                imported_tabs: Vec<SavedTabEntry>,
                imported_tabs_count: usize,
                imported_bookmarks_count: usize,
                bookmarks: Vec<BookmarkEntry>,
            }
            let imported_tabs_count = imported_tabs_out.len();
            HttpResponse::json_serialize(
                "200 OK",
                &ImportExecuteResp {
                    ok: true,
                    imported_tabs: imported_tabs_out,
                    imported_tabs_count,
                    imported_bookmarks_count: imported_bm_count,
                    bookmarks,
                },
            )
        }

        _ => return None,
    };
    Some(resp)
}

fn snapshot_extensions_ctx(
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> (PathBuf, Vec<String>) {
    let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
    (
        shell.roaming.root_dir().to_path_buf(),
        shell.roaming.profile.pinned_extensions.clone(),
    )
}

fn finalize_installed_extension(
    root: &Path,
    mut info: extensions::ChromeExtensionInfo,
    dynamic: bool,
    dyn_err: Option<String>,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> HttpResponse {
    extensions::invalidate_extensions_cache();
    let updated_pinned = {
        let mut shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
        if !shell.roaming.profile.pinned_extensions.contains(&info.id) {
            shell.roaming.profile.pinned_extensions.push(info.id.clone());
            shell.roaming.schedule_save_profile();
        }
        shell.roaming.profile.pinned_extensions.clone()
    };
    info.pinned = true;
    let all = extensions::list_extensions(root, &updated_pinned);
    HttpResponse::json(
        "200 OK",
        &serde_json::json!({
            "ok": true,
            "dynamic": dynamic,
            "dynamic_error": dyn_err,
            "extension": info,
            "installed": all
        }),
    )
}

fn try_dynamic_load_extension(
    root: &Path,
    info: &mut extensions::ChromeExtensionInfo,
) -> (bool, Option<String>) {
    #[cfg(target_os = "windows")]
    {
        if cef_runtime::is_dynamic_extensions_active() {
            match cef_runtime::dynamic_load_extension_cef(
                root,
                &info.id,
                std::path::Path::new(&info.install_path),
                false,
            ) {
                Ok(rt_id) => {
                    info.runtime_id = Some(rt_id);
                    (true, None)
                }
                Err(e) => (false, Some(e)),
            }
        } else {
            (false, None)
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (root, info);
        (false, None)
    }
}

fn try_dynamic_reload_extension(
    root: &Path,
    info: &mut extensions::ChromeExtensionInfo,
) -> (bool, Option<String>) {
    #[cfg(target_os = "windows")]
    {
        if cef_runtime::is_dynamic_extensions_active() {
            match cef_runtime::dynamic_reload_extension_cef(
                root,
                &info.id,
                std::path::Path::new(&info.install_path),
                false,
            ) {
                Ok(rt_id) => {
                    info.runtime_id = Some(rt_id);
                    (true, None)
                }
                Err(e) => (false, Some(e)),
            }
        } else {
            (false, None)
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (root, info);
        (false, None)
    }
}

fn try_dynamic_unload_enabled_dir(root: &Path, id: &str) -> (bool, Option<String>) {
    #[cfg(target_os = "windows")]
    {
        if cef_runtime::is_dynamic_extensions_active() {
            let enabled_path = extensions::enabled_extensions_dir(root).join(id);
            if enabled_path.is_dir() {
                match cef_runtime::dynamic_unload_extension_cef(root, id, &enabled_path, false) {
                    Ok(()) => (true, None),
                    Err(e) => (false, Some(e)),
                }
            } else {
                (true, None)
            }
        } else {
            (false, None)
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (root, id);
        (false, None)
    }
}

fn try_dynamic_load_enabled_dir(root: &Path, id: &str) -> (bool, Option<String>) {
    #[cfg(target_os = "windows")]
    {
        if cef_runtime::is_dynamic_extensions_active() {
            let enabled_path = extensions::enabled_extensions_dir(root).join(id);
            match cef_runtime::dynamic_load_extension_cef(root, id, &enabled_path, false) {
                Ok(_) => (true, None),
                Err(e) => (false, Some(e)),
            }
        } else {
            (false, None)
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (root, id);
        (false, None)
    }
}

fn dispatch_extensions_and_browsing_routes(
    req: &ParsedHttpRequest,
    cfg: &ServerConfig,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> Option<HttpResponse> {
    let resp = match req.path.as_str() {
        "/api/extensions/list" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            let (root, pinned) = snapshot_extensions_ctx(shell_mutex);
            let installed = extensions::list_extensions(&root, &pinned);
            let detected = extensions::scan_installed_browsers_extensions();
            #[cfg(target_os = "windows")]
            let dynamic_supported = cef_runtime::is_dynamic_extensions_active();
            #[cfg(not(target_os = "windows"))]
            let dynamic_supported = false;
            let out = serde_json::json!({
                "extensions_dir": extensions::enabled_extensions_dir(&root).to_string_lossy(),
                "installed": installed,
                "catalog": extensions::curated_catalog(),
                "detected_browsers": detected,
                "dynamic_supported": dynamic_supported
            });
            HttpResponse::json("200 OK", &out)
        }
        "/api/extensions/install_store" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let input = body.get("input").and_then(|v| v.as_str()).unwrap_or("");
            let (root, pinned) = snapshot_extensions_ctx(shell_mutex);
            if let Some(store_id) = extensions::parse_chrome_web_store_id(input) {
                let _ = try_dynamic_unload_enabled_dir(&root, &store_id);
            }
            match extensions::install_from_chrome_web_store(&root, input, &pinned) {
                Ok(mut info) => {
                    let (dynamic, dyn_err) = try_dynamic_load_extension(&root, &mut info);
                    finalize_installed_extension(&root, info, dynamic, dyn_err, shell_mutex)
                }
                Err(e) => json_ok_err("400 Bad Request", &e),
            }
        }
        "/api/extensions/install_local" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let path_str = body.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let explicit_id = body.get("id").and_then(|v| v.as_str());
            if let Some(eid) = explicit_id {
                if !extensions::is_valid_extension_dir_id(eid) {
                    return Some(json_ok_err("400 Bad Request", "Invalid extension ID."));
                }
            }
            let safe_path = match validate_safe_local_extension_path(path_str) {
                Ok(p) => p,
                Err(msg) => return Some(json_ok_err("400 Bad Request", msg)),
            };
            let (root, pinned) = snapshot_extensions_ctx(shell_mutex);
            if let Some(eid) = explicit_id {
                let _ = try_dynamic_unload_enabled_dir(&root, eid);
            }
            let safe_path_str = safe_path.to_string_lossy();
            match extensions::install_from_local_path(&root, &safe_path_str, explicit_id, &pinned) {
                Ok(mut info) => {
                    let (dynamic, dyn_err) = try_dynamic_reload_extension(&root, &mut info);
                    finalize_installed_extension(&root, info, dynamic, dyn_err, shell_mutex)
                }
                Err(e) => json_ok_err("400 Bad Request", &e),
            }
        }
        "/api/extensions/reload" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if !extensions::is_valid_extension_dir_id(id) {
                return Some(json_ok_err("400 Bad Request", "Invalid extension ID."));
            }
            let (root, pinned) = snapshot_extensions_ctx(shell_mutex);
            // Unload from Chromium BEFORE refreshing files on disk to avoid Windows file locks.
            let _ = try_dynamic_unload_enabled_dir(&root, id);
            match extensions::refresh_installed_extension(&root, id, &pinned) {
                Ok(mut info) => {
                    let (dynamic, dyn_err) = if info.enabled {
                        try_dynamic_load_extension(&root, &mut info)
                    } else {
                        #[cfg(target_os = "windows")]
                        let res = (cef_runtime::is_dynamic_extensions_active(), None);
                        #[cfg(not(target_os = "windows"))]
                        let res = (false, None);
                        res
                    };

                    extensions::invalidate_extensions_cache();
                    let all = extensions::list_extensions(&root, &pinned);
                    HttpResponse::json(
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "dynamic": dynamic,
                            "dynamic_error": dyn_err,
                            "extension": info,
                            "installed": all
                        }),
                    )
                }
                Err(e) => json_ok_err("400 Bad Request", &e),
            }
        }
        "/api/extensions/toggle" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let enabled = body.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
            if !extensions::is_valid_extension_dir_id(id) {
                return Some(json_ok_err("400 Bad Request", "Invalid extension ID."));
            }
            let (root, pinned) = snapshot_extensions_ctx(shell_mutex);

            // When disabling: unload from Chromium FIRST so directory rename has zero open locks.
            let (unload_dynamic, unload_dyn_err) = if !enabled {
                try_dynamic_unload_enabled_dir(&root, id)
            } else {
                (false, None)
            };

            match extensions::set_extension_enabled(&root, id, enabled) {
                Ok(()) => {
                    // When enabling: load into Chromium live right after moving to `extensions/`.
                    let (dynamic, dyn_err) = if enabled {
                        try_dynamic_load_enabled_dir(&root, id)
                    } else {
                        (unload_dynamic, unload_dyn_err)
                    };
                    extensions::invalidate_extensions_cache();
                    let all = extensions::list_extensions(&root, &pinned);
                    HttpResponse::json(
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "dynamic": dynamic,
                            "dynamic_error": dyn_err,
                            "installed": all
                        }),
                    )
                }
                Err(e) => json_ok_err("400 Bad Request", &e),
            }
        }
        "/api/extensions/pin" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let pinned = body.get("pinned").and_then(|v| v.as_bool()).unwrap_or(true);
            if !extensions::is_valid_extension_dir_id(id) {
                return Some(json_ok_err("400 Bad Request", "Invalid extension ID."));
            }
            let (root, updated_pinned) = {
                let mut shell = lock_recover(shell_mutex);
                if pinned {
                    if !shell.roaming.profile.pinned_extensions.iter().any(|p| p == id) {
                        shell.roaming.profile.pinned_extensions.push(id.to_string());
                    }
                } else {
                    shell.roaming.profile.pinned_extensions.retain(|p| p != id);
                }
                shell.roaming.schedule_save_profile();
                (
                    shell.roaming.root_dir().to_path_buf(),
                    shell.roaming.profile.pinned_extensions.clone(),
                )
            };
            let all = extensions::list_extensions(&root, &updated_pinned);
            HttpResponse::json(
                "200 OK",
                &serde_json::json!({ "ok": true, "installed": all }),
            )
        }
        "/api/extensions/remove" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if !extensions::is_valid_extension_dir_id(id) {
                return Some(json_ok_err("400 Bad Request", "Invalid extension ID."));
            }
            let root = {
                let shell = lock_recover(shell_mutex);
                shell.roaming.root_dir().to_path_buf()
            };

            // Unload from Chromium BEFORE deleting files on disk.
            let (dynamic, dyn_err) = try_dynamic_unload_enabled_dir(&root, id);

            match extensions::remove_extension(&root, id) {
                Ok(()) => {
                    extensions::invalidate_extensions_cache();
                    let updated_pinned = {
                        let mut shell = lock_recover(shell_mutex);
                        shell.roaming.profile.pinned_extensions.retain(|p| p != id);
                        shell.roaming.schedule_save_profile();
                        shell.roaming.profile.pinned_extensions.clone()
                    };
                    let all = extensions::list_extensions(&root, &updated_pinned);
                    HttpResponse::json(
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "dynamic": dynamic,
                            "dynamic_error": dyn_err,
                            "installed": all
                        }),
                    )
                }
                Err(e) => json_ok_err("400 Bad Request", &e),
            }
        }
        "/api/profile/save_tabs" => {
            let mut body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let req_win_id = match extract_validated_window_id(req) {
                Ok(w) => w,
                Err(resp) => return Some(resp),
            };
            if let Some(tabs_val) = body.get_mut("tabs").map(serde_json::Value::take) {
                let Ok(tabs) = serde_json::from_value::<Vec<SavedTabEntry>>(tabs_val) else {
                    return Some(json_ok_err("400 Bad Request", "Invalid tabs payload."));
                };
                    let clean_groups: Vec<SavedTabGroup> = body
                        .get_mut("tab_groups")
                        .map(serde_json::Value::take)
                        .and_then(|v| serde_json::from_value::<Vec<SavedTabGroup>>(v).ok())
                        .unwrap_or_default()
                        .into_iter()
                        .take(32)
                        .filter_map(|mut g| {
                            g.id = g
                                .id
                                .chars()
                                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                                .take(48)
                                .collect();
                            if g.id.is_empty() {
                                return None;
                            }
                            g.title = g
                                .title
                                .chars()
                                .filter(|c| !c.is_control())
                                .take(40)
                                .collect::<String>()
                                .trim()
                                .to_string();
                            if !is_valid_hex_color(&g.color) {
                                g.color = "#f0b254".to_string();
                            }
                            Some(g)
                        })
                        .collect();
                    let valid_group_ids: HashSet<&str> =
                        clean_groups.iter().map(|g| g.id.as_str()).collect();

                    let mut clean_tabs: Vec<SavedTabEntry> = tabs
                        .into_iter()
                        .filter(|t| parse_http_url_authority(&t.url).is_ok())
                        .take(128)
                        .map(|mut t| {
                            t.media_time_sec = t
                                .media_time_sec
                                .filter(|&s| s >= 1)
                                .map(|s| s.min(864_000));
                            t.scroll_y = t
                                .scroll_y
                                .filter(|&y| y > 0)
                                .map(|y| y.min(10_000_000));
                            t.group_id = if t.pinned {
                                None
                            } else {
                                t.group_id
                                    .filter(|gid| valid_group_ids.contains(gid.as_str()))
                            };
                            t.favicon_url = t.favicon_url.and_then(|u| {
                                let trimmed = u.trim();
                                if trimmed.len() <= 512 && parse_http_url_authority(trimmed).is_ok()
                                {
                                    Some(trimmed.to_string())
                                } else {
                                    None
                                }
                            });
                            t
                        })
                        .collect();
                    drop(valid_group_ids);
                    let active_idx = body
                        .get("active_index")
                        .and_then(|v| v.as_u64())
                        .map(|i| i as usize)
                        .unwrap_or(0)
                        .min(clean_tabs.len().saturating_sub(1));
                    let off_lock_persist: Option<(PathBuf, String)> = {
                        let mut shell = lock_recover(shell_mutex);
                        cfg.set_private_browsing_hint(shell.private_browsing_active);
                        if !shell.private_browsing_active
                            && shell.roaming.ingest_saved_tabs_into_metadata(&mut clean_tabs)
                        {
                            shell.roaming.schedule_save_tab_metadata();
                        }
                        if shell.private_browsing_active || !shell.roaming.profile.restore_session {
                            None
                        } else if let Some(wid) = req_win_id {
                            {
                                let mut map = lock_recover(&cfg.window_sessions);
                                // Checked under the lock `persist_window_on_close` takes next.
                                if cfg.is_window_session_closed(&wid) {
                                    return Some(HttpResponse::json_ok_true());
                                }
                                if !map.contains_key(&wid) && map.len() >= MAX_WINDOW_SESSIONS {
                                    return Some(HttpResponse::json_error(
                                        "400 Bad Request",
                                        "Maximum tracked window sessions exceeded.",
                                    ));
                                }
                                let entry = map.entry(wid.clone()).or_default();
                                entry.saved_tabs = clean_tabs.clone();
                                entry.saved_tab_groups = clean_groups.clone();
                                entry.active_tab_index = active_idx;
                            }
                            if shell.roaming.window_id() == wid {
                                shell.roaming.profile.saved_tabs = clean_tabs;
                                shell.roaming.profile.saved_tab_groups = clean_groups;
                                shell.roaming.profile.active_tab_index = active_idx;
                                shell.roaming.schedule_save_profile();
                            }
                            cfg.bump_window_sessions_rev();
                            Some((shell.roaming.sessions_dir(), wid))
                        } else {
                            shell.roaming.profile.saved_tabs = clean_tabs;
                            shell.roaming.profile.saved_tab_groups = clean_groups;
                            shell.roaming.profile.active_tab_index = active_idx;
                            shell.roaming.schedule_save_profile();
                            cfg.bump_window_sessions_rev();
                            None
                        }
                    };
                    if let Some((sessions_dir, wid)) = off_lock_persist {
                        persist_window_session_and_checkpoint_off_lock(cfg, &sessions_dir, &wid);
                    }
            }
            HttpResponse::json_ok_true()
        }
        "/api/bookmarks/toggle" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();
            let title = body.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let target_canon = crate::bookmarks_store::canonicalize_bookmark_url(url);
            let mut shell = lock_recover(shell_mutex);
            let removed_existing = if !target_canon.is_empty() {
                let before = shell.roaming.profile.bookmarks.len();
                shell.roaming.profile.bookmarks.retain(|b| {
                    crate::bookmarks_store::canonicalize_bookmark_url(&b.url) != target_canon
                });
                shell.roaming.profile.bookmarks.len() < before
            } else {
                false
            };
            if !removed_existing && parse_http_url_authority(url).is_err() {
                return Some(json_ok_err("400 Bad Request", "Invalid bookmark URL"));
            }
            let added = if removed_existing {
                shell.roaming.schedule_save_profile();
                false
            } else {
                shell.roaming.toggle_bookmark(title, url)
            };
            let mut save_bm = None;
            if added {
                if !url.is_empty() && !shell.bookmarks_store.has_canonical_url(url) {
                    let display_title = if title.trim().is_empty() {
                        url.to_string()
                    } else {
                        title.trim().to_string()
                    };
                    let _ = shell.bookmarks_store.add_node(
                        crate::bookmarks_store::NewBookmarkNode {
                            parent_id: crate::bookmarks_store::ROOT_BOOKMARK_BAR.to_string(),
                            position: None,
                            kind: crate::bookmarks_store::BookmarkNodeKind::Url,
                            title: display_title,
                            url: Some(url.to_string()),
                            nickname: None,
                            description: None,
                            tags: Vec::new(),
                            icon_only: false,
                            custom_icon: None,
                        },
                        unix_now(),
                    );
                    save_bm = Some(shell.take_bookmarks_store_saver());
                }
            } else if !target_canon.is_empty() {
                let matching_ids: Vec<String> = shell
                    .bookmarks_store
                    .search("")
                    .into_iter()
                    .filter(|n| {
                        n.url.as_deref().is_some_and(|u| {
                            crate::bookmarks_store::canonicalize_bookmark_url(u) == target_canon
                        })
                    })
                    .map(|n| n.id.clone())
                    .collect();
                if !matching_ids.is_empty() {
                    let now = unix_now();
                    for nid in matching_ids {
                        let _ = shell.bookmarks_store.soft_delete(&nid, now);
                    }
                    save_bm = Some(shell.take_bookmarks_store_saver());
                }
            }
            let bookmarks = shell.roaming.profile.bookmarks.clone();
            drop(shell);
            if let Some(saver) = save_bm {
                saver();
            }
            #[derive(Serialize)]
            struct ToggleBookmarkResp {
                added: bool,
                bookmarks: Vec<BookmarkEntry>,
            }
            HttpResponse::json_serialize("200 OK", &ToggleBookmarkResp { added, bookmarks })
        }
        "/api/bookmarks/add" => handle_bookmarks_add(req, shell_mutex),
        "/api/bookmarks/delete" => handle_bookmarks_delete(req, shell_mutex),
        "/api/bookmarks/import-file" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let filename = body
                .get("filename")
                .and_then(|v| v.as_str())
                .unwrap_or("bookmarks.html");
            let content = body
                .get("content")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if content.trim().is_empty() {
                return Some(HttpResponse::json_error(
                    "400 Bad Request",
                    "Bookmark file content is empty.",
                ));
            }
            let parsed = browser_import::parse_exported_bookmarks_file(filename, content);
            let mut shell = lock_recover(shell_mutex);
            let (imported_count, skipped_duplicates, bm_saver) =
                import_bookmarks_into_shell(&mut shell, parsed, "bm-file");
            shell.roaming.schedule_save_profile();
            let total_count = shell.roaming.profile.bookmarks.len();
            let bookmarks = shell.roaming.profile.bookmarks.clone();
            drop(shell);
            if let Some(save_bm) = bm_saver {
                save_bm();
            }
            #[derive(Serialize)]
            struct ImportBookmarksFileResp {
                ok: bool,
                imported_count: usize,
                skipped_duplicates: usize,
                total_count: usize,
                bookmarks: Vec<BookmarkEntry>,
            }
            HttpResponse::json_serialize(
                "200 OK",
                &ImportBookmarksFileResp {
                    ok: true,
                    imported_count,
                    skipped_duplicates,
                    total_count,
                    bookmarks,
                },
            )
        }
        "/api/bookmarks/export-html" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            let pairs: Vec<(String, String)> = {
                let shell = lock_recover(shell_mutex);
                shell
                    .roaming
                    .profile
                    .bookmarks
                    .iter()
                    .map(|b| (b.title.clone(), b.url.clone()))
                    .collect()
            };
            let html = browser_import::format_netscape_bookmarks_html(&pairs);
            HttpResponse::new("200 OK", "text/html; charset=utf-8", html.into_bytes())
                .with_header(
                    "Content-Disposition",
                    "attachment; filename=\"singularity-bookmarks.html\"",
                )
        }
        "/api/history/list" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            let shell = lock_recover(shell_mutex);
            let body = serde_json::to_vec(&shell.roaming.profile.history).unwrap_or_default();
            HttpResponse::new("200 OK", "application/json; charset=utf-8", body)
        }
        "/api/history/clear" => {
            if let Err(r) = require_post_json(req) {
                return Some(r);
            }
            let save_hist = {
                let mut shell = lock_recover(shell_mutex);
                shell.roaming.profile.history.clear();
                shell.history_store.clear_all();
                crate::tab_snapshot::clear_all_tab_snapshots(shell.roaming.root_dir());
                let save_hist = shell.take_history_store_saver();
                let _ = shell.roaming.save_profile();
                save_hist
            };
            save_hist();
            HttpResponse::json_ok_true()
        }

        _ => return None,
    };
    Some(resp)
}

fn dispatch_tokens_and_settings_routes(
    req: &ParsedHttpRequest,
    params: &HashMap<String, String>,
    cfg: &ServerConfig,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> Option<HttpResponse> {
    let resp = match req.path.as_str() {
        "/api/tokens/list" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            #[derive(Serialize)]
            struct TokenSummaryDto<'a> {
                id: &'a str,
                provider: &'a str,
                domain: &'a str,
                token_name: &'a str,
                masked_preview: String,
                http_only: bool,
                secure: bool,
                updated_unix: u64,
                kind: &'a str,
            }
            #[derive(Serialize)]
            struct TokensListResp<'a> {
                roaming_tokens_file: std::borrow::Cow<'a, str>,
                cipher: &'static str,
                items: Vec<TokenSummaryDto<'a>>,
            }
            let json_res = {
                let shell = lock_recover(shell_mutex);
                let sessions = &shell.roaming.tokens.sessions;
                let mut items = Vec::with_capacity(sessions.len());
                for t in sessions {
                    items.push(TokenSummaryDto {
                        id: t.id.as_str(),
                        provider: t.provider.as_str(),
                        domain: t.domain.as_str(),
                        token_name: t.token_name.as_str(),
                        masked_preview: t.masked_preview(),
                        http_only: t.http_only,
                        secure: t.secure,
                        updated_unix: t.updated_unix,
                        kind: t.kind.as_str(),
                    });
                }
                let path = shell.roaming.tokens_file_path();
                serde_json::to_vec(&TokensListResp {
                    roaming_tokens_file: path.to_string_lossy(),
                    cipher: if cfg!(target_os = "windows") {
                        "XChaCha20-Poly1305 AEAD + Windows DPAPI (CryptProtectData)"
                    } else {
                        "XChaCha20-Poly1305 AEAD (OS Keyring / User-Bound Master Key)"
                    },
                    items,
                })
            };
            HttpResponse::from_json_result("200 OK", json_res)
        }
        "/api/tokens/add_manual" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let provider = body
                .get("provider")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("OAuth")
                .to_string();
            let domain = body
                .get("domain")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("local.token")
                .to_string();
            let name = body
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("access_token")
                .to_string();
            let mut secret = Zeroizing::new(
                body.get("secret")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            if secret.trim().is_empty() {
                return Some(HttpResponse::json_error(
                    "400 Bad Request",
                    "Token value cannot be empty.",
                ));
            }
            if provider.len() > 64
                || domain.len() > 253
                || name.len() > 128
                || secret.len() > 16_384
                || provider.chars().any(|c| c.is_control())
                || domain.chars().any(|c| c.is_control())
                || name.chars().any(|c| c.is_control())
            {
                return Some(HttpResponse::json_error(
                    "400 Bad Request",
                    "Invalid or oversized token field.",
                ));
            }
            let same_site = body
                .get("same_site")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| matches!(s.as_str(), "strict" | "lax" | "none"))
                .or_else(|| Some("lax".to_string()));
            let host_only = body
                .get("host_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let rec = EncryptedAuthTokenRecord {
                id: format!("{}::{}::{}", provider, domain, name),
                provider,
                domain,
                path: "/".to_string(),
                token_name: name,
                secret_value: std::mem::take(&mut *secret),
                http_only: true,
                secure: true,
                same_site,
                host_only,
                expires_unix: None,
                updated_unix: unix_now(),
                kind: "oauth_token".to_string(),
            };
            let res = {
                let mut shell = lock_recover(shell_mutex);
                shell.roaming.upsert_token(rec)
            };
            match res {
                Ok(_) => HttpResponse::json_ok_true(),
                Err(e) => HttpResponse::json_error("500 Internal Server Error", &e),
            }
        }
        "/api/tokens/delete" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let mut shell = lock_recover(shell_mutex);
            let target = body.get("target").and_then(|v| v.as_str()).unwrap_or("");
            match shell.roaming.remove_tokens_by_provider_or_id(target) {
                Ok(removed) => {
                    HttpResponse::json("200 OK", &serde_json::json!({ "ok": true, "removed": removed }))
                }
                Err(e) => json_ok_err("500 Internal Server Error", &e),
            }
        }
        "/api/tokens/clear_all" => {
            if let Err(r) = require_post_json(req) {
                return Some(r);
            }
            let mut shell = lock_recover(shell_mutex);
            match shell.roaming.clear_all_tokens() {
                Ok(()) => HttpResponse::json_ok_true(),
                Err(e) => json_ok_err("500 Internal Server Error", &e),
            }
        }
        "/api/settings/categories" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            #[derive(Serialize)]
            struct CatDto {
                slug: &'static str,
                name: &'static str,
                count: usize,
            }
            let cats: Vec<CatDto> = {
                let shell = lock_recover(shell_mutex);
                shell
                    .core
                    .settings
                    .category_counts()
                    .into_iter()
                    .map(|(c, count)| CatDto {
                        slug: c.slug(),
                        name: c.display_name(),
                        count,
                    })
                    .collect()
            };
            HttpResponse::json_serialize("200 OK", &cats)
        }
        "/api/settings/query" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            let cat_slug = params.get("cat").map(|s| s.as_str()).unwrap_or("");
            let raw_q = params.get("q").map(|s| s.as_str()).unwrap_or("");
            let q = if raw_q.len() > 256 {
                let mut end = 256;
                while end > 0 && !raw_q.is_char_boundary(end) {
                    end -= 1;
                }
                &raw_q[..end]
            } else {
                raw_q
            };
            let scroll: usize = params
                .get("scroll")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0)
                .min(100_000_000);
            let height: usize = params
                .get("height")
                .and_then(|s| s.parse().ok())
                .unwrap_or(800)
                .clamp(64, 16_384);
            let row_h: usize = params
                .get("row_h")
                .and_then(|s| s.parse().ok())
                .unwrap_or(56)
                .clamp(16, 256);

            let cat_filter = SettingCategory::ALL
                .into_iter()
                .find(|c| c.slug() == cat_slug);

            #[derive(Serialize)]
            struct RowDto<'a> {
                id: usize,
                key: &'a str,
                title: &'a str,
                description: &'a str,
                val_type: &'static str,
                val_raw: std::borrow::Cow<'a, str>,
                is_modified: bool,
            }
            #[derive(Serialize)]
            struct VpDto<'a> {
                total_matching: usize,
                top_spacer_px: usize,
                bottom_spacer_px: usize,
                rows: Vec<RowDto<'a>>,
            }

            let json_res = {
                let shell = lock_recover(shell_mutex);
                let vp = shell
                    .core
                    .settings
                    .query_virtualized(cat_filter, q, scroll, height, row_h);

                let mut rows = Vec::with_capacity(vp.visible_slice.len());
                for e in vp.visible_slice {
                    let vt = match &e.current_value {
                        SettingValue::Bool(_) => "Bool",
                        SettingValue::Int(_) => "Int",
                        SettingValue::Float(_) => "Float",
                        SettingValue::Text(_) => "Text",
                        SettingValue::ColorHex(_) => "ColorHex",
                    };
                    let vr = setting_value_raw(&e.current_value);
                    rows.push(RowDto {
                        id: e.id,
                        key: e.key.as_str(),
                        title: e.title.as_str(),
                        description: e.description.as_str(),
                        val_type: vt,
                        val_raw: vr,
                        is_modified: e.is_modified(),
                    });
                }

                serde_json::to_vec(&VpDto {
                    total_matching: vp.total_matching_items,
                    top_spacer_px: vp.top_spacer_height_px,
                    bottom_spacer_px: vp.bottom_spacer_height_px,
                    rows,
                })
            };
            HttpResponse::from_json_result("200 OK", json_res)
        }
        "/api/settings/set" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let key = body.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let vtype = body.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let val = body.get("val").and_then(|v| v.as_str()).unwrap_or("");

            let parsed_val = match vtype {
                "Bool" => match val {
                    "true" => Some(SettingValue::Bool(true)),
                    "false" => Some(SettingValue::Bool(false)),
                    _ => None,
                },
                "Int" => val.parse::<i64>().ok().map(SettingValue::Int),
                "Float" => val
                    .parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite())
                    .map(SettingValue::Float),
                "ColorHex" => Some(SettingValue::ColorHex(val.to_string())),
                _ => Some(SettingValue::Text(val.to_string())),
            };
            let Some(sv) = parsed_val else {
                return Some(json_ok_err("400 Bad Request", "Invalid setting value."));
            };
            let set_res = {
                let mut shell = lock_recover(shell_mutex);
                match shell.core.settings.set(key, sv) {
                    Ok(_) => {
                        shell.sync_runtime_from_settings();
                        cfg.sync_vault_hints_from_shell(&shell);
                        if let Ok(toml_str) = shell.core.settings.export_toml(true) {
                            let _ = shell.roaming.save_settings_toml(&toml_str);
                        }
                        Ok(())
                    }
                    Err(e) => Err(e.to_string()),
                }
            };
            match set_res {
                Ok(()) => HttpResponse::json_ok_true(),
                Err(e) => json_ok_err("400 Bad Request", &e),
            }
        }
        "/api/settings/reset_all" => {
            if let Err(r) = require_post_json(req) {
                return Some(r);
            }
            let count = {
                let mut shell = lock_recover(shell_mutex);
                let count = shell.core.settings.reset_all_to_defaults();
                shell.sync_runtime_from_settings();
                cfg.sync_vault_hints_from_shell(&shell);
                if let Ok(toml_str) = shell.core.settings.export_toml(true) {
                    let _ = shell.roaming.save_settings_toml(&toml_str);
                }
                count
            };
            HttpResponse::json(
                "200 OK",
                &serde_json::json!({ "ok": true, "reset_count": count }),
            )
        }
        "/api/settings/export_toml" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            let toml_str = {
                let shell = lock_recover(shell_mutex);
                shell
                    .core
                    .settings
                    .export_toml(false)
                    .unwrap_or_else(|e| e.to_string())
            };
            HttpResponse::new("200 OK", "text/plain; charset=utf-8", toml_str.into_bytes())
        }

        _ => return None,
    };
    Some(resp)
}

/// Applies a Mullvad strict kill-switch toggle coherently across `kill_switch()`,
/// `roaming.profile`, `core.settings`, and `settings.toml`, enforcing Mandatory enterprise
/// policy locks so UI endpoints cannot bypass policy or diverge from `settings.toml` on restart.
fn apply_strict_killswitch_pref(
    shell: &mut SingularityBrowserShell,
    strict: bool,
    allow_skip_if_locked: bool,
) -> Result<bool, &'static str> {
    let strict_locked = shell
        .core
        .settings
        .is_policy_locked("mullvad.killswitch.strict_socket_drop");
    if strict_locked {
        if allow_skip_if_locked {
            return Ok(shell.core.mullvad_vpn.kill_switch().is_strict_enabled());
        }
        return Err("Kill-switch setting is locked by enterprise policy.");
    }
    shell.core.mullvad_vpn.kill_switch().set_strict_enabled(strict);
    let _ = shell.core.settings.set(
        "mullvad.killswitch.strict_socket_drop",
        SettingValue::Bool(strict),
    );
    if !shell
        .core
        .settings
        .is_policy_locked("mullvad.killswitch.block_lan_traffic")
    {
        shell
            .core
            .mullvad_vpn
            .kill_switch()
            .set_block_lan_rfc1918(strict);
        let _ = shell.core.settings.set(
            "mullvad.killswitch.block_lan_traffic",
            SettingValue::Bool(strict),
        );
    }
    shell.roaming.profile.strict_mullvad_killswitch = strict;
    if let Ok(toml_str) = shell.core.settings.export_toml(true) {
        let _ = shell.roaming.save_settings_toml(&toml_str);
    }
    Ok(strict)
}

fn dispatch_mullvad_and_adblock_routes(
    req: &ParsedHttpRequest,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> Option<HttpResponse> {
    let resp = match req.path.as_str() {
        "/api/mullvad/detect_local" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            let (detected, path) = detect_local_mullvad_vpn_cross_platform();
            let cli_status = crate::mullvad_cli::query_mullvad_cli_status();
            let (direct_active, direct_port, split_reg) =
                crate::mullvad_cli::current_direct_proxy_status();
            let (mullvad_linked, strict_killswitch) = {
                let shell = lock_recover(shell_mutex);
                (
                    shell.roaming.profile.mullvad_linked,
                    shell.core.mullvad_vpn.kill_switch().is_strict_enabled(),
                )
            };
            let eff_detected = detected || cli_status.cli_found;
            let eff_path = path.or_else(|| cli_status.cli_path.clone());
            HttpResponse::json(
                "200 OK",
                &serde_json::json!({
                    "ok": true,
                    "detected": eff_detected,
                    "path": eff_path,
                    "mullvad_linked": mullvad_linked,
                    "strict_killswitch": strict_killswitch,
                    "socks5_proxy": "10.64.0.1:1080",
                    "daemon_state": cli_status.state,
                    "daemon_connected": cli_status.connected,
                    "daemon_relay": cli_status.relay,
                    "daemon_location": cli_status.location,
                    "daemon_ipv4": cli_status.ipv4,
                    "daemon_raw": cli_status.raw_status,
                    "direct_proxy_active": direct_active,
                    "direct_proxy_port": direct_port,
                    "split_tunnel_registered": split_reg
                }),
            )
        }
        "/api/mullvad/cli_connect" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let location = body
                .get("location")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match crate::mullvad_cli::connect_mullvad_cli(location) {
                Ok(cli_status) => {
                    let (root_dir, linked, bypass_domains) = {
                        let shell = lock_recover(shell_mutex);
                        (
                            shell.roaming.root_dir().to_path_buf(),
                            shell.roaming.profile.mullvad_linked,
                            shell.roaming.profile.mullvad_bypass_domains.clone(),
                        )
                    };
                    let runtime = crate::mullvad_cli::sync_mullvad_bypass_runtime(
                        &root_dir,
                        linked,
                        &bypass_domains,
                    );
                    HttpResponse::json(
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "daemon_state": cli_status.state,
                            "daemon_connected": cli_status.connected,
                            "daemon_relay": cli_status.relay,
                            "daemon_location": cli_status.location,
                            "daemon_ipv4": cli_status.ipv4,
                            "daemon_raw": cli_status.raw_status,
                            "direct_proxy_active": runtime.direct_proxy_active,
                            "direct_proxy_port": runtime.direct_proxy_port,
                            "split_tunnel_registered": runtime.split_tunnel_registered,
                            "cef_proxy_mode": runtime.cef_proxy_mode
                        }),
                    )
                }
                Err(err) => json_ok_err("400 Bad Request", &err),
            }
        }
        "/api/mullvad/cli_disconnect" => {
            if let Err(r) = require_post_json(req) {
                return Some(r);
            }
            match crate::mullvad_cli::disconnect_mullvad_cli() {
                Ok(cli_status) => {
                    let (root_dir, linked, bypass_domains) = {
                        let shell = lock_recover(shell_mutex);
                        (
                            shell.roaming.root_dir().to_path_buf(),
                            shell.roaming.profile.mullvad_linked,
                            shell.roaming.profile.mullvad_bypass_domains.clone(),
                        )
                    };
                    let runtime = crate::mullvad_cli::sync_mullvad_bypass_runtime(
                        &root_dir,
                        linked,
                        &bypass_domains,
                    );
                    HttpResponse::json(
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "daemon_state": cli_status.state,
                            "daemon_connected": cli_status.connected,
                            "daemon_raw": cli_status.raw_status,
                            "cef_proxy_mode": runtime.cef_proxy_mode
                        }),
                    )
                }
                Err(err) => json_ok_err("400 Bad Request", &err),
            }
        }
        "/api/mullvad/link_local" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let linked = body
                .get("linked")
                .or_else(|| body.get("enabled"))
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let strict_ks_opt = body.get("strict_killswitch").and_then(|v| v.as_bool());
            let (detected, path) = detect_local_mullvad_vpn_cross_platform();
            let (effective_strict, root_dir, bypass_domains) = {
                let mut shell = lock_recover(shell_mutex);
                shell.roaming.profile.mullvad_linked = linked;
                if linked {
                    let proxy_cfg = singularity_net_mullvad::ProxyProfileConfig::manual(
                        singularity_net_mullvad::ProxyScheme::Socks5h,
                        "10.64.0.1",
                        1080,
                        true,
                        None,
                        None,
                        vec![
                            "localhost".to_string(),
                            "127.0.0.1".to_string(),
                            "::1".to_string(),
                            "<local>".to_string(),
                        ],
                    );
                    shell.core.mullvad_vpn.set_proxy_config("default", proxy_cfg);
                    sync_mullvad_bypass_rules(&mut shell, None);
                } else {
                    shell.core.mullvad_vpn.set_proxy_config(
                        "default",
                        singularity_net_mullvad::ProxyProfileConfig::direct(),
                    );
                }
                if let Some(strict) = strict_ks_opt {
                    let _ = apply_strict_killswitch_pref(&mut shell, strict, true);
                }
                shell.roaming.schedule_save_profile();
                (
                    shell.core.mullvad_vpn.kill_switch().is_strict_enabled(),
                    shell.roaming.root_dir().to_path_buf(),
                    shell.roaming.profile.mullvad_bypass_domains.clone(),
                )
            };
            let runtime = crate::mullvad_cli::sync_mullvad_bypass_runtime(
                &root_dir,
                linked,
                &bypass_domains,
            );
            HttpResponse::json(
                "200 OK",
                &serde_json::json!({
                    "ok": true,
                    "mullvad_linked": linked,
                    "detected": detected,
                    "path": path,
                    "socks5_proxy": if linked { "10.64.0.1:1080" } else { "" },
                    "strict_killswitch": effective_strict,
                    "direct_proxy_active": runtime.direct_proxy_active,
                    "direct_proxy_port": runtime.direct_proxy_port,
                    "split_tunnel_registered": runtime.split_tunnel_registered,
                    "cef_proxy_mode": runtime.cef_proxy_mode,
                    "warning": runtime.warning
                }),
            )
        }
        "/api/mullvad/bypass" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let action = body
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("list")
                .trim();
            let raw_domain = body.get("domain").and_then(|v| v.as_str()).unwrap_or("");
            if action.eq_ignore_ascii_case("list") {
                let (domains, rules_count) = {
                    let shell = lock_recover(shell_mutex);
                    (
                        shell.roaming.profile.mullvad_bypass_domains.clone(),
                        shell.core.mullvad_vpn.split_tunnel_domain_rules().len(),
                    )
                };
                let (direct_active, direct_port, split_reg) =
                    crate::mullvad_cli::current_direct_proxy_status();
                HttpResponse::json(
                    "200 OK",
                    &serde_json::json!({
                        "ok": true,
                        "action": "list",
                        "domains": domains,
                        "bypass_domains": domains,
                        "split_tunnel_rules_count": rules_count,
                        "direct_proxy_active": direct_active,
                        "direct_proxy_port": direct_port,
                        "split_tunnel_registered": split_reg
                    }),
                )
            } else if action.eq_ignore_ascii_case("add") {
                let Some(norm_domain) = normalize_safe_domain(raw_domain, true) else {
                    return Some(json_ok_err(
                        "400 Bad Request",
                        "Invalid or disallowed domain for Mullvad split-tunnel bypass.",
                    ));
                };
                let res: Result<(bool, Vec<String>, PathBuf, bool), &'static str> = {
                    let mut shell = lock_recover(shell_mutex);
                    let already = shell
                        .roaming
                        .profile
                        .mullvad_bypass_domains
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(&norm_domain));
                    if !already && shell.roaming.profile.mullvad_bypass_domains.len() >= 256 {
                        Err("Maximum number of Mullvad bypass domains (256) reached.")
                    } else {
                        if !already {
                            shell
                                .roaming
                                .profile
                                .mullvad_bypass_domains
                                .push(norm_domain.clone());
                        }
                        sync_mullvad_bypass_rules(&mut shell, None);
                        shell.roaming.schedule_save_profile();
                        Ok((
                            !already,
                            shell.roaming.profile.mullvad_bypass_domains.clone(),
                            shell.roaming.root_dir().to_path_buf(),
                            shell.roaming.profile.mullvad_linked,
                        ))
                    }
                };
                match res {
                    Ok((added, domains, root_dir, linked)) => {
                        let runtime = crate::mullvad_cli::sync_mullvad_bypass_runtime(
                            &root_dir, linked, &domains,
                        );
                        HttpResponse::json(
                            "200 OK",
                            &serde_json::json!({
                                "ok": true,
                                "action": "add",
                                "domain": norm_domain,
                                "added": added,
                                "domains": domains,
                                "bypass_domains": domains,
                                "direct_proxy_active": runtime.direct_proxy_active,
                                "direct_proxy_port": runtime.direct_proxy_port,
                                "split_tunnel_registered": runtime.split_tunnel_registered,
                                "cef_proxy_mode": runtime.cef_proxy_mode,
                                "warning": runtime.warning
                            }),
                        )
                    }
                    Err(msg) => json_ok_err("400 Bad Request", msg),
                }
            } else if action.eq_ignore_ascii_case("remove") {
                let norm_domain = normalize_safe_domain(raw_domain, true).unwrap_or_else(|| {
                    raw_domain
                        .trim()
                        .trim_end_matches('.')
                        .to_ascii_lowercase()
                });
                if norm_domain.is_empty() {
                    return Some(json_ok_err(
                        "400 Bad Request",
                        "Missing domain to remove from Mullvad bypass list.",
                    ));
                }
                let (removed, domains, root_dir, linked) = {
                    let mut shell = lock_recover(shell_mutex);
                    let before = shell.roaming.profile.mullvad_bypass_domains.len();
                    shell
                        .roaming
                        .profile
                        .mullvad_bypass_domains
                        .retain(|d| !d.eq_ignore_ascii_case(&norm_domain));
                    let removed = shell.roaming.profile.mullvad_bypass_domains.len() < before;
                    sync_mullvad_bypass_rules(&mut shell, Some(&norm_domain));
                    shell.roaming.schedule_save_profile();
                    (
                        removed,
                        shell.roaming.profile.mullvad_bypass_domains.clone(),
                        shell.roaming.root_dir().to_path_buf(),
                        shell.roaming.profile.mullvad_linked,
                    )
                };
                let runtime =
                    crate::mullvad_cli::sync_mullvad_bypass_runtime(&root_dir, linked, &domains);
                HttpResponse::json(
                    "200 OK",
                    &serde_json::json!({
                        "ok": true,
                        "action": "remove",
                        "domain": norm_domain,
                        "removed": removed,
                        "domains": domains,
                        "bypass_domains": domains,
                        "direct_proxy_active": runtime.direct_proxy_active,
                        "direct_proxy_port": runtime.direct_proxy_port,
                        "split_tunnel_registered": runtime.split_tunnel_registered,
                        "cef_proxy_mode": runtime.cef_proxy_mode,
                        "warning": runtime.warning
                    }),
                )
            } else {
                json_ok_err(
                    "400 Bad Request",
                    "Unknown bypass action. Expected 'add', 'remove', or 'list'.",
                )
            }
        }
        "/api/adblock/site_toggle" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let raw_domain = body.get("domain").and_then(|v| v.as_str()).unwrap_or("");
            let Some(norm_domain) = normalize_safe_domain(raw_domain, false) else {
                return Some(json_ok_err("400 Bad Request", "Invalid or missing domain."));
            };
            let enabled_opt = body.get("enabled").and_then(|v| v.as_bool());
            let (enabled, disabled_domains) = {
                let mut shell = lock_recover(shell_mutex);
                let currently_disabled = shell
                    .roaming
                    .profile
                    .adblock_disabled_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&norm_domain));
                let enabled = enabled_opt.unwrap_or(currently_disabled);
                if enabled {
                    shell
                        .roaming
                        .profile
                        .adblock_disabled_domains
                        .retain(|d| !d.eq_ignore_ascii_case(&norm_domain));
                } else if !currently_disabled {
                    if shell.roaming.profile.adblock_disabled_domains.len() >= 256 {
                        return Some(json_ok_err(
                            "400 Bad Request",
                            "Maximum of 256 adblock-disabled domains reached.",
                        ));
                    }
                    shell
                        .roaming
                        .profile
                        .adblock_disabled_domains
                        .push(norm_domain.clone());
                }
                let mut pol = shell.core.adblocker.get_site_policy(&norm_domain);
                pol.adblock_level = if enabled {
                    singularity_core::AdblockLevel::Standard
                } else {
                    singularity_core::AdblockLevel::Off
                };
                shell.core.adblocker.set_site_policy(&norm_domain, pol);
                shell.roaming.schedule_save_profile();
                crate::adblock_cache::invalidate();
                #[cfg(target_os = "windows")]
                crate::cef_runtime::invalidate_adblock_disabled_domains_cache();
                (
                    enabled,
                    shell.roaming.profile.adblock_disabled_domains.clone(),
                )
            };
            HttpResponse::json(
                "200 OK",
                &serde_json::json!({
                    "ok": true,
                    "domain": norm_domain,
                    "enabled": enabled,
                    "disabled_domains": disabled_domains
                }),
            )
        }
        "/api/mullvad/status" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            let body = {
                let shell = lock_recover(shell_mutex);
                let route = shell.core.mullvad_vpn.active_route();
                let entry_label = format!(
                    "{} ({})",
                    route.entry_relay.country_code.to_uppercase(),
                    route.entry_relay.hostname
                );
                let exit_label = format!(
                    "{} ({})",
                    route.exit_relay.country_code.to_uppercase(),
                    route.exit_relay.hostname
                );
                let ks = shell.core.mullvad_vpn.kill_switch();
                let assign = shell.core.mullvad_vpn.device_assignment();
                serde_json::json!({
                    "authenticated": shell.core.mullvad_vpn.is_authenticated(),
                    "connected": shell.core.mullvad_vpn.is_tunnel_connected(),
                    "real_tunnel": shell.core.mullvad_vpn.is_real_os_tunnel_active(),
                    "masked_account": shell.core.mullvad_vpn.masked_account().unwrap_or_else(|| "Not configured".into()),
                    "pubkey": shell.core.mullvad_vpn.local_public_key_base64(),
                    "ipv4": assign.map(|a| a.ipv4_address.as_str()).unwrap_or("Direct (Singularity Shield)"),
                    "dns": assign.map(|a| a.in_tunnel_dns_v4.as_str()).unwrap_or("DoH / Local Anti-Tracking"),
                    "route_badge": route.toolbar_badge_label(),
                    "entry_hostname": route.entry_relay.hostname,
                    "exit_hostname": route.exit_relay.hostname,
                    "multihop": route.multihop_enabled,
                    "entry_label": entry_label,
                    "exit_label": exit_label,
                    "strict_killswitch": ks.is_strict_enabled(),
                    "emergency_lockdown": ks.is_emergency_lockdown(),
                    "relays": shell.core.mullvad_vpn.available_relays(),
                })
            };
            HttpResponse::json("200 OK", &body)
        }
        "/api/mullvad/auth" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let mut shell = lock_recover(shell_mutex);
            let mut acc = Zeroizing::new(
                body.get("account")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let remember = body
                .get("remember")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            match shell.core.mullvad_vpn.authenticate_16_digit_account(&acc) {
                Ok(_) => {
                    let _ = shell.core.mullvad_vpn.connect_tunnel(true, true);
                    if remember {
                        shell.roaming.tokens.saved_mullvad_account = Some(std::mem::take(&mut *acc));
                        shell.roaming.profile.mullvad_auto_connect = true;
                    } else {
                        shell.roaming.tokens.saved_mullvad_account = None;
                        shell.roaming.profile.mullvad_auto_connect = false;
                    }
                    shell.roaming.schedule_save_tokens();
                    shell.roaming.schedule_save_profile();
                    HttpResponse::json(
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "real_tunnel": shell.core.mullvad_vpn.is_real_os_tunnel_active()
                        }),
                    )
                }
                Err(e) => HttpResponse::json_error("400 Bad Request", &e.to_string()),
            }
        }
        "/api/mullvad/disconnect" => {
            if let Err(r) = require_post_json(req) {
                return Some(r);
            }
            let mut shell = lock_recover(shell_mutex);
            shell.core.mullvad_vpn.disconnect_and_engage_killswitch();
            shell.roaming.profile.mullvad_auto_connect = false;
            shell.roaming.schedule_save_profile();
            HttpResponse::json_ok_true()
        }
        "/api/mullvad/logout" => {
            if let Err(r) = require_post_json(req) {
                return Some(r);
            }
            let mut shell = lock_recover(shell_mutex);
            shell.core.mullvad_vpn.logout();
            let _ = apply_strict_killswitch_pref(&mut shell, false, true);
            shell.roaming.tokens.saved_mullvad_account = None;
            shell.roaming.profile.mullvad_auto_connect = false;
            let _ = shell.roaming.save_tokens();
            let _ = shell.roaming.save_profile();
            HttpResponse::json_ok_true()
        }
        "/api/mullvad/switch" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let mut shell = lock_recover(shell_mutex);
            let entry = body
                .get("entry")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let exit = body
                .get("exit")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let multihop = body
                .get("multihop")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            match shell
                .core
                .mullvad_vpn
                .switch_relay_route(&entry, &exit, multihop)
            {
                Ok(_) => {
                    shell.roaming.profile.mullvad_entry_relay = entry;
                    shell.roaming.profile.mullvad_exit_relay = exit;
                    shell.roaming.profile.mullvad_multihop = multihop;
                    shell.roaming.schedule_save_profile();
                    HttpResponse::json_ok_true()
                }
                Err(e) => json_ok_err("400 Bad Request", &e.to_string()),
            }
        }
        "/api/mullvad/set_strict_ks" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let strict = body
                .get("strict")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut shell = lock_recover(shell_mutex);
            match apply_strict_killswitch_pref(&mut shell, strict, false) {
                Ok(_) => {
                    shell.roaming.schedule_save_profile();
                    HttpResponse::json_ok_true()
                }
                Err(msg) => json_ok_err("403 Forbidden", msg),
            }
        }
        "/api/mullvad/toggle_killswitch" => {
            if let Err(r) = require_post_json(req) {
                return Some(r);
            }
            let next = {
                let shell = lock_recover(shell_mutex);
                let ks = shell.core.mullvad_vpn.kill_switch();
                let next = !ks.is_emergency_lockdown();
                ks.set_emergency_lockdown(next);
                next
            };
            HttpResponse::json("200 OK", &serde_json::json!({ "lockdown": next }))
        }
        "/api/mullvad/test_packet" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            let sample_http3 =
                b"GET / HTTP/3\r\nHost: am.i.mullvad.net\r\nUser-Agent: Singularity/1.0\r\n\r\n";
            let tx_res = {
                let shell = lock_recover(shell_mutex);
                shell
                    .core
                    .mullvad_vpn
                    .transmit_browser_packet("am.i.mullvad.net", sample_http3)
            };
            match tx_res {
                Ok(wg_pkt) => {
                    use std::fmt::Write as _;
                    let preview_len = wg_pkt.len().min(96);
                    let mut hex_preview = String::with_capacity(preview_len * 3);
                    for (idx, b) in wg_pkt[..preview_len].iter().enumerate() {
                        if idx > 0 {
                            hex_preview.push(' ');
                        }
                        let _ = write!(hex_preview, "{:02x}", b);
                    }
                    let msg = format!(
                        "WireGuard Type-4 frame encrypted in Rust (local cryptographic simulation — no OS TUN tunnel active)\n\
                         • HTTP/3 payload     : {} bytes\n\
                         • DAITA padded block : 1360 bytes\n\
                         • WireGuard frame    : {} bytes (16B header + 1360B ciphertext + 16B Poly1305 tag)\n\
                         • Preview (96 bytes) : {} ...",
                        sample_http3.len(),
                        wg_pkt.len(),
                        hex_preview
                    );
                    HttpResponse::new("200 OK", "text/plain; charset=utf-8", msg.into_bytes())
                }
                Err(e) => HttpResponse::text("200 OK", &e),
            }
        }

        _ => return None,
    };
    Some(resp)
}

fn default_browser_status_response(
    st: &crate::default_browser::DefaultBrowserStatus,
    opened_settings: Option<bool>,
) -> HttpResponse {
    #[derive(Serialize)]
    struct DefaultBrowserResp<'a> {
        ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        opened_settings: Option<bool>,
        is_default: bool,
        http_default: bool,
        https_default: bool,
        html_default: bool,
        pdf_default: bool,
        all_defaults_set: bool,
        registered: bool,
        registered_protocols_count: usize,
        registered_extensions_count: usize,
        current_prog_id: &'a str,
        platform: &'a str,
    }
    HttpResponse::json_serialize(
        "200 OK",
        &DefaultBrowserResp {
            ok: true,
            opened_settings,
            is_default: st.is_default,
            http_default: st.http_default,
            https_default: st.https_default,
            html_default: st.html_default,
            pdf_default: st.pdf_default,
            all_defaults_set: st.all_defaults_set,
            registered: st.registered,
            registered_protocols_count: st.registered_protocols_count,
            registered_extensions_count: st.registered_extensions_count,
            current_prog_id: st.current_prog_id.as_str(),
            platform: st.platform,
        },
    )
}

fn dispatch_vault_and_misc_routes(
    req: &ParsedHttpRequest,
    params: &HashMap<String, String>,
    cfg: &ServerConfig,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> Option<HttpResponse> {
    let resp = match req.path.as_str() {
        "/api/vault/status" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            let (vault_path, locked, count) = {
                let mut shell = lock_recover(shell_mutex);
                enforce_vault_auto_lock_and_sync(&mut shell, cfg);
                let count = shell.vault.credentials().map(|c| c.len()).unwrap_or(0);
                (
                    shell.roaming.vault_file_path(),
                    shell.vault.is_locked(),
                    count,
                )
            };
            #[derive(Serialize)]
            struct VaultStatusResp<'a> {
                has_file: bool,
                vault_path: std::borrow::Cow<'a, str>,
                locked: bool,
                count: usize,
            }
            HttpResponse::json_serialize(
                "200 OK",
                &VaultStatusResp {
                    has_file: cfg.resolve_vault_has_file(&vault_path),
                    vault_path: vault_path.to_string_lossy(),
                    locked,
                    count,
                },
            )
        }
        "/api/vault/unlock" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let _vault_op = lock_recover(&cfg.vault_op_lock);

            if let Some(retry_secs) = lock_recover(&cfg.vault_rate_limiter).check_locked() {
                return Some(
                    HttpResponse::json(
                        "429 Too Many Requests",
                        &serde_json::json!({
                            "error": format!(
                                "Too many failed unlock attempts. Please wait {} seconds.",
                                retry_secs
                            ),
                            "retry_after_secs": retry_secs
                        }),
                    )
                    .with_header("Retry-After", retry_secs.to_string()),
                );
            }

            let master = Zeroizing::new(
                body.get("master")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            if master.len() > 1024 {
                return Some(HttpResponse::json_error(
                    "400 Bad Request",
                    "Master password exceeds maximum allowed length (1024 bytes).",
                ));
            }

            // Snapshot vault path & KDF config under a short lock, then drop `shell_mutex`
            // before disk I/O and Argon2id key derivation so the UI loop never freezes.
            let (has_file, vault_path, kdf_cfg) = {
                let mut shell = lock_recover(shell_mutex);
                enforce_vault_auto_lock_and_sync(&mut shell, cfg);
                (
                    shell.roaming.has_encrypted_vault_on_disk(),
                    shell.roaming.vault_file_path(),
                    extract_vault_kdf_config(&shell),
                )
            };

            let cache_master_and_finish = |master_bytes: &[u8]| {
                lock_recover(&cfg.vault_rate_limiter).record_success();
                *lock_recover(&cfg.vault_session_cache) = Some(VaultSessionCache {
                    master: Zeroizing::new(master_bytes.to_vec()),
                });
                bump_state_revision();
            };

            if has_file {
                if master.chars().count() < 4 {
                    return Some(HttpResponse::json_error(
                        "400 Bad Request",
                        "Master password must be at least 4 characters long.",
                    ));
                }

                let env_str = match std::fs::read_to_string(&vault_path) {
                    Ok(s) => s,
                    Err(e) => {
                        return Some(HttpResponse::json_error(
                            "500 Internal Server Error",
                            &format!("Impossible de lire le coffre-fort: {}", e),
                        ));
                    }
                };

                let mut candidate = SingularityVault::new_locked(kdf_cfg);
                match candidate.import_and_unlock_vault(&env_str, master.as_bytes()) {
                    Ok(count) => {
                        {
                            let mut shell = lock_recover(shell_mutex);
                            shell.vault = candidate;
                            shell.sync_runtime_from_settings();
                            shell.set_verified_vault_master(master.as_bytes().to_vec());
                            cfg.note_vault_activity_and_unlock(&shell);
                        }
                        cache_master_and_finish(master.as_bytes());
                        HttpResponse::json(
                            "200 OK",
                            &serde_json::json!({ "ok": true, "count": count }),
                        )
                    }
                    Err(_) => {
                        let wait_secs = lock_recover(&cfg.vault_rate_limiter).record_failure();
                        let mut resp = HttpResponse::json(
                            "401 Unauthorized",
                            &serde_json::json!({
                                "error": "Incorrect master password (AEAD authentication failed).",
                                "retry_after_secs": wait_secs
                            }),
                        );
                        if wait_secs > 0 {
                            resp = resp.with_header("Retry-After", wait_secs.to_string());
                        }
                        resp
                    }
                }
            } else {
                // Require at least 8 Unicode characters when creating a brand-new vault.
                if master.chars().count() < 8 {
                    return Some(HttpResponse::json_error(
                        "400 Bad Request",
                        "Master password must be at least 8 characters long.",
                    ));
                }

                let now_unix = unix_now();
                let mut candidate = SingularityVault::new(kdf_cfg);
                let sealed = match candidate
                    .setup_master_password_slot(master.as_bytes(), now_unix)
                    .and_then(|()| candidate.seal_v2_envelope(now_unix))
                    .and_then(|env| env.to_json_pretty())
                {
                    Ok(s) => s,
                    Err(e) => {
                        return Some(HttpResponse::json_error(
                            "500 Internal Server Error",
                            &e.to_string(),
                        ));
                    }
                };

                let write_res = {
                    let mut shell = lock_recover(shell_mutex);
                    if shell.roaming.has_encrypted_vault_on_disk() {
                        Err("Vault already exists on disk; please unlock it.".to_string())
                    } else {
                        match shell.roaming.write_vault_envelope_to_disk(&sealed) {
                            Ok(()) => {
                                shell.vault = candidate;
                                shell.sync_runtime_from_settings();
                                shell.set_verified_vault_master(master.as_bytes().to_vec());
                                cfg.note_vault_activity_and_unlock(&shell);
                                Ok(())
                            }
                            Err(e) => {
                                shell.lock_vault();
                                cfg.mark_vault_locked();
                                Err(e)
                            }
                        }
                    }
                };

                match write_res {
                    Ok(()) => {
                        cfg.set_vault_has_file_cache(true);
                        cache_master_and_finish(master.as_bytes());
                        HttpResponse::json_bytes("200 OK", b"{\"ok\":true,\"created\":true}")
                    }
                    Err(e) => {
                        cfg.clear_vault_session_cache();
                        cfg.mark_vault_locked();
                        HttpResponse::json_error("500 Internal Server Error", &e)
                    }
                }
            }
        }
        "/api/vault/lock" => {
            if let Err(r) = require_post_json(req) {
                return Some(r);
            }
            let _vault_op = lock_recover(&cfg.vault_op_lock);
            {
                let mut shell = lock_recover(shell_mutex);
                shell.lock_vault();
            }
            cfg.clear_vault_session_cache();
            bump_state_revision();
            cfg.mark_vault_locked();
            HttpResponse::json_ok_true()
        }
        "/api/vault/list" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            #[derive(Serialize)]
            struct VaultListItemDto<'a> {
                id: &'a str,
                origin: &'a str,
                username: &'a str,
                totp_code: Option<String>,
                totp_rem: u64,
            }
            let now_sec = unix_now();
            let serialized_opt: Option<Result<Vec<u8>, serde_json::Error>> = {
                let mut shell = lock_recover(shell_mutex);
                enforce_vault_auto_lock_and_sync(&mut shell, cfg);
                shell.vault.credentials().ok().map(|creds| {
                    let mut out = Vec::with_capacity(creds.len());
                    for c in creds {
                        let totp_res = c
                            .totp_secret_base32
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                            .and_then(|sec| {
                                generate_totp_code(
                                    sec,
                                    now_sec,
                                    c.totp_period_sec,
                                    c.totp_digits,
                                    c.totp_algorithm,
                                )
                                .ok()
                            });
                        let (totp_code, totp_rem) = match totp_res {
                            Some((code, rem)) => (Some(code), rem),
                            None => (None, c.totp_period_sec.max(1)),
                        };
                        out.push(VaultListItemDto {
                            id: c.id.as_str(),
                            origin: c.origin_url.as_str(),
                            username: c.username.as_str(),
                            totp_code,
                            totp_rem,
                        });
                    }
                    serde_json::to_vec(&out)
                })
            };
            let Some(json_res) = serialized_opt else {
                return Some(
                    HttpResponse::json_bytes("200 OK", b"[]").with_header("X-Vault-Locked", "1"),
                );
            };
            HttpResponse::from_json_result("200 OK", json_res).with_header("X-Vault-Locked", "0")
        }
        "/api/vault/secret" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let found_secret = {
                let mut shell = lock_recover(shell_mutex);
                enforce_vault_auto_lock_and_sync(&mut shell, cfg);
                let found = shell.vault.credentials().ok().and_then(|creds| {
                    creds
                        .iter()
                        .find(|c| c.id == id)
                        .map(|c| Zeroizing::new(c.password_secret.clone()))
                });
                if found.is_some() {
                    shell.touch_vault_activity();
                    cfg.note_vault_activity(shell.vault_auto_lock_secs);
                }
                found
            };
            if let Some(secret) = found_secret {
                #[derive(Serialize)]
                struct VaultSecretResp<'a> {
                    ok: bool,
                    secret: &'a str,
                }
                let json_bytes = serde_json::to_vec(&VaultSecretResp {
                    ok: true,
                    secret: secret.as_str(),
                })
                .unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
                return Some(HttpResponse::secret(
                    "200 OK",
                    "application/json; charset=utf-8",
                    json_bytes,
                ));
            }
            HttpResponse::json_bytes("200 OK", b"{\"ok\":false}")
        }
        "/api/vault/add" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let _vault_op = lock_recover(&cfg.vault_op_lock);

            let origin = body
                .get("origin")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let user = body
                .get("user")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let mut pass = Zeroizing::new(
                body.get("pass")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let totp = body
                .get("totp")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);

            if origin.is_empty() || pass.is_empty() {
                return Some(HttpResponse::json_error(
                    "400 Bad Request",
                    "Site and password are required.",
                ));
            }
            if origin.len() > 2048
                || user.len() > 512
                || pass.len() > 4096
                || totp.as_ref().is_some_and(|t| t.len() > 256)
            {
                return Some(HttpResponse::json_error(
                    "400 Bad Request",
                    "Vault credential field exceeds maximum length.",
                ));
            }

            let id = generate_unique_cred_id();
            {
                let mut shell = lock_recover(shell_mutex);
                enforce_vault_auto_lock_and_sync(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(HttpResponse::json_error("401 Unauthorized", "Vault is locked."));
                }
                if let Err(e) = shell.vault.add_credential(VaultCredentialEntry {
                    id: id.clone(),
                    origin_url: origin,
                    username: user,
                    password_secret: std::mem::take(&mut *pass),
                    totp_secret_base32: totp,
                    totp_algorithm: TotpAlgorithm::Sha1,
                    totp_digits: 6,
                    totp_period_sec: 30,
                    notes: String::new(),
                }) {
                    return Some(HttpResponse::json_error("400 Bad Request", &e));
                }
                shell.touch_vault_activity();
                cfg.note_vault_activity(shell.vault_auto_lock_secs);
            }

            let persist_res = crate::api_v3::persist_unlocked_vault_off_lock(
                shell_mutex,
                Some(cfg),
                unix_now(),
            );

            if let Err(e) = persist_res {
                let mut shell = lock_recover(shell_mutex);
                let _ = shell.vault.remove_credential(&id);
                return Some(HttpResponse::json_error(
                    "500 Internal Server Error",
                    &format!("Failed to save vault to disk: {}", e),
                ));
            }
            HttpResponse::json_ok_true()
        }
        "/api/vault/delete" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let _vault_op = lock_recover(&cfg.vault_op_lock);
            let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");

            let removed_entry = {
                let mut shell = lock_recover(shell_mutex);
                enforce_vault_auto_lock_and_sync(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(HttpResponse::json_error("401 Unauthorized", "Vault is locked."));
                }
                let removed = shell
                    .vault
                    .credentials()
                    .ok()
                    .and_then(|creds| creds.iter().find(|c| c.id == id).cloned());
                if removed.is_some() {
                    let _ = shell.vault.remove_credential(id);
                    shell.touch_vault_activity();
                    cfg.note_vault_activity(shell.vault_auto_lock_secs);
                }
                removed
            };

            if removed_entry.is_none() {
                return Some(HttpResponse::json_ok_true());
            }

            let persist_res = crate::api_v3::persist_unlocked_vault_off_lock(
                shell_mutex,
                Some(cfg),
                unix_now(),
            );

            if let Err(e) = persist_res {
                if let Some(entry) = removed_entry {
                    let mut shell = lock_recover(shell_mutex);
                    let _ = shell.vault.add_credential(entry);
                }
                return Some(HttpResponse::json_error(
                    "500 Internal Server Error",
                    &format!("Failed to save vault to disk: {}", e),
                ));
            }
            HttpResponse::json_ok_true()
        }
        "/api/vault/audit" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let pw = Zeroizing::new(
                body.get("pw")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            );
            let (breached, entropy) = {
                let shell = lock_recover(shell_mutex);
                shell.vault.audit_password_security(&pw)
            };
            HttpResponse::json(
                "200 OK",
                &serde_json::json!({ "breached": breached, "entropy": entropy }),
            )
        }
        "/api/vault/export" => {
            if let Err(r) = require_post_json(req) {
                return Some(r);
            }
            let _vault_op = lock_recover(&cfg.vault_op_lock);
            let cached_master = cfg.cached_vault_master();
            // Always snapshot plaintext + master key under `shell_mutex`, then run Argon2id
            // `EncryptedSingularityVaultEnvelope::seal` completely OFF `shell_mutex`.
            let (creds_snapshot, passkeys_snapshot, master, kdf_cfg) = {
                let mut shell = lock_recover(shell_mutex);
                enforce_vault_auto_lock_and_sync(&mut shell, cfg);
                if shell.vault.is_locked() {
                    return Some(HttpResponse::text("400 Bad Request", "Vault is locked"));
                }
                let Some(master) = cached_master.or_else(|| {
                    shell
                        .verified_vault_master_bytes()
                        .map(|b| Zeroizing::new(b.to_vec()))
                }) else {
                    return Some(HttpResponse::text("400 Bad Request", "Vault is locked"));
                };
                shell.touch_vault_activity();
                cfg.note_vault_activity(shell.vault_auto_lock_secs);
                let creds = shell
                    .vault
                    .credentials()
                    .map(|c| c.to_vec())
                    .unwrap_or_default();
                let passkeys = shell
                    .vault
                    .passkeys()
                    .map(|p| p.to_vec())
                    .unwrap_or_default();
                let kdf = extract_vault_kdf_config(&shell);
                (creds, passkeys, master, kdf)
            };
            let payload = VaultPlaintextPayload {
                credentials: creds_snapshot,
                passkeys: passkeys_snapshot,
            };
            let export_res =
                EncryptedSingularityVaultEnvelope::seal(&payload, master.as_slice(), kdf_cfg)
                    .map(Zeroizing::new)
                    .map_err(|e| e.to_string());

            match export_res {
                Ok(exported) => HttpResponse::secret(
                    "200 OK",
                    "text/plain; charset=utf-8",
                    exported.as_bytes().to_vec(),
                ),
                Err(e) => HttpResponse::text("400 Bad Request", &e),
            }
        }
        "/api/clipboard/clear" => {
            if let Err(r) = require_post_json(req) {
                return Some(r);
            }
            HttpResponse::json_ok_flag(clear_system_clipboard())
        }
        "/api/preconnect" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let Ok(scrubbed_url) = check_navigation_policy_with_cfg(url, cfg, shell_mutex) else {
                return Some(json_ok_err(
                    "403 Forbidden",
                    "Preconnect blocked by navigation security policy.",
                ));
            };
            let Some(host) = singularity_core::preconnect::extract_preconnect_host(&scrubbed_url)
            else {
                return Some(json_ok_err("400 Bad Request", "Invalid preconnect URL."));
            };
            let port = parse_http_url_authority(&scrubbed_url)
                .map(|(_, p)| p)
                .unwrap_or(443);
            let fp_host = body
                .get("first_party_host")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(host.as_str())
                .to_string();
            let (allowed, warmed) = {
                let mut shell = lock_recover(shell_mutex);
                let decision = shell.core.speculation_gate.evaluate_speculation(
                    singularity_core::SpeculationPurpose::Preconnect,
                    &scrubbed_url,
                    &host,
                    &fp_host,
                    &shell.core.adblocker,
                );
                if !decision.is_allowed() {
                    (false, false)
                } else {
                    let session = shell.core.preconnect_pool.evaluate_link_intent(
                        &host,
                        HoverIntentSignal::MouseOver {
                            dwell_ms: 80,
                            velocity_px_per_sec: 50.0,
                        },
                    );
                    (true, session.is_some())
                }
            };
            if !allowed {
                return Some(HttpResponse::json_bytes(
                    "200 OK",
                    b"{\"ok\":false,\"skipped\":true}",
                ));
            }
            if warmed
                && !cfg.is_private_browsing_hint()
                && !crate::offline_debug::is_offline_debug_mode()
            {
                let ks = cfg.cached_kill_switch(shell_mutex);
                schedule_preconnect_dns_warmup(ks, host, port);
            }
            HttpResponse::json_ok_true()
        }
        "/api/open_isolated_window" => {
            let body = match require_post_json(req) {
                Ok(b) => b,
                Err(r) => return Some(r),
            };
            let url = body.get("url").and_then(|v| v.as_str()).unwrap_or("");
            match check_navigation_policy_with_cfg(url, cfg, shell_mutex) {
                Ok(scrubbed_url) => {
                    if !is_safe_launch_url(&scrubbed_url) {
                        return Some(json_ok_err(
                            "400 Bad Request",
                            "Refused unsafe isolated window URL.",
                        ));
                    }
                    launch_native_chromium_window(&scrubbed_url);
                    HttpResponse::json_ok_true()
                }
                Err(reason) => json_ok_err("403 Forbidden", &reason),
            }
        }
        "/api/navigate_check" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            let raw_url = params.get("url").map(String::as_str).unwrap_or("");
            let trimmed_url = raw_url.trim();
            let effective_url = if crate::common::starts_with_ignore_ascii_case(
                trimmed_url,
                "file:///",
            ) {
                crate::default_browser::authorize_local_browser_file_url(trimmed_url)
                    .unwrap_or_else(|| trimmed_url.to_string())
            } else {
                raw_url.to_string()
            };
            match check_navigation_policy_with_cfg(&effective_url, cfg, shell_mutex) {
                Ok(allowed_url) => HttpResponse::json(
                    "200 OK",
                    &serde_json::json!({
                        "allowed": true,
                        "scrubbed_url": allowed_url,
                    }),
                ),
                Err(reason) => {
                    let scrubbed_url = UBlockNetworkEngine::scrub_tracking_query_params(raw_url);
                    HttpResponse::json(
                        "200 OK",
                        &serde_json::json!({
                            "allowed": false,
                            "reason": reason,
                            "scrubbed_url": scrubbed_url,
                        }),
                    )
                }
            }
        }
        "/api/updater/check" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            if crate::offline_debug::is_offline_debug_mode() {
                return Some(HttpResponse::json(
                    "200 OK",
                    &serde_json::json!({
                        "current_version": env!("CARGO_PKG_VERSION"),
                        "latest_version": format!("v{}", env!("CARGO_PKG_VERSION")),
                        "update_available": false,
                        "release_url": "",
                        "offline_debug": true
                    }),
                ));
            }
            match crate::updater::check_for_updates() {
                Ok(info) => HttpResponse::json_serialize("200 OK", &info),
                Err(err) => HttpResponse::json(
                    "200 OK",
                    &serde_json::json!({ "error": err, "current_version": env!("CARGO_PKG_VERSION") }),
                ),
            }
        }
        "/api/updater/progress" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            let snap = crate::updater::get_update_progress();
            HttpResponse::json_serialize("200 OK", &snap)
        }
        "/api/updater/run" => {
            if let Err(r) = require_post_json(req) {
                return Some(r);
            }
            if crate::offline_debug::is_offline_debug_mode() {
                let progress = crate::updater::UpdateProgressSnapshot {
                    message: "Self-update disabled in offline debug mode.".into(),
                    ..Default::default()
                };
                return Some(HttpResponse::json(
                    "200 OK",
                    &serde_json::json!({
                        "status": "offline_debug_disabled",
                        "offline_debug": true,
                        "progress": progress
                    }),
                ));
            }
            let snap = crate::updater::start_self_update_async();
            HttpResponse::json(
                "200 OK",
                &serde_json::json!({
                    "status": "started",
                    "progress": snap
                }),
            )
        }
        "/api/debug/offline-status" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            let offline_debug = crate::offline_debug::is_offline_debug_mode();
            let cef_verbose =
                std::env::var_os("SINGULARITY_CEF_VERBOSE").is_some() || offline_debug;
            let (roaming_dir, chromium_profile_dir, extensions_dir, installed_extensions_count, saved_tabs_count) = {
                let shell = lock_recover(shell_mutex);
                let roaming_root = shell.roaming.root_dir().to_path_buf();
                let ext_count = crate::extensions::list_extensions(
                    &roaming_root,
                    &shell.roaming.profile.pinned_extensions,
                )
                .len();
                (
                    roaming_root,
                    shell.roaming.chromium_profile_dir(),
                    shell.roaming.extensions_dir(),
                    ext_count,
                    shell.roaming.profile.saved_tabs.len(),
                )
            };
            let cef_log_path = crate::offline_debug::cef_log_path_override()
                .unwrap_or_else(|| roaming_dir.join("cef.log"));
            HttpResponse::json(
                "200 OK",
                &serde_json::json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "offline_debug": offline_debug,
                    "roaming_dir": roaming_dir.to_string_lossy(),
                    "chromium_profile_dir": chromium_profile_dir.to_string_lossy(),
                    "extensions_dir": extensions_dir.to_string_lossy(),
                    "cef_log_path": cef_log_path.to_string_lossy(),
                    "cef_verbose": cef_verbose,
                    "installed_extensions_count": installed_extensions_count,
                    "saved_tabs_count": saved_tabs_count
                }),
            )
        }

        "/api/default_browser/status" => {
            if let Err(r) = require_get(req) {
                return Some(r);
            }
            let st = crate::default_browser::check_default_browser_status();
            default_browser_status_response(&st, None)
        }
        "/api/default_browser/set" => {
            if let Err(r) = require_post_json(req) {
                return Some(r);
            }
            match crate::default_browser::request_set_default_browser() {
                Ok(st) => default_browser_status_response(&st, Some(st.platform == "windows")),
                Err(err) => json_ok_err("400 Bad Request", &err),
            }
        }

        _ => return None,
    };
    Some(resp)
}

#[cfg(test)]
mod u1_server_security_tests {
    use super::*;

    #[test]
    fn test_install_local_and_pdf_path_validation_hardening() {
        for bad in [
            r"\\attacker\share\ext",
            "//attacker/share/ext",
            r"\\?\C:\ext",
            r"\\.\PhysicalDrive0",
            "file://attacker/share/ext",
            "file:////attacker/share/ext",
            "relative/ext",
            r"C:\Users\test\..\ext",
            r"C:\Users\test\manifest.json:stream",
        ] {
            assert!(
                validate_safe_local_extension_path(bad).is_err(),
                "expected install_local path rejection for {}",
                bad
            );
        }

        // PDF path requires absolute path, .pdf extension, existing parent, and no ADS
        assert!(validate_safe_pdf_output_path("out.pdf").is_none());
        let tmp = std::env::temp_dir();
        assert!(validate_safe_pdf_output_path(&tmp.join("out.txt").to_string_lossy()).is_none());
        assert!(
            validate_safe_pdf_output_path(
                &tmp.join("nonexistent_parent_u1_dir")
                    .join("out.pdf")
                    .to_string_lossy()
            )
            .is_none()
        );
        assert!(
            validate_safe_pdf_output_path(&format!("{}:ads", tmp.join("out.pdf").to_string_lossy()))
                .is_none()
        );
        assert!(
            validate_safe_pdf_output_path(&tmp.join("u1_valid_output.pdf").to_string_lossy())
                .is_some()
        );
    }

    #[test]
    fn test_local_media_utf8_data_url_no_panic_and_ads_rejected() {
        let store = Arc::new(Mutex::new(LocalMediaStore::default()));
        // 12 two-byte UTF-8 chars (24 bytes): byte index 11 falls inside a character!
        let multibyte = "éééééééééééé";
        assert!(multibyte.len() >= 22);
        assert!(ingest_dropped_data_image(multibyte, &store).is_err());

        let ads_path = std::env::temp_dir().join("pic.png:hidden");
        assert!(ingest_dropped_local_image(&ads_path, &store).is_err());
    }

    #[test]
    fn test_http_rejects_duplicate_security_headers_and_invalid_version() {
        let cfg = ServerConfig::new(54399);
        let cases = [
            "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:54399\r\nHost: evil.com:54399\r\n\r\n",
            "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:54399\r\nOrigin: http://127.0.0.1:54399\r\nOrigin: https://evil.com\r\n\r\n",
            "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:54399\r\nX-Singularity-Token: a\r\nX-Singularity-Token: b\r\n\r\n",
            "GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:54399\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Site: cross-site\r\n\r\n",
            "GET /api/state HTTP/9.9\r\nHost: 127.0.0.1:54399\r\n\r\n",
        ];
        for raw_req in cases {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("addr");
            let payload = raw_req.as_bytes().to_vec();
            let handle = std::thread::spawn(move || {
                let mut client = TcpStream::connect(addr).expect("connect");
                client.write_all(&payload).expect("write");
            });
            let (mut server_stream, _) = listener.accept().expect("accept");
            let mut residual = Zeroizing::new(Vec::new());
            let res = read_http_request(&mut server_stream, Duration::from_secs(2), &cfg, &mut residual);
            let _ = handle.join();
            match res {
                Err(resp) => assert_eq!(resp.status, "400 Bad Request"),
                Ok(_) => panic!("expected 400 Bad Request for malformed/duplicate HTTP request"),
            }
        }
    }

    #[test]
    fn test_favicon_disk_cache_ignores_tampered_mime_file() {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "singularity-u1-fav-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("shell"),
        ));
        let fav_dir = shell.lock().unwrap().roaming.favicons_dir();
        std::fs::create_dir_all(&fav_dir).expect("mkdir favicons");

        let target_host = format!("u1test-{}.example", hex::encode(&rnd[..4]));
        let url = format!("https://{}/favicon.ico", target_host);
        let key = favicon_cache_key(&url);
        let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01";
        std::fs::write(fav_dir.join(format!("{key}.bin")), png_bytes).expect("write bin");
        // Tamper companion `.mime` file with a different MIME type
        std::fs::write(fav_dir.join(format!("{key}.mime")), "image/svg+xml").expect("write mime");

        let req = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/favicon".to_string(),
            query: format!("host={}", target_host),
            headers: HashMap::new(),
            body: Zeroizing::new(Vec::new()),
        };
        let resp = handle_favicon_request(&req, &shell);
        assert_eq!(resp.status, "200 OK");
        assert_eq!(resp.content_type, "image/png");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_s3_normalize_safe_domain_rejects_hex_ipv4_and_adblock_cap_256_consistent() {
        // Hex/POSIX IPv4 literals must be rejected when strict_vpn_bypass == true
        for bad in [
            "0x7f.0x0.0x0.0x1",
            "127.0.0.0x1",
            "10.0.0.0x1",
            "192.168.1.0x1",
            "0x7f000001",
            "ip6-localhost",
            "ip6-loopback",
        ] {
            assert!(
                normalize_safe_domain(bad, true).is_none(),
                "normalize_safe_domain(strict) must reject '{}'",
                bad
            );
        }
        assert_eq!(
            normalize_safe_domain("https://www.Example.COM/path", true).as_deref(),
            Some("example.com")
        );

        // /api/adblock/site_toggle must NOT disable adblock in core.adblocker when cap (256) is full
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "singularity-s3-adblock-cap-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("shell"),
        ));
        {
            let mut sh = shell.lock().unwrap();
            sh.roaming.profile.adblock_disabled_domains = (0..256)
                .map(|i| format!("site{i}.example.com"))
                .collect();
        }
        let cfg = ServerConfig::new(54398);
        let req = ParsedHttpRequest {
            method: "POST".to_string(),
            path: "/api/adblock/site_toggle".to_string(),
            query: String::new(),
            headers: HashMap::from([
                ("host".to_string(), "127.0.0.1:54398".to_string()),
                ("origin".to_string(), "http://127.0.0.1:54398".to_string()),
                ("sec-fetch-site".to_string(), "same-origin".to_string()),
                ("x-singularity-token".to_string(), cfg.ipc_token.as_ref().clone()),
            ]),
            body: Zeroizing::new(
                serde_json::to_vec(&serde_json::json!({
                    "domain": "overflow.example.org",
                    "enabled": false
                }))
                .unwrap(),
            ),
        };
        let resp = dispatch_http_request(&req, &cfg, &shell);
        assert_eq!(resp.status, "400 Bad Request");
        let pol = shell
            .lock()
            .unwrap()
            .core
            .adblocker
            .get_site_policy("overflow.example.org");
        assert_ne!(
            pol.adblock_level,
            singularity_core::AdblockLevel::Off,
            "core.adblocker must not diverge from adblock_disabled_domains when at 256 cap"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod opt09_routes_tests {
    use super::*;

    #[test]
    fn boot_settings_are_bare_values_and_leave_an_untouched_sidebar_alone() {
        let mut registry = singularity_settings_registry::SettingsRegistry::new();
        let boot = boot_settings_map(registry.all_entries());
        let entry = |key: &str| {
            registry.all_entries().iter().find(|e| e.key == key).expect("known setting")
        };
        assert_eq!(
            boot.get("omnibox.autocomplete.inline_enabled").map(String::as_str),
            Some(setting_value_raw(&entry("omnibox.autocomplete.inline_enabled").current_value).as_ref())
        );
        // The UI compares against "true"/"false": no tagged JSON object may come through.
        assert!(boot.values().any(|v| v == "true"));
        assert!(boot.values().all(|v| !v.contains("\"type\"")));
        assert!(!boot.contains_key("ui.sidebar.enabled"));

        let SettingValue::Bool(default) = entry("ui.sidebar.enabled").current_value else {
            panic!("ui.sidebar.enabled is a switch");
        };
        registry.set("ui.sidebar.enabled", SettingValue::Bool(!default)).unwrap();
        let boot = boot_settings_map(registry.all_entries());
        assert_eq!(boot["ui.sidebar.enabled"], (!default).to_string());
    }

    fn authed_headers(port: u16, cfg: &ServerConfig, window_id: Option<&str>) -> HashMap<String, String> {
        let mut h = HashMap::from([
            ("host".to_string(), format!("127.0.0.1:{port}")),
            ("origin".to_string(), format!("http://127.0.0.1:{port}")),
            ("sec-fetch-site".to_string(), "same-origin".to_string()),
            ("x-singularity-token".to_string(), cfg.ipc_token.as_ref().clone()),
        ]);
        if let Some(wid) = window_id {
            h.insert("x-singularity-window".to_string(), wid.to_string());
        }
        h
    }

    #[test]
    fn test_opt09_save_tabs_releases_shell_mutex_and_state_lockfree_fast_path() {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "singularity-opt09-savetabs-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("shell"),
        ));
        {
            let mut sh = shell.lock().unwrap();
            sh.roaming.profile.restore_session = true;
            sh.private_browsing_active = false;
        }
        let port = 54397u16;
        let cfg = ServerConfig::new(port);

        // Hold `session_persist_lock` while a worker invokes `/api/profile/save_tabs`.
        // The worker must update in-memory state and DROP `shell_mutex` before waiting on
        // `session_persist_lock` for disk persistence.
        let persist_guard = cfg.session_persist_lock.lock().unwrap();
        let worker_shell = Arc::clone(&shell);
        let worker_cfg = cfg.clone();
        let wid = "win-opt09-a";
        let save_handle = std::thread::spawn(move || {
            let body = serde_json::to_vec(&serde_json::json!({
                "tabs": [
                    { "title": "Rust", "url": "https://www.rust-lang.org/" },
                    { "title": "Example", "url": "https://example.com/" }
                ],
                "tab_groups": [],
                "active_index": 1
            }))
            .unwrap();
            let req = ParsedHttpRequest {
                method: "POST".to_string(),
                path: "/api/profile/save_tabs".to_string(),
                query: String::new(),
                headers: authed_headers(port, &worker_cfg, Some(wid)),
                body: Zeroizing::new(body),
            };
            dispatch_http_request(&req, &worker_cfg, &worker_shell)
        });

        // Wait until the worker has updated `window_sessions` (so it is now paused on disk persistence)
        let deadline = Instant::now() + Duration::from_secs(3);
        while !cfg.window_sessions.lock().unwrap().contains_key(wid) {
            assert!(
                Instant::now() < deadline,
                "save_tabs worker did not update window_sessions in time"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        // `shell_mutex` MUST be free while `save_tabs` is paused in off-lock disk persistence!
        let try_shell = shell.try_lock();
        assert!(
            try_shell.is_ok(),
            "shell_mutex must be released before off-lock window session / crash checkpoint persistence"
        );
        drop(try_shell);

        // Unblock persistence and verify response + on-disk files
        drop(persist_guard);
        let save_resp = save_handle.join().expect("save_tabs join");
        assert_eq!(save_resp.status, "200 OK");

        let sessions_dir = shell.lock().unwrap().roaming.sessions_dir();
        let sess_path = sessions_dir.join(format!("{wid}.json"));
        let bak_path = sessions_dir.join(format!("{wid}.json.bak"));
        let cp_path = sessions_dir.join("crash_checkpoint.json");
        assert!(sess_path.is_file(), "expected window session json on disk");
        assert!(bak_path.is_file(), "expected window session .bak on disk");
        assert!(cp_path.is_file(), "expected crash_checkpoint.json on disk");
        let parsed_sess: crate::roaming_store::WindowSessionFile =
            serde_json::from_slice(&std::fs::read(&sess_path).unwrap()).expect("valid session json");
        assert_eq!(parsed_sess.tabs.len(), 2);
        assert_eq!(parsed_sess.active_tab_index, 1);

        // Once a window is closed, its page's late unload save must not reopen it.
        let late_wid = "win-opt09-closed";
        cfg.mark_window_session_closed(late_wid);
        let late_body = serde_json::to_vec(&serde_json::json!({
            "tabs": [{ "title": "Late", "url": "https://late.example.com/" }],
            "tab_groups": [],
            "active_index": 0
        }))
        .unwrap();
        let late_req = ParsedHttpRequest {
            method: "POST".to_string(),
            path: "/api/profile/save_tabs".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, Some(late_wid)),
            body: Zeroizing::new(late_body),
        };
        assert_eq!(dispatch_http_request(&late_req, &cfg, &shell).status, "200 OK");
        assert!(!sessions_dir.join(format!("{late_wid}.json")).exists());
        assert!(!cfg.window_sessions.lock().unwrap().contains_key(late_wid));

        // Concurrent `save_tabs` burst across two windows must not corrupt session files
        let mut burst = Vec::new();
        for i in 0..6 {
            let sh = Arc::clone(&shell);
            let c = cfg.clone();
            let w = if i % 2 == 0 { "win-opt09-a" } else { "win-opt09-b" };
            burst.push(std::thread::spawn(move || {
                let body = serde_json::to_vec(&serde_json::json!({
                    "tabs": [
                        { "title": format!("Tab {i}"), "url": format!("https://site{i}.example.com/") }
                    ],
                    "tab_groups": [],
                    "active_index": 0
                }))
                .unwrap();
                let req = ParsedHttpRequest {
                    method: "POST".to_string(),
                    path: "/api/profile/save_tabs".to_string(),
                    query: String::new(),
                    headers: authed_headers(port, &c, Some(w)),
                    body: Zeroizing::new(body),
                };
                dispatch_http_request(&req, &c, &sh)
            }));
        }
        for h in burst {
            assert_eq!(h.join().expect("burst join").status, "200 OK");
        }
        let cp_sessions: Vec<crate::roaming_store::WindowSessionFile> =
            serde_json::from_slice(&std::fs::read(&cp_path).unwrap()).expect("valid checkpoint");
        assert_eq!(cp_sessions.len(), 2);

        // Verify `/api/state?rev=<cur>` lock-free fast-path when vault is locked:
        // First fetch syncs `vault_unlocked_hint` (false) and gives current `rev`.
        let initial_state_req = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/state".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, Some(wid)),
            body: Zeroizing::new(Vec::new()),
        };
        let init_resp = dispatch_http_request(&initial_state_req, &cfg, &shell);
        assert_eq!(init_resp.status, "200 OK");

        // Hold `shell_mutex` exclusively on this thread while another thread calls `/api/state?rev=<rev>`.
        // Retry if an unrelated parallel test bumps the global `STATE_REVISION` mid-check.
        let mut verified_lockfree = false;
        for _ in 0..5 {
            let rev = STATE_REVISION.load(Ordering::Acquire);
            let held_shell = shell.lock().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let fast_shell = Arc::clone(&shell);
            let fast_cfg = cfg.clone();
            let handle = std::thread::spawn(move || {
                let fast_req = ParsedHttpRequest {
                    method: "GET".to_string(),
                    path: "/api/state".to_string(),
                    query: format!("rev={rev}"),
                    headers: authed_headers(port, &fast_cfg, Some(wid)),
                    body: Zeroizing::new(Vec::new()),
                };
                let resp = dispatch_http_request(&fast_req, &fast_cfg, &fast_shell);
                let _ = tx.send((resp.status, resp.body.as_slice().to_vec()));
            });
            match rx.recv_timeout(Duration::from_millis(500)) {
                Ok((fast_status, fast_body)) => {
                    assert_eq!(fast_status, "200 OK");
                    let fast_json: serde_json::Value =
                        serde_json::from_slice(&fast_body).expect("unchanged json");
                    assert_eq!(fast_json.get("unchanged").and_then(|v| v.as_bool()), Some(true));
                    assert_eq!(fast_json.get("rev").and_then(|v| v.as_u64()), Some(rev));
                    drop(held_shell);
                    let _ = handle.join();
                    verified_lockfree = true;
                    break;
                }
                Err(_) => {
                    let changed = STATE_REVISION.load(Ordering::Acquire) != rev;
                    drop(held_shell);
                    let _ = handle.join();
                    assert!(
                        changed,
                        "/api/state?rev=<cur> blocked on shell_mutex even though STATE_REVISION did not change"
                    );
                }
            }
        }
        assert!(verified_lockfree, "failed to verify lock-free /api/state fast path");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt09_import_2000_bookmarks_single_undo_snapshot() {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "singularity-opt09-bm2k-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("shell"),
        ));
        {
            let mut sh = shell.lock().unwrap();
            sh.roaming.profile.bookmarks.clear();
            sh.bookmarks_store = crate::bookmarks_store::BookmarksStore::new();
            assert_eq!(sh.bookmarks_store.undo_len(), 0);
        }
        let port = 54396u16;
        let cfg = ServerConfig::new(port);

        // Build a Netscape HTML export with 2,000 unique URLs + 100 duplicates
        let mut html = String::with_capacity(220_000);
        html.push_str("<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p>\n");
        for i in 0..2000 {
            html.push_str(&format!(
                "<DT><A HREF=\"https://bm{i:04}.example.com/item\">Bookmark {i}</A>\n"
            ));
        }
        for i in 0..100 {
            html.push_str(&format!(
                "<DT><A HREF=\"https://bm{i:04}.example.com/item\">Duplicate {i}</A>\n"
            ));
        }
        html.push_str("</DL><p>\n");

        let body = serde_json::to_vec(&serde_json::json!({
            "filename": "bookmarks.html",
            "content": html,
        }))
        .unwrap();
        let req = ParsedHttpRequest {
            method: "POST".to_string(),
            path: "/api/bookmarks/import-file".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, None),
            body: Zeroizing::new(body),
        };
        let resp = dispatch_http_request(&req, &cfg, &shell);
        assert_eq!(resp.status, "200 OK");
        let parsed: serde_json::Value =
            serde_json::from_slice(resp.body.as_slice()).expect("import resp json");
        assert_eq!(parsed.get("imported_count").and_then(|v| v.as_u64()), Some(2000));
        assert_eq!(parsed.get("total_count").and_then(|v| v.as_u64()), Some(2000));

        {
            let sh = shell.lock().unwrap();
            assert_eq!(sh.roaming.profile.bookmarks.len(), 2000);
            assert_eq!(
                sh.bookmarks_store.undo_len(),
                1,
                "importing 2,000 bookmarks must push exactly 1 undo snapshot via import_tree_nodes"
            );
        }

        // Re-importing duplicates must not push another undo snapshot
        let dup_body = serde_json::to_vec(&serde_json::json!({
            "filename": "dups.html",
            "content": "<DT><A HREF=\"https://bm0000.example.com/item\">Dup</A>"
        }))
        .unwrap();
        let dup_req = ParsedHttpRequest {
            method: "POST".to_string(),
            path: "/api/bookmarks/import-file".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, None),
            body: Zeroizing::new(dup_body),
        };
        let dup_resp = dispatch_http_request(&dup_req, &cfg, &shell);
        assert_eq!(dup_resp.status, "200 OK");
        assert_eq!(shell.lock().unwrap().bookmarks_store.undo_len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt06_state_lockfree_with_unlocked_vault_deadline_and_cached_arc_bytes() {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "singularity-opt06-state-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("shell"),
        ));
        let port = 54395u16;
        let cfg = ServerConfig::new(port);
        let wid = "win-opt06-main";

        // Use low KDF parameters for fast deterministic test unlock & populate 2,000 bookmarks
        // so we also verify exact field-by-field parity for large borrowed StateResponseDto payloads.
        {
            let mut sh = shell.lock().unwrap();
            let _ = sh.core.settings.set("vault.kdf.argon2id_memory_kib", SettingValue::Int(4096));
            let _ = sh.core.settings.set("vault.kdf.argon2id_iterations", SettingValue::Int(1));
            let _ = sh.core.settings.set("vault.kdf.argon2id_parallelism", SettingValue::Int(1));
            sh.sync_runtime_from_settings();
            sh.roaming.profile.bookmarks.clear();
            sh.bookmarks_store = crate::bookmarks_store::BookmarksStore::new();
            let mut nodes = Vec::with_capacity(2000);
            for i in 0..2000 {
                let url = format!("https://opt06-bm-{i:04}.example.com/path?q={i}");
                let title = format!("OPT06 Bookmark {i}");
                sh.roaming.profile.bookmarks.push(BookmarkEntry {
                    id: format!("bm-{i:04}"),
                    title: title.clone(),
                    url: url.clone(),
                });
                nodes.push(crate::bookmarks_store::BookmarkTreeNode {
                    kind: crate::bookmarks_store::BookmarkNodeKind::Url,
                    title,
                    url: Some(url),
                    nickname: None,
                    description: None,
                    tags: Vec::new(),
                    icon_only: false,
                    custom_icon: None,
                    created_unix: Some(1_700_000_000 + i as u64),
                    updated_unix: None,
                    is_bookmark_bar: false,
                    children: Vec::new(),
                });
            }
            let _ = sh.bookmarks_store.import_tree_nodes(
                &nodes,
                crate::bookmarks_store::ROOT_BOOKMARK_BAR,
                1_700_000_000,
            );
        }

        // 1. Create & unlock vault -> `vault_unlocked_hint = true`, `vault_autolock_deadline_unix > unix_now()`.
        let unlock_req = ParsedHttpRequest {
            method: "POST".to_string(),
            path: "/api/vault/unlock".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, Some(wid)),
            body: Zeroizing::new(br#"{"master":"S1ngularity!Opt06#Test"}"#.to_vec()),
        };
        let unlock_resp = dispatch_http_request(&unlock_req, &cfg, &shell);
        assert_eq!(unlock_resp.status, "200 OK");
        assert!(cfg.is_vault_unlocked_hint(), "vault_unlocked_hint must be true after unlock");
        assert!(
            cfg.vault_autolock_deadline_unix() > unix_now(),
            "vault_autolock_deadline_unix must be in the future after unlock"
        );

        // 2. First full `/api/state` builds & caches `Arc<[u8]>` with all 2,000 bookmarks.
        let full_req = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/state".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, Some(wid)),
            body: Zeroizing::new(Vec::new()),
        };
        let first_full = dispatch_http_request(&full_req, &cfg, &shell);
        assert_eq!(first_full.status, "200 OK");
        let first_bytes = first_full.body.as_slice().to_vec();
        let first_json: serde_json::Value =
            serde_json::from_slice(&first_bytes).expect("first full /api/state json");
        assert_eq!(first_json["vault_locked"].as_bool(), Some(false));
        assert_eq!(first_json["vault_has_file"].as_bool(), Some(true));
        let bookmarks_arr = first_json["bookmarks"].as_array().expect("bookmarks array");
        assert_eq!(bookmarks_arr.len(), 2000);
        assert_eq!(bookmarks_arr[0]["id"].as_str(), Some("bm-0000"));
        assert_eq!(
            bookmarks_arr[1999]["url"].as_str(),
            Some("https://opt06-bm-1999.example.com/path?q=1999")
        );
        let bar_tree = first_json["bookmarks_bar_tree"]
            .as_array()
            .expect("bookmarks_bar_tree array");
        assert_eq!(bar_tree.len(), 2000);
        assert_eq!(bar_tree[0]["kind"].as_str(), Some("url"));
        assert_eq!(bar_tree[0]["title"].as_str(), Some("OPT06 Bookmark 0"));
        assert_eq!(
            bar_tree[1999]["url"].as_str(),
            Some("https://opt06-bm-1999.example.com/path?q=1999")
        );
        // Verify every expected top-level key is present for field-by-field parity.
        for key in [
            "rev",
            "version",
            "roaming_dir",
            "onboarding_completed",
            "tutorial_v1_completed",
            "language",
            "theme_id",
            "surface_mode",
            "power_saver_mode",
            "download_dir",
            "effective_download_dir",
            "ask_where_to_save",
            "prism_download_manager_enabled",
            "auto_open_safe_extensions",
            "default_search_engine",
            "private_search_engine",
            "startup_mode",
            "startup_urls",
            "restore_session",
            "tab_unload_mode",
            "tab_unload_custom_minutes",
            "tab_unload_effective_seconds",
            "extensions",
            "saved_tabs",
            "saved_tab_groups",
            "merged_windows_count",
            "restored_windows_count",
            "is_secondary_live_window",
            "is_detached_handoff",
            "active_tab_index",
            "private_browsing",
            "bookmarks",
            "bookmarks_bar_tree",
            "mullvad_authenticated",
            "mullvad_connected",
            "mullvad_real_tunnel",
            "mullvad_linked",
            "mullvad_pc_detected",
            "mullvad_pc_path",
            "mullvad_route",
            "mullvad_bypass_domains",
            "adblock_disabled_domains",
            "ignored_update_version",
            "password_never_save_domains",
            "password_dismiss_counts",
            "strict_killswitch",
            "killswitch_blocked",
            "blocked_requests",
            "dropped_packets",
            "encrypted_tokens_count",
            "encrypted_providers",
            "vault_has_file",
            "vault_locked",
        ] {
            assert!(
                first_json.get(key).is_some(),
                "missing expected /api/state field: {key}"
            );
        }

        // 3. While `shell_mutex` is held AND vault is unlocked before deadline:
        //    (a) `/api/state?rev=<cur>` returns `200 OK { unchanged: true }` without blocking;
        //    (b) Consecutive full `/api/state` on the same `(rev, wid)` hits `state_json_cache`
        //        without blocking and returns byte-for-byte identical JSON!
        let mut verified_unlocked_fastpaths = false;
        for _ in 0..5 {
            // Re-prime cache at the latest revision in case a parallel test bumped global STATE_REVISION.
            let prime = dispatch_http_request(&full_req, &cfg, &shell);
            assert_eq!(prime.status, "200 OK");
            let prime_bytes = prime.body.as_slice().to_vec();
            let prime_json: serde_json::Value =
                serde_json::from_slice(&prime_bytes).expect("prime json");
            let rev = prime_json["rev"].as_u64().expect("prime rev");

            let held_shell = shell.lock().unwrap();

            // (a) Lock-free `/api/state?rev=<rev>` with UNLOCKED vault before deadline
            let (tx_rev, rx_rev) = std::sync::mpsc::channel();
            let h_rev = {
                let sh = Arc::clone(&shell);
                let c = cfg.clone();
                std::thread::spawn(move || {
                    let req = ParsedHttpRequest {
                        method: "GET".to_string(),
                        path: "/api/state".to_string(),
                        query: format!("rev={rev}"),
                        headers: authed_headers(port, &c, Some(wid)),
                        body: Zeroizing::new(Vec::new()),
                    };
                    let resp = dispatch_http_request(&req, &c, &sh);
                    let _ = tx_rev.send((resp.status, resp.body.as_slice().to_vec()));
                })
            };

            // (b) Lock-free cached full `/api/state` on the same `(rev, wid)`
            let (tx_full, rx_full) = std::sync::mpsc::channel();
            let h_full = {
                let sh = Arc::clone(&shell);
                let c = cfg.clone();
                std::thread::spawn(move || {
                    let req = ParsedHttpRequest {
                        method: "GET".to_string(),
                        path: "/api/state".to_string(),
                        query: String::new(),
                        headers: authed_headers(port, &c, Some(wid)),
                        body: Zeroizing::new(Vec::new()),
                    };
                    let resp = dispatch_http_request(&req, &c, &sh);
                    let _ = tx_full.send((resp.status, resp.body.as_slice().to_vec()));
                })
            };

            let rev_res = rx_rev.recv_timeout(Duration::from_millis(300));
            let full_res = rx_full.recv_timeout(Duration::from_millis(300));
            let rev_changed = STATE_REVISION.load(Ordering::Acquire) != rev;
            drop(held_shell);
            let _ = h_rev.join();
            let _ = h_full.join();

            if let (Ok((s1, b1)), Ok((s2, b2))) = (rev_res, full_res) {
                assert_eq!(s1, "200 OK");
                let j1: serde_json::Value = serde_json::from_slice(&b1).expect("unchanged json");
                assert_eq!(j1["unchanged"].as_bool(), Some(true));
                assert_eq!(j1["rev"].as_u64(), Some(rev));

                assert_eq!(s2, "200 OK");
                assert_eq!(
                    b2, prime_bytes,
                    "cached full /api/state response must be byte-for-byte identical"
                );
                verified_unlocked_fastpaths = true;
                break;
            } else {
                assert!(
                    rev_changed,
                    "/api/state blocked on shell_mutex even though rev did not change and vault deadline was in the future"
                );
            }
        }
        assert!(
            verified_unlocked_fastpaths,
            "failed to verify lock-free unlocked-vault /api/state fast paths"
        );

        // 4. Once deadline expires (`unix_now() >= deadline`), `/api/state?rev=<cur>` MUST acquire
        //    `shell_mutex`, trigger auto-lock, bump `STATE_REVISION`, and return `vault_locked: true`!
        {
            let mut sh = shell.lock().unwrap();
            sh.vault_auto_lock_secs = 1;
            cfg.sync_vault_hints_from_shell(&sh);
        }
        std::thread::sleep(Duration::from_millis(1200));
        assert!(
            unix_now() >= cfg.vault_autolock_deadline_unix(),
            "vault auto-lock deadline must have expired after 1.2s"
        );
        let cur_rev_before_expire = STATE_REVISION.load(Ordering::Acquire);
        let expired_req = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/state".to_string(),
            query: format!("rev={cur_rev_before_expire}"),
            headers: authed_headers(port, &cfg, Some(wid)),
            body: Zeroizing::new(Vec::new()),
        };
        let expired_resp = dispatch_http_request(&expired_req, &cfg, &shell);
        assert_eq!(expired_resp.status, "200 OK");
        let expired_json: serde_json::Value =
            serde_json::from_slice(expired_resp.body.as_slice()).expect("expired state json");
        assert!(
            expired_json.get("unchanged").is_none(),
            "expired vault auto-lock must not return unchanged:true"
        );
        assert_eq!(
            expired_json["vault_locked"].as_bool(),
            Some(true),
            "expired deadline must trigger vault auto-lock on /api/state?rev=<cur>"
        );
        assert!(!cfg.is_vault_unlocked_hint());
        assert_eq!(cfg.vault_autolock_deadline_unix(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_bug04_profile_update_exiting_private_mode_purges_ephemeral_downloads() {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "singularity-bug04-private-exit-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("shell"),
        ));
        let port = 54399u16;
        let cfg = ServerConfig::new(port);
        let wid = "win-bug04";

        // 1. Create a normal download before entering private mode
        let normal_id = {
            let mut sh = shell.lock().unwrap();
            let id = sh.core.download_manager.enqueue_download(
                "https://example.org/keep_me.pdf",
                "keep_me.pdf",
                None,
                Some("application/pdf"),
                Some(1024),
                false,
                None,
                unix_now(),
            );
            let persistent = sh.core.download_manager.persistent_records();
            sh.roaming
                .save_downloads_history(&persistent)
                .expect("save normal download");
            id
        };

        // 2. Enable private browsing via /api/profile/update
        let enable_req = ParsedHttpRequest {
            method: "POST".to_string(),
            path: "/api/profile/update_prefs".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, Some(wid)),
            body: Zeroizing::new(
                serde_json::to_vec(&serde_json::json!({ "private_browsing": true })).unwrap(),
            ),
        };
        let enable_resp = dispatch_http_request(&enable_req, &cfg, &shell);
        assert_eq!(enable_resp.status, "200 OK");
        assert!(shell.lock().unwrap().private_browsing_active);

        // 3. Create a private download via /api/downloads/enqueue (routed through dispatch_http_request)
        let enq_req = ParsedHttpRequest {
            method: "POST".to_string(),
            path: "/api/downloads/enqueue".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, Some(wid)),
            body: Zeroizing::new(
                serde_json::to_vec(&serde_json::json!({
                    "url": "https://private.example.org/ephemeral.pdf",
                    "filename": "ephemeral.pdf",
                    "mime": "application/pdf",
                    "total_bytes": 2048
                }))
                .unwrap(),
            ),
        };
        let enq_resp = dispatch_http_request(&enq_req, &cfg, &shell);
        assert_eq!(enq_resp.status, "200 OK");
        let enq_json: serde_json::Value = serde_json::from_slice(&enq_resp.body).unwrap();
        let priv_id = enq_json["id"].as_u64().expect("priv id");
        {
            let sh = shell.lock().unwrap();
            assert_eq!(sh.core.download_manager.records().len(), 2);
            assert_eq!(sh.core.download_manager.persistent_records().len(), 1);
            assert!(sh.core.download_manager.get(priv_id).unwrap().ephemeral_private);
        }

        // 4. Exit private browsing via /api/profile/update -> must purge ephemeral private downloads
        let disable_req = ParsedHttpRequest {
            method: "POST".to_string(),
            path: "/api/profile/update_prefs".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, Some(wid)),
            body: Zeroizing::new(
                serde_json::to_vec(&serde_json::json!({ "private_browsing": false })).unwrap(),
            ),
        };
        let disable_resp = dispatch_http_request(&disable_req, &cfg, &shell);
        assert_eq!(disable_resp.status, "200 OK");

        {
            let sh = shell.lock().unwrap();
            assert!(!sh.private_browsing_active);
            assert_eq!(sh.core.download_manager.records().len(), 1);
            assert!(sh.core.download_manager.get(priv_id).is_none());
            assert!(sh.core.download_manager.get(normal_id).is_some());
            sh.roaming.flush_async_persistence();
            let loaded = sh.roaming.load_downloads_history();
            assert_eq!(loaded.len(), 1);
            assert_eq!(loaded[0].filename, "keep_me.pdf");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_feat14_startup_specific_urls_and_private_search_engine_prefs() {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "singularity-feat14-prefs-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("shell"),
        ));
        let port = 54414u16;
        let cfg = ServerConfig::new(port);
        let wid = "win-feat14";

        // 1. Valid update: startup_mode=specific_urls, startup_urls, private_search_engine
        let ok_req = ParsedHttpRequest {
            method: "POST".to_string(),
            path: "/api/profile/update_prefs".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, Some(wid)),
            body: Zeroizing::new(
                serde_json::to_vec(&serde_json::json!({
                    "startup_mode": "specific_urls",
                    "startup_urls": [
                        "https://example.com",
                        "http://rust-lang.org/learn",
                        "https://example.com"
                    ],
                    "private_search_engine": "startpage"
                }))
                .unwrap(),
            ),
        };
        let ok_resp = dispatch_http_request(&ok_req, &cfg, &shell);
        assert_eq!(ok_resp.status, "200 OK");
        let ok_json: serde_json::Value = serde_json::from_slice(&ok_resp.body).unwrap();
        assert_eq!(ok_json["startup_mode"], "specific_urls");
        assert_eq!(ok_json["restore_session"], false);
        assert_eq!(ok_json["private_search_engine"], "startpage");
        assert_eq!(
            ok_json["startup_urls"],
            serde_json::json!(["https://example.com", "http://rust-lang.org/learn"])
        );

        // 2. Verify /api/state exposes startup_mode, startup_urls, private_search_engine
        let state_req = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/state".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, Some(wid)),
            body: Zeroizing::new(Vec::new()),
        };
        let state_resp = dispatch_http_request(&state_req, &cfg, &shell);
        assert_eq!(state_resp.status, "200 OK");
        let state_json: serde_json::Value = serde_json::from_slice(&state_resp.body).unwrap();
        assert_eq!(state_json["startup_mode"], "specific_urls");
        assert_eq!(state_json["private_search_engine"], "startpage");
        assert_eq!(
            state_json["startup_urls"],
            serde_json::json!(["https://example.com", "http://rust-lang.org/learn"])
        );

        // 3. Reject invalid startup_mode and unsafe URL schemes
        for bad_body in [
            serde_json::json!({ "startup_mode": "unknown_mode" }),
            serde_json::json!({ "startup_urls": ["javascript:alert(1)"] }),
            serde_json::json!({ "startup_urls": ["file:///etc/passwd"] }),
        ] {
            let bad_req = ParsedHttpRequest {
                method: "POST".to_string(),
                path: "/api/profile/update_prefs".to_string(),
                query: String::new(),
                headers: authed_headers(port, &cfg, Some(wid)),
                body: Zeroizing::new(serde_json::to_vec(&bad_body).unwrap()),
            };
            let bad_resp = dispatch_http_request(&bad_req, &cfg, &shell);
            assert_eq!(bad_resp.status, "400 Bad Request");
        }

        // 4. Max 20 URLs cap
        let many_urls: Vec<String> = (1..=25)
            .map(|i| format!("https://site{i}.example.com"))
            .collect();
        let cap_req = ParsedHttpRequest {
            method: "POST".to_string(),
            path: "/api/profile/update_prefs".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, Some(wid)),
            body: Zeroizing::new(
                serde_json::to_vec(&serde_json::json!({ "startup_urls": many_urls })).unwrap(),
            ),
        };
        let cap_resp = dispatch_http_request(&cap_req, &cfg, &shell);
        assert_eq!(cap_resp.status, "200 OK");
        let cap_json: serde_json::Value = serde_json::from_slice(&cap_resp.body).unwrap();
        assert_eq!(cap_json["startup_urls"].as_array().unwrap().len(), 20);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_routes_hardening_method_enforcement_atomic_prefs_bookmark_toggle_and_settings_query() {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "singularity-routes-hardening-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("shell"),
        ));
        let port = 54415u16;
        let cfg = ServerConfig::new(port);

        // 1. Read-only GET route rejects POST with 405 Method Not Allowed
        let post_state = ParsedHttpRequest {
            method: "POST".to_string(),
            path: "/api/state".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, None),
            body: Zeroizing::new(b"{}".to_vec()),
        };
        assert_eq!(
            dispatch_http_request(&post_state, &cfg, &shell).status,
            "405 Method Not Allowed"
        );

        // 2. /api/profile/update_prefs is atomic: invalid startup_mode must NOT flip private_browsing
        {
            let mut sh = shell.lock().unwrap();
            sh.private_browsing_active = true;
        }
        let bad_atomic_req = ParsedHttpRequest {
            method: "POST".to_string(),
            path: "/api/profile/update_prefs".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, None),
            body: Zeroizing::new(
                serde_json::to_vec(&serde_json::json!({
                    "private_browsing": false,
                    "startup_mode": "invalid_mode"
                }))
                .unwrap(),
            ),
        };
        assert_eq!(
            dispatch_http_request(&bad_atomic_req, &cfg, &shell).status,
            "400 Bad Request"
        );
        assert!(
            shell.lock().unwrap().private_browsing_active,
            "failed update_prefs must not partially mutate private_browsing_active"
        );

        // 3. /api/bookmarks/toggle rejects javascript: URLs
        let xss_bm_req = ParsedHttpRequest {
            method: "POST".to_string(),
            path: "/api/bookmarks/toggle".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, None),
            body: Zeroizing::new(
                serde_json::to_vec(&serde_json::json!({
                    "url": "javascript:alert(1)",
                    "title": "bad"
                }))
                .unwrap(),
            ),
        };
        assert_eq!(
            dispatch_http_request(&xss_bm_req, &cfg, &shell).status,
            "400 Bad Request"
        );

        // 4. /api/settings/query clamps row_h=0 without panicking
        let query_zero_req = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/settings/query".to_string(),
            query: "row_h=0&height=0&scroll=999999999999".to_string(),
            headers: authed_headers(port, &cfg, None),
            body: Zeroizing::new(Vec::new()),
        };
        assert_eq!(
            dispatch_http_request(&query_zero_req, &cfg, &shell).status,
            "200 OK"
        );

        // 5. /api/profile/save_tabs rejects malformed tabs payload
        let bad_tabs_req = ParsedHttpRequest {
            method: "POST".to_string(),
            path: "/api/profile/save_tabs".to_string(),
            query: String::new(),
            headers: authed_headers(port, &cfg, None),
            body: Zeroizing::new(br#"{"tabs":"not-an-array"}"#.to_vec()),
        };
        assert_eq!(
            dispatch_http_request(&bad_tabs_req, &cfg, &shell).status,
            "400 Bad Request"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}


