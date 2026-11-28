use super::*;

pub(super) fn detect_favicon_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 4 || bytes.len() > 131_072 {
        return None;
    }
    if let Some(mime) = detect_image_magic_mime(bytes) {
        return Some(mime);
    }
    if let Ok(txt) = std::str::from_utf8(bytes) {
        if is_safe_svg(txt) {
            return Some("image/svg+xml");
        }
    }
    None
}

pub(super) fn is_valid_favicon_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

pub(super) fn favicon_ram_cache() -> &'static Mutex<HashMap<String, (Arc<[u8]>, &'static str)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (Arc<[u8]>, &'static str)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) static ACTIVE_FAVICON_FETCHES: AtomicUsize = AtomicUsize::new(0);
pub(super) const MAX_CONCURRENT_FAVICON_FETCHES: usize = 6;

pub(super) struct FaviconFetchGuard;
impl Drop for FaviconFetchGuard {
    fn drop(&mut self) {
        ACTIVE_FAVICON_FETCHES.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) fn try_acquire_favicon_fetch_slot() -> Option<FaviconFetchGuard> {
    for attempt in 0..8 {
        let cur = ACTIVE_FAVICON_FETCHES.load(Ordering::Acquire);
        if cur < MAX_CONCURRENT_FAVICON_FETCHES
            && ACTIVE_FAVICON_FETCHES
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            return Some(FaviconFetchGuard);
        }
        if attempt < 7 {
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    None
}

pub(super) fn fetch_favicon_bytes_safe(
    start_url: &str,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> Option<(Vec<u8>, &'static str)> {
    const MAX_FAVICON_BYTES: usize = 131_072;
    let uniform_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    let mut current_url = strip_trailing_dot_from_url_host(start_url);

    for _hop in 0..=3 {
        current_url = strip_trailing_dot_from_url_host(&current_url);
        let (host, port) = parse_http_url_authority(&current_url).ok()?;
        // Lock `shell_mutex` ONLY for fast in-memory adblocker + Arc<KillSwitch> clone,
        // then DROP it BEFORE blocking DNS so slow DNS never freezes the UI thread!
        let kill_switch = {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let decision = shell.core.adblocker.evaluate_request(
                &current_url,
                &host,
                &host,
                NetworkResourceType::Image,
            );
            if matches!(
                decision,
                FilterDecision::BlockedByDomainRule(_) | FilterDecision::BlockedByPatternRule(_)
            ) {
                return None;
            }
            shell.core.mullvad_vpn.kill_switch().clone()
        };
        let resolved_ips = kill_switch
            .authorize_outbound_host_and_dns(&host, port)
            .ok()?;

        #[cfg(target_os = "windows")]
        let (status_code, location, body_vec) = {
            let resp = crate::winhttp_client::winhttp_get_no_redirect_pinned(
                &current_url,
                MAX_FAVICON_BYTES,
                uniform_ua,
                2_500,
                resolved_ips.first().copied(),
                Some(is_allowed_public_ip),
            )
            .ok()?;
            (resp.status_code, resp.location, resp.body)
        };

        #[cfg(not(target_os = "windows"))]
        let (status_code, location, body_vec) = {
            let mut cmd = system_curl_command();
            cmd.args([
                "-sS",
                "-i",
                "-g",
                "--proto",
                "=http,https",
                "--proto-redir",
                "=http,https",
                "--max-filesize",
                &MAX_FAVICON_BYTES.to_string(),
                "--connect-timeout",
                "2",
                "--max-time",
                "4",
                "-A",
                uniform_ua,
                "-H",
                "Accept: image/avif,image/webp,image/png,image/svg+xml,image/x-icon,image/*;q=0.8,*/*;q=0.5",
            ]);
            let bare_host = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.');
            if !bare_host.is_empty() && bare_host.parse::<IpAddr>().is_err() {
                if let Some(ip) = resolved_ips.first() {
                    let ip_str = match ip {
                        IpAddr::V4(v4) => v4.to_string(),
                        IpAddr::V6(v6) => format!("[{}]", v6),
                    };
                    cmd.arg("--resolve")
                        .arg(format!("{}:{}:{}", bare_host, port, ip_str));
                }
            }
            cmd.arg("--").arg(&current_url);

            let raw_stdout = run_curl_bounded(cmd, MAX_FAVICON_BYTES + 16 * 1024)?;
            let (code, loc, _ct, body_slice) = parse_curl_http_response(&raw_stdout)?;
            (code, loc, body_slice.to_vec())
        };

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let loc = location?;
            current_url = strip_trailing_dot_from_url_host(&resolve_redirect_url(&current_url, &loc)?);
            continue;
        }
        if status_code != 200 || body_vec.is_empty() || body_vec.len() > MAX_FAVICON_BYTES {
            return None;
        }
        let mime = detect_favicon_mime(&body_vec)?;
        return Some((body_vec, mime));
    }
    None
}

pub(super) fn prune_favicon_cache_if_needed(favicons_dir: &std::path::Path) {
    const MAX_CACHED_FAVICONS: usize = 400;
    let Ok(rd) = std::fs::read_dir(favicons_dir) else {
        return;
    };
    let mut entries: Vec<(std::time::SystemTime, std::path::PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("bin") {
            let mtime = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            entries.push((mtime, p));
        }
    }
    if entries.len() < MAX_CACHED_FAVICONS {
        return;
    }
    entries.sort_by_key(|(t, _)| *t);
    let to_remove = entries.len().saturating_sub(MAX_CACHED_FAVICONS - 40);
    for (_, p) in entries.into_iter().take(to_remove) {
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(p.with_extension("mime"));
        let _ = std::fs::remove_file(p.with_extension("miss"));
    }
}

pub(super) fn cache_favicon_in_ram(key: &str, bytes: Arc<[u8]>, mime: &'static str) {
    if let Ok(mut ram) = favicon_ram_cache().lock() {
        if ram.len() >= 400 {
            ram.clear();
        }
        ram.insert(key.to_string(), (bytes, mime));
    }
}

pub(super) fn favicon_cache_key(url: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(url.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..16])
}

pub(super) fn is_fresh_favicon_miss(miss_path: &Path) -> bool {
    if let Ok(meta) = std::fs::metadata(miss_path) {
        if let Ok(modified) = meta.modified() {
            return modified.elapsed().map(|d| d.as_secs() < 1800).unwrap_or(false);
        }
    }
    false
}

fn read_cached_favicon_bytes_safe(bin_path: &Path) -> Option<Vec<u8>> {
    const MAX_FAVICON_BYTES: usize = 131_072;
    let meta = std::fs::symlink_metadata(bin_path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return None;
        }
    }
    if meta.len() == 0 || meta.len() > MAX_FAVICON_BYTES as u64 {
        return None;
    }
    let file = std::fs::File::open(bin_path).ok()?;
    let fmeta = file.metadata().ok()?;
    if !fmeta.is_file() || fmeta.len() == 0 || fmeta.len() > MAX_FAVICON_BYTES as u64 {
        return None;
    }
    let mut bytes = Vec::with_capacity((fmeta.len() as usize).min(MAX_FAVICON_BYTES));
    file.take((MAX_FAVICON_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.is_empty() || bytes.len() > MAX_FAVICON_BYTES {
        return None;
    }
    Some(bytes)
}

pub(super) fn handle_favicon_request(
    req: &ParsedHttpRequest,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> HttpResponse {
    const FAVICON_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

    let q = parse_query_params(&req.query);
    let host_raw = q
        .get("host")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let icon_raw = q.get("icon").map(|s| s.trim()).unwrap_or("");

    let mut candidates: Vec<String> = Vec::with_capacity(2);
    if !icon_raw.is_empty() && icon_raw.len() <= 512 && parse_http_url_authority(icon_raw).is_ok() {
        candidates.push(strip_trailing_dot_from_url_host(icon_raw));
    }
    if is_valid_favicon_host(&host_raw) {
        let root_ico = format!("https://{}/favicon.ico", host_raw);
        if !candidates.contains(&root_ico) {
            candidates.push(root_ico);
        }
    }
    if candidates.is_empty() {
        return HttpResponse::text("400 Bad Request", "Invalid favicon target");
    }

    let (is_private, favicons_dir) = {
        let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
        (shell.private_browsing_active, shell.roaming.favicons_dir())
    };

    // Private browsing mode: NEVER touch disk (`favicons/`) or shared RAM cache.
    if is_private {
        let Some(_slot_guard) = try_acquire_favicon_fetch_slot() else {
            return HttpResponse::text("503 Service Unavailable", "Favicon fetcher busy")
                .with_header("Cache-Control", "no-store");
        };
        for cand in &candidates {
            if let Some((bytes, mime)) = fetch_favicon_bytes_safe(cand, shell_mutex) {
                return HttpResponse::new("200 OK", mime, bytes)
                    .with_header("Cache-Control", "no-store")
                    .with_header("Content-Security-Policy", FAVICON_CSP);
            }
        }
        return HttpResponse::text("404 Not Found", "Favicon not found")
            .with_header("Cache-Control", "no-store");
    }

    let mut cand_keys: Vec<(&String, String)> = Vec::with_capacity(candidates.len());
    for c in &candidates {
        cand_keys.push((c, favicon_cache_key(c)));
    }

    // Fast path 1: zero-disk, zero-copy, zero-lock-on-shell RAM cache hit keyed per candidate URL
    let ram_hit = favicon_ram_cache().lock().ok().and_then(|ram| {
        cand_keys
            .iter()
            .find_map(|(_, key)| ram.get(key).map(|(b, ct)| (Arc::clone(b), *ct)))
    });
    if let Some((shared_bytes, ct)) = ram_hit {
        return HttpResponse::shared("200 OK", ct, shared_bytes)
            .with_header("Cache-Control", "private, max-age=86400")
            .with_header("Content-Security-Policy", FAVICON_CSP);
    }

    // Fast path 2: disk cache lookup keyed strictly by each candidate's own URL hash.
    // Always derive Content-Type from magic-byte / SVG verification (never trust `.mime` on disk).
    for (_, key) in &cand_keys {
        let bin_path = favicons_dir.join(format!("{}.bin", key));
        if let Some(bytes) = read_cached_favicon_bytes_safe(&bin_path) {
            if let Some(verified_mime) = detect_favicon_mime(&bytes) {
                let shared: Arc<[u8]> = Arc::from(bytes);
                cache_favicon_in_ram(key, Arc::clone(&shared), verified_mime);
                return HttpResponse::shared("200 OK", verified_mime, shared)
                    .with_header("Cache-Control", "private, max-age=86400")
                    .with_header("Content-Security-Policy", FAVICON_CSP);
            }
        }
    }

    if cand_keys
        .iter()
        .all(|(_, key)| is_fresh_favicon_miss(&favicons_dir.join(format!("{}.miss", key))))
    {
        return HttpResponse::text("404 Not Found", "Favicon unavailable")
            .with_header("Cache-Control", "private, max-age=600");
    }

    let Some(_slot_guard) = try_acquire_favicon_fetch_slot() else {
        return HttpResponse::text("503 Service Unavailable", "Favicon fetcher busy")
            .with_header("Cache-Control", "no-store");
    };

    for (cand, key) in &cand_keys {
        let miss_path = favicons_dir.join(format!("{}.miss", key));
        if is_fresh_favicon_miss(&miss_path) {
            continue;
        }
        if let Some((bytes, mime)) = fetch_favicon_bytes_safe(cand, shell_mutex) {
            let now_private = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.private_browsing_active
            };
            if !now_private {
                let _ = std::fs::create_dir_all(&favicons_dir);
                prune_favicon_cache_if_needed(&favicons_dir);
                let bin_path = favicons_dir.join(format!("{}.bin", key));
                let mime_path = favicons_dir.join(format!("{}.mime", key));
                let _ = std::fs::write(&bin_path, &bytes);
                let _ = std::fs::write(&mime_path, mime);
                let _ = std::fs::remove_file(&miss_path);
                let shared: Arc<[u8]> = Arc::from(bytes);
                cache_favicon_in_ram(key, Arc::clone(&shared), mime);
                return HttpResponse::shared("200 OK", mime, shared)
                    .with_header("Cache-Control", "private, max-age=86400")
                    .with_header("Content-Security-Policy", FAVICON_CSP);
            }
            return HttpResponse::new("200 OK", mime, bytes)
                .with_header("Cache-Control", "no-store")
                .with_header("Content-Security-Policy", FAVICON_CSP);
        } else {
            let now_private = {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.private_browsing_active
            };
            if !now_private {
                let _ = std::fs::create_dir_all(&favicons_dir);
                let _ = std::fs::write(&miss_path, b"0");
            }
        }
    }

    HttpResponse::text("404 Not Found", "Favicon not found")
        .with_header("Cache-Control", "private, max-age=600")
}

