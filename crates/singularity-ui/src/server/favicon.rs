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

const MAX_RAM_FAVICONS: usize = 400;
const RAM_FAVICON_EVICT_BATCH: usize = 40;
const FAVICON_MISS_TTL_SECS: u64 = 1800;
const MAX_RAM_FAVICON_MISSES: usize = 512;
const FAVICON_PRUNE_INTERVAL: usize = 32;

pub(super) struct FaviconRamCache {
    map: HashMap<String, (Arc<[u8]>, &'static str, u64)>,
    seq: u64,
}

impl FaviconRamCache {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            seq: 0,
        }
    }

    pub(super) fn get(&mut self, key: &str) -> Option<(Arc<[u8]>, &'static str)> {
        let entry = self.map.get_mut(key)?;
        self.seq = self.seq.wrapping_add(1);
        entry.2 = self.seq;
        Some((Arc::clone(&entry.0), entry.1))
    }

    pub(super) fn insert(&mut self, key: String, bytes: Arc<[u8]>, mime: &'static str) {
        self.seq = self.seq.wrapping_add(1);
        let stamp = self.seq;
        if !self.map.contains_key(&key) && self.map.len() >= MAX_RAM_FAVICONS {
            let mut by_age: Vec<(u64, String)> = self
                .map
                .iter()
                .map(|(k, (_, _, s))| (*s, k.clone()))
                .collect();
            let evict_count = self
                .map
                .len()
                .saturating_sub(MAX_RAM_FAVICONS - RAM_FAVICON_EVICT_BATCH)
                .max(1)
                .min(by_age.len());
            if evict_count < by_age.len() {
                by_age.select_nth_unstable_by_key(evict_count, |(s, _)| *s);
            }
            for (_, old_key) in by_age.into_iter().take(evict_count) {
                self.map.remove(&old_key);
            }
        }
        self.map.insert(key, (bytes, mime, stamp));
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.map.len()
    }

    #[cfg(test)]
    pub(super) fn contains_key(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }
}

pub(super) fn favicon_ram_cache() -> &'static Mutex<FaviconRamCache> {
    static CACHE: OnceLock<Mutex<FaviconRamCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(FaviconRamCache::new()))
}

fn favicon_miss_ram_cache() -> &'static Mutex<HashMap<String, Instant>> {
    static MISS_CACHE: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    MISS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn is_fresh_favicon_miss_in_ram(key: &str) -> bool {
    let Ok(mut map) = favicon_miss_ram_cache().lock() else {
        return false;
    };
    if let Some(&recorded_at) = map.get(key) {
        if recorded_at.elapsed().as_secs() < FAVICON_MISS_TTL_SECS {
            return true;
        }
        map.remove(key);
    }
    false
}

pub(super) fn record_favicon_miss_in_ram(key: &str) {
    if let Ok(mut map) = favicon_miss_ram_cache().lock() {
        let now = Instant::now();
        if !map.contains_key(key) && map.len() >= MAX_RAM_FAVICON_MISSES {
            map.retain(|_, ts| now.saturating_duration_since(*ts).as_secs() < FAVICON_MISS_TTL_SECS);
            if map.len() >= MAX_RAM_FAVICON_MISSES {
                let mut by_age: Vec<(Instant, String)> =
                    map.iter().map(|(k, ts)| (*ts, k.clone())).collect();
                let evict_count = by_age.len().min(64);
                if evict_count < by_age.len() {
                    by_age.select_nth_unstable_by_key(evict_count, |(ts, _)| *ts);
                }
                for (_, old_key) in by_age.into_iter().take(evict_count) {
                    map.remove(&old_key);
                }
            }
        }
        map.insert(key.to_string(), now);
    }
}

fn clear_favicon_miss_in_ram(key: &str) {
    if let Ok(mut map) = favicon_miss_ram_cache().lock() {
        map.remove(key);
    }
}

type InFlightFaviconResult = Option<(Arc<[u8]>, &'static str)>;
type InFlightFaviconEntry = Arc<(Mutex<Option<InFlightFaviconResult>>, Condvar)>;

fn favicon_in_flight() -> &'static Mutex<HashMap<String, InFlightFaviconEntry>> {
    static IN_FLIGHT: OnceLock<Mutex<HashMap<String, InFlightFaviconEntry>>> = OnceLock::new();
    IN_FLIGHT.get_or_init(|| Mutex::new(HashMap::new()))
}

enum SingleflightRole {
    Leader(InFlightLeaderGuard),
    Follower(InFlightFaviconEntry),
}

struct InFlightLeaderGuard {
    key: String,
    entry: InFlightFaviconEntry,
    completed: bool,
}

impl InFlightLeaderGuard {
    fn complete(mut self, result: InFlightFaviconResult) {
        self.finish(result);
    }

    fn finish(&mut self, result: InFlightFaviconResult) {
        if self.completed {
            return;
        }
        self.completed = true;
        if let Ok(mut map) = favicon_in_flight().lock() {
            map.remove(&self.key);
        }
        let (lock, cvar) = &*self.entry;
        if let Ok(mut guard) = lock.lock() {
            *guard = Some(result);
        }
        cvar.notify_all();
    }
}

impl Drop for InFlightLeaderGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.finish(None);
        }
    }
}

fn enter_favicon_singleflight(key: &str) -> SingleflightRole {
    let mut map = favicon_in_flight()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = map.get(key) {
        return SingleflightRole::Follower(Arc::clone(existing));
    }
    let entry: InFlightFaviconEntry = Arc::new((Mutex::new(None), Condvar::new()));
    map.insert(key.to_string(), Arc::clone(&entry));
    SingleflightRole::Leader(InFlightLeaderGuard {
        key: key.to_string(),
        entry,
        completed: false,
    })
}

fn wait_for_favicon_singleflight(entry: &InFlightFaviconEntry) -> InFlightFaviconResult {
    let (lock, cvar) = &**entry;
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        if let Some(ref res) = *guard {
            return res.as_ref().map(|(b, ct)| (Arc::clone(b), *ct));
        }
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return None;
        };
        if rem.is_zero() {
            return None;
        }
        let (next_guard, timeout_res) = cvar
            .wait_timeout(guard, rem)
            .unwrap_or_else(|e| e.into_inner());
        guard = next_guard;
        if timeout_res.timed_out() {
            return guard.as_ref().and_then(|res| {
                res.as_ref().map(|(b, ct)| (Arc::clone(b), *ct))
            });
        }
    }
}

static FAVICON_WRITES_SINCE_PRUNE: AtomicUsize = AtomicUsize::new(0);
static FAVICON_PRUNE_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

pub(super) fn maybe_prune_favicon_cache(favicons_dir: &std::path::Path) {
    let writes = FAVICON_WRITES_SINCE_PRUNE.fetch_add(1, Ordering::Relaxed) + 1;
    if writes % FAVICON_PRUNE_INTERVAL != 0 {
        return;
    }
    if FAVICON_PRUNE_IN_PROGRESS
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    struct PruneGuard;
    impl Drop for PruneGuard {
        fn drop(&mut self) {
            FAVICON_PRUNE_IN_PROGRESS.store(false, Ordering::Release);
        }
    }
    let _guard = PruneGuard;
    prune_favicon_cache_if_needed(favicons_dir);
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
    clear_favicon_miss_in_ram(key);
    if let Ok(mut ram) = favicon_ram_cache().lock() {
        ram.insert(key.to_string(), bytes, mime);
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
    let ram_hit = favicon_ram_cache().lock().ok().and_then(|mut ram| {
        cand_keys
            .iter()
            .find_map(|(_, key)| ram.get(key))
    });
    if let Some((shared_bytes, ct)) = ram_hit {
        return HttpResponse::shared("200 OK", ct, shared_bytes)
            .with_header("Cache-Control", "private, max-age=86400")
            .with_header("Content-Security-Policy", FAVICON_CSP);
    }

    // Fast path 1b: RAM negative cache (zero disk `stat()` / zero DNS storm for known dead hosts)
    let mut ram_misses: Vec<bool> = Vec::with_capacity(cand_keys.len());
    for (_, key) in &cand_keys {
        ram_misses.push(is_fresh_favicon_miss_in_ram(key));
    }
    if ram_misses.iter().all(|&m| m) {
        return HttpResponse::text("404 Not Found", "Favicon unavailable")
            .with_header("Cache-Control", "private, max-age=600");
    }

    // Fast path 2: disk cache lookup keyed strictly by each candidate's own URL hash.
    // Always derive Content-Type from magic-byte / SVG verification (never trust `.mime` on disk).
    for ((_, key), &is_ram_miss) in cand_keys.iter().zip(ram_misses.iter()) {
        if is_ram_miss {
            continue;
        }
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

    let mut all_known_miss = true;
    for ((_, key), is_miss) in cand_keys.iter().zip(ram_misses.iter_mut()) {
        if *is_miss {
            continue;
        }
        if is_fresh_favicon_miss(&favicons_dir.join(format!("{}.miss", key))) {
            record_favicon_miss_in_ram(key);
            *is_miss = true;
        } else {
            all_known_miss = false;
        }
    }
    if all_known_miss {
        return HttpResponse::text("404 Not Found", "Favicon unavailable")
            .with_header("Cache-Control", "private, max-age=600");
    }

    let mut fetcher_busy = false;
    for ((cand, key), &is_miss) in cand_keys.iter().zip(ram_misses.iter()) {
        if is_miss {
            continue;
        }
        match enter_favicon_singleflight(key) {
            SingleflightRole::Follower(entry) => {
                if let Some((shared, mime)) = wait_for_favicon_singleflight(&entry) {
                    return HttpResponse::shared("200 OK", mime, shared)
                        .with_header("Cache-Control", "private, max-age=86400")
                        .with_header("Content-Security-Policy", FAVICON_CSP);
                }
            }
            SingleflightRole::Leader(leader_guard) => {
                // Double-check RAM cache in case a previous leader completed right before we registered.
                if let Some((shared, mime)) = favicon_ram_cache()
                    .lock()
                    .ok()
                    .and_then(|mut ram| ram.get(key))
                {
                    leader_guard.complete(Some((Arc::clone(&shared), mime)));
                    return HttpResponse::shared("200 OK", mime, shared)
                        .with_header("Cache-Control", "private, max-age=86400")
                        .with_header("Content-Security-Policy", FAVICON_CSP);
                }
                if is_fresh_favicon_miss_in_ram(key) {
                    leader_guard.complete(None);
                    continue;
                }
                let Some(_slot_guard) = try_acquire_favicon_fetch_slot() else {
                    leader_guard.complete(None);
                    fetcher_busy = true;
                    break;
                };
                if let Some((bytes, mime)) = fetch_favicon_bytes_safe(cand, shell_mutex) {
                    let now_private = {
                        let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        shell.private_browsing_active
                    };
                    if !now_private {
                        let _ = std::fs::create_dir_all(&favicons_dir);
                        maybe_prune_favicon_cache(&favicons_dir);
                        let bin_path = favicons_dir.join(format!("{}.bin", key));
                        let mime_path = favicons_dir.join(format!("{}.mime", key));
                        let miss_path = favicons_dir.join(format!("{}.miss", key));
                        let _ = std::fs::write(&bin_path, &bytes);
                        let _ = std::fs::write(&mime_path, mime);
                        let _ = std::fs::remove_file(&miss_path);
                        let shared: Arc<[u8]> = Arc::from(bytes);
                        cache_favicon_in_ram(key, Arc::clone(&shared), mime);
                        leader_guard.complete(Some((Arc::clone(&shared), mime)));
                        return HttpResponse::shared("200 OK", mime, shared)
                            .with_header("Cache-Control", "private, max-age=86400")
                            .with_header("Content-Security-Policy", FAVICON_CSP);
                    }
                    leader_guard.complete(None);
                    return HttpResponse::new("200 OK", mime, bytes)
                        .with_header("Cache-Control", "no-store")
                        .with_header("Content-Security-Policy", FAVICON_CSP);
                } else {
                    let now_private = {
                        let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        shell.private_browsing_active
                    };
                    if !now_private {
                        record_favicon_miss_in_ram(key);
                        let _ = std::fs::create_dir_all(&favicons_dir);
                        let miss_path = favicons_dir.join(format!("{}.miss", key));
                        let _ = std::fs::write(&miss_path, b"0");
                    }
                    leader_guard.complete(None);
                }
            }
        }
    }

    if fetcher_busy {
        return HttpResponse::text("503 Service Unavailable", "Favicon fetcher busy")
            .with_header("Cache-Control", "no-store");
    }

    HttpResponse::text("404 Not Found", "Favicon not found")
        .with_header("Cache-Control", "private, max-age=600")
}

#[cfg(test)]
mod opt09_favicon_tests {
    use super::*;

    #[test]
    fn test_opt09_favicon_ram_cache_partial_lru_eviction() {
        let mut cache = FaviconRamCache::new();
        let sample: Arc<[u8]> = Arc::from(&b"\x89PNG\r\n\x1a\n"[..]);
        for i in 0..MAX_RAM_FAVICONS {
            cache.insert(format!("k{i}"), Arc::clone(&sample), "image/png");
        }
        assert_eq!(cache.len(), MAX_RAM_FAVICONS);

        // Touch k0 so it becomes the most recently used entry
        assert!(cache.get("k0").is_some());

        // Inserting one more entry must evict only ~RAM_FAVICON_EVICT_BATCH (40) oldest entries,
        // never wiping the entire 400-entry cache!
        cache.insert("k_new".to_string(), Arc::clone(&sample), "image/png");
        assert_eq!(
            cache.len(),
            MAX_RAM_FAVICONS - RAM_FAVICON_EVICT_BATCH + 1,
            "expected bounded partial eviction preserving hot entries"
        );
        assert!(cache.contains_key("k0"), "recently accessed k0 must survive eviction");
        assert!(!cache.contains_key("k1"), "oldest untouched k1 must be evicted");
        assert!(cache.contains_key("k_new"), "newly inserted entry must be present");
    }

    #[test]
    fn test_opt09_favicon_negative_ram_cache_and_singleflight() {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let suffix = hex::encode(rnd);
        let dead_host = format!("opt09-dead-{suffix}.invalid");
        let dead_url = format!("https://{dead_host}/favicon.ico");
        let dead_key = favicon_cache_key(&dead_url);

        // 1. Negative RAM cache serves 404 without touching disk or network
        record_favicon_miss_in_ram(&dead_key);
        assert!(is_fresh_favicon_miss_in_ram(&dead_key));

        let dir = std::env::temp_dir().join(format!("singularity_opt09_fav_{suffix}"));
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("shell"),
        ));
        let req = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/favicon".to_string(),
            query: format!("host={dead_host}"),
            headers: HashMap::new(),
            body: Zeroizing::new(Vec::new()),
        };
        let resp = handle_favicon_request(&req, &shell);
        assert_eq!(resp.status, "404 Not Found");
        assert!(
            !shell.lock().unwrap().roaming.favicons_dir().join(format!("{dead_key}.miss")).exists(),
            "RAM negative hit must short-circuit before creating or probing disk files"
        );

        // Caching a positive entry clears any prior RAM negative miss for the same key
        let png: Arc<[u8]> = Arc::from(&b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"[..]);
        cache_favicon_in_ram(&dead_key, Arc::clone(&png), "image/png");
        assert!(!is_fresh_favicon_miss_in_ram(&dead_key));
        let hit_resp = handle_favicon_request(&req, &shell);
        assert_eq!(hit_resp.status, "200 OK");
        assert_eq!(hit_resp.content_type, "image/png");

        // 2. Singleflight coalesces concurrent followers onto a single leader fetch
        let sf_key = format!("opt09-sf-{suffix}");
        let leader = match enter_favicon_singleflight(&sf_key) {
            SingleflightRole::Leader(g) => g,
            SingleflightRole::Follower(_) => panic!("first caller must be leader"),
        };
        let mut follower_handles = Vec::new();
        for _ in 0..4 {
            let k = sf_key.clone();
            follower_handles.push(std::thread::spawn(move || {
                match enter_favicon_singleflight(&k) {
                    SingleflightRole::Follower(entry) => wait_for_favicon_singleflight(&entry),
                    SingleflightRole::Leader(_) => panic!("concurrent caller must be follower"),
                }
            }));
        }
        std::thread::sleep(Duration::from_millis(20));
        let shared_payload: Arc<[u8]> = Arc::from(&b"\x89PNG\r\n\x1a\nSF"[..]);
        leader.complete(Some((Arc::clone(&shared_payload), "image/png")));
        for h in follower_handles {
            let (got_bytes, got_mime) = h.join().expect("join follower").expect("received result");
            assert_eq!(got_mime, "image/png");
            assert!(Arc::ptr_eq(&got_bytes, &shared_payload));
        }

        // 3. Amortized prune does not prune on every write (1 / 32 writes)
        let fav_dir = dir.join("amortized-prune");
        std::fs::create_dir_all(&fav_dir).expect("mkdir");
        for i in 0..405 {
            std::fs::write(fav_dir.join(format!("f{i:04}.bin")), b"x").expect("write");
        }
        // Run 32 calls: guaranteed to trigger prune exactly once across a full 32-write cycle
        for _ in 0..FAVICON_PRUNE_INTERVAL {
            maybe_prune_favicon_cache(&fav_dir);
        }
        let remaining_bins = std::fs::read_dir(&fav_dir)
            .expect("read_dir")
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("bin"))
            .count();
        assert!(
            remaining_bins <= 360,
            "expected amortized prune to trim cache to <= 360 entries, got {remaining_bins}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

