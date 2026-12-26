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
        && host.split('.').all(|lbl| {
            !lbl.is_empty()
                && lbl.len() <= 63
                && !lbl.starts_with('-')
                && !lbl.ends_with('-')
        })
}

const MAX_RAM_FAVICONS: usize = 400;
const RAM_FAVICON_EVICT_BATCH: usize = 40;
const MAX_RAM_FAVICON_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const FAVICON_MISS_TTL_SECS: u64 = 1800;
const MAX_RAM_FAVICON_MISSES: usize = 512;
const FAVICON_PRUNE_INTERVAL: usize = 32;

fn evict_oldest_entries<V, K: Ord + Copy>(
    map: &mut HashMap<String, V>,
    evict_count: usize,
    key_fn: impl Fn(&V) -> K,
    mut on_removed: impl FnMut(&V),
) {
    if evict_count == 0 || map.is_empty() {
        return;
    }
    let count = evict_count.min(map.len());
    let victims: Vec<String> = {
        let mut by_age: Vec<(K, &str)> = map
            .iter()
            .map(|(k, v)| (key_fn(v), k.as_str()))
            .collect();
        if count < by_age.len() {
            by_age.select_nth_unstable_by_key(count - 1, |(age, _)| *age);
        }
        by_age
            .into_iter()
            .take(count)
            .map(|(_, k)| k.to_string())
            .collect()
    };
    for old_key in victims {
        if let Some(removed) = map.remove(&old_key) {
            on_removed(&removed);
        }
    }
}

fn hash_favicon_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

type FaviconCacheEntry = (Arc<[u8]>, &'static str, u64, [u8; 32]);

pub(super) struct FaviconRamCache {
    map: HashMap<String, FaviconCacheEntry>,
    blobs: HashMap<[u8; 32], (Arc<[u8]>, usize)>,
    total_bytes: usize,
    seq: u64,
}

impl FaviconRamCache {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            blobs: HashMap::new(),
            total_bytes: 0,
            seq: 0,
        }
    }

    pub(super) fn get(&mut self, key: &str) -> Option<(Arc<[u8]>, &'static str)> {
        let entry = self.map.get_mut(key)?;
        self.seq = self.seq.wrapping_add(1);
        entry.2 = self.seq;
        Some((Arc::clone(&entry.0), entry.1))
    }

    fn release_blob(&mut self, hash: [u8; 32]) {
        let remove_len = if let Some((blob, refs)) = self.blobs.get_mut(&hash) {
            if *refs > 1 {
                *refs -= 1;
                None
            } else {
                Some(blob.len())
            }
        } else {
            None
        };
        if let Some(len) = remove_len {
            self.blobs.remove(&hash);
            self.total_bytes = self.total_bytes.saturating_sub(len);
        }
    }

    fn evict_oldest_bytes(&mut self, evict_count: usize) {
        let mut evicted_hashes = Vec::new();
        evict_oldest_entries(
            &mut self.map,
            evict_count,
            |(_, _, s, _)| *s,
            |(_, _, _, hash)| {
                evicted_hashes.push(*hash);
            },
        );
        for hash in evicted_hashes {
            self.release_blob(hash);
        }
    }

    pub(super) fn insert(&mut self, key: String, bytes: Arc<[u8]>, mime: &'static str) {
        let new_len = bytes.len();
        if new_len > MAX_RAM_FAVICON_TOTAL_BYTES {
            return;
        }
        let hash = hash_favicon_bytes(&bytes);
        self.seq = self.seq.wrapping_add(1);
        let stamp = self.seq;

        if let Some(existing) = self.map.get_mut(&key) {
            if existing.3 == hash {
                existing.1 = mime;
                existing.2 = stamp;
                return;
            }
        }

        let is_new_key = !self.map.contains_key(&key);
        let existing_freed = self.map.get(&key).map_or(0, |(_, _, _, old_hash)| {
            self.blobs
                .get(old_hash)
                .filter(|(_, refs)| *refs == 1)
                .map_or(0, |(b, _)| b.len())
        });
        let added_bytes = if self.blobs.contains_key(&hash) {
            0
        } else {
            new_len
        };

        if is_new_key && self.map.len() >= MAX_RAM_FAVICONS {
            let evict_count = self
                .map
                .len()
                .saturating_sub(MAX_RAM_FAVICONS - RAM_FAVICON_EVICT_BATCH)
                .max(1);
            self.evict_oldest_bytes(evict_count);
        }
        while !self.map.is_empty()
            && self
                .total_bytes
                .saturating_sub(existing_freed)
                .saturating_add(added_bytes)
                > MAX_RAM_FAVICON_TOTAL_BYTES
        {
            let batch = RAM_FAVICON_EVICT_BATCH.min(self.map.len()).max(1);
            self.evict_oldest_bytes(batch);
        }

        let shared = if let Some((existing_blob, refs)) = self.blobs.get_mut(&hash) {
            *refs = refs.saturating_add(1);
            Arc::clone(existing_blob)
        } else {
            let blob = Arc::clone(&bytes);
            self.blobs.insert(hash, (Arc::clone(&blob), 1));
            self.total_bytes = self.total_bytes.saturating_add(new_len);
            blob
        };

        if let Some((_, _, _, old_hash)) = self.map.insert(key, (shared, mime, stamp, hash)) {
            self.release_blob(old_hash);
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.map.len()
    }

    #[cfg(test)]
    pub(super) fn total_bytes(&self) -> usize {
        self.total_bytes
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

pub(crate) fn favicon_ram_cache_bytes() -> usize {
    favicon_ram_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .total_bytes
}

enum FaviconDiskJob {
    WriteHit {
        dir: PathBuf,
        key: String,
        bytes: Arc<[u8]>,
    },
    WriteMiss {
        dir: PathBuf,
        key: String,
    },
}

fn write_favicon_file_no_fsync(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "Missing parent dir"))?;
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let tmp_name = format!(
        ".{}.{}.tmp",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("favicon"),
        hex::encode(rnd)
    );
    let tmp_path = parent.join(tmp_name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = opts
        .open(&tmp_path)
        .and_then(|mut f| f.write_all(bytes));
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

fn enqueue_favicon_disk_job(job: FaviconDiskJob) {
    static DISK_TX: OnceLock<Mutex<Option<std::sync::mpsc::SyncSender<FaviconDiskJob>>>> =
        OnceLock::new();
    let slot_mutex = DISK_TX.get_or_init(|| Mutex::new(None));
    let tx = {
        let mut slot = lock_recover(slot_mutex);
        if let Some(ref existing) = *slot {
            existing.clone()
        } else {
            let (tx, rx) = std::sync::mpsc::sync_channel::<FaviconDiskJob>(256);
            match std::thread::Builder::new()
                .name("singularity-favicon-disk".into())
                .stack_size(512 * 1024)
                .spawn(move || {
                    while let Ok(job) = rx.recv() {
                        match job {
                            FaviconDiskJob::WriteHit { dir, key, bytes } => {
                                let _ = std::fs::create_dir_all(&dir);
                                let bin_path = dir.join(format!("{}.bin", key));
                                let miss_path = dir.join(format!("{}.miss", key));
                                let _ = write_favicon_file_no_fsync(&bin_path, &bytes);
                                let _ = std::fs::remove_file(&miss_path);
                                maybe_prune_favicon_cache(&dir);
                            }
                            FaviconDiskJob::WriteMiss { dir, key } => {
                                let _ = std::fs::create_dir_all(&dir);
                                let miss_path = dir.join(format!("{}.miss", key));
                                let _ = write_favicon_file_no_fsync(&miss_path, b"0");
                                maybe_prune_favicon_cache(&dir);
                            }
                        }
                    }
                }) {
                Ok(_) => {
                    *slot = Some(tx.clone());
                    tx
                }
                Err(err) => {
                    eprintln!(
                        "[singularity] Failed spawning singularity-favicon-disk worker: {}",
                        err
                    );
                    return;
                }
            }
        }
    };
    if let Err(std::sync::mpsc::TrySendError::Disconnected(_)) = tx.try_send(job) {
        eprintln!("[singularity] singularity-favicon-disk channel disconnected; resetting sender");
        *lock_recover(slot_mutex) = None;
    }
}

fn favicon_miss_ram_cache() -> &'static Mutex<HashMap<String, Instant>> {
    static MISS_CACHE: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    MISS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn is_fresh_favicon_miss_in_ram(key: &str) -> bool {
    let mut map = favicon_miss_ram_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(&recorded_at) = map.get(key) {
        if recorded_at.elapsed().as_secs() < FAVICON_MISS_TTL_SECS {
            return true;
        }
        map.remove(key);
    }
    false
}

fn check_fresh_favicon_misses_in_ram(keys: &[(&String, String)]) -> [bool; 2] {
    let mut misses = [false; 2];
    let mut map = favicon_miss_ram_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    for (idx, (_, key)) in keys.iter().take(misses.len()).enumerate() {
        if let Some(&recorded_at) = map.get(key.as_str()) {
            if now.saturating_duration_since(recorded_at).as_secs() < FAVICON_MISS_TTL_SECS {
                misses[idx] = true;
            } else {
                map.remove(key.as_str());
            }
        }
    }
    misses
}

pub(super) fn record_favicon_miss_in_ram(key: &str) {
    let mut map = favicon_miss_ram_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if !map.contains_key(key) && map.len() >= MAX_RAM_FAVICON_MISSES {
        map.retain(|_, ts| now.saturating_duration_since(*ts).as_secs() < FAVICON_MISS_TTL_SECS);
        if map.len() >= MAX_RAM_FAVICON_MISSES {
            let evict_count = map.len().clamp(1, 64);
            evict_oldest_entries(&mut map, evict_count, |ts| *ts, |_| {});
        }
    }
    map.insert(key.to_string(), now);
}

fn clear_favicon_miss_in_ram(key: &str) {
    let mut map = favicon_miss_ram_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.remove(key);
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
        let mut map = favicon_in_flight()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(&self.key);
        drop(map);
        let (lock, cvar) = &*self.entry;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(result);
        drop(guard);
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
        let rem = deadline.checked_duration_since(Instant::now())?;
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
    if !writes.is_multiple_of(FAVICON_PRUNE_INTERVAL) {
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

pub(super) const MAX_CONCURRENT_FAVICON_FETCHES: usize = 6;
const FAVICON_FETCH_SLOT_WAIT_TIMEOUT: Duration = Duration::from_millis(175);

fn favicon_fetch_slots() -> &'static (Mutex<usize>, Condvar) {
    static SLOTS: OnceLock<(Mutex<usize>, Condvar)> = OnceLock::new();
    SLOTS.get_or_init(|| (Mutex::new(0), Condvar::new()))
}

pub(super) struct FaviconFetchGuard;
impl Drop for FaviconFetchGuard {
    fn drop(&mut self) {
        let (lock, cvar) = favicon_fetch_slots();
        let mut active = lock.lock().unwrap_or_else(|e| e.into_inner());
        *active = active.saturating_sub(1);
        cvar.notify_one();
    }
}

pub(super) fn try_acquire_favicon_fetch_slot() -> Option<FaviconFetchGuard> {
    let (lock, cvar) = favicon_fetch_slots();
    let deadline = Instant::now() + FAVICON_FETCH_SLOT_WAIT_TIMEOUT;
    let mut active = lock.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        if *active < MAX_CONCURRENT_FAVICON_FETCHES {
            *active += 1;
            return Some(FaviconFetchGuard);
        }
        let remaining = deadline.checked_duration_since(Instant::now())?;
        if remaining.is_zero() {
            return None;
        }
        let (next_guard, timeout_res) = cvar
            .wait_timeout(active, remaining)
            .unwrap_or_else(|e| e.into_inner());
        active = next_guard;
        if timeout_res.timed_out() {
            if *active < MAX_CONCURRENT_FAVICON_FETCHES {
                *active += 1;
                return Some(FaviconFetchGuard);
            }
            return None;
        }
    }
}

fn normalize_favicon_dns_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_rfc2606_invalid_host(norm_host: &str) -> bool {
    norm_host == "invalid" || norm_host.ends_with(".invalid")
}

fn fetch_favicon_bytes_safe_with_dns_cache(
    start_url: &str,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    cfg: Option<&ServerConfig>,
    failed_dns_hosts: &mut Vec<String>,
) -> Option<(Vec<u8>, &'static str)> {
    const MAX_FAVICON_BYTES: usize = 131_072;
    let uniform_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    let mut current_url = strip_trailing_dot_from_url_host(start_url);

    for hop in 0..=3 {
        if hop > 0 {
            current_url = strip_trailing_dot_from_url_host(&current_url);
        }
        let (host, port) = parse_http_url_authority(&current_url).ok()?;
        // Evaluate adblock rules via the lock-free RwLock mirror instead of locking `shell_mutex`,
        // then briefly clone `Arc<AtomicSocketKillSwitch>` and drop `shell_mutex` BEFORE DNS!
        let decision = crate::adblock_cache::evaluate_request(
            shell_mutex,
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
        let norm_host = normalize_favicon_dns_host(&host);
        if is_rfc2606_invalid_host(&norm_host)
            || failed_dns_hosts.iter().any(|h| h == &norm_host)
        {
            return None;
        }
        let kill_switch = match cfg {
            Some(c) => c.cached_kill_switch(shell_mutex),
            None => {
                let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                shell.core.mullvad_vpn.kill_switch().clone()
            }
        };
        let resolved_ips = match kill_switch.authorize_outbound_host_and_dns(&host, port) {
            Ok(ips) => ips,
            Err(_) => {
                if !norm_host.is_empty() && !failed_dns_hosts.iter().any(|h| h == &norm_host) {
                    failed_dns_hosts.push(norm_host);
                }
                return None;
            }
        };
        if resolved_ips.is_empty()
            || resolved_ips
                .iter()
                .any(|&ip| singularity_net_mullvad::killswitch::is_non_global_ip(ip))
        {
            return None;
        }

        // Build up to 4 validated global candidate IPs, prioritizing the first record and the
        // first record of the opposite IP family so dual-stack blackholes fail over cleanly.
        let mut candidate_ips: Vec<IpAddr> = Vec::with_capacity(resolved_ips.len().min(4));
        let first_ip = resolved_ips[0];
        candidate_ips.push(first_ip);
        if let Some(&alt_family) = resolved_ips
            .iter()
            .find(|ip| ip.is_ipv4() != first_ip.is_ipv4())
        {
            candidate_ips.push(alt_family);
        }
        for &ip in &resolved_ips {
            if candidate_ips.len() >= 4 {
                break;
            }
            if !candidate_ips.contains(&ip) {
                candidate_ips.push(ip);
            }
        }

        #[cfg(target_os = "windows")]
        let (status_code, location, body_vec) = {
            let deadline = Instant::now() + Duration::from_secs(4);
            let mut win_resp = None;
            for ip in candidate_ips {
                let rem_ms = deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis()
                    .clamp(500, 2_500) as u32;
                if let Ok(resp) = crate::winhttp_client::winhttp_get_no_redirect_pinned(
                    &current_url,
                    MAX_FAVICON_BYTES,
                    uniform_ua,
                    rem_ms,
                    Some(ip),
                    Some(is_allowed_public_ip),
                ) {
                    win_resp = Some(resp);
                    break;
                }
                if Instant::now() >= deadline {
                    break;
                }
            }
            let resp = win_resp?;
            (resp.status_code, resp.location, resp.body)
        };

        #[cfg(not(target_os = "windows"))]
        let (status_code, location, body_vec) = {
            let bare_host = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.');
            if bare_host.is_empty() {
                return None;
            }
            let is_ip_lit = bare_host.parse::<IpAddr>().is_ok();
            let attempts: &[IpAddr] = if is_ip_lit {
                &candidate_ips[..1]
            } else {
                &candidate_ips[..]
            };
            let max_bytes_str = MAX_FAVICON_BYTES.to_string();
            let mut curl_resp = None;
            for &ip in attempts {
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
                    &max_bytes_str,
                    "--connect-timeout",
                    "2",
                    "--max-time",
                    "4",
                    "-A",
                    uniform_ua,
                    "-H",
                    "Accept: image/avif,image/webp,image/png,image/svg+xml,image/x-icon,image/*;q=0.8,*/*;q=0.5",
                ]);
                if !is_ip_lit {
                    let ip_str = match ip {
                        IpAddr::V4(v4) => v4.to_string(),
                        IpAddr::V6(v6) => format!("[{}]", v6),
                    };
                    cmd.arg("--resolve")
                        .arg(format!("{}:{}:{}", bare_host, port, ip_str));
                }
                cmd.arg("--").arg(&current_url);

                let Some(mut raw_stdout) = run_curl_bounded(cmd, MAX_FAVICON_BYTES + 16 * 1024)
                else {
                    continue;
                };
                let Some((code, loc, body_offset)) =
                    parse_curl_http_response(&raw_stdout).map(|(c, l, _ct, body_slice)| {
                        (
                            c,
                            l,
                            (body_slice.as_ptr() as usize)
                                .saturating_sub(raw_stdout.as_ptr() as usize)
                                .min(raw_stdout.len()),
                        )
                    })
                else {
                    continue;
                };
                raw_stdout.drain(..body_offset);
                curl_resp = Some((code, loc, raw_stdout));
                break;
            }
            curl_resp?
        };

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let loc = location?;
            current_url = resolve_redirect_url(&current_url, &loc)?;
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
    let mut miss_entries: Vec<(std::time::SystemTime, std::path::PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        let ext = p.extension().and_then(|e| e.to_str());
        if !matches!(ext, Some("bin" | "miss")) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if is_symlink_or_reparse_point(&meta) || !meta.file_type().is_file() {
            continue;
        }
        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        if ext == Some("bin") {
            entries.push((mtime, p));
        } else if mtime
            .elapsed()
            .map(|d| d.as_secs() >= FAVICON_MISS_TTL_SECS)
            .unwrap_or(true)
        {
            let _ = std::fs::remove_file(&p);
        } else {
            miss_entries.push((mtime, p));
        }
    }
    let trim_oldest = |list: &mut Vec<(std::time::SystemTime, std::path::PathBuf)>,
                       remove_companions: bool| {
        if list.len() < MAX_CACHED_FAVICONS {
            return;
        }
        let to_remove = list.len().saturating_sub(MAX_CACHED_FAVICONS - 40);
        if to_remove > 0 && to_remove < list.len() {
            list.select_nth_unstable_by_key(to_remove - 1, |(t, _)| *t);
        }
        for (_, p) in list.drain(..to_remove) {
            let _ = std::fs::remove_file(&p);
            if remove_companions {
                let _ = std::fs::remove_file(p.with_extension("mime"));
                let _ = std::fs::remove_file(p.with_extension("miss"));
            }
        }
    };
    trim_oldest(&mut entries, true);
    trim_oldest(&mut miss_entries, false);
}

pub(super) fn cache_favicon_in_ram(key: &str, bytes: Arc<[u8]>, mime: &'static str) {
    clear_favicon_miss_in_ram(key);
    let mut ram = favicon_ram_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    ram.insert(key.to_string(), bytes, mime);
}

pub(super) fn favicon_cache_key(url: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(url.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..16])
}

pub(super) fn is_fresh_favicon_miss(miss_path: &Path) -> bool {
    if let Ok(meta) = std::fs::symlink_metadata(miss_path) {
        if is_symlink_or_reparse_point(&meta) || !meta.file_type().is_file() {
            return false;
        }
        if let Ok(modified) = meta.modified() {
            return modified
                .elapsed()
                .map(|d| d.as_secs() < FAVICON_MISS_TTL_SECS)
                .unwrap_or(false);
        }
    }
    false
}

fn read_cached_favicon_bytes_safe(bin_path: &Path) -> Option<Vec<u8>> {
    const MAX_FAVICON_BYTES: usize = 131_072;
    let meta = std::fs::symlink_metadata(bin_path).ok()?;
    if is_symlink_or_reparse_point(&meta)
        || !meta.file_type().is_file()
        || meta.len() == 0
        || meta.len() > MAX_FAVICON_BYTES as u64
    {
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

const FAVICON_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

fn cached_favicon_response(mime: &'static str, bytes: Arc<[u8]>) -> HttpResponse {
    HttpResponse::shared("200 OK", mime, bytes)
        .with_header("Cache-Control", "private, max-age=86400")
        .with_header("Content-Security-Policy", FAVICON_CSP)
}

fn handle_private_favicon_request(
    candidates: &[String],
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    cfg: Option<&ServerConfig>,
) -> HttpResponse {
    // Private browsing mode: NEVER touch disk (`favicons/`) or shared RAM cache.
    let Some(_slot_guard) = try_acquire_favicon_fetch_slot() else {
        return HttpResponse::text("503 Service Unavailable", "Favicon fetcher busy")
            .with_header("Cache-Control", "no-store");
    };
    let mut failed_dns_hosts = Vec::new();
    for cand in candidates {
        if let Some((bytes, mime)) =
            fetch_favicon_bytes_safe_with_dns_cache(cand, shell_mutex, cfg, &mut failed_dns_hosts)
        {
            return HttpResponse::new("200 OK", mime, bytes)
                .with_header("Cache-Control", "no-store")
                .with_header("Content-Security-Policy", FAVICON_CSP);
        }
    }
    HttpResponse::text("404 Not Found", "Favicon not found")
        .with_header("Cache-Control", "no-store")
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn handle_favicon_request(
    req: &ParsedHttpRequest,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
) -> HttpResponse {
    handle_favicon_request_with_cfg(req, shell_mutex, None)
}

fn build_favicon_candidates(req: &ParsedHttpRequest) -> Vec<String> {
    let q = parse_query_params(&req.query);
    let host_trimmed = q.get("host").map(|s| s.trim()).unwrap_or("");
    let icon_raw = q.get("icon").map(|s| s.trim()).unwrap_or("");

    let mut candidates: Vec<String> = Vec::with_capacity(2);
    if !icon_raw.is_empty() && icon_raw.len() <= 512 && parse_http_url_authority(icon_raw).is_ok() {
        candidates.push(strip_trailing_dot_from_url_host(icon_raw));
    }
    if is_valid_favicon_host(host_trimmed) {
        let root_ico = format!("https://{}/favicon.ico", host_trimmed.to_ascii_lowercase());
        if !candidates.contains(&root_ico) {
            candidates.push(root_ico);
        }
    }
    candidates
}

pub(super) fn try_serve_favicon_from_ram(
    req: &ParsedHttpRequest,
    cfg: &ServerConfig,
) -> Option<HttpResponse> {
    if cfg.is_private_browsing_hint() {
        return None;
    }
    let candidates = build_favicon_candidates(req);
    if candidates.is_empty() {
        return None;
    }
    let cand_keys: Vec<(&String, String)> = candidates
        .iter()
        .map(|c| (c, favicon_cache_key(c)))
        .collect();
    let ram_hit = {
        let mut ram = favicon_ram_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cand_keys.iter().find_map(|(_, key)| ram.get(key))
    };
    if let Some((shared_bytes, ct)) = ram_hit {
        return Some(cached_favicon_response(ct, shared_bytes));
    }
    let mut ram_misses_buf = check_fresh_favicon_misses_in_ram(&cand_keys);
    let ram_misses = &mut ram_misses_buf[..cand_keys.len()];
    if ram_misses.iter().all(|&m| m) {
        return Some(
            HttpResponse::text("404 Not Found", "Favicon unavailable")
                .with_header("Cache-Control", "private, max-age=600"),
        );
    }
    None
}

pub(super) fn handle_favicon_request_with_cfg(
    req: &ParsedHttpRequest,
    shell_mutex: &Arc<Mutex<SingularityBrowserShell>>,
    cfg: Option<&ServerConfig>,
) -> HttpResponse {
    let candidates = build_favicon_candidates(req);
    if candidates.is_empty() {
        return HttpResponse::text("400 Bad Request", "Invalid favicon target");
    }

    let (is_private, pre_favicons_dir) = match cfg {
        Some(c) => (c.is_private_browsing_hint(), None),
        None => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            (
                shell.private_browsing_active,
                Some(shell.roaming.favicons_dir()),
            )
        }
    };

    // Private browsing mode: NEVER touch disk (`favicons/`) or shared RAM cache.
    if is_private {
        return handle_private_favicon_request(&candidates, shell_mutex, cfg);
    }

    let cand_keys: Vec<(&String, String)> = candidates
        .iter()
        .map(|c| (c, favicon_cache_key(c)))
        .collect();

    // Fast path 1: zero-disk, zero-copy, zero-`shell_mutex` RAM cache hit keyed per candidate URL
    let ram_hit = {
        let mut ram = favicon_ram_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cand_keys.iter().find_map(|(_, key)| ram.get(key))
    };
    if let Some((shared_bytes, ct)) = ram_hit {
        return cached_favicon_response(ct, shared_bytes);
    }

    // Fast path 1b: single-lock stack-array RAM negative cache (zero `shell_mutex`, zero disk `stat()`, zero DNS storm)
    let mut ram_misses_buf = check_fresh_favicon_misses_in_ram(&cand_keys);
    let ram_misses = &mut ram_misses_buf[..cand_keys.len()];
    if ram_misses.iter().all(|&m| m) {
        return HttpResponse::text("404 Not Found", "Favicon unavailable")
            .with_header("Cache-Control", "private, max-age=600");
    }

    // Resolve `favicons_dir` only on RAM miss, using `OnceLock` cache on `ServerConfig` so steady-state
    // disk cache probes also avoid `shell_mutex`.
    let favicons_dir = match (pre_favicons_dir, cfg) {
        (Some(dir), _) => dir,
        (None, Some(c)) => {
            if let Some(cached) = c.favicons_dir_cache.get() {
                cached.clone()
            } else {
                let (pb, dir) = {
                    let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    (shell.private_browsing_active, shell.roaming.favicons_dir())
                };
                c.set_private_browsing_hint(pb);
                let _ = c.favicons_dir_cache.set(dir.clone());
                if pb {
                    return handle_private_favicon_request(&candidates, shell_mutex, Some(c));
                }
                dir
            }
        }
        (None, None) => {
            let shell = shell_mutex.lock().unwrap_or_else(|e| e.into_inner());
            if shell.private_browsing_active {
                drop(shell);
                return handle_private_favicon_request(&candidates, shell_mutex, None);
            }
            shell.roaming.favicons_dir()
        }
    };

    let is_now_private = || {
        if cfg.is_some_and(ServerConfig::is_private_browsing_hint) {
            return true;
        }
        let shell_priv = lock_recover(shell_mutex).private_browsing_active;
        if shell_priv {
            if let Some(c) = cfg {
                c.set_private_browsing_hint(true);
            }
        }
        shell_priv
    };

    // Re-verify ground-truth `shell.private_browsing_active` under lock before any disk probe or
    // shared RAM/disk cache write (the RAM-hit fast paths above remain lock-free).
    if is_now_private() {
        return handle_private_favicon_request(&candidates, shell_mutex, cfg);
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
                if is_now_private() {
                    return HttpResponse::new("200 OK", verified_mime, bytes)
                        .with_header("Cache-Control", "no-store")
                        .with_header("Content-Security-Policy", FAVICON_CSP);
                }
                let shared: Arc<[u8]> = Arc::from(bytes);
                cache_favicon_in_ram(key, Arc::clone(&shared), verified_mime);
                return cached_favicon_response(verified_mime, shared);
            }
        }
    }

    let mut all_known_miss = true;
    for ((_, key), is_miss) in cand_keys.iter().zip(ram_misses.iter_mut()) {
        if *is_miss {
            continue;
        }
        if is_fresh_favicon_miss(&favicons_dir.join(format!("{}.miss", key))) {
            if !is_now_private() {
                record_favicon_miss_in_ram(key);
            }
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
    let mut failed_dns_hosts = Vec::new();
    for ((cand, key), &is_miss) in cand_keys.iter().zip(ram_misses.iter()) {
        if is_miss {
            continue;
        }
        if is_now_private() {
            return handle_private_favicon_request(&candidates, shell_mutex, cfg);
        }
        match enter_favicon_singleflight(key) {
            SingleflightRole::Follower(entry) => {
                if let Some((shared, mime)) = wait_for_favicon_singleflight(&entry) {
                    if is_now_private() {
                        return HttpResponse::shared("200 OK", mime, shared)
                            .with_header("Cache-Control", "no-store")
                            .with_header("Content-Security-Policy", FAVICON_CSP);
                    }
                    return cached_favicon_response(mime, shared);
                }
            }
            SingleflightRole::Leader(leader_guard) => {
                // Double-check RAM cache in case a previous leader completed right before we registered.
                let double_check_hit = {
                    let mut ram = favicon_ram_cache()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    ram.get(key)
                };
                if let Some((shared, mime)) = double_check_hit {
                    if is_now_private() {
                        leader_guard.complete(None);
                        return HttpResponse::shared("200 OK", mime, shared)
                            .with_header("Cache-Control", "no-store")
                            .with_header("Content-Security-Policy", FAVICON_CSP);
                    }
                    leader_guard.complete(Some((Arc::clone(&shared), mime)));
                    return cached_favicon_response(mime, shared);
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
                if let Some((bytes, mime)) = fetch_favicon_bytes_safe_with_dns_cache(
                    cand,
                    shell_mutex,
                    cfg,
                    &mut failed_dns_hosts,
                ) {
                    if !is_now_private() {
                        let shared: Arc<[u8]> = Arc::from(bytes);
                        cache_favicon_in_ram(key, Arc::clone(&shared), mime);
                        enqueue_favicon_disk_job(FaviconDiskJob::WriteHit {
                            dir: favicons_dir.clone(),
                            key: key.clone(),
                            bytes: Arc::clone(&shared),
                        });
                        leader_guard.complete(Some((Arc::clone(&shared), mime)));
                        return cached_favicon_response(mime, shared);
                    }
                    leader_guard.complete(None);
                    return HttpResponse::new("200 OK", mime, bytes)
                        .with_header("Cache-Control", "no-store")
                        .with_header("Content-Security-Policy", FAVICON_CSP);
                } else {
                    if !is_now_private() {
                        record_favicon_miss_in_ram(key);
                        enqueue_favicon_disk_job(FaviconDiskJob::WriteMiss {
                            dir: favicons_dir.clone(),
                            key: key.clone(),
                        });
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
        let followers_registered = Arc::new(AtomicUsize::new(0));
        let mut follower_handles = Vec::new();
        for _ in 0..4 {
            let k = sf_key.clone();
            let registered = Arc::clone(&followers_registered);
            follower_handles.push(std::thread::spawn(move || {
                match enter_favicon_singleflight(&k) {
                    SingleflightRole::Follower(entry) => {
                        registered.fetch_add(1, Ordering::Release);
                        wait_for_favicon_singleflight(&entry)
                    }
                    SingleflightRole::Leader(_) => panic!("concurrent caller must be follower"),
                }
            }));
        }
        let wait_start = Instant::now();
        while followers_registered.load(Ordering::Acquire) < 4 {
            assert!(
                wait_start.elapsed() < Duration::from_secs(2),
                "timed out waiting for singleflight followers to register"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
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

    #[test]
    fn test_opt06_favicon_ram_hit_and_miss_do_not_block_on_shell_mutex() {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let suffix = hex::encode(rnd);
        let dir = std::env::temp_dir().join(format!("singularity_opt06_fav_{suffix}"));
        let _ = std::fs::remove_dir_all(&dir);
        let shell = Arc::new(Mutex::new(
            SingularityBrowserShell::launch_at_dir(dir.clone()).expect("shell"),
        ));
        let cfg = ServerConfig::new(54391);
        cfg.set_private_browsing_hint(false);

        let hit_host = format!("opt06-hit-{suffix}.invalid");
        let hit_url = format!("https://{hit_host}/favicon.ico");
        let hit_key = favicon_cache_key(&hit_url);
        let png_bytes: Arc<[u8]> = Arc::from(&b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"[..]);
        cache_favicon_in_ram(&hit_key, Arc::clone(&png_bytes), "image/png");

        let miss_host = format!("opt06-miss-{suffix}.invalid");
        let miss_url = format!("https://{miss_host}/favicon.ico");
        let miss_key = favicon_cache_key(&miss_url);
        record_favicon_miss_in_ram(&miss_key);

        // Hold `shell_mutex` exclusively on the main thread while worker threads hit RAM cache
        // and RAM negative cache; BOTH must complete in < 50ms without ever acquiring `shell_mutex`.
        let held_shell = shell.lock().unwrap();

        // (a) RAM cache hit must not block on `shell_mutex`
        let hit_start = Instant::now();
        let (hit_tx, hit_rx) = std::sync::mpsc::channel();
        {
            let sh = Arc::clone(&shell);
            let c = cfg.clone();
            let q = format!("host={hit_host}");
            std::thread::spawn(move || {
                let req = ParsedHttpRequest {
                    method: "GET".to_string(),
                    path: "/api/favicon".to_string(),
                    query: q,
                    headers: HashMap::new(),
                    body: Zeroizing::new(Vec::new()),
                };
                let resp = handle_favicon_request_with_cfg(&req, &sh, Some(&c));
                let _ = hit_tx.send((resp.status, resp.content_type, resp.body.as_slice().to_vec()));
            });
        }
        let (hit_status, hit_ct, hit_body) = hit_rx
            .recv_timeout(Duration::from_millis(50))
            .expect("RAM-cached /api/favicon must not block on shell_mutex (<50ms)");
        assert!(
            hit_start.elapsed() < Duration::from_millis(50),
            "RAM-cached /api/favicon exceeded 50ms"
        );
        assert_eq!(hit_status, "200 OK");
        assert_eq!(hit_ct, "image/png");
        assert_eq!(hit_body.as_slice(), png_bytes.as_ref());

        // (b) RAM negative cache hit must not block on `shell_mutex`
        let miss_start = Instant::now();
        let (miss_tx, miss_rx) = std::sync::mpsc::channel();
        {
            let sh = Arc::clone(&shell);
            let c = cfg.clone();
            let q = format!("host={miss_host}");
            std::thread::spawn(move || {
                let req = ParsedHttpRequest {
                    method: "GET".to_string(),
                    path: "/api/favicon".to_string(),
                    query: q,
                    headers: HashMap::new(),
                    body: Zeroizing::new(Vec::new()),
                };
                let resp = handle_favicon_request_with_cfg(&req, &sh, Some(&c));
                let _ = miss_tx.send(resp.status);
            });
        }
        let miss_status = miss_rx
            .recv_timeout(Duration::from_millis(50))
            .expect("RAM-negative-cached /api/favicon must not block on shell_mutex (<50ms)");
        assert!(
            miss_start.elapsed() < Duration::from_millis(50),
            "RAM-negative-cached /api/favicon exceeded 50ms"
        );
        assert_eq!(miss_status, "404 Not Found");

        drop(held_shell);

        // (c) Private browsing invariant: when `private_browsing_hint == true`, NEVER serve from
        // shared RAM cache (must bypass RAM cache and attempt private fetch, which fails on `.invalid`
        // or returns no-store).
        cfg.set_private_browsing_hint(true);
        let priv_req = ParsedHttpRequest {
            method: "GET".to_string(),
            path: "/api/favicon".to_string(),
            query: format!("host={hit_host}"),
            headers: HashMap::new(),
            body: Zeroizing::new(Vec::new()),
        };
        let priv_resp = handle_favicon_request_with_cfg(&priv_req, &shell, Some(&cfg));
        assert_ne!(
            priv_resp.status, "200 OK",
            "private browsing mode must NEVER serve shared RAM-cached favicons"
        );

        // (d) Condvar slot waiter wakes immediately (<20ms) when a slot is released rather than
        // sleeping full 25ms polling ticks.
        let mut held_slots = Vec::with_capacity(MAX_CONCURRENT_FAVICON_FETCHES);
        for _ in 0..MAX_CONCURRENT_FAVICON_FETCHES {
            held_slots.push(
                try_acquire_favicon_fetch_slot()
                    .expect("initial fetch slot must be available"),
            );
        }
        let waiter_entered = Arc::new(AtomicBool::new(false));
        let waiter_entered_bg = Arc::clone(&waiter_entered);
        let (wake_tx, wake_rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            waiter_entered_bg.store(true, Ordering::Release);
            let slot = try_acquire_favicon_fetch_slot();
            let got_at = Instant::now();
            let _ = wake_tx.send((slot.is_some(), got_at));
            drop(slot);
        });
        while !waiter_entered.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        // Give waiter a moment to enter `cvar.wait_timeout`, then release 1 slot and measure wakeup latency.
        std::thread::sleep(Duration::from_millis(5));
        let released_at = Instant::now();
        held_slots.pop();
        let (acquired, got_at) = wake_rx
            .recv_timeout(Duration::from_millis(100))
            .expect("Condvar waiter must wake when a favicon fetch slot is released");
        assert!(acquired, "waiter must acquire the released fetch slot");
        let wake_latency = got_at.saturating_duration_since(released_at);
        assert!(
            wake_latency < Duration::from_millis(20),
            "expected immediate Condvar wakeup (<20ms), got {:?}",
            wake_latency
        );
        let _ = waiter.join();
        drop(held_slots);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_favicon_host_validation_and_ram_byte_ceiling() {
        assert!(is_valid_favicon_host("sub-1.example.com"));
        for bad in [
            "",
            "localhost",
            ".example.com",
            "example.com.",
            "a..example.com",
            "-evil.example.com",
            "evil-.example.com",
        ] {
            assert!(
                !is_valid_favicon_host(bad),
                "expected invalid favicon host to be rejected: {bad:?}"
            );
        }

        // Total RAM byte ceiling prevents 400 x 128 KiB favicons from exceeding 16 MiB
        let mut cache = FaviconRamCache::new();
        let big_icon: Arc<[u8]> = Arc::from(vec![0x42u8; 131_072]);
        for i in 0..200 {
            cache.insert(format!("big-{i}"), Arc::clone(&big_icon), "image/png");
        }
        assert!(
            cache.total_bytes() <= MAX_RAM_FAVICON_TOTAL_BYTES,
            "FaviconRamCache must respect total byte ceiling: {}",
            cache.total_bytes()
        );
    }
}

