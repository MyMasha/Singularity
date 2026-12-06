#[allow(unused_imports)]
use super::*;

pub(super) enum PendingFileWrite {
    AtomicBytes { bytes: Vec<u8>, write_backup: bool },
    CustomSave(Box<dyn FnOnce() + Send>),
}

pub(super) struct PersistQueueState {
    /// Per-`(root_dir, window_id)` dirty profile snapshots so concurrent saves from multiple
    /// windows or during active disk I/O are never overwritten or dropped.
    dirty: HashMap<(PathBuf, String), (UserProfile, WindowGeometry, u64)>,
    /// Per-`root_dir` coalesced `settings.toml` payloads.
    dirty_settings: HashMap<PathBuf, (String, u64)>,
    /// Per-`root_dir` coalesced encrypted `tokens.enc` payloads (encrypted off-lock on worker).
    dirty_tokens: HashMap<PathBuf, (RoamingTokensPlaintext, Zeroizing<[u8; 32]>, u64)>,
    /// Per-`PathBuf` coalesced generic atomic file writes / custom store snapshots.
    dirty_files: HashMap<PathBuf, (PendingFileWrite, u64)>,
    /// Keys currently drained by the worker thread and actively being persisted off-lock.
    in_flight_profiles: HashSet<(PathBuf, String)>,
    in_flight_settings: HashSet<PathBuf>,
    in_flight_tokens: HashSet<PathBuf>,
    in_flight_files: HashSet<PathBuf>,
    /// Cached `(sha256(profile_json), geometry, has_backup)` per `(root_dir, window_id)` so
    /// unchanged snapshots skip redundant disk I/O while synchronous writes/deletes can
    /// invalidate cached entries atomically under `state`.
    last_written_state_by_key: HashMap<(PathBuf, String), ([u8; 32], WindowGeometry, bool)>,
    /// Separate cached `(sha256(window_session_view), has_backup)` per `(root_dir, window_id)` so
    /// edits to `history`, `theme_id`, `bookmarks`, etc. do NOT rewrite + fsync `sessions/<wid>.json`.
    last_written_session_state_by_key: HashMap<(PathBuf, String), ([u8; 32], bool)>,
    /// Monotonic invalidation generations so an in-flight worker write started before a
    /// synchronous barrier never commits stale data or repopulates a stale digest cache entry.
    profile_invalidation_gen_by_key: HashMap<(PathBuf, String), u64>,
    profile_invalidation_gen_by_root: HashMap<PathBuf, u64>,
    settings_invalidation_gen: HashMap<PathBuf, u64>,
    tokens_invalidation_gen: HashMap<PathBuf, u64>,
    file_invalidation_gen: HashMap<PathBuf, u64>,
    in_flight: usize,
    flush_requested: bool,
    worker_alive: bool,
    generation: u64,
    flushed_generation: u64,
}

impl PersistQueueState {
    fn is_queues_empty(&self) -> bool {
        self.dirty.is_empty()
            && self.dirty_settings.is_empty()
            && self.dirty_tokens.is_empty()
            && self.dirty_files.is_empty()
    }
}

pub(super) fn sort_and_filter_persist_batch(
    mut batch: Vec<(PathBuf, String, UserProfile, WindowGeometry, u64)>,
    last_written_gen_by_key: &HashMap<(PathBuf, String), u64>,
) -> Vec<(PathBuf, String, UserProfile, WindowGeometry, u64)> {
    batch.sort_by_key(|entry| entry.4);
    if last_written_gen_by_key.is_empty() {
        return batch;
    }
    batch
        .into_iter()
        .filter(|(root_dir, window_id, _, _, gen_id)| {
            last_written_gen_by_key
                .get(&(root_dir.clone(), window_id.clone()))
                .is_none_or(|&prev| *gen_id > prev)
        })
        .collect()
}

pub(super) struct ProfilePersistWorker {
    state: Mutex<PersistQueueState>,
    wake_cond: Condvar,
    done_cond: Condvar,
}

impl ProfilePersistWorker {
    pub(super) fn spawn() -> &'static Self {
        static INSTANCE: OnceLock<ProfilePersistWorker> = OnceLock::new();
        INSTANCE.get_or_init(|| {
            let worker = ProfilePersistWorker {
                state: Mutex::new(PersistQueueState {
                    dirty: HashMap::new(),
                    dirty_settings: HashMap::new(),
                    dirty_tokens: HashMap::new(),
                    dirty_files: HashMap::new(),
                    in_flight_profiles: HashSet::new(),
                    in_flight_settings: HashSet::new(),
                    in_flight_tokens: HashSet::new(),
                    in_flight_files: HashSet::new(),
                    last_written_state_by_key: HashMap::new(),
                    last_written_session_state_by_key: HashMap::new(),
                    profile_invalidation_gen_by_key: HashMap::new(),
                    profile_invalidation_gen_by_root: HashMap::new(),
                    settings_invalidation_gen: HashMap::new(),
                    tokens_invalidation_gen: HashMap::new(),
                    file_invalidation_gen: HashMap::new(),
                    in_flight: 0,
                    flush_requested: false,
                    worker_alive: true,
                    generation: 0,
                    flushed_generation: 0,
                }),
                wake_cond: Condvar::new(),
                done_cond: Condvar::new(),
            };
            let spawn_res = std::thread::Builder::new()
                .name("singularity-io-persist".into())
                .spawn(|| {
                    // Wait until OnceLock initialization completes, then loop forever draining
                    // dirty snapshots until convergence so concurrent writes are never lost.
                    let w = profile_persist_worker();
                    let mut last_backup_at = Instant::now()
                        .checked_sub(Duration::from_secs(60))
                        .unwrap_or_else(Instant::now);
                    let mut last_written_gen_by_key: HashMap<(PathBuf, String), u64> =
                        HashMap::new();
                    loop {
                        let (
                            batch,
                            settings_batch,
                            tokens_batch,
                            files_batch,
                            batch_max_gen,
                            force_bak,
                        ) = {
                            let mut st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                            loop {
                                while st.is_queues_empty() {
                                    if st.in_flight == 0 && st.generation > st.flushed_generation {
                                        st.flushed_generation = st.generation;
                                        w.done_cond.notify_all();
                                    }
                                    if st.flush_requested {
                                        st.flush_requested = false;
                                        if st.generation > st.flushed_generation {
                                            st.flushed_generation = st.generation;
                                        }
                                        w.done_cond.notify_all();
                                    }
                                    st = w.wake_cond.wait(st).unwrap_or_else(|e| e.into_inner());
                                }
                                // Brief 220ms coalescing window so rapid tab switches / title ticks
                                // collapse per `(root_dir, window_id)` instead of hammering disk I/O.
                                if !st.flush_requested {
                                    let (guard, _) = w
                                        .wake_cond
                                        .wait_timeout(st, Duration::from_millis(220))
                                        .unwrap_or_else(|e| e.into_inner());
                                    st = guard;
                                }
                                // A synchronous barrier may have cancelled and emptied all queues
                                // during the coalescing window; loop back to advance
                                // flushed_generation and sleep cleanly.
                                if st.is_queues_empty() {
                                    continue;
                                }
                                break;
                            }
                            let batch: Vec<(PathBuf, String, UserProfile, WindowGeometry, u64)> =
                                st.dirty
                                    .drain()
                                    .map(|((root_dir, window_id), (profile, geometry, gen_id))| {
                                        (root_dir, window_id, profile, geometry, gen_id)
                                    })
                                    .collect();
                            for (root_dir, window_id, _, _, _) in &batch {
                                st.in_flight_profiles
                                    .insert((root_dir.clone(), window_id.clone()));
                            }
                            let settings_batch: Vec<(PathBuf, String, u64)> = st
                                .dirty_settings
                                .drain()
                                .map(|(root_dir, (toml, gen_id))| (root_dir, toml, gen_id))
                                .collect();
                            for (root_dir, _, _) in &settings_batch {
                                st.in_flight_settings.insert(root_dir.clone());
                            }
                            let tokens_batch: Vec<(
                                PathBuf,
                                RoamingTokensPlaintext,
                                Zeroizing<[u8; 32]>,
                                u64,
                            )> = st
                                .dirty_tokens
                                .drain()
                                .map(|(root_dir, (tokens, key, gen_id))| {
                                    (root_dir, tokens, key, gen_id)
                                })
                                .collect();
                            for (root_dir, _, _, _) in &tokens_batch {
                                st.in_flight_tokens.insert(root_dir.clone());
                            }
                            let files_batch: Vec<(PathBuf, PendingFileWrite, u64)> = st
                                .dirty_files
                                .drain()
                                .map(|(path, (payload, gen_id))| (path, payload, gen_id))
                                .collect();
                            for (path, _, _) in &files_batch {
                                st.in_flight_files.insert(path.clone());
                            }

                            let max_profile_gen = batch.iter().map(|e| e.4).max().unwrap_or(0);
                            let max_settings_gen =
                                settings_batch.iter().map(|e| e.2).max().unwrap_or(0);
                            let max_tokens_gen =
                                tokens_batch.iter().map(|e| e.3).max().unwrap_or(0);
                            let max_files_gen =
                                files_batch.iter().map(|e| e.2).max().unwrap_or(0);
                            let batch_max_gen = max_profile_gen
                                .max(max_settings_gen)
                                .max(max_tokens_gen)
                                .max(max_files_gen)
                                .max(st.flushed_generation);
                            let force_bak = st.flush_requested;
                            let total_items = batch.len()
                                + settings_batch.len()
                                + tokens_batch.len()
                                + files_batch.len();
                            st.in_flight += total_items;
                            (
                                batch,
                                settings_batch,
                                tokens_batch,
                                files_batch,
                                batch_max_gen,
                                force_bak,
                            )
                        };

                        let batch_len = batch.len()
                            + settings_batch.len()
                            + tokens_batch.len()
                            + files_batch.len();
                        let ordered_batch =
                            sort_and_filter_persist_batch(batch, &last_written_gen_by_key);
                        let mut wrote_backup = false;
                        for (root_dir, window_id, profile, geometry, gen_id) in ordered_batch {
                            let write_backup =
                                force_bak || last_backup_at.elapsed() >= Duration::from_secs(30);
                            let key = (root_dir.clone(), window_id.clone());
                            let (key_superseded, cached_state, cached_session_state) = {
                                let st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                                let superseded = st
                                    .profile_invalidation_gen_by_key
                                    .get(&key)
                                    .is_some_and(|&inv_gen| inv_gen >= gen_id);
                                let root_invalidated = st
                                    .profile_invalidation_gen_by_root
                                    .get(&root_dir)
                                    .is_some_and(|&inv_gen| inv_gen >= gen_id);
                                let cached = if superseded || root_invalidated {
                                    None
                                } else {
                                    st.last_written_state_by_key.get(&key).copied()
                                };
                                let cached_sess = if superseded || root_invalidated {
                                    None
                                } else {
                                    st.last_written_session_state_by_key.get(&key).copied()
                                };
                                (superseded, cached, cached_sess)
                            };
                            if key_superseded {
                                last_written_gen_by_key.insert(key, gen_id);
                                continue;
                            }
                            let pre_json = serialize_user_profile_prealloc(&profile).ok();
                            let digest_opt: Option<[u8; 32]> =
                                pre_json.as_deref().map(|b| Sha256::digest(b).into());
                            let session_digest_opt: Option<[u8; 32]> =
                                compute_window_session_digest(&profile, geometry);
                            let session_exists =
                                RoamingSingularityStore::window_session_path_checked(
                                    &root_dir.join("sessions"),
                                    &window_id,
                                )
                                .is_ok_and(|p| p.is_file());
                            let skip_session_write = match (session_digest_opt, cached_session_state)
                            {
                                (Some(sdig), Some((prev_sdig, prev_shas_bak))) => {
                                    let sess_bak_satisfied = !write_backup
                                        || prev_shas_bak
                                        || profile.saved_tabs.is_empty();
                                    prev_sdig == sdig && sess_bak_satisfied && session_exists
                                }
                                _ => false,
                            };
                            let write_session = !skip_session_write;

                            if let (Some(digest), Some((prev_digest, prev_geom, prev_has_bak))) =
                                (digest_opt, cached_state)
                            {
                                let bak_satisfied = !write_backup
                                    || prev_has_bak
                                    || profile.saved_tabs.is_empty();
                                if prev_digest == digest
                                    && prev_geom == geometry
                                    && bak_satisfied
                                    && !write_session
                                    && root_dir.join("profile.json").is_file()
                                    && session_exists
                                {
                                    last_written_gen_by_key.insert(key, gen_id);
                                    continue;
                                }
                            }
                            if RoamingSingularityStore::write_profile_snapshot_with_json(
                                &root_dir,
                                &window_id,
                                &profile,
                                geometry,
                                write_backup,
                                write_session,
                                pre_json,
                            )
                            .is_ok()
                            {
                                if digest_opt.is_some()
                                    || (write_session && session_digest_opt.is_some())
                                {
                                    let mut st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                                    let invalidated_since = st
                                        .profile_invalidation_gen_by_key
                                        .get(&key)
                                        .is_some_and(|&inv_gen| inv_gen >= gen_id)
                                        || st
                                            .profile_invalidation_gen_by_root
                                            .get(&root_dir)
                                            .is_some_and(|&inv_gen| inv_gen >= gen_id);
                                    if !invalidated_since {
                                        if let Some(digest) = digest_opt {
                                            st.last_written_state_by_key.retain(|(r, w_id), _| {
                                                r != &root_dir || w_id == &window_id
                                            });
                                            let prev_has_bak = st
                                                .last_written_state_by_key
                                                .get(&key)
                                                .is_some_and(|&(d, g, hb)| {
                                                    d == digest && g == geometry && hb
                                                });
                                            st.last_written_state_by_key.insert(
                                                key.clone(),
                                                (digest, geometry, write_backup || prev_has_bak),
                                            );
                                        }
                                        if write_session {
                                            if let Some(sdig) = session_digest_opt {
                                                let prev_shas_bak = st
                                                    .last_written_session_state_by_key
                                                    .get(&key)
                                                    .is_some_and(|&(d, hb)| d == sdig && hb);
                                                st.last_written_session_state_by_key.insert(
                                                    key.clone(),
                                                    (sdig, write_backup || prev_shas_bak),
                                                );
                                            }
                                        }
                                    }
                                }
                                last_written_gen_by_key.insert(key, gen_id);
                                if write_backup {
                                    wrote_backup = true;
                                }
                            }
                        }
                        if wrote_backup {
                            last_backup_at = Instant::now();
                        }

                        for (root_dir, toml_content, gen_id) in settings_batch {
                            let superseded = {
                                let st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                                st.settings_invalidation_gen
                                    .get(&root_dir)
                                    .is_some_and(|&inv_gen| inv_gen >= gen_id)
                            };
                            if superseded {
                                continue;
                            }
                            let path = root_dir.join("settings.toml");
                            if !file_bytes_equal(&path, toml_content.as_bytes()) {
                                let _ = atomic_write(&path, toml_content.as_bytes());
                            }
                        }

                        for (root_dir, tokens, master_key, gen_id) in tokens_batch {
                            let superseded = {
                                let st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                                st.tokens_invalidation_gen
                                    .get(&root_dir)
                                    .is_some_and(|&inv_gen| inv_gen >= gen_id)
                            };
                            if superseded {
                                continue;
                            }
                            if let Ok(encoded) = encode_tokens_envelope(&tokens, &master_key) {
                                if let Ok(_lock) =
                                    InterProcessFileLock::acquire(&root_dir.join(".tokens.lock"))
                                {
                                    let _ = write_tokens_encoded_with_backup(&root_dir, &encoded);
                                }
                            }
                        }

                        for (path, payload, gen_id) in files_batch {
                            let superseded = {
                                let st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                                st.file_invalidation_gen
                                    .get(&path)
                                    .is_some_and(|&inv_gen| inv_gen >= gen_id)
                            };
                            if superseded {
                                continue;
                            }
                            match payload {
                                PendingFileWrite::AtomicBytes {
                                    bytes,
                                    write_backup,
                                } => {
                                    if let Some(parent) = path.parent() {
                                        if !parent.as_os_str().is_empty() {
                                            let _ = std::fs::create_dir_all(parent);
                                        }
                                    }
                                    if !file_bytes_equal(&path, &bytes) {
                                        let _ = atomic_write(&path, &bytes);
                                    }
                                    if write_backup {
                                        let bak = backup_path_for(&path);
                                        if !file_bytes_equal(&bak, &bytes) {
                                            let _ = atomic_write(&bak, &bytes);
                                        }
                                    }
                                }
                                PendingFileWrite::CustomSave(save_fn) => {
                                    let _ = std::panic::catch_unwind(
                                        std::panic::AssertUnwindSafe(save_fn),
                                    );
                                }
                            }
                        }

                        let mut st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.in_flight_profiles.clear();
                        st.in_flight_settings.clear();
                        st.in_flight_tokens.clear();
                        st.in_flight_files.clear();
                        st.in_flight = st.in_flight.saturating_sub(batch_len);
                        if batch_max_gen > st.flushed_generation {
                            st.flushed_generation = batch_max_gen;
                        }
                        if st.is_queues_empty() && st.in_flight == 0 {
                            if st.generation > st.flushed_generation {
                                st.flushed_generation = st.generation;
                            }
                            st.flush_requested = false;
                        }
                        w.done_cond.notify_all();
                    }
                });
            if spawn_res.is_err() {
                let mut st = worker.state.lock().unwrap_or_else(|e| e.into_inner());
                st.worker_alive = false;
            }
            worker
        })
    }

    pub(super) fn enqueue(
        &self,
        root_dir: PathBuf,
        window_id: String,
        profile: UserProfile,
        geometry: WindowGeometry,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let gen_id = st.generation;
        st.dirty
            .insert((root_dir, window_id), (profile, geometry, gen_id));
        self.wake_cond.notify_one();
    }

    pub(super) fn enqueue_settings(&self, root_dir: PathBuf, toml_content: String) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let gen_id = st.generation;
        st.dirty_settings.insert(root_dir, (toml_content, gen_id));
        self.wake_cond.notify_one();
    }

    pub(super) fn enqueue_tokens(
        &self,
        root_dir: PathBuf,
        tokens: RoamingTokensPlaintext,
        master_key: Zeroizing<[u8; 32]>,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let gen_id = st.generation;
        st.dirty_tokens
            .insert(root_dir, (tokens, master_key, gen_id));
        self.wake_cond.notify_one();
    }

    pub(super) fn enqueue_atomic_file(&self, path: PathBuf, bytes: Vec<u8>, write_backup: bool) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let gen_id = st.generation;
        let effective_backup = match st.dirty_files.get(&path) {
            Some((
                PendingFileWrite::AtomicBytes {
                    write_backup: prev, ..
                },
                _,
            )) => *prev || write_backup,
            _ => write_backup,
        };
        st.dirty_files.insert(
            path,
            (
                PendingFileWrite::AtomicBytes {
                    bytes,
                    write_backup: effective_backup,
                },
                gen_id,
            ),
        );
        self.wake_cond.notify_one();
    }

    pub(super) fn enqueue_file_save_fn(&self, path: PathBuf, save_fn: Box<dyn FnOnce() + Send>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let gen_id = st.generation;
        st.dirty_files
            .insert(path, (PendingFileWrite::CustomSave(save_fn), gen_id));
        self.wake_cond.notify_one();
    }

    pub(super) fn record_written_session_state(
        &self,
        root_dir: &Path,
        window_id: &str,
        session_digest: [u8; 32],
        has_backup: bool,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.last_written_session_state_by_key.insert(
            (root_dir.to_path_buf(), window_id.to_string()),
            (session_digest, has_backup),
        );
    }

    /// Lightweight per-key barrier invoked BEFORE any synchronous write or deletion of
    /// `profile.json` or `sessions/<window_id>.json`:
    /// 1. Cancels any queued stale snapshot for `(root_dir, window_id)`.
    /// 2. Invalidates `last_written_state_by_key` & `last_written_session_state_by_key` for `root_dir`
    ///    so future async writes never skip persisting a reverted snapshot due to a stale digest.
    /// 3. Waits for any already-drained in-flight profile write on `root_dir` to finish so it can
    ///    never commit after the synchronous write/delete.
    pub(super) fn invalidate_profile_key(&self, root_dir: &Path, window_id: &str) {
        let key = (root_dir.to_path_buf(), window_id.to_string());
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let inv_gen = st.generation;
        st.dirty.remove(&key);
        st.profile_invalidation_gen_by_key
            .insert(key.clone(), inv_gen);
        st.profile_invalidation_gen_by_root
            .insert(root_dir.to_path_buf(), inv_gen);
        st.last_written_state_by_key
            .retain(|(r, _), _| r != root_dir);
        st.last_written_session_state_by_key
            .retain(|(r, _), _| r != root_dir);

        let deadline = Instant::now() + Duration::from_secs(5);
        while st.in_flight_profiles.iter().any(|(r, _)| r == root_dir) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .done_cond
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }

        if st.dirty.get(&key).is_some_and(|e| e.2 <= inv_gen) {
            st.dirty.remove(&key);
        }
        st.last_written_state_by_key
            .retain(|(r, _), _| r != root_dir);
        st.last_written_session_state_by_key
            .retain(|(r, _), _| r != root_dir);
        if st.is_queues_empty() && st.in_flight == 0 && st.generation > st.flushed_generation {
            st.flushed_generation = st.generation;
            self.done_cond.notify_all();
        }
    }

    /// Lightweight per-`root_dir` barrier invoked BEFORE any synchronous `settings.toml` write.
    pub(super) fn invalidate_settings_key(&self, root_dir: &Path) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let inv_gen = st.generation;
        st.dirty_settings.remove(root_dir);
        st.settings_invalidation_gen
            .insert(root_dir.to_path_buf(), inv_gen);

        let deadline = Instant::now() + Duration::from_secs(5);
        while st.in_flight_settings.contains(root_dir) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .done_cond
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }

        if st
            .dirty_settings
            .get(root_dir)
            .is_some_and(|e| e.1 <= inv_gen)
        {
            st.dirty_settings.remove(root_dir);
        }
        if st.is_queues_empty() && st.in_flight == 0 && st.generation > st.flushed_generation {
            st.flushed_generation = st.generation;
            self.done_cond.notify_all();
        }
    }

    /// Lightweight per-`root_dir` barrier invoked BEFORE acquiring `.tokens.lock` for any
    /// synchronous `tokens.enc` write/delete. Returns `true` if a queued or in-flight async
    /// token write was superseded so callers with conditional write paths still persist the
    /// latest in-memory tokens snapshot.
    pub(super) fn invalidate_tokens_key(&self, root_dir: &Path) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let inv_gen = st.generation;
        let mut had_pending = st.dirty_tokens.remove(root_dir).is_some()
            || st.in_flight_tokens.contains(root_dir);
        st.tokens_invalidation_gen
            .insert(root_dir.to_path_buf(), inv_gen);

        let deadline = Instant::now() + Duration::from_secs(5);
        while st.in_flight_tokens.contains(root_dir) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .done_cond
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }

        if st
            .dirty_tokens
            .get(root_dir)
            .is_some_and(|e| e.2 <= inv_gen)
        {
            st.dirty_tokens.remove(root_dir);
            had_pending = true;
        }
        if st.is_queues_empty() && st.in_flight == 0 && st.generation > st.flushed_generation {
            st.flushed_generation = st.generation;
            self.done_cond.notify_all();
        }
        had_pending
    }

    /// Lightweight per-`Path` barrier invoked BEFORE any synchronous write/delete of a file
    /// persisted via `schedule_atomic_file_write` / `schedule_file_save_fn`.
    pub(super) fn invalidate_file_path(&self, path: &Path) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.saturating_add(1);
        let inv_gen = st.generation;
        st.dirty_files.remove(path);
        st.file_invalidation_gen.insert(path.to_path_buf(), inv_gen);

        let deadline = Instant::now() + Duration::from_secs(5);
        while st.in_flight_files.contains(path) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .done_cond
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }

        if st.dirty_files.get(path).is_some_and(|e| e.1 <= inv_gen) {
            st.dirty_files.remove(path);
        }
        if st.is_queues_empty() && st.in_flight == 0 && st.generation > st.flushed_generation {
            st.flushed_generation = st.generation;
            self.done_cond.notify_all();
        }
    }

    pub(super) fn flush_now(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !st.worker_alive {
            return;
        }
        let target = st.generation;
        if st.is_queues_empty() && st.in_flight == 0 && st.flushed_generation >= target {
            return;
        }
        st.flush_requested = true;
        self.wake_cond.notify_one();
        let deadline = Instant::now() + Duration::from_secs(5);
        while st.flushed_generation < target {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (guard, _) = self
                .done_cond
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }
    }
}

pub(super) fn profile_persist_worker() -> &'static ProfilePersistWorker {
    ProfilePersistWorker::spawn()
}

