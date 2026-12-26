use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use super::{
    atomic_write, backup_path_for, compute_window_session_digest, encode_tokens_envelope,
    file_bytes_equal, serialize_user_profile_prealloc, write_tokens_encoded_with_backup,
    InterProcessFileLock, RoamingSingularityStore, RoamingTokensPlaintext, UserProfile,
    WindowGeometry,
};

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
    last_batch_had_error: bool,
    generation: u64,
    flushed_generation: u64,
}

const MAX_PERSIST_DIGEST_CACHE_ENTRIES: usize = 256;

impl PersistQueueState {
    fn is_queues_empty(&self) -> bool {
        self.dirty.is_empty()
            && self.dirty_settings.is_empty()
            && self.dirty_tokens.is_empty()
            && self.dirty_files.is_empty()
    }

    #[inline]
    fn bump_gen(&mut self) -> u64 {
        self.generation = self.generation.saturating_add(1);
        self.generation
    }

    #[inline]
    fn clear_invalidations_if_idle(&mut self) {
        if self.is_queues_empty() && self.in_flight == 0 {
            self.profile_invalidation_gen_by_key.clear();
            self.profile_invalidation_gen_by_root.clear();
            self.settings_invalidation_gen.clear();
            self.tokens_invalidation_gen.clear();
            self.file_invalidation_gen.clear();
        }
    }

    #[inline]
    fn notify_if_idle(&mut self, done_cond: &Condvar) {
        if self.is_queues_empty() && self.in_flight == 0 {
            self.clear_invalidations_if_idle();
            if !self.last_batch_had_error && self.generation > self.flushed_generation {
                self.flushed_generation = self.generation;
            }
            done_cond.notify_all();
        }
    }
}

struct DrainedPersistBatch {
    profiles: Vec<(PathBuf, String, UserProfile, WindowGeometry, u64)>,
    settings: Vec<(PathBuf, String, u64)>,
    tokens: Vec<(PathBuf, RoamingTokensPlaintext, Zeroizing<[u8; 32]>, u64)>,
    files: Vec<(PathBuf, PendingFileWrite, u64)>,
    batch_max_gen: u64,
    force_bak: bool,
}

impl DrainedPersistBatch {
    #[inline]
    fn total_len(&self) -> usize {
        self.profiles.len() + self.settings.len() + self.tokens.len() + self.files.len()
    }
}

fn drain_locked_queues(st: &mut PersistQueueState, force_bak: bool) -> DrainedPersistBatch {
    let mut batch_max_gen = st.flushed_generation;
    let mut profiles = Vec::with_capacity(st.dirty.len());
    for ((root_dir, window_id), (profile, geometry, gen_id)) in st.dirty.drain() {
        batch_max_gen = batch_max_gen.max(gen_id);
        st.in_flight_profiles
            .insert((root_dir.clone(), window_id.clone()));
        profiles.push((root_dir, window_id, profile, geometry, gen_id));
    }
    let mut settings = Vec::with_capacity(st.dirty_settings.len());
    for (root_dir, (toml, gen_id)) in st.dirty_settings.drain() {
        batch_max_gen = batch_max_gen.max(gen_id);
        st.in_flight_settings.insert(root_dir.clone());
        settings.push((root_dir, toml, gen_id));
    }
    let mut tokens = Vec::with_capacity(st.dirty_tokens.len());
    for (root_dir, (tok, key, gen_id)) in st.dirty_tokens.drain() {
        batch_max_gen = batch_max_gen.max(gen_id);
        st.in_flight_tokens.insert(root_dir.clone());
        tokens.push((root_dir, tok, key, gen_id));
    }
    let mut files = Vec::with_capacity(st.dirty_files.len());
    for (path, (payload, gen_id)) in st.dirty_files.drain() {
        batch_max_gen = batch_max_gen.max(gen_id);
        st.in_flight_files.insert(path.clone());
        files.push((path, payload, gen_id));
    }
    let total = profiles.len() + settings.len() + tokens.len() + files.len();
    st.in_flight = st.in_flight.saturating_add(total);
    DrainedPersistBatch {
        profiles,
        settings,
        tokens,
        files,
        batch_max_gen,
        force_bak,
    }
}

pub(super) fn sort_and_filter_persist_batch(
    mut batch: Vec<(PathBuf, String, UserProfile, WindowGeometry, u64)>,
    last_written_gen_by_key: &HashMap<(PathBuf, String), u64>,
) -> Vec<(PathBuf, String, UserProfile, WindowGeometry, u64)> {
    batch.sort_by_key(|entry| entry.4);
    if !last_written_gen_by_key.is_empty() {
        batch.retain(|(root_dir, window_id, _, _, gen_id)| {
            last_written_gen_by_key
                .get(&(root_dir.clone(), window_id.clone()))
                .is_none_or(|&prev| *gen_id > prev)
        });
    }
    batch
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
                    last_batch_had_error: false,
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
                    struct WorkerExitGuard(&'static ProfilePersistWorker);
                    impl Drop for WorkerExitGuard {
                        fn drop(&mut self) {
                            let mut st = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
                            st.worker_alive = false;
                            st.in_flight_profiles.clear();
                            st.in_flight_settings.clear();
                            st.in_flight_tokens.clear();
                            st.in_flight_files.clear();
                            st.in_flight = 0;
                            st.flush_requested = false;
                            self.0.done_cond.notify_all();
                        }
                    }
                    let _exit_guard = WorkerExitGuard(w);

                    let mut last_backup_at = Instant::now()
                        .checked_sub(Duration::from_secs(60))
                        .unwrap_or_else(Instant::now);
                    let mut last_written_gen_by_key: HashMap<(PathBuf, String), u64> =
                        HashMap::new();
                    loop {
                        let drained = {
                            let mut st = w.state.lock().unwrap_or_else(|e| e.into_inner());
                            loop {
                                while st.is_queues_empty() {
                                    st.notify_if_idle(&w.done_cond);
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
                            let force_bak = st.flush_requested;
                            drain_locked_queues(&mut st, force_bak)
                        };

                        w.execute_drained_batch(
                            drained,
                            &mut last_backup_at,
                            &mut last_written_gen_by_key,
                        );
                        if last_written_gen_by_key.len() > MAX_PERSIST_DIGEST_CACHE_ENTRIES {
                            last_written_gen_by_key.clear();
                        }
                    }
                });
            if spawn_res.is_err() {
                let mut st = worker.state.lock().unwrap_or_else(|e| e.into_inner());
                st.worker_alive = false;
            }
            worker
        })
    }

    fn execute_drained_batch(
        &self,
        drained: DrainedPersistBatch,
        last_backup_at: &mut Instant,
        last_written_gen_by_key: &mut HashMap<(PathBuf, String), u64>,
    ) {
        let batch_len = drained.total_len();
        let batch_max_gen = drained.batch_max_gen;
        let force_bak = drained.force_bak;
        let mut min_failed_gen: Option<u64> = None;
        let mut record_failure = |gen_id: u64, kind: &str, msg: &str| {
            min_failed_gen = Some(min_failed_gen.map_or(gen_id, |m| m.min(gen_id)));
            crate::crash_guard::record_runtime_diagnostic(kind, msg);
        };

        let ordered_batch =
            sort_and_filter_persist_batch(drained.profiles, last_written_gen_by_key);
        let mut wrote_backup = false;
        for (root_dir, window_id, profile, geometry, gen_id) in ordered_batch {
            let item_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let write_backup =
                    force_bak || last_backup_at.elapsed() >= Duration::from_secs(30);
                let key = (root_dir.clone(), window_id.clone());
                let (key_superseded, cached_state, cached_session_state) = {
                    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    let superseded = st
                        .profile_invalidation_gen_by_key
                        .get(&key)
                        .is_some_and(|&inv_gen| inv_gen >= gen_id);
                    let root_invalidated = st
                        .profile_invalidation_gen_by_root
                        .get(&root_dir)
                        .is_some_and(|&inv_gen| inv_gen >= gen_id);
                    let (cached, cached_sess) = if superseded || root_invalidated {
                        (None, None)
                    } else {
                        (
                            st.last_written_state_by_key.get(&key).copied(),
                            st.last_written_session_state_by_key.get(&key).copied(),
                        )
                    };
                    (superseded, cached, cached_sess)
                };
                if key_superseded {
                    last_written_gen_by_key.insert(key, gen_id);
                    return Ok::<bool, String>(false);
                }
                let pre_json = serialize_user_profile_prealloc(&profile)?;
                let digest: [u8; 32] = Sha256::digest(&pre_json).into();
                let session_digest_opt: Option<[u8; 32]> =
                    compute_window_session_digest(&profile, geometry);
                let session_exists = RoamingSingularityStore::window_session_path_checked(
                    &root_dir.join("sessions"),
                    &window_id,
                )
                .is_ok_and(|p| p.is_file());
                let skip_session_write = match (session_digest_opt, cached_session_state) {
                    (Some(sdig), Some((prev_sdig, prev_shas_bak))) => {
                        let sess_bak_satisfied =
                            !write_backup || prev_shas_bak || profile.saved_tabs.is_empty();
                        prev_sdig == sdig && sess_bak_satisfied && session_exists
                    }
                    _ => false,
                };
                let write_session = !skip_session_write;

                if let Some((prev_digest, prev_geom, prev_has_bak)) = cached_state {
                    let bak_satisfied =
                        !write_backup || prev_has_bak || profile.saved_tabs.is_empty();
                    if prev_digest == digest
                        && prev_geom == geometry
                        && bak_satisfied
                        && !write_session
                        && root_dir.join("profile.json").is_file()
                        && session_exists
                    {
                        last_written_gen_by_key.insert(key, gen_id);
                        return Ok(false);
                    }
                }
                RoamingSingularityStore::write_profile_snapshot_with_json(
                    &root_dir,
                    &window_id,
                    &profile,
                    geometry,
                    write_backup,
                    write_session,
                    Some(pre_json),
                )?;
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let invalidated_since = st
                    .profile_invalidation_gen_by_key
                    .get(&key)
                    .is_some_and(|&inv_gen| inv_gen >= gen_id)
                    || st
                        .profile_invalidation_gen_by_root
                        .get(&root_dir)
                        .is_some_and(|&inv_gen| inv_gen >= gen_id);
                if !invalidated_since {
                    if st.last_written_state_by_key.len() >= MAX_PERSIST_DIGEST_CACHE_ENTRIES {
                        st.last_written_state_by_key.clear();
                    }
                    if st.last_written_session_state_by_key.len()
                        >= MAX_PERSIST_DIGEST_CACHE_ENTRIES
                    {
                        st.last_written_session_state_by_key.clear();
                    }
                    st.last_written_state_by_key
                        .retain(|(r, w_id), _| r != &root_dir || w_id == &window_id);
                    let prev_has_bak = st
                        .last_written_state_by_key
                        .get(&key)
                        .is_some_and(|&(d, g, hb)| d == digest && g == geometry && hb);
                    st.last_written_state_by_key.insert(
                        key.clone(),
                        (digest, geometry, write_backup || prev_has_bak),
                    );
                    if write_session {
                        if let Some(sdig) = session_digest_opt {
                            let prev_shas_bak = st
                                .last_written_session_state_by_key
                                .get(&key)
                                .is_some_and(|&(d, hb)| d == sdig && hb);
                            st.last_written_session_state_by_key
                                .insert(key.clone(), (sdig, write_backup || prev_shas_bak));
                        }
                    }
                }
                drop(st);
                last_written_gen_by_key.insert(key, gen_id);
                Ok(write_backup)
            }));
            match item_res {
                Ok(Ok(did_bak)) => {
                    if did_bak {
                        wrote_backup = true;
                    }
                }
                Ok(Err(err)) => record_failure(gen_id, "persist_profile_error", &err),
                Err(_) => record_failure(
                    gen_id,
                    "persist_profile_panic",
                    "panic while persisting profile snapshot",
                ),
            }
        }
        if wrote_backup {
            *last_backup_at = Instant::now();
        }

        for (root_dir, toml_content, gen_id) in drained.settings {
            let item_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let superseded = {
                    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.settings_invalidation_gen
                        .get(&root_dir)
                        .is_some_and(|&inv_gen| inv_gen >= gen_id)
                };
                if superseded {
                    return Ok::<(), String>(());
                }
                let path = root_dir.join("settings.toml");
                if !file_bytes_equal(&path, toml_content.as_bytes()) {
                    atomic_write(&path, toml_content.as_bytes())?;
                }
                Ok(())
            }));
            match item_res {
                Ok(Ok(())) => {}
                Ok(Err(err)) => record_failure(gen_id, "persist_settings_error", &err),
                Err(_) => record_failure(
                    gen_id,
                    "persist_settings_panic",
                    "panic while persisting settings.toml",
                ),
            }
        }

        for (root_dir, tokens, master_key, gen_id) in drained.tokens {
            let item_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _lock = InterProcessFileLock::acquire(&root_dir.join(".tokens.lock"))?;
                // Re-check invalidation generation strictly inside `.tokens.lock` so a stale
                // worker write can never clobber a synchronous clear/remove after barrier timeout.
                let superseded = {
                    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.tokens_invalidation_gen
                        .get(&root_dir)
                        .is_some_and(|&inv_gen| inv_gen >= gen_id)
                };
                if superseded {
                    return Ok::<(), String>(());
                }
                // Merge concurrent sibling-process disk updates by newest timestamp before commit.
                let (mut disk_tokens, _) =
                    super::load_encrypted_tokens_unlocked_with_source(&root_dir, &master_key)?;
                let mut merged = tokens;
                let now_unix = super::unix_now() as i64;
                let mut id_to_idx: HashMap<String, usize> =
                    HashMap::with_capacity(merged.sessions.len());
                for (idx, rec) in merged.sessions.iter().enumerate() {
                    id_to_idx.insert(rec.id.clone(), idx);
                }
                for disk_rec in std::mem::take(&mut disk_tokens.sessions) {
                    if RoamingSingularityStore::is_expired_or_transient_cookie(&disk_rec, now_unix)
                    {
                        continue;
                    }
                    if let Some(&idx) = id_to_idx.get(&disk_rec.id) {
                        if disk_rec.updated_unix > merged.sessions[idx].updated_unix {
                            merged.sessions[idx] = disk_rec;
                        }
                    } else {
                        let idx = merged.sessions.len();
                        id_to_idx.insert(disk_rec.id.clone(), idx);
                        merged.sessions.push(disk_rec);
                    }
                }
                if merged.saved_mullvad_account.is_none() {
                    merged.saved_mullvad_account = disk_tokens.saved_mullvad_account.take();
                }
                let encoded = encode_tokens_envelope(&merged, &master_key)?;
                write_tokens_encoded_with_backup(&root_dir, &encoded)
            }));
            match item_res {
                Ok(Ok(())) => {}
                Ok(Err(err)) => record_failure(gen_id, "persist_tokens_error", &err),
                Err(_) => record_failure(
                    gen_id,
                    "persist_tokens_panic",
                    "panic while persisting encrypted tokens",
                ),
            }
        }

        for (path, payload, gen_id) in drained.files {
            let item_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let superseded = {
                    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.file_invalidation_gen
                        .get(&path)
                        .is_some_and(|&inv_gen| inv_gen >= gen_id)
                };
                if superseded {
                    return Ok::<(), String>(());
                }
                match payload {
                    PendingFileWrite::AtomicBytes {
                        bytes,
                        write_backup,
                    } => {
                        if let Some(parent) = path.parent() {
                            if !parent.as_os_str().is_empty() {
                                std::fs::create_dir_all(parent).map_err(|e| {
                                    format!("Failed creating dir {}: {}", parent.display(), e)
                                })?;
                            }
                        }
                        if !file_bytes_equal(&path, &bytes) {
                            atomic_write(&path, &bytes)?;
                        }
                        if write_backup {
                            let bak = backup_path_for(&path);
                            if !file_bytes_equal(&bak, &bytes) {
                                atomic_write(&bak, &bytes)?;
                            }
                        }
                    }
                    PendingFileWrite::CustomSave(save_fn) => {
                        save_fn();
                    }
                }
                Ok(())
            }));
            match item_res {
                Ok(Ok(())) => {}
                Ok(Err(err)) => record_failure(gen_id, "persist_file_error", &err),
                Err(_) => record_failure(
                    gen_id,
                    "persist_file_panic",
                    "panic while persisting queued file write",
                ),
            }
        }

        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.in_flight_profiles.clear();
        st.in_flight_settings.clear();
        st.in_flight_tokens.clear();
        st.in_flight_files.clear();
        st.in_flight = st.in_flight.saturating_sub(batch_len);
        if let Some(fail_gen) = min_failed_gen {
            st.last_batch_had_error = true;
            let safe_gen = fail_gen.saturating_sub(1);
            if safe_gen > st.flushed_generation {
                st.flushed_generation = safe_gen;
            }
        } else {
            st.last_batch_had_error = false;
            if batch_max_gen > st.flushed_generation {
                st.flushed_generation = batch_max_gen;
            }
        }
        if st.is_queues_empty() && st.in_flight == 0 {
            st.clear_invalidations_if_idle();
            if !st.last_batch_had_error && st.generation > st.flushed_generation {
                st.flushed_generation = st.generation;
            }
            st.flush_requested = false;
        }
        self.done_cond.notify_all();
    }

    #[inline]
    fn with_next_gen(&self, f: impl FnOnce(&mut PersistQueueState, u64)) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let gen_id = st.bump_gen();
        f(&mut st, gen_id);
        self.wake_cond.notify_one();
    }

    fn wait_done_while<'a>(
        &self,
        mut st: MutexGuard<'a, PersistQueueState>,
        mut cond: impl FnMut(&PersistQueueState) -> bool,
    ) -> MutexGuard<'a, PersistQueueState> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while cond(&st) {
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
        st
    }

    pub(super) fn enqueue(
        &self,
        root_dir: PathBuf,
        window_id: String,
        profile: UserProfile,
        geometry: WindowGeometry,
    ) {
        self.with_next_gen(|st, gen_id| {
            st.dirty
                .insert((root_dir, window_id), (profile, geometry, gen_id));
        });
    }

    pub(super) fn enqueue_settings(&self, root_dir: PathBuf, toml_content: String) {
        self.with_next_gen(|st, gen_id| {
            st.dirty_settings.insert(root_dir, (toml_content, gen_id));
        });
    }

    pub(super) fn enqueue_tokens(
        &self,
        root_dir: PathBuf,
        tokens: RoamingTokensPlaintext,
        master_key: Zeroizing<[u8; 32]>,
    ) {
        self.with_next_gen(|st, gen_id| {
            st.dirty_tokens
                .insert(root_dir, (tokens, master_key, gen_id));
        });
    }

    pub(super) fn enqueue_atomic_file(&self, path: PathBuf, bytes: Vec<u8>, write_backup: bool) {
        self.with_next_gen(|st, gen_id| {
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
        });
    }

    pub(super) fn enqueue_file_save_fn(&self, path: PathBuf, save_fn: Box<dyn FnOnce() + Send>) {
        self.with_next_gen(|st, gen_id| {
            st.dirty_files
                .insert(path, (PendingFileWrite::CustomSave(save_fn), gen_id));
        });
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
        let inv_gen = st.bump_gen();
        st.dirty.retain(|(r, _), _| r != root_dir);
        st.profile_invalidation_gen_by_key
            .insert(key.clone(), inv_gen);
        st.profile_invalidation_gen_by_root
            .insert(root_dir.to_path_buf(), inv_gen);
        st.last_written_state_by_key
            .retain(|(r, _), _| r != root_dir);
        st.last_written_session_state_by_key
            .retain(|(r, _), _| r != root_dir);

        let mut st = self.wait_done_while(st, |s| {
            s.worker_alive && s.in_flight_profiles.iter().any(|(r, _)| r == root_dir)
        });

        st.dirty
            .retain(|(r, _), e| r != root_dir || e.2 > inv_gen);
        st.last_written_state_by_key
            .retain(|(r, _), _| r != root_dir);
        st.last_written_session_state_by_key
            .retain(|(r, _), _| r != root_dir);
        st.notify_if_idle(&self.done_cond);
    }

    /// Lightweight per-`root_dir` barrier invoked BEFORE any synchronous `settings.toml` write.
    pub(super) fn invalidate_settings_key(&self, root_dir: &Path) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let inv_gen = st.bump_gen();
        st.dirty_settings.remove(root_dir);
        st.settings_invalidation_gen
            .insert(root_dir.to_path_buf(), inv_gen);

        let mut st = self.wait_done_while(st, |s| {
            s.worker_alive && s.in_flight_settings.contains(root_dir)
        });

        if st
            .dirty_settings
            .get(root_dir)
            .is_some_and(|e| e.1 <= inv_gen)
        {
            st.dirty_settings.remove(root_dir);
        }
        st.notify_if_idle(&self.done_cond);
    }

    /// Lightweight per-`root_dir` barrier invoked BEFORE acquiring `.tokens.lock` for any
    /// synchronous `tokens.enc` write/delete. Returns `true` if a queued or in-flight async
    /// token write was superseded so callers with conditional write paths still persist the
    /// latest in-memory tokens snapshot.
    pub(super) fn invalidate_tokens_key(&self, root_dir: &Path) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let inv_gen = st.bump_gen();
        let mut had_pending = st.dirty_tokens.remove(root_dir).is_some()
            || st.in_flight_tokens.contains(root_dir);
        st.tokens_invalidation_gen
            .insert(root_dir.to_path_buf(), inv_gen);

        let mut st = self.wait_done_while(st, |s| {
            s.worker_alive && s.in_flight_tokens.contains(root_dir)
        });

        if st
            .dirty_tokens
            .get(root_dir)
            .is_some_and(|e| e.2 <= inv_gen)
        {
            st.dirty_tokens.remove(root_dir);
            had_pending = true;
        }
        st.notify_if_idle(&self.done_cond);
        had_pending
    }

    /// Lightweight per-`Path` barrier invoked BEFORE any synchronous write/delete of a file
    /// persisted via `schedule_atomic_file_write` / `schedule_file_save_fn`.
    pub(super) fn invalidate_file_path(&self, path: &Path) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let inv_gen = st.bump_gen();
        st.dirty_files.remove(path);
        st.file_invalidation_gen.insert(path.to_path_buf(), inv_gen);

        let mut st = self.wait_done_while(st, |s| {
            s.worker_alive && s.in_flight_files.contains(path)
        });

        if st.dirty_files.get(path).is_some_and(|e| e.1 <= inv_gen) {
            st.dirty_files.remove(path);
        }
        st.notify_if_idle(&self.done_cond);
    }

    fn drain_synchronously<'a>(&'a self, mut st: MutexGuard<'a, PersistQueueState>) {
        let mut last_bak = Instant::now()
            .checked_sub(Duration::from_secs(60))
            .unwrap_or_else(Instant::now);
        let mut gens = HashMap::new();
        while !st.is_queues_empty() {
            let drained = drain_locked_queues(&mut st, true);
            drop(st);
            self.execute_drained_batch(drained, &mut last_bak, &mut gens);
            st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        }
        // Wait for any concurrent thread's in-flight synchronous drain to finish before returning.
        st = self.wait_done_while(st, |s| s.in_flight > 0);
        st.notify_if_idle(&self.done_cond);
    }

    pub(super) fn flush_now(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !st.worker_alive {
            // Worker thread failed to spawn or exited unexpectedly: drain synchronously and wait
            // until all in-flight writes finish so no caller exits before disk flushes complete.
            self.drain_synchronously(st);
            return;
        }
        let target = st.generation;
        if st.is_queues_empty() && st.in_flight == 0 && st.flushed_generation >= target {
            return;
        }
        st.flush_requested = true;
        self.wake_cond.notify_one();
        let st = self.wait_done_while(st, |s| {
            s.worker_alive
                && s.flushed_generation < target
                && !(s.is_queues_empty() && s.in_flight == 0 && s.last_batch_had_error)
        });
        if !st.worker_alive && (!st.is_queues_empty() || st.in_flight > 0) {
            self.drain_synchronously(st);
        }
    }
}

pub(super) fn profile_persist_worker() -> &'static ProfilePersistWorker {
    ProfilePersistWorker::spawn()
}

