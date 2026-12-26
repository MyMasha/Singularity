//! Singularity High-Capacity Relational History Store & Chrome Journeys Engine — 100% Pure Rust.
//!
//! Features:
//! - High-capacity persistent relational store (`history_store.json` + atomic `.tmp`/`.bak`
//!   writes with automatic `.bak` recovery), default capacity 100,000 visits (configurable)
//! - Normalized `HistoryUrlRecord` + `HistoryVisitRecord` tables with dwell time tracking
//! - Fuzzy search & query operators (`site:`, `before:`, `after:`, `type:`) with virtualized
//!   pagination (`HistoryQueryParams` -> `HistoryQueryPage`)
//! - Local thematic clustering (`build_history_journeys`) combining `referrer_visit_id` chains,
//!   45-minute inactivity windows, and shared content/search keywords
//! - Granular deletion (`delete_visits`, `delete_domain`, `delete_time_range`, `clear_all`)
//! - Retention policy & domain exclusions (`HistoryRetentionPolicy` + `enforce_retention`)
//! - Local privacy-preserving analytics (`compute_visit_stats`: top 15 domains, 24h hourly
//!   distribution, daily volume, total reading/dwell time)
//! - Export to JSON (`export_json`) and RFC 4180 CSV (`export_csv`).

use crate::common::{
    atomic_write_json_purge_backup as common_atomic_write_json_purge_backup,
    atomic_write_with_backup as common_atomic_write_with_backup, backup_path_for,
    domain_matches_ascii_ci, epoch_day_to_ymd, hex_nibble_from_ascii as hex_nibble,
    read_file_bounded, unix_now, unix_u64_to_utc_components as unix_u64_to_utc_parts,
    AtomicJsonWriteError, SyncFlag,
};
#[cfg(test)]
use crate::common::unix_to_utc_components as unix_to_utc_parts;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const HISTORY_STORE_FILENAME: &str = "history_store.json";
pub const HISTORY_WAL_FILENAME: &str = "history_store.wal.jsonl";
pub const DEFAULT_MAX_VISITS: usize = 100_000;
pub const JOURNEY_INACTIVITY_WINDOW_SECS: u64 = 45 * 60;
const HISTORY_SCHEMA_VERSION: u32 = 1;
const MAX_HISTORY_STORE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_WAL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_WAL_LINE_BYTES: usize = 64 * 1024;
const MAX_HISTORY_LOAD_VISITS: usize = 1_000_000;

// ============================================================================
// Errors
// ============================================================================

#[derive(Debug, Error)]
pub enum HistoryStoreError {
    #[error("I/O error accessing history store: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),
}

// ============================================================================
// Core Relational Records & Policies
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum VisitTransitionType {
    #[default]
    Link,
    Typed,
    Bookmark,
    AutoSubframe,
    Reload,
    Generated,
    FormSubmit,
    Keyword,
    Redirect,
    Other,
}


impl VisitTransitionType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Link => "link",
            Self::Typed => "typed",
            Self::Bookmark => "bookmark",
            Self::AutoSubframe => "auto_subframe",
            Self::Reload => "reload",
            Self::Generated => "generated",
            Self::FormSubmit => "form_submit",
            Self::Keyword => "keyword",
            Self::Redirect => "redirect",
            Self::Other => "other",
        }
    }

    pub fn from_filter_token(token: &str) -> Option<Self> {
        let t = token.trim();
        let bytes = t.as_bytes();
        if bytes.is_empty() || bytes.len() > 16 || !t.is_ascii() {
            return None;
        }
        let mut buf = [0u8; 16];
        for (i, &b) in bytes.iter().enumerate() {
            buf[i] = b.to_ascii_lowercase();
        }
        match std::str::from_utf8(&buf[..bytes.len()]).ok()? {
            "link" | "click" => Some(Self::Link),
            "typed" | "omnibox" => Some(Self::Typed),
            "bookmark" | "bm" | "favori" => Some(Self::Bookmark),
            "subframe" | "auto_subframe" => Some(Self::AutoSubframe),
            "reload" | "refresh" => Some(Self::Reload),
            "generated" | "search" => Some(Self::Generated),
            "form" | "form_submit" => Some(Self::FormSubmit),
            "keyword" | "bang" => Some(Self::Keyword),
            "redirect" => Some(Self::Redirect),
            "other" => Some(Self::Other),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryUrlRecord {
    pub id: u64,
    pub url: String,
    pub title: String,
    pub domain: String,
    pub visit_count: u32,
    pub typed_count: u32,
    pub last_visit_unix: u64,
    #[serde(default)]
    pub favicon_url: Option<String>,
    #[serde(default)]
    pub total_dwell_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryVisitRecord {
    pub id: u64,
    pub url_id: u64,
    pub visit_time_unix: u64,
    #[serde(default)]
    pub transition_type: VisitTransitionType,
    #[serde(default)]
    pub referrer_visit_id: Option<u64>,
    #[serde(default)]
    pub dwell_time_ms: u64,
    #[serde(default)]
    pub search_query: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryRetentionPolicy {
    /// Maximum age in days before visits are purged. `None` keeps history indefinitely.
    #[serde(default)]
    pub max_age_days: Option<u32>,
    #[serde(default)]
    pub clear_on_exit: bool,
    #[serde(default)]
    pub excluded_domains: Vec<String>,
}

impl Default for HistoryRetentionPolicy {
    fn default() -> Self {
        Self {
            max_age_days: Some(365),
            clear_on_exit: false,
            excluded_domains: Vec::new(),
        }
    }
}

impl HistoryRetentionPolicy {
    /// Returns `true` if `domain` matches any entry in `excluded_domains` (exact or subdomain).
    pub fn is_domain_excluded(&self, domain: &str) -> bool {
        let d = domain.trim().trim_start_matches('.').trim_end_matches('.');
        if d.is_empty() {
            return false;
        }
        self.excluded_domains.iter().any(|excl| {
            let e = excl.trim().trim_start_matches('.').trim_end_matches('.');
            !e.is_empty() && domain_matches_ascii_ci(d, e)
        })
    }
}

// ============================================================================
// Query Params, Virtualized Pages, Journeys & Analytics Models
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HistoryQueryParams {
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
    #[serde(default)]
    pub since_unix: Option<u64>,
    #[serde(default)]
    pub until_unix: Option<u64>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub transition_type: Option<VisitTransitionType>,
    /// When `true`, returns at most one (most recent) matching visit per unique URL.
    #[serde(default)]
    pub deduplicate_urls: bool,
}

fn default_page_limit() -> usize {
    50
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryQueryItem {
    pub visit_id: u64,
    pub url_id: u64,
    pub url: String,
    pub title: String,
    pub domain: String,
    pub visit_time_unix: u64,
    pub transition_type: VisitTransitionType,
    pub referrer_visit_id: Option<u64>,
    pub dwell_time_ms: u64,
    pub search_query: Option<String>,
    pub visit_count: u32,
    pub typed_count: u32,
    pub favicon_url: Option<String>,
    pub match_score: i64,
}

#[derive(Serialize)]
struct HistoryQueryItemRef<'a> {
    visit_id: u64,
    url_id: u64,
    url: &'a str,
    title: &'a str,
    domain: &'a str,
    visit_time_unix: u64,
    transition_type: VisitTransitionType,
    referrer_visit_id: Option<u64>,
    dwell_time_ms: u64,
    search_query: Option<&'a str>,
    visit_count: u32,
    typed_count: u32,
    favicon_url: Option<&'a str>,
    match_score: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryQueryPage {
    pub items: Vec<HistoryQueryItem>,
    pub total_matches: usize,
    pub offset: usize,
    pub limit: usize,
    pub has_more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryJourney {
    pub id: String,
    pub title: String,
    pub keywords: Vec<String>,
    pub primary_domain: String,
    pub start_unix: u64,
    pub end_unix: u64,
    pub total_dwell_ms: u64,
    pub visit_count: usize,
    pub items: Vec<HistoryQueryItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainVisitStat {
    pub domain: String,
    pub visit_count: usize,
    pub unique_urls: usize,
    pub total_dwell_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyVisitStat {
    pub date: String,
    pub visit_count: usize,
    pub total_dwell_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryVisitStats {
    pub range_days: u32,
    pub total_visits: usize,
    pub unique_urls: usize,
    pub unique_domains: usize,
    pub total_dwell_ms: u64,
    pub top_domains: Vec<DomainVisitStat>,
    pub hourly_distribution: [usize; 24],
    pub daily_volume: Vec<DailyVisitStat>,
}

// ============================================================================
// Persistent Envelope & Store Implementation
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HistoryStoreDiskFormat {
    schema_version: u32,
    max_visits: usize,
    next_url_id: u64,
    next_visit_id: u64,
    #[serde(default)]
    wal_generation: u64,
    retention: HistoryRetentionPolicy,
    urls: Vec<HistoryUrlRecord>,
    visits: Vec<HistoryVisitRecord>,
}

#[derive(Serialize)]
struct HistoryStoreDiskFormatRef<'a> {
    schema_version: u32,
    max_visits: usize,
    next_url_id: u64,
    next_visit_id: u64,
    wal_generation: u64,
    retention: &'a HistoryRetentionPolicy,
    urls: Vec<&'a HistoryUrlRecord>,
    visits: &'a [HistoryVisitRecord],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HistoryWalEntry {
    #[serde(default)]
    visit_id: Option<u64>,
    #[serde(default)]
    generation: Option<u64>,
    url: String,
    title: String,
    #[serde(default)]
    visit_time_unix: u64,
    #[serde(default)]
    transition_type: VisitTransitionType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    referrer_visit_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    favicon_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    search_query: Option<String>,
}

#[derive(Serialize)]
struct HistoryWalEntryRef<'a> {
    visit_id: u64,
    generation: u64,
    url: &'a str,
    title: &'a str,
    visit_time_unix: u64,
    transition_type: VisitTransitionType,
    #[serde(skip_serializing_if = "Option::is_none")]
    referrer_visit_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    favicon_url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    search_query: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct HistoryStore {
    pub max_visits: usize,
    pub retention: HistoryRetentionPolicy,
    next_url_id: u64,
    next_visit_id: u64,
    wal_generation: u64,
    urls: HashMap<u64, HistoryUrlRecord>,
    url_to_id: HashMap<String, u64>,
    visits: Vec<HistoryVisitRecord>,
    visits_head: usize,
    visits_sorted_by_id: bool,
    visits_sorted_by_time: bool,
    all_visits_have_urls: bool,
    any_visit_has_search_query: bool,
    needs_bak_purge: SyncFlag,
}

impl Default for HistoryStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_VISITS)
    }
}

impl HistoryStore {
    pub fn new(max_visits: usize) -> Self {
        Self {
            max_visits: max_visits.max(100),
            retention: HistoryRetentionPolicy::default(),
            next_url_id: 1,
            next_visit_id: 1,
            wal_generation: 0,
            urls: HashMap::new(),
            url_to_id: HashMap::new(),
            visits: Vec::new(),
            visits_head: 0,
            visits_sorted_by_id: true,
            visits_sorted_by_time: true,
            all_visits_have_urls: true,
            any_visit_has_search_query: false,
            needs_bak_purge: SyncFlag::default(),
        }
    }

    #[inline]
    fn active_visits(&self) -> &[HistoryVisitRecord] {
        &self.visits[self.visits_head..]
    }

    fn compact_visits(&mut self) {
        if self.visits_head > 0 {
            self.visits.drain(0..self.visits_head);
            self.visits_head = 0;
        }
    }

    /// Loads `history_store.json` from `dir`, automatically falling back to `.bak` on corruption.
    pub fn load_from_dir(dir: &Path) -> Result<Self, HistoryStoreError> {
        let primary = dir.join(HISTORY_STORE_FILENAME);
        Self::load_from_path(&primary)
    }

    pub fn load_from_path(path: &Path) -> Result<Self, HistoryStoreError> {
        let backup = backup_path_for(path);
        if path.exists() {
            match Self::read_single_file(path) {
                Ok(store) => return Ok(store),
                Err(_) if backup.exists() => {
                    return Self::read_single_file(&backup);
                }
                Err(e) => return Err(e),
            }
        }
        if backup.exists() {
            return Self::read_single_file(&backup);
        }
        Ok(Self::default())
    }

    fn read_single_file(path: &Path) -> Result<Self, HistoryStoreError> {
        let raw = read_file_bounded(path, MAX_HISTORY_STORE_BYTES)?;
        let disk: HistoryStoreDiskFormat = serde_json::from_slice(&raw)?;
        if disk.next_url_id == u64::MAX || disk.next_visit_id == u64::MAX {
            return Err(HistoryStoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "history record ID overflow",
            )));
        }
        if disk.visits.len() > MAX_HISTORY_LOAD_VISITS {
            return Err(HistoryStoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "history visit count exceeds safety limit",
            )));
        }
        let effective_max_visits = disk.max_visits.clamp(100, MAX_HISTORY_LOAD_VISITS);
        let mut urls = HashMap::with_capacity(disk.urls.len());
        let mut url_to_id = HashMap::with_capacity(disk.urls.len());
        let mut max_uid = disk.next_url_id.max(1);
        for rec in disk.urls {
            let next_uid = rec.id.checked_add(1).ok_or_else(|| {
                HistoryStoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "history record ID overflow",
                ))
            })?;
            max_uid = max_uid.max(next_uid);
            url_to_id.insert(rec.url.clone(), rec.id);
            urls.insert(rec.id, rec);
        }
        let mut max_vid = disk.next_visit_id.max(1);
        let mut all_visits_have_urls = true;
        let mut visit_counts_by_url: HashMap<u64, u32> = HashMap::with_capacity(urls.len());
        for v in &disk.visits {
            let next_vid = v.id.checked_add(1).ok_or_else(|| {
                HistoryStoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "history record ID overflow",
                ))
            })?;
            max_vid = max_vid.max(next_vid);
            if urls.contains_key(&v.url_id) {
                let c = visit_counts_by_url.entry(v.url_id).or_insert(0);
                if *c == u32::MAX {
                    all_visits_have_urls = false;
                } else {
                    *c += 1;
                }
            } else {
                all_visits_have_urls = false;
            }
        }
        if all_visits_have_urls {
            for (uid, rec) in &urls {
                let actual = visit_counts_by_url.get(uid).copied().unwrap_or(0);
                if rec.visit_count != actual {
                    all_visits_have_urls = false;
                    break;
                }
            }
        }
        let visits_sorted_by_id = disk.visits.windows(2).all(|w| w[0].id < w[1].id);
        let visits_sorted_by_time = disk
            .visits
            .windows(2)
            .all(|w| (w[0].visit_time_unix, w[0].id) < (w[1].visit_time_unix, w[1].id));
        let any_visit_has_search_query = disk.visits.iter().any(|v| v.search_query.is_some());
        let mut store = Self {
            max_visits: effective_max_visits,
            retention: disk.retention,
            next_url_id: max_uid,
            next_visit_id: max_vid,
            wal_generation: disk.wal_generation,
            urls,
            url_to_id,
            visits: disk.visits,
            visits_head: 0,
            visits_sorted_by_id,
            visits_sorted_by_time,
            all_visits_have_urls,
            any_visit_has_search_query,
            needs_bak_purge: SyncFlag::default(),
        };
        if store.visit_count() > store.max_visits {
            store.evict_excess_visits();
            store.compact_visits();
            store.reconcile_url_aggregates();
        }
        Ok(store)
    }

    /// Atomically persists `history_store.json` inside `dir`, rotating the previous version to `.bak`.
    pub fn save_to_dir(&self, dir: &Path) -> Result<PathBuf, HistoryStoreError> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(HISTORY_STORE_FILENAME);
        self.save_to_path(&path)?;
        Ok(path)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), HistoryStoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut urls_sorted: Vec<&HistoryUrlRecord> = self.urls.values().collect();
        urls_sorted.sort_by_key(|u| u.id);

        let disk = HistoryStoreDiskFormatRef {
            schema_version: HISTORY_SCHEMA_VERSION,
            max_visits: self.max_visits,
            next_url_id: self.next_url_id,
            next_visit_id: self.next_visit_id,
            wal_generation: self.wal_generation,
            retention: &self.retention,
            urls: urls_sorted,
            visits: self.active_visits(),
        };
        if self.needs_bak_purge.is_set() {
            atomic_write_json_purge_backup(path, &disk)?;
            self.needs_bak_purge.clear();
        } else {
            atomic_write_with_backup(path, &disk)?;
        }
        Self::compact_wal(&Self::wal_path_for(path))?;
        Ok(())
    }

    /// Computes the companion append-only JSONL WAL path for a history store JSON file.
    pub fn wal_path_for(store_path: &Path) -> PathBuf {
        if store_path
            .file_name()
            .is_some_and(|n| n == HISTORY_STORE_FILENAME)
        {
            return store_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(HISTORY_WAL_FILENAME);
        }
        store_path.with_extension("wal.jsonl")
    }

    /// Appends a single recorded visit as one compact JSONL line (~150–210 B) to `wal_path`
    /// instead of rewriting the full `history_store.json`, syncing data to disk.
    pub fn append_visit_wal(&self, wal_path: &Path, visit_id: u64) -> Result<bool, HistoryStoreError> {
        use std::io::Write as _;
        let active = self.active_visits();
        let visit_opt = if self.visits_sorted_by_id {
            active
                .binary_search_by_key(&visit_id, |v| v.id)
                .ok()
                .map(|idx| &active[idx])
        } else {
            active.iter().rev().find(|v| v.id == visit_id)
        };
        let Some(visit) = visit_opt else {
            return Ok(false);
        };
        let Some(url_rec) = self.urls.get(&visit.url_id) else {
            return Ok(false);
        };
        if let Some(parent) = wal_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let entry = HistoryWalEntryRef {
            visit_id: visit.id,
            generation: self.wal_generation,
            url: &url_rec.url,
            title: &url_rec.title,
            visit_time_unix: visit.visit_time_unix,
            transition_type: visit.transition_type,
            referrer_visit_id: visit.referrer_visit_id,
            favicon_url: url_rec.favicon_url.as_deref(),
            search_query: visit.search_query.as_deref(),
        };
        let mut line = Vec::with_capacity(224);
        serde_json::to_writer(&mut line, &entry)?;
        line.push(b'\n');
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(wal_path)?;
        file.write_all(&line)?;
        file.flush()?;
        file.sync_data()?;
        Ok(true)
    }

    /// Replays valid, unpersisted JSONL delta entries from `wal_path` into `self`.
    /// Entries from an older `wal_generation` or with `visit_id < self.next_visit_id`
    /// are skipped so crash recovery after snapshot save or clear never duplicates or
    /// resurrects visits. Reads are strictly bounded to prevent OOM.
    pub fn replay_wal_if_present(&mut self, wal_path: &Path) -> Result<usize, HistoryStoreError> {
        use std::io::{BufRead, BufReader, Read};
        let file = match std::fs::File::open(wal_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(HistoryStoreError::Io(e)),
        };
        let mut reader = BufReader::new(file.take(MAX_WAL_BYTES));
        let mut line_buf = Vec::with_capacity(512);
        let mut replayed = 0usize;

        loop {
            line_buf.clear();
            let mut oversized = false;
            loop {
                let avail = reader.fill_buf()?;
                if avail.is_empty() {
                    break;
                }
                if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
                    if !oversized {
                        if line_buf.len().saturating_add(nl) <= MAX_WAL_LINE_BYTES {
                            line_buf.extend_from_slice(&avail[..nl]);
                        } else {
                            oversized = true;
                        }
                    }
                    reader.consume(nl + 1);
                    break;
                }
                let take_len = avail.len();
                if !oversized {
                    if line_buf.len().saturating_add(take_len) <= MAX_WAL_LINE_BYTES {
                        line_buf.extend_from_slice(avail);
                    } else {
                        oversized = true;
                    }
                }
                reader.consume(take_len);
            }

            if oversized {
                continue;
            }
            if line_buf.is_empty() {
                if reader.fill_buf()?.is_empty() {
                    break;
                }
                continue;
            }
            let Ok(line_str) = std::str::from_utf8(&line_buf) else {
                continue;
            };
            let trimmed = line_str.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<HistoryWalEntry>(trimmed) else {
                continue;
            };
            match entry.generation {
                Some(g) if g != self.wal_generation => continue,
                None if self.wal_generation > 0 => continue,
                _ => {}
            }
            if let Some(vid) = entry.visit_id {
                if vid < self.next_visit_id {
                    continue;
                }
            }
            if self
                .record_visit_with_id(
                    entry.visit_id,
                    &entry.url,
                    &entry.title,
                    entry.transition_type,
                    entry.referrer_visit_id,
                    entry.favicon_url,
                    entry.search_query,
                    entry.visit_time_unix,
                )
                .is_some()
            {
                replayed += 1;
            }
        }
        Ok(replayed)
    }

    /// Clears all history and immediately removes the companion WAL file for `store_path`.
    pub fn clear_all_and_compact_wal(&mut self, store_path: &Path) -> Result<(), HistoryStoreError> {
        self.clear_all();
        Self::compact_wal(&Self::wal_path_for(store_path))
    }

    /// Removes the WAL file after a full snapshot save or privacy wipe.
    pub fn compact_wal(wal_path: &Path) -> Result<(), HistoryStoreError> {
        match std::fs::remove_file(wal_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(HistoryStoreError::Io(e)),
        }
    }

    pub fn url_count(&self) -> usize {
        self.urls.len()
    }

    pub fn visit_count(&self) -> usize {
        self.visits.len().saturating_sub(self.visits_head)
    }

    pub fn get_url_record(&self, url_id: u64) -> Option<&HistoryUrlRecord> {
        self.urls.get(&url_id)
    }

    pub fn all_url_records(&self) -> Vec<&HistoryUrlRecord> {
        self.urls.values().collect()
    }

    pub fn all_visits(&self) -> &[HistoryVisitRecord] {
        self.active_visits()
    }

    /// Records a new visit. Returns `None` if the URL is empty, a tracking/redirect bounce URL,
    /// internal non-recordable, or its domain is in `retention.excluded_domains`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_visit(
        &mut self,
        url: &str,
        title: &str,
        transition_type: VisitTransitionType,
        referrer_visit_id: Option<u64>,
        favicon_url: Option<String>,
        search_query: Option<String>,
        visit_time_unix: u64,
    ) -> Option<u64> {
        self.record_visit_with_id(
            None,
            url,
            title,
            transition_type,
            referrer_visit_id,
            favicon_url,
            search_query,
            visit_time_unix,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn record_visit_with_id(
        &mut self,
        forced_visit_id: Option<u64>,
        url: &str,
        title: &str,
        transition_type: VisitTransitionType,
        referrer_visit_id: Option<u64>,
        favicon_url: Option<String>,
        search_query: Option<String>,
        visit_time_unix: u64,
    ) -> Option<u64> {
        let trimmed_url = url.trim();
        if trimmed_url.is_empty() || trimmed_url.len() > 8192 {
            return None;
        }
        if is_tracking_bounce_url(trimmed_url) {
            return None;
        }
        let domain = extract_domain(trimmed_url);
        if self.retention.is_domain_excluded(&domain) {
            return None;
        }

        let clean_title = if title.trim().is_empty() {
            domain.clone()
        } else {
            title.trim().chars().take(300).collect()
        };

        let is_typed = matches!(
            transition_type,
            VisitTransitionType::Typed | VisitTransitionType::Keyword
        );

        let visit_id = match forced_visit_id {
            Some(fid) if fid >= self.next_visit_id => fid,
            Some(_) => return None,
            None => self.next_visit_id,
        };
        let existing_url_id = self.url_to_id.get(trimmed_url).copied();
        let next_visit_id_after = visit_id.checked_add(1)?;
        let next_url_id_after = if existing_url_id.is_none() {
            Some(self.next_url_id.checked_add(1)?)
        } else {
            None
        };

        let url_id = if let Some(existing_id) = existing_url_id {
            if let Some(rec) = self.urls.get_mut(&existing_id) {
                if rec.visit_count == u32::MAX {
                    self.all_visits_have_urls = false;
                }
                rec.visit_count = rec.visit_count.saturating_add(1);
                if is_typed {
                    rec.typed_count = rec.typed_count.saturating_add(1);
                }
                rec.last_visit_unix = rec.last_visit_unix.max(visit_time_unix);
                if !title.trim().is_empty() {
                    rec.title = clean_title;
                }
                if favicon_url.is_some() {
                    rec.favicon_url = favicon_url;
                }
            }
            existing_id
        } else {
            let id = self.next_url_id;
            self.next_url_id = next_url_id_after?;
            let rec = HistoryUrlRecord {
                id,
                url: trimmed_url.to_string(),
                title: clean_title,
                domain,
                visit_count: 1,
                typed_count: u32::from(is_typed),
                last_visit_unix: visit_time_unix,
                favicon_url,
                total_dwell_ms: 0,
            };
            self.url_to_id.insert(trimmed_url.to_string(), id);
            self.urls.insert(id, rec);
            id
        };

        self.next_visit_id = next_visit_id_after;
        let inferred_search = search_query.or_else(|| infer_search_query_from_url(trimmed_url));
        if inferred_search.is_some() {
            self.any_visit_has_search_query = true;
        }

        if self.visits_sorted_by_time {
            if let Some(last) = self.active_visits().last() {
                if (last.visit_time_unix, last.id) >= (visit_time_unix, visit_id) {
                    self.visits_sorted_by_time = false;
                }
            }
        }

        self.visits.push(HistoryVisitRecord {
            id: visit_id,
            url_id,
            visit_time_unix,
            transition_type,
            referrer_visit_id,
            dwell_time_ms: 0,
            search_query: inferred_search,
        });

        self.evict_excess_visits();
        let compact_threshold = (self.max_visits / 8).max(1024);
        if self.visits_head >= compact_threshold {
            self.compact_visits();
        }

        Some(visit_id)
    }

    fn evict_excess_visits(&mut self) {
        // Enforce configurable visit capacity with amortized O(1) eviction via `visits_head`
        while self.visits.len() - self.visits_head > self.max_visits {
            let evicted = &mut self.visits[self.visits_head];
            let evicted_url_id = evicted.url_id;
            let evicted_time = evicted.visit_time_unix;
            let evicted_dwell = evicted.dwell_time_ms;
            let evicted_is_typed = matches!(
                evicted.transition_type,
                VisitTransitionType::Typed | VisitTransitionType::Keyword
            );
            // Release any heap-allocated search query immediately on eviction.
            let _ = evicted.search_query.take();
            self.visits_head += 1;

            let mut should_remove = false;
            let mut needs_last_visit_recompute = false;
            if let Some(rec) = self.urls.get_mut(&evicted_url_id) {
                rec.visit_count = rec.visit_count.saturating_sub(1);
                if evicted_is_typed {
                    rec.typed_count = rec.typed_count.saturating_sub(1);
                }
                rec.total_dwell_ms = rec.total_dwell_ms.saturating_sub(evicted_dwell);
                if rec.visit_count == 0 {
                    // When counts may have saturated at u32::MAX or loaded inconsistently,
                    // verify no surviving visit still references this url_id before removal.
                    should_remove = self.all_visits_have_urls
                        || !self.visits[self.visits_head..]
                            .iter()
                            .any(|v| v.url_id == evicted_url_id);
                } else if rec.last_visit_unix == evicted_time && !self.visits_sorted_by_time {
                    // When `visits_sorted_by_time` is true, every surviving visit has
                    // `visit_time_unix >= evicted_time` and `<= last_visit_unix == evicted_time`,
                    // so `last_visit_unix` is guaranteed unchanged in O(1).
                    needs_last_visit_recompute = true;
                }
            }
            if should_remove {
                if let Some(removed) = self.urls.remove(&evicted_url_id) {
                    self.url_to_id.remove(&removed.url);
                }
            } else if needs_last_visit_recompute {
                let mut new_last = 0u64;
                for v in self.visits[self.visits_head..].iter().rev() {
                    if v.url_id == evicted_url_id {
                        if v.visit_time_unix >= evicted_time {
                            new_last = v.visit_time_unix;
                            break;
                        }
                        if v.visit_time_unix > new_last {
                            new_last = v.visit_time_unix;
                        }
                    }
                }
                if let Some(rec) = self.urls.get_mut(&evicted_url_id) {
                    rec.last_visit_unix = new_last;
                }
            }
        }
    }

    /// Accumulates reading/dwell time (in ms) on a visit and its parent URL record.
    pub fn add_dwell_time(&mut self, visit_id: u64, delta_ms: u64) -> bool {
        if delta_ms == 0 {
            return false;
        }
        let active = &mut self.visits[self.visits_head..];
        let visit_opt = if self.visits_sorted_by_id {
            active
                .binary_search_by_key(&visit_id, |v| v.id)
                .ok()
                .map(|idx| &mut active[idx])
        } else {
            active.iter_mut().rev().find(|v| v.id == visit_id)
        };
        if let Some(v) = visit_opt {
            v.dwell_time_ms = v.dwell_time_ms.saturating_add(delta_ms);
            if let Some(u) = self.urls.get_mut(&v.url_id) {
                u.total_dwell_ms = u.total_dwell_ms.saturating_add(delta_ms);
            }
            return true;
        }
        false
    }

    /// Updates the title for a known URL (e.g., once `<title>` finishes loading).
    pub fn update_title(&mut self, url: &str, new_title: &str) -> bool {
        let trimmed = new_title.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Some(&uid) = self.url_to_id.get(url.trim()) {
            if let Some(rec) = self.urls.get_mut(&uid) {
                rec.title = trimmed.chars().take(300).collect();
                return true;
            }
        }
        false
    }

    // ------------------------------------------------------------------------
    // Fuzzy Search + Operators (`site:`, `before:`, `after:`, `type:`) + Pagination
    // ------------------------------------------------------------------------

    /// Fast O(|urls|) deduplicated search scanning `self.urls` directly without walking `self.visits`.
    /// Supports free-text fuzzy terms and the `site:` operator; ignores time/type operators.
    pub fn query_unique_urls(&self, query: &str, limit: usize) -> Vec<HistoryQueryItem> {
        let parsed = parse_history_query(query);
        let limit = if limit == 0 { 50 } else { limit.min(500) };
        let prepared_terms: Vec<PreparedHistoryTerm> = parsed
            .terms
            .iter()
            .map(|t| PreparedHistoryTerm::new(t))
            .collect();
        let mut hay_buf = String::new();
        let mut matched: Vec<(&HistoryUrlRecord, i64)> =
            Vec::with_capacity(self.urls.len().min(256));

        for url_rec in self.urls.values() {
            if let Some(ref site) = parsed.site {
                if !domain_matches_ascii_ci(&url_rec.domain, site) {
                    continue;
                }
            }
            let mut total_score = 0i64;
            if !prepared_terms.is_empty() {
                let mut ok = true;
                for term in &prepared_terms {
                    let s_title = term
                        .score_with_buf(&url_rec.title, &mut hay_buf)
                        .map(|s| s + 25);
                    let s_url = term.score_with_buf(&url_rec.url, &mut hay_buf);
                    match s_title.max(s_url) {
                        Some(sc) => total_score = total_score.saturating_add(sc),
                        None => {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok {
                    continue;
                }
            }
            matched.push((url_rec, total_score));
        }

        let end = limit.min(matched.len());
        if end > 0 {
            let cmp = |a: &(&HistoryUrlRecord, i64), b: &(&HistoryUrlRecord, i64)| {
                b.1.cmp(&a.1)
                    .then_with(|| b.0.last_visit_unix.cmp(&a.0.last_visit_unix))
                    .then_with(|| b.0.id.cmp(&a.0.id))
            };
            if end < matched.len() {
                matched.select_nth_unstable_by(end - 1, cmp);
                matched[..end].sort_by(cmp);
            } else {
                matched.sort_by(cmp);
            }
        }

        matched[..end]
            .iter()
            .map(|&(url_rec, match_score)| HistoryQueryItem {
                visit_id: 0,
                url_id: url_rec.id,
                url: url_rec.url.clone(),
                title: url_rec.title.clone(),
                domain: url_rec.domain.clone(),
                visit_time_unix: url_rec.last_visit_unix,
                transition_type: VisitTransitionType::Link,
                referrer_visit_id: None,
                dwell_time_ms: url_rec.total_dwell_ms,
                search_query: None,
                visit_count: url_rec.visit_count,
                typed_count: url_rec.typed_count,
                favicon_url: url_rec.favicon_url.clone(),
                match_score,
            })
            .collect()
    }

    pub fn query(&self, params: &HistoryQueryParams) -> HistoryQueryPage {
        let parsed = parse_history_query(&params.query);
        let effective_site = params
            .domain
            .as_deref()
            .map(|d| d.trim().trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .or(parsed.site);
        let effective_since = match (params.since_unix, parsed.after_unix) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        let effective_until = match (params.until_unix, parsed.before_unix) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let effective_type = params.transition_type.or(parsed.transition_type);

        let limit = if params.limit == 0 { 50 } else { params.limit.min(500) };

        let prepared_terms: Vec<PreparedHistoryTerm> = parsed
            .terms
            .iter()
            .map(|t| PreparedHistoryTerm::new(t))
            .collect();

        let active = self.active_visits();

        // When `active` is strictly ascending in `(visit_time_unix, id)`, narrow to the
        // `[effective_since, effective_until]` window in O(log N) via binary search.
        let time_window = if self.visits_sorted_by_time {
            let lo = match effective_since {
                Some(since) => active.partition_point(|v| v.visit_time_unix < since),
                None => 0,
            };
            let hi = match effective_until {
                Some(until) => active.partition_point(|v| v.visit_time_unix <= until),
                None => active.len(),
            };
            if lo < hi {
                &active[lo..hi]
            } else {
                &[]
            }
        } else {
            active
        };

        // O(log N + limit) chronological fast-path when no fuzzy terms are present and
        // `active` is sorted ascending in `(visit_time_unix, id)` (reverse = exact final order).
        if prepared_terms.is_empty() && self.visits_sorted_by_time {
            if effective_type.is_none()
                && effective_site.is_none()
                && !params.deduplicate_urls
                && self.all_visits_have_urls
            {
                let total_matches = time_window.len();
                let start = params.offset.min(total_matches);
                let end = start.saturating_add(limit).min(total_matches);
                let mut page_items = Vec::with_capacity(end - start);
                if start < end {
                    let rev_slice = &time_window[(total_matches - end)..(total_matches - start)];
                    for visit in rev_slice.iter().rev() {
                        if let Some(url_rec) = self.urls.get(&visit.url_id) {
                            page_items.push(build_query_item(visit, url_rec, 0));
                        }
                    }
                }
                return HistoryQueryPage {
                    items: page_items,
                    total_matches,
                    offset: start,
                    limit,
                    has_more: end < total_matches,
                };
            }

            // Streaming filtered chronological fast-path: avoids allocating a full `matched`
            // vector and skips sorting/selection entirely because `time_window.iter().rev()`
            // already yields matches in exact `(visit_time_unix DESC, id DESC)` order.
            let target_start = params.offset;
            let target_end = target_start.saturating_add(limit);
            let mut page_items: Vec<HistoryQueryItem> =
                Vec::with_capacity(limit.min(time_window.len()));
            let mut seen_urls: HashSet<u64> = if params.deduplicate_urls {
                HashSet::with_capacity(self.urls.len().min(256))
            } else {
                HashSet::new()
            };
            let mut total_matches = 0usize;

            for visit in time_window.iter().rev() {
                if let Some(tfilter) = effective_type {
                    if visit.transition_type != tfilter {
                        continue;
                    }
                }
                let Some(url_rec) = self.urls.get(&visit.url_id) else {
                    continue;
                };
                if let Some(ref site) = effective_site {
                    if !domain_matches_ascii_ci(&url_rec.domain, site) {
                        continue;
                    }
                }
                if params.deduplicate_urls && !seen_urls.insert(url_rec.id) {
                    continue;
                }
                if total_matches >= target_start && total_matches < target_end {
                    page_items.push(build_query_item(visit, url_rec, 0));
                }
                total_matches += 1;
            }

            let start = params.offset.min(total_matches);
            let end = start.saturating_add(limit).min(total_matches);
            return HistoryQueryPage {
                items: page_items,
                total_matches,
                offset: start,
                limit,
                has_more: end < total_matches,
            };
        }

        // Fast O(|urls|) deduplicated path when no time/type filters or per-visit search queries apply.
        // Preserves exact `HistoryQueryPage` fields (including real `visit_id` and `transition_type`)
        // by resolving only the paginated winning `url_id`s back to their newest visit.
        if params.deduplicate_urls
            && !prepared_terms.is_empty()
            && effective_since.is_none()
            && effective_until.is_none()
            && effective_type.is_none()
            && self.visits_sorted_by_time
            && self.all_visits_have_urls
            && !self.any_visit_has_search_query
        {
            let mut hay_buf = String::new();
            let mut matched_urls: Vec<(&HistoryUrlRecord, i64)> =
                Vec::with_capacity(self.urls.len().min(256));
            for url_rec in self.urls.values() {
                if let Some(ref site) = effective_site {
                    if !domain_matches_ascii_ci(&url_rec.domain, site) {
                        continue;
                    }
                }
                let mut total_score = 0i64;
                let mut ok = true;
                for term in &prepared_terms {
                    let s_title = term
                        .score_with_buf(&url_rec.title, &mut hay_buf)
                        .map(|s| s + 25);
                    let s_url = term.score_with_buf(&url_rec.url, &mut hay_buf);
                    match s_title.max(s_url) {
                        Some(sc) => total_score = total_score.saturating_add(sc),
                        None => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    matched_urls.push((url_rec, total_score));
                }
            }
            let total_matches = matched_urls.len();
            let start = params.offset.min(total_matches);
            let end = start.saturating_add(limit).min(total_matches);
            if start < end {
                let cmp = |a: &(&HistoryUrlRecord, i64), b: &(&HistoryUrlRecord, i64)| {
                    b.1.cmp(&a.1)
                        .then_with(|| b.0.last_visit_unix.cmp(&a.0.last_visit_unix))
                        .then_with(|| b.0.id.cmp(&a.0.id))
                };
                if end < total_matches {
                    matched_urls.select_nth_unstable_by(end - 1, cmp);
                    matched_urls[..end].sort_by(cmp);
                } else {
                    matched_urls.sort_by(cmp);
                }
                // Only use the URL-first result directly when no `(score, last_visit_unix)` tie
                // crosses the page window boundary (ties break by newest `visit.id` in full scan).
                let has_internal_or_boundary_tie = (start..end).any(|i| {
                    let (u, s) = matched_urls[i];
                    (i > 0 && matched_urls[i - 1].1 == s && matched_urls[i - 1].0.last_visit_unix == u.last_visit_unix)
                        || (i + 1 < total_matches
                            && matched_urls[i + 1].1 == s
                            && matched_urls[i + 1].0.last_visit_unix == u.last_visit_unix)
                });
                if !has_internal_or_boundary_tie {
                    let mut needed: HashMap<u64, usize> =
                        HashMap::with_capacity(end - start);
                    let mut resolved: Vec<Option<&HistoryVisitRecord>> = vec![None; end - start];
                    for (slot, &(url_rec, _)) in matched_urls[start..end].iter().enumerate() {
                        needed.insert(url_rec.id, slot);
                    }
                    let mut remaining = needed.len();
                    for visit in active.iter().rev() {
                        if let Some(&slot) = needed.get(&visit.url_id) {
                            if resolved[slot].is_none() {
                                resolved[slot] = Some(visit);
                                remaining -= 1;
                                if remaining == 0 {
                                    break;
                                }
                            }
                        }
                    }
                    if remaining == 0 {
                        let page_items: Vec<HistoryQueryItem> = matched_urls[start..end]
                            .iter()
                            .zip(resolved)
                            .filter_map(|(&(url_rec, score), v_opt)| {
                                v_opt.map(|v| build_query_item(v, url_rec, score))
                            })
                            .collect();
                        return HistoryQueryPage {
                            items: page_items,
                            total_matches,
                            offset: start,
                            limit,
                            has_more: end < total_matches,
                        };
                    }
                }
            } else {
                return HistoryQueryPage {
                    items: Vec::new(),
                    total_matches,
                    offset: start,
                    limit,
                    has_more: false,
                };
            }
        }

        // Collect lightweight references first and only clone Strings for the paginated slice
        let mut matched: Vec<(&HistoryVisitRecord, &HistoryUrlRecord, i64)> =
            Vec::with_capacity(time_window.len().min(256));
        // Maps `url_id -> index in matched` so deduplication always retains the best
        // `(score, visit_time_unix, id)` visit even when `visits_sorted_by_time == false`
        // or when per-visit `search_query` scores differ across visits of the same URL.
        let mut best_idx_by_url: HashMap<u64, usize> = if params.deduplicate_urls {
            HashMap::with_capacity(self.urls.len().min(256))
        } else {
            HashMap::new()
        };
        // Cache `(title, url)` fuzzy scores per unique `url_id` when `visit.search_query.is_none()`.
        let mut url_score_cache: HashMap<u64, Option<i64>> = HashMap::new();
        // Reusable buffer for zero-allocation non-ASCII lowercasing across all candidate texts.
        let mut hay_buf = String::new();

        // Iterate newest first
        for visit in time_window.iter().rev() {
            if !self.visits_sorted_by_time {
                if let Some(since) = effective_since {
                    if visit.visit_time_unix < since {
                        continue;
                    }
                }
                if let Some(until) = effective_until {
                    if visit.visit_time_unix > until {
                        continue;
                    }
                }
            }
            if let Some(tfilter) = effective_type {
                if visit.transition_type != tfilter {
                    continue;
                }
            }

            let Some(url_rec) = self.urls.get(&visit.url_id) else {
                continue;
            };

            if let Some(ref site) = effective_site {
                if !domain_matches_ascii_ci(&url_rec.domain, site) {
                    continue;
                }
            }

            // Fast skip when already sorted by time and this visit has no custom search_query
            // that could outscore an already-seen newer visit of the same URL.
            if params.deduplicate_urls
                && self.visits_sorted_by_time
                && visit.search_query.is_none()
                && best_idx_by_url.contains_key(&url_rec.id)
            {
                continue;
            }

            let mut total_score = 0i64;
            if !prepared_terms.is_empty() {
                if let Some(ref sq) = visit.search_query {
                    let mut all_ok = true;
                    for term in &prepared_terms {
                        let s_title = term
                            .score_with_buf(&url_rec.title, &mut hay_buf)
                            .map(|s| s + 25);
                        let s_url = term.score_with_buf(&url_rec.url, &mut hay_buf);
                        let s_sq = term.score_with_buf(sq, &mut hay_buf).map(|s| s + 20);
                        let best = s_title.max(s_url).max(s_sq);
                        match best {
                            Some(sc) => total_score = total_score.saturating_add(sc),
                            None => {
                                all_ok = false;
                                break;
                            }
                        }
                    }
                    if !all_ok {
                        continue;
                    }
                } else {
                    let cached = *url_score_cache.entry(url_rec.id).or_insert_with(|| {
                        let mut sum = 0i64;
                        for term in &prepared_terms {
                            let s_title = term
                                .score_with_buf(&url_rec.title, &mut hay_buf)
                                .map(|s| s + 25);
                            let s_url = term.score_with_buf(&url_rec.url, &mut hay_buf);
                            match s_title.max(s_url) {
                                Some(sc) => sum = sum.saturating_add(sc),
                                None => return None,
                            }
                        }
                        Some(sum)
                    });
                    match cached {
                        Some(sc) => total_score = sc,
                        None => continue,
                    }
                }
            }

            if params.deduplicate_urls {
                if let Some(&existing_idx) = best_idx_by_url.get(&url_rec.id) {
                    let (prev_v, _, prev_score) = matched[existing_idx];
                    let is_better = (total_score, visit.visit_time_unix, visit.id)
                        > (prev_score, prev_v.visit_time_unix, prev_v.id);
                    if is_better {
                        matched[existing_idx] = (visit, url_rec, total_score);
                    }
                } else {
                    best_idx_by_url.insert(url_rec.id, matched.len());
                    matched.push((visit, url_rec, total_score));
                }
            } else {
                matched.push((visit, url_rec, total_score));
            }
        }

        let total_matches = matched.len();
        let start = params.offset.min(total_matches);
        let end = start.saturating_add(limit).min(total_matches);

        // Partial top-K selection + sort for the paginated prefix `[..end]` while preserving exact order.
        // Note: when `prepared_terms` is empty every entry has `total_score == 0`, so one comparator handles both cases.
        if start < end {
            let cmp = |a: &(&HistoryVisitRecord, &HistoryUrlRecord, i64),
                       b: &(&HistoryVisitRecord, &HistoryUrlRecord, i64)| {
                b.2.cmp(&a.2)
                    .then_with(|| b.0.visit_time_unix.cmp(&a.0.visit_time_unix))
                    .then_with(|| b.0.id.cmp(&a.0.id))
            };
            if end < total_matches {
                matched.select_nth_unstable_by(end - 1, cmp);
                matched[..end].sort_by(cmp);
            } else {
                matched.sort_by(cmp);
            }
        }

        let page_items: Vec<HistoryQueryItem> = matched[start..end]
            .iter()
            .map(|&(visit, url_rec, total_score)| build_query_item(visit, url_rec, total_score))
            .collect();

        HistoryQueryPage {
            items: page_items,
            total_matches,
            offset: start,
            limit,
            has_more: end < total_matches,
        }
    }

    // ------------------------------------------------------------------------
    // Chrome Journeys — Local Thematic Clustering
    // ------------------------------------------------------------------------

    /// Builds thematic browsing journeys locally by clustering visits using:
    /// 1. Direct `referrer_visit_id` navigation chains
    /// 2. 45-minute inactivity session windows (`JOURNEY_INACTIVITY_WINDOW_SECS`)
    /// 3. Shared domain or shared content/search keywords within a session.
    pub fn build_history_journeys(&self, max_journeys: usize) -> Vec<HistoryJourney> {
        let active = self.active_visits();
        if active.is_empty() {
            return Vec::new();
        }

        // Build chronologically sorted joined items (skip O(N log N) sort when already sorted)
        let mut sorted_visits: Vec<&HistoryVisitRecord> = active.iter().collect();
        if !self.visits_sorted_by_time {
            sorted_visits.sort_by_key(|v| (v.visit_time_unix, v.id));
        }

        let n = sorted_visits.len();
        let mut id_to_idx: HashMap<u64, usize> = HashMap::with_capacity(n);
        let mut url_refs: Vec<Option<&HistoryUrlRecord>> = Vec::with_capacity(n);
        let mut domains: Vec<&str> = Vec::with_capacity(n);
        let mut url_keywords: HashMap<u64, Vec<String>> =
            HashMap::with_capacity(self.urls.len().min(n));
        // Per-visit extra keywords from `search_query` disjoint from `url_keywords[url_id]`.
        let mut extra_kws: Vec<Vec<String>> = vec![Vec::new(); n];

        for (i, v) in sorted_visits.iter().enumerate() {
            id_to_idx.insert(v.id, i);
            if let Some(u) = self.urls.get(&v.url_id) {
                url_refs.push(Some(u));
                domains.push(u.domain.as_str());
                let title_kws = url_keywords
                    .entry(v.url_id)
                    .or_insert_with(|| extract_keywords(&u.title));
                if let Some(ref sq) = v.search_query {
                    let mut sq_kws = extract_keywords(sq);
                    sq_kws.retain(|kw| title_kws.binary_search(kw).is_err());
                    if !sq_kws.is_empty() {
                        extra_kws[i] = sq_kws;
                    }
                }
            } else {
                url_refs.push(None);
                domains.push("");
            }
        }

        // Union-Find for clustering
        let mut parent: Vec<usize> = (0..n).collect();
        fn find(p: &mut [usize], mut x: usize) -> usize {
            while p[x] != x {
                p[x] = p[p[x]];
                x = p[x];
            }
            x
        }
        fn union(p: &mut [usize], a: usize, b: usize) {
            let ra = find(p, a);
            let rb = find(p, b);
            if ra != rb {
                p[rb] = ra;
            }
        }

        // Pass 1: link explicit referrer chains regardless of keyword overlap (within 4h cap)
        for (i, v) in sorted_visits.iter().enumerate() {
            if let Some(ref_id) = v.referrer_visit_id {
                if let Some(&ref_idx) = id_to_idx.get(&ref_id) {
                    let gap = v
                        .visit_time_unix
                        .abs_diff(sorted_visits[ref_idx].visit_time_unix);
                    if gap <= 4 * 3600 {
                        union(&mut parent, ref_idx, i);
                    }
                }
            }
        }

        // Pass 2: link visits within 45-minute inactivity window sharing domain or >= 1 keyword.
        // Because `sorted_visits` is monotone in `visit_time_unix` and Union-Find is transitive,
        // linking each visit with the most recent prior occurrence of its domain / each keyword
        // within the 45-minute window is mathematically identical to scanning all prior visits in O(N*K).
        let mut last_by_domain: HashMap<&str, usize> = HashMap::new();
        let mut last_by_kw: HashMap<&str, usize> = HashMap::new();
        fn link_recent<'a>(
            map: &mut HashMap<&'a str, usize>,
            parent: &mut [usize],
            sorted_visits: &[&HistoryVisitRecord],
            key: &'a str,
            i: usize,
            t_curr: u64,
        ) {
            if let Some(prev) = map.insert(key, i) {
                if t_curr.saturating_sub(sorted_visits[prev].visit_time_unix)
                    <= JOURNEY_INACTIVITY_WINDOW_SECS
                {
                    let mut ra = prev;
                    while parent[ra] != ra {
                        parent[ra] = parent[parent[ra]];
                        ra = parent[ra];
                    }
                    let mut rb = i;
                    while parent[rb] != rb {
                        parent[rb] = parent[parent[rb]];
                        rb = parent[rb];
                    }
                    if ra != rb {
                        parent[rb] = ra;
                    }
                }
            }
        }
        for i in 0..n {
            let t_curr = sorted_visits[i].visit_time_unix;
            let dom = domains[i];
            if !dom.is_empty() {
                link_recent(&mut last_by_domain, &mut parent, &sorted_visits, dom, i, t_curr);
            }
            if url_refs[i].is_some() {
                if let Some(title_kws) = url_keywords.get(&sorted_visits[i].url_id) {
                    for kw in title_kws {
                        link_recent(
                            &mut last_by_kw,
                            &mut parent,
                            &sorted_visits,
                            kw.as_str(),
                            i,
                            t_curr,
                        );
                    }
                }
                for kw in &extra_kws[i] {
                    link_recent(
                        &mut last_by_kw,
                        &mut parent,
                        &sorted_visits,
                        kw.as_str(),
                        i,
                        t_curr,
                    );
                }
            }
        }
        drop(last_by_domain);
        drop(last_by_kw);

        // Collect clusters (only visits with valid URL records contribute to materialized journeys)
        let mut cluster_map: HashMap<usize, Vec<usize>> = HashMap::new();
        for (i, url_ref) in url_refs.iter().enumerate().take(n) {
            if url_ref.is_none() {
                continue;
            }
            let root = find(&mut parent, i);
            cluster_map.entry(root).or_default().push(i);
        }

        // Rank clusters by (end_unix DESC, visit_count DESC) and only materialize the retained top K
        let mut ranked_clusters: Vec<(u64, usize, Vec<usize>)> =
            Vec::with_capacity(cluster_map.len());
        for (_, indices) in cluster_map {
            let Some(&last_idx) = indices.last() else {
                continue;
            };
            let end_unix = sorted_visits[last_idx].visit_time_unix;
            let count = indices.len();
            ranked_clusters.push((end_unix, count, indices));
        }

        let cmp_cluster = |a: &(u64, usize, Vec<usize>), b: &(u64, usize, Vec<usize>)| {
            b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1))
        };
        if max_journeys > 0 && max_journeys < ranked_clusters.len() {
            ranked_clusters.select_nth_unstable_by(max_journeys - 1, cmp_cluster);
            ranked_clusters.truncate(max_journeys);
        }
        ranked_clusters.sort_by(cmp_cluster);

        let mut journeys = Vec::with_capacity(ranked_clusters.len());
        for (end_unix, _, indices) in ranked_clusters {
            let mut items = Vec::with_capacity(indices.len());
            let start_unix = sorted_visits[indices[0]].visit_time_unix;
            let mut total_dwell_ms = 0u64;
            let mut kw_freq: HashMap<&str, usize> = HashMap::new();
            let mut dom_freq: HashMap<&str, usize> = HashMap::new();
            let mut latest_search_query: Option<(u64, &str)> = None;

            for &idx in &indices {
                let v = sorted_visits[idx];
                let Some(u) = url_refs[idx] else {
                    continue;
                };
                total_dwell_ms = total_dwell_ms.saturating_add(v.dwell_time_ms);

                if !u.domain.is_empty() {
                    *dom_freq.entry(u.domain.as_str()).or_insert(0) += 1;
                }
                if let Some(title_kws) = url_keywords.get(&v.url_id) {
                    for kw in title_kws {
                        *kw_freq.entry(kw.as_str()).or_insert(0) += 1;
                    }
                }
                for kw in &extra_kws[idx] {
                    *kw_freq.entry(kw.as_str()).or_insert(0) += 1;
                }
                if let Some(ref sq) = v.search_query {
                    let sq_trim = sq.trim();
                    if !sq_trim.is_empty()
                        && latest_search_query
                            .as_ref()
                            .is_none_or(|(t, _)| v.visit_time_unix >= *t)
                    {
                        latest_search_query = Some((v.visit_time_unix, sq_trim));
                    }
                }

                items.push(build_query_item(v, u, 0));
            }

            if items.is_empty() {
                continue;
            }
            // `indices` is already ascending by `(visit_time_unix, visit_id)`, so reversing yields newest-first.
            items.reverse();

            let mut top_kws: Vec<(&str, usize)> = kw_freq.into_iter().collect();
            let cmp_kw = |a: &(&str, usize), b: &(&str, usize)| {
                b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0))
            };
            if top_kws.len() > 5 {
                top_kws.select_nth_unstable_by(4, cmp_kw);
                top_kws.truncate(5);
            }
            top_kws.sort_unstable_by(cmp_kw);
            let keywords: Vec<String> = top_kws.into_iter().map(|(k, _)| k.to_string()).collect();

            let primary_domain = dom_freq
                .into_iter()
                .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(a.0)))
                .map(|(d, _)| d.to_string())
                .unwrap_or_default();

            let title = if let Some((_, sq)) = latest_search_query {
                sq.to_string()
            } else if !keywords.is_empty() {
                let mut joined = String::new();
                for (i, kw) in keywords.iter().take(3).enumerate() {
                    if i > 0 {
                        joined.push(' ');
                    }
                    joined.push_str(kw);
                }
                capitalize_words(&joined)
            } else if !primary_domain.is_empty() {
                primary_domain.clone()
            } else {
                items[0].title.clone()
            };

            let first_id = items.last().map(|i| i.visit_id).unwrap_or(0);
            journeys.push(HistoryJourney {
                id: format!("journey-{}-{}", start_unix, first_id),
                title,
                keywords,
                primary_domain,
                start_unix,
                end_unix,
                total_dwell_ms,
                visit_count: items.len(),
                items,
            });
        }

        journeys
    }

    // ------------------------------------------------------------------------
    // Granular Deletion & Retention Policy
    // ------------------------------------------------------------------------

    /// Deletes specific visit IDs and reconciles URL counters / removes orphaned URL records.
    pub fn delete_visits(&mut self, visit_ids: &[u64]) -> usize {
        if visit_ids.is_empty() {
            return 0;
        }
        self.compact_visits();
        let target: HashSet<u64> = visit_ids.iter().copied().collect();
        let before = self.visits.len();
        self.visits.retain(|v| !target.contains(&v.id));
        let removed = before - self.visits.len();
        if removed > 0 {
            self.wal_generation = self.wal_generation.wrapping_add(1);
            self.needs_bak_purge.set();
            self.reconcile_url_aggregates();
        }
        removed
    }

    /// Deletes all visits and URL records belonging to `domain` (exact or subdomain match).
    pub fn delete_domain(&mut self, domain: &str) -> usize {
        let target = domain.trim().trim_start_matches('.').trim_end_matches('.');
        if target.is_empty() {
            return 0;
        }
        let matching_url_ids: HashSet<u64> = self
            .urls
            .values()
            .filter(|u| {
                let candidate = u.domain.trim().trim_start_matches('.').trim_end_matches('.');
                !candidate.is_empty() && domain_matches_ascii_ci(candidate, target)
            })
            .map(|u| u.id)
            .collect();

        if matching_url_ids.is_empty() {
            return 0;
        }

        self.compact_visits();
        let before = self.visits.len();
        self.visits.retain(|v| !matching_url_ids.contains(&v.url_id));
        let removed = before - self.visits.len();
        self.wal_generation = self.wal_generation.wrapping_add(1);
        self.needs_bak_purge.set();
        self.reconcile_url_aggregates();
        removed
    }

    /// Deletes all visits with timestamps in the inclusive range `[since_unix, until_unix]`.
    pub fn delete_time_range(&mut self, since_unix: u64, until_unix: u64) -> usize {
        let lo = since_unix.min(until_unix);
        let hi = since_unix.max(until_unix);
        self.compact_visits();
        let before = self.visits.len();
        self.visits
            .retain(|v| v.visit_time_unix < lo || v.visit_time_unix > hi);
        let removed = before - self.visits.len();
        if removed > 0 {
            self.wal_generation = self.wal_generation.wrapping_add(1);
            self.needs_bak_purge.set();
            self.reconcile_url_aggregates();
        }
        removed
    }

    /// Deletes all visits with timestamps `>= cutoff_unix` (e.g. last 5 or 15 minutes)
    /// and reconciles URL counters / removes orphaned URL records.
    pub fn delete_since(&mut self, cutoff_unix: u64) -> usize {
        self.compact_visits();
        let before = self.visits.len();
        self.visits.retain(|v| v.visit_time_unix < cutoff_unix);
        let removed = before - self.visits.len();
        if removed > 0 {
            self.wal_generation = self.wal_generation.wrapping_add(1);
            self.needs_bak_purge.set();
            self.reconcile_url_aggregates();
        }
        removed
    }

    /// Deletes all visits and URL records whose exact URL matches any entry in `urls`
    /// (used for multi-checkbox batch deletion).
    pub fn delete_by_urls(&mut self, urls: &[String]) -> usize {
        if urls.is_empty() {
            return 0;
        }
        let mut matching_url_ids: HashSet<u64> = HashSet::with_capacity(urls.len());
        for raw in urls {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(&uid) = self.url_to_id.get(trimmed) {
                matching_url_ids.insert(uid);
            }
        }
        if matching_url_ids.is_empty() {
            return 0;
        }
        self.compact_visits();
        let before = self.visits.len();
        self.visits.retain(|v| !matching_url_ids.contains(&v.url_id));
        let removed = before - self.visits.len();
        self.wal_generation = self.wal_generation.wrapping_add(1);
        self.needs_bak_purge.set();
        self.reconcile_url_aggregates();
        removed
    }

    /// Clears all history visits and URL records.
    pub fn clear_all(&mut self) {
        self.visits.clear();
        self.visits_head = 0;
        self.visits_sorted_by_id = true;
        self.visits_sorted_by_time = true;
        self.all_visits_have_urls = true;
        self.any_visit_has_search_query = false;
        self.urls.clear();
        self.url_to_id.clear();
        self.wal_generation = self.wal_generation.wrapping_add(1);
        self.needs_bak_purge.set();
    }

    /// Applies `retention` (`max_age_days` and `excluded_domains`), returning the count of removed visits.
    pub fn enforce_retention(&mut self, now_unix: u64) -> usize {
        let cutoff = self
            .retention
            .max_age_days
            .map(|days| now_unix.saturating_sub((days as u64) * 86_400));

        let excluded_url_ids: HashSet<u64> = self
            .urls
            .values()
            .filter(|u| self.retention.is_domain_excluded(&u.domain))
            .map(|u| u.id)
            .collect();

        self.compact_visits();
        let before = self.visits.len();
        self.visits.retain(|v| {
            if excluded_url_ids.contains(&v.url_id) {
                return false;
            }
            if let Some(min_ts) = cutoff {
                if v.visit_time_unix < min_ts {
                    return false;
                }
            }
            true
        });
        let removed = before - self.visits.len();
        if removed > 0 || !excluded_url_ids.is_empty() {
            self.wal_generation = self.wal_generation.wrapping_add(1);
            self.needs_bak_purge.set();
            self.reconcile_url_aggregates();
        }
        removed
    }

    fn reconcile_url_aggregates(&mut self) {
        // Recompute visit_count, typed_count, last_visit_unix, total_dwell_ms from live visits
        let mut agg: HashMap<u64, (u32, u32, u64, u64)> = HashMap::with_capacity(self.urls.len());
        for v in &self.visits[self.visits_head..] {
            let is_typed = matches!(
                v.transition_type,
                VisitTransitionType::Typed | VisitTransitionType::Keyword
            );
            let entry = agg.entry(v.url_id).or_insert((0, 0, 0, 0));
            entry.0 = entry.0.saturating_add(1);
            if is_typed {
                entry.1 = entry.1.saturating_add(1);
            }
            entry.2 = entry.2.max(v.visit_time_unix);
            entry.3 = entry.3.saturating_add(v.dwell_time_ms);
        }

        self.urls.retain(|id, rec| {
            if let Some(&(vc, tc, last_ts, dwell)) = agg.get(id) {
                rec.visit_count = vc;
                rec.typed_count = tc;
                rec.last_visit_unix = last_ts;
                rec.total_dwell_ms = dwell;
                true
            } else {
                false
            }
        });
        self.url_to_id.retain(|_, id| self.urls.contains_key(id));
        if self.active_visits().len() <= 1 {
            self.visits_sorted_by_id = true;
            self.visits_sorted_by_time = true;
        }
    }

    // ------------------------------------------------------------------------
    // Local Analytics (`compute_visit_stats`)
    // ------------------------------------------------------------------------

    /// Computes local visit statistics over the past `range_days` days using current system UTC time.
    pub fn compute_visit_stats(&self, range_days: u32) -> HistoryVisitStats {
        self.compute_visit_stats_at(range_days, unix_now())
    }

    /// Deterministic variant of `compute_visit_stats` taking an explicit reference Unix timestamp.
    pub fn compute_visit_stats_at(&self, range_days: u32, now_unix: u64) -> HistoryVisitStats {
        let days = range_days.max(1);
        let since_unix = now_unix.saturating_sub((days as u64) * 86_400);
        let upper_unix = now_unix.saturating_add(86_400);

        let active = self.active_visits();
        let visits_slice = if self.visits_sorted_by_time {
            let lo = active.partition_point(|v| v.visit_time_unix < since_unix);
            let hi = active.partition_point(|v| v.visit_time_unix <= upper_unix);
            if lo < hi {
                &active[lo..hi]
            } else {
                &[]
            }
        } else {
            active
        };

        let mut total_visits = 0usize;
        let mut unique_urls: HashSet<u64> = HashSet::with_capacity(self.urls.len().min(1024));
        let mut total_dwell_ms = 0u64;
        let mut hourly_distribution = [0usize; 24];
        // `(visit_count, unique_url_count, total_dwell_ms)` — unique_url_count is maintained
        // without per-domain `HashSet<u64>` allocations since each `u.id` maps to a single domain.
        let mut domain_agg: HashMap<&str, (usize, usize, u64)> = HashMap::new();

        let min_day = (since_unix / 86_400) as i64;
        let max_day = (upper_unix / 86_400) as i64;
        let flat_span = if since_unix <= upper_unix {
            max_day
                .checked_sub(min_day)
                .and_then(|d| d.checked_add(1))
                .and_then(|s| if (1..=4096).contains(&s) { Some(s as usize) } else { None })
        } else {
            None
        };
        let mut daily_flat: Vec<(usize, u64)> = match flat_span {
            Some(span) => vec![(0, 0); span],
            None => Vec::new(),
        };
        let mut daily_map: BTreeMap<i64, (usize, u64)> = BTreeMap::new();

        for v in visits_slice {
            if !self.visits_sorted_by_time
                && (v.visit_time_unix < since_unix || v.visit_time_unix > upper_unix)
            {
                continue;
            }
            let Some(u) = self.urls.get(&v.url_id) else {
                continue;
            };
            total_visits += 1;
            let is_new_url = unique_urls.insert(u.id);
            total_dwell_ms = total_dwell_ms.saturating_add(v.dwell_time_ms);

            let hour = ((v.visit_time_unix % 86_400) / 3600) as usize;
            hourly_distribution[hour] += 1;

            let epoch_day = (v.visit_time_unix / 86_400) as i64;
            if let Some(day_entry) = usize::try_from(epoch_day.saturating_sub(min_day))
                .ok()
                .and_then(|idx| daily_flat.get_mut(idx))
            {
                day_entry.0 += 1;
                day_entry.1 = day_entry.1.saturating_add(v.dwell_time_ms);
            } else {
                let day_entry = daily_map.entry(epoch_day).or_insert((0, 0));
                day_entry.0 += 1;
                day_entry.1 = day_entry.1.saturating_add(v.dwell_time_ms);
            }

            if !u.domain.is_empty() {
                let dom_entry = domain_agg.entry(u.domain.as_str()).or_insert((0, 0, 0));
                dom_entry.0 += 1;
                dom_entry.1 += usize::from(is_new_url);
                dom_entry.2 = dom_entry.2.saturating_add(v.dwell_time_ms);
            }
        }

        let unique_domains = domain_agg.len();
        let mut domain_rows: Vec<(&str, usize, usize, u64)> = domain_agg
            .into_iter()
            .map(|(domain, (vc, u_cnt, dwell))| (domain, vc, u_cnt, dwell))
            .collect();
        let cmp_dom = |a: &(&str, usize, usize, u64), b: &(&str, usize, usize, u64)| {
            b.1.cmp(&a.1)
                .then_with(|| b.3.cmp(&a.3))
                .then_with(|| a.0.cmp(b.0))
        };
        if domain_rows.len() > 15 {
            domain_rows.select_nth_unstable_by(14, cmp_dom);
            domain_rows.truncate(15);
        }
        domain_rows.sort_by(cmp_dom);
        let top_domains: Vec<DomainVisitStat> = domain_rows
            .into_iter()
            .map(|(domain, vc, u_cnt, dwell)| DomainVisitStat {
                domain: domain.to_string(),
                visit_count: vc,
                unique_urls: u_cnt,
                total_dwell_ms: dwell,
            })
            .collect();

        let daily_volume: Vec<DailyVisitStat> = if !daily_flat.is_empty() {
            daily_flat
                .into_iter()
                .enumerate()
                .filter(|&(_, (vc, _))| vc > 0)
                .map(|(offset, (vc, dwell))| {
                    let (year, month, day) = epoch_day_to_ymd(min_day + offset as i64);
                    DailyVisitStat {
                        date: format!("{:04}-{:02}-{:02}", year, month, day),
                        visit_count: vc,
                        total_dwell_ms: dwell,
                    }
                })
                .collect()
        } else {
            daily_map
                .into_iter()
                .map(|(epoch_day, (vc, dwell))| {
                    let (year, month, day) = epoch_day_to_ymd(epoch_day);
                    DailyVisitStat {
                        date: format!("{:04}-{:02}-{:02}", year, month, day),
                        visit_count: vc,
                        total_dwell_ms: dwell,
                    }
                })
                .collect()
        };

        HistoryVisitStats {
            range_days: days,
            total_visits,
            unique_urls: unique_urls.len(),
            unique_domains,
            total_dwell_ms,
            top_domains,
            hourly_distribution,
            daily_volume,
        }
    }

    // ------------------------------------------------------------------------
    // Export JSON & CSV
    // ------------------------------------------------------------------------

    pub fn export_json(&self) -> Result<String, HistoryStoreError> {
        let active = self.active_visits();
        let mut pairs: Vec<(&HistoryVisitRecord, &HistoryUrlRecord)> =
            Vec::with_capacity(active.len());
        for v in active {
            if let Some(u) = self.urls.get(&v.url_id) {
                pairs.push((v, u));
            }
        }
        pairs.sort_by_key(|a| std::cmp::Reverse(a.0.visit_time_unix));
        let joined: Vec<HistoryQueryItemRef<'_>> = pairs
            .into_iter()
            .map(|(v, u)| HistoryQueryItemRef {
                visit_id: v.id,
                url_id: u.id,
                url: u.url.as_str(),
                title: u.title.as_str(),
                domain: u.domain.as_str(),
                visit_time_unix: v.visit_time_unix,
                transition_type: v.transition_type,
                referrer_visit_id: v.referrer_visit_id,
                dwell_time_ms: v.dwell_time_ms,
                search_query: v.search_query.as_deref(),
                visit_count: u.visit_count,
                typed_count: u.typed_count,
                favicon_url: u.favicon_url.as_deref(),
                match_score: 0,
            })
            .collect();
        Ok(serde_json::to_string_pretty(&joined)?)
    }

    pub fn export_csv(&self) -> String {
        let active = self.active_visits();
        let mut out = String::with_capacity(active.len().saturating_mul(160).saturating_add(128));
        out.push_str(
            "visit_id,url_id,visit_time_unix,visit_time_iso,url,title,domain,transition_type,dwell_time_ms,search_query\n",
        );
        let mut visits_sorted: Vec<&HistoryVisitRecord> = active.iter().collect();
        visits_sorted.sort_by_key(|a| std::cmp::Reverse(a.visit_time_unix));

        for v in visits_sorted {
            let Some(u) = self.urls.get(&v.url_id) else {
                continue;
            };
            let (y, m, d, hh, mm, ss) = unix_u64_to_utc_parts(v.visit_time_unix);
            let _ = write!(
                out,
                "{},{},{},{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z,",
                v.id, u.id, v.visit_time_unix, y, m, d, hh, mm, ss
            );
            csv_escape_into(&mut out, &u.url);
            out.push(',');
            csv_escape_into(&mut out, &u.title);
            out.push(',');
            csv_escape_into(&mut out, &u.domain);
            let _ = write!(out, ",{},{},", v.transition_type.as_str(), v.dwell_time_ms);
            csv_escape_into(&mut out, v.search_query.as_deref().unwrap_or(""));
            out.push('\n');
        }
        out
    }
}

// ============================================================================
// Internal Helpers (Query Parser, Date Parsing, Keywords, Atomic Persistence)
// ============================================================================

#[inline]
fn build_query_item(
    visit: &HistoryVisitRecord,
    url_rec: &HistoryUrlRecord,
    match_score: i64,
) -> HistoryQueryItem {
    HistoryQueryItem {
        visit_id: visit.id,
        url_id: url_rec.id,
        url: url_rec.url.clone(),
        title: url_rec.title.clone(),
        domain: url_rec.domain.clone(),
        visit_time_unix: visit.visit_time_unix,
        transition_type: visit.transition_type,
        referrer_visit_id: visit.referrer_visit_id,
        dwell_time_ms: visit.dwell_time_ms,
        search_query: visit.search_query.clone(),
        visit_count: url_rec.visit_count,
        typed_count: url_rec.typed_count,
        favicon_url: url_rec.favicon_url.clone(),
        match_score,
    }
}

#[derive(Debug, Default)]
struct ParsedHistoryQuery {
    site: Option<String>,
    before_unix: Option<u64>,
    after_unix: Option<u64>,
    transition_type: Option<VisitTransitionType>,
    terms: Vec<String>,
}

fn parse_history_query(raw: &str) -> ParsedHistoryQuery {
    let mut parsed = ParsedHistoryQuery::default();
    for tok in raw.split_whitespace() {
        let lower = tok.to_ascii_lowercase();
        if let Some(site) = lower.strip_prefix("site:") {
            let cleaned = site
                .trim()
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_string();
            if !cleaned.is_empty() {
                parsed.site = Some(cleaned);
            }
        } else if let Some(val) = lower.strip_prefix("before:") {
            if let Some(ts) = parse_date_or_unix(val, true) {
                parsed.before_unix = Some(ts);
            }
        } else if let Some(val) = lower.strip_prefix("after:") {
            if let Some(ts) = parse_date_or_unix(val, false) {
                parsed.after_unix = Some(ts);
            }
        } else if let Some(val) = lower.strip_prefix("type:") {
            if let Some(tt) = VisitTransitionType::from_filter_token(val) {
                parsed.transition_type = Some(tt);
            }
        } else if !tok.is_empty() {
            parsed.terms.push(tok.to_string());
        }
    }
    parsed
}

/// Parses either a raw Unix timestamp or `YYYY-MM-DD` (end-of-day if `end_of_day == true`).
fn parse_date_or_unix(raw: &str, end_of_day: bool) -> Option<u64> {
    let t = raw.trim();
    if let Ok(ts) = t.parse::<u64>() {
        return Some(ts);
    }
    let mut parts = t.split('-');
    let y_s = parts.next()?;
    let m_s = parts.next()?;
    let d_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let y: i64 = y_s.parse().ok()?;
    let m: u32 = m_s.parse().ok()?;
    let d: u32 = d_s.parse().ok()?;
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let days = days_from_civil(y, m, d);
    if days < 0 || epoch_day_to_ymd(days) != (y, m, d) {
        return None;
    }
    let base = (days as u64).checked_mul(86_400)?;
    if end_of_day {
        base.checked_add(86_399)
    } else {
        Some(base)
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn is_google_search_host(host_no_www: &str) -> bool {
    let Some(rest) = host_no_www.strip_prefix("google.") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    let mut parts = rest.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    if !(2..=6).contains(&first.len()) || !first.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    match (parts.next(), parts.next()) {
        (None, None) => true,
        (Some(second), None) => {
            (2..=4).contains(&second.len()) && second.bytes().all(|b| b.is_ascii_alphabetic())
        }
        _ => false,
    }
}

/// Returns `true` if `url` is an intermediate search-engine or social-media tracking/redirect
/// bounce URL that must never pollute the user's browsing history.
pub fn is_tracking_bounce_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return false;
    }
    let after_scheme = match trimmed.split_once("://") {
        Some((scheme, rest)) => {
            if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                return false;
            }
            rest
        }
        None => trimmed,
    };
    let no_frag = after_scheme.split('#').next().unwrap_or(after_scheme);
    let (authority_and_path, query) = match no_frag.split_once('?') {
        Some((ap, q)) => (ap, Some(q)),
        None => (no_frag, None),
    };
    let (authority, raw_path) = match authority_and_path.find('/') {
        Some(idx) => (&authority_and_path[..idx], &authority_and_path[idx..]),
        None => (authority_and_path, ""),
    };
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host_raw = if host_port.starts_with('[') {
        host_port
            .find(']')
            .map(|e| &host_port[..=e])
            .unwrap_or(host_port)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    let host_clean = host_raw.trim().trim_end_matches('.');
    let host_cow: std::borrow::Cow<'_, str> = if host_clean.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(host_clean.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(host_clean)
    };
    let host_no_www = host_cow.strip_prefix("www.").unwrap_or(host_cow.as_ref());
    let has_query = query.is_some();

    let path_eq = |target: &str| raw_path.eq_ignore_ascii_case(target);
    let path_starts = |prefix: &str| {
        raw_path.len() >= prefix.len()
            && raw_path.is_char_boundary(prefix.len())
            && raw_path[..prefix.len()].eq_ignore_ascii_case(prefix)
    };

    // Brave Search intermediate bounce: search.brave.com/gen/...
    if host_no_www == "search.brave.com" && (path_eq("/gen") || path_starts("/gen/")) {
        return true;
    }

    // Google outbound redirector & ad click tracker: google.<tld>/url?... or /aclk?...
    if is_google_search_host(host_no_www)
        && has_query
        && (path_eq("/url") || path_eq("/url/") || path_eq("/aclk") || path_eq("/aclk/"))
    {
        return true;
    }
    if host_no_www == "googleadservices.com" && path_starts("/pagead/aclk") {
        return true;
    }

    // Bing click-tracking redirector: bing.com/ck/a?... or /aclk?...
    if (host_no_www == "bing.com" || host_no_www.ends_with(".bing.com"))
        && ((path_eq("/ck/a") || path_starts("/ck/a/"))
            || ((path_eq("/aclk") || path_eq("/aclk/")) && has_query))
    {
        return true;
    }

    // DuckDuckGo outbound redirector: duckduckgo.com/l/?... or /y.js?...
    if (host_no_www == "duckduckgo.com" || host_no_www.ends_with(".duckduckgo.com"))
        && has_query
        && (path_eq("/l") || path_eq("/l/") || path_eq("/y.js"))
    {
        return true;
    }

    // YouTube outbound redirector: youtube.com/redirect?...
    if (host_no_www == "youtube.com" || host_no_www == "m.youtube.com")
        && has_query
        && (path_eq("/redirect") || path_eq("/redirect/"))
    {
        return true;
    }

    // Reddit outbound bounce tracker, Instagram link shim, Yahoo search redirector & Outlook SafeLinks
    if matches!(
        host_no_www,
        "out.reddit.com" | "l.instagram.com" | "r.search.yahoo.com"
    ) || host_no_www.ends_with(".safelinks.protection.outlook.com")
    {
        return true;
    }

    // Facebook / Messenger link shim: l.facebook.com/l.php, lm.facebook.com/l.php, l.messenger.com/l.php
    matches!(
        host_no_www,
        "l.facebook.com" | "lm.facebook.com" | "l.messenger.com"
    ) && (path_eq("/l.php") || path_starts("/l.php/"))
}

fn extract_domain(url: &str) -> String {
    let after = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(url);
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .find(']')
            .map(|e| &host_port[..=e])
            .unwrap_or(host_port)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    let mut s = host.trim().trim_end_matches('.');
    while s.len() >= 4 && s.as_bytes()[..4].eq_ignore_ascii_case(b"www.") {
        s = &s[4..];
    }
    s.to_ascii_lowercase()
}

fn infer_search_query_from_url(url: &str) -> Option<String> {
    let (_, query_part) = url.split_once('?')?;
    let query_no_hash = query_part.split('#').next().unwrap_or(query_part);
    for pair in query_no_hash.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if matches!(k, "q" | "query" | "search_query" | "search" | "text" | "k") {
                let decoded = percent_decode_plus(v);
                let trimmed = decoded.trim();
                if !trimmed.is_empty() && trimmed.len() <= 200 {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

fn percent_decode_plus(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct PreparedHistoryTerm {
    lower: String,
    chars: Vec<char>,
    is_ascii: bool,
}

impl PreparedHistoryTerm {
    fn new(pattern: &str) -> Self {
        let lower = pattern.to_lowercase();
        let is_ascii = lower.is_ascii();
        let chars: Vec<char> = lower.chars().collect();
        Self {
            lower,
            chars,
            is_ascii,
        }
    }

    #[cfg(test)]
    fn score(&self, text: &str) -> Option<i64> {
        let mut hay_buf = String::new();
        self.score_with_buf(text, &mut hay_buf)
    }

    fn score_with_buf(&self, text: &str, hay_buf: &mut String) -> Option<i64> {
        if self.lower.is_empty() {
            return Some(0);
        }

        // Zero-allocation ASCII fast path (covers nearly all URLs and ASCII titles)
        if self.is_ascii && text.is_ascii() {
            let pat = self.lower.as_bytes();
            let hay = text.as_bytes();
            if pat.len() > hay.len() {
                return None;
            }
            // Fast case-insensitive substring check
            let first = pat[0];
            let limit = hay.len() - pat.len();
            for pos in 0..=limit {
                if hay[pos].to_ascii_lowercase() == first {
                    let mut eq = true;
                    for k in 1..pat.len() {
                        if hay[pos + k].to_ascii_lowercase() != pat[k] {
                            eq = false;
                            break;
                        }
                    }
                    if eq {
                        let bonus = if pos == 0 { 120 } else { 85 };
                        return Some(bonus + (pat.len() as i64) * 15);
                    }
                }
            }
            // Ordered fuzzy subsequence match with zero heap allocations
            let mut pi = 0usize;
            let mut score = 0i64;
            let mut prev_match: Option<usize> = None;
            for (hi, &b) in hay.iter().enumerate() {
                if b.to_ascii_lowercase() == pat[pi] {
                    score += 12;
                    if let Some(pm) = prev_match {
                        if hi == pm + 1 {
                            score += 16;
                        } else {
                            score -= ((hi - pm - 1) as i64).min(12);
                        }
                    } else if hi == 0 {
                        score += 24;
                    }
                    prev_match = Some(hi);
                    pi += 1;
                    if pi == pat.len() {
                        return Some(score);
                    }
                }
            }
            return None;
        }

        // Reuse caller-supplied buffer to avoid per-URL String allocations on Unicode text.
        hay_buf.clear();
        for ch in text.chars() {
            if ch.is_ascii() {
                hay_buf.push(ch.to_ascii_lowercase());
            } else {
                for lc in ch.to_lowercase() {
                    hay_buf.push(lc);
                }
            }
        }
        let pat_chars = &self.chars;
        if let Some(pos) = hay_buf.find(&self.lower) {
            let bonus = if pos == 0 { 120 } else { 85 };
            return Some(bonus + (pat_chars.len() as i64) * 15);
        }

        let mut pi = 0usize;
        let mut score = 0i64;
        let mut prev_match: Option<usize> = None;
        for (hi, ch) in hay_buf.chars().enumerate() {
            if ch == pat_chars[pi] {
                score += 12;
                if let Some(pm) = prev_match {
                    if hi == pm + 1 {
                        score += 16;
                    } else {
                        score -= ((hi - pm - 1) as i64).min(12);
                    }
                } else if hi == 0 {
                    score += 24;
                }
                prev_match = Some(hi);
                pi += 1;
                if pi == pat_chars.len() {
                    return Some(score);
                }
            }
        }
        None
    }
}

fn extract_keywords(text: &str) -> Vec<String> {
    const STOP_WORDS: &[&str] = &[
        "the", "and", "for", "with", "from", "that", "this", "your", "have", "about", "into",
        "home", "page", "search", "results", "www", "http", "https", "com", "org", "net",
        "les", "des", "une", "pour", "dans", "avec", "sur", "par", "plus", "vous", "nous",
        "qui", "que", "est", "sont", "aux", "accueil", "recherche",
    ];
    let mut out = Vec::new();
    for word in text.split(|c: char| !c.is_alphanumeric()) {
        if word.len() < 3 {
            continue;
        }
        if word.is_ascii() {
            if !STOP_WORDS.iter().any(|&sw| word.eq_ignore_ascii_case(sw)) {
                out.push(word.to_ascii_lowercase());
            }
        } else {
            let lower = word.to_lowercase();
            if lower.chars().count() >= 3 && !STOP_WORDS.contains(&lower.as_str()) {
                out.push(lower);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn capitalize_words(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (idx, w) in s.split_whitespace().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let mut chars = w.chars();
        if let Some(first) = chars.next() {
            for uc in first.to_uppercase() {
                out.push(uc);
            }
            out.push_str(chars.as_str());
        }
    }
    out
}

fn csv_escape_into(out: &mut String, field: &str) {
    if field.contains([',', '"', '\n', '\r']) {
        out.push('"');
        for ch in field.chars() {
            if ch == '"' {
                out.push_str("\"\"");
            } else {
                out.push(ch);
            }
        }
        out.push('"');
    } else {
        out.push_str(field);
    }
}

fn atomic_write_with_backup<T: Serialize>(
    path: &Path,
    value: &T,
) -> Result<(), HistoryStoreError> {
    common_atomic_write_with_backup(path, value, false).map_err(|e| match e {
        AtomicJsonWriteError::Io(err) => HistoryStoreError::Io(err),
        AtomicJsonWriteError::Json(err) => HistoryStoreError::Json(err),
    })
}

fn atomic_write_json_purge_backup<T: Serialize>(
    path: &Path,
    value: &T,
) -> Result<(), HistoryStoreError> {
    common_atomic_write_json_purge_backup(path, value, false).map_err(|e| match e {
        AtomicJsonWriteError::Io(err) => HistoryStoreError::Io(err),
        AtomicJsonWriteError::Json(err) => HistoryStoreError::Json(err),
    })
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "singularity_hist_test_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_high_capacity_storage_and_atomic_bak_recovery() {
        let mut store = HistoryStore::new(50_000);
        // Verify well beyond the old 400 cap
        for i in 0..1_200u64 {
            let ts = 1_700_000_000 + i * 10;
            store.record_visit(
                &format!("https://example.org/article/{}", i),
                &format!("Article {}", i),
                VisitTransitionType::Link,
                None,
                None,
                None,
                ts,
            );
        }
        assert_eq!(store.visit_count(), 1_200);
        assert_eq!(store.url_count(), 1_200);

        let dir = temp_test_dir("atomic");
        let path = store.save_to_dir(&dir).expect("first save");
        // Second save creates .bak
        store.save_to_dir(&dir).expect("second save");
        assert!(backup_path_for(&path).exists());

        // Corrupt primary file and ensure automatic fallback to .bak
        std::fs::write(&path, b"{corrupt json!!!").unwrap();
        let recovered = HistoryStore::load_from_dir(&dir).expect("recover from .bak");
        assert_eq!(recovered.visit_count(), 1_200);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_query_operators_and_virtualized_pagination() {
        let mut store = HistoryStore::default();
        // 2026-01-10T12:00:00Z = 1768046400
        let day1 = parse_date_or_unix("2026-01-10", false).unwrap() + 3600;
        let day2 = parse_date_or_unix("2026-01-20", false).unwrap() + 3600;

        store.record_visit(
            "https://docs.rust-lang.org/book/ch04.html",
            "Understanding Ownership - Rust Book",
            VisitTransitionType::Typed,
            None,
            None,
            None,
            day1,
        );
        store.record_visit(
            "https://crates.io/crates/serde",
            "serde - crates.io",
            VisitTransitionType::Link,
            None,
            None,
            None,
            day2,
        );
        store.record_visit(
            "https://doc.rust-lang.org/std/vec/struct.Vec.html",
            "Vec in std::vec - Rust",
            VisitTransitionType::Typed,
            None,
            None,
            None,
            day2 + 120,
        );

        let page = store.query(&HistoryQueryParams {
            query: "site:rust-lang.org type:typed after:2026-01-15".into(),
            offset: 0,
            limit: 10,
            ..Default::default()
        });
        assert_eq!(page.total_matches, 1);
        assert!(page.items[0].title.contains("Vec"));

        // Pagination check
        let p1 = store.query(&HistoryQueryParams {
            offset: 0,
            limit: 2,
            ..Default::default()
        });
        assert_eq!(p1.items.len(), 2);
        assert!(p1.has_more);
        let p2 = store.query(&HistoryQueryParams {
            offset: 2,
            limit: 2,
            ..Default::default()
        });
        assert_eq!(p2.items.len(), 1);
        assert!(!p2.has_more);
    }

    #[test]
    fn test_chrome_journeys_clustering() {
        let mut store = HistoryStore::default();
        let t0 = 1_750_000_000u64;

        // Cluster 1: Rust async research linked via referrer & keywords within 45 min
        let v1 = store
            .record_visit(
                "https://duckduckgo.com/?q=rust+tokio+runtime",
                "rust tokio runtime at DuckDuckGo",
                VisitTransitionType::Generated,
                None,
                None,
                None,
                t0,
            )
            .unwrap();
        let v2 = store
            .record_visit(
                "https://tokio.rs/tokio/tutorial",
                "Tokio Rust Async Runtime Tutorial",
                VisitTransitionType::Link,
                Some(v1),
                None,
                None,
                t0 + 60,
            )
            .unwrap();
        store.add_dwell_time(v2, 95_000);
        store.record_visit(
            "https://docs.rs/tokio/latest/tokio/",
            "tokio runtime docs",
            VisitTransitionType::Link,
            None,
            None,
            None,
            t0 + 600,
        );

        // Cluster 2: Unrelated cooking session 3 hours later
        let t1 = t0 + 3 * 3600;
        store.record_visit(
            "https://marmiton.org/recettes/tarte-pommes",
            "Recette Tarte aux Pommes Classique",
            VisitTransitionType::Link,
            None,
            None,
            None,
            t1,
        );

        let journeys = store.build_history_journeys(10);
        assert_eq!(journeys.len(), 2);
        // Most recent journey first
        assert_eq!(journeys[0].primary_domain, "marmiton.org");
        assert_eq!(journeys[1].visit_count, 3);
        assert_eq!(journeys[1].title, "rust tokio runtime");
        assert_eq!(journeys[1].total_dwell_ms, 95_000);
    }

    #[test]
    fn test_granular_deletion_retention_stats_and_exports() {
        let mut store = HistoryStore::default();
        store.retention.excluded_domains.push("bank.secret.test".into());
        store.retention.max_age_days = Some(30);

        let now = 1_760_000_000u64;
        // Excluded domain should be dropped on record
        assert!(store
            .record_visit(
                "https://login.bank.secret.test/account",
                "Bank",
                VisitTransitionType::Typed,
                None,
                None,
                None,
                now
            )
            .is_none());

        // Old visit (>30 days)
        store.record_visit(
            "https://old.example.com/page",
            "Old Page",
            VisitTransitionType::Link,
            None,
            None,
            None,
            now - 45 * 86_400,
        );
        // Recent visits
        let v_a = store
            .record_visit(
                "https://github.com/MyMasha/Singularity",
                "Singularity Repo",
                VisitTransitionType::Typed,
                None,
                None,
                None,
                now - 3600,
            )
            .unwrap();
        store.add_dwell_time(v_a, 120_000);
        let v_b = store
            .record_visit(
                "https://news.ycombinator.com/",
                "Hacker News",
                VisitTransitionType::Link,
                None,
                None,
                None,
                now - 1800,
            )
            .unwrap();

        let purged = store.enforce_retention(now);
        assert_eq!(purged, 1);
        assert_eq!(store.visit_count(), 2);

        let stats = store.compute_visit_stats_at(7, now);
        assert_eq!(stats.total_visits, 2);
        assert_eq!(stats.total_dwell_ms, 120_000);
        assert_eq!(stats.top_domains.len(), 2);
        assert_eq!(stats.hourly_distribution.iter().sum::<usize>(), 2);

        let json = store.export_json().expect("export json");
        assert!(json.contains("Singularity Repo"));
        let csv = store.export_csv();
        assert!(csv.starts_with("visit_id,url_id,"));
        assert!(csv.contains("github.com"));

        // Granular deletions
        assert_eq!(store.delete_visits(&[v_b]), 1);
        assert_eq!(store.delete_domain("github.com"), 1);
        assert_eq!(store.visit_count(), 0);
        assert_eq!(store.url_count(), 0);
    }

    #[test]
    fn test_delete_time_range_before_operator_and_clear_all() {
        let mut store = HistoryStore::default();
        let t1 = parse_date_or_unix("2026-02-01", false).unwrap() + 100;
        let t2 = parse_date_or_unix("2026-02-10", false).unwrap() + 100;
        let t3 = parse_date_or_unix("2026-02-20", false).unwrap() + 100;

        store.record_visit("https://a.test/1", "One", VisitTransitionType::Link, None, None, None, t1);
        store.record_visit("https://a.test/1", "One", VisitTransitionType::Reload, None, None, None, t2);
        store.record_visit("https://b.test/2", "Two", VisitTransitionType::Typed, None, None, None, t3);

        let before_page = store.query(&HistoryQueryParams {
            query: "before:2026-02-12".into(),
            deduplicate_urls: true,
            ..Default::default()
        });
        assert_eq!(before_page.total_matches, 1);

        assert_eq!(store.delete_time_range(t1, t2), 2);
        assert_eq!(store.visit_count(), 1);
        assert_eq!(store.url_count(), 1);

        store.clear_all();
        assert_eq!(store.visit_count(), 0);
        assert_eq!(store.url_count(), 0);
    }

    #[test]
    fn test_is_tracking_bounce_url_and_record_visit_filter() {
        let bounce_urls = [
            "https://search.brave.com/gen/1234567890abcdef",
            "https://search.brave.com/gen/",
            "https://www.google.com/url?sa=t&rct=j&q=&url=https%3A%2F%2Frust-lang.org",
            "https://google.fr/url?q=https://example.com",
            "https://www.google.co.uk/url?sa=t&url=https://example.org",
            "https://www.bing.com/ck/a?!&&p=abc&u=a1aHR0cHM6",
            "https://bing.com/ck/a?u=123",
            "https://duckduckgo.com/l/?uddg=https%3A%2F%2Frust-lang.org",
            "https://www.youtube.com/redirect?event=video_description&q=https%3A%2F%2Fexample.com",
            "https://m.youtube.com/redirect?q=https://example.com",
            "https://out.reddit.com/t3_xyz?url=https%3A%2F%2Fexample.com",
            "https://out.reddit.com/",
            "https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.com",
            "https://lm.facebook.com/l.php?u=https%3A%2F%2Fexample.com",
            "https://l.instagram.com/?u=https%3A%2F%2Fexample.com",
            "https://l.instagram.com/",
            "HTTP://WWW.GOOGLE.COM/URL?q=https://example.com",
        ];
        for u in bounce_urls {
            assert!(
                is_tracking_bounce_url(u),
                "Expected bounce URL to be detected: {}",
                u
            );
        }

        let normal_urls = [
            "https://search.brave.com/search?q=singularity+browser",
            "https://www.google.com/search?q=rust+lang",
            "https://www.bing.com/search?q=rust+lang",
            "https://duckduckgo.com/?q=rust+tokio+runtime",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            "https://www.reddit.com/r/rust/",
            "https://www.facebook.com/groups/rust",
            "https://www.instagram.com/explore/",
            "https://github.com/MyMasha/Singularity",
            "browser://history",
            "",
        ];
        for u in normal_urls {
            assert!(
                !is_tracking_bounce_url(u),
                "Expected normal URL not to be flagged as bounce: {}",
                u
            );
        }

        let mut store = HistoryStore::default();
        let ts = 1_764_438_000u64;
        for u in bounce_urls {
            assert!(
                store
                    .record_visit(u, "Redirecting...", VisitTransitionType::Redirect, None, None, None, ts)
                    .is_none(),
                "record_visit must not store bounce URL: {}",
                u
            );
        }
        assert_eq!(store.visit_count(), 0);
        assert_eq!(store.url_count(), 0);

        // Normal URL is still recorded cleanly
        assert!(store
            .record_visit(
                "https://www.rust-lang.org/",
                "Rust Programming Language",
                VisitTransitionType::Link,
                None,
                None,
                None,
                ts,
            )
            .is_some());
        assert_eq!(store.visit_count(), 1);
        assert_eq!(store.url_count(), 1);
    }

    #[test]
    fn test_delete_since_last_5_and_15_minutes() {
        let mut store = HistoryStore::default();
        let now = 1_764_438_000u64;

        // 20 min ago (preserved)
        store.record_visit(
            "https://docs.rs/serde",
            "serde - Docs.rs",
            VisitTransitionType::Typed,
            None,
            None,
            None,
            now - 20 * 60,
        );
        // 10 min ago (deleted by 15m purge, preserved by 5m purge)
        store.record_visit(
            "https://crates.io/crates/tokio",
            "tokio - crates.io",
            VisitTransitionType::Link,
            None,
            None,
            None,
            now - 10 * 60,
        );
        // Same URL as 20 min ago, revisited exactly 5 min ago (boundary >= cutoff_unix)
        store.record_visit(
            "https://docs.rs/serde",
            "serde - Docs.rs",
            VisitTransitionType::Reload,
            None,
            None,
            None,
            now - 5 * 60,
        );
        // 1 min ago (deleted by 5m purge)
        store.record_visit(
            "https://news.ycombinator.com/",
            "Hacker News",
            VisitTransitionType::Link,
            None,
            None,
            None,
            now - 60,
        );

        assert_eq!(store.visit_count(), 4);
        assert_eq!(store.url_count(), 3);

        // Delete last 5 minutes (inclusive boundary at now - 300)
        let removed_5m = store.delete_since(now - 5 * 60);
        assert_eq!(removed_5m, 2);
        assert_eq!(store.visit_count(), 2);
        assert_eq!(store.url_count(), 2); // news.ycombinator.com orphaned & removed; docs.rs/serde kept with visit_count=1

        let serde_page = store.query(&HistoryQueryParams {
            query: "docs.rs".into(),
            ..Default::default()
        });
        assert_eq!(serde_page.total_matches, 1);
        assert_eq!(serde_page.items[0].visit_count, 1);
        assert_eq!(serde_page.items[0].visit_time_unix, now - 20 * 60);

        // Delete last 15 minutes
        let removed_15m = store.delete_since(now - 15 * 60);
        assert_eq!(removed_15m, 1);
        assert_eq!(store.visit_count(), 1);
        assert_eq!(store.url_count(), 1);
    }

    #[test]
    fn test_delete_by_urls_batch() {
        let mut store = HistoryStore::default();
        let t = 1_764_438_000u64;

        store.record_visit("https://alpha.example/one", "Alpha", VisitTransitionType::Typed, None, None, None, t);
        store.record_visit("https://alpha.example/one", "Alpha", VisitTransitionType::Reload, None, None, None, t + 30);
        store.record_visit("https://beta.example/two", "Beta", VisitTransitionType::Link, None, None, None, t + 60);
        store.record_visit("https://gamma.example/three", "Gamma", VisitTransitionType::Link, None, None, None, t + 90);

        assert_eq!(store.visit_count(), 4);
        assert_eq!(store.url_count(), 3);

        // Empty slice is a no-op
        assert_eq!(store.delete_by_urls(&[]), 0);

        // Batch delete alpha (2 visits) + beta (1 visit) + unknown URL
        let removed = store.delete_by_urls(&[
            "  https://alpha.example/one  ".to_string(),
            "https://beta.example/two".to_string(),
            "https://does-not-exist.example/".to_string(),
        ]);
        assert_eq!(removed, 3);
        assert_eq!(store.visit_count(), 1);
        assert_eq!(store.url_count(), 1);

        let remaining = store.query(&HistoryQueryParams::default());
        assert_eq!(remaining.total_matches, 1);
        assert_eq!(remaining.items[0].url, "https://gamma.example/three");
    }

    #[test]
    fn test_percent_decode_plus_multibyte_utf8_no_panic() {
        let mut store = HistoryStore::default();
        let ts = 1_764_438_000u64;

        // Multi-byte UTF-8 right after '%' previously panicked with "byte index is not a char boundary"
        assert!(store
            .record_visit(
                "https://example.com/?q=50%€",
                "Euro Discount",
                VisitTransitionType::Link,
                None,
                None,
                None,
                ts,
            )
            .is_some());
        assert!(store
            .record_visit(
                "https://example.com/?q=%aé",
                "Accent Query",
                VisitTransitionType::Link,
                None,
                None,
                None,
                ts + 1,
            )
            .is_some());
        assert!(store
            .record_visit(
                "https://example.com/?q=caf%C3%A9+cr%c3%a8me%20100%25",
                "Cafe Query",
                VisitTransitionType::Generated,
                None,
                None,
                None,
                ts + 2,
            )
            .is_some());

        assert_eq!(percent_decode_plus("50%€"), "50%€");
        assert_eq!(percent_decode_plus("%aé"), "%aé");
        assert_eq!(percent_decode_plus("hello+world%20%C3%A9"), "hello world é");
        assert_eq!(percent_decode_plus("%+a"), "% a");
        assert_eq!(
            infer_search_query_from_url("https://example.com/?q=caf%C3%A9+cr%c3%a8me%20100%25")
                .as_deref(),
            Some("café crème 100%")
        );
    }

    #[test]
    fn test_parse_date_and_query_extreme_years_no_overflow_panic() {
        assert_eq!(parse_date_or_unix("999999999999999999-01-01", true), None);
        assert_eq!(parse_date_or_unix("100000000000000-01-01", false), None);
        assert_eq!(parse_date_or_unix("-999999999999999-01-01", true), None);
        assert_eq!(parse_date_or_unix("1969-12-31", false), None);
        assert_eq!(parse_date_or_unix("10000-01-01", false), None);
        assert_eq!(parse_date_or_unix("1970-01-01", false), Some(0));
        assert!(parse_date_or_unix("9999-12-31", true).is_some());

        let mut store = HistoryStore::default();
        let ts_2023 = parse_date_or_unix("2023-06-15", false).unwrap() + 3600;
        let ts_2024 = parse_date_or_unix("2024-06-15", false).unwrap() + 3600;

        store.record_visit(
            "https://old.example/2023",
            "Old 2023",
            VisitTransitionType::Link,
            None,
            None,
            None,
            ts_2023,
        );
        store.record_visit(
            "https://new.example/2024",
            "New 2024",
            VisitTransitionType::Link,
            None,
            None,
            None,
            ts_2024,
        );

        let extreme_queries = [
            "before:999999999999999999-01-01",
            "after:100000000000000-01-01",
            "before:-999999999999999-01-01",
        ];
        for q in extreme_queries {
            let res = store.query(&HistoryQueryParams {
                query: q.into(),
                ..Default::default()
            });
            assert_eq!(res.total_matches, 2, "invalid extreme date must be ignored: {}", q);
        }

        let normal = store.query(&HistoryQueryParams {
            query: "after:2024-01-01".into(),
            ..Default::default()
        });
        assert_eq!(normal.total_matches, 1);
        assert_eq!(normal.items[0].url, "https://new.example/2024");
    }

    #[test]
    fn test_opt05_amortized_eviction_aggregates_and_lazy_compaction() {
        let mut store = HistoryStore::new(500);
        let base_ts = 1_765_000_000u64;
        let mut recorded_ids = Vec::with_capacity(1_500);

        for i in 0..1_500usize {
            let (url, title) = if i < 200 {
                // Early-only URLs that must be completely evicted & removed from urls/url_to_id
                (
                    format!("https://early.example.org/p/{}", i % 40),
                    format!("Early Page {}", i % 40),
                )
            } else if i % 5 == 0 {
                // Recurring URLs across the eviction boundary
                (
                    format!("https://shared.example.org/doc/{}", i % 30),
                    format!("Shared Doc {}", i % 30),
                )
            } else {
                // Mix of unique and repeated URLs
                (
                    format!("https://pool.example.net/item/{}", i % 180),
                    format!("Pool Item {}", i % 180),
                )
            };

            let tt = match i % 4 {
                0 => VisitTransitionType::Typed,
                1 => VisitTransitionType::Link,
                2 => VisitTransitionType::Keyword,
                _ => VisitTransitionType::Reload,
            };

            // Intentionally inject out-of-order timestamps so some evicted visits had the max
            // `last_visit_unix` for their URL (exercising the rare recompute branch).
            let ts = if i % 17 == 0 {
                base_ts + 50_000 + (i as u64)
            } else {
                base_ts + (i as u64) * 10
            };

            let sq = if i % 9 == 0 {
                Some(format!("query term {}", i % 11))
            } else {
                None
            };

            let vid = store
                .record_visit(&url, &title, tt, None, None, sq, ts)
                .expect("visit recorded");
            recorded_ids.push(vid);

            if i % 3 == 0 {
                assert!(store.add_dwell_time(vid, ((i % 7) as u64 + 1) * 1_500));
            }
        }

        assert_eq!(store.visit_count(), 500);
        assert_eq!(store.all_visits().len(), 500);
        // 1,000 evictions < compact_threshold (1024), so lazy head offset is active
        assert_eq!(store.visits_head, 1_000);
        assert_eq!(store.url_count(), store.url_to_id.len());

        // Compare bit-for-bit against a full reconcile_url_aggregates() recomputation
        let mut expected = store.clone();
        expected.reconcile_url_aggregates();
        assert_eq!(store.url_count(), expected.url_count());
        assert_eq!(store.url_to_id, expected.url_to_id);
        for (uid, exp_rec) in &expected.urls {
            let got = store.get_url_record(*uid).expect("url present");
            assert_eq!(got.visit_count, exp_rec.visit_count, "visit_count mismatch for url {}", uid);
            assert_eq!(got.typed_count, exp_rec.typed_count, "typed_count mismatch for url {}", uid);
            assert_eq!(got.last_visit_unix, exp_rec.last_visit_unix, "last_visit_unix mismatch for url {}", uid);
            assert_eq!(got.total_dwell_ms, exp_rec.total_dwell_ms, "total_dwell_ms mismatch for url {}", uid);
        }

        // Evicted visits must not be found by add_dwell_time; surviving first/last must succeed
        assert!(!store.add_dwell_time(recorded_ids[0], 500));
        assert!(!store.add_dwell_time(recorded_ids[999], 500));
        assert!(store.add_dwell_time(recorded_ids[1_000], 2_500));
        assert!(store.add_dwell_time(recorded_ids[1_499], 3_500));

        // Verify persistence while visits_head > 0 writes only active visits and rotates .bak
        let dir = temp_test_dir("opt05_evict_persist");
        let path = store.save_to_dir(&dir).expect("save 1");
        store.save_to_dir(&dir).expect("save 2");
        assert!(backup_path_for(&path).exists());
        let reloaded = HistoryStore::load_from_dir(&dir).expect("reload");
        assert_eq!(reloaded.visit_count(), 500);
        assert_eq!(reloaded.url_count(), store.url_count());
        assert_eq!(reloaded.all_visits(), store.all_visits());
        let _ = std::fs::remove_dir_all(&dir);

        // Push past the 1024 lazy compaction threshold and re-verify exact aggregate parity
        for j in 0..50usize {
            store.record_visit(
                &format!("https://shared.example.org/doc/{}", j % 30),
                &format!("Shared Doc {}", j % 30),
                VisitTransitionType::Typed,
                None,
                None,
                None,
                base_ts + 100_000 + (j as u64) * 5,
            );
        }
        assert_eq!(store.visit_count(), 500);
        assert!(store.visits_head < 1_024, "lazy compaction should have run");
        let mut expected2 = store.clone();
        expected2.reconcile_url_aggregates();
        assert_eq!(store.url_count(), expected2.url_count());
        assert_eq!(store.url_to_id, expected2.url_to_id);
        for (uid, exp_rec) in &expected2.urls {
            let got = store.get_url_record(*uid).expect("url present after compact");
            assert_eq!(got.visit_count, exp_rec.visit_count);
            assert_eq!(got.typed_count, exp_rec.typed_count);
            assert_eq!(got.last_visit_unix, exp_rec.last_visit_unix);
            assert_eq!(got.total_dwell_ms, exp_rec.total_dwell_ms);
        }
    }

    #[test]
    fn test_opt05_journeys_dense_window_equivalence_and_top_k() {
        let mut store = HistoryStore::default();
        let t0 = 1_766_000_000u64;

        // Dense session A: 180 visits within 45 minutes sharing keywords, repeated URLs,
        // search queries (including overlap with title keywords), and explicit referrer links.
        let mut prev_vid: Option<u64> = None;
        for i in 0..180u64 {
            let (url, title, sq, ref_id) = if i % 15 == 0 {
                // Unrelated domain/title pulled into session A via referrer chain
                (
                    format!("https://bridge{}.example/page", i),
                    format!("Miscellaneous Entry {}", i),
                    None,
                    prev_vid,
                )
            } else if i % 3 == 0 {
                (
                    format!("https://rustdocs.example/chapter/{}", i % 12),
                    "Rust Async Tokio Runtime Guide".to_string(),
                    Some("rust tokio guide".to_string()),
                    None,
                )
            } else {
                (
                    format!("https://blog{}.example/post/{}", i % 5, i % 20),
                    format!("Deep Dive Tokio Futures Part {}", i % 20),
                    None,
                    None,
                )
            };
            let vid = store
                .record_visit(&url, &title, VisitTransitionType::Link, ref_id, None, sq, t0 + i * 10)
                .unwrap();
            store.add_dwell_time(vid, 1_000 + (i % 5) * 500);
            prev_vid = Some(vid);
        }

        // Dense session B: 140 visits 3 hours later within 45 minutes linked by shared domain
        let t1 = t0 + 3 * 3600;
        for i in 0..140u64 {
            let vid = store
                .record_visit(
                    &format!("https://kitchen.example/recipe/{}", i % 25),
                    &format!("Unique Dish Number {}", i),
                    VisitTransitionType::Link,
                    None,
                    None,
                    None,
                    t1 + i * 12,
                )
                .unwrap();
            store.add_dwell_time(vid, 2_000);
        }

        // 14 additional distinct journeys spaced > 2 hours apart so total clusters > max_journeys (10)
        for c in 0..14u64 {
            let tc = t1 + (c + 2) * 2 * 3600;
            for k in 0..3u64 {
                store.record_visit(
                    &format!("https://topic{}.example/item/{}", c, k),
                    &format!("Topic{} Article Alpha{}", c, k),
                    VisitTransitionType::Typed,
                    None,
                    None,
                    None,
                    tc + k * 60,
                );
            }
        }

        assert!(store.visit_count() >= 360);

        let all_journeys = store.build_history_journeys(0);
        let top10 = store.build_history_journeys(10);

        // Expect 16 clusters: Session A + Session B + 14 distinct topic sessions
        assert_eq!(all_journeys.len(), 16);
        assert_eq!(top10.len(), 10);
        assert_eq!(top10, all_journeys[..10]);

        // Verify Session A and Session B merged cleanly into single clusters of 180 and 140 visits
        let session_a = all_journeys
            .iter()
            .find(|j| j.visit_count == 180)
            .expect("dense session A must cluster all 180 visits");
        assert_eq!(session_a.start_unix, t0);
        assert_eq!(session_a.end_unix, t0 + 179 * 10);
        assert_eq!(session_a.title, "rust tokio guide");
        // Verify newest-first ordering inside journey items
        for w in session_a.items.windows(2) {
            assert!(
                (w[0].visit_time_unix, w[0].visit_id) >= (w[1].visit_time_unix, w[1].visit_id)
            );
        }

        let session_b = all_journeys
            .iter()
            .find(|j| j.visit_count == 140)
            .expect("dense session B must cluster all 140 visits");
        assert_eq!(session_b.primary_domain, "kitchen.example");
        assert_eq!(session_b.total_dwell_ms, 140 * 2_000);

        // Verify journeys are strictly ordered by (end_unix DESC, visit_count DESC)
        for w in top10.windows(2) {
            assert!((w[0].end_unix, w[0].visit_count) >= (w[1].end_unix, w[1].visit_count));
        }
    }

    #[test]
    fn test_opt05_query_pagination_dedup_dwell_and_export_json_parity() {
        let mut store = HistoryStore::default();
        let base = 1_767_000_000u64;
        let mut visit_ids = Vec::new();

        // Insert 130 visits with out-of-order timestamps, timestamp ties, and repeated URLs
        for i in 0..130u64 {
            let url = format!("https://docs.example/section/{}", i % 25);
            let title = if i % 2 == 0 {
                format!("Rust Compiler Guide {}", i % 25)
            } else {
                format!("WebAssembly Runtime Notes {}", i % 25)
            };
            // Scrambled timestamps with intentional duplicates (every 5th shares a bucket)
            let scrambled_ts = base + ((i * 37) % 43) * 60;
            let vid = store
                .record_visit(
                    &url,
                    &title,
                    if i % 3 == 0 {
                        VisitTransitionType::Typed
                    } else {
                        VisitTransitionType::Link
                    },
                    None,
                    Some("https://docs.example/favicon.ico".into()),
                    None,
                    scrambled_ts,
                )
                .unwrap();
            visit_ids.push(vid);
        }

        // Special dedup + search_query case: older visit matches via search_query, newer visit
        // to the same URL has no search_query and does NOT match "needleunique".
        let older_sq_vid = store
            .record_visit(
                "https://special.example/page",
                "Generic Portal",
                VisitTransitionType::Generated,
                None,
                None,
                Some("needleunique query".into()),
                base + 500,
            )
            .unwrap();
        let newer_no_sq_vid = store
            .record_visit(
                "https://special.example/page",
                "Generic Portal",
                VisitTransitionType::Link,
                None,
                None,
                None,
                base + 600,
            )
            .unwrap();

        // Test add_dwell_time at beginning, middle, end, and missing ID (binary search path)
        assert!(store.visits_sorted_by_id);
        assert!(store.add_dwell_time(visit_ids[0], 1_111));
        assert!(store.add_dwell_time(visit_ids[65], 2_222));
        assert!(store.add_dwell_time(newer_no_sq_vid, 3_333));
        assert!(!store.add_dwell_time(999_999, 1_000));
        assert!(!store.add_dwell_time(visit_ids[0], 0));

        // Verify fallback path when visits_sorted_by_id is false
        let mut unsorted_clone = store.clone();
        unsorted_clone.visits_sorted_by_id = false;
        assert!(unsorted_clone.add_dwell_time(visit_ids[0], 4_444));
        assert!(unsorted_clone.add_dwell_time(newer_no_sq_vid, 5_555));
        assert!(!unsorted_clone.add_dwell_time(999_999, 100));

        // Pagination parity without query terms (offset 0..50, 50..100, 100..150 vs full)
        let full = store.query(&HistoryQueryParams {
            offset: 0,
            limit: 500,
            ..Default::default()
        });
        assert_eq!(full.total_matches, 132);
        let p0 = store.query(&HistoryQueryParams {
            offset: 0,
            limit: 50,
            ..Default::default()
        });
        let p1 = store.query(&HistoryQueryParams {
            offset: 50,
            limit: 50,
            ..Default::default()
        });
        let p2 = store.query(&HistoryQueryParams {
            offset: 100,
            limit: 50,
            ..Default::default()
        });
        assert_eq!(p0.items.len(), 50);
        assert!(p0.has_more);
        assert_eq!(p1.items.len(), 50);
        assert!(p1.has_more);
        assert_eq!(p2.items.len(), 32);
        assert!(!p2.has_more);

        let mut stitched = Vec::new();
        stitched.extend(p0.items);
        stitched.extend(p1.items);
        stitched.extend(p2.items);
        assert_eq!(stitched, full.items);
        for w in full.items.windows(2) {
            assert!(
                (w[0].visit_time_unix, w[0].visit_id) >= (w[1].visit_time_unix, w[1].visit_id)
            );
        }

        // Pagination parity WITH fuzzy query terms (exercises url_score_cache + top-K sort)
        let q_full = store.query(&HistoryQueryParams {
            query: "docs.example".into(),
            offset: 0,
            limit: 500,
            ..Default::default()
        });
        let q_p0 = store.query(&HistoryQueryParams {
            query: "docs.example".into(),
            offset: 0,
            limit: 50,
            ..Default::default()
        });
        let q_p1 = store.query(&HistoryQueryParams {
            query: "docs.example".into(),
            offset: 50,
            limit: 50,
            ..Default::default()
        });
        let q_p2 = store.query(&HistoryQueryParams {
            query: "docs.example".into(),
            offset: 100,
            limit: 50,
            ..Default::default()
        });
        let mut q_stitched = Vec::new();
        q_stitched.extend(q_p0.items);
        q_stitched.extend(q_p1.items);
        q_stitched.extend(q_p2.items);
        assert_eq!(q_stitched, q_full.items);

        // Deduplication with fuzzy search_query edge case
        let dedup_special = store.query(&HistoryQueryParams {
            query: "needleunique".into(),
            deduplicate_urls: true,
            ..Default::default()
        });
        assert_eq!(dedup_special.total_matches, 1);
        assert_eq!(dedup_special.items[0].visit_id, older_sq_vid);

        // Deduplication on repeated URLs returns unique url_ids only
        let dedup_all = store.query(&HistoryQueryParams {
            query: "docs.example".into(),
            deduplicate_urls: true,
            limit: 500,
            ..Default::default()
        });
        assert_eq!(dedup_all.total_matches, 25);
        let unique_ids: HashSet<u64> = dedup_all.items.iter().map(|it| it.url_id).collect();
        assert_eq!(unique_ids.len(), 25);

        // export_json() exact byte-for-byte parity with owned Vec<HistoryQueryItem>
        let exported_json = store.export_json().expect("export_json");
        let parsed_items: Vec<HistoryQueryItem> =
            serde_json::from_str(&exported_json).expect("valid HistoryQueryItem JSON");
        assert_eq!(parsed_items.len(), store.visit_count());

        let mut reference_items: Vec<HistoryQueryItem> = store
            .all_visits()
            .iter()
            .filter_map(|v| {
                let u = store.get_url_record(v.url_id)?;
                Some(HistoryQueryItem {
                    visit_id: v.id,
                    url_id: u.id,
                    url: u.url.clone(),
                    title: u.title.clone(),
                    domain: u.domain.clone(),
                    visit_time_unix: v.visit_time_unix,
                    transition_type: v.transition_type,
                    referrer_visit_id: v.referrer_visit_id,
                    dwell_time_ms: v.dwell_time_ms,
                    search_query: v.search_query.clone(),
                    visit_count: u.visit_count,
                    typed_count: u.typed_count,
                    favicon_url: u.favicon_url.clone(),
                    match_score: 0,
                })
            })
            .collect();
        reference_items.sort_by_key(|a| std::cmp::Reverse(a.visit_time_unix));
        let expected_json = serde_json::to_string_pretty(&reference_items).unwrap();
        assert_eq!(exported_json, expected_json);
    }

    #[test]
    fn test_trailing_dot_fqdn_and_uppercase_www_respect_exclusion_and_delete_domain() {
        let mut store = HistoryStore::new(1_000);
        store.retention = HistoryRetentionPolicy {
            max_age_days: None,
            clear_on_exit: false,
            excluded_domains: vec!["bank.secret.test".to_string()],
        };

        // Trailing DNS root dot must not bypass domain exclusion
        assert_eq!(
            store.record_visit(
                "https://bank.secret.test./login",
                "Bank Login",
                VisitTransitionType::Typed,
                None,
                None,
                None,
                1_750_000_000,
            ),
            None
        );
        assert_eq!(
            store.record_visit(
                "https://sub.BANK.SECRET.TEST./account",
                "Sub Bank",
                VisitTransitionType::Link,
                None,
                None,
                None,
                1_750_000_005,
            ),
            None
        );
        assert!(store.retention.is_domain_excluded("bank.secret.test."));
        assert!(store.retention.is_domain_excluded(".sub.bank.secret.test."));

        // Uppercase WWW. and trailing dot normalize to canonical "example.com"
        let vid = store
            .record_visit(
                "https://WWW.Example.com./",
                "Example Home",
                VisitTransitionType::Typed,
                None,
                None,
                None,
                1_750_000_010,
            )
            .expect("non-excluded domain must be recorded");
        assert_eq!(store.visit_count(), 1);
        let url_rec = store
            .all_url_records()
            .into_iter()
            .next()
            .expect("url record");
        assert_eq!(url_rec.domain, "example.com");
        assert!(store.all_visits().iter().any(|v| v.id == vid));

        // delete_domain with trailing dot removes it cleanly
        let deleted = store.delete_domain("example.com.");
        assert_eq!(deleted, 1);
        assert_eq!(store.visit_count(), 0);
        assert_eq!(store.url_count(), 0);

        // Legacy persisted trailing-dot domain records on disk are still caught by enforce_retention & delete_domain
        store.record_visit(
            "https://legacy.test/page",
            "Legacy",
            VisitTransitionType::Link,
            None,
            None,
            None,
            1_750_000_020,
        );
        for rec in store.urls.values_mut() {
            rec.domain = "legacy.test.".to_string();
        }
        assert_eq!(store.delete_domain("legacy.test"), 1);
        assert_eq!(store.visit_count(), 0);

        // enforce_retention also strips legacy persisted trailing-dot excluded domains
        store.record_visit(
            "https://legacy-secret.test/page",
            "Legacy Secret",
            VisitTransitionType::Link,
            None,
            None,
            None,
            1_750_000_030,
        );
        for rec in store.urls.values_mut() {
            rec.domain = "bank.secret.test.".to_string();
        }
        assert_eq!(store.enforce_retention(1_750_000_100), 1);
        assert_eq!(store.visit_count(), 0);
    }

    #[test]
    fn test_u64_max_record_id_does_not_panic_and_falls_back_to_bak() {
        let dir = temp_test_dir("u64_max_bak_recovery");
        let path = dir.join(HISTORY_STORE_FILENAME);
        let bak_path = backup_path_for(&path);

        // Save a valid store twice so both primary and .bak exist with valid content
        let mut valid = HistoryStore::new(1_000);
        valid.record_visit(
            "https://safe.example.org/docs",
            "Safe Docs",
            VisitTransitionType::Typed,
            None,
            None,
            None,
            1_750_000_100,
        );
        valid.save_to_path(&path).unwrap();
        valid.save_to_path(&path).unwrap();
        assert!(bak_path.exists());

        // Overwrite primary with forged u64::MAX URL record ID
        let forged_url_json = r#"{
            "schema_version": 1,
            "max_visits": 1000,
            "next_url_id": 1,
            "next_visit_id": 1,
            "retention": { "max_age_days": null, "excluded_domains": [] },
            "urls": [{
                "id": 18446744073709551615,
                "url": "https://evil.test/",
                "title": "Evil",
                "domain": "evil.test",
                "visit_count": 1,
                "typed_count": 0,
                "last_visit_unix": 1750000100,
                "favicon_url": null,
                "total_dwell_ms": 0
            }],
            "visits": []
        }"#;
        std::fs::write(&path, forged_url_json).unwrap();

        // Must NOT panic; must fall back cleanly to .bak
        let recovered = HistoryStore::load_from_path(&path).expect("recover from .bak");
        assert_eq!(recovered.visit_count(), 1);
        assert_eq!(recovered.url_count(), 1);
        assert_eq!(
            recovered.all_url_records()[0].url,
            "https://safe.example.org/docs"
        );

        // Also verify forged u64::MAX visit ID falls back cleanly to .bak
        let forged_visit_json = r#"{
            "schema_version": 1,
            "max_visits": 1000,
            "next_url_id": 2,
            "next_visit_id": 1,
            "retention": { "max_age_days": null, "excluded_domains": [] },
            "urls": [{
                "id": 1,
                "url": "https://evil.test/",
                "title": "Evil",
                "domain": "evil.test",
                "visit_count": 1,
                "typed_count": 0,
                "last_visit_unix": 1750000100,
                "favicon_url": null,
                "total_dwell_ms": 0
            }],
            "visits": [{
                "id": 18446744073709551615,
                "url_id": 1,
                "visit_time_unix": 1750000100,
                "transition_type": "link",
                "referrer_visit_id": null,
                "dwell_time_ms": 0,
                "search_query": null
            }]
        }"#;
        std::fs::write(&path, forged_visit_json).unwrap();

        let recovered_visit =
            HistoryStore::load_from_path(&path).expect("recover from .bak on visit ID overflow");
        assert_eq!(recovered_visit.visit_count(), 1);
        assert_eq!(
            recovered_visit.all_url_records()[0].url,
            "https://safe.example.org/docs"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_concurrent_save_to_path_no_corruption_or_enoent() {
        let dir = temp_test_dir("concurrent_save");
        let path = dir.join(HISTORY_STORE_FILENAME);

        let mut handles = Vec::new();
        for t in 0..8usize {
            let p = path.clone();
            handles.push(std::thread::spawn(move || {
                let mut store = HistoryStore::new(1_000);
                for i in 0..30u64 {
                    store.record_visit(
                        &format!("https://thread-{}.example.test/page/{}", t, i),
                        &format!("Thread {} Page {}", t, i),
                        VisitTransitionType::Link,
                        None,
                        None,
                        None,
                        1_750_000_000 + (t as u64) * 100 + i,
                    );
                    store
                        .save_to_path(&p)
                        .expect("concurrent save_to_path must not fail");
                }
            }));
        }

        for h in handles {
            h.join().expect("worker thread must not panic");
        }

        let reloaded = HistoryStore::load_from_path(&path).expect("valid JSON reload");
        assert_eq!(reloaded.visit_count(), 30);

        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "expected zero leftover .tmp files, found: {:?}",
            leftovers
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_opt03_chronological_query_parity_sorted_vs_unsorted() {
        let mut sorted = HistoryStore::new(20_000);
        let base_ts = 1_760_000_000u64;
        let domains = [
            "docs.rust-lang.org",
            "crates.io",
            "github.com",
            "news.ycombinator.com",
            "singularity.browser.test",
            "blog.rust-lang.org",
            "wiki.archlinux.org",
            "developer.mozilla.org",
        ];
        let transitions = [
            VisitTransitionType::Link,
            VisitTransitionType::Typed,
            VisitTransitionType::Bookmark,
            VisitTransitionType::Reload,
            VisitTransitionType::Generated,
        ];

        // Record 10,000 monotonically non-decreasing visits including intentional timestamp ties
        // (multiple visits at the same second test strict `(visit_time_unix, id)` tie-breaking).
        for i in 0..10_000u64 {
            let dom = domains[(i as usize) % domains.len()];
            let url = format!("https://{}/item/{}", dom, i % 600);
            let title = format!("Page {} on {}", i % 600, dom);
            let tt = transitions[(i as usize) % transitions.len()];
            let ts = base_ts + (i / 3) * 15;
            let vid = sorted
                .record_visit(&url, &title, tt, None, None, None, ts)
                .expect("visit recorded");
            if i % 7 == 0 {
                sorted.add_dwell_time(vid, 2_500);
            }
        }

        assert!(sorted.visits_sorted_by_time);
        assert!(sorted.all_visits_have_urls);
        assert_eq!(sorted.visit_count(), 10_000);

        // Save & reload must preserve both invariants
        let dir = temp_test_dir("opt03_sorted_reload");
        let path = sorted.save_to_dir(&dir).expect("save sorted store");
        let reloaded = HistoryStore::load_from_path(&path).expect("reload sorted store");
        assert!(reloaded.visits_sorted_by_time);
        assert!(reloaded.all_visits_have_urls);
        let _ = std::fs::remove_dir_all(&dir);

        // Identical-content store forced onto the unsorted fallback path
        let mut unsorted = sorted.clone();
        unsorted.visits_sorted_by_time = false;

        // Also test sorted store with `all_visits_have_urls == false` (streaming filtered fast-path)
        let mut sorted_streaming = sorted.clone();
        sorted_streaming.all_visits_have_urls = false;

        let t_mid_lo = base_ts + (2_500 / 3) * 15;
        let t_mid_hi = base_ts + (7_500 / 3) * 15;

        let queries = vec![
            // Default pagination (O(log N + limit) direct slice fast-path)
            HistoryQueryParams {
                offset: 0,
                limit: 50,
                ..Default::default()
            },
            HistoryQueryParams {
                offset: 120,
                limit: 35,
                ..Default::default()
            },
            HistoryQueryParams {
                offset: 9_980,
                limit: 50,
                ..Default::default()
            },
            HistoryQueryParams {
                offset: 15_000,
                limit: 50,
                ..Default::default()
            },
            // Time-range queries (`after:` / `before:` + struct bounds)
            HistoryQueryParams {
                query: format!("after:{} before:{}", t_mid_lo, t_mid_hi),
                offset: 0,
                limit: 50,
                ..Default::default()
            },
            HistoryQueryParams {
                query: format!("after:{} before:{}", t_mid_lo, t_mid_hi),
                offset: 120,
                limit: 35,
                ..Default::default()
            },
            // Inverted empty time range
            HistoryQueryParams {
                since_unix: Some(t_mid_hi + 1),
                until_unix: Some(t_mid_lo),
                offset: 0,
                limit: 50,
                ..Default::default()
            },
            // `site:` filter (matches both docs.rust-lang.org & blog.rust-lang.org)
            HistoryQueryParams {
                query: "site:rust-lang.org".into(),
                offset: 0,
                limit: 50,
                ..Default::default()
            },
            HistoryQueryParams {
                query: "site:rust-lang.org".into(),
                offset: 120,
                limit: 35,
                ..Default::default()
            },
            // `type:` filter
            HistoryQueryParams {
                query: "type:typed".into(),
                offset: 0,
                limit: 50,
                ..Default::default()
            },
            HistoryQueryParams {
                query: "type:bookmark".into(),
                offset: 120,
                limit: 35,
                ..Default::default()
            },
            // `deduplicate_urls: true`
            HistoryQueryParams {
                offset: 0,
                limit: 50,
                deduplicate_urls: true,
                ..Default::default()
            },
            HistoryQueryParams {
                offset: 120,
                limit: 35,
                deduplicate_urls: true,
                ..Default::default()
            },
            // Combined `site:` + `type:` + `after:` + `before:` + `deduplicate_urls`
            HistoryQueryParams {
                query: format!(
                    "site:rust-lang.org type:typed after:{} before:{}",
                    t_mid_lo, t_mid_hi
                ),
                offset: 10,
                limit: 40,
                deduplicate_urls: true,
                ..Default::default()
            },
            HistoryQueryParams {
                query: format!(
                    "site:github.com type:link after:{} before:{}",
                    t_mid_lo, t_mid_hi
                ),
                offset: 25,
                limit: 30,
                deduplicate_urls: false,
                ..Default::default()
            },
        ];

        for (idx, q) in queries.iter().enumerate() {
            let expected = unsorted.query(q);
            let got_sorted = sorted.query(q);
            let got_streaming = sorted_streaming.query(q);
            assert_eq!(
                got_sorted, expected,
                "sorted fast-path mismatch on query #{}: {:?}",
                idx, q
            );
            assert_eq!(
                got_streaming, expected,
                "sorted streaming fast-path mismatch on query #{}: {:?}",
                idx, q
            );
        }

        // Verify appending an out-of-order timestamp flips `visits_sorted_by_time` to false
        sorted.record_visit(
            "https://github.com/out-of-order",
            "Out of order",
            VisitTransitionType::Typed,
            None,
            None,
            None,
            base_ts + 1,
        );
        assert!(!sorted.visits_sorted_by_time);
    }

    #[test]
    fn test_opt03_unicode_search_parity_and_reused_buffer() {
        // Reference scoring using the original `to_lowercase()` + `Vec<char>` algorithm
        fn reference_score(pattern: &str, text: &str) -> Option<i64> {
            let pat_lower = pattern.to_lowercase();
            if pat_lower.is_empty() {
                return Some(0);
            }
            let hay_str = text.to_lowercase();
            let pat_chars: Vec<char> = pat_lower.chars().collect();
            if let Some(pos) = hay_str.find(&pat_lower) {
                let bonus = if pos == 0 { 120 } else { 85 };
                return Some(bonus + (pat_chars.len() as i64) * 15);
            }
            let mut pi = 0usize;
            let mut score = 0i64;
            let mut prev_match: Option<usize> = None;
            for (hi, ch) in hay_str.chars().enumerate() {
                if ch == pat_chars[pi] {
                    score += 12;
                    if let Some(pm) = prev_match {
                        if hi == pm + 1 {
                            score += 16;
                        } else {
                            score -= ((hi - pm - 1) as i64).min(12);
                        }
                    } else if hi == 0 {
                        score += 24;
                    }
                    prev_match = Some(hi);
                    pi += 1;
                    if pi == pat_chars.len() {
                        return Some(score);
                    }
                }
            }
            None
        }

        let titles = [
            "Café – Singularity · Docs",
            "İstanbul Guide",
            "🚀 Singularity — Édition Spéciale · Rust",
            "Crème Brûlée Recipe — Cuisine Française",
            "Plain ASCII Title for Fast Path",
            "日本語ドキュメント · Singularity",
            "Über-Fast Browser — Résumé",
        ];
        let patterns = [
            "café",
            "CAFÉ",
            "singularity",
            "sngdcs", // fuzzy subsequence across em-dash and middot
            "istanbul",
            "İstanbul",
            "İSTANBUL",
            "guide",
            "🚀",
            "édition",
            "française",
            "日本語",
            "über",
            "nonexistent-xyz",
            "",
        ];

        // Pre-warm reusable buffer to prove zero reallocations after warmup
        let mut hay_buf = String::with_capacity(256);
        let initial_cap = hay_buf.capacity();
        let initial_ptr = hay_buf.as_ptr();

        for pat in patterns {
            let term = PreparedHistoryTerm::new(pat);
            assert_eq!(term.chars.len(), term.lower.chars().count());
            for title in titles {
                let expected = reference_score(pat, title);
                let got_buf = term.score_with_buf(title, &mut hay_buf);
                let got_wrapper = term.score(title);
                assert_eq!(
                    got_buf, expected,
                    "score_with_buf mismatch for pat={:?} title={:?}",
                    pat, title
                );
                assert_eq!(
                    got_wrapper, expected,
                    "score wrapper mismatch for pat={:?} title={:?}",
                    pat, title
                );
            }
        }
        assert_eq!(
            hay_buf.capacity(),
            initial_cap,
            "reusable hay_buf must not reallocate for titles within capacity"
        );
        assert_eq!(hay_buf.as_ptr(), initial_ptr);

        // End-to-end HistoryStore::query parity on Unicode titles + multi-term queries
        let mut store = HistoryStore::default();
        let t0 = 1_765_000_000u64;
        store.record_visit(
            "https://docs.singularity.test/cafe",
            "Café – Singularity · Docs",
            VisitTransitionType::Typed,
            None,
            None,
            None,
            t0 + 10,
        );
        store.record_visit(
            "https://travel.example.test/istanbul",
            "İstanbul Guide",
            VisitTransitionType::Link,
            None,
            None,
            None,
            t0 + 20,
        );
        store.record_visit(
            "https://blog.singularity.test/special",
            "🚀 Singularity — Édition Spéciale · Docs",
            VisitTransitionType::Link,
            None,
            None,
            Some("café édition".into()),
            t0 + 30,
        );
        store.record_visit(
            "https://docs.singularity.test/ascii",
            "Singularity Docs Overview",
            VisitTransitionType::Typed,
            None,
            None,
            None,
            t0 + 40,
        );

        let q_cafe = store.query(&HistoryQueryParams {
            query: "café docs".into(),
            ..Default::default()
        });
        assert_eq!(q_cafe.total_matches, 2);
        // "Café – Singularity · Docs" gets prefix bonus on title (+25) for "café"
        // whereas blog post matches "café" via search_query (+20)
        assert_eq!(q_cafe.items[0].title, "Café – Singularity · Docs");
        let expected_score_0 = reference_score("café", "Café – Singularity · Docs").unwrap()
            + 25
            + reference_score("docs", "Café – Singularity · Docs").unwrap()
            + 25;
        assert_eq!(q_cafe.items[0].match_score, expected_score_0);
        assert_eq!(
            q_cafe.items[1].title,
            "🚀 Singularity — Édition Spéciale · Docs"
        );

        let q_istanbul = store.query(&HistoryQueryParams {
            query: "İstanbul guide".into(),
            ..Default::default()
        });
        assert_eq!(q_istanbul.total_matches, 1);
        assert_eq!(q_istanbul.items[0].title, "İstanbul Guide");
        let expected_ist = reference_score("İstanbul", "İstanbul Guide").unwrap()
            + 25
            + reference_score("guide", "İstanbul Guide").unwrap()
            + 25;
        assert_eq!(q_istanbul.items[0].match_score, expected_ist);

        let q_emoji = store.query(&HistoryQueryParams {
            query: "🚀 édition".into(),
            ..Default::default()
        });
        assert_eq!(q_emoji.total_matches, 1);
        assert_eq!(
            q_emoji.items[0].title,
            "🚀 Singularity — Édition Spéciale · Docs"
        );
    }

    #[test]
    fn test_opt03_compute_visit_stats_at_parity_and_utc_boundaries() {
        // Independent naive reference implementation matching original semantics
        fn reference_compute_visit_stats_at(
            store: &HistoryStore,
            range_days: u32,
            now_unix: u64,
        ) -> HistoryVisitStats {
            let days = range_days.max(1);
            let since_unix = now_unix.saturating_sub((days as u64) * 86_400);
            let upper_unix = now_unix.saturating_add(86_400);

            let mut total_visits = 0usize;
            let mut unique_urls: HashSet<u64> = HashSet::new();
            let mut total_dwell_ms = 0u64;
            let mut hourly_distribution = [0usize; 24];
            let mut domain_agg: HashMap<&str, (usize, HashSet<u64>, u64)> = HashMap::new();
            let mut daily_agg: BTreeMap<(i64, u32, u32), (usize, u64)> = BTreeMap::new();

            for v in store.active_visits() {
                if v.visit_time_unix < since_unix || v.visit_time_unix > upper_unix {
                    continue;
                }
                let Some(u) = store.urls.get(&v.url_id) else {
                    continue;
                };
                total_visits += 1;
                unique_urls.insert(u.id);
                total_dwell_ms = total_dwell_ms.saturating_add(v.dwell_time_ms);

                let (year, month, day, hour, _, _) = unix_to_utc_parts(v.visit_time_unix as i64);
                hourly_distribution[(hour as usize).min(23)] += 1;

                let day_entry = daily_agg.entry((year, month, day)).or_insert((0, 0));
                day_entry.0 += 1;
                day_entry.1 = day_entry.1.saturating_add(v.dwell_time_ms);

                if !u.domain.is_empty() {
                    let dom_entry = domain_agg
                        .entry(u.domain.as_str())
                        .or_insert_with(|| (0, HashSet::new(), 0));
                    dom_entry.0 += 1;
                    dom_entry.1.insert(u.id);
                    dom_entry.2 = dom_entry.2.saturating_add(v.dwell_time_ms);
                }
            }

            let unique_domains = domain_agg.len();
            let mut top_domains: Vec<DomainVisitStat> = domain_agg
                .into_iter()
                .map(|(domain, (vc, u_set, dwell))| DomainVisitStat {
                    domain: domain.to_string(),
                    visit_count: vc,
                    unique_urls: u_set.len(),
                    total_dwell_ms: dwell,
                })
                .collect();
            top_domains.sort_by(|a, b| {
                b.visit_count
                    .cmp(&a.visit_count)
                    .then_with(|| b.total_dwell_ms.cmp(&a.total_dwell_ms))
                    .then_with(|| a.domain.cmp(&b.domain))
            });
            top_domains.truncate(15);

            let daily_volume: Vec<DailyVisitStat> = daily_agg
                .into_iter()
                .map(|((year, month, day), (vc, dwell))| DailyVisitStat {
                    date: format!("{:04}-{:02}-{:02}", year, month, day),
                    visit_count: vc,
                    total_dwell_ms: dwell,
                })
                .collect();

            HistoryVisitStats {
                range_days: days,
                total_visits,
                unique_urls: unique_urls.len(),
                unique_domains,
                total_dwell_ms,
                top_domains,
                hourly_distribution,
                daily_volume,
            }
        }

        let mut store = HistoryStore::new(25_000);
        // 2026-03-01T00:00:00Z
        let day0 = parse_date_or_unix("2026-03-01", false).unwrap();

        // Populate 20,000 monotonically increasing visits across 500 domains,
        // multiple URLs per domain, multiple visits per URL, intentional tie-breaking
        // clusters at the top-15 cutoff, and exact UTC midnight boundaries (23:59:59 / 00:00:00).
        // Span 40 days so a 14-day window excludes older visits and tests binary-search slicing.
        for i in 0..20_000u64 {
            let dom_idx = if i < 600 {
                // Force 20 domains with identical visit_count (30 each) and identical dwell
                // so lexical tie-breaking on domain name around rank #15 is strictly exercised.
                i % 20
            } else {
                (i * 13 + i / 7) % 500
            };
            let url_slot = (i / 3) % 7;
            let url = format!("https://dom-{:03}.example.test/p/{}", dom_idx, url_slot);
            let title = format!("Doc {} on dom-{:03}", url_slot, dom_idx);

            // Spread monotonically across 40 days, explicitly hitting 23:59:59 and 00:00:00
            let ts = if i == 10_000 {
                day0 + 20 * 86_400 - 1 // 23:59:59 UTC
            } else if i == 10_001 {
                day0 + 20 * 86_400 // 00:00:00 UTC
            } else if i < 10_000 {
                day0 + (i * (20 * 86_400 - 2)) / 10_000
            } else {
                day0 + 20 * 86_400 + ((i - 10_001) * (20 * 86_400)) / 10_000
            };

            let vid = store
                .record_visit(&url, &title, VisitTransitionType::Link, None, None, None, ts)
                .expect("visit recorded");
            let dwell = if i < 600 {
                1_000
            } else {
                ((i % 9) + 1) * 250
            };
            store.add_dwell_time(vid, dwell);
        }

        assert!(store.visits_sorted_by_time);
        assert_eq!(store.visit_count(), 20_000);

        let mut unsorted = store.clone();
        unsorted.visits_sorted_by_time = false;

        let now_mid = day0 + 30 * 86_400 + 12 * 3600;
        let now_end = day0 + 40 * 86_400;

        // Test 1-day, 14-day, 45-day (flat Vec path) and 5000-day (BTreeMap fallback path)
        for &(range_days, now) in &[
            (1u32, day0 + 20 * 86_400 + 3600),
            (14u32, now_mid),
            (45u32, now_end),
            (5_000u32, now_end),
        ] {
            let expected = reference_compute_visit_stats_at(&store, range_days, now);
            let got_sorted = store.compute_visit_stats_at(range_days, now);
            let got_unsorted = unsorted.compute_visit_stats_at(range_days, now);

            assert_eq!(
                got_sorted, expected,
                "sorted compute_visit_stats_at mismatch for range_days={} now={}",
                range_days, now
            );
            assert_eq!(
                got_unsorted, expected,
                "unsorted compute_visit_stats_at mismatch for range_days={} now={}",
                range_days, now
            );
        }

        // Verify explicit UTC midnight boundary separation (2026-03-20 23:59:59 vs 2026-03-21 00:00:00)
        let mut boundary_store = HistoryStore::default();
        let d_before = parse_date_or_unix("2026-03-20", true).unwrap(); // 23:59:59 UTC
        let d_after = parse_date_or_unix("2026-03-21", false).unwrap(); // 00:00:00 UTC
        assert_eq!(d_before + 1, d_after);

        let v1 = boundary_store
            .record_visit(
                "https://midnight.test/a",
                "Before Midnight",
                VisitTransitionType::Link,
                None,
                None,
                None,
                d_before,
            )
            .unwrap();
        let v2 = boundary_store
            .record_visit(
                "https://midnight.test/a",
                "Before Midnight Repeat",
                VisitTransitionType::Reload,
                None,
                None,
                None,
                d_before,
            )
            .unwrap();
        let v3 = boundary_store
            .record_visit(
                "https://midnight.test/b",
                "At Midnight",
                VisitTransitionType::Typed,
                None,
                None,
                None,
                d_after,
            )
            .unwrap();
        boundary_store.add_dwell_time(v1, 1_000);
        boundary_store.add_dwell_time(v2, 2_000);
        boundary_store.add_dwell_time(v3, 4_000);

        let b_stats = boundary_store.compute_visit_stats_at(7, d_after + 60);
        assert_eq!(b_stats.total_visits, 3);
        assert_eq!(b_stats.unique_urls, 2);
        assert_eq!(b_stats.unique_domains, 1);
        assert_eq!(b_stats.total_dwell_ms, 7_000);
        assert_eq!(b_stats.top_domains.len(), 1);
        assert_eq!(b_stats.top_domains[0].unique_urls, 2);
        assert_eq!(b_stats.top_domains[0].visit_count, 3);
        assert_eq!(b_stats.hourly_distribution[23], 2);
        assert_eq!(b_stats.hourly_distribution[0], 1);
        assert_eq!(
            b_stats.daily_volume,
            vec![
                DailyVisitStat {
                    date: "2026-03-20".into(),
                    visit_count: 2,
                    total_dwell_ms: 3_000,
                },
                DailyVisitStat {
                    date: "2026-03-21".into(),
                    visit_count: 1,
                    total_dwell_ms: 4_000,
                },
            ]
        );
    }

    #[test]
    fn test_zone03_history_id_overflow_unsorted_dedup_dates_and_u64_timestamps() {
        // 1. next_visit_id / next_url_id exhaustion returns None cleanly instead of panicking
        let mut store = HistoryStore::new(100);
        store.next_visit_id = u64::MAX;
        assert!(store
            .record_visit(
                "https://example.com/",
                "Example",
                VisitTransitionType::Typed,
                None,
                None,
                None,
                1_700_000_000,
            )
            .is_none());
        assert_eq!(store.url_count(), 0);
        assert_eq!(store.visit_count(), 0);

        // 2. Unsorted visits with deduplicate_urls=true must keep the NEWEST timestamp, not last in Vec
        let mut ustore = HistoryStore::new(100);
        let newer = ustore
            .record_visit(
                "https://docs.rs/serde",
                "Serde",
                VisitTransitionType::Typed,
                None,
                None,
                None,
                2_000_000,
            )
            .unwrap();
        let _older = ustore
            .record_visit(
                "https://docs.rs/serde",
                "Serde",
                VisitTransitionType::Link,
                None,
                None,
                None,
                1_000_000,
            )
            .unwrap();
        assert!(!ustore.visits_sorted_by_time);
        let page = ustore.query(&HistoryQueryParams {
            deduplicate_urls: true,
            domain: Some(".docs.rs.".into()),
            ..Default::default()
        });
        assert_eq!(page.total_matches, 1);
        assert_eq!(page.items[0].visit_id, newer);
        assert_eq!(page.items[0].visit_time_unix, 2_000_000);

        // 3. site: trailing dot normalized
        let fqdn_page = ustore.query(&HistoryQueryParams {
            query: "site:docs.rs.".into(),
            ..Default::default()
        });
        assert_eq!(fqdn_page.total_matches, 2);

        // 4. Invalid calendar dates rejected (no silent rollover to March 3)
        assert!(parse_date_or_unix("2026-02-31", false).is_none());
        assert!(parse_date_or_unix("2026-02-29", false).is_none());
        assert!(parse_date_or_unix("2024-02-29", false).is_some());

        // 5. Referrer pointing far into future must NOT cluster with visit via saturating_sub(0)
        let mut jstore = HistoryStore::new(100);
        let future_id = jstore
            .record_visit(
                "https://alpha.example/one",
                "Alpha One",
                VisitTransitionType::Typed,
                None,
                None,
                None,
                1_700_000_000 + 86_400 * 30,
            )
            .unwrap();
        jstore
            .record_visit(
                "https://beta.example/two",
                "Beta Two",
                VisitTransitionType::Link,
                Some(future_id),
                None,
                None,
                1_700_000_000,
            )
            .unwrap();
        let journeys = jstore.build_history_journeys(10);
        assert_eq!(journeys.len(), 2);

        // 6. u64 timestamps > i64::MAX do not wrap to negative year 1969 in stats/CSV
        let mut big_store = HistoryStore::new(100);
        let big_ts = (i64::MAX as u64) + 10_000;
        big_store
            .record_visit(
                "https://future.example/",
                "Future",
                VisitTransitionType::Typed,
                None,
                None,
                None,
                big_ts,
            )
            .unwrap();
        let stats = big_store.compute_visit_stats_at(7, big_ts);
        assert_eq!(stats.total_visits, 1);
        assert!(!stats.daily_volume[0].date.starts_with("1969"));
        let csv = big_store.export_csv();
        assert!(!csv.contains("1969-"));
    }

    #[test]
    fn test_query_unique_urls_and_wal_append_replay_compact() {
        let dir = temp_test_dir("wal_and_unique");
        let store_path = dir.join(HISTORY_STORE_FILENAME);
        let wal_path = HistoryStore::wal_path_for(&store_path);
        assert_eq!(wal_path, dir.join(HISTORY_WAL_FILENAME));

        let mut store = HistoryStore::new(1_000);
        let base_ts = 1_760_000_000u64;
        let v1 = store
            .record_visit(
                "https://docs.rs/serde",
                "Serde Docs",
                VisitTransitionType::Typed,
                None,
                None,
                None,
                base_ts,
            )
            .unwrap();
        let v2 = store
            .record_visit(
                "https://docs.rs/serde",
                "Serde Docs Updated",
                VisitTransitionType::Link,
                Some(v1),
                None,
                None,
                base_ts + 10,
            )
            .unwrap();
        let _v3 = store
            .record_visit(
                "https://example.org/other",
                "Other Site",
                VisitTransitionType::Link,
                None,
                None,
                None,
                base_ts + 20,
            )
            .unwrap();

        let unique = store.query_unique_urls("serde", 10);
        assert_eq!(unique.len(), 1);
        assert_eq!(unique[0].url, "https://docs.rs/serde");
        assert_eq!(unique[0].visit_count, 2);

        let via_query = store.query(&HistoryQueryParams {
            query: "serde".into(),
            limit: 10,
            deduplicate_urls: true,
            ..Default::default()
        });
        assert_eq!(via_query.total_matches, 1);
        assert_eq!(via_query.items[0].visit_id, v2);
        assert_eq!(via_query.items[0].transition_type, VisitTransitionType::Link);

        // Save base snapshot, then append a single delta visit to WAL.
        store.save_to_path(&store_path).unwrap();
        assert!(!wal_path.exists());

        let v4 = store
            .record_visit(
                "https://rust-lang.org/learn",
                "Learn Rust",
                VisitTransitionType::Typed,
                None,
                None,
                None,
                base_ts + 30,
            )
            .unwrap();
        assert!(store.append_visit_wal(&wal_path, v4).unwrap());
        let wal_len = std::fs::metadata(&wal_path).unwrap().len();
        assert!(wal_len > 0 && wal_len < 512, "unexpected WAL entry size: {wal_len}");

        // Append a truncated crash tail line; replay must ignore it gracefully.
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(b"{\"url\":\"https://broken").unwrap();
        drop(f);

        let mut recovered = HistoryStore::load_from_path(&store_path).unwrap();
        assert_eq!(recovered.visit_count(), 3);
        let replayed = recovered.replay_wal_if_present(&wal_path).unwrap();
        assert_eq!(replayed, 1);
        assert_eq!(recovered.visit_count(), 4);
        assert_eq!(recovered.query_unique_urls("rust-lang", 5).len(), 1);

        // Full save compacts (removes) the WAL automatically.
        recovered.save_to_path(&store_path).unwrap();
        assert!(!wal_path.exists());
        assert_eq!(recovered.replay_wal_if_present(&wal_path).unwrap(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

