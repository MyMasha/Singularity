//! Zero-RAM disk-backed tab snapshots for Singularity's progressive Brave-style tab unloading.
//!
//! When an idle background tab enters Stage 2 (Freeze), Singularity captures its scroll offset,
//! non-sensitive form drafts, and a lightweight JPEG preview onto disk under
//! `<roaming_root>/tab_snapshots/<sha256_prefix>.{json,jpg}`.
//!
//! If the tab later transitions to Stage 3 (Deep Unload, 0 B renderer RAM), waking it restores
//! the page from Chromium's disk cache with exact `(scrollX, scrollY)` and form drafts, and
//! exposes the JPEG preview through authenticated `GET /api/tab_snapshot`.
//!
//! Privacy invariants:
//! - Never written during private browsing (`is_private == true`).
//! - Password, hidden, file, OTP/2FA, CSRF/token, and payment/card inputs are stripped BOTH in
//!   the browser capture script AND in Rust sanitization before touching disk.
//! - Filenames are strictly 24-hex SHA-256 prefixes (zero path-traversal surface).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const SNAPSHOT_DIR_NAME: &str = "tab_snapshots";
const SNAPSHOT_VERSION: u32 = 1;
const MAX_SNAPSHOT_ENTRIES: usize = 64;
const SNAPSHOT_TTL_SECS: u64 = 7 * 24 * 60 * 60;
const MAX_SAVED_FORM_FIELDS: usize = 24;
const MAX_FIELD_IDENT_CHARS: usize = 128;
const MAX_FIELD_VALUE_CHARS: usize = 1024;
const MAX_SNAPSHOT_JSON_BYTES: usize = 32 * 1024;
pub const MAX_SNAPSHOT_JPEG_BYTES: usize = 300 * 1024;

static SNAPSHOT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static LAST_PRUNE_UNIX_SECS: AtomicU64 = AtomicU64::new(0);
static SAVES_SINCE_PRUNE: AtomicU64 = AtomicU64::new(0);
const PRUNE_INTERVAL_SECS: u64 = 60;
const PRUNE_EVERY_N_SAVES: u64 = 16;

fn estimated_snapshot_counts() -> &'static Mutex<HashMap<PathBuf, usize>> {
    static COUNTS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();
    COUNTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn estimated_count_get(root_dir: &Path) -> usize {
    estimated_snapshot_counts()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(root_dir)
        .copied()
        .unwrap_or(0)
}

fn estimated_count_inc(root_dir: &Path) -> usize {
    let mut map = estimated_snapshot_counts()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let entry = map.entry(root_dir.to_path_buf()).or_insert(0);
    *entry = entry.saturating_add(1);
    *entry
}

fn estimated_count_sub(root_dir: &Path, delta: usize) {
    let mut map = estimated_snapshot_counts()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = map.get_mut(root_dir) {
        *entry = entry.saturating_sub(delta);
    }
}

fn estimated_count_set(root_dir: &Path, count: usize) {
    let mut map = estimated_snapshot_counts()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    map.insert(root_dir.to_path_buf(), count);
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(target_os = "windows"))]
    {
        meta.file_type().is_symlink()
    }
}

fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let lmeta = fs::symlink_metadata(path).ok()?;
    if is_symlink_or_reparse(&lmeta) || !lmeta.is_file() || lmeta.len() > max_bytes as u64 {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let fmeta = file.metadata().ok()?;
    if !fmeta.is_file() || fmeta.len() > max_bytes as u64 {
        return None;
    }
    let mut buf = Vec::with_capacity((fmeta.len() as usize).min(max_bytes));
    file.take(max_bytes as u64 + 1).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

#[derive(Default)]
struct SnapshotMetaLru {
    stamp: u64,
    map: HashMap<(PathBuf, String), (u64, TabDiskSnapshot)>,
}

impl SnapshotMetaLru {
    fn get(&mut self, root_dir: &Path, key: &str) -> Option<TabDiskSnapshot> {
        let lookup = (root_dir.to_path_buf(), key.to_string());
        let next_stamp = self.stamp.wrapping_add(1);
        let entry = self.map.get_mut(&lookup)?;
        self.stamp = next_stamp;
        entry.0 = next_stamp;
        Some(entry.1.clone())
    }

    fn insert(&mut self, root_dir: &Path, key: &str, snap: TabDiskSnapshot) {
        let map_key = (root_dir.to_path_buf(), key.to_string());
        if !self.map.contains_key(&map_key) && self.map.len() >= MAX_SNAPSHOT_ENTRIES {
            if let Some(oldest_key) = self
                .map
                .iter()
                .min_by_key(|(_, (ts, _))| *ts)
                .map(|(k, _)| k.clone())
            {
                self.map.remove(&oldest_key);
            }
        }
        self.stamp = self.stamp.wrapping_add(1);
        self.map.insert(map_key, (self.stamp, snap));
    }

    fn remove(&mut self, root_dir: &Path, key: &str) {
        self.map.remove(&(root_dir.to_path_buf(), key.to_string()));
    }

    fn clear_root(&mut self, root_dir: &Path) {
        self.map.retain(|(r, _), _| r != root_dir);
    }

    fn remove_root_since(&mut self, root_dir: &Path, cutoff_unix: u64) {
        self.map
            .retain(|(r, _), (_, snap)| r != root_dir || snap.saved_at_unix < cutoff_unix);
    }
}

fn snapshot_meta_cache() -> &'static Mutex<SnapshotMetaLru> {
    static CACHE: OnceLock<Mutex<SnapshotMetaLru>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(SnapshotMetaLru::default()))
}

/// Strictly non-sensitive JS probe evaluated in a background tab right before Stage 2 freeze.
/// Skips `password`, `hidden`, `file`, credit-card, OTP/2FA, and token fields at capture time.
pub const CDP_CAPTURE_TAB_STATE_JS: &str = r#"(function(){
  try {
    if (window.top !== window) return null;
    const isSensitive = (el) => {
      const t = String(el.type || '').toLowerCase();
      if (t === 'password' || t === 'hidden' || t === 'file' || t === 'submit' || t === 'button' || t === 'reset' || t === 'image') return true;
      const ac = String(el.getAttribute && el.getAttribute('autocomplete') || '').toLowerCase();
      if (ac && /(password|cc-|one-time-code|otp|cvv|cvc|cvn)/.test(ac)) return true;
      const ident = (String(el.id || '') + ' ' + String(el.name || '')).toLowerCase();
      if (/(pass|pwd|secret|token|csrf|nonce|otp|2fa|mfa|totp|cvv|cvc|cvn|card|credit|iban|ssn|apikey|api_key|private_key|seed|mnemonic|recovery|security_code)/.test(ident)) return true;
      if (/(?:^|[^a-z0-9])pin(?:code)?(?:[^a-z0-9]|$)/.test(ident)) return true;
      return false;
    };
    const fields = [];
    const nodes = document.querySelectorAll('input, textarea, select');
    for (let i = 0; i < nodes.length && fields.length < 24; i++) {
      const el = nodes[i];
      if (!el || el.disabled || el.readOnly || isSensitive(el)) continue;
      const id = String(el.id || '').trim().slice(0, 128);
      const name = String(el.name || '').trim().slice(0, 128);
      if (!id && !name) continue;
      const tag = String(el.tagName || '').toLowerCase();
      const fieldType = tag === 'input' ? String(el.type || 'text').toLowerCase().slice(0, 32) : '';
      if (tag === 'input' && (fieldType === 'checkbox' || fieldType === 'radio')) {
        if (el.checked !== el.defaultChecked) {
          fields.push({ id, name, tag, field_type: fieldType, value: String(el.value || '').slice(0, 128), checked: !!el.checked });
        }
      } else if (tag === 'select') {
        const opts = Array.from(el.options || []);
        const defOpt = opts.find((o) => o && o.defaultSelected) || opts[0];
        const defVal = defOpt ? String(defOpt.value || '') : '';
        const val = String(el.value || '');
        if (val.length > 0 && val !== defVal) {
          fields.push({ id, name, tag, field_type: '', value: val.slice(0, 1024), checked: null });
        }
      } else {
        const val = String(el.value || '');
        const defVal = typeof el.defaultValue === 'string' ? el.defaultValue : '';
        if (val.length > 0 && val !== defVal) {
          fields.push({ id, name, tag, field_type: fieldType, value: val.slice(0, 1024), checked: null });
        }
      }
    }
    return {
      title: String(document.title || '').slice(0, 300),
      scroll_x: Math.max(0, Math.round(window.scrollX || 0)),
      scroll_y: Math.max(0, Math.round(window.scrollY || 0)),
      form_fields: fields
    };
  } catch (_) {
    return null;
  }
})()"#;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedFormField {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub field_type: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub checked: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabDiskSnapshot {
    pub version: u32,
    pub url: String,
    pub title: String,
    pub saved_at_unix: u64,
    pub scroll_x: u32,
    pub scroll_y: u32,
    #[serde(default)]
    pub form_fields: Vec<SavedFormField>,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}

fn strip_control_chars(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_control() || c == '\n' || c == '\t')
        .collect()
}

pub fn is_sensitive_form_field(
    id: &str,
    name: &str,
    field_type: &str,
    autocomplete: &str,
) -> bool {
    let ft = field_type.trim().to_ascii_lowercase();
    if matches!(
        ft.as_str(),
        "password" | "hidden" | "file" | "submit" | "button" | "reset" | "image"
    ) {
        return true;
    }
    let ac = autocomplete.trim().to_ascii_lowercase();
    if ac.contains("password")
        || ac.contains("cc-")
        || ac.contains("one-time-code")
        || ac.contains("otp")
        || ac.contains("cvv")
        || ac.contains("cvc")
        || ac.contains("cvn")
    {
        return true;
    }
    let combined = format!(
        "{} {}",
        id.trim().to_ascii_lowercase(),
        name.trim().to_ascii_lowercase()
    );
    const SENSITIVE_SUBSTRINGS: &[&str] = &[
        "pass",
        "pwd",
        "secret",
        "token",
        "csrf",
        "nonce",
        "otp",
        "2fa",
        "mfa",
        "totp",
        "cvv",
        "cvc",
        "cvn",
        "card",
        "credit",
        "iban",
        "ssn",
        "apikey",
        "api_key",
        "private_key",
        "seed",
        "mnemonic",
        "recovery",
        "security_code",
    ];
    if SENSITIVE_SUBSTRINGS
        .iter()
        .any(|needle| combined.contains(needle))
    {
        return true;
    }
    // Whole-word check for `pin` (avoid false positives like `shipping` or `opinion`).
    combined
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok == "pin" || tok == "pincode")
}

pub fn sanitize_form_fields(fields: Vec<SavedFormField>) -> Vec<SavedFormField> {
    let mut out = Vec::with_capacity(fields.len().min(MAX_SAVED_FORM_FIELDS));
    for f in fields {
        if out.len() >= MAX_SAVED_FORM_FIELDS {
            break;
        }
        let tag = f.tag.trim().to_ascii_lowercase();
        if !matches!(tag.as_str(), "input" | "textarea" | "select") {
            continue;
        }
        let field_type = truncate_chars(f.field_type.trim(), 32).to_ascii_lowercase();
        let id = truncate_chars(f.id.trim(), MAX_FIELD_IDENT_CHARS)
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>();
        let name = truncate_chars(f.name.trim(), MAX_FIELD_IDENT_CHARS)
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>();
        if id.is_empty() && name.is_empty() {
            continue;
        }
        if is_sensitive_form_field(&id, &name, &field_type, "") {
            continue;
        }
        let value = truncate_chars(&strip_control_chars(&f.value), MAX_FIELD_VALUE_CHARS);
        let checked = if tag == "input" && matches!(field_type.as_str(), "checkbox" | "radio") {
            f.checked
        } else {
            None
        };
        if checked.is_none() && value.is_empty() {
            continue;
        }
        out.push(SavedFormField {
            id,
            name,
            tag,
            field_type,
            value,
            checked,
        });
    }
    out
}

/// Computes a safe 24-hex-char SHA-256 key for an `http(s)://` URL.
pub fn snapshot_key_for_url(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return None;
    }
    let canon = crate::roaming_store::canonical_tab_metadata_key(trimmed);
    let key_input = if canon.is_empty() { trimmed } else { &canon };
    let digest = Sha256::digest(key_input.as_bytes());
    let hex_full = hex::encode(digest);
    Some(hex_full[..24].to_string())
}

fn snapshots_dir(root_dir: &Path) -> PathBuf {
    root_dir.join(SNAPSHOT_DIR_NAME)
}

fn validate_jpeg_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= 16
        && bytes.len() <= MAX_SNAPSHOT_JPEG_BYTES
        && bytes[0] == 0xFF
        && bytes[1] == 0xD8
        && bytes[2] == 0xFF
}

fn write_file_atomic_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let Some(parent) = path.parent() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "missing parent directory",
        ));
    };
    fs::create_dir_all(parent)?;
    let seq = SNAPSHOT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("snap"),
        std::process::id(),
        seq
    );
    let tmp_path = parent.join(tmp_name);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    }
    if let Err(err) = file.write_all(data) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(file);
    if let Err(err) = crate::common::rename_with_windows_retry(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Saves zero-RAM tab state (scroll offset + non-sensitive form drafts + optional JPEG preview)
/// to `<roaming_root>/tab_snapshots/<key>.{json,jpg}` and enforces retention/count caps.
pub fn save_tab_snapshot(
    root_dir: &Path,
    url: &str,
    title: &str,
    scroll_x: u32,
    scroll_y: u32,
    form_fields: Vec<SavedFormField>,
    jpeg_bytes: Option<&[u8]>,
) -> bool {
    let Some(key) = snapshot_key_for_url(url) else {
        return false;
    };
    let dir = snapshots_dir(root_dir);
    let sanitized_fields = sanitize_form_fields(form_fields);
    let snap = TabDiskSnapshot {
        version: SNAPSHOT_VERSION,
        url: truncate_chars(url.trim(), 2048),
        title: truncate_chars(title.trim(), 300),
        saved_at_unix: now_unix_secs(),
        scroll_x: scroll_x.min(10_000_000),
        scroll_y: scroll_y.min(10_000_000),
        form_fields: sanitized_fields,
    };
    let Ok(json_bytes) = serde_json::to_vec(&snap) else {
        return false;
    };
    if json_bytes.len() > MAX_SNAPSHOT_JSON_BYTES {
        return false;
    }
    let json_path = dir.join(format!("{key}.json"));
    let is_new = !json_path.exists();
    if write_file_atomic_private(&json_path, &json_bytes).is_err() {
        return false;
    }
    snapshot_meta_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(root_dir, &key, snap);
    if let Some(jpg) = jpeg_bytes.filter(|b| validate_jpeg_bytes(b)) {
        let jpg_path = dir.join(format!("{key}.jpg"));
        let _ = write_file_atomic_private(&jpg_path, jpg);
    }
    let est = if is_new {
        estimated_count_inc(root_dir)
    } else {
        estimated_count_get(root_dir)
    };
    let saves = SAVES_SINCE_PRUNE.fetch_add(1, Ordering::Relaxed) + 1;
    let now_s = now_unix_secs();
    let last_prune = LAST_PRUNE_UNIX_SECS.load(Ordering::Relaxed);
    if saves >= PRUNE_EVERY_N_SAVES
        || now_s.saturating_sub(last_prune) >= PRUNE_INTERVAL_SECS
        || est > MAX_SNAPSHOT_ENTRIES
    {
        SAVES_SINCE_PRUNE.store(0, Ordering::Relaxed);
        LAST_PRUNE_UNIX_SECS.store(now_s, Ordering::Relaxed);
        prune_old_snapshots(root_dir, &dir);
    }
    true
}

/// Updates scroll offset on disk during manual/Stage-3 unload while preserving any already-saved
/// form drafts or JPEG preview for that URL.
pub fn save_tab_scroll_fallback(
    root_dir: &Path,
    url: &str,
    title: &str,
    scroll_y: u32,
) -> bool {
    if scroll_y < 40 {
        return false;
    }
    let existing = load_tab_snapshot_meta(root_dir, url);
    let (scroll_x, form_fields, effective_title) = match existing {
        Some(prev) => (
            prev.scroll_x,
            prev.form_fields,
            if title.trim().is_empty() {
                prev.title
            } else {
                title.to_string()
            },
        ),
        None => (0, Vec::new(), title.to_string()),
    };
    save_tab_snapshot(
        root_dir,
        url,
        &effective_title,
        scroll_x,
        scroll_y,
        form_fields,
        None,
    )
}

/// Loads non-expired metadata (scroll offset + sanitized form drafts) for `url`.
pub fn load_tab_snapshot_meta(root_dir: &Path, url: &str) -> Option<TabDiskSnapshot> {
    let key = snapshot_key_for_url(url)?;
    let now = now_unix_secs();
    let wanted_canon = crate::roaming_store::canonical_tab_metadata_key(url);

    // Fast path: serve from bounded in-memory LRU cache without blocking the UI thread on fs::read.
    if let Some(cached) = snapshot_meta_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(root_dir, &key)
    {
        if now.saturating_sub(cached.saved_at_unix) > SNAPSHOT_TTL_SECS {
            snapshot_meta_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(root_dir, &key);
            let dir = snapshots_dir(root_dir);
            let _ = fs::remove_file(dir.join(format!("{key}.json")));
            let _ = fs::remove_file(dir.join(format!("{key}.jpg")));
            return None;
        }
        let stored_canon = crate::roaming_store::canonical_tab_metadata_key(&cached.url);
        if !wanted_canon.is_empty() && wanted_canon != stored_canon {
            return None;
        }
        return Some(cached);
    }

    let path = snapshots_dir(root_dir).join(format!("{key}.json"));
    let raw = read_regular_file_bounded(&path, MAX_SNAPSHOT_JSON_BYTES)?;
    let mut snap: TabDiskSnapshot = serde_json::from_slice(&raw).ok()?;
    if snap.version != SNAPSHOT_VERSION {
        return None;
    }
    if now.saturating_sub(snap.saved_at_unix) > SNAPSHOT_TTL_SECS {
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(snapshots_dir(root_dir).join(format!("{key}.jpg")));
        return None;
    }
    let stored_canon = crate::roaming_store::canonical_tab_metadata_key(&snap.url);
    if !wanted_canon.is_empty() && wanted_canon != stored_canon {
        return None;
    }
    snap.form_fields = sanitize_form_fields(snap.form_fields);
    snapshot_meta_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(root_dir, &key, snap.clone());
    Some(snap)
}

/// Loads a non-expired JPEG visual preview for `url` (validated JPEG magic + size bound).
pub fn load_tab_snapshot_image(root_dir: &Path, url: &str) -> Option<Vec<u8>> {
    let key = snapshot_key_for_url(url)?;
    // Verify TTL / canonical URL match via metadata file before serving image bytes.
    let _meta = load_tab_snapshot_meta(root_dir, url)?;
    let jpg_path = snapshots_dir(root_dir).join(format!("{key}.jpg"));
    let bytes = read_regular_file_bounded(&jpg_path, MAX_SNAPSHOT_JPEG_BYTES)?;
    if !validate_jpeg_bytes(&bytes) {
        return None;
    }
    Some(bytes)
}

/// Removes all saved tab snapshots from disk (e.g., on Clear Browsing Data).
pub fn clear_all_tab_snapshots(root_dir: &Path) {
    snapshot_meta_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear_root(root_dir);
    let dir = snapshots_dir(root_dir);
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    let mut removed_json = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            let is_json = path.extension().and_then(|s| s.to_str()) == Some("json");
            if fs::remove_file(path).is_ok() && is_json {
                removed_json += 1;
            }
        }
    }
    if removed_json > 0 {
        estimated_count_sub(root_dir, removed_json);
    }
}

/// Removes saved tab snapshots recorded at or after `since_unix` (or all snapshots when `None`).
pub fn clear_tab_snapshots_since(root_dir: &Path, since_unix: Option<u64>) {
    let Some(cutoff) = since_unix else {
        clear_all_tab_snapshots(root_dir);
        return;
    };
    snapshot_meta_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove_root_since(root_dir, cutoff);
    let dir = snapshots_dir(root_dir);
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    let mut removed_json = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(stem) = fname.strip_suffix(".json") else {
            continue;
        };
        let should_delete = read_regular_file_bounded(&path, MAX_SNAPSHOT_JSON_BYTES)
            .and_then(|raw| serde_json::from_slice::<TabDiskSnapshot>(&raw).ok())
            .map(|snap| snap.saved_at_unix >= cutoff)
            .unwrap_or(true);
        if should_delete {
            snapshot_meta_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(root_dir, stem);
            if fs::remove_file(&path).is_ok() {
                removed_json += 1;
            }
            let _ = fs::remove_file(dir.join(format!("{stem}.jpg")));
        }
    }
    if removed_json > 0 {
        estimated_count_sub(root_dir, removed_json);
    }
}

fn prune_old_snapshots(root_dir: &Path, dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let now = now_unix_secs();
    let mut meta_entries: Vec<(u64, String)> = Vec::new();
    let mut removed_stems: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(stem) = fname.strip_suffix(".json") {
            let mtime = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if now.saturating_sub(mtime) > SNAPSHOT_TTL_SECS {
                let _ = fs::remove_file(&path);
                let _ = fs::remove_file(dir.join(format!("{stem}.jpg")));
                removed_stems.push(stem.to_string());
            } else {
                meta_entries.push((mtime, stem.to_string()));
            }
        }
    }
    let remaining_count = if meta_entries.len() > MAX_SNAPSHOT_ENTRIES {
        meta_entries.sort_by_key(|(ts, _)| *ts);
        let to_drop = meta_entries.len().saturating_sub(MAX_SNAPSHOT_ENTRIES);
        let remaining = meta_entries.len().saturating_sub(to_drop);
        for (_, stem) in meta_entries.into_iter().take(to_drop) {
            let _ = fs::remove_file(dir.join(format!("{stem}.json")));
            let _ = fs::remove_file(dir.join(format!("{stem}.jpg")));
            removed_stems.push(stem);
        }
        remaining
    } else {
        meta_entries.len()
    };
    if !removed_stems.is_empty() {
        let mut cache = snapshot_meta_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for stem in &removed_stems {
            cache.remove(root_dir, stem);
        }
    }
    estimated_count_set(root_dir, remaining_count);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sg_tab_snap_test_{}_{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_snapshot_roundtrip_and_sensitive_field_exclusion() {
        let root = temp_root("roundtrip");
        let url = "https://docs.example.org/guide?ref=1#section";
        let fields = vec![
            SavedFormField {
                id: "comment-box".into(),
                name: "comment".into(),
                tag: "textarea".into(),
                field_type: String::new(),
                value: "Draft reply preserved offline".into(),
                checked: None,
            },
            SavedFormField {
                id: "user_password".into(),
                name: "password".into(),
                tag: "input".into(),
                field_type: "password".into(),
                value: "super-secret".into(),
                checked: None,
            },
            SavedFormField {
                id: "cc-number".into(),
                name: "card_number".into(),
                tag: "input".into(),
                field_type: "text".into(),
                value: "4111-1111-1111-1111".into(),
                checked: None,
            },
            SavedFormField {
                id: "csrf_token".into(),
                name: "csrf_token".into(),
                tag: "input".into(),
                field_type: "hidden".into(),
                value: "tok-123".into(),
                checked: None,
            },
            SavedFormField {
                id: "otp-code".into(),
                name: "otp".into(),
                tag: "input".into(),
                field_type: "text".into(),
                value: "654321".into(),
                checked: None,
            },
            SavedFormField {
                id: "newsletter-opt".into(),
                name: "newsletter".into(),
                tag: "input".into(),
                field_type: "checkbox".into(),
                value: "on".into(),
                checked: Some(true),
            },
        ];
        let mut fake_jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0];
        fake_jpeg.extend_from_slice(&[0x11; 64]);

        assert!(save_tab_snapshot(
            &root,
            url,
            "Guide Page",
            12,
            1480,
            fields,
            Some(&fake_jpeg),
        ));

        let loaded = load_tab_snapshot_meta(&root, url).expect("snapshot metadata must load");
        assert_eq!(loaded.scroll_x, 12);
        assert_eq!(loaded.scroll_y, 1480);
        assert_eq!(loaded.title, "Guide Page");
        assert_eq!(loaded.form_fields.len(), 2);
        assert_eq!(loaded.form_fields[0].id, "comment-box");
        assert_eq!(loaded.form_fields[0].value, "Draft reply preserved offline");
        assert_eq!(loaded.form_fields[1].id, "newsletter-opt");
        assert_eq!(loaded.form_fields[1].checked, Some(true));

        let img = load_tab_snapshot_image(&root, url).expect("JPEG preview must load");
        assert_eq!(img, fake_jpeg);

        // Non-JPEG payloads must be rejected
        let bogus_url = "https://docs.example.org/bogus";
        assert!(save_tab_snapshot(
            &root,
            bogus_url,
            "Bogus",
            0,
            120,
            Vec::new(),
            Some(b"<svg onload=alert(1)>"),
        ));
        assert!(load_tab_snapshot_image(&root, bogus_url).is_none());

        clear_all_tab_snapshots(&root);
        assert!(load_tab_snapshot_meta(&root, url).is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_snapshot_rejects_non_http_and_prunes_excess() {
        let root = temp_root("prune");
        assert!(snapshot_key_for_url("file:///etc/passwd").is_none());
        assert!(snapshot_key_for_url("chrome-extension://abc/popup.html").is_none());
        assert!(snapshot_key_for_url("javascript:alert(1)").is_none());

        for i in 0..70 {
            let u = format!("https://site-{i}.example.test/page");
            assert!(save_tab_snapshot(&root, &u, "Page", 0, 200, Vec::new(), None));
        }
        let count = fs::read_dir(snapshots_dir(&root))
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
            .count();
        assert!(
            count <= MAX_SNAPSHOT_ENTRIES,
            "snapshot count {count} must stay <= {MAX_SNAPSHOT_ENTRIES}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
