//! Shared pure-Rust helpers for `singularity-browser-stores` and downstream
//! crates (`singularity-omnibox`): ASCII case-insensitive matching, UTC civil
//! calendar conversion, crash-safe atomic JSON persistence with `.bak` staging,
//! HTML/XML entity escaping/unescaping, hex nibbles, and tracking-parameter detection.

use serde::Serialize;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Returns the current Unix timestamp in seconds (clamped to 0 if clock precedes epoch).
#[inline]
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Howard Hinnant's civil-from-days algorithm: converts days since 1970-01-01 to `(year, month, day)`.
#[inline]
pub fn epoch_day_to_ymd(days: i64) -> (i64, u32, u32) {
    // Clamp to ±10 billion years (~3.65e12 days) so intermediate i64 arithmetic never overflows.
    let safe_days = days.clamp(-3_652_425_000_000, 3_652_425_000_000);
    let z = safe_days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m, d)
}

/// Converts signed Unix seconds to UTC `(year, month, day, hour, minute, second)`.
#[inline]
pub fn unix_to_utc_components(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400) as u32;
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;
    let (year, m, d) = epoch_day_to_ymd(days);
    (year, m, d, hour, minute, second)
}

/// Converts unsigned Unix seconds to UTC `(year, month, day, hour, minute, second)`.
#[inline]
pub fn unix_u64_to_utc_components(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let sod = (secs % 86_400) as u32;
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;
    let (year, m, d) = epoch_day_to_ymd(days);
    (year, m, d, hour, minute, second)
}

/// ASCII case-insensitive prefix test without heap allocation.
#[inline]
pub fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// ASCII case-insensitive suffix test without heap allocation.
#[inline]
pub fn ends_with_ascii_ci(s: &str, suffix: &str) -> bool {
    let Some(start) = s.len().checked_sub(suffix.len()) else {
        return false;
    };
    s.is_char_boundary(start) && s[start..].eq_ignore_ascii_case(suffix)
}

/// ASCII case-insensitive substring test without heap allocation.
#[inline]
pub fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    let hb = haystack.as_bytes();
    if nb.len() > hb.len() {
        return false;
    }
    let first = nb[0].to_ascii_lowercase();
    let limit = hb.len() - nb.len();
    for i in 0..=limit {
        if hb[i].to_ascii_lowercase() == first && hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
            return true;
        }
    }
    false
}

/// Returns `true` if `domain` equals `target` or is a dot-separated subdomain of `target` (ASCII CI).
#[inline]
pub fn domain_matches_ascii_ci(domain: &str, target: &str) -> bool {
    if target.is_empty() {
        return false;
    }
    if domain.eq_ignore_ascii_case(target) {
        return true;
    }
    let Some(dot_idx) = domain.len().checked_sub(target.len() + 1) else {
        return false;
    };
    domain.as_bytes()[dot_idx] == b'.'
        && domain.is_char_boundary(dot_idx + 1)
        && domain[dot_idx + 1..].eq_ignore_ascii_case(target)
}

/// Returns `true` for known cross-site tracking query parameter keys (`utm_*`, `fbclid`, `gclid`, ...).
#[inline]
pub fn is_tracking_param(key: &str) -> bool {
    const PARAMS: &[&str] = &[
        "fbclid", "gclid", "dclid", "gbraid", "wbraid", "msclkid", "mc_cid", "mc_eid", "igshid",
        "igsh", "si", "yclid", "_hsenc", "_hsmi", "ref_src", "ref_url", "spm", "mkt_tok",
    ];
    starts_with_ascii_ci(key, "utm_") || PARAMS.iter().any(|&p| key.eq_ignore_ascii_case(p))
}

/// Decodes a single ASCII hex digit into its nibble value `0..=15`.
#[inline]
pub fn hex_nibble_from_ascii(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Encodes the low 4 bits of `v` as an uppercase ASCII hex character.
#[inline]
pub fn hex_nibble_upper(v: u8) -> char {
    match v & 0x0F {
        0..=9 => (b'0' + (v & 0x0F)) as char,
        n => (b'A' + (n - 10)) as char,
    }
}

/// Appends HTML-escaped text (`&`, `<`, `>`, `"`, `'`) into `out`.
pub fn html_escape_into(out: &mut String, input: &str) {
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
}

/// Returns an HTML-escaped copy of `input`.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    html_escape_into(&mut out, input);
    out
}

/// Decodes standard HTML/XML named and numeric character references (`&amp;`, `&#39;`, `&#x27;`, ...).
pub fn unescape_markup_entities(input: &str, decode_nbsp: bool) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let decoded = after
            .find(';')
            .filter(|&semi| semi > 0 && semi <= 12)
            .and_then(|semi| {
                let ent = &after[..semi];
                if ent.contains('&') || ent.chars().any(char::is_whitespace) {
                    return None;
                }
                let ch = match ent {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" if decode_nbsp => Some(' '),
                    _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                        u32::from_str_radix(&ent[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                    }
                    _ if ent.starts_with('#') => {
                        ent[1..].parse::<u32>().ok().and_then(char::from_u32)
                    }
                    _ => None,
                }?;
                Some((ch, semi))
            });
        if let Some((ch, semi)) = decoded {
            out.push(ch);
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Decodes HTML named (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, `&nbsp;`) and numeric entities.
#[inline]
pub fn html_unescape(input: &str) -> String {
    unescape_markup_entities(input, true)
}

/// Decodes XML predefined (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`) and numeric entities.
#[inline]
pub fn xml_unescape(input: &str) -> String {
    unescape_markup_entities(input, false)
}

/// Returns the `.bak` sibling backup path for `path`.
pub fn backup_path_for(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_default();
    name.push(".bak");
    path.with_file_name(name)
}

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Builds a unique hidden sibling temporary path `.{filename}.{suffix}.{pid}.{seq}`.
pub fn unique_tmp_path_for(path: &Path, suffix: &str) -> PathBuf {
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut name = OsString::from(".");
    match path.file_name() {
        Some(f) if !f.is_empty() => name.push(f),
        _ => name.push("store"),
    }
    name.push(format!(".{}.{}.{}", suffix, std::process::id(), seq));
    path.with_file_name(name)
}

/// Atomically creates a brand-new (`O_EXCL` / `create_new`) unique sibling temp file.
pub fn create_unique_tmp_file(path: &Path, suffix: &str) -> io::Result<(PathBuf, File)> {
    for _ in 0..32 {
        let tmp_path = unique_tmp_path_for(path, suffix);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique temporary file",
    ))
}

/// Error returned by [`atomic_write_json`] and [`atomic_write_with_backup`].
#[derive(Debug)]
pub enum AtomicJsonWriteError {
    Io(io::Error),
    Json(serde_json::Error),
}

impl From<io::Error> for AtomicJsonWriteError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for AtomicJsonWriteError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

/// Thread-safe transient flag (`Send + Sync + Clone + PartialEq + Eq + Default`)
/// used by stores to remember that records were deleted or stripped in memory and
/// the sibling `.bak` file must be purged on the next save.
///
/// Equality intentionally ignores flag state so stores with identical persisted data
/// still compare equal.
pub struct SyncFlag(AtomicBool);

impl SyncFlag {
    pub const fn new(val: bool) -> Self {
        Self(AtomicBool::new(val))
    }

    #[inline]
    pub fn set(&self) {
        self.0.store(true, Ordering::Release);
    }

    #[inline]
    pub fn clear(&self) {
        self.0.store(false, Ordering::Release);
    }

    #[inline]
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

impl Default for SyncFlag {
    fn default() -> Self {
        Self::new(false)
    }
}

impl Clone for SyncFlag {
    fn clone(&self) -> Self {
        Self::new(self.is_set())
    }
}

impl fmt::Debug for SyncFlag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SyncFlag").field(&self.is_set()).finish()
    }
}

impl PartialEq for SyncFlag {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for SyncFlag {}

/// Reads a file up to `max_bytes`, failing with `InvalidData` if it exceeds the limit.
pub fn read_file_bounded(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds maximum allowed size ({max_bytes} bytes)"),
        ));
    }
    Ok(buf)
}

/// Removes the sibling `.bak` backup file for `path` (ignoring `NotFound`) and syncs its parent dir on Unix.
pub fn purge_backup_file(path: &Path) -> io::Result<()> {
    let bak_path = backup_path_for(path);
    match fs::remove_file(&bak_path) {
        Ok(()) => {
            sync_parent_dir(&bak_path);
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn lock_path_for(path: &Path) -> PathBuf {
    let mut name = OsString::from(".");
    match path.file_name() {
        Some(f) if !f.is_empty() => name.push(f),
        _ => name.push("store"),
    }
    name.push(".lock");
    path.with_file_name(name)
}

/// Lockfiles held (or being acquired) by threads of this process.
static IN_PROCESS_LOCKS: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(Default::default);
static IN_PROCESS_RELEASED: Condvar = Condvar::new();

/// Queues threads of this process on one store. Polling the lockfile alone is unfair: on a slow
/// disk a thread could lose every race until the timeout, and its save was then dropped.
struct InProcessGuard {
    lock_path: PathBuf,
}

impl InProcessGuard {
    fn acquire(lock_path: &Path) -> io::Result<Self> {
        const IN_PROCESS_TIMEOUT: Duration = Duration::from_secs(60);
        let held = IN_PROCESS_LOCKS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (mut held, wait) = IN_PROCESS_RELEASED
            .wait_timeout_while(held, IN_PROCESS_TIMEOUT, |held| held.contains(lock_path))
            .unwrap_or_else(PoisonError::into_inner);
        if wait.timed_out() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "timed out waiting for another save of the same store",
            ));
        }
        held.insert(lock_path.to_path_buf());
        Ok(Self {
            lock_path: lock_path.to_path_buf(),
        })
    }
}

impl Drop for InProcessGuard {
    fn drop(&mut self) {
        IN_PROCESS_LOCKS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.lock_path);
        IN_PROCESS_RELEASED.notify_all();
    }
}

struct LockFileGuard {
    path: PathBuf,
    // Released after `drop` below has removed the lockfile.
    _in_process: InProcessGuard,
}

impl Drop for LockFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn acquire_store_lock(path: &Path) -> io::Result<LockFileGuard> {
    const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
    const STALE_LOCK_AGE: Duration = Duration::from_secs(30);
    let lock_path = lock_path_for(path);
    let in_process = InProcessGuard::acquire(&lock_path)?;
    // Only covers other processes, so it starts once this thread's turn has come.
    let deadline = Instant::now() + LOCK_TIMEOUT;
    let mut backoff_ms = 1u64;

    let mut perm_retries = 0u32;
    loop {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut file) => {
                let _ = writeln!(file, "{}", std::process::id());
                return Ok(LockFileGuard {
                    path: lock_path,
                    _in_process: in_process,
                });
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                if let Ok(meta) = fs::metadata(&lock_path) {
                    if let Ok(modified) = meta.modified() {
                        if SystemTime::now()
                            .duration_since(modified)
                            .is_ok_and(|age| age > STALE_LOCK_AGE)
                        {
                            let _ = fs::remove_file(&lock_path);
                            continue;
                        }
                    }
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "timed out acquiring store lockfile",
                    ));
                }
                std::thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(10);
            }
            // On Windows, opening a lockfile with `create_new` while a sibling thread/process
            // has just unlinked it returns ERROR_ACCESS_DENIED (5) or ERROR_SHARING_VIOLATION (32)
            // during the brief delete-pending window.
            Err(err)
                if cfg!(windows)
                    && (err.kind() == io::ErrorKind::PermissionDenied
                        || matches!(err.raw_os_error(), Some(5 | 32)))
                    && Instant::now() < deadline
                    && (lock_path.exists() || perm_retries < 25) =>
            {
                perm_retries = perm_retries.saturating_add(1);
                std::thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = (backoff_ms * 2).min(10);
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) {}

fn rename_with_retry(src: &Path, dst: &Path) -> io::Result<()> {
    let mut last_err = None;
    for attempt in 0..5u32 {
        match fs::rename(src, dst) {
            Ok(()) => return Ok(()),
            Err(err)
                if attempt < 4
                    && (err.kind() == io::ErrorKind::PermissionDenied
                        || matches!(err.raw_os_error(), Some(5 | 32))) =>
            {
                last_err = Some(err);
                std::thread::sleep(Duration::from_millis(5 * u64::from(attempt + 1)));
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("rename failed")))
}

fn atomic_write_json_impl<T: Serialize>(
    path: &Path,
    value: &T,
    pretty: bool,
    with_backup: bool,
    purge_backup: bool,
) -> Result<(), AtomicJsonWriteError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let _lock = acquire_store_lock(path)?;

    let (tmp_path, tmp_file) = create_unique_tmp_file(path, "tmp")?;
    let write_res: Result<(), AtomicJsonWriteError> = (|| {
        let mut writer = BufWriter::with_capacity(64 * 1024, tmp_file);
        if pretty {
            serde_json::to_writer_pretty(&mut writer, value)?;
        } else {
            serde_json::to_writer(&mut writer, value)?;
        }
        writer.flush()?;
        writer
            .into_inner()
            .map_err(|e| e.into_error())?
            .sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if with_backup && !purge_backup && path.exists() {
        let bak_path = backup_path_for(path);
        let bak_tmp_path = unique_tmp_path_for(path, "bak.tmp");
        let staged = if fs::hard_link(path, &bak_tmp_path).is_ok() {
            true
        } else if fs::copy(path, &bak_tmp_path).is_ok() {
            if let Ok(f) = OpenOptions::new().write(true).open(&bak_tmp_path) {
                f.sync_all()?;
            }
            true
        } else {
            false
        };
        if staged {
            let rename_res = rename_with_retry(&bak_tmp_path, &bak_path);
            // Always unlink bak_tmp_path: POSIX rename(2) is a no-op returning Ok(()) when
            // src and dst are hard links to the same inode.
            let _ = fs::remove_file(&bak_tmp_path);
            if let Err(err) = rename_res {
                let _ = fs::remove_file(&tmp_path);
                return Err(err.into());
            }
            sync_parent_dir(&bak_path);
        }
    }

    if let Err(err) = rename_with_retry(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    sync_parent_dir(path);

    if purge_backup {
        purge_backup_file(path)?;
    }
    Ok(())
}

/// Atomically writes `value` as JSON (buffered + `sync_all` + sibling rename) without `.bak`.
pub fn atomic_write_json<T: Serialize>(
    path: &Path,
    value: &T,
    pretty: bool,
) -> Result<(), AtomicJsonWriteError> {
    atomic_write_json_impl(path, value, pretty, false, false)
}

/// Atomically writes `value` as JSON while safely rotating the prior primary file into `.bak`.
pub fn atomic_write_with_backup<T: Serialize>(
    path: &Path,
    value: &T,
    pretty: bool,
) -> Result<(), AtomicJsonWriteError> {
    atomic_write_json_impl(path, value, pretty, true, false)
}

/// Atomically writes `value` as JSON without creating a `.bak` and purges any existing `.bak`
/// after the new primary file is durably renamed into place.
pub fn atomic_write_json_purge_backup<T: Serialize>(
    path: &Path,
    value: &T,
    pretty: bool,
) -> Result<(), AtomicJsonWriteError> {
    atomic_write_json_impl(path, value, pretty, false, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_save_waits_for_slow_save_in_same_process_instead_of_failing() {
        let dir = std::env::temp_dir().join(format!(
            "singularity_store_lock_queue_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");

        let slow_save = acquire_store_lock(&path).unwrap();
        let waiting_path = path.clone();
        let waiting = std::thread::spawn(move || atomic_write_json(&waiting_path, &1u8, false));
        // Longer than the 5 s allowed for a lockfile held by another process.
        std::thread::sleep(Duration::from_millis(5_500));
        assert!(!waiting.is_finished(), "a held store must block other saves");
        drop(slow_save);

        waiting.join().unwrap().expect("queued save must succeed");
        assert_eq!(fs::read_to_string(&path).unwrap(), "1");
        assert!(!lock_path_for(&path).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
