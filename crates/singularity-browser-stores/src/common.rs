//! Shared pure-Rust helpers for `singularity-browser-stores` and downstream
//! crates (`singularity-omnibox`): ASCII case-insensitive matching, UTC civil
//! calendar conversion, crash-safe atomic JSON persistence with `.bak` staging,
//! HTML/XML entity escaping/unescaping, hex nibbles, and tracking-parameter detection.

use serde::Serialize;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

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

fn atomic_write_json_impl<T: Serialize>(
    path: &Path,
    value: &T,
    pretty: bool,
    with_backup: bool,
) -> Result<(), AtomicJsonWriteError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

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

    if with_backup && path.exists() {
        let bak_path = backup_path_for(path);
        let bak_tmp_path = unique_tmp_path_for(path, "bak.tmp");
        let staged =
            fs::hard_link(path, &bak_tmp_path).is_ok() || fs::copy(path, &bak_tmp_path).is_ok();
        if staged {
            let _ = fs::rename(&bak_tmp_path, &bak_path);
        }
        // Always unlink bak_tmp_path: POSIX rename(2) is a no-op returning Ok(()) when
        // src and dst are hard links to the same inode (e.g. concurrent saves before primary swap).
        let _ = fs::remove_file(&bak_tmp_path);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

/// Atomically writes `value` as JSON (buffered + `sync_all` + sibling rename) without `.bak`.
pub fn atomic_write_json<T: Serialize>(
    path: &Path,
    value: &T,
    pretty: bool,
) -> Result<(), AtomicJsonWriteError> {
    atomic_write_json_impl(path, value, pretty, false)
}

/// Atomically writes `value` as JSON while safely rotating the prior primary file into `.bak`.
pub fn atomic_write_with_backup<T: Serialize>(
    path: &Path,
    value: &T,
    pretty: bool,
) -> Result<(), AtomicJsonWriteError> {
    atomic_write_json_impl(path, value, pretty, true)
}
