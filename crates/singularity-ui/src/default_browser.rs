//! OS Default Browser registration, status detection, uninstall cleanup, and CLI URL handoff.
//!
//! - **Windows 10/11**: Registers `SingularityBrowser` under `HKCU\Software\RegisteredApplications`,
//!   `HKCU\Software\Clients\StartMenuInternet\SingularityBrowser`, `HKCU\Software\Classes\SingularityURL`,
//!   `HKCU\Software\Classes\SingularityHTML`, and `HKCU\Software\Classes\Applications\singularity.exe`
//!   (zero UAC/admin required), notifies Explorer via `SHChangeNotify(SHCNE_ASSOCCHANGED)`, reads
//!   `UserChoice` (`http`/`https`) to report live default status, and opens Windows Default Apps
//!   directly on Singularity (`ms-settings:defaultapps?registeredAppUser=SingularityBrowser`).
//! - **Linux**: Detects and updates `xdg-settings` for `singularity.desktop`.
//! - **Single-instance external URL handoff**: Parses command-line arguments from both cold launch
//!   (`main.rs`) and warm CEF relaunch (`on_already_running_app_relaunch`) so clicking links in
//!   external apps (Discord, Outlook, VS Code, etc.) opens directly in Singularity Browser.

use serde::Serialize;

use std::collections::VecDeque;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const WINDOWS_APP_REG_NAME: &str = singularity_channel::APP_REG_NAME;
pub const WINDOWS_PROG_ID_URL: &str = singularity_channel::PROG_ID_URL;
pub const WINDOWS_PROG_ID_HTML: &str = singularity_channel::PROG_ID_HTML;
pub const WINDOWS_PROG_ID_PDF: &str = singularity_channel::PROG_ID_PDF;
pub const WINDOWS_CAPABILITIES_SUBKEY: &str = singularity_channel::CAPABILITIES_SUBKEY;

pub const SUPPORTED_URL_PROTOCOLS: &[&str] = &[
    "http",
    "https",
    "ftp",
    "mailto",
    "read",
    "webcal",
    "singularity",
];

pub const SUPPORTED_HTML_FILE_EXTENSIONS: &[&str] = &[
    ".htm", ".html", ".shtml", ".xht", ".xhtm", ".xhtml", ".mht", ".mhtm", ".mhtml", ".svg",
    ".svgz", ".webp", ".avif", ".xml",
];

pub const SUPPORTED_PDF_FILE_EXTENSIONS: &[&str] = &[".pdf"];

pub const SUPPORTED_FILE_EXTENSIONS: &[&str] = &[
    ".htm", ".html", ".shtml", ".xht", ".xhtm", ".xhtml", ".mht", ".mhtm", ".mhtml", ".svg",
    ".svgz", ".webp", ".avif", ".xml", ".pdf",
];

/// File extensions that Singularity accepts when launched directly from the OS shell
/// (Explorer double-click, "Open with Singularity", or CLI argument).
/// Non-browser/system files (`.ini`, `.exe`, `.bat`, `/etc/passwd`, etc.) remain rejected.
pub const ALLOWED_LOCAL_BROWSER_FILE_EXTENSIONS: &[&str] = &[
    ".htm", ".html", ".shtml", ".xht", ".xhtm", ".xhtml", ".mht", ".mhtm", ".mhtml", ".svg",
    ".svgz", ".webp", ".avif", ".xml", ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico",
];

pub const SUPPORTED_MIME_ASSOCIATIONS: &[(&str, &str)] = &[
    ("text/html", WINDOWS_PROG_ID_HTML),
    ("application/xhtml+xml", WINDOWS_PROG_ID_HTML),
    ("image/svg+xml", WINDOWS_PROG_ID_HTML),
    ("image/webp", WINDOWS_PROG_ID_HTML),
    ("image/avif", WINDOWS_PROG_ID_HTML),
    ("application/pdf", WINDOWS_PROG_ID_PDF),
];

#[derive(Debug, Clone, Serialize)]
pub struct DefaultBrowserStatus {
    pub is_default: bool,
    pub http_default: bool,
    pub https_default: bool,
    pub html_default: bool,
    pub pdf_default: bool,
    pub all_defaults_set: bool,
    pub registered: bool,
    pub registered_protocols_count: usize,
    pub registered_extensions_count: usize,
    pub current_prog_id: String,
    pub platform: &'static str,
}

/// Tokenizes a Windows/POSIX command-line string into argv-like tokens, respecting double-quoted
/// segments and escaped quotes (`\"`). Used by CEF's `on_already_running_app_relaunch`.
pub fn tokenize_command_line(cmdline: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = cmdline.chars().peekable();
    let mut has_token = false;

    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let mut slashes = 1usize;
                while let Some(&'\\') = chars.peek() {
                    chars.next();
                    slashes += 1;
                }
                if let Some(&'"') = chars.peek() {
                    for _ in 0..(slashes / 2) {
                        cur.push('\\');
                    }
                    if slashes % 2 == 1 {
                        chars.next();
                        cur.push('"');
                    }
                } else {
                    for _ in 0..slashes {
                        cur.push('\\');
                    }
                }
                has_token = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    out.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            other => {
                cur.push(other);
                has_token = true;
            }
        }
    }
    if has_token {
        out.push(cur);
    }
    out
}

/// Validates a safe `singularity://settings` or `singularity://settings/<section>` URL
/// (rejecting bare trailing slashes, control characters, and non-ASCII/special section characters).
pub fn is_safe_singularity_settings_url(raw: &str) -> bool {
    const SETTINGS_PREFIX: &str = "singularity://settings/";
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("singularity://settings") {
        return true;
    }
    trimmed.len() > SETTINGS_PREFIX.len()
        && trimmed.len() <= 64
        && trimmed
            .as_bytes()
            .get(..SETTINGS_PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(SETTINGS_PREFIX.as_bytes()))
        && trimmed.as_bytes()[SETTINGS_PREFIX.len()..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates a URL passed via OS default-browser invocation or CLI positional arguments:
/// strictly allows `http://`, `https://` (with a non-empty host and zero whitespace/control chars)
/// or safe `singularity://settings*` internal pages.
pub fn is_safe_cli_launch_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 8192
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_ascii_whitespace())
    {
        return false;
    }
    if is_safe_singularity_settings_url(trimmed) {
        return true;
    }
    crate::server::parse_http_url_authority(trimmed).is_ok()
}

pub(crate) fn has_allowed_local_browser_file_extension(path_str: &str) -> bool {
    let stripped = path_str.strip_prefix(r"\\?\").unwrap_or(path_str);
    let clean = stripped
        .split(['?', '#'])
        .next()
        .unwrap_or(stripped)
        .trim_end_matches(['/', '\\']);
    let file_name = clean.rsplit(['/', '\\']).next().unwrap_or("");
    let Some(dot_idx) = file_name.rfind('.') else {
        return false;
    };
    let ext = &file_name[dot_idx..];
    ALLOWED_LOCAL_BROWSER_FILE_EXTENSIONS
        .iter()
        .any(|allowed| ext.eq_ignore_ascii_case(allowed))
}

fn percent_decode_utf8_strict(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            let b = ((hi << 4) | lo) as u8;
            if b == 0 || b < 0x20 || b == 0x7F {
                return None;
            }
            out.push(b);
            i += 3;
        } else {
            if bytes[i] == 0 || bytes[i] < 0x20 || bytes[i] == 0x7F {
                return None;
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn encode_local_path_to_file_url(path_str: &str) -> Option<String> {
    let normalized = path_str.replace('\\', "/");
    let b = normalized.as_bytes();
    let is_win_drive = b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b[2] == b'/';
    let is_unix_abs = normalized.starts_with('/') && !normalized.starts_with("//");
    if !is_win_drive && !is_unix_abs {
        return None;
    }
    let mut out = String::with_capacity(normalized.len() + 16);
    if is_win_drive {
        out.push_str("file:///");
        out.push((b[0] as char).to_ascii_uppercase());
        out.push(':');
        for &ch in &normalized.as_bytes()[2..] {
            if ch.is_ascii_alphanumeric() || matches!(ch, b'/' | b'-' | b'_' | b'.' | b'~') {
                out.push(ch as char);
            } else {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push('%');
                out.push(HEX[(ch >> 4) as usize] as char);
                out.push(HEX[(ch & 0x0F) as usize] as char);
            }
        }
    } else {
        out.push_str("file://");
        for &ch in normalized.as_bytes() {
            if ch.is_ascii_alphanumeric() || matches!(ch, b'/' | b'-' | b'_' | b'.' | b'~') {
                out.push(ch as char);
            } else {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push('%');
                out.push(HEX[(ch >> 4) as usize] as char);
                out.push(HEX[(ch & 0x0F) as usize] as char);
            }
        }
    }
    Some(out)
}

fn validate_local_os_path_syntax(path_str: &str) -> Option<String> {
    let trimmed = path_str.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return None;
    }
    // Strip Windows extended-length local drive prefix `\\?\C:\...` FIRST (rejecting UNC
    // `\\?\UNC\...`) so the `?` in `\\?\` is not rejected by the illegal-filename-char check below.
    let clean = if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        let rb = rest.as_bytes();
        if rb.len() >= 3
            && rb[0].is_ascii_alphabetic()
            && rb[1] == b':'
            && (rb[2] == b'\\' || rb[2] == b'/')
        {
            rest
        } else {
            return None;
        }
    } else {
        trimmed
    };
    if clean.bytes().any(|b| {
        b < 0x20
            || b == 0x7F
            || matches!(b, b'"' | b'*' | b'?' | b'<' | b'>' | b'|')
    }) {
        return None;
    }
    if clean.starts_with(r"\\") || clean.starts_with("//") {
        return None;
    }
    let normalized = clean.replace('\\', "/");
    let nb = normalized.as_bytes();
    let is_win_drive = nb.len() >= 3
        && nb[0].is_ascii_alphabetic()
        && nb[1] == b':'
        && nb[2] == b'/';
    let is_unix_abs = normalized.starts_with('/') && !normalized.starts_with("//");
    if !is_win_drive && !is_unix_abs {
        return None;
    }
    // Reject traversal (`..`) and Windows Alternate Data Streams (`:` after drive letter)
    let tail = if is_win_drive {
        &normalized[3..]
    } else {
        &normalized[1..]
    };
    if tail.is_empty() || tail.contains(':') {
        return None;
    }
    for seg in tail.split('/') {
        if seg == ".." {
            return None;
        }
    }
    Some(normalized)
}

/// Decodes a strict local `file:///` URL (optionally carrying `?query` / `#fragment`) into an OS
/// `PathBuf`. Rejects UNC shares (`file://host/...`, `file:////...`), traversal (`..`), NUL/control
/// bytes, and Windows Alternate Data Streams.
pub fn decode_cli_local_file_url_to_path(raw_url: &str) -> Option<PathBuf> {
    let trimmed = raw_url.trim();
    if trimmed.len() < 9 || trimmed.len() > 4096 {
        return None;
    }
    if !trimmed
        .as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"file:///"))
    {
        return None;
    }
    let after = &trimmed[8..];
    if after.is_empty() || after.starts_with('/') || after.starts_with('\\') {
        return None;
    }
    let path_part = after.split(['?', '#']).next().unwrap_or("");
    if path_part.is_empty() {
        return None;
    }
    let decoded = percent_decode_utf8_strict(path_part)?;
    let db = decoded.as_bytes();
    let is_win_drive = db.len() >= 3
        && db[0].is_ascii_alphabetic()
        && db[1] == b':'
        && (db[2] == b'/' || db[2] == b'\\');
    let os_path = if is_win_drive {
        let valid = validate_local_os_path_syntax(&decoded)?;
        #[cfg(target_os = "windows")]
        {
            PathBuf::from(valid.replace('/', r"\"))
        }
        #[cfg(not(target_os = "windows"))]
        {
            PathBuf::from(valid)
        }
    } else {
        let unix_candidate = format!("/{}", decoded);
        let valid = validate_local_os_path_syntax(&unix_candidate)?;
        PathBuf::from(valid)
    };
    Some(os_path)
}

/// Normalizes an OS-passed local browser file argument (either an absolute local file path such as
/// `C:\Users\Alice\page.html` or a local `file:///C:/Users/Alice/page.html` URI) into a canonical
/// `file:///...` URL, strictly allowlisting browser document/media extensions and rejecting UNC
/// shares, traversal, Alternate Data Streams, and non-browser/system files (e.g. `.ini`, `/etc/passwd`).
pub fn normalize_cli_local_browser_file_arg(raw: &str) -> Option<String> {
    normalize_cli_local_browser_file_arg_with_cwd(raw, None)
}

pub fn normalize_cli_local_browser_file_arg_with_cwd(
    raw: &str,
    cwd: Option<&Path>,
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return None;
    }
    // Case 1: Explicit `file:///` URI (must have an allowlisted browser extension)
    if trimmed
        .as_bytes()
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"file:"))
    {
        let path = decode_cli_local_file_url_to_path(trimmed)?;
        let path_str = path.to_string_lossy();
        if !has_allowed_local_browser_file_extension(&path_str) {
            return None;
        }
        return encode_local_path_to_file_url(&path_str);
    }
    // Reject any other explicit URL scheme (e.g. `javascript:`, `data:`, `http:`, `ftp:`)
    let tb = trimmed.as_bytes();
    let looks_like_win_drive = tb.len() >= 3
        && tb[0].is_ascii_alphabetic()
        && tb[1] == b':'
        && (tb[2] == b'\\' || tb[2] == b'/');
    if !looks_like_win_drive && trimmed.contains("://") {
        return None;
    }
    if !looks_like_win_drive {
        if let Some((prefix, _)) = trimmed.split_once(':') {
            if !prefix.is_empty()
                && prefix.as_bytes()[0].is_ascii_alphabetic()
                && prefix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            {
                return None;
            }
        }
    }

    // Case 2: Absolute local OS path
    if let Some(valid_norm) = validate_local_os_path_syntax(trimmed) {
        if !has_allowed_local_browser_file_extension(&valid_norm) {
            return None;
        }
        return encode_local_path_to_file_url(&valid_norm);
    }

    // Case 3: Relative path resolved against explicit `cwd` (only when it exists as a regular file)
    if let Some(base_dir) = cwd {
        if !trimmed.starts_with('-')
            && !trimmed.starts_with(r"\\")
            && !trimmed.starts_with("//")
            && has_allowed_local_browser_file_extension(trimmed)
        {
            let joined = base_dir.join(trimmed);
            if joined.is_file() {
                if let Ok(canon) = std::fs::canonicalize(&joined) {
                    let canon_str = canon.to_string_lossy();
                    if let Some(valid_norm) = validate_local_os_path_syntax(&canon_str) {
                        if has_allowed_local_browser_file_extension(&valid_norm) {
                            return encode_local_path_to_file_url(&valid_norm);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Extracts a clean display filename (e.g. `index.html`) from a local `file:///` URL.
pub fn display_filename_for_local_file_url(url: &str) -> Option<String> {
    let path = decode_cli_local_file_url_to_path(url)?;
    let name = path.file_name()?.to_string_lossy().trim().to_string();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

#[derive(Debug, Clone)]
struct AuthorizedLocalFileEntry {
    file_key: String,
    dir_key: String,
}

const MAX_AUTHORIZED_LOCAL_FILES: usize = 128;

fn authorized_local_files_store() -> &'static Mutex<VecDeque<AuthorizedLocalFileEntry>> {
    static STORE: OnceLock<Mutex<VecDeque<AuthorizedLocalFileEntry>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn is_symlink_or_junction(meta: &std::fs::Metadata) -> bool {
    // On Windows, `FileType::is_symlink()` detects both symlinks (`IO_REPARSE_TAG_SYMLINK`)
    // and NTFS mount points/junctions (`IO_REPARSE_TAG_MOUNT_POINT`) without rejecting
    // OneDrive cloud placeholder reparse points (`IO_REPARSE_TAG_CLOUD*`).
    meta.file_type().is_symlink()
}

fn is_unc_canonical_path(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s.starts_with(r"\\?\UNC\")
        || s.starts_with(r"\\.\")
        || (s.starts_with(r"\\") && !s.starts_with(r"\\?\"))
        || s.starts_with("//")
}

fn normalize_path_compare_key(p: &Path) -> String {
    let raw = p.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let slashed = stripped.replace('\\', "/");
    #[cfg(target_os = "windows")]
    {
        slashed.to_ascii_lowercase()
    }
    #[cfg(not(target_os = "windows"))]
    {
        slashed
    }
}

fn canonicalize_regular_non_symlink_local_file(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir => return None,
            Component::Prefix(pref) => {
                if !matches!(
                    pref.kind(),
                    std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)
                ) {
                    return None;
                }
            }
            Component::Normal(seg) if seg.to_string_lossy().contains(':') => return None,
            _ => {}
        }
    }
    for anc in path.ancestors() {
        if anc.as_os_str().is_empty() || anc.parent().is_none() {
            break;
        }
        let meta = std::fs::symlink_metadata(anc).ok()?;
        if is_symlink_or_junction(&meta) {
            return None;
        }
    }
    let meta = std::fs::symlink_metadata(path).ok()?;
    if is_symlink_or_junction(&meta) || !meta.is_file() {
        return None;
    }
    let canon = std::fs::canonicalize(path).ok()?;
    if is_unc_canonical_path(&canon) {
        return None;
    }
    Some(canon)
}

/// Validates and registers a local browser document (`.html`, `.pdf`, `.svg`, `.webp`, etc.)
/// passed via a trusted OS entry point (Explorer double-click / CLI cold launch / CEF relaunch).
/// Returns the canonical `file:///...` URL on success, or `None` if the path is missing,
/// disallowed, a symlink/junction, or a UNC share.
pub fn authorize_local_browser_file_url(raw_arg_or_url: &str) -> Option<String> {
    let normalized_url = normalize_cli_local_browser_file_arg(raw_arg_or_url)?;
    let raw_path = decode_cli_local_file_url_to_path(&normalized_url)?;
    let canon_file = canonicalize_regular_non_symlink_local_file(&raw_path)?;
    let canon_str = canon_file.to_string_lossy();
    let valid_norm = validate_local_os_path_syntax(&canon_str)?;
    if !has_allowed_local_browser_file_extension(&valid_norm) {
        return None;
    }
    let canon_dir = canon_file.parent()?.to_path_buf();
    let canonical_url = encode_local_path_to_file_url(&valid_norm)?;
    let file_key = normalize_path_compare_key(&canon_file);
    let dir_key = normalize_path_compare_key(&canon_dir);

    if let Ok(mut guard) = authorized_local_files_store().lock() {
        if let Some(pos) = guard.iter().position(|e| e.file_key == file_key) {
            guard.remove(pos);
        }
        while guard.len() >= MAX_AUTHORIZED_LOCAL_FILES {
            guard.pop_front();
        }
        guard.push_back(AuthorizedLocalFileEntry { file_key, dir_key });
    }
    Some(canonical_url)
}

fn path_is_inside_dir_key(file_key: &str, dir_key: &str) -> bool {
    let base = dir_key.trim_end_matches('/');
    if base.is_empty() {
        return false;
    }
    file_key.len() > base.len() + 1
        && file_key.starts_with(base)
        && file_key.as_bytes().get(base.len()) == Some(&b'/')
}

/// Returns `true` only if `url` is a local `file:///` document explicitly authorized by an OS
/// launch (or another allowlisted browser document inside that authorized file's directory).
pub fn is_authorized_local_file_document_url(url: &str) -> bool {
    let Some(raw_path) = decode_cli_local_file_url_to_path(url) else {
        return false;
    };
    let Some(canon_file) = canonicalize_regular_non_symlink_local_file(&raw_path) else {
        return false;
    };
    let canon_str = canon_file.to_string_lossy();
    if !has_allowed_local_browser_file_extension(&canon_str) {
        return false;
    }
    let file_key = normalize_path_compare_key(&canon_file);
    let Ok(guard) = authorized_local_files_store().lock() else {
        return false;
    };
    guard.iter().any(|entry| {
        entry.file_key == file_key || path_is_inside_dir_key(&file_key, &entry.dir_key)
    })
}

/// Returns `true` only if `url` resolves to an explicitly authorized local file OR a regular
/// non-symlink file inside an authorized local file's parent directory subtree (used to keep
/// local-document assets exempted from network-level VPN kill-switch blocking).
pub fn is_any_authorized_local_file_path_url(url: &str) -> bool {
    let Some(raw_path) = decode_cli_local_file_url_to_path(url) else {
        return false;
    };
    let Some(canon_file) = canonicalize_regular_non_symlink_local_file(&raw_path) else {
        return false;
    };
    let file_key = normalize_path_compare_key(&canon_file);
    let Ok(guard) = authorized_local_files_store().lock() else {
        return false;
    };
    guard.iter().any(|entry| {
        entry.file_key == file_key || path_is_inside_dir_key(&file_key, &entry.dir_key)
    })
}

/// Returns `true` only if `subresource_url` is a local `file:///` asset (CSS/JS/image/font/etc.)
/// requested by an already-authorized local `file:///` document AND residing strictly inside the
/// same authorized parent directory subtree (no traversal, no symlinks, no UNC).
pub fn is_authorized_local_file_subresource_url(
    subresource_url: &str,
    frame_or_first_party_url: &str,
) -> bool {
    let Some(frame_path) = decode_cli_local_file_url_to_path(frame_or_first_party_url) else {
        return false;
    };
    let Some(canon_frame) = canonicalize_regular_non_symlink_local_file(&frame_path) else {
        return false;
    };
    let Some(res_path) = decode_cli_local_file_url_to_path(subresource_url) else {
        return false;
    };
    let Some(canon_res) = canonicalize_regular_non_symlink_local_file(&res_path) else {
        return false;
    };
    let frame_key = normalize_path_compare_key(&canon_frame);
    let res_key = normalize_path_compare_key(&canon_res);
    let Ok(guard) = authorized_local_files_store().lock() else {
        return false;
    };
    guard.iter().any(|entry| {
        let frame_ok =
            entry.file_key == frame_key || path_is_inside_dir_key(&frame_key, &entry.dir_key);
        let res_ok = entry.file_key == res_key || path_is_inside_dir_key(&res_key, &entry.dir_key);
        frame_ok && res_ok
    })
}

/// Extracts safe external URLs (`http://`, `https://`, safe `singularity://settings*`, or
/// allowlisted OS-launched local browser files such as `.html`, `.pdf`, `.svg`, `.webp`) from
/// positional CLI arguments, skipping program name (`args[0]`), flags, and flag values.
pub fn extract_positional_launch_urls(args: &[String]) -> Vec<String> {
    extract_positional_launch_urls_with_cwd(args, None)
}

pub fn extract_positional_launch_urls_with_cwd(
    args: &[String],
    cwd: Option<&Path>,
) -> Vec<String> {
    const VALUE_FLAGS: &[&str] = &[
        "--wait-pid",
        "--detach-handoff",
        "--restore-session",
        "--smoke-log",
        "--smoke-cef-log",
        "--smoke-profile",
        "--roaming-dir",
        "--cef-log",
        "--type",
        "--user-data-dir",
        "--lang",
    ];
    let mut urls = Vec::new();
    let mut after_double_dash = false;
    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].trim();
        if !after_double_dash {
            if arg == "--" {
                after_double_dash = true;
                i += 1;
                continue;
            }
            if VALUE_FLAGS.contains(&arg) {
                i = i.saturating_add(2);
                continue;
            }
            if arg.starts_with('-') {
                i += 1;
                continue;
            }
        }
        let resolved = if is_safe_cli_launch_url(arg) {
            Some(arg.to_string())
        } else {
            normalize_cli_local_browser_file_arg_with_cwd(arg, cwd)
        };
        if let Some(u) = resolved {
            if !urls.iter().any(|existing| existing == &u) {
                urls.push(u);
                if urls.len() >= 32 {
                    break;
                }
            }
        }
        i += 1;
    }
    urls
}

/// Parses a raw relaunch command line (from CEF `on_already_running_app_relaunch`) into
/// `(urls_to_open, force_new_window)`.
pub fn parse_command_line_launch_urls(cmdline: &str) -> (Vec<String>, bool) {
    parse_command_line_launch_urls_with_cwd(cmdline, None)
}

pub fn parse_command_line_launch_urls_with_cwd(
    cmdline: &str,
    cwd: Option<&Path>,
) -> (Vec<String>, bool) {
    let tokens = tokenize_command_line(cmdline);
    let mut force_new_window = false;
    for tok in tokens.iter().skip(1) {
        if tok == "--" {
            break;
        }
        if tok == "--new-window" {
            force_new_window = true;
        }
    }
    let urls = extract_positional_launch_urls_with_cwd(&tokens, cwd);
    (urls, force_new_window)
}

#[cfg(target_os = "windows")]
mod win_impl {
    use super::*;
    use crate::common::to_wide_null as to_wide;
    use std::path::{Path, PathBuf};

    type Hkey = *mut core::ffi::c_void;
    const HKEY_CURRENT_USER: Hkey = 0x8000_0001usize as Hkey;
    const KEY_READ: u32 = 0x20019;
    const KEY_WRITE: u32 = 0x20006;
    const REG_OPTION_NON_VOLATILE: u32 = 0;
    const REG_SZ: u32 = 1;
    const REG_DWORD: u32 = 4;
    const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;
    const SHCNF_IDLIST: u32 = 0x0000;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegCreateKeyExW(
            hkey: Hkey,
            lp_sub_key: *const u16,
            reserved: u32,
            lp_class: *const u16,
            dw_options: u32,
            sam_desired: u32,
            lp_security_attributes: *const core::ffi::c_void,
            phk_result: *mut Hkey,
            lpdw_disposition: *mut u32,
        ) -> i32;
        fn RegOpenKeyExW(
            hkey: Hkey,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut Hkey,
        ) -> i32;
        fn RegSetValueExW(
            hkey: Hkey,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: Hkey,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegDeleteValueW(hkey: Hkey, lp_value_name: *const u16) -> i32;
        fn RegDeleteTreeW(hkey: Hkey, lp_sub_key: *const u16) -> i32;
        fn RegCloseKey(hkey: Hkey) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHChangeNotify(
            w_event_id: i32,
            u_flags: u32,
            dw_item1: *const core::ffi::c_void,
            dw_item2: *const core::ffi::c_void,
        );
        fn ShellExecuteW(
            hwnd: *mut core::ffi::c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    struct RegKeyGuard(Hkey);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    fn set_reg_sz(subkey: &str, value_name: Option<&str>, data: &str) -> bool {
        let Some(subkey) = singularity_channel::registry_key(subkey) else {
            return true;
        };
        let sub_w = to_wide(&subkey);
        let mut hkey: Hkey = core::ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                core::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                core::ptr::null(),
                &mut hkey,
                core::ptr::null_mut(),
            )
        };
        if rc != 0 || hkey.is_null() {
            return false;
        }
        let guard = RegKeyGuard(hkey);
        let name_w = value_name.map(to_wide);
        let data_w = to_wide(&singularity_channel::registry_text(data));
        let Ok(byte_len) = u32::try_from(data_w.len().saturating_mul(2)) else {
            return false;
        };
        let set_rc = unsafe {
            RegSetValueExW(
                guard.0,
                name_w
                    .as_ref()
                    .map_or(core::ptr::null(), |v| v.as_ptr()),
                0,
                REG_SZ,
                data_w.as_ptr() as *const u8,
                byte_len,
            )
        };
        set_rc == 0
    }

    fn set_reg_dword(subkey: &str, value_name: &str, value: u32) -> bool {
        let Some(subkey) = singularity_channel::registry_key(subkey) else {
            return true;
        };
        let sub_w = to_wide(&subkey);
        let mut hkey: Hkey = core::ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                core::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                core::ptr::null(),
                &mut hkey,
                core::ptr::null_mut(),
            )
        };
        if rc != 0 || hkey.is_null() {
            return false;
        }
        let guard = RegKeyGuard(hkey);
        let name_w = to_wide(value_name);
        let bytes = value.to_le_bytes();
        let set_rc = unsafe {
            RegSetValueExW(
                guard.0,
                name_w.as_ptr(),
                0,
                REG_DWORD,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        set_rc == 0
    }

    fn delete_reg_value(subkey: &str, value_name: &str) {
        let Some(subkey) = singularity_channel::registry_key(subkey) else {
            return;
        };
        let sub_w = to_wide(&subkey);
        let mut hkey: Hkey = core::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                KEY_WRITE,
                &mut hkey,
            )
        };
        if rc == 0 && !hkey.is_null() {
            let guard = RegKeyGuard(hkey);
            let val_w = to_wide(value_name);
            unsafe {
                let _ = RegDeleteValueW(guard.0, val_w.as_ptr());
            }
        }
    }

    fn read_reg_dword(subkey: &str, value_name: &str) -> Option<u32> {
        let sub_w = to_wide(subkey);
        let mut hkey: Hkey = core::ptr::null_mut();
        // SAFETY: `sub_w` is null-terminated UTF-16 and `hkey` is valid stack storage.
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                KEY_READ,
                &mut hkey,
            )
        };
        if rc != 0 || hkey.is_null() {
            return None;
        }
        let guard = RegKeyGuard(hkey);
        let name_w = to_wide(value_name);
        let mut reg_type: u32 = 0;
        let mut data: u32 = 0;
        let mut cb_data: u32 = 4;
        // SAFETY: `guard.0` is an open HKCU key, `name_w` is null-terminated UTF-16, and `data` is 4 bytes.
        let q = unsafe {
            RegQueryValueExW(
                guard.0,
                name_w.as_ptr(),
                core::ptr::null_mut(),
                &mut reg_type,
                &mut data as *mut u32 as *mut u8,
                &mut cb_data,
            )
        };
        if q == 0 && reg_type == REG_DWORD && cb_data == 4 {
            Some(data)
        } else {
            None
        }
    }

    fn read_reg_sz_opt(subkey: &str, value_name: Option<&str>) -> Option<String> {
        let sub_w = to_wide(subkey);
        let mut hkey: Hkey = core::ptr::null_mut();
        // SAFETY: `sub_w` is null-terminated UTF-16 and `hkey` is valid stack storage.
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                KEY_READ,
                &mut hkey,
            )
        };
        if rc != 0 || hkey.is_null() {
            return None;
        }
        let guard = RegKeyGuard(hkey);
        let name_w = value_name.map(to_wide);
        let name_ptr = name_w
            .as_ref()
            .map_or(core::ptr::null(), |v| v.as_ptr());
        let mut reg_type: u32 = 0;
        let mut cb_data: u32 = 0;
        // SAFETY: `guard.0` is valid and querying size with null output buffer is documented by Win32.
        let q1 = unsafe {
            RegQueryValueExW(
                guard.0,
                name_ptr,
                core::ptr::null_mut(),
                &mut reg_type,
                core::ptr::null_mut(),
                &mut cb_data,
            )
        };
        if q1 != 0 || cb_data == 0 || cb_data > 8192 {
            return None;
        }
        let u16_len = (cb_data as usize).div_ceil(2);
        let mut buf = vec![0u16; u16_len];
        let mut actual = (buf.len() * 2) as u32;
        // SAFETY: `buf` has capacity `actual` bytes for `RegQueryValueExW`.
        let q2 = unsafe {
            RegQueryValueExW(
                guard.0,
                name_ptr,
                core::ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr() as *mut u8,
                &mut actual,
            )
        };
        if q2 != 0 || (reg_type != REG_SZ && reg_type != 2) {
            return None;
        }
        let actual_u16 = (actual as usize / 2).min(buf.len());
        buf.truncate(actual_u16);
        while buf.last() == Some(&0) {
            buf.pop();
        }
        Some(String::from_utf16_lossy(&buf))
    }

    fn read_reg_sz(subkey: &str, value_name: &str) -> Option<String> {
        read_reg_sz_opt(subkey, Some(value_name))
    }

    fn read_url_assoc_prog_id(scheme: &str) -> String {
        read_reg_sz(
            &format!(
                r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\{scheme}\UserChoiceLatest\ProgId"
            ),
            "ProgId",
        )
        .filter(|s| !s.is_empty())
        .or_else(|| {
            read_reg_sz(
                &format!(
                    r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\{scheme}\UserChoice"
                ),
                "ProgId",
            )
        })
        .unwrap_or_default()
    }

    fn read_file_assoc_prog_id(ext: &str) -> String {
        read_reg_sz(
            &format!(
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{ext}\UserChoiceLatest\ProgId"
            ),
            "ProgId",
        )
        .filter(|s| !s.is_empty())
        .or_else(|| {
            read_reg_sz(
                &format!(
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{ext}\UserChoice"
                ),
                "ProgId",
            )
        })
        .unwrap_or_default()
    }

    fn resolve_exe_and_icon() -> Result<(PathBuf, String), String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Unable to resolve current executable path: {}", e))?;
        let exe_str = exe.to_string_lossy();
        if exe_str.is_empty() || exe_str.contains('"') || exe_str.contains('\0') {
            return Err("Invalid executable path for registry registration.".to_string());
        }
        let icon = exe
            .parent()
            .map(|d| d.join("singularity.ico"))
            .filter(|p| Path::new(p).is_file())
            .map(|p| format!("{},0", p.display()))
            .unwrap_or_else(|| format!("{},0", exe.display()));
        Ok((exe, icon))
    }

    fn register_prog_id(
        prog_id: &str,
        friendly_type: &str,
        icon: &str,
        open_cmd: &str,
        app_desc: &str,
    ) {
        let cls = format!(r"Software\Classes\{}", prog_id);
        let _ = set_reg_sz(&cls, None, friendly_type);
        // Never set "URL Protocol" on a ProgID class — Windows 11's Default Apps browser
        // validator treats a ProgID carrying "URL Protocol" as an invalid URL association,
        // causing the one-click "Set default" button to skip http/https/.html and only set .pdf.
        delete_reg_value(&cls, "URL Protocol");
        let _ = set_reg_sz(&format!(r"{}\DefaultIcon", cls), None, icon);
        let app_key = format!(r"{}\Application", cls);
        let _ = set_reg_sz(&app_key, Some("ApplicationCompany"), "Singularity Browser");
        let _ = set_reg_sz(&app_key, Some("ApplicationName"), "Singularity Browser");
        let _ = set_reg_sz(&app_key, Some("ApplicationDescription"), app_desc);
        let _ = set_reg_sz(&app_key, Some("ApplicationIcon"), icon);
        let _ = set_reg_sz(&app_key, Some("AppUserModelId"), "Singularity.Browser");
        let _ = set_reg_sz(&format!(r"{}\shell\open\command", cls), None, open_cmd);
    }

    const REGISTRATION_SCHEMA_VERSION: u32 = 2;
    static DEFAULT_BROWSER_REGISTERED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    pub fn register_default_browser_capabilities() -> Result<(), String> {
        use std::sync::atomic::Ordering;
        if DEFAULT_BROWSER_REGISTERED.load(Ordering::Acquire) {
            return Ok(());
        }
        let (exe, icon) = resolve_exe_and_icon()?;
        let exe_quoted = format!("\"{}\"", exe.display());
        let open_cmd = format!("\"{}\" -- \"%1\"", exe.display());
        let app_desc = "Privacy-hardened Pure Chromium browser with built-in uBlock Shield, encrypted Vault, and Mullvad VPN.";
        let client_root = format!(
            r"Software\Clients\StartMenuInternet\{}",
            WINDOWS_APP_REG_NAME
        );
        let cap_key = WINDOWS_CAPABILITIES_SUBKEY;

        // Fast idempotency check: skip all HKCU writes and SHChangeNotify when the current
        // executable path, icon, and registration schema version already match on disk.
        let already_current = read_reg_sz(r"Software\RegisteredApplications", WINDOWS_APP_REG_NAME)
            .as_deref()
            == Some(cap_key)
            && read_reg_dword(cap_key, "RegistrationVersion") == Some(REGISTRATION_SCHEMA_VERSION)
            && read_reg_sz_opt(
                &format!(r"Software\Classes\{}\shell\open\command", WINDOWS_PROG_ID_HTML),
                None,
            )
            .as_deref()
                == Some(open_cmd.as_str())
            && read_reg_sz(cap_key, "ApplicationIcon").as_deref() == Some(icon.as_str());
        if already_current {
            let _ = DEFAULT_BROWSER_REGISTERED.compare_exchange(
                false,
                true,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            return Ok(());
        }

        if DEFAULT_BROWSER_REGISTERED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }

        // 1. RegisteredApplications entry so Windows Settings → Default apps discovers Singularity
        if !set_reg_sz(
            r"Software\RegisteredApplications",
            Some(WINDOWS_APP_REG_NAME),
            cap_key,
        ) {
            DEFAULT_BROWSER_REGISTERED.store(false, Ordering::Release);
            return Err("Failed writing HKCU\\Software\\RegisteredApplications.".to_string());
        }

        // 2. StartMenuInternet client + InstallInfo + Capabilities (Chromium/Edge parity)
        let _ = set_reg_sz(&client_root, None, "Singularity Browser");
        let _ = set_reg_sz(&format!(r"{}\DefaultIcon", client_root), None, &icon);
        // Bare quoted executable path (matching Chrome/Edge/Brave StartMenuInternet registration).
        let _ = set_reg_sz(
            &format!(r"{}\shell\open\command", client_root),
            None,
            &exe_quoted,
        );
        let install_info = format!(r"{}\InstallInfo", client_root);
        let _ = set_reg_dword(&install_info, "IconsVisible", 1);
        let _ = set_reg_sz(&install_info, Some("ReinstallCommand"), &exe_quoted);
        let _ = set_reg_sz(&install_info, Some("ShowIconsCommand"), &exe_quoted);
        let _ = set_reg_sz(&install_info, Some("HideIconsCommand"), &exe_quoted);

        let _ = set_reg_sz(cap_key, Some("ApplicationCompany"), "Singularity Browser");
        let _ = set_reg_sz(cap_key, Some("ApplicationName"), "Singularity Browser");
        let _ = set_reg_sz(cap_key, Some("ApplicationDescription"), app_desc);
        let _ = set_reg_sz(cap_key, Some("ApplicationIcon"), &icon);
        let _ = set_reg_dword(cap_key, "Hidden", 0);
        let _ = set_reg_sz(
            &format!(r"{}\Startmenu", cap_key),
            Some("StartMenuInternet"),
            WINDOWS_APP_REG_NAME,
        );

        // Map all browser URL protocols (http, https, ftp, mailto, read, webcal, singularity)
        // to the unified HTML ProgID (`SingularityHTML`), matching Chromium (`ChromeHTML`) and
        // Edge (`MSEdgeHTM`) so Windows 11's one-click "Set default" applies every browser setting.
        let url_assoc_key = format!(r"{}\URLAssociations", cap_key);
        for proto in SUPPORTED_URL_PROTOCOLS {
            let _ = set_reg_sz(&url_assoc_key, Some(proto), WINDOWS_PROG_ID_HTML);
        }

        let file_assoc_key = format!(r"{}\FileAssociations", cap_key);
        for ext in SUPPORTED_HTML_FILE_EXTENSIONS {
            let _ = set_reg_sz(&file_assoc_key, Some(ext), WINDOWS_PROG_ID_HTML);
            let _ = set_reg_sz(
                &format!(r"Software\Classes\{}\OpenWithProgids", ext),
                Some(WINDOWS_PROG_ID_HTML),
                "",
            );
        }
        for ext in SUPPORTED_PDF_FILE_EXTENSIONS {
            let _ = set_reg_sz(&file_assoc_key, Some(ext), WINDOWS_PROG_ID_PDF);
            let owp = format!(r"Software\Classes\{}\OpenWithProgids", ext);
            let _ = set_reg_sz(&owp, Some(WINDOWS_PROG_ID_PDF), "");
            // Clean up legacy faulty `.pdf -> SingularityHTML` entry from older versions.
            delete_reg_value(&owp, WINDOWS_PROG_ID_HTML);
        }

        let mime_assoc_key = format!(r"{}\MIMEAssociations", cap_key);
        for (mime, prog_id) in SUPPORTED_MIME_ASSOCIATIONS {
            let _ = set_reg_sz(&mime_assoc_key, Some(mime), prog_id);
        }

        // 3. Dedicated ProgIDs: SingularityHTML (web & HTML), SingularityPDF (PDF), and
        // legacy-compatible SingularityURL (cleaned of bogus "URL Protocol" for upgrades).
        register_prog_id(
            WINDOWS_PROG_ID_HTML,
            "Singularity HTML Document",
            &icon,
            &open_cmd,
            app_desc,
        );
        register_prog_id(
            WINDOWS_PROG_ID_PDF,
            "Singularity PDF Document",
            &icon,
            &open_cmd,
            app_desc,
        );
        register_prog_id(
            WINDOWS_PROG_ID_URL,
            "Singularity URL",
            &icon,
            &open_cmd,
            app_desc,
        );

        // Register `singularity:` custom URI scheme so external `singularity://settings` links launch cleanly.
        let _ = set_reg_sz(
            r"Software\Classes\singularity",
            None,
            "URL:Singularity Protocol",
        );
        let _ = set_reg_sz(r"Software\Classes\singularity", Some("URL Protocol"), "");
        let _ = set_reg_sz(r"Software\Classes\singularity\DefaultIcon", None, &icon);
        let _ = set_reg_sz(
            r"Software\Classes\singularity\shell\open\command",
            None,
            &open_cmd,
        );

        // 4. Applications\singularity.exe & App Paths entries for "Open with" & Windows 11 Settings
        let app_cls = r"Software\Classes\Applications\singularity.exe";
        let _ = set_reg_sz(app_cls, Some("FriendlyAppName"), "Singularity Browser");
        let _ = set_reg_sz(&format!(r"{}\DefaultIcon", app_cls), None, &icon);
        let app_meta = format!(r"{}\Application", app_cls);
        let _ = set_reg_sz(&app_meta, Some("ApplicationCompany"), "Singularity Browser");
        let _ = set_reg_sz(&app_meta, Some("ApplicationName"), "Singularity Browser");
        let _ = set_reg_sz(&app_meta, Some("ApplicationDescription"), app_desc);
        let _ = set_reg_sz(&app_meta, Some("ApplicationIcon"), &icon);
        let _ = set_reg_sz(&app_meta, Some("AppUserModelId"), "Singularity.Browser");
        let _ = set_reg_sz(&format!(r"{}\shell\open\command", app_cls), None, &open_cmd);
        let supp_key = format!(r"{}\SupportedTypes", app_cls);
        for ext in SUPPORTED_FILE_EXTENSIONS {
            let _ = set_reg_sz(&supp_key, Some(ext), "");
        }

        let app_paths = r"Software\Microsoft\Windows\CurrentVersion\App Paths\singularity.exe";
        let _ = set_reg_sz(app_paths, None, &exe.display().to_string());
        if let Some(dir) = exe.parent() {
            let _ = set_reg_sz(app_paths, Some("Path"), &dir.display().to_string());
        }

        let _ = set_reg_dword(cap_key, "RegistrationVersion", REGISTRATION_SCHEMA_VERSION);

        // 5. Notify Windows Shell immediately so Default Apps reflects Singularity without restart
        // SAFETY: `SHChangeNotify` with `SHCNE_ASSOCCHANGED | SHCNF_IDLIST` takes null item pointers.
        unsafe {
            SHChangeNotify(
                SHCNE_ASSOCCHANGED,
                SHCNF_IDLIST,
                core::ptr::null(),
                core::ptr::null(),
            );
        }
        Ok(())
    }

    pub fn unregister_default_browser_capabilities() {
        DEFAULT_BROWSER_REGISTERED.store(false, std::sync::atomic::Ordering::Release);
        delete_reg_value(r"Software\RegisteredApplications", WINDOWS_APP_REG_NAME);
        for ext in SUPPORTED_HTML_FILE_EXTENSIONS {
            delete_reg_value(
                &format!(r"Software\Classes\{}\OpenWithProgids", ext),
                WINDOWS_PROG_ID_HTML,
            );
        }
        for ext in SUPPORTED_PDF_FILE_EXTENSIONS {
            let owp = format!(r"Software\Classes\{}\OpenWithProgids", ext);
            delete_reg_value(&owp, WINDOWS_PROG_ID_PDF);
            delete_reg_value(&owp, WINDOWS_PROG_ID_HTML);
        }
        unsafe {
            for tree in [
                r"Software\Clients\StartMenuInternet\SingularityBrowser",
                r"Software\Classes\SingularityURL",
                r"Software\Classes\SingularityHTML",
                r"Software\Classes\SingularityPDF",
                r"Software\Classes\singularity",
                r"Software\Classes\Applications\singularity.exe",
                r"Software\Microsoft\Windows\CurrentVersion\App Paths\singularity.exe",
            ] {
                let Some(tree) = singularity_channel::registry_key(tree) else {
                    continue;
                };
                let w = to_wide(&tree);
                let _ = RegDeleteTreeW(HKEY_CURRENT_USER, w.as_ptr());
            }
            SHChangeNotify(
                SHCNE_ASSOCCHANGED,
                SHCNF_IDLIST,
                core::ptr::null(),
                core::ptr::null(),
            );
        }
    }

    pub fn check_default_browser_status() -> DefaultBrowserStatus {
        let https_prog = read_url_assoc_prog_id("https");
        let http_prog = read_url_assoc_prog_id("http");
        let html_prog = read_file_assoc_prog_id(".html");
        let pdf_prog = read_file_assoc_prog_id(".pdf");
        let registered = read_reg_sz(r"Software\RegisteredApplications", WINDOWS_APP_REG_NAME)
            .is_some_and(|v| !v.is_empty());

        let is_ours = |prog: &str| {
            prog.eq_ignore_ascii_case(WINDOWS_PROG_ID_URL)
                || prog.eq_ignore_ascii_case(WINDOWS_PROG_ID_HTML)
                || prog.eq_ignore_ascii_case(WINDOWS_PROG_ID_PDF)
                || prog.eq_ignore_ascii_case(WINDOWS_APP_REG_NAME)
        };
        let https_default = is_ours(&https_prog);
        let http_default = is_ours(&http_prog);
        let html_default = is_ours(&html_prog);
        let pdf_default = is_ours(&pdf_prog);
        let is_default = https_default && http_default;
        let all_defaults_set = is_default && html_default && pdf_default;

        DefaultBrowserStatus {
            is_default,
            http_default,
            https_default,
            html_default,
            pdf_default,
            all_defaults_set,
            registered,
            registered_protocols_count: SUPPORTED_URL_PROTOCOLS.len(),
            registered_extensions_count: SUPPORTED_FILE_EXTENSIONS.len(),
            current_prog_id: if !https_prog.is_empty() {
                https_prog
            } else {
                http_prog
            },
            platform: "windows",
        }
    }

    pub fn request_set_default_browser() -> Result<DefaultBrowserStatus, String> {
        register_default_browser_capabilities()?;
        // Allow Windows Shell to flush the SHCNE_ASSOCCHANGED registry refresh before opening
        // Default Apps so the one-click "Set default" banner sees all updated capabilities.
        std::thread::sleep(std::time::Duration::from_millis(150));
        // Deep-link directly to Singularity Browser in Windows 11 Default Apps (one-click "Set default"),
        // falling back to the main Default Apps page on older Windows 10 builds.
        let deep_uri = format!(
            "ms-settings:defaultapps?registeredAppUser={}",
            WINDOWS_APP_REG_NAME
        );
        let op = to_wide("open");
        let uri_w = to_wide(&deep_uri);
        let res = unsafe {
            ShellExecuteW(
                core::ptr::null_mut(),
                op.as_ptr(),
                uri_w.as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                1,
            )
        };
        if res <= 32 {
            let fallback_w = to_wide("ms-settings:defaultapps");
            let res2 = unsafe {
                ShellExecuteW(
                    core::ptr::null_mut(),
                    op.as_ptr(),
                    fallback_w.as_ptr(),
                    core::ptr::null(),
                    core::ptr::null(),
                    1,
                )
            };
            if res2 <= 32 {
                return Err(format!(
                    "Unable to open Windows Default Apps settings (code {}).",
                    res2
                ));
            }
        }
        Ok(check_default_browser_status())
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use std::process::Command;

    pub fn register_default_browser_capabilities() -> Result<(), String> {
        Ok(())
    }

    pub fn unregister_default_browser_capabilities() {}

    pub fn check_default_browser_status() -> DefaultBrowserStatus {
        let current = Command::new("xdg-settings")
            .args(["get", "default-web-browser"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        let is_ours = current == "singularity.desktop";
        DefaultBrowserStatus {
            is_default: is_ours,
            http_default: is_ours,
            https_default: is_ours,
            html_default: is_ours,
            pdf_default: is_ours,
            all_defaults_set: is_ours,
            registered: true,
            registered_protocols_count: SUPPORTED_URL_PROTOCOLS.len(),
            registered_extensions_count: SUPPORTED_FILE_EXTENSIONS.len(),
            current_prog_id: current,
            platform: "linux",
        }
    }

    pub fn request_set_default_browser() -> Result<DefaultBrowserStatus, String> {
        let out = Command::new("xdg-settings")
            .args(["set", "default-web-browser", "singularity.desktop"])
            .output()
            .map_err(|e| format!("xdg-settings unavailable: {}", e))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() {
                "Failed to set singularity.desktop as default browser.".to_string()
            } else {
                err
            });
        }
        Ok(check_default_browser_status())
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod other_impl {
    use super::*;

    pub fn register_default_browser_capabilities() -> Result<(), String> {
        Ok(())
    }

    pub fn unregister_default_browser_capabilities() {}

    pub fn check_default_browser_status() -> DefaultBrowserStatus {
        DefaultBrowserStatus {
            is_default: false,
            http_default: false,
            https_default: false,
            html_default: false,
            pdf_default: false,
            all_defaults_set: false,
            registered: false,
            registered_protocols_count: SUPPORTED_URL_PROTOCOLS.len(),
            registered_extensions_count: SUPPORTED_FILE_EXTENSIONS.len(),
            current_prog_id: String::new(),
            platform: std::env::consts::OS,
        }
    }

    pub fn request_set_default_browser() -> Result<DefaultBrowserStatus, String> {
        Err("Setting default browser is not supported on this platform yet.".to_string())
    }
}

#[cfg(target_os = "windows")]
pub use win_impl::{
    check_default_browser_status, register_default_browser_capabilities,
    request_set_default_browser, unregister_default_browser_capabilities,
};

#[cfg(target_os = "linux")]
pub use linux_impl::{
    check_default_browser_status, register_default_browser_capabilities,
    request_set_default_browser, unregister_default_browser_capabilities,
};

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub use other_impl::{
    check_default_browser_status, register_default_browser_capabilities,
    request_set_default_browser, unregister_default_browser_capabilities,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tokenize_and_parse_relaunch_command_line_urls() {
        let cmd = r#""C:\Users\Alice\AppData\Local\Programs\Singularity\singularity.exe" -- "https://github.com/MyMasha/Singularity?tab=readme" "http://example.com/test""#;
        let (urls, new_win) = parse_command_line_launch_urls(cmd);
        assert!(!new_win);
        assert_eq!(
            urls,
            vec![
                "https://github.com/MyMasha/Singularity?tab=readme".to_string(),
                "http://example.com/test".to_string(),
            ]
        );

        // Flags and dangerous schemes (`file://`, `javascript:`) must be skipped cleanly
        let cmd_mixed = r#""C:\Singularity\singularity.exe" --new-window --wait-pid 1234 file:///C:/Windows/win.ini javascript:alert(1) https://singularity.example/ok singularity://settings/general"#;
        let (urls2, new_win2) = parse_command_line_launch_urls(cmd_mixed);
        assert!(new_win2);
        assert_eq!(
            urls2,
            vec![
                "https://singularity.example/ok".to_string(),
                "singularity://settings/general".to_string(),
            ]
        );

        // Plain relaunch with no URLs returns empty vec so a fresh window opens
        let (urls3, new_win3) =
            parse_command_line_launch_urls(r#""C:\Singularity\singularity.exe""#);
        assert!(urls3.is_empty());
        assert!(!new_win3);
    }

    #[test]
    fn test_default_browser_status_returns_valid_structure() {
        let st = check_default_browser_status();
        assert!(!st.platform.is_empty());
        assert_eq!(st.registered_protocols_count, SUPPORTED_URL_PROTOCOLS.len());
        assert_eq!(
            st.registered_extensions_count,
            SUPPORTED_FILE_EXTENSIONS.len()
        );
        assert!(SUPPORTED_URL_PROTOCOLS.contains(&"http"));
        assert!(SUPPORTED_URL_PROTOCOLS.contains(&"https"));
        assert!(SUPPORTED_URL_PROTOCOLS.contains(&"ftp"));
        assert!(SUPPORTED_URL_PROTOCOLS.contains(&"mailto"));
        assert!(SUPPORTED_URL_PROTOCOLS.contains(&"read"));
        assert!(SUPPORTED_HTML_FILE_EXTENSIONS.contains(&".html"));
        assert!(SUPPORTED_HTML_FILE_EXTENSIONS.contains(&".mhtml"));
        assert!(SUPPORTED_HTML_FILE_EXTENSIONS.contains(&".svg"));
        assert!(SUPPORTED_HTML_FILE_EXTENSIONS.contains(&".webp"));
        assert!(SUPPORTED_HTML_FILE_EXTENSIONS.contains(&".avif"));
        assert!(SUPPORTED_PDF_FILE_EXTENSIONS.contains(&".pdf"));
        assert!(!SUPPORTED_HTML_FILE_EXTENSIONS.contains(&".pdf"));
        if st.is_default {
            assert!(st.http_default && st.https_default);
        }
    }

    #[test]
    fn test_cli_launch_url_validation_rejects_empty_host_whitespace_and_bare_settings_slash() {
        assert!(is_safe_cli_launch_url("https://example.com/path?a=1"));
        assert!(is_safe_cli_launch_url("http://localhost:8080/"));
        assert!(is_safe_cli_launch_url("singularity://settings"));
        assert!(is_safe_cli_launch_url("singularity://settings/privacy_shield"));

        for bad in [
            "",
            "https://",
            "https:///path",
            "http://?q=1",
            "https://example.com/a b",
            "singularity://settings/",
            "singularity://settings/../evil",
            "javascript:alert(1)",
            "file:///etc/passwd",
        ] {
            assert!(
                !is_safe_cli_launch_url(bad),
                "expected is_safe_cli_launch_url to reject {:?}",
                bad
            );
        }
    }

    #[test]
    fn test_parse_command_line_accepts_local_browser_files_and_rejects_unsafe_paths() {
        let cmd_win = r#""C:\Users\Alice\AppData\Local\Programs\Singularity\singularity.exe" -- "C:\Users\Alice\Desktop\My Report (é).html" "D:\docs\manual.pdf" "C:\art\icon.svg""#;
        let (urls, new_win) = parse_command_line_launch_urls(cmd_win);
        assert!(!new_win);
        assert_eq!(
            urls,
            vec![
                "file:///C:/Users/Alice/Desktop/My%20Report%20%28%C3%A9%29.html".to_string(),
                "file:///D:/docs/manual.pdf".to_string(),
                "file:///C:/art/icon.svg".to_string(),
            ]
        );
        assert_eq!(
            display_filename_for_local_file_url(&urls[0]).as_deref(),
            Some("My Report (é).html")
        );

        let cmd_unsafe = r#""C:\Singularity\singularity.exe" -- "\\server\share\page.html" "\\?\UNC\server\share\page.html" "\\?\C:\foo\bad?.html" "C:\foo\..\bar\page.html" "C:\foo\page.html:stream" "C:\Windows\System32\cmd.exe" "file://evil.example/a.html" "file:///C:/Windows/win.ini" "/etc/passwd""#;
        let (bad_urls, _) = parse_command_line_launch_urls(cmd_unsafe);
        assert!(
            bad_urls.is_empty(),
            "unsafe local paths must be rejected, got {:?}",
            bad_urls
        );
        assert_eq!(
            validate_local_os_path_syntax(r"\\?\C:\Users\Alice\Desktop\page.html").as_deref(),
            Some("C:/Users/Alice/Desktop/page.html")
        );
        assert!(has_allowed_local_browser_file_extension(
            r"\\?\C:\Users\Alice\Desktop\page.html"
        ));
        assert!(validate_local_os_path_syntax(r"\\?\UNC\server\share\page.html").is_none());
        assert!(validate_local_os_path_syntax(r"\\?\C:\Users\Alice\bad?.html").is_none());
    }

    #[test]
    fn test_authorize_local_browser_file_enforces_same_dir_and_rejects_escape_and_symlinks() {
        let unique = format!(
            "singularity_local_file_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let root = std::env::temp_dir().join(unique);
        let site_dir = root.join("site");
        let assets_dir = site_dir.join("assets");
        let sibling_dir = root.join("secret");
        std::fs::create_dir_all(&assets_dir).expect("create assets_dir");
        std::fs::create_dir_all(&sibling_dir).expect("create sibling_dir");

        let index_html = site_dir.join("index.html");
        let style_css = assets_dir.join("style.css");
        let sibling_secret = sibling_dir.join("token.txt");
        let parent_html = root.join("outside.html");
        std::fs::write(&index_html, "<h1>Hello</h1>").expect("write index.html");
        std::fs::write(&style_css, "body { color: white; }").expect("write style.css");
        std::fs::write(&sibling_secret, "SECRET").expect("write token.txt");
        std::fs::write(&parent_html, "<h1>Outside</h1>").expect("write outside.html");

        let auth_url = authorize_local_browser_file_url(&index_html.to_string_lossy())
            .expect("index.html should authorize");
        assert!(auth_url.starts_with("file:///"));
        assert!(is_authorized_local_file_document_url(&auth_url));
        assert!(is_any_authorized_local_file_path_url(&auth_url));

        let css_url = encode_local_path_to_file_url(&style_css.to_string_lossy()).expect("css url");
        assert!(is_authorized_local_file_subresource_url(
            &css_url, &auth_url
        ));
        assert!(is_any_authorized_local_file_path_url(&css_url));

        // Web origin must NEVER be allowed to load local file subresources
        assert!(!is_authorized_local_file_subresource_url(
            &css_url,
            "https://evil.example/page.html"
        ));

        // Sibling & parent directory escapes must be rejected
        let secret_url =
            encode_local_path_to_file_url(&sibling_secret.to_string_lossy()).expect("secret url");
        let outside_url =
            encode_local_path_to_file_url(&parent_html.to_string_lossy()).expect("outside url");
        assert!(!is_authorized_local_file_subresource_url(
            &secret_url,
            &auth_url
        ));
        assert!(!is_authorized_local_file_document_url(&outside_url));
        assert!(!is_any_authorized_local_file_path_url(&secret_url));

        #[cfg(unix)]
        {
            let link_html = site_dir.join("symlink.html");
            std::os::unix::fs::symlink(&parent_html, &link_html).expect("create symlink");
            assert!(
                authorize_local_browser_file_url(&link_html.to_string_lossy()).is_none(),
                "symlink must not be authorized"
            );
            let link_url =
                encode_local_path_to_file_url(&link_html.to_string_lossy()).expect("link url");
            assert!(!is_authorized_local_file_document_url(&link_url));
            assert!(!is_authorized_local_file_subresource_url(
                &link_url, &auth_url
            ));
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
