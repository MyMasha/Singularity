//! Download Manager: Concurrency Queue (`max_concurrent`), Pause/Resume/Cancel/Retry,
//! Multi-Segment HTTP `Range` Planner, Constant-Time SHA-256 Verifier, Security Danger Analyzer
//! (Double Extensions, Unicode RLO U+202E, Mixed Downloads, ThreatGuard), Smart Compound Renaming,
//! Template Routing Rules, and Mark-of-the-Web (MOTW `Zone.Identifier` / `user.xdg.origin.url`).

use crate::net_util::{
    contains_ascii_ci, ends_with_ascii_ci, host_ends_in_ipv4_number, host_is_or_subdomain,
    is_non_global_ip as is_disallowed_download_ip, normalize_host_cow, parse_non_canonical_ipv4,
    starts_with_ascii_ci, to_ascii_lowercase_cow, validate_url_authority,
};
use crate::tabs::wildcard_match;
use crate::threat_guard::{ThreatGuard, ThreatVerdict};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::OnceLock;

/// Lifecycle state of a download item in [`DownloadManager`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DownloadState {
    Queued,
    InProgress,
    Paused,
    Completed,
    Failed { reason: String },
    Canceled,
    BlockedDanger { reason: String },
}

/// High-level file category used for smart routing and UI organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DownloadCategory {
    Documents,
    Images,
    Audio,
    Video,
    Archives,
    Executables,
    Code,
    Other,
}

impl DownloadCategory {
    pub const fn as_folder_name(self) -> &'static str {
        match self {
            DownloadCategory::Documents => "documents",
            DownloadCategory::Images => "images",
            DownloadCategory::Audio => "audio",
            DownloadCategory::Video => "video",
            DownloadCategory::Archives => "archives",
            DownloadCategory::Executables => "executables",
            DownloadCategory::Code => "code",
            DownloadCategory::Other => "other",
        }
    }
}

/// Security classification emitted by [`classify_download_danger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DownloadDangerLevel {
    Safe,
    Uncommon {
        reason: String,
    },
    PotentiallyDangerousExecutable {
        extension: String,
    },
    DangerousDoubleExtension {
        filename: String,
    },
    DangerousUnicodeSpoofing {
        codepoint: String,
    },
    MixedContentDownload {
        page_url: String,
        download_url: String,
    },
    Malicious {
        reason: String,
    },
}

impl DownloadDangerLevel {
    pub fn is_safe(&self) -> bool {
        matches!(self, DownloadDangerLevel::Safe)
    }

    pub fn should_auto_block(&self) -> bool {
        matches!(
            self,
            DownloadDangerLevel::Malicious { .. }
                | DownloadDangerLevel::DangerousUnicodeSpoofing { .. }
        )
    }
}

impl std::fmt::Display for DownloadDangerLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DownloadDangerLevel::Safe => write!(f, "Safe download"),
            DownloadDangerLevel::Uncommon { reason } => {
                write!(f, "Uncommon download: {reason}")
            }
            DownloadDangerLevel::PotentiallyDangerousExecutable { extension } => {
                write!(f, "Potentially dangerous executable file (.{extension})")
            }
            DownloadDangerLevel::DangerousDoubleExtension { filename } => {
                write!(f, "Dangerous double-extension filename ({filename})")
            }
            DownloadDangerLevel::DangerousUnicodeSpoofing { codepoint } => {
                write!(
                    f,
                    "Filename contains bidirectional spoofing character ({codepoint})"
                )
            }
            DownloadDangerLevel::MixedContentDownload { .. } => {
                write!(
                    f,
                    "Insecure mixed-content download over HTTP from an HTTPS page"
                )
            }
            DownloadDangerLevel::Malicious { reason } => {
                write!(f, "Malicious download blocked: {reason}")
            }
        }
    }
}

/// Strategy when a destination filename already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CollisionPolicy {
    AutoRename,
    Overwrite,
    Skip,
    Prompt,
}

/// Automatic routing & smart filename template rule based on category, extension, or source domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadRoutingRule {
    pub id: String,
    pub category: Option<DownloadCategory>,
    pub extension_glob: Option<String>,
    pub source_domain_glob: Option<String>,
    pub target_dir: String,
    pub filename_template: Option<String>,
    pub enabled: bool,
}

impl DownloadRoutingRule {
    pub fn matches(&self, category: DownloadCategory, ext: &str, source_host: &str) -> bool {
        if !self.enabled {
            return false;
        }
        if let Some(cat) = self.category {
            if cat != category {
                return false;
            }
        }
        if let Some(ref ext_glob) = self.extension_glob {
            let pat = to_ascii_lowercase_cow(ext_glob.trim());
            let ext_lower = to_ascii_lowercase_cow(ext.trim());
            if !wildcard_match(&pat, &ext_lower) {
                return false;
            }
        }
        if let Some(ref dom_glob) = self.source_domain_glob {
            let pat = to_ascii_lowercase_cow(dom_glob.trim());
            let host = normalize_host_cow(source_host);
            let matched = if let Some(suffix) = pat.strip_prefix("*.") {
                host_is_or_subdomain(&host, suffix)
            } else if pat.contains('*') || pat.contains('?') {
                wildcard_match(&pat, &host)
            } else {
                host_is_or_subdomain(&host, &pat)
            };
            if !matched {
                return false;
            }
        }
        true
    }
}

/// Inclusive HTTP `Range` byte segment scheduled for parallel download acceleration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadSegmentPlan {
    pub index: usize,
    pub start_byte: u64,
    pub end_byte: u64,
    pub range_header: String,
}

impl DownloadSegmentPlan {
    pub fn byte_len(&self) -> u64 {
        if self.end_byte < self.start_byte {
            return 0;
        }
        self.end_byte.saturating_sub(self.start_byte).saturating_add(1)
    }
}

fn default_download_percent() -> i32 {
    -1
}

/// Complete record of a managed download item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadRecord {
    pub id: u64,
    pub url: String,
    pub referring_page_url: Option<String>,
    pub filename: String,
    pub destination_path: String,
    pub mime_type: Option<String>,
    pub category: DownloadCategory,
    pub danger_level: DownloadDangerLevel,
    pub state: DownloadState,
    pub total_bytes: Option<u64>,
    pub received_bytes: u64,
    pub expected_sha256: Option<String>,
    pub segments: Vec<DownloadSegmentPlan>,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
    pub retry_count: u32,
    #[serde(default)]
    pub cef_download_id: Option<u32>,
    #[serde(default)]
    pub speed_bps: u64,
    #[serde(default = "default_download_percent")]
    pub percent: i32,
    #[serde(default)]
    pub auto_open: bool,
    #[serde(default, skip_serializing)]
    pub ephemeral_private: bool,
}

/// Result returned by [`write_mark_of_the_web`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MotwWriteOutcome {
    WindowsZoneIdentifierAds(String),
    LinuxXattrApplied,
    SidecarZoneIdentifierFallback(String),
}

const COMPOUND_EXTENSIONS: &[&str] = &[
    ".tar.gz",
    ".tar.xz",
    ".tar.bz2",
    ".tar.zst",
    ".tar.lz4",
    ".tar.lz",
    ".tar.br",
    ".user.js",
    ".d.ts",
];

/// Comprehensive deny-list of executable, script host, installer, disk image, and Windows
/// shell / NTLM-leak extensions blocked from direct shell open and auto-open.
pub const DANGEROUS_EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe",
    "msi",
    "msp",
    "bat",
    "cmd",
    "scr",
    "pif",
    "com",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "ps1",
    "psm1",
    "hta",
    "lnk",
    "reg",
    "dll",
    "cpl",
    "jar",
    "appimage",
    "desktop",
    "command",
    "app",
    "sh",
    "bash",
    "deb",
    "rpm",
    "dmg",
    "pkg",
    "apk",
    "iso",
    "img",
    // Additional Windows executable / script / NTLM-leak shell vectors:
    "url",
    "scf",
    "chm",
    "msc",
    "inf",
    "msix",
    "msixbundle",
    "appx",
    "appinstaller",
    "vhd",
    "vhdx",
    "cab",
    "library-ms",
    "searchconnector-ms",
    "settingcontent-ms",
    "jnlp",
    "sct",
    "wsc",
    "ws",
    "vb",
    "py",
    "pyw",
    "diagcab",
    "website",
    "ps2",
    "psd1",
    "ps1xml",
    "msh",
    "msh1",
    "msh2",
    "mshxml",
    "msh1xml",
    "msh2xml",
    "gadget",
    "application",
    "ade",
    "adp",
    "bas",
    "crt",
    "der",
    "hlp",
    "ins",
    "isp",
    "its",
    "mad",
    "maf",
    "mag",
    "mam",
    "maq",
    "mar",
    "mas",
    "mat",
    "mau",
    "mav",
    "maw",
    "mda",
    "mdb",
    "mde",
    "mdt",
    "mdw",
    "mdz",
    "ops",
    "pcd",
    "plg",
    "prf",
    "prg",
    "pst",
    "shb",
    "shs",
    "vsmacros",
    "vsw",
    "xnk",
    "contact",
    "group",
];

/// Strict allowlist of passive document, image, audio, and video extensions permitted for
/// automatic post-download opening (`auto_open` / `auto_open_safe_extensions`).
pub const SAFE_AUTO_OPEN_EXTENSIONS: &[&str] = &[
    "pdf", "txt", "md", "csv", "json", "rtf", "png", "jpg", "jpeg", "gif", "webp", "bmp", "avif",
    "ico", "mp4", "webm", "mkv", "mov", "avi", "mp3", "wav", "flac", "ogg", "m4a", "aac", "opus",
];

fn dangerous_extensions_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| DANGEROUS_EXECUTABLE_EXTENSIONS.iter().copied().collect())
}

#[inline]
fn is_dangerous_ext_clean(clean: &str) -> bool {
    if clean.is_empty() {
        return true;
    }
    if !clean.is_ascii() || clean.len() > 24 {
        return false;
    }
    let set = dangerous_extensions_set();
    if !clean.bytes().any(|b| b.is_ascii_uppercase()) {
        return set.contains(clean);
    }
    let mut buf = [0u8; 24];
    for (dst, &b) in buf.iter_mut().zip(clean.as_bytes()) {
        *dst = b.to_ascii_lowercase();
    }
    std::str::from_utf8(&buf[..clean.len()])
        .ok()
        .is_some_and(|lower| set.contains(lower))
}

fn extract_clean_file_extension_ref(path_or_name: &str) -> Option<&str> {
    let base = path_or_name
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches(|c: char| c == '.' || c.is_ascii_whitespace());
    if base.is_empty() {
        return None;
    }
    let (stem, ext_raw) = base.rsplit_once('.')?;
    if stem.trim().is_empty() {
        return None;
    }
    let ext = ext_raw.trim();
    if ext.is_empty()
        || ext.len() > 24
        || !ext
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    Some(ext)
}

/// Extracts a normalized lowercase file extension from a filename or path (handling trailing
/// dots/spaces and hyphenated Windows shell extensions like `library-ms` / `searchConnector-ms`).
pub fn extract_clean_file_extension(path_or_name: &str) -> Option<String> {
    extract_clean_file_extension_ref(path_or_name).map(str::to_ascii_lowercase)
}

/// Returns `true` if `ext` (with or without leading `.`) is on the dangerous executable / NTLM-leak deny-list.
pub fn is_dangerous_download_extension(ext: &str) -> bool {
    let clean = ext
        .trim()
        .trim_start_matches('.')
        .trim_end_matches(|c: char| c == '.' || c.is_ascii_whitespace());
    is_dangerous_ext_clean(clean)
}

/// Returns `true` ONLY if `ext` is on the strict passive-media/document allowlist for `auto_open`.
pub fn is_safe_auto_open_extension(ext: &str) -> bool {
    let clean = ext
        .trim()
        .trim_start_matches('.')
        .trim_end_matches(|c: char| c == '.' || c.is_ascii_whitespace());
    if clean.is_empty() || clean.len() > 24 || is_dangerous_ext_clean(clean) {
        return false;
    }
    SAFE_AUTO_OPEN_EXTENSIONS
        .iter()
        .any(|&allowed| clean.eq_ignore_ascii_case(allowed))
}

/// Returns `true` ONLY if `path_or_name` has no bidi spoofing, passes filename danger checks,
/// and has an extension strictly inside [`SAFE_AUTO_OPEN_EXTENSIONS`].
pub fn is_safe_auto_open_filename(path_or_name: &str) -> bool {
    let base = path_or_name
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    if base.is_empty() || !classify_filename_danger(base).is_safe() {
        return false;
    }
    extract_clean_file_extension_ref(base).is_some_and(is_safe_auto_open_extension)
}

/// Returns `true` if directly opening `path_or_name` via OS shell (`ShellExecuteW("open", ...)`)
/// must be blocked (bidi spoofing, missing/invalid extension, or dangerous executable/NTLM extension).
pub fn is_blocked_open_download_path(path_or_name: &str) -> bool {
    let base = path_or_name
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    if base.is_empty() || !classify_filename_danger(base).is_safe() {
        return true;
    }
    extract_clean_file_extension_ref(base).is_none_or(is_dangerous_ext_clean)
}

/// Validates that a tracked download destination path is a safe absolute local drive path with
/// no UNC/device prefixes, no `..` traversal, no alternate data streams (`:`), and no control bytes.
pub fn is_safe_download_destination_path(raw_path: &str) -> bool {
    let trimmed = raw_path.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed
            .chars()
            .any(|c| c.is_control() || c == '"' || is_bidi_spoofing_char(c))
        || trimmed.starts_with("\\\\")
        || trimmed.starts_with("//")
        || trimmed.starts_with("\\/")
        || trimmed.starts_with("/\\")
    {
        return false;
    }
    if trimmed.split(['/', '\\']).any(|seg| seg.trim() == "..") {
        return false;
    }
    let path = Path::new(trimmed);
    let is_unix_rooted = trimmed.starts_with('/');
    if !path.is_absolute() && !is_unix_rooted {
        return false;
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir => return false,
            Component::Prefix(pref) if !matches!(pref.kind(), Prefix::Disk(_)) => return false,
            Component::Normal(seg) if seg.to_string_lossy().contains(':') => return false,
            _ => {}
        }
    }
    true
}

const BENIGN_DECOY_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg",
    "png", "gif", "webp", "svg", "mp3", "mp4", "wav", "avi", "mkv", "zip", "rar", "7z",
];

/// Splits a filename into `(stem, extension)` while preserving compound extensions
/// such as `.tar.gz`, `.tar.xz`, `.tar.bz2`, `.tar.zst`, `.user.js`, `.d.ts`.
pub fn split_compound_filename(filename: &str) -> (&str, &str) {
    for &compound in COMPOUND_EXTENSIONS {
        if filename.len() > compound.len() && ends_with_ascii_ci(filename, compound) {
            let split_at = filename.len() - compound.len();
            return (&filename[..split_at], &filename[split_at..]);
        }
    }
    if let Some(dot) = filename.rfind('.') {
        if dot > 0 && dot + 1 < filename.len() {
            return (&filename[..dot], &filename[dot..]);
        }
    }
    (filename, "")
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    if stem.len() != 3 && stem.len() != 4 {
        return false;
    }
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    RESERVED.iter().any(|&r| stem.eq_ignore_ascii_case(r))
}

fn resolve_safe_routing_target_dir(base_dir: &str, dir: &str) -> Option<PathBuf> {
    use std::path::Component;

    let trimmed = dir.trim();
    let base_trimmed = base_dir.trim();
    if trimmed.is_empty()
        || base_trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || is_bidi_spoofing_char(c))
        || trimmed.starts_with('\\')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/\\")
        || trimmed.split(['/', '\\']).any(|seg| seg.trim() == "..")
    {
        return None;
    }

    let normalize_lexical =
        |p: &Path| -> Option<(Option<std::ffi::OsString>, bool, Vec<std::ffi::OsString>)> {
            let mut prefix = None;
            let mut has_root = false;
            let mut parts = Vec::new();
            for comp in p.components() {
                match comp {
                    Component::Prefix(pre) => {
                        let s = pre.as_os_str().to_string_lossy();
                        if s.starts_with("\\\\") {
                            return None;
                        }
                        prefix = Some(pre.as_os_str().to_os_string());
                    }
                    Component::RootDir => has_root = true,
                    Component::CurDir => {}
                    Component::ParentDir => return None,
                    Component::Normal(seg) => {
                        let seg_s = seg.to_string_lossy();
                        if seg_s.trim() == ".." || seg_s.contains(':') {
                            return None;
                        }
                        parts.push(seg.to_os_string());
                    }
                }
            }
            Some((prefix, has_root, parts))
        };

    let (base_pre, base_root, base_parts) = normalize_lexical(Path::new(base_trimmed))?;
    let (dir_pre, dir_root, dir_parts) = normalize_lexical(Path::new(trimmed))?;

    // Reject Windows drive-relative paths like `C:relative`
    if dir_pre.is_some() && !dir_root {
        return None;
    }

    let candidate: PathBuf = if dir_pre.is_some() || dir_root {
        // Absolute path must be a strict lexical descendant of `base_dir`
        #[cfg(target_os = "windows")]
        let os_seg_eq_ci = |a: &std::ffi::OsStr, b: &std::ffi::OsStr| -> bool {
            a.to_str()
                .zip(b.to_str())
                .map_or(a == b, |(sa, sb)| sa.eq_ignore_ascii_case(sb))
        };
        #[cfg(target_os = "windows")]
        let prefixes_match = match (&dir_pre, &base_pre) {
            (Some(a), Some(b)) => os_seg_eq_ci(a, b),
            (None, None) => true,
            _ => false,
        };
        #[cfg(not(target_os = "windows"))]
        let prefixes_match = dir_pre == base_pre;

        #[cfg(target_os = "windows")]
        let parts_match = dir_parts.len() >= base_parts.len()
            && base_parts
                .iter()
                .zip(dir_parts.iter())
                .all(|(b, d)| os_seg_eq_ci(b, d));
        #[cfg(not(target_os = "windows"))]
        let parts_match = dir_parts.len() >= base_parts.len() && dir_parts.starts_with(&base_parts);

        if !prefixes_match || dir_root != base_root || !parts_match {
            return None;
        }
        PathBuf::from(trimmed)
    } else {
        // Relative path is resolved inside `base_dir`
        let mut out = PathBuf::from(base_trimmed);
        for seg in &dir_parts {
            out.push(seg);
        }
        out
    };

    // If `base_dir` exists on disk, verify symlink-resolved containment on `candidate`
    // or its deepest existing ancestor to defeat symlinked parent escapes (including dangling symlinks).
    if let Ok(canon_base) = std::fs::canonicalize(base_trimmed) {
        let mut check_path = candidate.as_path();
        loop {
            if let Ok(meta) = std::fs::symlink_metadata(check_path) {
                if meta.file_type().is_symlink() {
                    if let Ok(canon_cand) = std::fs::canonicalize(check_path) {
                        if !canon_cand.starts_with(&canon_base) {
                            return None;
                        }
                    } else {
                        // Dangling symlink inside routing path: fail closed
                        return None;
                    }
                }
            }
            if let Ok(canon_cand) = std::fs::canonicalize(check_path) {
                if !canon_cand.starts_with(&canon_base) {
                    return None;
                }
                break;
            }
            match check_path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => check_path = parent,
                _ => break,
            }
        }
    }

    Some(candidate)
}

/// Sanitizes a filename fragment to remove directory traversal, control chars, bidi spoofers,
/// trailing Windows dot/space obfuscation, and reserved Windows device names.
pub fn sanitize_filename_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control()
            || is_bidi_spoofing_char(ch)
            || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim_matches(|c: char| c.is_whitespace() || c == '.');
    if trimmed.is_empty() {
        return "download".to_string();
    }
    if is_windows_reserved_device_name(trimmed) {
        let mut prefixed = String::with_capacity(trimmed.len() + 1);
        prefixed.push('_');
        prefixed.push_str(trimmed);
        return prefixed;
    }
    if trimmed.len() == out.len() {
        out
    } else {
        trimmed.to_string()
    }
}

/// Renders a smart filename template supporting `{name}`, `{stem}`, `{ext}`, `{domain}`, `{date}`, `{category}`.
pub fn render_filename_template(
    template: &str,
    filename: &str,
    domain: &str,
    date_ymd: &str,
    category: DownloadCategory,
) -> String {
    let clean_name = sanitize_filename_component(filename);
    let (stem, ext) = split_compound_filename(&clean_name);
    let clean_domain = sanitize_filename_component(domain);
    let clean_date = sanitize_filename_component(date_ymd);
    let cat = category.as_folder_name();

    const MAX_RENDERED_FILENAME_BYTES: usize = 512;

    let mut rendered =
        String::with_capacity(template.len().saturating_add(clean_name.len()).min(MAX_RENDERED_FILENAME_BYTES));
    let push_bounded = |dst: &mut String, s: &str| {
        if dst.len() >= MAX_RENDERED_FILENAME_BYTES {
            return;
        }
        let avail = MAX_RENDERED_FILENAME_BYTES - dst.len();
        if s.len() <= avail {
            dst.push_str(s);
        } else {
            let mut end = avail;
            while end > 0 && !s.is_char_boundary(end) {
                end -= 1;
            }
            dst.push_str(&s[..end]);
        }
    };
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        push_bounded(&mut rendered, &rest[..open]);
        if rendered.len() >= MAX_RENDERED_FILENAME_BYTES {
            break;
        }
        rest = &rest[open..];
        let matched = if let Some(after) = rest.strip_prefix("{name}") {
            push_bounded(&mut rendered, &clean_name);
            Some(after)
        } else if let Some(after) = rest.strip_prefix("{stem}") {
            push_bounded(&mut rendered, stem);
            Some(after)
        } else if let Some(after) = rest.strip_prefix("{ext}") {
            push_bounded(&mut rendered, ext);
            Some(after)
        } else if let Some(after) = rest.strip_prefix("{domain}") {
            push_bounded(&mut rendered, &clean_domain);
            Some(after)
        } else if let Some(after) = rest.strip_prefix("{date}") {
            push_bounded(&mut rendered, &clean_date);
            Some(after)
        } else if let Some(after) = rest.strip_prefix("{category}") {
            push_bounded(&mut rendered, cat);
            Some(after)
        } else {
            None
        };
        if let Some(after) = matched {
            rest = after;
        } else {
            push_bounded(&mut rendered, "{");
            rest = &rest[1..];
        }
    }
    if rendered.len() < MAX_RENDERED_FILENAME_BYTES {
        push_bounded(&mut rendered, rest);
    }

    sanitize_filename_component(&rendered)
}

enum CollisionOutcome {
    Resolved(String),
    Skipped,
    Exhausted,
}

fn resolve_collision_from_iter<'a, I>(
    desired_name: &str,
    policy: CollisionPolicy,
    existing_iter: I,
) -> CollisionOutcome
where
    I: Iterator<Item = &'a str> + Clone,
{
    // Fast path: zero heap allocation when desired_name does not collide.
    if !existing_iter
        .clone()
        .any(|e| e.eq_ignore_ascii_case(desired_name))
    {
        return CollisionOutcome::Resolved(desired_name.to_string());
    }

    match policy {
        CollisionPolicy::Overwrite | CollisionPolicy::Prompt => {
            CollisionOutcome::Resolved(desired_name.to_string())
        }
        CollisionPolicy::Skip => CollisionOutcome::Skipped,
        CollisionPolicy::AutoRename => {
            use std::fmt::Write as _;

            let (stem, ext) = split_compound_filename(desired_name);
            let stem_lower = stem.to_ascii_lowercase();
            let ext_lower = ext.to_ascii_lowercase();
            let min_len = stem.len().saturating_add(ext.len()).saturating_add(4); // " (1)"
            let existing_lower: HashSet<String> = existing_iter
                .filter(|e| e.len() >= min_len)
                .map(str::to_ascii_lowercase)
                .collect();

            let mut probe = String::with_capacity(
                stem_lower.len().saturating_add(ext_lower.len()).saturating_add(8),
            );
            for n in 1u32..=10_000 {
                probe.clear();
                let _ = write!(&mut probe, "{} ({}){}", stem_lower, n, ext_lower);
                if !existing_lower.contains(&probe) {
                    return CollisionOutcome::Resolved(format!("{} ({}){}", stem, n, ext));
                }
            }
            CollisionOutcome::Exhausted
        }
    }
}

/// Resolves filename collisions while respecting compound extensions (`archive.tar.gz` -> `archive (1).tar.gz`).
pub fn resolve_collision_filename(
    desired_name: &str,
    existing_names: &[String],
    policy: CollisionPolicy,
) -> Option<String> {
    match resolve_collision_from_iter(
        desired_name,
        policy,
        existing_names.iter().map(String::as_str),
    ) {
        CollisionOutcome::Resolved(name) => Some(name),
        CollisionOutcome::Skipped | CollisionOutcome::Exhausted => None,
    }
}

/// Classifies a download into a [`DownloadCategory`] based on compound extension and MIME type.
pub fn classify_category(filename: &str, mime_type: Option<&str>) -> DownloadCategory {
    let (_, ext_with_dot) = split_compound_filename(filename);
    let ext_raw = ext_with_dot.trim_start_matches('.');
    if !ext_raw.is_empty() && ext_raw.is_ascii() && ext_raw.len() <= 16 {
        let mut buf = [0u8; 16];
        for (dst, &b) in buf.iter_mut().zip(ext_raw.as_bytes()) {
            *dst = b.to_ascii_lowercase();
        }
        if let Ok(ext) = std::str::from_utf8(&buf[..ext_raw.len()]) {
            match ext {
                "pdf" | "doc" | "docx" | "odt" | "rtf" | "txt" | "md" | "xls" | "xlsx" | "csv"
                | "ppt" | "pptx" | "epub" => return DownloadCategory::Documents,
                "png" | "jpg" | "jpeg" | "gif" | "webp" | "avif" | "svg" | "bmp" | "ico"
                | "tiff" => return DownloadCategory::Images,
                "mp3" | "flac" | "ogg" | "opus" | "wav" | "aac" | "m4a" => {
                    return DownloadCategory::Audio
                }
                "mp4" | "mkv" | "webm" | "mov" | "avi" | "m4v" => return DownloadCategory::Video,
                "zip" | "tar" | "tar.gz" | "tgz" | "tar.xz" | "tar.bz2" | "tar.zst" | "tar.lz4"
                | "tar.lz" | "tar.br" | "gz" | "xz" | "bz2" | "zst" | "7z" | "rar" => {
                    return DownloadCategory::Archives
                }
                "exe" | "msi" | "appimage" | "deb" | "rpm" | "dmg" | "pkg" | "apk" | "bat"
                | "cmd" | "sh" | "ps1" => return DownloadCategory::Executables,
                "rs" | "py" | "js" | "ts" | "d.ts" | "user.js" | "c" | "cpp" | "h" | "hpp"
                | "go" | "java" | "json" | "toml" | "yaml" | "yml" | "html" | "css" | "sql" => {
                    return DownloadCategory::Code
                }
                _ => {}
            }
        }
    }

    if let Some(mime) = mime_type {
        if starts_with_ascii_ci(mime, "image/") {
            return DownloadCategory::Images;
        }
        if starts_with_ascii_ci(mime, "audio/") {
            return DownloadCategory::Audio;
        }
        if starts_with_ascii_ci(mime, "video/") {
            return DownloadCategory::Video;
        }
        if contains_ascii_ci(mime, "pdf") || starts_with_ascii_ci(mime, "text/plain") {
            return DownloadCategory::Documents;
        }
        if contains_ascii_ci(mime, "zip")
            || contains_ascii_ci(mime, "gzip")
            || contains_ascii_ci(mime, "tar")
        {
            return DownloadCategory::Archives;
        }
    }
    DownloadCategory::Other
}

fn is_bidi_spoofing_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
    )
}

/// Validates a download URL against SSRF and arbitrary-scheme abuse (`file://`, `smb://`,
/// embedded credentials, loopback, RFC 1918 private, CGNAT, and cloud metadata endpoints).
pub fn validate_download_url(raw_url: &str) -> Result<(), String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Invalid or malformed download URL".into());
    }
    let rest = if starts_with_ascii_ci(trimmed, "https://") {
        &trimmed[8..]
    } else if starts_with_ascii_ci(trimmed, "http://") {
        &trimmed[7..]
    } else {
        return Err("Disallowed download URL scheme (only http/https permitted)".to_string());
    };
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    if validate_url_authority(authority).is_err() {
        return Err("Invalid download URL authority or embedded credentials".into());
    }
    let host = normalize_host_cow(trimmed);
    if host.is_empty()
        || host.contains('%')
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return Err(format!("Blocked local/internal download host '{}'", host));
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if is_disallowed_download_ip(ip) {
            return Err(format!("Blocked private/loopback/metadata IP '{}'", ip));
        }
    } else if host.contains(':') {
        return Err(format!("Blocked malformed IPv6 download host '{}'", host));
    } else if let Some(v4) = parse_non_canonical_ipv4(&host) {
        if is_disallowed_download_ip(std::net::IpAddr::V4(v4)) {
            return Err(format!(
                "Blocked obfuscated private/loopback IP '{}' (resolved '{}')",
                host, v4
            ));
        }
        return Err(format!(
            "Blocked non-canonical/obfuscated IPv4 download host '{}'",
            host
        ));
    } else if host_ends_in_ipv4_number(&host) {
        return Err(format!(
            "Blocked malformed/overflowing numeric IPv4 download host '{}'",
            host
        ));
    }
    Ok(())
}

fn classify_filename_extensions(filename: &str) -> DownloadDangerLevel {
    // Double-extension masquerading check (e.g. `report.pdf.exe`, `photo.jpg.vbs`, `evil.exe .`)
    let trimmed_name = filename
        .trim_end_matches(|c: char| c.is_whitespace() || c == '.')
        .trim_start();
    let mut rev_parts = trimmed_name
        .rsplit('.')
        .map(str::trim)
        .filter(|p| !p.is_empty());
    let last_ext = rev_parts.next();
    let second_last = rev_parts.next();
    let has_third = rev_parts.next().is_some();

    if let (Some(final_ext), Some(prev_ext)) = (last_ext, second_last) {
        let is_dangerous_exec = is_dangerous_ext_clean(final_ext);
        if has_third
            && is_dangerous_exec
            && BENIGN_DECOY_EXTENSIONS
                .iter()
                .any(|&b| prev_ext.eq_ignore_ascii_case(b))
        {
            return DownloadDangerLevel::DangerousDoubleExtension {
                filename: filename.to_string(),
            };
        }
        if is_dangerous_exec {
            return DownloadDangerLevel::PotentiallyDangerousExecutable {
                extension: final_ext.to_ascii_lowercase(),
            };
        }
    } else if let Some(only_part) = last_ext {
        // Dot-prefixed executables with empty stem (e.g. `.exe`, `.bat`, `.ps1`, `.lnk`, `..exe`)
        if trimmed_name.starts_with('.') && is_dangerous_ext_clean(only_part) {
            return DownloadDangerLevel::PotentiallyDangerousExecutable {
                extension: only_part.to_ascii_lowercase(),
            };
        }
    }

    DownloadDangerLevel::Safe
}

/// Classifies filename-only security hazards (NUL truncation smuggling, NTFS ADS colons,
/// Unicode bidi spoofing, double-extension masquerading, and dangerous executable/script/
/// NTLM-leak extensions) independent of URL.
pub fn classify_filename_danger(filename: &str) -> DownloadDangerLevel {
    // 0. NUL-byte truncation smuggling (`evil.exe\0.pdf`) & control characters
    if filename.contains('\0') {
        return DownloadDangerLevel::Malicious {
            reason: "Filename contains NUL byte truncation smuggling".into(),
        };
    }

    // 1. NTFS Alternate Data Stream smuggling (`evil.exe:hidden.pdf`, `evil.exe:$DATA`)
    if filename.contains(':') {
        return DownloadDangerLevel::Malicious {
            reason: "Filename contains NTFS Alternate Data Stream colon ':'".into(),
        };
    }

    // 2. Unicode RLO (U+202E) / bidi override spoofing check
    if let Some(ch) = filename.chars().find(|&ch| is_bidi_spoofing_char(ch)) {
        return DownloadDangerLevel::DangerousUnicodeSpoofing {
            codepoint: format!("U+{:04X}", ch as u32),
        };
    }

    // 3 & 4. Double-extension masquerading + dangerous executable / NTLM-leak extension check
    classify_filename_extensions(filename)
}

/// Evaluates download danger across URL (when present), `filename`, AND the actual on-disk
/// `destination_path` basename so empty-URL updates or filename/path mismatches cannot bypass checks.
pub fn classify_download_danger_for_paths(
    filename: &str,
    destination_path: &str,
    download_url: &str,
    referring_page_url: Option<&str>,
    threat_guard: Option<&ThreatGuard>,
) -> DownloadDangerLevel {
    let primary = if !download_url.trim().is_empty() {
        classify_download_danger(filename, download_url, referring_page_url, threat_guard)
    } else {
        classify_filename_danger(filename)
    };
    if !primary.is_safe() {
        return primary;
    }
    let trimmed_dest = destination_path.trim();
    if !trimmed_dest.is_empty() {
        let dest_base = trimmed_dest.rsplit(['/', '\\']).next().unwrap_or("");
        if !dest_base.is_empty() && dest_base != filename {
            let dest_verdict = classify_filename_danger(dest_base);
            if !dest_verdict.is_safe() {
                return dest_verdict;
            }
        }
    }
    DownloadDangerLevel::Safe
}

/// Comprehensive download security analyzer detecting:
/// - Arbitrary-scheme / SSRF download URLs (`file://`, loopback, private/metadata IPs)
/// - Local [`ThreatGuard`] phishing/malware matches
/// - Unicode bidirectional spoofing (including RLO `U+202E`)
/// - Mixed-content insecure downloads (`https://` page triggering `http://` download)
/// - Double-extension masquerading (e.g. `invoice.pdf.exe`, `photo.jpg.scr`)
/// - Potentially dangerous executable / script file extensions
pub fn classify_download_danger(
    filename: &str,
    download_url: &str,
    referring_page_url: Option<&str>,
    threat_guard: Option<&ThreatGuard>,
) -> DownloadDangerLevel {
    // 0. URL scheme and anti-SSRF validation
    if let Err(reason) = validate_download_url(download_url) {
        return DownloadDangerLevel::Malicious { reason };
    }

    // 1. ThreatGuard URL check
    if let Some(guard) = threat_guard {
        match guard.evaluate_url(download_url) {
            ThreatVerdict::Safe => {}
            ThreatVerdict::Malware { matched_rule, source } => {
                return DownloadDangerLevel::Malicious {
                    reason: format!("Matched {} malware signature '{}'", source, matched_rule),
                };
            }
            ThreatVerdict::Phishing { matched_rule, source } => {
                return DownloadDangerLevel::Malicious {
                    reason: format!("Matched {} phishing signature '{}'", source, matched_rule),
                };
            }
            ThreatVerdict::IdnHomograph { suspicious_host, .. } => {
                return DownloadDangerLevel::Malicious {
                    reason: format!("IDN homograph download host '{}'", suspicious_host),
                };
            }
            ThreatVerdict::Typosquat {
                impersonated_domain,
                ..
            } => {
                return DownloadDangerLevel::Uncommon {
                    reason: format!("Download originates from typosquat of '{}'", impersonated_domain),
                };
            }
        }
    }

    // 2. Delegate filename checks (NUL truncation, NTFS ADS colon, bidi spoofing,
    // double-extensions, dangerous executables) to `classify_filename_danger`.
    // Return auto-block filename verdicts before mixed-content so they keep priority.
    let filename_verdict = classify_filename_danger(filename);
    if filename_verdict.should_auto_block() {
        return filename_verdict;
    }

    // 3. Mixed-content download check (HTTPS page -> cleartext HTTP download)
    if let Some(page) = referring_page_url {
        if starts_with_ascii_ci(page.trim(), "https://")
            && starts_with_ascii_ci(download_url.trim(), "http://")
        {
            return DownloadDangerLevel::MixedContentDownload {
                page_url: page.to_string(),
                download_url: download_url.to_string(),
            };
        }
    }

    // 4 & 5. Non-auto-blocked filename verdicts (double-extension / dangerous executable)
    if !filename_verdict.is_safe() {
        return filename_verdict;
    }
    DownloadDangerLevel::Safe
}

/// Hard upper bound on planned parallel HTTP Range segments to prevent OOM DoS on adversarial inputs.
const MAX_PARALLEL_SEGMENTS: usize = 64;

/// Plans contiguous, non-overlapping HTTP `Range` segments covering `0..total_bytes`
/// for parallel multi-connection download acceleration.
pub fn plan_parallel_segments(
    total_bytes: u64,
    max_segments: usize,
    min_segment_bytes: u64,
    supports_range: bool,
) -> Vec<DownloadSegmentPlan> {
    if total_bytes == 0 {
        return Vec::new();
    }
    let min_seg = min_segment_bytes.max(1);
    if !supports_range || max_segments <= 1 || total_bytes < min_seg.saturating_mul(2) {
        return vec![DownloadSegmentPlan {
            index: 0,
            start_byte: 0,
            end_byte: total_bytes - 1,
            range_header: format!("bytes=0-{}", total_bytes - 1),
        }];
    }

    let max_by_size = usize::try_from(total_bytes / min_seg).unwrap_or(usize::MAX);
    let segment_count = max_segments
        .min(MAX_PARALLEL_SEGMENTS)
        .min(max_by_size)
        .max(1);
    let base_chunk = total_bytes / (segment_count as u64);
    let remainder = total_bytes % (segment_count as u64);

    let mut plans = Vec::with_capacity(segment_count);
    let mut cursor = 0u64;
    for idx in 0..segment_count {
        let extra = u64::from((idx as u64) < remainder);
        let len = base_chunk.saturating_add(extra);
        let end = cursor.saturating_add(len.saturating_sub(1));
        plans.push(DownloadSegmentPlan {
            index: idx,
            start_byte: cursor,
            end_byte: end,
            range_header: format!("bytes={}-{}", cursor, end),
        });
        cursor = end.saturating_add(1);
    }
    plans
}

/// Constant-time byte-slice equality preventing timing side-channel leaks.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Computes the lowercase SHA-256 hex digest of a file on disk using streaming 64 KiB reads.
pub fn sha256_file_hex(path: &Path) -> Result<String, String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = sha256_file_bytes(path)?;
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    Ok(out)
}

fn sha256_file_bytes(path: &Path) -> Result<[u8; 32], String> {
    let mut file =
        File::open(path).map_err(|e| format!("Failed to open '{}' for SHA-256: {}", path.display(), e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Failed reading '{}' for SHA-256: {}", path.display(), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn decode_sha256_hex(hex_str: &str) -> Result<[u8; 32], String> {
    let clean = hex_str.trim();
    if !clean.is_ascii() {
        return Err("Expected ASCII hexadecimal SHA-256 digest".into());
    }
    if clean.len() != 64 {
        return Err(format!(
            "Expected 64-character SHA-256 hex digest, got {} characters",
            clean.len()
        ));
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let byte = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| "Malformed hex character in expected SHA-256 digest".to_string())?;
        *slot = byte;
    }
    Ok(out)
}

/// Cryptographically verifies a downloaded file against `expected_hex` using constant-time comparison.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<bool, String> {
    let expected = decode_sha256_hex(expected_hex)?;
    let actual = sha256_file_bytes(path)?;
    Ok(constant_time_eq(&actual, &expected))
}

/// Formats a standard Mark-of-the-Web `Zone.Identifier` payload (ZoneId=3: Internet Zone).
pub fn format_zone_identifier(source_url: &str, referrer_url: Option<&str>) -> String {
    let extra_ref = referrer_url.map_or(0, |r| r.len() + 16);
    let mut content = String::with_capacity(38 + source_url.len() + extra_ref);
    content.push_str("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=");
    for ch in source_url.chars() {
        if ch != '\r' && ch != '\n' {
            content.push(ch);
        }
    }
    content.push_str("\r\n");
    if let Some(ref_url) = referrer_url {
        let start_len = content.len();
        content.push_str("ReferrerUrl=");
        let val_start = content.len();
        for ch in ref_url.chars() {
            if ch != '\r' && ch != '\n' {
                content.push(ch);
            }
        }
        if content.len() > val_start {
            content.push_str("\r\n");
        } else {
            content.truncate(start_len);
        }
    }
    content
}

/// Writes Mark-of-the-Web provenance metadata onto a downloaded file:
/// - Windows: NTFS Alternate Data Stream `<file>:Zone.Identifier` (using loss-free `OsString`)
/// - Linux: `user.xdg.origin.url` (+ `user.xdg.referrer.url`) extended attributes via `lsetxattr`,
///   falling back gracefully to `<file>.Zone.Identifier` sidecar created with `O_CREAT|O_EXCL`.
///
/// Refuses to follow symbolic links or operate on non-regular files.
pub fn write_mark_of_the_web(
    file_path: &Path,
    source_url: &str,
    referrer_url: Option<&str>,
) -> Result<MotwWriteOutcome, String> {
    let meta = std::fs::symlink_metadata(file_path).map_err(|e| {
        format!(
            "Cannot apply MOTW to '{}' (symlink_metadata failed): {}",
            file_path.display(),
            e
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Refusing to apply MOTW to symbolic link '{}'",
            file_path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "Refusing to apply MOTW to non-regular file '{}'",
            file_path.display()
        ));
    }

    let zone_payload = format_zone_identifier(source_url, referrer_url);

    #[cfg(target_os = "windows")]
    {
        let mut ads_os = file_path.as_os_str().to_os_string();
        ads_os.push(":Zone.Identifier");
        let ads_path = PathBuf::from(&ads_os);
        write_windows_zone_identifier_no_reparse(file_path, &ads_path, zone_payload.as_bytes())?;
        Ok(MotwWriteOutcome::WindowsZoneIdentifierAds(
            ads_path.to_string_lossy().into_owned(),
        ))
    }

    #[cfg(target_os = "linux")]
    {
        if apply_linux_xdg_origin_xattr(file_path, source_url, referrer_url) {
            return Ok(MotwWriteOutcome::LinuxXattrApplied);
        }
        let sidecar = sidecar_zone_path(file_path);
        write_sidecar_no_symlink(&sidecar, zone_payload.as_bytes())?;
        Ok(MotwWriteOutcome::SidecarZoneIdentifierFallback(
            sidecar.to_string_lossy().into_owned(),
        ))
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let sidecar = sidecar_zone_path(file_path);
        write_sidecar_no_symlink(&sidecar, zone_payload.as_bytes())?;
        Ok(MotwWriteOutcome::SidecarZoneIdentifierFallback(
            sidecar.to_string_lossy().into_owned(),
        ))
    }
}

#[cfg(target_os = "windows")]
fn write_windows_zone_identifier_no_reparse(
    file_path: &Path,
    ads_path: &Path,
    payload: &[u8],
) -> Result<(), String> {
    use std::ffi::c_void;
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const OPEN_ALWAYS: u32 = 4;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_TYPE_DISK: u32 = 0x0001;
    const INVALID_HANDLE_VALUE: isize = -1;

    #[repr(C)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        dw_volume_serial_number: u32,
        n_file_size_high: u32,
        n_file_size_low: u32,
        n_number_of_links: u32,
        n_file_index_high: u32,
        n_file_index_low: u32,
    }

    impl ByHandleFileInformation {
        fn zeroed() -> Self {
            Self {
                dw_file_attributes: 0,
                ft_creation_time: FileTime {
                    dw_low_date_time: 0,
                    dw_high_date_time: 0,
                },
                ft_last_access_time: FileTime {
                    dw_low_date_time: 0,
                    dw_high_date_time: 0,
                },
                ft_last_write_time: FileTime {
                    dw_low_date_time: 0,
                    dw_high_date_time: 0,
                },
                dw_volume_serial_number: 0,
                n_file_size_high: 0,
                n_file_size_low: 0,
                n_number_of_links: 0,
                n_file_index_high: 0,
                n_file_index_low: 0,
            }
        }
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn GetFileInformationByHandle(
            h_file: *mut c_void,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn GetFileType(h_file: *mut c_void) -> u32;
    }

    fn encode_wide_nul(path: &Path) -> Result<Vec<u16>, String> {
        let mut wide: Vec<u16> = Vec::new();
        for unit in path.as_os_str().encode_wide() {
            if unit == 0 {
                return Err(format!("Path '{}' contains interior NUL", path.display()));
            }
            wide.push(unit);
        }
        wide.push(0);
        Ok(wide)
    }

    let base_wide = encode_wide_nul(file_path)?;
    // Hold the base file handle without FILE_SHARE_DELETE so it cannot be unlinked or renamed
    // while the alternate data stream is opened and verified.
    // SAFETY: `base_wide` is NUL-terminated UTF-16 valid for the duration of the call, and
    // nullable pointer parameters are intentionally passed as null per Win32 `CreateFileW`.
    let base_raw = unsafe {
        CreateFileW(
            base_wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if base_raw.is_null() || base_raw as isize == INVALID_HANDLE_VALUE {
        return Err(format!(
            "Failed opening base file '{}' for MOTW verification: {}",
            file_path.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `base_raw` is a newly acquired, non-null, non-INVALID_HANDLE_VALUE kernel handle.
    let base_handle = unsafe { OwnedHandle::from_raw_handle(base_raw) };

    let mut base_info = ByHandleFileInformation::zeroed();
    // SAFETY: `base_handle` is a valid open handle with `FILE_READ_ATTRIBUTES`, and
    // `&mut base_info` points to a valid, properly aligned `BY_HANDLE_FILE_INFORMATION`.
    let base_ok = unsafe { GetFileInformationByHandle(base_handle.as_raw_handle(), &mut base_info) };
    if base_ok == 0 {
        return Err(format!(
            "Failed querying base file handle attributes for '{}': {}",
            file_path.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `base_handle` is a valid open handle.
    if unsafe { GetFileType(base_handle.as_raw_handle()) } != FILE_TYPE_DISK {
        return Err(format!(
            "Refusing to apply MOTW to non-disk file '{}'",
            file_path.display()
        ));
    }
    if (base_info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "Refusing to apply MOTW to reparse point '{}'",
            file_path.display()
        ));
    }
    if (base_info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(format!(
            "Refusing to apply MOTW to directory '{}'",
            file_path.display()
        ));
    }

    let ads_wide = encode_wide_nul(ads_path)?;
    // Open with OPEN_ALWAYS (never CREATE_ALWAYS) and FILE_FLAG_OPEN_REPARSE_POINT so a
    // swapped symlink/junction target is never truncated before handle identity verification.
    // SAFETY: `ads_wide` is NUL-terminated UTF-16 valid for the duration of the call.
    let ads_raw = unsafe {
        CreateFileW(
            ads_wide.as_ptr(),
            GENERIC_WRITE | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_ALWAYS,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if ads_raw.is_null() || ads_raw as isize == INVALID_HANDLE_VALUE {
        return Err(format!(
            "Failed opening NTFS Zone.Identifier ADS: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `ads_raw` is a newly acquired, non-null, non-INVALID_HANDLE_VALUE kernel file handle.
    let mut ads_file = unsafe { File::from_raw_handle(ads_raw) };

    let mut ads_info = ByHandleFileInformation::zeroed();
    // SAFETY: `ads_file` holds a valid open handle with `FILE_READ_ATTRIBUTES`, and
    // `&mut ads_info` points to a valid, properly aligned `BY_HANDLE_FILE_INFORMATION`.
    let ads_ok = unsafe { GetFileInformationByHandle(ads_file.as_raw_handle(), &mut ads_info) };
    if ads_ok == 0 {
        return Err(format!(
            "Failed querying NTFS Zone.Identifier ADS handle attributes: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `ads_file` holds a valid open handle.
    if unsafe { GetFileType(ads_file.as_raw_handle()) } != FILE_TYPE_DISK
        || (ads_info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || (ads_info.dw_file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        || ads_info.dw_volume_serial_number != base_info.dw_volume_serial_number
        || ads_info.n_file_index_high != base_info.n_file_index_high
        || ads_info.n_file_index_low != base_info.n_file_index_low
    {
        return Err(format!(
            "Refusing to write MOTW ADS after handle mismatch on '{}'",
            file_path.display()
        ));
    }

    ads_file
        .set_len(0)
        .map_err(|e| format!("Failed truncating NTFS Zone.Identifier ADS: {}", e))?;
    ads_file
        .write_all(payload)
        .map_err(|e| format!("Failed writing NTFS Zone.Identifier ADS: {}", e))
}

#[cfg(not(target_os = "windows"))]
fn sidecar_zone_path(file_path: &Path) -> PathBuf {
    let mut os = file_path.as_os_str().to_os_string();
    os.push(".Zone.Identifier");
    PathBuf::from(os)
}

#[cfg(not(target_os = "windows"))]
fn write_sidecar_no_symlink(sidecar: &Path, payload: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(sidecar)
        .map_err(|e| format!("Failed creating Zone.Identifier sidecar safely: {}", e))?;
    file.write_all(payload)
        .map_err(|e| format!("Failed writing Zone.Identifier sidecar: {}", e))
}

#[cfg(target_os = "linux")]
fn apply_linux_xdg_origin_xattr(
    file_path: &Path,
    source_url: &str,
    referrer_url: Option<&str>,
) -> bool {
    use std::borrow::Cow;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    extern "C" {
        fn lsetxattr(
            path: *const std::ffi::c_char,
            name: *const std::ffi::c_char,
            value: *const std::ffi::c_void,
            size: usize,
            flags: std::ffi::c_int,
        ) -> std::ffi::c_int;
    }

    let Ok(c_path) = CString::new(file_path.as_os_str().as_bytes()) else {
        return false;
    };
    let Ok(c_attr) = CString::new("user.xdg.origin.url") else {
        return false;
    };
    fn strip_xattr_ctl(s: &str) -> Cow<'_, str> {
        if s.contains(['\r', '\n', '\0']) {
            Cow::Owned(s.replace(['\r', '\n', '\0'], ""))
        } else {
            Cow::Borrowed(s)
        }
    }

    let clean_src = strip_xattr_ctl(source_url);
    // SAFETY: `c_path` and `c_attr` are valid NUL-terminated C strings, and `clean_src`
    // provides a valid readable byte slice of length `clean_src.len()` for the duration of the call.
    let rc = unsafe {
        lsetxattr(
            c_path.as_ptr(),
            c_attr.as_ptr(),
            clean_src.as_ptr() as *const std::ffi::c_void,
            clean_src.len(),
            0,
        )
    };
    if rc != 0 {
        return false;
    }

    if let Some(ref_url) = referrer_url {
        let clean_ref = strip_xattr_ctl(ref_url);
        if !clean_ref.is_empty() {
            if let Ok(c_ref_attr) = CString::new("user.xdg.referrer.url") {
                // SAFETY: `c_path` and `c_ref_attr` are valid NUL-terminated C strings, and
                // `clean_ref` provides a valid readable byte slice of length `clean_ref.len()`.
                let _ = unsafe {
                    lsetxattr(
                        c_path.as_ptr(),
                        c_ref_attr.as_ptr(),
                        clean_ref.as_ptr() as *const std::ffi::c_void,
                        clean_ref.len(),
                        0,
                    )
                };
            }
        }
    }
    true
}

/// Maximum number of download records retained in memory by [`DownloadManager`].
pub const MAX_DOWNLOAD_RECORDS: usize = 2_048;

/// Manages queued and concurrent downloads, routing rules, security classification,
/// smart collision renaming, pause/resume/cancel/retry, and multi-segment Range scheduling.
pub struct DownloadManager {
    default_download_dir: String,
    max_concurrent: usize,
    max_segments_per_download: usize,
    min_segment_bytes: u64,
    collision_policy: CollisionPolicy,
    routing_rules: Vec<DownloadRoutingRule>,
    records: Vec<DownloadRecord>,
    next_id: u64,
}

impl Default for DownloadManager {
    fn default() -> Self {
        Self::new("./Downloads", 4)
    }
}

impl DownloadManager {
    pub fn new(default_download_dir: impl Into<String>, max_concurrent: usize) -> Self {
        Self {
            default_download_dir: default_download_dir.into(),
            max_concurrent: max_concurrent.max(1),
            max_segments_per_download: 8,
            min_segment_bytes: 1024 * 1024, // 1 MiB minimum segment size
            collision_policy: CollisionPolicy::AutoRename,
            routing_rules: Vec::new(),
            records: Vec::new(),
            next_id: 1,
        }
    }

    pub fn default_download_dir(&self) -> &str {
        &self.default_download_dir
    }

    pub fn set_max_concurrent(&mut self, max_concurrent: usize) {
        self.max_concurrent = max_concurrent.max(1);
        self.promote_queued_downloads(0);
    }

    pub fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }

    pub fn set_collision_policy(&mut self, policy: CollisionPolicy) {
        self.collision_policy = policy;
    }

    pub fn collision_policy(&self) -> CollisionPolicy {
        self.collision_policy
    }

    pub fn add_routing_rule(&mut self, mut rule: DownloadRoutingRule) {
        let Some(safe_dir) =
            resolve_safe_routing_target_dir(&self.default_download_dir, &rule.target_dir)
        else {
            return;
        };
        rule.target_dir = safe_dir.to_string_lossy().into_owned();
        if let Some(pos) = self.routing_rules.iter().position(|r| r.id == rule.id) {
            self.routing_rules[pos] = rule;
        } else {
            self.routing_rules.push(rule);
        }
    }

    pub fn routing_rules(&self) -> &[DownloadRoutingRule] {
        &self.routing_rules
    }

    /// Enqueues a new download, classifying danger level, applying routing & filename templates,
    /// resolving filename collisions, planning HTTP `Range` segments, and starting immediately
    /// if an active concurrency slot is free.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_download(
        &mut self,
        url: &str,
        raw_filename: &str,
        referring_page_url: Option<&str>,
        mime_type: Option<&str>,
        total_bytes: Option<u64>,
        supports_range: bool,
        threat_guard: Option<&ThreatGuard>,
        now_unix: u64,
    ) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);

        let mut danger_level =
            classify_download_danger(raw_filename, url, referring_page_url, threat_guard);
        let safe_raw_name = sanitize_filename_component(raw_filename);
        let category = classify_category(&safe_raw_name, mime_type);
        let (_, ext_with_dot) = split_compound_filename(&safe_raw_name);
        let ext = ext_with_dot.trim_start_matches('.');
        let source_host = normalize_host_cow(url);

        let matched_rule = self
            .routing_rules
            .iter()
            .find(|r| r.matches(category, ext, &source_host));

        let target_dir = matched_rule
            .and_then(|r| resolve_safe_routing_target_dir(&self.default_download_dir, &r.target_dir))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.default_download_dir.clone());

        let templated_name = matched_rule
            .and_then(|r| r.filename_template.as_deref())
            .map(|tpl| {
                let date_ymd = format_unix_date_ymd(now_unix);
                render_filename_template(tpl, &safe_raw_name, &source_host, &date_ymd, category)
            })
            .unwrap_or(safe_raw_name);

        if danger_level.is_safe() && templated_name != raw_filename {
            let post_template_danger = classify_filename_danger(&templated_name);
            if !post_template_danger.is_safe() {
                danger_level = post_template_danger;
            }
        }

        let target_dir_path = Path::new(&target_dir);
        let collision_outcome = resolve_collision_from_iter(
            &templated_name,
            self.collision_policy,
            self.records.iter().filter_map(|r| {
                Path::new(&r.destination_path)
                    .parent()
                    .filter(|&p| p == target_dir_path)
                    .map(|_| r.filename.as_str())
            }),
        );
        let (collision_skipped, collision_exhausted, final_filename) = match collision_outcome {
            CollisionOutcome::Resolved(name) => (false, false, name),
            CollisionOutcome::Skipped => (true, false, templated_name),
            CollisionOutcome::Exhausted => (false, true, templated_name),
        };

        let dest_path = Path::new(&target_dir)
            .join(&final_filename)
            .to_string_lossy()
            .into_owned();

        let segments = if collision_skipped || collision_exhausted {
            Vec::new()
        } else {
            total_bytes
                .map(|size| {
                    plan_parallel_segments(
                        size,
                        self.max_segments_per_download,
                        self.min_segment_bytes,
                        supports_range,
                    )
                })
                .unwrap_or_default()
        };

        let initial_state = if danger_level.should_auto_block() {
            DownloadState::BlockedDanger {
                reason: danger_level.to_string(),
            }
        } else if collision_exhausted {
            DownloadState::Failed {
                reason: "AutoRename exhausted after 10,000 filename collision attempts".into(),
            }
        } else if collision_skipped {
            DownloadState::Canceled
        } else if self.active_count() < self.max_concurrent {
            DownloadState::InProgress
        } else {
            DownloadState::Queued
        };

        self.records.push(DownloadRecord {
            id,
            url: url.to_string(),
            referring_page_url: referring_page_url.map(str::to_string),
            filename: final_filename,
            destination_path: dest_path,
            mime_type: mime_type.map(str::to_string),
            category,
            danger_level,
            state: initial_state,
            total_bytes,
            received_bytes: 0,
            expected_sha256: None,
            segments,
            created_at_unix: now_unix,
            updated_at_unix: now_unix,
            retry_count: 0,
            cef_download_id: None,
            speed_bps: 0,
            percent: -1,
            auto_open: false,
            ephemeral_private: false,
        });
        self.enforce_records_cap();
        id
    }

    pub fn set_expected_sha256(&mut self, id: u64, sha256_hex: impl Into<String>) -> bool {
        if let Some(rec) = self.records.iter_mut().find(|r| r.id == id) {
            rec.expected_sha256 = Some(sha256_hex.into());
            true
        } else {
            false
        }
    }

    pub fn pause(&mut self, id: u64, now_unix: u64) -> bool {
        let Some(rec) = self.records.iter_mut().find(|r| r.id == id) else {
            return false;
        };
        if !matches!(rec.state, DownloadState::InProgress | DownloadState::Queued) {
            return false;
        }
        rec.state = DownloadState::Paused;
        rec.speed_bps = 0;
        rec.updated_at_unix = now_unix;
        self.promote_queued_downloads(now_unix);
        true
    }

    pub fn resume(&mut self, id: u64, now_unix: u64) -> bool {
        let can_start = self.active_count() < self.max_concurrent;
        let Some(rec) = self.records.iter_mut().find(|r| r.id == id) else {
            return false;
        };
        if !matches!(rec.state, DownloadState::Paused) {
            return false;
        }
        rec.state = if can_start {
            DownloadState::InProgress
        } else {
            DownloadState::Queued
        };
        rec.updated_at_unix = now_unix;
        true
    }

    pub fn cancel(&mut self, id: u64, now_unix: u64) -> bool {
        let Some(rec) = self.records.iter_mut().find(|r| r.id == id) else {
            return false;
        };
        if matches!(
            rec.state,
            DownloadState::Completed
                | DownloadState::Canceled
                | DownloadState::BlockedDanger { .. }
        ) {
            return false;
        }
        rec.state = DownloadState::Canceled;
        rec.speed_bps = 0;
        rec.updated_at_unix = now_unix;
        self.promote_queued_downloads(now_unix);
        true
    }

    pub fn retry(&mut self, id: u64, now_unix: u64) -> bool {
        let can_start = self.active_count() < self.max_concurrent;
        let Some(rec) = self.records.iter_mut().find(|r| r.id == id) else {
            return false;
        };
        if !matches!(
            rec.state,
            DownloadState::Failed { .. } | DownloadState::Canceled
        ) {
            return false;
        }
        if rec.danger_level.should_auto_block() || validate_download_url(&rec.url).is_err() {
            return false;
        }
        rec.retry_count = rec.retry_count.saturating_add(1);
        rec.state = if can_start {
            DownloadState::InProgress
        } else {
            DownloadState::Queued
        };
        rec.updated_at_unix = now_unix;
        true
    }

    pub fn update_progress(
        &mut self,
        id: u64,
        received_bytes: u64,
        total_bytes: Option<u64>,
        now_unix: u64,
    ) -> bool {
        let Some(rec) = self.records.iter_mut().find(|r| r.id == id) else {
            return false;
        };
        rec.received_bytes = received_bytes;
        if let Some(total) = total_bytes {
            rec.total_bytes = Some(total);
        }
        if let Some(pct) = rec
            .total_bytes
            .filter(|&total| total > 0)
            .map(|total| (u128::from(received_bytes) * 100) / u128::from(total))
        {
            rec.percent = pct.min(100) as i32;
        }
        rec.updated_at_unix = now_unix;
        true
    }

    pub fn mark_completed(&mut self, id: u64, now_unix: u64) -> bool {
        let Some(rec) = self.records.iter_mut().find(|r| r.id == id) else {
            return false;
        };
        rec.state = DownloadState::Completed;
        if let Some(total) = rec.total_bytes {
            rec.received_bytes = total;
        }
        rec.speed_bps = 0;
        rec.percent = 100;
        rec.updated_at_unix = now_unix;
        self.promote_queued_downloads(now_unix);
        true
    }

    pub fn mark_failed(&mut self, id: u64, reason: impl Into<String>, now_unix: u64) -> bool {
        let Some(rec) = self.records.iter_mut().find(|r| r.id == id) else {
            return false;
        };
        rec.state = DownloadState::Failed {
            reason: reason.into(),
        };
        rec.speed_bps = 0;
        rec.updated_at_unix = now_unix;
        self.promote_queued_downloads(now_unix);
        true
    }

    /// Creates or updates the record tracked for a native CEF download (`cef_download_id == Some(cef_id)`).
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_cef_download(
        &mut self,
        cef_id: u32,
        url: &str,
        filename: &str,
        destination_path: &str,
        received_bytes: u64,
        total_bytes: Option<u64>,
        speed_bps: u64,
        percent: i32,
        is_paused: bool,
        is_complete: bool,
        is_canceled: bool,
        now_unix: u64,
    ) -> u64 {
        let next_state = if is_complete {
            DownloadState::Completed
        } else if is_canceled {
            DownloadState::Canceled
        } else if is_paused {
            DownloadState::Paused
        } else {
            DownloadState::InProgress
        };
        let effective_speed = if matches!(
            next_state,
            DownloadState::Completed | DownloadState::Canceled | DownloadState::Paused
        ) {
            0
        } else {
            speed_bps
        };
        let effective_percent = if is_complete {
            100
        } else if percent < 0 {
            -1
        } else {
            percent.min(100)
        };

        let url_trimmed = url.trim();
        let filename_trimmed = filename.trim();
        let dest_trimmed = destination_path.trim();

        let existing_pos = self.records.iter().rposition(|r| {
            r.cef_download_id == Some(cef_id)
                && (url_trimmed.is_empty()
                    || r.url.is_empty()
                    || r.url == url
                    || matches!(r.state, DownloadState::InProgress | DownloadState::Queued))
        });

        if let Some(pos) = existing_pos {
            let rec = &mut self.records[pos];
            // Never let an in-flight/delayed non-terminal CEF progress tick resurrect a download
            // that the user already canceled or that already completed.
            if !is_complete
                && !is_canceled
                && matches!(
                    rec.state,
                    DownloadState::Canceled | DownloadState::Completed
                )
            {
                return rec.id;
            }
            let mut identity_changed = false;

            if !url_trimmed.is_empty() && rec.url != url {
                rec.url = url.to_string();
                identity_changed = true;
            }
            if !filename_trimmed.is_empty() {
                if rec.filename != filename {
                    rec.filename = filename.to_string();
                    rec.category = classify_category(&rec.filename, rec.mime_type.as_deref());
                    identity_changed = true;
                }
            } else if rec.filename.is_empty() && !dest_trimmed.is_empty() {
                if let Some(base) = Path::new(destination_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                {
                    if !base.is_empty() {
                        rec.filename = base.to_string();
                        rec.category = classify_category(&rec.filename, rec.mime_type.as_deref());
                        identity_changed = true;
                    }
                }
            }
            if !dest_trimmed.is_empty() && dest_trimmed != rec.destination_path {
                identity_changed = true;
                if is_safe_download_destination_path(destination_path) {
                    rec.destination_path = dest_trimmed.to_string();
                }
            }

            if identity_changed {
                let effective_dest_for_danger = if !dest_trimmed.is_empty() {
                    destination_path
                } else {
                    &rec.destination_path
                };
                let recomputed_danger = classify_download_danger_for_paths(
                    &rec.filename,
                    effective_dest_for_danger,
                    &rec.url,
                    rec.referring_page_url.as_deref(),
                    None,
                );
                if !recomputed_danger.is_safe() || rec.danger_level.is_safe() {
                    rec.danger_level = recomputed_danger;
                }
                if rec.auto_open
                    && (!rec.danger_level.is_safe()
                        || !is_safe_auto_open_filename(&rec.filename)
                        || (!effective_dest_for_danger.trim().is_empty()
                            && !is_safe_auto_open_filename(effective_dest_for_danger)))
                {
                    rec.auto_open = false;
                }
            }

            rec.received_bytes = received_bytes;
            if let Some(total) = total_bytes {
                rec.total_bytes = Some(total);
            } else if is_complete && rec.total_bytes.is_none() && received_bytes > 0 {
                rec.total_bytes = Some(received_bytes);
            }
            rec.speed_bps = effective_speed;
            rec.percent = effective_percent;
            rec.state = next_state;
            rec.updated_at_unix = now_unix;
            return rec.id;
        }

        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);

        let resolved_filename = if !filename_trimmed.is_empty() {
            filename.to_string()
        } else {
            Path::new(destination_path)
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("download")
                .to_string()
        };
        let resolved_dest_path = if !dest_trimmed.is_empty()
            && is_safe_download_destination_path(destination_path)
        {
            dest_trimmed.to_string()
        } else {
            String::new()
        };
        let category = classify_category(&resolved_filename, None);
        let danger_level = classify_download_danger_for_paths(
            &resolved_filename,
            if resolved_dest_path.is_empty() {
                destination_path
            } else {
                &resolved_dest_path
            },
            url,
            None,
            None,
        );
        let resolved_total = total_bytes.or({
            if is_complete && received_bytes > 0 {
                Some(received_bytes)
            } else {
                None
            }
        });

        self.records.push(DownloadRecord {
            id,
            url: url.to_string(),
            referring_page_url: None,
            filename: resolved_filename,
            destination_path: resolved_dest_path,
            mime_type: None,
            category,
            danger_level,
            state: next_state,
            total_bytes: resolved_total,
            received_bytes,
            expected_sha256: None,
            segments: Vec::new(),
            created_at_unix: now_unix,
            updated_at_unix: now_unix,
            retry_count: 0,
            cef_download_id: Some(cef_id),
            speed_bps: effective_speed,
            percent: effective_percent,
            auto_open: false,
            ephemeral_private: false,
        });
        self.enforce_records_cap();
        id
    }

    pub fn find_by_cef_id(&self, cef_id: u32) -> Option<&DownloadRecord> {
        self.records
            .iter()
            .rfind(|r| r.cef_download_id == Some(cef_id))
    }

    /// Removes a download entry from the tracked list without touching the file on disk.
    pub fn remove_record(&mut self, id: u64) -> bool {
        if let Some(pos) = self.records.iter().position(|r| r.id == id) {
            let was_active = self.records[pos].state == DownloadState::InProgress;
            self.records.remove(pos);
            if was_active {
                self.promote_queued_downloads(0);
            }
            true
        } else {
            false
        }
    }

    fn enforce_records_cap(&mut self) {
        while self.records.len() > MAX_DOWNLOAD_RECORDS {
            let evict_idx = self
                .records
                .iter()
                .position(|r| {
                    matches!(
                        r.state,
                        DownloadState::Completed
                            | DownloadState::Canceled
                            | DownloadState::Failed { .. }
                    )
                })
                .or_else(|| {
                    self.records
                        .iter()
                        .position(|r| r.state != DownloadState::InProgress)
                })
                .unwrap_or(0);
            self.records.remove(evict_idx);
        }
    }

    /// Removes all finished/terminal entries (`Completed`, `Canceled`, `Failed`) and returns the count removed.
    pub fn clear_completed(&mut self) -> usize {
        let before = self.records.len();
        self.records.retain(|r| {
            !matches!(
                r.state,
                DownloadState::Completed | DownloadState::Canceled | DownloadState::Failed { .. }
            )
        });
        before.saturating_sub(self.records.len())
    }

    fn recompute_record_danger(rec: &mut DownloadRecord) {
        let recomputed = classify_download_danger_for_paths(
            &rec.filename,
            &rec.destination_path,
            &rec.url,
            rec.referring_page_url.as_deref(),
            None,
        );
        if !recomputed.is_safe()
            && (!rec.danger_level.should_auto_block() || recomputed.should_auto_block())
        {
            rec.danger_level = recomputed;
        }
    }

    pub fn set_auto_open(&mut self, id: u64, auto_open: bool) -> bool {
        let Some(rec) = self.records.iter_mut().find(|r| r.id == id) else {
            return false;
        };
        if auto_open {
            Self::recompute_record_danger(rec);
            let dest_ok = rec.destination_path.trim().is_empty()
                || (is_safe_download_destination_path(&rec.destination_path)
                    && is_safe_auto_open_filename(&rec.destination_path));
            if !rec.danger_level.is_safe()
                || !is_safe_auto_open_filename(&rec.filename)
                || !dest_ok
            {
                rec.auto_open = false;
                return false;
            }
        }
        rec.auto_open = auto_open;
        true
    }

    pub fn export_records(&self) -> Vec<DownloadRecord> {
        self.records.clone()
    }

    /// Returns `true` if a persisted record from a previous process represents an unconfirmed
    /// zero-byte phantom download (e.g., an empty-path `"download"` entry interrupted before
    /// any bytes arrived) that should be purged on cold startup instead of lingering in the UI.
    pub fn is_phantom_interrupted_download(rec: &DownloadRecord) -> bool {
        let was_active = matches!(
            rec.state,
            DownloadState::InProgress | DownloadState::Queued | DownloadState::Paused
        );
        let name = rec.filename.trim();
        let generic_name = name.is_empty()
            || name.eq_ignore_ascii_case("download")
            || name.eq_ignore_ascii_case("download.bin");
        was_active
            && rec.received_bytes == 0
            && rec.destination_path.trim().is_empty()
            && generic_name
    }

    /// Restores persisted download records, sanitizes unsafe destination paths (UNC/traversal/ADS),
    /// recalculates danger levels, strips `auto_open` from any dangerous/non-allowlisted record,
    /// advances `next_id`, and transitions any previously `InProgress` or `Queued` download to `Paused`.
    pub fn import_records(&mut self, mut records: Vec<DownloadRecord>) {
        let mut max_id = 0u64;
        for rec in &mut records {
            if rec.id > max_id {
                max_id = rec.id;
            }
            if matches!(rec.state, DownloadState::InProgress | DownloadState::Queued) {
                rec.state = DownloadState::Paused;
                rec.speed_bps = 0;
            }
            if !rec.destination_path.trim().is_empty()
                && !is_safe_download_destination_path(&rec.destination_path)
            {
                rec.destination_path.clear();
            }
            Self::recompute_record_danger(rec);
            if rec.auto_open
                && (!rec.danger_level.is_safe()
                    || !is_safe_auto_open_filename(&rec.filename)
                    || (!rec.destination_path.trim().is_empty()
                        && !is_safe_auto_open_filename(&rec.destination_path)))
            {
                rec.auto_open = false;
            }
        }
        self.records = records;
        self.enforce_records_cap();
        self.next_id = self.next_id.max(max_id.saturating_add(1));
    }

    /// Returns all verified safe non-empty destination paths currently tracked by this manager
    /// for safe reveal/open authorization checks.
    pub fn tracked_destination_paths(&self) -> Vec<String> {
        self.records
            .iter()
            .filter(|r| is_safe_download_destination_path(&r.destination_path))
            .map(|r| r.destination_path.clone())
            .collect()
    }

    fn promote_queued_downloads(&mut self, now_unix: u64) {
        let mut active = self.active_count();
        for rec in &mut self.records {
            if active >= self.max_concurrent {
                break;
            }
            if rec.state == DownloadState::Queued {
                rec.state = DownloadState::InProgress;
                if now_unix > 0 {
                    rec.updated_at_unix = now_unix;
                }
                active += 1;
            }
        }
    }

    pub fn active_count(&self) -> usize {
        self.records
            .iter()
            .filter(|r| r.state == DownloadState::InProgress)
            .count()
    }

    pub fn queued_count(&self) -> usize {
        self.records
            .iter()
            .filter(|r| r.state == DownloadState::Queued)
            .count()
    }

    pub fn get(&self, id: u64) -> Option<&DownloadRecord> {
        self.records.iter().find(|r| r.id == id)
    }

    pub fn records(&self) -> &[DownloadRecord] {
        &self.records
    }

    /// Returns a cloned list of records excluding ephemeral private-browsing downloads.
    /// Always use this instead of [`records`] when persisting download history to disk.
    pub fn persistent_records(&self) -> Vec<DownloadRecord> {
        self.records
            .iter()
            .filter(|r| !r.ephemeral_private)
            .cloned()
            .collect()
    }

    /// Marks an existing download record as belonging to an ephemeral private-browsing session
    /// so it is never persisted to disk and is purged from memory when private mode exits.
    pub fn mark_ephemeral_private(&mut self, id: u64) -> bool {
        if let Some(rec) = self.records.iter_mut().find(|r| r.id == id) {
            rec.ephemeral_private = true;
            true
        } else {
            false
        }
    }

    /// Removes all ephemeral private-browsing download records from memory and returns the count
    /// removed.
    pub fn purge_ephemeral_private(&mut self) -> usize {
        let before = self.records.len();
        let had_active_ephemeral = self
            .records
            .iter()
            .any(|r| r.ephemeral_private && r.state == DownloadState::InProgress);
        self.records.retain(|r| !r.ephemeral_private);
        let removed = before.saturating_sub(self.records.len());
        if had_active_ephemeral {
            self.promote_queued_downloads(0);
        }
        removed
    }
}

/// Converts Unix seconds into `YYYY-MM-DD` (Howard Hinnant civil-from-days algorithm, zero deps).
fn format_unix_date_ymd(unix_sec: u64) -> String {
    let z = (unix_sec / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{:04}-{:02}-{:02}", year, m, d)
}

/// Monotonic sliding-window + EWMA download speed estimator (bytes/second).
///
/// Computes true real-time throughput directly from `(monotonic_ms, received_bytes)` rather than
/// relying on Chromium's 10-second 1s-bucket `RateEstimator` (`item.current_speed()`), which
/// under-reports during ramp-up, sawtooths on 1s bucket edges, gets polluted by OS Save-As dialog
/// idle time and pause/resume gaps, and lags for up to 10 seconds on throughput changes or stalls.
#[derive(Clone, Debug, Default)]
pub struct DownloadSpeedEstimator {
    samples: std::collections::VecDeque<(u64, u64)>,
    smoothed_bps: f64,
    last_advance_ms: u64,
    last_ewma_ms: u64,
    last_bytes: u64,
    was_paused: bool,
}

impl DownloadSpeedEstimator {
    /// Sliding measurement window in milliseconds.
    const WINDOW_MS: u64 = 3_000;
    /// Minimum spacing between recorded samples to bound queue size (~32 entries max).
    const MIN_SAMPLE_STEP_MS: u64 = 100;
    /// Minimum measured span before emitting a rate (avoids sub-100ms TCP buffer spikes).
    const MIN_ESTIMATE_SPAN_MS: u64 = 250;
    /// Minimum interval between EWMA blending steps so smoothing is invariant to callback rate.
    const EWMA_STEP_MS: u64 = 150;
    /// If `received_bytes` does not advance for this long, snap speed to 0 (stalled download).
    const STALL_TIMEOUT_MS: u64 = 4_000;
    /// EWMA blending weight applied per `EWMA_STEP_MS`.
    const EWMA_ALPHA: f64 = 0.40;

    pub fn new() -> Self {
        Self::default()
    }

    /// Resets all accumulated samples and smoothed throughput.
    pub fn reset(&mut self) {
        self.samples.clear();
        self.smoothed_bps = 0.0;
        self.last_advance_ms = 0;
        self.last_ewma_ms = 0;
        self.last_bytes = 0;
        self.was_paused = false;
    }

    /// Returns the most recently estimated throughput in bytes/second.
    pub fn current_bps(&self) -> u64 {
        if self.smoothed_bps.is_finite() && self.smoothed_bps > 0.0 {
            self.smoothed_bps.round() as u64
        } else {
            0
        }
    }

    /// Records a progress observation `(now_ms, received_bytes, is_paused)` and returns the
    /// updated smoothed throughput in bytes/second.
    pub fn record(&mut self, now_ms: u64, received_bytes: u64, is_paused: bool) -> u64 {
        if is_paused {
            self.reset();
            self.was_paused = true;
            return 0;
        }
        if self.was_paused || received_bytes < self.last_bytes {
            // Just resumed or restarted from an earlier byte offset: reset and re-anchor cleanly.
            self.reset();
        }

        if self.samples.is_empty() {
            // Wait until actual payload bytes arrive so Save-As dialog / TLS / redirect idle time
            // never pollutes the transfer window.
            if received_bytes > 0 {
                self.samples.push_back((now_ms, received_bytes));
                self.last_advance_ms = now_ms;
                self.last_bytes = received_bytes;
            }
            return 0;
        }

        if received_bytes > self.last_bytes {
            self.last_bytes = received_bytes;
            self.last_advance_ms = now_ms;
        }

        if let Some(back) = self.samples.back_mut() {
            if now_ms <= back.0 {
                if received_bytes > back.1 {
                    back.1 = received_bytes;
                }
            } else if now_ms.saturating_sub(back.0) >= Self::MIN_SAMPLE_STEP_MS {
                self.samples.push_back((now_ms, received_bytes));
            }
        }

        // Keep the oldest sample at or just outside `WINDOW_MS` while retaining at least 1 anchor.
        while self.samples.len() >= 2 && now_ms.saturating_sub(self.samples[1].0) >= Self::WINDOW_MS
        {
            self.samples.pop_front();
        }

        if now_ms.saturating_sub(self.last_advance_ms) >= Self::STALL_TIMEOUT_MS {
            self.smoothed_bps = 0.0;
            return 0;
        }

        let oldest = match self.samples.front() {
            Some(&s) => s,
            None => return 0,
        };
        let dt_ms = now_ms.saturating_sub(oldest.0);
        if dt_ms < Self::MIN_ESTIMATE_SPAN_MS {
            return self.current_bps();
        }

        let delta_bytes = received_bytes.saturating_sub(oldest.1);
        let window_bps = (delta_bytes as f64) * 1000.0 / (dt_ms as f64);

        if self.smoothed_bps <= 0.0 {
            self.smoothed_bps = window_bps;
            self.last_ewma_ms = now_ms;
        } else if now_ms.saturating_sub(self.last_ewma_ms) >= Self::EWMA_STEP_MS {
            self.smoothed_bps =
                Self::EWMA_ALPHA * window_bps + (1.0 - Self::EWMA_ALPHA) * self.smoothed_bps;
            self.last_ewma_ms = now_ms;
        }

        self.current_bps()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_download_queue_concurrency_pause_resume_cancel_retry_and_routing() {
        let mut mgr = DownloadManager::new("/tmp/singularity-dl", 2);
        mgr.add_routing_rule(DownloadRoutingRule {
            id: "archives".into(),
            category: Some(DownloadCategory::Archives),
            extension_glob: None,
            source_domain_glob: Some("*.github.com".into()),
            target_dir: "/tmp/singularity-dl/archives".into(),
            filename_template: Some("{date}_{domain}_{stem}{ext}".into()),
            enabled: true,
        });

        let guard = ThreatGuard::default();
        let d1 = mgr.enqueue_download(
            "https://releases.github.com/app/singularity.tar.gz",
            "singularity.tar.gz",
            Some("https://github.com/MyMasha/Singularity"),
            Some("application/gzip"),
            Some(10 * 1024 * 1024),
            true,
            Some(&guard),
            1_700_000_000,
        );
        let d2 = mgr.enqueue_download(
            "https://releases.github.com/app/singularity.tar.gz",
            "singularity.tar.gz",
            Some("https://github.com/MyMasha/Singularity"),
            Some("application/gzip"),
            Some(5 * 1024 * 1024),
            true,
            Some(&guard),
            1_700_000_000,
        );
        let d3 = mgr.enqueue_download(
            "https://example.org/manual.pdf",
            "manual.pdf",
            Some("https://example.org/docs"),
            Some("application/pdf"),
            Some(2 * 1024 * 1024),
            false,
            Some(&guard),
            1_700_000_005,
        );

        assert_eq!(mgr.active_count(), 2);
        assert_eq!(mgr.queued_count(), 1);
        assert_eq!(mgr.get(d1).unwrap().state, DownloadState::InProgress);
        assert_eq!(mgr.get(d2).unwrap().state, DownloadState::InProgress);
        assert_eq!(mgr.get(d3).unwrap().state, DownloadState::Queued);

        // Smart compound renaming + routing template preserved `.tar.gz` cleanly
        assert_eq!(
            mgr.get(d1).unwrap().filename,
            "2023-11-14_releases.github.com_singularity.tar.gz"
        );
        assert_eq!(
            mgr.get(d2).unwrap().filename,
            "2023-11-14_releases.github.com_singularity (1).tar.gz"
        );
        assert_eq!(mgr.get(d1).unwrap().segments.len(), 8);

        // Pausing d1 immediately promotes queued d3
        assert!(mgr.pause(d1, 1_700_000_010));
        assert_eq!(mgr.get(d1).unwrap().state, DownloadState::Paused);
        assert_eq!(mgr.get(d3).unwrap().state, DownloadState::InProgress);

        // Resuming d1 queues it since 2 slots are full; canceling d2 promotes d1
        assert!(mgr.resume(d1, 1_700_000_011));
        assert_eq!(mgr.get(d1).unwrap().state, DownloadState::Queued);
        assert!(mgr.cancel(d2, 1_700_000_012));
        assert_eq!(mgr.get(d1).unwrap().state, DownloadState::InProgress);

        // Fail & retry
        assert!(mgr.mark_failed(d3, "connection reset", 1_700_000_020));
        assert!(mgr.retry(d3, 1_700_000_025));
        assert_eq!(mgr.get(d3).unwrap().retry_count, 1);
        assert_eq!(mgr.get(d3).unwrap().state, DownloadState::InProgress);
    }

    #[test]
    fn test_danger_classifier_segments_sha256_and_motw() {
        let guard = ThreatGuard::default();

        // Double extension
        assert!(matches!(
            classify_download_danger("invoice.pdf.exe", "https://example.org/a", None, Some(&guard)),
            DownloadDangerLevel::DangerousDoubleExtension { .. }
        ));
        // Unicode RLO U+202E spoofing (`report_gpj.exe` rendered as `report_exe.jpg`)
        assert!(matches!(
            classify_download_danger(
                "report_\u{202E}gpj.exe",
                "https://example.org/b",
                None,
                Some(&guard)
            ),
            DownloadDangerLevel::DangerousUnicodeSpoofing { codepoint } if codepoint == "U+202E"
        ));
        // Mixed content download
        assert!(matches!(
            classify_download_danger(
                "archive.tar.xz",
                "http://cdn.example.org/archive.tar.xz",
                Some("https://example.org/download"),
                Some(&guard)
            ),
            DownloadDangerLevel::MixedContentDownload { .. }
        ));
        // ThreatGuard malware match
        assert!(matches!(
            classify_download_danger(
                "setup.bin",
                "https://malware.testing.google.test/setup.bin",
                None,
                Some(&guard)
            ),
            DownloadDangerLevel::Malicious { .. }
        ));

        // Parallel Range segments cover every byte contiguously with zero gaps
        let segs = plan_parallel_segments(10_000_003, 4, 1_000_000, true);
        assert_eq!(segs.len(), 4);
        assert_eq!(segs[0].start_byte, 0);
        assert_eq!(segs.last().unwrap().end_byte, 10_000_002);
        let covered: u64 = segs.iter().map(DownloadSegmentPlan::byte_len).sum();
        assert_eq!(covered, 10_000_003);
        for pair in segs.windows(2) {
            assert_eq!(pair[0].end_byte + 1, pair[1].start_byte);
        }

        // Streaming constant-time SHA-256 verification + MOTW writing
        let tmp_file = std::env::temp_dir().join(format!(
            "singularity_dl_verify_{}.tar.xz",
            std::process::id()
        ));
        std::fs::write(&tmp_file, b"Singularity verified download payload").unwrap();
        let hex_digest = sha256_file_hex(&tmp_file).expect("sha256");
        assert!(verify_file_sha256(&tmp_file, &hex_digest).expect("verify true"));
        let wrong = "0".repeat(64);
        assert!(!verify_file_sha256(&tmp_file, &wrong).expect("verify false"));

        let motw = write_mark_of_the_web(
            &tmp_file,
            "https://example.org/release.tar.xz",
            Some("https://example.org/releases"),
        )
        .expect("MOTW write");
        if let MotwWriteOutcome::SidecarZoneIdentifierFallback(ref sidecar) = motw {
            let text = std::fs::read_to_string(sidecar).unwrap();
            assert!(text.contains("ZoneId=3"));
            assert!(text.contains("HostUrl=https://example.org/release.tar.xz"));
            let _ = std::fs::remove_file(sidecar);
        }
        let _ = std::fs::remove_file(&tmp_file);
    }

    #[test]
    fn test_windows_trailing_dot_space_reserved_names_routing_and_non_ascii_sha256() {
        // Trailing space + dot bypass must still trigger double-extension and executable detection
        assert!(matches!(
            classify_download_danger("facture.pdf.exe .", "https://example.org/a", None, None),
            DownloadDangerLevel::DangerousDoubleExtension { .. }
        ));
        assert!(matches!(
            classify_download_danger("evil.exe . .", "https://example.org/a", None, None),
            DownloadDangerLevel::PotentiallyDangerousExecutable { extension } if extension == "exe"
        ));

        // Sanitizer strips trailing dots/spaces iteratively and neutralizes Windows reserved names
        assert_eq!(sanitize_filename_component("facture.pdf.exe ."), "facture.pdf.exe");
        assert_eq!(sanitize_filename_component("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_filename_component("nul"), "_nul");
        assert_eq!(sanitize_filename_component("COM1.exe ."), "_COM1.exe");

        // add_routing_rule rejects path traversal (`..`) and UNC/leading-backslash paths
        let mut mgr = DownloadManager::new("/tmp/singularity-dl", 2);
        for bad_dir in [
            "../escape",
            "/tmp/singularity-dl/../../etc",
            r"\\attacker\share\drop",
            "//attacker/share",
            r"\Windows\System32",
        ] {
            mgr.add_routing_rule(DownloadRoutingRule {
                id: format!("bad-{}", bad_dir),
                category: None,
                extension_glob: None,
                source_domain_glob: None,
                target_dir: bad_dir.to_string(),
                filename_template: None,
                enabled: true,
            });
        }
        assert!(mgr.routing_rules().is_empty());

        // Non-ASCII 64-byte string must return Err without UTF-8 char-boundary panic
        let bad_sha = format!("a\u{00E9}{}", "a".repeat(61));
        assert_eq!(bad_sha.len(), 64);
        assert!(decode_sha256_hex(&bad_sha).is_err());
    }

    #[test]
    fn test_routing_confinement_ssrf_collision_skip_and_motw_hardening() {
        let mut mgr = DownloadManager::new("/tmp/singularity-dl", 2);

        // Reject arbitrary absolute paths outside default_download_dir, drive-relative, and NTFS ADS
        for bad_dir in [
            "/etc/cron.d",
            "/home/user/.ssh",
            "C:/Windows/System32",
            "C:relative",
            "archives:stream",
            "/tmp/singularity-dl-evil",
        ] {
            mgr.add_routing_rule(DownloadRoutingRule {
                id: format!("escape-{}", bad_dir),
                category: None,
                extension_glob: None,
                source_domain_glob: None,
                target_dir: bad_dir.to_string(),
                filename_template: None,
                enabled: true,
            });
        }
        assert!(mgr.routing_rules().is_empty());

        // Relative subdir is resolved inside default_download_dir
        mgr.add_routing_rule(DownloadRoutingRule {
            id: "docs-rel".into(),
            category: Some(DownloadCategory::Documents),
            extension_glob: None,
            source_domain_glob: None,
            target_dir: "docs/pdfs".into(),
            filename_template: None,
            enabled: true,
        });
        assert_eq!(mgr.routing_rules().len(), 1);
        assert!(mgr.routing_rules()[0].target_dir.contains("singularity-dl"));

        // SSRF & arbitrary URL schemes are auto-blocked
        for bad_url in [
            "file:///etc/passwd",
            "smb://10.0.0.5/share/file.bin",
            "http://127.0.0.1:48760/api/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/local",
            "https://user:pass@example.org/a.pdf",
            "http://localhost/test.pdf",
        ] {
            assert!(validate_download_url(bad_url).is_err(), "expected SSRF rejection for {}", bad_url);
            let id = mgr.enqueue_download(
                bad_url,
                "report.pdf",
                None,
                Some("application/pdf"),
                Some(1024),
                false,
                None,
                1_700_000_000,
            );
            assert!(matches!(
                mgr.get(id).unwrap().state,
                DownloadState::BlockedDanger { .. }
            ));
        }

        // CollisionPolicy::Skip must cancel duplicate download instead of overwriting
        mgr.set_collision_policy(CollisionPolicy::Skip);
        let first = mgr.enqueue_download(
            "https://example.org/manual.pdf",
            "manual.pdf",
            None,
            Some("application/pdf"),
            Some(2048),
            false,
            None,
            1_700_000_001,
        );
        let dup = mgr.enqueue_download(
            "https://example.org/manual.pdf",
            "manual.pdf",
            None,
            Some("application/pdf"),
            Some(2048),
            false,
            None,
            1_700_000_002,
        );
        assert_eq!(mgr.get(first).unwrap().state, DownloadState::InProgress);
        assert_eq!(mgr.get(dup).unwrap().state, DownloadState::Canceled);
        assert!(mgr.get(dup).unwrap().segments.is_empty());
        assert_eq!(mgr.active_count(), 1);

        // MOTW refuses non-regular files (directories)
        assert!(write_mark_of_the_web(&std::env::temp_dir(), "https://example.org/a", None).is_err());
    }

    #[test]
    fn test_cef_upsert_find_auto_open_tracked_paths_and_legacy_serde() {
        let mut mgr = DownloadManager::new("/tmp/singularity-dl", 4);

        // Initial CEF download creation
        let id = mgr.upsert_cef_download(
            42,
            "https://cdn.example.org/report.pdf",
            "report.pdf",
            "/tmp/singularity-dl/report.pdf",
            256_000,
            Some(1_024_000),
            128_000,
            25,
            false,
            false,
            false,
            1_700_000_100,
        );
        let rec = mgr.find_by_cef_id(42).expect("CEF record exists");
        assert_eq!(rec.id, id);
        assert_eq!(rec.cef_download_id, Some(42));
        assert_eq!(rec.state, DownloadState::InProgress);
        assert_eq!(rec.received_bytes, 256_000);
        assert_eq!(rec.total_bytes, Some(1_024_000));
        assert_eq!(rec.speed_bps, 128_000);
        assert_eq!(rec.percent, 25);
        assert!(!rec.auto_open);

        // Toggle auto_open (permitted strictly for safe allowlisted passive types like PDF)
        assert!(mgr.set_auto_open(id, true));
        assert!(!mgr.set_auto_open(999_999, true));
        assert!(mgr.get(id).unwrap().auto_open);

        // Pause update keeps same internal id and zeroes speed
        let same_id = mgr.upsert_cef_download(
            42,
            "https://cdn.example.org/report.pdf",
            "report.pdf",
            "/tmp/singularity-dl/report.pdf",
            512_000,
            Some(1_024_000),
            64_000,
            50,
            true,
            false,
            false,
            1_700_000_105,
        );
        assert_eq!(same_id, id);
        let paused = mgr.find_by_cef_id(42).unwrap();
        assert_eq!(paused.state, DownloadState::Paused);
        assert_eq!(paused.speed_bps, 0);
        assert_eq!(paused.percent, 50);

        // Complete update sets percent = 100 and state = Completed
        let same_id_done = mgr.upsert_cef_download(
            42,
            "https://cdn.example.org/report.pdf",
            "report-final.pdf",
            "/tmp/singularity-dl/report-final.pdf",
            1_024_000,
            Some(1_024_000),
            0,
            -1,
            false,
            true,
            false,
            1_700_000_110,
        );
        assert_eq!(same_id_done, id);
        let done = mgr.get(id).unwrap();
        assert_eq!(done.state, DownloadState::Completed);
        assert_eq!(done.filename, "report-final.pdf");
        assert_eq!(done.destination_path, "/tmp/singularity-dl/report-final.pdf");
        assert_eq!(done.percent, 100);
        assert_eq!(done.speed_bps, 0);

        // Canceled CEF download
        let canceled_id = mgr.upsert_cef_download(
            77,
            "https://cdn.example.org/video.mp4",
            "video.mp4",
            "/tmp/singularity-dl/video.mp4",
            1024,
            None,
            0,
            -1,
            false,
            false,
            true,
            1_700_000_115,
        );
        assert_eq!(mgr.get(canceled_id).unwrap().state, DownloadState::Canceled);
        assert_eq!(mgr.get(canceled_id).unwrap().percent, -1);

        let paths = mgr.tracked_destination_paths();
        assert_eq!(
            paths,
            vec![
                "/tmp/singularity-dl/report-final.pdf".to_string(),
                "/tmp/singularity-dl/video.mp4".to_string(),
            ]
        );

        // Legacy JSON missing new serde(default) fields must deserialize cleanly
        let legacy_json = r#"{
            "id": 9,
            "url": "https://example.org/old.pdf",
            "referring_page_url": null,
            "filename": "old.pdf",
            "destination_path": "/tmp/singularity-dl/old.pdf",
            "mime_type": "application/pdf",
            "category": "Documents",
            "danger_level": "Safe",
            "state": "Completed",
            "total_bytes": 4096,
            "received_bytes": 4096,
            "expected_sha256": null,
            "segments": [],
            "created_at_unix": 1700000000,
            "updated_at_unix": 1700000001,
            "retry_count": 0
        }"#;
        let parsed: DownloadRecord =
            serde_json::from_str(legacy_json).expect("legacy DownloadRecord deserialize");
        assert_eq!(parsed.cef_download_id, None);
        assert_eq!(parsed.speed_bps, 0);
        assert_eq!(parsed.percent, -1);
        assert!(!parsed.auto_open);
    }

    #[test]
    fn test_remove_record_clear_completed_and_export_import() {
        let mut mgr = DownloadManager::new("/tmp/singularity-dl", 2);

        let d_active = mgr.upsert_cef_download(
            1,
            "https://example.org/active.zip",
            "active.zip",
            "/tmp/singularity-dl/active.zip",
            500,
            Some(1000),
            250,
            50,
            false,
            false,
            false,
            1_700_000_001,
        );
        let d_paused = mgr.upsert_cef_download(
            2,
            "https://example.org/paused.zip",
            "paused.zip",
            "/tmp/singularity-dl/paused.zip",
            100,
            Some(1000),
            0,
            10,
            true,
            false,
            false,
            1_700_000_002,
        );
        let d_done = mgr.upsert_cef_download(
            3,
            "https://example.org/done.pdf",
            "done.pdf",
            "/tmp/singularity-dl/done.pdf",
            2000,
            Some(2000),
            0,
            100,
            false,
            true,
            false,
            1_700_000_003,
        );
        let d_canceled = mgr.upsert_cef_download(
            4,
            "https://example.org/canceled.iso",
            "canceled.iso",
            "/tmp/singularity-dl/canceled.iso",
            10,
            Some(5000),
            0,
            0,
            false,
            false,
            true,
            1_700_000_004,
        );
        let d_failed = mgr.enqueue_download(
            "https://example.org/failed.tar.gz",
            "failed.tar.gz",
            None,
            None,
            Some(4096),
            false,
            None,
            1_700_000_005,
        );
        assert!(mgr.mark_failed(d_failed, "network timeout", 1_700_000_006));

        // Export before clearing and import into a fresh manager
        let exported = mgr.export_records();
        assert_eq!(exported.len(), 5);

        let mut restored = DownloadManager::new("/tmp/singularity-dl", 2);
        restored.import_records(exported);
        assert_eq!(restored.records().len(), 5);
        // Previously InProgress download must be marked Paused with 0 speed on restore
        let restored_active = restored.get(d_active).unwrap();
        assert_eq!(restored_active.state, DownloadState::Paused);
        assert_eq!(restored_active.speed_bps, 0);
        // next_id must advance past max imported id
        let next_created = restored.enqueue_download(
            "https://example.org/fresh.txt",
            "fresh.txt",
            None,
            None,
            Some(128),
            false,
            None,
            1_700_000_020,
        );
        assert!(next_created > d_failed);

        // remove_record removes single entry without touching others
        assert!(mgr.remove_record(d_paused));
        assert!(!mgr.remove_record(d_paused));
        assert!(mgr.get(d_paused).is_none());
        assert_eq!(mgr.records().len(), 4);

        // clear_completed removes Completed, Canceled, and Failed (3 items), keeping active
        let cleared = mgr.clear_completed();
        assert_eq!(cleared, 3);
        assert!(mgr.get(d_done).is_none());
        assert!(mgr.get(d_canceled).is_none());
        assert!(mgr.get(d_failed).is_none());
        assert!(mgr.get(d_active).is_some());
        assert_eq!(mgr.records().len(), 1);
    }

    #[test]
    fn test_s4_download_auto_open_danger_recalc_and_import_sanitization() {
        let mut mgr = DownloadManager::new(r"C:\Users\alice\Downloads", 2);
        let now = 1_700_001_000;

        // 1. Extended Windows executable / NTLM-leak extensions must be blocked from auto_open & open
        for bad_name in [
            "run.exe",
            "leak.url",
            "ntlm.scf",
            "help.chm",
            "pkg.msix",
            "lib.library-ms",
            "search.searchConnector-ms",
            "cfg.settingcontent-ms",
            "script.py",
            "shortcut.lnk",
            "page.html",
            "vector.svg",
        ] {
            assert!(
                !is_safe_auto_open_filename(bad_name),
                "auto_open allowlist must reject '{}'",
                bad_name
            );
        }
        assert!(is_blocked_open_download_path(r"C:\Users\alice\Downloads\leak.url"));
        assert!(is_blocked_open_download_path(r"C:\Users\alice\Downloads\evil.exe"));
        assert!(is_blocked_open_download_path(r"C:\Users\alice\Downloads\s.searchConnector-ms"));
        assert!(!is_blocked_open_download_path(r"C:\Users\alice\Downloads\report.pdf"));

        // 2. upsert_cef_download with EMPTY url must still classify .exe / .url as dangerous
        let empty_url_exe = mgr.upsert_cef_download(
            101,
            "",
            "installer.exe",
            r"C:\Users\alice\Downloads\installer.exe",
            512,
            Some(512),
            0,
            100,
            false,
            true,
            false,
            now,
        );
        assert!(!mgr.get(empty_url_exe).unwrap().danger_level.is_safe());
        assert!(!mgr.set_auto_open(empty_url_exe, true));

        // 3. upsert_cef_download updating destination_path to .exe must recalculate danger & strip auto_open
        let safe_id = mgr.upsert_cef_download(
            102,
            "https://example.org/manual.pdf",
            "manual.pdf",
            r"C:\Users\alice\Downloads\manual.pdf",
            100,
            Some(1000),
            50,
            10,
            false,
            false,
            false,
            now,
        );
        assert!(mgr.get(safe_id).unwrap().danger_level.is_safe());
        assert!(mgr.set_auto_open(safe_id, true));
        assert!(mgr.get(safe_id).unwrap().auto_open);
        // Now destination_path changes to a dangerous .url NTLM vector
        mgr.upsert_cef_download(
            102,
            "https://example.org/manual.pdf",
            "manual.pdf",
            r"C:\Users\alice\Downloads\manual.url",
            1000,
            Some(1000),
            0,
            100,
            false,
            true,
            false,
            now + 1,
        );
        let updated = mgr.get(safe_id).unwrap();
        assert!(!updated.danger_level.is_safe());
        assert!(!updated.auto_open, "auto_open must be cleared when destination_path becomes dangerous");

        // 4. import_records must strip auto_open from dangerous entries and clear UNC/traversal/ADS paths
        let mut tampered = mgr.export_records();
        tampered[0].auto_open = true;
        tampered[0].destination_path = r"\\attacker\share\evil.exe".into();
        let mut traversal_rec = tampered[0].clone();
        traversal_rec.id = 999;
        traversal_rec.filename = "report.pdf".into();
        traversal_rec.destination_path = r"C:\Users\alice\Downloads\..\Windows\cmd.exe".into();
        let mut ads_rec = tampered[0].clone();
        ads_rec.id = 1000;
        ads_rec.filename = "report.pdf".into();
        ads_rec.destination_path = r"C:\Users\alice\Downloads\report.pdf:stream".into();
        tampered.push(traversal_rec);
        tampered.push(ads_rec);

        let mut restored = DownloadManager::new(r"C:\Users\alice\Downloads", 2);
        restored.import_records(tampered);
        assert!(!restored.get(empty_url_exe).unwrap().auto_open);
        assert!(restored.get(empty_url_exe).unwrap().destination_path.is_empty());
        assert!(restored.get(999).unwrap().destination_path.is_empty());
        assert!(restored.get(1000).unwrap().destination_path.is_empty());
        for p in restored.tracked_destination_paths() {
            assert!(is_safe_download_destination_path(&p));
        }
    }

    #[test]
    fn test_validate_download_url_blocks_non_canonical_ipv4_and_ipv6_zone_id_ssrf() {
        for bad_url in [
            "http://127.1:48760/api/secret",
            "http://0177.0.0.1:48760/",
            "http://017700000001/",
            "http://0x7f.0.0.1/",
            "http://169.254.43518/latest/meta-data/",
            "http://[::1%25lo]:48760/",
            "http://[fe80::1%25eth0]:48760/",
            "https://01.1.1.1/file.zip",
            "https://16843009/file.zip",
            "http://9999999999/file.zip",
            "http://256.0.0.1/file.zip",
            "http://08.0.0.1/file.zip",
        ] {
            assert!(
                validate_download_url(bad_url).is_err(),
                "expected anti-SSRF Err for {}",
                bad_url
            );
        }

        for good_url in [
            "https://1.1.1.1/file.zip",
            "https://dns.quad9.net/file.zip",
            "https://s3.amazonaws.com/bucket/archive.tar.gz",
            "https://[2606:4700:4700::1111]/file.zip",
        ] {
            assert!(
                validate_download_url(good_url).is_ok(),
                "expected Ok for legitimate URL {}",
                good_url
            );
        }
    }

    #[test]
    fn test_blocked_danger_cannot_be_bypassed_via_cancel_and_retry() {
        let mut mgr = DownloadManager::new("/tmp/singularity-dl", 4);
        let guard = ThreatGuard::default();

        // 1. Malware URL auto-blocked into BlockedDanger cannot be canceled or retried
        let malware_id = mgr.enqueue_download(
            "https://malware.testing.google.test/payload.exe",
            "payload.exe",
            None,
            Some("application/octet-stream"),
            Some(4096),
            false,
            Some(&guard),
            1_700_000_000,
        );
        assert!(matches!(
            mgr.get(malware_id).unwrap().state,
            DownloadState::BlockedDanger { .. }
        ));
        assert!(!mgr.cancel(malware_id, 1_700_000_001));
        assert!(!mgr.retry(malware_id, 1_700_000_002));
        assert!(matches!(
            mgr.get(malware_id).unwrap().state,
            DownloadState::BlockedDanger { .. }
        ));

        // 2. Non-canonical SSRF URL and Unicode RLO spoofing also stay BlockedDanger
        let ssrf_id = mgr.enqueue_download(
            "http://127.1:48760/api/secret",
            "secret.json",
            None,
            None,
            Some(512),
            false,
            Some(&guard),
            1_700_000_003,
        );
        assert!(matches!(
            mgr.get(ssrf_id).unwrap().state,
            DownloadState::BlockedDanger { .. }
        ));
        assert!(!mgr.cancel(ssrf_id, 1_700_000_004));
        assert!(!mgr.retry(ssrf_id, 1_700_000_005));
        assert!(matches!(
            mgr.get(ssrf_id).unwrap().state,
            DownloadState::BlockedDanger { .. }
        ));

        let rlo_id = mgr.enqueue_download(
            "https://example.org/file",
            "invoice_\u{202E}fdp.exe",
            None,
            None,
            Some(512),
            false,
            Some(&guard),
            1_700_000_006,
        );
        assert!(matches!(
            mgr.get(rlo_id).unwrap().state,
            DownloadState::BlockedDanger { .. }
        ));
        assert!(!mgr.cancel(rlo_id, 1_700_000_007));
        assert!(!mgr.retry(rlo_id, 1_700_000_008));
        assert!(matches!(
            mgr.get(rlo_id).unwrap().state,
            DownloadState::BlockedDanger { .. }
        ));

        // 3. Defense-in-depth on imported records: even if a persisted record was tampered to
        // Canceled/Failed, retry() must refuse auto-blocked danger levels and invalid URLs.
        let mut tampered = mgr.export_records();
        for rec in &mut tampered {
            rec.state = DownloadState::Canceled;
        }
        // Also tamper an SSRF record's danger_level to Safe to verify validate_download_url() guard
        let mut tampered_ssrf = tampered[1].clone();
        tampered_ssrf.id = 777;
        tampered_ssrf.danger_level = DownloadDangerLevel::Safe;
        tampered_ssrf.state = DownloadState::Failed {
            reason: "tampered".into(),
        };
        tampered.push(tampered_ssrf);

        let mut restored = DownloadManager::new("/tmp/singularity-dl", 4);
        restored.import_records(tampered);
        assert!(!restored.retry(malware_id, 1_700_000_010));
        assert!(!restored.retry(ssrf_id, 1_700_000_011));
        assert!(!restored.retry(rlo_id, 1_700_000_012));
        assert!(!restored.retry(777, 1_700_000_013));
        assert_eq!(restored.active_count(), 0);
        assert_eq!(restored.queued_count(), 0);
    }

    #[test]
    fn test_upsert_cef_download_unchanged_ticks_and_identity_change_reclassification() {
        let mut mgr = DownloadManager::new("/tmp/downloads", 4);
        let now = 1_700_100_000;

        // 1. Initial safe download + enable auto_open
        let id1 = mgr.upsert_cef_download(
            501,
            "https://example.org/manual.pdf",
            "manual.pdf",
            "/tmp/downloads/manual.pdf",
            1024,
            Some(100_000),
            50_000,
            1,
            false,
            false,
            false,
            now,
        );
        assert_eq!(mgr.get(id1).unwrap().destination_path, "/tmp/downloads/manual.pdf");
        assert_eq!(mgr.get(id1).unwrap().category, DownloadCategory::Documents);
        assert!(mgr.get(id1).unwrap().danger_level.is_safe());
        assert!(mgr.set_auto_open(id1, true));

        // 2. 200 unchanged progress ticks update progress fields while preserving safety/category
        for tick in 1u64..=200 {
            let same = mgr.upsert_cef_download(
                501,
                "https://example.org/manual.pdf",
                "manual.pdf",
                "/tmp/downloads/manual.pdf",
                1024 + tick * 400,
                Some(100_000),
                64_000,
                (tick / 2) as i32,
                false,
                false,
                false,
                now + tick,
            );
            assert_eq!(same, id1);
        }
        let rec1 = mgr.get(id1).unwrap();
        assert_eq!(rec1.received_bytes, 1024 + 200 * 400);
        assert_eq!(rec1.percent, 100);
        assert!(rec1.danger_level.is_safe());
        assert!(rec1.auto_open);

        // 3. Filename changes to executable -> category & danger recalculated, auto_open stripped
        mgr.upsert_cef_download(
            501,
            "https://example.org/manual.pdf",
            "installer.exe",
            "/tmp/downloads/manual.pdf",
            100_000,
            Some(100_000),
            0,
            100,
            false,
            true,
            false,
            now + 201,
        );
        let rec1_after = mgr.get(id1).unwrap();
        assert_eq!(rec1_after.category, DownloadCategory::Executables);
        assert!(!rec1_after.danger_level.is_safe());
        assert!(!rec1_after.auto_open);

        // 4. URL changes to SSRF loopback -> danger recalculated, auto_open stripped
        let id2 = mgr.upsert_cef_download(
            502,
            "https://example.org/notes.txt",
            "notes.txt",
            "/tmp/downloads/notes.txt",
            10,
            Some(100),
            10,
            10,
            false,
            false,
            false,
            now,
        );
        assert!(mgr.set_auto_open(id2, true));
        mgr.upsert_cef_download(
            502,
            "http://127.0.0.1:8080/internal",
            "notes.txt",
            "/tmp/downloads/notes.txt",
            100,
            Some(100),
            0,
            100,
            false,
            true,
            false,
            now + 1,
        );
        let rec2 = mgr.get(id2).unwrap();
        assert!(!rec2.danger_level.is_safe());
        assert!(!rec2.auto_open);

        // 5. Unsafe UNC destination_path update must NOT overwrite safe path, yet MUST reclassify danger
        let id3 = mgr.upsert_cef_download(
            503,
            "https://example.org/report.pdf",
            "report.pdf",
            "/tmp/downloads/report.pdf",
            10,
            Some(100),
            10,
            10,
            false,
            false,
            false,
            now,
        );
        assert_eq!(mgr.get(id3).unwrap().destination_path, "/tmp/downloads/report.pdf");
        assert!(mgr.set_auto_open(id3, true));
        mgr.upsert_cef_download(
            503,
            "https://example.org/report.pdf",
            "report.pdf",
            r"\\attacker\share\evil.exe",
            100,
            Some(100),
            0,
            100,
            false,
            true,
            false,
            now + 1,
        );
        let rec3 = mgr.get(id3).unwrap();
        assert_eq!(rec3.destination_path, "/tmp/downloads/report.pdf");
        assert!(!rec3.danger_level.is_safe());
        assert!(!rec3.auto_open);
    }

    #[test]
    fn test_autorename_200_collisions_and_single_pass_danger_for_paths() {
        // 1. Direct resolve_collision_filename with 200 colliding compound-extension entries (mixed case)
        let mut existing = Vec::with_capacity(200);
        existing.push("archive.tar.gz".to_string());
        for i in 1..200 {
            if i % 10 == 0 {
                existing.push(format!("ARCHIVE ({}).TAR.GZ", i));
            } else {
                existing.push(format!("archive ({}).tar.gz", i));
            }
        }
        let resolved = resolve_collision_filename(
            "archive.tar.gz",
            &existing,
            CollisionPolicy::AutoRename,
        );
        assert_eq!(resolved.as_deref(), Some("archive (200).tar.gz"));

        // 2. DownloadManager::enqueue_download with 205 colliding downloads in the same directory
        let mut mgr = DownloadManager::new("/tmp/singularity-dl-collisions", 4);
        let mut seen = HashSet::new();
        for idx in 0..205 {
            let id = mgr.enqueue_download(
                "https://example.org/bundle.tar.gz",
                "bundle.tar.gz",
                None,
                Some("application/gzip"),
                Some(1024),
                false,
                None,
                1_700_200_000 + idx as u64,
            );
            let name = mgr.get(id).unwrap().filename.clone();
            assert!(seen.insert(name.clone()), "duplicate filename '{}'", name);
        }
        assert!(seen.contains("bundle.tar.gz"));
        assert!(seen.contains("bundle (1).tar.gz"));
        assert!(seen.contains("bundle (204).tar.gz"));

        // 3. classify_download_danger_for_paths parity across URL / filename / dest_base combinations
        assert!(classify_download_danger_for_paths(
            "report.pdf",
            "/tmp/report.pdf",
            "https://example.org/report.pdf",
            None,
            None
        )
        .is_safe());
        assert!(!classify_download_danger_for_paths(
            "report.pdf",
            "/tmp/payload.exe",
            "https://example.org/report.pdf",
            None,
            None
        )
        .is_safe());
        assert!(!classify_download_danger_for_paths(
            "payload.exe",
            "/tmp/report.pdf",
            "",
            None,
            None
        )
        .is_safe());
    }

    #[test]
    fn test_bug04_ephemeral_private_downloads_filtered_and_purged() {
        let mut mgr = DownloadManager::new("/tmp/singularity-dl-private", 2);
        let now = 1_700_300_000;

        // 1. Normal download
        let public_id = mgr.enqueue_download(
            "https://example.org/public.pdf",
            "public.pdf",
            None,
            Some("application/pdf"),
            Some(2048),
            false,
            None,
            now,
        );

        // 2. Private download (enqueued) + private CEF download (upserted)
        let priv_enqueued_id = mgr.enqueue_download(
            "https://secret.example.org/private_report.pdf",
            "private_report.pdf",
            None,
            Some("application/pdf"),
            Some(4096),
            false,
            None,
            now + 1,
        );
        assert!(mgr.mark_ephemeral_private(priv_enqueued_id));
        assert!(!mgr.mark_ephemeral_private(999_999));

        // 3. Queued normal download (waiting behind 2 active slots: public + priv_enqueued)
        let queued_public_id = mgr.enqueue_download(
            "https://example.org/queued.zip",
            "queued.zip",
            None,
            Some("application/zip"),
            Some(1024),
            false,
            None,
            now + 2,
        );
        assert_eq!(mgr.get(queued_public_id).unwrap().state, DownloadState::Queued);

        let priv_cef_id = mgr.upsert_cef_download(
            42,
            "https://secret.example.org/cef_secret.bin",
            "cef_secret.bin",
            "/tmp/singularity-dl-private/cef_secret.bin",
            512,
            Some(512),
            0,
            100,
            false,
            true,
            false,
            now + 3,
        );
        assert!(mgr.mark_ephemeral_private(priv_cef_id));

        // All 4 records exist in RAM, but persistent_records() excludes the 2 ephemeral private ones.
        assert_eq!(mgr.records().len(), 4);
        let persistent = mgr.persistent_records();
        assert_eq!(persistent.len(), 2);
        assert!(persistent.iter().any(|r| r.id == public_id));
        assert!(persistent.iter().any(|r| r.id == queued_public_id));
        assert!(persistent.iter().all(|r| !r.ephemeral_private));
        assert!(!persistent.iter().any(|r| r.id == priv_enqueued_id || r.id == priv_cef_id));

        // `ephemeral_private` is skipped during serialization and defaults to false on deserialize.
        let priv_json = serde_json::to_string(mgr.get(priv_enqueued_id).unwrap()).unwrap();
        assert!(!priv_json.contains("ephemeral_private"));
        let deserialized: DownloadRecord = serde_json::from_str(&priv_json).unwrap();
        assert!(!deserialized.ephemeral_private);

        // Exiting private mode purges all ephemeral private downloads from RAM and promotes queued.
        let purged = mgr.purge_ephemeral_private();
        assert_eq!(purged, 2);
        assert_eq!(mgr.records().len(), 2);
        assert!(mgr.get(priv_enqueued_id).is_none());
        assert!(mgr.get(priv_cef_id).is_none());
        assert!(mgr.get(public_id).is_some());
        assert_eq!(
            mgr.get(queued_public_id).unwrap().state,
            DownloadState::InProgress
        );
        assert_eq!(mgr.purge_ephemeral_private(), 0);
    }

    #[test]
    fn test_download_speed_estimator_accuracy_save_dialog_pause_step_and_stall() {
        let mut est = DownloadSpeedEstimator::new();

        // 1. Zero-byte ticks (e.g. while Save As dialog or TLS handshake is open) return 0 and
        // do not pollute the subsequent transfer speed.
        assert_eq!(est.record(0, 0, false), 0);
        assert_eq!(est.record(8_000, 0, false), 0);

        // First payload arrival after an 8-second Save As dialog (already buffered 5 MB).
        assert_eq!(est.record(8_000, 5_000_000, false), 0);
        // 100ms later (< 250ms minimum span): still warming up, no bogus burst flashed.
        assert_eq!(est.record(8_100, 6_000_000, false), 0);
        // 300ms after first byte: 3 MB transferred in 0.3s => exact 10_000_000 B/s!
        let spd1 = est.record(8_300, 8_000_000, false);
        assert!(
            (9_800_000..=10_200_000).contains(&spd1),
            "expected ~10 MB/s immediately after 300ms, got {spd1}"
        );

        // Steady 10 MB/s for 5 seconds must remain accurately ~10 MB/s with zero sawtoothing.
        let mut t = 8_300u64;
        let mut bytes = 8_000_000u64;
        for _ in 0..25 {
            t += 200;
            bytes += 2_000_000;
            let spd = est.record(t, bytes, false);
            assert!(
                (9_800_000..=10_200_000).contains(&spd),
                "steady 10 MB/s drifted to {spd} at t={t}"
            );
        }

        // 2. Step-up to 30 MB/s: must converge within 3.5 seconds.
        for _ in 0..20 {
            t += 200;
            bytes += 6_000_000;
            let _ = est.record(t, bytes, false);
        }
        let stepped = est.current_bps();
        assert!(
            (28_000_000..=31_000_000).contains(&stepped),
            "expected convergence to ~30 MB/s, got {stepped}"
        );

        // 3. Pause for 60 seconds and resume at 20 MB/s: paused time must NEVER distort speed!
        assert_eq!(est.record(t + 100, bytes, true), 0);
        assert_eq!(est.current_bps(), 0);
        t += 60_000;
        assert_eq!(est.record(t, bytes, false), 0); // resume anchor
        t += 300;
        bytes += 6_000_000; // 20 MB/s
        let resumed_spd = est.record(t, bytes, false);
        assert!(
            (19_500_000..=20_500_000).contains(&resumed_spd),
            "expected ~20 MB/s right after resume, got {resumed_spd}"
        );

        // 4. Stall for 4.2 seconds (no new bytes) must cleanly drop speed to 0.
        for _ in 0..21 {
            t += 200;
            let _ = est.record(t, bytes, false);
        }
        assert_eq!(est.current_bps(), 0, "stalled download must report 0 B/s");

        // 5. Retry / byte regression resets cleanly and tracks the new run accurately.
        t += 200;
        assert_eq!(est.record(t, 1_000_000, false), 0);
        t += 500;
        let retry_spd = est.record(t, 3_500_000, false); // 2.5 MB in 0.5s => 5 MB/s
        assert!(
            (4_900_000..=5_100_000).contains(&retry_spd),
            "expected ~5 MB/s after retry reset, got {retry_spd}"
        );
    }

    #[test]
    fn test_zone01_downloader_unbracketed_ipv6_ssrf_next_id_overflow_dangling_symlink_and_progress() {
        // 1. Unbracketed IPv6 SSRF hosts must be blocked (not truncated to `fe80` / `fc00`)
        for bad_url in [
            "http://fe80::1/secret.bin",
            "https://fc00::1/admin.zip",
            "http://::1/local",
            "https://[1.1.1.1]evil/file.zip",
        ] {
            assert!(
                validate_download_url(bad_url).is_err(),
                "expected anti-SSRF Err for {}",
                bad_url
            );
        }

        // 2. Importing a record with id == u64::MAX must not panic on subsequent enqueue_download
        let mut mgr = DownloadManager::new("/tmp/singularity-dl-z01", 2);
        let id0 = mgr.enqueue_download(
            "https://example.org/a.pdf",
            "a.pdf",
            None,
            Some("application/pdf"),
            Some(u64::MAX),
            false,
            None,
            1_700_000_000,
        );
        assert!(mgr.update_progress(id0, u64::MAX, Some(u64::MAX), 1_700_000_001));
        assert_eq!(mgr.get(id0).unwrap().percent, 100);

        let mut exported = mgr.export_records();
        exported[0].id = u64::MAX;
        let mut restored = DownloadManager::new("/tmp/singularity-dl-z01", 2);
        restored.import_records(exported);
        let _id_after_max = restored.enqueue_download(
            "https://example.org/b.pdf",
            "b.pdf",
            None,
            Some("application/pdf"),
            Some(1024),
            false,
            None,
            1_700_000_002,
        );

        // 3. Dangling symlink inside base download directory must be rejected by add_routing_rule
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let base = std::env::temp_dir().join(format!(
                "singularity_dl_dangling_{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(&base).unwrap();
            let link = base.join("escape_link");
            let _ = symlink("/nonexistent_outside_singularity_target", &link);

            let mut sym_mgr = DownloadManager::new(base.to_string_lossy().as_ref(), 2);
            sym_mgr.add_routing_rule(DownloadRoutingRule {
                id: "dangling".into(),
                category: None,
                extension_glob: None,
                source_domain_glob: None,
                target_dir: "escape_link/sub".into(),
                filename_template: None,
                enabled: true,
            });
            assert!(
                sym_mgr.routing_rules().is_empty(),
                "dangling symlink routing target must be rejected"
            );
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn test_downloader_hardening_segment_cap_backslash_traversal_template_cap_and_ssrf_edges() {
        // 1. plan_parallel_segments caps huge max_segments safely and handles u64::MAX without overflow
        let segs = plan_parallel_segments(u64::MAX, usize::MAX, 1, true);
        assert_eq!(segs.len(), MAX_PARALLEL_SEGMENTS);
        assert_eq!(segs[0].start_byte, 0);
        assert_eq!(segs.last().unwrap().end_byte, u64::MAX - 1);
        for pair in segs.windows(2) {
            assert_eq!(pair[0].end_byte + 1, pair[1].start_byte);
        }

        // Inverted segment range reports byte_len() == 0
        let inverted = DownloadSegmentPlan {
            index: 0,
            start_byte: 500,
            end_byte: 100,
            range_header: String::new(),
        };
        assert_eq!(inverted.byte_len(), 0);

        // 2. Mixed-slash UNC prefixes and bidi chars rejected in destination path
        for bad_dest in [
            "/\\attacker/share/drop.pdf",
            "\\/attacker\\share\\drop.pdf",
            "/tmp/downloads/.. /evil.pdf",
            "/tmp/downloads/report_\u{202E}gpj.pdf",
        ] {
            assert!(
                !is_safe_download_destination_path(bad_dest),
                "expected unsafe destination path for {bad_dest}"
            );
        }

        // 3. Cross-platform backslash traversal rejected in routing rules (even on Linux)
        let mut mgr = DownloadManager::new("/tmp/singularity-dl", 2);
        for bad_dir in [
            "sub\\..\\..\\etc",
            "/\\attacker/share",
            "safe_\u{202E}dir",
        ] {
            mgr.add_routing_rule(DownloadRoutingRule {
                id: format!("bad-{bad_dir}"),
                category: None,
                extension_glob: None,
                source_domain_glob: None,
                target_dir: bad_dir.to_string(),
                filename_template: None,
                enabled: true,
            });
        }
        assert!(mgr.routing_rules().is_empty());

        // 4. Template expansion is bounded against amplification DoS
        let huge_tpl = "{name}_".repeat(500);
        let rendered = render_filename_template(
            &huge_tpl,
            "report.pdf",
            "example.com",
            "2026-12-06",
            DownloadCategory::Documents,
        );
        assert!(rendered.len() <= 512);

        // 5. validate_download_url rejects IPv6 transition/tunneling, IDNA fullwidth dots,
        // bracketed non-IPv6, and invalid/zero ports
        for bad_url in [
            "https://[::ffff:0:127.0.0.1]/file.zip",
            "https://[64:ff9b::169.254.169.254]/file.zip",
            "https://[2002:7f00:0001::1]/file.zip",
            "https://[2001::1]/file.zip",
            "https://[fec0::1]/file.zip",
            "https://127\u{3002}0\u{3002}0\u{3002}1/file.zip",
            "https://[dns.quad9.net]/file.zip",
            "https://example.org:0/file.zip",
            "https://example.org:99999/file.zip",
            "https://example.org:abc/file.zip",
        ] {
            assert!(
                validate_download_url(bad_url).is_err(),
                "expected SSRF/authority rejection for {bad_url}"
            );
        }

        // 6. constant_time_eq sanity
        assert!(constant_time_eq(b"abcdef012345", b"abcdef012345"));
        assert!(!constant_time_eq(b"abcdef012345", b"abcdef012346"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn test_v3038_upsert_cef_download_never_resurrects_canceled_or_completed() {
        let mut mgr = DownloadManager::new("/tmp/singularity-dl", 4);
        let id = mgr.upsert_cef_download(
            99,
            "https://cdn.example.org/download",
            "download",
            "/tmp/singularity-dl/download",
            0,
            Some(12_582_912),
            0,
            0,
            true,
            false,
            false,
            1_700_000_000,
        );
        assert_eq!(mgr.get(id).unwrap().state, DownloadState::Paused);
        assert!(mgr.cancel(id, 1_700_000_005));
        assert_eq!(mgr.get(id).unwrap().state, DownloadState::Canceled);

        // Late in-flight CEF progress tick for the same cef_id/url MUST NOT resurrect Canceled -> InProgress/Paused
        let same_id = mgr.upsert_cef_download(
            99,
            "https://cdn.example.org/download",
            "download",
            "/tmp/singularity-dl/download",
            65_536,
            Some(12_582_912),
            32_768,
            1,
            false,
            false,
            false,
            1_700_000_006,
        );
        assert_eq!(same_id, id);
        assert_eq!(mgr.get(id).unwrap().state, DownloadState::Canceled);

        // Completed download likewise must not revert to InProgress on a delayed tick
        let done_id = mgr.upsert_cef_download(
            100,
            "https://cdn.example.org/done.zip",
            "done.zip",
            "/tmp/singularity-dl/done.zip",
            1_024,
            Some(1_024),
            0,
            100,
            false,
            true,
            false,
            1_700_000_010,
        );
        assert_eq!(mgr.get(done_id).unwrap().state, DownloadState::Completed);
        let same_done = mgr.upsert_cef_download(
            100,
            "https://cdn.example.org/done.zip",
            "done.zip",
            "/tmp/singularity-dl/done.zip",
            512,
            Some(1_024),
            128,
            50,
            false,
            false,
            false,
            1_700_000_011,
        );
        assert_eq!(same_done, done_id);
        assert_eq!(mgr.get(done_id).unwrap().state, DownloadState::Completed);
    }

    #[test]
    fn test_v3046_import_records_normalizes_queued_and_detects_phantom_interrupted_downloads() {
        let mut mgr = DownloadManager::new("/tmp/singularity-dl-v3046", 1);
        let active_id = mgr.enqueue_download(
            "https://cdn.example.org/a.zip",
            "a.zip",
            None,
            Some("application/zip"),
            Some(10_000_000),
            true,
            None,
            1_700_000_000,
        );
        let queued_id = mgr.enqueue_download(
            "https://cdn.example.org/b.zip",
            "b.zip",
            None,
            Some("application/zip"),
            Some(5_000_000),
            true,
            None,
            1_700_000_001,
        );
        assert_eq!(mgr.get(active_id).unwrap().state, DownloadState::InProgress);
        assert_eq!(mgr.get(queued_id).unwrap().state, DownloadState::Queued);

        let exported = mgr.export_records();
        let mut restored = DownloadManager::new("/tmp/singularity-dl-v3046", 1);
        restored.import_records(exported);
        assert_eq!(restored.get(active_id).unwrap().state, DownloadState::Paused);
        assert_eq!(
            restored.get(queued_id).unwrap().state,
            DownloadState::Paused,
            "persisted Queued downloads must normalize to Paused on cold startup"
        );
        assert_eq!(restored.active_count(), 0);
        assert_eq!(restored.queued_count(), 0);

        // Phantom zero-byte empty-path `"download"` entry (e.g. unconfirmed 0 B / 13.2 MB)
        let mut phantom = restored.get(active_id).unwrap().clone();
        phantom.filename = "download".into();
        phantom.destination_path.clear();
        phantom.received_bytes = 0;
        phantom.total_bytes = Some(13_841_203);
        phantom.state = DownloadState::InProgress;
        assert!(DownloadManager::is_phantom_interrupted_download(&phantom));

        // Same entry after import (`Paused`, still 0 B and empty destination_path) is still phantom
        phantom.state = DownloadState::Paused;
        assert!(DownloadManager::is_phantom_interrupted_download(&phantom));

        // Completed, progressed, or real-named/path records must NEVER be flagged as phantom
        let mut real_progressed = phantom.clone();
        real_progressed.received_bytes = 4096;
        assert!(!DownloadManager::is_phantom_interrupted_download(&real_progressed));

        let mut real_path = phantom.clone();
        real_path.destination_path = "/tmp/singularity-dl-v3046/download".into();
        assert!(!DownloadManager::is_phantom_interrupted_download(&real_path));

        let mut real_name = phantom.clone();
        real_name.filename = "installer.zip".into();
        assert!(!DownloadManager::is_phantom_interrupted_download(&real_name));

        let mut completed = phantom;
        completed.state = DownloadState::Completed;
        assert!(!DownloadManager::is_phantom_interrupted_download(&completed));
    }
}
