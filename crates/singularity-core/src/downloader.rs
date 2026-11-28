//! Download Manager: Concurrency Queue (`max_concurrent`), Pause/Resume/Cancel/Retry,
//! Multi-Segment HTTP `Range` Planner, Constant-Time SHA-256 Verifier, Security Danger Analyzer
//! (Double Extensions, Unicode RLO U+202E, Mixed Downloads, ThreatGuard), Smart Compound Renaming,
//! Template Routing Rules, and Mark-of-the-Web (MOTW `Zone.Identifier` / `user.xdg.origin.url`).

use crate::blocker::{host_is_or_subdomain, normalize_host_cow, to_ascii_lowercase_cow};
use crate::tabs::wildcard_match;
use crate::threat_guard::{ThreatGuard, ThreatVerdict};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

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
        self.end_byte.saturating_sub(self.start_byte).saturating_add(1)
    }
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

const DANGEROUS_EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "msi", "msp", "bat", "cmd", "scr", "pif", "com", "vbs", "vbe", "js", "jse", "wsf",
    "wsh", "ps1", "psm1", "hta", "lnk", "reg", "dll", "cpl", "jar", "appimage", "sh", "bash",
    "deb", "rpm", "dmg", "pkg", "apk", "iso", "img",
];

const BENIGN_DECOY_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg",
    "png", "gif", "webp", "svg", "mp3", "mp4", "wav", "avi", "mkv", "zip", "rar", "7z",
];

#[inline]
fn ends_with_ascii_ci(s: &str, suffix_lower: &str) -> bool {
    s.len() >= suffix_lower.len()
        && s.as_bytes()[s.len() - suffix_lower.len()..].eq_ignore_ascii_case(suffix_lower.as_bytes())
}

#[inline]
fn starts_with_ascii_ci(s: &str, prefix_lower: &str) -> bool {
    s.len() >= prefix_lower.len()
        && s.as_bytes()[..prefix_lower.len()].eq_ignore_ascii_case(prefix_lower.as_bytes())
}

#[inline]
fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let hay = haystack.as_bytes();
    let needle = needle_lower.as_bytes();
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    let first = needle[0];
    let first_upper = first.to_ascii_uppercase();
    let end = hay.len() - needle.len();
    let mut i = 0;
    while i <= end {
        let b = hay[i];
        if (b == first || b == first_upper) && hay[i..i + needle.len()].eq_ignore_ascii_case(needle)
        {
            return true;
        }
        i += 1;
    }
    false
}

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
        || trimmed.chars().any(|c| c.is_control())
        || trimmed.starts_with('\\')
        || trimmed.starts_with("//")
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
        if dir_pre != base_pre
            || dir_root != base_root
            || dir_parts.len() < base_parts.len()
            || !dir_parts.starts_with(&base_parts)
        {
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
    // or its deepest existing ancestor to defeat symlinked parent escapes.
    if let Ok(canon_base) = std::fs::canonicalize(base_trimmed) {
        let mut check_path = candidate.as_path();
        loop {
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
    let base = if trimmed.is_empty() {
        "download".to_string()
    } else {
        trimmed.to_string()
    };
    if is_windows_reserved_device_name(&base) {
        format!("_{}", base)
    } else {
        base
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

    let rendered = template
        .replace("{name}", &clean_name)
        .replace("{stem}", stem)
        .replace("{ext}", ext)
        .replace("{domain}", &clean_domain)
        .replace("{date}", &clean_date)
        .replace("{category}", category.as_folder_name());

    sanitize_filename_component(&rendered)
}

fn resolve_collision_filename_with<F>(
    desired_name: &str,
    policy: CollisionPolicy,
    exists: F,
) -> Option<String>
where
    F: Fn(&str) -> bool,
{
    if !exists(desired_name) {
        return Some(desired_name.to_string());
    }

    match policy {
        CollisionPolicy::Overwrite | CollisionPolicy::Prompt => Some(desired_name.to_string()),
        CollisionPolicy::Skip => None,
        CollisionPolicy::AutoRename => {
            let (stem, ext) = split_compound_filename(desired_name);
            for n in 1u32..=10_000 {
                let candidate = format!("{} ({}){}", stem, n, ext);
                if !exists(&candidate) {
                    return Some(candidate);
                }
            }
            None
        }
    }
}

/// Resolves filename collisions while respecting compound extensions (`archive.tar.gz` -> `archive (1).tar.gz`).
pub fn resolve_collision_filename(
    desired_name: &str,
    existing_names: &[String],
    policy: CollisionPolicy,
) -> Option<String> {
    resolve_collision_filename_with(desired_name, policy, |cand| {
        existing_names.iter().any(|e| e.eq_ignore_ascii_case(cand))
    })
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

fn is_disallowed_download_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // CGNAT 100.64.0.0/10
        }
        std::net::IpAddr::V6(v6) => {
            let segs = v6.segments();
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xFE00) == 0xFC00 // ULA fc00::/7
                || (segs[0] & 0xFFC0) == 0xFE80 // Link-local fe80::/10
            {
                return true;
            }
            if segs[0..6] == [0, 0, 0, 0, 0, 0xFFFF] || segs[0..6] == [0, 0, 0, 0, 0, 0] {
                let mapped = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xFF) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xFF) as u8,
                );
                return is_disallowed_download_ip(std::net::IpAddr::V4(mapped));
            }
            false
        }
    }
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
    if authority.is_empty() || authority.contains('@') {
        return Err("Invalid download URL authority or embedded credentials".into());
    }
    let host = normalize_host_cow(trimmed);
    if host.is_empty()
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
    } else if let Some(v4) = host
        .parse::<u32>()
        .ok()
        .or_else(|| {
            host.strip_prefix("0x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
        })
        .map(std::net::Ipv4Addr::from)
    {
        if is_disallowed_download_ip(std::net::IpAddr::V4(v4)) {
            return Err(format!("Blocked obfuscated private/loopback IP '{}'", v4));
        }
    }
    Ok(())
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

    // 2. Unicode RLO (U+202E) / bidi override spoofing check
    for ch in filename.chars() {
        if is_bidi_spoofing_char(ch) {
            return DownloadDangerLevel::DangerousUnicodeSpoofing {
                codepoint: format!("U+{:04X}", ch as u32),
            };
        }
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

    // 4. Double-extension masquerading check (e.g. `report.pdf.exe`, `photo.jpg.vbs`, `evil.exe .`)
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
        let is_dangerous_exec = DANGEROUS_EXECUTABLE_EXTENSIONS
            .iter()
            .any(|&d| final_ext.eq_ignore_ascii_case(d));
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
        // 5. Potentially dangerous executable extension check
        if is_dangerous_exec {
            return DownloadDangerLevel::PotentiallyDangerousExecutable {
                extension: final_ext.to_ascii_lowercase(),
            };
        }
    }

    DownloadDangerLevel::Safe
}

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

    let max_by_size = (total_bytes / min_seg) as usize;
    let segment_count = max_segments.min(max_by_size).max(1);
    let base_chunk = total_bytes / (segment_count as u64);
    let remainder = total_bytes % (segment_count as u64);

    let mut plans = Vec::with_capacity(segment_count);
    let mut cursor = 0u64;
    for idx in 0..segment_count {
        let extra = u64::from((idx as u64) < remainder);
        let len = base_chunk + extra;
        let end = cursor + len - 1;
        plans.push(DownloadSegmentPlan {
            index: idx,
            start_byte: cursor,
            end_byte: end,
            range_header: format!("bytes={}-{}", cursor, end),
        });
        cursor = end + 1;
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
        diff |= x ^ y;
    }
    diff == 0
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
        std::fs::write(&ads_path, zone_payload.as_bytes())
            .map_err(|e| format!("Failed writing NTFS Zone.Identifier ADS: {}", e))?;
        return Ok(MotwWriteOutcome::WindowsZoneIdentifierAds(
            ads_path.to_string_lossy().into_owned(),
        ));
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
    let clean_src = source_url.replace(['\r', '\n', '\0'], "");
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
        let clean_ref = ref_url.replace(['\r', '\n', '\0'], "");
        if !clean_ref.is_empty() {
            if let Ok(c_ref_attr) = CString::new("user.xdg.referrer.url") {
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
        self.next_id += 1;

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

        if danger_level.is_safe() {
            let post_template_danger =
                classify_download_danger(&templated_name, url, referring_page_url, None);
            if !post_template_danger.is_safe() {
                danger_level = post_template_danger;
            }
        }

        let target_dir_path = Path::new(&target_dir);
        let resolved_filename = resolve_collision_filename_with(
            &templated_name,
            self.collision_policy,
            |cand| {
                self.records.iter().any(|r| {
                    r.filename.eq_ignore_ascii_case(cand)
                        && Path::new(&r.destination_path)
                            .parent()
                            .is_some_and(|p| p == target_dir_path)
                })
            },
        );
        let collision_skipped = resolved_filename.is_none();
        let final_filename = resolved_filename.unwrap_or(templated_name);

        let dest_path = Path::new(&target_dir)
            .join(&final_filename)
            .to_string_lossy()
            .into_owned();

        let segments = if collision_skipped {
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
                reason: format!("{:?}", danger_level),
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
        });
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
        if matches!(rec.state, DownloadState::Completed | DownloadState::Canceled) {
            return false;
        }
        rec.state = DownloadState::Canceled;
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
        rec.updated_at_unix = now_unix;
        self.promote_queued_downloads(now_unix);
        true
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
}
