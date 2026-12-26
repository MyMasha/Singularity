//! Local Read-Only Installed Browser Scanner & Open-Tab / Bookmark Importer.
//!
//! Detects installed Chromium-family browsers (Google Chrome, Microsoft Edge, Opera GX, Opera,
//! Brave, Vivaldi, Arc, Chromium, Thorium) and Gecko-family browsers (Mozilla Firefox, Zen,
//! LibreWolf, Floorp, Waterfox) on Windows and Linux, and extracts their currently open tabs
//! and bookmarks purely locally in safe Rust (zero external dependencies, strictly read-only).

use crate::common::{
    html_escape_into as escape_html_text_into, html_unescape as decode_html_entities,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

const MAX_SESSION_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LZ4_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
const MAX_TABS_PER_BROWSER: usize = 250;
const MAX_BOOKMARKS_PER_BROWSER: usize = 2000;
const MAX_BOOKMARK_IMPORT_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedTab {
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedBookmark {
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedBrowserInfo {
    pub id: String,
    pub name: String,
    pub engine: String,
    pub accent: String,
    pub open_tabs_count: usize,
    pub bookmarks_count: usize,
    pub sample_titles: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ExtractedBrowserData {
    pub tabs: Vec<ImportedTab>,
    pub bookmarks: Vec<ImportedBookmark>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BrowserEngineKind {
    Chromium,
    ChromiumRootProfile, // Opera / Opera GX put Sessions/ & Bookmarks right in the data root
    Firefox,
}

struct BrowserSpec {
    id: &'static str,
    name: &'static str,
    engine: BrowserEngineKind,
    accent: &'static str,
    data_dirs: Vec<PathBuf>,
    exe_paths: Vec<PathBuf>,
}

fn parse_flexible_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    let mut vals = [0u32; 4];
    let mut count = 0usize;
    for p in host.split('.') {
        if count >= 4 || p.is_empty() {
            return None;
        }
        let v = if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            u32::from_str_radix(hex, 16).ok()?
        } else if p.starts_with('0') && p.len() > 1 {
            if !p.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                return None;
            }
            u32::from_str_radix(p, 8).ok()?
        } else {
            p.parse::<u32>().ok()?
        };
        vals[count] = v;
        count += 1;
    }
    let addr = match &vals[..count] {
        [a] => *a,
        [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => (a << 24) | b,
        [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => (a << 24) | (b << 16) | c,
        [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
            (a << 24) | (b << 16) | (c << 8) | d
        }
        _ => return None,
    };
    Some(std::net::Ipv4Addr::from(addr))
}

fn is_loopback_or_unspecified_host(raw_host: &str) -> bool {
    let host_clean = raw_host.trim().trim_end_matches('.');
    if host_clean.is_empty() {
        return true;
    }
    let trimmed: Cow<'_, str> = if host_clean.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(host_clean.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host_clean)
    };
    let bare_with_zone = trimmed.trim_start_matches('[').trim_end_matches(']');
    let bare = bare_with_zone.split('%').next().unwrap_or(bare_with_zone);
    if bare.is_empty()
        || bare == "localhost"
        || bare.ends_with(".localhost")
        || bare == "::1"
        || bare == "::"
    {
        return true;
    }
    if let Some(v4) = parse_flexible_ipv4(bare) {
        return v4.is_loopback() || v4.is_unspecified();
    }
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => {
                if v6.is_loopback() || v6.is_unspecified() {
                    return true;
                }
                let segs = v6.segments();
                if segs[0..5] == [0, 0, 0, 0, 0] && segs[5] == 0xffff {
                    let mapped = std::net::Ipv4Addr::new(
                        (segs[6] >> 8) as u8,
                        (segs[6] & 0xff) as u8,
                        (segs[7] >> 8) as u8,
                        (segs[7] & 0xff) as u8,
                    );
                    return mapped.is_loopback() || mapped.is_unspecified();
                }
                false
            }
        };
    }
    false
}

fn extract_http_host_for_import(url: &str) -> Option<&str> {
    let sep = url.find("://")?;
    let after_scheme = &url[sep + 3..];
    let authority_end = after_scheme
        .find(['/', '?', '#', '\\'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.starts_with('[') {
        host_port.find(']').map(|end| &host_port[..=end])
    } else {
        let host = host_port.split(':').next().unwrap_or(host_port);
        if host.is_empty() {
            None
        } else {
            Some(host)
        }
    }
}

fn is_importable_http_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.len() < 10 || trimmed.len() > 2048 {
        return false;
    }
    if trimmed.chars().any(char::is_control) {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let is_http = bytes.get(..8).is_some_and(|b| b.eq_ignore_ascii_case(b"https://"))
        || bytes.get(..7).is_some_and(|b| b.eq_ignore_ascii_case(b"http://"));
    if !is_http {
        return false;
    }
    let Some(host) = extract_http_host_for_import(trimmed) else {
        return false;
    };
    !is_loopback_or_unspecified_host(host)
}

fn clean_title(raw: &str, url: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(140));
    for ch in raw.chars().filter(|c| !c.is_control()).take(140) {
        cleaned.push(ch);
    }
    let trimmed_title = cleaned.trim();
    if !trimmed_title.is_empty() {
        return if trimmed_title.len() == cleaned.len() {
            cleaned
        } else {
            trimmed_title.to_string()
        };
    }
    let trimmed_url = url.trim();
    let without_scheme = if trimmed_url.len() >= 8
        && trimmed_url.as_bytes()[..8].eq_ignore_ascii_case(b"https://")
    {
        &trimmed_url[8..]
    } else if trimmed_url.len() >= 7
        && trimmed_url.as_bytes()[..7].eq_ignore_ascii_case(b"http://")
    {
        &trimmed_url[7..]
    } else {
        trimmed_url
    };
    let host = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(trimmed_url);
    let clean_host = if host.len() >= 4 && host.as_bytes()[..4].eq_ignore_ascii_case(b"www.") {
        &host[4..]
    } else {
        host
    };
    clean_host.to_string()
}

// The Windows-only check in the middle makes the guards look redundant on other platforms.
#[allow(clippy::needless_bool)]
fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn open_file_no_follow(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "x86")
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0x20000;
        opts.custom_flags(O_NOFOLLOW);
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0x8000;
        opts.custom_flags(O_NOFOLLOW);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0x0100;
        opts.custom_flags(O_NOFOLLOW);
    }
    opts.open(path)
}

fn is_real_dir(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => !is_symlink_or_reparse(&meta) && meta.is_dir(),
        Err(_) => false,
    }
}

fn is_real_file(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => !is_symlink_or_reparse(&meta) && meta.is_file(),
        Err(_) => false,
    }
}

fn read_bounded_file(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let sym_meta = std::fs::symlink_metadata(path).ok()?;
    if is_symlink_or_reparse(&sym_meta)
        || !sym_meta.is_file()
        || sym_meta.len() == 0
        || sym_meta.len() > MAX_SESSION_FILE_BYTES
    {
        return None;
    }
    let file = open_file_no_follow(path).ok()?;
    let file_meta = file.metadata().ok()?;
    if is_symlink_or_reparse(&file_meta)
        || !file_meta.is_file()
        || file_meta.len() == 0
        || file_meta.len() > MAX_SESSION_FILE_BYTES
    {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if sym_meta.dev() != file_meta.dev() || sym_meta.ino() != file_meta.ino() {
            return None;
        }
    }
    let mut buf = Vec::with_capacity((file_meta.len() as usize).min(1024 * 1024));
    file.take(MAX_SESSION_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() || (buf.len() as u64) > MAX_SESSION_FILE_BYTES {
        return None;
    }
    Some(buf)
}

fn build_browser_catalog() -> Vec<BrowserSpec> {
    let mut specs = Vec::with_capacity(14);

    #[cfg(target_os = "windows")]
    {
        #[derive(Clone, Copy)]
        enum WinRoot {
            Local,
            Roaming,
            Pf,
            Pf86,
        }
        let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let roaming = std::env::var_os("APPDATA").map(PathBuf::from);
        let pf = std::env::var_os("ProgramFiles").map(PathBuf::from);
        let pf86 = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from);
        let resolve = |root: WinRoot, rel: &str| -> Option<PathBuf> {
            let base = match root {
                WinRoot::Local => &local,
                WinRoot::Roaming => &roaming,
                WinRoot::Pf => &pf,
                WinRoot::Pf86 => &pf86,
            };
            base.as_ref().map(|b| b.join(rel))
        };

        type WinSpecRow = (
            &'static str,
            &'static str,
            BrowserEngineKind,
            &'static str,
            (WinRoot, &'static str),
            &'static [(WinRoot, &'static str)],
        );
        const WIN_SPECS: &[WinSpecRow] = &[
            ("chrome", "Google Chrome", BrowserEngineKind::Chromium, "#4285F4", (WinRoot::Local, r"Google\Chrome\User Data"), &[(WinRoot::Pf, r"Google\Chrome\Application\chrome.exe"), (WinRoot::Pf86, r"Google\Chrome\Application\chrome.exe"), (WinRoot::Local, r"Google\Chrome\Application\chrome.exe")]),
            ("edge", "Microsoft Edge", BrowserEngineKind::Chromium, "#00A4EF", (WinRoot::Local, r"Microsoft\Edge\User Data"), &[(WinRoot::Pf86, r"Microsoft\Edge\Application\msedge.exe"), (WinRoot::Pf, r"Microsoft\Edge\Application\msedge.exe")]),
            ("opera_gx", "Opera GX", BrowserEngineKind::ChromiumRootProfile, "#FA1E4E", (WinRoot::Roaming, r"Opera Software\Opera GX Stable"), &[(WinRoot::Local, r"Programs\Opera GX\opera.exe"), (WinRoot::Local, r"Programs\Opera GX\launcher.exe")]),
            ("opera", "Opera", BrowserEngineKind::ChromiumRootProfile, "#FF1B2D", (WinRoot::Roaming, r"Opera Software\Opera Stable"), &[(WinRoot::Local, r"Programs\Opera\opera.exe"), (WinRoot::Local, r"Programs\Opera\launcher.exe"), (WinRoot::Pf, r"Opera\launcher.exe")]),
            ("brave", "Brave", BrowserEngineKind::Chromium, "#FB542B", (WinRoot::Local, r"BraveSoftware\Brave-Browser\User Data"), &[(WinRoot::Pf, r"BraveSoftware\Brave-Browser\Application\brave.exe"), (WinRoot::Pf86, r"BraveSoftware\Brave-Browser\Application\brave.exe"), (WinRoot::Local, r"BraveSoftware\Brave-Browser\Application\brave.exe")]),
            ("firefox", "Mozilla Firefox", BrowserEngineKind::Firefox, "#FF7139", (WinRoot::Roaming, r"Mozilla\Firefox\Profiles"), &[(WinRoot::Pf, r"Mozilla Firefox\firefox.exe"), (WinRoot::Pf86, r"Mozilla Firefox\firefox.exe")]),
            ("vivaldi", "Vivaldi", BrowserEngineKind::Chromium, "#EF3939", (WinRoot::Local, r"Vivaldi\User Data"), &[(WinRoot::Local, r"Vivaldi\Application\vivaldi.exe"), (WinRoot::Pf, r"Vivaldi\Application\vivaldi.exe")]),
            ("arc", "Arc", BrowserEngineKind::Chromium, "#6C7BFF", (WinRoot::Local, r"Arc\User Data"), &[(WinRoot::Local, r"Microsoft\WindowsApps\Arc.exe")]),
            ("zen", "Zen Browser", BrowserEngineKind::Firefox, "#F0B254", (WinRoot::Roaming, r"zen\Profiles"), &[(WinRoot::Pf, r"Zen Browser\zen.exe"), (WinRoot::Local, r"Zen Browser\zen.exe")]),
            ("librewolf", "LibreWolf", BrowserEngineKind::Firefox, "#00ACFF", (WinRoot::Roaming, r"librewolf\Profiles"), &[(WinRoot::Pf, r"LibreWolf\librewolf.exe")]),
            ("floorp", "Floorp", BrowserEngineKind::Firefox, "#5B8DEF", (WinRoot::Roaming, r"Floorp\Profiles"), &[(WinRoot::Pf, r"Ablaze Floorp\floorp.exe")]),
            ("waterfox", "Waterfox", BrowserEngineKind::Firefox, "#00AEF0", (WinRoot::Roaming, r"Waterfox\Profiles"), &[(WinRoot::Pf, r"Waterfox\waterfox.exe")]),
            ("chromium", "Chromium", BrowserEngineKind::Chromium, "#5E97F6", (WinRoot::Local, r"Chromium\User Data"), &[(WinRoot::Local, r"Chromium\Application\chrome.exe")]),
            ("thorium", "Thorium", BrowserEngineKind::Chromium, "#8AB4F8", (WinRoot::Local, r"Thorium\User Data"), &[(WinRoot::Local, r"Thorium\Application\thorium.exe")]),
        ];

        for &(id, name, engine, accent, (data_root, data_rel), exes) in WIN_SPECS {
            let mut data_dirs: Vec<PathBuf> = resolve(data_root, data_rel).into_iter().collect();
            // Arc on Windows (MSIX Package path + standard fallback)
            if id == "arc" {
                if let Some(ref loc) = local {
                    if let Ok(entries) = std::fs::read_dir(loc.join("Packages")) {
                        for ent in entries.flatten() {
                            if ent
                                .file_name()
                                .to_string_lossy()
                                .starts_with("TheBrowserCompany.Arc_")
                            {
                                data_dirs.push(
                                    ent.path()
                                        .join("LocalCache")
                                        .join("Local")
                                        .join("Arc")
                                        .join("User Data"),
                                );
                            }
                        }
                    }
                }
            }
            specs.push(BrowserSpec {
                id,
                name,
                engine,
                accent,
                data_dirs,
                exe_paths: exes
                    .iter()
                    .filter_map(|&(r, rel)| resolve(r, rel))
                    .collect(),
            });
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            let cfg = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(".config"));
            #[allow(clippy::type_complexity)]
            let unix_specs: &[(&str, &str, BrowserEngineKind, &str, &[&str], &[&str])] = &[
                (
                    "chrome",
                    "Google Chrome",
                    BrowserEngineKind::Chromium,
                    "#4285F4",
                    &["CFG/google-chrome", "HOME/.var/app/com.google.Chrome/config/google-chrome"],
                    &["/usr/bin/google-chrome", "/usr/bin/google-chrome-stable"],
                ),
                (
                    "edge",
                    "Microsoft Edge",
                    BrowserEngineKind::Chromium,
                    "#00A4EF",
                    &["CFG/microsoft-edge", "HOME/.var/app/com.microsoft.Edge/config/microsoft-edge"],
                    &["/usr/bin/microsoft-edge", "/usr/bin/microsoft-edge-stable"],
                ),
                (
                    "opera_gx",
                    "Opera GX",
                    BrowserEngineKind::ChromiumRootProfile,
                    "#FA1E4E",
                    &["CFG/opera-gx", "CFG/opera_gx"],
                    &["/usr/bin/opera-gx"],
                ),
                (
                    "opera",
                    "Opera",
                    BrowserEngineKind::ChromiumRootProfile,
                    "#FF1B2D",
                    &["CFG/opera", "HOME/snap/opera/current/.config/opera"],
                    &["/usr/bin/opera"],
                ),
                (
                    "brave",
                    "Brave",
                    BrowserEngineKind::Chromium,
                    "#FB542B",
                    &[
                        "CFG/BraveSoftware/Brave-Browser",
                        "HOME/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser",
                        "HOME/snap/brave/current/.config/BraveSoftware/Brave-Browser",
                    ],
                    &["/usr/bin/brave-browser", "/usr/bin/brave"],
                ),
                (
                    "vivaldi",
                    "Vivaldi",
                    BrowserEngineKind::Chromium,
                    "#EF3939",
                    &["CFG/vivaldi", "HOME/.var/app/com.vivaldi.Vivaldi/config/vivaldi"],
                    &["/usr/bin/vivaldi", "/usr/bin/vivaldi-stable"],
                ),
                (
                    "chromium",
                    "Chromium",
                    BrowserEngineKind::Chromium,
                    "#5E97F6",
                    &[
                        "CFG/chromium",
                        "HOME/.var/app/org.chromium.Chromium/config/chromium",
                        "HOME/snap/chromium/current/.config/chromium",
                    ],
                    &["/usr/bin/chromium", "/usr/bin/chromium-browser"],
                ),
                (
                    "thorium",
                    "Thorium",
                    BrowserEngineKind::Chromium,
                    "#8AB4F8",
                    &["CFG/thorium"],
                    &["/usr/bin/thorium-browser", "/usr/bin/thorium"],
                ),
                (
                    "firefox",
                    "Mozilla Firefox",
                    BrowserEngineKind::Firefox,
                    "#FF7139",
                    &[
                        "HOME/.mozilla/firefox",
                        "HOME/.var/app/org.mozilla.firefox/.mozilla/firefox",
                        "HOME/snap/firefox/common/.mozilla/firefox",
                    ],
                    &["/usr/bin/firefox"],
                ),
                (
                    "librewolf",
                    "LibreWolf",
                    BrowserEngineKind::Firefox,
                    "#00ACFF",
                    &[
                        "HOME/.librewolf",
                        "HOME/.var/app/io.gitlab.librewolf-community/.librewolf",
                    ],
                    &["/usr/bin/librewolf"],
                ),
                (
                    "zen",
                    "Zen Browser",
                    BrowserEngineKind::Firefox,
                    "#F0B254",
                    &[
                        "HOME/.zen",
                        "HOME/.var/app/app.zen_browser.zen/.zen",
                    ],
                    &["/usr/bin/zen-browser"],
                ),
                (
                    "floorp",
                    "Floorp",
                    BrowserEngineKind::Firefox,
                    "#5B8DEF",
                    &[
                        "HOME/.floorp",
                        "HOME/.var/app/one.ablaze.floorp/.floorp",
                    ],
                    &["/usr/bin/floorp"],
                ),
                (
                    "waterfox",
                    "Waterfox",
                    BrowserEngineKind::Firefox,
                    "#00AEF0",
                    &[
                        "HOME/.waterfox",
                        "HOME/.var/app/net.waterfox.waterfox/.waterfox",
                    ],
                    &["/usr/bin/waterfox"],
                ),
            ];
            for &(id, name, engine, accent, raw_dirs, exes) in unix_specs {
                let data_dirs = raw_dirs
                    .iter()
                    .filter_map(|entry| {
                        if let Some(rel) = entry.strip_prefix("CFG/") {
                            Some(cfg.join(rel))
                        } else {
                            entry.strip_prefix("HOME/").map(|rel| home.join(rel))
                        }
                    })
                    .collect();
                specs.push(BrowserSpec {
                    id,
                    name,
                    engine,
                    accent,
                    data_dirs,
                    exe_paths: exes.iter().copied().map(PathBuf::from).collect(),
                });
            }
        }
    }

    specs
}

fn spec_is_installed(spec: &BrowserSpec) -> bool {
    spec.data_dirs.iter().any(|d| is_real_dir(d)) || spec.exe_paths.iter().any(|p| p.is_file())
}

fn collect_chromium_profile_dirs(data_dir: &Path, include_root: bool) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if !is_real_dir(data_dir) {
        return dirs;
    }
    if include_root
        && (is_real_dir(&data_dir.join("Sessions"))
            || is_real_file(&data_dir.join("Bookmarks"))
            || is_real_file(&data_dir.join("Current Session"))
            || is_real_file(&data_dir.join("Last Session")))
    {
        dirs.push(data_dir.to_path_buf());
    }
    let default_dir = data_dir.join("Default");
    if is_real_dir(&default_dir) {
        dirs.push(default_dir);
    }
    if let Ok(entries) = std::fs::read_dir(data_dir) {
        let mut profiles: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                is_real_dir(p)
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.starts_with("Profile "))
                        .unwrap_or(false)
            })
            .collect();
        profiles.sort();
        dirs.extend(profiles);
    }
    dirs
}

fn decode_utf16le_lossy(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let iter = bytes
        .as_chunks::<2>().0.iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]));
    let mut out = String::with_capacity(bytes.len() / 2);
    for ch in char::decode_utf16(iter) {
        out.push(ch.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    out
}

/// Pure-Rust, zero-unsafe Chromium SNSS (`Session_*` / `Current Session` / `Last Session`)
/// binary session parser. Extracts currently open tabs in exact window & tab order,
/// respecting `kCommandSetSelectedNavigationIndex`, `kCommandTabClosed`, and `kCommandWindowClosed`.
pub fn parse_chromium_snss_session(bytes: &[u8]) -> Vec<ImportedTab> {
    if bytes.len() < 8 || &bytes[0..4] != b"SNSS" {
        return Vec::new();
    }

    let read_u16 = |buf: &[u8], off: usize| -> Option<u16> {
        let sl = buf.get(off..off + 2)?;
        Some(u16::from_le_bytes([sl[0], sl[1]]))
    };
    let read_u32 = |buf: &[u8], off: usize| -> Option<u32> {
        let sl = buf.get(off..off + 4)?;
        Some(u32::from_le_bytes([sl[0], sl[1], sl[2], sl[3]]))
    };
    let read_i32 = |buf: &[u8], off: usize| -> Option<i32> {
        let sl = buf.get(off..off + 4)?;
        Some(i32::from_le_bytes([sl[0], sl[1], sl[2], sl[3]]))
    };

    let mut tab_window: HashMap<i32, i32> = HashMap::new();
    let mut tab_index_in_win: HashMap<i32, i32> = HashMap::new();
    let mut tab_selected_nav: HashMap<i32, i32> = HashMap::new();
    // Borrow raw (url_utf8_bytes, title_utf16le_bytes) slices during scan; decode lazily
    // only for tabs that remain open in open windows at the end of the stream.
    type RawNavEntry<'a> = (&'a [u8], &'a [u8]);
    type TabNavMap<'a> = HashMap<i32, HashMap<i32, RawNavEntry<'a>>>;
    let mut tab_navs: TabNavMap<'_> = HashMap::new();
    let mut closed_tabs: HashSet<i32> = HashSet::new();
    let mut closed_windows: HashSet<i32> = HashSet::new();

    let mut pos = 8usize;
    while pos + 2 <= bytes.len() {
        let Some(cmd_size_u16) = read_u16(bytes, pos) else {
            break;
        };
        let cmd_size = cmd_size_u16 as usize;
        pos += 2;
        if cmd_size == 0 || pos + cmd_size > bytes.len() {
            break;
        }
        let cmd_id = bytes[pos];
        let payload = &bytes[pos + 1..pos + cmd_size];
        pos += cmd_size;

        match cmd_id {
            // kCommandSetTabWindow = 0 (window_id: i32, tab_id: i32)
            0 => {
                if let (Some(win_id), Some(tab_id)) = (read_i32(payload, 0), read_i32(payload, 4)) {
                    tab_window.insert(tab_id, win_id);
                    closed_tabs.remove(&tab_id);
                    closed_windows.remove(&win_id);
                }
            }
            // kCommandSetTabIndexInWindow = 2 (tab_id: i32, index: i32)
            2 => {
                if let (Some(tab_id), Some(idx)) = (read_i32(payload, 0), read_i32(payload, 4)) {
                    tab_index_in_win.insert(tab_id, idx);
                }
            }
            // kCommandUpdateTabNavigation = 6 (Pickle: payload_size, tab_id, nav_idx, url, title...)
            6 => {
                if payload.len() < 16 {
                    continue;
                }
                let Some(tab_id) = read_i32(payload, 4) else {
                    continue;
                };
                let Some(nav_idx) = read_i32(payload, 8) else {
                    continue;
                };
                let Some(url_len_u32) = read_u32(payload, 12) else {
                    continue;
                };
                let url_len = url_len_u32 as usize;
                let url_start = 16usize;
                let Some(url_end) = url_start.checked_add(url_len) else {
                    continue;
                };
                if url_end > payload.len() {
                    continue;
                }
                let url_bytes = &payload[url_start..url_end];
                let url_padded = url_len.saturating_add(3) & !3;
                let title_len_off = url_start.saturating_add(url_padded);

                let mut title_bytes: &[u8] = &[];
                if let Some(title_chars_u32) = read_u32(payload, title_len_off) {
                    let title_bytes_len = (title_chars_u32 as usize).saturating_mul(2);
                    let title_start = title_len_off + 4;
                    if let Some(title_end) = title_start.checked_add(title_bytes_len) {
                        if title_end <= payload.len() {
                            title_bytes = &payload[title_start..title_end];
                        }
                    }
                }

                closed_tabs.remove(&tab_id);
                tab_navs
                    .entry(tab_id)
                    .or_default()
                    .insert(nav_idx, (url_bytes, title_bytes));
            }
            // kCommandSetSelectedNavigationIndex = 7 (tab_id: i32, selected_nav_idx: i32)
            7 => {
                if let (Some(tab_id), Some(nav_idx)) = (read_i32(payload, 0), read_i32(payload, 4))
                {
                    tab_selected_nav.insert(tab_id, nav_idx);
                }
            }
            // kCommandTabClosed = 16 (tab_id: i32, close_time: i64)
            16 => {
                if let Some(tab_id) = read_i32(payload, 0) {
                    closed_tabs.insert(tab_id);
                }
            }
            // kCommandWindowClosed = 17 (window_id: i32, close_time: i64)
            17 => {
                if let Some(win_id) = read_i32(payload, 0) {
                    closed_windows.insert(win_id);
                }
            }
            _ => {}
        }
    }

    let mut ordered_open: Vec<(i32, i32, i32, ImportedTab)> = Vec::new();
    for (&tab_id, nav_map) in &tab_navs {
        if closed_tabs.contains(&tab_id) {
            continue;
        }
        let win_id_opt = tab_window.get(&tab_id).copied();
        if let Some(win_id) = win_id_opt {
            if closed_windows.contains(&win_id) {
                continue;
            }
        }
        let win_id = win_id_opt.unwrap_or(0);
        let chosen = tab_selected_nav
            .get(&tab_id)
            .and_then(|sel| nav_map.get(sel))
            .or_else(|| nav_map.iter().max_by_key(|(&k, _)| k).map(|(_, v)| v));
        let Some(&(url_bytes, title_bytes)) = chosen else {
            continue;
        };
        let url = String::from_utf8_lossy(url_bytes);
        if !is_importable_http_url(&url) {
            continue;
        }
        let title = decode_utf16le_lossy(title_bytes);
        let idx = tab_index_in_win.get(&tab_id).copied().unwrap_or(i32::MAX);
        ordered_open.push((
            win_id,
            idx,
            tab_id,
            ImportedTab {
                title: clean_title(&title, &url),
                url: url.trim().to_string(),
            },
        ));
    }

    ordered_open.sort_by_key(|(win, idx, tid, _)| (*win, *idx, *tid));
    ordered_open.into_iter().map(|(_, _, _, t)| t).collect()
}

fn deserialize_opt_cow_str_lossy<'de, D>(
    deserializer: D,
) -> Result<Option<Cow<'de, str>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct OptStrVisitor;
    impl<'de> serde::de::Visitor<'de> for OptStrVisitor {
        type Value = Option<Cow<'de, str>>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an optional string")
        }
        fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
            Ok(Some(Cow::Borrowed(v)))
        }
        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(Cow::Owned(v.to_owned())))
        }
        fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
            Ok(Some(Cow::Owned(v)))
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            Ok(None)
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            while map
                .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                .is_some()
            {}
            Ok(None)
        }
    }
    deserializer.deserialize_any(OptStrVisitor)
}

fn deserialize_opt_u64_lossy<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct OptU64Visitor;
    impl<'de> serde::de::Visitor<'de> for OptU64Visitor {
        type Value = Option<u64>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an optional integer")
        }
        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Some(v))
        }
        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
            Ok(u64::try_from(v).ok())
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            Ok(None)
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            while map
                .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                .is_some()
            {}
            Ok(None)
        }
    }
    deserializer.deserialize_any(OptU64Visitor)
}

#[derive(Deserialize)]
struct ChromiumBookmarksFile<'a> {
    #[serde(default, borrow)]
    roots: Option<ChromiumBookmarkRoots<'a>>,
}

#[derive(Deserialize)]
struct ChromiumBookmarkRoots<'a> {
    #[serde(default, borrow)]
    bookmark_bar: Option<ChromiumBookmarkNode<'a>>,
    #[serde(default, borrow)]
    other: Option<ChromiumBookmarkNode<'a>>,
    #[serde(default, borrow)]
    synced: Option<ChromiumBookmarkNode<'a>>,
}

#[derive(Deserialize)]
struct ChromiumBookmarkNode<'a> {
    #[serde(
        default,
        rename = "type",
        borrow,
        deserialize_with = "deserialize_opt_cow_str_lossy"
    )]
    node_type: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow_str_lossy")]
    name: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow_str_lossy")]
    url: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    children: Option<Vec<ChromiumBookmarkNode<'a>>>,
}

/// Parses Chromium's `Bookmarks` JSON file (`roots.bookmark_bar`, `roots.other`, `roots.synced`).
pub fn parse_chromium_bookmarks(bytes: &[u8]) -> Vec<ImportedBookmark> {
    let Ok(file) = serde_json::from_slice::<ChromiumBookmarksFile<'_>>(bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    fn walk(node: &ChromiumBookmarkNode<'_>, depth: usize, out: &mut Vec<ImportedBookmark>) {
        if depth > MAX_BOOKMARK_IMPORT_DEPTH || out.len() >= MAX_BOOKMARKS_PER_BROWSER {
            return;
        }
        if node.node_type.as_deref() == Some("url") {
            if let Some(url) = node.url.as_deref() {
                if is_importable_http_url(url) {
                    let name = node.name.as_deref().unwrap_or("");
                    out.push(ImportedBookmark {
                        title: clean_title(name, url),
                        url: url.trim().to_string(),
                    });
                }
            }
            return;
        }
        if let Some(children) = node.children.as_deref() {
            for child in children {
                walk(child, depth + 1, out);
                if out.len() >= MAX_BOOKMARKS_PER_BROWSER {
                    break;
                }
            }
        }
    }
    if let Some(roots) = file.roots.as_ref() {
        for branch in [
            roots.bookmark_bar.as_ref(),
            roots.other.as_ref(),
            roots.synced.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            walk(branch, 0, &mut out);
        }
    }
    out
}

/// Pure-Rust, zero-unsafe, bounds-checked raw LZ4 block decompressor (for Mozilla `mozLz40`).
pub fn decompress_lz4_block(src: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    if expected_len > MAX_LZ4_DECOMPRESSED_BYTES {
        return Err("LZ4 payload exceeds safety limit".into());
    }
    let mut out = Vec::with_capacity(expected_len.min(1024 * 1024));
    let mut ip = 0usize;

    while ip < src.len() {
        let token = src[ip];
        ip += 1;

        // 1. Literals
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let b = *src.get(ip).ok_or("Truncated LZ4 literal length")?;
                ip += 1;
                lit_len = lit_len
                    .checked_add(b as usize)
                    .ok_or("LZ4 literal length overflow")?;
                if b != 255 {
                    break;
                }
            }
        }
        let lit_end = ip.checked_add(lit_len).ok_or("LZ4 literal end overflow")?;
        if lit_end > src.len() {
            return Err("Truncated LZ4 literals".into());
        }
        if out.len().saturating_add(lit_len) > MAX_LZ4_DECOMPRESSED_BYTES {
            return Err("LZ4 output exceeds limit".into());
        }
        out.extend_from_slice(&src[ip..lit_end]);
        ip = lit_end;

        // End of block (last sequence has no match part)
        if ip >= src.len() {
            break;
        }

        // 2. Match offset (u16 LE)
        if ip + 2 > src.len() {
            return Err("Truncated LZ4 match offset".into());
        }
        let offset = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
        ip += 2;
        if offset == 0 || offset > out.len() {
            return Err("Invalid LZ4 match offset".into());
        }

        // 3. Match length
        let mut match_len = ((token & 0x0F) as usize) + 4;
        if (token & 0x0F) == 15 {
            loop {
                let b = *src.get(ip).ok_or("Truncated LZ4 match length")?;
                ip += 1;
                match_len = match_len
                    .checked_add(b as usize)
                    .ok_or("LZ4 match length overflow")?;
                if b != 255 {
                    break;
                }
            }
        }
        if out.len().saturating_add(match_len) > MAX_LZ4_DECOMPRESSED_BYTES {
            return Err("LZ4 match output exceeds limit".into());
        }
        let start = out.len() - offset;
        if offset == 1 {
            // Single-byte RLE fill via memset
            let byte = out[start];
            out.resize(out.len() + match_len, byte);
        } else if offset >= match_len {
            // Non-overlapping match copy via single memcpy
            out.extend_from_within(start..start + match_len);
        } else {
            // Overlapping periodic copy via exponential doubling memcpy
            out.reserve(match_len);
            let mut remaining = match_len;
            while remaining > 0 {
                let avail = out.len() - start;
                let chunk = remaining.min(avail);
                out.extend_from_within(start..start + chunk);
                remaining -= chunk;
            }
        }
    }

    if out.len() != expected_len {
        return Err(format!(
            "LZ4 decompressed length mismatch: expected {expected_len}, got {}",
            out.len()
        ));
    }
    Ok(out)
}

fn decode_mozlz4_or_json_cow(bytes: &[u8]) -> Option<Cow<'_, [u8]>> {
    if bytes.len() >= 12 && &bytes[0..8] == b"mozLz40\0" {
        let expected = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        decompress_lz4_block(&bytes[12..], expected)
            .ok()
            .map(Cow::Owned)
    } else if bytes.first() == Some(&b'{') {
        Some(Cow::Borrowed(bytes))
    } else {
        None
    }
}

/// Decompresses a Mozilla `mozLz40\0` payload (or returns plain JSON bytes as-is).
pub fn decode_mozlz4_or_json(bytes: &[u8]) -> Option<Vec<u8>> {
    decode_mozlz4_or_json_cow(bytes).map(Cow::into_owned)
}

#[derive(Deserialize)]
struct FirefoxSessionRoot<'a> {
    #[serde(default, borrow)]
    windows: Option<Vec<FirefoxSessionWindow<'a>>>,
}

#[derive(Deserialize)]
struct FirefoxSessionWindow<'a> {
    #[serde(default, borrow)]
    tabs: Option<Vec<FirefoxSessionTab<'a>>>,
}

#[derive(Deserialize)]
struct FirefoxSessionTab<'a> {
    #[serde(default, deserialize_with = "deserialize_opt_u64_lossy")]
    index: Option<u64>,
    #[serde(default, borrow)]
    entries: Option<Vec<FirefoxSessionEntry<'a>>>,
}

#[derive(Deserialize)]
struct FirefoxSessionEntry<'a> {
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow_str_lossy")]
    url: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow_str_lossy")]
    title: Option<Cow<'a, str>>,
}

/// Parses a Firefox / Gecko `recovery.jsonlz4` or `sessionstore.jsonlz4` file and extracts
/// every open tab's active history entry across all open `windows` (ignoring `_closedWindows`).
pub fn parse_firefox_session(bytes: &[u8]) -> Vec<ImportedTab> {
    let Some(json_bytes) = decode_mozlz4_or_json_cow(bytes) else {
        return Vec::new();
    };
    let Ok(root) = serde_json::from_slice::<FirefoxSessionRoot<'_>>(&json_bytes) else {
        return Vec::new();
    };
    let Some(windows) = root.windows else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for win in windows {
        let Some(tabs) = win.tabs else {
            continue;
        };
        for tab in tabs {
            let Some(entries) = tab.entries else {
                continue;
            };
            if entries.is_empty() {
                continue;
            }
            // Firefox `tab.index` is 1-based; clamp safely to 1..=entries.len()
            let idx_1based = tab
                .index
                .map(|i| usize::try_from(i).unwrap_or(usize::MAX))
                .unwrap_or(entries.len())
                .clamp(1, entries.len());
            let entry = &entries[idx_1based - 1];
            let Some(url) = entry.url.as_deref() else {
                continue;
            };
            if !is_importable_http_url(url) {
                continue;
            }
            let title = entry.title.as_deref().unwrap_or("");
            out.push(ImportedTab {
                title: clean_title(title, url),
                url: url.trim().to_string(),
            });
            if out.len() >= MAX_TABS_PER_BROWSER {
                return out;
            }
        }
    }
    out
}

#[derive(Deserialize)]
struct FirefoxBookmarkNode<'a> {
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow_str_lossy")]
    uri: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow_str_lossy")]
    title: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    children: Option<Vec<FirefoxBookmarkNode<'a>>>,
}

/// Parses a Firefox `bookmarkbackups/*.jsonlz4` snapshot to extract bookmarks without SQLite.
pub fn parse_firefox_bookmarks_lz4(bytes: &[u8]) -> Vec<ImportedBookmark> {
    let Some(json_bytes) = decode_mozlz4_or_json_cow(bytes) else {
        return Vec::new();
    };
    let Ok(root) = serde_json::from_slice::<FirefoxBookmarkNode<'_>>(&json_bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    fn walk(node: &FirefoxBookmarkNode<'_>, depth: usize, out: &mut Vec<ImportedBookmark>) {
        if depth > MAX_BOOKMARK_IMPORT_DEPTH || out.len() >= MAX_BOOKMARKS_PER_BROWSER {
            return;
        }
        if let Some(uri) = node.uri.as_deref() {
            if is_importable_http_url(uri) {
                let title = node.title.as_deref().unwrap_or("");
                out.push(ImportedBookmark {
                    title: clean_title(title, uri),
                    url: uri.trim().to_string(),
                });
            }
        }
        if let Some(children) = node.children.as_deref() {
            for child in children {
                walk(child, depth + 1, out);
                if out.len() >= MAX_BOOKMARKS_PER_BROWSER {
                    break;
                }
            }
        }
    }
    walk(&root, 0, &mut out);
    out
}

fn extract_chromium_profile(profile_dir: &Path) -> ExtractedBrowserData {
    let mut data = ExtractedBrowserData::default();
    if !is_real_dir(profile_dir) {
        return data;
    }

    // 1. Modern Chromium `Sessions/Session_<timestamp>` (newest first; fallback to previous if empty)
    let sessions_dir = profile_dir.join("Sessions");
    if is_real_dir(&sessions_dir) {
        let mut session_files: Vec<(std::time::SystemTime, String, PathBuf)> =
            std::fs::read_dir(&sessions_dir)
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().to_string();
                    if !name.starts_with("Session_") {
                        return None;
                    }
                    let path = e.path();
                    let sym_meta = std::fs::symlink_metadata(&path).ok()?;
                    if is_symlink_or_reparse(&sym_meta) || !sym_meta.is_file() {
                        return None;
                    }
                    let mtime = sym_meta
                        .modified()
                        .unwrap_or(std::time::UNIX_EPOCH);
                    Some((mtime, name, path))
                })
                .collect();
        session_files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        for (_, _, path) in session_files.into_iter().take(2) {
            if let Some(bytes) = read_bounded_file(&path) {
                let parsed = parse_chromium_snss_session(&bytes);
                if !parsed.is_empty() {
                    data.tabs = parsed;
                    break;
                }
            }
        }
    }

    // 2. Legacy Chromium / Opera fallback: `Current Session` / `Last Session`
    if data.tabs.is_empty() {
        for candidate in ["Current Session", "Last Session"] {
            let p = profile_dir.join(candidate);
            if let Some(bytes) = read_bounded_file(&p) {
                let parsed = parse_chromium_snss_session(&bytes);
                if !parsed.is_empty() {
                    data.tabs = parsed;
                    break;
                }
            }
        }
    }

    // 3. Chromium `Bookmarks` JSON
    let bm_path = profile_dir.join("Bookmarks");
    if let Some(bytes) = read_bounded_file(&bm_path) {
        data.bookmarks = parse_chromium_bookmarks(&bytes);
    }

    data
}

fn extract_firefox_profile(profile_dir: &Path) -> ExtractedBrowserData {
    let mut data = ExtractedBrowserData::default();
    if !is_real_dir(profile_dir) {
        return data;
    }

    // Priority: live `recovery.jsonlz4` -> `sessionstore.jsonlz4` -> `recovery.baklz4` -> `previous.jsonlz4` -> legacy `sessionstore.js`
    let backups_dir = profile_dir.join("sessionstore-backups");
    let backups_dir_safe = is_real_dir(&backups_dir);
    let mut candidates = Vec::with_capacity(5);
    if backups_dir_safe {
        candidates.push(backups_dir.join("recovery.jsonlz4"));
    }
    candidates.push(profile_dir.join("sessionstore.jsonlz4"));
    if backups_dir_safe {
        candidates.push(backups_dir.join("recovery.baklz4"));
        candidates.push(backups_dir.join("previous.jsonlz4"));
    }
    candidates.push(profile_dir.join("sessionstore.js"));

    for path in candidates {
        if let Some(bytes) = read_bounded_file(&path) {
            let parsed = parse_firefox_session(&bytes);
            if !parsed.is_empty() {
                data.tabs = parsed;
                break;
            }
        }
    }

    // Latest `bookmarkbackups/*.jsonlz4`
    let bm_dir = profile_dir.join("bookmarkbackups");
    if is_real_dir(&bm_dir) {
        let mut backups: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(&bm_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let path = e.path();
                let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
                if ext != "jsonlz4" && ext != "json" {
                    return None;
                }
                let sym_meta = std::fs::symlink_metadata(&path).ok()?;
                if is_symlink_or_reparse(&sym_meta) || !sym_meta.is_file() {
                    return None;
                }
                let mtime = sym_meta
                    .modified()
                    .unwrap_or(std::time::UNIX_EPOCH);
                Some((mtime, path))
            })
            .collect();
        backups.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        for (_, candidate) in backups.into_iter().take(2) {
            if let Some(bytes) = read_bounded_file(&candidate) {
                let parsed = parse_firefox_bookmarks_lz4(&bytes);
                if !parsed.is_empty() {
                    data.bookmarks = parsed;
                    break;
                }
            }
        }
    }

    data
}

fn extract_spec_data(spec: &BrowserSpec) -> ExtractedBrowserData {
    let mut combined = ExtractedBrowserData::default();
    let mut seen_tab_urls: HashSet<String> = HashSet::new();
    let mut seen_bm_urls: HashSet<String> = HashSet::new();

    for data_dir in &spec.data_dirs {
        if !is_real_dir(data_dir) {
            continue;
        }
        let profile_dirs: Vec<PathBuf> = match spec.engine {
            BrowserEngineKind::Chromium => collect_chromium_profile_dirs(data_dir, false),
            BrowserEngineKind::ChromiumRootProfile => collect_chromium_profile_dirs(data_dir, true),
            BrowserEngineKind::Firefox => {
                let mut dirs: Vec<PathBuf> = std::fs::read_dir(data_dir)
                    .ok()
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| is_real_dir(p))
                    .collect();
                dirs.sort();
                dirs
            }
        };

        for pdir in profile_dirs {
            let prof_data = match spec.engine {
                BrowserEngineKind::Chromium | BrowserEngineKind::ChromiumRootProfile => {
                    extract_chromium_profile(&pdir)
                }
                BrowserEngineKind::Firefox => extract_firefox_profile(&pdir),
            };
            for tab in prof_data.tabs {
                if combined.tabs.len() >= MAX_TABS_PER_BROWSER {
                    break;
                }
                if seen_tab_urls.insert(tab.url.clone()) {
                    combined.tabs.push(tab);
                }
            }
            for bm in prof_data.bookmarks {
                if combined.bookmarks.len() >= MAX_BOOKMARKS_PER_BROWSER {
                    break;
                }
                if seen_bm_urls.insert(bm.url.clone()) {
                    combined.bookmarks.push(bm);
                }
            }
        }
    }

    combined
}

/// Scans this PC for all installed desktop browsers and returns live counts of their open tabs
/// and bookmarks (strictly read-only, 100% local).
pub fn scan_installed_browsers() -> Vec<DetectedBrowserInfo> {
    let catalog = build_browser_catalog();
    let mut results = Vec::new();

    for spec in &catalog {
        if !spec_is_installed(spec) {
            continue;
        }
        let data = extract_spec_data(spec);
        let sample_titles: Vec<String> = data
            .tabs
            .iter()
            .take(3)
            .map(|t| t.title.clone())
            .collect();
        results.push(DetectedBrowserInfo {
            id: spec.id.to_string(),
            name: spec.name.to_string(),
            engine: match spec.engine {
                BrowserEngineKind::Firefox => "firefox".to_string(),
                _ => "chromium".to_string(),
            },
            accent: spec.accent.to_string(),
            open_tabs_count: data.tabs.len(),
            bookmarks_count: data.bookmarks.len(),
            sample_titles,
        });
    }

    // Prioritize browsers with the most open tabs, then bookmarks, then alphabetical
    results.sort_by(|a, b| {
        b.open_tabs_count
            .cmp(&a.open_tabs_count)
            .then_with(|| b.bookmarks_count.cmp(&a.bookmarks_count))
            .then_with(|| a.name.cmp(&b.name))
    });
    results
}

/// Extracts open tabs & bookmarks from the specified installed browser IDs (deduplicated).
pub fn extract_from_browser_ids(browser_ids: &[String]) -> ExtractedBrowserData {
    let catalog = build_browser_catalog();
    let wanted: HashSet<&str> = browser_ids.iter().map(String::as_str).collect();
    let mut combined = ExtractedBrowserData::default();
    let mut seen_tab_urls: HashSet<String> = HashSet::new();
    let mut seen_bm_urls: HashSet<String> = HashSet::new();

    for spec in &catalog {
        if !wanted.contains(spec.id) || !spec_is_installed(spec) {
            continue;
        }
        let data = extract_spec_data(spec);
        for tab in data.tabs {
            if combined.tabs.len() >= MAX_TABS_PER_BROWSER {
                break;
            }
            if seen_tab_urls.insert(tab.url.clone()) {
                combined.tabs.push(tab);
            }
        }
        for bm in data.bookmarks {
            if combined.bookmarks.len() >= MAX_BOOKMARKS_PER_BROWSER {
                break;
            }
            if seen_bm_urls.insert(bm.url.clone()) {
                combined.bookmarks.push(bm);
            }
        }
    }

    combined
}

fn extract_href_from_anchor_attrs(attrs: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        let iter_start = i;
        while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= len {
            break;
        }
        if bytes[i] == b'>' {
            i += 1;
            continue;
        }
        let name_start = i;
        while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' && bytes[i] != b'>' {
            i += 1;
        }
        let name_end = i;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        if bytes[i] == b'>' {
            i += 1;
            continue;
        }
        if bytes[i] != b'=' {
            if i == iter_start {
                i += 1;
            }
            continue;
        }
        i += 1; // skip '='
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let (val_start, val_end, next_i) = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            let vs = i + 1;
            let mut j = vs;
            while j < len && bytes[j] != quote {
                j += 1;
            }
            (vs, j, (j + 1).min(len))
        } else {
            let vs = i;
            let mut j = vs;
            while j < len && !bytes[j].is_ascii_whitespace() && bytes[j] != b'>' {
                j += 1;
            }
            let adv = if j < len && bytes[j] == b'>' { j + 1 } else { j };
            (vs, j, adv)
        };
        if bytes[name_start..name_end].eq_ignore_ascii_case(b"href")
            && val_start <= val_end
            && attrs.is_char_boundary(val_start)
            && attrs.is_char_boundary(val_end)
        {
            return Some(decode_html_entities(attrs[val_start..val_end].trim()));
        }
        i = next_i.max(iter_start + 1);
        while i < len && !attrs.is_char_boundary(i) {
            i += 1;
        }
    }
    None
}

fn strip_html_tags(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

/// Parses standard Netscape Bookmarks HTML files (`bookmarks.html`) exported by Chrome, Edge,
/// Brave, Opera, Vivaldi, Firefox, Safari, Arc, etc., safely in pure Rust in strictly linear `O(N)` time.
pub fn parse_netscape_bookmarks_html(html: &str) -> Vec<ImportedBookmark> {
    const MAX_ANCHOR_INNER_BYTES: usize = 4096;
    let est = (html.len() / 128).clamp(16, MAX_BOOKMARKS_PER_BROWSER);
    let mut out = Vec::with_capacity(est);
    let mut seen: HashSet<String> = HashSet::with_capacity(est);
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i + 2 < len && out.len() < MAX_BOOKMARKS_PER_BROWSER {
        if bytes[i] == b'<'
            && (bytes[i + 1] == b'a' || bytes[i + 1] == b'A')
            && (bytes[i + 2].is_ascii_whitespace() || bytes[i + 2] == b'>')
        {
            // Find matching '>' respecting quoted attributes (including large ICON="data:...")
            let attrs_start = i + 2;
            let mut j = attrs_start;
            let mut quote: u8 = 0;
            while j < len {
                let b = bytes[j];
                if quote != 0 {
                    if b == quote {
                        quote = 0;
                    }
                } else if b == b'"' || b == b'\'' {
                    quote = b;
                } else if b == b'>' {
                    break;
                }
                j += 1;
            }
            if j >= len {
                break;
            }
            let attrs = &html[attrs_start..j];
            let content_start = j + 1;

            // Linear single-pass scan until closing `</a>`, next opening `<a`, or EOF.
            // Because `i` always advances to at least `k`, each byte is visited at most once (O(N)).
            let mut k = content_start;
            let mut content_end = len;
            let mut next_i = len;
            while k + 2 < len {
                if bytes[k] == b'<' {
                    if k + 3 < len
                        && bytes[k + 1] == b'/'
                        && (bytes[k + 2] == b'a' || bytes[k + 2] == b'A')
                        && (bytes[k + 3] == b'>' || bytes[k + 3].is_ascii_whitespace())
                    {
                        content_end = k;
                        let mut end_tag = k + 3;
                        while end_tag < len && bytes[end_tag] != b'>' {
                            end_tag += 1;
                        }
                        next_i = if end_tag < len { end_tag + 1 } else { len };
                        break;
                    }
                    if (bytes[k + 1] == b'a' || bytes[k + 1] == b'A')
                        && (bytes[k + 2].is_ascii_whitespace() || bytes[k + 2] == b'>')
                    {
                        // Implicitly close unclosed `<a>` before the next `<a ...>` without rescanning
                        content_end = k;
                        next_i = k;
                        break;
                    }
                }
                k += 1;
            }
            if let Some(href) = extract_href_from_anchor_attrs(attrs) {
                let url_trimmed = href.trim();
                if is_importable_http_url(url_trimmed) && !seen.contains(url_trimmed) {
                    let url = url_trimmed.to_string();
                    seen.insert(url.clone());
                    let mut bounded_end =
                        content_end.min(content_start.saturating_add(MAX_ANCHOR_INNER_BYTES));
                    while bounded_end > content_start && !html.is_char_boundary(bounded_end) {
                        bounded_end -= 1;
                    }
                    let raw_inner = &html[content_start..bounded_end];
                    let stripped: std::borrow::Cow<'_, str> = if raw_inner.contains('<') {
                        std::borrow::Cow::Owned(strip_html_tags(raw_inner))
                    } else {
                        std::borrow::Cow::Borrowed(raw_inner)
                    };
                    let decoded_title = decode_html_entities(&stripped);
                    let title = clean_title(&decoded_title, &url);
                    out.push(ImportedBookmark { title, url });
                }
            }
            i = next_i;
        } else {
            i += 1;
        }
    }
    out
}

#[derive(Default, Deserialize)]
struct ExportedBookmarkRoots<'a> {
    #[serde(default, borrow)]
    bookmark_bar: Option<Box<ExportedBookmarkNode<'a>>>,
    #[serde(default, borrow)]
    other: Option<Box<ExportedBookmarkNode<'a>>>,
    #[serde(default, borrow)]
    synced: Option<Box<ExportedBookmarkNode<'a>>>,
}

#[derive(Default, Deserialize)]
struct ExportedBookmarkNode<'a> {
    #[serde(
        default,
        rename = "type",
        borrow,
        deserialize_with = "deserialize_opt_cow_str_lossy"
    )]
    node_type: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow_str_lossy")]
    url: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow_str_lossy")]
    uri: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow_str_lossy")]
    href: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow_str_lossy")]
    title: Option<Cow<'a, str>>,
    #[serde(default, borrow, deserialize_with = "deserialize_opt_cow_str_lossy")]
    name: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    bookmarks: Option<Vec<ExportedBookmarkNode<'a>>>,
    #[serde(default, borrow)]
    children: Option<Vec<ExportedBookmarkNode<'a>>>,
    #[serde(default, borrow)]
    items: Option<Vec<ExportedBookmarkNode<'a>>>,
    #[serde(default, borrow)]
    roots: Option<ExportedBookmarkRoots<'a>>,
}

fn collect_chromium_exported_node(
    node: &ExportedBookmarkNode<'_>,
    depth: usize,
    out: &mut Vec<ImportedBookmark>,
    seen: &mut HashSet<String>,
) {
    if depth > MAX_BOOKMARK_IMPORT_DEPTH || out.len() >= MAX_BOOKMARKS_PER_BROWSER {
        return;
    }
    if node.node_type.as_deref() == Some("url") {
        if let Some(url) = node.url.as_deref() {
            let url_trimmed = url.trim();
            if is_importable_http_url(url_trimmed) && !seen.contains(url_trimmed) {
                let owned_url = url_trimmed.to_string();
                seen.insert(owned_url.clone());
                let name = node.name.as_deref().unwrap_or("");
                out.push(ImportedBookmark {
                    title: clean_title(name, &owned_url),
                    url: owned_url,
                });
            }
        }
        return;
    }
    if let Some(children) = node.children.as_deref() {
        for child in children {
            collect_chromium_exported_node(child, depth + 1, out, seen);
            if out.len() >= MAX_BOOKMARKS_PER_BROWSER {
                break;
            }
        }
    }
}

fn collect_generic_exported_node(
    node: &ExportedBookmarkNode<'_>,
    depth: usize,
    out: &mut Vec<ImportedBookmark>,
    seen: &mut HashSet<String>,
) {
    if depth > MAX_BOOKMARK_IMPORT_DEPTH || out.len() >= MAX_BOOKMARKS_PER_BROWSER {
        return;
    }
    let url_opt = node
        .url
        .as_deref()
        .or(node.uri.as_deref())
        .or(node.href.as_deref());
    if let Some(u) = url_opt {
        let url_trimmed = u.trim();
        if is_importable_http_url(url_trimmed) && !seen.contains(url_trimmed) {
            let url = url_trimmed.to_string();
            seen.insert(url.clone());
            let raw_title = node
                .title
                .as_deref()
                .or(node.name.as_deref())
                .unwrap_or("");
            out.push(ImportedBookmark {
                title: clean_title(raw_title, &url),
                url,
            });
        }
    }
    for list in [
        node.bookmarks.as_deref(),
        node.children.as_deref(),
        node.items.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        for child in list {
            collect_generic_exported_node(child, depth + 1, out, seen);
            if out.len() >= MAX_BOOKMARKS_PER_BROWSER {
                return;
            }
        }
    }
    if let Some(roots) = node.roots.as_ref() {
        for branch in [
            roots.bookmark_bar.as_deref(),
            roots.other.as_deref(),
            roots.synced.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            collect_generic_exported_node(branch, depth + 1, out, seen);
            if out.len() >= MAX_BOOKMARKS_PER_BROWSER {
                return;
            }
        }
    }
}

/// Parses an exported bookmarks file in any common browser export format:
/// - Standard Netscape Bookmarks HTML (`.html` / `.htm` from Chrome, Edge, Firefox, Brave, Opera, Safari)
/// - Chromium `Bookmarks` JSON (`roots.bookmark_bar` / `roots.other` / `roots.synced`)
/// - Firefox JSON backup (`children` + `uri` / `title`)
/// - Singularity / generic JSON array or `{ "bookmarks": [...] }`
pub fn parse_exported_bookmarks_file(filename: &str, content: &str) -> Vec<ImportedBookmark> {
    let trimmed = content.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let has_json_ext = filename.len() >= 5
        && filename.is_char_boundary(filename.len() - 5)
        && filename[filename.len() - 5..].eq_ignore_ascii_case(".json");
    let looks_json = trimmed.starts_with('{') || trimmed.starts_with('[') || has_json_ext;

    if looks_json {
        // Single typed JSON parse covering Chromium `roots`, Firefox JSON backup,
        // Singularity JSON, and generic bookmark arrays without `serde_json::Value`.
        // Never fall back to HTML scraping after a valid JSON parse or for `.json` files.
        if trimmed.starts_with('[') {
            if let Ok(nodes) = serde_json::from_str::<Vec<ExportedBookmarkNode<'_>>>(trimmed) {
                let mut out = Vec::new();
                let mut seen = HashSet::new();
                for node in &nodes {
                    collect_generic_exported_node(node, 0, &mut out, &mut seen);
                    if out.len() >= MAX_BOOKMARKS_PER_BROWSER {
                        break;
                    }
                }
                return out;
            }
        } else if let Ok(root) = serde_json::from_str::<ExportedBookmarkNode<'_>>(trimmed) {
            let mut out = Vec::new();
            let mut seen = HashSet::new();
            if let Some(roots) = root.roots.as_ref() {
                for branch in [
                    roots.bookmark_bar.as_deref(),
                    roots.other.as_deref(),
                    roots.synced.as_deref(),
                ]
                .into_iter()
                .flatten()
                {
                    collect_chromium_exported_node(branch, 0, &mut out, &mut seen);
                    if out.len() >= MAX_BOOKMARKS_PER_BROWSER {
                        break;
                    }
                }
                if !out.is_empty() {
                    return out;
                }
            }
            collect_generic_exported_node(&root, 0, &mut out, &mut seen);
            return out;
        }
        if has_json_ext {
            return Vec::new();
        }
    }

    parse_netscape_bookmarks_html(trimmed)
}

/// Formats Singularity bookmarks as a standards-compliant Netscape Bookmarks HTML file
/// directly importable by Chrome, Edge, Firefox, Brave, Opera, Safari, and Singularity.
pub fn format_netscape_bookmarks_html(bookmarks: &[(String, String)]) -> String {
    let mut out = String::with_capacity(
        bookmarks.len().saturating_mul(112).saturating_add(320),
    );
    out.push_str(
        "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n\
         <!-- This is an automatically generated file exported by Singularity Browser. -->\n\
         <META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n\
         <TITLE>Singularity Bookmarks</TITLE>\n\
         <H1>Singularity Bookmarks</H1>\n\
         <DL><p>\n\
         \x20\x20<DT><H3 PERSONAL_TOOLBAR_FOLDER=\"true\">Bookmarks Bar</H3>\n\
         \x20\x20<DL><p>\n",
    );
    for (title, url) in bookmarks {
        if !is_importable_http_url(url) {
            continue;
        }
        out.push_str("    <DT><A HREF=\"");
        escape_html_text_into(&mut out, url.trim());
        out.push_str("\">");
        escape_html_text_into(&mut out, title.trim());
        out.push_str("</A>\n");
    }
    out.push_str("  </DL><p>\n</DL><p>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_snss_cmd(buf: &mut Vec<u8>, cmd_id: u8, payload: &[u8]) {
        let size = (payload.len() + 1) as u16;
        buf.extend_from_slice(&size.to_le_bytes());
        buf.push(cmd_id);
        buf.extend_from_slice(payload);
    }

    fn build_nav_pickle(tab_id: i32, nav_idx: i32, url: &str, title: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&tab_id.to_le_bytes());
        body.extend_from_slice(&nav_idx.to_le_bytes());
        // Pickle ReadString (UTF-8, 4-byte padded)
        body.extend_from_slice(&(url.len() as u32).to_le_bytes());
        body.extend_from_slice(url.as_bytes());
        while body.len() % 4 != 0 {
            body.push(0);
        }
        // Pickle ReadString16 (UTF-16LE, 4-byte padded)
        let utf16: Vec<u16> = title.encode_utf16().collect();
        body.extend_from_slice(&(utf16.len() as u32).to_le_bytes());
        for ch in utf16 {
            body.extend_from_slice(&ch.to_le_bytes());
        }
        while body.len() % 4 != 0 {
            body.push(0);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn test_chromium_snss_parser_extracts_open_tabs_and_ignores_closed() {
        let mut snss = Vec::new();
        snss.extend_from_slice(b"SNSS");
        snss.extend_from_slice(&3u32.to_le_bytes());

        // Window 10: Tab 1 (index 1, navigated 0->1), Tab 2 (index 0), Tab 3 (closed!)
        for (win, tab, idx) in [(10i32, 1i32, 1i32), (10, 2, 0), (10, 3, 2), (20, 4, 0)] {
            let mut p = Vec::new();
            p.extend_from_slice(&win.to_le_bytes());
            p.extend_from_slice(&tab.to_le_bytes());
            push_snss_cmd(&mut snss, 0, &p);

            let mut pi = Vec::new();
            pi.extend_from_slice(&tab.to_le_bytes());
            pi.extend_from_slice(&idx.to_le_bytes());
            push_snss_cmd(&mut snss, 2, &pi);
        }

        // Tab 1 has two history entries; select index 1
        push_snss_cmd(
            &mut snss,
            6,
            &build_nav_pickle(1, 0, "https://www.youtube.com/", "YouTube"),
        );
        push_snss_cmd(
            &mut snss,
            6,
            &build_nav_pickle(
                1,
                1,
                "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
                "My Video",
            ),
        );
        let mut sel = Vec::new();
        sel.extend_from_slice(&1i32.to_le_bytes());
        sel.extend_from_slice(&1i32.to_le_bytes());
        push_snss_cmd(&mut snss, 7, &sel);

        // Tab 2 (index 0 -> should appear first!)
        push_snss_cmd(
            &mut snss,
            6,
            &build_nav_pickle(2, 0, "https://github.com/MyMasha/Singularity", "Singularity"),
        );
        // Tab 3 -> closed via kCommandTabClosed (16)
        push_snss_cmd(
            &mut snss,
            6,
            &build_nav_pickle(3, 0, "https://closed-tab.example.com/", "Closed"),
        );
        push_snss_cmd(&mut snss, 16, &3i32.to_le_bytes());

        // Tab 4 in Window 20 -> window closed via kCommandWindowClosed (17)
        push_snss_cmd(
            &mut snss,
            6,
            &build_nav_pickle(4, 0, "https://closed-win.example.com/", "Closed Win"),
        );
        push_snss_cmd(&mut snss, 17, &20i32.to_le_bytes());

        let tabs = parse_chromium_snss_session(&snss);
        assert_eq!(tabs.len(), 2);
        assert_eq!(tabs[0].url, "https://github.com/MyMasha/Singularity");
        assert_eq!(tabs[0].title, "Singularity");
        assert_eq!(tabs[1].url, "https://www.youtube.com/watch?v=dQw4w9WgXcQ");
        assert_eq!(tabs[1].title, "My Video");
    }

    #[test]
    fn test_firefox_mozlz4_session_and_bookmarks_parsing() {
        let json = br#"{"windows":[{"tabs":[{"index":2,"entries":[{"url":"https://old.example.com","title":"Old"},{"url":"https://www.twitch.tv/shroud","title":"Shroud Live"}]},{"index":1,"entries":[{"url":"about:preferences","title":"Prefs"}]}]}],"_closedWindows":[{"tabs":[{"index":1,"entries":[{"url":"https://closed.example.com","title":"Closed"}]}]}]}"#;
        // Encode a valid uncompressed raw LZ4 block: literal length header + raw literals
        let mut lz4 = Vec::new();
        let mut rem = json.len();
        if rem < 15 {
            lz4.push((rem as u8) << 4);
        } else {
            lz4.push(0xF0);
            rem -= 15;
            while rem >= 255 {
                lz4.push(255);
                rem -= 255;
            }
            lz4.push(rem as u8);
        }
        lz4.extend_from_slice(json);

        let mut mozlz4 = Vec::new();
        mozlz4.extend_from_slice(b"mozLz40\0");
        mozlz4.extend_from_slice(&(json.len() as u32).to_le_bytes());
        mozlz4.extend_from_slice(&lz4);

        let tabs = parse_firefox_session(&mozlz4);
        assert_eq!(tabs.len(), 1);
        assert_eq!(tabs[0].url, "https://www.twitch.tv/shroud");
        assert_eq!(tabs[0].title, "Shroud Live");

        // Also test LZ4 match back-reference decompression (overlapping RLE copy)
        // 1 literal 'A' + match offset=1, len=4+6=10 -> "AAAAAAAAAAA" (11 'A's)
        let rle_lz4 = [0x16u8, b'A', 0x01, 0x00];
        let dec = decompress_lz4_block(&rle_lz4, 11).expect("decompress RLE match");
        assert_eq!(dec, b"AAAAAAAAAAA");

        // Also test Chromium Bookmarks JSON parsing
        let bm_json = br#"{"roots":{"bookmark_bar":{"type":"folder","children":[{"type":"url","name":"Rust","url":"https://www.rust-lang.org/"},{"type":"url","name":"Internal","url":"chrome://settings"}]}}}"#;
        let bms = parse_chromium_bookmarks(bm_json);
        assert_eq!(bms.len(), 1);
        assert_eq!(bms[0].title, "Rust");
        assert_eq!(bms[0].url, "https://www.rust-lang.org/");
    }

    #[test]
    fn test_netscape_html_and_json_bookmark_import_export_roundtrip() {
        let chrome_html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">
<TITLE>Bookmarks</TITLE>
<DL><p>
  <DT><H3 PERSONAL_TOOLBAR_FOLDER="true">Bookmarks bar</H3>
  <DL><p>
    <DT><A HREF="https://www.youtube.com/watch?v=abc&amp;t=42" ADD_DATE="1700000000" ICON="data:image/png;base64,AAAA">YouTube &amp; Chill</A>
    <DT><A href='https://github.com/MyMasha/Singularity'>Singularity &lt;Browser&gt;</A>
    <DT><A HREF="javascript:alert(1)">XSS Bookmark</A>
    <DT><A HREF="chrome://extensions">Internal Chrome</A>
    <DT><A HREF="https://www.youtube.com/watch?v=abc&amp;t=42">Duplicate Entry</A>
  </DL><p>
</DL><p>"#;

        let parsed = parse_exported_bookmarks_file("bookmarks_2026.html", chrome_html);
        assert_eq!(parsed.len(), 2, "must skip javascript:, chrome:, and duplicates");
        assert_eq!(parsed[0].url, "https://www.youtube.com/watch?v=abc&t=42");
        assert_eq!(parsed[0].title, "YouTube & Chill");
        assert_eq!(parsed[1].url, "https://github.com/MyMasha/Singularity");
        assert_eq!(parsed[1].title, "Singularity <Browser>");

        // Export to Netscape HTML and roundtrip parse cleanly
        let pairs: Vec<(String, String)> = parsed
            .iter()
            .map(|b| (b.title.clone(), b.url.clone()))
            .collect();
        let exported = format_netscape_bookmarks_html(&pairs);
        assert!(exported.contains("<!DOCTYPE NETSCAPE-Bookmark-file-1>"));
        assert!(exported.contains("YouTube &amp; Chill"));
        assert!(exported.contains("Singularity &lt;Browser&gt;"));
        let roundtrip = parse_netscape_bookmarks_html(&exported);
        assert_eq!(roundtrip, parsed);

        // Firefox JSON backup format (`uri` + `children`)
        let ff_json = r#"{"type":"text/x-moz-place-container","children":[{"title":"Proton Mail","uri":"https://mail.proton.me/"},{"title":"Bad","uri":"place:sort=8"}]}"#;
        let ff_bms = parse_exported_bookmarks_file("bookmarks-2026.json", ff_json);
        assert_eq!(ff_bms.len(), 1);
        assert_eq!(ff_bms[0].title, "Proton Mail");
        assert_eq!(ff_bms[0].url, "https://mail.proton.me/");

        // Simple JSON array export
        let simple_json = r#"[{"title":"Docs","url":"https://docs.rs/"},{"title":"Loopback","url":"http://127.0.0.1:8080/"}]"#;
        let simple_bms = parse_exported_bookmarks_file("my-bookmarks.json", simple_json);
        assert_eq!(simple_bms.len(), 1);
        assert_eq!(simple_bms[0].url, "https://docs.rs/");
    }

    #[test]
    fn test_anchor_attr_parser_no_infinite_loop_on_gt_without_equals() {
        assert_eq!(extract_href_from_anchor_attrs(">"), None);
        assert_eq!(extract_href_from_anchor_attrs("foo> bar>"), None);
        assert_eq!(
            extract_href_from_anchor_attrs("data-x> href=\"https://example.org/a\""),
            Some("https://example.org/a".to_string())
        );
        assert_eq!(
            extract_href_from_anchor_attrs("a=> b> href=https://example.org/b"),
            Some("https://example.org/b".to_string())
        );
        assert_eq!(extract_href_from_anchor_attrs("é> >>>"), None);
    }

    #[test]
    fn test_netscape_bookmarks_linear_time_on_many_unclosed_anchors() {
        let mut payload = String::with_capacity(200_000);
        for idx in 0..5_000 {
            payload.push_str(&format!("<a href=\"https://example.org/item/{}\">Item {}", idx, idx));
        }
        let parsed = parse_netscape_bookmarks_html(&payload);
        assert_eq!(parsed.len(), MAX_BOOKMARKS_PER_BROWSER);
        assert_eq!(parsed[0].url, "https://example.org/item/0");
        assert_eq!(parsed[0].title, "Item 0");

        // Also test many unclosed non-matching anchors followed by one valid anchor
        let mut non_matching = String::with_capacity(500_000);
        for _ in 0..20_000 {
            non_matching.push_str("<a data-x=\"1\">unclosed ");
        }
        non_matching.push_str("<a href=\"https://rust-lang.org/\">Rust</a>");
        let parsed2 = parse_netscape_bookmarks_html(&non_matching);
        assert_eq!(parsed2.len(), 1);
        assert_eq!(parsed2[0].url, "https://rust-lang.org/");
        assert_eq!(parsed2[0].title, "Rust");
    }

    #[test]
    fn test_importable_url_blocks_all_loopback_and_unspecified_variants() {
        assert!(is_importable_http_url("https://example.org/docs"));
        assert!(is_importable_http_url("http://rust-lang.org/learn"));

        for blocked in [
            "http://127.0.0.1:8080/",
            "https://127.0.0.1/",
            "http://127.0.0.2/admin",
            "http://127.1:9000/",
            "http://0177.0.0.1/",
            "http://0x7f.0.0.1/",
            "http://2130706433/",
            "http://0.0.0.0:8080/",
            "http://[::1]:8080/",
            "https://[::1]/",
            "http://[::1%25lo]:8080/",
            "http://[::]/",
            "http://[::ffff:127.0.0.1]/",
            "http://localhost:3000/",
            "https://sub.localhost/api",
            "http://user:pass@127.0.0.1:8080/",
            "https://user@localhost/secret",
        ] {
            assert!(
                !is_importable_http_url(blocked),
                "expected loopback/unspecified URL to be blocked: {}",
                blocked
            );
        }
    }

    #[test]
    fn test_read_bounded_file_rejects_empty_and_missing_and_reads_valid() {
        let dir = std::env::temp_dir().join(format!(
            "singularity_bi_bounded_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let empty_file = dir.join("empty.bin");
        std::fs::write(&empty_file, b"").unwrap();
        assert!(read_bounded_file(&empty_file).is_none());

        let ok_file = dir.join("ok.bin");
        std::fs::write(&ok_file, b"hello-singularity").unwrap();
        assert_eq!(
            read_bounded_file(&ok_file).as_deref(),
            Some(&b"hello-singularity"[..])
        );
        assert!(read_bounded_file(&dir).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn push_lz4_seq(
        buf: &mut Vec<u8>,
        literals: &[u8],
        match_offset_and_len: Option<(u16, usize)>,
    ) {
        let lit_nibble = literals.len().min(15) as u8;
        let match_nibble = match match_offset_and_len {
            Some((_, mlen)) => {
                assert!(mlen >= 4);
                (mlen - 4).min(15) as u8
            }
            None => 0,
        };
        buf.push((lit_nibble << 4) | match_nibble);
        if literals.len() >= 15 {
            let mut rem = literals.len() - 15;
            while rem >= 255 {
                buf.push(255);
                rem -= 255;
            }
            buf.push(rem as u8);
        }
        buf.extend_from_slice(literals);
        if let Some((offset, mlen)) = match_offset_and_len {
            buf.extend_from_slice(&offset.to_le_bytes());
            if mlen - 4 >= 15 {
                let mut rem = (mlen - 4) - 15;
                while rem >= 255 {
                    buf.push(255);
                    rem -= 255;
                }
                buf.push(rem as u8);
            }
        }
    }

    #[test]
    fn test_opt06_lz4_long_rle_overlapping_and_non_overlapping_blocks() {
        // 1. Long single-byte RLE (offset=1, match_len=4096 -> multi-byte extended match length)
        let mut rle_block = Vec::new();
        push_lz4_seq(&mut rle_block, b"X", Some((1, 4096)));
        let dec_rle = decompress_lz4_block(&rle_block, 4097).expect("long RLE");
        assert_eq!(dec_rle.len(), 4097);
        assert!(dec_rle.iter().all(|&b| b == b'X'));

        // 2. Overlapping periodic patterns of various periods (offset = 2, 3, 7) with long match_len
        for (seed, match_len) in [
            (&b"AB"[..], 333usize),
            (&b"XYZ"[..], 1000usize),
            (&b"0123456"[..], 2048usize),
        ] {
            let mut block = Vec::new();
            push_lz4_seq(&mut block, seed, Some((seed.len() as u16, match_len)));
            let dec = decompress_lz4_block(&block, seed.len() + match_len)
                .expect("overlapping periodic match");
            assert_eq!(dec.len(), seed.len() + match_len);
            for (i, &b) in dec.iter().enumerate() {
                assert_eq!(b, seed[i % seed.len()], "mismatch at index {}", i);
            }
        }

        // 3. Long non-overlapping match copy (offset >= match_len) + chained sequences
        let prefix: Vec<u8> = (0..600usize).map(|i| b'a' + (i % 26) as u8).collect();
        let mut chained = Vec::new();
        // Emit 600-byte literal, then copy 512 bytes from offset=600 (non-overlapping)
        push_lz4_seq(&mut chained, &prefix, Some((600, 512)));
        // Then emit "1234", overlap-copy 50 bytes with offset=4, then trailing literal "END"
        push_lz4_seq(&mut chained, b"1234", Some((4, 50)));
        push_lz4_seq(&mut chained, b"END", None);

        let mut expected = prefix.clone();
        expected.extend_from_slice(&prefix[..512]);
        for i in 0..54 {
            expected.push(b"1234"[i % 4]);
        }
        expected.extend_from_slice(b"END");

        let dec_chained = decompress_lz4_block(&chained, expected.len()).expect("chained block");
        assert_eq!(dec_chained, expected);

        // 4. Invalid offsets rejected cleanly
        let bad_zero_offset = [0x10u8, b'A', 0x00, 0x00];
        assert!(decompress_lz4_block(&bad_zero_offset, 10).is_err());
        let bad_oob_offset = [0x10u8, b'A', 0x05, 0x00];
        assert!(decompress_lz4_block(&bad_oob_offset, 10).is_err());
    }

    #[test]
    fn test_opt06_typed_serde_parsers_and_lazy_snss_decoding() {
        // Firefox session JSON with heavy unknown fields, null/non-string titles, and negative/missing index
        let ff_session = br#"{
            "windows": [{
                "extData": {"huge": [1, 2, 3, {"nested": true}]},
                "tabs": [
                    {
                        "index": 2,
                        "entries": [
                            {"url": "https://first.example.com", "title": "First"},
                            {"url": "https://second.example.com/a?x=1", "title": null}
                        ],
                        "image": "data:image/png;base64,AAAA"
                    },
                    {
                        "index": -5,
                        "entries": [
                            {"url": "https://fallback.example.org/", "title": 12345}
                        ]
                    }
                ]
            }],
            "_closedWindows": [{"tabs": [{"index": 1, "entries": [{"url": "https://closed.example.com", "title": "Closed"}]}]}],
            "cookies": [{"host": "example.com", "value": "secret"}]
        }"#;
        let ff_tabs = parse_firefox_session(ff_session);
        assert_eq!(ff_tabs.len(), 2);
        assert_eq!(ff_tabs[0].url, "https://second.example.com/a?x=1");
        assert_eq!(ff_tabs[1].url, "https://fallback.example.org/");

        // Exported bookmarks single-parse covering Chromium roots with duplicates & non-string fields
        let chromium_export = r#"{
            "version": 1,
            "checksum": "abc",
            "roots": {
                "bookmark_bar": {
                    "type": "folder",
                    "children": [
                        {"type": "url", "name": "Rust", "url": "https://www.rust-lang.org/"},
                        {"type": "url", "name": "Dup Rust", "url": "https://www.rust-lang.org/"}
                    ]
                },
                "other": {
                    "type": "folder",
                    "children": [
                        {"type": "url", "name": "Crates", "url": "https://crates.io/"}
                    ]
                }
            }
        }"#;
        let parsed_cr = parse_exported_bookmarks_file("Bookmarks.json", chromium_export);
        assert_eq!(parsed_cr.len(), 2);
        assert_eq!(parsed_cr[0].url, "https://www.rust-lang.org/");
        assert_eq!(parsed_cr[1].url, "https://crates.io/");

        // Firefox bookmarks with integer `type` & nested folders parsed cleanly via single pass
        let ff_bm_json = r#"{"type": 2, "children": [{"type": 1, "title": "MDN", "uri": "https://developer.mozilla.org/"}]}"#;
        let parsed_ff_bm = parse_exported_bookmarks_file("ff.json", ff_bm_json);
        assert_eq!(parsed_ff_bm.len(), 1);
        assert_eq!(parsed_ff_bm[0].title, "MDN");
        assert_eq!(parsed_ff_bm[0].url, "https://developer.mozilla.org/");

        // SNSS lazy UTF-16LE decoding handles surrogate-pair emoji on open tab while ignoring closed tabs
        let mut snss = Vec::new();
        snss.extend_from_slice(b"SNSS");
        snss.extend_from_slice(&3u32.to_le_bytes());
        push_snss_cmd(
            &mut snss,
            6,
            &build_nav_pickle(1, 0, "https://singularity.example/", "Café 🚀"),
        );
        push_snss_cmd(
            &mut snss,
            6,
            &build_nav_pickle(2, 0, "https://closed.example/", "Closed Tab"),
        );
        push_snss_cmd(&mut snss, 16, &2i32.to_le_bytes());

        let snss_tabs = parse_chromium_snss_session(&snss);
        assert_eq!(snss_tabs.len(), 1);
        assert_eq!(snss_tabs[0].url, "https://singularity.example/");
        assert_eq!(snss_tabs[0].title, "Café 🚀");
    }

    #[test]
    fn test_zone03_clean_title_and_snss_closed_window_zero() {
        assert_eq!(
            clean_title("", "  HTTPS://WWW.EXAMPLE.ORG/docs?a=1  "),
            "EXAMPLE.ORG"
        );
        assert_eq!(clean_title("   ", "http://rust-lang.org#top"), "rust-lang.org");

        // SNSS window with explicit ID 0 closed via kCommandWindowClosed(0) must be skipped
        let mut snss = Vec::new();
        snss.extend_from_slice(b"SNSS");
        snss.extend_from_slice(&3u32.to_le_bytes());

        let mut set_win = Vec::new();
        set_win.extend_from_slice(&0i32.to_le_bytes());
        set_win.extend_from_slice(&1i32.to_le_bytes());
        push_snss_cmd(&mut snss, 0, &set_win);
        push_snss_cmd(
            &mut snss,
            6,
            &build_nav_pickle(1, 0, "https://closed-win0.example.org/", "Closed Win 0"),
        );
        push_snss_cmd(&mut snss, 17, &0i32.to_le_bytes());

        // Tab 2 has no kCommandSetTabWindow entry -> still kept
        push_snss_cmd(
            &mut snss,
            6,
            &build_nav_pickle(2, 0, "https://open-tab.example.org/", "Open Tab"),
        );

        let tabs = parse_chromium_snss_session(&snss);
        assert_eq!(tabs.len(), 1);
        assert_eq!(tabs[0].url, "https://open-tab.example.org/");
    }
}
