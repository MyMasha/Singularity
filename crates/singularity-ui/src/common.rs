//! Shared internal utilities consolidated across `singularity-ui` modules:
//! process liveness checks, ASCII/domain/ecosystem matching, atomic file writes with
//! Windows rename retry, verified OS openers, and Windows UTF-16 / clipboard FFI.

use rand_core::{OsRng, RngCore};
#[cfg(any(target_os = "windows", test))]
use singularity_core::same_site_hosts;
#[cfg(any(target_os = "windows", test))]
use std::borrow::Cow;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

// ============================================================================
// 1. PROCESS LIVENESS
// ============================================================================

/// Returns `true` if OS process `pid` is currently alive.
#[cfg(target_os = "windows")]
pub(crate) fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_TIMEOUT: u32 = 258;
    const ERROR_ACCESS_DENIED: u32 = 5;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
        fn WaitForSingleObject(handle: *mut core::ffi::c_void, milliseconds: u32) -> u32;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
        fn GetLastError() -> u32;
    }
    unsafe {
        let h = OpenProcess(SYNCHRONIZE, 0, pid);
        if h.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let status = WaitForSingleObject(h, 0);
        let _ = CloseHandle(h);
        status == WAIT_TIMEOUT
    }
}

/// Returns `true` if OS process `pid` is currently alive.
#[cfg(not(target_os = "windows"))]
pub(crate) fn is_process_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // POSIX `kill(pid, 0)` works portably across Linux and macOS without relying on `/proc`.
    let rc = unsafe { kill(pid as i32, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().kind() == std::io::ErrorKind::PermissionDenied
}

/// Returns `true` if `pid` is still the browser process that wrote `record`.
///
/// Windows reuses process ids quickly: after a crash another application can get the id stored in a
/// session file. It then looked like a window still open, so none of the tabs were restored.
pub(crate) fn is_browser_record_alive(pid: u32, record: &std::path::Path) -> bool {
    if pid == std::process::id() {
        return true;
    }
    if !is_process_alive(pid) {
        return false;
    }
    let Some((exe_name, started)) = process_identity(pid) else {
        return false;
    };
    let own_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()));
    let written = std::fs::metadata(record).and_then(|m| m.modified()).ok();
    is_same_browser_process(&exe_name, own_name.as_deref(), started, written)
}

/// The owner of a record runs our executable and started before writing it.
fn is_same_browser_process(
    exe_name: &str,
    own_name: Option<&str>,
    started: Option<std::time::SystemTime>,
    written: Option<std::time::SystemTime>,
) -> bool {
    const CLOCK_SLACK: std::time::Duration = std::time::Duration::from_secs(2);
    if own_name.is_some_and(|own| own != exe_name) {
        return false;
    }
    match (started, written) {
        (Some(s), Some(w)) => s <= w + CLOCK_SLACK,
        _ => true,
    }
}

/// Lowercase executable name and start time of a running process.
#[cfg(target_os = "windows")]
fn process_identity(pid: u32) -> Option<(String, Option<std::time::SystemTime>)> {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    /// 100 ns intervals between 1601 (Windows) and 1970 (Unix).
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
        fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
        fn QueryFullProcessImageNameW(
            handle: *mut core::ffi::c_void,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn GetProcessTimes(
            handle: *mut core::ffi::c_void,
            creation: *mut u64,
            exit: *mut u64,
            kernel: *mut u64,
            user: *mut u64,
        ) -> i32;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 2048];
        let mut len = buf.len() as u32;
        let name_ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0;
        let (mut created, mut a, mut b, mut c) = (0u64, 0u64, 0u64, 0u64);
        let time_ok = GetProcessTimes(h, &mut created, &mut a, &mut b, &mut c) != 0;
        let _ = CloseHandle(h);
        if !name_ok {
            return None;
        }
        let path = String::from_utf16_lossy(&buf[..len as usize]);
        let name = path.rsplit('\\').next().unwrap_or_default().to_ascii_lowercase();
        let started = created.checked_sub(EPOCH_DIFF).filter(|_| time_ok).map(|t| {
            std::time::UNIX_EPOCH
                + std::time::Duration::new(t / 10_000_000, ((t % 10_000_000) * 100) as u32)
        });
        Some((name, started))
    }
}

#[cfg(target_os = "linux")]
fn process_identity(pid: u32) -> Option<(String, Option<std::time::SystemTime>)> {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let name = exe.file_name()?.to_string_lossy().to_ascii_lowercase();
    // The link gets this suffix once an update replaced the running executable.
    Some((name.trim_end_matches(" (deleted)").to_string(), None))
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn process_identity(_pid: u32) -> Option<(String, Option<std::time::SystemTime>)> {
    let own = std::env::current_exe().ok()?;
    Some((own.file_name()?.to_string_lossy().to_ascii_lowercase(), None))
}

// ============================================================================
// 2. ASCII / DOMAIN / PLATFORM ECOSYSTEM MATCHING
// ============================================================================

/// Case-insensitive ASCII prefix test (UTF-8 panic-free).
#[inline]
pub(crate) fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Case-insensitive ASCII prefix strip (UTF-8 panic-free).
#[inline]
pub(crate) fn strip_prefix_ignore_ascii_case<'a>(haystack: &'a str, prefix: &str) -> Option<&'a str> {
    if starts_with_ignore_ascii_case(haystack, prefix) && haystack.is_char_boundary(prefix.len()) {
        Some(&haystack[prefix.len()..])
    } else {
        None
    }
}

/// Strips ASCII/Unicode whitespace, control, and invisible format/zero-width characters
/// and lowercases ASCII characters for hardened SVG/CSS/URI token scanning.
pub(crate) fn compact_ascii_lower(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    if s.is_ascii() {
        for &b in s.as_bytes() {
            if b > 0x20 && b != 0x7f {
                out.push(b.to_ascii_lowercase() as char);
            }
        }
        return out;
    }
    for ch in s.chars() {
        if ch.is_ascii() {
            let b = ch as u8;
            if b > 0x20 && b != 0x7f {
                out.push(b.to_ascii_lowercase() as char);
            }
        } else if !ch.is_control()
            && !ch.is_whitespace()
            && !matches!(
                ch,
                '\u{00AD}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
            )
        {
            out.push(ch);
        }
    }
    out
}

#[inline]
fn has_invalid_domain_bytes(bytes: &[u8]) -> bool {
    let mut prev_dot = false;
    for &b in bytes {
        if b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#') {
            return true;
        }
        if b == b'.' {
            if prev_dot {
                return true;
            }
            prev_dot = true;
        } else {
            prev_dot = false;
        }
    }
    false
}

/// Returns `true` when `host` equals `domain` or is a dot-delimited subdomain of `domain`,
/// ignoring ASCII case, surrounding whitespace, and leading/trailing FQDN dots.
pub(crate) fn host_matches_domain_ci(host: &str, domain: &str) -> bool {
    let h = host.trim().trim_matches('.');
    let d = domain.trim().trim_matches('.');
    if h.is_empty() || d.is_empty() {
        return false;
    }
    let hb = h.as_bytes();
    let db = d.as_bytes();
    if has_invalid_domain_bytes(hb) || has_invalid_domain_bytes(db) {
        return false;
    }
    if hb.len() == db.len() {
        hb.eq_ignore_ascii_case(db)
    } else if hb.len() > db.len() {
        let split = hb.len() - db.len();
        hb[split - 1] == b'.' && hb[split..].eq_ignore_ascii_case(db)
    } else {
        false
    }
}

/// Strictly validates whether `url` is an HTTPS Chrome Web Store URL:
/// - Scheme MUST be `https://` (ASCII case-insensitive) with NO control characters (`< 0x20` or
///   `0x7F`), NO whitespace, and NO `@` or `\` in the authority component.
/// - Host MUST be exact `chromewebstore.google.com` (any path, default port 443 or `:443`), OR
///   exact `chrome.google.com` (default port 443 or `:443`) with path `/webstore` or starting
///   with `/webstore/` (and no `..` traversal or backslash segments).
#[allow(dead_code)]
pub(crate) fn is_chrome_web_store_url(url: &str) -> bool {
    if url.is_empty()
        || url.bytes().any(|b| b <= 0x20 || b == 0x7F)
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let Some(rest) = strip_prefix_ignore_ascii_case(url, "https://") else {
        return false;
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let remainder = &rest[auth_end..];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    let host = match authority.split_once(':') {
        Some((h, port)) => {
            if port != "443" {
                return false;
            }
            h
        }
        None => authority,
    };
    if host.eq_ignore_ascii_case("chromewebstore.google.com") {
        return true;
    }
    if host.eq_ignore_ascii_case("chrome.google.com") {
        let path_end = remainder.find(['?', '#']).unwrap_or(remainder.len());
        let path = &remainder[..path_end];
        if has_unsafe_webstore_path(path) {
            return false;
        }
        return path == "/webstore" || path.starts_with("/webstore/");
    }
    false
}

/// Rejects literal or percent-encoded dot/separator traversal sequences (`..`, `\`, `%2e`,
/// `%2f`, `%5c`, including double-encoded `%25xx` forms) and NUL/control bytes in Web Store paths.
#[allow(dead_code)]
fn has_unsafe_webstore_path(path: &str) -> bool {
    if path.contains('\\') || path.split('/').any(|seg| seg == "..") {
        return true;
    }
    if !path.contains('%') {
        return false;
    }
    let decode_once = |src: &[u8]| -> Vec<u8> {
        let mut out = Vec::with_capacity(src.len());
        let mut i = 0usize;
        while i < src.len() {
            if src[i] == b'%' && i + 2 < src.len() {
                if let (Some(h), Some(l)) = (
                    (src[i + 1] as char).to_digit(16),
                    (src[i + 2] as char).to_digit(16),
                ) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                    continue;
                }
            }
            out.push(src[i]);
            i += 1;
        }
        out
    };
    let contains_encoded_sep_or_dot = |bytes: &[u8]| -> bool {
        bytes.windows(3).any(|w| {
            w[0] == b'%'
                && (w.eq_ignore_ascii_case(b"%2e")
                    || w.eq_ignore_ascii_case(b"%2f")
                    || w.eq_ignore_ascii_case(b"%5c"))
        })
    };
    let raw = path.as_bytes();
    if contains_encoded_sep_or_dot(raw) {
        return true;
    }
    let pass1 = decode_once(raw);
    if contains_encoded_sep_or_dot(&pass1)
        || pass1.iter().any(|&b| b <= 0x20 || b == 0x7F || b == b'\\')
        || pass1.split(|&b| b == b'/').any(|seg| seg == b"..")
    {
        return true;
    }
    if pass1.contains(&b'%') {
        let pass2 = decode_once(&pass1);
        if pass2.iter().any(|&b| b <= 0x20 || b == 0x7F || b == b'\\')
            || pass2.split(|&b| b == b'/').any(|seg| seg == b"..")
        {
            return true;
        }
    }
    false
}

/// Returns `true` when an automatic download triggered inside a session-restored tab
/// (`restored_session_load == true`) lacks a verified user gesture and should be blocked
/// before Chromium begins streaming bytes over the network:
/// - Before any real document load completes (`!has_finished_document_load`), ANY unprompted
///   download (e.g. a restored direct-download URL like `https://.../download` or a 302
///   redirect into a file payload) is ALWAYS blocked regardless of network latency.
/// - After the restored page loads (`has_finished_document_load == true`), unprompted HTTP(S)
///   auto-downloads (e.g. `onload` / meta-refresh scripts left open in a restored tab) are
///   blocked during the initial 3.5-second restore burst, while user-triggered `blob:`/`data:`
///   exports or later `<a download>` clicks remain allowed (with Save As protection).
#[allow(dead_code)]
pub(crate) fn should_block_restored_startup_download(
    restored_session_load: bool,
    has_finished_document_load: bool,
    has_user_gesture: bool,
    elapsed_since_spawn_ms: u64,
    url: &str,
) -> bool {
    const RESTORED_AUTO_DOWNLOAD_GRACE_MS: u64 = 3_500;
    if !restored_session_load || has_user_gesture {
        return false;
    }
    if !has_finished_document_load {
        return true;
    }
    let trimmed = url.trim();
    if starts_with_ignore_ascii_case(trimmed, "blob:")
        || starts_with_ignore_ascii_case(trimmed, "data:")
    {
        return false;
    }
    elapsed_since_spawn_ms < RESTORED_AUTO_DOWNLOAD_GRACE_MS
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn normalize_domain_label(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim().trim_matches('.');
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

#[cfg(any(target_os = "windows", test))]
fn host_in_list(host: &str, domains: &[&str]) -> bool {
    let h = host.trim().trim_matches('.');
    if h.is_empty() {
        return false;
    }
    domains.iter().any(|d| host_matches_domain_ci(h, d))
}

/// Platform ecosystem check on pre-normalized lowercase hostnames.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_same_platform_ecosystem_normalized(doc: &str, req: &str) -> bool {
    if doc.is_empty() || req.is_empty() {
        return false;
    }
    if same_site_hosts(doc, req) {
        return true;
    }
    const ECOSYSTEMS: &[&[&str]] = &[
        &[
            "tiktok.com",
            "tiktokv.com",
            "tiktokv.eu",
            "tiktokv.us",
            "tiktokw.us",
            "tiktokw.eu",
            "tiktokcdn.com",
            "tiktokcdn-us.com",
            "tiktokcdn-eu.com",
            "tiktokcdn-in.com",
            "byteoversea.com",
            "bytedance.com",
            "byteimg.com",
            "bytescm.com",
            "ttwstatic.com",
            "ttlivecdn.com",
            "tiktokstaticb.com",
            "ibytedtos.com",
            "ibyteimg.com",
            "muscdn.com",
            "musical.ly",
            "sgsnssdk.com",
            "isnssdk.com",
            "tiktokglobalshop.com",
        ],
        &[
            "youtube.com",
            "youtu.be",
            "googlevideo.com",
            "ytimg.com",
            "ggpht.com",
            "google.com",
            "google.fr",
            "google.de",
            "google.co.uk",
            "google.es",
            "google.it",
            "google.ca",
            "google.co.jp",
            "google.jp",
            "google.be",
            "google.ch",
            "google.nl",
            "google.com.au",
            "google.co.in",
            "google.com.br",
            "google.pl",
            "google.se",
            "google.pt",
            "google.at",
            "google.ie",
            "google.co.kr",
            "google.com.mx",
            "gstatic.com",
            "googleusercontent.com",
            "googleapis.com",
            "withgoogle.com",
            "gvt1.com",
            "gvt2.com",
            "pki.goog",
        ],
        &["twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net"],
        &[
            "facebook.com",
            "fbcdn.net",
            "instagram.com",
            "cdninstagram.com",
            "threads.net",
            "messenger.com",
        ],
        &["x.com", "twitter.com", "twimg.com", "t.co"],
        &["discord.com", "discordapp.com", "discordapp.net", "discord.gg"],
        &[
            "proton.me",
            "protonmail.com",
            "protonmail.ch",
            "proton.ch",
            "protonvpn.com",
            "protonstatus.com",
        ],
        &["canva.com", "canva-static.com", "canva.site", "canva.cn"],
    ];
    ECOSYSTEMS
        .iter()
        .any(|group| host_in_list(doc, group) && host_in_list(req, group))
}

/// Returns `true` when a subresource request belonging to a same-platform ecosystem is a
/// dedicated ad, telemetry, or tracking endpoint that MUST remain subject to adblock filtering
/// (never exempted by the same-ecosystem allowlist).
#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_same_ecosystem_ad_or_tracker_bypass_denied(req_host: &str, url: &str) -> bool {
    const BLOCKED_HOSTS: &[&str] = &[
        "analytics.tiktok.com",
        "ads.tiktok.com",
        "log-va.tiktokv.com",
        "mon.tiktokv.com",
        "pagead2.googlesyndication.com",
        "googleads.g.doubleclick.net",
        "adservice.google.com",
        "www.googleadservices.com",
        "securepubads.g.doubleclick.net",
    ];
    let host = normalize_domain_label(req_host);
    if !host.is_empty()
        && BLOCKED_HOSTS
            .iter()
            .any(|blocked| host_matches_domain_ci(&host, blocked))
    {
        return true;
    }
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let Some((_, raw_path)) = after_scheme.split_once('/') else {
        return false;
    };
    let path_only = raw_path.split(['?', '#']).next().unwrap_or("");
    if path_only.is_empty() {
        return false;
    }
    let path_lower = format!("/{}", path_only.to_ascii_lowercase());
    const BLOCKED_PATH_MARKERS: &[&str] = &[
        "/log_event",
        "/ptracking",
        "/pagead/",
        "/api/stats/ads",
        "/pcs/activeview",
        "/get_midroll_info",
    ];
    BLOCKED_PATH_MARKERS
        .iter()
        .any(|marker| path_lower.contains(marker))
}

/// Returns `true` when `doc_host` and `req_host` share either the same registrable site (eTLD+1)
/// or belong to the same well-known first-party platform ecosystem (e.g. YouTube/Google, Meta,
/// TikTok, Twitch, X, Discord, Proton, Canva) so SPA assets and logins remain functional.
#[cfg(test)]
pub(crate) fn is_same_platform_ecosystem(doc_host: &str, req_host: &str) -> bool {
    let doc = normalize_domain_label(doc_host);
    let req = normalize_domain_label(req_host);
    is_same_platform_ecosystem_normalized(&doc, &req)
}

/// Returns `true` for exact trusted HTTPS OAuth/SSO identity provider hosts (Google Sign-In /
/// GSI, Microsoft, Apple, Proton, Twitch, Spotify, OpenAI) whose embedded login widgets/iframes
/// must not be broken by third-party tracker or cookie rules on external websites.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_trusted_oauth_identity_host(host: &str) -> bool {
    let norm = normalize_domain_label(host);
    matches!(
        norm.as_ref(),
        "accounts.google.com"
            | "accounts.youtube.com"
            | "oauth2.googleapis.com"
            | "login.microsoftonline.com"
            | "login.live.com"
            | "appleid.apple.com"
            | "idmsa.apple.com"
            | "account.proton.me"
            | "pass.proton.me"
            | "accounts.spotify.com"
            | "id.twitch.tv"
            | "passport.twitch.tv"
            | "auth.openai.com"
    )
}

/// Returns `true` for dedicated anti-bot / human-verification challenge hosts (Cloudflare
/// Turnstile, hCaptcha, reCAPTCHA, Arkose) whose verification iframes and challenge cookies
/// must not be stripped under third-party blocking during sign-in flows.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_trusted_antibot_challenge_host(host: &str) -> bool {
    let norm = normalize_domain_label(host);
    if norm == "challenges.cloudflare.com"
        || norm.ends_with(".challenges.cloudflare.com")
        || norm == "cloudflareinsights.com"
        || norm.ends_with(".cloudflareinsights.com")
    {
        return true;
    }
    matches!(
        norm.as_ref(),
        "hcaptcha.com"
            | "newassets.hcaptcha.com"
            | "js.hcaptcha.com"
            | "imgs.hcaptcha.com"
            | "api.hcaptcha.com"
            | "recaptcha.net"
            | "www.recaptcha.net"
            | "arkoselabs.com"
            | "client-api.arkoselabs.com"
            | "cdn.arkoselabs.com"
    )
}

/// Returns `true` when an HTTP main-frame response is a Cloudflare Managed Challenge / Turnstile
/// interstitial (which renders on the site's own URL with HTTP 403/503 + `cf-mitigated: challenge`
/// or `Server: cloudflare`, rather than on `challenges.cloudflare.com`).
#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_cloudflare_challenge_response(
    status: i32,
    cf_mitigated: &str,
    server: &str,
) -> bool {
    if cf_mitigated.trim().eq_ignore_ascii_case("challenge") {
        return true;
    }
    (status == 403 || status == 503) && server.to_ascii_lowercase().contains("cloudflare")
}

/// Returns `true` when an HTTPS subresource request belongs to an embedded OAuth / Sign-In
/// with Google (GSI) or anti-bot verification flow:
/// 1. Direct HTTPS requests to a trusted OAuth identity host (e.g. `accounts.google.com/gsi/log`,
///    `accounts.google.com/gsi/client`, `accounts.google.com/gsi/button`, `accounts.google.com/o/oauth2/*`)
///    or trusted anti-bot challenge host (`challenges.cloudflare.com`, `hcaptcha.com`, `recaptcha.net`).
/// 2. Same-ecosystem HTTPS requests (e.g. `play.google.com/log?format=json&hasfast=true&authuser=0`
///    from `m=credential_button_library`) initiated from a trusted OAuth iframe (`frame_host` or
///    `referrer_host` is a trusted OAuth identity host), excluding dedicated ad/analytics subdomains.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_exempt_oauth_or_gsi_subresource(
    url: &str,
    req_host: &str,
    frame_host: Option<&str>,
    referrer_host: Option<&str>,
) -> bool {
    if !starts_with_ignore_ascii_case(url.trim(), "https://") {
        return false;
    }
    let req_norm = normalize_domain_label(req_host);
    if req_norm.is_empty()
        || req_norm.starts_with("ads.")
        || req_norm.starts_with("adservice.")
        || req_norm.starts_with("analytics.")
    {
        return false;
    }
    if is_trusted_oauth_identity_host(&req_norm) || is_trusted_antibot_challenge_host(&req_norm) {
        return true;
    }
    for initiator in [frame_host, referrer_host].into_iter().flatten() {
        let init_norm = normalize_domain_label(initiator);
        if is_trusted_oauth_identity_host(&init_norm)
            && is_same_platform_ecosystem_normalized(&init_norm, &req_norm)
        {
            return true;
        }
    }
    false
}

/// Extracts the normalized hostname from an HTTP(S) URL for lightweight policy checks.
#[cfg(any(target_os = "windows", test))]
fn extract_http_host(url: &str) -> Option<&str> {
    let trimmed = url.trim();
    let rest = strip_prefix_ignore_ascii_case(trimmed, "https://")
        .or_else(|| strip_prefix_ignore_ascii_case(trimmed, "http://"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    if host_port.is_empty() {
        return None;
    }
    if host_port.starts_with('[') {
        return host_port.split(']').next().map(|s| s.trim_start_matches('['));
    }
    let host = host_port.split(':').next().unwrap_or("").trim().trim_matches('.');
    if host.is_empty() { None } else { Some(host) }
}

/// Returns `true` for streaming media, audio player, and real-time voice/video meeting origins
/// whose tabs must NEVER be placed into CDP `Page.setWebLifecycleState("frozen")`.
/// Freezing a tab with an active or paused `HTMLMediaElement` / `AudioRendererImpl` / WebRTC
/// pipeline tears down or stalls Chromium's Windows WASAPI audio stream and triggers YouTube's
/// fatal `AUDIO_RENDERER_ERROR` ("Erreur de moteur de rendu audio") on resume.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_media_freeze_exempt_url(url: &str) -> bool {
    const MEDIA_FREEZE_EXEMPT_DOMAINS: &[&str] = &[
        "youtube.com",
        "youtu.be",
        "twitch.tv",
        "spotify.com",
        "soundcloud.com",
        "vimeo.com",
        "dailymotion.com",
        "netflix.com",
        "disneyplus.com",
        "primevideo.com",
        "max.com",
        "crunchyroll.com",
        "kick.com",
        "deezer.com",
        "music.apple.com",
        "tidal.com",
        "pandora.com",
        "bandcamp.com",
        "discord.com",
        "meet.google.com",
        "teams.microsoft.com",
        "zoom.us",
        "webex.com",
    ];
    let Some(host) = extract_http_host(url) else {
        return false;
    };
    host_in_list(host, MEDIA_FREEZE_EXEMPT_DOMAINS)
}

/// Returns `true` when a Chromium child process command line identifies a latency-critical
/// real-time audio or GPU compositor subprocess that must NEVER be throttled by Windows EcoQoS
/// (`PROCESS_POWER_THROTTLING_EXECUTION_SPEED`).
/// Throttling `audio.mojom.AudioService` starves WASAPI callbacks and triggers `AUDIO_RENDERER_ERROR`;
/// throttling `gpu-process` stalls Viz/D3D11 frame presentation on tab switch and window restore.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn should_skip_child_process_eco_qos(cmdline: &str) -> bool {
    let lower = cmdline.to_ascii_lowercase();
    lower.contains("audio.mojom.audioservice")
        || lower.contains("--type=gpu-process")
        || lower.contains("--utility-sub-type=audio.")
}

/// Returns `true` for the renderer that hosts extension service workers and pages.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_extension_process_cmdline(cmdline: &str) -> bool {
    cmdline
        .split_ascii_whitespace()
        .any(|arg| arg.trim_matches('"') == "--extension-process")
}

// ============================================================================
// 3. ATOMIC FILE WRITES, UNIQUE TEMP PATHS & WINDOWS RENAME RETRY
// ============================================================================

#[cfg(target_os = "windows")]
fn is_transient_windows_rename_error(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(e.raw_os_error(), Some(5 | 32 | 33 | 183))
}

/// Renames `src` to `dst`, retrying transient Windows sharing/AV-scanner lock errors
/// (`ERROR_ACCESS_DENIED`, `ERROR_SHARING_VIOLATION`, `ERROR_LOCK_VIOLATION`, `ERROR_ALREADY_EXISTS`).
pub(crate) fn rename_with_windows_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        const MAX_ATTEMPTS: u64 = 12;
        let mut attempt = 0u64;
        loop {
            match std::fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(e) if is_transient_windows_rename_error(&e) && attempt + 1 < MAX_ATTEMPTS => {
                    attempt += 1;
                    let delay_ms = (5 * attempt).min(50);
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                }
                Err(e) => return Err(e),
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::fs::rename(src, dst)
    }
}

/// Opens a brand-new file exclusively (`create_new(true)`) with `0o600` permissions on Unix.
pub(crate) fn open_create_new_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Builds a collision-resistant hidden temporary path in `target`'s parent directory
/// using the current PID and 64 bits of OS CSPRNG entropy (preserving non-UTF-8 OS filenames).
pub(crate) fn unique_tmp_path_for(target: &Path, suffix: &str) -> Result<PathBuf, String> {
    let file_name = target
        .file_name()
        .filter(|n| !n.is_empty())
        .ok_or_else(|| format!("Invalid atomic target path: {}", target.display()))?;
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let mut tmp_name = OsString::with_capacity(file_name.len() + suffix.len() + 32);
    tmp_name.push(".");
    tmp_name.push(file_name);
    tmp_name.push(format!(
        ".{}.{}{}",
        std::process::id(),
        hex::encode(rnd),
        suffix
    ));
    Ok(parent.join(tmp_name))
}

fn write_unique_temp(target: &Path, suffix: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    const MAX_COLLISION_RETRIES: usize = 4;
    for attempt in 0..MAX_COLLISION_RETRIES {
        let tmp = unique_tmp_path_for(target, suffix)?;
        let mut f = match open_create_new_private(&tmp) {
            Ok(f) => f,
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    && attempt + 1 < MAX_COLLISION_RETRIES =>
            {
                // Never unlink a pre-existing temp path owned by another writer; retry with new entropy.
                continue;
            }
            Err(e) => return Err(format!("Failed creating temp {}: {}", tmp.display(), e)),
        };
        if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("Failed writing {}: {}", tmp.display(), e));
        }
        return Ok(tmp);
    }
    Err(format!(
        "Failed allocating unique temp file for {}",
        target.display()
    ))
}

/// Opens a file for writing (optionally creating and/or appending) without following symbolic
/// links or Windows reparse points, verifying the opened handle refers to a regular file.
/// Callers needing truncation should call `file.set_len(0)` after this function returns.
pub(crate) fn open_no_follow_write(
    path: &Path,
    create: bool,
    append: bool,
) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(create);
    if append {
        opts.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "powerpc", target_arch = "powerpc64")))]
        const O_NOFOLLOW: i32 = 0x0000_8000;
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "powerpc", target_arch = "powerpc64"))
        ))]
        const O_NOFOLLOW: i32 = 0x0002_0000;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        const O_NOFOLLOW: i32 = 0x0100;
        opts.mode(0o600).custom_flags(O_NOFOLLOW);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing reparse point target",
            ));
        }
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing non-regular file target",
        ));
    }
    Ok(file)
}

#[cfg(unix)]
fn fsync_parent_dir_unix(target: &Path) {
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
}

#[cfg(not(unix))]
#[inline]
fn fsync_parent_dir_unix(_target: &Path) {}

/// Atomically writes `bytes` to `target` using an exclusive random temporary file (`0o600` on Unix),
/// `sync_all`, Windows-retry atomic rename, and parent-directory fsync on Unix.
pub(crate) fn atomic_write_file_safe(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = write_unique_temp(target, ".tmp", bytes)?;
    if let Err(e) = rename_with_windows_retry(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed committing {}: {}", target.display(), e));
    }
    fsync_parent_dir_unix(target);
    Ok(())
}

/// Atomically creates `target` ONLY if it does not already exist.
/// Returns `Ok(true)` if created by this caller, or `Ok(false)` if another thread/process won the race.
/// On filesystems lacking hard-link support (e.g., FAT32/exFAT), falls back to an exclusive
/// `create_new` write after verifying `target` does not exist; concurrent readers on those
/// filesystems must tolerate and reject short/incomplete reads until `sync_all` completes.
pub(crate) fn atomic_write_create_new(target: &Path, bytes: &[u8]) -> Result<bool, String> {
    let tmp = write_unique_temp(target, ".init.tmp", bytes)?;
    match std::fs::hard_link(&tmp, target) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp);
            fsync_parent_dir_unix(target);
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp);
            Ok(false)
        }
        Err(_) => {
            // Non-atomic fallback for filesystems without hard-link support (e.g., FAT32/exFAT).
            // Refuse to proceed if `target` already exists as any entry (including symlink).
            let _ = std::fs::remove_file(&tmp);
            if std::fs::symlink_metadata(target).is_ok() {
                return Ok(false);
            }
            let mut f = match open_create_new_private(target) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
                Err(e) => return Err(format!("Failed creating {}: {}", target.display(), e)),
            };
            if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
                drop(f);
                let _ = std::fs::remove_file(target);
                return Err(format!("Failed creating {}: {}", target.display(), e));
            }
            fsync_parent_dir_unix(target);
            Ok(true)
        }
    }
}

// ============================================================================
// 4. VERIFIED OS OPENER, WINDOWS UTF-16 & NATIVE CLIPBOARD FFI
// ============================================================================

/// Resolves an absolute, verified OS URL/file opener binary on macOS.
#[cfg(target_os = "macos")]
pub(crate) fn resolve_verified_os_opener() -> Result<&'static Path, String> {
    let cand = Path::new("/usr/bin/open");
    if std::fs::metadata(cand).map(|m| m.is_file()).unwrap_or(false) {
        Ok(cand)
    } else {
        Err("Verified macOS opener (/usr/bin/open) is not available.".to_string())
    }
}

/// Resolves an absolute, verified OS URL/file opener binary on Linux.
#[cfg(target_os = "linux")]
pub(crate) fn resolve_verified_os_opener() -> Result<&'static Path, String> {
    for candidate in ["/usr/bin/xdg-open", "/usr/local/bin/xdg-open"] {
        let cand = Path::new(candidate);
        if std::fs::metadata(cand).map(|m| m.is_file()).unwrap_or(false) {
            return Ok(cand);
        }
    }
    Err(
        "Verified Linux opener (/usr/bin/xdg-open or /usr/local/bin/xdg-open) is not available."
            .to_string(),
    )
}

/// Encodes a Rust `&str` as a NUL-terminated UTF-16 `Vec<u16>` for Win32 `*W` APIs.
#[cfg(target_os = "windows")]
pub(crate) fn to_wide_null(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(target_os = "windows")]
fn open_windows_clipboard_with_retry() -> bool {
    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(hwnd_new_owner: *mut core::ffi::c_void) -> i32;
    }
    for attempt in 0..5 {
        if unsafe { OpenClipboard(core::ptr::null_mut()) } != 0 {
            return true;
        }
        if attempt < 4 {
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
    }
    false
}

/// Copies UTF-8 text cleanly into the native Windows clipboard (`CF_UNICODETEXT`).
#[cfg(target_os = "windows")]
pub fn copy_text_to_windows_clipboard(text: &str) -> bool {
    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;
    #[link(name = "user32")]
    extern "system" {
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(
            u_format: u32,
            h_mem: *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        fn CloseClipboard() -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> *mut core::ffi::c_void;
        fn GlobalLock(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn GlobalUnlock(h_mem: *mut core::ffi::c_void) -> i32;
        fn GlobalFree(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    let wide = to_wide_null(text);
    let Some(byte_len) = wide.len().checked_mul(core::mem::size_of::<u16>()) else {
        return false;
    };
    unsafe {
        if !open_windows_clipboard_with_retry() {
            return false;
        }
        if EmptyClipboard() == 0 {
            let _ = CloseClipboard();
            return false;
        }
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if hmem.is_null() {
            let _ = CloseClipboard();
            return false;
        }
        let ptr = GlobalLock(hmem) as *mut u16;
        if ptr.is_null() {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return false;
        }
        core::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        let _ = GlobalUnlock(hmem);
        let res = SetClipboardData(CF_UNICODETEXT, hmem);
        let _ = CloseClipboard();
        if res.is_null() {
            let _ = GlobalFree(hmem);
            return false;
        }
        true
    }
}

/// Non-Windows stub for [`copy_text_to_windows_clipboard`].
#[cfg(not(target_os = "windows"))]
pub fn copy_text_to_windows_clipboard(_text: &str) -> bool {
    false
}

/// Clears the native Windows clipboard with short retries when another app briefly owns it.
#[cfg(target_os = "windows")]
pub(crate) fn clear_windows_clipboard() -> bool {
    #[link(name = "user32")]
    extern "system" {
        fn EmptyClipboard() -> i32;
        fn CloseClipboard() -> i32;
    }
    unsafe {
        if !open_windows_clipboard_with_retry() {
            return false;
        }
        let emptied = EmptyClipboard() != 0;
        let _ = CloseClipboard();
        emptied
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_common_domain_and_prefix_helpers() {
        assert!(starts_with_ignore_ascii_case("HTTPS://Example.com", "https://"));
        assert_eq!(
            strip_prefix_ignore_ascii_case("Http://example.com", "http://"),
            Some("example.com")
        );
        assert_eq!(strip_prefix_ignore_ascii_case("ééééé", "http://"), None);

        assert!(host_matches_domain_ci("sub.Example.COM.", "example.com"));
        assert!(host_matches_domain_ci(".google.com.", "google.com"));
        assert!(!host_matches_domain_ci("evilgoogle.com", "google.com"));
        assert!(!host_matches_domain_ci("", "google.com"));
        assert!(!host_matches_domain_ci("sub..google.com", "google.com"));
        assert!(!host_matches_domain_ci("evil.com/.google.com", "google.com"));
        assert!(!host_matches_domain_ci("evil\n.google.com", "google.com"));
        assert!(!host_matches_domain_ci("user@evil.google.com", "google.com"));

        assert!(is_same_platform_ecosystem("www.youtube.com", "rr1.googlevideo.com"));
        assert!(is_same_platform_ecosystem("proton.me", "account.protonmail.com"));
        assert!(!is_same_platform_ecosystem("example.com", "google.com"));
        assert!(is_same_ecosystem_ad_or_tracker_bypass_denied(
            "analytics.tiktok.com",
            "https://analytics.tiktok.com/api/v2/pixel"
        ));
        assert!(is_same_ecosystem_ad_or_tracker_bypass_denied(
            "googleads.g.doubleclick.net",
            "https://googleads.g.doubleclick.net/pagead/viewthroughconversion/1"
        ));
        assert!(is_same_ecosystem_ad_or_tracker_bypass_denied(
            "www.youtube.com",
            "https://www.youtube.com/api/stats/ads?ns=yt"
        ));
        assert!(is_same_ecosystem_ad_or_tracker_bypass_denied(
            "www.youtube.com",
            "https://www.youtube.com/get_midroll_info?v=123"
        ));
        assert!(!is_same_ecosystem_ad_or_tracker_bypass_denied(
            "rr1.googlevideo.com",
            "https://rr1.googlevideo.com/videoplayback?itag=251"
        ));

        assert_eq!(compact_ascii_lower("  JaVa\tScRiPt:\n1 "), "javascript:1");
        assert_eq!(
            compact_ascii_lower("\u{FEFF}JaVa\u{200B}ScRiPt:\u{2060}alert(1)"),
            "javascript:alert(1)"
        );
        assert!(is_process_alive(std::process::id()));
        assert!(!is_process_alive(0));
    }

    #[test]
    fn a_reused_process_id_is_not_the_browser() {
        use std::time::{Duration, SystemTime};
        let now = SystemTime::now();
        let old = now - Duration::from_secs(3600);
        let own = Some("singularity.exe");
        assert!(is_same_browser_process("singularity.exe", own, Some(old), Some(now)));
        assert!(!is_same_browser_process("claude.exe", own, Some(old), Some(now)));
        assert!(
            !is_same_browser_process("singularity.exe", own, Some(now), Some(old)),
            "a browser process started after the file was written did not write it"
        );
        let (_, started) = process_identity(std::process::id()).expect("own identity");
        if let Some(started) = started {
            assert!(started <= SystemTime::now());
            assert!(started > SystemTime::now() - Duration::from_secs(86_400));
        }
    }

    #[test]
    fn test_atomic_write_and_unique_tmp_path_edge_cases() {
        let dir = std::env::temp_dir().join(format!(
            "singularity-common-atomic-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");

        let target = dir.join("state.json");
        assert!(atomic_write_create_new(&target, b"first").expect("create new"));
        assert!(!atomic_write_create_new(&target, b"second").expect("race loser"));
        assert_eq!(std::fs::read(&target).unwrap(), b"first");

        atomic_write_file_safe(&target, b"updated").expect("atomic replace");
        assert_eq!(std::fs::read(&target).unwrap(), b"updated");

        assert!(unique_tmp_path_for(Path::new(""), ".tmp").is_err());
        assert!(unique_tmp_path_for(Path::new("/"), ".tmp").is_err());

        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let raw_name = OsStr::from_bytes(b"non_utf8_\xff_file.bin");
            let non_utf8_target = dir.join(raw_name);
            let tmp = unique_tmp_path_for(&non_utf8_target, ".tmp")
                .expect("non-UTF-8 path must produce valid temp path");
            assert_eq!(tmp.parent(), Some(dir.as_path()));
            atomic_write_file_safe(&non_utf8_target, b"ok").expect("atomic write non-UTF-8");
            assert_eq!(std::fs::read(&non_utf8_target).unwrap(), b"ok");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_oauth_and_google_gsi_subresource_exemption() {
        // 1. Direct Google Sign-In (GSI) / OAuth XHR & fetch endpoints on third-party sites
        assert!(is_exempt_oauth_or_gsi_subresource(
            "https://accounts.google.com/gsi/log?client_id=489628039580-a72bn1podoeqchh9esb1pin",
            "accounts.google.com",
            Some("thirdparty.example"),
            Some("thirdparty.example"),
        ));
        assert!(is_exempt_oauth_or_gsi_subresource(
            "https://accounts.google.com/gsi/client",
            "accounts.google.com",
            None,
            None,
        ));

        // 2. `m=credential_button_library` inside `accounts.google.com/gsi/button` iframe fetching `play.google.com/log`
        assert!(is_exempt_oauth_or_gsi_subresource(
            "https://play.google.com/log?format=json&hasfast=true&authuser=0",
            "play.google.com",
            Some("accounts.google.com"),
            Some("accounts.google.com"),
        ));
        assert!(is_exempt_oauth_or_gsi_subresource(
            "https://play.google.com/log?format=json&hasfast=true&authuser=0",
            "play.google.com",
            Some("accounts.google.com"),
            None,
        ));

        // 3. Random third-party site calling `play.google.com/log` without an OAuth iframe stays filterable
        assert!(!is_exempt_oauth_or_gsi_subresource(
            "https://play.google.com/log?format=json&hasfast=true&authuser=0",
            "play.google.com",
            Some("news.example.com"),
            Some("news.example.com"),
        ));

        // 4. Dedicated ad/analytics hosts and cleartext HTTP or spoofed suffixes are NEVER exempted
        assert!(!is_exempt_oauth_or_gsi_subresource(
            "https://doubleclick.net/pixel",
            "doubleclick.net",
            Some("accounts.google.com"),
            Some("accounts.google.com"),
        ));
        assert!(!is_exempt_oauth_or_gsi_subresource(
            "https://adservice.google.com/adsid/integrator.js",
            "adservice.google.com",
            Some("accounts.google.com"),
            Some("accounts.google.com"),
        ));
        assert!(!is_exempt_oauth_or_gsi_subresource(
            "http://accounts.google.com/gsi/log?client_id=123",
            "accounts.google.com",
            None,
            None,
        ));
        assert!(!is_exempt_oauth_or_gsi_subresource(
            "https://accounts.google.com.evil.test/gsi/log",
            "accounts.google.com.evil.test",
            None,
            None,
        ));
    }

    #[test]
    fn test_media_freeze_exempt_url_and_eco_qos_subprocess_exclusions() {
        // Streaming, audio, and meeting origins must NEVER be CDP-frozen (prevents AUDIO_RENDERER_ERROR)
        for exempt in [
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            "https://music.youtube.com/watch?v=abc",
            "https://youtu.be/dQw4w9WgXcQ",
            "https://www.twitch.tv/directory",
            "https://open.spotify.com/track/123",
            "https://discord.com/channels/@me",
            "https://meet.google.com/abc-defg-hij",
            "https://app.zoom.us/wc/join",
            "HTTPS://SOUNDCLOUD.COM/artist/track",
        ] {
            assert!(
                is_media_freeze_exempt_url(exempt),
                "expected media-freeze exemption for {exempt}"
            );
        }

        // Standard web apps, docs, and spoofed suffixes stay freezable
        for freezable in [
            "https://github.com/MyMasha/Singularity",
            "https://docs.rs/tokio/latest/tokio/",
            "https://www.loaded.com/fr_fr/customer/account/login/",
            "https://evilyoutube.com/watch?v=1",
            "https://youtube.com.evil.test/watch?v=1",
            "about:blank",
            "file:///C:/test.html",
            "",
        ] {
            assert!(
                !is_media_freeze_exempt_url(freezable),
                "did not expect media-freeze exemption for {freezable}"
            );
        }

        // Chromium AudioService and GPU subprocesses must NEVER be throttled by Windows EcoQoS
        assert!(should_skip_child_process_eco_qos(
            r#""C:\Program Files\Singularity\singularity.exe" --type=utility --utility-sub-type=audio.mojom.AudioService --lang=fr"#
        ));
        assert!(should_skip_child_process_eco_qos(
            r#""singularity.exe" --type=gpu-process --gpu-preferences=ABC"#
        ));
        assert!(should_skip_child_process_eco_qos(
            r#""singularity.exe" --type=utility --utility-sub-type=audio.AudioDecoder"#
        ));

        // Only the extension host is given a visible page's priority, never an ordinary tab.
        assert!(is_extension_process_cmdline(
            r#""singularity.exe" --type=renderer --extension-process --lang=fr"#
        ));
        assert!(!is_extension_process_cmdline(
            r#""singularity.exe" --type=renderer --lang=fr"#
        ));
        assert!(!is_extension_process_cmdline(
            r#""singularity.exe" --type=renderer --title=--extension-process-like"#
        ));

        // Standard background renderers and network utility remain eligible for minimized EcoQoS
        assert!(!should_skip_child_process_eco_qos(
            r#""singularity.exe" --type=renderer --lang=fr --js-flags=--max-semi-space-size=32"#
        ));
        assert!(!should_skip_child_process_eco_qos(
            r#""singularity.exe" --type=utility --utility-sub-type=network.mojom.NetworkService"#
        ));
    }

    #[test]
    fn test_is_chrome_web_store_url() {
        for valid in [
            "https://chromewebstore.google.com",
            "https://chromewebstore.google.com/",
            "https://chromewebstore.google.com:443/detail/ublock-origin-lite/ddkjiahejlhfcafbddmgiahcphecmpfh",
            "HTTPS://ChromeWebStore.Google.COM/category/extensions?hl=en",
            "https://chromewebstore.google.com?hl=fr",
            "https://chromewebstore.google.com#featured",
            "https://chrome.google.com/webstore",
            "https://chrome.google.com/webstore/",
            "https://chrome.google.com/webstore?hl=en",
            "https://chrome.google.com/webstore#top",
            "https://chrome.google.com:443/webstore/detail/ublock/ddkjiahejlhfcafbddmgiahcphecmpfh",
            "HTTPS://CHROME.GOOGLE.COM:443/webstore/category/extensions",
        ] {
            assert!(
                is_chrome_web_store_url(valid),
                "expected valid Chrome Web Store URL: {valid}"
            );
        }

        for invalid in [
            "",
            "http://chromewebstore.google.com/",
            "http://chrome.google.com/webstore",
            "https://chromewebstore.google.com:8443/",
            "https://chromewebstore.google.com:/",
            "https://chromewebstore.google.com:443:443/",
            "https://chrome.google.com:80/webstore",
            "https://chromewebstore.google.com.evil.com/",
            "https://evilchromewebstore.google.com/",
            "https://sub.chromewebstore.google.com/",
            "https://chromewebstore.google.com./",
            "https://chrome.google.com",
            "https://chrome.google.com/",
            "https://chrome.google.com/other",
            "https://chrome.google.com/webstoreevil",
            "https://chrome.google.com/webstore/../other",
            "https://chrome.google.com/webstore\\evil",
            "https://chromewebstore.google.com@evil.com/",
            "https://user@chromewebstore.google.com/",
            "https://chromewebstore.google.com\\@evil.com/",
            "https://chromewebstore.google.com\\evil.com/",
            " https://chromewebstore.google.com/",
            "https://chromewebstore.google.com/ ",
            "https://chromewebstore.google.com/detail/a b",
            "https://chromewebstore.google.com/\n",
            "https://chromewebstore.google.com/\r",
            "https://chromewebstore.google.com/\t",
            "https://chromewebstore.google.com/\x00",
            "https://chromewebstore.google.com/\x7f",
            "chrome-extension://ddkjiahejlhfcafbddmgiahcphecmpfh/popup.html",
        ] {
            assert!(
                !is_chrome_web_store_url(invalid),
                "expected rejection of non-CWS or malformed URL: {invalid:?}"
            );
        }
    }

    #[test]
    fn test_v3046_should_block_restored_startup_download_matrix() {
        // 1. Non-restored tabs are NEVER blocked by the restored-startup guard
        assert!(!should_block_restored_startup_download(
            false,
            false,
            false,
            0,
            "https://cdn.example.com/download"
        ));

        // 2. Restored tab with a verified user gesture is NEVER blocked
        assert!(!should_block_restored_startup_download(
            true,
            false,
            true,
            0,
            "https://cdn.example.com/download"
        ));

        // 3. Restored tab that has NOT finished loading an HTML document (e.g. a restored
        //    direct-download URL `https://.../download` or 302 redirect) is ALWAYS blocked
        //    regardless of elapsed latency.
        assert!(should_block_restored_startup_download(
            true,
            false,
            false,
            500,
            "https://cdn.example.com/download"
        ));
        assert!(should_block_restored_startup_download(
            true,
            false,
            false,
            60_000,
            "https://cdn.example.com/file.zip"
        ));

        // 4. Restored HTML page triggering an unprompted HTTP(S) auto-download within the
        //    initial 3.5s restore burst is blocked; after 3.5s (or user-triggered blob:/data:
        //    export once loaded) it is allowed.
        assert!(should_block_restored_startup_download(
            true,
            true,
            false,
            2_500,
            "https://filehost.example.com/download"
        ));
        assert!(!should_block_restored_startup_download(
            true,
            true,
            false,
            3_500,
            "https://filehost.example.com/download"
        ));
        assert!(!should_block_restored_startup_download(
            true,
            true,
            false,
            2_000,
            "blob:https://app.example.com/1234-5678"
        ));
        assert!(!should_block_restored_startup_download(
            true,
            true,
            false,
            2_000,
            "data:text/plain;base64,SGVsbG8="
        ));
    }

    #[test]
    fn test_v3050_cloudflare_challenge_detection_and_hosts() {
        assert!(is_trusted_antibot_challenge_host("challenges.cloudflare.com"));
        assert!(is_trusted_antibot_challenge_host(
            "turnstile.challenges.cloudflare.com"
        ));
        assert!(is_trusted_antibot_challenge_host("cloudflareinsights.com"));
        assert!(!is_trusted_antibot_challenge_host("evil-cloudflare.com"));

        assert!(is_cloudflare_challenge_response(403, "challenge", ""));
        assert!(is_cloudflare_challenge_response(200, "CHALLENGE", ""));
        assert!(is_cloudflare_challenge_response(403, "", "cloudflare"));
        assert!(is_cloudflare_challenge_response(503, "", "Cloudflare-Nginx"));
        assert!(!is_cloudflare_challenge_response(200, "", "cloudflare"));
        assert!(!is_cloudflare_challenge_response(403, "", "nginx"));
        assert!(!is_cloudflare_challenge_response(404, "", "cloudflare"));
    }
}

