//! Verified Auto-Updater & Native Windows Uninstaller for Singularity Browser.
//!
//! - Connects directly to the public repository `https://github.com/MyMasha/Singularity`
//!   with zero embedded credentials or tokens and enforces a strict GitHub HTTPS host allowlist.
//! - Verifies mandatory SHA-256 checksums (`SHA256SUMS.txt`) from the same GitHub Release
//!   before replacing or executing any binary (no fallback to mutable branches).
//! - Enforces Ed25519 signature verification over `SHA256SUMS.txt` (`SHA256SUMS.txt.sig`)
//!   fed via `option_env!("SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX")` (with fallback to
//!   `RELEASE_SIGNING_PUBKEY_HEX`), failing CLOSED in release builds if unconfigured.
//! - Stages downloaded installers inside the user-private `.singularity/updates` directory
//!   using exclusive random filenames (`create_new(true)`), eliminating `%TEMP%` TOCTOU races.
//! - Uses an explicit exact-filename allowlist for uninstallation (zero destructive wildcards).

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ed25519_dalek::{Signature, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use sha2::{Digest, Sha256};
#[cfg(not(target_os = "windows"))]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use subtle::ConstantTimeEq;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPO_URL: &str = "https://github.com/MyMasha/Singularity";
pub const RELEASES_API_URL: &str = singularity_channel::RELEASES_API_URL;
const RELEASES_API_MAX_BYTES: usize = singularity_channel::RELEASES_API_MAX_BYTES;
pub const PUBLIC_ASSET_URL_WINDOWS: &str =
    "https://github.com/MyMasha/Singularity/releases/latest/download/Singularity-setup.exe";
pub const PUBLIC_ASSET_URL_LINUX: &str =
    "https://github.com/MyMasha/Singularity/releases/latest/download/singularity-linux-x86_64";
pub const PUBLIC_SHA256SUMS_URL: &str =
    "https://github.com/MyMasha/Singularity/releases/latest/download/SHA256SUMS.txt";

/// Strict HTTPS host allowlist for all update metadata and release asset URLs.
pub const ALLOWED_UPDATE_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

/// Explicit exact-filename allowlist for Windows uninstallation (zero wildcards).
pub const UNINSTALL_ALLOWED_EXACT_FILES: &[&str] = &[
    "singularity.exe",
    "singularity.dll",
    "singularity.ico",
    "libcef.dll",
    "chrome_elf.dll",
    "libEGL.dll",
    "libGLESv2.dll",
    "d3dcompiler_47.dll",
    "dxcompiler.dll",
    "dxil.dll",
    "vk_swiftshader.dll",
    "vulkan-1.dll",
    "vk_swiftshader_icd.json",
    "icudtl.dat",
    "v8_context_snapshot.bin",
    "snapshot_blob.bin",
    "resources.pak",
    "chrome_100_percent.pak",
    "chrome_200_percent.pak",
    "cef.pak",
    "cef_100_percent.pak",
    "cef_200_percent.pak",
    "cef_extensions.pak",
    "devtools_resources.pak",
    "Launch-Singularity.bat",
    "Update-Singularity.bat",
    "Update-Singularity.ps1",
];

/// Fallback 64-hex-character Ed25519 release signing public key when
/// `SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX` is not injected at compile time via `option_env!`.
/// Release builds (`#[cfg(not(debug_assertions))]`) FAIL CLOSED if neither source provides a
/// valid 64-hex Ed25519 verifying key.
pub const RELEASE_SIGNING_PUBKEY_HEX: &str =
    "3af87c325effee5f8f23e1ba7d9b8c5e7cebda70388718e87cf308237e70c155";

/// Signed release metadata header emitted in `SHA256SUMS.txt` before Ed25519 signing,
/// cryptographically binding the manifest to its exact release version.
pub const SHA256SUMS_RELEASE_HEADER_PREFIX: &str = "# Singularity-Release:";

/// Validates that `pubkey_hex` is a well-formed 64-hex-character Ed25519 verifying key.
pub fn is_valid_ed25519_pubkey_hex(pubkey_hex: &str) -> bool {
    let trimmed = pubkey_hex.trim();
    if trimmed.len() != 64 {
        return false;
    }
    let mut arr = [0u8; 32];
    if hex::decode_to_slice(trimmed, &mut arr).is_err() {
        return false;
    }
    VerifyingKey::from_bytes(&arr).is_ok()
}

/// Resolves the compiled-in Ed25519 release signing public key from
/// `option_env!("SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX")` with fallback to `RELEASE_SIGNING_PUBKEY_HEX`.
pub fn resolve_release_signing_pubkey_hex() -> Option<&'static str> {
    let candidate = option_env!("SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| RELEASE_SIGNING_PUBKEY_HEX.trim());
    if is_valid_ed25519_pubkey_hex(candidate) {
        Some(candidate)
    } else {
        None
    }
}

/// Enforces mandatory Ed25519 release signing verification policy:
/// - If a valid 64-hex Ed25519 key is configured, returns `Ok(Some(key_hex))`.
/// - In release builds (`#[cfg(not(debug_assertions))]`), ALWAYS fails closed if unconfigured.
/// - In debug/test builds, requires a valid key unless `allow_unsigned_debug_opt_out` is `true`
///   (e.g. via `SINGULARITY_ALLOW_UNSIGNED_DEV_UPDATE=1` for local dev/unit tests only).
pub fn resolve_mandatory_signing_pubkey(
    configured_pubkey: Option<&str>,
    allow_unsigned_debug_opt_out: bool,
) -> Result<Option<String>, String> {
    if let Some(pk) = configured_pubkey {
        let trimmed = pk.trim();
        if !trimmed.is_empty() {
            if is_valid_ed25519_pubkey_hex(trimmed) {
                return Ok(Some(trimmed.to_string()));
            }
            return Err(
                "Invalid Ed25519 release signing public key configuration (expected 64 valid hex chars)."
                    .into(),
            );
        }
    }

    #[cfg(not(debug_assertions))]
    {
        let _ = allow_unsigned_debug_opt_out;
        Err(
            "Unsigned updates are forbidden in release builds: no valid Ed25519 release signing public key (SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX) is configured."
                .into(),
        )
    }

    #[cfg(debug_assertions)]
    {
        if allow_unsigned_debug_opt_out {
            Ok(None)
        } else {
            Err(
                "Update refused: no valid Ed25519 release signing public key is configured (set SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX at build time, or opt out in debug builds with SINGULARITY_ALLOW_UNSIGNED_DEV_UPDATE=1)."
                    .into(),
            )
        }
    }
}

/// Maximum number of HTTP 3xx redirects followed for update metadata and artifact downloads.
const MAX_UPDATE_REDIRECTS: usize = 5;

/// Validates that `url` uses HTTPS on port 443 and targets one of `ALLOWED_UPDATE_HOSTS`.
pub fn is_allowed_update_https_url(url: &str) -> bool {
    let Ok(parsed) = crate::winhttp_client::parse_http_url_parts(url) else {
        return false;
    };
    if !parsed.is_https || parsed.port != 443 {
        return false;
    }
    ALLOWED_UPDATE_HOSTS
        .iter()
        .any(|allowed| parsed.host.eq_ignore_ascii_case(allowed))
}

/// Resolves an HTTP 3xx `Location` header against `current_url` and enforces both HTTPS-on-443
/// and the strict `ALLOWED_UPDATE_HOSTS` allowlist.
fn validate_and_resolve_update_redirect(
    current_url: &str,
    location: &str,
) -> Result<String, String> {
    let resolved = crate::winhttp_client::resolve_http_redirect(current_url, location)
        .ok_or_else(|| "Invalid or unsafe redirect Location header.".to_string())?;
    if !is_allowed_update_https_url(&resolved) {
        return Err(format!(
            "Refused redirect to disallowed update URL '{}'.",
            resolved
        ));
    }
    Ok(resolved)
}

/// Follows up to `MAX_UPDATE_REDIRECTS` hops using `probe_hop`, validating the initial URL and
/// every resolved `Location` target against HTTPS-on-443 and `ALLOWED_UPDATE_HOSTS`.
#[cfg(any(target_os = "windows", test))]
fn resolve_allowed_redirect_chain<F>(start_url: &str, mut probe_hop: F) -> Result<String, String>
where
    F: FnMut(&str) -> Result<Option<String>, String>,
{
    if !is_allowed_update_https_url(start_url) {
        return Err("Update URL failed strict GitHub HTTPS host allowlist.".into());
    }
    let mut current = start_url.to_string();
    for hop in 0..=MAX_UPDATE_REDIRECTS {
        match probe_hop(&current)? {
            Some(location) => {
                if hop >= MAX_UPDATE_REDIRECTS {
                    return Err(format!(
                        "Too many update redirects (exceeded maximum of {} hops).",
                        MAX_UPDATE_REDIRECTS
                    ));
                }
                current = validate_and_resolve_update_redirect(&current, &location)?;
            }
            None => return Ok(current),
        }
    }
    Err(format!(
        "Too many update redirects (exceeded maximum of {} hops).",
        MAX_UPDATE_REDIRECTS
    ))
}

#[cfg(target_os = "windows")]
fn winhttp_get_allowed_https_bytes(
    start_url: &str,
    user_agent: &str,
    extra_headers: &[(&str, &str)],
    connect_timeout_ms: i32,
    receive_timeout_ms: i32,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if !is_allowed_update_https_url(start_url) {
        return Err("Update URL failed strict GitHub HTTPS host allowlist.".into());
    }
    let initial = crate::winhttp_client::parse_http_url_parts(start_url)?;
    let mut current = start_url.to_string();

    for hop in 0..=MAX_UPDATE_REDIRECTS {
        if !is_allowed_update_https_url(&current) {
            return Err("Update URL failed strict GitHub HTTPS host allowlist.".into());
        }
        let parsed = crate::winhttp_client::parse_http_url_parts(&current)?;
        let same_origin = crate::winhttp_client::is_same_origin(&initial, &parsed);
        let filtered_headers: Vec<(&str, &str)> = extra_headers
            .iter()
            .copied()
            .filter(|(k, _)| {
                same_origin || !crate::winhttp_client::is_sensitive_cross_origin_header(k)
            })
            .collect();

        let resp = crate::winhttp_client::winhttp_get_no_redirect(
            &current,
            user_agent,
            &filtered_headers,
            connect_timeout_ms,
            receive_timeout_ms,
            max_bytes,
        )?;
        if matches!(resp.status_code, 301 | 302 | 303 | 307 | 308) {
            if hop >= MAX_UPDATE_REDIRECTS {
                return Err(format!(
                    "Too many update redirects (exceeded maximum of {} hops).",
                    MAX_UPDATE_REDIRECTS
                ));
            }
            let loc = resp
                .location
                .ok_or_else(|| "Redirect response missing Location header.".to_string())?;
            current = validate_and_resolve_update_redirect(&current, &loc)?;
            continue;
        }
        if !(200..300).contains(&resp.status_code) {
            return Err(format!("HTTP error status {}", resp.status_code));
        }
        return Ok(resp.body);
    }

    Err(format!(
        "Too many update redirects (exceeded maximum of {} hops).",
        MAX_UPDATE_REDIRECTS
    ))
}

#[cfg(target_os = "windows")]
fn winhttp_download_allowed_https_to_file_with_progress<F>(
    start_url: &str,
    dest_path: &Path,
    user_agent: &str,
    receive_timeout_ms: i32,
    max_bytes: usize,
    expected_bytes: u64,
    mut on_progress: F,
) -> Result<(), String>
where
    F: FnMut(u64, u64),
{
    use std::io::Write;

    struct TempFileGuard(Option<PathBuf>);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            if let Some(ref p) = self.0 {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    let tmp_path = crate::common::unique_tmp_path_for(dest_path, ".dl.tmp")?;
    let mut tmp_guard = TempFileGuard(Some(tmp_path.clone()));
    let mut out_file = crate::common::open_create_new_private(&tmp_path)
        .map_err(|e| format!("Failed creating temp download {}: {}", tmp_path.display(), e))?;

    let segments = singularity_core::plan_parallel_segments(
        expected_bytes,
        UPDATE_MAX_SEGMENTS,
        UPDATE_MIN_SEGMENT_BYTES,
        expected_bytes <= max_bytes as u64,
    );
    let ranges: Vec<(u64, u64)> = segments.iter().map(|s| (s.start_byte, s.end_byte)).collect();
    // One byte first: follows the redirects once, and tells whether the server supports ranges.
    let direct_url = if ranges.len() > 1 && out_file.set_len(expected_bytes).is_ok() {
        winhttp_fetch_allowed_https(
            start_url,
            user_agent,
            UPDATE_CONNECT_TIMEOUT_MS,
            UPDATE_SEGMENT_TIMEOUT_MS,
            max_bytes,
            Some((0, 0)),
            &mut |_, _| Ok(()),
        )
        .ok()
    } else {
        None
    };
    let parallel_done = direct_url.is_some_and(|url| {
        download_ranges_to_file(
            &ranges,
            UPDATE_CONNECTIONS,
            &out_file,
            |range, on_data| {
                winhttp_fetch_allowed_https(
                    &url,
                    user_agent,
                    UPDATE_CONNECT_TIMEOUT_MS,
                    UPDATE_SEGMENT_TIMEOUT_MS,
                    max_bytes,
                    Some(range),
                    on_data,
                )
                .map(|_| ())
            },
            |done| on_progress(done, expected_bytes),
        )
        .map_err(|e| eprintln!("[singularity-updater] Parallel download failed, using one connection: {e}"))
        .is_ok()
    });

    if !parallel_done {
        // Positioned writes also move the cursor on Windows.
        out_file
            .set_len(0)
            .and_then(|()| std::io::Seek::rewind(&mut out_file))
            .map_err(|e| format!("Failed resetting update download: {}", e))?;
        let mut total_read: u64 = 0;
        winhttp_fetch_allowed_https(
            start_url,
            user_agent,
            UPDATE_CONNECT_TIMEOUT_MS,
            receive_timeout_ms,
            max_bytes,
            None,
            &mut |chunk, content_length| {
                out_file
                    .write_all(chunk)
                    .map_err(|e| format!("Failed writing update download: {}", e))?;
                total_read = total_read.saturating_add(chunk.len() as u64);
                on_progress(total_read, content_length);
                Ok(())
            },
        )?;
    }

    out_file
        .flush()
        .map_err(|e| format!("Failed flushing update download: {}", e))?;
    out_file
        .sync_all()
        .map_err(|e| format!("Failed syncing update download: {}", e))?;
    drop(out_file);

    crate::common::rename_with_windows_retry(&tmp_path, dest_path)
        .map_err(|e| format!("Failed committing update download {}: {}", dest_path.display(), e))?;
    tmp_guard.0 = None;
    Ok(())
}

/// GitHub's file servers limit each connection (0.6 to 0.9 MB/s measured on a 16 MB/s line), so the
/// setup is fetched in small parts over several connections.
#[cfg(target_os = "windows")]
const UPDATE_CONNECTIONS: usize = 12;
/// At most this many parts; small ones, so that a slow connection never holds back a large one.
#[cfg(target_os = "windows")]
const UPDATE_MAX_SEGMENTS: usize = 64;
#[cfg(target_os = "windows")]
const UPDATE_MIN_SEGMENT_BYTES: u64 = 2 * 1024 * 1024;
#[cfg(target_os = "windows")]
const UPDATE_CONNECT_TIMEOUT_MS: i32 = 10_000;
#[cfg(target_os = "windows")]
const UPDATE_SEGMENT_TIMEOUT_MS: i32 = 30_000;

#[cfg(target_os = "windows")]
type FetchSink<'a> = dyn FnMut(&[u8], u64) -> Result<(), String> + 'a;

/// Fetches the inclusive byte `ranges` over `connections` connections and writes each at its place in
/// `file`. A connection that breaks, or is much slower than the others, is replaced and resumes where
/// it stopped. The caller still verifies the whole file.
#[cfg(target_os = "windows")]
fn download_ranges_to_file(
    ranges: &[(u64, u64)],
    connections: usize,
    file: &std::fs::File,
    fetch: impl Fn((u64, u64), &mut FetchSink) -> Result<(), String> + Sync,
    mut on_progress: impl FnMut(u64),
) -> Result<(), String> {
    use std::os::windows::fs::FileExt;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    const MAX_ATTEMPTS: u32 = 4;
    const SLOW_CHECK_AFTER: std::time::Duration = std::time::Duration::from_secs(2);

    let connections = connections.clamp(1, ranges.len().max(1));
    let started_at = std::time::Instant::now();
    let next = AtomicUsize::new(0);
    let done = AtomicU64::new(0);
    let failed = AtomicBool::new(false);
    let fetch_range = |start: u64, end: u64| -> Result<(), String> {
        let mut pos = start;
        let mut attempt = 0;
        while pos <= end {
            let before = pos;
            let opened_at = std::time::Instant::now();
            let res = fetch((pos, end), &mut |chunk, _| {
                if failed.load(Ordering::Acquire) {
                    return Err("cancelled".into());
                }
                if chunk.len() as u64 > end + 1 - pos {
                    return Err("Server sent more than the requested range.".into());
                }
                let mut rest = chunk;
                while !rest.is_empty() {
                    let n = file
                        .seek_write(rest, pos)
                        .map_err(|e| format!("Failed writing update download: {}", e))?;
                    if n == 0 {
                        return Err("Failed writing update download: disk full".into());
                    }
                    pos += n as u64;
                    done.fetch_add(n as u64, Ordering::AcqRel);
                    rest = &rest[n..];
                }
                let open_for = opened_at.elapsed();
                let average = done.load(Ordering::Acquire) as f64
                    / started_at.elapsed().as_secs_f64().max(0.001)
                    / connections as f64;
                let own = (pos - before) as f64 / open_for.as_secs_f64().max(0.001);
                if pos <= end && open_for >= SLOW_CHECK_AFTER && own < average / 3.0 {
                    return Err("Connection much slower than the others.".into());
                }
                Ok(())
            });
            if pos > end {
                break;
            }
            // Give up only after several attempts in a row without receiving anything.
            attempt = if pos > before { 0 } else { attempt + 1 };
            if failed.load(Ordering::Acquire) || attempt >= MAX_ATTEMPTS {
                return Err(res.err().unwrap_or_else(|| "Incomplete range.".into()));
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        Ok(())
    };
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..connections)
            .map(|_| {
                let (fetch_range, failed, next) = (&fetch_range, &failed, &next);
                scope.spawn(move || {
                    while let Some(&(start, end)) = ranges.get(next.fetch_add(1, Ordering::AcqRel)) {
                        if let Err(e) = fetch_range(start, end) {
                            failed.store(true, Ordering::Release);
                            return Err(e);
                        }
                    }
                    Ok(())
                })
            })
            .collect();
        while workers.iter().any(|w| !w.is_finished()) {
            std::thread::sleep(std::time::Duration::from_millis(50));
            on_progress(done.load(Ordering::Acquire));
        }
        let mut errors: Vec<String> = workers
            .into_iter()
            .filter_map(|w| w.join().unwrap_or_else(|_| Err("Download thread stopped.".into())).err())
            .collect();
        errors.sort_by_key(|e| e == "cancelled");
        errors.into_iter().next().map_or(Ok(()), Err)
    })
}

/// Streams `start_url` (or one inclusive byte `range` of it) to `on_data`, checking the allowlist and
/// the peer address on every redirect hop. Returns the final URL.
#[cfg(target_os = "windows")]
fn winhttp_fetch_allowed_https(
    start_url: &str,
    user_agent: &str,
    connect_timeout_ms: i32,
    receive_timeout_ms: i32,
    max_bytes: usize,
    range: Option<(u64, u64)>,
    on_data: &mut FetchSink,
) -> Result<String, String> {
    use core::ffi::c_void;
    use std::net::ToSocketAddrs;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };

    type HInternet = *mut c_void;
    type WinHttpStatusCallback = unsafe extern "system" fn(
        h_internet: HInternet,
        dw_context: usize,
        dw_internet_status: u32,
        lpv_status_information: *const c_void,
        dw_status_information_length: u32,
    );
    const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
    const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    const WINHTTP_OPTION_CONTEXT_VALUE: u32 = 45;
    const WINHTTP_OPTION_SECURE_PROTOCOLS: u32 = 84;
    const WINHTTP_OPTION_REDIRECT_POLICY: u32 = 88;
    const WINHTTP_OPTION_REDIRECT_POLICY_NEVER: u32 = 0;
    const WINHTTP_OPTION_DECOMPRESSION: u32 = 118;
    const WINHTTP_DECOMPRESSION_FLAG_ALL: u32 = 0x0000_0003;
    const WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2: u32 = 0x0000_0800;
    const WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3: u32 = 0x0000_2000;
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
    const WINHTTP_CALLBACK_STATUS_NAME_RESOLVED: u32 = 0x0000_0002;
    const WINHTTP_CALLBACK_STATUS_CONNECTING_TO_SERVER: u32 = 0x0000_0004;
    const WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER: u32 = 0x0000_0008;
    const WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING: u32 = 0x0000_0800;
    const WINHTTP_INVALID_STATUS_CALLBACK: usize = usize::MAX;

    #[link(name = "winhttp")]
    extern "system" {
        fn WinHttpOpen(
            psz_agent_w: *const u16,
            dw_access_type: u32,
            psz_proxy_w: *const u16,
            psz_proxy_bypass_w: *const u16,
            dw_flags: u32,
        ) -> HInternet;
        fn WinHttpSetTimeouts(
            h_internet: HInternet,
            n_resolve_timeout: i32,
            n_connect_timeout: i32,
            n_send_timeout: i32,
            n_receive_timeout: i32,
        ) -> i32;
        fn WinHttpConnect(
            h_session: HInternet,
            pswz_server_name: *const u16,
            n_server_port: u16,
            dw_reserved: u32,
        ) -> HInternet;
        fn WinHttpOpenRequest(
            h_connect: HInternet,
            pwsz_verb: *const u16,
            pwsz_object_name: *const u16,
            pwsz_version: *const u16,
            pwsz_referrer: *const u16,
            ppwsz_accept_types: *const *const u16,
            dw_flags: u32,
        ) -> HInternet;
        fn WinHttpSetOption(
            h_internet: HInternet,
            dw_option: u32,
            lp_buffer: *const c_void,
            dw_buffer_length: u32,
        ) -> i32;
        fn WinHttpSetStatusCallback(
            h_internet: HInternet,
            lpfn_internet_callback: Option<WinHttpStatusCallback>,
            dw_notification_flags: u32,
            dw_reserved: usize,
        ) -> usize;
        fn WinHttpSendRequest(
            h_request: HInternet,
            lpsz_headers: *const u16,
            dw_headers_length: u32,
            lp_optional: *const c_void,
            dw_optional_length: u32,
            dw_total_length: u32,
            dw_context: usize,
        ) -> i32;
        fn WinHttpReceiveResponse(h_request: HInternet, lp_reserved: *mut c_void) -> i32;
        fn WinHttpQueryHeaders(
            h_request: HInternet,
            dw_info_level: u32,
            pwsz_name: *const u16,
            lp_buffer: *mut c_void,
            lpdw_buffer_length: *mut u32,
            lpdw_index: *mut u32,
        ) -> i32;
        fn WinHttpQueryDataAvailable(
            h_request: HInternet,
            lpdw_number_of_bytes_available: *mut u32,
        ) -> i32;
        fn WinHttpReadData(
            h_request: HInternet,
            lp_buffer: *mut c_void,
            dw_number_of_bytes_to_read: u32,
            lpdw_number_of_bytes_read: *mut u32,
        ) -> i32;
        fn WinHttpCloseHandle(h_internet: HInternet) -> i32;
    }

    struct HandleGuard(HInternet);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    struct UpdaterIpGuardContext {
        blocked: AtomicBool,
        raw_ctx_released: AtomicBool,
        blocked_reason: Mutex<Option<String>>,
    }

    struct UpdaterRequestHandleGuard {
        handle: HInternet,
        ctx: Arc<UpdaterIpGuardContext>,
        raw_ctx: usize,
    }

    impl Drop for UpdaterRequestHandleGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    let _ = WinHttpSetStatusCallback(self.handle, None, 0, 0);
                    let _ = WinHttpCloseHandle(self.handle);
                }
                if !self.ctx.raw_ctx_released.swap(true, Ordering::AcqRel) {
                    unsafe {
                        drop(Arc::from_raw(self.raw_ctx as *const UpdaterIpGuardContext));
                    }
                }
            }
        }
    }

    unsafe extern "system" fn updater_ip_guard_callback(
        _h_internet: HInternet,
        dw_context: usize,
        dw_internet_status: u32,
        lpv_status_information: *const c_void,
        dw_status_information_length: u32,
    ) {
        if dw_context == 0 {
            return;
        }
        let ctx_ptr = dw_context as *const UpdaterIpGuardContext;
        if dw_internet_status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING {
            let should_release = {
                let ctx = &*ctx_ptr;
                !ctx.raw_ctx_released.swap(true, Ordering::AcqRel)
            };
            if should_release {
                drop(Arc::from_raw(ctx_ptr));
            }
            return;
        }
        let ctx = &*ctx_ptr;
        if ctx.blocked.load(Ordering::Acquire) {
            return;
        }
        let reject_reason: Option<String> = match dw_internet_status {
            WINHTTP_CALLBACK_STATUS_CONNECTING_TO_SERVER
            | WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER => {
                match crate::winhttp_client::parse_winhttp_status_ip_wstr(
                    lpv_status_information,
                    dw_status_information_length,
                ) {
                    Some(ip) => {
                        let norm = crate::winhttp_client::normalize_ip_addr(ip);
                        if !crate::winhttp_client::is_public_routable_ip(norm) {
                            Some(format!(
                                "Update download DNS rebinding / SSRF blocked before send: peer IP {} is not public",
                                norm
                            ))
                        } else {
                            None
                        }
                    }
                    None => Some(
                        "Update download DNS rebinding / SSRF blocked before send: unparseable peer IP"
                            .to_string(),
                    ),
                }
            }
            WINHTTP_CALLBACK_STATUS_NAME_RESOLVED => {
                if let Some(ip) = crate::winhttp_client::parse_winhttp_status_ip_wstr(
                    lpv_status_information,
                    dw_status_information_length,
                ) {
                    let norm = crate::winhttp_client::normalize_ip_addr(ip);
                    if !crate::winhttp_client::is_public_routable_ip(norm) {
                        Some(format!(
                            "Update download DNS rebinding / SSRF blocked on resolution: IP {} is not public",
                            norm
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(reason) = reject_reason {
            // Never call `WinHttpCloseHandle` re-entrantly inside a synchronous WinHTTP callback;
            // flag the context so the caller immediately aborts and closes the handle on return.
            ctx.blocked.store(true, Ordering::Release);
            if let Ok(mut slot) = ctx.blocked_reason.try_lock() {
                if slot.is_none() {
                    *slot = Some(reason);
                }
            }
        }
    }

    use crate::common::to_wide_null as to_wide;

    if !is_allowed_update_https_url(start_url) {
        return Err("Update download URL failed strict GitHub HTTPS host allowlist.".into());
    }

    // Reuse a single WinHTTP session, wide GET verb, and 128 KiB streaming read buffer across
    // redirect hops (GitHub Releases always redirects to objects/release-assets CDN).
    let ua_w = to_wide(user_agent);
    let h_session = unsafe {
        WinHttpOpen(
            ua_w.as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            core::ptr::null(),
            core::ptr::null(),
            0,
        )
    };
    if h_session.is_null() {
        return Err("WinHttpOpen failed".into());
    }
    let _session_guard = HandleGuard(h_session);

    let tls_12_13 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    let tls_ok = unsafe {
        let _ = WinHttpSetTimeouts(
            h_session,
            connect_timeout_ms,
            connect_timeout_ms,
            receive_timeout_ms,
            receive_timeout_ms,
        );
        WinHttpSetOption(
            h_session,
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            &tls_12_13 as *const u32 as *const c_void,
            4,
        ) != 0
            || {
                let tls_12 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
                WinHttpSetOption(
                    h_session,
                    WINHTTP_OPTION_SECURE_PROTOCOLS,
                    &tls_12 as *const u32 as *const c_void,
                    4,
                ) != 0
            }
    };
    if !tls_ok {
        return Err("WinHttpSetOption(SECURE_PROTOCOLS) failed".into());
    }
    if range.is_none() {
        let decomp = WINHTTP_DECOMPRESSION_FLAG_ALL;
        unsafe {
            let _ = WinHttpSetOption(
                h_session,
                WINHTTP_OPTION_DECOMPRESSION,
                &decomp as *const u32 as *const c_void,
                4,
            );
        }
    }
    let range_header_w: Vec<u16> = range
        .map(|(a, b)| format!("Range: bytes={a}-{b}").encode_utf16().collect())
        .unwrap_or_default();

    let verb_w = to_wide("GET");
    let mut buf = vec![0u8; 128 * 1024];

    // Single atomic redirect-following loop: WinHTTP automatic redirects are DISABLED on every
    // request so EVERY 3xx hop during the actual download strictly revalidates HTTPS:443 +
    // ALLOWED_UPDATE_HOSTS (zero TOCTOU between probe and full download).
    resolve_allowed_redirect_chain(start_url, |url| {
        if !is_allowed_update_https_url(url) {
            return Err("Update download URL failed strict GitHub HTTPS host allowlist.".into());
        }
        let parsed = crate::winhttp_client::parse_http_url_parts(url)?;
        if !parsed.is_https || parsed.port != 443 {
            return Err("Refused non-HTTPS or non-443 update download URL.".into());
        }
        let addrs: Vec<std::net::SocketAddr> = (parsed.host.as_str(), parsed.port)
            .to_socket_addrs()
            .map_err(|e| format!("DNS resolution failed for {}: {}", parsed.host, e))?
            .collect();
        if addrs.is_empty()
            || addrs
                .iter()
                .any(|sa| !crate::winhttp_client::is_public_routable_ip(crate::winhttp_client::normalize_ip_addr(sa.ip())))
        {
            return Err("Refused update download resolving to non-public IP address.".into());
        }

        let host_w = to_wide(&parsed.host);
        let h_connect = unsafe { WinHttpConnect(h_session, host_w.as_ptr(), parsed.port, 0) };
        if h_connect.is_null() {
            return Err("WinHttpConnect failed".into());
        }
        let _connect_guard = HandleGuard(h_connect);

        let path_w = to_wide(&parsed.path_and_query);
        let h_request = unsafe {
            WinHttpOpenRequest(
                h_connect,
                verb_w.as_ptr(),
                path_w.as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        };
        if h_request.is_null() {
            return Err("WinHttpOpenRequest failed".into());
        }
        let guard_ctx = Arc::new(UpdaterIpGuardContext {
            blocked: AtomicBool::new(false),
            raw_ctx_released: AtomicBool::new(false),
            blocked_reason: Mutex::new(None),
        });
        let raw_ctx = Arc::into_raw(Arc::clone(&guard_ctx)) as usize;
        let ctx_set_ok = unsafe {
            WinHttpSetOption(
                h_request,
                WINHTTP_OPTION_CONTEXT_VALUE,
                &raw_ctx as *const usize as *const c_void,
                core::mem::size_of::<usize>() as u32,
            ) != 0
        };
        if !ctx_set_ok {
            unsafe {
                let _ = WinHttpCloseHandle(h_request);
                drop(Arc::from_raw(raw_ctx as *const UpdaterIpGuardContext));
            }
            return Err("WinHttpSetOption(CONTEXT_VALUE) failed".into());
        }
        let cb_flags = WINHTTP_CALLBACK_STATUS_NAME_RESOLVED
            | WINHTTP_CALLBACK_STATUS_CONNECTING_TO_SERVER
            | WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER
            | WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING;
        let prev_cb = unsafe {
            WinHttpSetStatusCallback(h_request, Some(updater_ip_guard_callback), cb_flags, 0)
        };
        if prev_cb == WINHTTP_INVALID_STATUS_CALLBACK {
            unsafe {
                let _ = WinHttpCloseHandle(h_request);
                drop(Arc::from_raw(raw_ctx as *const UpdaterIpGuardContext));
            }
            return Err("WinHttpSetStatusCallback failed".into());
        }
        let _req_guard = UpdaterRequestHandleGuard {
            handle: h_request,
            ctx: Arc::clone(&guard_ctx),
            raw_ctx,
        };

        unsafe {
            let no_redir = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
            if WinHttpSetOption(
                h_request,
                WINHTTP_OPTION_REDIRECT_POLICY,
                &no_redir as *const u32 as *const c_void,
                4,
            ) == 0
            {
                return Err("WinHttpSetOption(REDIRECT_POLICY_NEVER) failed".into());
            }
            let rev_flag = crate::winhttp_client::WINHTTP_ENABLE_SSL_REVOCATION;
            if WinHttpSetOption(
                h_request,
                crate::winhttp_client::WINHTTP_OPTION_ENABLE_FEATURE,
                &rev_flag as *const u32 as *const c_void,
                4,
            ) == 0
            {
                return Err("WinHttpSetOption(ENABLE_FEATURE/SSL_REVOCATION) failed".into());
            }
        }

        let sent = unsafe {
            WinHttpSendRequest(
                h_request,
                if range_header_w.is_empty() {
                    core::ptr::null()
                } else {
                    range_header_w.as_ptr()
                },
                range_header_w.len() as u32,
                core::ptr::null(),
                0,
                0,
                raw_ctx,
            )
        };
        if guard_ctx.blocked.load(Ordering::Acquire) {
            let reason = guard_ctx
                .blocked_reason
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_else(|| "Update download blocked by WinHTTP IP guard".to_string());
            return Err(reason);
        }
        if sent == 0 {
            return Err("WinHttpSendRequest failed".into());
        }
        let recv_ok = unsafe { WinHttpReceiveResponse(h_request, core::ptr::null_mut()) };
        if guard_ctx.blocked.load(Ordering::Acquire) {
            let reason = guard_ctx
                .blocked_reason
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_else(|| "Update download blocked by WinHTTP IP guard".to_string());
            return Err(reason);
        }
        if recv_ok == 0 {
            return Err("WinHttpReceiveResponse failed".into());
        }

        // Defense in depth: verify the actual connected peer IP after TLS handshake via
        // `WINHTTP_OPTION_CONNECTION_INFO` to block DNS rebinding to non-public networks.
        let peer_ip = crate::winhttp_client::query_winhttp_remote_connection_ip(h_request)
            .map_err(|e| format!("Refused update download: {}", e))?;
        if !crate::winhttp_client::is_public_routable_ip(peer_ip) {
            return Err(format!(
                "Refused update download connected to non-public peer IP {}.",
                peer_ip
            ));
        }

        let mut status_u32: u32 = 0;
        let mut status_len: u32 = 4;
        let mut idx: u32 = 0;
        if unsafe {
            WinHttpQueryHeaders(
                h_request,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                core::ptr::null(),
                &mut status_u32 as *mut u32 as *mut c_void,
                &mut status_len,
                &mut idx,
            )
        } == 0
        {
            return Err("WinHttpQueryHeaders(status) failed".into());
        }
        let status_code = status_u32 as u16;
        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let loc = crate::winhttp_client::query_winhttp_location_header(h_request)
                .ok_or_else(|| "Redirect response missing Location header.".to_string())?;
            return Ok(Some(loc));
        }
        if !(200..300).contains(&status_code) {
            return Err(format!("HTTP download error status {}", status_code));
        }
        if range.is_some() && status_code != 206 {
            return Err("Server ignored the requested byte range.".into());
        }

        let content_length =
            crate::winhttp_client::query_winhttp_content_length_header(h_request).unwrap_or(0);
        if content_length > max_bytes as u64 {
            return Err("Update download exceeded maximum allowed size.".into());
        }

        let mut total_read: usize = 0;
        loop {
            let mut avail: u32 = 0;
            if unsafe { WinHttpQueryDataAvailable(h_request, &mut avail) } == 0 {
                return Err("WinHttpQueryDataAvailable failed".into());
            }
            if avail == 0 {
                break;
            }
            let want = (avail as usize).min(buf.len());
            let mut got: u32 = 0;
            if unsafe {
                WinHttpReadData(
                    h_request,
                    buf.as_mut_ptr() as *mut c_void,
                    want as u32,
                    &mut got,
                )
            } == 0
            {
                return Err("WinHttpReadData failed".into());
            }
            if got == 0 {
                break;
            }
            let n = got as usize;
            total_read = total_read.saturating_add(n);
            if total_read > max_bytes {
                return Err("Update download exceeded maximum allowed size.".into());
            }
            on_data(&buf[..n], content_length)?;
        }

        Ok(None)
    })
}

#[cfg(any(not(target_os = "windows"), test))]
fn parse_curl_status_and_redirect(raw: &[u8]) -> Result<(&[u8], u16, &str), String> {
    let last_nl = raw
        .iter()
        .rposition(|&b| b == b'\n')
        .ok_or_else(|| "Malformed curl status trailer (missing redirect separator).".to_string())?;
    let redirect = std::str::from_utf8(&raw[last_nl + 1..])
        .map_err(|_| "Non-UTF8 redirect URL in curl response.".to_string())?
        .trim();
    let before_redirect = &raw[..last_nl];
    let code_nl = before_redirect
        .iter()
        .rposition(|&b| b == b'\n')
        .ok_or_else(|| "Malformed curl status trailer (missing status separator).".to_string())?;
    let code_str = std::str::from_utf8(&before_redirect[code_nl + 1..])
        .map_err(|_| "Non-UTF8 HTTP status code in curl response.".to_string())?
        .trim();
    let status_code = code_str
        .parse::<u16>()
        .map_err(|_| format!("Invalid HTTP status code '{}'.", code_str))?;
    Ok((&before_redirect[..code_nl], status_code, redirect))
}

#[cfg(not(target_os = "windows"))]
fn curl_get_allowed_https_bytes(
    start_url: &str,
    user_agent: &str,
    accept_json: bool,
    auth_token: Option<&str>,
    timeout_secs: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if !is_allowed_update_https_url(start_url) {
        return Err("Update URL failed strict GitHub HTTPS host allowlist.".into());
    }
    let initial = crate::winhttp_client::parse_http_url_parts(start_url)?;
    let mut current = start_url.to_string();
    let max_bytes_str = max_bytes.to_string();

    for hop in 0..=MAX_UPDATE_REDIRECTS {
        if !is_allowed_update_https_url(&current) {
            return Err("Update URL failed strict GitHub HTTPS host allowlist.".into());
        }
        let parsed = crate::winhttp_client::parse_http_url_parts(&current)?;
        let same_origin = crate::winhttp_client::is_same_origin(&initial, &parsed);

        let mut child = Command::new("curl")
            .args([
                "-sS",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--max-redirs",
                "0",
                "--max-filesize",
                &max_bytes_str,
                "--max-time",
                timeout_secs,
                "-w",
                "\n%{http_code}\n%{redirect_url}",
                "-K",
                "-",
                "--",
                &current,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed spawning curl: {}", e))?;

        if let Some(mut stdin) = child.stdin.take() {
            let clean_ua: String = user_agent
                .chars()
                .filter(|c| !matches!(c, '\r' | '\n' | '"' | '\\' | '\0'))
                .collect();
            let _ = writeln!(stdin, "header = \"User-Agent: {}\"", clean_ua);
            if accept_json {
                let _ = writeln!(stdin, "header = \"Accept: application/vnd.github+json\"");
            }
            if same_origin {
                if let Some(t) = auth_token {
                    let clean: String = t
                        .chars()
                        .filter(|c| !matches!(c, '\r' | '\n' | '"' | '\\' | '\0'))
                        .collect();
                    let _ = writeln!(stdin, "header = \"Authorization: Bearer {}\"", clean);
                }
            }
        }

        let out = child
            .wait_with_output()
            .map_err(|e| format!("Failed waiting for curl: {}", e))?;
        if !out.status.success() {
            return Err("curl request failed.".into());
        }
        let (body, status_code, redirect_url) = parse_curl_status_and_redirect(&out.stdout)?;
        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            if hop >= MAX_UPDATE_REDIRECTS {
                return Err(format!(
                    "Too many update redirects (exceeded maximum of {} hops).",
                    MAX_UPDATE_REDIRECTS
                ));
            }
            if redirect_url.is_empty() {
                return Err("Redirect response missing Location header.".into());
            }
            current = validate_and_resolve_update_redirect(&current, redirect_url)?;
            continue;
        }
        if !(200..300).contains(&status_code) {
            return Err(format!("HTTP error status {}", status_code));
        }
        if body.len() > max_bytes {
            return Err("Update metadata response exceeded maximum allowed size.".into());
        }
        return Ok(body.to_vec());
    }

    Err(format!(
        "Too many update redirects (exceeded maximum of {} hops).",
        MAX_UPDATE_REDIRECTS
    ))
}

#[cfg(not(target_os = "windows"))]
fn curl_download_allowed_https(
    start_url: &str,
    out_path: &Path,
    timeout_secs: &str,
    max_bytes: u64,
) -> Result<(), String> {
    if !is_allowed_update_https_url(start_url) {
        return Err("Update URL failed strict GitHub HTTPS host allowlist.".into());
    }
    let mut current = start_url.to_string();
    let max_bytes_str = max_bytes.to_string();

    for hop in 0..=MAX_UPDATE_REDIRECTS {
        if !is_allowed_update_https_url(&current) {
            return Err("Update URL failed strict GitHub HTTPS host allowlist.".into());
        }
        let mut child = Command::new("curl")
            .args([
                "-sS",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--max-redirs",
                "0",
                "--max-filesize",
                &max_bytes_str,
                "--max-time",
                timeout_secs,
                "-w",
                "\n%{http_code}\n%{redirect_url}",
                "-K",
                "-",
                "-o",
                &out_path.to_string_lossy(),
                "--",
                &current,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed spawning curl: {}", e))?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = writeln!(
                stdin,
                "header = \"User-Agent: Singularity-Updater/{}\"",
                CURRENT_VERSION
            );
        }

        let out = child
            .wait_with_output()
            .map_err(|e| format!("Failed waiting for curl: {}", e))?;
        if !out.status.success() {
            let _ = std::fs::remove_file(out_path);
            return Err("curl download failed.".into());
        }
        let (_, status_code, redirect_url) =
            parse_curl_status_and_redirect(&out.stdout).inspect_err(|_| {
                let _ = std::fs::remove_file(out_path);
            })?;
        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let _ = std::fs::remove_file(out_path);
            if hop >= MAX_UPDATE_REDIRECTS {
                return Err(format!(
                    "Too many update redirects (exceeded maximum of {} hops).",
                    MAX_UPDATE_REDIRECTS
                ));
            }
            if redirect_url.is_empty() {
                return Err("Redirect response missing Location header.".into());
            }
            current = validate_and_resolve_update_redirect(&current, redirect_url)?;
            continue;
        }
        if !(200..300).contains(&status_code) {
            let _ = std::fs::remove_file(out_path);
            return Err(format!("HTTP download error status {}", status_code));
        }
        let meta = std::fs::symlink_metadata(out_path).map_err(|e| {
            let _ = std::fs::remove_file(out_path);
            format!("Failed inspecting downloaded artifact: {}", e)
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes {
            let _ = std::fs::remove_file(out_path);
            return Err("Downloaded update artifact exceeded maximum allowed size or is unsafe.".into());
        }
        return Ok(());
    }

    let _ = std::fs::remove_file(out_path);
    Err(format!(
        "Too many update redirects (exceeded maximum of {} hops).",
        MAX_UPDATE_REDIRECTS
    ))
}

/// Resolves an optional user-provided GitHub token solely from the `SINGULARITY_GITHUB_TOKEN`
/// environment variable (never hardcoded; public releases work anonymously by default).
pub fn resolve_github_token() -> Option<String> {
    std::env::var("SINGULARITY_GITHUB_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateProgressSnapshot {
    pub phase: String,
    pub active: bool,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: u8,
    pub speed_bps: u64,
    pub latest_version: String,
    pub message: String,
    pub error: Option<String>,
}

impl Default for UpdateProgressSnapshot {
    fn default() -> Self {
        Self {
            phase: "idle".into(),
            active: false,
            downloaded_bytes: 0,
            total_bytes: 0,
            percent: 0,
            speed_bps: 0,
            latest_version: String::new(),
            message: String::new(),
            error: None,
        }
    }
}

static UPDATE_PROGRESS: std::sync::OnceLock<std::sync::Mutex<UpdateProgressSnapshot>> =
    std::sync::OnceLock::new();

fn update_progress_lock() -> &'static std::sync::Mutex<UpdateProgressSnapshot> {
    UPDATE_PROGRESS.get_or_init(|| std::sync::Mutex::new(UpdateProgressSnapshot::default()))
}

fn update_progress_state<F>(f: F) -> UpdateProgressSnapshot
where
    F: FnOnce(&mut UpdateProgressSnapshot),
{
    let mut guard = update_progress_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    f(&mut guard);
    guard.clone()
}

pub fn get_update_progress() -> UpdateProgressSnapshot {
    update_progress_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

type PreUpdateFlushHook = std::sync::Arc<dyn Fn() + Send + Sync>;

static PRE_UPDATE_FLUSH_HOOK: std::sync::OnceLock<std::sync::Mutex<Option<PreUpdateFlushHook>>> =
    std::sync::OnceLock::new();

fn pre_update_flush_hook_lock() -> &'static std::sync::Mutex<Option<PreUpdateFlushHook>> {
    PRE_UPDATE_FLUSH_HOOK.get_or_init(|| std::sync::Mutex::new(None))
}

/// Registers (or replaces) a global pre-update flush callback invoked right before launching the
/// verified installer / exiting for an update, allowing the UI/CEF runtime to snapshot
/// `tokens.pre-update.enc`, flush Chromium's SQLite cookie store, and close CEF cleanly.
pub fn register_pre_update_flush_hook(cb: Box<dyn Fn() + Send + Sync>) {
    let mut guard = pre_update_flush_hook_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *guard = Some(std::sync::Arc::from(cb));
}

/// Invokes the registered pre-update flush callback (if any) outside the lock.
/// Panics inside the callback are caught so a hook failure never aborts a verified update.
pub fn run_pre_update_flush_hook() {
    let hook = {
        let guard = pre_update_flush_hook_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.clone()
    };
    if let Some(cb) = hook {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            cb();
        }));
    }
}

/// Returns the user-private updates staging directory (`<roaming>/.singularity/updates`),
/// creating it with `0o700` permissions on Unix, rejecting symlinks, and pruning stale installers.
pub fn prepare_private_updates_dir() -> Result<PathBuf, String> {
    let base = crate::roaming_store::resolve_roaming_singularity_dir();
    prepare_private_updates_dir_at(&base)
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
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

fn prepare_private_updates_dir_at(roaming_root: &Path) -> Result<PathBuf, String> {
    match std::fs::symlink_metadata(roaming_root) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return Err("Refused unsafe roaming directory (symlink or non-directory).".into());
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(roaming_root)
                .map_err(|e| format!("Failed creating roaming directory: {}", e))?;
        }
        Err(e) => return Err(format!("Failed inspecting roaming directory: {}", e)),
    }

    let updates_dir = roaming_root.join("updates");
    match std::fs::symlink_metadata(&updates_dir) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return Err("Refused unsafe updates directory (symlink or non-directory).".into());
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(&updates_dir)
                .map_err(|e| format!("Failed creating private updates directory: {}", e))?;
        }
        Err(e) => return Err(format!("Failed inspecting updates directory: {}", e)),
    }

    let meta = std::fs::symlink_metadata(&updates_dir)
        .map_err(|e| format!("Failed inspecting updates directory: {}", e))?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err("Refused unsafe updates directory (symlink or non-directory).".into());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = meta.permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(&updates_dir, perms)
            .map_err(|e| format!("Failed setting 0700 permissions on updates directory: {}", e))?;
    }

    cleanup_stale_update_artifacts(&updates_dir);
    Ok(updates_dir)
}

fn cleanup_stale_update_artifacts(updates_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(updates_dir) else {
        return;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            continue;
        }
        if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            if name.starts_with("Singularity-setup-")
                || name.starts_with("singularity-update-")
                || name.starts_with("SHA256SUMS-")
                || name.ends_with(".dl.tmp")
            {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

/// Allocates a collision-free random file inside `updates_dir` using exclusive creation
/// (`create_new(true)` and `0o600` on Unix) so no pre-existing or attacker-planted path is reused.
fn allocate_exclusive_update_file(
    updates_dir: &Path,
    prefix: &str,
    suffix: &str,
) -> Result<PathBuf, String> {
    let mut rnd = [0u8; 16];
    OsRng.fill_bytes(&mut rnd);
    let path = updates_dir.join(format!(
        "{}-{}-{}{}",
        prefix,
        std::process::id(),
        hex::encode(rnd),
        suffix
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(&path)
        .map_err(|e| format!("Failed exclusively creating {}: {}", path.display(), e))?;
    Ok(path)
}

/// Cleans up leftover `.old` executable backups and stale staged installers in the user-private
/// `updates/` directory (plus legacy `%TEMP%` installer) without stripping SmartScreen protections.
pub fn perform_startup_maintenance() {
    let _ = crate::roaming_store::ensure_roaming_dir_initialized();

    if let Ok(current_exe) = std::env::current_exe() {
        let old_exe = if cfg!(target_os = "windows") {
            current_exe.with_extension("exe.old")
        } else {
            let mut p = current_exe.as_os_str().to_os_string();
            p.push(".old");
            PathBuf::from(p)
        };
        if old_exe.exists() {
            let _ = std::fs::remove_file(old_exe);
        }
    }
    let updates_dir = crate::roaming_store::resolve_roaming_singularity_dir().join("updates");
    if updates_dir.is_dir() {
        cleanup_stale_update_artifacts(&updates_dir);
    }
    crate::roaming_store::purge_stale_pre_update_tokens_backup();
    #[cfg(target_os = "windows")]
    {
        let tmp_setup = std::env::temp_dir().join("Singularity-setup-update.exe");
        if tmp_setup.exists() {
            let _ = std::fs::remove_file(tmp_setup);
        }
        if !crate::offline_debug::is_offline_debug_mode() {
            let _ = std::thread::Builder::new()
                .name("sg-reg-browser".to_string())
                .spawn(|| {
                    let _ = crate::default_browser::register_default_browser_capabilities();
                });
        }
    }
}

#[cfg(target_os = "windows")]
fn system_powershell_path() -> PathBuf {
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let p = PathBuf::from(sysroot)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
}

/// Verifies a detached base64-encoded Ed25519 signature (`SHA256SUMS.txt.sig`) over `sums_bytes`
/// using the 32-byte hex-encoded Ed25519 verifying key (`pubkey_hex`).
pub fn verify_sha256sums_ed25519(
    sums_bytes: &[u8],
    sig_b64: &str,
    pubkey_hex: &str,
) -> Result<(), String> {
    let pk_trimmed = pubkey_hex.trim();
    let mut pk_arr = [0u8; 32];
    hex::decode_to_slice(pk_trimmed, &mut pk_arr).map_err(|e| match e {
        hex::FromHexError::InvalidStringLength => {
            "Ed25519 release signing public key must be 32 bytes.".to_string()
        }
        _ => "Invalid Ed25519 release signing public key hex.".to_string(),
    })?;
    let verifying_key = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|_| "Malformed Ed25519 release signing public key.".to_string())?;

    let sig_trimmed = sig_b64.trim();
    let mut sig_buf = [0u8; 80];
    let sig_len = if sig_trimmed.len() <= 96 {
        BASE64
            .decode_slice(sig_trimmed, &mut sig_buf)
            .map_err(|_| "Invalid base64 encoding in SHA256SUMS.txt.sig.".to_string())?
    } else {
        return Err("Ed25519 signature must be exactly 64 bytes.".to_string());
    };
    if sig_len != 64 {
        return Err("Ed25519 signature must be exactly 64 bytes.".to_string());
    }
    let sig_arr: [u8; 64] = sig_buf[..64]
        .try_into()
        .map_err(|_| "Ed25519 signature must be exactly 64 bytes.".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify_strict(sums_bytes, &signature)
        .map_err(|_| "Ed25519 signature verification failed for SHA256SUMS.txt.".to_string())
}

/// Returns a synthetic no-update response when running in offline debug mode.
pub fn offline_update_check_info() -> UpdateCheckInfo {
    UpdateCheckInfo {
        current_version: CURRENT_VERSION.to_string(),
        latest_version: format!("v{}", CURRENT_VERSION),
        update_available: false,
        release_url: String::new(),
    }
}

/// Picks the release this channel may install out of the GitHub answer. Stable receives a single
/// release; the BETA receives a list and only considers its own pre-releases, so that it never
/// turns itself into the stable version.
fn select_channel_release(answer: serde_json::Value) -> Option<serde_json::Value> {
    let serde_json::Value::Array(releases) = answer else {
        return Some(answer);
    };
    let tag_of = |rel: &serde_json::Value| -> String {
        rel.get("tag_name").and_then(|t| t.as_str()).unwrap_or("").trim().to_string()
    };
    releases
        .into_iter()
        .filter(|rel| {
            rel.get("draft").and_then(|d| d.as_bool()) != Some(true)
                && singularity_channel::is_beta_tag(&tag_of(rel))
                && is_allowed_update_semver(&tag_of(rel), "0.0.0", false)
        })
        .reduce(|best, rel| {
            if is_newer_semver(&tag_of(&rel), &tag_of(&best)) {
                rel
            } else {
                best
            }
        })
}

/// Checks public GitHub Releases (`https://github.com/MyMasha/Singularity`) for a newer version.
pub fn check_for_updates() -> Result<UpdateCheckInfo, String> {
    if crate::offline_debug::is_offline_debug_mode() {
        return Ok(offline_update_check_info());
    }
    if !is_allowed_update_https_url(RELEASES_API_URL) {
        return Err("Update metadata URL failed strict GitHub host allowlist.".into());
    }
    let opt_token = resolve_github_token();

    #[cfg(target_os = "windows")]
    let raw_bytes = {
        let ua = format!("Singularity-Browser/{}", CURRENT_VERSION);
        let fetch_rel = |tok: Option<&str>| -> Result<Vec<u8>, String> {
            let mut headers = vec![("Accept", "application/vnd.github+json")];
            let auth_val;
            if let Some(t) = tok {
                auth_val = format!("Bearer {}", t);
                headers.push(("Authorization", auth_val.as_str()));
            }
            winhttp_get_allowed_https_bytes(
                RELEASES_API_URL,
                &ua,
                &headers,
                6_000,
                10_000,
                RELEASES_API_MAX_BYTES,
            )
        };
        match opt_token.as_deref() {
            Some(tok) => fetch_rel(Some(tok)).or_else(|_| fetch_rel(None)),
            None => fetch_rel(None),
        }
        .map_err(|err| {
            eprintln!("[singularity-updater] Update check failed: {}", err);
            "Unable to check for updates (offline or GitHub API unreachable).".to_string()
        })?
    };

    #[cfg(not(target_os = "windows"))]
    let raw_bytes = {
        let ua = format!("Singularity-Browser/{}", CURRENT_VERSION);
        let fetch_release_json = |tok: Option<&str>| -> Option<Vec<u8>> {
            curl_get_allowed_https_bytes(RELEASES_API_URL, &ua, true, tok, "8", RELEASES_API_MAX_BYTES).ok()
        };

        let res = match opt_token.as_deref() {
            Some(tok) => fetch_release_json(Some(tok)).or_else(|| fetch_release_json(None)),
            None => fetch_release_json(None),
        };
        res.ok_or_else(|| "Unable to reach GitHub Releases.".to_string())?
    };

    let answer: serde_json::Value = serde_json::from_slice(&raw_bytes)
        .map_err(|_| "Invalid GitHub Releases API response.".to_string())?;
    let Some(val) = select_channel_release(answer) else {
        return Ok(UpdateCheckInfo {
            current_version: CURRENT_VERSION.to_string(),
            latest_version: CURRENT_VERSION.to_string(),
            update_available: false,
            release_url: "https://github.com/MyMasha/Singularity/releases".to_string(),
        });
    };
    let raw_tag = val
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing tag_name in GitHub Releases API response.".to_string())?;
    let tag = raw_tag.strip_prefix('v').unwrap_or(raw_tag).to_string();
    let release_url = val
        .get("html_url")
        .and_then(|v| v.as_str())
        .filter(|u| is_allowed_update_https_url(u))
        .unwrap_or("https://github.com/MyMasha/Singularity/releases")
        .to_string();

    let update_available = is_newer_semver(raw_tag, CURRENT_VERSION);
    Ok(UpdateCheckInfo {
        current_version: CURRENT_VERSION.to_string(),
        latest_version: tag,
        update_available,
        release_url,
    })
}

fn cmp_semver_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ia = a.split('.');
    let mut ib = b.split('.');
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(sa), Some(sb)) => {
                let a_num = !sa.is_empty() && sa.bytes().all(|c| c.is_ascii_digit());
                let b_num = !sb.is_empty() && sb.bytes().all(|c| c.is_ascii_digit());
                let ord = match (a_num, b_num) {
                    (true, true) => {
                        let na = sa.trim_start_matches('0');
                        let nb = sb.trim_start_matches('0');
                        na.len().cmp(&nb.len()).then_with(|| na.cmp(nb))
                    }
                    (true, false) => std::cmp::Ordering::Less,
                    (false, true) => std::cmp::Ordering::Greater,
                    (false, false) => sa.cmp(sb),
                };
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

fn is_valid_semver_ident_list(s: &str) -> bool {
    !s.is_empty()
        && s.split('.').all(|id| {
            !id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Strictly parses a SemVer 2.0 version string (`[v]major.minor.patch[-prerelease][+build]`).
/// Returns `None` for any malformed, partial, or non-SemVer tag (e.g. `"latest"`, `"1.0.0.0"`, `"1.0-"`).
pub fn parse_semver(s: &str) -> Option<((u64, u64, u64), Option<String>)> {
    let trimmed = s.trim();
    let stripped = trimmed.strip_prefix('v').unwrap_or(trimmed);
    if stripped.is_empty() {
        return None;
    }
    let no_build = match stripped.split_once('+') {
        Some((before, build)) => {
            if !is_valid_semver_ident_list(build) {
                return None;
            }
            before
        }
        None => stripped,
    };
    let (core, pre) = match no_build.split_once('-') {
        Some((c, p)) => {
            if !is_valid_semver_ident_list(p) {
                return None;
            }
            (c, Some(p.to_string()))
        }
        None => (no_build, None),
    };
    let mut nums = core.split('.');
    let parse_num = |part: Option<&str>| -> Option<u64> {
        let p = part?;
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse::<u64>().ok()
    };
    let major = parse_num(nums.next())?;
    let minor = parse_num(nums.next())?;
    let patch = parse_num(nums.next())?;
    if nums.next().is_some() {
        return None;
    }
    Some(((major, minor, patch), pre))
}

/// Strict SemVer 2.0 comparator returning `None` if either version string is malformed.
pub fn compare_semver(candidate: &str, current: &str) -> Option<std::cmp::Ordering> {
    let ((c_ver, c_pre), (cur_ver, cur_pre)) = (parse_semver(candidate)?, parse_semver(current)?);
    if c_ver != cur_ver {
        return Some(c_ver.cmp(&cur_ver));
    }
    Some(match (c_pre, cur_pre) {
        (None, None) => std::cmp::Ordering::Equal,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(_), None) => std::cmp::Ordering::Less,
        (Some(a), Some(b)) => cmp_semver_prerelease(&a, &b),
    })
}

/// SemVer 2.0 comparator: separates `major.minor.patch` from `-prerelease` tags and `+build` metadata,
/// comparing numeric prerelease identifiers numerically (`alpha.10 > alpha.2`).
pub fn is_newer_semver(candidate: &str, current: &str) -> bool {
    compare_semver(candidate, current) == Some(std::cmp::Ordering::Greater)
}

/// Strict anti-downgrade guard: explicitly parses SemVer before comparing and rejects malformed
/// or non-SemVer tags even when `allow_same_version` (`force` / CEF self-heal) is enabled.
pub fn is_allowed_update_semver(candidate: &str, current: &str, allow_same_version: bool) -> bool {
    match compare_semver(candidate, current) {
        Some(std::cmp::Ordering::Greater) => true,
        Some(std::cmp::Ordering::Equal) => allow_same_version,
        Some(std::cmp::Ordering::Less) | None => false,
    }
}

/// Extracts and strictly validates the signed `# Singularity-Release: vX.Y.Z` metadata header
/// from `SHA256SUMS.txt`. Rejects duplicate or malformed headers.
pub fn parse_sha256sums_release_version(manifest: &str) -> Result<Option<String>, String> {
    let mut found: Option<String> = None;
    for line in manifest.lines() {
        let trimmed = line.trim();
        let Some(after_hash) = trimmed.strip_prefix('#') else {
            continue;
        };
        let after_hash = after_hash.trim_start();
        let Some((key, raw_val)) = after_hash.split_once(':') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("Singularity-Release") {
            continue;
        }
        if found.is_some() {
            return Err(
                "Duplicate '# Singularity-Release:' header in SHA256SUMS.txt. Update aborted."
                    .into(),
            );
        }
        let val = raw_val.trim();
        if parse_semver(val).is_none() {
            return Err(format!(
                "Malformed '# Singularity-Release:' SemVer header '{}' in SHA256SUMS.txt. Update aborted.",
                val
            ));
        }
        let normalized = val.strip_prefix('v').unwrap_or(val).to_string();
        found = Some(normalized);
    }
    Ok(found)
}

/// Verifies that `SHA256SUMS.txt` is cryptographically bound to `expected_tag` via its signed
/// `# Singularity-Release:` header (enforced strictly whenever the header is present, and
/// mandatorily when `require_header` is `true`) and passes anti-downgrade against `current_version`.
pub fn verify_sha256sums_release_binding(
    manifest: &str,
    expected_tag: &str,
    current_version: &str,
    allow_same_version: bool,
    require_header: bool,
) -> Result<(), String> {
    let expected_trimmed = expected_tag.trim();
    if !is_allowed_update_semver(expected_trimmed, current_version, allow_same_version) {
        return Err(format!(
            "Refused non-newer, malformed, or downgrade release version '{}' (current v{}).",
            expected_trimmed, current_version
        ));
    }
    let expected_norm = expected_trimmed
        .strip_prefix('v')
        .unwrap_or(expected_trimmed);

    match parse_sha256sums_release_version(manifest)? {
        Some(signed_ver) => {
            if compare_semver(&signed_ver, expected_trimmed) != Some(std::cmp::Ordering::Equal)
                || signed_ver != expected_norm
            {
                return Err(format!(
                    "Signed SHA256SUMS.txt release version 'v{}' does not match advertised release tag '{}' (possible rollback attack). Update aborted.",
                    signed_ver, expected_trimmed
                ));
            }
            if !is_allowed_update_semver(&signed_ver, current_version, allow_same_version) {
                return Err(format!(
                    "Refused downgrade to signed release version 'v{}' (current v{}). Update aborted.",
                    signed_ver, current_version
                ));
            }
            Ok(())
        }
        None => {
            if require_header {
                Err(format!(
                    "Signed SHA256SUMS.txt is missing mandatory '{}' version header for release '{}' (possible rollback attack). Update aborted.",
                    SHA256SUMS_RELEASE_HEADER_PREFIX, expected_trimmed
                ))
            } else {
                Ok(())
            }
        }
    }
}

/// Parses a `SHA256SUMS.txt` manifest and extracts the 32-byte digest for `asset_name`,
/// skipping malformed or single-token lines safely and failing closed on conflicting duplicates.
pub fn parse_sha256sums_for_asset(manifest: &str, asset_name: &str) -> Option<[u8; 32]> {
    let mut matched: Option<[u8; 32]> = None;
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash_hex) = parts.next() else {
            continue;
        };
        let Some(file_tok) = parts.next() else {
            continue;
        };
        if parts.next().is_some() {
            continue;
        }
        let file = file_tok.trim_start_matches('*');
        if file == asset_name && hash_hex.len() == 64 {
            let mut arr = [0u8; 32];
            if hex::decode_to_slice(hash_hex, &mut arr).is_ok() {
                if let Some(prev) = matched {
                    if !bool::from(prev.ct_eq(&arr)) {
                        return None;
                    }
                } else {
                    matched = Some(arr);
                }
            }
        }
    }
    matched
}

/// Computes and verifies the SHA-256 digest of `file_path` in constant time against `SHA256SUMS.txt`
/// using bounded streaming I/O (64 KiB buffer, avoiding loading 150-350 MiB installers into RAM).
pub fn verify_downloaded_binary_sha256(
    file_path: &Path,
    sums_manifest: &str,
    asset_name: &str,
) -> Result<(), String> {
    let expected = parse_sha256sums_for_asset(sums_manifest, asset_name).ok_or_else(|| {
        format!(
            "SHA-256 checksum for '{}' not found in SHA256SUMS.txt.",
            asset_name
        )
    })?;
    let meta = std::fs::symlink_metadata(file_path)
        .map_err(|e| format!("Failed inspecting downloaded binary: {}", e))?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err("Refused unsafe update artifact (symlink or non-regular file).".into());
    }
    let mut file = std::fs::File::open(file_path)
        .map_err(|e| format!("Failed reading downloaded binary: {}", e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = std::io::Read::read(&mut file, &mut buf)
            .map_err(|e| format!("Failed reading downloaded binary: {}", e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual: [u8; 32] = hasher.finalize().into();
    if !bool::from(actual.ct_eq(&expected)) {
        return Err(format!(
            "SHA-256 integrity verification failed for '{}'. Update aborted.",
            asset_name
        ));
    }
    Ok(())
}

/// Checks whether the Pure Chromium (CEF) runtime (`libcef.dll`, `icudtl.dat`, `resources.pak`)
/// is installed as regular non-symlink files alongside the currently running `singularity.exe`.
#[cfg(target_os = "windows")]
pub fn has_local_cef_runtime() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Some(dir) = exe.parent() else {
        return false;
    };
    let is_regular = |name: &str| {
        std::fs::symlink_metadata(dir.join(name))
            .map(|m| !is_symlink_or_reparse(&m) && m.is_file())
            .unwrap_or(false)
    };
    is_regular("libcef.dll") && is_regular("icudtl.dat") && is_regular("resources.pak")
}

/// Locks bare-name Windows DLL resolution strictly to `System32` (`SetDefaultDllDirectories`)
/// so subsequent DLL lookups never search CWD, `exe_dir`, or `PATH`.
#[cfg(target_os = "windows")]
pub fn lock_default_dll_directories_system32() {
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    #[link(name = "kernel32")]
    extern "system" {
        fn SetDefaultDllDirectories(directory_flags: u32) -> i32;
    }
    unsafe {
        // Lock bare-name LoadLibrary calls strictly to System32 (never CWD, exe_dir, or PATH).
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
}

/// Pre-loads `libcef.dll` by absolute path with `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
/// LOAD_LIBRARY_SEARCH_SYSTEM32` so `/DELAYLOAD:libcef.dll` resolves to this handle
/// while sibling dependencies search only `exe_dir` + `System32`.
#[cfg(target_os = "windows")]
pub fn preload_local_cef_dll() {
    use std::os::windows::ffi::OsStrExt;
    const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x0000_0100;
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(
            lp_lib_file_name: *const u16,
            h_file: *mut core::ffi::c_void,
            dw_flags: u32,
        ) -> *mut core::ffi::c_void;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let libcef = dir.join("libcef.dll");
            let is_regular = std::fs::symlink_metadata(&libcef)
                .map(|m| !is_symlink_or_reparse(&m) && m.is_file())
                .unwrap_or(false);
            if is_regular {
                let wide: Vec<u16> = libcef.as_os_str().encode_wide().chain(Some(0)).collect();
                unsafe {
                    // Pre-load libcef.dll by absolute path so /DELAYLOAD resolves to this handle
                    // while sibling dependencies search only exe_dir + System32.
                    let _ = LoadLibraryExW(
                        wide.as_ptr(),
                        core::ptr::null_mut(),
                        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
                    );
                }
            }
        }
    }
}

/// Locks bare-name Windows DLL resolution strictly to `System32` (`SetDefaultDllDirectories`)
/// and pre-loads `libcef.dll` by absolute path with `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
/// LOAD_LIBRARY_SEARCH_SYSTEM32` so `/DELAYLOAD:libcef.dll` resolves cleanly without reopening
/// DLL sideloading via `SetDllDirectoryW(exe_dir)`.
#[cfg(target_os = "windows")]
pub fn configure_local_cef_dll_directory() {
    lock_default_dll_directories_system32();
    preload_local_cef_dll();
}

/// Displays a clear native Win32 dialog if Pure Chromium runtime files are missing and offline
/// self-healing could not reach GitHub Releases (never an opaque system DLL error).
#[cfg(target_os = "windows")]
pub fn show_missing_cef_error_dialog(err: &str) {
    use std::os::windows::ffi::OsStrExt;
    const MB_OK: u32 = 0x0000_0000;
    const MB_ICONERROR: u32 = 0x0000_0010;
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hWnd: *mut core::ffi::c_void,
            lpText: *const u16,
            lpCaption: *const u16,
            uType: u32,
        ) -> i32;
    }
    let body = format!(
        "Singularity Browser v{} requires its Pure Chromium (CEF) runtime (libcef.dll), which was not found next to singularity.exe.\n\n\
         Automatic download failed: {}\n\n\
         Please download and run Singularity-setup.exe from:\n\
         {}\n\n\
         Your existing encrypted profile (%APPDATA%\\{}) will be preserved.",
        CURRENT_VERSION,
        err,
        if singularity_channel::IS_BETA {
            "https://github.com/MyMasha/Singularity/releases"
        } else {
            "https://github.com/MyMasha/Singularity/releases/latest"
        },
        singularity_channel::PROFILE_DIR_NAME
    );
    let text_w: Vec<u16> = std::ffi::OsStr::new(&body).encode_wide().chain(Some(0)).collect();
    let title_w: Vec<u16> = std::ffi::OsStr::new("Singularity Browser — Chromium Runtime Required")
        .encode_wide()
        .chain(Some(0))
        .collect();
    unsafe {
        let _ = MessageBoxW(
            core::ptr::null_mut(),
            text_w.as_ptr(),
            title_w.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(target_os = "windows")]
fn download_and_run_verified_setup_installer(
    target_dir: &Path,
    allow_same_version: bool,
) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let allow_dev_unsigned =
        std::env::var("SINGULARITY_ALLOW_UNSIGNED_DEV_UPDATE").as_deref() == Ok("1");
    let signing_pubkey = resolve_mandatory_signing_pubkey(
        resolve_release_signing_pubkey_hex(),
        allow_dev_unsigned,
    )?;

    if !is_allowed_update_https_url(RELEASES_API_URL) {
        return Err("Update metadata URL failed strict GitHub host allowlist.".into());
    }

    struct SetupTmpGuard(Option<PathBuf>);
    impl Drop for SetupTmpGuard {
        fn drop(&mut self) {
            if let Some(ref p) = self.0 {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    let updates_dir = prepare_private_updates_dir()?;
    let setup_tmp = allocate_exclusive_update_file(&updates_dir, "Singularity-setup", ".exe")?;
    let mut setup_tmp_guard = SetupTmpGuard(Some(setup_tmp.clone()));

    let opt_token = resolve_github_token();
    let ua = format!("Singularity-Updater/{}", CURRENT_VERSION);

    let fetch_api = |tok: Option<&str>| -> Result<serde_json::Value, String> {
        let mut headers = vec![("Accept", "application/vnd.github+json")];
        let auth_val;
        if let Some(t) = tok {
            auth_val = format!("Bearer {}", t);
            headers.push(("Authorization", auth_val.as_str()));
        }
        let bytes = winhttp_get_allowed_https_bytes(
            RELEASES_API_URL,
            &ua,
            &headers,
            8_000,
            15_000,
            RELEASES_API_MAX_BYTES,
        )?;
        let answer = serde_json::from_slice(&bytes)
            .map_err(|_| "Invalid GitHub Releases API response.".to_string())?;
        select_channel_release(answer)
            .ok_or_else(|| "No release is published for this channel yet.".to_string())
    };

    let rel = match opt_token.as_deref() {
        Some(tok) => fetch_api(Some(tok)).or_else(|_| fetch_api(None)),
        None => fetch_api(None),
    }?;

    let latest_tag_raw = rel
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let latest_ver = latest_tag_raw
        .strip_prefix('v')
        .unwrap_or(&latest_tag_raw)
        .to_string();

    // Anti-downgrade guard: explicitly validate SemVer before downloading & executing
    // (rejects malformed/non-SemVer tags even when `allow_same_version` is true).
    if !is_allowed_update_semver(&latest_tag_raw, CURRENT_VERSION, allow_same_version) {
        return Err(format!(
            "Refused non-newer, malformed, or downgrade release version '{}' (current v{}).",
            latest_tag_raw, CURRENT_VERSION
        ));
    }

    let assets: &[serde_json::Value] = rel
        .get("assets")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let find_asset_info = |name: &str| -> Option<(String, u64)> {
        assets.iter().find_map(|a| {
            if a.get("name").and_then(|n| n.as_str()) == Some(name) {
                let url = a
                    .get("browser_download_url")
                    .and_then(|u| u.as_str())
                    .filter(|u| is_allowed_update_https_url(u))?
                    .to_string();
                let sz = a.get("size").and_then(|s| s.as_u64()).unwrap_or(0);
                Some((url, sz))
            } else {
                None
            }
        })
    };

    let Some((setup_url, setup_api_size)) = find_asset_info("Singularity-setup.exe") else {
        return Err(
            "Release asset 'Singularity-setup.exe' is unavailable or failed host allowlist.".into(),
        );
    };
    let Some((sums_url, _)) = find_asset_info("SHA256SUMS.txt") else {
        return Err(
            "Release asset 'SHA256SUMS.txt' is unavailable or failed host allowlist.".into(),
        );
    };
    let sig_url = find_asset_info("SHA256SUMS.txt.sig").map(|(u, _)| u);

    if signing_pubkey.is_some() && sig_url.is_none() {
        return Err("Missing SHA256SUMS.txt.sig Ed25519 signature asset. Update aborted.".into());
    }

    update_progress_state(|st| {
        st.phase = "downloading".into();
        st.active = true;
        st.latest_version = latest_ver.clone();
        st.downloaded_bytes = 0;
        st.total_bytes = setup_api_size;
        st.percent = 0;
        st.speed_bps = 0;
        st.error = None;
        st.message = if latest_ver.is_empty() {
            "Downloading Singularity update...".into()
        } else {
            format!("Downloading Singularity v{}...", latest_ver)
        };
    });

    let dl_started = std::time::Instant::now();
    let mut speed_est = singularity_core::DownloadSpeedEstimator::new();
    let mut last_report = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_millis(200))
        .unwrap_or(dl_started);
    winhttp_download_allowed_https_to_file_with_progress(
        &setup_url,
        &setup_tmp,
        &ua,
        240_000,
        350 * 1024 * 1024,
        setup_api_size,
        |downloaded, http_total| {
            let total = if http_total > 0 {
                http_total
            } else {
                setup_api_size
            };
            let now = std::time::Instant::now();
            let now_ms = now.duration_since(dl_started).as_millis() as u64;
            let speed = speed_est.record(now_ms, downloaded, false);
            if now.duration_since(last_report) >= std::time::Duration::from_millis(80)
                || (total > 0 && downloaded >= total)
            {
                last_report = now;
                let pct = downloaded
                    .saturating_mul(99)
                    .checked_div(total)
                    .unwrap_or(0)
                    .min(99) as u8;
                update_progress_state(|st| {
                    st.phase = "downloading".into();
                    st.downloaded_bytes = downloaded;
                    st.total_bytes = total;
                    st.percent = pct;
                    st.speed_bps = speed;
                });
            }
        },
    )
    .map_err(|e| format!("Failed downloading Singularity-setup.exe: {}", e))?;

    if !setup_tmp.exists() {
        return Err("Downloaded Singularity-setup.exe missing before verification.".into());
    }

    update_progress_state(|st| {
        st.phase = "verifying".into();
        st.percent = 99;
        st.speed_bps = 0;
        st.message = "Verifying Ed25519 signature and SHA-256 checksum...".into();
    });
    let sums_bytes =
        winhttp_get_allowed_https_bytes(&sums_url, &ua, &[], 10_000, 25_000, 512 * 1024)
            .map_err(|e| format!("Failed downloading SHA256SUMS.txt: {}", e))?;
    let sums_content = std::str::from_utf8(&sums_bytes)
        .map_err(|_| "SHA256SUMS.txt is not valid UTF-8. Update aborted.".to_string())?;

    if let Some(ref pk_hex) = signing_pubkey {
        let Some(s_url) = sig_url else {
            return Err("Missing SHA256SUMS.txt.sig Ed25519 signature. Update aborted.".into());
        };
        let sig_bytes =
            winhttp_get_allowed_https_bytes(&s_url, &ua, &[], 8_000, 15_000, 64 * 1024)
                .map_err(|e| format!("Failed downloading SHA256SUMS.txt.sig: {}", e))?;
        let sig_str = std::str::from_utf8(&sig_bytes)
            .map_err(|_| "Invalid UTF-8 in SHA256SUMS.txt.sig Ed25519 signature. Update aborted.".to_string())?;
        verify_sha256sums_ed25519(&sums_bytes, sig_str, pk_hex)?;
    }

    let require_signed_header = signing_pubkey.is_some();
    verify_sha256sums_release_binding(
        sums_content,
        &latest_tag_raw,
        CURRENT_VERSION,
        allow_same_version,
        require_signed_header,
    )?;

    verify_downloaded_binary_sha256(&setup_tmp, sums_content, "Singularity-setup.exe")?;

    update_progress_state(|st| {
        st.phase = "installing".into();
        st.percent = 100;
        if st.total_bytes > 0 {
            st.downloaded_bytes = st.total_bytes;
        }
        st.speed_bps = 0;
        st.message = "Installing update and relaunching Singularity...".into();
    });

    // Clear `running.lock` and arm `planned_restart.flag` so the upgraded browser restores all
    // open windows silently without triggering a false-positive `unclean_shutdown` crash popup.
    crate::crash_guard::mark_planned_restart(
        &crate::roaming_store::resolve_roaming_singularity_dir(),
    );

    // Snapshot `tokens.pre-update.enc`, flush CEF's SQLite cookie store, and close CEF cleanly
    // BEFORE the final SHA-256 verification and installer launch so zero TOCTOU sleep window
    // exists between digest verification and `Command::new(&setup_tmp)`.
    run_pre_update_flush_hook();

    // Final immediate SHA-256 re-verification right before spawn inside our user-private
    // `updates/` directory (zero sleep window!).
    verify_downloaded_binary_sha256(&setup_tmp, sums_content, "Singularity-setup.exe")?;

    // Launch the verified native Win32 installer silently so it atomically installs/updates
    // `singularity.exe`, `libcef.dll`, and all Pure Chromium CEF runtime files, then relaunches.
    Command::new(&setup_tmp)
        .arg("--silent")
        .arg("--dir")
        .arg(target_dir)
        .arg("--launch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("Failed launching verified installer: {}", e))?;
    setup_tmp_guard.0 = None;
    std::process::exit(0);
}

/// Self-healing Windows runtime bootstrap: if `singularity.exe` was updated in-place from v1.0.x
/// (Edge WebView2) or run standalone without `libcef.dll`, downloads the verified
/// `Singularity-setup.exe` bundle and silently installs Pure Chromium CEF into the current folder.
#[cfg(target_os = "windows")]
pub fn bootstrap_missing_cef_runtime() -> Result<(), String> {
    let current_exe = std::env::current_exe()
        .map_err(|e| format!("Unable to locate current executable: {}", e))?;
    let target_dir = current_exe.parent().unwrap_or(Path::new("."));
    download_and_run_verified_setup_installer(target_dir, true)
}

/// Starts a background non-blocking self-update job so the UI can stream a live download
/// progress bar via `GET /api/updater/progress`.
pub fn start_self_update_async() -> UpdateProgressSnapshot {
    let mut should_spawn = false;
    let snap = update_progress_state(|st| {
        if !st.active {
            *st = UpdateProgressSnapshot {
                phase: "checking".into(),
                active: true,
                downloaded_bytes: 0,
                total_bytes: 0,
                percent: 0,
                speed_bps: 0,
                latest_version: String::new(),
                message: "Checking GitHub Releases...".into(),
                error: None,
            };
            should_spawn = true;
        }
    });
    if should_spawn {
        if let Err(e) = std::thread::Builder::new()
            .name("singularity-self-updater".into())
            .spawn(|| match execute_self_update() {
                Ok(msg) => {
                    update_progress_state(|st| {
                        st.active = false;
                        if st.phase != "installing" {
                            st.phase = "up_to_date".into();
                            st.percent = 100;
                            st.message = msg;
                        }
                    });
                }
                Err(err) => {
                    set_update_progress_error(err);
                }
            })
        {
            return set_update_progress_error(format!("Failed starting updater thread: {}", e));
        }
    }
    snap
}

fn set_update_progress_error(err: String) -> UpdateProgressSnapshot {
    update_progress_state(|st| {
        st.active = false;
        st.phase = "error".into();
        st.speed_bps = 0;
        st.message = err.clone();
        st.error = Some(err);
    })
}

/// Downloads, verifies Ed25519 signature + SHA-256 integrity, and atomically updates the
/// installation directly from public GitHub Release Assets at `https://github.com/MyMasha/Singularity`.
pub fn execute_self_update() -> Result<String, String> {
    update_progress_state(|st| {
        st.phase = "checking".into();
        st.active = true;
        st.error = None;
    });

    let res = execute_self_update_inner();
    if let Err(ref err) = res {
        set_update_progress_error(err.clone());
    }
    res
}

fn execute_self_update_inner() -> Result<String, String> {
    let force = std::env::var("SINGULARITY_FORCE_UPDATE").as_deref() == Ok("1");
    if !force {
        // Propagate check_for_updates() errors instead of masking them!
        let info = check_for_updates()?;
        update_progress_state(|st| {
            st.latest_version = info.latest_version.clone();
        });
        if !info.update_available {
            let msg = format!(
                "Singularity is already up to date (v{}).",
                info.current_version
            );
            update_progress_state(|st| {
                st.phase = "up_to_date".into();
                st.active = false;
                st.percent = 100;
                st.message = msg.clone();
            });
            return Ok(msg);
        }
    }

    let current_exe = std::env::current_exe()
        .map_err(|e| format!("Unable to locate current executable: {}", e))?;
    let target_dir = current_exe.parent().unwrap_or(Path::new("."));

    #[cfg(target_os = "windows")]
    {
        download_and_run_verified_setup_installer(target_dir, force)?;
        Ok("Singularity updater launched.".into())
    }

    #[cfg(not(target_os = "windows"))]
    {
        struct TempPathGuard(Option<PathBuf>);
        impl TempPathGuard {
            fn new(p: PathBuf) -> Self {
                Self(Some(p))
            }
            fn path(&self) -> &Path {
                self.0.as_deref().unwrap_or(Path::new(""))
            }
            fn disarm(&mut self) {
                self.0 = None;
            }
            fn remove_now(&mut self) {
                if let Some(p) = self.0.take() {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        impl Drop for TempPathGuard {
            fn drop(&mut self) {
                self.remove_now();
            }
        }

        let allow_dev_unsigned =
            std::env::var("SINGULARITY_ALLOW_UNSIGNED_DEV_UPDATE").as_deref() == Ok("1");
        let signing_pubkey = resolve_mandatory_signing_pubkey(
            resolve_release_signing_pubkey_hex(),
            allow_dev_unsigned,
        )?;

        if !is_allowed_update_https_url(RELEASES_API_URL) {
            return Err("Update metadata URL failed strict GitHub host allowlist.".into());
        }

        let updates_dir = prepare_private_updates_dir()?;
        let mut new_exe = TempPathGuard::new(allocate_exclusive_update_file(
            &updates_dir,
            "singularity-update",
            ".bin",
        )?);
        let mut sums_file = TempPathGuard::new(allocate_exclusive_update_file(
            &updates_dir,
            "SHA256SUMS",
            ".txt",
        )?);
        let mut sig_file = TempPathGuard::new(allocate_exclusive_update_file(
            &updates_dir,
            "SHA256SUMS",
            ".txt.sig",
        )?);

        let opt_token = resolve_github_token();
        let ua = format!("Singularity-Updater/{}", CURRENT_VERSION);
        let fetch_api = |tok: Option<&str>| -> Option<serde_json::Value> {
            let bytes =
                curl_get_allowed_https_bytes(RELEASES_API_URL, &ua, true, tok, "10", RELEASES_API_MAX_BYTES)
                    .ok()?;
            select_channel_release(serde_json::from_slice(&bytes).ok()?)
        };

        let rel: serde_json::Value = match opt_token.as_deref() {
            Some(tok) => fetch_api(Some(tok)).or_else(|| fetch_api(None)),
            None => fetch_api(None),
        }
        .ok_or_else(|| "Unable to fetch GitHub Release metadata.".to_string())?;

        let latest_tag_raw = rel
            .get("tag_name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if !is_allowed_update_semver(&latest_tag_raw, CURRENT_VERSION, force) {
            return Err(format!(
                "Refused non-newer, malformed, or downgrade release version '{}' (current v{}).",
                latest_tag_raw, CURRENT_VERSION
            ));
        }

        let assets: &[serde_json::Value] = rel
            .get("assets")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let find_asset_url = |name: &str| -> Option<String> {
            assets.iter().find_map(|a| {
                if a.get("name").and_then(|n| n.as_str()) == Some(name) {
                    a.get("browser_download_url")
                        .and_then(|u| u.as_str())
                        .filter(|u| is_allowed_update_https_url(u))
                        .map(|s| s.to_string())
                } else {
                    None
                }
            })
        };

        let Some(bin_url) = find_asset_url("singularity-linux-x86_64") else {
            return Err(
                "Release asset 'singularity-linux-x86_64' is unavailable or failed host allowlist."
                    .into(),
            );
        };
        let Some(sums_url) = find_asset_url("SHA256SUMS.txt") else {
            return Err(
                "Release asset 'SHA256SUMS.txt' is unavailable or failed host allowlist.".into(),
            );
        };
        let sig_url = find_asset_url("SHA256SUMS.txt.sig");
        if signing_pubkey.is_some() && sig_url.is_none() {
            return Err("Missing SHA256SUMS.txt.sig Ed25519 signature. Update aborted.".into());
        }

        curl_download_allowed_https(&bin_url, new_exe.path(), "180", 350 * 1024 * 1024)
            .map_err(|e| format!("Failed downloading update binary: {}", e))?;
        curl_download_allowed_https(&sums_url, sums_file.path(), "30", 512 * 1024)
            .map_err(|e| format!("Failed downloading SHA256SUMS.txt: {}", e))?;

        let sums_bytes = std::fs::read(sums_file.path())
            .map_err(|e| format!("Failed reading SHA256SUMS.txt: {}", e))?;
        let sums_content = std::str::from_utf8(&sums_bytes)
            .map_err(|_| "SHA256SUMS.txt is not valid UTF-8. Update aborted.".to_string())?
            .to_string();
        sums_file.remove_now();

        if let Some(ref pk_hex) = signing_pubkey {
            let Some(s_url) = sig_url else {
                return Err("Missing SHA256SUMS.txt.sig Ed25519 signature. Update aborted.".into());
            };
            curl_download_allowed_https(&s_url, sig_file.path(), "30", 64 * 1024)
                .map_err(|e| format!("Failed downloading SHA256SUMS.txt.sig: {}", e))?;
            let sig_str = std::fs::read_to_string(sig_file.path())
                .map_err(|e| format!("Failed reading SHA256SUMS.txt.sig: {}", e))?;
            sig_file.remove_now();
            verify_sha256sums_ed25519(&sums_bytes, &sig_str, pk_hex)?;
        } else {
            sig_file.remove_now();
        }

        let require_signed_header = signing_pubkey.is_some();
        verify_sha256sums_release_binding(
            &sums_content,
            &latest_tag_raw,
            CURRENT_VERSION,
            force,
            require_signed_header,
        )?;

        verify_downloaded_binary_sha256(new_exe.path(), &sums_content, "singularity-linux-x86_64")?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(new_exe.path())
                .map_err(|e| e.to_string())?
                .permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(new_exe.path(), perms)
                .map_err(|e| format!("Failed setting executable permissions: {}", e))?;
        }

        // Atomic replace (fall back to same-filesystem staged copy + re-verify + rename on EXDEV).
        if std::fs::rename(new_exe.path(), &current_exe).is_ok() {
            new_exe.disarm();
        } else {
            let mut staged_target = TempPathGuard::new(allocate_exclusive_update_file(
                target_dir,
                ".singularity-new",
                ".tmp",
            )?);
            std::fs::copy(new_exe.path(), staged_target.path())
                .map_err(|e| format!("Failed staging verified binary: {}", e))?;
            new_exe.remove_now();
            verify_downloaded_binary_sha256(
                staged_target.path(),
                &sums_content,
                "singularity-linux-x86_64",
            )?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = std::fs::metadata(staged_target.path())
                    .map_err(|e| format!("Failed reading staged binary metadata: {}", e))?
                    .permissions();
                perms.set_mode(0o755);
                std::fs::set_permissions(staged_target.path(), perms)
                    .map_err(|e| format!("Failed setting executable permissions: {}", e))?;
            }
            std::fs::rename(staged_target.path(), &current_exe)
                .map_err(|e| format!("Failed replacing binary: {}", e))?;
            staged_target.disarm();
        }

        crate::crash_guard::mark_planned_restart(
            &crate::roaming_store::resolve_roaming_singularity_dir(),
        );
        run_pre_update_flush_hook();
        let _ = Command::new(&current_exe).stdin(Stdio::null()).spawn();
        std::process::exit(0);
    }
}

/// Computes the exact allowlisted uninstall targets inside `install_dir`.
/// Refuses directories that do not contain `singularity.exe`, never uses wildcards, and only
/// includes `locales/` if `libcef.dll` or `resources.pak` is present and `locales` is not a symlink.
pub fn collect_uninstall_targets(
    install_dir: &Path,
) -> Result<(Vec<PathBuf>, Option<PathBuf>), String> {
    let exe_path = install_dir.join("singularity.exe");
    let exe_meta = std::fs::symlink_metadata(&exe_path)
        .map_err(|_| "Uninstall aborted: install directory does not contain singularity.exe.".to_string())?;
    if is_symlink_or_reparse(&exe_meta) || !exe_meta.is_file() {
        return Err("Uninstall aborted: singularity.exe is not a regular file.".into());
    }

    let is_regular_non_reparse = |path: &Path| {
        std::fs::symlink_metadata(path)
            .map(|m| !is_symlink_or_reparse(&m) && m.is_file())
            .unwrap_or(false)
    };
    let has_cef_runtime = is_regular_non_reparse(&install_dir.join("libcef.dll"))
        || is_regular_non_reparse(&install_dir.join("resources.pak"));

    let mut files = Vec::new();
    for &exact_name in UNINSTALL_ALLOWED_EXACT_FILES {
        let candidate = install_dir.join(exact_name);
        if is_regular_non_reparse(&candidate) {
            files.push(candidate);
        }
    }

    let locales_target = if has_cef_runtime {
        let loc = install_dir.join("locales");
        match std::fs::symlink_metadata(&loc) {
            Ok(meta) if !is_symlink_or_reparse(&meta) && meta.is_dir() => Some(loc),
            _ => None,
        }
    } else {
        None
    };

    Ok((files, locales_target))
}

/// Native Win32 Uninstaller invoked via `singularity.exe --uninstall` (supports `--silent`/`--quiet`).
pub fn execute_uninstall() -> Result<(), String> {
    let silent = std::env::args()
        .any(|a| a == "--silent" || a == "--quiet" || a.eq_ignore_ascii_case("/s"));
    execute_uninstall_with_mode(silent)
}

// Strict exact-name allowlist cleanup — zero wildcards, waits for the uninstaller PID to exit,
// verifies `singularity.exe` presence first, and removes `locales` only if `libcef.dll` or
// `resources.pak` existed.
#[cfg(any(target_os = "windows", test))]
const PS_CLEANUP_SCRIPT: &str = r#"
if ($env:SINGULARITY_UNINSTALL_PID) {
    Wait-Process -Id ([int]$env:SINGULARITY_UNINSTALL_PID) -Timeout 30 -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 300
$dir = $env:SINGULARITY_DEL_DIR
if (-not $dir -or -not (Test-Path -LiteralPath $dir -PathType Container)) { exit 0 }
$exePath = Join-Path $dir 'singularity.exe'
if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) { exit 0 }
$hasCef = (Test-Path -LiteralPath (Join-Path $dir 'libcef.dll') -PathType Leaf) -or (Test-Path -LiteralPath (Join-Path $dir 'resources.pak') -PathType Leaf)
$allowedFiles = @(
    'singularity.exe',
    'singularity.dll',
    'singularity.ico',
    'libcef.dll',
    'chrome_elf.dll',
    'libEGL.dll',
    'libGLESv2.dll',
    'd3dcompiler_47.dll',
    'dxcompiler.dll',
    'dxil.dll',
    'vk_swiftshader.dll',
    'vulkan-1.dll',
    'vk_swiftshader_icd.json',
    'icudtl.dat',
    'v8_context_snapshot.bin',
    'snapshot_blob.bin',
    'resources.pak',
    'chrome_100_percent.pak',
    'chrome_200_percent.pak',
    'cef.pak',
    'cef_100_percent.pak',
    'cef_200_percent.pak',
    'cef_extensions.pak',
    'devtools_resources.pak',
    'Launch-Singularity.bat',
    'Update-Singularity.bat',
    'Update-Singularity.ps1'
)
foreach ($name in $allowedFiles) {
    $p = Join-Path $dir $name
    if (Test-Path -LiteralPath $p -PathType Leaf) {
        $item = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        if ($item -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        }
    }
}
if ($hasCef) {
    $locDir = Join-Path $dir 'locales'
    if (Test-Path -LiteralPath $locDir -PathType Container) {
        $locItem = Get-Item -LiteralPath $locDir -Force -ErrorAction SilentlyContinue
        if ($locItem -and -not ($locItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            Remove-Item -LiteralPath $locDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
if ((Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue | Measure-Object).Count -eq 0) {
    Remove-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue
}
"#;

pub fn execute_uninstall_with_mode(silent: bool) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::process::CommandExt;

        const MB_YESNO: u32 = 0x0000_0004;
        const MB_ICONQUESTION: u32 = 0x0000_0020;
        const MB_ICONWARNING: u32 = 0x0000_0030;
        const MB_ICONINFORMATION: u32 = 0x0000_0040;
        const IDYES: i32 = 6;
        const HKEY_CURRENT_USER: isize = -2147483647i32 as isize;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x0000_0004;

        #[link(name = "user32")]
        extern "system" {
            fn MessageBoxW(
                hWnd: *mut core::ffi::c_void,
                lpText: *const u16,
                lpCaption: *const u16,
                uType: u32,
            ) -> i32;
        }
        #[link(name = "advapi32")]
        extern "system" {
            fn RegDeleteKeyW(hKey: isize, lpSubKey: *const u16) -> i32;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn MoveFileExW(
                lpExistingFileName: *const u16,
                lpNewFileName: *const u16,
                dwFlags: u32,
            ) -> i32;
        }

        use crate::common::to_wide_null as wide;

        let purge = if silent {
            false
        } else {
            let ans = unsafe {
                MessageBoxW(
                    core::ptr::null_mut(),
                    wide(&format!("Do you want to uninstall {} from this computer?", singularity_channel::BROWSER_NAME)).as_ptr(),
                    wide(&format!("Uninstall {}", singularity_channel::PRODUCT_NAME)).as_ptr(),
                    MB_YESNO | MB_ICONQUESTION,
                )
            };
            if ans != IDYES {
                return Ok(());
            }

            let p = unsafe {
                MessageBoxW(
                    core::ptr::null_mut(),
                    wide(&format!("Also delete your encrypted Roaming\\{} profile (sessions, vault, bookmarks, and extensions)?", singularity_channel::PROFILE_DIR_NAME)).as_ptr(),
                    wide(&format!("User Data ({})", singularity_channel::PROFILE_DIR_NAME)).as_ptr(),
                    MB_YESNO | MB_ICONWARNING,
                )
            };
            p == IDYES
        };

        if let Ok(profile) = std::env::var("USERPROFILE") {
            let _ = std::fs::remove_file(Path::new(&profile).join("Desktop").join(singularity_channel::SHORTCUT_FILE_NAME));
        }
        if let Ok(appdata) = std::env::var("APPDATA") {
            let _ = std::fs::remove_file(
                Path::new(&appdata)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs")
                    .join(singularity_channel::SHORTCUT_FILE_NAME),
            );
            if purge {
                let roaming_dir = Path::new(&appdata).join(singularity_channel::PROFILE_DIR_NAME);
                if let Ok(meta) = std::fs::symlink_metadata(&roaming_dir) {
                    if !is_symlink_or_reparse(&meta) && meta.is_dir() {
                        let _ = std::fs::remove_dir_all(&roaming_dir);
                    }
                }
            }
        }

        unsafe {
            let subkey = wide(singularity_channel::UNINSTALL_SUBKEY);
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, subkey.as_ptr());
        }
        crate::default_browser::unregister_default_browser_capabilities();

        let mut cleanup_install_dir: Option<PathBuf> = None;
        if let Ok(current_exe) = std::env::current_exe() {
            if let Some(install_dir) = current_exe.parent() {
                // Only proceed if the install directory demonstrably contains `singularity.exe`.
                if collect_uninstall_targets(install_dir).is_ok() {
                    let _ = std::fs::remove_file(install_dir.join("singularity.ico"));

                    let exe_w: Vec<u16> =
                        current_exe.as_os_str().encode_wide().chain(Some(0)).collect();
                    unsafe {
                        let _ = MoveFileExW(
                            exe_w.as_ptr(),
                            core::ptr::null(),
                            MOVEFILE_DELAY_UNTIL_REBOOT,
                        );
                    }
                    cleanup_install_dir = Some(install_dir.to_path_buf());
                }
            }
        }

        if !silent {
            unsafe {
                MessageBoxW(
                    core::ptr::null_mut(),
                    wide(&format!("{} has been uninstalled successfully.", singularity_channel::PRODUCT_NAME)).as_ptr(),
                    wide(singularity_channel::PRODUCT_NAME).as_ptr(),
                    MB_ICONINFORMATION,
                );
            }
        }

        if let Some(install_dir) = cleanup_install_dir {
            let _ = Command::new(system_powershell_path())
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    PS_CLEANUP_SCRIPT,
                ])
                .env("SINGULARITY_DEL_DIR", &install_dir)
                .env("SINGULARITY_UNINSTALL_PID", std::process::id().to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        }
        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    {
        if !silent {
            println!("To uninstall on Linux/macOS, remove the `singularity` binary and optionally ~/.singularity");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beta_updates_only_to_the_newest_beta_release() {
        let list = serde_json::json!([
            { "tag_name": "v9.0.0" },
            { "tag_name": "v3.1.0-beta.2" },
            { "tag_name": "v3.1.0-beta.10" },
            { "tag_name": "v8.0.0-beta.1", "draft": true },
            { "tag_name": "v3.1.0-beta.9" },
            { "tag_name": "nightly-x" }
        ]);
        let picked = select_channel_release(list).expect("a beta is published");
        assert_eq!(picked["tag_name"], "v3.1.0-beta.10");
        let only_stable = serde_json::json!([{ "tag_name": "v9.0.0" }]);
        assert!(select_channel_release(only_stable).is_none());
        // Stable asks for one release and keeps exactly what GitHub answered.
        let latest = serde_json::json!({ "tag_name": "v3.0.66" });
        assert_eq!(select_channel_release(latest.clone()), Some(latest));
    }
    use ed25519_dalek::SigningKey;

    #[cfg(target_os = "windows")]
    #[test]
    fn parallel_ranges_rebuild_the_file_and_resume_broken_connections() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let data: Vec<u8> = (0..100_003u32).map(|i| (i % 251) as u8).collect();
        let path = std::env::temp_dir().join(format!("sg-ranges-{}.bin", std::process::id()));
        let file = std::fs::File::create(&path).unwrap();
        let ranges = [(0, 39_999), (40_000, 79_999), (80_000, 100_002)];
        let calls = AtomicUsize::new(0);
        let mut seen = 0;
        download_ranges_to_file(
            &ranges,
            2,
            &file,
            |(a, b), sink| {
                calls.fetch_add(1, Ordering::Relaxed);
                // Every connection drops after 30 000 bytes.
                let part = &data[a as usize..=b as usize];
                for chunk in part[..part.len().min(30_000)].chunks(7_000) {
                    sink(chunk, 0)?;
                }
                Err("connection reset".into())
            },
            |done| seen = done,
        )
        .unwrap();
        drop(file);
        assert_eq!(std::fs::read(&path).unwrap(), data);
        assert_eq!(calls.load(Ordering::Relaxed), 5);
        assert_eq!(seen, data.len() as u64);

        let file = std::fs::File::create(&path).unwrap();
        let err = download_ranges_to_file(&ranges, 2, &file, |_, _| Err("no range".into()), |_| {});
        assert_eq!(err, Err("no range".to_string()));
        let _ = std::fs::remove_file(&path);
    }

    /// Real transfer, run by hand: `SG_DL_URL=… cargo test -- --ignored real_parallel_download`.
    #[cfg(target_os = "windows")]
    #[test]
    #[ignore = "needs the network"]
    fn real_parallel_download() {
        let url = std::env::var("SG_DL_URL").expect("SG_DL_URL");
        let size: u64 = std::env::var("SG_DL_SIZE").expect("SG_DL_SIZE").parse().unwrap();
        let path = std::env::temp_dir().join(format!("sg-dl-{}.exe", std::process::id()));
        let t = std::time::Instant::now();
        winhttp_download_allowed_https_to_file_with_progress(
            &url, &path, "Singularity-Updater/test", 240_000, 350 << 20, size, |_, _| {},
        )
        .unwrap();
        let secs = t.elapsed().as_secs_f64();
        println!("{secs:.1}s {:.1} MB/s {} open={:?}", size as f64 / secs / 1e6, path.display(), std::fs::File::open(&path).map(|_| ()));
    }

    #[test]
    fn test_ed25519_pubkey_fail_closed_policy() {
        let sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let valid_hex = hex::encode(sk.verifying_key().to_bytes());
        assert!(is_valid_ed25519_pubkey_hex(&valid_hex));
        assert!(!is_valid_ed25519_pubkey_hex(""));
        assert!(!is_valid_ed25519_pubkey_hex("deadbeef"));

        // Valid configured key succeeds everywhere
        assert_eq!(
            resolve_mandatory_signing_pubkey(Some(&valid_hex), false).unwrap(),
            Some(valid_hex)
        );
        // Invalid non-empty key always errors
        assert!(resolve_mandatory_signing_pubkey(Some("not-hex"), true).is_err());
        // Missing key without opt-out always fails closed
        assert!(resolve_mandatory_signing_pubkey(None, false).is_err());
        assert!(resolve_mandatory_signing_pubkey(Some(""), false).is_err());

        #[cfg(debug_assertions)]
        assert_eq!(resolve_mandatory_signing_pubkey(None, true).unwrap(), None);
        #[cfg(not(debug_assertions))]
        assert!(resolve_mandatory_signing_pubkey(None, true).is_err());
    }

    #[test]
    fn test_allowed_update_https_host_allowlist() {
        for ok in [
            "https://github.com/MyMasha/Singularity/releases/latest",
            "https://api.github.com/repos/MyMasha/Singularity/releases/latest",
            "https://objects.githubusercontent.com/github-production-release-asset/foo",
            "https://release-assets.githubusercontent.com/bar",
            "https://github-releases.githubusercontent.com/baz",
            "HTTPS://GITHUB.COM/MyMasha/Singularity/releases/download/v3.0.1/SHA256SUMS.txt",
        ] {
            assert!(is_allowed_update_https_url(ok), "should allow {}", ok);
        }
        for bad in [
            "http://github.com/MyMasha/Singularity",
            "https://github.com:8443/MyMasha/Singularity",
            "https://evil.github.com.attacker.test/setup.exe",
            "https://raw.githubusercontent.com/MyMasha/Singularity/main/dist/SHA256SUMS.txt",
            "https://attacker.example/Singularity-setup.exe",
            "file:///tmp/Singularity-setup.exe",
        ] {
            assert!(!is_allowed_update_https_url(bad), "must reject {}", bad);
        }
    }

    #[test]
    fn test_semver_prerelease_numeric_and_sha256sums_malformed_lines() {
        // Numeric prerelease identifiers compared numerically (SemVer 2.0.0 §11.4)
        assert!(is_newer_semver("2.1.0-alpha.10", "2.1.0-alpha.2"));
        assert!(!is_newer_semver("2.1.0-alpha.2", "2.1.0-alpha.10"));
        assert!(is_newer_semver("2.1.0-rc.10", "2.1.0-rc.2"));
        assert!(is_newer_semver("2.1.0-alpha.beta", "2.1.0-alpha.1"));
        assert!(is_newer_semver("2.1.0-alpha.1", "2.1.0-alpha"));
        assert!(is_newer_semver("2.1.0", "2.1.0-rc.99"));
        assert!(!is_newer_semver("2.0.7", "2.0.8"));

        // Malformed single-token lines in SHA256SUMS.txt MUST be skipped, not abort parsing
        let manifest = "\
MALFORMED_SINGLE_TOKEN_LINE
not_a_hash_at_all
# comment line
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  *Singularity-setup.exe
";
        let digest = parse_sha256sums_for_asset(manifest, "Singularity-setup.exe")
            .expect("must skip malformed single-token lines and find valid checksum");
        assert_eq!(
            hex::encode(digest),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_private_updates_dir_and_uninstall_strict_allowlist() {
        let mut rnd = [0u8; 6];
        OsRng.fill_bytes(&mut rnd);
        let root = std::env::temp_dir().join(format!("singularity-upd-test-{}", hex::encode(rnd)));
        let _ = std::fs::remove_dir_all(&root);

        // Private updates dir + exclusive random file creation
        let updates_dir = prepare_private_updates_dir_at(&root).expect("create updates dir");
        let f1 = allocate_exclusive_update_file(&updates_dir, "Singularity-setup", ".exe")
            .expect("exclusive create");
        assert!(f1.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&updates_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            let file_mode = std::fs::metadata(&f1).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
        }

        // Uninstall allowlist refuses directory without singularity.exe
        let install_dir = root.join("install");
        std::fs::create_dir_all(install_dir.join("locales")).unwrap();
        std::fs::write(install_dir.join("user_important.dll"), b"keep").unwrap();
        std::fs::write(install_dir.join("user_game.pak"), b"keep").unwrap();
        std::fs::write(install_dir.join("user_data.dat"), b"keep").unwrap();
        std::fs::write(install_dir.join("user_save.bin"), b"keep").unwrap();
        assert!(collect_uninstall_targets(&install_dir).is_err());

        // With singularity.exe only (no libcef.dll / resources.pak), locales/ is NOT selected and user files are untouched
        std::fs::write(install_dir.join("singularity.exe"), b"exe").unwrap();
        let (files1, loc1) = collect_uninstall_targets(&install_dir).unwrap();
        assert_eq!(files1, vec![install_dir.join("singularity.exe")]);
        assert!(loc1.is_none());

        // With libcef.dll present, ONLY allowlisted files + locales/ are selected (never user *.dll/*.pak/*.dat/*.bin)
        std::fs::write(install_dir.join("libcef.dll"), b"cef").unwrap();
        std::fs::write(install_dir.join("icudtl.dat"), b"icu").unwrap();
        let (files2, loc2) = collect_uninstall_targets(&install_dir).unwrap();
        assert!(files2.contains(&install_dir.join("singularity.exe")));
        assert!(files2.contains(&install_dir.join("libcef.dll")));
        assert!(files2.contains(&install_dir.join("icudtl.dat")));
        assert!(!files2.contains(&install_dir.join("user_important.dll")));
        assert!(!files2.contains(&install_dir.join("user_game.pak")));
        assert!(!files2.contains(&install_dir.join("user_data.dat")));
        assert!(!files2.contains(&install_dir.join("user_save.bin")));
        assert_eq!(loc2, Some(install_dir.join("locales")));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_anti_downgrade_rejects_malformed_tags_even_with_allow_same_version() {
        for malformed in [
            "",
            "latest",
            "v",
            "1.0",
            "1.0.0.0",
            "1.0-",
            "3.0.3-",
            "3.0.3+",
            "3.0.3-rc..1",
            "vv3.0.4",
            "+3.0.4",
            "3.0.4-rc 1",
        ] {
            assert!(
                parse_semver(malformed).is_none(),
                "must reject malformed SemVer '{}'",
                malformed
            );
            assert!(
                !is_allowed_update_semver(malformed, "3.0.3", false),
                "must reject malformed '{}' in normal mode",
                malformed
            );
            assert!(
                !is_allowed_update_semver(malformed, "3.0.3", true),
                "must reject malformed '{}' even with allow_same_version=true",
                malformed
            );
        }

        // Downgrades are always rejected in both modes
        assert!(!is_allowed_update_semver("v3.0.2", "3.0.3", false));
        assert!(!is_allowed_update_semver("v3.0.2", "3.0.3", true));
        assert!(!is_allowed_update_semver("3.0.3-rc.1", "3.0.3", true));

        // Equal version allowed only when allow_same_version=true
        assert!(!is_allowed_update_semver("v3.0.3", "3.0.3", false));
        assert!(is_allowed_update_semver("v3.0.3", "3.0.3", true));
        assert!(is_allowed_update_semver("3.0.3", "3.0.3", true));

        // Newer version allowed in both modes
        assert!(is_allowed_update_semver("v3.0.4", "3.0.3", false));
        assert!(is_allowed_update_semver("v3.0.4", "3.0.3", true));
    }

    #[test]
    fn test_signed_sha256sums_release_binding_blocks_rollback() {
        use ed25519_dalek::Signer;

        let sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());

        let signed_manifest = "\
# Singularity-Release: v3.0.4
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  Singularity-setup.exe
";
        let sig_b64 = BASE64.encode(sk.sign(signed_manifest.as_bytes()).to_bytes());
        verify_sha256sums_ed25519(signed_manifest.as_bytes(), &sig_b64, &pk_hex)
            .expect("Ed25519 signature must verify");
        assert_eq!(
            parse_sha256sums_release_version(signed_manifest).unwrap(),
            Some("3.0.4".to_string())
        );
        assert!(parse_sha256sums_for_asset(signed_manifest, "Singularity-setup.exe").is_some());

        // Matching signed header + newer version succeeds
        assert!(verify_sha256sums_release_binding(
            signed_manifest,
            "v3.0.4",
            "3.0.3",
            false,
            true
        )
        .is_ok());

        // Rollback attack: attacker spoofs tag_name v99.0.0 with signed v3.0.4 manifest -> REJECTED
        assert!(verify_sha256sums_release_binding(
            signed_manifest,
            "v99.0.0",
            "3.0.5",
            false,
            true
        )
        .is_err());

        // Rollback attack: signed v3.0.2 manifest replayed against current v3.0.3 -> REJECTED
        let old_signed = "\
# Singularity-Release: v3.0.2
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  Singularity-setup.exe
";
        assert!(verify_sha256sums_release_binding(
            old_signed,
            "v99.0.0",
            "3.0.3",
            true,
            true
        )
        .is_err());

        // Duplicate headers and malformed headers are ALWAYS rejected
        let dup_manifest = "\
# Singularity-Release: v3.0.4
# Singularity-Release: v3.0.2
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  Singularity-setup.exe
";
        assert!(parse_sha256sums_release_version(dup_manifest).is_err());
        assert!(verify_sha256sums_release_binding(
            dup_manifest,
            "v3.0.4",
            "3.0.3",
            false,
            false
        )
        .is_err());

        let bad_header_manifest = "\
# Singularity-Release: latest
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  Singularity-setup.exe
";
        assert!(parse_sha256sums_release_version(bad_header_manifest).is_err());

        // Headerless legacy manifest rejected when require_header=true (e.g. > 3.0.3), allowed when false
        let legacy_manifest =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  Singularity-setup.exe\n";
        assert!(verify_sha256sums_release_binding(
            legacy_manifest,
            "v99.0.0",
            "3.0.3",
            false,
            true
        )
        .is_err());
        assert!(verify_sha256sums_release_binding(
            legacy_manifest,
            "v3.0.3",
            "3.0.3",
            true,
            false
        )
        .is_ok());
    }

    #[test]
    fn test_update_redirect_revalidation_and_hop_limit() {
        // Allowed GitHub -> release-assets HTTPS redirect and relative redirect
        let next = validate_and_resolve_update_redirect(
            "https://github.com/MyMasha/Singularity/releases/download/v3.0.4/Singularity-setup.exe",
            "https://release-assets.githubusercontent.com/github-production-release-asset/123",
        )
        .expect("allowed release-assets redirect");
        assert_eq!(
            next,
            "https://release-assets.githubusercontent.com/github-production-release-asset/123"
        );

        let rel = validate_and_resolve_update_redirect(
            "https://github.com/MyMasha/Singularity/releases/latest",
            "/MyMasha/Singularity/releases/tag/v3.0.4",
        )
        .expect("allowed relative same-host HTTPS redirect");
        assert_eq!(
            rel,
            "https://github.com/MyMasha/Singularity/releases/tag/v3.0.4"
        );

        // Disallowed redirect targets MUST be rejected
        for bad_loc in [
            "http://objects.githubusercontent.com/downgrade",
            "https://objects.githubusercontent.com:8443/non-default-port",
            "https://evil.attacker.test/payload.exe",
            "https://raw.githubusercontent.com/MyMasha/Singularity/main/x",
            "file:///etc/passwd",
            "//attacker.example/setup.exe",
            "https://github.com/bad\r\nheader",
        ] {
            assert!(
                validate_and_resolve_update_redirect(
                    "https://github.com/MyMasha/Singularity/releases/latest",
                    bad_loc
                )
                .is_err(),
                "must reject redirect Location '{}'",
                bad_loc
            );
        }

        // Exactly 5 allowed hops succeed
        let mut hops = 0usize;
        let final_url = resolve_allowed_redirect_chain(
            "https://github.com/MyMasha/Singularity/releases/latest",
            |_| {
                if hops < MAX_UPDATE_REDIRECTS {
                    hops += 1;
                    Ok(Some(format!(
                        "https://objects.githubusercontent.com/hop/{hops}"
                    )))
                } else {
                    Ok(None)
                }
            },
        )
        .expect("5 hops must succeed");
        assert_eq!(final_url, "https://objects.githubusercontent.com/hop/5");

        // 6th hop exceeds MAX_UPDATE_REDIRECTS and fails
        let mut hops_too_many = 0usize;
        let err_too_many = resolve_allowed_redirect_chain(
            "https://github.com/MyMasha/Singularity/releases/latest",
            |_| {
                hops_too_many += 1;
                Ok(Some(format!(
                    "https://objects.githubusercontent.com/hop/{hops_too_many}"
                )))
            },
        );
        assert!(err_too_many.is_err());

        // Mid-chain redirect to untrusted host fails immediately
        let mut step = 0usize;
        let err_evil = resolve_allowed_redirect_chain(
            "https://github.com/MyMasha/Singularity/releases/latest",
            |_| {
                step += 1;
                if step == 1 {
                    Ok(Some(
                        "https://objects.githubusercontent.com/step1".to_string(),
                    ))
                } else {
                    Ok(Some("https://attacker.example/evil.exe".to_string()))
                }
            },
        );
        assert!(err_evil.is_err());

        // Curl status & redirect trailer parsing
        let (body, code, redir) =
            parse_curl_status_and_redirect(b"{\"tag_name\":\"v3.0.4\"}\n200\n").unwrap();
        assert_eq!(body, b"{\"tag_name\":\"v3.0.4\"}");
        assert_eq!(code, 200);
        assert_eq!(redir, "");

        let (body2, code2, redir2) = parse_curl_status_and_redirect(
            b"\n302\nhttps://release-assets.githubusercontent.com/asset.bin",
        )
        .unwrap();
        assert!(body2.is_empty());
        assert_eq!(code2, 302);
        assert_eq!(
            redir2,
            "https://release-assets.githubusercontent.com/asset.bin"
        );
        assert!(parse_curl_status_and_redirect(b"no-trailer").is_err());
    }

    #[test]
    fn test_register_and_run_pre_update_flush_hook() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let hits_clone = std::sync::Arc::clone(&hits);
        register_pre_update_flush_hook(Box::new(move || {
            hits_clone.fetch_add(1, Ordering::SeqCst);
        }));
        run_pre_update_flush_hook();
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_windows_uninstall_cleanup_waits_for_pid_and_spawns_after_messagebox() {
        // 1. Cleanup PowerShell script waits for parent uninstaller PID instead of a fixed 2s race
        assert!(
            PS_CLEANUP_SCRIPT.contains("$env:SINGULARITY_UNINSTALL_PID"),
            "PS_CLEANUP_SCRIPT must inspect SINGULARITY_UNINSTALL_PID"
        );
        assert!(
            PS_CLEANUP_SCRIPT.contains(
                "Wait-Process -Id ([int]$env:SINGULARITY_UNINSTALL_PID) -Timeout 30 -ErrorAction SilentlyContinue"
            ),
            "PS_CLEANUP_SCRIPT must wait for parent PID exit via Wait-Process"
        );
        assert!(
            PS_CLEANUP_SCRIPT.contains("Start-Sleep -Milliseconds 300"),
            "PS_CLEANUP_SCRIPT should sleep briefly after parent process exit"
        );
        assert!(
            !PS_CLEANUP_SCRIPT.contains("Start-Sleep -Seconds 2"),
            "PS_CLEANUP_SCRIPT must not rely on a blind 2s sleep"
        );
        // Existing exact-allowlist & reparse-point safety guards remain intact
        assert!(PS_CLEANUP_SCRIPT.contains("$env:SINGULARITY_DEL_DIR"));
        assert!(PS_CLEANUP_SCRIPT.contains("singularity.exe"));
        assert!(PS_CLEANUP_SCRIPT.contains("ReparsePoint"));

        // Keep Rust allowlist and embedded PowerShell cleanup array strictly synchronized (incl. DXC DLLs)
        let (_, ps_rest) = PS_CLEANUP_SCRIPT
            .split_once("$allowedFiles = @(")
            .expect("PS_CLEANUP_SCRIPT must define $allowedFiles");
        let (ps_body, _) = ps_rest
            .split_once(')')
            .expect("PS_CLEANUP_SCRIPT $allowedFiles array must close with ')'");
        let ps_entries: Vec<&str> = ps_body
            .lines()
            .filter_map(|line| {
                line.trim()
                    .trim_end_matches(',')
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
            })
            .collect();
        assert_eq!(
            ps_entries.as_slice(),
            UNINSTALL_ALLOWED_EXACT_FILES,
            "PS_CLEANUP_SCRIPT $allowedFiles must match UNINSTALL_ALLOWED_EXACT_FILES exactly"
        );
        assert!(UNINSTALL_ALLOWED_EXACT_FILES.contains(&"dxcompiler.dll"));
        assert!(UNINSTALL_ALLOWED_EXACT_FILES.contains(&"dxil.dll"));

        // 2. Final interactive MessageBoxW MUST run BEFORE spawning powershell.exe with SINGULARITY_UNINSTALL_PID
        let src = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("src/updater.rs"),
        )
        .expect("read src/updater.rs");
        let fn_start = src
            .find("pub fn execute_uninstall_with_mode(")
            .expect("execute_uninstall_with_mode definition");
        let fn_end = src[fn_start..]
            .find("#[cfg(test)]")
            .map(|off| fn_start + off)
            .expect("end of execute_uninstall_with_mode");
        let fn_body = &src[fn_start..fn_end];

        let msgbox_pos = fn_body
            .find("{} has been uninstalled successfully.")
            .expect("final uninstall confirmation MessageBoxW");
        let ps_spawn_pos = fn_body
            .find("Command::new(system_powershell_path())")
            .expect("PowerShell cleanup spawn");
        let pid_env_pos = fn_body
            .find("\"SINGULARITY_UNINSTALL_PID\"")
            .expect("SINGULARITY_UNINSTALL_PID env var");

        assert!(
            msgbox_pos < ps_spawn_pos,
            "interactive uninstall confirmation MessageBoxW must precede spawning powershell.exe"
        );
        assert!(
            ps_spawn_pos < pid_env_pos,
            "PowerShell cleanup command must pass SINGULARITY_UNINSTALL_PID"
        );
    }
}
