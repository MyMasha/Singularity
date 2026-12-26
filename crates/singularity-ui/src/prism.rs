//! Native Prism Download Manager (`FortoGraphy/prism-download-manager`) Integration.
//!
//! Provides zero-dependency, fail-closed native installation and loopback IPC handoff to
//! Prism Download Manager (MIT licensed, up to 32 parallel segments per download):
//! - Fetches the latest official release directly from `https://github.com/FortoGraphy/prism-download-manager`
//!   under a strict GitHub HTTPS host allowlist (zero embedded credentials, zero subprocess curls).
//! - Verifies mandatory SHA-256 checksums against the release's `SHA256SUMS.txt` in constant time
//!   before extracting a single byte (zip-slip hardened, preserving user `data/` across upgrades).
//! - Detects both Singularity-managed portable installs (`%APPDATA%\.singularity\tools\prism\`)
//!   and pre-existing system Prism installations (`%APPDATA%\Prism\ipc.json`).
//! - Authenticates every loopback IPC handoff against `127.0.0.1:<port>` by first issuing a fresh
//!   256-bit `X-Prism-Challenge` on `GET /v1/health` and verifying Prism's HMAC-SHA256 `proof`
//!   (`prism-ipc-health-v1:<challenge>`) in constant time before transmitting the bearer token or
//!   session cookies (mitigating `GHSA-p4jr-mgjh-7vfr` port-reuse hijacking).

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read, Seek, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

pub const PRISM_REPO_URL: &str = "https://github.com/FortoGraphy/prism-download-manager";
pub const PRISM_RELEASES_API_URL: &str =
    "https://api.github.com/repos/FortoGraphy/prism-download-manager/releases/latest";

/// Strict HTTPS host allowlist for Prism GitHub metadata and portable release downloads.
pub const PRISM_ALLOWED_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

#[cfg(target_os = "windows")]
const PRISM_USER_AGENT: &str = concat!("SingularityBrowser/", env!("CARGO_PKG_VERSION"));
#[cfg(target_os = "windows")]
const MAX_PRISM_REDIRECTS: usize = 5;
#[cfg(target_os = "windows")]
const MAX_RELEASE_JSON_BYTES: usize = 512 * 1024;
#[cfg(target_os = "windows")]
const MAX_SHA256SUMS_BYTES: usize = 128 * 1024;
#[cfg(target_os = "windows")]
const MAX_SIG_BYTES: usize = 64 * 1024;
#[cfg(target_os = "windows")]
const MAX_PORTABLE_ZIP_BYTES: usize = 96 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 512;
const MAX_ZIP_SINGLE_FILE_BYTES: u64 = 96 * 1024 * 1024;
const MAX_ZIP_TOTAL_EXTRACTED_BYTES: u64 = 180 * 1024 * 1024;
const MAX_IPC_JSON_BYTES: usize = 16 * 1024;
const MAX_HTTP_RESPONSE_BYTES: usize = 512 * 1024;

/// Loopback IPC descriptor written by Prism (`data/ipc.json` in portable mode or `ipc.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrismIpcInfo {
    pub port: u16,
    pub token: String,
    pub pid: u32,
    pub version: String,
    #[serde(default)]
    pub challenge: bool,
}

/// Persisted metadata written alongside Singularity's managed Prism portable installation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrismManagedMeta {
    pub version: String,
    pub asset_name: String,
    pub sha256: String,
    pub installed_at_unix: u64,
}

/// Detected Prism installation (either Singularity-managed portable or system-installed).
#[derive(Debug, Clone)]
pub struct DetectedPrism {
    pub source: &'static str,
    pub exe_path: Option<PathBuf>,
    pub ipc_path: PathBuf,
    pub installed_version: Option<String>,
    pub ipc_info: Option<PrismIpcInfo>,
}

/// Live UI-facing status snapshot for Settings, Downloads popover, and API routes.
#[derive(Debug, Clone, Serialize)]
pub struct PrismStatusSnapshot {
    pub enabled: bool,
    pub installed: bool,
    pub running: bool,
    pub source: String,
    pub installed_version: Option<String>,
    pub latest_version: Option<String>,
    pub exe_path: Option<String>,
    pub installing: bool,
    pub progress_pct: u8,
    pub stage: String,
    pub last_error: Option<String>,
    pub repo_url: &'static str,
    pub platform_supported: bool,
}

/// Download handoff payload sent to Prism over `POST /v1/message` (`type: "download"`).
#[derive(Debug, Clone)]
pub struct PrismDownloadRequest {
    pub url: String,
    pub final_url: Option<String>,
    pub filename: Option<String>,
    pub mime: Option<String>,
    pub referrer: Option<String>,
    pub page_url: Option<String>,
    pub cookies: Option<String>,
    pub user_agent: Option<String>,
    pub file_size: Option<u64>,
    pub deadline_ms: Option<i64>,
}

/// Result of attempting to hand off a browser download to Prism.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrismHandoffOutcome {
    pub accepted: bool,
    pub download_id: Option<String>,
    pub reason: Option<String>,
}

/// Resolved GitHub release assets for Prism portable Windows installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrismReleaseAssets {
    pub version: String,
    pub portable_asset_name: String,
    pub portable_download_url: String,
    pub sha256sums_url: String,
    pub sha256sums_sig_url: Option<String>,
}

/// Resolves the pinned Ed25519 signing public key for Prism release verification from
/// `option_env!("SINGULARITY_PRISM_RELEASE_SIGNING_PUBKEY_HEX")`.
pub fn resolve_prism_signing_pubkey_hex() -> Option<&'static str> {
    let candidate = option_env!("SINGULARITY_PRISM_RELEASE_SIGNING_PUBKEY_HEX")
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    if crate::updater::is_valid_ed25519_pubkey_hex(candidate) {
        Some(candidate)
    } else {
        None
    }
}

/// Enforces fail-closed Ed25519 release signature verification for Prism downloads:
/// - Release builds (`#[cfg(not(debug_assertions))]`) ALWAYS refuse unsigned Prism downloads
///   unless `SINGULARITY_PRISM_RELEASE_SIGNING_PUBKEY_HEX` is configured at build time.
/// - Debug/test builds also fail closed unless `allow_unsigned_debug_opt_out` is explicitly enabled
///   via `SINGULARITY_ALLOW_UNSIGNED_PRISM_DEV=1`.
pub fn resolve_mandatory_prism_signing_pubkey(
    configured_pubkey: Option<&str>,
    allow_unsigned_debug_opt_out: bool,
) -> Result<Option<String>, String> {
    if let Some(pk) = configured_pubkey {
        let trimmed = pk.trim();
        if !trimmed.is_empty() {
            if crate::updater::is_valid_ed25519_pubkey_hex(trimmed) {
                return Ok(Some(trimmed.to_string()));
            }
            return Err(
                "Invalid Prism Ed25519 release signing public key (expected 64 valid hex chars)."
                    .into(),
            );
        }
    }

    #[cfg(not(debug_assertions))]
    {
        let _ = allow_unsigned_debug_opt_out;
        Err(
            "Unsigned Prism binary downloads are forbidden in release builds: no pinned Ed25519 release signing public key (SINGULARITY_PRISM_RELEASE_SIGNING_PUBKEY_HEX) is configured."
                .into(),
        )
    }

    #[cfg(debug_assertions)]
    {
        if allow_unsigned_debug_opt_out {
            Ok(None)
        } else {
            Err(
                "Prism download refused: no pinned Ed25519 release signing public key is configured (set SINGULARITY_PRISM_RELEASE_SIGNING_PUBKEY_HEX at build time, or opt out in debug builds with SINGULARITY_ALLOW_UNSIGNED_PRISM_DEV=1)."
                    .into(),
            )
        }
    }
}

#[derive(Debug, Clone, Default)]
struct PrismInstallTracker {
    installing: bool,
    progress_pct: u8,
    stage: String,
    latest_version: Option<String>,
    last_error: Option<String>,
}

static PRISM_INSTALL_LOCK: AtomicBool = AtomicBool::new(false);
static PRISM_AUTO_BOOTSTRAPPED: AtomicBool = AtomicBool::new(false);

const PRISM_HEALTH_CACHE_TTL: Duration = Duration::from_secs(20);

#[derive(Debug, Clone)]
struct CachedPrismHealth {
    updated_at: Option<Instant>,
    ipc_mtime: Option<SystemTime>,
    in_flight: bool,
    installed: bool,
    running: bool,
    source: String,
    installed_version: Option<String>,
    exe_path: Option<String>,
}

fn ipc_file_mtime(roaming_root: &Path) -> Option<SystemTime> {
    std::fs::metadata(managed_prism_ipc_path(roaming_root))
        .and_then(|m| m.modified())
        .ok()
}

/// Fast Win32 PID liveness check so stale `ipc.json` files fail in <1 ms instead of waiting
/// 800-1600 ms for a TCP loopback connect timeout.
#[cfg(target_os = "windows")]
fn is_prism_ipc_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut core::ffi::c_void;
        fn GetExitCodeProcess(
            h_process: *mut core::ffi::c_void,
            lp_exit_code: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
    }
    // SAFETY: `OpenProcess` returns null on failure; valid handles are closed once after query.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        let _ = CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE
    }
}

#[cfg(not(target_os = "windows"))]
fn is_prism_ipc_pid_alive(pid: u32) -> bool {
    pid != 0
}

fn health_cache() -> &'static Mutex<HashMap<PathBuf, CachedPrismHealth>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedPrismHealth>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn invalidate_prism_health_cache(roaming_root: &Path) {
    if let Ok(mut map) = health_cache().lock() {
        map.remove(roaming_root);
    }
}

fn install_tracker() -> &'static Mutex<PrismInstallTracker> {
    static TRACKER: OnceLock<Mutex<PrismInstallTracker>> = OnceLock::new();
    TRACKER.get_or_init(|| {
        Mutex::new(PrismInstallTracker {
            installing: false,
            progress_pct: 0,
            stage: "idle".to_string(),
            latest_version: None,
            last_error: None,
        })
    })
}

fn update_tracker<F: FnOnce(&mut PrismInstallTracker)>(f: F) {
    if let Ok(mut guard) = install_tracker().lock() {
        f(&mut guard);
    }
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Returns the managed portable Prism install directory inside Singularity's roaming profile.
pub fn managed_prism_dir(roaming_root: &Path) -> PathBuf {
    roaming_root.join("tools").join("prism")
}

/// Returns the managed `prism.exe` (or `prism` on non-Windows) path.
pub fn managed_prism_exe_path(roaming_root: &Path) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        managed_prism_dir(roaming_root).join("prism.exe")
    }
    #[cfg(not(target_os = "windows"))]
    {
        managed_prism_dir(roaming_root).join("prism")
    }
}

/// Returns the managed portable IPC descriptor path (`<prism_dir>/data/ipc.json`).
pub fn managed_prism_ipc_path(roaming_root: &Path) -> PathBuf {
    managed_prism_dir(roaming_root).join("data").join("ipc.json")
}

fn managed_prism_meta_path(roaming_root: &Path) -> PathBuf {
    managed_prism_dir(roaming_root).join("singularity-prism-meta.json")
}

/// Validates that `url` uses HTTPS on port 443 and targets one of `PRISM_ALLOWED_HOSTS`.
pub fn is_allowed_prism_https_url(url: &str) -> bool {
    let Ok(parsed) = crate::winhttp_client::parse_http_url_parts(url) else {
        return false;
    };
    if !parsed.is_https || parsed.port != 443 {
        return false;
    }
    PRISM_ALLOWED_HOSTS
        .iter()
        .any(|allowed| parsed.host.eq_ignore_ascii_case(allowed))
}

/// Returns `true` strictly for public `http://` or `https://` URLs safe to hand off to Prism
/// (rejects `blob:`, `data:`, `file:`, `chrome-extension:`, and local loopback IPC endpoints).
pub fn is_prism_interceptable_url(url: &str) -> bool {
    let Ok(parsed) = crate::winhttp_client::parse_http_url_parts(url) else {
        return false;
    };
    let host_lower = parsed.host.to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower == "127.0.0.1"
        || host_lower == "::1"
        || host_lower == "0.0.0.0"
    {
        return false;
    }
    if let Ok(ip) = host_lower.parse::<std::net::IpAddr>() {
        if ip.is_loopback() || ip.is_unspecified() {
            return false;
        }
    }
    true
}

/// Computes RFC 2104 HMAC-SHA256 using pure `sha2::Sha256` (zero extra crate dependencies).
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > block.len() {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner_digest);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

/// Computes Prism's anti-hijack health proof (`hex(HMAC-SHA256(token, "prism-ipc-health-v1:<challenge>"))`).
pub fn prism_health_proof(token: &str, challenge: &str) -> String {
    let payload = format!("prism-ipc-health-v1:{challenge}");
    hex::encode(hmac_sha256(token.as_bytes(), payload.as_bytes()))
}

/// Verifies a received Prism health proof against `expected_token` + `challenge` in constant time.
pub fn verify_health_proof(expected_token: &str, challenge: &str, received_proof: &str) -> bool {
    let received_trimmed = received_proof.trim();
    if received_trimmed.len() != 64 || !received_trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let expected_hex = prism_health_proof(expected_token, challenge);
    let received_lower = received_trimmed.to_ascii_lowercase();
    expected_hex
        .as_bytes()
        .ct_eq(received_lower.as_bytes())
        .into()
}

/// Parses a `SHA256SUMS.txt` manifest and extracts the exact 64-hex SHA-256 digest for `asset_name`.
/// Fails closed (returns `None`) on malformed entries or conflicting duplicate entries.
pub fn parse_sha256sums_for_asset(sums_text: &str, asset_name: &str) -> Option<String> {
    let target = asset_name.trim();
    if target.is_empty() {
        return None;
    }
    let mut found: Option<String> = None;
    for raw_line in sums_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let raw_file = parts.next()?;
        if parts.next().is_some() {
            continue;
        }
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let clean_file = raw_file
            .trim_start_matches('*')
            .trim_start_matches("./")
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("");
        if clean_file.eq_ignore_ascii_case(target) {
            let lower_hash = hash.to_ascii_lowercase();
            if let Some(ref prev) = found {
                if prev != &lower_hash {
                    return None;
                }
            } else {
                found = Some(lower_hash);
            }
        }
    }
    found
}

/// Verifies `bytes` against an expected 64-hex SHA-256 digest using constant-time equality.
pub fn verify_bytes_sha256(bytes: &[u8], expected_hex: &str) -> bool {
    let trimmed = expected_hex.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let actual_hex = hex::encode(Sha256::digest(bytes));
    let expected_lower = trimmed.to_ascii_lowercase();
    actual_hex
        .as_bytes()
        .ct_eq(expected_lower.as_bytes())
        .into()
}

/// Parses GitHub's `/releases/latest` JSON payload for `FortoGraphy/prism-download-manager`
/// and resolves the Windows x64 portable ZIP asset + `SHA256SUMS.txt`, strictly checking
/// `PRISM_ALLOWED_HOSTS` on every download URL.
pub fn parse_prism_release_assets(release_json: &serde_json::Value) -> Result<PrismReleaseAssets, String> {
    let tag = release_json
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .ok_or_else(|| "GitHub release JSON missing valid tag_name".to_string())?;
    let version = tag.trim_start_matches(['v', 'V']).to_string();
    let assets = release_json
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "GitHub release JSON missing assets array".to_string())?;

    let mut portable: Option<(String, String)> = None;
    let mut sums_url: Option<String> = None;
    let mut sums_sig_url: Option<String> = None;

    for asset in assets {
        let Some(name) = asset.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(url) = asset.get("browser_download_url").and_then(|v| v.as_str()) else {
            continue;
        };
        if !is_allowed_prism_https_url(url) {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if lower == "sha256sums.txt" {
            sums_url = Some(url.to_string());
        } else if lower == "sha256sums.txt.sig" {
            sums_sig_url = Some(url.to_string());
        } else if lower.ends_with("-windows-x64-portable.zip")
            || (lower.starts_with("prism-")
                && lower.contains("windows")
                && lower.contains("x64")
                && lower.contains("portable")
                && lower.ends_with(".zip"))
        {
            portable = Some((name.to_string(), url.to_string()));
        }
    }

    let (portable_asset_name, portable_download_url) = portable
        .ok_or_else(|| "Prism release is missing the Windows x64 portable ZIP asset".to_string())?;
    let sha256sums_url = sums_url
        .ok_or_else(|| "Prism release is missing mandatory SHA256SUMS.txt".to_string())?;

    Ok(PrismReleaseAssets {
        version,
        portable_asset_name,
        portable_download_url,
        sha256sums_url,
        sha256sums_sig_url: sums_sig_url,
    })
}

/// Safely extracts a verified Prism portable ZIP into `dest_dir`:
/// - Rejects path traversal, absolute paths, drive prefixes, symlinks, and zip bombs.
/// - Verifies `prism.exe` exists at top level and ensures `portable.txt` is present.
/// - Preserves any existing `data/` subdirectory inside `dest_dir` across upgrades.
pub fn extract_prism_portable_zip(zip_bytes: &[u8], dest_dir: &Path) -> Result<PathBuf, String> {
    extract_prism_portable_zip_from_reader(Cursor::new(zip_bytes), dest_dir)
}

/// Streams extraction of a verified Prism portable ZIP file directly from disk without buffering
/// the entire archive in RAM.
pub fn extract_prism_portable_zip_from_file(
    zip_path: &Path,
    dest_dir: &Path,
) -> Result<PathBuf, String> {
    let file = std::fs::File::open(zip_path)
        .map_err(|e| format!("Failed opening Prism ZIP file: {e}"))?;
    let reader = std::io::BufReader::with_capacity(64 * 1024, file);
    extract_prism_portable_zip_from_reader(reader, dest_dir)
}

/// Verifies a file's SHA-256 digest in streaming 64 KiB chunks using constant-time comparison.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<bool, String> {
    let trimmed = expected_hex.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(false);
    }
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("Failed opening file for SHA-256: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Failed reading file for SHA-256: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual_hex = hex::encode(hasher.finalize());
    let expected_lower = trimmed.to_ascii_lowercase();
    Ok(actual_hex
        .as_bytes()
        .ct_eq(expected_lower.as_bytes())
        .into())
}

fn extract_prism_portable_zip_from_reader<R: Read + Seek>(
    reader: R,
    dest_dir: &Path,
) -> Result<PathBuf, String> {
    let mut archive =
        zip::ZipArchive::new(reader).map_err(|e| format!("Invalid Prism ZIP archive: {e}"))?;
    if archive.is_empty() || archive.len() > MAX_ZIP_ENTRIES {
        return Err(format!(
            "Prism ZIP archive entry count out of bounds ({})",
            archive.len()
        ));
    }

    let parent = dest_dir
        .parent()
        .ok_or_else(|| "Invalid Prism destination directory".to_string())?;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("Failed creating Prism parent directory: {e}"))?;

    let mut rand_suffix = [0u8; 8];
    OsRng.fill_bytes(&mut rand_suffix);
    let staging_dir = parent.join(format!("prism.staging-{}", hex::encode(rand_suffix)));
    std::fs::create_dir_all(&staging_dir)
        .map_err(|e| format!("Failed creating Prism staging directory: {e}"))?;

    let extract_res: Result<(), String> = (|| {
        let mut total_bytes: u64 = 0;
        let mut seen_paths: HashSet<PathBuf> = HashSet::new();

        for idx in 0..archive.len() {
            let mut entry = archive
                .by_index(idx)
                .map_err(|e| format!("Failed reading Prism ZIP entry #{idx}: {e}"))?;

            // Reject symbolic links inside portable archives.
            if let Some(mode) = entry.unix_mode() {
                if (mode & 0o170000) == 0o120000 {
                    return Err("Refused symlink entry inside Prism archive".into());
                }
            }

            let raw_name = entry.name().replace('\\', "/");
            if raw_name.starts_with('/') || raw_name.contains(':') {
                return Err(format!(
                    "Refused unsafe path inside Prism archive: {}",
                    entry.name()
                ));
            }
            let Some(enclosed) = entry.enclosed_name() else {
                return Err(format!(
                    "Refused zip-slip path inside Prism archive: {}",
                    entry.name()
                ));
            };
            if enclosed.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            }) {
                return Err(format!(
                    "Refused unsafe component inside Prism archive: {}",
                    entry.name()
                ));
            }
            if enclosed.as_os_str().is_empty() {
                continue;
            }
            // Never overwrite portable user data during extraction.
            if enclosed
                .components()
                .next()
                .is_some_and(|c| c.as_os_str().eq_ignore_ascii_case("data"))
            {
                continue;
            }

            let out_path = staging_dir.join(&enclosed);
            if entry.is_dir() {
                std::fs::create_dir_all(&out_path)
                    .map_err(|e| format!("Failed creating directory {}: {e}", enclosed.display()))?;
                continue;
            }

            if !seen_paths.insert(enclosed.clone()) {
                return Err(format!(
                    "Duplicate entry in Prism archive: {}",
                    enclosed.display()
                ));
            }

            if entry.size() > MAX_ZIP_SINGLE_FILE_BYTES {
                return Err(format!(
                    "Prism archive entry too large ({} bytes)",
                    entry.size()
                ));
            }

            if let Some(p) = out_path.parent() {
                std::fs::create_dir_all(p)
                    .map_err(|e| format!("Failed creating parent dir: {e}"))?;
            }

            let mut out_file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&out_path)
                .map_err(|e| format!("Failed creating extracted file {}: {e}", enclosed.display()))?;

            let mut buf = [0u8; 16 * 1024];
            let mut file_written: u64 = 0;
            loop {
                let n = entry
                    .read(&mut buf)
                    .map_err(|e| format!("Failed decompressing {}: {e}", enclosed.display()))?;
                if n == 0 {
                    break;
                }
                file_written = file_written.saturating_add(n as u64);
                total_bytes = total_bytes.saturating_add(n as u64);
                if file_written > MAX_ZIP_SINGLE_FILE_BYTES
                    || total_bytes > MAX_ZIP_TOTAL_EXTRACTED_BYTES
                {
                    return Err("Prism archive exceeded maximum decompressed size limit".into());
                }
                out_file
                    .write_all(&buf[..n])
                    .map_err(|e| format!("Failed writing extracted file: {e}"))?;
            }
        }

        let staged_exe = staging_dir.join("prism.exe");
        if !staged_exe.is_file() {
            return Err("Extracted Prism portable archive is missing prism.exe".into());
        }

        let portable_marker = staging_dir.join("portable.txt");
        if !portable_marker.is_file() {
            let _ = std::fs::write(
                &portable_marker,
                "Prism portable mode: settings and history are stored in the data folder next to prism.exe.\n",
            );
        }

        // Preserve existing `data/` folder across in-place upgrades.
        std::fs::create_dir_all(dest_dir)
            .map_err(|e| format!("Failed creating Prism destination dir: {e}"))?;
        copy_tree_excluding_data(&staging_dir, dest_dir)?;
        Ok(())
    })();

    let _ = std::fs::remove_dir_all(&staging_dir);
    extract_res?;

    Ok(dest_dir.join("prism.exe"))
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

fn copy_tree_excluding_data(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| format!("Failed creating {}: {e}", dst.display()))?;
    let entries = std::fs::read_dir(src)
        .map_err(|e| format!("Failed reading {}: {e}", src.display()))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("Dir entry error: {e}"))?;
        let name = entry.file_name();
        if name.eq_ignore_ascii_case("data") {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let meta = std::fs::symlink_metadata(&src_path)
            .map_err(|e| format!("Metadata error for {}: {e}", src_path.display()))?;
        if is_symlink_or_reparse(&meta) {
            return Err(format!(
                "Refused symlink or reparse point during Prism copy: {}",
                src_path.display()
            ));
        }
        if meta.is_dir() {
            copy_tree_excluding_data(&src_path, &dst_path)?;
        } else if meta.is_file() {
            if let Ok(dst_meta) = std::fs::symlink_metadata(&dst_path) {
                if is_symlink_or_reparse(&dst_meta) {
                    return Err(format!(
                        "Refused replacing symlink or reparse point at {}",
                        dst_path.display()
                    ));
                }
            }
            let mut rnd = [0u8; 16];
            OsRng.fill_bytes(&mut rnd);
            let tmp_name = format!(
                ".{}.{}.{}.sg_tmp",
                dst_path.file_name().and_then(|n| n.to_str()).unwrap_or("prism"),
                std::process::id(),
                hex::encode(rnd)
            );
            let tmp_dst = dst.join(tmp_name);
            let mut src_file = std::fs::File::open(&src_path)
                .map_err(|e| format!("Failed opening {}: {e}", src_path.display()))?;
            let open_meta = src_file
                .metadata()
                .map_err(|e| format!("Metadata error for {}: {e}", src_path.display()))?;
            if !open_meta.is_file() {
                return Err(format!("Refused non-regular file {}", src_path.display()));
            }
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut tmp_file = opts
                .open(&tmp_dst)
                .map_err(|e| format!("Failed creating temp file {}: {e}", tmp_dst.display()))?;
            if let Err(e) = std::io::copy(&mut src_file, &mut tmp_file).and_then(|_| tmp_file.sync_all()) {
                drop(tmp_file);
                let _ = std::fs::remove_file(&tmp_dst);
                return Err(format!("Failed copying {}: {e}", src_path.display()));
            }
            drop(tmp_file);
            if let Err(rename_err) = crate::common::rename_with_windows_retry(&tmp_dst, &dst_path) {
                let _ = std::fs::remove_file(&tmp_dst);
                return Err(format!(
                    "Failed replacing {} ({rename_err})",
                    dst_path.display()
                ));
            }
        }
    }
    Ok(())
}

/// Reads and parses Prism's `ipc.json` descriptor with bounded file size.
pub fn read_prism_ipc_info(ipc_path: &Path) -> Option<PrismIpcInfo> {
    let meta = std::fs::metadata(ipc_path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_IPC_JSON_BYTES as u64 {
        return None;
    }
    let bytes = std::fs::read(ipc_path).ok()?;
    let info: PrismIpcInfo = serde_json::from_slice(&bytes).ok()?;
    if info.port == 0 || info.token.trim().is_empty() {
        return None;
    }
    Some(info)
}

fn read_managed_meta(roaming_root: &Path) -> Option<PrismManagedMeta> {
    let path = managed_prism_meta_path(roaming_root);
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn system_prism_candidates() -> Vec<(Option<PathBuf>, PathBuf)> {
    let mut out = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            let ipc = PathBuf::from(&appdata).join("Prism").join("ipc.json");
            let mut exe_opt: Option<PathBuf> = None;
            if let Ok(local) = std::env::var("LOCALAPPDATA") {
                let p = PathBuf::from(&local)
                    .join("Programs")
                    .join("Prism")
                    .join("prism.exe");
                if p.is_file() {
                    exe_opt = Some(p);
                }
            }
            if exe_opt.is_none() {
                if let Ok(pf) = std::env::var("ProgramFiles") {
                    let p = PathBuf::from(&pf).join("Prism").join("prism.exe");
                    if p.is_file() {
                        exe_opt = Some(p);
                    }
                }
            }
            if exe_opt.is_some() || ipc.is_file() {
                out.push((exe_opt, ipc));
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            let ipc = PathBuf::from(xdg).join("prism").join("ipc.json");
            if ipc.is_file() {
                out.push((None, ipc));
            }
        } else if let Ok(home) = std::env::var("HOME") {
            let ipc = PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("prism")
                .join("ipc.json");
            if ipc.is_file() {
                out.push((None, ipc));
            }
        }
    }
    out
}

/// Detects an available Prism installation (preferring any live healthy instance, then
/// Singularity's managed portable install, then a system-installed Prism).
pub fn detect_prism_installation(roaming_root: &Path) -> Option<DetectedPrism> {
    let managed_exe = managed_prism_exe_path(roaming_root);
    let managed_ipc = managed_prism_ipc_path(roaming_root);
    let managed_meta = read_managed_meta(roaming_root);
    let managed_exists = managed_exe.is_file();

    let managed_live = read_prism_ipc_info(&managed_ipc)
        .filter(|info| verify_prism_health(info).unwrap_or(false));
    if let Some(live_info) = managed_live {
        let ver = Some(live_info.version.clone())
            .filter(|v| !v.is_empty())
            .or_else(|| managed_meta.map(|m| m.version));
        return Some(DetectedPrism {
            source: "managed",
            exe_path: managed_exists.then_some(managed_exe),
            ipc_path: managed_ipc,
            installed_version: ver,
            ipc_info: Some(live_info),
        });
    }

    let system_candidates = system_prism_candidates();
    for (exe_opt, ipc_path) in &system_candidates {
        if let Some(info) = read_prism_ipc_info(ipc_path) {
            if verify_prism_health(&info).unwrap_or(false) {
                let ver = (!info.version.is_empty()).then_some(info.version.clone());
                return Some(DetectedPrism {
                    source: "system",
                    exe_path: exe_opt.clone(),
                    ipc_path: ipc_path.clone(),
                    installed_version: ver,
                    ipc_info: Some(info),
                });
            }
        }
    }

    if managed_exists {
        return Some(DetectedPrism {
            source: "managed",
            exe_path: Some(managed_exe),
            ipc_path: managed_ipc,
            installed_version: managed_meta.map(|m| m.version),
            ipc_info: None,
        });
    }

    for (exe_opt, ipc_path) in system_candidates {
        if exe_opt.is_some() {
            return Some(DetectedPrism {
                source: "system",
                exe_path: exe_opt,
                ipc_path,
                installed_version: None,
                ipc_info: None,
            });
        }
    }

    None
}

/// Fast non-network check used inside `SingularityDownloadHandler::on_before_download` to decide
/// whether Prism is installed and ready to attempt an async download handoff without blocking UI.
pub fn is_prism_available_for_handoff(roaming_root: &Path) -> bool {
    if managed_prism_exe_path(roaming_root).is_file()
        || managed_prism_ipc_path(roaming_root).is_file()
    {
        return true;
    }
    !system_prism_candidates().is_empty()
}

/// Returns the current UI-ready status snapshot for Prism Download Manager without blocking
/// the caller thread on loopback TCP health probes (probes run asynchronously and cache for 5s).
pub fn get_prism_status(roaming_root: &Path, enabled: bool) -> PrismStatusSnapshot {
    let (cached_tuple, should_probe) = {
        let mut map = health_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = map
            .entry(roaming_root.to_path_buf())
            .or_insert_with(|| {
                let managed_exe = managed_prism_exe_path(roaming_root);
                let managed_exists = managed_exe.is_file();
                let (installed, source, installed_version, exe_path) = if managed_exists {
                    (
                        true,
                        "managed".to_string(),
                        read_managed_meta(roaming_root).map(|m| m.version),
                        Some(managed_exe.to_string_lossy().into_owned()),
                    )
                } else if let Some((exe_opt, _)) = system_prism_candidates().into_iter().next() {
                    (
                        true,
                        "system".to_string(),
                        None,
                        exe_opt.map(|p| p.to_string_lossy().into_owned()),
                    )
                } else {
                    (false, "none".to_string(), None, None)
                };
                CachedPrismHealth {
                    updated_at: None,
                    ipc_mtime: ipc_file_mtime(roaming_root),
                    in_flight: false,
                    installed,
                    running: false,
                    source,
                    installed_version,
                    exe_path,
                }
            });
        let cur_mtime = ipc_file_mtime(roaming_root);
        let stale = entry
            .updated_at
            .is_none_or(|t| t.elapsed() >= PRISM_HEALTH_CACHE_TTL)
            || entry.ipc_mtime != cur_mtime;
        let probe = stale && !entry.in_flight;
        if probe {
            entry.in_flight = true;
        }
        (
            (
                entry.installed,
                entry.running,
                entry.source.clone(),
                entry.installed_version.clone(),
                entry.exe_path.clone(),
            ),
            probe,
        )
    };

    if should_probe {
        let root_bg = roaming_root.to_path_buf();
        let spawn_res = std::thread::Builder::new()
            .name("sg-prism-status".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let detected = detect_prism_installation(&root_bg);
                let new_mtime = ipc_file_mtime(&root_bg);
                let (installed, running, source, installed_version, exe_path) = match detected {
                    Some(det) => {
                        let running = det.ipc_info.is_some();
                        (
                            true,
                            running,
                            det.source.to_string(),
                            det.installed_version,
                            det.exe_path.map(|p| p.to_string_lossy().into_owned()),
                        )
                    }
                    None => (false, false, "none".to_string(), None, None),
                };
                let mut map = health_cache()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                map.insert(
                    root_bg,
                    CachedPrismHealth {
                        updated_at: Some(Instant::now()),
                        ipc_mtime: new_mtime,
                        in_flight: false,
                        installed,
                        running,
                        source,
                        installed_version,
                        exe_path,
                    },
                );
            });
        if spawn_res.is_err() {
            let mut map = health_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = map.get_mut(roaming_root) {
                entry.in_flight = false;
            }
        }
    }

    let (installed, running, source, installed_version, exe_path) = cached_tuple;

    let tracker = install_tracker()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    PrismStatusSnapshot {
        enabled,
        installed,
        running,
        source,
        installed_version,
        latest_version: tracker.latest_version,
        exe_path,
        installing: tracker.installing,
        progress_pct: tracker.progress_pct,
        stage: if tracker.stage.is_empty() {
            if installed {
                "ready".to_string()
            } else {
                "idle".to_string()
            }
        } else {
            tracker.stage
        },
        last_error: tracker.last_error,
        repo_url: PRISM_REPO_URL,
        platform_supported: cfg!(target_os = "windows"),
    }
}

/// Minimal strict HTTP/1.1 loopback request helper (`127.0.0.1:<port>` only).
#[allow(clippy::too_many_arguments)]
fn loopback_http_json_on_stream(
    stream: &mut TcpStream,
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    keep_alive: bool,
    read_timeout: Duration,
) -> Result<(u16, serde_json::Value, bool), String> {
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_read_timeout(Some(read_timeout));

    let body_bytes = body.unwrap_or(&[]);
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: {conn_hdr}\r\n"
    );
    for (k, v) in headers {
        if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
            return Err("Invalid control characters in IPC header".into());
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");

    let mut wire = Vec::with_capacity(req.len() + body_bytes.len());
    wire.extend_from_slice(req.as_bytes());
    wire.extend_from_slice(body_bytes);
    stream
        .write_all(&wire)
        .map_err(|e| format!("Prism IPC write request failed: {e}"))?;
    let _ = stream.flush();

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut hdr_end_opt: Option<usize> = None;
    let mut content_len_opt: Option<usize> = None;
    let mut is_chunked = false;
    let mut server_close = false;
    let mut status_code: u16 = 0;

    loop {
        if let Some(hdr_end) = hdr_end_opt {
            if let Some(cl) = content_len_opt {
                if raw.len() >= hdr_end + 4 + cl {
                    break;
                }
            } else if is_chunked && raw[hdr_end + 4..].ends_with(b"0\r\n\r\n") {
                break;
            }
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > MAX_HTTP_RESPONSE_BYTES {
                    return Err("Prism IPC response exceeded maximum size".into());
                }
                raw.extend_from_slice(&buf[..n]);
                if hdr_end_opt.is_none() {
                    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header_str = std::str::from_utf8(&raw[..hdr_end])
                            .map_err(|_| "Non-UTF8 Prism IPC HTTP headers".to_string())?;
                        let mut lines = header_str.lines();
                        let status_line = lines
                            .next()
                            .ok_or_else(|| "Empty Prism IPC HTTP status line".to_string())?;
                        status_code = status_line
                            .split_whitespace()
                            .nth(1)
                            .and_then(|s| s.parse().ok())
                            .ok_or_else(|| {
                                format!("Unparseable Prism IPC status line: {status_line}")
                            })?;
                        for line in lines {
                            if let Some((k, v)) = line.split_once(':') {
                                let kl = k.trim();
                                if kl.eq_ignore_ascii_case("transfer-encoding")
                                    && v.to_ascii_lowercase().contains("chunked")
                                {
                                    is_chunked = true;
                                } else if kl.eq_ignore_ascii_case("content-length") {
                                    content_len_opt = v.trim().parse::<usize>().ok();
                                } else if kl.eq_ignore_ascii_case("connection")
                                    && v.to_ascii_lowercase().contains("close")
                                {
                                    server_close = true;
                                }
                            }
                        }
                        hdr_end_opt = Some(hdr_end);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("Prism IPC read failed: {e}")),
        }
    }

    let hdr_end =
        hdr_end_opt.ok_or_else(|| "Malformed Prism IPC HTTP response".to_string())?;
    let raw_body = if let Some(cl) = content_len_opt {
        let end = (hdr_end + 4 + cl).min(raw.len());
        &raw[hdr_end + 4..end]
    } else {
        &raw[hdr_end + 4..]
    };
    let decoded_body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    let json: serde_json::Value = serde_json::from_slice(&decoded_body)
        .map_err(|e| format!("Invalid Prism IPC JSON body: {e}"))?;
    let can_reuse = keep_alive && !server_close && (content_len_opt.is_some() || is_chunked);
    Ok((status_code, json, can_reuse))
}

fn loopback_http_json(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    read_timeout: Duration,
) -> Result<(u16, serde_json::Value), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(800))
        .map_err(|e| format!("Prism IPC connect failed: {e}"))?;
    let (status, json, _) =
        loopback_http_json_on_stream(&mut stream, port, method, path, headers, body, false, read_timeout)?;
    Ok((status, json))
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err("Malformed chunked Prism IPC body".into());
        };
        let size_line = std::str::from_utf8(&input[..pos])
            .map_err(|_| "Non-UTF8 chunk header".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_line, 16)
            .map_err(|_| "Invalid hex chunk size".to_string())?;
        input = &input[pos + 2..];
        if chunk_len == 0 {
            break;
        }
        if input.len() < chunk_len + 2 {
            return Err("Truncated chunked Prism IPC body".into());
        }
        if out.len().saturating_add(chunk_len) > MAX_HTTP_RESPONSE_BYTES {
            return Err("Chunked Prism IPC body exceeded limit".into());
        }
        out.extend_from_slice(&input[..chunk_len]);
        input = &input[chunk_len + 2..];
    }
    Ok(out)
}

/// Verifies that the loopback server at `127.0.0.1:<info.port>` is genuinely Prism holding
/// `info.token` via `GET /v1/health` + mandatory random 256-bit `X-Prism-Challenge` HMAC proof.
/// Fails closed if `info.challenge` is false or the proof is missing/invalid (mitigating
/// `GHSA-p4jr-mgjh-7vfr` port-reuse hijacking against older/stale `ipc.json` files).
pub fn verify_prism_health(info: &PrismIpcInfo) -> Result<bool, String> {
    if !info.challenge {
        return Ok(false);
    }
    if info.pid != 0 && !is_prism_ipc_pid_alive(info.pid) {
        return Ok(false);
    }
    let mut challenge_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut challenge_bytes);
    let challenge = hex::encode(challenge_bytes);

    let (status, body) = loopback_http_json(
        info.port,
        "GET",
        "/v1/health",
        &[("X-Prism-Challenge", challenge.as_str())],
        None,
        Duration::from_millis(1200),
    )?;
    if status != 200 {
        return Ok(false);
    }
    let ok = body.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    let app = body.get("app").and_then(|v| v.as_str()).unwrap_or("");
    if !ok || app != "prism" {
        return Ok(false);
    }
    let Some(proof) = body.get("proof").and_then(|v| v.as_str()) else {
        return Ok(false);
    };
    Ok(verify_health_proof(&info.token, &challenge, proof))
}

/// Sends an authenticated message to Prism over `POST /v1/message`, strictly verifying
/// `GET /v1/health` HMAC challenge proof AND sending `POST /v1/message` on the SAME verified
/// HTTP/1.1 keep-alive socket for every attempt (never retrying on an unverified socket).
pub fn send_prism_ipc_message(
    info: &PrismIpcInfo,
    payload: &serde_json::Value,
    read_timeout: Duration,
) -> Result<serde_json::Value, String> {
    if !info.challenge || (info.pid != 0 && !is_prism_ipc_pid_alive(info.pid)) {
        return Err("Prism IPC health challenge verification failed".into());
    }
    let body_bytes =
        serde_json::to_vec(payload).map_err(|e| format!("Failed serializing Prism message: {e}"))?;
    let auth_header = format!("Bearer {}", info.token);
    let headers = [
        ("Authorization", auth_header.as_str()),
        ("Content-Type", "application/json"),
    ];
    let addr = SocketAddr::from(([127, 0, 0, 1], info.port));
    let mut last_err = String::from("Prism IPC health challenge verification failed");

    for attempt in 0..2 {
        let mut challenge_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut challenge_bytes);
        let challenge = hex::encode(challenge_bytes);

        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(800))
            .map_err(|e| format!("Prism IPC connect failed: {e}"))?;
        let (h_status, h_body, can_reuse) = loopback_http_json_on_stream(
            &mut stream,
            info.port,
            "GET",
            "/v1/health",
            &[("X-Prism-Challenge", challenge.as_str())],
            None,
            true,
            Duration::from_millis(1200),
        )?;
        let health_ok = h_status == 200
            && h_body.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)
            && h_body.get("app").and_then(|v| v.as_str()).unwrap_or("") == "prism"
            && h_body
                .get("proof")
                .and_then(|v| v.as_str())
                .is_some_and(|proof| verify_health_proof(&info.token, &challenge, proof));
        if !health_ok {
            return Err("Prism IPC health challenge verification failed".into());
        }
        if !can_reuse {
            return Err(
                "Prism IPC server closed connection after health challenge; refusing unverified POST retry"
                    .into(),
            );
        }

        match loopback_http_json_on_stream(
            &mut stream,
            info.port,
            "POST",
            "/v1/message",
            &headers,
            Some(&body_bytes),
            false,
            read_timeout,
        ) {
            Ok((status, resp, _)) => {
                if status != 200 {
                    return Err(format!("Prism IPC returned HTTP status {status}"));
                }
                return Ok(resp);
            }
            Err(err) => {
                last_err = err;
                if attempt == 0 {
                    continue;
                }
            }
        }
    }
    Err(last_err)
}

fn spawn_prism_process(exe_path: &Path, background: bool) -> Result<(), String> {
    let mut cmd = Command::new(exe_path);
    if background {
        cmd.arg("--background");
    }
    if let Some(dir) = exe_path.parent() {
        cmd.current_dir(dir);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NEW_PROCESS_GROUP keeps Prism independent of browser signals without suppressing its GUI window.
        cmd.creation_flags(0x0000_0200);
    }
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed launching Prism ({}): {e}", exe_path.display()))
}

fn ensure_prism_running(det: &DetectedPrism, timeout: Duration) -> Result<PrismIpcInfo, String> {
    if let Some(ref info) = det.ipc_info {
        return Ok(info.clone());
    }
    if let Some(info) = read_prism_ipc_info(&det.ipc_path) {
        if verify_prism_health(&info).unwrap_or(false) {
            return Ok(info);
        }
    }
    let Some(ref exe_path) = det.exe_path else {
        return Err("Prism is not running and executable path is unavailable".into());
    };
    spawn_prism_process(exe_path, true)?;

    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(120));
        if let Some(info) = read_prism_ipc_info(&det.ipc_path) {
            if verify_prism_health(&info).unwrap_or(false) {
                return Ok(info);
            }
        }
    }
    Err("Timed out waiting for Prism loopback IPC server".into())
}

/// Brings Prism's main UI window to the foreground (or launches Prism directly if not running).
pub fn open_prism_ui(roaming_root: &Path) -> Result<String, String> {
    invalidate_prism_health_cache(roaming_root);
    let Some(det) = detect_prism_installation(roaming_root) else {
        return Err("Prism Download Manager is not installed yet.".into());
    };
    if let Some(info) = det.ipc_info.clone().or_else(|| {
        read_prism_ipc_info(&det.ipc_path).filter(|i| verify_prism_health(i).unwrap_or(false))
    }) {
        let resp = send_prism_ipc_message(
            &info,
            &serde_json::json!({ "type": "show" }),
            Duration::from_millis(2500),
        )?;
        if resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
            return Ok("Prism window focused".into());
        }
    }
    let Some(ref exe_path) = det.exe_path else {
        return Err("Prism executable was not found.".into());
    };
    spawn_prism_process(exe_path, false)?;
    Ok("Prism launched".into())
}

/// Sends a download request to a specific verified `PrismIpcInfo` endpoint (also used directly in unit tests).
pub fn send_download_request_to_ipc(
    info: &PrismIpcInfo,
    req: &PrismDownloadRequest,
) -> Result<PrismHandoffOutcome, String> {
    if !is_prism_interceptable_url(&req.url) {
        return Ok(PrismHandoffOutcome {
            accepted: false,
            download_id: None,
            reason: Some("unsupported_url".into()),
        });
    }
    let mut msg = serde_json::json!({
        "type": "download",
        "url": req.url,
    });
    if let Some(ref fu) = req.final_url {
        if is_prism_interceptable_url(fu) {
            msg["finalUrl"] = serde_json::Value::String(fu.clone());
        }
    }
    if let Some(ref name) = req.filename {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            msg["filename"] = serde_json::Value::String(trimmed.to_string());
        }
    }
    if let Some(ref mime) = req.mime {
        let trimmed = mime.trim();
        if !trimmed.is_empty() {
            msg["mime"] = serde_json::Value::String(trimmed.to_string());
        }
    }
    if let Some(ref referer) = req.referrer {
        if is_prism_interceptable_url(referer) {
            msg["referrer"] = serde_json::Value::String(referer.clone());
        }
    }
    if let Some(ref page_url) = req.page_url {
        if is_prism_interceptable_url(page_url) {
            msg["pageUrl"] = serde_json::Value::String(page_url.clone());
        }
    }
    if let Some(ref cookies) = req.cookies {
        if !cookies.is_empty() {
            msg["cookies"] = serde_json::Value::String(cookies.clone());
        }
    }
    if let Some(ref ua) = req.user_agent {
        if !ua.trim().is_empty() {
            msg["userAgent"] = serde_json::Value::String(ua.clone());
        }
    }
    if let Some(size) = req.file_size.filter(|&s| s > 0) {
        msg["fileSize"] = serde_json::Value::from(size);
    }
    if let Some(deadline) = req.deadline_ms.filter(|&d| d > 0) {
        msg["deadline"] = serde_json::Value::from(deadline);
    }

    let resp = send_prism_ipc_message(info, &msg, Duration::from_millis(6500))?;
    let ok = resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    let accepted = ok
        && resp
            .get("accepted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    let download_id = resp
        .get("downloadId")
        .and_then(|v| v.as_str())
        .map(String::from);
    let reason = resp
        .get("reason")
        .and_then(|v| v.as_str())
        .map(String::from)
        .or_else(|| {
            resp.get("error")
                .and_then(|e| e.get("message").or(Some(e)))
                .and_then(|v| v.as_str())
                .map(String::from)
        });
    Ok(PrismHandoffOutcome {
        accepted,
        download_id,
        reason,
    })
}

/// Ensures Prism is running (launching `--background` if needed) and hands off a browser download
/// with a strict deadline so Chromium cleanly falls back if Prism declines (`browserOnly` / `late`).
pub fn handoff_download_to_prism(
    roaming_root: &Path,
    mut req: PrismDownloadRequest,
) -> PrismHandoffOutcome {
    if !is_prism_interceptable_url(&req.url) {
        return PrismHandoffOutcome {
            accepted: false,
            download_id: None,
            reason: Some("unsupported_url".into()),
        };
    }
    let Some(det) = detect_prism_installation(roaming_root) else {
        return PrismHandoffOutcome {
            accepted: false,
            download_id: None,
            reason: Some("not_installed".into()),
        };
    };
    let info = match ensure_prism_running(&det, Duration::from_millis(5500)) {
        Ok(i) => i,
        Err(err) => {
            return PrismHandoffOutcome {
                accepted: false,
                download_id: None,
                reason: Some(err),
            };
        }
    };
    if req.deadline_ms.is_none() {
        req.deadline_ms = Some(now_unix_ms().saturating_add(7_500));
    }
    invalidate_prism_health_cache(roaming_root);
    match send_download_request_to_ipc(&info, &req) {
        Ok(outcome) => outcome,
        Err(err) => PrismHandoffOutcome {
            accepted: false,
            download_id: None,
            reason: Some(err),
        },
    }
}

#[cfg(target_os = "windows")]
fn winhttp_get_prism_https_bytes(
    start_url: &str,
    extra_headers: &[(&str, &str)],
    connect_timeout_ms: i32,
    receive_timeout_ms: i32,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if !is_allowed_prism_https_url(start_url) {
        return Err("Prism URL failed strict GitHub HTTPS host allowlist.".into());
    }
    let initial = crate::winhttp_client::parse_http_url_parts(start_url)?;
    let mut current = start_url.to_string();

    for hop in 0..=MAX_PRISM_REDIRECTS {
        if !is_allowed_prism_https_url(&current) {
            return Err("Prism redirect URL failed strict GitHub HTTPS host allowlist.".into());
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
            PRISM_USER_AGENT,
            &filtered_headers,
            connect_timeout_ms,
            receive_timeout_ms,
            max_bytes,
        )?;
        if matches!(resp.status_code, 301 | 302 | 303 | 307 | 308) {
            if hop >= MAX_PRISM_REDIRECTS {
                return Err("Too many redirects while downloading Prism from GitHub.".into());
            }
            let loc = resp
                .location
                .ok_or_else(|| "GitHub redirect missing Location header.".to_string())?;
            let resolved = crate::winhttp_client::resolve_http_redirect(&current, &loc)
                .ok_or_else(|| "Invalid GitHub redirect Location header.".to_string())?;
            if !is_allowed_prism_https_url(&resolved) {
                return Err(format!("Refused Prism redirect to disallowed host: {resolved}"));
            }
            current = resolved;
            continue;
        }
        if !(200..300).contains(&resp.status_code) {
            return Err(format!(
                "GitHub returned HTTP {} while fetching Prism.",
                resp.status_code
            ));
        }
        return Ok(resp.body);
    }

    Err("Too many redirects while downloading Prism from GitHub.".into())
}

#[cfg(target_os = "windows")]
fn install_prism_from_github_blocking(roaming_root: &Path, force_update: bool) -> Result<PrismManagedMeta, String> {
    let allow_unsigned_dev =
        std::env::var("SINGULARITY_ALLOW_UNSIGNED_PRISM_DEV").as_deref() == Ok("1");
    let signing_pubkey = resolve_mandatory_prism_signing_pubkey(
        resolve_prism_signing_pubkey_hex(),
        allow_unsigned_dev,
    )?;

    update_tracker(|t| {
        t.installing = true;
        t.progress_pct = 10;
        t.stage = "checking".to_string();
        t.last_error = None;
    });

    let release_bytes = winhttp_get_prism_https_bytes(
        PRISM_RELEASES_API_URL,
        &[("Accept", "application/vnd.github+json")],
        10_000,
        20_000,
        MAX_RELEASE_JSON_BYTES,
    )?;
    let release_json: serde_json::Value = serde_json::from_slice(&release_bytes)
        .map_err(|e| format!("Invalid GitHub release metadata JSON: {e}"))?;
    let assets = parse_prism_release_assets(&release_json)?;

    update_tracker(|t| {
        t.latest_version = Some(assets.version.clone());
        t.progress_pct = 20;
    });

    if !force_update {
        if let Some(existing) = read_managed_meta(roaming_root) {
            if existing.version == assets.version && managed_prism_exe_path(roaming_root).is_file()
            {
                update_tracker(|t| {
                    t.installing = false;
                    t.progress_pct = 100;
                    t.stage = "ready".to_string();
                    t.last_error = None;
                });
                return Ok(existing);
            }
        }
    }

    update_tracker(|t| {
        t.progress_pct = 30;
        t.stage = "downloading".to_string();
    });

    let sums_bytes = winhttp_get_prism_https_bytes(
        &assets.sha256sums_url,
        &[],
        10_000,
        20_000,
        MAX_SHA256SUMS_BYTES,
    )?;
    if let Some(ref pk_hex) = signing_pubkey {
        let sig_url = assets.sha256sums_sig_url.as_deref().ok_or_else(|| {
            "Prism release is missing mandatory SHA256SUMS.txt.sig Ed25519 signature.".to_string()
        })?;
        let sig_bytes = winhttp_get_prism_https_bytes(
            sig_url,
            &[],
            10_000,
            20_000,
            MAX_SIG_BYTES,
        )?;
        let sig_str = std::str::from_utf8(&sig_bytes).map_err(|_| {
            "Prism SHA256SUMS.txt.sig is not valid UTF-8.".to_string()
        })?;
        crate::updater::verify_sha256sums_ed25519(&sums_bytes, sig_str, pk_hex)?;
    }

    let sums_text = String::from_utf8(sums_bytes)
        .map_err(|_| "Prism SHA256SUMS.txt is not valid UTF-8".to_string())?;
    let expected_sha256 = parse_sha256sums_for_asset(&sums_text, &assets.portable_asset_name)
        .ok_or_else(|| {
            format!(
                "SHA256SUMS.txt does not contain a valid digest for {}",
                assets.portable_asset_name
            )
        })?;

    update_tracker(|t| {
        t.progress_pct = 45;
    });

    let prism_dir = managed_prism_dir(roaming_root);
    std::fs::create_dir_all(&prism_dir)
        .map_err(|e| format!("Failed creating Prism directory: {e}"))?;
    let mut tmp_rnd = [0u8; 16];
    OsRng.fill_bytes(&mut tmp_rnd);
    let zip_tmp_path = prism_dir.join(format!(
        ".prism-download-{}-{}.zip.tmp",
        std::process::id(),
        hex::encode(tmp_rnd)
    ));
    let reserved = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&zip_tmp_path)
        .map_err(|e| format!("Failed allocating exclusive Prism temp file: {e}"))?;
    drop(reserved);

    struct ZipTmpGuard(PathBuf);
    impl Drop for ZipTmpGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _zip_guard = ZipTmpGuard(zip_tmp_path.clone());

    let stream_res: Result<(), String> = (|| {
        // Stream every hop straight to disk while validating PRISM_ALLOWED_HOSTS on every redirect
        // so even an HTTP 200 directly from github.com never buffers 96 MiB in RAM.
        let mut download_url = assets.portable_download_url.clone();
        for hop in 0..=MAX_PRISM_REDIRECTS {
            if !is_allowed_prism_https_url(&download_url) {
                return Err("Prism redirect URL failed strict GitHub HTTPS host allowlist.".into());
            }
            let (status_code, location) =
                crate::winhttp_client::winhttp_download_no_redirect_to_file_with_progress(
                    &download_url,
                    &zip_tmp_path,
                    PRISM_USER_AGENT,
                    &[],
                    15_000,
                    120_000,
                    MAX_PORTABLE_ZIP_BYTES,
                    |downloaded, total| {
                        if total > 0 {
                            let frac = (downloaded as f64 / total as f64).clamp(0.0, 1.0);
                            let pct = (45.0 + frac * 33.0).round() as u8;
                            update_tracker(|t| t.progress_pct = pct);
                        }
                    },
                )?;
            if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
                if hop >= MAX_PRISM_REDIRECTS {
                    return Err("Too many redirects while resolving Prism ZIP URL.".into());
                }
                let loc = location
                    .ok_or_else(|| "GitHub redirect missing Location header.".to_string())?;
                let resolved = crate::winhttp_client::resolve_http_redirect(&download_url, &loc)
                    .ok_or_else(|| "Invalid GitHub redirect Location header.".to_string())?;
                if !is_allowed_prism_https_url(&resolved) {
                    return Err(format!("Refused Prism redirect to disallowed host: {resolved}"));
                }
                download_url = resolved;
                continue;
            }
            return Ok(());
        }
        Err("Too many redirects while downloading Prism ZIP.".into())
    })();

    stream_res?;

    update_tracker(|t| {
        t.progress_pct = 78;
        t.stage = "verifying".to_string();
    });

    let sha_ok = verify_file_sha256(&zip_tmp_path, &expected_sha256)?;
    if !sha_ok {
        return Err(
            "SHA-256 verification failed for Prism portable ZIP — installation aborted.".into(),
        );
    }

    update_tracker(|t| {
        t.progress_pct = 88;
        t.stage = "extracting".to_string();
    });

    let dest_dir = managed_prism_dir(roaming_root);
    let _exe = extract_prism_portable_zip_from_file(&zip_tmp_path, &dest_dir)?;

    let meta = PrismManagedMeta {
        version: assets.version,
        asset_name: assets.portable_asset_name,
        sha256: expected_sha256,
        installed_at_unix: now_unix_secs(),
    };
    if let Ok(meta_bytes) = serde_json::to_vec_pretty(&meta) {
        let _ = std::fs::write(managed_prism_meta_path(roaming_root), meta_bytes);
    }
    invalidate_prism_health_cache(roaming_root);

    update_tracker(|t| {
        t.installing = false;
        t.progress_pct = 100;
        t.stage = "ready".to_string();
        t.last_error = None;
    });
    Ok(meta)
}

#[cfg(not(target_os = "windows"))]
fn install_prism_from_github_blocking(
    _roaming_root: &Path,
    _force_update: bool,
) -> Result<PrismManagedMeta, String> {
    let _ = now_unix_secs();
    Err("Native Prism portable installation from GitHub is supported on Windows x64.".into())
}

/// Starts a deduplicated background thread to download, SHA-256-verify, and install Prism
/// Download Manager directly from `FortoGraphy/prism-download-manager`.
/// Returns `true` if a new installation job was started, or `false` if one is already running.
pub fn start_prism_install_async(roaming_root: PathBuf, force_update: bool) -> bool {
    if PRISM_INSTALL_LOCK
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    update_tracker(|t| {
        t.installing = true;
        t.progress_pct = 5;
        t.stage = "checking".to_string();
        t.last_error = None;
    });
    let spawn_res = std::thread::Builder::new()
        .name("sg-prism-install".into())
        .spawn(move || {
            let res = install_prism_from_github_blocking(&roaming_root, force_update);
            if let Err(err) = res {
                update_tracker(|t| {
                    t.installing = false;
                    t.progress_pct = 0;
                    t.stage = "error".to_string();
                    t.last_error = Some(err.clone());
                });
                record_prism_bootstrap_failure(&roaming_root, &err);
            } else {
                clear_prism_bootstrap_failure(&roaming_root);
            }
            PRISM_INSTALL_LOCK.store(false, Ordering::Release);
        });
    if spawn_res.is_err() {
        PRISM_INSTALL_LOCK.store(false, Ordering::Release);
        update_tracker(|t| {
            t.installing = false;
            t.stage = "error".to_string();
            t.last_error = Some("Failed spawning Prism installer thread".into());
        });
        return false;
    }
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PrismBootstrapFailureState {
    last_failed_unix: u64,
    #[serde(default)]
    consecutive_failures: u32,
    #[serde(default)]
    last_error: String,
}

const PRISM_AUTO_BOOTSTRAP_BACKOFF_SECS: u64 = 6 * 3600;

fn prism_bootstrap_state_path(roaming_root: &Path) -> PathBuf {
    managed_prism_dir(roaming_root).join("bootstrap-state.json")
}

fn record_prism_bootstrap_failure(roaming_root: &Path, err: &str) {
    let dir = managed_prism_dir(roaming_root);
    let _ = std::fs::create_dir_all(&dir);
    let path = prism_bootstrap_state_path(roaming_root);
    let prev_count = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<PrismBootstrapFailureState>(&b).ok())
        .map(|s| s.consecutive_failures)
        .unwrap_or(0);
    let state = PrismBootstrapFailureState {
        last_failed_unix: now_unix_secs(),
        consecutive_failures: prev_count.saturating_add(1),
        last_error: err.chars().take(240).collect(),
    };
    if let Ok(bytes) = serde_json::to_vec_pretty(&state) {
        let _ = std::fs::write(path, bytes);
    }
}

fn clear_prism_bootstrap_failure(roaming_root: &Path) {
    let _ = std::fs::remove_file(prism_bootstrap_state_path(roaming_root));
}

pub(crate) fn is_prism_auto_bootstrap_in_backoff(roaming_root: &Path, now_unix: u64) -> bool {
    let path = prism_bootstrap_state_path(roaming_root);
    let Ok(bytes) = std::fs::read(&path) else {
        return false;
    };
    let Ok(state) = serde_json::from_slice::<PrismBootstrapFailureState>(&bytes) else {
        return false;
    };
    state.last_failed_unix > 0
        && now_unix.saturating_sub(state.last_failed_unix) < PRISM_AUTO_BOOTSTRAP_BACKOFF_SECS
}

/// Automatically installs Prism portable in the background on first launch (Windows only,
/// strictly skipped during `--smoke-test-cef` and `--private` sessions) with zero cold-boot impact
/// and a 6-hour failure backoff so startup bandwidth is never repeatedly saturated on error.
pub fn maybe_auto_install_prism_on_startup(
    roaming_root: PathBuf,
    enabled: bool,
    is_private: bool,
    is_smoke: bool,
) {
    if !enabled || is_private || is_smoke || !cfg!(target_os = "windows") {
        return;
    }
    if PRISM_AUTO_BOOTSTRAPPED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    if is_prism_available_for_handoff(&roaming_root)
        || is_prism_auto_bootstrap_in_backoff(&roaming_root, now_unix_secs())
    {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("sg-prism-bootstrap".into())
        .spawn(move || {
            // Let the browser & restored tabs finish cold startup cleanly before checking GitHub.
            std::thread::sleep(Duration::from_secs(12));
            if !is_prism_available_for_handoff(&roaming_root)
                && !is_prism_auto_bootstrap_in_backoff(&roaming_root, now_unix_secs())
            {
                let _ = start_prism_install_async(roaming_root, false);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Arc;

    #[test]
    fn test_hmac_sha256_rfc4231_and_prism_health_proof_vector() {
        // RFC 4231 test case 2
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 4231 test case 6 (key > 64-byte block size)
        assert_eq!(
            hex::encode(hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        // Exact upstream Prism test vector from FortoGraphy/prism-download-manager crates/prism-core/src/ipc.rs
        let proof = prism_health_proof("0123456789abcdef0123456789abcdef", "00ff");
        assert_eq!(
            proof,
            "5676cfddd7e1b564e6a4853e0942105cf0290fa105d1ab6fa5b3c01efdc08b5a"
        );
        assert!(verify_health_proof(
            "0123456789abcdef0123456789abcdef",
            "00ff",
            &proof
        ));
        assert!(!verify_health_proof(
            "0123456789abcdef0123456789abcdef",
            "00fe",
            &proof
        ));
        assert!(!verify_health_proof(
            "wrong-token",
            "00ff",
            &proof
        ));
    }

    #[test]
    fn test_parse_sha256sums_and_verify_bytes() {
        let payload = b"hello prism portable binary";
        let digest = hex::encode(Sha256::digest(payload));
        let sums = format!(
            "# Prism v1.3.4\n\
             {digest}  Prism-1.3.4-windows-x64-portable.zip\n\
             aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa *Prism-1.3.4-setup.exe\n"
        );
        assert_eq!(
            parse_sha256sums_for_asset(&sums, "Prism-1.3.4-windows-x64-portable.zip").as_deref(),
            Some(digest.as_str())
        );
        assert_eq!(
            parse_sha256sums_for_asset(&sums, "Prism-1.3.4-setup.exe").as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert!(parse_sha256sums_for_asset(&sums, "missing.zip").is_none());
        assert!(verify_bytes_sha256(payload, &digest));
        assert!(!verify_bytes_sha256(b"tampered", &digest));

        // Conflicting duplicate entries MUST fail closed
        let conflict = format!(
            "{digest}  Prism-1.3.4-windows-x64-portable.zip\n\
             bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  Prism-1.3.4-windows-x64-portable.zip\n"
        );
        assert!(parse_sha256sums_for_asset(&conflict, "Prism-1.3.4-windows-x64-portable.zip").is_none());
    }

    #[test]
    fn test_parse_prism_release_assets_and_host_allowlist() {
        let release = serde_json::json!({
            "tag_name": "v1.3.4",
            "assets": [
                {
                    "name": "Prism-1.3.4-windows-x64-portable.zip",
                    "browser_download_url": "https://github.com/FortoGraphy/prism-download-manager/releases/download/v1.3.4/Prism-1.3.4-windows-x64-portable.zip"
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://github.com/FortoGraphy/prism-download-manager/releases/download/v1.3.4/SHA256SUMS.txt"
                }
            ]
        });
        let assets = parse_prism_release_assets(&release).expect("valid release");
        assert_eq!(assets.version, "1.3.4");
        assert_eq!(
            assets.portable_asset_name,
            "Prism-1.3.4-windows-x64-portable.zip"
        );
        assert!(assets.sha256sums_url.ends_with("/SHA256SUMS.txt"));

        // Untrusted host must be rejected
        let evil = serde_json::json!({
            "tag_name": "v1.3.4",
            "assets": [
                {
                    "name": "Prism-1.3.4-windows-x64-portable.zip",
                    "browser_download_url": "https://evil.example.com/Prism-1.3.4-windows-x64-portable.zip"
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://github.com/FortoGraphy/prism-download-manager/releases/download/v1.3.4/SHA256SUMS.txt"
                }
            ]
        });
        assert!(parse_prism_release_assets(&evil).is_err());

        // Interceptable URL filter blocks loopback & non-http schemes
        assert!(is_prism_interceptable_url("https://gofile.io/d/abc123"));
        assert!(!is_prism_interceptable_url("http://127.0.0.1:49999/api/state"));
        assert!(!is_prism_interceptable_url("http://localhost:8080/file.zip"));
        assert!(!is_prism_interceptable_url("blob:https://example.com/uuid"));
        assert!(!is_prism_interceptable_url("file:///C:/Users/test/a.zip"));
    }

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default();
            for (name, data) in entries {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn test_extract_prism_portable_zip_safe_and_preserves_data_dir() {
        let base = std::env::temp_dir().join(format!("sg-prism-test-{}", now_unix_ms()));
        let dest = base.join("tools").join("prism");
        std::fs::create_dir_all(dest.join("data")).unwrap();
        std::fs::write(dest.join("data").join("settings.json"), b"{\"keep\":true}").unwrap();

        let good_zip = make_zip(&[
            ("prism.exe", b"MZ-prism-stub"),
            ("prism-native-host.exe", b"MZ-host-stub"),
            ("portable.txt", b"portable"),
            ("data/settings.json", b"{\"overwrite\":true}"),
        ]);
        let exe = extract_prism_portable_zip(&good_zip, &dest).expect("extract good zip");
        assert!(exe.is_file());
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZ-prism-stub");
        assert!(dest.join("portable.txt").is_file());
        // Existing user data MUST be preserved across upgrades!
        assert_eq!(
            std::fs::read(dest.join("data").join("settings.json")).unwrap(),
            b"{\"keep\":true}"
        );

        // Zip-slip MUST be rejected
        let evil_zip = make_zip(&[
            ("prism.exe", b"MZ"),
            ("../escape.exe", b"evil"),
        ]);
        assert!(extract_prism_portable_zip(&evil_zip, &dest).is_err());

        // Missing prism.exe MUST be rejected
        let missing_exe_zip = make_zip(&[("README.txt", b"no exe")]);
        assert!(extract_prism_portable_zip(&missing_exe_zip, &dest).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    fn spawn_mock_prism_server(
        token: String,
        impostor_proof: bool,
        reply_body: serde_json::Value,
    ) -> (u16, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
        use std::sync::Arc;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_requests = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_requests);
        let handle = std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let max_reqs = if impostor_proof { 1 } else { 2 };
            let mut leftover = Vec::new();
            for _ in 0..max_reqs {
                let mut raw = std::mem::take(&mut leftover);
                let mut buf = [0u8; 4096];
                let mut expected_total: Option<usize> = None;
                loop {
                    if expected_total.is_none() {
                        if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let hdrs = String::from_utf8_lossy(&raw[..hdr_end]);
                            let cl = hdrs
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.trim()
                                        .eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            expected_total = Some(hdr_end + 4 + cl);
                        }
                    }
                    if let Some(tot) = expected_total {
                        if raw.len() >= tot {
                            leftover = raw.split_off(tot);
                            break;
                        }
                    }
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                if raw.is_empty() {
                    break;
                }
                let req = String::from_utf8_lossy(&raw).into_owned();
                seen_clone.lock().unwrap().push(req.clone());
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with("GET /v1/health") {
                    let challenge = req
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("x-prism-challenge")
                                .then(|| v.trim().to_string())
                        })
                        .unwrap_or_default();
                    let proof = if impostor_proof {
                        "0".repeat(64)
                    } else {
                        prism_health_proof(&token, &challenge)
                    };
                    let body = serde_json::json!({
                        "ok": true,
                        "app": "prism",
                        "proof": proof
                    })
                    .to_string();
                    let conn_hdr = if impostor_proof { "close" } else { "keep-alive" };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if first_line.starts_with("POST /v1/message") {
                    let authed = req.lines().any(|l| {
                        l.split_once(':').is_some_and(|(k, v)| {
                            k.trim().eq_ignore_ascii_case("authorization")
                                && v.trim() == format!("Bearer {token}")
                        })
                    });
                    let (status, body) = if authed {
                        ("200 OK", reply_body.to_string())
                    } else {
                        (
                            "401 Unauthorized",
                            serde_json::json!({"ok": false, "error": "unauthorized"}).to_string(),
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });
        (port, seen_requests, handle)
    }

    #[test]
    fn test_prism_loopback_ipc_health_challenge_and_download_handoff() {
        let token = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".to_string();

        // 1. Valid Prism server accepts download with cookies & filename
        let (port, seen, h) = spawn_mock_prism_server(
            token.clone(),
            false,
            serde_json::json!({"ok": true, "accepted": true, "downloadId": "dl_42"}),
        );
        let info = PrismIpcInfo {
            port,
            token: token.clone(),
            pid: std::process::id(),
            version: "1.3.4".into(),
            challenge: true,
        };
        let outcome = send_download_request_to_ipc(
            &info,
            &PrismDownloadRequest {
                url: "https://cdn.example.com/archive.zip".into(),
                final_url: None,
                filename: Some("archive.zip".into()),
                mime: Some("application/zip".into()),
                referrer: Some("https://gofile.io/d/xyz".into()),
                page_url: Some("https://gofile.io/d/xyz".into()),
                cookies: Some("accountToken=secret123".into()),
                user_agent: None,
                file_size: Some(12345678),
                deadline_ms: Some(now_unix_ms() + 7000),
            },
        )
        .expect("handoff ok");
        h.join().unwrap();
        assert!(outcome.accepted);
        assert_eq!(outcome.download_id.as_deref(), Some("dl_42"));
        let reqs = seen.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].starts_with("GET /v1/health"));
        assert!(reqs[1].contains("POST /v1/message"));
        assert!(reqs[1].contains("accountToken=secret123"));

        // 2. Port-hijack impostor server (invalid HMAC proof) MUST be rejected BEFORE sending bearer token or cookies!
        let (bad_port, bad_seen, h2) = spawn_mock_prism_server(
            token.clone(),
            true,
            serde_json::json!({"ok": true, "accepted": true}),
        );
        let bad_info = PrismIpcInfo {
            port: bad_port,
            token: token.clone(),
            pid: std::process::id(),
            version: "1.3.4".into(),
            challenge: true,
        };
        let err = send_download_request_to_ipc(
            &bad_info,
            &PrismDownloadRequest {
                url: "https://cdn.example.com/secret.zip".into(),
                final_url: None,
                filename: None,
                mime: None,
                referrer: None,
                page_url: None,
                cookies: Some("session=topsecret".into()),
                user_agent: None,
                file_size: None,
                deadline_ms: None,
            },
        );
        h2.join().unwrap();
        assert!(err.is_err());
        let bad_reqs = bad_seen.lock().unwrap();
        assert_eq!(bad_reqs.len(), 1, "POST /v1/message MUST NEVER be sent to impostor");
        assert!(!bad_reqs[0].contains(&token));
        assert!(!bad_reqs[0].contains("topsecret"));

        // 3. Browser-only rejection (Cloudflare challenge) cleanly signals fallback
        let (cf_port, _cf_seen, h3) = spawn_mock_prism_server(
            token.clone(),
            false,
            serde_json::json!({"ok": true, "accepted": false, "reason": "browserOnly"}),
        );
        let cf_info = PrismIpcInfo {
            port: cf_port,
            token,
            pid: std::process::id(),
            version: "1.3.4".into(),
            challenge: true,
        };
        let cf_outcome = send_download_request_to_ipc(
            &cf_info,
            &PrismDownloadRequest {
                url: "https://protected.example.com/file.iso".into(),
                final_url: None,
                filename: None,
                mime: None,
                referrer: None,
                page_url: None,
                cookies: None,
                user_agent: None,
                file_size: None,
                deadline_ms: None,
            },
        )
        .unwrap();
        h3.join().unwrap();
        assert!(!cf_outcome.accepted);
        assert_eq!(cf_outcome.reason.as_deref(), Some("browserOnly"));
        // 4. Legacy ipc.json without challenge:true MUST fail closed immediately without connecting
        let legacy_info = PrismIpcInfo {
            port: cf_port,
            token: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".into(),
            pid: 1234,
            version: "1.0.0".into(),
            challenge: false,
        };
        assert!(!verify_prism_health(&legacy_info).unwrap());
    }

    #[test]
    fn test_v3046_prism_auto_bootstrap_failure_backoff() {
        let tmp = std::env::temp_dir().join(format!(
            "sg-prism-backoff-test-{}-{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let now = now_unix_secs();
        assert!(!is_prism_auto_bootstrap_in_backoff(&tmp, now));

        record_prism_bootstrap_failure(&tmp, "network timeout");
        let after = now_unix_secs();
        assert!(
            is_prism_auto_bootstrap_in_backoff(&tmp, after),
            "auto-bootstrap must enter backoff right after a download error"
        );
        assert!(
            is_prism_auto_bootstrap_in_backoff(
                &tmp,
                after.saturating_add(PRISM_AUTO_BOOTSTRAP_BACKOFF_SECS - 10)
            ),
            "backoff must remain active throughout the 6-hour cooldown window"
        );
        assert!(
            !is_prism_auto_bootstrap_in_backoff(
                &tmp,
                after.saturating_add(PRISM_AUTO_BOOTSTRAP_BACKOFF_SECS + 1)
            ),
            "backoff must expire cleanly after the 6-hour cooldown"
        );

        clear_prism_bootstrap_failure(&tmp);
        assert!(
            !is_prism_auto_bootstrap_in_backoff(&tmp, after),
            "clearing failure state on success must immediately exit backoff"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
