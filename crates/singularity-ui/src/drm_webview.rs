//! Hybrid DRM Playback Engine for Singularity Browser:
//! 1. **VMP/PlayReady Domain Classification** (cross-platform): identifies streaming services
//!    that require Verified Media Path (VMP) or Hardware PlayReady (Netflix, Disney+, Prime Video,
//!    Canal+, Apple TV+, Max, etc.) so those tabs automatically use the signed Windows DRM engine.
//! 2. **Chromium CEF Widevine CDM Bootstrap** (cross-platform prefs + Windows CDM seed): enables
//!    `protected_media_identifier = 1` in `<cef_profile_dir>/Default/Preferences` without
//!    overwriting unrelated settings, and on Windows seeds `<cef_profile_dir>/WidevineCdm`
//!    atomically from an existing local Chrome/Edge/Brave installation when not yet downloaded.
//! 3. **Signed Windows WebView2 DRM Tab Host** (`#[cfg(target_os = "windows")]`): embeds a
//!    hardened child WebView2 inside `tao` with **zero `window.ipc` exposure**, fail-closed
//!    local-IPC/file/policy navigation filtering, and native fullscreen + history COM callbacks.

#[cfg(target_os = "windows")]
use std::borrow::Cow;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Domains whose EME DRM streams require Google VMP signing or Windows Hardware PlayReady.
const VMP_DRM_DOMAINS: &[(&str, &str)] = &[
    ("netflix.com", "Netflix"),
    ("disneyplus.com", "Disney+"),
    ("primevideo.com", "Prime Video"),
    ("canalplus.com", "Canal+"),
    ("mycanal.fr", "Canal+"),
    ("tv.apple.com", "Apple TV+"),
    ("max.com", "Max"),
    ("hbomax.com", "Max"),
    ("paramountplus.com", "Paramount+"),
    ("hulu.com", "Hulu"),
    ("peacocktv.com", "Peacock"),
    ("dazn.com", "DAZN"),
    ("molotov.tv", "Molotov"),
    ("france.tv", "France.tv"),
    ("tf1.fr", "TF1+"),
    ("m6plus.m6.fr", "M6+"),
    ("discoveryplus.com", "Discovery+"),
    ("hotstar.com", "Hotstar"),
    ("starplus.com", "Star+"),
    ("rakuten.tv", "Rakuten TV"),
    ("fubo.tv", "Fubo"),
    ("sling.com", "Sling TV"),
    ("crunchyroll.com", "Crunchyroll"),
];

use crate::common::{host_matches_domain_ci, strip_prefix_ignore_ascii_case};

const MAX_PREFERENCES_BYTES: u64 = 32 * 1024 * 1024;
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Strictly parses an `http://` or `https://` URL (case-insensitive) and returns the validated
/// host slice with userinfo, port, and trailing `.` removed (zero heap allocation). Returns `None`
/// for non-HTTP(S) schemes, control characters, empty/ambiguous authorities, or invalid ports.
fn extract_http_host_slice(url: &str) -> Option<&str> {
    if url.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return None;
    }
    let trimmed = url.trim();
    let rest = strip_prefix_ignore_ascii_case(trimmed, "https://")
        .or_else(|| strip_prefix_ignore_ascii_case(trimmed, "http://"))?;

    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }

    let hostport = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if hostport.is_empty() {
        return None;
    }

    if let Some(after_open) = hostport.strip_prefix('[') {
        let (host, tail) = after_open.split_once(']')?;
        if host.is_empty()
            || host.contains('[')
            || host.contains(']')
            || host.contains('%')
            || host.parse::<std::net::Ipv6Addr>().is_err()
        {
            return None;
        }
        if !tail.is_empty() && tail != ":" {
            let port_str = tail.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            if port_str.parse::<u16>().ok()? == 0 {
                return None;
            }
        }
        return Some(host);
    }

    if hostport.contains('[') || hostport.contains(']') {
        return None;
    }

    let raw_host = match hostport.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return None;
            }
            if !p.is_empty() {
                if !p.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                if p.parse::<u16>().ok()? == 0 {
                    return None;
                }
            }
            h
        }
        None => hostport,
    };

    let host = raw_host.trim_end_matches('.');
    if host.is_empty() || host.contains('%') || host.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some(host)
}

/// Returns a human-readable streaming service label when `url` requires the signed VMP/PlayReady
/// DRM engine (`Netflix`, `Disney+`, `Prime Video`, `Canal+`, `Apple TV+`, `Max`, etc.).
pub fn drm_service_label(url: &str) -> Option<&'static str> {
    let host = extract_http_host_slice(url)?;
    for &(domain, label) in VMP_DRM_DOMAINS {
        if host_matches_domain_ci(host, domain) {
            return Some(label);
        }
    }
    None
}

/// Returns `true` if `url` is an `http://`/`https://` URL on a VMP/PlayReady-restricted streaming
/// domain (or any of its subdomains).
pub fn requires_vmp_drm_engine(url: &str) -> bool {
    drm_service_label(url).is_some()
}

/// Returns `true` if a tab navigating to `url` should run on the signed DRM engine:
/// strictly limited to `http://` and `https://` URLs when either `manually_pinned` is active
/// or `requires_vmp_drm_engine(url)` matches.
pub fn should_use_drm_engine(url: &str, manually_pinned: bool) -> bool {
    let Some(host) = extract_http_host_slice(url) else {
        return false;
    };
    manually_pinned
        || VMP_DRM_DOMAINS
            .iter()
            .any(|&(domain, _)| host_matches_domain_ci(host, domain))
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

fn is_safe_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| !is_symlink_or_reparse(&m) && m.is_dir())
        .unwrap_or(false)
}

fn is_safe_regular_file(path: &Path, max_bytes: Option<u64>, require_nonempty: bool) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    !is_symlink_or_reparse(&meta)
        && meta.file_type().is_file()
        && (!require_nonempty || meta.len() > 0)
        && max_bytes.is_none_or(|limit| meta.len() <= limit)
}

#[cfg(target_os = "windows")]
fn widevine_dll_path(dir: &Path) -> PathBuf {
    dir.join("_platform_specific")
        .join("win_x64")
        .join("widevinecdm.dll")
}

fn ensure_safe_dir(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => !is_symlink_or_reparse(&meta) && meta.is_dir(),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(path).is_ok() && is_safe_dir(path)
        }
        Err(_) => false,
    }
}

fn atomic_write_regular_file(path: &Path, data: &[u8]) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            return false;
        }
    }

    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!("{}.tmp.{}.{}", file_name, std::process::id(), seq));
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
    {
        Ok(f) => f,
        Err(_) => return false,
    };

    if file.write_all(data).is_err() || file.sync_all().is_err() {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return false;
    }
    drop(file);

    // Re-check target immediately before rename to avoid following a raced symlink.
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            let _ = std::fs::remove_file(&tmp_path);
            return false;
        }
    }

    if crate::common::rename_with_windows_retry(&tmp_path, path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return false;
    }
    true
}

/// Ensures `<cef_profile_dir>/Default/Preferences` enables
/// `profile.default_content_setting_values.protected_media_identifier = 1` (Allow)
/// without overwriting unrelated keys and without following any symlinks.
fn ensure_cef_preferences_protected_media(cef_profile_dir: &Path) -> bool {
    if !ensure_safe_dir(cef_profile_dir) {
        return false;
    }
    let default_dir = cef_profile_dir.join("Default");
    if !ensure_safe_dir(&default_dir) {
        return false;
    }
    let prefs_path = default_dir.join("Preferences");

    let mut root = match std::fs::symlink_metadata(&prefs_path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta)
                || !meta.file_type().is_file()
                || meta.len() > MAX_PREFERENCES_BYTES
            {
                return false;
            }
            let Ok(raw) = std::fs::read_to_string(&prefs_path) else {
                return false;
            };
            let trimmed = raw.trim_start_matches('\u{feff}').trim();
            if trimmed.is_empty() {
                serde_json::Value::Object(serde_json::Map::new())
            } else {
                match serde_json::from_str::<serde_json::Value>(trimmed) {
                    Ok(v) if v.is_object() => v,
                    _ => return false,
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            serde_json::Value::Object(serde_json::Map::new())
        }
        Err(_) => return false,
    };

    let Some(root_obj) = root.as_object_mut() else {
        return false;
    };
    let profile_val = root_obj
        .entry("profile".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    let Some(profile_obj) = profile_val.as_object_mut() else {
        return false;
    };
    let dcsv_val = profile_obj
        .entry("default_content_setting_values".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    let Some(dcsv_obj) = dcsv_val.as_object_mut() else {
        return false;
    };

    if dcsv_obj
        .get("protected_media_identifier")
        .and_then(|v| v.as_i64())
        == Some(1)
    {
        return true;
    }

    dcsv_obj.insert(
        "protected_media_identifier".to_string(),
        serde_json::Value::Number(1.into()),
    );

    let Ok(serialized) = serde_json::to_vec(&root) else {
        return false;
    };
    atomic_write_regular_file(&prefs_path, &serialized)
}

fn parse_numeric_version(raw: &str) -> Option<Vec<u64>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts.push(seg.parse::<u64>().ok()?);
    }
    if parts.len() < 2 {
        return None;
    }
    Some(parts)
}

fn is_valid_widevine_cdm_dir(dir: &Path) -> bool {
    let plat_dir = dir.join("_platform_specific");
    let arch_dir = plat_dir.join("win_x64");
    is_safe_dir(dir)
        && is_safe_regular_file(&dir.join("manifest.json"), Some(1_048_576), true)
        && is_safe_dir(&plat_dir)
        && is_safe_dir(&arch_dir)
        && is_safe_regular_file(&arch_dir.join("widevinecdm.dll"), None, true)
}

fn read_manifest_version(dir: &Path) -> Option<(String, Vec<u64>)> {
    let manifest = dir.join("manifest.json");
    if !is_safe_regular_file(&manifest, Some(1_048_576), false) {
        return None;
    }
    let raw = std::fs::read_to_string(&manifest).ok()?;
    let val: serde_json::Value = serde_json::from_str(raw.trim_start_matches('\u{feff}')).ok()?;
    let ver_str = val.get("version")?.as_str()?.trim().to_string();
    let parsed = parse_numeric_version(&ver_str)?;
    Some((ver_str, parsed))
}

fn collect_widevine_candidates_sorted(roots: &[PathBuf]) -> Vec<(String, PathBuf)> {
    let mut candidates: Vec<(Vec<u64>, String, PathBuf)> = Vec::new();

    let mut consider = |ver_str: String, parsed: Vec<u64>, dir: PathBuf| {
        if is_valid_widevine_cdm_dir(&dir) {
            candidates.push((parsed, ver_str, dir));
        }
    };

    for root in roots {
        if !is_safe_dir(root) {
            continue;
        }

        // Bundled layout (e.g. Chrome Application/<ver>/WidevineCdm/manifest.json)
        if is_valid_widevine_cdm_dir(root) {
            if let Some((ver_str, parsed)) = read_manifest_version(root) {
                consider(ver_str, parsed, root.clone());
            }
        }

        // Component-updated layout (e.g. User Data/WidevineCdm/<cdm_ver>/manifest.json)
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if !is_safe_dir(&p) {
                continue;
            }
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Some(parsed) = parse_numeric_version(name) {
                consider(name.to_string(), parsed, p);
            }
        }
    }

    // Stable sort descending by parsed numeric version so higher versions win,
    // and earlier (more trusted) roots take precedence on version ties.
    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    candidates
        .into_iter()
        .map(|(_, ver_str, dir)| (ver_str, dir))
        .collect()
}

fn find_newest_widevine_candidate(roots: &[PathBuf]) -> Option<(String, PathBuf)> {
    collect_widevine_candidates_sorted(roots).into_iter().next()
}

#[cfg(target_os = "windows")]
fn verify_authenticode_signed_file(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }
    #[repr(C)]
    struct WinTrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: *mut core::ffi::c_void,
        pg_known_subject: *const Guid,
    }
    #[repr(C)]
    struct WinTrustData {
        cb_struct: u32,
        p_policy_callback_data: *mut core::ffi::c_void,
        p_sip_client_data: *mut core::ffi::c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        p_file: *mut WinTrustFileInfo,
        dw_state_action: u32,
        h_wvt_state_data: *mut core::ffi::c_void,
        pwsz_url_reference: *const u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
        p_signature_settings: *mut core::ffi::c_void,
    }
    #[link(name = "wintrust")]
    extern "system" {
        fn WinVerifyTrust(
            hwnd: *mut core::ffi::c_void,
            pg_action_id: *mut Guid,
            p_wvt_data: *mut core::ffi::c_void,
        ) -> i32;
    }
    const WTD_UI_NONE: u32 = 2;
    const WTD_REVOKE_WHOLECHAIN: u32 = 1;
    const WTD_CHOICE_FILE: u32 = 1;
    const WTD_STATEACTION_VERIFY: u32 = 1;
    const WTD_STATEACTION_CLOSE: u32 = 2;
    const WTD_REVOCATION_CHECK_CHAIN: u32 = 0x0000_0040;
    const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;
    if !is_safe_regular_file(path, None, true) {
        return false;
    }
    let mut action = Guid {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut file_info = WinTrustFileInfo {
        cb_struct: core::mem::size_of::<WinTrustFileInfo>() as u32,
        pcwsz_file_path: wide.as_ptr(),
        h_file: core::ptr::null_mut(),
        pg_known_subject: core::ptr::null(),
    };
    let mut data = WinTrustData {
        cb_struct: core::mem::size_of::<WinTrustData>() as u32,
        p_policy_callback_data: core::ptr::null_mut(),
        p_sip_client_data: core::ptr::null_mut(),
        dw_ui_choice: WTD_UI_NONE,
        fdw_revocation_checks: WTD_REVOKE_WHOLECHAIN,
        dw_union_choice: WTD_CHOICE_FILE,
        p_file: &mut file_info,
        dw_state_action: WTD_STATEACTION_VERIFY,
        h_wvt_state_data: core::ptr::null_mut(),
        pwsz_url_reference: core::ptr::null(),
        dw_prov_flags: WTD_REVOCATION_CHECK_CHAIN | WTD_CACHE_ONLY_URL_RETRIEVAL,
        dw_ui_context: 0,
        p_signature_settings: core::ptr::null_mut(),
    };
    // SAFETY: `action`, `file_info`, and `data` remain pinned on stack for both VERIFY and CLOSE calls.
    let status = unsafe {
        let st = WinVerifyTrust(
            (-1isize) as *mut core::ffi::c_void,
            &mut action,
            &mut data as *mut WinTrustData as *mut core::ffi::c_void,
        );
        data.dw_state_action = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            (-1isize) as *mut core::ffi::c_void,
            &mut action,
            &mut data as *mut WinTrustData as *mut core::ffi::c_void,
        );
        st
    };
    status == 0
}

#[cfg(target_os = "windows")]
fn strip_win_verbatim_prefix(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", unc)
    } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        stripped.to_string()
    } else {
        raw.into_owned()
    }
}

#[cfg(target_os = "windows")]
fn copy_widevine_tree_no_symlinks(
    src: &Path,
    dst: &Path,
    depth: usize,
    files_copied: &mut usize,
) -> bool {
    const MAX_DEPTH: usize = 4;
    const MAX_FILES: usize = 64;
    const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

    if depth > MAX_DEPTH || !ensure_safe_dir(dst) || !is_safe_dir(src) {
        return false;
    }

    let Ok(entries) = std::fs::read_dir(src) else {
        return false;
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            return false;
        };
        let src_path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&src_path) else {
            return false;
        };
        if is_symlink_or_reparse(&meta) {
            return false;
        }
        let Some(name) = src_path.file_name() else {
            return false;
        };
        let dst_path = dst.join(name);

        if meta.is_dir() {
            if !copy_widevine_tree_no_symlinks(&src_path, &dst_path, depth + 1, files_copied) {
                return false;
            }
        } else if meta.file_type().is_file() {
            use std::io::Read;
            if *files_copied >= MAX_FILES || meta.len() > MAX_FILE_BYTES {
                return false;
            }
            let copy_ok = {
                let Ok(reader) = std::fs::File::open(&src_path) else {
                    return false;
                };
                let Ok(mut writer) = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&dst_path)
                else {
                    return false;
                };
                let mut limited = reader.take(MAX_FILE_BYTES + 1);
                match std::io::copy(&mut limited, &mut writer) {
                    Ok(copied) if copied <= MAX_FILE_BYTES => writer.sync_all().is_ok(),
                    _ => false,
                }
            };
            if !copy_ok {
                let _ = std::fs::remove_file(&dst_path);
                return false;
            }
            *files_copied += 1;
        } else {
            return false;
        }
    }
    true
}

#[cfg(target_os = "windows")]
fn collect_windows_widevine_search_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();

    // Prefer admin-protected `%ProgramFiles%` installations before user-writable `%LOCALAPPDATA%`.
    if let Ok(program_files) = std::env::var("ProgramFiles") {
        let chrome_app = PathBuf::from(program_files)
            .join("Google")
            .join("Chrome")
            .join("Application");
        if is_safe_dir(&chrome_app) {
            if let Ok(entries) = std::fs::read_dir(&chrome_app) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if is_safe_dir(&p) {
                        let cand = p.join("WidevineCdm");
                        if is_safe_dir(&cand) {
                            roots.push(cand);
                        }
                    }
                }
            }
        }
    }

    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let base = PathBuf::from(local_app_data);
        roots.push(base.join("Google").join("Chrome").join("User Data").join("WidevineCdm"));
        roots.push(base.join("Microsoft").join("Edge").join("User Data").join("WidevineCdm"));
        roots.push(
            base.join("BraveSoftware")
                .join("Brave-Browser")
                .join("User Data")
                .join("WidevineCdm"),
        );
    }

    roots
}

fn resolve_valid_cef_widevine_hint_dir(widevine_root: &Path) -> Option<PathBuf> {
    if !is_safe_dir(widevine_root) {
        return None;
    }
    let canon_root = std::fs::canonicalize(widevine_root).ok()?;

    let hint_path = widevine_root.join("latest-component-updated-widevine-cdm");
    if !is_safe_regular_file(&hint_path, Some(65_536), false) {
        return None;
    }
    let raw = std::fs::read_to_string(&hint_path).ok()?;
    let val = serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{feff}')).ok()?;
    let path_str = val.get("Path").and_then(|v| v.as_str())?;
    if path_str.trim().is_empty() {
        return None;
    }

    let candidate = Path::new(path_str);
    if !is_safe_dir(candidate) {
        return None;
    }
    let canon_candidate = std::fs::canonicalize(candidate).ok()?;
    // Strictly confine the hint `Path` beneath the canonical `widevine_root` directory.
    if !canon_candidate.starts_with(&canon_root) || !is_valid_widevine_cdm_dir(&canon_candidate) {
        return None;
    }
    Some(canon_candidate)
}

#[cfg(test)]
fn existing_cef_widevine_is_valid(widevine_root: &Path) -> bool {
    resolve_valid_cef_widevine_hint_dir(widevine_root).is_some()
}

#[cfg(target_os = "windows")]
fn bootstrap_windows_cef_widevine_cdm(cef_profile_dir: &Path) -> bool {
    if !ensure_safe_dir(cef_profile_dir) {
        return false;
    }
    let widevine_root = cef_profile_dir.join("WidevineCdm");
    if let Some(existing_dir) = resolve_valid_cef_widevine_hint_dir(&widevine_root) {
        if verify_authenticode_signed_file(&widevine_dll_path(&existing_dir)) {
            return true;
        }
    }

    let search_roots = collect_windows_widevine_search_roots();
    let candidates = collect_widevine_candidates_sorted(&search_roots);
    if candidates.is_empty() || !ensure_safe_dir(&widevine_root) {
        return false;
    }

    for (ver_str, src_dir) in candidates {
        if !verify_authenticode_signed_file(&widevine_dll_path(&src_dir)) {
            continue;
        }

        let target_ver_dir = widevine_root.join(&ver_str);
        if !(is_valid_widevine_cdm_dir(&target_ver_dir)
            && verify_authenticode_signed_file(&widevine_dll_path(&target_ver_dir)))
        {
            if let Ok(meta) = std::fs::symlink_metadata(&target_ver_dir) {
                if is_symlink_or_reparse(&meta) {
                    continue;
                }
            }
            let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let staging_dir = widevine_root.join(format!(
                ".staging-{}-{}-{}",
                ver_str,
                std::process::id(),
                seq
            ));
            if let Ok(meta) = std::fs::symlink_metadata(&staging_dir) {
                if is_symlink_or_reparse(&meta) {
                    continue;
                }
                let _ = std::fs::remove_dir_all(&staging_dir);
            }

            let mut files_copied = 0usize;
            let copied = copy_widevine_tree_no_symlinks(&src_dir, &staging_dir, 0, &mut files_copied)
                && is_valid_widevine_cdm_dir(&staging_dir)
                && verify_authenticode_signed_file(&widevine_dll_path(&staging_dir));
            if !copied {
                let _ = std::fs::remove_dir_all(&staging_dir);
                continue;
            }

            if let Ok(meta) = std::fs::symlink_metadata(&target_ver_dir) {
                if is_symlink_or_reparse(&meta) {
                    let _ = std::fs::remove_dir_all(&staging_dir);
                    continue;
                }
                let removed = if meta.is_dir() {
                    std::fs::remove_dir_all(&target_ver_dir).is_ok()
                } else {
                    std::fs::remove_file(&target_ver_dir).is_ok()
                };
                if !removed {
                    let _ = std::fs::remove_dir_all(&staging_dir);
                    continue;
                }
            }

            if std::fs::rename(&staging_dir, &target_ver_dir).is_err() {
                let _ = std::fs::remove_dir_all(&staging_dir);
                continue;
            }
        }

        let abs_ver_dir = std::fs::canonicalize(&target_ver_dir).unwrap_or(target_ver_dir);
        let clean_abs = strip_win_verbatim_prefix(&abs_ver_dir);
        let hint_json = serde_json::json!({ "Path": clean_abs });
        let Ok(bytes) = serde_json::to_vec(&hint_json) else {
            return false;
        };
        let hint_path = widevine_root.join("latest-component-updated-widevine-cdm");
        if atomic_write_regular_file(&hint_path, &bytes) {
            return true;
        }
    }

    false
}

#[derive(serde::Serialize, serde::Deserialize)]
struct WidevineVerifiedStamp {
    path: String,
    size: u64,
    mtime_secs: u64,
    sha256: String,
    prefs_patched: bool,
}

fn widevine_stamp_path(cef_profile_dir: &Path) -> PathBuf {
    cef_profile_dir
        .join("Default")
        .join("widevine-verified-stamp.json")
}

fn file_size_and_mtime_secs(path: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return None;
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some((meta.len(), mtime))
}

#[cfg(target_os = "windows")]
fn sha256_file_hex(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

fn load_widevine_stamp(cef_profile_dir: &Path) -> Option<WidevineVerifiedStamp> {
    let path = widevine_stamp_path(cef_profile_dir);
    if !is_safe_regular_file(&path, Some(16_384), true) {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn save_widevine_stamp(cef_profile_dir: &Path, stamp: &WidevineVerifiedStamp) {
    let path = widevine_stamp_path(cef_profile_dir);
    if let Ok(bytes) = serde_json::to_vec(stamp) {
        let _ = atomic_write_regular_file(&path, &bytes);
    }
}

/// Prepares the Chromium CEF profile for Widevine CDM playback:
/// 1. Uses a verified stamp (`Default/widevine-verified-stamp.json`) on steady-state boots to
///    skip `WinVerifyTrust` and full `Preferences` JSON DOM parsing when metadata is unchanged.
/// 2. Sets `profile.default_content_setting_values.protected_media_identifier = 1` in
///    `<cef_profile_dir>/Default/Preferences` without clobbering existing JSON keys.
/// 3. On Windows, verifies or atomically seeds `<cef_profile_dir>/WidevineCdm` from an existing
///    Chrome, Edge, or Brave Widevine CDM directory (refusing symlinks throughout).
///
/// Returns `true` if Widevine CDM is ready/present or if the protected media preference was
/// successfully configured.
pub fn ensure_cef_widevine_ready(cef_profile_dir: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        let widevine_root = cef_profile_dir.join("WidevineCdm");
        if let Some(stamp) = load_widevine_stamp(cef_profile_dir) {
            if stamp.prefs_patched {
                if let Some(existing_dir) = resolve_valid_cef_widevine_hint_dir(&widevine_root) {
                    let dll_path = widevine_dll_path(&existing_dir);
                    if let Some((size, mtime_secs)) = file_size_and_mtime_secs(&dll_path) {
                        let clean_dir = strip_win_verbatim_prefix(&existing_dir);
                        if stamp.path == clean_dir
                            && stamp.size == size
                            && stamp.mtime_secs == mtime_secs
                            && !stamp.sha256.is_empty()
                        {
                            return true;
                        }
                    }
                }
            }
        }
        let prefs_ok = ensure_cef_preferences_protected_media(cef_profile_dir);
        let cdm_ok = bootstrap_windows_cef_widevine_cdm(cef_profile_dir);
        if cdm_ok && prefs_ok {
            if let Some(existing_dir) = resolve_valid_cef_widevine_hint_dir(&widevine_root) {
                let dll_path = widevine_dll_path(&existing_dir);
                if let (Some((size, mtime_secs)), Some(sha256)) = (
                    file_size_and_mtime_secs(&dll_path),
                    sha256_file_hex(&dll_path),
                ) {
                    save_widevine_stamp(
                        cef_profile_dir,
                        &WidevineVerifiedStamp {
                            path: strip_win_verbatim_prefix(&existing_dir),
                            size,
                            mtime_secs,
                            sha256,
                            prefs_patched: true,
                        },
                    );
                }
            }
        }
        cdm_ok || prefs_ok
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (load_widevine_stamp, save_widevine_stamp, file_size_and_mtime_secs);
        ensure_cef_preferences_protected_media(cef_profile_dir)
    }
}

/// Removes `<roaming_root>/drm-webview2/` cleanly if present, refusing to follow symlinks.
pub fn clear_drm_webview_storage(roaming_root: &Path) {
    if !is_safe_dir(roaming_root) {
        return;
    }
    let storage_dir = roaming_root.join("drm-webview2");
    if is_safe_dir(&storage_dir) {
        let _ = std::fs::remove_dir_all(&storage_dir);
    }
}

/// Returns `true` when `req_url` is an HTTPS OAuth/SSO identity provider popup or a
/// same-registrable-domain login/auth popup opened from `current_url` that requires
/// preserving `window.opener` / `postMessage` (e.g. Sign in with Google/Microsoft/Apple).
/// Untrusted third-party and ad popups always return `false`.
pub fn is_safe_drm_oauth_or_same_site_popup_url(req_url: &str, current_url: &str) -> bool {
    let trimmed = req_url.trim();
    let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "https://") else {
        return false;
    };
    let Some(raw_host) = extract_http_host_slice(trimmed) else {
        return false;
    };
    let host = raw_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    let after_auth = rest
        .find(['/', '\\', '?', '#'])
        .map(|idx| &rest[idx..])
        .unwrap_or("/");
    let path_lower = after_auth
        .split(['?', '#'])
        .next()
        .unwrap_or("/")
        .replace('\\', "/")
        .to_ascii_lowercase();

    let is_trusted_idp = match host.as_str() {
        "accounts.google.com"
        | "accounts.youtube.com"
        | "login.microsoftonline.com"
        | "login.live.com"
        | "appleid.apple.com"
        | "idmsa.apple.com"
        | "account.proton.me"
        | "pass.proton.me"
        | "auth.amazon.com" => true,
        "github.com" => path_lower == "/login/oauth" || path_lower.starts_with("/login/oauth/"),
        "discord.com" => path_lower == "/oauth2" || path_lower.starts_with("/oauth2/"),
        _ => false,
    };
    if is_trusted_idp {
        return true;
    }

    // Same-registrable-domain login/auth/SSO popup (e.g. auth.disneyplus.com, id.canalplus.com)
    let cur_host = extract_http_host_slice(current_url.trim())
        .map(|h| {
            h.trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.')
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    if !cur_host.is_empty() {
        let req_etld = singularity_core::extract_etld_plus_one(&host);
        let cur_etld = singularity_core::extract_etld_plus_one(&cur_host);
        if !req_etld.is_empty() && req_etld == cur_etld {
            let is_auth_sub = host.starts_with("auth.")
                || host.starts_with("login.")
                || host.starts_with("signin.")
                || host.starts_with("accounts.")
                || host.starts_with("account.")
                || host.starts_with("sso.")
                || host.starts_with("id.")
                || host.starts_with("identity.");
            let is_auth_path = path_lower.contains("/login")
                || path_lower.contains("/signin")
                || path_lower.contains("/sign-in")
                || path_lower.contains("/auth")
                || path_lower.contains("/oauth")
                || path_lower.contains("/sso")
                || path_lower.contains("/authorize")
                || path_lower.contains("/connect");
            if is_auth_sub || is_auth_path {
                return true;
            }
        }
    }

    false
}

#[cfg(target_os = "windows")]
mod windows_drm {
    use super::*;
    use crate::cef_runtime::{
        is_blocked_local_ipc_url, is_dangerous_download_name, is_dangerous_download_url,
        CefCallbackEvent, CefEventSink,
    };
    use singularity_core::NetworkResourceType;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use wry::{WebViewBuilderExtWindows, WebViewExtWindows};

    /// Fail-closed navigation policy callback evaluated on every top-level navigation and new-window
    /// request (enforces Kill-Switch, Lockdown, and ad/tracker filtering lock-free).
    pub type DrmNavigationPolicyFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

    /// Fail-closed lock-free subresource policy callback receiving `(url, source_host, resource_type)`
    /// for `FrameNavigationStarting` and `WebResourceRequested("*")` on the WebView2 STA thread.
    pub type DrmResourcePolicyFn =
        Arc<dyn Fn(&str, &str, NetworkResourceType) -> bool + Send + Sync>;

    /// Maps WebView2's `COREWEBVIEW2_WEB_RESOURCE_CONTEXT` to Singularity's real
    /// [`NetworkResourceType`] so uBlock rules apply accurately by resource type instead of
    /// treating every script/image/XHR/media request as `MainFrameDocument`.
    pub(super) fn map_webview2_resource_context(
        ctx: webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_WEB_RESOURCE_CONTEXT,
    ) -> NetworkResourceType {
        use webview2_com::Microsoft::Web::WebView2::Win32::*;
        match ctx {
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT => NetworkResourceType::MainFrameDocument,
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET => NetworkResourceType::Stylesheet,
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE => NetworkResourceType::Image,
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT => NetworkResourceType::Script,
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET => NetworkResourceType::WebSocket,
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_PING
            | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_CSP_VIOLATION_REPORT => {
                NetworkResourceType::PingBeacon
            }
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_XML_HTTP_REQUEST
            | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FETCH
            | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MEDIA
            | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FONT
            | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_TEXT_TRACK
            | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_EVENT_SOURCE
            | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MANIFEST
            | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SIGNED_EXCHANGE
            | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_OTHER => NetworkResourceType::XmlHttpRequestFetch,
            _ => NetworkResourceType::XmlHttpRequestFetch,
        }
    }

    /// Normalizes HTTP(S)/WS(S) scheme prefixes to lowercase `http://`/`https://` so
    /// `check_navigation_policy_lockfree` enforces Mullvad Kill-Switch, Emergency Lockdown,
    /// and Adblocker uniformly across subresources & WebSockets.
    fn normalize_drm_policy_url(trimmed: &str) -> Option<Cow<'_, str>> {
        if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            Some(Cow::Borrowed(trimmed))
        } else if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "https://") {
            Some(Cow::Owned(format!("https://{rest}")))
        } else if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "http://") {
            Some(Cow::Owned(format!("http://{rest}")))
        } else if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "wss://") {
            Some(Cow::Owned(format!("https://{rest}")))
        } else {
            strip_prefix_ignore_ascii_case(trimmed, "ws://")
                .map(|rest| Cow::Owned(format!("http://{rest}")))
        }
    }

    fn has_disallowed_drm_url_prefix(trimmed: &str, bind_port: u16) -> bool {
        trimmed.is_empty()
            || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
            || strip_prefix_ignore_ascii_case(trimmed, "file:").is_some()
            || is_blocked_local_ipc_url(trimmed, bind_port)
    }

    fn update_last_url(slot: &Mutex<String>, url: &str) -> bool {
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if guard.as_str() != url {
            guard.clear();
            guard.push_str(url);
            true
        } else {
            false
        }
    }

    fn extract_source_host_from_slot(slot: &Mutex<String>) -> String {
        let current = slot
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        extract_http_host_slice(current.trim())
            .map(|h| h.to_ascii_lowercase())
            .unwrap_or_default()
    }

    /// Fail-closed gate for WebView2 `<iframe>` navigations (`add_FrameNavigationStarting`) and
    /// subresource requests (`add_WebResourceRequested`).
    /// Blocks `file://`, local loopback IPC, unknown schemes, and any HTTP(S)/WS(S) target denied
    /// by `nav_policy` (Mullvad Kill-Switch, Emergency Lockdown, Adblocker), while preserving
    /// non-network in-memory schemes (`about:blank`, `about:srcdoc`, `data:`, `blob:`, `javascript:`)
    /// needed by signed MSE/EME streaming players after `is_blocked_local_ipc_url` screening.
    #[allow(dead_code)]
    pub(super) fn is_allowed_drm_frame_or_resource_url(
        url: &str,
        bind_port: u16,
        nav_policy: &DrmNavigationPolicyFn,
    ) -> bool {
        let trimmed = url.trim();
        if has_disallowed_drm_url_prefix(trimmed, bind_port) {
            return false;
        }
        if trimmed.eq_ignore_ascii_case("about:blank")
            || trimmed.eq_ignore_ascii_case("about:srcdoc")
            || strip_prefix_ignore_ascii_case(trimmed, "data:").is_some()
            || strip_prefix_ignore_ascii_case(trimmed, "blob:").is_some()
            || strip_prefix_ignore_ascii_case(trimmed, "javascript:").is_some()
        {
            return true;
        }
        normalize_drm_policy_url(trimmed).is_some_and(|policy_url| (nav_policy)(&policy_url))
    }

    /// Typed fail-closed gate for WebView2 subframes and subresources carrying the real
    /// `source_host` and [`NetworkResourceType`] to lock-free `adblock_cache` + `AtomicSocketKillSwitch`.
    pub(super) fn is_allowed_drm_resource_request(
        url: &str,
        source_host: &str,
        resource_type: NetworkResourceType,
        bind_port: u16,
        res_policy: &DrmResourcePolicyFn,
    ) -> bool {
        let trimmed = url.trim();
        if has_disallowed_drm_url_prefix(trimmed, bind_port) {
            return false;
        }
        if trimmed.eq_ignore_ascii_case("about:blank")
            || trimmed.eq_ignore_ascii_case("about:srcdoc")
            || strip_prefix_ignore_ascii_case(trimmed, "data:").is_some()
            || strip_prefix_ignore_ascii_case(trimmed, "blob:").is_some()
            || strip_prefix_ignore_ascii_case(trimmed, "javascript:").is_some()
        {
            return true;
        }
        normalize_drm_policy_url(trimmed)
            .is_some_and(|policy_url| (res_policy)(&policy_url, source_host, resource_type))
    }

    /// Fail-closed gate for downloads initiated inside a WebView2 DRM tab
    /// (invoked via `ICoreWebView2_4::add_DownloadStarting` through `with_download_started_handler`).
    /// Blocks loopback/local-IPC/file downloads, non-HTTP(S) smuggling (`blob:`/`data:`),
    /// `nav_policy` denials (Kill-Switch/Lockdown/Adblocker), and dangerous executable extensions.
    pub(super) fn is_allowed_drm_download(
        dl_url: &str,
        dest_path: &Path,
        bind_port: u16,
        nav_policy: &DrmNavigationPolicyFn,
    ) -> bool {
        let trimmed = dl_url.trim();
        if !is_allowed_drm_navigation_url(trimmed, bind_port, nav_policy)
            || is_dangerous_download_url(trimmed)
        {
            return false;
        }
        !dest_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_dangerous_download_name)
    }

    /// Fail-closed gate for top-level WebView2 DRM navigations and new-window requests.
    /// Rejects control chars, `file:`, local IPC, non-HTTP(S) schemes, and `nav_policy` denials,
    /// while normalizing uppercase `HTTP://`/`HTTPS://` schemes before calling `nav_policy`.
    pub(super) fn is_allowed_drm_navigation_url(
        url: &str,
        bind_port: u16,
        nav_policy: &DrmNavigationPolicyFn,
    ) -> bool {
        let trimmed = url.trim();
        if has_disallowed_drm_url_prefix(trimmed, bind_port)
            || extract_http_host_slice(trimmed).is_none()
        {
            return false;
        }
        normalize_drm_policy_url(trimmed).is_some_and(|policy_url| (nav_policy)(&policy_url))
    }

    /// Queries `ICoreWebView2_8` from `ICoreWebView2` via COM `IUnknown::QueryInterface`
    /// so native tab audio muting (`SetIsMuted`) works without requiring extra crate dependencies.
    unsafe fn query_webview2_8(
        core_wv: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
    ) -> Option<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_8> {
        use webview2_com::Microsoft::Web::WebView2::Win32::{ICoreWebView2, ICoreWebView2_8};
        const _: () = assert!(
            core::mem::size_of::<ICoreWebView2>() == core::mem::size_of::<*mut core::ffi::c_void>()
        );
        const _: () = assert!(
            core::mem::size_of::<ICoreWebView2_8>()
                == core::mem::size_of::<*mut core::ffi::c_void>()
        );
        #[repr(C)]
        struct ComGuid {
            data1: u32,
            data2: u16,
            data3: u16,
            data4: [u8; 8],
        }
        #[repr(C)]
        struct IUnknownVtblRaw {
            query_interface: unsafe extern "system" fn(
                *mut core::ffi::c_void,
                *const ComGuid,
                *mut *mut core::ffi::c_void,
            ) -> i32,
            _add_ref: unsafe extern "system" fn(*mut core::ffi::c_void) -> u32,
            _release: unsafe extern "system" fn(*mut core::ffi::c_void) -> u32,
        }
        // IID of ICoreWebView2_8: E9632730-6E1E-43AB-B7B8-7B2C9E62E094
        const IID_ICOREWEBVIEW2_8: ComGuid = ComGuid {
            data1: 0xe963_2730,
            data2: 0x6e1e,
            data3: 0x43ab,
            data4: [0xb7, 0xb8, 0x7b, 0x2c, 0x9e, 0x62, 0xe0, 0x94],
        };
        let raw_ptr = *(core_wv as *const ICoreWebView2 as *const *mut core::ffi::c_void);
        if raw_ptr.is_null() {
            return None;
        }
        let vtbl = *(raw_ptr as *const *const IUnknownVtblRaw);
        if vtbl.is_null() {
            return None;
        }
        let mut out_ptr: *mut core::ffi::c_void = core::ptr::null_mut();
        let hr = ((*vtbl).query_interface)(raw_ptr, &IID_ICOREWEBVIEW2_8, &mut out_ptr);
        if hr >= 0 && !out_ptr.is_null() {
            Some(core::mem::transmute::<*mut core::ffi::c_void, ICoreWebView2_8>(out_ptr))
        } else {
            None
        }
    }

    /// Queries `ICoreWebView2_3` from `ICoreWebView2` via COM `IUnknown::QueryInterface`
    /// to support `TrySuspend` / `Resume` on idle non-audible DRM tabs.
    unsafe fn query_webview2_3(
        core_wv: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
    ) -> Option<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_3> {
        use webview2_com::Microsoft::Web::WebView2::Win32::{ICoreWebView2, ICoreWebView2_3};
        const _: () = assert!(
            core::mem::size_of::<ICoreWebView2>() == core::mem::size_of::<*mut core::ffi::c_void>()
        );
        const _: () = assert!(
            core::mem::size_of::<ICoreWebView2_3>()
                == core::mem::size_of::<*mut core::ffi::c_void>()
        );
        #[repr(C)]
        struct ComGuid {
            data1: u32,
            data2: u16,
            data3: u16,
            data4: [u8; 8],
        }
        #[repr(C)]
        struct IUnknownVtblRaw {
            query_interface: unsafe extern "system" fn(
                *mut core::ffi::c_void,
                *const ComGuid,
                *mut *mut core::ffi::c_void,
            ) -> i32,
            _add_ref: unsafe extern "system" fn(*mut core::ffi::c_void) -> u32,
            _release: unsafe extern "system" fn(*mut core::ffi::c_void) -> u32,
        }
        // IID of ICoreWebView2_3: A0D6DF20-3B92-416D-AA0C-437A9C727857
        const IID_ICOREWEBVIEW2_3: ComGuid = ComGuid {
            data1: 0xa0d6_df20,
            data2: 0x3b92,
            data3: 0x416d,
            data4: [0xaa, 0x0c, 0x43, 0x7a, 0x9c, 0x72, 0x78, 0x57],
        };
        let raw_ptr = *(core_wv as *const ICoreWebView2 as *const *mut core::ffi::c_void);
        if raw_ptr.is_null() {
            return None;
        }
        let vtbl = *(raw_ptr as *const *const IUnknownVtblRaw);
        if vtbl.is_null() {
            return None;
        }
        let mut out_ptr: *mut core::ffi::c_void = core::ptr::null_mut();
        let hr = ((*vtbl).query_interface)(raw_ptr, &IID_ICOREWEBVIEW2_3, &mut out_ptr);
        if hr >= 0 && !out_ptr.is_null() {
            Some(core::mem::transmute::<*mut core::ffi::c_void, ICoreWebView2_3>(out_ptr))
        } else {
            None
        }
    }

    /// Queries `ICoreWebView2_19` from `ICoreWebView2` via COM `IUnknown::QueryInterface`
    /// to support `SetMemoryUsageTargetLevel` (`LOW` / `NORMAL`) on background DRM tabs.
    unsafe fn query_webview2_19(
        core_wv: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
    ) -> Option<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_19> {
        use webview2_com::Microsoft::Web::WebView2::Win32::{ICoreWebView2, ICoreWebView2_19};
        const _: () = assert!(
            core::mem::size_of::<ICoreWebView2>() == core::mem::size_of::<*mut core::ffi::c_void>()
        );
        const _: () = assert!(
            core::mem::size_of::<ICoreWebView2_19>()
                == core::mem::size_of::<*mut core::ffi::c_void>()
        );
        #[repr(C)]
        struct ComGuid {
            data1: u32,
            data2: u16,
            data3: u16,
            data4: [u8; 8],
        }
        #[repr(C)]
        struct IUnknownVtblRaw {
            query_interface: unsafe extern "system" fn(
                *mut core::ffi::c_void,
                *const ComGuid,
                *mut *mut core::ffi::c_void,
            ) -> i32,
            _add_ref: unsafe extern "system" fn(*mut core::ffi::c_void) -> u32,
            _release: unsafe extern "system" fn(*mut core::ffi::c_void) -> u32,
        }
        // IID of ICoreWebView2_19: 6921F954-79B0-437F-A997-C85811897C68
        const IID_ICOREWEBVIEW2_19: ComGuid = ComGuid {
            data1: 0x6921_f954,
            data2: 0x79b0,
            data3: 0x437f,
            data4: [0xa9, 0x97, 0xc8, 0x58, 0x11, 0x89, 0x7c, 0x68],
        };
        let raw_ptr = *(core_wv as *const ICoreWebView2 as *const *mut core::ffi::c_void);
        if raw_ptr.is_null() {
            return None;
        }
        let vtbl = *(raw_ptr as *const *const IUnknownVtblRaw);
        if vtbl.is_null() {
            return None;
        }
        let mut out_ptr: *mut core::ffi::c_void = core::ptr::null_mut();
        let hr = ((*vtbl).query_interface)(raw_ptr, &IID_ICOREWEBVIEW2_19, &mut out_ptr);
        if hr >= 0 && !out_ptr.is_null() {
            Some(core::mem::transmute::<*mut core::ffi::c_void, ICoreWebView2_19>(out_ptr))
        } else {
            None
        }
    }

    /// Maps a WebView2 accelerator key press `(vk, ctrl, shift, alt)` to a Singularity
    /// `NativeShortcut` action string so browser shortcuts are never swallowed by DRM WebView2.
    fn map_drm_accelerator_shortcut(vk: u32, ctrl: bool, shift: bool, alt: bool) -> Option<String> {
        const VK_TAB: u32 = 0x09;
        const VK_LEFT: u32 = 0x25;
        const VK_RIGHT: u32 = 0x27;
        const VK_0: u32 = 0x30;
        const VK_1: u32 = 0x31;
        const VK_9: u32 = 0x39;
        const VK_D: u32 = 0x44;
        const VK_I: u32 = 0x49;
        const VK_L: u32 = 0x4C;
        const VK_M: u32 = 0x4D;
        const VK_N: u32 = 0x4E;
        const VK_R: u32 = 0x52;
        const VK_T: u32 = 0x54;
        const VK_W: u32 = 0x57;
        const VK_NUMPAD0: u32 = 0x60;
        const VK_NUMPAD1: u32 = 0x61;
        const VK_NUMPAD9: u32 = 0x69;
        const VK_ADD: u32 = 0x6B;
        const VK_SUBTRACT: u32 = 0x6D;
        const VK_F4: u32 = 0x73;
        const VK_F5: u32 = 0x74;
        const VK_F6: u32 = 0x75;
        const VK_F11: u32 = 0x7A;
        const VK_F12: u32 = 0x7B;
        const VK_BROWSER_BACK: u32 = 0xA6;
        const VK_BROWSER_FORWARD: u32 = 0xA7;
        const VK_OEM_PLUS: u32 = 0xBB;
        const VK_OEM_MINUS: u32 = 0xBD;

        let no_mods = !ctrl && !shift && !alt;
        let ctrl_only = ctrl && !alt;
        let alt_only = alt && !ctrl;

        if vk == VK_BROWSER_BACK || (alt_only && !shift && vk == VK_LEFT) {
            return Some("web_back".to_string());
        }
        if vk == VK_BROWSER_FORWARD || (alt_only && !shift && vk == VK_RIGHT) {
            return Some("web_forward".to_string());
        }
        if ctrl_only && !shift && (vk == VK_OEM_PLUS || vk == VK_ADD) {
            return Some("zoom_in".to_string());
        }
        if ctrl_only && !shift && (vk == VK_OEM_MINUS || vk == VK_SUBTRACT) {
            return Some("zoom_out".to_string());
        }
        if ctrl_only && !shift && (vk == VK_0 || vk == VK_NUMPAD0) {
            return Some("zoom_reset".to_string());
        }
        if (no_mods && vk == VK_F12) || (ctrl_only && shift && vk == VK_I) {
            return Some("devtools_toggle".to_string());
        }
        if ctrl_only && !shift && vk == VK_M {
            return Some("toggle_mute_tab".to_string());
        }

        let ui_shortcut: Option<(&'static str, Option<u32>)> = if no_mods && vk == VK_F11 {
            Some(("toggle_fullscreen", None))
        } else if ctrl_only && shift && vk == VK_T {
            Some(("reopen_closed_tab", None))
        } else if ctrl_only && !shift && vk == VK_T {
            Some(("new_tab", None))
        } else if ctrl_only && shift && vk == VK_N {
            Some(("new_private_window", None))
        } else if ctrl_only && !shift && vk == VK_N {
            Some(("new_window", None))
        } else if ctrl_only && !shift && (vk == VK_W || vk == VK_F4) {
            Some(("close_active_tab", None))
        } else if (ctrl_only && !shift && vk == VK_L)
            || (alt_only && !shift && vk == VK_D)
            || (no_mods && vk == VK_F6)
        {
            Some(("focus_omnibar", None))
        } else if ctrl_only && shift && vk == VK_TAB {
            Some(("prev_tab", None))
        } else if ctrl_only && !shift && vk == VK_TAB {
            Some(("next_tab", None))
        } else if (ctrl_only && shift && vk == VK_R) || (ctrl_only && !shift && vk == VK_F5) {
            Some(("hard_reload_tab", None))
        } else if (ctrl_only && !shift && vk == VK_R) || (no_mods && vk == VK_F5) {
            Some(("reload_tab", None))
        } else if ctrl_only && !shift && (VK_1..=VK_9).contains(&vk) {
            Some(("jump_tab", Some(vk - VK_0)))
        } else if ctrl_only && !shift && (VK_NUMPAD1..=VK_NUMPAD9).contains(&vk) {
            Some(("jump_tab", Some(vk - VK_NUMPAD0)))
        } else {
            None
        };

        ui_shortcut.map(|(act, idx)| match idx {
            Some(n) => format!(r#"ui_shortcut:{{"k":"shortcut","a":"{}","n":{}}}"#, act, n),
            None => format!(r#"ui_shortcut:{{"k":"shortcut","a":"{}"}}"#, act),
        })
    }

    /// Shared WebView2 browser context backed by `<roaming_root>/drm-webview2`.
    pub type DrmWebContext = wry::WebContext;

    /// Creates a shared `DrmWebContext` backed by `<roaming_root>/drm-webview2`.
    pub fn create_drm_web_context(roaming_root: &Path) -> DrmWebContext {
        let data_dir = roaming_root.join("drm-webview2");
        if ensure_safe_dir(roaming_root) {
            let _ = ensure_safe_dir(&data_dir);
        }
        wry::WebContext::new(Some(data_dir))
    }

    #[derive(Default)]
    struct ComEventTokens {
        frame_nav: Option<i64>,
        web_res: Option<i64>,
        fullscreen: Option<i64>,
        history: Option<i64>,
        accelerator: Option<i64>,
    }

    fn cleanup_com_event_tokens(
        core_wv: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2,
        core_ctrl: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Controller,
        tokens: &mut ComEventTokens,
    ) {
        unsafe {
            if let Some(tok) = tokens.frame_nav.take() {
                let _ = core_wv.remove_FrameNavigationStarting(tok);
            }
            if let Some(tok) = tokens.web_res.take() {
                let _ = core_wv.remove_WebResourceRequested(tok);
            }
            if let Some(tok) = tokens.fullscreen.take() {
                let _ = core_wv.remove_ContainsFullScreenElementChanged(tok);
            }
            if let Some(tok) = tokens.history.take() {
                let _ = core_wv.remove_HistoryChanged(tok);
            }
            if let Some(tok) = tokens.accelerator.take() {
                let _ = core_ctrl.remove_AcceleratorKeyPressed(tok);
            }
        }
    }

    fn drm_devtools_enabled() -> bool {
        cfg!(debug_assertions)
            || std::env::var("SINGULARITY_DRM_DEVTOOLS")
                .is_ok_and(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"))
    }

    /// Embedded Windows WebView2 child browser used exclusively for signed VMP/PlayReady DRM tabs.
    /// Never exposes `window.ipc` to web content.
    pub struct DrmWebViewHandle {
        webview: wry::WebView,
        zoom_factor: std::sync::atomic::AtomicU64,
        last_url: Arc<Mutex<String>>,
        can_back: Arc<AtomicBool>,
        can_fwd: Arc<AtomicBool>,
        muted: AtomicBool,
        com_tokens: Mutex<ComEventTokens>,
    }

    impl DrmWebViewHandle {
        #[allow(clippy::too_many_arguments)]
        pub fn spawn(
            window: &tao::window::Window,
            web_context: &mut wry::WebContext,
            x: i32,
            y: i32,
            w: u32,
            h: u32,
            url: &str,
            tab_id: u64,
            bind_port: u16,
            is_private: bool,
            sink: CefEventSink,
            nav_policy: DrmNavigationPolicyFn,
            res_policy: DrmResourcePolicyFn,
        ) -> Result<Self, String> {
            // Fail-closed validation of the initial URL before creating any child WebView2.
            if !is_allowed_drm_navigation_url(url, bind_port, &nav_policy) {
                return Err("Navigation blocked by Singularity DRM security policy".into());
            }

            let last_url = Arc::new(Mutex::new(url.to_string()));
            let can_back = Arc::new(AtomicBool::new(false));
            let can_fwd = Arc::new(AtomicBool::new(false));

            let nav_sink = Arc::clone(&sink);
            let nav_last_url = Arc::clone(&last_url);
            let nav_policy_cb = Arc::clone(&nav_policy);

            let nw_sink = Arc::clone(&sink);
            let nw_last_url = Arc::clone(&last_url);
            let nw_policy_cb = Arc::clone(&nav_policy);
            let dl_policy_cb = Arc::clone(&nav_policy);

            let pl_sink = Arc::clone(&sink);
            let pl_last_url = Arc::clone(&last_url);
            let pl_can_back = Arc::clone(&can_back);
            let pl_can_fwd = Arc::clone(&can_fwd);

            let title_sink = Arc::clone(&sink);

            // SECURITY (N4 #4): Do NOT register any JS IPC bridge — never expose `window.ipc` to web pages!
            let webview = wry::WebViewBuilder::new_with_web_context(web_context)
                .with_bounds(wry::Rect {
                    position: wry::dpi::PhysicalPosition::new(x, y).into(),
                    size: wry::dpi::PhysicalSize::new(w.max(1), h.max(1)).into(),
                })
                .with_visible(false)
                .with_focused(false)
                .with_background_color((12, 13, 18, 255))
                .with_theme(wry::Theme::Dark)
                .with_autoplay(true)
                .with_incognito(is_private)
                .with_devtools(drm_devtools_enabled())
                // SECURITY (WIN-01): Defer initial `load_url(url)` until AFTER COM
                // `FrameNavigationStarting` and `WebResourceRequested` filters are registered
                // so the first document/subresource fetch cannot bypass shield/kill-switch policy.
                .with_navigation_handler(move |nav_url| {
                    if !is_allowed_drm_navigation_url(&nav_url, bind_port, &nav_policy_cb) {
                        return false;
                    }
                    update_last_url(&nav_last_url, &nav_url);
                    (nav_sink)(CefCallbackEvent::AddressChanged {
                        tab_id,
                        url: nav_url,
                    });
                    true
                })
                .with_new_window_req_handler(move |req_url, _features| {
                    if is_allowed_drm_navigation_url(&req_url, bind_port, &nw_policy_cb) {
                        let current = nw_last_url
                            .lock()
                            .map(|g| g.clone())
                            .unwrap_or_default();
                        if is_safe_drm_oauth_or_same_site_popup_url(&req_url, &current) {
                            return wry::NewWindowResponse::Allow;
                        }
                        (nw_sink)(CefCallbackEvent::OpenNewTab {
                            url: req_url,
                            background: false,
                            from_ui: false,
                        });
                    }
                    wry::NewWindowResponse::Deny
                })
                .with_on_page_load_handler(move |event, load_url| {
                    if extract_http_host_slice(&load_url).is_some() {
                        update_last_url(&pl_last_url, &load_url);
                        match event {
                            wry::PageLoadEvent::Started => {
                                (pl_sink)(CefCallbackEvent::PageStarted {
                                    tab_id,
                                    url: load_url,
                                });
                            }
                            wry::PageLoadEvent::Finished => {
                                (pl_sink)(CefCallbackEvent::PageFinished {
                                    tab_id,
                                    url: load_url,
                                    http_status: 200,
                                });
                                (pl_sink)(CefCallbackEvent::NavigationStateChanged {
                                    tab_id,
                                    can_go_back: pl_can_back.load(Ordering::Acquire),
                                    can_go_forward: pl_can_fwd.load(Ordering::Acquire),
                                    is_loading: false,
                                });
                            }
                        }
                    }
                })
                .with_document_title_changed_handler(move |title| {
                    if !title.is_empty() {
                        (title_sink)(CefCallbackEvent::TitleChanged { tab_id, title });
                    }
                })
                // Registers `ICoreWebView2_4::add_DownloadStarting` natively via `wry`:
                // cancels loopback/IPC, Kill-Switch/Lockdown/Adblocker, non-HTTP(S), and dangerous downloads.
                .with_download_started_handler(move |dl_url, dest_path| {
                    is_allowed_drm_download(&dl_url, dest_path.as_path(), bind_port, &dl_policy_cb)
                })
                .build_as_child(window)
                .map_err(|e| format!("Failed to spawn DRM WebView2 tab: {}", e))?;

            // Attach native WebView2 COM handlers directly on `ICoreWebView2` (zero JS injection!).
            // Fail closed if any security-critical COM filter registration fails.
            let core_wv = webview.webview();
            let core_ctrl = webview.controller();
            let core_env = webview.environment();
            let mut registered_tokens = ComEventTokens::default();
            let com_filters_res: Result<(), String> = unsafe {
                if let Ok(settings) = core_wv.Settings() {
                    let _ = settings.SetIsStatusBarEnabled(false);
                }

                // 1. Subframe (`<iframe>`) navigation filter enforcing local-IPC guard + lock-free
                //    `res_policy` (AtomicSocketKillSwitch + adblock_cache with `SubFrame`).
                let frame_res_policy = Arc::clone(&res_policy);
                let frame_last_url = Arc::clone(&last_url);
                let mut frame_nav_token: i64 = 0;
                let frame_nav_handler =
                    webview2_com::NavigationStartingEventHandler::create(Box::new(
                        move |_sender, args| {
                            if let Some(args) = args {
                                let mut uri_pwstr = Default::default();
                                let allowed = if args.Uri(&mut uri_pwstr).is_ok() {
                                    let frame_url = webview2_com::take_pwstr(uri_pwstr);
                                    let source_host =
                                        extract_source_host_from_slot(&frame_last_url);
                                    is_allowed_drm_resource_request(
                                        &frame_url,
                                        &source_host,
                                        NetworkResourceType::SubFrame,
                                        bind_port,
                                        &frame_res_policy,
                                    )
                                } else {
                                    false
                                };
                                if !allowed {
                                    let _ = args.SetCancel(true);
                                }
                            }
                            Ok(())
                        },
                    ));
                core_wv
                    .add_FrameNavigationStarting(&frame_nav_handler, &mut frame_nav_token)
                    .map_err(|e| format!("Failed registering FrameNavigationStarting filter: {e}"))?;
                registered_tokens.frame_nav = Some(frame_nav_token);

                // 2. Lock-free network-layer subresource filter across ALL resource contexts
                //    mapping `COREWEBVIEW2_WEB_RESOURCE_CONTEXT` to the real `NetworkResourceType`
                //    and short-circuiting disallowed requests with a synthetic 403.
                let wildcard_filter = webview2_com::CoTaskMemPWSTR::from("*");
                core_wv
                    .AddWebResourceRequestedFilter(
                        *wildcard_filter.as_ref().as_pcwstr(),
                        webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
                    )
                    .map_err(|e| format!("Failed registering WebResourceRequested filter: {e}"))?;
                let res_policy_cb = Arc::clone(&res_policy);
                let res_last_url = Arc::clone(&last_url);
                let mut res_token: i64 = 0;
                let res_handler = webview2_com::WebResourceRequestedEventHandler::create(Box::new(
                    move |_sender, args| {
                        if let Some(args) = args {
                            let mut ctx = Default::default();
                            let resource_type = if args.ResourceContext(&mut ctx).is_ok() {
                                map_webview2_resource_context(ctx)
                            } else {
                                NetworkResourceType::XmlHttpRequestFetch
                            };
                            let allowed = match args.Request() {
                                Ok(req) => {
                                    let mut uri_pwstr = Default::default();
                                    if req.Uri(&mut uri_pwstr).is_ok() {
                                        let req_url = webview2_com::take_pwstr(uri_pwstr);
                                        let source_host =
                                            extract_source_host_from_slot(&res_last_url);
                                        is_allowed_drm_resource_request(
                                            &req_url,
                                            &source_host,
                                            resource_type,
                                            bind_port,
                                            &res_policy_cb,
                                        )
                                    } else {
                                        false
                                    }
                                }
                                Err(_) => false,
                            };
                            if !allowed {
                                let reason = webview2_com::CoTaskMemPWSTR::from(
                                    "Blocked by Singularity Policy",
                                );
                                let headers = webview2_com::CoTaskMemPWSTR::from(
                                    "Content-Type: text/plain; charset=utf-8\r\nCache-Control: no-store",
                                );
                                if let Ok(resp) = core_env.CreateWebResourceResponse(
                                    None,
                                    403,
                                    *reason.as_ref().as_pcwstr(),
                                    *headers.as_ref().as_pcwstr(),
                                ) {
                                    let _ = args.SetResponse(&resp);
                                }
                            }
                        }
                        Ok(())
                    },
                ));
                core_wv
                    .add_WebResourceRequested(&res_handler, &mut res_token)
                    .map_err(|e| format!("Failed registering WebResourceRequested handler: {e}"))?;
                registered_tokens.web_res = Some(res_token);
                Ok(())
            };
            if let Err(err) = com_filters_res {
                cleanup_com_event_tokens(&core_wv, &core_ctrl, &mut registered_tokens);
                let _ = webview.set_visible(false);
                let _ = unsafe { core_ctrl.Close() };
                return Err(err);
            }

            unsafe {
                let fs_sink = Arc::clone(&sink);
                let mut fs_token: i64 = 0;
                let fs_handler = webview2_com::ContainsFullScreenElementChangedEventHandler::create(
                    Box::new(move |sender, _| {
                        if let Some(wv) = sender {
                            let mut is_fs = Default::default();
                            if wv.ContainsFullScreenElement(&mut is_fs).is_ok() {
                                (fs_sink)(CefCallbackEvent::FullscreenChanged {
                                    tab_id,
                                    enabled: is_fs.as_bool(),
                                });
                            }
                        }
                        Ok(())
                    }),
                );
                if core_wv
                    .add_ContainsFullScreenElementChanged(&fs_handler, &mut fs_token)
                    .is_ok()
                {
                    registered_tokens.fullscreen = Some(fs_token);
                }

                let hist_sink = Arc::clone(&sink);
                let hist_back = Arc::clone(&can_back);
                let hist_fwd = Arc::clone(&can_fwd);
                let hist_last_url = Arc::clone(&last_url);
                let mut hist_token: i64 = 0;
                let hist_handler =
                    webview2_com::HistoryChangedEventHandler::create(Box::new(move |sender, _| {
                        if let Some(wv) = sender {
                            let mut b = Default::default();
                            let mut f = Default::default();
                            let back_ok = wv.CanGoBack(&mut b).is_ok() && b.as_bool();
                            let fwd_ok = wv.CanGoForward(&mut f).is_ok() && f.as_bool();
                            hist_back.store(back_ok, Ordering::Release);
                            hist_fwd.store(fwd_ok, Ordering::Release);
                            (hist_sink)(CefCallbackEvent::NavigationStateChanged {
                                tab_id,
                                can_go_back: back_ok,
                                can_go_forward: fwd_ok,
                                is_loading: false,
                            });

                            // Keep address bar in sync across SPA `history.pushState` transitions
                            // (Netflix, Disney+, Prime Video, Canal+, Max).
                            let mut src_pwstr = Default::default();
                            if wv.Source(&mut src_pwstr).is_ok() {
                                let src = webview2_com::take_pwstr(src_pwstr);
                                if extract_http_host_slice(&src).is_some()
                                    && update_last_url(&hist_last_url, &src)
                                {
                                    (hist_sink)(CefCallbackEvent::AddressChanged {
                                        tab_id,
                                        url: src,
                                    });
                                }
                            }
                        }
                        Ok(())
                    }));
                if core_wv
                    .add_HistoryChanged(&hist_handler, &mut hist_token)
                    .is_ok()
                {
                    registered_tokens.history = Some(hist_token);
                }

                // Forward browser shortcuts (`Ctrl+T`, `Ctrl+W`, `Ctrl+L`, `Ctrl+Tab`, `F11`, etc.)
                // to Singularity instead of letting WebView2 swallow them.
                let accel_sink = Arc::clone(&sink);
                let mut accel_token: i64 = 0;
                let accel_handler = webview2_com::AcceleratorKeyPressedEventHandler::create(
                    Box::new(move |_sender, args| {
                        use webview2_com::Microsoft::Web::WebView2::Win32::{
                            COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN,
                            COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_DOWN,
                        };
                        #[link(name = "user32")]
                        extern "system" {
                            fn GetKeyState(n_virt_key: i32) -> i16;
                        }
                        const VK_SHIFT: i32 = 0x10;
                        const VK_CONTROL: i32 = 0x11;
                        const VK_MENU: i32 = 0x12;

                        if let Some(args) = args {
                            let mut kind = Default::default();
                            let is_key_down = args.KeyEventKind(&mut kind).is_ok()
                                && (kind == COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN
                                    || kind == COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_DOWN);
                            if is_key_down {
                                let mut vk: u32 = 0;
                                if args.VirtualKey(&mut vk).is_ok() {
                                    let ctrl = (GetKeyState(VK_CONTROL) as u16 & 0x8000) != 0;
                                    let shift = (GetKeyState(VK_SHIFT) as u16 & 0x8000) != 0;
                                    let alt = (GetKeyState(VK_MENU) as u16 & 0x8000) != 0;
                                    if let Some(action) =
                                        map_drm_accelerator_shortcut(vk, ctrl, shift, alt)
                                    {
                                        (accel_sink)(CefCallbackEvent::NativeShortcut {
                                            tab_id,
                                            action,
                                        });
                                        let _ = args.SetHandled(true);
                                    }
                                }
                            }
                        }
                        Ok(())
                    }),
                );
                if core_ctrl
                    .add_AcceleratorKeyPressed(&accel_handler, &mut accel_token)
                    .is_ok()
                {
                    registered_tokens.accelerator = Some(accel_token);
                }
            }

            // Now that all COM security filters are active, initiate the initial navigation.
            if let Err(err) = webview.load_url(url) {
                cleanup_com_event_tokens(&core_wv, &core_ctrl, &mut registered_tokens);
                let _ = webview.set_visible(false);
                let _ = unsafe { core_ctrl.Close() };
                return Err(format!("Failed navigating DRM WebView2 tab: {}", err));
            }

            Ok(Self {
                webview,
                zoom_factor: std::sync::atomic::AtomicU64::new(1.0_f64.to_bits()),
                last_url,
                can_back,
                can_fwd,
                muted: AtomicBool::new(false),
                com_tokens: Mutex::new(registered_tokens),
            })
        }

        pub fn set_bounds(&self, x: i32, y: i32, w: u32, h: u32) -> bool {
            let rect = wry::Rect {
                position: wry::dpi::PhysicalPosition::new(x, y).into(),
                size: wry::dpi::PhysicalSize::new(w.max(1), h.max(1)).into(),
            };
            self.webview.set_bounds(rect).is_ok()
        }

        pub fn set_visible(&self, visible: bool) -> bool {
            self.webview.set_visible(visible).is_ok()
        }

        pub fn focus(&self) {
            let _ = self.webview.focus();
        }

        pub fn load_url(&self, url: &str) {
            let _ = self.webview.load_url(url);
        }

        pub fn url(&self) -> Option<String> {
            if let Ok(current) = self.webview.url() {
                if !current.is_empty() {
                    update_last_url(&self.last_url, &current);
                    return Some(current);
                }
            }
            let guard = self.last_url.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_empty() {
                None
            } else {
                Some(guard.clone())
            }
        }

        pub fn evaluate_script(&self, js: &str) {
            let _ = self.webview.evaluate_script(js);
        }

        pub fn reload(&self) {
            let _ = self.webview.reload();
        }

        pub fn can_go_back(&self) -> bool {
            if let Ok(val) = self.webview.can_go_back() {
                self.can_back.store(val, Ordering::Release);
                return val;
            }
            self.can_back.load(Ordering::Acquire)
        }

        pub fn can_go_forward(&self) -> bool {
            if let Ok(val) = self.webview.can_go_forward() {
                self.can_fwd.store(val, Ordering::Release);
                return val;
            }
            self.can_fwd.load(Ordering::Acquire)
        }

        pub fn go_back(&self) -> bool {
            if self.can_go_back() {
                self.webview.go_back().is_ok()
            } else {
                false
            }
        }

        pub fn go_forward(&self) -> bool {
            if self.can_go_forward() {
                self.webview.go_forward().is_ok()
            } else {
                false
            }
        }

        pub fn zoom_step(&self, delta: f64) -> i32 {
            let cur = f64::from_bits(self.zoom_factor.load(Ordering::Acquire));
            let safe_cur = if cur.is_finite() && cur > 0.0 { cur } else { 1.0 };
            if !delta.is_finite() {
                return (safe_cur * 100.0).round() as i32;
            }
            // Match CEF's logarithmic 1.2^level zoom curve so +/-0.5 steps yield identical %.
            let cur_level = safe_cur.max(0.25).log(1.2);
            let mut next_level = (cur_level + delta).clamp(-4.0, 5.0);
            if next_level.abs() < 0.05 {
                next_level = 0.0;
            }
            let next_factor = 1.2_f64.powf(next_level);
            self.zoom_factor
                .store(next_factor.to_bits(), Ordering::Release);
            let _ = self.webview.zoom(next_factor);
            (next_factor * 100.0).round() as i32
        }

        pub fn zoom_reset(&self) -> i32 {
            self.zoom_factor
                .store(1.0_f64.to_bits(), Ordering::Release);
            let _ = self.webview.zoom(1.0);
            100
        }

        pub fn set_zoom_level(&self, zoom_level: f64) {
            if !zoom_level.is_finite() {
                return;
            }
            let clamped = zoom_level.clamp(-8.0, 9.0);
            let factor = 1.2_f64.powf(clamped).clamp(0.25, 5.0);
            self.zoom_factor
                .store(factor.to_bits(), Ordering::Release);
            let _ = self.webview.zoom(factor);
        }

        fn unregister_com_handlers(&self) {
            let mut tokens = {
                let mut guard = self.com_tokens.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *guard)
            };
            let core_wv = self.webview.webview();
            let core_ctrl = self.webview.controller();
            cleanup_com_event_tokens(&core_wv, &core_ctrl, &mut tokens);
        }

        pub fn close_force(&self) {
            self.unregister_com_handlers();
            let _ = self.webview.set_visible(false);
            let _ = unsafe { self.webview.controller().Close() };
        }

        pub fn open_devtools(&self) {
            if !drm_devtools_enabled() {
                return;
            }
            unsafe {
                let _ = self.webview.webview().OpenDevToolsWindow();
            }
        }

        pub fn set_audio_muted(&self, muted: bool) -> bool {
            const MUTE_JS: &str = "(function(){try{document.querySelectorAll('video,audio').forEach(function(m){m.muted=true;});}catch(_e){}})();";
            const UNMUTE_JS: &str = "(function(){try{document.querySelectorAll('video,audio').forEach(function(m){m.muted=false;});}catch(_e){}})();";
            self.muted.store(muted, Ordering::Release);
            let native_ok = unsafe {
                query_webview2_8(&self.webview.webview())
                    .and_then(|wv8| wv8.SetIsMuted(muted).ok())
                    .is_some()
            };
            if native_ok {
                return true;
            }
            self.webview
                .evaluate_script(if muted { MUTE_JS } else { UNMUTE_JS })
                .is_ok()
        }

        pub fn is_audio_muted(&self) -> bool {
            self.muted.load(Ordering::Acquire)
        }

        /// Attempts to suspend this DRM WebView2 via `ICoreWebView2_3::TrySuspend`.
        /// Refuses to suspend when `audible` or `pip_active` is `true` so live playback is never killed.
        #[allow(dead_code)]
        pub fn try_suspend(&self, audible: bool, pip_active: bool) -> bool {
            if audible || pip_active {
                return false;
            }
            // SAFETY: `query_webview2_3` returns an AddRef'd COM pointer checked for null before call.
            unsafe {
                query_webview2_3(&self.webview.webview())
                    .and_then(|wv3| wv3.TrySuspend(None).ok())
                    .is_some()
            }
        }

        /// Resumes a previously suspended DRM WebView2 via `ICoreWebView2_3::Resume`.
        #[allow(dead_code)]
        pub fn resume(&self) -> bool {
            // SAFETY: `query_webview2_3` returns an AddRef'd COM pointer checked for null before call.
            unsafe {
                query_webview2_3(&self.webview.webview())
                    .and_then(|wv3| wv3.Resume().ok())
                    .is_some()
            }
        }

        /// Adjusts WebView2 memory usage target (`LOW` when `low == true`, `NORMAL` otherwise)
        /// via `ICoreWebView2_19::SetMemoryUsageTargetLevel`.
        #[allow(dead_code)]
        pub fn set_memory_usage_target_low(&self, low: bool) -> bool {
            use webview2_com::Microsoft::Web::WebView2::Win32::{
                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
            };
            let level = if low {
                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW
            } else {
                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL
            };
            // SAFETY: `query_webview2_19` returns an AddRef'd COM pointer checked for null before call.
            unsafe {
                query_webview2_19(&self.webview.webview())
                    .and_then(|wv19| wv19.SetMemoryUsageTargetLevel(level).ok())
                    .is_some()
            }
        }
    }

    impl Drop for DrmWebViewHandle {
        fn drop(&mut self) {
            self.unregister_com_handlers();
            let _ = self.webview.set_visible(false);
        }
    }
}

#[cfg(target_os = "windows")]
pub use windows_drm::{
    create_drm_web_context, DrmNavigationPolicyFn, DrmResourcePolicyFn, DrmWebContext,
    DrmWebViewHandle,
};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DrmSitePolicy {
    pub domain: String,
    pub allow_protected_content: bool,
    pub force_signed_drm_engine: bool,
    pub allow_hardware_playready: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WidevineStatusReport {
    pub cef_widevine_ready: bool,
    pub detected_version: Option<String>,
    pub cdm_path: Option<String>,
    pub supported_vmp_domains_count: usize,
    pub playready_hybrid_available: bool,
}

/// Inspects either the Singularity roaming root (`<dir>/cef-profile`) or a direct CEF profile
/// directory (`<dir>`) and reports Widevine CDM readiness for `browser://components` and
/// `browser://media-internals`.
pub fn inspect_widevine_status(cef_profile_dir: &Path) -> WidevineStatusReport {
    let direct_root = cef_profile_dir.join("WidevineCdm");
    let nested_root = cef_profile_dir.join("cef-profile").join("WidevineCdm");

    let mut ready_dir: Option<PathBuf> = None;
    let mut detected_version: Option<String> = None;

    for cdm_root in [&direct_root, &nested_root] {
        if let Some(valid_dir) = resolve_valid_cef_widevine_hint_dir(cdm_root) {
            if let Some((ver, _)) = read_manifest_version(&valid_dir) {
                detected_version = Some(ver);
                ready_dir = Some(valid_dir);
                break;
            }
        } else if std::fs::symlink_metadata(
            cdm_root.join("latest-component-updated-widevine-cdm"),
        )
        .is_err()
        {
            if let Some((ver, valid_dir)) =
                find_newest_widevine_candidate(std::slice::from_ref(cdm_root))
            {
                detected_version = Some(ver);
                ready_dir = Some(valid_dir);
                break;
            }
        }
    }

    let cdm_path = ready_dir
        .as_ref()
        .map(|p| {
            #[cfg(target_os = "windows")]
            {
                strip_win_verbatim_prefix(p)
            }
            #[cfg(not(target_os = "windows"))]
            {
                p.to_string_lossy().to_string()
            }
        })
        .or_else(|| {
            if is_safe_dir(&nested_root) {
                Some(nested_root.to_string_lossy().to_string())
            } else if is_safe_dir(&direct_root) {
                Some(direct_root.to_string_lossy().to_string())
            } else {
                None
            }
        });

    WidevineStatusReport {
        cef_widevine_ready: ready_dir.is_some() && detected_version.is_some(),
        detected_version,
        cdm_path,
        supported_vmp_domains_count: VMP_DRM_DOMAINS.len(),
        playready_hybrid_available: cfg!(target_os = "windows"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_test_dir(tag: &str) -> PathBuf {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "singularity_drm_test_{}_{}_{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn test_requires_vmp_drm_engine_classification_and_edge_cases() {
        // Exact apex domains, subdomains, ports, uppercase, userinfo, trailing dot
        let positives = [
            "https://netflix.com/browse",
            "https://www.netflix.com/watch/80100172",
            "HTTPS://APP.DISNEYPLUS.COM:443/en-us/home",
            "http://www.primevideo.com./detail/abc",
            "https://user:pass@canalplus.com/live",
            "https://www.mycanal.fr/chaines",
            "https://tv.apple.com/us/show/severance",
            "https://play.max.com/video",
            "https://play.hbomax.com/page",
            "https://www.paramountplus.com/shows/",
            "https://www.hulu.com/hub/home",
            "https://www.peacocktv.com/watch",
            "https://www.dazn.com/en-FR/home",
            "https://app.molotov.tv/home",
            "https://www.france.tv/france-2/direct.html",
            "https://www.tf1.fr/tf1/direct",
            "https://www.m6plus.m6.fr/direct",
            "https://play.discoveryplus.com/",
            "https://www.hotstar.com/in",
            "https://www.starplus.com/",
            "https://www.rakuten.tv/fr",
            "https://www.fubo.tv/welcome",
            "https://watch.sling.com/",
            "https://www.crunchyroll.com/watch/GR751KNZY",
        ];
        for url in positives {
            assert!(
                requires_vmp_drm_engine(url),
                "expected VMP DRM engine for {}",
                url
            );
        }

        // Non-DRM, spoofed domains, non-HTTP schemes, local addresses, malformed URLs
        let negatives = [
            "https://youtube.com/watch?v=dQw4w9WgXcQ",
            "https://github.com/MyMasha/Singularity",
            "https://apple.com/iphone",
            "https://evilnetflix.com/watch",
            "https://netflix.com.evil.org/watch",
            "https://m6.fr/",
            "file:///netflix.com/index.html",
            "javascript://netflix.com/%0aalert(1)",
            "about:blank",
            "singularity://settings",
            "chrome-extension://abcdefghijklmnop/popup.html",
            "http://127.0.0.1:8080/netflix.com",
            "http://localhost:3000/netflix.com",
            "https://netflix.com:0/watch",
            "https://netflix.com:99999/watch",
            "ht\ttps://netflix.com/",
            "",
        ];
        for url in negatives {
            assert!(
                !requires_vmp_drm_engine(url),
                "did NOT expect VMP DRM engine for {}",
                url
            );
        }
    }

    #[test]
    fn test_drm_service_labels() {
        assert_eq!(
            drm_service_label("https://www.netflix.com/watch/123"),
            Some("Netflix")
        );
        assert_eq!(
            drm_service_label("https://www.disneyplus.com/home"),
            Some("Disney+")
        );
        assert_eq!(
            drm_service_label("https://www.primevideo.com/"),
            Some("Prime Video")
        );
        assert_eq!(
            drm_service_label("https://www.canalplus.com/"),
            Some("Canal+")
        );
        assert_eq!(
            drm_service_label("https://www.mycanal.fr/"),
            Some("Canal+")
        );
        assert_eq!(
            drm_service_label("https://tv.apple.com/"),
            Some("Apple TV+")
        );
        assert_eq!(drm_service_label("https://play.max.com/"), Some("Max"));
        assert_eq!(drm_service_label("https://play.hbomax.com/"), Some("Max"));
        assert_eq!(
            drm_service_label("https://www.paramountplus.com/"),
            Some("Paramount+")
        );
        assert_eq!(drm_service_label("https://www.hulu.com/"), Some("Hulu"));
        assert_eq!(
            drm_service_label("https://www.peacocktv.com/"),
            Some("Peacock")
        );
        assert_eq!(drm_service_label("https://www.dazn.com/"), Some("DAZN"));
        assert_eq!(
            drm_service_label("https://app.molotov.tv/"),
            Some("Molotov")
        );
        assert_eq!(
            drm_service_label("https://www.france.tv/"),
            Some("France.tv")
        );
        assert_eq!(drm_service_label("https://www.tf1.fr/"), Some("TF1+"));
        assert_eq!(
            drm_service_label("https://m6plus.m6.fr/"),
            Some("M6+")
        );
        assert_eq!(
            drm_service_label("https://www.crunchyroll.com/"),
            Some("Crunchyroll")
        );
        assert_eq!(drm_service_label("https://example.org/"), None);
        assert_eq!(drm_service_label("file:///netflix.com"), None);
    }

    #[test]
    fn test_should_use_drm_engine() {
        assert!(should_use_drm_engine("https://www.netflix.com/browse", false));
        assert!(!should_use_drm_engine("https://example.com/", false));
        assert!(should_use_drm_engine("https://example.com/", true));
        assert!(should_use_drm_engine("HTTP://EXAMPLE.COM:8080/video", true));
        // Non-HTTP(S) schemes must NEVER route to the DRM engine even when manually pinned
        assert!(!should_use_drm_engine("singularity://settings", true));
        assert!(!should_use_drm_engine("file:///C:/secret.txt", true));
        assert!(!should_use_drm_engine("about:blank", true));
        assert!(!should_use_drm_engine("javascript:alert(1)", true));
    }

    #[test]
    fn test_strip_prefix_and_drm_classifiers_never_panic_on_multibyte_utf8() {
        for input in [
            "éééé://x",
            "🔥a🔥",
            "日本語",
            "ééé",
            "àààààà://netflix.com",
        ] {
            for prefix in ["https://", "http://", "wss://", "ws://", "file:", "data:", "blob:", "javascript:"] {
                assert_eq!(
                    strip_prefix_ignore_ascii_case(input, prefix),
                    None,
                    "input {:?} with prefix {:?} must return None without panicking",
                    input,
                    prefix
                );
            }
            assert!(!requires_vmp_drm_engine(input));
            assert_eq!(drm_service_label(input), None);
            assert!(!should_use_drm_engine(input, false));
            assert!(!should_use_drm_engine(input, true));
        }

        // Case-insensitive ASCII URLs must still match properly
        assert_eq!(
            strip_prefix_ignore_ascii_case("HTTPS://NETFLIX.COM/watch", "https://"),
            Some("NETFLIX.COM/watch")
        );
        assert!(requires_vmp_drm_engine("HTTPS://NETFLIX.COM/watch"));
        assert_eq!(
            drm_service_label("HTTPS://NETFLIX.COM/watch"),
            Some("Netflix")
        );
        assert!(should_use_drm_engine("HTTPS://NETFLIX.COM/watch", false));
    }

    #[test]
    fn test_ensure_cef_widevine_ready_preserves_existing_preferences_json() {
        let profile = unique_test_dir("prefs_preserve");
        let default_dir = profile.join("Default");
        std::fs::create_dir_all(&default_dir).expect("mkdir Default");
        let prefs_path = default_dir.join("Preferences");

        let initial = serde_json::json!({
            "browser": { "has_seen_welcome_page": true },
            "extensions": { "theme": { "id": "dark" } },
            "profile": {
                "name": "Singularity",
                "default_content_setting_values": {
                    "notifications": 2,
                    "geolocation": 2
                }
            }
        });
        std::fs::write(&prefs_path, serde_json::to_vec(&initial).unwrap())
            .expect("write initial Preferences");

        assert!(ensure_cef_widevine_ready(&profile));

        let updated_raw = std::fs::read_to_string(&prefs_path).expect("read updated Preferences");
        let updated: serde_json::Value =
            serde_json::from_str(&updated_raw).expect("parse updated Preferences");

        assert_eq!(updated["browser"]["has_seen_welcome_page"], true);
        assert_eq!(updated["extensions"]["theme"]["id"], "dark");
        assert_eq!(updated["profile"]["name"], "Singularity");
        assert_eq!(
            updated["profile"]["default_content_setting_values"]["notifications"],
            2
        );
        assert_eq!(
            updated["profile"]["default_content_setting_values"]["geolocation"],
            2
        );
        assert_eq!(
            updated["profile"]["default_content_setting_values"]["protected_media_identifier"],
            1
        );

        // Fresh profile without Default/Preferences creates it cleanly
        let fresh_profile = unique_test_dir("prefs_fresh");
        assert!(ensure_cef_widevine_ready(&fresh_profile));
        let fresh_raw =
            std::fs::read_to_string(fresh_profile.join("Default").join("Preferences"))
                .expect("read fresh Preferences");
        let fresh: serde_json::Value = serde_json::from_str(&fresh_raw).expect("parse fresh");
        assert_eq!(
            fresh["profile"]["default_content_setting_values"]["protected_media_identifier"],
            1
        );

        let _ = std::fs::remove_dir_all(&profile);
        let _ = std::fs::remove_dir_all(&fresh_profile);
    }

    #[test]
    fn test_widevine_candidate_version_selection_and_storage_cleanup() {
        let root = unique_test_dir("widevine_candidates");

        let make_cdm = |dir: &Path, ver: &str| {
            let dll_dir = dir.join("_platform_specific").join("win_x64");
            std::fs::create_dir_all(&dll_dir).expect("mkdir win_x64");
            std::fs::write(
                dir.join("manifest.json"),
                serde_json::json!({ "version": ver }).to_string(),
            )
            .expect("write manifest");
            std::fs::write(dll_dir.join("widevinecdm.dll"), b"MZ-dummy-cdm")
                .expect("write dummy dll");
        };

        let chrome_ud = root.join("chrome_ud");
        make_cdm(&chrome_ud.join("4.10.999.0"), "4.10.999.0");
        make_cdm(&chrome_ud.join("4.10.2891.0"), "4.10.2891.0");
        // Missing DLL must be ignored even if higher version
        std::fs::create_dir_all(chrome_ud.join("9.9.9.9")).expect("mkdir incomplete");
        std::fs::write(
            chrome_ud.join("9.9.9.9").join("manifest.json"),
            r#"{"version":"9.9.9.9"}"#,
        )
        .expect("write incomplete manifest");

        let bundled = root.join("chrome_bundled");
        make_cdm(&bundled, "4.10.2934.0");

        let (best_ver, best_dir) =
            find_newest_widevine_candidate(&[chrome_ud.clone(), bundled.clone()])
                .expect("find newest candidate");
        assert_eq!(best_ver, "4.10.2934.0");
        assert_eq!(best_dir, bundled);

        // Storage cleanup removes `<roaming>/drm-webview2/`
        let roaming = unique_test_dir("roaming_cleanup");
        let drm_dir = roaming.join("drm-webview2");
        std::fs::create_dir_all(&drm_dir).expect("mkdir drm-webview2");
        std::fs::write(drm_dir.join("Cookies"), b"test").expect("write cookie");
        clear_drm_webview_storage(&roaming);
        assert!(!drm_dir.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // Symlinked Preferences must be refused (never follow)
            let sym_prof = unique_test_dir("symlink_prefs");
            std::fs::create_dir_all(sym_prof.join("Default")).expect("mkdir Default");
            let outside = sym_prof.join("outside.json");
            std::fs::write(&outside, br#"{"keep":true}"#).expect("write outside");
            symlink(&outside, sym_prof.join("Default").join("Preferences"))
                .expect("create prefs symlink");
            assert!(!ensure_cef_preferences_protected_media(&sym_prof));
            assert_eq!(
                std::fs::read_to_string(&outside).expect("read outside"),
                r#"{"keep":true}"#
            );

            // Symlinked drm-webview2 must NOT delete its target
            let sym_roaming = unique_test_dir("symlink_storage");
            let target_dir = sym_roaming.join("protected_target");
            std::fs::create_dir_all(&target_dir).expect("mkdir target");
            std::fs::write(target_dir.join("keep.txt"), b"ok").expect("write keep");
            symlink(&target_dir, sym_roaming.join("drm-webview2"))
                .expect("create storage symlink");
            clear_drm_webview_storage(&sym_roaming);
            assert!(target_dir.join("keep.txt").is_file());

            let _ = std::fs::remove_dir_all(&sym_prof);
            let _ = std::fs::remove_dir_all(&sym_roaming);
        }

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&roaming);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_drm_frame_subresource_and_download_security_gates() {
        use std::sync::Arc;

        let allow_public_no_ads: DrmNavigationPolicyFn = Arc::new(|u: &str| {
            !u.contains("doubleclick.net") && !u.contains("blocked-by-killswitch.test")
        });
        let deny_all_lockdown: DrmNavigationPolicyFn = Arc::new(|_u: &str| false);
        let bind_port: u16 = 54321;

        // 1. Subframe & subresource gate
        assert!(windows_drm::is_allowed_drm_frame_or_resource_url(
            "https://www.netflix.com/watch/123",
            bind_port,
            &allow_public_no_ads
        ));
        assert!(windows_drm::is_allowed_drm_frame_or_resource_url(
            "wss://push.netflix.com/socket",
            bind_port,
            &allow_public_no_ads
        ));
        assert!(windows_drm::is_allowed_drm_frame_or_resource_url(
            "blob:https://www.netflix.com/550e8400-e29b-41d4-a716-446655440000",
            bind_port,
            &allow_public_no_ads
        ));
        assert!(windows_drm::is_allowed_drm_frame_or_resource_url(
            "about:blank",
            bind_port,
            &allow_public_no_ads
        ));
        assert!(windows_drm::is_allowed_drm_frame_or_resource_url(
            "about:srcdoc",
            bind_port,
            &allow_public_no_ads
        ));
        assert!(windows_drm::is_allowed_drm_frame_or_resource_url(
            "data:image/svg+xml,<svg/>",
            bind_port,
            &allow_public_no_ads
        ));

        // Local IPC, file://, blob targeting local IPC, ad domains, and Lockdown/Kill-Switch MUST be blocked
        assert!(!windows_drm::is_allowed_drm_frame_or_resource_url(
            "http://127.0.0.1:54321/api/state",
            bind_port,
            &allow_public_no_ads
        ));
        assert!(!windows_drm::is_allowed_drm_frame_or_resource_url(
            "ws://127.0.0.1:54321/ws",
            bind_port,
            &allow_public_no_ads
        ));
        assert!(!windows_drm::is_allowed_drm_frame_or_resource_url(
            "blob:http://127.0.0.1:54321/550e8400",
            bind_port,
            &allow_public_no_ads
        ));
        assert!(!windows_drm::is_allowed_drm_frame_or_resource_url(
            "file:///C:/Windows/win.ini",
            bind_port,
            &allow_public_no_ads
        ));
        assert!(!windows_drm::is_allowed_drm_frame_or_resource_url(
            "https://ads.doubleclick.net/pixel.js",
            bind_port,
            &allow_public_no_ads
        ));
        assert!(!windows_drm::is_allowed_drm_frame_or_resource_url(
            "https://www.netflix.com/watch/123",
            bind_port,
            &deny_all_lockdown
        ));
        assert!(!windows_drm::is_allowed_drm_frame_or_resource_url(
            "wss://push.netflix.com/socket",
            bind_port,
            &deny_all_lockdown
        ));

        // 2. Download gate
        assert!(windows_drm::is_allowed_drm_download(
            "https://cdn.example.com/subtitles.vtt",
            Path::new("C:\\Users\\test\\Downloads\\subtitles.vtt"),
            bind_port,
            &allow_public_no_ads
        ));
        assert!(!windows_drm::is_allowed_drm_download(
            "http://127.0.0.1:54321/api/export",
            Path::new("C:\\Users\\test\\Downloads\\export.json"),
            bind_port,
            &allow_public_no_ads
        ));
        assert!(!windows_drm::is_allowed_drm_download(
            "file:///C:/Windows/System32/cmd.exe",
            Path::new("C:\\Users\\test\\Downloads\\cmd.exe"),
            bind_port,
            &allow_public_no_ads
        ));
        assert!(!windows_drm::is_allowed_drm_download(
            "https://cdn.example.com/update.exe",
            Path::new("C:\\Users\\test\\Downloads\\update.bin"),
            bind_port,
            &allow_public_no_ads
        ));
        assert!(!windows_drm::is_allowed_drm_download(
            "https://cdn.example.com/download?id=1",
            Path::new("C:\\Users\\test\\Downloads\\dropper.ps1"),
            bind_port,
            &allow_public_no_ads
        ));
        assert!(!windows_drm::is_allowed_drm_download(
            "blob:https://www.netflix.com/550e8400",
            Path::new("C:\\Users\\test\\Downloads\\smuggled.html"),
            bind_port,
            &allow_public_no_ads
        ));
        assert!(!windows_drm::is_allowed_drm_download(
            "https://cdn.example.com/subtitles.vtt",
            Path::new("C:\\Users\\test\\Downloads\\subtitles.vtt"),
            bind_port,
            &deny_all_lockdown
        ));

        // 3. Top-level navigation gate (normalizes uppercase HTTP(S) before nav_policy, rejects ws/file/IPC)
        let require_lowercase_http: DrmNavigationPolicyFn = Arc::new(|u: &str| {
            (u.starts_with("https://") || u.starts_with("http://")) && !u.contains("doubleclick.net")
        });
        assert!(windows_drm::is_allowed_drm_navigation_url(
            "HTTPS://APP.DISNEYPLUS.COM:443/en-us/home",
            bind_port,
            &require_lowercase_http
        ));
        assert!(!windows_drm::is_allowed_drm_navigation_url(
            "wss://push.netflix.com/socket",
            bind_port,
            &require_lowercase_http
        ));
        assert!(!windows_drm::is_allowed_drm_navigation_url(
            "file:///C:/Windows/win.ini",
            bind_port,
            &require_lowercase_http
        ));
        assert!(!windows_drm::is_allowed_drm_navigation_url(
            "http://127.0.0.1:54321/api/state",
            bind_port,
            &require_lowercase_http
        ));
        assert!(!windows_drm::is_allowed_drm_navigation_url(
            "https://www.netflix.com/watch/123",
            bind_port,
            &deny_all_lockdown
        ));
    }

    #[test]
    fn test_inspect_widevine_status_and_hint_path_confinement() {
        let make_cdm = |dir: &Path, ver: &str| {
            let dll_dir = dir.join("_platform_specific").join("win_x64");
            std::fs::create_dir_all(&dll_dir).expect("mkdir win_x64");
            std::fs::write(
                dir.join("manifest.json"),
                serde_json::json!({ "version": ver }).to_string(),
            )
            .expect("write manifest");
            std::fs::write(dll_dir.join("widevinecdm.dll"), b"MZ-dummy-cdm")
                .expect("write dummy dll");
        };

        // 1. Empty WidevineCdm directory MUST NOT report ready
        let empty_profile = unique_test_dir("wv_empty_dir");
        std::fs::create_dir_all(empty_profile.join("WidevineCdm")).expect("mkdir WidevineCdm");
        let rep = inspect_widevine_status(&empty_profile);
        assert!(!rep.cef_widevine_ready);
        assert!(rep.detected_version.is_none());

        // 2. Manifest without DLL MUST NOT report ready
        let no_dll_profile = unique_test_dir("wv_no_dll");
        let no_dll_ver = no_dll_profile.join("WidevineCdm").join("4.10.2891.0");
        std::fs::create_dir_all(&no_dll_ver).expect("mkdir ver");
        std::fs::write(no_dll_ver.join("manifest.json"), r#"{"version":"4.10.2891.0"}"#)
            .expect("write manifest");
        let rep = inspect_widevine_status(&no_dll_profile);
        assert!(!rep.cef_widevine_ready);

        // 3. Roaming root (`<roaming>/cef-profile/WidevineCdm/<ver>`) with valid hint reports ready
        let roaming = unique_test_dir("wv_roaming_valid");
        let wv_root = roaming.join("cef-profile").join("WidevineCdm");
        let ver_dir = wv_root.join("4.10.2934.0");
        make_cdm(&ver_dir, "4.10.2934.0");
        let hint_path = wv_root.join("latest-component-updated-widevine-cdm");
        std::fs::write(
            &hint_path,
            serde_json::json!({ "Path": ver_dir.to_string_lossy() }).to_string(),
        )
        .expect("write valid hint");

        assert!(existing_cef_widevine_is_valid(&wv_root));
        let rep_roaming = inspect_widevine_status(&roaming);
        assert!(rep_roaming.cef_widevine_ready);
        assert_eq!(rep_roaming.detected_version.as_deref(), Some("4.10.2934.0"));

        // Direct cef_profile_dir also works
        let rep_direct = inspect_widevine_status(&roaming.join("cef-profile"));
        assert!(rep_direct.cef_widevine_ready);
        assert_eq!(rep_direct.detected_version.as_deref(), Some("4.10.2934.0"));

        // 4. Hint pointing OUTSIDE widevine_root (even to a valid CDM dir) MUST be rejected
        let outside = unique_test_dir("wv_outside_escape");
        make_cdm(&outside, "4.10.9999.0");
        std::fs::write(
            &hint_path,
            serde_json::json!({ "Path": outside.to_string_lossy() }).to_string(),
        )
        .expect("write escaped hint");
        assert!(!existing_cef_widevine_is_valid(&wv_root));
        let rep_escaped = inspect_widevine_status(&roaming);
        assert!(!rep_escaped.cef_widevine_ready);

        let _ = std::fs::remove_dir_all(&empty_profile);
        let _ = std::fs::remove_dir_all(&no_dll_profile);
        let _ = std::fs::remove_dir_all(&roaming);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_verify_authenticode_rejects_unsigned_and_missing_widevine_dll() {
        let dir = unique_test_dir("authenticode_reject");
        let unsigned_dll = dir.join("widevinecdm.dll");
        std::fs::write(&unsigned_dll, b"MZ-unsigned-dummy-widevine-payload")
            .expect("write unsigned dummy dll");
        assert!(
            !verify_authenticode_signed_file(&unsigned_dll),
            "Unsigned dummy DLL must fail WinVerifyTrust Authenticode verification"
        );
        assert!(
            !verify_authenticode_signed_file(&dir.join("nonexistent.dll")),
            "Missing DLL must fail WinVerifyTrust Authenticode verification"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
