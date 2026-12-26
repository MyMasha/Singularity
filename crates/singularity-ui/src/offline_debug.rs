//! Offline debug mode state and CLI path validation for local debugging & patching.
//!
//! When enabled via `--debug-offline` or `SINGULARITY_OFFLINE_DEBUG=1`:
//! - GitHub auto-updater checks and self-updates are short-circuited with zero network traffic.
//! - Missing CEF runtime auto-bootstrap is refused with explicit local staging instructions.
//! - Verbose CEF logging is enabled automatically and may be routed via `--cef-log`.
//! - Windows default-browser registry writes are skipped so the installed browser stays untouched.
//! - Security invariants (sandbox, IPC token auth, Ed25519 verification, crash handlers) stay active.

use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;

const FLAG_UNSET: u8 = 0;
const FLAG_DISABLED: u8 = 1;
const FLAG_ENABLED: u8 = 2;

static OFFLINE_DEBUG_STATE: AtomicU8 = AtomicU8::new(FLAG_UNSET);

#[derive(Clone, Debug, PartialEq, Eq)]
enum LogPathOverride {
    Unset,
    Disabled,
    Path(PathBuf),
}

static CEF_LOG_OVERRIDE: Mutex<LogPathOverride> = Mutex::new(LogPathOverride::Unset);

fn parse_truthy_flag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn resolve_offline_debug_mode(explicit: Option<bool>, env_val: Option<&str>) -> bool {
    if let Some(enabled) = explicit {
        return enabled;
    }
    env_val.map(parse_truthy_flag).unwrap_or(false)
}

/// Enables or disables process-wide offline debug mode.
/// An explicit call overrides `SINGULARITY_OFFLINE_DEBUG` (including `false`).
pub fn set_offline_debug_mode(enabled: bool) {
    let state = if enabled { FLAG_ENABLED } else { FLAG_DISABLED };
    OFFLINE_DEBUG_STATE.store(state, Ordering::Relaxed);
}

/// Returns `true` when offline debug mode is active via explicit setter or `SINGULARITY_OFFLINE_DEBUG`.
pub fn is_offline_debug_mode() -> bool {
    let explicit = match OFFLINE_DEBUG_STATE.load(Ordering::Relaxed) {
        FLAG_ENABLED => Some(true),
        FLAG_DISABLED => Some(false),
        _ => None,
    };
    let env_val = std::env::var("SINGULARITY_OFFLINE_DEBUG").ok();
    resolve_offline_debug_mode(explicit, env_val.as_deref())
}

/// Sets an explicit process-wide `cef.log` path override (validated by the caller).
/// Passing `None` explicitly disables any `SINGULARITY_CEF_LOG_PATH` fallback.
pub fn set_cef_log_path_override(path: Option<PathBuf>) {
    let mut guard = CEF_LOG_OVERRIDE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *guard = match path {
        Some(p) => LogPathOverride::Path(p),
        None => LogPathOverride::Disabled,
    };
}

fn resolve_cef_log_path(stored: &LogPathOverride, env_val: Option<&str>) -> Option<PathBuf> {
    match stored {
        LogPathOverride::Path(p) => return Some(p.clone()),
        LogPathOverride::Disabled => return None,
        LogPathOverride::Unset => {}
    }
    let raw = env_val?;
    match validate_offline_log_path_syntax(raw) {
        Ok(path) => Some(path),
        Err(err) => {
            eprintln!(
                "[singularity-ui] ignoring invalid SINGULARITY_CEF_LOG_PATH {:?}: {}",
                raw, err
            );
            None
        }
    }
}

/// Returns the configured `cef.log` override from memory or `SINGULARITY_CEF_LOG_PATH`.
pub fn cef_log_path_override() -> Option<PathBuf> {
    let stored = CEF_LOG_OVERRIDE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let env_val = std::env::var("SINGULARITY_CEF_LOG_PATH").ok();
    resolve_cef_log_path(&stored, env_val.as_deref())
}

fn has_control_or_nul(raw: &str) -> bool {
    raw.bytes().any(|b| b < 0x20 || b == 0x7F)
}

fn is_unc_or_device_prefix(raw: &str, path: &Path) -> bool {
    let mut chars = raw.chars();
    let first = chars.next();
    let second = chars.next();
    if matches!(
        (first, second),
        (Some('\\' | '/'), Some('\\' | '/'))
    ) {
        return true;
    }
    path.components().any(|c| match c {
        Component::Prefix(p) => matches!(
            p.kind(),
            Prefix::UNC(..)
                | Prefix::VerbatimUNC(..)
                | Prefix::Verbatim(..)
                | Prefix::VerbatimDisk(..)
                | Prefix::DeviceNS(..)
        ),
        _ => false,
    })
}

fn validate_absolute_local_path(
    raw: &str,
    label: &str,
    require_file_name: bool,
) -> Result<PathBuf, String> {
    if has_control_or_nul(raw) {
        return Err(format!(
            "{label} contains control characters or NUL byte"
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} is empty"));
    }
    let path = Path::new(trimmed);
    if is_unc_or_device_prefix(trimmed, path) {
        return Err(format!("refusing UNC or device path for {label}"));
    }
    if !path.is_absolute() {
        return Err(format!("{label} must be an absolute path, got '{trimmed}'"));
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "refusing parent-directory traversal ('..') in {label} '{trimmed}'"
        ));
    }
    if require_file_name
        && (trimmed.ends_with('/') || trimmed.ends_with('\\') || path.file_name().is_none()) {
            return Err(format!("{label} must include a file name, got '{trimmed}'"));
        }
    Ok(path.to_path_buf())
}

/// Validates syntax of an explicit `--roaming-dir` path:
/// must be non-empty, absolute, free of control/NUL bytes, free of UNC/device prefixes,
/// and free of `..` parent-directory traversal components.
pub fn validate_offline_roaming_dir_syntax(raw: &str) -> Result<PathBuf, String> {
    validate_absolute_local_path(raw, "--roaming-dir", false)
}

/// Validates syntax of an explicit `cef.log` path coming from environment variables:
/// same rules as `--roaming-dir`, plus requires a concrete file name (not a directory/root).
pub fn validate_offline_log_path_syntax(raw: &str) -> Result<PathBuf, String> {
    validate_absolute_local_path(raw, "cef log path", true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_truthy_flag() {
        for truthy in ["1", "true", "TRUE", " yes ", "On"] {
            assert!(parse_truthy_flag(truthy), "expected truthy for {truthy:?}");
        }
        for falsy in ["", "0", "false", "no", "off", "2"] {
            assert!(!parse_truthy_flag(falsy), "expected falsy for {falsy:?}");
        }
    }

    #[test]
    fn test_resolve_offline_debug_mode_precedence() {
        assert!(!resolve_offline_debug_mode(None, None));
        assert!(resolve_offline_debug_mode(None, Some("1")));
        assert!(!resolve_offline_debug_mode(None, Some("0")));
        assert!(!resolve_offline_debug_mode(Some(false), Some("1")));
        assert!(resolve_offline_debug_mode(Some(true), Some("0")));
        assert!(resolve_offline_debug_mode(Some(true), None));
    }

    #[test]
    fn test_resolve_cef_log_path_precedence() {
        #[cfg(not(target_os = "windows"))]
        let valid = "/tmp/singularity/cef.log";
        #[cfg(target_os = "windows")]
        let valid = r"C:\Temp\singularity\cef.log";

        assert_eq!(
            resolve_cef_log_path(&LogPathOverride::Unset, Some(valid)),
            Some(PathBuf::from(valid))
        );
        assert_eq!(
            resolve_cef_log_path(&LogPathOverride::Unset, Some("relative/cef.log")),
            None
        );
        assert_eq!(
            resolve_cef_log_path(&LogPathOverride::Disabled, Some(valid)),
            None
        );
        assert_eq!(
            resolve_cef_log_path(
                &LogPathOverride::Path(PathBuf::from(valid)),
                Some("relative/bad.log")
            ),
            Some(PathBuf::from(valid))
        );
    }

    #[test]
    fn test_validate_offline_roaming_dir_syntax() {
        #[cfg(not(target_os = "windows"))]
        let valid = "/tmp/singularity-debug-profile";
        #[cfg(target_os = "windows")]
        let valid = r"C:\Temp\singularity-debug-profile";

        assert_eq!(
            validate_offline_roaming_dir_syntax(valid).unwrap(),
            PathBuf::from(valid)
        );

        #[cfg_attr(not(target_os = "windows"), allow(unused_mut))]
        let mut bad_cases = vec![
            "",
            "   ",
            "relative/profile",
            "./profile",
            "/tmp/a/../b",
            r"\\server\share\profile",
            "//server/share/profile",
            r"\/server\share\profile",
            r"/\?\C:\profile",
            r"\\?\C:\profile",
            r"\\.\pipe\profile",
            "/tmp/bad\0path",
            "/tmp/bad\npath",
            "\t/tmp/profile",
            "/tmp/profile\r\n",
        ];
        #[cfg(target_os = "windows")]
        bad_cases.extend([
            r"C:\Temp\a\..\b",
            "C:\\Temp\\bad\0path",
            "C:\\Temp\\bad\npath",
            "C:\\Temp\\profile\r",
            "\tC:\\Temp\\profile",
        ]);

        for bad in bad_cases {
            assert!(
                validate_offline_roaming_dir_syntax(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn test_validate_offline_log_path_syntax() {
        #[cfg(not(target_os = "windows"))]
        let valid = "/tmp/singularity-debug/cef.log";
        #[cfg(target_os = "windows")]
        let valid = r"C:\Temp\singularity-debug\cef.log";

        assert_eq!(
            validate_offline_log_path_syntax(valid).unwrap(),
            PathBuf::from(valid)
        );

        #[cfg_attr(not(target_os = "windows"), allow(unused_mut))]
        let mut bad_cases = vec![
            "",
            "relative/cef.log",
            "/tmp/../cef.log",
            r"\\host\share\cef.log",
            r"\/host\share\cef.log",
            r"/\?\C:\cef.log",
            "/",
            "/tmp/",
            "/tmp/cef.log\n",
        ];
        #[cfg(target_os = "windows")]
        bad_cases.extend([
            r"C:\Temp\..\cef.log",
            r"C:\",
            r"C:\Temp\",
            "C:\\Temp\\bad\0cef.log",
            "C:\\Temp\\bad\ncef.log",
        ]);

        for bad in bad_cases {
            assert!(
                validate_offline_log_path_syntax(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }
}
