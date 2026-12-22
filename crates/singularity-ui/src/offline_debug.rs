//! Offline debug mode state and CLI path validation for local debugging & patching.
//!
//! When enabled via `--debug-offline` or `SINGULARITY_OFFLINE_DEBUG=1`:
//! - GitHub auto-updater checks and self-updates are short-circuited with zero network traffic.
//! - Missing CEF runtime auto-bootstrap is refused with explicit local staging instructions.
//! - Verbose CEF logging is enabled automatically and may be routed via `--cef-log`.
//! - Windows default-browser registry writes are skipped so the installed browser stays untouched.
//! - Security invariants (sandbox, IPC token auth, Ed25519 verification, crash handlers) stay active.

use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

static OFFLINE_DEBUG_ACTIVE: AtomicBool = AtomicBool::new(false);
static CEF_LOG_OVERRIDE: Mutex<Option<PathBuf>> = Mutex::new(None);

fn parse_truthy_flag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Enables or disables process-wide offline debug mode.
pub fn set_offline_debug_mode(enabled: bool) {
    OFFLINE_DEBUG_ACTIVE.store(enabled, Ordering::Relaxed);
}

/// Returns `true` when offline debug mode is active via CLI flag or `SINGULARITY_OFFLINE_DEBUG`.
pub fn is_offline_debug_mode() -> bool {
    if OFFLINE_DEBUG_ACTIVE.load(Ordering::Relaxed) {
        return true;
    }
    std::env::var("SINGULARITY_OFFLINE_DEBUG")
        .map(|v| parse_truthy_flag(&v))
        .unwrap_or(false)
}

/// Sets an explicit process-wide `cef.log` path override (validated by the caller).
pub fn set_cef_log_path_override(path: Option<PathBuf>) {
    let mut guard = CEF_LOG_OVERRIDE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *guard = path;
}

/// Returns the configured `cef.log` override from memory or `SINGULARITY_CEF_LOG_PATH`.
pub fn cef_log_path_override() -> Option<PathBuf> {
    let stored = CEF_LOG_OVERRIDE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if stored.is_some() {
        return stored;
    }
    let raw = std::env::var("SINGULARITY_CEF_LOG_PATH").ok()?;
    validate_offline_log_path_syntax(&raw).ok()
}

fn has_control_or_nul(raw: &str) -> bool {
    raw.bytes().any(|b| b < 0x20 || b == 0x7F)
}

fn is_unc_or_device_prefix(raw: &str) -> bool {
    raw.starts_with(r"\\") || raw.starts_with("//")
}

/// Validates syntax of an explicit `--roaming-dir` path:
/// must be non-empty, absolute, free of control/NUL bytes, free of UNC/device prefixes,
/// and free of `..` parent-directory traversal components.
pub fn validate_offline_roaming_dir_syntax(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("roaming directory path is empty".into());
    }
    if has_control_or_nul(trimmed) {
        return Err("roaming directory path contains control characters or NUL byte".into());
    }
    if is_unc_or_device_prefix(trimmed) {
        return Err("refusing UNC or device path for --roaming-dir".into());
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(format!(
            "--roaming-dir must be an absolute path, got '{}'",
            trimmed
        ));
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "refusing parent-directory traversal ('..') in --roaming-dir '{}'",
            trimmed
        ));
    }
    Ok(path.to_path_buf())
}

/// Validates syntax of an explicit `cef.log` path coming from environment variables.
pub fn validate_offline_log_path_syntax(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("cef log path is empty".into());
    }
    if has_control_or_nul(trimmed) {
        return Err("cef log path contains control characters or NUL byte".into());
    }
    if is_unc_or_device_prefix(trimmed) {
        return Err("refusing UNC or device path for cef log".into());
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(format!("cef log path must be absolute, got '{}'", trimmed));
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "refusing parent-directory traversal ('..') in cef log path '{}'",
            trimmed
        ));
    }
    Ok(path.to_path_buf())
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
    fn test_validate_offline_roaming_dir_syntax() {
        #[cfg(not(target_os = "windows"))]
        let valid = "/tmp/singularity-debug-profile";
        #[cfg(target_os = "windows")]
        let valid = r"C:\Temp\singularity-debug-profile";

        assert_eq!(
            validate_offline_roaming_dir_syntax(valid).unwrap(),
            PathBuf::from(valid)
        );

        for bad in [
            "",
            "   ",
            "relative/profile",
            "./profile",
            "/tmp/a/../b",
            r"\\server\share\profile",
            "//server/share/profile",
            r"\\?\C:\profile",
            r"\\.\pipe\profile",
            "/tmp/bad\0path",
            "/tmp/bad\npath",
        ] {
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
        assert!(validate_offline_log_path_syntax("relative/cef.log").is_err());
        assert!(validate_offline_log_path_syntax("/tmp/../cef.log").is_err());
        assert!(validate_offline_log_path_syntax(r"\\host\share\cef.log").is_err());
    }
}
