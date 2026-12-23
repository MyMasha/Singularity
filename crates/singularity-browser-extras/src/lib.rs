//! `singularity-browser-extras` — Userscripts, keybinds, PWA registry,
//! Vim modal engine, custom cursors, OLED themes, and WGSL shaders.

pub mod appearance;
pub mod cursor;
pub mod keybinds;
pub mod pwa;
pub mod userscripts;
pub mod vim;

pub use appearance::{shaders, theme};

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[inline]
pub(crate) fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Atomic sibling-temp write (`create_dir_all` + `create_new` O_EXCL retry + `sync_all`
/// + atomic `.bak` rotation + rename).
pub(crate) fn atomic_write_file(
    path: &Path,
    bytes: &[u8],
    fallback_stem: &str,
) -> std::io::Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(fallback_stem);

    let create_unique = |suffix: &str| -> std::io::Result<(std::path::PathBuf, fs::File)> {
        for _ in 0..32 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = path.with_file_name(format!(".{stem}.{suffix}.{}.{seq}", std::process::id()));
            match fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
                Ok(f) => return Ok((tmp, f)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file",
        ))
    };

    let (tmp, mut f) = create_unique("tmp")?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);

    if path.exists() {
        let mut bak_name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
        bak_name.push(".bak");
        let bak_path = path.with_file_name(bak_name);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let bak_tmp = path.with_file_name(format!(".{stem}.bak.tmp.{}.{seq}", std::process::id()));
        let staged = fs::hard_link(path, &bak_tmp).is_ok() || fs::copy(path, &bak_tmp).is_ok();
        if staged {
            let _ = fs::rename(&bak_tmp, &bak_path);
        }
        let _ = fs::remove_file(&bak_tmp);
    }

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}
