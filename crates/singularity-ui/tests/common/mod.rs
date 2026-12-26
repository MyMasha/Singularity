//! Shared test helpers for `singularity-ui` integration test suites.

use rand_core::{OsRng, RngCore};
use std::io::Write;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// RAII wrapper around a temporary directory that removes it on drop (including panic unwinding).
#[allow(dead_code)]
pub struct TempDirGuard {
    path: Option<PathBuf>,
}

#[allow(dead_code)]
impl TempDirGuard {
    /// Takes ownership of an already-created directory so it is deleted on drop.
    pub fn wrap(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    /// Returns the path to the guarded directory.
    pub fn path(&self) -> &Path {
        self.path.as_deref().expect("TempDirGuard already disarmed")
    }

    /// Disarms automatic cleanup and returns the inner `PathBuf`.
    pub fn into_path(mut self) -> PathBuf {
        self.path.take().expect("TempDirGuard already disarmed")
    }
}

impl Deref for TempDirGuard {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        self.path()
    }
}

impl AsRef<Path> for TempDirGuard {
    fn as_ref(&self) -> &Path {
        self.path()
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.path.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Reads a file relative to `crates/singularity-ui/` (`CARGO_MANIFEST_DIR`) with LF line endings.
#[allow(dead_code)]
pub fn read_crate_file(rel: &str) -> String {
    let full = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", full.display(), e))
        .replace("\r\n", "\n")
}

/// Reads a monorepo file relative to `crates/singularity-ui/` (`CARGO_MANIFEST_DIR`),
/// emitting a diagnostic if invoked from an isolated packaged crate without the workspace root.
#[allow(dead_code)]
pub fn read_workspace_file(rel: &str) -> String {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let full = manifest_dir.join(rel);
    std::fs::read_to_string(&full).unwrap_or_else(|e| {
        let ws_root_cargo = manifest_dir.join("../../Cargo.toml");
        if !ws_root_cargo.is_file() {
            panic!(
                "isolated crate run cannot read workspace file {} (missing workspace root {}): {}",
                full.display(),
                ws_root_cargo.display(),
                e
            );
        }
        panic!("failed to read {}: {}", full.display(), e)
    })
    .replace("\r\n", "\n")
}

/// Extracts a contiguous slice of `src` starting at `start_marker` up to `end_marker` (exclusive).
#[allow(dead_code)]
pub fn slice_between<'a>(src: &'a str, start_marker: &str, end_marker: &str) -> &'a str {
    let start = src
        .find(start_marker)
        .unwrap_or_else(|| panic!("start marker not found: {start_marker}"));
    let rest = &src[start..];
    let end = rest
        .find(end_marker)
        .unwrap_or_else(|| panic!("end marker not found after `{start_marker}`: {end_marker}"));
    &rest[..end]
}

/// Executes a JavaScript probe script through `node` via stdin and captures stdout/stderr.
#[allow(dead_code)]
pub fn run_node_script(script: &str) -> std::io::Result<Output> {
    let mut child = Command::new("node")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(err) = stdin.write_all(script.as_bytes()) {
            if err.kind() != std::io::ErrorKind::BrokenPipe {
                return Err(err);
            }
        }
    }
    child.wait_with_output()
}

/// Creates a fresh collision-free temporary directory under `std::env::temp_dir()`.
#[allow(dead_code)]
pub fn unique_temp_dir(prefix: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    OsRng.fill_bytes(&mut rnd);
    let dir = std::env::temp_dir().join(format!(
        "{}_{}_{}",
        prefix,
        std::process::id(),
        hex::encode(rnd)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Creates a fresh collision-free temporary directory guarded by [`TempDirGuard`].
#[allow(dead_code)]
pub fn temp_dir_guard(prefix: &str) -> TempDirGuard {
    TempDirGuard::wrap(unique_temp_dir(prefix))
}
