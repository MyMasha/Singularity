//! Shared test helpers for `singularity-ui` integration test suites.

use rand_core::{OsRng, RngCore};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// Reads a file relative to `crates/singularity-ui/` (`CARGO_MANIFEST_DIR`) with LF line endings.
pub fn read_crate_file(rel: &str) -> String {
    let full = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", full.display(), e))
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
