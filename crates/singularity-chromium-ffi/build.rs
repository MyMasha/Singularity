//! Build script (`build.rs`) for `singularity-chromium-ffi`.
//!
//! 1. Verifies that `../../chromium/args.gn` enforces zero-telemetry invariants.
//! 2. Links external `libchromiumcontent` / `libcef` if `SINGULARITY_CHROMIUM_LIB_DIR` is provided,
//!    or enables the self-contained Rust C-ABI FFI runtime shim for immediate local builds & tests.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::PathBuf;

/// Parses `key = value` GN assignments while ignoring `#` comments outside quoted strings,
/// invalidating keys modified via `+=` / `-=`, and tracking the final effective value per key.
fn parse_gn_assignments(content: &str) -> HashMap<&str, &str> {
    let mut assignments = HashMap::new();
    for raw_line in content.lines() {
        let mut comment_pos = raw_line.len();
        let mut in_quotes = false;
        let mut escaped = false;
        for (idx, b) in raw_line.bytes().enumerate() {
            if in_quotes {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_quotes = false;
                }
            } else if b == b'"' {
                in_quotes = true;
            } else if b == b'#' {
                comment_pos = idx;
                break;
            }
        }
        let code = raw_line[..comment_pos].trim();
        if code.is_empty() {
            continue;
        }
        if let Some((lhs, val)) = code.split_once('=') {
            let lhs_trim = lhs.trim();
            if let Some(mutated_key) = lhs_trim
                .strip_suffix('+')
                .or_else(|| lhs_trim.strip_suffix('-'))
            {
                let mk = mutated_key.trim();
                if !mk.is_empty() {
                    assignments.remove(mk);
                }
            } else if !lhs_trim.is_empty() {
                assignments.insert(lhs_trim, val.trim());
            }
        }
    }
    assignments
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=SINGULARITY_CHROMIUM_LIB_DIR");

    println!("cargo:rustc-check-cfg=cfg(linked_external_chromium)");

    let manifest_dir = PathBuf::from(
        env::var("CARGO_MANIFEST_DIR")
            .unwrap_or_else(|e| panic!("CARGO_MANIFEST_DIR environment variable is missing: {e}")),
    );
    let args_gn_path = manifest_dir.join("../../chromium/args.gn");

    if args_gn_path.is_file() {
        println!("cargo:rerun-if-changed=../../chromium/args.gn");
        let gn_content = fs::read_to_string(&args_gn_path).unwrap_or_else(|e| {
            panic!(
                "Failed to read Chromium hardening configuration at {}: {e}",
                args_gn_path.display()
            )
        });
        let gn_flags = parse_gn_assignments(&gn_content);

        // Enforce mandatory zero-telemetry & sandbox build invariants at compile time
        for (flag_key, expected_val) in [
            ("enable_rlz", "false"),
            ("enable_reporting", "false"),
            ("safe_browsing_mode", "0"),
            ("enable_safe_browsing", "false"),
            ("use_official_google_api_keys", "false"),
            ("v8_enable_sandbox", "true"),
        ] {
            match gn_flags.get(flag_key).copied() {
                Some(actual) if actual == expected_val => {}
                Some(actual) => panic!(
                    "SECURITY VIOLATION: {} sets `{flag_key} = {actual}`, expected mandatory hardening flag `{flag_key} = {expected_val}`",
                    args_gn_path.display()
                ),
                None => panic!(
                    "SECURITY VIOLATION: {} is missing mandatory hardening flag `{flag_key} = {expected_val}`",
                    args_gn_path.display()
                ),
            }
        }
    }

    if let Ok(raw_lib_dir) = env::var("SINGULARITY_CHROMIUM_LIB_DIR") {
        let lib_dir = raw_lib_dir.trim();
        if !lib_dir.is_empty() {
            assert!(
                !lib_dir.contains('\n') && !lib_dir.contains('\r'),
                "Invalid SINGULARITY_CHROMIUM_LIB_DIR containing newline characters."
            );
            let path = PathBuf::from(lib_dir);
            if path.is_dir() {
                println!("cargo:rerun-if-changed={}", path.display());
                println!("cargo:rustc-link-search=native={}", path.display());
                println!("cargo:rustc-link-lib=dylib=chromiumcontent");
                println!("cargo:rustc-cfg=linked_external_chromium");
            } else {
                println!(
                    "cargo:warning=SINGULARITY_CHROMIUM_LIB_DIR='{}' is not an existing directory; falling back to self-contained Rust FFI shim.",
                    lib_dir
                );
            }
        }
    }
}
