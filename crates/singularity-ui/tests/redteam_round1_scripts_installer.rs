use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn unique_temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "singularity_rt18_{label}_{}_{nanos}_{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Extracts a Rust `fn <name>(...)` item (including balanced braces) verbatim from `source`.
fn extract_rust_fn(source: &str, fn_signature_prefix: &str) -> String {
    let start = source
        .find(fn_signature_prefix)
        .unwrap_or_else(|| panic!("could not find `{fn_signature_prefix}` in source"));
    let open_brace = source[start..]
        .find('{')
        .map(|rel| start + rel)
        .expect("opening brace");
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut i = open_brace;
    let mut in_str = false;
    let mut in_char = false;
    let mut in_line_comment = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if in_char {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_char = false;
            }
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        // Handle raw strings like r"..." or r#"..."#
        if b == b'r' && i + 1 < bytes.len() && (bytes[i + 1] == b'"' || bytes[i + 1] == b'#') {
            let mut hashes = 0usize;
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes
                            && j + 1 + matched < bytes.len()
                            && bytes[j + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            j += 1 + hashes;
                            break;
                        }
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'\'' {
            // Distinguish lifetime `'a` from char literal `'x'` / `'\n'`
            if i + 2 < bytes.len() && (bytes[i + 2] == b'\'' || bytes[i + 1] == b'\\') {
                in_char = true;
                i += 1;
                continue;
            }
        }
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return source[start..=i].to_string();
            }
        }
        i += 1;
    }
    panic!("unbalanced braces while extracting `{fn_signature_prefix}`");
}

fn compile_and_run_rust_probe(label: &str, rust_code: &str, envs: &[(&str, &str)]) {
    let dir = unique_temp_dir(label);
    let src_path = dir.join("probe.rs");
    let bin_path = dir.join("probe_bin");
    fs::write(&src_path, rust_code).expect("write rust probe source");

    let compile = Command::new("rustc")
        .arg("--edition=2021")
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("invoke rustc");
    assert!(
        compile.status.success(),
        "rustc probe compilation failed:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let mut cmd = Command::new(&bin_path);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let run = cmd.output().expect("run compiled rust probe");
    let _ = fs::remove_dir_all(&dir);
    assert!(
        run.status.success(),
        "probe `{label}` failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[cfg(unix)]
#[test]
fn rt18_01_package_linux_sh_rpm_version_sanitization() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = unique_temp_dir("rt18_01_pkg_linux");
    let stub_bin_dir = tmp.join("stubs");
    let out_dir = tmp.join("out");
    let captured_spec = tmp.join("captured.spec");
    fs::create_dir_all(&stub_bin_dir).expect("mkdir stubs");
    fs::create_dir_all(&out_dir).expect("mkdir out");

    let dummy_bin = tmp.join("singularity");
    fs::write(&dummy_bin, b"#!/bin/sh\necho ok\n").expect("write dummy binary");
    fs::set_permissions(&dummy_bin, fs::Permissions::from_mode(0o755)).expect("chmod dummy");

    // Stub dpkg-deb: create output .deb file cleanly.
    let stub_dpkg = stub_bin_dir.join("dpkg-deb");
    fs::write(
        &stub_dpkg,
        "#!/usr/bin/env bash\nset -euo pipefail\nlast=\"${!#}\"\nprintf 'deb' > \"${last}\"\n",
    )
    .expect("write stub dpkg-deb");
    fs::set_permissions(&stub_dpkg, fs::Permissions::from_mode(0o755)).expect("chmod stub dpkg");

    // Stub rpmbuild: copy generated .spec to CAPTURED_SPEC and write a dummy .rpm inside _topdir/RPMS.
    let stub_rpm = stub_bin_dir.join("rpmbuild");
    fs::write(
        &stub_rpm,
        r#"#!/usr/bin/env bash
set -euo pipefail
topdir=""
spec=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --define)
      if [[ "$2" == _topdir\ * ]]; then
        topdir="${2#_topdir }"
      fi
      shift 2
      ;;
    -bb)
      spec="$2"
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done
cp -- "${spec}" "${CAPTURED_SPEC}"
mkdir -p -- "${topdir}/RPMS/x86_64"
printf 'rpm' > "${topdir}/RPMS/x86_64/singularity-browser.rpm"
"#,
    )
    .expect("write stub rpmbuild");
    fs::set_permissions(&stub_rpm, fs::Permissions::from_mode(0o755)).expect("chmod stub rpmbuild");

    let script_path = repo_root().join("scripts/package-linux.sh");
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{orig_path}", stub_bin_dir.display());

    // 1. Under Bash 4.2 compat mode, `"${VERSION//-/\~}"` emits a literal backslash (`1.2.3\~rc1`).
    let status_compat = Command::new("bash")
        .arg(&script_path)
        .arg(&dummy_bin)
        .arg("1.2.3-rc1")
        .arg(&out_dir)
        .env("PATH", &test_path)
        .env("BASH_COMPAT", "4.2")
        .env("CAPTURED_SPEC", &captured_spec)
        .output()
        .expect("run package-linux.sh under BASH_COMPAT=4.2");
    assert!(
        status_compat.status.success(),
        "package-linux.sh failed: {}",
        String::from_utf8_lossy(&status_compat.stderr)
    );
    let spec_compat = fs::read_to_string(&captured_spec).expect("read captured spec (compat42)");
    let ver_compat = spec_compat
        .lines()
        .find_map(|l| l.strip_prefix("Version:"))
        .map(str::trim)
        .unwrap_or("");
    assert_eq!(
        ver_compat, "1.2.3~rc1",
        "RT18-01: RPM_VERSION must not emit a literal backslash under BASH_COMPAT=4.2, got {ver_compat:?}"
    );

    // 2. Multi-hyphen SemVer prerelease (1.2.3-beta-1) must not emit multiple `~` (`1.2.3~beta~1 < 1.2.3~beta`).
    let status_multi = Command::new("bash")
        .arg(&script_path)
        .arg(&dummy_bin)
        .arg("1.2.3-beta-1")
        .arg(&out_dir)
        .env("PATH", &test_path)
        .env("CAPTURED_SPEC", &captured_spec)
        .output()
        .expect("run package-linux.sh with 1.2.3-beta-1");
    assert!(
        status_multi.status.success(),
        "package-linux.sh failed: {}",
        String::from_utf8_lossy(&status_multi.stderr)
    );
    let spec_multi = fs::read_to_string(&captured_spec).expect("read captured spec (multi-hyphen)");
    let ver_multi = spec_multi
        .lines()
        .find_map(|l| l.strip_prefix("Version:"))
        .map(str::trim)
        .unwrap_or("");
    let _ = fs::remove_dir_all(&tmp);
    assert!(
        !ver_multi.contains('\\') && !ver_multi.contains('-') && ver_multi.matches('~').count() == 1,
        "RT18-01: RPM_VERSION for 1.2.3-beta-1 must contain exactly one '~' and no '-' or '\\\\', got {ver_multi:?}"
    );
}

fn python_cmd() -> Command {
    for bin in ["python3", "python"] {
        if Command::new(bin)
            .arg("-c")
            .arg("import sys")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Command::new(bin);
        }
    }
    Command::new("python3")
}

#[test]
fn rt18_12_and_13_prepare_cef_win64_rejects_nested_ads_and_nested_symlink() {
    let script = repo_root().join("scripts/prepare-cef-win64.py");
    let py_code = r#"
import importlib.util, os, pathlib, sys, tempfile, zipfile

spec = importlib.util.spec_from_file_location("prepare_cef", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

with tempfile.TemporaryDirectory() as td:
    root = pathlib.Path(td)

    # RT18-12: Nested NTFS ADS colon in ZIP member path must be rejected
    ads_zip = root / "ads.zip"
    with zipfile.ZipFile(ads_zip, "w") as zf:
        zf.writestr("subdir/libcef.dll:evil.exe", b"payload")
    ads_rejected = False
    try:
        mod.safe_extract_zip(ads_zip, root / "extract_ads")
    except RuntimeError:
        ads_rejected = True
    if not ads_rejected:
        sys.stderr.write("RT18-12 FAIL: safe_extract_zip accepted nested NTFS ADS entry 'subdir/libcef.dll:evil.exe'\n")
        sys.exit(10)

    # RT18-13: Nested symlink inside src_dir copied by copy_tree_flattened must be rejected
    secret = root / "outside_secret.txt"
    secret.write_text("TOP_SECRET_OUTSIDE", encoding="utf-8")
    src = root / "src"
    nested = src / "sub"
    nested.mkdir(parents=True)
    os.symlink(secret, nested / "escape.txt")
    dst = root / "dst"
    dst.mkdir()

    symlink_rejected = False
    try:
        mod.copy_tree_flattened(src, dst)
    except RuntimeError:
        symlink_rejected = True
    if not symlink_rejected:
        sys.stderr.write("RT18-13 FAIL: copy_tree_flattened dereferenced nested symlink into destination\n")
        sys.exit(11)
"#;

    let out = python_cmd()
        .arg("-c")
        .arg(py_code)
        .arg(&script)
        .output()
        .expect("run python3 probe for prepare-cef-win64.py");
    assert!(
        out.status.success(),
        "prepare-cef-win64.py security probe failed (code {:?}):\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn rt18_15_and_16_package_windows_cef_rejects_ads_duplicates_and_binary_key() {
    let script = repo_root().join("scripts/package-windows-cef.py");
    let py_code = r#"
import importlib.util, pathlib, subprocess, sys, tempfile, zipfile

script_path = sys.argv[1]
spec = importlib.util.spec_from_file_location("pkg_win_cef", script_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

with tempfile.TemporaryDirectory() as td:
    root = pathlib.Path(td)

    # RT18-15a: Nested NTFS ADS colon in bundle ZIP must be rejected by validate_bundle_zip
    ads_zip = root / "ads_bundle.zip"
    with zipfile.ZipFile(ads_zip, "w") as zf:
        zf.writestr("singularity.exe", b"MZ")
        zf.writestr("libcef.dll", b"MZ")
        zf.writestr("locales/en-US.pak:evil", b"ads")
    ads_rejected = False
    try:
        mod.validate_bundle_zip(str(ads_zip))
    except ValueError:
        ads_rejected = True
    if not ads_rejected:
        sys.stderr.write("RT18-15 FAIL: validate_bundle_zip accepted nested NTFS ADS 'locales/en-US.pak:evil'\n")
        sys.exit(20)

    # RT18-15b: Duplicate / case-colliding entries in bundle ZIP must be rejected
    dup_zip = root / "dup_bundle.zip"
    with zipfile.ZipFile(dup_zip, "w") as zf:
        zf.writestr("singularity.exe", b"LEGIT")
        zf.writestr("SINGULARITY.EXE", b"SHADOW_PAYLOAD")
        zf.writestr("libcef.dll", b"MZ")
    dup_rejected = False
    try:
        mod.validate_bundle_zip(str(dup_zip))
    except ValueError:
        dup_rejected = True
    if not dup_rejected:
        sys.stderr.write("RT18-15 FAIL: validate_bundle_zip accepted case-colliding duplicate 'SINGULARITY.EXE'\n")
        sys.exit(21)

    # RT18-16: Binary (non-UTF-8) signing key file must fail cleanly (exit 1, no UnicodeDecodeError traceback)
    valid_zip = root / "valid_bundle.zip"
    with zipfile.ZipFile(valid_zip, "w") as zf:
        zf.writestr("singularity.exe", b"MZ")
        zf.writestr("libcef.dll", b"MZ")
    stub_exe = root / "Singularity-Setup.exe"
    stub_exe.write_bytes(b"MZ" + b"\x00" * 64)
    bin_key = root / "bad_key.bin"
    bin_key.write_bytes(b"\x80\x81\xfe\xff\x00\x99")
    out_exe = root / "Out-Setup.exe"

    proc = subprocess.run(
        [sys.executable, script_path, "--attach-sfx", str(stub_exe), str(valid_zip), str(out_exe), "--signing-key-file", str(bin_key)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 1 or "Traceback" in proc.stderr or "UnicodeDecodeError" in proc.stderr:
        sys.stderr.write(
            f"RT18-16 FAIL: binary signing key crashed with rc={proc.returncode}, stderr={proc.stderr!r}\n"
        )
        sys.exit(22)
"#;

    let out = python_cmd()
        .arg("-c")
        .arg(py_code)
        .arg(&script)
        .output()
        .expect("run python3 probe for package-windows-cef.py");
    assert!(
        out.status.success(),
        "package-windows-cef.py security probe failed (code {:?}):\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn rt18_17_setup_fast_build_sh_handles_leading_dash_cargo_home() {
    let tmp = unique_temp_dir("rt18_17_fast_build");
    let script = repo_root().join("scripts/setup-fast-build.sh");
    let dash_cargo_home = "-singularity-rt18-17-cargo";

    let out = Command::new("bash")
        .arg(&script)
        .current_dir(&tmp)
        .env("CARGO_HOME", dash_cargo_home)
        .output()
        .expect("run scripts/setup-fast-build.sh");

    let cfg_path = tmp.join(dash_cargo_home).join("config.toml");
    let cfg_exists = cfg_path.is_file();
    let _ = fs::remove_dir_all(&tmp);

    assert!(
        out.status.success() && cfg_exists,
        "RT18-17: setup-fast-build.sh failed when CARGO_HOME starts with '-' (missing `mktemp --`): status={:?}, stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn rt18_04_chromium_ffi_build_rs_handles_gn_plus_equals_and_hash_in_strings() {
    let build_rs_path = repo_root().join("crates/singularity-chromium-ffi/build.rs");
    let build_rs_src = fs::read_to_string(&build_rs_path).expect("read build.rs");
    let fn_src = extract_rust_fn(&build_rs_src, "fn parse_gn_assignments");

    let probe = format!(
        r#"use std::collections::HashMap;
{fn_src}

fn main() {{
    // 1. '#' inside a quoted GN string literal must NOT truncate the value as a comment.
    let gn_with_hash = "custom_flag = \"foo#bar\"\nenable_rlz = false\n";
    let parsed_hash = parse_gn_assignments(gn_with_hash);
    assert_eq!(
        parsed_hash.get("custom_flag").copied(),
        Some("\"foo#bar\""),
        "RT18-04: '#' inside quoted GN string was mistakenly stripped as a comment: {{:?}}",
        parsed_hash.get("custom_flag")
    );

    // 2. GN `+=` / `-=` mutation must not leave the prior `=` value silently intact.
    let gn_plus_eq = "safe_browsing_mode = 0\nsafe_browsing_mode += 1\n";
    let parsed_plus = parse_gn_assignments(gn_plus_eq);
    assert_ne!(
        parsed_plus.get("safe_browsing_mode").copied(),
        Some("0"),
        "RT18-04: GN `+=` mutation on safe_browsing_mode bypassed `parse_gn_assignments` and left value as \"0\" (keys: {{:?}})",
        parsed_plus
    );
}}
"#
    );

    compile_and_run_rust_probe("rt18_04_build_rs", &probe, &[]);
}

#[test]
fn inst_01_02_03_singularity_installer_security_invariants() {
    let installer_path: PathBuf = repo_root().join("crates/singularity-installer/src/main.rs");
    let installer_src = fs::read_to_string(&installer_path).expect("read singularity-installer/src/main.rs");

    // Extract verbatim production functions from singularity-installer/src/main.rs and execute them.
    let fn_norm = extract_rust_fn(&installer_src, "fn normalize_win_path_str");
    let fn_append = extract_rust_fn(&installer_src, "fn append_normalized_win_segments");
    let fn_lex = extract_rust_fn(&installer_src, "fn lexically_normalize_win_str");
    let fn_val_win = extract_rust_fn(&installer_src, "fn validate_windows_install_dir_str");
    let fn_reserved = extract_rust_fn(&installer_src, "fn is_windows_reserved_device_name");
    let fn_val_zip = extract_rust_fn(&installer_src, "fn validate_zip_entry_rel_path");
    let fn_roaming = extract_rust_fn(&installer_src, "fn roaming_singularity_dir");
    let fn_unix_home = extract_rust_fn(&installer_src, "fn resolve_unix_home_dir");

    let probe = format!(
        r#"use std::path::{{Component, Path, PathBuf}};
{fn_norm}
{fn_append}
{fn_lex}
{fn_val_win}
{fn_reserved}
{fn_val_zip}
{fn_unix_home}
{fn_roaming}

fn main() {{
    let env_vars: &[(&str, &str)] = &[
        ("SystemRoot", r"C:\Windows"),
        ("WINDIR", r"C:\Windows"),
        ("LOCALAPPDATA", r"C:\Users\Alice\AppData\Local"),
        ("USERPROFILE", r"C:\Users\Alice"),
    ];

    // INST-01: Mixed-slash Win32 device namespace and \\?\GLOBALROOT paths must be rejected.
    for bypass in [
        r"\\./C:\Windows\System32",
        r"/\.\C:\Windows",
        r"\/.\C:\Windows",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\Windows",
    ] {{
        let res = validate_windows_install_dir_str(bypass, env_vars);
        assert!(
            res.is_err(),
            "INST-01: validate_windows_install_dir_str must reject Win32 device/namespace bypass {{bypass:?}}, got {{res:?}}"
        );
    }}

    // INST-02: Space-padded Windows reserved DOS device names (e.g. 'CON .txt') must be rejected.
    let con_padded = validate_zip_entry_rel_path("CON .txt", Some(Path::new("CON .txt")), false);
    assert!(
        con_padded.is_err(),
        "INST-02: validate_zip_entry_rel_path must reject space-padded reserved device name 'CON .txt', got {{con_padded:?}}"
    );

    // INST-03: Relative / traversal SINGULARITY_ROAMING_DIR override must be rejected.
    let roaming = roaming_singularity_dir();
    assert!(
        roaming.is_err(),
        "INST-03: roaming_singularity_dir must reject relative/traversal SINGULARITY_ROAMING_DIR, got {{roaming:?}}"
    );
}}
"#
    );

    compile_and_run_rust_probe(
        "inst_01_02_03",
        &probe,
        &[("SINGULARITY_ROAMING_DIR", "../../tmp/singularity-escape")],
    );

    // Also verify extract_zip_archive_to_dir_tracked rejects duplicate/case-colliding ZIP entries (INST-02b).
    let fn_extract = extract_rust_fn(&installer_src, "fn extract_zip_archive_to_dir_tracked");
    assert!(
        fn_extract.contains("HashSet") || fn_extract.contains("BTreeSet"),
        "INST-02: extract_zip_archive_to_dir_tracked Pass 1 must track seen normalized/lowercase entry paths to reject duplicate or case-colliding ZIP entries"
    );
}
