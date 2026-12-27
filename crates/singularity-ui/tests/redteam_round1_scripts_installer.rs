mod common;

use common::temp_dir_guard;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Skips a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`) starting at `hash_or_quote`.
/// Returns the byte index right after the closing delimiter if matched.
fn skip_raw_string(bytes: &[u8], hash_or_quote: usize) -> Option<usize> {
    let mut hashes = 0usize;
    let mut j = hash_or_quote;
    while j < bytes.len() && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j >= bytes.len() || bytes[j] != b'"' {
        return None;
    }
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
                return Some(j + 1 + hashes);
            }
        }
        j += 1;
    }
    None
}

/// Extracts a Rust `fn <name>(...)` item (including balanced braces) verbatim from `source`.
/// Handles line comments, nested block comments, normal/byte/C strings, raw strings (`r`/`br`/`cr`),
/// and char/byte-char literals while distinguishing lifetimes.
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
    let mut block_comment_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if block_comment_depth > 0 {
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                block_comment_depth += 1;
                i += 2;
                continue;
            }
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                block_comment_depth -= 1;
                i += 2;
                continue;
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
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            block_comment_depth = 1;
            i += 2;
            continue;
        }
        let prev_is_ident = i > 0 && is_ident_byte(bytes[i - 1]);
        // Handle raw byte/C strings (`br"..."`, `br#"..."#`, `cr"..."`, `cr#"..."#`)
        if !prev_is_ident
            && (b == b'b' || b == b'c')
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'r'
        {
            if let Some(after) = skip_raw_string(bytes, i + 2) {
                i = after;
                continue;
            }
        }
        // Handle raw strings (`r"..."`, `r#"..."#`)
        if !prev_is_ident && b == b'r' {
            if let Some(after) = skip_raw_string(bytes, i + 1) {
                i = after;
                continue;
            }
        }
        // Handle byte/C string and byte-char literals (`b"..."`, `c"..."`, `b'...'`)
        if !prev_is_ident
            && (b == b'b' || b == b'c')
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'"'
        {
            in_str = true;
            i += 2;
            continue;
        }
        if !prev_is_ident
            && b == b'b'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'\''
        {
            in_char = true;
            i += 2;
            continue;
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
    let dir = temp_dir_guard(&format!("singularity_rt18_{label}"));
    let src_path = dir.join("probe.rs");
    let bin_path = dir.join(format!("probe_bin{}", std::env::consts::EXE_SUFFIX));
    // The probe is compiled alone, so hand it the channel names the extracted functions refer to.
    let channel = format!(
        "\n#[allow(dead_code)] mod singularity_channel {{\n\
         pub const PROFILE_DIR_NAME: &str = {:?};\n\
         pub const INSTALL_DIR_NAME: &str = {:?};\n}}\n",
        singularity_channel::PROFILE_DIR_NAME,
        singularity_channel::INSTALL_DIR_NAME
    );
    fs::write(&src_path, format!("{rust_code}{channel}")).expect("write rust probe source");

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

    let tmp = temp_dir_guard("singularity_rt18_01_pkg_linux");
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
    panic!("neither `python3` nor `python` is available in PATH to run installer security probes");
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

    # RT18-12: Nested NTFS ADS colon in ZIP member path must be rejected (cross-platform)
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

    # RT18-13: Nested symlink inside src_dir copied by copy_tree_flattened must be rejected.
    # On non-elevated Windows without Developer Mode, os.symlink raises WinError 1314;
    # skip ONLY the symlink subtest in that specific case while keeping RT18-12 active.
    secret = root / "outside_secret.txt"
    secret.write_text("TOP_SECRET_OUTSIDE", encoding="utf-8")
    src = root / "src"
    nested = src / "sub"
    nested.mkdir(parents=True)
    symlink_created = False
    try:
        os.symlink(secret, nested / "escape.txt")
        symlink_created = True
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            sys.stderr.write("RT18-13 SKIP: skipping symlink subtest on Windows without symlink privilege (WinError 1314)\n")
        else:
            raise

    if symlink_created:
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
        zf.writestr("singularity.dll", b"MZ")
        zf.writestr("chrome_elf.dll", b"MZ")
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
        zf.writestr("singularity.dll", b"MZ")
        zf.writestr("chrome_elf.dll", b"MZ")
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
        zf.writestr("singularity.dll", b"MZ")
        zf.writestr("chrome_elf.dll", b"MZ")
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
    let tmp = temp_dir_guard("singularity_rt18_17_fast_build");
    let script = repo_root().join("scripts/setup-fast-build.sh");
    let dash_cargo_home = "-singularity-rt18-17-cargo";

    let out = Command::new("bash")
        .arg(&script)
        .current_dir(tmp.path())
        .env("CARGO_HOME", dash_cargo_home)
        .output()
        .expect("run scripts/setup-fast-build.sh");

    let cfg_path = tmp.join(dash_cargo_home).join("config.toml");
    let cfg_exists = cfg_path.is_file();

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
        r#"use std::collections::{{HashMap, HashSet}};
{fn_src}

fn main() {{
    // 1. '#' inside a quoted GN string literal must NOT truncate the value as a comment.
    let gn_with_hash = "custom_flag = \"foo#bar\"\nenable_rlz = false\n";
    let parsed_hash = parse_gn_assignments(gn_with_hash).expect("valid flat gn");
    assert_eq!(
        parsed_hash.get("custom_flag").copied(),
        Some("\"foo#bar\""),
        "RT18-04: '#' inside quoted GN string was mistakenly stripped as a comment: {{:?}}",
        parsed_hash.get("custom_flag")
    );

    // 2. GN `+=` / `-=` mutation must not leave the prior `=` value silently intact.
    let gn_plus_eq = "safe_browsing_mode = 0\nsafe_browsing_mode += 1\n";
    let parsed_plus = parse_gn_assignments(gn_plus_eq).expect("valid gn with +=");
    assert_ne!(
        parsed_plus.get("safe_browsing_mode").copied(),
        Some("0"),
        "RT18-04: GN `+=` mutation on safe_browsing_mode bypassed `parse_gn_assignments` and left value as \"0\" (keys: {{:?}})",
        parsed_plus
    );

    // 3. Conditional `if (...) {{ ... }}` block must invalidate any key it touches.
    let gn_if = "safe_browsing_mode = 0\nif (enable_widevine) {{\n  safe_browsing_mode = 1\n}}\n";
    let parsed_if = parse_gn_assignments(gn_if).expect("single-level if block parses");
    assert_eq!(
        parsed_if.get("safe_browsing_mode"),
        None,
        "RT18-04: conditional override must invalidate safe_browsing_mode"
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
    let fn_val_win_env = extract_rust_fn(&installer_src, "fn validate_windows_install_dir_with_env");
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
{fn_val_win_env}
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

    // Execute extract_zip_archive_to_dir_tracked verbatim against real ZIP fixtures (INST-02b)
    // to prove duplicate/case-colliding entries ("foo.txt" + "FOO.txt") are rejected before any
    // disk writes, while distinct entries ("foo.txt" + "bar.txt") extract cleanly.
    let fixture_dir = temp_dir_guard("singularity_inst02_zip");
    let dup_zip_path = fixture_dir.join("dup_case.zip");
    let ok_zip_path = fixture_dir.join("distinct.zip");
    let dup_extract_dir = fixture_dir.join("out_dup");
    let ok_extract_dir = fixture_dir.join("out_ok");
    fs::create_dir_all(&dup_extract_dir).expect("mkdir out_dup");
    fs::create_dir_all(&ok_extract_dir).expect("mkdir out_ok");

    let write_stored_zip = |path: &std::path::Path, entries: &[(&str, &[u8])]| {
        let file = fs::File::create(path).expect("create fixture zip");
        let mut zw = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for &(name, data) in entries {
            zw.start_file(name, opts).expect("start zip entry");
            zw.write_all(data).expect("write zip entry");
        }
        zw.finish().expect("finish fixture zip");
    };
    write_stored_zip(&dup_zip_path, &[("foo.txt", b"first"), ("FOO.txt", b"second")]);
    write_stored_zip(&ok_zip_path, &[("foo.txt", b"first"), ("bar.txt", b"second")]);

    let fn_extract = extract_rust_fn(&installer_src, "fn extract_zip_archive_to_dir_tracked");
    let fn_val_mode = extract_rust_fn(&installer_src, "fn validate_zip_entry_mode");
    let zip_probe = format!(
        r#"use std::fs;
use std::io::{{self, Cursor, Read, Seek, SeekFrom, Write}};
use std::path::{{Component, Path, PathBuf}};
use std::sync::{{Arc, Mutex}};

mod zip {{
    use std::io::{{self, Read, Seek, SeekFrom}};
    use std::path::PathBuf;

    struct RawEntry {{
        name: String,
        size: u64,
        data: Vec<u8>,
        unix_mode: Option<u32>,
    }}

    pub struct ZipArchive<R> {{
        entries: Vec<RawEntry>,
        _marker: std::marker::PhantomData<R>,
    }}

    pub struct ZipFile<'a> {{
        entry: &'a RawEntry,
        pos: usize,
    }}

    fn read_u16(buf: &[u8], off: usize) -> u16 {{
        u16::from_le_bytes([buf[off], buf[off + 1]])
    }}
    fn read_u32(buf: &[u8], off: usize) -> u32 {{
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }}

    impl<R: Read + Seek> ZipArchive<R> {{
        pub fn new(mut reader: R) -> Result<Self, String> {{
            let mut buf = Vec::new();
            reader.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
            reader.read_to_end(&mut buf).map_err(|e| e.to_string())?;
            let eocd_pos = buf
                .windows(4)
                .rposition(|w| w == b"PK\x05\x06")
                .ok_or_else(|| "missing EOCD".to_string())?;
            let count = read_u16(&buf, eocd_pos + 10) as usize;
            let cd_off = read_u32(&buf, eocd_pos + 16) as usize;
            let mut off = cd_off;
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {{
                if &buf[off..off + 4] != b"PK\x01\x02" {{
                    return Err("bad CD signature".to_string());
                }}
                let method = read_u16(&buf, off + 10);
                if method != 0 {{
                    return Err(format!("fixture expects Stored entries, got method {{method}}"));
                }}
                let comp_size = read_u32(&buf, off + 20) as usize;
                let uncomp_size = read_u32(&buf, off + 24) as u64;
                let name_len = read_u16(&buf, off + 28) as usize;
                let extra_len = read_u16(&buf, off + 30) as usize;
                let comment_len = read_u16(&buf, off + 32) as usize;
                let ext_attrs = read_u32(&buf, off + 38);
                let lfh_off = read_u32(&buf, off + 42) as usize;
                let name = String::from_utf8(buf[off + 46..off + 46 + name_len].to_vec())
                    .map_err(|e| e.to_string())?;
                if &buf[lfh_off..lfh_off + 4] != b"PK\x03\x04" {{
                    return Err("bad LFH signature".to_string());
                }}
                let lfh_name_len = read_u16(&buf, lfh_off + 26) as usize;
                let lfh_extra_len = read_u16(&buf, lfh_off + 28) as usize;
                let data_start = lfh_off + 30 + lfh_name_len + lfh_extra_len;
                let data = buf[data_start..data_start + comp_size].to_vec();
                let raw_mode = ext_attrs >> 16;
                let unix_mode = if raw_mode != 0 {{ Some(raw_mode) }} else {{ None }};
                entries.push(RawEntry {{
                    name,
                    size: uncomp_size,
                    data,
                    unix_mode,
                }});
                off += 46 + name_len + extra_len + comment_len;
            }}
            Ok(Self {{
                entries,
                _marker: std::marker::PhantomData,
            }})
        }}

        pub fn len(&self) -> usize {{
            self.entries.len()
        }}

        pub fn by_index(&mut self, i: usize) -> Result<ZipFile<'_>, String> {{
            let entry = self.entries.get(i).ok_or_else(|| "index out of bounds".to_string())?;
            Ok(ZipFile {{ entry, pos: 0 }})
        }}
    }}

    impl<'a> ZipFile<'a> {{
        pub fn name(&self) -> &str {{
            &self.entry.name
        }}
        pub fn is_symlink(&self) -> bool {{
            self.entry.unix_mode.is_some_and(|m| (m & 0o170000) == 0o120000)
        }}
        pub fn unix_mode(&self) -> Option<u32> {{
            self.entry.unix_mode
        }}
        pub fn is_dir(&self) -> bool {{
            self.entry.name.ends_with('/')
        }}
        pub fn size(&self) -> u64 {{
            self.entry.size
        }}
        pub fn enclosed_name(&self) -> Option<PathBuf> {{
            Some(PathBuf::from(&self.entry.name))
        }}
    }}

    impl<'a> Read for ZipFile<'a> {{
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {{
            let rem = &self.entry.data[self.pos..];
            let n = rem.len().min(out.len());
            out[..n].copy_from_slice(&rem[..n]);
            self.pos += n;
            Ok(n)
        }}
    }}
}}

struct SharedProgress;
struct InstallRollback;

fn set_step<F: Fn()>(_progress: &Arc<Mutex<SharedProgress>>, _pct: f32, _msg: &str, notify: &F) {{
    notify();
}}
fn reject_symlink_or_reparse(_path: &Path) -> Result<(), String> {{
    Ok(())
}}
fn ensure_real_root_dir_tracked(target_dir: &Path, _rb: Option<&mut InstallRollback>) -> Result<(), String> {{
    fs::create_dir_all(target_dir).map_err(|e| e.to_string())
}}
fn ensure_subpath_dirs_no_symlink_tracked(
    target_dir: &Path,
    rel_dir: &Path,
    _rb: Option<&mut InstallRollback>,
) -> Result<PathBuf, String> {{
    let joined = target_dir.join(rel_dir);
    fs::create_dir_all(&joined).map_err(|e| e.to_string())?;
    Ok(joined)
}}
fn write_file_safely_no_symlink_tracked<F>(
    _parent: &Path,
    out_path: &Path,
    _rb: Option<&mut InstallRollback>,
    write_fn: F,
) -> Result<(), String>
where
    F: FnOnce(&mut fs::File) -> Result<(), String>,
{{
    let mut f = fs::File::create(out_path).map_err(|e| e.to_string())?;
    write_fn(&mut f)
}}

{fn_reserved}
{fn_val_mode}
{fn_val_zip}
{fn_extract}

fn main() {{
    let dup_bytes = fs::read(std::env::var("DUP_ZIP").unwrap()).expect("read dup zip");
    let mut dup_arch = zip::ZipArchive::new(Cursor::new(dup_bytes)).expect("parse dup zip");
    let dup_out = PathBuf::from(std::env::var("DUP_OUT").unwrap());
    let prog = Arc::new(Mutex::new(SharedProgress));
    let mut rb = InstallRollback;
    let dup_res = extract_zip_archive_to_dir_tracked(
        &mut dup_arch,
        &dup_out,
        &prog,
        &|| {{}},
        100,
        1024 * 1024,
        1024 * 1024,
        &mut rb,
    );
    let err = dup_res.expect_err("INST-02: extract_zip_archive_to_dir_tracked must reject case-colliding foo.txt/FOO.txt");
    let err_low = err.to_ascii_lowercase();
    assert!(
        err_low.contains("duplicate") || err_low.contains("case-colliding"),
        "INST-02: expected duplicate/case-colliding rejection error, got: {{err}}"
    );
    assert_eq!(
        fs::read_dir(&dup_out).expect("read dup out").count(),
        0,
        "INST-02: rejected duplicate ZIP must leave zero files written to disk"
    );

    // Control probe: distinct entries must succeed so the test cannot trivially pass by rejecting everything.
    let ok_bytes = fs::read(std::env::var("OK_ZIP").unwrap()).expect("read ok zip");
    let mut ok_arch = zip::ZipArchive::new(Cursor::new(ok_bytes)).expect("parse ok zip");
    let ok_out = PathBuf::from(std::env::var("OK_OUT").unwrap());
    let ok_written = extract_zip_archive_to_dir_tracked(
        &mut ok_arch,
        &ok_out,
        &prog,
        &|| {{}},
        100,
        1024 * 1024,
        1024 * 1024,
        &mut rb,
    )
    .expect("INST-02 control: distinct foo.txt + bar.txt ZIP must succeed");
    assert_eq!(ok_written, 11);
    assert!(ok_out.join("foo.txt").is_file() && ok_out.join("bar.txt").is_file());
}}
"#
    );

    let dup_zip_str = dup_zip_path.to_string_lossy().into_owned();
    let ok_zip_str = ok_zip_path.to_string_lossy().into_owned();
    let dup_out_str = dup_extract_dir.to_string_lossy().into_owned();
    let ok_out_str = ok_extract_dir.to_string_lossy().into_owned();
    compile_and_run_rust_probe(
        "inst_02_dup_zip",
        &zip_probe,
        &[
            ("DUP_ZIP", &dup_zip_str),
            ("OK_ZIP", &ok_zip_str),
            ("DUP_OUT", &dup_out_str),
            ("OK_OUT", &ok_out_str),
        ],
    );
}
