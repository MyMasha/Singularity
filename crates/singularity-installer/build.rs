use std::path::{Path, PathBuf};
use std::process::Command;

/// Returns `true` for `release`, `dist`, `release-fast`, or any custom profile where
/// `debug_assertions` is disabled (preventing custom release-inheriting profiles from
/// bypassing release hardening checks).
fn is_release_like_profile() -> bool {
    if std::env::var_os("CARGO_CFG_DEBUG_ASSERTIONS").is_none() {
        return true;
    }
    matches!(
        std::env::var("PROFILE").as_deref(),
        Ok("release" | "dist" | "release-fast")
    )
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX");
    if let Ok(pubkey) = std::env::var("SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX") {
        let trimmed = pubkey.trim();
        if !trimmed.is_empty() {
            if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                panic!(
                    "SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX must be exactly 64 hex characters (got {} bytes).",
                    trimmed.len()
                );
            }
            println!("cargo:rustc-env=SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX={trimmed}");
        }
    }

    let target_is_windows = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows");
    let linux_rel_payload = "../../dist/singularity-linux-x86_64";
    if !target_is_windows {
        // Windows attaches `dist/singularity-bundle.zip` as a post-link SGX1 SFX overlay
        // (`scripts/package-windows-cef.py --attach-sfx`), so watching it here would only trigger
        // unnecessary rebuilds of `Singularity-Setup`.
        println!("cargo:rerun-if-changed={linux_rel_payload}");
    }

    if let (Ok(manifest_dir), Ok(out_dir)) = (
        std::env::var("CARGO_MANIFEST_DIR"),
        std::env::var("OUT_DIR"),
    ) {
        let dst = Path::new(&out_dir).join("embedded_singularity.bin");
        if target_is_windows {
            // Pure Chromium CEF bundle is attached as an authenticated SGX1 PE SFX ZIP overlay
            // after linking (`scripts/package-windows-cef.py --attach-sfx`), avoiding 100+ MB
            // LLVM LTO bitcode bloat and keeping installer startup <5ms.
            write_if_changed(&dst, b"")
                .expect("Failed to write empty embedded_singularity.bin stub");
        } else {
            let raw_src = Path::new(&manifest_dir).join(linux_rel_payload);
            if raw_src.is_file() {
                let payload = std::fs::read(&raw_src)
                    .expect("Failed to read Linux payload for embedded_singularity.bin");
                write_if_changed(&dst, &payload)
                    .expect("Failed to write Linux payload into embedded_singularity.bin");
            } else {
                write_if_changed(&dst, b"")
                    .expect("Failed to write empty embedded_singularity.bin");
            }
        }
    }

    if target_is_windows {
        println!("cargo:rerun-if-changed=../../assets/singularity.ico");
        println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");
        println!("cargo:rerun-if-env-changed=WindowsSdkDir");
        println!("cargo:rerun-if-env-changed=ProgramFiles(x86)");
        let is_msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
        if is_msvc {
            if !cfg!(target_os = "windows") {
                println!("cargo:rerun-if-env-changed=SINGULARITY_CROSS_CHECK_SKIP_RC");
            }
            // Restrict Windows PE loader dependent DLL search to System32 (0x800 = LOAD_LIBRARY_SEARCH_SYSTEM32)
            // before CRT / main() runs, neutralizing DLL hijacking from Downloads / current directory.
            println!("cargo:rustc-link-arg=/DEPENDENTLOADFLAG:0x800");
        } else {
            println!("cargo:rerun-if-env-changed=CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER");
            println!("cargo:rerun-if-env-changed=CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER");
            if mingw_linker_supports_dependent_load_flag() {
                println!("cargo:rustc-link-arg=-Wl,--dependent-load-flag=0x800");
            } else if is_release_like_profile() {
                panic!(
                    "Refusing Windows non-MSVC release/dist build without PE loader /DEPENDENTLOADFLAG:0x800 \
                     anti-DLL-hijacking protection. Build with the x86_64-pc-windows-msvc target or a \
                     MinGW/LLD linker that supports --dependent-load-flag=0x800."
                );
            } else {
                println!(
                    "cargo:warning=Non-MSVC Windows linker does not advertise --dependent-load-flag; \
                     release/dist builds will be rejected without PE loader DLL hijacking protection."
                );
            }
        }
        embed_windows_exe_resources(is_msvc);
    }
}

/// Writes `content` to `path` only if the file does not exist or its bytes differ,
/// preserving mtime in `OUT_DIR` to avoid phantom rebuilds and redundant `rc.exe` runs.
fn write_if_changed(path: &Path, content: &[u8]) -> std::io::Result<bool> {
    if let Ok(existing) = std::fs::read(path) {
        if existing == content {
            return Ok(false);
        }
    }
    std::fs::write(path, content)?;
    Ok(true)
}

/// Returns `true` when `output` exists, is non-empty, and is at least as new as every
/// existing file in `inputs`.
fn is_output_fresh(output: &Path, inputs: &[&Path]) -> bool {
    let Ok(out_meta) = std::fs::metadata(output) else {
        return false;
    };
    if !out_meta.is_file() || out_meta.len() == 0 {
        return false;
    }
    let Ok(out_mtime) = out_meta.modified() else {
        return false;
    };
    for input in inputs {
        if !input.is_file() {
            continue;
        }
        let Ok(in_mtime) = std::fs::metadata(input).and_then(|m| m.modified()) else {
            return false;
        };
        if in_mtime > out_mtime {
            return false;
        }
    }
    true
}

fn pkg_version_quad() -> (String, String) {
    let parse_u16 = |var: &str| -> u16 {
        std::env::var(var)
            .ok()
            .and_then(|v| v.trim().parse::<u16>().ok())
            .unwrap_or(0)
    };
    let major = parse_u16("CARGO_PKG_VERSION_MAJOR");
    let minor = parse_u16("CARGO_PKG_VERSION_MINOR");
    let patch = parse_u16("CARGO_PKG_VERSION_PATCH");
    (
        format!("{major},{minor},{patch},0"),
        format!("{major}.{minor}.{patch}.0"),
    )
}

fn escape_rc_path(path: &Path) -> String {
    let normalized = path.to_string_lossy().replace('\\', "/");
    if normalized.contains('"') || normalized.contains('\n') || normalized.contains('\r') {
        panic!(
            "Windows .rc resource path contains invalid quote or newline character: '{}'",
            path.display()
        );
    }
    normalized
}

fn embed_windows_exe_resources(is_msvc: bool) {
    let manifest_dir =
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set");
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR must be set");

    let ico_path = Path::new(&manifest_dir)
        .join("..")
        .join("..")
        .join("assets")
        .join("singularity.ico");
    let icon_line = if ico_path.is_file() {
        let ico_escaped = escape_rc_path(&ico_path);
        format!("1 ICON \"{ico_escaped}\"\r\n")
    } else {
        String::new()
    };

    let out_path = PathBuf::from(&out_dir);

    // Explicit `asInvoker` + `PerMonitorV2` manifest prevents Windows UAC Installer Detection / PCA
    // from freezing or elevating `Singularity-Setup.exe` and enables sharp High-DPI rendering.
    let manifest_path = out_path.join("singularity_setup.manifest");
    let manifest_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2,PerMonitor</dpiAwareness>
    </asmv3:windowsSettings>
  </asmv3:application>
</assembly>
"#;
    let manifest_changed = write_if_changed(&manifest_path, manifest_xml.as_bytes())
        .expect("Failed to write Windows asInvoker manifest file");
    let manifest_escaped = escape_rc_path(&manifest_path);

    let (ver_comma, ver_dot) = pkg_version_quad();
    let rc_path = out_path.join("singularity_setup_res.rc");
    // Same rule as `singularity-channel`: a pre-release version is a BETA build.
    let product = match std::env::var("CARGO_PKG_VERSION_PRE") {
        Ok(pre) if !pre.is_empty() => "Singularity BETA",
        _ => "Singularity",
    };
    let rc_content = format!(
        "#pragma code_page(65001)\r\n\
         {icon_line}\
         1 24 \"{manifest_escaped}\"\r\n\
         1 VERSIONINFO\r\n\
         FILEVERSION {ver_comma}\r\n\
         PRODUCTVERSION {ver_comma}\r\n\
         FILEFLAGSMASK 0x3fL\r\n\
         FILEFLAGS 0x0L\r\n\
         FILEOS 0x40004L\r\n\
         FILETYPE 0x1L\r\n\
         FILESUBTYPE 0x0L\r\n\
         BEGIN\r\n\
           BLOCK \"StringFileInfo\"\r\n\
           BEGIN\r\n\
             BLOCK \"040904b0\"\r\n\
             BEGIN\r\n\
               VALUE \"CompanyName\", \"Singularity\\0\"\r\n\
               VALUE \"FileDescription\", \"{product} Setup\\0\"\r\n\
               VALUE \"FileVersion\", \"{ver_dot}\\0\"\r\n\
               VALUE \"InternalName\", \"Singularity-Setup\\0\"\r\n\
               VALUE \"OriginalFilename\", \"Singularity-Setup.exe\\0\"\r\n\
               VALUE \"ProductName\", \"{product}\\0\"\r\n\
               VALUE \"ProductVersion\", \"{ver_dot}\\0\"\r\n\
             END\r\n\
           END\r\n\
           BLOCK \"VarFileInfo\"\r\n\
           BEGIN\r\n\
             VALUE \"Translation\", 0x0409, 1200\r\n\
           END\r\n\
         END\r\n"
    );
    let rc_changed = write_if_changed(&rc_path, rc_content.as_bytes())
        .expect("Failed to write Windows resource script (singularity_setup_res.rc)");

    let inputs: [&Path; 3] = [&rc_path, &manifest_path, &ico_path];
    if is_msvc {
        let res_path = out_path.join("singularity_setup_res.res");
        let needs_rc = manifest_changed || rc_changed || !is_output_fresh(&res_path, &inputs);
        if !needs_rc {
            println!(
                "cargo:rustc-link-arg-bin=Singularity-Setup={}",
                res_path.display()
            );
            return;
        }

        let compiled_rc = find_msvc_rc_exe()
            .is_some_and(|rc_exe| {
                Command::new(rc_exe)
                    .args([
                        "/nologo",
                        "/fo",
                        res_path.to_string_lossy().as_ref(),
                        rc_path.to_string_lossy().as_ref(),
                    ])
                    .status()
                    .is_ok_and(|s| s.success())
            })
            || Command::new("llvm-rc")
                .args([
                    rc_path.to_string_lossy().as_ref(),
                    "/fo",
                    res_path.to_string_lossy().as_ref(),
                ])
                .status()
                .is_ok_and(|s| s.success());
        if !compiled_rc || !res_path.is_file() {
            let allow_cross_check_skip = !cfg!(target_os = "windows")
                && !is_release_like_profile()
                && std::env::var("SINGULARITY_CROSS_CHECK_SKIP_RC").as_deref() == Ok("1");
            if allow_cross_check_skip {
                println!("cargo:warning=Skipping Windows .rc compilation during non-Windows debug cross-check (SINGULARITY_CROSS_CHECK_SKIP_RC=1).");
                return;
            }
            panic!(
                "Failed to compile Windows asInvoker manifest resource '{}' with rc.exe or llvm-rc. \
                 Refusing to build Singularity-Setup.exe without an embedded asInvoker manifest.",
                rc_path.display()
            );
        }
        println!(
            "cargo:rustc-link-arg-bin=Singularity-Setup={}",
            res_path.display()
        );
        return;
    }

    let obj_output = out_path.join("singularity_setup_res.o");
    let needs_obj = manifest_changed || rc_changed || !is_output_fresh(&obj_output, &inputs);
    if !needs_obj {
        println!(
            "cargo:rustc-link-arg-bin=Singularity-Setup={}",
            obj_output.display()
        );
        return;
    }

    let Some(windres) = find_windres_exe() else {
        panic!(
            "No Windows resource compiler (x86_64-w64-mingw32-windres / llvm-windres) found. \
             Refusing to build Singularity-Setup.exe without an embedded asInvoker manifest."
        );
    };
    let compiled = Command::new(&windres)
        .arg("-i")
        .arg(&rc_path)
        .arg("-o")
        .arg(&obj_output)
        .status()
        .is_ok_and(|s| s.success());
    if !compiled || !obj_output.is_file() {
        panic!(
            "Failed to compile Windows asInvoker manifest resource '{}' with '{}'. \
             Refusing to build Singularity-Setup.exe without an embedded asInvoker manifest.",
            rc_path.display(),
            windres.display()
        );
    }
    println!(
        "cargo:rustc-link-arg-bin=Singularity-Setup={}",
        obj_output.display()
    );
}

fn parse_sdk_version_key(path: &Path) -> Vec<u32> {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|name| {
            name.split('.')
                .map(|part| part.parse::<u32>().unwrap_or(0))
                .collect()
        })
        .unwrap_or_default()
}

fn find_msvc_rc_exe() -> Option<PathBuf> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join("rc.exe");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }

    let arch_subdir = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86") => "x86",
        _ => "x64",
    };

    let mut kit_bins = Vec::new();
    if let Ok(sdk_dir) = std::env::var("WindowsSdkDir") {
        let trimmed = sdk_dir.trim();
        if !trimmed.is_empty() {
            kit_bins.push(PathBuf::from(trimmed).join("bin"));
        }
    }
    if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
        let trimmed = pf86.trim();
        if !trimmed.is_empty() {
            kit_bins.push(
                PathBuf::from(trimmed)
                    .join("Windows Kits")
                    .join("10")
                    .join("bin"),
            );
        }
    }
    kit_bins.push(PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin"));

    for kits in kit_bins {
        let Ok(read_dir) = std::fs::read_dir(&kits) else {
            continue;
        };
        let mut versions: Vec<PathBuf> = read_dir
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort_by(|a, b| {
            parse_sdk_version_key(b)
                .cmp(&parse_sdk_version_key(a))
                .then_with(|| b.cmp(a))
        });
        for ver in versions {
            let arches: &[&str] = if arch_subdir == "x64" {
                &["x64"]
            } else {
                &[arch_subdir, "x64"]
            };
            for arch in arches {
                let cand = ver.join(arch).join("rc.exe");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

fn mingw_linker_supports_dependent_load_flag() -> bool {
    let mut candidates: Vec<(PathBuf, Vec<&str>)> = Vec::new();
    for env_var in [
        "CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER",
        "CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER",
    ] {
        if let Ok(linker) = std::env::var(env_var) {
            let trimmed = linker.trim();
            if !trimmed.is_empty() {
                candidates.push((PathBuf::from(trimmed), vec!["-Wl,--help"]));
                candidates.push((PathBuf::from(trimmed), vec!["--help"]));
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let llvm_mingw_bin = Path::new(&home).join(".cache").join("llvm-mingw").join("bin");
        candidates.push((
            llvm_mingw_bin.join("x86_64-w64-mingw32-gcc"),
            vec!["-Wl,--help"],
        ));
    }
    candidates.push((PathBuf::from("x86_64-w64-mingw32-gcc"), vec!["-Wl,--help"]));
    candidates.push((PathBuf::from("x86_64-w64-mingw32-ld"), vec!["--help"]));
    candidates.push((PathBuf::from("gcc"), vec!["-Wl,--help"]));

    for (bin, args) in candidates {
        if let Ok(out) = Command::new(&bin).args(&args).output() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stdout.contains("--dependent-load-flag") || stderr.contains("--dependent-load-flag") {
                return true;
            }
            if out.status.success() {
                return false;
            }
        }
    }
    false
}

fn find_windres_exe() -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from("x86_64-w64-mingw32-windres"),
        PathBuf::from("llvm-windres"),
    ];
    if let Ok(home) = std::env::var("HOME") {
        candidates.insert(
            0,
            Path::new(&home)
                .join(".cache")
                .join("llvm-mingw")
                .join("bin")
                .join("x86_64-w64-mingw32-windres"),
        );
    }
    candidates.into_iter().find(|cand| {
        Command::new(cand)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    })
}
