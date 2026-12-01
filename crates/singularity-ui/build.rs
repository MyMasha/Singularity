use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX");
    if let Ok(pubkey) = std::env::var("SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX") {
        let trimmed = pubkey.trim();
        if !trimmed.is_empty() {
            println!("cargo:rustc-env=SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX={trimmed}");
        }
    }
    println!("cargo:rustc-check-cfg=cfg(singularity_cef_sandbox)");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-env-changed=CEF_PATH");
        println!("cargo:rerun-if-env-changed=CEF_SANDBOX_LIB");
        println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");
        println!("cargo:rerun-if-changed=../../assets/singularity.ico");
        configure_windows_cef_sandbox();
        embed_windows_exe_resources();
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

fn find_windows_cef_sandbox_lib() -> Option<PathBuf> {
    if let Ok(raw) = std::env::var("CEF_SANDBOX_LIB") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
            if p.is_dir() {
                let cand = p.join("cef_sandbox.lib");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }

    if let Ok(raw) = std::env::var("CEF_PATH") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let root = PathBuf::from(trimmed);
            for cand in [
                root.join("cef_sandbox.lib"),
                root.join("Release").join("cef_sandbox.lib"),
                root.join("lib").join("cef_sandbox.lib"),
            ] {
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }

    None
}

fn configure_windows_cef_sandbox() {
    println!("cargo:rerun-if-env-changed=SINGULARITY_REQUIRE_CEF_SANDBOX_LIB");
    let is_release = std::env::var("PROFILE").as_deref() == Ok("release");
    let is_cef_dox = std::env::var_os("CARGO_FEATURE_CEF_DOX").is_some();
    let require_sandbox_lib = std::env::var("SINGULARITY_REQUIRE_CEF_SANDBOX_LIB")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    let is_msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    if !is_msvc {
        if require_sandbox_lib && is_release && !is_cef_dox {
            panic!(
                "SINGULARITY_REQUIRE_CEF_SANDBOX_LIB=1 requires MSVC toolchain and cef_sandbox.lib."
            );
        }
        println!("cargo:warning=Windows CEF sandbox disabled (non-MSVC target).");
        return;
    }

    if let Some(sandbox_lib) = find_windows_cef_sandbox_lib() {
        println!("cargo:rerun-if-changed={}", sandbox_lib.display());
        if let Some(parent) = sandbox_lib.parent() {
            println!("cargo:rustc-link-search=native={}", parent.display());
        }
        let stem = sandbox_lib
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("cef_sandbox");
        println!("cargo:rustc-link-lib=static={stem}");
        for sdk_lib in ["advapi32", "dbghelp", "ntdll", "psapi", "rpcrt4", "userenv"] {
            println!("cargo:rustc-link-lib=dylib={sdk_lib}");
        }
        println!("cargo:rustc-cfg=singularity_cef_sandbox");
    } else if require_sandbox_lib && is_release && !is_cef_dox {
        panic!(
            "SINGULARITY_REQUIRE_CEF_SANDBOX_LIB=1 set, but cef_sandbox.lib not found (set CEF_SANDBOX_LIB or CEF_PATH)."
        );
    } else {
        println!(
            "cargo:warning=cef_sandbox.lib not shipped in this CEF 150 SDK (CEF_USE_BOOTSTRAP replaces static cef_sandbox.lib); building without legacy static cef_sandbox.lib."
        );
    }
}

fn pkg_version_quad() -> (String, String) {
    let major = std::env::var("CARGO_PKG_VERSION_MAJOR").unwrap_or_else(|_| "0".to_string());
    let minor = std::env::var("CARGO_PKG_VERSION_MINOR").unwrap_or_else(|_| "0".to_string());
    let patch = std::env::var("CARGO_PKG_VERSION_PATCH").unwrap_or_else(|_| "0".to_string());
    (
        format!("{major},{minor},{patch},0"),
        format!("{major}.{minor}.{patch}.0"),
    )
}

fn embed_windows_exe_resources() {
    let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") else {
        return;
    };
    let Ok(out_dir) = std::env::var("OUT_DIR") else {
        return;
    };

    let ico_path = Path::new(&manifest_dir)
        .join("..")
        .join("..")
        .join("assets")
        .join("singularity.ico");
    let ico_escaped = ico_path.to_string_lossy().replace('\\', "/");
    let icon_line = if ico_path.is_file() {
        format!("1 ICON \"{ico_escaped}\"\r\n")
    } else {
        String::new()
    };

    let out_path = PathBuf::from(&out_dir);
    let manifest_path = out_path.join("singularity.manifest");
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
    let manifest_changed = write_if_changed(&manifest_path, manifest_xml.as_bytes()).unwrap_or(true);
    let manifest_escaped = manifest_path.to_string_lossy().replace('\\', "/");

    let (ver_comma, ver_dot) = pkg_version_quad();
    let rc_path = out_path.join("singularity_res.rc");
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
               VALUE \"FileDescription\", \"Singularity Browser (Pure Chromium CEF)\\0\"\r\n\
               VALUE \"FileVersion\", \"{ver_dot}\\0\"\r\n\
               VALUE \"InternalName\", \"singularity\\0\"\r\n\
               VALUE \"OriginalFilename\", \"singularity.exe\\0\"\r\n\
               VALUE \"ProductName\", \"Singularity\\0\"\r\n\
               VALUE \"ProductVersion\", \"{ver_dot}\\0\"\r\n\
             END\r\n\
           END\r\n\
           BLOCK \"VarFileInfo\"\r\n\
           BEGIN\r\n\
             VALUE \"Translation\", 0x0409, 1200\r\n\
           END\r\n\
         END\r\n"
    );
    let rc_changed = write_if_changed(&rc_path, rc_content.as_bytes()).unwrap_or(true);

    let inputs: [&Path; 3] = [&rc_path, &manifest_path, &ico_path];
    let is_msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    if is_msvc {
        // Delay-load `libcef.dll` on the `singularity.exe` binary so the Windows OS loader NEVER
        // aborts with "libcef.dll was not found" when upgrading in-place from v1.0.x or running
        // standalone: `main()` checks local CEF presence and auto-installs it via Singularity-setup.exe.
        println!("cargo:rustc-link-arg-bin=singularity=/DELAYLOAD:libcef.dll");
        println!("cargo:rustc-link-lib=dylib=delayimp");
        // Restrict implicit OS DLL search to System32 (LOAD_LIBRARY_SEARCH_SYSTEM32) to prevent DLL hijacking.
        println!("cargo:rustc-link-arg-bin=singularity=/DEPENDENTLOADFLAG:0x800");
        // Reserve an 8 MiB main-thread stack (matching official Chrome on Windows; lazily committed
        // on demand so idle RAM stays 0) so `singularity.exe --type=renderer` never overflows the
        // default 1 MiB MSVC stack on deep Blink/V8/DOM pages (`Crashpad_NotConnectedToHandler`).
        println!("cargo:rustc-link-arg-bin=singularity=/STACK:0x800000");

        let res_path = out_path.join("singularity_res.res");
        let needs_rc = manifest_changed || rc_changed || !is_output_fresh(&res_path, &inputs);
        if !needs_rc {
            // Both `rust-lld -flavor link` and MSVC `link.exe` link `.res` directly.
            println!("cargo:rustc-link-arg-bin=singularity={}", res_path.display());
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
        if compiled_rc && res_path.is_file() {
            println!("cargo:rustc-link-arg-bin=singularity={}", res_path.display());
            return;
        }
    }

    let obj_output = out_path.join("singularity_res.o");
    let needs_obj = manifest_changed || rc_changed || !is_output_fresh(&obj_output, &inputs);
    if !needs_obj {
        println!(
            "cargo:rustc-link-arg-bin=singularity={}",
            obj_output.display()
        );
        return;
    }

    if let Some(windres) = find_windres_exe() {
        let compiled = Command::new(&windres)
            .arg("-i")
            .arg(&rc_path)
            .arg("-o")
            .arg(&obj_output)
            .status()
            .is_ok_and(|s| s.success());

        if (!compiled || !obj_output.is_file()) && !icon_line.is_empty() {
            let _ = write_if_changed(&rc_path, icon_line.as_bytes());
            let _ = Command::new(&windres)
                .arg("-i")
                .arg(&rc_path)
                .arg("-o")
                .arg(&obj_output)
                .status();
        }

        if obj_output.is_file() {
            println!(
                "cargo:rustc-link-arg-bin=singularity={}",
                obj_output.display()
            );
        }
    }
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
    let kits = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut versions: Vec<PathBuf> = std::fs::read_dir(&kits)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    versions.reverse();
    for ver in versions {
        let cand = ver.join("x64").join("rc.exe");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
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
    for cand in candidates {
        if Command::new(&cand).arg("--version").output().is_ok() {
            return Some(cand);
        }
    }
    None
}
