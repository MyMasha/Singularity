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
            assert!(
                trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()),
                "Invalid SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX: expected 64 ASCII hex characters (32-byte Ed25519 public key)."
            );
            println!("cargo:rustc-env=SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX={trimmed}");
        }
    }
    println!("cargo:rustc-check-cfg=cfg(singularity_cef_sandbox)");

    let is_debug = std::env::var_os("CARGO_CFG_DEBUG_ASSERTIONS").is_some();
    if !is_debug {
        generate_release_ui_templates();
    }

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-env-changed=CEF_PATH");
        println!("cargo:rerun-if-env-changed=CEF_SANDBOX_LIB");
        println!("cargo:rerun-if-env-changed=WindowsSdkDir");
        println!("cargo:rerun-if-env-changed=ProgramFiles(x86)");
        println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");
        println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION_MAJOR");
        println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION_MINOR");
        println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION_PATCH");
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

fn generate_release_ui_templates() {
    println!("cargo:rerun-if-changed=assets/ui/head.html");
    println!("cargo:rerun-if-changed=assets/ui/body.html");
    let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") else {
        panic!("CARGO_MANIFEST_DIR is unset; cannot generate release UI templates");
    };
    let Ok(out_dir) = std::env::var("OUT_DIR") else {
        panic!("OUT_DIR is unset; cannot generate release UI templates");
    };
    let ui_dir = Path::new(&manifest_dir).join("assets").join("ui");
    let head = std::fs::read_to_string(ui_dir.join("head.html"))
        .unwrap_or_else(|e| panic!("Failed to read assets/ui/head.html: {e}"));
    let body = std::fs::read_to_string(ui_dir.join("body.html"))
        .unwrap_or_else(|e| panic!("Failed to read assets/ui/body.html: {e}"));

    let head_base = head
        .trim_end()
        .strip_suffix("<style>")
        .unwrap_or_else(|| panic!("assets/ui/head.html must end with <style>"))
        .trim_end();
    let head_prefix = format!("{head_base}\n<link rel=\"stylesheet\" href=\"/assets/styles.css\">");

    let body_after_style = body
        .trim_start()
        .strip_prefix("</style>")
        .unwrap_or_else(|| panic!("assets/ui/body.html must start with </style>"));
    let body_inner = body_after_style
        .trim_end()
        .strip_suffix("<script>")
        .unwrap_or_else(|| panic!("assets/ui/body.html must end with <script>"))
        .trim_end();

    let shell_html = format!(
        "{head_prefix}\n{body_inner}\n<script nonce=\"__CSP_NONCE__\">window.__SINGULARITY_IPC_TOKEN__=\"__SINGULARITY_IPC_TOKEN__\";</script><script nonce=\"__CSP_NONCE__\" src=\"/assets/app.js\"></script>\n</body>\n</html>\n"
    );
    let popover_html = format!(
        "{head_prefix}\n</head>\n<body class=\"popover-mode\">\n  <div id=\"floating-popover-root\" role=\"dialog\" aria-label=\"Singularity Floating Popover\"></div>\n  <div id=\"toast\" role=\"status\" aria-live=\"polite\" aria-atomic=\"true\"><span class=\"toast-msg\" id=\"toast-msg\"></span><button type=\"button\" id=\"toast-close\" class=\"toast-close-btn\" aria-label=\"Dismiss notification\" data-i18n-aria=\"btn_close\" title=\"Dismiss (Esc)\">&times;</button><span class=\"toast-progress-track\"><span class=\"toast-progress-fill\" id=\"toast-progress-fill\"></span></span></div>\n  <script nonce=\"__CSP_NONCE__\">window.__SINGULARITY_IPC_TOKEN__=\"__SINGULARITY_IPC_TOKEN__\";</script><script nonce=\"__CSP_NONCE__\" src=\"/assets/app.js\"></script>\n</body>\n</html>\n"
    );

    let out_path = PathBuf::from(out_dir);
    write_if_changed(&out_path.join("ui_shell_template.html"), shell_html.as_bytes())
        .unwrap_or_else(|e| panic!("Failed to write OUT_DIR/ui_shell_template.html: {e}"));
    write_if_changed(
        &out_path.join("ui_popover_template.html"),
        popover_html.as_bytes(),
    )
    .unwrap_or_else(|e| panic!("Failed to write OUT_DIR/ui_popover_template.html: {e}"));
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

fn has_cargo_directive_newlines(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.contains('\n') || s.contains('\r')
}

fn escape_rc_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .replace('"', "\"\"")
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
            println!(
                "cargo:warning=CEF_SANDBOX_LIB='{}' does not point to an existing file or directory containing cef_sandbox.lib; falling back to CEF_PATH.",
                trimmed.replace(['\r', '\n'], " ")
            );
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
    println!("cargo:rerun-if-env-changed=SINGULARITY_WARN_MISSING_CEF_SANDBOX_LIB");
    let is_release = is_release_like_profile();
    let is_cef_dox = std::env::var_os("CARGO_FEATURE_CEF_DOX").is_some();
    let require_sandbox_lib = std::env::var("SINGULARITY_REQUIRE_CEF_SANDBOX_LIB")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    let warn_missing_sandbox = std::env::var("SINGULARITY_WARN_MISSING_CEF_SANDBOX_LIB")
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    let is_msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    if !is_msvc {
        if require_sandbox_lib && is_release && !is_cef_dox {
            panic!(
                "SINGULARITY_REQUIRE_CEF_SANDBOX_LIB=1 requires MSVC toolchain and cef_sandbox.lib."
            );
        }
        if require_sandbox_lib || warn_missing_sandbox {
            println!("cargo:warning=Windows CEF sandbox disabled (non-MSVC target).");
        }
        return;
    }

    if let Some(sandbox_lib) = find_windows_cef_sandbox_lib() {
        assert!(
            !has_cargo_directive_newlines(&sandbox_lib),
            "Invalid CEF sandbox library path containing newline characters: {}",
            sandbox_lib.display()
        );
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
    } else if require_sandbox_lib || warn_missing_sandbox {
        // CEF 150 uses CEF_USE_BOOTSTRAP instead of legacy static cef_sandbox.lib; only warn when opted in.
        println!(
            "cargo:warning=cef_sandbox.lib not shipped in this CEF 150 SDK (CEF_USE_BOOTSTRAP replaces static cef_sandbox.lib); building without legacy static cef_sandbox.lib."
        );
    }
}

fn parse_version_part(var_name: &str) -> u16 {
    match std::env::var(var_name) {
        Ok(raw) => match raw.trim().parse::<u16>() {
            Ok(v) => v,
            Err(_) => {
                println!(
                    "cargo:warning={var_name}='{}' is not a valid u16 for Windows VERSIONINFO; defaulting to 0.",
                    raw.replace(['\r', '\n'], " ")
                );
                0
            }
        },
        Err(_) => 0,
    }
}

fn pkg_version_quad() -> (String, String) {
    let major = parse_version_part("CARGO_PKG_VERSION_MAJOR");
    let minor = parse_version_part("CARGO_PKG_VERSION_MINOR");
    let patch = parse_version_part("CARGO_PKG_VERSION_PATCH");
    (
        format!("{major},{minor},{patch},0"),
        format!("{major}.{minor}.{patch}.0"),
    )
}

fn embed_windows_exe_resources() {
    let is_release = is_release_like_profile();
    let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") else {
        if is_release {
            panic!("CARGO_MANIFEST_DIR is unset; refusing release/dist build without Windows exe resources.");
        }
        println!("cargo:warning=CARGO_MANIFEST_DIR is unset; skipping Windows exe resource embedding.");
        return;
    };
    let Ok(out_dir) = std::env::var("OUT_DIR") else {
        if is_release {
            panic!("OUT_DIR is unset; refusing release/dist build without Windows exe resources.");
        }
        println!("cargo:warning=OUT_DIR is unset; skipping Windows exe resource embedding.");
        return;
    };

    let ico_path = Path::new(&manifest_dir)
        .join("..")
        .join("..")
        .join("assets")
        .join("singularity.ico");
    let ico_escaped = escape_rc_path(&ico_path);
    let icon_line = if ico_path.is_file() {
        format!("1 ICON \"{ico_escaped}\"\r\n")
    } else {
        println!(
            "cargo:warning=Windows icon not found at {}; building without embedded app icon.",
            ico_path.display()
        );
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
    let manifest_changed = write_if_changed(&manifest_path, manifest_xml.as_bytes())
        .unwrap_or_else(|e| {
            panic!(
                "Failed to write Windows application manifest {}: {e}",
                manifest_path.display()
            )
        });
    let manifest_escaped = escape_rc_path(&manifest_path);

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
    let rc_changed = write_if_changed(&rc_path, rc_content.as_bytes()).unwrap_or_else(|e| {
        panic!(
            "Failed to write Windows resource script {}: {e}",
            rc_path.display()
        )
    });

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
            println!("cargo:res_path={}", res_path.display());
            return;
        }

        let _ = std::fs::remove_file(&res_path);
        let compiled_rc = find_msvc_rc_exe()
            .is_some_and(|rc_exe| {
                Command::new(rc_exe)
                    .arg("/nologo")
                    .arg("/fo")
                    .arg(&res_path)
                    .arg(&rc_path)
                    .status()
                    .is_ok_and(|s| s.success())
            })
            || Command::new("llvm-rc")
                .arg("/fo")
                .arg(&res_path)
                .arg(&rc_path)
                .status()
                .is_ok_and(|s| s.success());
        if compiled_rc && res_path.is_file() {
            println!("cargo:rustc-link-arg-bin=singularity={}", res_path.display());
            println!("cargo:res_path={}", res_path.display());
            return;
        }

        if !cfg!(target_os = "windows") {
            println!("cargo:rerun-if-env-changed=SINGULARITY_CROSS_CHECK_SKIP_RC");
        }
        let allow_cross_check_skip = !cfg!(target_os = "windows")
            && !is_release
            && std::env::var("SINGULARITY_CROSS_CHECK_SKIP_RC").as_deref() == Ok("1");
        if allow_cross_check_skip {
            println!(
                "cargo:warning=Skipping Windows .rc compilation during non-Windows debug cross-check (SINGULARITY_CROSS_CHECK_SKIP_RC=1)."
            );
            return;
        }
        if is_release {
            panic!(
                "Failed to compile Windows application manifest resource '{}' with rc.exe or llvm-rc. \
                 Refusing to build singularity.exe release/dist without embedded asInvoker manifest, \
                 PerMonitorV2 DPI awareness, icon, and VERSIONINFO.",
                rc_path.display()
            );
        }
        println!(
            "cargo:warning=Could not compile Windows exe resources with rc.exe or llvm-rc (skipping windres fallback on MSVC to avoid linking a MinGW .o with lld-link); debug singularity.exe will lack embedded icon, manifest, and version metadata."
        );
        return;
    }

    // Non-MSVC Windows targets (`gnullvm` / `gnu`): apply equivalent LLD/MinGW hardening where supported.
    println!("cargo:rerun-if-env-changed=CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER");
    println!("cargo:rerun-if-env-changed=CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER");
    let (supports_dep_load, supports_stack) = probe_mingw_linker_flags();
    if supports_dep_load {
        println!("cargo:rustc-link-arg-bin=singularity=-Wl,--dependent-load-flag=0x800");
    } else if is_release {
        panic!(
            "Refusing Windows non-MSVC release/dist build without PE loader /DEPENDENTLOADFLAG:0x800 \
             anti-DLL-hijacking protection. Build with x86_64-pc-windows-msvc or a MinGW/LLD linker \
             that supports --dependent-load-flag=0x800."
        );
    } else {
        println!(
            "cargo:warning=Non-MSVC Windows linker does not advertise --dependent-load-flag; \
             release/dist builds will be rejected without PE loader DLL hijacking protection."
        );
    }
    if supports_stack {
        println!("cargo:rustc-link-arg-bin=singularity=-Wl,--stack,8388608");
    } else if is_release {
        println!(
            "cargo:warning=Non-MSVC Windows linker does not advertise --stack; singularity.exe may use a 1 MiB default stack."
        );
    }
    println!(
        "cargo:warning=Non-MSVC Windows target does not configure /DELAYLOAD:libcef.dll; ensure libcef.dll is deployed alongside singularity.exe."
    );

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
        let _ = std::fs::remove_file(&obj_output);
        let mut compiled = Command::new(&windres)
            .arg("-i")
            .arg(&rc_path)
            .arg("-o")
            .arg(&obj_output)
            .status()
            .is_ok_and(|s| s.success());

        if (!compiled || !obj_output.is_file()) && !is_release && !icon_line.is_empty() {
            let icon_rc_path = out_path.join("singularity_icon_only.rc");
            if write_if_changed(&icon_rc_path, icon_line.as_bytes()).is_ok() {
                let _ = std::fs::remove_file(&obj_output);
                compiled = Command::new(&windres)
                    .arg("-i")
                    .arg(&icon_rc_path)
                    .arg("-o")
                    .arg(&obj_output)
                    .status()
                    .is_ok_and(|s| s.success());
            }
        }

        if compiled && obj_output.is_file() {
            println!(
                "cargo:rustc-link-arg-bin=singularity={}",
                obj_output.display()
            );
            return;
        }
    }

    if is_release {
        panic!(
            "No Windows resource compiler (x86_64-w64-mingw32-windres / llvm-windres) compiled '{}'. \
             Refusing to build singularity.exe release/dist without embedded asInvoker manifest, \
             PerMonitorV2 DPI awareness, icon, and VERSIONINFO.",
            rc_path.display()
        );
    }
    println!(
        "cargo:warning=Could not compile Windows exe resources (windres unavailable or failed); debug singularity.exe will lack embedded icon, manifest, and version metadata."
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
            kit_bins.push(PathBuf::from(trimmed).join("Windows Kits").join("10").join("bin"));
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

fn probe_mingw_linker_flags() -> (bool, bool) {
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
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            let llvm_mingw_bin = Path::new(trimmed).join(".cache").join("llvm-mingw").join("bin");
            candidates.push((
                llvm_mingw_bin.join("x86_64-w64-mingw32-clang"),
                vec!["-Wl,--help"],
            ));
            candidates.push((
                llvm_mingw_bin.join("x86_64-w64-mingw32-gcc"),
                vec!["-Wl,--help"],
            ));
        }
    }
    candidates.push((PathBuf::from("x86_64-w64-mingw32-clang"), vec!["-Wl,--help"]));
    candidates.push((PathBuf::from("x86_64-w64-mingw32-gcc"), vec!["-Wl,--help"]));
    candidates.push((PathBuf::from("x86_64-w64-mingw32-ld"), vec!["--help"]));
    candidates.push((PathBuf::from("gcc"), vec!["-Wl,--help"]));

    for (bin, args) in candidates {
        if let Ok(out) = Command::new(&bin).args(&args).output() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let dep_load =
                stdout.contains("--dependent-load-flag") || stderr.contains("--dependent-load-flag");
            let stack = stdout.contains("--stack") || stderr.contains("--stack");
            if dep_load || stack || out.status.success() {
                return (dep_load, stack);
            }
        }
    }
    (false, false)
}

fn find_windres_exe() -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from("x86_64-w64-mingw32-windres"),
        PathBuf::from("llvm-windres"),
    ];
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            candidates.insert(
                0,
                Path::new(trimmed)
                    .join(".cache")
                    .join("llvm-mingw")
                    .join("bin")
                    .join("x86_64-w64-mingw32-windres"),
            );
        }
    }
    candidates.into_iter().find(|cand| {
        Command::new(cand)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    })
}
