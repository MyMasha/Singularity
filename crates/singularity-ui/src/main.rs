#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! `singularity` — Primary Native Desktop Binary for the Singularity Privacy-Hardened Browser.

use singularity_ui::{
    execute_self_update, execute_uninstall, perform_startup_maintenance,
    run_interactive_browser_app, run_interactive_browser_app_with_smoke, CefSmokeTestOptions,
    SingularityBrowserShell,
};

pub fn main() {
    let args: Vec<String> = std::env::args().collect();

    // 0. Pure Chromium (CEF) multi-process entry point: renderer, GPU, network, and utility
    //    subprocesses re-execute `singularity.exe --type=...`. Checking `--type=` / `--type` in
    //    pure Rust FIRST prevents delay-loaded `libcef.dll` from being touched during CLI flags
    //    (`--version`, `--update`, `--uninstall`) or self-healing runtime bootstrap!
    #[cfg(target_os = "windows")]
    if cli_flags_before_separator(&args)
        .iter()
        .any(|a| a.starts_with("--type=") || a == "--type")
    {
        if !singularity_ui::updater::has_local_cef_runtime() {
            eprintln!(
                "Refusing CEF subprocess launch: local CEF runtime is missing next to singularity.exe"
            );
            std::process::exit(1);
        }
        singularity_ui::updater::configure_local_cef_dll_directory();
        if let Some(exit_code) = singularity_ui::cef_runtime::maybe_run_cef_subprocess() {
            std::process::exit(exit_code);
        }
    }

    if has_cli_flag(&args, "--mullvad-direct-proxy") {
        let raw_allowlist = match cli_flag_value(&args, "--allowlist") {
            Some(v) => v,
            None => {
                eprintln!("Missing required --allowlist <PATH> for --mullvad-direct-proxy");
                std::process::exit(2);
            }
        };
        let allowlist_path = match validate_smoke_path(std::path::Path::new(raw_allowlist), false) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("Refused unsafe --allowlist path: {}", err);
                std::process::exit(2);
            }
        };
        let parent_pid = cli_flag_value(&args, "--parent-pid")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        // Diverges (`-> !`): helper process always exits explicitly inside this function.
        singularity_ui::mullvad_cli::run_mullvad_direct_proxy_helper(allowlist_path, parent_pid);
    }

    if has_cli_flag(&args, "--version") || has_cli_flag(&args, "-V") {
        println!("Singularity Browser v{}", env!("CARGO_PKG_VERSION"));
        return;
    }

    if has_cli_flag(&args, "--help") || has_cli_flag(&args, "-h") {
        println!(
            "Singularity Browser v{}\n\
             Usage: singularity [OPTIONS] [-- URL...]\n\n\
             Options:\n\
               -V, --version                Print version and exit\n\
               -h, --help                   Print this help and exit\n\
                   --verify-only            Validate engine boot without consuming session files\n\
                   --debug-offline          Offline debug mode (no GitHub updater/bootstrap, verbose CEF log)\n\
                   --roaming-dir <PATH>     Isolated absolute roaming directory (no '..', UNC, or symlink)\n\
                   --cef-log <PATH>         Explicit cef.log path (no symlink)\n\
                   --private, --incognito   Launch in private browsing mode\n\
                   --new-window             Open a new browser window\n\
                   --smoke-test-cef         Run automated CEF smoke test (release requires env opt-in)\n\
                   --update                 Check for and install the latest verified release\n\
                   --uninstall              Uninstall Singularity Browser",
            env!("CARGO_PKG_VERSION")
        );
        return;
    }

    if has_cli_flag(&args, "--uninstall") {
        if let Err(err) = execute_uninstall() {
            eprintln!("Uninstall error: {}", err);
            std::process::exit(1);
        }
        return;
    }

    // Wait cleanly for previous instance to release CEF profile lock during planned in-app restart
    #[cfg(target_os = "windows")]
    {
        if let Some(pid_str) = cli_flag_value(&args, "--wait-pid") {
            if let Ok(pid) = pid_str.parse::<u32>() {
                if pid != 0 && pid != std::process::id() {
                    #[link(name = "kernel32")]
                    extern "system" {
                        fn OpenProcess(
                            dw_desired_access: u32,
                            b_inherit_handle: i32,
                            dw_process_id: u32,
                        ) -> *mut core::ffi::c_void;
                        fn WaitForSingleObject(
                            h_handle: *mut core::ffi::c_void,
                            dw_milliseconds: u32,
                        ) -> u32;
                        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
                    }
                    const SYNCHRONIZE: u32 = 0x0010_0000;
                    unsafe {
                        let h = OpenProcess(SYNCHRONIZE, 0, pid);
                        if !h.is_null() {
                            let _ = WaitForSingleObject(h, 8000);
                            let _ = CloseHandle(h);
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(120));
                }
            }
        }
    }

    let offline_debug =
        has_cli_flag(&args, "--debug-offline") || singularity_ui::is_offline_debug_mode();
    if offline_debug {
        singularity_ui::set_offline_debug_mode(true);
        std::env::set_var("SINGULARITY_OFFLINE_DEBUG", "1");
        std::env::set_var("SINGULARITY_CEF_VERBOSE", "1");
    }

    if let Some(raw_roaming) = cli_flag_value(&args, "--roaming-dir") {
        let validated = match validate_offline_roaming_dir_arg(raw_roaming) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("Refused unsafe --roaming-dir path: {}", err);
                std::process::exit(2);
            }
        };
        std::env::set_var("SINGULARITY_ROAMING_DIR", &validated);
    }

    if let Some(raw_cef_log) = cli_flag_value(&args, "--cef-log") {
        let validated = match validate_smoke_path(&std::path::PathBuf::from(raw_cef_log), false) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("Refused unsafe --cef-log path: {}", err);
                std::process::exit(2);
            }
        };
        singularity_ui::offline_debug::set_cef_log_path_override(Some(validated));
    }

    // 1. In-binary maintenance: initialize `%APPDATA%\.singularity` and clean up `.old` backup
    perform_startup_maintenance();

    // 2. Embedded 1-Click updater command line flag
    if has_cli_flag(&args, "--update") {
        if offline_debug {
            eprintln!(
                "Refusing --update while offline debug mode is active (--debug-offline / SINGULARITY_OFFLINE_DEBUG=1)."
            );
            std::process::exit(2);
        }
        println!("Singularity — Checking for and installing the latest release...");
        match execute_self_update() {
            Ok(msg) => println!("{}", msg),
            Err(e) => {
                eprintln!("Update error: {}", e);
                std::process::exit(1);
            }
        }
        return;
    }

    let smoke_test_cef_requested = has_cli_flag(&args, "--smoke-test-cef");
    let smoke_test_cef = if smoke_test_cef_requested {
        let env_opt_in = std::env::var("SINGULARITY_ALLOW_SMOKE_TEST_CEF").as_deref() == Ok("1");
        if !is_smoke_test_cef_allowed(env_opt_in) {
            eprintln!(
                "Refusing --smoke-test-cef in release build without explicit SINGULARITY_ALLOW_SMOKE_TEST_CEF=1 opt-in."
            );
            std::process::exit(2);
        }
        true
    } else {
        false
    };
    let verify_only = has_cli_flag(&args, "--verify-only");
    let (launched_private, force_new_window, launch_urls) = parse_cli_launch_options(&args);

    // 2b. `--verify-only`: validate engine boot without consuming/deleting any handoff,
    //     restore-session, planned-restart, or dead-window session files!
    if verify_only {
        match SingularityBrowserShell::launch_with_launch_args(None, None, true) {
            Ok(shell) => {
                println!(
                    "Singularity v{} Engine: OK ({} settings wired, roaming dir: {})",
                    env!("CARGO_PKG_VERSION"),
                    shell.core.settings.len(),
                    shell.roaming.root_dir().display()
                );
                if offline_debug {
                    println!(
                        "Offline debug mode: active (verbose CEF log: {})",
                        singularity_ui::offline_debug::cef_log_path_override()
                            .unwrap_or_else(|| shell.roaming.root_dir().join("cef.log"))
                            .display()
                    );
                }
            }
            Err(e) => {
                eprintln!("Failed to boot Singularity Browser Engine: {}", e);
                std::process::exit(1);
            }
        }
        return;
    }

    // 3. Self-healing Pure Chromium (CEF) runtime check on Windows BEFORE consuming any
    //    handoff/session files: if `libcef.dll` is missing and we bootstrap & return, all
    //    pending session/handoff files remain intact for the subsequent relaunch.
    #[cfg(target_os = "windows")]
    let cef_preload_handle: Option<std::thread::JoinHandle<()>> = {
        if !singularity_ui::updater::has_local_cef_runtime() {
            if smoke_test_cef {
                eprintln!("Smoke test failed: missing local CEF runtime alongside singularity.exe");
                std::process::exit(1);
            }
            if offline_debug {
                eprintln!(
                    "Offline debug mode: missing local CEF runtime alongside singularity.exe (online bootstrap skipped).\n\
                     Stage the local CEF 150 SDK offline with:\n\
                       .\\scripts\\debug-offline.ps1 -Mode stage\n\
                     or launch directly with:\n\
                       .\\scripts\\debug-offline.ps1 -Mode launch"
                );
                std::process::exit(1);
            }
            if let Err(err) = singularity_ui::updater::bootstrap_missing_cef_runtime() {
                singularity_ui::updater::show_missing_cef_error_dialog(&err);
                std::process::exit(1);
            }
            return;
        }
        singularity_ui::updater::lock_default_dll_directories_system32();
        match std::thread::Builder::new()
            .name("sg-cef-preload".to_string())
            .spawn(singularity_ui::updater::preload_local_cef_dll)
        {
            Ok(h) => Some(h),
            Err(_) => {
                singularity_ui::updater::preload_local_cef_dll();
                None
            }
        }
    };

    // Install Rust panic + native Windows SEH unhandled-exception crash detectors before booting
    // the browser engine (skipped in headless smoke/verify CI modes).
    if !smoke_test_cef {
        singularity_ui::crash_guard::install_crash_handlers(
            &singularity_ui::resolve_roaming_singularity_dir(),
        );
        #[cfg(target_os = "windows")]
        if !offline_debug {
            let _ = std::thread::Builder::new()
                .name("sg-reg-browser-postpaint".to_string())
                .spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(1500));
                    let _ = singularity_ui::default_browser::register_default_browser_capabilities();
                });
        }
    }

    let detach_handoff_id = cli_flag_value(&args, "--detach-handoff");
    let restore_session_id = cli_flag_value(&args, "--restore-session");

    let mut shell = match SingularityBrowserShell::launch_with_launch_args(
        detach_handoff_id,
        restore_session_id,
        force_new_window || launched_private,
    ) {
        Ok(s) => s,
        Err(e) => {
            if !smoke_test_cef {
                singularity_ui::crash_guard::record_runtime_diagnostic("startup_error", &e);
            }
            eprintln!("Failed to boot Singularity Browser Engine: {}", e);
            #[cfg(target_os = "windows")]
            if let Some(handle) = cef_preload_handle {
                let _ = handle.join();
            }
            std::process::exit(1);
        }
    };

    if launched_private && !smoke_test_cef {
        shell.private_browsing_active = true;
        shell.roaming.profile.saved_tabs.clear();
        shell.roaming.profile.saved_tab_groups.clear();
        shell.roaming.profile.active_tab_index = 0;
        shell.roaming.startup_handoff = None;
        shell.roaming.pending_restore_window_ids.clear();
    }

    if !launch_urls.is_empty() {
        shell.enqueue_cli_launch_urls(&launch_urls);
    }

    // Ensure parallel `libcef.dll` preload finishes before entering CEF initialization.
    #[cfg(target_os = "windows")]
    if let Some(handle) = cef_preload_handle {
        let _ = handle.join();
    }

    if smoke_test_cef {
        let base_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
            .unwrap_or_else(singularity_ui::resolve_roaming_singularity_dir);
        let raw_log_path = cli_flag_value(&args, "--smoke-log")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| base_dir.join("singularity-smoke.log"));
        let log_path = match validate_smoke_path(&raw_log_path, false) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("Refused unsafe --smoke-log path: {}", err);
                std::process::exit(2);
            }
        };
        let raw_cef_log_path = cli_flag_value(&args, "--smoke-cef-log")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| base_dir.join("singularity-smoke-cef.log"));
        let cef_log_path = match validate_smoke_path(&raw_cef_log_path, false) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("Refused unsafe --smoke-cef-log path: {}", err);
                std::process::exit(2);
            }
        };
        let profile_dir = if let Some(explicit_profile) =
            cli_flag_value(&args, "--smoke-profile").map(std::path::PathBuf::from)
        {
            match validate_smoke_path(&explicit_profile, true) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("Refused unsafe --smoke-profile path: {}", err);
                    std::process::exit(2);
                }
            }
        } else {
            match create_private_smoke_profile_dir(&singularity_ui::resolve_roaming_singularity_dir())
            {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("Failed creating private smoke profile directory: {}", err);
                    std::process::exit(1);
                }
            }
        };
        let opts = CefSmokeTestOptions {
            log_path: log_path.clone(),
            cef_log_path,
            profile_dir,
            timeout_secs: 25,
        };
        if let Err(err) = run_interactive_browser_app_with_smoke(shell, Some(opts)) {
            let _ = write_smoke_log_no_symlink(&log_path, &format!("[SMOKE] FATAL: {}\n", err));
            eprintln!("Singularity CEF smoke test failed: {}", err);
            std::process::exit(1);
        }
        return;
    }

    if let Err(err) = run_interactive_browser_app(shell) {
        singularity_ui::crash_guard::record_runtime_diagnostic("runtime_error", &err);
        eprintln!("Singularity runtime error: {}", err);
        std::process::exit(1);
    }
}

/// Returns the slice of CLI arguments after `args[0]` and strictly before any `"--"` delimiter,
/// preventing external URL arguments (`singularity -- "%1"`) from being interpreted as flags.
fn cli_flags_before_separator(args: &[String]) -> &[String] {
    let tail = args.get(1..).unwrap_or(&[]);
    match tail.iter().position(|a| a == "--") {
        Some(idx) => &tail[..idx],
        None => tail,
    }
}

fn has_cli_flag(args: &[String], flag: &str) -> bool {
    cli_flags_before_separator(args).iter().any(|a| a == flag)
}

fn cli_flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let flags = cli_flags_before_separator(args);
    let mut i = 0usize;
    while i < flags.len() {
        let cur = flags[i].as_str();
        if cur == flag {
            return flags.get(i + 1).map(String::as_str);
        }
        if let Some(rest) = cur.strip_prefix(flag).and_then(|r| r.strip_prefix('=')) {
            return Some(rest);
        }
        i += 1;
    }
    None
}

/// Parses `--private` / `--incognito`, `--new-window`, and positional launch URLs from CLI args,
/// stopping flag inspection at the `--` delimiter so URLs after `--` are never misread as flags.
fn parse_cli_launch_options(args: &[String]) -> (bool, bool, Vec<String>) {
    let mut is_private = false;
    let mut force_new_window = false;
    for arg in cli_flags_before_separator(args) {
        if arg == "--private" || arg == "--incognito" {
            is_private = true;
        } else if arg == "--new-window" {
            force_new_window = true;
        }
    }
    let cwd = std::env::current_dir().ok();
    let urls = singularity_ui::default_browser::extract_positional_launch_urls_with_cwd(
        args,
        cwd.as_deref(),
    );
    (is_private, force_new_window, urls)
}

/// Gates `--smoke-test-cef` in release builds behind explicit `SINGULARITY_ALLOW_SMOKE_TEST_CEF=1`
/// CI opt-in so end-user release binaries cannot disable crash handlers or write arbitrary paths.
fn is_smoke_test_cef_allowed(env_opt_in: bool) -> bool {
    cfg!(debug_assertions) || env_opt_in
}

fn is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(target_os = "windows"))]
    {
        meta.file_type().is_symlink()
    }
}

/// Validates a CLI path supplied to `--allowlist`, `--cef-log`, `--smoke-log`, `--smoke-cef-log`,
/// or `--smoke-profile`: rejects empty paths, control/NUL bytes, Windows UNC/device prefixes,
/// relative paths, `'..'` traversal components, symbolic links/reparse points on the target or
/// any existing ancestor directory, and mismatched file/directory types.
fn validate_smoke_path(path: &std::path::Path, expect_dir: bool) -> Result<std::path::PathBuf, String> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err("path is empty or contains control/NUL bytes".into());
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err("refusing UNC or device path".into());
    }
    if !path.is_absolute() {
        return Err(format!("path must be absolute, got '{}'", trimmed));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "refusing parent-directory traversal ('..') in '{}'",
            trimmed
        ));
    }
    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        if let Ok(meta) = std::fs::symlink_metadata(ancestor) {
            if is_symlink_or_reparse_point(&meta) {
                return Err(format!(
                    "ancestor '{}' is a symbolic link or reparse point",
                    ancestor.display()
                ));
            }
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse_point(&meta) {
                return Err(format!(
                    "target '{}' is a symbolic link or reparse point",
                    path.display()
                ));
            }
            if expect_dir && !meta.is_dir() {
                return Err(format!(
                    "target '{}' exists and is not a directory",
                    path.display()
                ));
            }
            if !expect_dir && !meta.is_file() {
                return Err(format!(
                    "target '{}' exists and is not a regular file",
                    path.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!("cannot inspect '{}': {}", path.display(), err));
        }
    }
    Ok(path.to_path_buf())
}

fn validate_offline_roaming_dir_arg(raw: &str) -> Result<std::path::PathBuf, String> {
    let syntax_ok = singularity_ui::offline_debug::validate_offline_roaming_dir_syntax(raw)?;
    validate_smoke_path(&syntax_ok, true)
}

/// Creates a private, unpredictable smoke-test profile directory inside `<roaming>/smoke-profiles/`
/// using exclusive directory creation (`create_dir` fails if squatted) and `0o700` permissions on Unix.
fn create_private_smoke_profile_dir(roaming_root: &std::path::Path) -> Result<std::path::PathBuf, String> {
    use rand_core::{OsRng, RngCore};

    std::fs::create_dir_all(roaming_root)
        .map_err(|e| format!("failed creating roaming dir: {}", e))?;
    let parent = roaming_root.join("smoke-profiles");
    std::fs::create_dir_all(&parent)
        .map_err(|e| format!("failed creating smoke-profiles dir: {}", e))?;
    let parent_meta = std::fs::symlink_metadata(&parent)
        .map_err(|e| format!("failed inspecting smoke-profiles dir: {}", e))?;
    if is_symlink_or_reparse_point(&parent_meta) || !parent_meta.is_dir() {
        return Err("refusing symlink or non-directory smoke-profiles parent".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = parent_meta.permissions();
        perms.set_mode(0o700);
        let _ = std::fs::set_permissions(&parent, perms);
    }

    let mut rnd = [0u8; 16];
    OsRng.fill_bytes(&mut rnd);
    let candidate = parent.join(format!("profile-{}-{}", std::process::id(), hex::encode(rnd)));
    std::fs::create_dir(&candidate)
        .map_err(|e| format!("failed exclusively creating {}: {}", candidate.display(), e))?;
    let meta = std::fs::symlink_metadata(&candidate)
        .map_err(|e| format!("failed inspecting {}: {}", candidate.display(), e))?;
    if is_symlink_or_reparse_point(&meta) || !meta.is_dir() {
        return Err("smoke profile directory is not a regular directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = meta.permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(&candidate, perms)
            .map_err(|e| format!("failed setting 0700 permissions on smoke profile: {}", e))?;
    }
    Ok(candidate)
}

fn write_smoke_log_no_symlink(log_path: &std::path::Path, contents: &str) -> Result<(), String> {
    use std::io::Write;
    let validated = validate_smoke_path(log_path, false)?;
    let mut f = open_smoke_log_no_follow(&validated)?;
    f.set_len(0)
        .map_err(|e| format!("failed truncating smoke log: {}", e))?;
    f.write_all(contents.as_bytes())
        .map_err(|e| format!("failed writing smoke log: {}", e))
}

fn open_smoke_log_no_follow(path: &std::path::Path) -> Result<std::fs::File, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "powerpc", target_arch = "powerpc64")))]
        const O_NOFOLLOW: i32 = 0x0000_8000;
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "powerpc", target_arch = "powerpc64"))
        ))]
        const O_NOFOLLOW: i32 = 0x0002_0000;
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        const O_NOFOLLOW: i32 = 0x0100;
        opts.mode(0o600).custom_flags(O_NOFOLLOW);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let f = opts
        .open(path)
        .map_err(|e| format!("failed opening smoke log: {}", e))?;
    let opened_meta = f
        .metadata()
        .map_err(|e| format!("failed inspecting opened smoke log: {}", e))?;
    if is_symlink_or_reparse_point(&opened_meta) || !opened_meta.is_file() {
        return Err("refusing symlink, reparse point, or non-regular smoke log target".into());
    }
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::RngCore;

    #[test]
    fn test_smoke_test_cef_release_gate_and_private_profile_dir() {
        #[cfg(not(debug_assertions))]
        assert!(!is_smoke_test_cef_allowed(false));
        assert!(is_smoke_test_cef_allowed(true));

        let mut rnd = [0u8; 6];
        rand_core::OsRng.fill_bytes(&mut rnd);
        let root = std::env::temp_dir().join(format!(
            "singularity-smoke-main-test-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        let _ = std::fs::remove_dir_all(&root);

        let p1 = create_private_smoke_profile_dir(&root).expect("create first private profile");
        let p2 = create_private_smoke_profile_dir(&root).expect("create second private profile");
        assert_ne!(p1, p2, "smoke profile directories must be randomly named");
        assert!(p1.starts_with(root.join("smoke-profiles")));
        assert!(p1.is_dir());
        assert!(validate_smoke_path(&p1, true).is_ok());
        assert!(validate_smoke_path(&p1, false).is_err());

        let log_file = p1.join("smoke.log");
        write_smoke_log_no_symlink(&log_file, "[SMOKE] OK\n").expect("write safe smoke log");
        assert_eq!(std::fs::read_to_string(&log_file).unwrap(), "[SMOKE] OK\n");
        assert!(validate_smoke_path(&log_file, false).is_ok());
        assert!(validate_smoke_path(&log_file, true).is_err());
        assert!(validate_smoke_path(std::path::Path::new(""), false).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_feat12_cli_private_new_window_url_parsing() {
        let mk = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<String>>();

        // 1. Standard --private --new-window <url>
        let (priv1, nw1, urls1) = parse_cli_launch_options(&mk(&[
            "singularity",
            "--private",
            "--new-window",
            "https://example.com/article?id=42",
        ]));
        assert!(priv1);
        assert!(nw1);
        assert_eq!(urls1, vec!["https://example.com/article?id=42"]);

        // 2. With `--` delimiter before URL
        let (priv2, nw2, urls2) = parse_cli_launch_options(&mk(&[
            "singularity",
            "--private",
            "--new-window",
            "--",
            "https://privacy.example/page#top",
        ]));
        assert!(priv2);
        assert!(nw2);
        assert_eq!(urls2, vec!["https://privacy.example/page#top"]);

        // 3. `--incognito` alias + multiple URLs + disallowed schemes filtered out
        let (priv3, nw3, urls3) = parse_cli_launch_options(&mk(&[
            "singularity",
            "--incognito",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://a.example",
            "http://b.example/test",
        ]));
        assert!(priv3);
        assert!(!nw3);
        assert_eq!(urls3, vec!["https://a.example", "http://b.example/test"]);

        // 4. Flags after `--` are NOT treated as CLI options
        let (priv4, nw4, urls4) = parse_cli_launch_options(&mk(&[
            "singularity",
            "--",
            "--private",
            "--new-window",
            "https://normal.example",
        ]));
        assert!(!priv4);
        assert!(!nw4);
        assert_eq!(urls4, vec!["https://normal.example"]);
    }

    #[test]
    fn test_cli_flags_strictly_stop_at_double_dash_separator() {
        let mk = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<String>>();
        let external_invocation = mk(&[
            "singularity.exe",
            "--",
            "--uninstall",
            "--update",
            "--smoke-test-cef",
            "--detach-handoff",
            "spoofed_id",
            "https://example.com/",
        ]);
        assert!(!has_cli_flag(&external_invocation, "--uninstall"));
        assert!(!has_cli_flag(&external_invocation, "--update"));
        assert!(!has_cli_flag(&external_invocation, "--smoke-test-cef"));
        assert_eq!(cli_flag_value(&external_invocation, "--detach-handoff"), None);

        let legit = mk(&[
            "singularity.exe",
            "--detach-handoff=abc123",
            "--wait-pid",
            "4242",
            "--",
            "https://example.com/",
        ]);
        assert_eq!(cli_flag_value(&legit, "--detach-handoff"), Some("abc123"));
        assert_eq!(cli_flag_value(&legit, "--wait-pid"), Some("4242"));
    }

    #[test]
    fn test_offline_debug_flags_roaming_dir_and_url_extraction() {
        let mk = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<String>>();

        #[cfg(not(target_os = "windows"))]
        let abs_dir = "/tmp/singularity-offline-unit-profile";
        #[cfg(target_os = "windows")]
        let abs_dir = r"C:\Temp\singularity-offline-unit-profile";

        #[cfg(not(target_os = "windows"))]
        let abs_log = "/tmp/singularity-offline-unit-cef.log";
        #[cfg(target_os = "windows")]
        let abs_log = r"C:\Temp\singularity-offline-unit-cef.log";

        let argv = mk(&[
            "singularity",
            "--debug-offline",
            "--roaming-dir",
            abs_dir,
            "--cef-log",
            abs_log,
            "--",
            "http://127.0.0.1:4173/audio",
        ]);
        assert!(has_cli_flag(&argv, "--debug-offline"));
        assert_eq!(cli_flag_value(&argv, "--roaming-dir"), Some(abs_dir));
        assert_eq!(cli_flag_value(&argv, "--cef-log"), Some(abs_log));

        let (_, _, urls) = parse_cli_launch_options(&argv);
        assert_eq!(urls, vec!["http://127.0.0.1:4173/audio"]);

        // Without `--`, `--roaming-dir` and `--cef-log` values must still not be parsed as URLs.
        let argv_no_sep = mk(&[
            "singularity",
            "--roaming-dir",
            abs_dir,
            "--cef-log",
            abs_log,
            "http://127.0.0.1:4173/",
        ]);
        let (_, _, urls_no_sep) = parse_cli_launch_options(&argv_no_sep);
        assert_eq!(urls_no_sep, vec!["http://127.0.0.1:4173/"]);

        // Reject unsafe roaming dir overrides.
        assert!(validate_offline_roaming_dir_arg("relative/path").is_err());
        assert!(validate_offline_roaming_dir_arg("/tmp/../escape").is_err());
        assert!(validate_offline_roaming_dir_arg(r"\\server\share\dir").is_err());
        assert!(validate_offline_roaming_dir_arg("").is_err());

        // Synthetic offline update check info never claims an update is available.
        let offline_info = singularity_ui::updater::offline_update_check_info();
        assert_eq!(offline_info.current_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(
            offline_info.latest_version,
            format!("v{}", env!("CARGO_PKG_VERSION"))
        );
        assert!(!offline_info.update_available);
        assert!(offline_info.release_url.is_empty());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let mut rnd = [0u8; 6];
            rand_core::OsRng.fill_bytes(&mut rnd);
            let root = std::env::temp_dir().join(format!(
                "singularity-offline-symlink-test-{}-{}",
                std::process::id(),
                hex::encode(rnd)
            ));
            let real_dir = root.join("real");
            let link_dir = root.join("link");
            std::fs::create_dir_all(&real_dir).expect("create real dir");
            symlink(&real_dir, &link_dir).expect("create symlink");
            assert!(validate_offline_roaming_dir_arg(&link_dir.to_string_lossy()).is_err());
            assert!(validate_offline_roaming_dir_arg(&real_dir.to_string_lossy()).is_ok());
            let _ = std::fs::remove_dir_all(&root);
        }
    }
}
