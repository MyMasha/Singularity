//! `singularity.dll` — the browser application hosted by CEF's `bootstrap.exe`.
//!
//! Since Chromium M138 the Windows sandbox broker can only be linked into executables built with
//! Chromium's own toolchain. CEF therefore ships `bootstrap.exe`, which owns the sandbox and calls
//! `RunWinMain` in the DLL named after it. `scripts/package-windows-cef.py` ships that bootstrap as
//! `singularity.exe` and this crate as `singularity.dll`.
#![cfg(target_os = "windows")]

use core::ffi::c_void;

// Same entry point as the standalone `singularity` binary, so CLI flags cannot diverge.
#[allow(unused_attributes)]
#[path = "../../singularity-ui/src/main.rs"]
mod app;

/// Entry point declared by CEF's `include/cef_sandbox_win.h`, called for the browser process and
/// for every `--type=...` subprocess.
///
/// # Safety
/// Must only be called by CEF's bootstrap executable: `sandbox_info` has to be null or a sandbox
/// information object that stays valid until the process exits.
#[no_mangle]
pub unsafe extern "C" fn RunWinMain(
    _instance: *mut c_void,
    _command_line: *mut u16,
    _show_command: i32,
    sandbox_info: *mut c_void,
    _version_info: *mut c_void,
) -> i32 {
    singularity_ui::cef_runtime::set_bootstrap_sandbox_info(sandbox_info);
    let code = match std::panic::catch_unwind(app::main) {
        Ok(()) => 0,
        Err(_) => 101,
    };
    // Never return: the bootstrap would unload this DLL while background threads still execute its
    // code, which hangs the process after an otherwise clean shutdown.
    std::process::exit(code)
}
