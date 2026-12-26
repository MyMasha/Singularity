/// DLLs that must not be loaded when `singularity.dll` is mapped into a sandboxed subprocess: many
/// open handles or need win32k, which renderers are denied. Mirrors `CEF_DELAYLOAD_FLAGS` from the
/// CEF SDK's `cmake/cef_variables.cmake`, restricted to libraries this workspace imports.
const DELAY_LOADED_DLLS: &[&str] = &[
    "libcef.dll",
    "advapi32.dll",
    "api-ms-win-core-winrt-error-l1-1-0.dll",
    "api-ms-win-core-winrt-l1-1-0.dll",
    "api-ms-win-core-winrt-string-l1-1-0.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "crypt32.dll",
    "dwmapi.dll",
    "gdi32.dll",
    "imm32.dll",
    "iphlpapi.dll",
    "ole32.dll",
    "oleaut32.dll",
    "propsys.dll",
    "psapi.dll",
    "shell32.dll",
    "shlwapi.dll",
    "user32.dll",
    "userenv.dll",
    "uxtheme.dll",
    "winhttp.dll",
    "winmm.dll",
    "wintrust.dll",
    "ws2_32.dll",
];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return;
    }
    for dll in DELAY_LOADED_DLLS {
        println!("cargo:rustc-link-arg-cdylib=/DELAYLOAD:{dll}");
    }
    // Not every listed DLL is imported in every profile.
    println!("cargo:rustc-link-arg-cdylib=/IGNORE:4199");
    println!("cargo:rustc-link-lib=dylib=delayimp");
    println!("cargo:rustc-link-arg-cdylib=/DEPENDENTLOADFLAG:0x800");

    // Icon, manifest and VERSIONINFO compiled by `singularity-ui/build.rs`. The packaging script
    // copies them from this DLL onto the bootstrap executable.
    match std::env::var("DEP_SINGULARITY_UI_RES_PATH") {
        Ok(res) => println!("cargo:rustc-link-arg-cdylib={res}"),
        Err(_) if std::env::var_os("CARGO_CFG_DEBUG_ASSERTIONS").is_none() => {
            panic!("singularity-ui did not export its compiled Windows resources")
        }
        Err(_) => println!("cargo:warning=singularity.dll will lack icon, manifest and version"),
    }
}
