//! OS Default Browser registration, status detection, uninstall cleanup, and CLI URL handoff.
//!
//! - **Windows 10/11**: Registers `SingularityBrowser` under `HKCU\Software\RegisteredApplications`,
//!   `HKCU\Software\Clients\StartMenuInternet\SingularityBrowser`, `HKCU\Software\Classes\SingularityURL`,
//!   `HKCU\Software\Classes\SingularityHTML`, and `HKCU\Software\Classes\Applications\singularity.exe`
//!   (zero UAC/admin required), notifies Explorer via `SHChangeNotify(SHCNE_ASSOCCHANGED)`, reads
//!   `UserChoice` (`http`/`https`) to report live default status, and opens Windows Default Apps
//!   directly on Singularity (`ms-settings:defaultapps?registeredAppUser=SingularityBrowser`).
//! - **Linux**: Detects and updates `xdg-settings` for `singularity.desktop`.
//! - **Single-instance external URL handoff**: Parses command-line arguments from both cold launch
//!   (`main.rs`) and warm CEF relaunch (`on_already_running_app_relaunch`) so clicking links in
//!   external apps (Discord, Outlook, VS Code, etc.) opens directly in Singularity Browser.

use serde::Serialize;

pub const WINDOWS_APP_REG_NAME: &str = "SingularityBrowser";
pub const WINDOWS_PROG_ID_URL: &str = "SingularityURL";
pub const WINDOWS_PROG_ID_HTML: &str = "SingularityHTML";
pub const WINDOWS_PROG_ID_PDF: &str = "SingularityPDF";
pub const WINDOWS_CAPABILITIES_SUBKEY: &str =
    r"Software\Clients\StartMenuInternet\SingularityBrowser\Capabilities";

pub const SUPPORTED_URL_PROTOCOLS: &[&str] = &[
    "http",
    "https",
    "ftp",
    "mailto",
    "read",
    "webcal",
    "singularity",
];

pub const SUPPORTED_HTML_FILE_EXTENSIONS: &[&str] = &[
    ".htm", ".html", ".shtml", ".xht", ".xhtml", ".mht", ".mhtml", ".svg", ".webp", ".avif", ".xml",
];

pub const SUPPORTED_PDF_FILE_EXTENSIONS: &[&str] = &[".pdf"];

pub const SUPPORTED_FILE_EXTENSIONS: &[&str] = &[
    ".htm", ".html", ".shtml", ".xht", ".xhtml", ".mht", ".mhtml", ".svg", ".webp", ".avif",
    ".xml", ".pdf",
];

#[derive(Debug, Clone, Serialize)]
pub struct DefaultBrowserStatus {
    pub is_default: bool,
    pub http_default: bool,
    pub https_default: bool,
    pub html_default: bool,
    pub pdf_default: bool,
    pub all_defaults_set: bool,
    pub registered: bool,
    pub registered_protocols_count: usize,
    pub registered_extensions_count: usize,
    pub current_prog_id: String,
    pub platform: &'static str,
}

/// Tokenizes a Windows/POSIX command-line string into argv-like tokens, respecting double-quoted
/// segments and escaped quotes (`\"`). Used by CEF's `on_already_running_app_relaunch`.
pub fn tokenize_command_line(cmdline: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = cmdline.chars().peekable();
    let mut has_token = false;

    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let mut slashes = 1usize;
                while let Some(&'\\') = chars.peek() {
                    chars.next();
                    slashes += 1;
                }
                if let Some(&'"') = chars.peek() {
                    for _ in 0..(slashes / 2) {
                        cur.push('\\');
                    }
                    if slashes % 2 == 1 {
                        chars.next();
                        cur.push('"');
                    }
                } else {
                    for _ in 0..slashes {
                        cur.push('\\');
                    }
                }
                has_token = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    out.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            other => {
                cur.push(other);
                has_token = true;
            }
        }
    }
    if has_token {
        out.push(cur);
    }
    out
}

/// Validates a safe `singularity://settings` or `singularity://settings/<section>` URL
/// (rejecting bare trailing slashes, control characters, and non-ASCII/special section characters).
pub fn is_safe_singularity_settings_url(raw: &str) -> bool {
    const SETTINGS_PREFIX: &str = "singularity://settings/";
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("singularity://settings") {
        return true;
    }
    trimmed.len() > SETTINGS_PREFIX.len()
        && trimmed.len() <= 64
        && trimmed
            .as_bytes()
            .get(..SETTINGS_PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(SETTINGS_PREFIX.as_bytes()))
        && trimmed.as_bytes()[SETTINGS_PREFIX.len()..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates a URL passed via OS default-browser invocation or CLI positional arguments:
/// strictly allows `http://`, `https://` (with a non-empty host and zero whitespace/control chars)
/// or safe `singularity://settings*` internal pages.
pub fn is_safe_cli_launch_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 8192
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_ascii_whitespace())
    {
        return false;
    }
    if is_safe_singularity_settings_url(trimmed) {
        return true;
    }
    crate::server::parse_http_url_authority(trimmed).is_ok()
}

/// Extracts safe external URLs (`http://`, `https://`, or safe `singularity://settings*`) from
/// positional CLI arguments, skipping program name (`args[0]`), flags, and flag values.
pub fn extract_positional_launch_urls(args: &[String]) -> Vec<String> {
    const VALUE_FLAGS: &[&str] = &[
        "--wait-pid",
        "--detach-handoff",
        "--restore-session",
        "--smoke-log",
        "--smoke-cef-log",
        "--smoke-profile",
        "--type",
        "--user-data-dir",
        "--lang",
    ];
    let mut urls = Vec::new();
    let mut after_double_dash = false;
    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].trim();
        if !after_double_dash {
            if arg == "--" {
                after_double_dash = true;
                i += 1;
                continue;
            }
            if VALUE_FLAGS.contains(&arg) {
                i = i.saturating_add(2);
                continue;
            }
            if arg.starts_with('-') {
                i += 1;
                continue;
            }
        }
        if is_safe_cli_launch_url(arg) && !urls.iter().any(|u| u == arg) {
            urls.push(arg.to_string());
            if urls.len() >= 32 {
                break;
            }
        }
        i += 1;
    }
    urls
}

/// Parses a raw relaunch command line (from CEF `on_already_running_app_relaunch`) into
/// `(urls_to_open, force_new_window)`.
pub fn parse_command_line_launch_urls(cmdline: &str) -> (Vec<String>, bool) {
    let tokens = tokenize_command_line(cmdline);
    let mut force_new_window = false;
    for tok in tokens.iter().skip(1) {
        if tok == "--" {
            break;
        }
        if tok == "--new-window" {
            force_new_window = true;
        }
    }
    let urls = extract_positional_launch_urls(&tokens);
    (urls, force_new_window)
}

#[cfg(target_os = "windows")]
mod win_impl {
    use super::*;
    use crate::common::to_wide_null as to_wide;
    use std::path::{Path, PathBuf};

    type Hkey = *mut core::ffi::c_void;
    const HKEY_CURRENT_USER: Hkey = 0x8000_0001usize as Hkey;
    const KEY_READ: u32 = 0x20019;
    const KEY_WRITE: u32 = 0x20006;
    const REG_OPTION_NON_VOLATILE: u32 = 0;
    const REG_SZ: u32 = 1;
    const REG_DWORD: u32 = 4;
    const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;
    const SHCNF_IDLIST: u32 = 0x0000;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegCreateKeyExW(
            hkey: Hkey,
            lp_sub_key: *const u16,
            reserved: u32,
            lp_class: *const u16,
            dw_options: u32,
            sam_desired: u32,
            lp_security_attributes: *const core::ffi::c_void,
            phk_result: *mut Hkey,
            lpdw_disposition: *mut u32,
        ) -> i32;
        fn RegOpenKeyExW(
            hkey: Hkey,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut Hkey,
        ) -> i32;
        fn RegSetValueExW(
            hkey: Hkey,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: Hkey,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegDeleteValueW(hkey: Hkey, lp_value_name: *const u16) -> i32;
        fn RegDeleteTreeW(hkey: Hkey, lp_sub_key: *const u16) -> i32;
        fn RegCloseKey(hkey: Hkey) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHChangeNotify(
            w_event_id: i32,
            u_flags: u32,
            dw_item1: *const core::ffi::c_void,
            dw_item2: *const core::ffi::c_void,
        );
        fn ShellExecuteW(
            hwnd: *mut core::ffi::c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    struct RegKeyGuard(Hkey);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    fn set_reg_sz(subkey: &str, value_name: Option<&str>, data: &str) -> bool {
        let sub_w = to_wide(subkey);
        let mut hkey: Hkey = core::ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                core::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                core::ptr::null(),
                &mut hkey,
                core::ptr::null_mut(),
            )
        };
        if rc != 0 || hkey.is_null() {
            return false;
        }
        let guard = RegKeyGuard(hkey);
        let name_w = value_name.map(to_wide);
        let data_w = to_wide(data);
        let Ok(byte_len) = u32::try_from(data_w.len().saturating_mul(2)) else {
            return false;
        };
        let set_rc = unsafe {
            RegSetValueExW(
                guard.0,
                name_w
                    .as_ref()
                    .map_or(core::ptr::null(), |v| v.as_ptr()),
                0,
                REG_SZ,
                data_w.as_ptr() as *const u8,
                byte_len,
            )
        };
        set_rc == 0
    }

    fn set_reg_dword(subkey: &str, value_name: &str, value: u32) -> bool {
        let sub_w = to_wide(subkey);
        let mut hkey: Hkey = core::ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                core::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                core::ptr::null(),
                &mut hkey,
                core::ptr::null_mut(),
            )
        };
        if rc != 0 || hkey.is_null() {
            return false;
        }
        let guard = RegKeyGuard(hkey);
        let name_w = to_wide(value_name);
        let bytes = value.to_le_bytes();
        let set_rc = unsafe {
            RegSetValueExW(
                guard.0,
                name_w.as_ptr(),
                0,
                REG_DWORD,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        set_rc == 0
    }

    fn delete_reg_value(subkey: &str, value_name: &str) {
        let sub_w = to_wide(subkey);
        let mut hkey: Hkey = core::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                KEY_WRITE,
                &mut hkey,
            )
        };
        if rc == 0 && !hkey.is_null() {
            let guard = RegKeyGuard(hkey);
            let val_w = to_wide(value_name);
            unsafe {
                let _ = RegDeleteValueW(guard.0, val_w.as_ptr());
            }
        }
    }

    fn read_reg_sz(subkey: &str, value_name: &str) -> Option<String> {
        let sub_w = to_wide(subkey);
        let mut hkey: Hkey = core::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                KEY_READ,
                &mut hkey,
            )
        };
        if rc != 0 || hkey.is_null() {
            return None;
        }
        let guard = RegKeyGuard(hkey);
        let name_w = to_wide(value_name);
        let mut reg_type: u32 = 0;
        let mut cb_data: u32 = 0;
        let q1 = unsafe {
            RegQueryValueExW(
                guard.0,
                name_w.as_ptr(),
                core::ptr::null_mut(),
                &mut reg_type,
                core::ptr::null_mut(),
                &mut cb_data,
            )
        };
        if q1 != 0 || cb_data == 0 || cb_data > 8192 {
            return None;
        }
        let u16_len = (cb_data as usize).div_ceil(2);
        let mut buf = vec![0u16; u16_len];
        let mut actual = (buf.len() * 2) as u32;
        let q2 = unsafe {
            RegQueryValueExW(
                guard.0,
                name_w.as_ptr(),
                core::ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr() as *mut u8,
                &mut actual,
            )
        };
        if q2 != 0 || (reg_type != REG_SZ && reg_type != 2) {
            return None;
        }
        let actual_u16 = (actual as usize / 2).min(buf.len());
        buf.truncate(actual_u16);
        while buf.last() == Some(&0) {
            buf.pop();
        }
        Some(String::from_utf16_lossy(&buf))
    }

    fn read_url_assoc_prog_id(scheme: &str) -> String {
        read_reg_sz(
            &format!(
                r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\{scheme}\UserChoiceLatest\ProgId"
            ),
            "ProgId",
        )
        .filter(|s| !s.is_empty())
        .or_else(|| {
            read_reg_sz(
                &format!(
                    r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\{scheme}\UserChoice"
                ),
                "ProgId",
            )
        })
        .unwrap_or_default()
    }

    fn read_file_assoc_prog_id(ext: &str) -> String {
        read_reg_sz(
            &format!(
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{ext}\UserChoiceLatest\ProgId"
            ),
            "ProgId",
        )
        .filter(|s| !s.is_empty())
        .or_else(|| {
            read_reg_sz(
                &format!(
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{ext}\UserChoice"
                ),
                "ProgId",
            )
        })
        .unwrap_or_default()
    }

    fn resolve_exe_and_icon() -> Result<(PathBuf, String), String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Unable to resolve current executable path: {}", e))?;
        let exe_str = exe.to_string_lossy();
        if exe_str.is_empty() || exe_str.contains('"') || exe_str.contains('\0') {
            return Err("Invalid executable path for registry registration.".to_string());
        }
        let icon = exe
            .parent()
            .map(|d| d.join("singularity.ico"))
            .filter(|p| Path::new(p).is_file())
            .map(|p| format!("{},0", p.display()))
            .unwrap_or_else(|| format!("{},0", exe.display()));
        Ok((exe, icon))
    }

    fn register_prog_id(
        prog_id: &str,
        friendly_type: &str,
        is_url_protocol: bool,
        icon: &str,
        open_cmd: &str,
        app_desc: &str,
    ) {
        let cls = format!(r"Software\Classes\{}", prog_id);
        let _ = set_reg_sz(&cls, None, friendly_type);
        if is_url_protocol {
            let _ = set_reg_sz(&cls, Some("URL Protocol"), "");
        }
        let _ = set_reg_sz(&format!(r"{}\DefaultIcon", cls), None, icon);
        let app_key = format!(r"{}\Application", cls);
        let _ = set_reg_sz(&app_key, Some("ApplicationName"), "Singularity Browser");
        let _ = set_reg_sz(&app_key, Some("ApplicationDescription"), app_desc);
        let _ = set_reg_sz(&app_key, Some("ApplicationIcon"), icon);
        let _ = set_reg_sz(&app_key, Some("AppUserModelId"), "Singularity.Browser");
        let _ = set_reg_sz(&format!(r"{}\shell\open\command", cls), None, open_cmd);
    }

    pub fn register_default_browser_capabilities() -> Result<(), String> {
        let (exe, icon) = resolve_exe_and_icon()?;
        let open_cmd = format!("\"{}\" -- \"%1\"", exe.display());
        let app_desc = "Privacy-hardened Pure Chromium browser with built-in uBlock Shield, encrypted Vault, and Mullvad VPN.";
        let client_root = format!(
            r"Software\Clients\StartMenuInternet\{}",
            WINDOWS_APP_REG_NAME
        );
        let cap_key = WINDOWS_CAPABILITIES_SUBKEY;

        // 1. RegisteredApplications entry so Windows Settings → Default apps discovers Singularity
        if !set_reg_sz(
            r"Software\RegisteredApplications",
            Some(WINDOWS_APP_REG_NAME),
            cap_key,
        ) {
            return Err("Failed writing HKCU\\Software\\RegisteredApplications.".to_string());
        }

        // 2. StartMenuInternet client + InstallInfo + Capabilities (complete URL & File associations)
        let _ = set_reg_sz(&client_root, None, "Singularity Browser");
        let _ = set_reg_sz(&format!(r"{}\DefaultIcon", client_root), None, &icon);
        let _ = set_reg_sz(
            &format!(r"{}\shell\open\command", client_root),
            None,
            &open_cmd,
        );
        let install_info = format!(r"{}\InstallInfo", client_root);
        let _ = set_reg_dword(&install_info, "IconsVisible", 1);
        let _ = set_reg_sz(&install_info, Some("ReinstallCommand"), &open_cmd);
        let _ = set_reg_sz(&install_info, Some("ShowIconsCommand"), &open_cmd);
        let _ = set_reg_sz(&install_info, Some("HideIconsCommand"), &open_cmd);

        let _ = set_reg_sz(cap_key, Some("ApplicationName"), "Singularity Browser");
        let _ = set_reg_sz(cap_key, Some("ApplicationDescription"), app_desc);
        let _ = set_reg_sz(cap_key, Some("ApplicationIcon"), &icon);
        let _ = set_reg_sz(
            &format!(r"{}\Startmenu", cap_key),
            Some("StartMenuInternet"),
            WINDOWS_APP_REG_NAME,
        );

        let url_assoc_key = format!(r"{}\URLAssociations", cap_key);
        for proto in SUPPORTED_URL_PROTOCOLS {
            let _ = set_reg_sz(&url_assoc_key, Some(proto), WINDOWS_PROG_ID_URL);
        }

        let file_assoc_key = format!(r"{}\FileAssociations", cap_key);
        for ext in SUPPORTED_HTML_FILE_EXTENSIONS {
            let _ = set_reg_sz(&file_assoc_key, Some(ext), WINDOWS_PROG_ID_HTML);
            let _ = set_reg_sz(
                &format!(r"Software\Classes\{}\OpenWithProgids", ext),
                Some(WINDOWS_PROG_ID_HTML),
                "",
            );
        }
        for ext in SUPPORTED_PDF_FILE_EXTENSIONS {
            let _ = set_reg_sz(&file_assoc_key, Some(ext), WINDOWS_PROG_ID_PDF);
            let owp = format!(r"Software\Classes\{}\OpenWithProgids", ext);
            let _ = set_reg_sz(&owp, Some(WINDOWS_PROG_ID_PDF), "");
            // Clean up legacy faulty `.pdf -> SingularityHTML` entry from older versions.
            delete_reg_value(&owp, WINDOWS_PROG_ID_HTML);
        }

        // 3. Dedicated ProgIDs: SingularityURL, SingularityHTML, and SingularityPDF (Chromium parity)
        register_prog_id(
            WINDOWS_PROG_ID_URL,
            "Singularity URL",
            true,
            &icon,
            &open_cmd,
            app_desc,
        );
        register_prog_id(
            WINDOWS_PROG_ID_HTML,
            "Singularity HTML Document",
            false,
            &icon,
            &open_cmd,
            app_desc,
        );
        register_prog_id(
            WINDOWS_PROG_ID_PDF,
            "Singularity PDF Document",
            false,
            &icon,
            &open_cmd,
            app_desc,
        );

        // Register `singularity:` URL Protocol so external `singularity://settings` links launch cleanly.
        let _ = set_reg_sz(r"Software\Classes\singularity", None, "URL:Singularity Protocol");
        let _ = set_reg_sz(r"Software\Classes\singularity", Some("URL Protocol"), "");
        let _ = set_reg_sz(r"Software\Classes\singularity\DefaultIcon", None, &icon);
        let _ = set_reg_sz(
            r"Software\Classes\singularity\shell\open\command",
            None,
            &open_cmd,
        );

        // 4. Applications\singularity.exe entry for "Open with" & Windows 11 Default Apps
        let app_cls = r"Software\Classes\Applications\singularity.exe";
        let _ = set_reg_sz(app_cls, Some("FriendlyAppName"), "Singularity Browser");
        let _ = set_reg_sz(&format!(r"{}\DefaultIcon", app_cls), None, &icon);
        let _ = set_reg_sz(&format!(r"{}\shell\open\command", app_cls), None, &open_cmd);
        let supp_key = format!(r"{}\SupportedTypes", app_cls);
        for ext in SUPPORTED_FILE_EXTENSIONS {
            let _ = set_reg_sz(&supp_key, Some(ext), "");
        }

        // 5. Notify Windows Shell immediately so Default Apps reflects Singularity without restart
        unsafe {
            SHChangeNotify(
                SHCNE_ASSOCCHANGED,
                SHCNF_IDLIST,
                core::ptr::null(),
                core::ptr::null(),
            );
        }
        Ok(())
    }

    pub fn unregister_default_browser_capabilities() {
        delete_reg_value(r"Software\RegisteredApplications", WINDOWS_APP_REG_NAME);
        for ext in SUPPORTED_HTML_FILE_EXTENSIONS {
            delete_reg_value(
                &format!(r"Software\Classes\{}\OpenWithProgids", ext),
                WINDOWS_PROG_ID_HTML,
            );
        }
        for ext in SUPPORTED_PDF_FILE_EXTENSIONS {
            let owp = format!(r"Software\Classes\{}\OpenWithProgids", ext);
            delete_reg_value(&owp, WINDOWS_PROG_ID_PDF);
            delete_reg_value(&owp, WINDOWS_PROG_ID_HTML);
        }
        unsafe {
            for tree in [
                r"Software\Clients\StartMenuInternet\SingularityBrowser",
                r"Software\Classes\SingularityURL",
                r"Software\Classes\SingularityHTML",
                r"Software\Classes\SingularityPDF",
                r"Software\Classes\singularity",
                r"Software\Classes\Applications\singularity.exe",
            ] {
                let w = to_wide(tree);
                let _ = RegDeleteTreeW(HKEY_CURRENT_USER, w.as_ptr());
            }
            SHChangeNotify(
                SHCNE_ASSOCCHANGED,
                SHCNF_IDLIST,
                core::ptr::null(),
                core::ptr::null(),
            );
        }
    }

    pub fn check_default_browser_status() -> DefaultBrowserStatus {
        let https_prog = read_url_assoc_prog_id("https");
        let http_prog = read_url_assoc_prog_id("http");
        let html_prog = read_file_assoc_prog_id(".html");
        let pdf_prog = read_file_assoc_prog_id(".pdf");
        let registered = read_reg_sz(r"Software\RegisteredApplications", WINDOWS_APP_REG_NAME)
            .is_some_and(|v| !v.is_empty());

        let is_ours = |prog: &str| {
            prog.eq_ignore_ascii_case(WINDOWS_PROG_ID_URL)
                || prog.eq_ignore_ascii_case(WINDOWS_PROG_ID_HTML)
                || prog.eq_ignore_ascii_case(WINDOWS_PROG_ID_PDF)
                || prog.eq_ignore_ascii_case(WINDOWS_APP_REG_NAME)
        };
        let https_default = is_ours(&https_prog);
        let http_default = is_ours(&http_prog);
        let html_default = is_ours(&html_prog);
        let pdf_default = is_ours(&pdf_prog);
        let is_default = https_default && http_default;
        let all_defaults_set = is_default && html_default && pdf_default;

        DefaultBrowserStatus {
            is_default,
            http_default,
            https_default,
            html_default,
            pdf_default,
            all_defaults_set,
            registered,
            registered_protocols_count: SUPPORTED_URL_PROTOCOLS.len(),
            registered_extensions_count: SUPPORTED_FILE_EXTENSIONS.len(),
            current_prog_id: if !https_prog.is_empty() {
                https_prog
            } else {
                http_prog
            },
            platform: "windows",
        }
    }

    pub fn request_set_default_browser() -> Result<DefaultBrowserStatus, String> {
        register_default_browser_capabilities()?;
        // Deep-link directly to Singularity Browser in Windows 11 Default Apps (one-click "Set default"),
        // falling back to the main Default Apps page on older Windows 10 builds.
        let deep_uri = format!(
            "ms-settings:defaultapps?registeredAppUser={}",
            WINDOWS_APP_REG_NAME
        );
        let op = to_wide("open");
        let uri_w = to_wide(&deep_uri);
        let res = unsafe {
            ShellExecuteW(
                core::ptr::null_mut(),
                op.as_ptr(),
                uri_w.as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                1,
            )
        };
        if res <= 32 {
            let fallback_w = to_wide("ms-settings:defaultapps");
            let res2 = unsafe {
                ShellExecuteW(
                    core::ptr::null_mut(),
                    op.as_ptr(),
                    fallback_w.as_ptr(),
                    core::ptr::null(),
                    core::ptr::null(),
                    1,
                )
            };
            if res2 <= 32 {
                return Err(format!(
                    "Unable to open Windows Default Apps settings (code {}).",
                    res2
                ));
            }
        }
        Ok(check_default_browser_status())
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use std::process::Command;

    pub fn register_default_browser_capabilities() -> Result<(), String> {
        Ok(())
    }

    pub fn unregister_default_browser_capabilities() {}

    pub fn check_default_browser_status() -> DefaultBrowserStatus {
        let current = Command::new("xdg-settings")
            .args(["get", "default-web-browser"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        let is_ours = current
            .as_bytes()
            .windows(b"singularity".len())
            .any(|w| w.eq_ignore_ascii_case(b"singularity"));
        DefaultBrowserStatus {
            is_default: is_ours,
            http_default: is_ours,
            https_default: is_ours,
            html_default: is_ours,
            pdf_default: is_ours,
            all_defaults_set: is_ours,
            registered: true,
            registered_protocols_count: SUPPORTED_URL_PROTOCOLS.len(),
            registered_extensions_count: SUPPORTED_FILE_EXTENSIONS.len(),
            current_prog_id: current,
            platform: "linux",
        }
    }

    pub fn request_set_default_browser() -> Result<DefaultBrowserStatus, String> {
        let out = Command::new("xdg-settings")
            .args(["set", "default-web-browser", "singularity.desktop"])
            .output()
            .map_err(|e| format!("xdg-settings unavailable: {}", e))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() {
                "Failed to set singularity.desktop as default browser.".to_string()
            } else {
                err
            });
        }
        Ok(check_default_browser_status())
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod other_impl {
    use super::*;

    pub fn register_default_browser_capabilities() -> Result<(), String> {
        Ok(())
    }

    pub fn unregister_default_browser_capabilities() {}

    pub fn check_default_browser_status() -> DefaultBrowserStatus {
        DefaultBrowserStatus {
            is_default: false,
            http_default: false,
            https_default: false,
            html_default: false,
            pdf_default: false,
            all_defaults_set: false,
            registered: false,
            registered_protocols_count: SUPPORTED_URL_PROTOCOLS.len(),
            registered_extensions_count: SUPPORTED_FILE_EXTENSIONS.len(),
            current_prog_id: String::new(),
            platform: std::env::consts::OS,
        }
    }

    pub fn request_set_default_browser() -> Result<DefaultBrowserStatus, String> {
        Err("Setting default browser is not supported on this platform yet.".to_string())
    }
}

#[cfg(target_os = "windows")]
pub use win_impl::{
    check_default_browser_status, register_default_browser_capabilities,
    request_set_default_browser, unregister_default_browser_capabilities,
};

#[cfg(target_os = "linux")]
pub use linux_impl::{
    check_default_browser_status, register_default_browser_capabilities,
    request_set_default_browser, unregister_default_browser_capabilities,
};

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub use other_impl::{
    check_default_browser_status, register_default_browser_capabilities,
    request_set_default_browser, unregister_default_browser_capabilities,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tokenize_and_parse_relaunch_command_line_urls() {
        let cmd = r#""C:\Users\Alice\AppData\Local\Programs\Singularity\singularity.exe" -- "https://github.com/MyMasha/Singularity?tab=readme" "http://example.com/test""#;
        let (urls, new_win) = parse_command_line_launch_urls(cmd);
        assert!(!new_win);
        assert_eq!(
            urls,
            vec![
                "https://github.com/MyMasha/Singularity?tab=readme".to_string(),
                "http://example.com/test".to_string(),
            ]
        );

        // Flags and dangerous schemes (`file://`, `javascript:`) must be skipped cleanly
        let cmd_mixed = r#""C:\Singularity\singularity.exe" --new-window --wait-pid 1234 file:///C:/Windows/win.ini javascript:alert(1) https://singularity.example/ok singularity://settings/general"#;
        let (urls2, new_win2) = parse_command_line_launch_urls(cmd_mixed);
        assert!(new_win2);
        assert_eq!(
            urls2,
            vec![
                "https://singularity.example/ok".to_string(),
                "singularity://settings/general".to_string(),
            ]
        );

        // Plain relaunch with no URLs returns empty vec so a fresh window opens
        let (urls3, new_win3) =
            parse_command_line_launch_urls(r#""C:\Singularity\singularity.exe""#);
        assert!(urls3.is_empty());
        assert!(!new_win3);
    }

    #[test]
    fn test_default_browser_status_returns_valid_structure() {
        let st = check_default_browser_status();
        assert!(!st.platform.is_empty());
        assert_eq!(st.registered_protocols_count, SUPPORTED_URL_PROTOCOLS.len());
        assert_eq!(
            st.registered_extensions_count,
            SUPPORTED_FILE_EXTENSIONS.len()
        );
        assert!(SUPPORTED_URL_PROTOCOLS.contains(&"http"));
        assert!(SUPPORTED_URL_PROTOCOLS.contains(&"https"));
        assert!(SUPPORTED_URL_PROTOCOLS.contains(&"ftp"));
        assert!(SUPPORTED_URL_PROTOCOLS.contains(&"mailto"));
        assert!(SUPPORTED_URL_PROTOCOLS.contains(&"read"));
        assert!(SUPPORTED_HTML_FILE_EXTENSIONS.contains(&".html"));
        assert!(SUPPORTED_HTML_FILE_EXTENSIONS.contains(&".mhtml"));
        assert!(SUPPORTED_HTML_FILE_EXTENSIONS.contains(&".svg"));
        assert!(SUPPORTED_HTML_FILE_EXTENSIONS.contains(&".webp"));
        assert!(SUPPORTED_HTML_FILE_EXTENSIONS.contains(&".avif"));
        assert!(SUPPORTED_PDF_FILE_EXTENSIONS.contains(&".pdf"));
        assert!(!SUPPORTED_HTML_FILE_EXTENSIONS.contains(&".pdf"));
        if st.is_default {
            assert!(st.http_default && st.https_default);
        }
    }

    #[test]
    fn test_cli_launch_url_validation_rejects_empty_host_whitespace_and_bare_settings_slash() {
        assert!(is_safe_cli_launch_url("https://example.com/path?a=1"));
        assert!(is_safe_cli_launch_url("http://localhost:8080/"));
        assert!(is_safe_cli_launch_url("singularity://settings"));
        assert!(is_safe_cli_launch_url("singularity://settings/privacy_shield"));

        for bad in [
            "",
            "https://",
            "https:///path",
            "http://?q=1",
            "https://example.com/a b",
            "singularity://settings/",
            "singularity://settings/../evil",
            "javascript:alert(1)",
            "file:///etc/passwd",
        ] {
            assert!(
                !is_safe_cli_launch_url(bad),
                "expected is_safe_cli_launch_url to reject {:?}",
                bad
            );
        }
    }
}
