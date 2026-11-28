use super::windows_state::{BrowserWindowState, CtxGroupItem};
use super::*;
use tao::platform::windows::WindowExtWindows;
use tao::window::{Window, WindowId};

#[repr(C)]
pub(super) struct WinPoint {
    pub(super) x: i32,
    pub(super) y: i32,
}

#[repr(C)]
pub(super) struct WinRect {
    pub(super) left: i32,
    pub(super) top: i32,
    pub(super) right: i32,
    pub(super) bottom: i32,
}

#[link(name = "user32")]
extern "system" {
    pub(super) fn GetAsyncKeyState(vkey: i32) -> i16;
    pub(super) fn CreatePopupMenu() -> *mut core::ffi::c_void;
    pub(super) fn AppendMenuW(
        hmenu: *mut core::ffi::c_void,
        uflags: u32,
        uid_new_item: usize,
        lp_new_item: *const u16,
    ) -> i32;
    pub(super) fn TrackPopupMenuEx(
        hmenu: *mut core::ffi::c_void,
        fu_flags: u32,
        x: i32,
        y: i32,
        hwnd: *mut core::ffi::c_void,
        lptpm: *mut core::ffi::c_void,
    ) -> i32;
    pub(super) fn DestroyMenu(hmenu: *mut core::ffi::c_void) -> i32;
    pub(super) fn GetCursorPos(lp_point: *mut WinPoint) -> i32;
    pub(super) fn SetForegroundWindow(hwnd: *mut core::ffi::c_void) -> i32;
    pub(super) fn PostMessageW(
        hwnd: *mut core::ffi::c_void,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> i32;
    pub(super) fn GetWindowRect(hwnd: *mut core::ffi::c_void, lp_rect: *mut WinRect) -> i32;
    pub(super) fn IsWindow(hwnd: *mut core::ffi::c_void) -> i32;
    pub(super) fn IsWindowVisible(hwnd: *mut core::ffi::c_void) -> i32;
    pub(super) fn IsIconic(hwnd: *mut core::ffi::c_void) -> i32;
    pub(super) fn ShowWindow(hwnd: *mut core::ffi::c_void, n_cmd_show: i32) -> i32;
    pub(super) fn WindowFromPoint(pt: WinPoint) -> *mut core::ffi::c_void;
    pub(super) fn GetAncestor(hwnd: *mut core::ffi::c_void, ga_flags: u32) -> *mut core::ffi::c_void;
}

pub(super) fn enable_win32_dark_menus() {
    #[repr(C)]
    struct RtlOsVersionInfoW {
        dw_os_version_info_size: u32,
        dw_major_version: u32,
        dw_minor_version: u32,
        dw_build_number: u32,
        dw_platform_id: u32,
        sz_csd_version: [u16; 128],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(
            lp_lib_file_name: *const u16,
            hfile: *mut core::ffi::c_void,
            dw_flags: u32,
        ) -> *mut core::ffi::c_void;
        fn GetProcAddress(
            hmodule: *mut core::ffi::c_void,
            lp_proc_name: *const u8,
        ) -> *mut core::ffi::c_void;
    }
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    const MIN_WIN10_1903_BUILD: u32 = 18362;
    const NTDLL_W: [u16; 10] = [
        b'n' as u16, b't' as u16, b'd' as u16, b'l' as u16, b'l' as u16, b'.' as u16, b'd' as u16,
        b'l' as u16, b'l' as u16, 0,
    ];
    const UXTHEME_W: [u16; 12] = [
        b'u' as u16, b'x' as u16, b't' as u16, b'h' as u16, b'e' as u16, b'm' as u16, b'e' as u16,
        b'.' as u16, b'd' as u16, b'l' as u16, b'l' as u16, 0,
    ];
    unsafe {
        // Ordinals 135 (SetPreferredAppMode) and 136 (FlushMenuThemes) changed ABI on
        // Windows 10 1903 (build 18362). Guard strictly via RtlGetVersion before calling.
        let h_ntdll = LoadLibraryExW(
            NTDLL_W.as_ptr(),
            core::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if h_ntdll.is_null() {
            return;
        }
        let p_rtl = GetProcAddress(h_ntdll, b"RtlGetVersion\0".as_ptr());
        if p_rtl.is_null() {
            return;
        }
        let rtl_get_version: unsafe extern "system" fn(*mut RtlOsVersionInfoW) -> i32 =
            core::mem::transmute(p_rtl);
        let mut info = RtlOsVersionInfoW {
            dw_os_version_info_size: core::mem::size_of::<RtlOsVersionInfoW>() as u32,
            dw_major_version: 0,
            dw_minor_version: 0,
            dw_build_number: 0,
            dw_platform_id: 0,
            sz_csd_version: [0u16; 128],
        };
        if rtl_get_version(&mut info) != 0
            || info.dw_major_version < 10
            || (info.dw_major_version == 10 && info.dw_build_number < MIN_WIN10_1903_BUILD)
        {
            return;
        }

        let hmod = LoadLibraryExW(
            UXTHEME_W.as_ptr(),
            core::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if hmod.is_null() {
            return;
        }
        let p135 = GetProcAddress(hmod, 135usize as *const u8);
        if !p135.is_null() {
            let set_mode: extern "system" fn(i32) -> i32 = core::mem::transmute(p135);
            let _ = set_mode(2);
        }
        let p136 = GetProcAddress(hmod, 136usize as *const u8);
        if !p136.is_null() {
            let flush: extern "system" fn() = core::mem::transmute(p136);
            flush();
        }
    }
}

pub(super) fn apply_win32_black_class_brush(hwnd: *mut core::ffi::c_void) {
    if hwnd.is_null() {
        return;
    }
    #[link(name = "gdi32")]
    extern "system" {
        fn GetStockObject(i: i32) -> *mut core::ffi::c_void;
    }
    #[link(name = "user32")]
    extern "system" {
        fn SetClassLongPtrW(
            hwnd: *mut core::ffi::c_void,
            n_index: i32,
            dw_new_long: isize,
        ) -> usize;
    }
    const BLACK_BRUSH: i32 = 4;
    const GCLP_HBRBACKGROUND: i32 = -10;
    unsafe {
        let black = GetStockObject(BLACK_BRUSH);
        if !black.is_null() {
            let _ = SetClassLongPtrW(hwnd, GCLP_HBRBACKGROUND, black as isize);
        }
    }
}

pub(super) fn ensure_win32_clip_children(hwnd: *mut core::ffi::c_void) {
    if hwnd.is_null() {
        return;
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetWindowLongPtrW(hwnd: *mut core::ffi::c_void, n_index: i32) -> isize;
        fn SetWindowLongPtrW(
            hwnd: *mut core::ffi::c_void,
            n_index: i32,
            dw_new_long: isize,
        ) -> isize;
        fn SetWindowPos(
            hwnd: *mut core::ffi::c_void,
            hwnd_insert_after: *mut core::ffi::c_void,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            uflags: u32,
        ) -> i32;
    }
    const GWL_STYLE: i32 = -16;
    const WS_CLIPCHILDREN: isize = 0x0200_0000;
    const WS_CLIPSIBLINGS: isize = 0x0400_0000;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    unsafe {
        let cur = GetWindowLongPtrW(hwnd, GWL_STYLE);
        let want = cur | WS_CLIPCHILDREN | WS_CLIPSIBLINGS;
        if want != cur {
            let _ = SetWindowLongPtrW(hwnd, GWL_STYLE, want);
            let _ = SetWindowPos(
                hwnd,
                core::ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }
    }
}

pub(super) fn has_win32_clip_children(hwnd: *mut core::ffi::c_void) -> bool {
    if hwnd.is_null() {
        return false;
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetWindowLongPtrW(hwnd: *mut core::ffi::c_void, n_index: i32) -> isize;
    }
    const GWL_STYLE: i32 = -16;
    const WS_CLIPCHILDREN: isize = 0x0200_0000;
    unsafe { (GetWindowLongPtrW(hwnd, GWL_STYLE) & WS_CLIPCHILDREN) != 0 }
}

/// Safely destroys ONLY an embedded `WS_CHILD` CEF browser HWND on the main UI thread so
/// closing a single tab frees 100% of Chromium resources without ever posting `WM_CLOSE` to
/// the top-level parent `tao` browser window.
pub(super) fn destroy_cef_child_hwnd(hwnd_isize: isize) {
    if hwnd_isize == 0 {
        return;
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetWindowLongPtrW(hwnd: *mut core::ffi::c_void, n_index: i32) -> isize;
        fn DestroyWindow(hwnd: *mut core::ffi::c_void) -> i32;
    }
    const GWL_STYLE: i32 = -16;
    const WS_CHILD: isize = 0x4000_0000;
    let hwnd = hwnd_isize as *mut core::ffi::c_void;
    unsafe {
        if IsWindow(hwnd) != 0 && (GetWindowLongPtrW(hwnd, GWL_STYLE) & WS_CHILD) != 0 {
            let _ = DestroyWindow(hwnd);
        }
    }
}

/// Captures rendered pixels of a Win32 window via `PrintWindow(PW_RENDERFULLCONTENT)` and
/// returns `(capture_ok, width, height, bar_non_black_pixels, total_non_black_pixels, max_luma)`.
pub(super) fn capture_window_non_black_pixels(
    hwnd: *mut core::ffi::c_void,
) -> (bool, i32, i32, usize, usize, u8) {
    if hwnd.is_null() {
        return (false, 0, 0, 0, 0, 0);
    }
    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetDC(hwnd: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn ReleaseDC(hwnd: *mut core::ffi::c_void, hdc: *mut core::ffi::c_void) -> i32;
        fn PrintWindow(
            hwnd: *mut core::ffi::c_void,
            hdc_blt: *mut core::ffi::c_void,
            n_flags: u32,
        ) -> i32;
    }
    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn CreateCompatibleBitmap(
            hdc: *mut core::ffi::c_void,
            cx: i32,
            cy: i32,
        ) -> *mut core::ffi::c_void;
        fn SelectObject(
            hdc: *mut core::ffi::c_void,
            h: *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        fn DeleteObject(ho: *mut core::ffi::c_void) -> i32;
        fn DeleteDC(hdc: *mut core::ffi::c_void) -> i32;
        fn GetDIBits(
            hdc: *mut core::ffi::c_void,
            hbm: *mut core::ffi::c_void,
            start: u32,
            c_lines: u32,
            lpv_bits: *mut core::ffi::c_void,
            lpbmi: *mut BitmapInfoHeader,
            usage: u32,
        ) -> i32;
    }
    const PW_RENDERFULLCONTENT: u32 = 0x0000_0002;
    const BI_RGB: u32 = 0;
    const DIB_RGB_COLORS: u32 = 0;

    let mut rc = WinRect {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    unsafe {
        if GetWindowRect(hwnd, &mut rc) == 0 {
            return (false, 0, 0, 0, 0, 0);
        }
        let w = (rc.right - rc.left).clamp(0, 4096);
        let h = (rc.bottom - rc.top).clamp(0, 4096);
        if w <= 0 || h <= 0 {
            return (false, w, h, 0, 0, 0);
        }
        let wnd_dc = GetDC(hwnd);
        if wnd_dc.is_null() {
            return (false, w, h, 0, 0, 0);
        }
        let mem_dc = CreateCompatibleDC(wnd_dc);
        if mem_dc.is_null() {
            let _ = ReleaseDC(hwnd, wnd_dc);
            return (false, w, h, 0, 0, 0);
        }
        let bmp = CreateCompatibleBitmap(wnd_dc, w, h);
        if bmp.is_null() {
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(hwnd, wnd_dc);
            return (false, w, h, 0, 0, 0);
        }
        let old = SelectObject(mem_dc, bmp);
        let pw_ok = PrintWindow(hwnd, mem_dc, PW_RENDERFULLCONTENT) != 0;
        let mut buf = vec![0u8; (w as usize) * (h as usize) * 4];
        let mut bmi = BitmapInfoHeader {
            bi_size: core::mem::size_of::<BitmapInfoHeader>() as u32,
            bi_width: w,
            bi_height: -h, // top-down DIB
            bi_planes: 1,
            bi_bit_count: 32,
            bi_compression: BI_RGB,
            bi_size_image: 0,
            bi_x_pels_per_meter: 0,
            bi_y_pels_per_meter: 0,
            bi_clr_used: 0,
            bi_clr_important: 0,
        };
        let dib_ok = pw_ok
            && GetDIBits(
                mem_dc,
                bmp,
                0,
                h as u32,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut bmi,
                DIB_RGB_COLORS,
            ) > 0;
        let _ = SelectObject(mem_dc, old);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem_dc);
        let _ = ReleaseDC(hwnd, wnd_dc);

        if !dib_ok {
            return (false, w, h, 0, 0, 0);
        }
        let bar_rows = (64i32).min(h) as usize;
        let mut bar_non_black = 0usize;
        let mut total_non_black = 0usize;
        let mut max_luma = 0u8;
        for y in 0..(h as usize) {
            let row_off = y * (w as usize) * 4;
            for x in 0..(w as usize) {
                let i = row_off + x * 4;
                let b = buf[i];
                let g = buf[i + 1];
                let r = buf[i + 2];
                let luma = r.max(g).max(b);
                if luma > max_luma {
                    max_luma = luma;
                }
                if luma > 8 {
                    total_non_black += 1;
                    if y < bar_rows {
                        bar_non_black += 1;
                    }
                }
            }
        }
        (true, w, h, bar_non_black, total_non_black, max_luma)
    }
}

pub(super) fn enable_win32_immersive_dark_window(hwnd: *mut core::ffi::c_void) {
    apply_win32_black_class_brush(hwnd);
    ensure_win32_clip_children(hwnd);
    if hwnd.is_null() {
        return;
    }
    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: *mut core::ffi::c_void,
            dw_attribute: u32,
            pv_attribute: *const core::ffi::c_void,
            cb_attribute: u32,
        ) -> i32;
    }
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;
    let dark: u32 = 1;
    let no_border: u32 = DWMWA_COLOR_NONE;
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark as *const u32 as *const core::ffi::c_void,
            core::mem::size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            &no_border as *const u32 as *const core::ffi::c_void,
            core::mem::size_of::<u32>() as u32,
        );
    }
}

pub(super) fn resolve_user_downloads_dir() -> std::path::PathBuf {
    resolve_downloads_dir()
}

pub(super) fn choose_unique_download_path(
    downloads_dir: &Path,
    suggested_name: &str,
    uri: &str,
) -> (std::path::PathBuf, String) {
    let raw_name = if !suggested_name.trim().is_empty() {
        suggested_name.trim().to_string()
    } else {
        uri.split(['?', '#'])
            .next()
            .and_then(|base| base.rsplit('/').next())
            .filter(|s| !s.trim().is_empty())
            .map(url_decode)
            .unwrap_or_else(|| "download.bin".to_string())
    };

    let clean: String = raw_name
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
        .take(180)
        .collect();
    let trimmed = clean.trim_matches(|c: char| c.is_whitespace() || c == '.');
    let safe_base = if trimmed.is_empty() {
        "download.bin".to_string()
    } else if is_windows_reserved_device_name(trimmed) {
        format!("_{}", trimmed)
    } else {
        trimmed.to_string()
    };

    let candidate = downloads_dir.join(&safe_base);
    if !candidate.exists() {
        return (candidate, safe_base);
    }

    let (stem, ext) = match safe_base.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && e.len() <= 16 => (s.to_string(), format!(".{}", e)),
        _ => (safe_base.clone(), String::new()),
    };
    for i in 1..=999u32 {
        let numbered = format!("{} ({}){}", stem, i, ext);
        let p = downloads_dir.join(&numbered);
        if !p.exists() {
            return (p, numbered);
        }
    }
    (candidate, safe_base)
}

fn resolve_system_explorer_exe() -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    use std::os::windows::ffi::OsStringExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetWindowsDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }
    let mut buf = vec![0u16; 260];
    let len = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 {
        return None;
    }
    let final_len = if len >= buf.len() {
        buf.resize(len + 1, 0);
        let len2 = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len2 == 0 || len2 >= buf.len() {
            return None;
        }
        len2
    } else {
        len
    };
    let win_dir = std::path::PathBuf::from(std::ffi::OsString::from_wide(&buf[..final_len]));
    let explorer_exe = win_dir.join("explorer.exe");
    let meta = std::fs::symlink_metadata(&explorer_exe).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    Some((explorer_exe, win_dir))
}

pub(super) fn reveal_download_in_explorer(raw_path: &str) {
    let trimmed = raw_path.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b <= 0x1f || b == 0x7f || b == b'"')
        || trimmed.starts_with("\\\\")
        || trimmed.starts_with("//")
    {
        return;
    }
    let downloads_dir = resolve_user_downloads_dir();
    let Ok(canon_downloads) = std::fs::canonicalize(&downloads_dir) else {
        return;
    };
    let target = std::path::Path::new(trimmed);
    let Ok(canon_target) = std::fs::canonicalize(target) else {
        return;
    };
    if !canon_target.starts_with(&canon_downloads) {
        return;
    }
    let canon_str = canon_target.to_string_lossy();
    if canon_str.to_ascii_uppercase().starts_with("\\\\?\\UNC\\") {
        return;
    }
    let explorer_path = canon_str.strip_prefix("\\\\?\\").unwrap_or(&canon_str);
    if explorer_path.is_empty()
        || explorer_path.starts_with("\\\\")
        || explorer_path.starts_with("//")
        || explorer_path
            .bytes()
            .any(|b| b <= 0x1f || b == 0x7f || b == b'"')
    {
        return;
    }

    let Some((explorer_exe, win_dir)) = resolve_system_explorer_exe() else {
        return;
    };

    use std::os::windows::ffi::OsStrExt;
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut core::ffi::c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }
    let op: Vec<u16> = std::ffi::OsStr::new("open")
        .encode_wide()
        .chain(Some(0))
        .collect();
    let exe: Vec<u16> = explorer_exe
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let dir: Vec<u16> = win_dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let params_str = format!("/select,\"{}\"", explorer_path);
    let params: Vec<u16> = std::ffi::OsStr::new(&params_str)
        .encode_wide()
        .chain(Some(0))
        .collect();
    unsafe {
        let _ = ShellExecuteW(
            core::ptr::null_mut(),
            op.as_ptr(),
            exe.as_ptr(),
            params.as_ptr(),
            dir.as_ptr(),
            1,
        );
    }
}

pub(super) fn get_win32_cursor_pos() -> (i32, i32) {
    let mut pt = WinPoint { x: 0, y: 0 };
    unsafe {
        let _ = GetCursorPos(&mut pt);
    }
    (pt.x, pt.y)
}

pub(super) fn bring_win32_window_to_front(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    const SW_RESTORE: i32 = 9;
    let ptr = hwnd as *mut core::ffi::c_void;
    unsafe {
        if IsIconic(ptr) != 0 {
            let _ = ShowWindow(ptr, SW_RESTORE);
        }
        let _ = SetForegroundWindow(ptr);
    }
}

pub(super) fn get_win32_foreground_hwnd() -> *mut core::ffi::c_void {
    #[link(name = "user32")]
    extern "system" {
        fn GetForegroundWindow() -> *mut core::ffi::c_void;
    }
    unsafe { GetForegroundWindow() }
}

/// Returns `true` when Win32 foreground, active window, or keyboard focus belongs to
/// `popup_hwnd`, any of its embedded child CEF HWNDs (`Chrome_WidgetWin_0` /
/// `Chrome_RenderWidgetHostHWND`), or an owned dropdown/dialog window.
pub(super) fn is_win32_focus_inside_popup(popup_hwnd: *mut core::ffi::c_void) -> bool {
    if popup_hwnd.is_null() {
        return false;
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetForegroundWindow() -> *mut core::ffi::c_void;
        fn GetFocus() -> *mut core::ffi::c_void;
        fn GetActiveWindow() -> *mut core::ffi::c_void;
        fn IsChild(
            parent: *mut core::ffi::c_void,
            child: *mut core::ffi::c_void,
        ) -> i32;
        fn GetAncestor(
            hwnd: *mut core::ffi::c_void,
            ga_flags: u32,
        ) -> *mut core::ffi::c_void;
        fn GetWindow(
            hwnd: *mut core::ffi::c_void,
            u_cmd: u32,
        ) -> *mut core::ffi::c_void;
    }
    const GA_ROOT: u32 = 2;
    const GA_ROOTOWNER: u32 = 3;
    const GW_OWNER: u32 = 4;
    unsafe {
        let belongs = |h: *mut core::ffi::c_void| -> bool {
            if h.is_null() {
                return false;
            }
            h == popup_hwnd
                || IsChild(popup_hwnd, h) != 0
                || GetAncestor(h, GA_ROOT) == popup_hwnd
                || GetAncestor(h, GA_ROOTOWNER) == popup_hwnd
                || GetWindow(h, GW_OWNER) == popup_hwnd
        };
        belongs(GetForegroundWindow())
            || belongs(GetFocus())
            || belongs(GetActiveWindow())
    }
}

/// Opens the native Windows file chooser filtered for `manifest.json`, `.crx`, and `.zip`.
/// Runs with a null owner HWND on a worker thread to avoid cross-thread modal input deadlocks.
pub(super) fn pick_win32_extension_file() -> Option<String> {
    #[repr(C)]
    struct OpenFileNameW {
        l_struct_size: u32,
        hwnd_owner: *mut core::ffi::c_void,
        h_instance: *mut core::ffi::c_void,
        lpstr_filter: *const u16,
        lpstr_custom_filter: *mut u16,
        n_max_cust_filter: u32,
        n_filter_index: u32,
        lpstr_file: *mut u16,
        n_max_file: u32,
        lpstr_file_title: *mut u16,
        n_max_file_title: u32,
        lpstr_initial_dir: *const u16,
        lpstr_title: *const u16,
        flags: u32,
        n_file_offset: u16,
        n_file_extension: u16,
        lpstr_def_ext: *const u16,
        l_cust_data: isize,
        lpfn_hook: *const core::ffi::c_void,
        lp_template_name: *const u16,
        pv_reserved: *mut core::ffi::c_void,
        dw_reserved: u32,
        flags_ex: u32,
    }
    #[link(name = "comdlg32")]
    extern "system" {
        fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
    }
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
    const OFN_EXPLORER: u32 = 0x0008_0000;

    let filter: Vec<u16> =
        "Chrome Extension (manifest.json, *.crx, *.zip)\0manifest.json;*.json;*.crx;*.zip\0Extension Manifest (manifest.json, *.json)\0manifest.json;*.json\0All Files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
    let title: Vec<u16> =
        "Select Chrome Extension (manifest.json, .crx, or .zip)\0"
            .encode_utf16()
            .collect();
    let mut file_buf = vec![0u16; 4096];

    let mut ofn = OpenFileNameW {
        l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
        hwnd_owner: std::ptr::null_mut(),
        h_instance: std::ptr::null_mut(),
        lpstr_filter: filter.as_ptr(),
        lpstr_custom_filter: std::ptr::null_mut(),
        n_max_cust_filter: 0,
        n_filter_index: 1,
        lpstr_file: file_buf.as_mut_ptr(),
        n_max_file: file_buf.len() as u32,
        lpstr_file_title: std::ptr::null_mut(),
        n_max_file_title: 0,
        lpstr_initial_dir: std::ptr::null(),
        lpstr_title: title.as_ptr(),
        flags: OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        n_file_offset: 0,
        n_file_extension: 0,
        lpstr_def_ext: std::ptr::null(),
        l_cust_data: 0,
        lpfn_hook: std::ptr::null(),
        lp_template_name: std::ptr::null(),
        pv_reserved: std::ptr::null_mut(),
        dw_reserved: 0,
        flags_ex: 0,
    };

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok == 0 {
        return None;
    }
    let len = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    if len == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&file_buf[..len]))
}

/// Opens the native Windows folder chooser for an unpacked Chrome extension directory.
pub(super) fn pick_win32_extension_folder() -> Option<String> {
    #[repr(C)]
    struct BrowseInfoW {
        hwnd_owner: *mut core::ffi::c_void,
        pidl_root: *const core::ffi::c_void,
        psz_display_name: *mut u16,
        lpsz_title: *const u16,
        ul_flags: u32,
        lpfn: *const core::ffi::c_void,
        lparam: isize,
        i_image: i32,
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *mut core::ffi::c_void, dw_co_init: u32) -> i32;
        fn CoTaskMemFree(pv: *mut core::ffi::c_void);
        fn CoUninitialize();
    }
    #[link(name = "shell32")]
    extern "system" {
        fn SHBrowseForFolderW(lpbi: *mut BrowseInfoW) -> *mut core::ffi::c_void;
        fn SHGetPathFromIDListW(
            pidl: *const core::ffi::c_void,
            psz_path: *mut u16,
        ) -> i32;
    }
    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const BIF_RETURNONLYFSDIRS: u32 = 0x0001;
    const BIF_NEWDIALOGSTYLE: u32 = 0x0040;
    const BIF_NONEWFOLDERBUTTON: u32 = 0x0200;

    let hr = unsafe { CoInitializeEx(std::ptr::null_mut(), COINIT_APARTMENTTHREADED) };
    let com_inited = hr == 0 || hr == 1;

    let title: Vec<u16> =
        "Select Unpacked Chrome Extension Folder (containing manifest.json)\0"
            .encode_utf16()
            .collect();
    let mut display_buf = [0u16; 260];
    let mut bi = BrowseInfoW {
        hwnd_owner: std::ptr::null_mut(),
        pidl_root: std::ptr::null(),
        psz_display_name: display_buf.as_mut_ptr(),
        lpsz_title: title.as_ptr(),
        ul_flags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_NONEWFOLDERBUTTON,
        lpfn: std::ptr::null(),
        lparam: 0,
        i_image: 0,
    };

    let result = unsafe {
        let pidl = SHBrowseForFolderW(&mut bi);
        if pidl.is_null() {
            None
        } else {
            let mut path_buf = vec![0u16; 1024];
            let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr());
            CoTaskMemFree(pidl);
            if ok != 0 {
                let len = path_buf
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(path_buf.len());
                if len > 0 {
                    Some(String::from_utf16_lossy(&path_buf[..len]))
                } else {
                    None
                }
            } else {
                None
            }
        }
    };

    if com_inited {
        unsafe {
            CoUninitialize();
        }
    }
    result
}

pub(super) fn is_cursor_clicking_top_bar(window: &Window) -> bool {
    const VK_LBUTTON: i32 = 0x01;
    let lbutton_down = unsafe { ((GetAsyncKeyState(VK_LBUTTON) as u16) & 0x8000) != 0 };
    if !lbutton_down {
        return false;
    }
    let Ok(inner_pos) = window.inner_position() else {
        return false;
    };
    let size = window.inner_size();
    let scale = window.scale_factor();
    let bar_h = ((APPLE_BAR_LOGICAL_HEIGHT * scale).round() as i32).max(1);
    let (cx, cy) = get_win32_cursor_pos();
    cx >= inner_pos.x
        && cx <= inner_pos.x + size.width as i32
        && cy >= inner_pos.y
        && cy < inner_pos.y + bar_h
}

/// Detects whether screen point `(px, py)` lands on another visible in-process Singularity window.
pub(super) fn find_peer_in_process_window(
    windows: &HashMap<WindowId, BrowserWindowState>,
    exclude: WindowId,
    px: i32,
    py: i32,
) -> Option<WindowId> {
    const GA_ROOT: u32 = 2;
    let hit_root = unsafe {
        let raw = WindowFromPoint(WinPoint { x: px, y: py });
        if raw.is_null() {
            0isize
        } else {
            let root = GetAncestor(raw, GA_ROOT);
            (if root.is_null() { raw } else { root }) as isize
        }
    };
    if hit_root != 0 {
        for (&wid, st) in windows {
            if wid != exclude && st.window.hwnd() == hit_root {
                return Some(wid);
            }
        }
    }
    for (&wid, st) in windows {
        if wid == exclude {
            continue;
        }
        let ptr = st.window.hwnd() as *mut core::ffi::c_void;
        let mut r = WinRect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        let ok = unsafe {
            IsWindowVisible(ptr) != 0
                && IsIconic(ptr) == 0
                && GetWindowRect(ptr, &mut r) != 0
        };
        if ok && px >= r.left - 8 && px <= r.right + 8 && py >= r.top - 28 && py <= r.bottom + 8
        {
            return Some(wid);
        }
    }
    None
}

pub(super) fn encode_menu_wide(label: &str) -> Vec<u16> {
    let mut out = Vec::with_capacity(label.len().min(80) + 1);
    let mut buf = [0u16; 2];
    for c in label
        .chars()
        .filter(|&c| c != '\0' && (!c.is_control() || c == '\t'))
        .take(80)
    {
        out.extend_from_slice(c.encode_utf16(&mut buf));
    }
    out.push(0);
    out
}

pub(super) fn escape_menu_ampersand(s: &str, is_fr: bool) -> String {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_control())
        .take(40)
        .collect();
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        if is_fr {
            "Groupe sans nom".to_string()
        } else {
            "Unnamed group".to_string()
        }
    } else {
        trimmed.replace('&', "&&")
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn show_native_tab_context_menu(
    hwnd: *mut core::ffi::c_void,
    kind: &str,
    tab_in_group: bool,
    can_reopen: bool,
    is_unloaded: bool,
    group_collapsed: bool,
    groups: &[CtxGroupItem],
    other_window_ids: &[String],
    is_fr: bool,
) -> Option<(&'static str, Option<String>)> {
    const MF_STRING: u32 = 0x0000;
    const MF_GRAYED: u32 = 0x0001;
    const MF_POPUP: u32 = 0x0010;
    const MF_SEPARATOR: u32 = 0x0800;
    const TPM_LEFTALIGN: u32 = 0x0000;
    const TPM_TOPALIGN: u32 = 0x0000;
    const TPM_RIGHTBUTTON: u32 = 0x0002;
    const TPM_RETURNCMD: u32 = 0x0100;
    const WM_NULL: u32 = 0x0000;

    let t = |en: &'static str, fr: &'static str| if is_fr { fr } else { en };

    unsafe {
        let hmenu = CreatePopupMenu();
        if hmenu.is_null() {
            return None;
        }
        let add_item = |m: *mut core::ffi::c_void, id: usize, label: &str, disabled: bool| {
            let wide = encode_menu_wide(label);
            let flags = if disabled {
                MF_STRING | MF_GRAYED
            } else {
                MF_STRING
            };
            AppendMenuW(m, flags, id, wide.as_ptr());
        };
        let add_sep = |m: *mut core::ffi::c_void| {
            AppendMenuW(m, MF_SEPARATOR, 0, core::ptr::null());
        };

        let mut group_id_map: Vec<(usize, String)> = Vec::new();
        let mut win_id_map: Vec<(usize, String)> = Vec::new();

        match kind {
            "tab" => {
                add_item(hmenu, 101, t("New tab to the right", "Nouvel onglet à droite"), false);
                add_item(hmenu, 102, t("Duplicate tab", "Dupliquer l'onglet"), false);
                add_item(hmenu, 103, t("Reload\tCtrl+R", "Recharger\tCtrl+R"), false);
                add_item(
                    hmenu,
                    104,
                    if is_unloaded {
                        t("Wake tab", "Réveiller l'onglet")
                    } else {
                        t("Put to sleep (free RAM)", "Mettre en veille (libérer RAM)")
                    },
                    false,
                );
                add_sep(hmenu);
                add_item(
                    hmenu,
                    109,
                    t("Move tab to new window", "Déplacer dans une nouvelle fenêtre"),
                    false,
                );
                if !other_window_ids.is_empty() {
                    let wsub = CreatePopupMenu();
                    if !wsub.is_null() {
                        for (idx, wid_str) in other_window_ids.iter().take(12).enumerate() {
                            let cmd_id = 601 + idx;
                            let label = if is_fr {
                                format!("Fenêtre Singularity #{}", idx + 1)
                            } else {
                                format!("Singularity Window #{}", idx + 1)
                            };
                            add_item(wsub, cmd_id, &label, false);
                            win_id_map.push((cmd_id, wid_str.clone()));
                        }
                        let wsub_label = encode_menu_wide(t(
                            "Move tab to another window",
                            "Déplacer vers une autre fenêtre",
                        ));
                        AppendMenuW(hmenu, MF_POPUP, wsub as usize, wsub_label.as_ptr());
                    }
                }

                let sub = CreatePopupMenu();
                if !sub.is_null() {
                    add_item(sub, 200, t("+ New group...", "+ Nouveau groupe..."), false);
                    if !groups.is_empty() {
                        add_sep(sub);
                        for (idx, g) in groups.iter().take(24).enumerate() {
                            let cmd_id = 201 + idx;
                            let safe_title = escape_menu_ampersand(&g.title, is_fr);
                            add_item(sub, cmd_id, &safe_title, false);
                            group_id_map.push((cmd_id, g.id.clone()));
                        }
                    }
                    if tab_in_group {
                        add_sep(sub);
                        add_item(sub, 299, t("Remove from group", "Retirer du groupe"), false);
                    }
                    let sub_label = encode_menu_wide(t("Add tab to group", "Ajouter à un groupe"));
                    AppendMenuW(hmenu, MF_POPUP, sub as usize, sub_label.as_ptr());
                }

                add_sep(hmenu);
                add_item(
                    hmenu,
                    105,
                    t("Reopen closed tab\tCtrl+Shift+T", "Rouvrir l'onglet fermé\tCtrl+Shift+T"),
                    !can_reopen,
                );
                add_sep(hmenu);
                add_item(hmenu, 106, t("Close tab\tCtrl+W", "Fermer l'onglet\tCtrl+W"), false);
                add_item(hmenu, 107, t("Close other tabs", "Fermer les autres onglets"), false);
                add_item(hmenu, 108, t("Close tabs to the right", "Fermer les onglets à droite"), false);
            }
            "group" => {
                add_item(hmenu, 301, t("Rename / Group color...", "Renommer / Couleur du groupe..."), false);
                add_item(hmenu, 302, t("New tab in group", "Nouvel onglet dans ce groupe"), false);
                add_item(
                    hmenu,
                    303,
                    if group_collapsed {
                        t("Expand group", "Déplier le groupe")
                    } else {
                        t("Collapse group", "Réduire le groupe")
                    },
                    false,
                );
                add_sep(hmenu);
                add_item(hmenu, 304, t("Ungroup", "Dissocier le groupe"), false);
                add_item(hmenu, 305, t("Close group", "Fermer le groupe"), false);
            }
            _ => {
                add_item(hmenu, 401, t("New tab\tCtrl+T", "Nouvel onglet\tCtrl+T"), false);
                add_item(hmenu, 406, t("New window\tCtrl+N", "Nouvelle fenêtre\tCtrl+N"), false);
                add_item(
                    hmenu,
                    402,
                    t("Reopen closed tab\tCtrl+Shift+T", "Rouvrir l'onglet fermé\tCtrl+Shift+T"),
                    !can_reopen,
                );
                add_sep(hmenu);
                add_item(hmenu, 403, t("Create new group", "Créer un nouveau groupe"), false);
                add_item(hmenu, 404, t("Sleep inactive tabs", "Mettre en veille les onglets inactifs"), false);
                add_sep(hmenu);
                add_item(hmenu, 405, t("Singularity Settings\tCtrl+,", "Paramètres Singularity\tCtrl+,"), false);
            }
        }

        let mut pt = WinPoint { x: 0, y: 0 };
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let selected = TrackPopupMenuEx(
            hmenu,
            TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
            pt.x,
            pt.y,
            hwnd,
            core::ptr::null_mut(),
        ) as usize;
        let _ = PostMessageW(hwnd, WM_NULL, 0, 0);
        let _ = DestroyMenu(hmenu);

        if selected == 0 {
            return None;
        }
        if let Some((_, gid)) = group_id_map.into_iter().find(|(id, _)| *id == selected) {
            return Some(("add_to_group", Some(gid)));
        }
        if let Some((_, wid)) = win_id_map.into_iter().find(|(id, _)| *id == selected) {
            return Some(("move_tab_to_window", Some(wid)));
        }
        let action = match selected {
            101 => "new_tab_right",
            102 => "duplicate_tab",
            103 => "reload_tab",
            104 => "unload_tab",
            105 => "reopen_closed_tab",
            106 => "close_tab",
            107 => "close_other_tabs",
            108 => "close_tabs_right",
            109 => "move_tab_new_window",
            200 => "add_to_new_group",
            299 => "remove_from_group",
            301 => "edit_group",
            302 => "new_tab_in_group",
            303 => "toggle_group_collapse",
            304 => "ungroup",
            305 => "close_group",
            401 => "new_tab",
            402 => "reopen_closed_tab",
            403 => "new_group_empty",
            404 => "unload_inactive",
            405 => "open_settings",
            406 => "new_window",
            _ => return None,
        };
        Some((action, None))
    }
}

pub(super) fn show_native_extension_context_menu(
    hwnd: *mut core::ffi::c_void,
    has_popup: bool,
    has_options: bool,
    is_fr: bool,
) -> Option<&'static str> {
    const MF_STRING: u32 = 0x0000;
    const MF_GRAYED: u32 = 0x0001;
    const MF_SEPARATOR: u32 = 0x0800;
    const TPM_LEFTALIGN: u32 = 0x0000;
    const TPM_TOPALIGN: u32 = 0x0000;
    const TPM_RIGHTBUTTON: u32 = 0x0002;
    const TPM_RETURNCMD: u32 = 0x0100;
    const WM_NULL: u32 = 0x0000;

    let t = |en: &'static str, fr: &'static str| if is_fr { fr } else { en };

    unsafe {
        let hmenu = CreatePopupMenu();
        if hmenu.is_null() {
            return None;
        }
        let add_item = |m: *mut core::ffi::c_void, id: usize, label: &str, disabled: bool| {
            let wide = encode_menu_wide(label);
            let flags = if disabled {
                MF_STRING | MF_GRAYED
            } else {
                MF_STRING
            };
            AppendMenuW(m, flags, id, wide.as_ptr());
        };
        let add_sep = |m: *mut core::ffi::c_void| {
            AppendMenuW(m, MF_SEPARATOR, 0, core::ptr::null());
        };

        add_item(
            hmenu,
            501,
            t("Open extension popup", "Ouvrir le menu de l'extension"),
            !has_popup && !has_options,
        );
        if has_options {
            add_item(hmenu, 502, t("Extension options", "Options de l'extension"), false);
        }
        add_item(
            hmenu,
            506,
            t("Reload extension", "Actualiser l'extension"),
            false,
        );
        add_sep(hmenu);
        add_item(hmenu, 503, t("Unpin from toolbar", "Détacher de la barre d'outils"), false);
        add_item(hmenu, 504, t("Disable extension", "Désactiver l'extension"), false);
        add_sep(hmenu);
        add_item(hmenu, 505, t("Manage extensions...", "Gérer les extensions..."), false);

        let mut pt = WinPoint { x: 0, y: 0 };
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let selected = TrackPopupMenuEx(
            hmenu,
            TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
            pt.x,
            pt.y,
            hwnd,
            core::ptr::null_mut(),
        ) as usize;
        let _ = PostMessageW(hwnd, WM_NULL, 0, 0);
        let _ = DestroyMenu(hmenu);

        match selected {
            501 => Some("open_popup"),
            502 => Some("open_options"),
            503 => Some("unpin_ext"),
            504 => Some("disable_ext"),
            505 => Some("manage_ext"),
            506 => Some("reload_ext"),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_system_explorer_exe;

    #[test]
    fn test_resolve_system_explorer_exe_returns_absolute_system_path() {
        let (exe, win_dir) = resolve_system_explorer_exe()
            .expect("Windows system explorer.exe must resolve via GetWindowsDirectoryW");
        assert!(exe.is_absolute());
        assert!(win_dir.is_absolute());
        assert_eq!(
            exe.file_name().and_then(|n| n.to_str()).map(|s| s.to_ascii_lowercase()),
            Some("explorer.exe".to_string())
        );
        assert!(exe.starts_with(&win_dir));
        assert!(exe.is_file());
    }
}

